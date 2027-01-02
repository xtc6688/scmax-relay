// ScmaxRelay: 把飞牛 fnOS 系统通知（Webhook 机器人）转发到 Server酱 Max。
// 支持 fnOS 通用 payload 及飞书/钉钉/企业微信机器人格式；纯标准库、静态编译。
//
// 鉴权模型（1.5.0 起）：
//   - 管理功能只认飞牛统一网关转发的身份（X-Trim-Isadmin: true），不再有管理员口令。
//   - 只有来自网关 Unix Socket 的请求才信任 X-Trim-* Header；TCP 直连一律不授予管理权限，
//     避免局域网客户端伪造 Header 越权。
//   - 推送入口 /push/<token> 使用按安装独立生成的随机令牌，强制常显比较校验。
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const appVersion = "1.5.3"

// 默认配置；安装后可用 ${TRIM_PKGVAR}/config.json 覆盖。
// 开源仓库不内置任何真实 Key：默认留空，请在安装后通过管理页或 config.json 填写。
const (
	defaultKey   = ""
	defaultUID   = ""
	defaultToken = "" // 不再有固定默认值：由 init 按安装随机生成
)

const (
	tokenMinLen = 16
	tokenMaxLen = 64
	// defaultPort 避开 Readarr 等应用的默认端口 8787
	defaultPort = 18787
)

type Config struct {
	Key         string   `json:"key"`
	UID         string   `json:"uid"`
	URL         string   `json:"url"`
	Token       string   `json:"token"`
	Tags        []string `json:"tags"`
	Port        int      `json:"port"`
	TitlePrefix string   `json:"title_prefix"`
	TestTitle   string   `json:"test_title"`
}

// gatewayUser 是飞牛统一网关注入的可信身份。
type gatewayUser struct {
	UID      string
	Username string
	IsAdmin  bool
}

type ctxKey int

const gatewayCtxKey ctxKey = 0

func withGatewayIdentity(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		uid := strings.TrimSpace(req.Header.Get("X-Trim-Userid"))
		name := strings.TrimSpace(req.Header.Get("X-Trim-Username"))
		if uid != "" && name != "" {
			gu := &gatewayUser{
				UID:      uid,
				Username: name,
				IsAdmin:  strings.EqualFold(strings.TrimSpace(req.Header.Get("X-Trim-Isadmin")), "true"),
			}
			req = req.WithContext(context.WithValue(req.Context(), gatewayCtxKey, gu))
		}
		next.ServeHTTP(w, req)
	})
}

func gatewayFrom(req *http.Request) *gatewayUser {
	gu, _ := req.Context().Value(gatewayCtxKey).(*gatewayUser)
	return gu
}

// peerCheckedListener 在 Accept 阶段校验对端身份。
// 未通过的连接会被直接关闭并继续等待下一个连接，不会交给 http.Server 处理。
type peerCheckedListener struct {
	net.Listener
}

func (l *peerCheckedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if peerAllowed(c) {
			return c, nil
		}
		log.Printf("拒绝未经授权的 Unix Socket 连接（对端 uid 非 root 且非本应用用户）")
		_ = c.Close()
	}
}

// ---------------------------------------------------------------- 配置读写

func loadConfig(path string) (*Config, error) {
	cfg := &Config{
		Key:         defaultKey,
		UID:         defaultUID,
		Token:       defaultToken,
		Tags:        []string{"飞牛", "预警"},
		Port:        defaultPort,
		TitlePrefix: "",
		TestTitle:   "飞牛通知测试",
	}
	raw, err := os.ReadFile(path)
	if err == nil {
		if err := json.Unmarshal(raw, cfg); err != nil {
			return nil, fmt.Errorf("config.json 解析失败: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	if v := strings.TrimSpace(os.Getenv("SC_KEY")); v != "" {
		cfg.Key = v
	}
	if v := strings.TrimSpace(os.Getenv("SC_UID")); v != "" {
		cfg.UID = v
	}
	if v := strings.TrimSpace(os.Getenv("SC_URL")); v != "" {
		cfg.URL = v
	}
	if v := os.Getenv("SCMAX_TOKEN"); v != "" {
		cfg.Token = v
	}
	if cfg.URL == "" && cfg.UID != "" {
		cfg.URL = "https://" + cfg.UID + ".max.ft07.com/v1/send"
	}
	if cfg.Port == 0 {
		cfg.Port = defaultPort
	}
	return cfg, nil
}

func saveConfig(path string, cfg *Config) error {
	if path == "" {
		return fmt.Errorf("empty config path")
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ensureToken 保证存在按安装生成的推送令牌；缺失或仍是旧默认值时重新生成。
func ensureToken(path string, cfg *Config) (string, bool, error) {
	if cfg.Token != "" && cfg.Token != "change-me" {
		return "", false, nil
	}
	if v := strings.TrimSpace(os.Getenv("RELAY_TOKEN")); validTokenFormat(v) {
		cfg.Token = v
	} else {
		cfg.Token = randHex(16)
	}
	if err := saveConfig(path, cfg); err != nil {
		return "", false, err
	}
	return cfg.Token, true, nil
}

// runInit 在安装/首次启动时生成独立的推送令牌。
// showToken 为 true 时把令牌本身打印出来（仅限管理员在终端手动执行时使用）；
// 安装回调与升级回调会把它重定向进日志，因此必须传 false，
// 输出里只出现「已生成」，不出现令牌内容。
func runInit(path string, showToken bool) error {
	if err := os.MkdirAll(dirOf(path), 0700); err != nil {
		return err
	}
	cfg, err := loadConfig(path)
	if err != nil {
		return err
	}
	generated, _, err := ensureToken(path, cfg)
	if err != nil {
		return err
	}
	reloaded, err := loadConfig(path)
	if err != nil {
		return err
	}
	fmt.Printf("配置文件: %s\n", path)
	if showToken {
		fmt.Printf("推送令牌: %s\n", reloaded.Token)
		fmt.Printf("Webhook:  http://<NAS内网IP>:%d/push/%s\n", reloaded.Port, reloaded.Token)
	} else {
		fmt.Println("推送令牌: 已生成（不写入日志，请在管理页查看）")
	}
	if generated != "" && showToken {
		fmt.Println("（该令牌为本次安装随机生成，请同步到飞牛的通知 Webhook 地址）")
	}
	return nil
}

func dirOf(p string) string {
	if i := strings.LastIndexByte(p, '/'); i > 0 {
		return p[:i]
	}
	return "."
}

// ---------------------------------------------------------------- 工具

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand: " + err.Error())
	}
	return hex.EncodeToString(b)
}

func validTokenFormat(t string) bool {
	if len(t) < tokenMinLen || len(t) > tokenMaxLen {
		return false
	}
	for _, c := range t {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

func toString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case nil:
		return ""
	default:
		b, err := json.Marshal(t)
		if err != nil {
			return ""
		}
		return string(b)
	}
}

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func strField(m map[string]any, keys ...string) string {
	if m == nil {
		return ""
	}
	for _, k := range keys {
		if s := strings.TrimSpace(toString(m[k])); s != "" {
			return s
		}
	}
	return ""
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	s = strings.TrimSpace(strings.TrimLeft(s, "#*> -"))
	r := []rune(s)
	if len(r) > 80 {
		s = string(r[:80])
	}
	return s
}

func feishuPostText(lm map[string]any) string {
	rows, ok := lm["content"].([]any)
	if !ok {
		return ""
	}
	var lines []string
	for _, row := range rows {
		blocks, ok := row.([]any)
		if !ok {
			continue
		}
		var parts []string
		for _, b := range blocks {
			bm := asMap(b)
			if bm == nil {
				continue
			}
			if s := strField(bm, "text"); s != "" {
				parts = append(parts, s)
			}
		}
		if len(parts) > 0 {
			lines = append(lines, strings.Join(parts, " "))
		}
	}
	return strings.Join(lines, "\n")
}

func cardText(card map[string]any) string {
	elements, ok := card["elements"].([]any)
	if !ok {
		return ""
	}
	var lines []string
	addText := func(v any) {
		if m := asMap(v); m != nil {
			if s := strField(m, "content", "text"); s != "" {
				lines = append(lines, s)
			}
		}
	}
	for _, el := range elements {
		em := asMap(el)
		if em == nil {
			continue
		}
		addText(em["text"])
		if fields, ok := em["fields"].([]any); ok {
			for _, f := range fields {
				addText(asMap(f)["text"])
			}
		}
	}
	return strings.Join(lines, "\n")
}

// extract 依次尝试：fnOS 通用格式 -> 飞书/钉钉/企微文本/markdown -> 飞书 post -> 飞书卡片。
func extract(payload map[string]any) (string, string) {
	title := strField(payload, "title", "subject")
	desp := strField(payload, "body", "desp")

	if desp == "" {
		for _, k := range []string{"content", "text", "markdown"} {
			v, ok := payload[k]
			if !ok {
				continue
			}
			if m := asMap(v); m != nil {
				if title == "" {
					title = strField(m, "title")
				}
				desp = strField(m, "text", "content")
			} else {
				desp = toString(v)
			}
			if desp != "" {
				break
			}
		}
	}

	if desp == "" {
		if content := asMap(payload["content"]); content != nil {
			if post := asMap(content["post"]); post != nil {
				for _, lang := range post {
					lm := asMap(lang)
					if lm == nil {
						continue
					}
					if title == "" {
						title = strField(lm, "title")
					}
					if body := feishuPostText(lm); body != "" {
						desp = body
						break
					}
				}
			}
		}
	}

	if desp == "" {
		if card := asMap(payload["card"]); card != nil {
			if title == "" {
				header := asMap(card["header"])
				ht := asMap(header["title"])
				title = strField(ht, "content")
			}
			desp = cardText(card)
		}
	}

	if desp == "" && title == "" {
		raw, _ := json.Marshal(payload)
		desp = string(raw)
	}
	if title == "" && desp != "" {
		title = firstLine(desp)
	}
	return strings.TrimSpace(title), desp
}

// prefixed 给标题加前缀；已以前缀开头时不重复添加。
func prefixed(prefix, title string) string {
	prefix = strings.TrimSpace(prefix)
	title = strings.TrimSpace(title)
	if prefix == "" {
		return title
	}
	if title == "" {
		return prefix
	}
	if strings.HasPrefix(title, prefix) {
		return title
	}
	return prefix + " " + title
}

// normalizeUpstream 把「只填域名」的写法补全为完整接口地址。
func normalizeUpstream(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if strings.HasSuffix(v, "/send") {
		return v
	}
	return strings.TrimSuffix(v, "/") + "/v1/send"
}

// upstreamBase 给输入框显示用：去掉固定的 /v1/send 后缀。
func upstreamBase(u string) string {
	u = strings.TrimSpace(u)
	if strings.HasSuffix(u, "/v1/send") {
		return strings.TrimSuffix(u, "/v1/send")
	}
	return u
}

func maskKey(k string) string {
	r := []rune(k)
	if len(r) <= 12 {
		return "已配置"
	}
	return string(r[:9]) + "…" + string(r[len(r)-4:])
}

func writeJSON(w http.ResponseWriter, code int, obj any) {
	body, _ := json.Marshal(obj)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_, _ = w.Write(body)
}

func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'self' http: https:")
}

// ---------------------------------------------------------------- 转发服务

type relay struct {
	mu         sync.RWMutex
	cfg        *Config
	configPath string
	client     *http.Client
	tcpOK      atomic.Bool
}

func (r *relay) snapshot() Config {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return *r.cfg
}

// reloadConfig 从磁盘重读配置，使手工编辑 config.json 立即生效。
func (r *relay) reloadConfig() *Config {
	fresh, err := loadConfig(r.configPath)
	if err != nil {
		log.Printf("重新读取配置失败（沿用内存中的配置）: %v", err)
		return nil
	}
	r.mu.Lock()
	*r.cfg = *fresh
	cfg := *r.cfg
	r.mu.Unlock()
	return &cfg
}

func (r *relay) push(cfg Config, title, desp string) (int, string) {
	payload := map[string]any{"key": cfg.Key, "title": title, "desp": desp}
	if len(cfg.Tags) > 0 {
		payload["tags"] = cfg.Tags
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, err.Error()
	}
	req, err := http.NewRequest(http.MethodPost, cfg.URL, bytes.NewReader(body))
	if err != nil {
		return 0, err.Error()
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	resp, err := r.client.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	return resp.StatusCode, string(raw)
}

// gatewayAdmin 判断请求是否具备管理权限。
// 只有网关转发的管理员身份，或显式配置的 Docker 管理令牌，才被接受。
func gatewayAdmin(req *http.Request) (bool, *gatewayUser) {
	if gu := gatewayFrom(req); gu != nil {
		return gu.IsAdmin, gu
	}
	if tok := dockerAdminToken(); tok != "" {
		got := strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")
		got = strings.TrimSpace(got)
		if got != "" && subtle.ConstantTimeCompare([]byte(got), []byte(tok)) == 1 {
			return true, &gatewayUser{Username: "docker-admin", IsAdmin: true}
		}
	}
	return false, nil
}

func (r *relay) requireAdmin(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		ok, gu := gatewayAdmin(req)
		if !ok {
			if gu != nil {
				writeJSON(w, http.StatusForbidden, map[string]any{
					"ok": false, "error": "当前飞牛账号 " + gu.Username + " 不是管理员",
				})
				return
			}
			writeJSON(w, http.StatusForbidden, map[string]any{
				"ok": false, "error": "管理功能仅允许在飞牛桌面内以管理员身份访问",
			})
			return
		}
		if req.Method == http.MethodPost {
			// 只接受 application/json，阻断表单型 CSRF
			ct := req.Header.Get("Content-Type")
			if !strings.HasPrefix(strings.ToLower(ct), "application/json") {
				writeJSON(w, http.StatusUnsupportedMediaType, map[string]any{"ok": false, "error": "content-type must be application/json"})
				return
			}
			// 不在这里做 Origin 严格比对：飞牛网关会重写 Host，Origin（NAS 地址）
			// 与 Host（内部值）永远不相等，误伤正常访问。
			// 跨站表单本身无法发送 application/json（会触发预检，而本服务不下发任何
			// CORS 头），CSRF 已由「必须是 JSON」+「网关管理员身份」覆盖。
			if origin := req.Header.Get("Origin"); origin != "" {
				u := strings.TrimPrefix(strings.TrimPrefix(origin, "https://"), "http://")
				if u != req.Host {
					log.Printf("origin 与 Host 不一致（网关重写 Host 时常见，仅记录）：origin=%s host=%s", origin, req.Host)
				}
			}
		}
		h(w, req)
	}
}

// ---------------------------------------------------------------- 处理器

func (r *relay) handleHealth(w http.ResponseWriter, req *http.Request) {
	setSecurityHeaders(w)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": appVersion})
}

func (r *relay) handlePush(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "post to /push/<token>"})
		return
	}
	cfg := r.snapshot()
	// 强制校验：未配置令牌时直接拒绝，绝不放行
	if cfg.Token == "" {
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "push token is not configured"})
		return
	}
	suffix := strings.Trim(strings.TrimPrefix(req.URL.Path, "/push"), "/")
	if subtle.ConstantTimeCompare([]byte(suffix), []byte(cfg.Token)) != 1 {
		log.Printf("push rejected: bad token from %s", req.RemoteAddr)
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "bad token"})
		return
	}
	if cfg.Key == "" {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "key is empty"})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(req.Body, 64*1024+1))
	if err != nil || len(raw) == 0 || len(raw) > 64*1024 {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"ok": false, "error": "bad body size"})
		return
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
		return
	}
	title, desp := extract(payload)
	title = prefixed(cfg.TitlePrefix, title)
	if title == "" {
		title = "飞牛通知"
	}
	status, resp := r.push(cfg, title, desp)
	ok := status >= 200 && status < 300
	log.Printf("push title=%q upstream_status=%d ok=%v", title, status, ok)
	// 同时返回飞书、钉钉、企业微信常见的成功字段，fnOS 无论用哪种机器人类型都能判定成功。
	out := map[string]any{
		"ok": ok, "upstream_status": status, "upstream": resp,
		"code": 0, "msg": "success", "StatusCode": 0, "StatusMessage": "success",
		"errcode": 0, "errmsg": "ok", "data": map[string]any{},
	}
	if j := map[string]any{}; json.Unmarshal([]byte(resp), &j) == nil {
		for _, k := range []string{"pushid", "message_id"} {
			if v, ok := j[k]; ok {
				out[k] = v
			}
		}
	}
	code := http.StatusOK
	if !ok {
		code = http.StatusBadGateway
		out["ok"] = false
		out["code"] = 1
		out["msg"] = "upstream failed"
		out["StatusCode"] = 1
		out["StatusMessage"] = "upstream failed"
		out["errcode"] = 1
		out["errmsg"] = "upstream failed"
	}
	writeJSON(w, code, out)
}

func (r *relay) handleSession(w http.ResponseWriter, req *http.Request) {
	setSecurityHeaders(w)
	ok, gu := gatewayAdmin(req)
	out := map[string]any{"authenticated": ok, "version": appVersion}
	if gu != nil {
		out["username"] = gu.Username
		out["uid"] = gu.UID
		out["is_admin"] = gu.IsAdmin
	}
	if gatewayFrom(req) != nil {
		out["mode"] = "gateway"
	} else if dockerAdminToken() != "" {
		out["mode"] = "token"
	} else {
		out["mode"] = "none"
	}
	writeJSON(w, http.StatusOK, out)
}

type configForm struct {
	Key         string `json:"key"`
	Token       string `json:"token"`
	Tags        string `json:"tags"`
	Port        int    `json:"port"`
	URL         string `json:"url"`
	TitlePrefix string `json:"title_prefix"`
	TestTitle   string `json:"test_title"`
}

func (r *relay) handleConfig(w http.ResponseWriter, req *http.Request) {
	setSecurityHeaders(w)
	if req.Method == http.MethodGet {
		view := r.snapshot()
		out := map[string]any{
			"version": appVersion, "key_set": view.Key != "", "key_hint": maskKey(view.Key),
			"uid": view.UID, "token": view.Token, "tags": view.Tags, "port": view.Port,
			"title_prefix": view.TitlePrefix, "test_title": view.TestTitle,
			"upstream": view.URL, "upstream_base": upstreamBase(view.URL),
			"tcp_ok": r.tcpOK.Load(),
		}
		if gu, ok := mustGateway(req); ok {
			out["username"] = gu.Username
			out["uid_user"] = gu.UID
		}
		writeJSON(w, http.StatusOK, out)
		return
	}
	if req.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "GET or POST"})
		return
	}
	var in configForm
	if err := json.NewDecoder(io.LimitReader(req.Body, 8192)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
		return
	}
	if v := strings.TrimSpace(in.URL); v != "" && !strings.HasPrefix(v, "http://") && !strings.HasPrefix(v, "https://") {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "上游地址必须以 http:// 或 https:// 开头"})
		return
	}
	if v := strings.TrimSpace(in.Token); v != "" && !validTokenFormat(v) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "令牌需为 16-64 位字母/数字/-/ _"})
		return
	}
	r.mu.Lock()
	old := *r.cfg
	next := old
	if v := strings.TrimSpace(in.Key); v != "" {
		next.Key = v
	}
	if v := strings.TrimSpace(in.Token); v != "" {
		next.Token = v
	}
	if in.Port >= 1 && in.Port <= 65535 {
		next.Port = in.Port
	}
	tags := []string{}
	for _, t := range strings.FieldsFunc(in.Tags, func(c rune) bool {
		return c == ',' || c == '，' || c == '|' || c == ';' || c == '；'
	}) {
		if t = strings.TrimSpace(t); t != "" {
			tags = append(tags, t)
		}
	}
	next.Tags = tags
	next.TitlePrefix = strings.TrimSpace(in.TitlePrefix)
	next.TestTitle = strings.TrimSpace(in.TestTitle)
	if v := strings.TrimSpace(in.URL); v != "" {
		next.URL = normalizeUpstream(v)
	}
	if err := saveConfig(r.configPath, &next); err != nil {
		r.mu.Unlock()
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	restart := next.Port != old.Port
	*r.cfg = next
	r.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "restart_required": restart, "port": next.Port,
	})
}

func mustGateway(req *http.Request) (*gatewayUser, bool) {
	gu := gatewayFrom(req)
	if gu == nil {
		return nil, false
	}
	return gu, true
}

func (r *relay) handleTest(w http.ResponseWriter, req *http.Request) {
	setSecurityHeaders(w)
	if req.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST only"})
		return
	}
	cfg := r.snapshot()
	desp := "这是一条来自飞牛「Server酱中转」的测试消息。\n\n时间：" + time.Now().Format("2006-01-02 15:04:05")
	testTitle := cfg.TestTitle
	if testTitle == "" {
		testTitle = "飞牛通知测试"
	}
	status, resp := r.push(cfg, prefixed(cfg.TitlePrefix, testTitle), desp)
	ok := status >= 200 && status < 300
	code := http.StatusOK
	if !ok {
		code = http.StatusBadGateway
	}
	writeJSON(w, code, map[string]any{"ok": ok, "upstream_status": status, "upstream": resp})
}

// handleRotateToken 重新生成推送令牌；旧令牌立即失效。
func (r *relay) handleRotateToken(w http.ResponseWriter, req *http.Request) {
	setSecurityHeaders(w)
	if req.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST only"})
		return
	}
	r.mu.Lock()
	cfg := r.cfg
	cfg.Token = randHex(16)
	if err := saveConfig(r.configPath, cfg); err != nil {
		r.mu.Unlock()
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	token := cfg.Token
	r.mu.Unlock()
	log.Printf("push token rotated (old token invalidated immediately)")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "token": token})
}

func (r *relay) handleIndex(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if req.URL.Path != "/" && req.URL.Path != "/index.html" {
		http.NotFound(w, req)
		return
	}
	setSecurityHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, indexHTML)
}

func stripPrefix(prefix string, h http.Handler) http.Handler {
	prefix = strings.TrimSuffix(prefix, "/")
	if prefix == "" {
		return h
	}
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == prefix {
			req.URL.Path = "/"
		} else if strings.HasPrefix(req.URL.Path, prefix+"/") {
			req.URL.Path = strings.TrimPrefix(req.URL.Path, prefix)
		}
		h.ServeHTTP(w, req)
	})
}

func resolveConfigPath() string {
	if p := os.Getenv("SCMAX_CONFIG"); p != "" {
		return p
	}
	return "/var/apps/ScmaxRelay/var/config.json"
}

func main() {
	cfgPath := resolveConfigPath()

	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "init":
			// 只有管理员在终端手动执行、且显式加 --show-token 时才打印令牌本身。
			// 安装/升级回调里的 `init` 一律不显示，避免令牌进入系统日志。
			showToken := false
			for _, a := range os.Args[2:] {
				if a == "--show-token" {
					showToken = true
				}
			}
			if err := runInit(cfgPath, showToken); err != nil {
				log.Fatalf("init: %v", err)
			}
			return
		}
	}

	cfg, err := loadConfig(cfgPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	if generated, changed, err := ensureToken(cfgPath, cfg); err != nil {
		log.Printf("生成推送令牌失败: %v", err)
	} else if changed {
		// 只记录「已生成」，不输出令牌内容（令牌可在管理页查看）
		_ = generated
		log.Printf("已生成本次安装的推送令牌（可在管理页查看，不写入日志）")
	}
	if cfg.Key == "" {
		log.Printf("警告：Server酱 Key 为空，请在管理页或 %s 中填写", cfgPath)
	}

	relaySvc := &relay{cfg: cfg, configPath: cfgPath, client: &http.Client{Timeout: 20 * time.Second}}

	mux := http.NewServeMux()
	mux.HandleFunc("/", relaySvc.handleIndex)
	mux.HandleFunc("/healthz", relaySvc.handleHealth)
	mux.HandleFunc("/api/session", relaySvc.handleSession)
	mux.HandleFunc("/api/config", relaySvc.requireAdmin(relaySvc.handleConfig))
	mux.HandleFunc("/api/test", relaySvc.requireAdmin(relaySvc.handleTest))
	mux.HandleFunc("/api/token", relaySvc.requireAdmin(relaySvc.handleRotateToken))
	mux.HandleFunc("/push", relaySvc.handlePush)
	mux.HandleFunc("/push/", relaySvc.handlePush)
	handler := stripPrefix(os.Getenv("SCMAX_GATEWAY_PREFIX"), mux)

	if sock := os.Getenv("SCMAX_UI_SOCKET"); sock != "" {
		_ = os.Remove(sock)
		if ln, err := net.Listen("unix", sock); err != nil {
			log.Printf("ui socket %s: %v", sock, err)
		} else {
			// 权限收紧到 0660：只有属主（应用用户）与属组可访问，root（网关）不受限。
			// 即使目录可进入，其它本机用户也无法连接这个 socket。
			_ = os.Chmod(sock, 0660)
			// 双重防线：在 Accept 阶段用 SO_PEERCRED 校验对端 uid，
			// 只放行 root（fnOS 统一网关/系统服务）、本应用自身，以及 SCMAX_PEER_UIDS 白名单。
			uiSrv := &http.Server{Handler: withGatewayIdentity(handler), ReadHeaderTimeout: 10 * time.Second}
			checked := &peerCheckedListener{Listener: ln}
			go func() {
				if err := uiSrv.Serve(checked); err != nil {
					log.Printf("ui socket server: %v", err)
				}
			}()
			log.Printf("ui socket %s (mode 0660, peer-checked)", sock)
		}
	}

	addr := ":" + strconv.Itoa(cfg.Port)
	if ln, err := net.Listen("tcp", addr); err != nil {
		log.Printf("TCP 监听 %s 失败（端口被占用？仍可用桌面界面修改端口）: %v", addr, err)
	} else {
		relaySvc.tcpOK.Store(true)
		tcpSrv := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second}
		go func() {
			log.Printf("listening on %s -> %s", addr, cfg.URL)
			if err := tcpSrv.Serve(ln); err != nil {
				log.Printf("tcp server: %v", err)
			}
		}()
	}
	select {}
}

const indexHTML = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Server酱中转</title>
<style>
*{box-sizing:border-box}
html,body{margin:0;padding:0}
body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;background:#eef2f7;color:#1f2937;padding:24px 16px}
#app{width:min(760px,100%);margin:0 auto}
.card{width:100%;background:#fff;border-radius:16px;box-shadow:0 10px 30px rgba(15,40,80,.12);overflow:hidden}
header{padding:20px 24px;background:linear-gradient(135deg,#2f7df6,#1352c4);color:#fff}
header h1{margin:0;font-size:20px}
header p{margin:6px 0 0;font-size:13px;opacity:.85}
header .right{float:right;font-size:12px;opacity:.9}
main{padding:20px 24px 24px}
.row{display:flex;gap:12px;flex-wrap:wrap}
.field{flex:1 1 220px;display:flex;flex-direction:column;gap:6px;margin-bottom:14px}
label{font-size:13px;font-weight:600;color:#374151}
input{width:100%;padding:9px 11px;border:1px solid #cbd5e1;border-radius:8px;font-size:14px;background:#fff;color:#111827}
input:focus{outline:2px solid #93c5fd;border-color:#3b82f6}
.hint{font-size:12px;color:#6b7280}
.btn{appearance:none;border:0;border-radius:8px;padding:9px 16px;font-size:14px;font-weight:600;cursor:pointer;background:#2563eb;color:#fff}
.btn.secondary{background:#e5e7eb;color:#1f2937}
.btn.danger{background:#dc2626}
.btn:disabled{opacity:.6;cursor:default}
.box{background:#f8fafc;border:1px solid #e2e8f0;border-radius:10px;padding:14px;margin-bottom:16px}
.box h2{margin:0 0 8px;font-size:14px}
code.url{display:block;word-break:break-all;font-size:13px;background:#0f172a;color:#e2e8f0;padding:10px 12px;border-radius:8px;margin:8px 0}
#result{margin-top:14px;font-size:13px;white-space:pre-wrap;word-break:break-word}
.status{display:flex;gap:16px;flex-wrap:wrap;font-size:12px;color:#6b7280;margin-bottom:14px;align-items:center}
.pill{display:inline-block;padding:2px 9px;border-radius:999px;background:#dcfce7;color:#166534;font-weight:600}
.pill.bad{background:#fee2e2;color:#b91c1c}
.field .input-group{display:flex}
.field .input-group input{border-radius:8px 0 0 8px}
.field .addon{padding:9px 11px;border:1px solid #cbd5e1;border-left:0;border-radius:0 8px 8px 0;background:#f1f5f9;color:#475569;font-size:13px;white-space:nowrap;flex:none}
.field .hint a{color:#2563eb}
.notice{background:#fff7ed;border:1px solid #fdba74;color:#9a3412;border-radius:10px;padding:12px 14px;font-size:13px;margin-bottom:16px}
.notice b{color:#7c2d12}
.hidden{display:none!important}
#denied{width:min(460px,100%);margin:48px auto 0}
#denied .card{padding:24px}
#denied h1{font-size:18px;margin:0 0 8px}
#denied p{margin:0 0 10px;font-size:13px;color:#6b7280;text-align:left}
@media (prefers-color-scheme: dark){
body{background:#0b1220;color:#e5e7eb}.card{background:#111827}header{background:linear-gradient(135deg,#1d4ed8,#1e3a8a)}
label{color:#cbd5e1}input{background:#0f172a;border-color:#334155;color:#e5e7eb}
.box{background:#0f172a;border-color:#1f2937}.hint,.status{color:#94a3b8}
.btn.secondary{background:#1f2937;color:#e5e7eb}
.field .addon{background:#1f2937;border-color:#334155;color:#94a3b8}
.notice{background:#2a1a08;border-color:#7c4a12;color:#fdba74}}
</style>
</head>
<body>

<div id="denied" class="hidden">
  <div class="card">
    <h1>无法访问管理功能</h1>
    <p id="deniedMsg">管理功能只允许在飞牛桌面内以管理员身份打开。</p>
    <p style="margin-top:14px">请回到飞牛桌面，点击「Server酱中转」图标重新进入；<br>不要用 <code>IP:&lt;端口&gt;</code> 直接访问。</p>
    <p style="margin-top:12px;font-size:12px;color:#94a3b8">推送功能不受影响，飞牛仍然可以向 /push/&lt;令牌&gt; 正常发送通知。</p>
  </div>
</div>

<div id="app" class="hidden">
<div class="card">
<header><h1>Server酱中转</h1><p>飞牛系统通知 → Server酱 Max · <span id="ver">v1.5.2</span></p>
<span class="right" id="who"></span></header>
<main>
<div class="status"><span>服务：<span class="pill" id="state">运行中</span></span><span>上游：<span id="upstreamText">-</span></span><span id="who2"></span></div>
<div id="notice" class="notice hidden"></div>
<div class="box">
<h2>① 飞牛里填这个 Webhook 地址</h2>
<code class="url" id="webhook">-</code>
<div class="hint">系统设置 → 系统通知 → 通知设置 → 新增 Webhook 机器人。机器人类型选「飞书机器人」（或钉钉、企业微信也可以，本服务都能解析），地址填上面这行，<b>密钥留空</b>。</div>
<div class="hint" style="margin-top:8px">该地址中的路径令牌由本安装独立生成，仅本机持有；点击下方「重新生成令牌」会让旧地址立即失效。</div>
</div>
<div class="box">
<h2>② 配置</h2>
<div class="row">
<div class="field"><label for="key">Server酱 Max SendKey</label><input id="key" type="password" autocomplete="off" placeholder="scx-&lt;UID&gt;-&lt;Key&gt;"><div class="hint" id="keyhint"></div></div>
</div>
<div class="row">
<div class="field"><label for="upstream">上游地址</label><div class="input-group"><input id="upstream" type="text" autocomplete="off" placeholder="https://&lt;你的UID&gt;.max.ft07.com"><span class="addon">/v1/send</span></div><div class="hint">只需填到域名即可，<code>/v1/send</code> 会自动拼接；留空则保持当前地址。</div></div>
</div>
<div class="row">
<div class="field"><label for="prefix">标题前缀</label><input id="prefix" type="text" placeholder="例如【fnOS】"><div class="hint">会加在所有转发通知和测试消息的标题前，留空则不加。</div></div>
<div class="field"><label for="testtitle">测试标题</label><input id="testtitle" type="text" placeholder="飞牛通知测试"><div class="hint">点「发送测试」时用的标题（不含前缀）。</div></div>
</div>
<div class="row">
<div class="field"><label for="token">URL 路径口令</label><input id="token" type="text" autocomplete="off"><div class="hint">16-64 位字母/数字/-/ _ ；改完要同步改飞牛里的 Webhook 地址。</div></div>
<div class="field"><label for="tags">标签（逗号分隔）</label><input id="tags" type="text"><div class="hint">例：飞牛, 预警</div></div>
<div class="field"><label for="port">端口</label><input id="port" type="number" min="1" max="65535"><div class="hint">改端口后需重启应用。</div></div>
</div>
<div style="display:flex;gap:10px;flex-wrap:wrap">
<button class="btn" id="save">保存配置</button>
<button class="btn secondary" id="test">发送测试</button>
<button class="btn danger" id="rotate">重新生成令牌</button>
</div>
<div id="result"></div>
</div>
<div class="hint">管理权限来自飞牛登录态，不再单独设口令 · 配置文件：/var/apps/ScmaxRelay/var/config.json · 日志：/var/apps/ScmaxRelay/var/info.log</div>
</main>
</div>
</div>

<script>
(function(){
var base = window.location.pathname.replace(/\/+$/, '');
if (/\/index\.html$/.test(base)) { base = base.slice(0, -11); }
var el = function(id){ return document.getElementById(id); };
function jsonOpts(method, body){
  var o = {method: method, credentials: 'same-origin', headers: {'Content-Type': 'application/json'}};
  if (body) { o.body = JSON.stringify(body); }
  return o;
}
function api(p, opts){ return fetch(base + p, opts); }
function setResult(text, ok){
  var r = el('result'); r.textContent = text; r.style.color = ok ? '#166534' : '#b91c1c';
}
function deny(msg){
  el('app').classList.add('hidden');
  el('denied').classList.remove('hidden');
  if (msg) { el('deniedMsg').textContent = msg; }
}

function refresh(){
  api('/api/config', {credentials:'same-origin'}).then(function(r){
    if (r.status === 403) { return r.json().then(function(j){ deny(j.error); }); }
    if (!r.ok) { setResult('读取配置失败：HTTP ' + r.status, false); return null; }
    return r.json();
  }).then(function(c){
    if (!c) { return; }
    el('app').classList.remove('hidden');
    el('denied').classList.add('hidden');
    el('ver').textContent = 'v' + c.version;
    el('who').textContent = c.username ? ('飞牛管理员 · ' + c.username) : 'Docker 管理令牌';
    el('who2').textContent = c.username ? ('当前身份：' + c.username) : '';
    el('upstreamText').textContent = c.upstream;
    el('upstream').value = c.upstream_base || '';
    if (c.key_set) { el('keyhint').innerHTML = '已保存：' + c.key_hint + '（留空表示不修改）'; }
    else { el('keyhint').innerHTML = '还没有 Key？请前往 <a href="https://max.ft07.com/keys" target="_blank" rel="noreferrer">https://max.ft07.com/keys</a> 获取'; }
    el('token').value = c.token || '';
    el('tags').value = (c.tags || []).join(', ');
    el('port').value = c.port;
    el('prefix').value = c.title_prefix || '';
    el('testtitle').value = c.test_title || '';
    el('webhook').textContent = 'http://<NAS内网IP>:' + c.port + '/push/' + c.token;
    var st = el('state');
    if (c.tcp_ok) { st.textContent = '运行中'; st.className = 'pill'; }
    else { st.textContent = '端口未监听，请改端口'; st.className = 'pill bad'; }
  }).catch(function(e){ deny('读取配置失败：' + e); });
}

el('save').addEventListener('click', function(){
  var body = { key: el('key').value, token: el('token').value, tags: el('tags').value,
    port: parseInt(el('port').value, 10) || 0, url: el('upstream').value,
    title_prefix: el('prefix').value, test_title: el('testtitle').value };
  el('save').disabled = true;
  api('/api/config', jsonOpts('POST', body))
   .then(function(r){ return r.json().then(function(j){ return {status:r.status, body:j}; }); })
   .then(function(res){
      el('save').disabled = false;
      if (res.status === 403) { deny(res.body.error); return; }
      if (!res.body.ok) { setResult('保存失败：' + (res.body.error || res.status), false); return; }
      el('key').value = '';
      if (res.body.restart_required) { setResult('已保存。端口已改为 ' + res.body.port + '，请到飞牛应用中心重启「Server酱中转」后生效。', true); }
      else { setResult('已保存并立即生效。', true); }
      refresh();
   }).catch(function(e){ el('save').disabled = false; setResult('保存失败：' + e, false); });
});

el('test').addEventListener('click', function(){
  el('test').disabled = true;
  setResult('正在发送测试…', true);
  api('/api/test', jsonOpts('POST', {}))
   .then(function(r){ return r.json().then(function(j){ return {status:r.status, body:j}; }); })
   .then(function(res){
      el('test').disabled = false;
      if (res.status === 403) { deny(res.body.error); return; }
      var b = res.body;
      if (b.ok) { setResult('测试消息已受理（HTTP ' + b.upstream_status + '）：' + (b.upstream || ''), true); }
      else { setResult('发送失败（HTTP ' + b.upstream_status + '）：' + (b.upstream || b.error || ''), false); }
   }).catch(function(e){ el('test').disabled = false; setResult('发送失败：' + e, false); });
});

el('rotate').addEventListener('click', function(){
  if (!confirm('重新生成后旧的 Webhook 地址会立即失效，需要同步修改飞牛里的机器人地址。继续？')) { return; }
  el('rotate').disabled = true;
  api('/api/token', jsonOpts('POST', {}))
   .then(function(r){ return r.json().then(function(j){ return {status:r.status, body:j}; }); })
   .then(function(res){
      el('rotate').disabled = false;
      if (res.status === 403) { deny(res.body.error); return; }
      if (!res.body.ok) { setResult('生成失败：' + (res.body.error || res.status), false); return; }
      setResult('令牌已重新生成，旧地址已失效。请同步到飞牛。', true);
      refresh();
   }).catch(function(e){ el('rotate').disabled = false; setResult('生成失败：' + e, false); });
});

refresh();
})();
</script>
</body>
</html>
`
