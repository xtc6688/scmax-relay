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

const appVersion = "1.5.5"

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

// localIPv4s 返回本机私有 IPv4，按 192.168 > 10 > 172.16-31 排序，
// 排除回环、链路本地以及 Docker 常见的 172.17-172.29 网段。
func localIPv4s() []string {
	var lan192, lan10, lan172 []string
	seen := map[string]bool{}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	for _, a := range addrs {
		ipnet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip := ipnet.IP.To4()
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			continue
		}
		s := ip.String()
		if seen[s] {
			continue
		}
		seen[s] = true
		switch {
		case ip[0] == 192 && ip[1] == 168:
			lan192 = append(lan192, s)
		case ip[0] == 10:
			lan10 = append(lan10, s)
		case ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31 && !(ip[1] >= 17 && ip[1] <= 29):
			lan172 = append(lan172, s)
		}
	}
	return append(append(lan192, lan10...), lan172...)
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
		if ips := localIPv4s(); len(ips) > 0 {
			out["lan_ip"] = ips[0]
			out["lan_ips"] = ips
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
:root{
  --page:#f5f5f7; --card:#ffffff; --sep:rgba(0,0,0,.07); --text:#1d1d1f; --sec:#6e6e73; --ter:#86868b;
  --accent:#0071e3; --field:#f5f5f7; --field-border:rgba(0,0,0,.1);
  --addon:#ececf0; --chip:#f0f0f2;
  --green:#34c759; --green-bg:#e9f8ed; --danger:#ff3b30;
  --warn-bg:#fff0b8; --warn-text:#8a5a00;
  --shadow:0 1px 2px rgba(0,0,0,.03), 0 12px 30px rgba(0,0,0,.05);
}
@media (prefers-color-scheme: dark){
  :root{
    --page:#000000; --card:#1c1c1e; --sep:rgba(255,255,255,.09); --text:#f5f5f7; --sec:#a1a1a6; --ter:#8e8e93;
    --accent:#0a84ff; --field:#2c2c2e; --field-border:rgba(255,255,255,.08);
    --addon:#3a3a3c; --chip:#2c2c2e;
    --green:#30d158; --green-bg:#12351c; --danger:#ff453a;
    --warn-bg:rgba(255,214,10,.2); --warn-text:#ffd60a;
    --shadow:none;
  }
}
*{box-sizing:border-box}
html,body{margin:0;padding:0}
body{
  background:var(--page); color:var(--text);
  font-family:-apple-system,BlinkMacSystemFont,"SF Pro Text","SF Pro Display","Segoe UI","Microsoft YaHei",sans-serif;
  -webkit-font-smoothing:antialiased; padding:48px 28px 56px;
}
.hidden{display:none!important}
.shell{max-width:1120px;margin:0 auto}

/* hero */
.hero{display:flex;align-items:flex-end;justify-content:space-between;gap:20px;margin-bottom:28px}
.eyebrow{margin:0 0 8px;font-size:13px;font-weight:500;color:var(--ter)}
h1{margin:0;font-size:34px;line-height:1.15;font-weight:600;letter-spacing:-.02em}
.sub{margin:10px 0 0;font-size:15px;color:var(--sec)}
.pill{
  display:inline-flex;align-items:center;gap:8px;height:32px;padding:0 14px;border-radius:16px;
  background:var(--green-bg);color:var(--green);font-size:13px;font-weight:500;white-space:nowrap;
}
.pill .dot{width:7px;height:7px;border-radius:50%;background:currentColor}
.pill.bad{background:rgba(255,59,48,.12);color:var(--danger)}

/* grid */
.grid{display:grid;grid-template-columns:minmax(0,1fr) 340px;gap:28px;align-items:start}
.col{display:flex;flex-direction:column;gap:20px}
@media (max-width:1040px){ .grid{grid-template-columns:minmax(0,1fr)} }

/* card */
.card{background:var(--card);border-radius:18px;box-shadow:var(--shadow);padding:22px 24px}
.card-head{display:flex;align-items:baseline;justify-content:space-between;gap:12px;margin-bottom:14px}
.card-title{font-size:15px;font-weight:600;letter-spacing:-.01em}
.card-hint{font-size:12.5px;color:var(--ter)}

/* url */
.url-row{display:flex;align-items:center;gap:12px}
.url-row code{
  flex:1;min-width:0;display:block;font-family:ui-monospace,"SF Mono",Menlo,Consolas,monospace;font-size:12.5px;
  background:var(--field);color:var(--text);padding:13px 14px;border-radius:11px;
  white-space:nowrap;overflow:hidden;text-overflow:ellipsis;
}
.note{margin:12px 0 0;font-size:12.5px;line-height:1.55;color:var(--sec)}
.note b{font-weight:600;color:var(--text)}

/* rows */
.row{display:flex;gap:18px;align-items:flex-start;padding:13px 0;border-top:1px solid var(--sep)}
.row:first-of-type{border-top:0;padding-top:2px}
.row-label{flex:0 0 92px;font-size:14px;color:var(--sec);padding-top:11px}
.row-value{flex:1;min-width:0;display:flex;flex-direction:column;gap:6px}

.field{
  width:100%;height:40px;background:var(--field);border-radius:11px;padding:0 14px;
  font:inherit;font-size:14px;color:var(--text);border:1px solid transparent;outline:none;
  transition:border-color .18s ease, box-shadow .18s ease;
}
.field::placeholder{color:var(--ter)}
.field:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(0,113,227,.14)}
.input-group{display:flex;align-items:stretch;background:var(--field);border-radius:11px;overflow:hidden;border:1px solid transparent}
.input-group:focus-within{border-color:var(--accent);box-shadow:0 0 0 3px rgba(0,113,227,.14)}
.input-group .field{background:transparent;border:0;border-radius:0;box-shadow:none}
.input-group .addon{
  display:flex;align-items:center;padding:0 12px;background:var(--addon);color:var(--sec);font-size:12.5px;
  font-family:ui-monospace,"SF Mono",Menlo,Consolas,monospace;white-space:nowrap;
}
.hint{margin:0;font-size:12px;color:var(--ter);line-height:1.5}
.hint a{color:var(--accent);text-decoration:none}
.hint a:hover{text-decoration:underline}

/* buttons */
.actions{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
.btn{
  appearance:none;border:0;cursor:pointer;font:inherit;font-size:15px;font-weight:500;
  height:44px;border-radius:22px;padding:0 24px;transition:filter .22s ease,transform .15s ease;
}
.btn:hover{filter:brightness(1.05);transform:scale(1.02)}
.btn:active{transform:scale(.97)}
.btn:disabled{opacity:.55;cursor:default;transform:none;filter:none}
.btn-primary{background:var(--accent);color:#fff}
.btn-secondary{background:rgba(120,120,128,.18);color:var(--text)}
.btn-text{background:transparent;color:var(--danger);padding:0 12px}
.btn-warn{background:var(--warn-bg);color:var(--warn-text)}
.btn-sm{height:36px;border-radius:18px;padding:0 18px;font-size:13.5px}

#result{margin:2px 0 0;font-size:13px;line-height:1.5;color:var(--sec);min-height:0}
#result.ok{color:var(--green)}
#result.err{color:var(--danger)}

/* side */
.stat{display:flex;justify-content:space-between;align-items:baseline;gap:16px;padding:11px 0;border-top:1px solid var(--sep);font-size:13.5px}
.stat:first-of-type{border-top:0;padding-top:0}
.stat-label{color:var(--sec);flex:0 0 auto}
.stat-value{font-family:ui-monospace,"SF Mono",Menlo,Consolas,monospace;font-size:12.5px;color:var(--text);text-align:right;overflow-wrap:anywhere}
.card .stat:first-of-type{padding-top:2px}

.foot{margin:2px 0 0;font-size:11.5px;line-height:1.7;color:var(--ter);font-family:ui-monospace,"SF Mono",Menlo,Consolas,monospace;word-break:break-all}

/* denied */
.denied{max-width:460px;margin:56px auto 0}
.denied-card{padding:28px 26px}
.denied-card h1{font-size:20px;letter-spacing:-.01em}
.denied-card p{margin:12px 0 0;font-size:14px;line-height:1.65;color:var(--sec)}
.denied-card p.tiny{font-size:12.5px;color:var(--ter)}
.denied-card code{font-family:ui-monospace,"SF Mono",Menlo,Consolas,monospace;font-size:12.5px;background:var(--field);padding:2px 6px;border-radius:6px}
</style>
</head>
<body>

<div id="denied" class="denied hidden">
  <div class="card denied-card">
    <h1>无法访问管理功能</h1>
    <p id="deniedMsg">管理功能只允许在飞牛桌面内以管理员身份打开。</p>
    <p>请回到飞牛桌面，点击「Server酱中转」图标重新进入；不要用 <code>IP:&lt;端口&gt;</code> 直接访问。</p>
    <p class="tiny">推送功能不受影响，飞牛仍然可以向 /push/&lt;令牌&gt; 正常发送通知。</p>
  </div>
</div>

<main id="app" class="shell hidden">

  <header class="hero">
    <div>
      <p class="eyebrow">飞牛 fnOS · 系统通知</p>
      <h1>Server酱中转</h1>
      <p class="sub">把系统事件自动转发到微信 · <span id="ver">v1.5.4</span></p>
    </div>
    <span class="pill" id="state"><i class="dot"></i><span id="stateText">运行中</span></span>
  </header>

  <div class="grid">

    <div class="col">

      <section class="card">
        <div class="card-head">
          <span class="card-title">推送地址</span>
          <span class="card-hint">填到飞牛的系统通知里</span>
        </div>
        <div class="url-row">
          <code id="webhook">-</code>
          <button class="btn btn-primary btn-sm" id="copy" type="button">拷贝</button>
        </div>
        <p class="hint" id="lanHint" style="margin-top:10px"></p>
        <p class="note">机器人类型选<b>其他机器人</b>；没有就选<b>飞书机器人</b>。密钥留空。</p>
      </section>

      <section class="card">
        <div class="card-head"><span class="card-title">配置</span></div>

        <div class="row">
          <span class="row-label">SendKey</span>
          <div class="row-value">
            <input class="field" id="key" type="password" autocomplete="off" placeholder="scx-UID-Key">
            <p class="hint" id="keyhint"></p>
          </div>
        </div>

        <div class="row">
          <span class="row-label">上游地址</span>
          <div class="row-value">
            <div class="input-group">
              <input class="field" id="upstream" type="text" autocomplete="off" placeholder="https://UID.max.ft07.com">
              <span class="addon">/v1/send</span>
            </div>
            <p class="hint">只填到域名，/v1/send 会自动拼接</p>
          </div>
        </div>

        <div class="row">
          <span class="row-label">标题前缀</span>
          <div class="row-value">
            <input class="field" id="prefix" type="text" placeholder="例如【fnOS】">
          </div>
        </div>

        <div class="row">
          <span class="row-label">测试标题</span>
          <div class="row-value">
            <input class="field" id="testtitle" type="text" placeholder="飞牛通知测试">
          </div>
        </div>

        <div class="row">
          <span class="row-label">标签</span>
          <div class="row-value">
            <input class="field" id="tags" type="text" placeholder="飞牛, 预警">
            <p class="hint">用逗号分隔</p>
          </div>
        </div>

        <div class="row">
          <span class="row-label">端口</span>
          <div class="row-value">
            <input class="field" id="port" type="number" min="1" max="65535">
            <p class="hint">修改后需在应用中心重启</p>
          </div>
        </div>
      </section>

      <div class="actions">
        <button class="btn btn-primary" id="save" type="button">保存配置</button>
        <button class="btn btn-secondary" id="test" type="button">发送测试</button>
        <button class="btn btn-warn" id="rotate" type="button">重新生成令牌</button>
      </div>
      <p id="result" role="status" aria-live="polite"></p>

    </div>

    <aside class="col">

      <section class="card">
        <div class="card-head"><span class="card-title">状态</span></div>
        <div class="stat"><span class="stat-label">上游</span><span class="stat-value" id="upstreamStat">-</span></div>
        <div class="stat"><span class="stat-label">服务</span><span class="stat-value" id="svcStat">-</span></div>
        <div class="stat"><span class="stat-label">版本</span><span class="stat-value" id="verStat">-</span></div>
      </section>

      <p class="foot">/var/apps/ScmaxRelay/var/config.json<br>/var/apps/ScmaxRelay/var/info.log</p>

    </aside>
  </div>

</main>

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

  function setResult(text, kind){
    var r = el('result');
    r.textContent = text || '';
    r.className = kind || '';
  }

  function deny(msg){
    el('app').classList.add('hidden');
    el('denied').classList.remove('hidden');
    if (msg) { el('deniedMsg').textContent = msg; }
  }

  // 推送地址自动使用内网 IP：当前用 IP 访问就用它，否则用后端探测到的本机私有地址
  function webhookURL(c){
    var host = window.location.hostname || '';
    var isV4 = /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
    var ip = isV4 ? host : ((c.lan_ip) || '127.0.0.1');
    return 'http://' + ip + ':' + c.port + '/push/' + c.token;
  }

  function refresh(){
    api('/api/config', {credentials:'same-origin'}).then(function(r){
      if (r.status === 403) { return r.json().then(function(j){ deny(j.error); }); }
      if (!r.ok) { setResult('读取配置失败：HTTP ' + r.status, 'err'); return null; }
      return r.json();
    }).then(function(c){
      if (!c) { return; }
      el('app').classList.remove('hidden');
      el('denied').classList.add('hidden');
      el('ver').textContent = 'v' + c.version;
      el('verStat').textContent = 'v' + c.version;
      el('upstreamStat').textContent = c.upstream || '-';
      el('svcStat').textContent = c.tcp_ok ? '运行中' : '端口未监听';
      el('upstream').value = c.upstream_base || '';
      if (c.key_set) { el('keyhint').innerHTML = '已保存 ' + c.key_hint + ' · 留空表示不修改'; }
      else { el('keyhint').innerHTML = '还没有 Key？前往 <a href="https://max.ft07.com/keys" target="_blank" rel="noreferrer">max.ft07.com/keys</a> 获取'; }
      el('tags').value = (c.tags || []).join(', ');
      el('port').value = c.port;
      el('prefix').value = c.title_prefix || '';
      el('testtitle').value = c.test_title || '';
      el('webhook').textContent = webhookURL(c);
      var lan = el('lanHint');
      if (lan) {
        var isV4Host = /^\d{1,3}(\.\d{1,3}){3}$/.test(window.location.hostname || '');
        if (isV4Host) { lan.textContent = ''; }
        else if (c.lan_ips && c.lan_ips.length > 1) { lan.textContent = '本机有多个内网地址，当前使用 ' + c.lan_ip; }
        else if (c.lan_ip) { lan.textContent = '已自动使用本机内网地址 ' + c.lan_ip; }
        else { lan.textContent = ''; }
      }
      var st = el('state'), stx = el('stateText');
      if (c.tcp_ok) { st.className = 'pill'; stx.textContent = '运行中'; }
      else { st.className = 'pill bad'; stx.textContent = '端口未监听'; }
    }).catch(function(e){ deny('读取配置失败：' + e); });
  }

  el('copy').addEventListener('click', function(){
    var text = el('webhook').textContent;
    function done(){ el('copy').textContent = '已拷贝'; setTimeout(function(){ el('copy').textContent = '拷贝'; }, 1200); }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, function(){ legacyCopy(text, done); });
    } else { legacyCopy(text, done); }
  });
  function legacyCopy(text, cb){
    var ta = document.createElement('textarea');
    ta.value = text; ta.setAttribute('readonly', '');
    ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.appendChild(ta); ta.select();
    try { document.execCommand('copy'); } catch (e) {}
    document.body.removeChild(ta);
    cb();
  }

  el('save').addEventListener('click', function(){
    var body = { key: el('key').value, tags: el('tags').value,
      port: parseInt(el('port').value, 10) || 0, url: el('upstream').value,
      title_prefix: el('prefix').value, test_title: el('testtitle').value };
    el('save').disabled = true;
    setResult('保存中…', '');
    api('/api/config', jsonOpts('POST', body))
     .then(function(r){ return r.json().then(function(j){ return {status:r.status, body:j}; }); })
     .then(function(res){
        el('save').disabled = false;
        if (res.status === 403) { deny(res.body.error); return; }
        if (!res.body.ok) { setResult('保存失败：' + (res.body.error || res.status), 'err'); return; }
        el('key').value = '';
        if (res.body.restart_required) { setResult('已保存。端口已改为 ' + res.body.port + '，请在应用中心重启后生效。', 'ok'); }
        else { setResult('已保存并立即生效。', 'ok'); }
        refresh();
     }).catch(function(e){ el('save').disabled = false; setResult('保存失败：' + e, 'err'); });
  });

  el('test').addEventListener('click', function(){
    el('test').disabled = true;
    setResult('正在发送测试…', '');
    api('/api/test', jsonOpts('POST', {}))
     .then(function(r){ return r.json().then(function(j){ return {status:r.status, body:j}; }); })
     .then(function(res){
        el('test').disabled = false;
        if (res.status === 403) { deny(res.body.error); return; }
        var b = res.body;
        if (b.ok) { setResult('测试消息已受理（HTTP ' + b.upstream_status + '）。', 'ok'); }
        else { setResult('发送失败（HTTP ' + b.upstream_status + '）：' + (b.upstream || b.error || ''), 'err'); }
     }).catch(function(e){ el('test').disabled = false; setResult('发送失败：' + e, 'err'); });
  });

  el('rotate').addEventListener('click', function(){
    if (!confirm('重新生成后旧的 Webhook 地址会立即失效，需要同步修改飞牛里的机器人地址。继续？')) { return; }
    el('rotate').disabled = true;
    api('/api/token', jsonOpts('POST', {}))
     .then(function(r){ return r.json().then(function(j){ return {status:r.status, body:j}; }); })
     .then(function(res){
        el('rotate').disabled = false;
        if (res.status === 403) { deny(res.body.error); return; }
        if (!res.body.ok) { setResult('生成失败：' + (res.body.error || res.status), 'err'); return; }
        setResult('令牌已重新生成，旧地址已失效，请同步到飞牛。', 'ok');
        refresh();
     }).catch(function(e){ el('rotate').disabled = false; setResult('生成失败：' + e, 'err'); });
  });

  refresh();
})();
</script>
</body>
</html>
`
