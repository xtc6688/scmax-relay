// ScmaxRelay: 把飞牛 fnOS 系统通知（Webhook 机器人）转发到 Server酱 Max。
// 支持 fnOS 通用 payload 及飞书/钉钉/企业微信机器人格式；纯标准库、静态编译。
//
// 安全模型：
//   - 管理功能（读配置、改配置、发送测试、改密码、轮换令牌）必须通过管理员口令换取的会话 Cookie 访问。
//   - 推送入口 /push/<token> 使用按安装独立生成的随机令牌，强制校验（常显比较），无令牌一律拒绝。
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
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

const appVersion = "1.4.1"

// 默认配置；安装后可用 ${TRIM_PKGVAR}/config.json 覆盖。
// 开源仓库不内置任何真实 Key：默认留空，请在安装后通过桌面配置页或 config.json 填写。
const (
	defaultKey   = ""
	defaultUID   = ""
	defaultToken = "" // 不再有固定默认值：由 init 按安装随机生成
)

const (
	sessionCookie    = "scmax_admin"
	sessionTTL       = 12 * time.Hour
	pbkdf2Iterations = 210000
	tokenMinLen      = 16
	tokenMaxLen      = 64
)

type Config struct {
	Key             string   `json:"key"`
	UID             string   `json:"uid"`
	URL             string   `json:"url"`
	Token           string   `json:"token"`
	Tags            []string `json:"tags"`
	Port            int      `json:"port"`
	TitlePrefix     string   `json:"title_prefix"`
	TestTitle       string   `json:"test_title"`
	AdminHash       string   `json:"admin_hash"`
	AdminMustChange bool     `json:"admin_must_change"`
	SessionSecret   string   `json:"session_secret"`
}

func loadConfig(path string) (*Config, error) {
	cfg := &Config{
		Key:         defaultKey,
		UID:         defaultUID,
		Token:       defaultToken,
		Tags:        []string{"飞牛", "预警"},
		Port:        8787,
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
		cfg.Port = 8787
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

// ---------------------------------------------------------------- 密码与随机数

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand: " + err.Error())
	}
	return hex.EncodeToString(b)
}

// randPassword 生成易读的随机口令（去掉易混淆字符）。
func randPassword(n int) string {
	const alphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz"
	out := make([]byte, n)
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		panic("crypto/rand: " + err.Error())
	}
	for i := range out {
		out[i] = alphabet[int(buf[i])%len(alphabet)]
	}
	return string(out)
}

// pbkdf2SHA256 用标准库实现 PBKDF2-HMAC-SHA256，避免引入第三方依赖。
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	prf := hmac.New(sha256.New, password)
	hashLen := prf.Size()
	numBlocks := (keyLen + hashLen - 1) / hashLen
	dk := make([]byte, 0, numBlocks*hashLen)
	var buf [4]byte
	U := make([]byte, hashLen)
	for block := 1; block <= numBlocks; block++ {
		prf.Reset()
		prf.Write(salt)
		binary.BigEndian.PutUint32(buf[:], uint32(block))
		prf.Write(buf[:])
		dk = prf.Sum(dk)
		T := dk[len(dk)-hashLen:]
		copy(U, T)
		for n := 2; n <= iter; n++ {
			prf.Reset()
			prf.Write(U)
			U = prf.Sum(U[:0])
			for x := range U {
				T[x] ^= U[x]
			}
		}
	}
	return dk[:keyLen]
}

// hashPassword 产出 pbkdf2-sha256$<iter>$<b64salt>$<b64hash>
func hashPassword(pw string) string {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		panic("crypto/rand: " + err.Error())
	}
	dk := pbkdf2SHA256([]byte(pw), salt, pbkdf2Iterations, 32)
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s",
		pbkdf2Iterations,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(dk))
}

func verifyPassword(encoded, pw string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter <= 0 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(want) == 0 {
		return false
	}
	got := pbkdf2SHA256([]byte(pw), salt, iter, len(want))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// ---------------------------------------------------------------- 会话 Cookie

func sessionSignature(secret string, exp int64) string {
	mac := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(mac, "v1|%d", exp)
	return hex.EncodeToString(mac.Sum(nil))
}

func newSessionCookie(secret string) string {
	exp := time.Now().Add(sessionTTL).Unix()
	return fmt.Sprintf("%d.%s", exp, sessionSignature(secret, exp))
}

func validSessionCookie(secret, raw string) bool {
	parts := strings.SplitN(raw, ".", 2)
	if len(parts) != 2 || len(secret) < 16 {
		return false
	}
	exp, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || exp < time.Now().Unix() {
		return false
	}
	want := []byte(sessionSignature(secret, exp))
	return hmac.Equal(want, []byte(parts[1]))
}

// ---------------------------------------------------------------- 载荷解析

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

// ---------------------------------------------------------------- 转发服务

type relay struct {
	mu         sync.RWMutex
	cfg        *Config
	configPath string
	client     *http.Client
	tcpOK      atomic.Bool
	loginMu    sync.Mutex
	loginFails map[string][]time.Time
}

func (r *relay) snapshot() Config {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return *r.cfg
}

// reloadConfig 从磁盘重读配置。登录时调用，使 `reset-password` 之后无需重启即可用新口令登录。
// 仅在读取失败时保留内存中的旧值（例如文件被临时锁住）。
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

// clientIP 取真实来源地址（含可能的 X-Forwarded-For 首段）。
func clientIP(req *http.Request) string {
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		host = req.RemoteAddr
	}
	if xff := req.Header.Get("X-Forwarded-For"); xff != "" {
		if i := strings.IndexByte(xff, ','); i > 0 {
			return strings.TrimSpace(xff[:i])
		}
		return strings.TrimSpace(xff)
	}
	return host
}

// tooManyFailures 返回是否已进入登录锁定。
func (r *relay) tooManyFailures(ip string) bool {
	r.loginMu.Lock()
	defer r.loginMu.Unlock()
	now := time.Now()
	cutoff := now.Add(-15 * time.Minute)
	list := r.loginFails[ip]
	keep := list[:0]
	for _, t := range list {
		if t.After(cutoff) {
			keep = append(keep, t)
		}
	}
	if len(keep) == 0 {
		delete(r.loginFails, ip)
	} else {
		r.loginFails[ip] = keep
	}
	return len(keep) >= 5
}

func (r *relay) noteFailure(ip string) {
	r.loginMu.Lock()
	defer r.loginMu.Unlock()
	r.loginFails[ip] = append(r.loginFails[ip], time.Now())
}

func (r *relay) clearFailures(ip string) {
	r.loginMu.Lock()
	defer r.loginMu.Unlock()
	delete(r.loginFails, ip)
}

// authed 判断请求是否带有效管理员会话。
func (r *relay) authed(req *http.Request) bool {
	c, err := req.Cookie(sessionCookie)
	if err != nil {
		return false
	}
	return validSessionCookie(r.snapshot().SessionSecret, c.Value)
}

// requireAdmin 包装需要管理员权限的处理器。
func (r *relay) requireAdmin(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		if !r.authed(req) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "unauthorized"})
			return
		}
		if req.Method == http.MethodPost {
			// 只接受 application/json，阻断表单型 CSRF
			ct := req.Header.Get("Content-Type")
			if !strings.HasPrefix(strings.ToLower(ct), "application/json") {
				writeJSON(w, http.StatusUnsupportedMediaType, map[string]any{"ok": false, "error": "content-type must be application/json"})
				return
			}
			// Origin 存在时必须同源
			if origin := req.Header.Get("Origin"); origin != "" {
				u := strings.TrimPrefix(strings.TrimPrefix(origin, "https://"), "http://")
				if u != req.Host {
					writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "cross-origin rejected"})
					return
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
		log.Printf("push rejected: bad token from %s", clientIP(req))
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
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": r.authed(req),
		"version":       appVersion,
	})
}

func (r *relay) handleLogin(w http.ResponseWriter, req *http.Request) {
	setSecurityHeaders(w)
	if req.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST only"})
		return
	}
	ip := clientIP(req)
	if r.tooManyFailures(ip) {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "尝试次数过多，请 15 分钟后再试"})
		return
	}
	var in struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(io.LimitReader(req.Body, 4096)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
		return
	}
	// 每次登录都重读配置，这样 reset-password / 手工改 config.json 立刻生效
	r.reloadConfig()
	cfg := r.snapshot()
	if cfg.AdminHash == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "管理员口令尚未初始化，请重启应用"})
		return
	}
	if in.Password == "" || !verifyPassword(cfg.AdminHash, in.Password) {
		r.noteFailure(ip)
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "口令错误"})
		return
	}
	r.clearFailures(ip)
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    newSessionCookie(cfg.SessionSecret),
		Path:     "/",
		MaxAge:   int(sessionTTL.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	log.Printf("admin login from %s", ip)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "must_change": cfg.AdminMustChange})
}

func (r *relay) handleLogout(w http.ResponseWriter, req *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: "", Path: "/",
		MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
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

func (r *relay) configView() map[string]any {
	cfg := r.snapshot()
	return map[string]any{
		"version": appVersion, "key_set": cfg.Key != "", "key_hint": maskKey(cfg.Key),
		"uid": cfg.UID, "token": cfg.Token, "tags": cfg.Tags, "port": cfg.Port,
		"title_prefix": cfg.TitlePrefix, "test_title": cfg.TestTitle,
		"upstream": cfg.URL, "upstream_base": upstreamBase(cfg.URL),
		"tcp_ok": r.tcpOK.Load(), "must_change": cfg.AdminMustChange,
	}
}

func (r *relay) handleConfig(w http.ResponseWriter, req *http.Request) {
	setSecurityHeaders(w)
	if req.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, r.configView())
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

func (r *relay) handlePassword(w http.ResponseWriter, req *http.Request) {
	setSecurityHeaders(w)
	if req.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "POST only"})
		return
	}
	var in struct {
		Current    string `json:"current"`
		New        string `json:"new"`
		NewConfirm string `json:"new_confirm"`
	}
	if err := json.NewDecoder(io.LimitReader(req.Body, 4096)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
		return
	}
	if len(in.New) < 8 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "新口令至少 8 位"})
		return
	}
	if in.New != in.NewConfirm {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "两次输入的新口令不一致"})
		return
	}
	r.mu.Lock()
	cfg := r.cfg
	if !verifyPassword(cfg.AdminHash, in.Current) {
		r.mu.Unlock()
		writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "当前口令错误"})
		return
	}
	cfg.AdminHash = hashPassword(in.New)
	cfg.AdminMustChange = false
	if err := saveConfig(r.configPath, cfg); err != nil {
		r.mu.Unlock()
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	secret := cfg.SessionSecret
	r.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: newSessionCookie(secret), Path: "/",
		MaxAge: int(sessionTTL.Seconds()), HttpOnly: true, SameSite: http.SameSiteStrictMode,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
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

// ensureSecurityFields 补齐安装时应生成的凭据；缺失时现补并落盘。
// 返回 (新生成的管理员口令, 是否发生了变更)。
func ensureSecurityFields(path string, cfg *Config) (string, bool, error) {
	changed := false
	generated := ""
	if cfg.Token == "" || cfg.Token == "change-me" {
		if v := strings.TrimSpace(os.Getenv("RELAY_TOKEN")); validTokenFormat(v) {
			cfg.Token = v
		} else {
			cfg.Token = randHex(16)
		}
		changed = true
	}
	if len(cfg.SessionSecret) < 32 {
		cfg.SessionSecret = randHex(32)
		changed = true
	}
	if cfg.AdminHash == "" {
		pw := os.Getenv("SCMAX_ADMIN_PASSWORD")
		if pw == "" {
			pw = randPassword(16)
			generated = pw
			cfg.AdminMustChange = true
		} else {
			cfg.AdminMustChange = false
		}
		cfg.AdminHash = hashPassword(pw)
		changed = true
	}
	if changed {
		if err := saveConfig(path, cfg); err != nil {
			return generated, changed, err
		}
	}
	return generated, changed, nil
}

// runInit 在安装/首次启动时生成独立凭据。
func runInit(path string) error {
	if err := os.MkdirAll(dirOf(path), 0700); err != nil {
		return err
	}
	cfg, err := loadConfig(path)
	if err != nil {
		return err
	}
	generated, _, err := ensureSecurityFields(path, cfg)
	if err != nil {
		return err
	}
	reloaded, err := loadConfig(path)
	if err != nil {
		return err
	}
	fmt.Printf("配置文件: %s\n", path)
	fmt.Printf("推送令牌: %s\n", reloaded.Token)
	fmt.Printf("Webhook:  http://<NAS内网IP>:%d/push/%s\n", reloaded.Port, reloaded.Token)
	if generated != "" {
		fmt.Printf("初始管理员口令（仅此一次，登录后请立即修改）: %s\n", generated)
	}
	return nil
}

// runResetPassword 供管理员在本地重置登录口令（升级后拿不到初始口令时使用）。
// 不带参数则随机生成一个一次性口令并打印。
func runResetPassword(path, newPw string) error {
	cfg, err := loadConfig(path)
	if err != nil {
		return err
	}
	generated := false
	newPw = strings.TrimSpace(newPw)
	if newPw == "" {
		newPw = randPassword(16)
		generated = true
	}
	if len(newPw) < 8 {
		return fmt.Errorf("口令长度不能少于 8 位")
	}
	cfg.AdminHash = hashPassword(newPw)
	cfg.AdminMustChange = false
	if err := saveConfig(path, cfg); err != nil {
		return err
	}
	fmt.Println("管理员口令已重置。")
	if generated {
		fmt.Printf("新口令（仅此一次，请立即登录修改）: %s\n", newPw)
	}
	fmt.Println("请到飞牛应用中心重启「Server酱中转」后使用新口令登录。")
	return nil
}

func dirOf(p string) string {
	if i := strings.LastIndexByte(p, '/'); i > 0 {
		return p[:i]
	}
	return "."
}

func main() {
	cfgPath := resolveConfigPath()

	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "init":
			if err := runInit(cfgPath); err != nil {
				log.Fatalf("init: %v", err)
			}
			return
		case "reset-password":
			// 支持 `reset-password 新口令`，也支持不带参数（随机生成）
			arg := ""
			if len(os.Args) > 2 {
				arg = os.Args[2]
			}
			if err := runResetPassword(cfgPath, arg); err != nil {
				log.Fatalf("reset-password: %v", err)
			}
			return
		}
	}

	cfg, err := loadConfig(cfgPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	generated, _, err := ensureSecurityFields(cfgPath, cfg)
	if err != nil {
		log.Printf("生成安全凭据失败: %v", err)
	}
	if generated != "" {
		log.Printf("初始管理员口令（仅此一次，登录后请立即修改）: %s", generated)
	}
	if cfg.Key == "" {
		// 不退出：先让配置页可用，用户在页面上填好 Key 后点「保存配置」即可生效。
		log.Printf("警告：Server酱 Key 为空，请在桌面配置页或 %s 中填写", cfgPath)
	}

	relaySvc := &relay{
		cfg: cfg, configPath: cfgPath,
		client:     &http.Client{Timeout: 20 * time.Second},
		loginFails: make(map[string][]time.Time),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", relaySvc.handleIndex)
	mux.HandleFunc("/healthz", relaySvc.handleHealth)
	mux.HandleFunc("/api/session", relaySvc.handleSession)
	mux.HandleFunc("/api/login", relaySvc.handleLogin)
	mux.HandleFunc("/api/logout", relaySvc.handleLogout)
	mux.HandleFunc("/api/config", relaySvc.requireAdmin(relaySvc.handleConfig))
	mux.HandleFunc("/api/test", relaySvc.requireAdmin(relaySvc.handleTest))
	mux.HandleFunc("/api/password", relaySvc.requireAdmin(relaySvc.handlePassword))
	mux.HandleFunc("/api/token", relaySvc.requireAdmin(relaySvc.handleRotateToken))
	mux.HandleFunc("/push", relaySvc.handlePush)
	mux.HandleFunc("/push/", relaySvc.handlePush)
	handler := stripPrefix(os.Getenv("SCMAX_GATEWAY_PREFIX"), mux)

	if sock := os.Getenv("SCMAX_UI_SOCKET"); sock != "" {
		_ = os.Remove(sock)
		if ln, err := net.Listen("unix", sock); err != nil {
			log.Printf("ui socket %s: %v", sock, err)
		} else {
			_ = os.Chmod(sock, 0666)
			uiSrv := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second}
			go func() {
				if err := uiSrv.Serve(ln); err != nil {
					log.Printf("ui socket server: %v", err)
				}
			}()
			log.Printf("ui socket %s", sock)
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
body{margin:0;font-family:system-ui,-apple-system,"Segoe UI",sans-serif;background:#eef2f7;color:#1f2937;display:flex;justify-content:center;padding:24px}
.card{width:min(760px,100%);background:#fff;border-radius:16px;box-shadow:0 10px 30px rgba(15,40,80,.12);overflow:hidden}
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
#result.ok{color:#166534}
#result.err{color:#b91c1c}
.status{display:flex;gap:16px;flex-wrap:wrap;font-size:12px;color:#6b7280;margin-bottom:14px;align-items:center}
.pill{display:inline-block;padding:2px 9px;border-radius:999px;background:#dcfce7;color:#166534;font-weight:600}
.pill.bad{background:#fee2e2;color:#b91c1c}
.field .input-group{display:flex}
.field .input-group input{border-radius:8px 0 0 8px}
.field .addon{padding:9px 11px;border:1px solid #cbd5e1;border-left:0;border-radius:0 8px 8px 0;background:#f1f5f9;color:#475569;font-size:13px;white-space:nowrap;flex:none}
.field .hint a{color:#2563eb}
.banner{background:#fef3c7;border:1px solid #fcd34d;color:#92400e;border-radius:10px;padding:12px 14px;font-size:13px;margin-bottom:14px}
.hidden{display:none!important}
#login{max-width:380px;margin:40px auto 0}
#login .card{padding:24px}
#login h1{font-size:18px;margin:0 0 6px}
#login p{margin:0 0 18px;font-size:13px;color:#6b7280}
@media (prefers-color-scheme: dark){
body{background:#0b1220;color:#e5e7eb}.card{background:#111827}header{background:linear-gradient(135deg,#1d4ed8,#1e3a8a)}
label{color:#cbd5e1}input{background:#0f172a;border-color:#334155;color:#e5e7eb}
.box{background:#0f172a;border-color:#1f2937}.hint,.status{color:#94a3b8}
.btn.secondary{background:#1f2937;color:#e5e7eb}
.field .addon{background:#1f2937;border-color:#334155;color:#94a3b8}
.banner{background:#3b2f0b;border-color:#785a12;color:#fcd34d}}
</style>
</head>
<body>

<div id="login" class="hidden">
  <div class="card">
    <h1>管理员登录</h1>
    <p>管理功能仅对已通过认证的管理员开放，请输入管理员口令。</p>
    <div class="field"><label for="pw">管理员口令</label><input id="pw" type="password" autocomplete="current-password" placeholder="请输入口令"></div>
    <button class="btn" id="loginBtn" style="width:100%">登录</button>
    <div id="loginResult" style="margin-top:12px;font-size:13px;color:#b91c1c"></div>
  </div>
</div>

<div id="app" class="hidden">
<div class="card">
<header><h1>Server酱中转</h1><p>飞牛系统通知 → Server酱 Max · <span id="ver">v1.4.0</span></p>
<span class="right"><a href="#" id="logout" style="color:#fff">退出登录</a></span></header>
<main>
<div id="mustChange" class="banner hidden">当前仍为初始口令，请先在下方「管理员口令」修改后再使用。</div>
<div class="status"><span>服务：<span class="pill" id="state">运行中</span></span><span>上游：<span id="upstreamText">-</span></span></div>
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
<div class="box">
<h2>③ 管理员口令</h2>
<div class="row">
<div class="field"><label for="cur">当前口令</label><input id="cur" type="password" autocomplete="off"></div>
<div class="field"><label for="new1">新口令（至少 8 位）</label><input id="new1" type="password" autocomplete="new-password"></div>
<div class="field"><label for="new2">确认新口令</label><input id="new2" type="password" autocomplete="new-password"></div>
</div>
<button class="btn" id="changePw">修改口令</button>
<div id="pwResult" style="margin-top:12px;font-size:13px"></div>
</div>
<div class="hint">配置文件：/var/apps/ScmaxRelay/var/config.json · 日志：/var/apps/ScmaxRelay/var/info.log</div>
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
function showResult(id, text, ok){
  var r = el(id); r.textContent = text; r.style.color = ok ? '#166534' : '#b91c1c';
}
function showLogin(){
  el('app').classList.add('hidden');
  el('login').classList.remove('hidden');
  el('pw').focus();
}
function showApp(){
  el('login').classList.add('hidden');
  el('app').classList.remove('hidden');
  refresh();
}

function refresh(){
  api('/api/config', {credentials:'same-origin'}).then(function(r){
    if (r.status === 401) { showLogin(); return null; }
    return r.json();
  }).then(function(c){
    if (!c) { return; }
    el('ver').textContent = 'v' + c.version;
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
    if (c.must_change) { el('mustChange').classList.remove('hidden'); }
    else { el('mustChange').classList.add('hidden'); }
    var st = el('state');
    if (c.tcp_ok) { st.textContent = '运行中'; st.className = 'pill'; }
    else { st.textContent = '端口未监听，请改端口'; st.className = 'pill bad'; }
  }).catch(function(e){ showResult('result', '读取配置失败：' + e, false); });
}

el('loginBtn').addEventListener('click', function(){
  var pw = el('pw').value;
  if (!pw) { el('loginResult').textContent = '请输入口令'; return; }
  el('loginBtn').disabled = true;
  api('/api/login', jsonOpts('POST', {password: pw}))
   .then(function(r){ return r.json().then(function(j){ return {status:r.status, body:j}; }); })
   .then(function(res){
      el('loginBtn').disabled = false;
      if (res.status !== 200) { el('loginResult').textContent = res.body.error || ('HTTP ' + res.status); return; }
      el('pw').value = '';
      el('loginResult').textContent = '';
      showApp();
   }).catch(function(e){ el('loginBtn').disabled = false; el('loginResult').textContent = '登录失败：' + e; });
});

el('logout').addEventListener('click', function(ev){
  ev.preventDefault();
  api('/api/logout', jsonOpts('POST', {})).then(showLogin).catch(showLogin);
});

el('save').addEventListener('click', function(){
  var body = { key: el('key').value, token: el('token').value, tags: el('tags').value,
    port: parseInt(el('port').value, 10) || 0, url: el('upstream').value,
    title_prefix: el('prefix').value, test_title: el('testtitle').value };
  el('save').disabled = true;
  api('/api/config', jsonOpts('POST', body))
   .then(function(r){ return r.json().then(function(j){ return {status:r.status, body:j}; }); })
   .then(function(res){
      el('save').disabled = false;
      if (res.status === 401) { showLogin(); return; }
      if (!res.body.ok) { showResult('result', '保存失败：' + (res.body.error || res.status), false); return; }
      el('key').value = '';
      if (res.body.restart_required) { showResult('result', '已保存。端口已改为 ' + res.body.port + '，请到飞牛应用中心重启「Server酱中转」后生效。', true); }
      else { showResult('result', '已保存并立即生效。', true); }
      refresh();
   }).catch(function(e){ el('save').disabled = false; showResult('result', '保存失败：' + e, false); });
});

el('test').addEventListener('click', function(){
  el('test').disabled = true;
  showResult('result', '正在发送测试…', true);
  api('/api/test', jsonOpts('POST', {}))
   .then(function(r){ return r.json().then(function(j){ return {status:r.status, body:j}; }); })
   .then(function(res){
      el('test').disabled = false;
      if (res.status === 401) { showLogin(); return; }
      var b = res.body;
      if (b.ok) { showResult('result', '测试消息已受理（HTTP ' + b.upstream_status + '）：' + (b.upstream || ''), true); }
      else { showResult('result', '发送失败（HTTP ' + b.upstream_status + '）：' + (b.upstream || b.error || ''), false); }
   }).catch(function(e){ el('test').disabled = false; showResult('result', '发送失败：' + e, false); });
});

el('rotate').addEventListener('click', function(){
  if (!confirm('重新生成后旧的 Webhook 地址会立即失效，需要同步修改飞牛里的机器人地址。继续？')) { return; }
  el('rotate').disabled = true;
  api('/api/token', jsonOpts('POST', {}))
   .then(function(r){ return r.json().then(function(j){ return {status:r.status, body:j}; }); })
   .then(function(res){
      el('rotate').disabled = false;
      if (res.status === 401) { showLogin(); return; }
      if (!res.body.ok) { showResult('result', '生成失败：' + (res.body.error || res.status), false); return; }
      showResult('result', '令牌已重新生成，旧地址已失效。新地址已更新，请同步到飞牛。', true);
      refresh();
   }).catch(function(e){ el('rotate').disabled = false; showResult('result', '生成失败：' + e, false); });
});

el('changePw').addEventListener('click', function(){
  var cur = el('cur').value, n1 = el('new1').value, n2 = el('new2').value;
  if (!cur || !n1) { showResult('pwResult', '请填写当前口令与新口令', false); return; }
  if (n1 !== n2) { showResult('pwResult', '两次输入的新口令不一致', false); return; }
  el('changePw').disabled = true;
  api('/api/password', jsonOpts('POST', {current: cur, new: n1, new_confirm: n2}))
   .then(function(r){ return r.json().then(function(j){ return {status:r.status, body:j}; }); })
   .then(function(res){
      el('changePw').disabled = false;
      if (res.status === 401) { showResult('pwResult', res.body.error || '当前口令错误', false); return; }
      if (!res.body.ok) { showResult('pwResult', '修改失败：' + (res.body.error || res.status), false); return; }
      el('cur').value = ''; el('new1').value = ''; el('new2').value = '';
      showResult('pwResult', '口令已更新。', true);
      el('mustChange').classList.add('hidden');
   }).catch(function(e){ el('changePw').disabled = false; showResult('pwResult', '修改失败：' + e, false); });
});

api('/api/session', {credentials:'same-origin'}).then(function(r){ return r.json(); }).then(function(s){
  if (s && s.authenticated) { showApp(); } else { showLogin(); }
}).catch(function(){ showLogin(); });
})();
</script>
</body>
</html>
`
