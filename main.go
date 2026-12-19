// ScmaxRelay: 把飞牛 fnOS 系统通知（Webhook 机器人）转发到 Server酱 Max。
// 支持 fnOS 通用 payload 及飞书/钉钉/企业微信机器人格式；纯标准库、静态编译。
package main

import (
	"bytes"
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

const appVersion = "1.3.2"

// 默认配置；安装后可用 ${TRIM_PKGVAR}/config.json 覆盖。
// 开源仓库不内置任何真实 Key：默认留空，请在安装后通过桌面配置页或 config.json 填写。
const (
	defaultKey   = ""
	defaultUID   = ""
	defaultToken = "change-me"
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

// normalizeUpstream 把「只填域名」的写法补全为完整接口地址：
// 已以 /send 结尾（含 /v1/send、兼容接口 /<key>.send）时原样保留，否则自动补 /v1/send。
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

// upstreamBase 给输入框显示用：去掉固定的 /v1/send 后缀，避免用户手改这一段。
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

func (r *relay) handleHealth(w http.ResponseWriter, req *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "version": appVersion})
}

func (r *relay) handlePush(w http.ResponseWriter, req *http.Request) {
	path := req.URL.Path
	if req.Method != http.MethodPost {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "post to /push/<token>"})
		return
	}
	cfg := r.snapshot()
	if cfg.Token != "" && path != "/push" {
		suffix := strings.Trim(strings.TrimPrefix(path, "/push"), "/")
		if suffix != cfg.Token {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "bad token"})
			return
		}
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

func (r *relay) handleIndex(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if req.URL.Path != "/" && req.URL.Path != "/index.html" {
		http.NotFound(w, req)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.WriteString(w, indexHTML)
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
		"tcp_ok": r.tcpOK.Load(),
	}
}

func (r *relay) handleConfig(w http.ResponseWriter, req *http.Request) {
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

func main() {
	cfgPath := os.Getenv("SCMAX_CONFIG")
	if cfgPath == "" {
		cfgPath = "/var/apps/ScmaxRelay/var/config.json"
	}
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	if cfg.Key == "" {
		// 不退出：先让配置页可用，用户在页面上填好 Key 后点「保存配置」即可生效。
		log.Printf("警告：Server酱 Key 为空，请在桌面配置页或 %s 中填写", cfgPath)
	}
	relaySvc := &relay{cfg: cfg, configPath: cfgPath, client: &http.Client{Timeout: 20 * time.Second}}
	mux := http.NewServeMux()
	mux.HandleFunc("/", relaySvc.handleIndex)
	mux.HandleFunc("/healthz", relaySvc.handleHealth)
	mux.HandleFunc("/push", relaySvc.handlePush)
	mux.HandleFunc("/push/", relaySvc.handlePush)
	mux.HandleFunc("/api/config", relaySvc.handleConfig)
	mux.HandleFunc("/api/test", relaySvc.handleTest)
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
			log.Printf("listening on %s -> %s (token=%v)", addr, cfg.URL, cfg.Token != "")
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
main{padding:20px 24px 24px}
.row{display:flex;gap:12px;flex-wrap:wrap}
.field{flex:1 1 220px;display:flex;flex-direction:column;gap:6px;margin-bottom:14px}
label{font-size:13px;font-weight:600;color:#374151}
input{width:100%;padding:9px 11px;border:1px solid #cbd5e1;border-radius:8px;font-size:14px;background:#fff;color:#111827}
input:focus{outline:2px solid #93c5fd;border-color:#3b82f6}
.hint{font-size:12px;color:#6b7280}
.btn{appearance:none;border:0;border-radius:8px;padding:9px 16px;font-size:14px;font-weight:600;cursor:pointer;background:#2563eb;color:#fff}
.btn.secondary{background:#e5e7eb;color:#1f2937}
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
@media (prefers-color-scheme: dark){
body{background:#0b1220;color:#e5e7eb}.card{background:#111827}header{background:linear-gradient(135deg,#1d4ed8,#1e3a8a)}
label{color:#cbd5e1}input{background:#0f172a;border-color:#334155;color:#e5e7eb}
.box{background:#0f172a;border-color:#1f2937}.hint,.status{color:#94a3b8}
.btn.secondary{background:#1f2937;color:#e5e7eb}
.field .addon{background:#1f2937;border-color:#334155;color:#94a3b8}}
</style>
</head>
<body>
<div class="card">
<header><h1>Server酱中转</h1><p>飞牛系统通知 → Server酱 Max · <span id="ver">v1.3.2</span></p></header>
<main>
<div class="status"><span>服务：<span class="pill" id="state">运行中</span></span><span>上游：<span id="upstreamText">-</span></span></div>
<div class="box">
<h2>① 飞牛里填这个 Webhook 地址</h2>
<code class="url" id="webhook">-</code>
<div class="hint">系统设置 → 系统通知 → 通知设置 → 新增 Webhook 机器人。机器人类型选「飞书机器人」（或钉钉、企业微信也可以，本服务都能解析），地址填上面这行，<b>密钥留空</b>。</div>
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
<div class="field"><label for="token">URL 路径口令</label><input id="token" type="text" autocomplete="off"><div class="hint">改完要同步改飞牛里的 Webhook 地址。</div></div>
<div class="field"><label for="tags">标签（逗号分隔）</label><input id="tags" type="text"><div class="hint">例：飞牛, 预警</div></div>
<div class="field"><label for="port">端口</label><input id="port" type="number" min="1" max="65535"><div class="hint">改端口后需重启应用。</div></div>
</div>
<div style="display:flex;gap:10px;flex-wrap:wrap">
<button class="btn" id="save">保存配置</button>
<button class="btn secondary" id="test">发送测试</button>
</div>
<div id="result"></div>
</div>
<div class="hint">配置文件：/var/apps/ScmaxRelay/var/config.json · 日志：/var/apps/ScmaxRelay/var/info.log</div>
</main>
</div>
<script>
(function(){
var base = window.location.pathname.replace(/\/+$/, '');
if (/\/index\.html$/.test(base)) { base = base.slice(0, -11); }
function api(p, opts){ return fetch(base + p, opts); }
var el = function(id){ return document.getElementById(id); };
function setResult(text, ok){ var r = el('result'); r.textContent = text; r.className = ok ? 'ok' : 'err'; }
function refresh(){
  api('/api/config').then(function(r){ return r.json(); }).then(function(c){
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
    var st = el('state');
    if (c.tcp_ok) { st.textContent = '运行中'; st.className = 'pill'; }
    else { st.textContent = '端口未监听，请改端口'; st.className = 'pill bad'; }
  }).catch(function(e){ setResult('读取配置失败：' + e, false); });
}
el('save').addEventListener('click', function(){
  var body = { key: el('key').value, token: el('token').value, tags: el('tags').value, port: parseInt(el('port').value, 10) || 0, url: el('upstream').value, title_prefix: el('prefix').value, test_title: el('testtitle').value };
  el('save').disabled = true;
  api('/api/config', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body)})
   .then(function(r){ return r.json().then(function(j){ return {status:r.status, body:j}; }); })
   .then(function(res){
      el('save').disabled = false;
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
  api('/api/test', {method:'POST'})
   .then(function(r){ return r.json().then(function(j){ return {status:r.status, body:j}; }); })
   .then(function(res){
      el('test').disabled = false;
      var b = res.body;
      if (b.ok) { setResult('测试消息已受理（HTTP ' + b.upstream_status + '）：' + (b.upstream || ''), true); }
      else { setResult('发送失败（HTTP ' + b.upstream_status + '）：' + (b.upstream || b.error || ''), false); }
   }).catch(function(e){ el('test').disabled = false; setResult('发送失败：' + e, false); });
});
refresh();
})();
</script>
</body>
</html>
`
