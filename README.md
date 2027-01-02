# ScmaxRelay · 飞牛系统通知 → Server酱 Max

把飞牛 fnOS 的「系统通知」转发到 [Server酱 Max](https://max.ft07.com)（`scx-` Key）的小工具。
飞牛只内置飞书 / 钉钉 / 企业微信三种 Webhook 机器人，且发送的 JSON 是 `{"title","body"}`，
与 Server酱 `/v1/send` 需要的 `{"title","desp"}` + `key` 鉴权对不上，所以需要这层几十 KB 的中转。

- 纯 Go 标准库，静态编译，**无第三方依赖、不依赖 Docker / Python**（FPK 原生应用）
- 同时提供 Docker 部署方式
- 支持 fnOS 通用 payload，以及飞书 / 钉钉 / 企业微信机器人格式
- 桌面配置页：可改 Key、上游地址、URL 口令、标签、端口、标题前缀、测试标题

> 本仓库**不包含任何真实 Key**。默认配置留空，安装后在配置页或 `config.json` 填写你自己的 Key。

---

## 一、快速开始（飞牛 FPK）

### 1. 安装

到 [Releases](../../releases) 下载 `ScmaxRelay-<版本>-all.fpk`（x86 设备也可用 `-x86`，ARM 用 `-arm`），
在飞牛「应用中心 → 手动安装」选择该文件。已装旧版可直接覆盖升级，配置会保留。

### 2. 填入 Server酱 Key

装好后从**飞牛桌面**点击「Server酱中转」图标进入（不要用 `IP:18787` 直连），
填写 **Server酱 Max SendKey**，点「保存配置」。
没有 Key 时输入框下方会提示「请前往 <https://max.ft07.com/keys> 获取」。
也可以直接编辑 `/var/apps/ScmaxRelay/var/config.json`（权限 600）。

> **不需要输入任何口令**：1.5.0 起管理权限完全复用飞牛统一网关的身份，
> 只有飞牛管理员能打开管理页。推送地址 `/push/<令牌>` 仍需携带本次安装独立生成的路径令牌。

### 3. 配置飞牛通知

飞牛「系统设置 → 系统通知 → 通知设置 → 新增 Webhook 机器人」：

| 字段 | 填写 |
| --- | --- |
| 机器人名称 | 随便填，例如 `Server酱` |
| 机器人类型 | 有「其他机器人」就选它；**没有就选「飞书机器人」**（钉钉、企业微信也可以） |
| 地址 | `http://<NAS内网IP>:18787/push/<本次安装生成的令牌>` |
| 密钥 | **留空**（那是钉钉/飞书/企微加签用的） |

地址里的令牌直接复制配置页顶部显示的那一行（不要手打）。保存后点「发送测试」，微信收到消息即成功。然后在**告警类型**里勾选要推送的项，
并在**推送规则**里把这个机器人选为接收对象，系统告警才会真正推送。

---

## 二、配置项

配置文件：`/var/apps/ScmaxRelay/var/config.json`（配置页修改的就是它）

| 字段 | 默认 | 说明 |
| --- | --- | --- |
| `key` | 空 | 必填。Server酱 Max 的 `scx-` Key |
| `uid` | 空 | Key 中 `scx-<uid>-` 的 uid；用于拼默认上游地址 |
| `url` | 空 | 上游接口，留空则用 `https://<uid>.max.ft07.com/v1/send`；也可填其它 Server酱兼容接口，需 `http(s)://` 开头。配置页只需填到域名，`/v1/send` 自动拼接 |
| `token` | 空 | URL 路径口令，`/push/<token>`；由安装时 `init` 随机生成，改后要同步改飞牛里的地址 |
| `tags` | `["飞牛","预警"]` | 消息标签 |
| `port` | `18787` | 监听端口；改完需在应用中心重启（默认避开 Readarr 的 8787） |
| `title_prefix` | 空 | 标题前缀，加在所有转发通知与测试消息前 |
| `test_title` | `飞牛通知测试` | 点「发送测试」时的标题 |
`token` 由安装时的 `init` 生成，**没有任何默认值**。

环境变量（可选，优先级高于配置文件）：`SC_KEY`、`SC_UID`、`SC_URL`、`SCMAX_TOKEN`、`SCMAX_CONFIG`、`SCMAX_ADMIN_TOKEN`。
初始化时额外识别：`RELAY_TOKEN`（指定推送令牌，须 16-64 位）。

### 命令行

```bash
scmax-relay init      # 生成/补齐推送令牌（幂等，不会覆盖已有值）
scmax-relay serve     # 启动服务（默认行为）
```

`init` 在首次运行时生成 32 hex 推送令牌并打印，供你填进飞牛的 Webhook 地址。

---

## 三、支持的 payload 格式

| 来源 | 识别字段 |
| --- | --- |
| fnOS「其他机器人」 | `title` / `body` |
| 飞书机器人 | `msg_type=text` 的 `content.text`；`msg_type=post` 的富文本；`msg_type=interactive` 的卡片 |
| 钉钉机器人 | `msgtype=text/markdown` 的 `text.content` / `markdown.title+text` |
| 企业微信机器人 | `msgtype=text/markdown` 的 `text.content` / `markdown.content` |
| 其它 | 任意含 `title` + `body`/`desp`/`content`/`text` 的 JSON |

响应体会同时返回 `code` / `StatusCode` / `errcode` 等字段，飞书、钉钉、企业微信的机器人判定都能通过。

---

## 四、Docker 部署

```bash
cd docker
# 编辑 docker-compose.yml 填 SC_KEY / RELAY_TOKEN
docker compose up -d --build
```

映射 `18787:18787`，配置见 `docker/docker-compose.yml`。

---

## 五、自建 FPK

需要 Go ≥ 1.23 和飞牛官方 [fnpack](https://developer.fnnas.com/docs/cli/fnpack/)。

```bash
# Linux / macOS
./scripts/build-fpk.sh            # 产物在 dist/ScmaxRelay-<版本>-<arch>.fpk

# Windows（PowerShell）
.\scripts\build-fpk.ps1
```

脚本会：交叉编译 Linux amd64 / arm64 二进制 → 放入 `cmd/bin/` → 调 fnpack 打包 → 修正 tar 权限 → 输出到 `dist/`。
仓库根的 `manifest`、`cmd/`、`app/`、`config/` 就是 fnpack 工程目录。

### GitHub Actions

`.github/workflows/build-fpk.yml` 可在 Actions 里手动触发（`workflow_dispatch`），或在发 Release 时自动构建并上传三个架构的 fpk。

---

## 六、常见问题

**微信没收到**：看 `/var/apps/ScmaxRelay/var/info.log`。`upstream_status=401` 是 Key 不对；`403` 是 uid 与 Key 不符；`502` 是 Server酱拒绝或 NAS 连不上 `max.ft07.com`。

**飞牛「测试发送」报失败**：确认地址是 `http://`（不是 `https://`）、用的是 `/push/<口令>` 而不是把口令填进「密钥」字段；机器人类型选飞书时密钥必须留空。

**从桌面打开提示「无法访问管理功能」**：说明请求没走飞牛统一网关（很可能是直接用了 `IP:18787`）。
回到飞牛桌面点图标进入即可；同时确认 `info.log` 里有 `ui socket` 一行。

**端口被占用**：在配置页把端口改成别的（如 8788），到应用中心重启应用，再同步修改飞牛里的 Webhook 地址。

---

## 七、安全

### 两条硬约束

1. **管理功能只认飞牛统一网关身份。**
   飞牛网关校验登录态后，会把 `X-Trim-Userid` / `X-Trim-Isadmin` / `X-Trim-Username`
   转发到应用的 Unix Socket；本应用只在**该 Socket** 上信任这三个 Header，并额外要求 `X-Trim-Isadmin: true`。
   `IP:18787` 直连不携带网关身份，管理接口一律 `403`——局域网里伪造 `X-Trim-Isadmin: true`
   也拿不到权限，因为 TCP 监听器根本不解析这些 Header。
    `/api/config`、`/api/test`、`/api/token` 全部要求管理员身份，`POST` 还要求
    `Content-Type: application/json` 并校验 `Origin` 同源，阻断表单型 CSRF。
    不设口令、不做会话 Cookie，也就不存在"忘记口令登不进去"的问题。
    另外，网关 Socket 的权限是 `0660`（不是 `0666`），并在 `Accept` 阶段用 **`SO_PEERCRED`**
    校验对端 uid：只放行 root（fnOS 网关/系统服务）、本应用运行用户，
    以及 `SCMAX_PEER_UIDS` 里显式列出的 uid。其它本机用户/进程即使能打开 socket 也会被拒绝，
    所以"本机其他用户伪造 `X-Trim-Isadmin`"这条路同样不存在。

2. **推送凭证按安装独立生成并强制校验。**
   `/push/<token>` 的令牌在每次安装时由 `init` 随机生成（32 hex），
   仓库里**没有默认值**，也不会回落到固定口令。
   校验用 `crypto/subtle.ConstantTimeCompare` 做常显比较；令牌未配置或路径缺失时直接 `403`，绝不放行。
   页面上的「重新生成令牌」会让旧地址**立即失效**，需要同步更新飞牛里的机器人地址。
    令牌**不写入任何日志**：安装/升级回调里的 `init` 只输出「已生成（请在管理页查看）」，
    手动查看需显式带 `--show-token`。

### 为什么用网关身份而不是自己搞口令

- 飞牛已经有一套登录态与用户/管理员体系，重复造一套口令只会多一个需要保管的秘密。
- 网关保证"请求确实来自已登录的飞牛用户"，应用只需判断是不是管理员（官方文档明确这么用）。
- 风险点在于 Header 可被伪造，所以必须按"来源通道"区分：只有 `app.sock` 上的请求才认，
  这条边界写死在代码里（`withGatewayIdentity` 只挂在 Unix Socket 的 handler 上）。

### Docker 部署

Docker 没有飞牛网关，可用 `SCMAX_ADMIN_TOKEN` 指定一个管理令牌，
请求带 `Authorization: Bearer <该值>` 即可获得管理权限（常显比较）。留空则管理接口一律拒绝。

> **FPK 构建里没有这个开关。** 编译时带 `-tags fpk`，`docker_token.go`（`!fpk`）被排除、
> `docker_token_off.go`（`fpk`）生效，`dockerAdminToken()` 恒返回空串。
> 也就是说 FPK 二进制里连 `SCMAX_ADMIN_TOKEN` 这个字符串都不存在，管理入口只有飞牛网关一条。

### 自检脚本

`scripts/verify-security.sh` 不依赖 Key 和外网，可直接用来核验这两条约束：

```bash
scripts/verify-security.sh /var/apps/ScmaxRelay/var/relay-linux-amd64
# 结尾应输出：结果：N 通过，0 失败
```

覆盖：令牌按安装独立生成且不写入日志、TCP 直连与伪造 `X-Trim-*` 均 403、网关管理员身份 200、
非管理员/无身份 403、错误与空令牌 403、二进制中不含 `SCMAX_ADMIN_TOKEN`、Socket 权限为 0660。

审阅对照说明见 [docs/审阅说明.md](docs/审阅说明.md)。

### 其他

- 不要公开分享 `config.json` 或任何含真实凭据的构建产物。
- Key 泄露后到 Server酱控制台重新生成，然后在配置页改 Key。
- 18787 是内网端口，不要映射到公网；URL 令牌即推送凭证。
- 构建产物（`dist/`、`cmd/bin/`）不入库；`docker/data/` 不入库。
- 页面按 HTTP 明文提供（局域网场景），如需跨网访问请自行前置 HTTPS 反代。

---

## License

[MIT](LICENSE) © 2026 ScmaxRelay contributors

飞牛 fnOS 与 Server酱 / Server酱 Max 均为其各自所有者的商标，本项目与它们没有官方关联。
