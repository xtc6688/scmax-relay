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

装好后桌面出现「Server酱中转」图标，先输入**管理员口令**（安装向导里设置的那个）登录，
再填写 **Server酱 Max SendKey**，点「保存配置」。
没有 Key 时输入框下方会提示「请前往 <https://max.ft07.com/keys> 获取」。
也可以直接编辑 `/var/apps/ScmaxRelay/var/config.json`（权限 600）。

> 从 1.4.0 起，**所有管理功能（读配置、改配置、发送测试、改口令、重新生成令牌）都必须通过管理员认证**。
> 推送地址 `/push/<令牌>` 仍需携带本次安装独立生成的路径令牌。

### 3. 配置飞牛通知

飞牛「系统设置 → 系统通知 → 通知设置 → 新增 Webhook 机器人」：

| 字段 | 填写 |
| --- | --- |
| 机器人名称 | 随便填，例如 `Server酱` |
| 机器人类型 | 有「其他机器人」就选它；**没有就选「飞书机器人」**（钉钉、企业微信也可以） |
| 地址 | `http://<NAS内网IP>:8787/push/<本次安装生成的令牌>` |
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
| `token` | `change-me` | URL 路径口令，`/push/<token>`；改后要同步改飞牛里的地址 |
| `tags` | `["飞牛","预警"]` | 消息标签 |
| `port` | `8787` | 监听端口；改完需在应用中心重启 |
| `title_prefix` | 空 | 标题前缀，加在所有转发通知与测试消息前 |
| `test_title` | `飞牛通知测试` | 点「发送测试」时的标题 |
| `admin_hash` | 空 | 管理员口令的 PBKDF2-SHA256 哈希（`pbkdf2-sha256$<迭代>$<salt>$<hash>`），安装时写入 |
| `admin_must_change` | `true` | 是否仍为初始口令；修改口令后自动置 `false` |
| `session_secret` | 空 | 会话 Cookie 的 HMAC 密钥，安装时随机生成（64 hex） |

`token` / `admin_hash` / `session_secret` 三项由安装时的 `init` 生成，**没有任何默认值**。

环境变量（可选，优先级高于配置文件）：`SC_KEY`、`SC_UID`、`SC_URL`、`SCMAX_TOKEN`、`SCMAX_CONFIG`。
初始化时额外识别：`RELAY_TOKEN`（指定推送令牌，须 16-64 位）、`SCMAX_ADMIN_PASSWORD`（指定管理员口令）。

### 命令行

```bash
scmax-relay init      # 生成/补齐 token、session_secret、admin_hash（幂等，不会覆盖已有值）
scmax-relay reset-password [新口令]   # 在 NAS 上重置管理员口令（升级后拿不到初始口令时用）
scmax-relay serve     # 启动服务（默认行为）
```

`init` 会在首次运行时生成一次性随机管理员口令并打印到标准输出；**只打印一次，请立刻登录修改**。

`reset-password` 不带参数时随机生成一个 16 位口令并打印；带参数则直接用指定口令（至少 8 位）。
重置后需到应用中心重启应用才会生效：

```bash
/var/apps/ScmaxRelay/var/relay-linux-amd64 reset-password '你的新口令'
# ARM 设备把 amd64 换成 arm64
```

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

映射 `8787:8787`，配置见 `docker/docker-compose.yml`。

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

**桌面图标点开空白**：网关 socket 没起来，看 `info.log` 是否有 `ui socket`；也可以直接用 `http://<NAS内网IP>:8787/` 打开配置页。

**端口被占用**：在配置页把端口改成别的（如 8788），到应用中心重启应用，再同步修改飞牛里的 Webhook 地址。

---

## 七、安全

### 两条硬约束

1. **管理功能只能经认证的管理员访问。**
   `/api/config`、`/api/test`、`/api/password`、`/api/token` 全部要求有效的管理员会话
   （HttpOnly + `SameSite=Strict` Cookie，`HMAC-SHA256` 签名，12 小时过期）。
   未认证请求一律 `401`，不会泄露配置或 Key 的任何片段。
   登录失败 5 次后锁定 15 分钟（按来源 IP）。
   `POST` 还要求 `Content-Type: application/json` 并校验 `Origin` 同源，阻断表单型 CSRF。

2. **推送凭证按安装独立生成并强制校验。**
   `/push/<token>` 的令牌在每次安装时由 `init` 随机生成（32 hex），
   仓库里**没有默认值**，也不会回落到固定口令。
   校验用 `crypto/subtle.ConstantTimeCompare` 做常显比较；令牌未配置或路径缺失时直接 `403`，绝不放行。
   页面上的「重新生成令牌」会让旧地址**立即失效**，需要同步更新飞牛里的机器人地址。

### 口令与令牌

- 管理员口令只保存 `pbkdf2-sha256` 加盐哈希（21 万次迭代、16 字节盐），不保存明文。
- 通过安装向导设置；未经向导安装时会生成一次性随机口令并打印到日志。
- `session_secret` 单独保存于配置文件，泄漏后轮换即可让所有会话失效。

### 其他

- 不要公开分享 `config.json` 或任何含真实凭据的构建产物。
- Key 泄露后到 Server酱控制台重新生成，然后在配置页改 Key。
- 8787 是内网端口，不要映射到公网；URL 令牌即推送凭证。
- 构建产物（`dist/`、`cmd/bin/`）不入库；`docker/data/` 不入库。
- 页面按 HTTP 明文提供（局域网场景），如需跨网访问请自行前置 HTTPS 反代。

---

## License

[MIT](LICENSE) © 2026 ScmaxRelay contributors

飞牛 fnOS 与 Server酱 / Server酱 Max 均为其各自所有者的商标，本项目与它们没有官方关联。
