# 更新日志

## [1.5.3] - 2026-01-02

回应审阅者的两个安全问题与两个小建议：

- **网关 Socket 权限收紧**：`os.Chmod(sock, 0666)` 改为 `0660`；
  新增 `peerCheckedListener`，在 `Accept()` 阶段用 `SO_PEERCRED` 校验对端 uid，
  只放行 root（fnOS 网关/系统服务）、本应用运行用户与 `SCMAX_PEER_UIDS` 白名单，
  其余本机用户/进程即使能打开 socket 也会在进入 HTTP 层前被关闭
- **推送令牌不再写入日志**：`init` 默认只输出「已生成（不写入日志，请在管理页查看）」，
  安装/升级回调不再把令牌写进安装日志；手动查看需显式 `init --show-token`
- 默认端口从 `8787` 改为 `18787`，避开 Readarr（已安装用户的配置端口不变）
- 安装向导文案去掉 `\\n` 双重转义，改为多条独立提示项
- `scripts/verify-security.sh` 增加：日志不含令牌、`init` 输出不含令牌、socket 权限位检查

## [1.5.2] - 2026-01-01

面向应用中心审阅的加固与可验证性补齐：

- FPK 构建加 `-tags fpk`：`docker_token.go`（`!fpk`）被排除，`docker_token_off.go`（`fpk`）生效，
  `dockerAdminToken()` 恒返回空串 —— FPK 中不存在 `SCMAX_ADMIN_TOKEN`，管理入口只有飞牛网关身份
- 新增 `scripts/verify-security.sh`：自动核验令牌独立生成、TCP/伪造网关注入头全部 403、
  网关管理员 200、非管理员与无身份 403、错误与空令牌 403、二进制不含令牌旁路
- 新增 `docs/审阅说明.md`：逐条对应审阅要求 → 代码位置 → 验证方式

## [1.5.1] - 2026-01-01

- 修复从飞牛桌面打开管理页报 `cross-origin rejected`：飞牛网关会重写 `Host`，
  `Origin`（NAS 地址）与 `Host`（内部值）永远不相等。改为只记录不一致、不再拒绝；
  CSRF 仍由「POST 必须是 `application/json`」+「网关管理员身份」覆盖。
- 修复管理页未居中的问题（`body` 从 flex 布局改为 `#app` 容器 `margin:0 auto`）。

## [1.5.0] - 2026-01-01

管理鉴权改为完全复用飞牛统一网关身份，去掉口令体系。

- 管理权限来自网关转发的 `X-Trim-Isadmin`，**不再需要管理员口令、登录页与会话 Cookie**
- 只在 Unix Socket（`app.sock`）上信任 `X-Trim-*` Header；TCP 直连一律不授予管理权限，
  局域网无法通过伪造 Header 越权
- 移除 `/api/login`、`/api/logout`、`/api/password`，以及 `admin_hash` / `admin_must_change` /
  `session_secret` 三个配置项
- 推送令牌 `/push/<token>` 的生成与强制校验保持不变（常显比较，缺失或错误一律 403）
- Docker 部署用可选的 `SCMAX_ADMIN_TOKEN` 作为管理凭据（常显比较）
- 安装向导改为纯说明，不再要求设置口令

## [1.4.1] - 2026-01-01

- 新增 `reset-password` 子命令：升级后拿不到安装时生成的初始管理员口令时，可在 NAS 上直接重置。
  - `reset-password '新口令'`：指定新口令（至少 8 位）
  - `reset-password`：随机生成 16 位一次性口令并打印
- 重置后需重启应用生效；`admin_must_change` 自动置为 `false`。

## [1.4.0] - 2026-01-01

安全加固，两条硬性约束落地：

- **管理功能仅对认证管理员开放**：`/api/config`、`/api/test`、`/api/password`、`/api/token`
  全部要求管理员会话（HttpOnly + SameSite=Strict 的 HMAC 签名 Cookie，12 小时过期）；
  未认证返回 401，不泄露任何配置片段。
- **推送令牌按安装独立生成**：`init` 在安装时随机生成 32 hex 令牌与 64 hex 会话密钥，
  仓库不再有任何默认令牌（原先固定值 `change-me` 已移除）。
- **强制校验**：`/push/<token>` 使用 `subtle.ConstantTimeCompare` 常显比较；
  令牌未配置、路径缺失或令牌错误一律 403，不再存在“空令牌即放行”的分支。
- 登录失败 5 次锁定 15 分钟（按 IP）；`POST` 强制 `application/json` 并校验 `Origin` 同源。
- 新增修改管理员口令、重新生成推送令牌两个管理操作（均在认证之后）。
- 新增安装向导设置管理员口令；`cmd/install_callback` 调 `init` 完成凭据初始化。
- Docker 镜像改为多阶段 Go 构建（原先沿用旧 Python 版本），`entrypoint.sh` 首启自动 `init`。

## [1.3.2] - 2026-12-19

- 「上游地址」改为只填域名（如 `https://11524.max.ft07.com`），固定的 `/v1/send` 以后缀形式自动拼接，输入框里不再出现这一段。
- 未配置 Key 时，Key 输入框下方提示「请前往 https://max.ft07.com/keys 获取」，可直接点开。

## [1.3.1] - 2026-12-18

- 配置页「标题前缀」示例文案改为「例如【fnOS】」。

## [1.3.0] - 2026-12-17

- 配置页新增「上游地址」「标题前缀」「测试标题」，均可自行修改。
- 标题前缀会加在所有转发通知与测试消息前；测试标题默认改为「飞牛通知测试」。

## [1.2.0] - 2026-12-17

- 新增桌面入口与网页配置界面（Key / 口令 / 标签 / 端口 / 测试）。
- 兼容飞书 / 钉钉 / 企业微信 Webhook 机器人格式，不再依赖「其他机器人」选项。
- 响应体同时返回 `code` / `StatusCode` / `errcode`，适配各家机器人成功判定。

## [1.1.0] - 2026-12-17

- 支持 fnOS 通用格式、飞书 post / interactive 卡片等多格式 payload 解析。

## [1.0.0] - 2026-12-16

- 首个版本：Go 静态编译中转服务 + fnOS FPK，支持 x86_64 / ARM64。
