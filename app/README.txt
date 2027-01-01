Server酱中转（ScmaxRelay）v1.4.1

作用：把飞牛 fnOS 系统通知（Webhook 机器人）转发到 Server酱 Max /v1/send。

安全说明（1.4.0 起）：
  - 管理功能（读配置、改配置、发送测试、改口令、重新生成令牌）必须先用管理员口令登录。
  - 推送地址里的路径令牌是「本次安装」随机生成的，仓库中没有任何默认值；
    令牌错误、缺失或未配置一律拒绝（403）。
  - 管理员口令只保存 PBKDF2-SHA256 加盐哈希（21 万次迭代），不保存明文。

安装后首次使用：
1. 桌面打开「Server酱中转」，输入安装向导里设置的管理员口令登录。
   （若未经向导安装，首次启动会生成一次性随机口令并写入日志 /var/apps/ScmaxRelay/var/info.log，登录后立即修改。）
2. 在页面上填写 Server酱 Max SendKey，保存。
3. 飞牛「系统设置 → 系统通知 → 通知设置 → 新增 Webhook 机器人」：
   - 机器人名称：随便填，例如 Server酱
   - 机器人类型：有「其他机器人」就选它；没有就选「飞书机器人」（钉钉、企业微信也可以）
   - 地址：直接复制配置页顶部显示的那一行（形如 http://<NAS内网IP>:8787/push/<本次安装生成的令牌>）
   - 密钥：留空
4. 点「发送测试」，微信收到消息即成功。之后在告警类型 / 推送规则里把这个机器人选为接收对象。

页面上的操作：
  - 「保存配置」：修改 Key、上游域名、标签、端口、标题前缀、测试标题、URL 令牌。
  - 「发送测试」：发送一条测试消息，验证 Key 与上游是否可用。
  - 「重新生成令牌」：旧 Webhook 地址立即失效，需同步更新飞牛里的地址。
  - 「管理员口令」：修改登录口令（需先输入当前口令）。
  - 「退出登录」：清除会话 Cookie。

配置：/var/apps/ScmaxRelay/var/config.json（权限 600）
{
  "key": "Server酱 Max 的 scx- Key",
  "uid": "<你的UID>",
  "url": "https://<你的UID>.max.ft07.com/v1/send",
  "token": "<本次安装生成的随机令牌>",
  "tags": ["飞牛", "预警"],
  "port": 8787,
  "title_prefix": "",
  "test_title": "飞牛通知测试",
  "admin_hash": "pbkdf2-sha256$210000$<salt>$<hash>",
  "admin_must_change": false,
  "session_secret": "<64 hex>"
}
日志：/var/apps/ScmaxRelay/var/info.log
健康检查（不含敏感信息）：http://<NAS内网IP>:8787/healthz

忘记管理员口令时（例如从旧版本升级、没记下生成的口令）：
  ARM/x86 对应 amd64 或 arm64，执行：
    /var/apps/ScmaxRelay/var/relay-linux-amd64 reset-password '你的新口令'
  不带参数则随机生成一个 16 位口令并打印。执行后到应用中心重启应用生效。
