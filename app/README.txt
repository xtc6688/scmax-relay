Server酱中转（ScmaxRelay）

作用：把飞牛 fnOS 系统通知（Webhook 机器人）转发到 Server酱 Max /v1/send。

使用：
1. 安装本应用后自动运行，监听 8787 端口，桌面会出现「Server酱中转」图标，点开即可看到状态和配置。
2. 飞牛「系统设置 → 系统通知 → 通知设置 → 新增 Webhook 机器人」：
   - 机器人名称：随便填，例如 Server酱
   - 机器人类型：有「其他机器人」就选它；没有就选「飞书机器人」（钉钉、企业微信也可以，本服务三种格式都能解析）
   - 地址：http://<NAS内网IP>:8787/push/<URL口令>
   - 密钥：留空
3. 保存后点「发送测试」，微信收到消息即成功。之后还要在告警类型 / 推送规则里把这个机器人选为接收对象。
4. 桌面打开应用可改：Server酱 Max Key、URL 口令、标签、端口、上游地址、标题前缀、测试标题；改完可点「发送测试」验证。改端口后需在应用中心重启。
   - 上游地址：默认 https://<你的UID>.max.ft07.com/v1/send，可改成其它 Server酱兼容接口；必须以 http:// 或 https:// 开头。
   - 标题前缀：会给所有转发通知的标题和测试标题加前缀（已以前缀开头不重复加），例如填【fnOS】。
   - 测试标题：点「发送测试」时的标题，默认「飞牛通知测试」。

配置：/var/apps/ScmaxRelay/var/config.json
{
  "key": "Server酱 Max 的 scx- Key",
  "uid": "<你的UID>",
  "url": "https://<你的UID>.max.ft07.com/v1/send",
  "token": "URL 路径口令",
  "tags": ["飞牛", "预警"],
  "port": 8787,
  "title_prefix": "",
  "test_title": "飞牛通知测试"
}
日志：/var/apps/ScmaxRelay/var/info.log
健康检查：http://<NAS内网IP>:8787/healthz
