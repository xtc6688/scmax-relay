//go:build fpk

package main

// dockerAdminToken 在 FPK 构建中恒为空串。
//
// 管理权限因此只能来自飞牛统一网关转发的 X-Trim-Isadmin，
// 不存在环境变量旁路，也不存在自建口令与会话。
func dockerAdminToken() string { return "" }
