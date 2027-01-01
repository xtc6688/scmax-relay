//go:build !fpk

package main

import (
	"os"
	"strings"
)

// dockerAdminToken 只在非 FPK 构建（Docker / 直接编译）中存在。
//
// FPK 构建通过 `-tags fpk` 编译，此时改用它兄弟文件 docker_token_off.go，
// 本文件不会被打进 FPK 二进制 —— 也就是说 FPK 里根本不存在任何
// 绕过飞牛统一网关的管理入口（连环境变量开关都没有）。
func dockerAdminToken() string {
	return strings.TrimSpace(os.Getenv("SCMAX_ADMIN_TOKEN"))
}
