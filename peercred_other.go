//go:build !linux

package main

import "net"

// 非 Linux 平台没有 SO_PEERCRED，仅用于开发者在 Windows/macOS 上本地调试。
// 正式运行目标是 fnOS（Linux），那里由 peercred_linux.go 生效。
func peerAllowed(c net.Conn) bool { return true }
