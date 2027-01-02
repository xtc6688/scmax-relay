//go:build linux

package main

import (
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// peerAllowed 用 SO_PEERCRED 读取对端 uid，只允许：
//   - root（uid 0，fnOS 统一网关 / 系统服务）
//   - 本应用运行用户自身
//   - SCMAX_PEER_UIDS 白名单里显式列出的 uid（网关若不以 root 运行时兜底用）
//
// 其它本机用户或应用进程即使能打开 socket 也会被拒绝，
// 因此不存在"本机伪造 X-Trim-Isadmin 读取配置或重置令牌"的路径。
func peerAllowed(c net.Conn) bool {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return false
	}
	var (
		uid    uint32
		cerr   error
		getErr error
	)
	getErr = raw.Control(func(fd uintptr) {
		cred, e := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		if e != nil {
			cerr = e
			return
		}
		uid = uint32(cred.Uid)
	})
	if getErr != nil || cerr != nil {
		return false
	}
	return uidAllowed(uid)
}

func uidAllowed(uid uint32) bool {
	if uid == 0 {
		return true
	}
	if int(uid) == os.Getuid() {
		return true
	}
	for _, s := range strings.Split(os.Getenv("SCMAX_PEER_UIDS"), ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if v, err := strconv.Atoi(s); err == nil && uint32(v) == uid {
			return true
		}
	}
	return false
}
