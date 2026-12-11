//go:build linux

package client

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// tunnelMark, tünele girmesi gereken servis paketlerinin işaretidir (ip rule fwmark).
const tunnelMark = 0x504e4d

func markTunnel(_, _ string, c syscall.RawConn) error {
	var serr error
	err := c.Control(func(fd uintptr) {
		serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, tunnelMark)
	})
	if err != nil {
		return err
	}
	return serr
}
