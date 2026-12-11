//go:build !linux

package client

import "syscall"

func markTunnel(_, _ string, _ syscall.RawConn) error { return nil }
