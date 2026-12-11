//go:build !windows

package daemon

// IsService: yalnızca Windows'ta anlamlıdır (Linux'ta systemd doğrudan `pronet daemon` çalıştırır).
func IsService() bool { return false }

func RunService(*Daemon) error { panic("yalnızca Windows") }
