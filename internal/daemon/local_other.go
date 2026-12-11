//go:build !linux && !windows

package daemon

import (
	"errors"
	"net"

	"pronetworkmanager/internal/client"
)

func DataDir() string { return "/var/lib/" + ServiceName }
func listen(string) (net.Listener, error) {
	return nil, errors.New("bu platform henüz desteklenmiyor")
}
func dial() (net.Conn, error)      { return nil, ErrNotRunning }
func migrateLegacy() *client.State { return nil }
