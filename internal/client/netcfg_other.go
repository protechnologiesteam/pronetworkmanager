//go:build !windows && !linux

package client

import (
	"errors"
	"net/netip"

	"golang.zx2c4.com/wireguard/tun"
)

type netConfigurator struct{}

var errPlatform = errors.New("bu platform henüz desteklenmiyor")

func newNetConfigurator(tun.Device) *netConfigurator                      { return &netConfigurator{} }
func (*netConfigurator) Apply(netip.Addr, netip.Prefix, netip.Addr) error { return errPlatform }
func (*netConfigurator) SetExitServer(_ netip.Prefix, on bool) error {
	if on {
		return errPlatform
	}
	return nil
}
func (*netConfigurator) SetExitClient(on bool, _ []netip.Addr) error {
	if on {
		return errPlatform
	}
	return nil
}
func (*netConfigurator) SetMagicDNS(netip.Addr, bool) error { return nil }
func (*netConfigurator) Close()                             {}

func (*netConfigurator) SetExitUsers(users []UIDRange) error {
	if len(users) > 0 {
		return errPlatform
	}
	return nil
}
