//go:build !windows && !linux

package client

import (
	"errors"
	"net/netip"

	"golang.zx2c4.com/wireguard/tun"
)

type netConfigurator struct{}

func newNetConfigurator(tun.Device) *netConfigurator { return &netConfigurator{} }
func (*netConfigurator) Apply(netip.Addr, netip.Prefix) error {
	return errors.New("bu platform henüz desteklenmiyor")
}
func (*netConfigurator) Close() {}
