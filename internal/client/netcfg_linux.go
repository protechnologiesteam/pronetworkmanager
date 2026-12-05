//go:build linux

package client

import (
	"fmt"
	"net/netip"
	"os/exec"

	"golang.zx2c4.com/wireguard/tun"
)

type netConfigurator struct{ name string }

func newNetConfigurator(d tun.Device) *netConfigurator {
	name, err := d.Name()
	if err != nil {
		name = InterfaceName
	}
	return &netConfigurator{name: name}
}

func ip(args ...string) error {
	out, err := exec.Command("ip", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("ip %v: %v: %s", args, err, out)
	}
	return nil
}

// Apply, arayüze bu cihazın adresini görünüm bloğunun maskesiyle atar;
// çekirdek bloğun tamamı için rotayı kendisi ekler.
func (n *netConfigurator) Apply(self netip.Addr, block netip.Prefix) error {
	if err := ip("addr", "flush", "dev", n.name); err != nil {
		return err
	}
	if err := ip("addr", "add", netip.PrefixFrom(self, block.Bits()).String(), "dev", n.name); err != nil {
		return err
	}
	return ip("link", "set", n.name, "up")
}

func (n *netConfigurator) Close() {}
