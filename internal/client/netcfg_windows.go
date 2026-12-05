//go:build windows

package client

import (
	"errors"
	"net/netip"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

type netConfigurator struct{ luid winipcfg.LUID }

func newNetConfigurator(d tun.Device) *netConfigurator {
	nt, _ := d.(*tun.NativeTun)
	if nt == nil {
		return &netConfigurator{}
	}
	return &netConfigurator{luid: winipcfg.LUID(nt.LUID())}
}

// Apply, arayüze bu cihazın adresini görünüm bloğunun maskesiyle (/24) atar;
// Windows bloğun tamamı için on-link rotayı kendisi ekler.
func (n *netConfigurator) Apply(self netip.Addr, block netip.Prefix) error {
	if n.luid == 0 {
		return errors.New("arayüz LUID bulunamadı")
	}
	fam := winipcfg.AddressFamily(windows.AF_INET)
	if err := n.luid.SetRoutesForFamily(fam, nil); err != nil { // eski sürümden kalan /32 rotalar
		return err
	}
	return n.luid.SetIPAddressesForFamily(fam, []netip.Prefix{netip.PrefixFrom(self, block.Bits())})
}

func (n *netConfigurator) Close() {}
