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

// gone: silinmek istenen şey zaten yoksa (Windows "Element not found") hata sayılmaz.
// Eski adres kaldırılınca Windows ona bağlı rotaları kendisi siler; aynı anda biz de
// silmeye çalışınca bu hata gelir.
func gone(err error) bool {
	return err == nil || errors.Is(err, windows.ERROR_NOT_FOUND) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND)
}

// Apply, arayüze bu cihazın adresini görünüm bloğunun maskesiyle (/24) atar;
// Windows bloğun tamamı için on-link rotayı kendisi ekler. Blok değişirken önce
// yeni adres eklenir, sonra eskiler kaldırılır.
func (n *netConfigurator) Apply(self netip.Addr, block netip.Prefix) error {
	if n.luid == 0 {
		return errors.New("arayüz LUID bulunamadı")
	}
	fam := winipcfg.AddressFamily(windows.AF_INET)
	want := netip.PrefixFrom(self, block.Bits())

	if err := n.luid.AddIPAddress(want); err != nil && !errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
		return err
	}
	rows, err := winipcfg.GetUnicastIPAddressTable(fam)
	if err != nil {
		return err
	}
	for i := range rows {
		r := &rows[i]
		if r.InterfaceLUID != n.luid {
			continue
		}
		if p := r.Address.Addr(); p.IsValid() && netip.PrefixFrom(p, int(r.OnLinkPrefixLength)) != want {
			if err := r.Delete(); !gone(err) {
				return err
			}
		}
	}
	// Eski sürümden kalan /32 rotalar ve eski bloğun rotası (Windows silmediyse).
	routes, err := winipcfg.GetIPForwardTable2(fam)
	if err != nil {
		return err
	}
	for i := range routes {
		r := &routes[i]
		d := r.DestinationPrefix.Prefix()
		if r.InterfaceLUID != n.luid || !d.IsValid() || d.Overlaps(block) || !d.Addr().IsPrivate() {
			continue // yeni blok, çok yayın/yayın ve Windows'un kendi rotaları kalır
		}
		if err := r.Delete(); !gone(err) {
			return err
		}
	}
	return nil
}

func (n *netConfigurator) Close() {}
