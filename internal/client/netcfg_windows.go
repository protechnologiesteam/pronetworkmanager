//go:build windows

package client

import (
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os/exec"
	"strings"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"pronetworkmanager/internal/ipam"
)

type netConfigurator struct {
	luid winipcfg.LUID

	// VPN sunucusu durumu
	natOn   bool
	fwdLUID []winipcfg.LUID // yönlendirmesini bizim açtığımız arayüzler

	// VPN istemcisi durumu
	halves    bool
	bypass    map[netip.Addr]gwRoute
	dns       bool
	oldMetric map[winipcfg.AddressFamily]uint32 // otomatik metrik kullanılıyordu ise 0
	magic     netip.Addr                        // NRPT kuralının gösterdiği sunucu
}

type gwRoute struct {
	luid winipcfg.LUID
	hop  netip.Addr
}

func newNetConfigurator(d tun.Device) *netConfigurator {
	nt, _ := d.(*tun.NativeTun)
	if nt == nil {
		return &netConfigurator{bypass: map[netip.Addr]gwRoute{}}
	}
	return &netConfigurator{luid: winipcfg.LUID(nt.LUID()), bypass: map[netip.Addr]gwRoute{}}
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
func (n *netConfigurator) Apply(self netip.Addr, block netip.Prefix, self6 netip.Addr) error {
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
	if self6.IsValid() {
		p6 := netip.PrefixFrom(self6, ipam.V6Block.Bits())
		if err := n.luid.AddIPAddress(p6); err != nil && !errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
			log.Printf("IPv6 adresi atanamadı (IPv6 kapalı olabilir): %v", err)
		}
	}
	return nil
}

const natName = "ProNetVPN"

func powershell(script string) error {
	cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script)
	// Pencere açılmasın (CREATE_NO_WINDOW).
	cmd.SysProcAttr = &windows.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func famOf(a netip.Addr) winipcfg.AddressFamily {
	if a.Is6() {
		return winipcfg.AddressFamily(windows.AF_INET6)
	}
	return winipcfg.AddressFamily(windows.AF_INET)
}

func unspec(a netip.Addr) netip.Addr {
	if a.Is6() {
		return netip.IPv6Unspecified()
	}
	return netip.IPv4Unspecified()
}

// defaultGateway, tünel dışındaki en düşük metrikli varsayılan rotayı bulur.
func (n *netConfigurator) defaultGateway(fam winipcfg.AddressFamily) (gwRoute, error) {
	routes, err := winipcfg.GetIPForwardTable2(fam)
	if err != nil {
		return gwRoute{}, err
	}
	best, bestMetric := gwRoute{}, ^uint32(0)
	for i := range routes {
		r := &routes[i]
		if r.InterfaceLUID == n.luid || r.DestinationPrefix.Prefix().Bits() != 0 {
			continue
		}
		m := r.Metric
		if ifc, err := r.InterfaceLUID.IPInterface(fam); err == nil {
			m += ifc.Metric
		}
		if m < bestMetric {
			best, bestMetric = gwRoute{luid: r.InterfaceLUID, hop: r.NextHop.Addr()}, m
		}
	}
	if bestMetric == ^uint32(0) {
		return gwRoute{}, errors.New("varsayılan ağ geçidi bulunamadı")
	}
	return best, nil
}

func setForwarding(luid winipcfg.LUID, on bool) (changed bool, err error) {
	ifc, err := luid.IPInterface(winipcfg.AddressFamily(windows.AF_INET))
	if err != nil {
		return false, err
	}
	if ifc.ForwardingEnabled == on {
		return false, nil
	}
	ifc.ForwardingEnabled = on
	// Set, SitePrefixLength 0 olmalı der (aksi halde "parameter is incorrect").
	ifc.SitePrefixLength = 0
	return true, ifc.Set()
}

// SetExitServer, cihazı VPN sunucusu yapar: tünel ve internet arayüzünde IP
// yönlendirmeyi açar, bloğu Windows NAT (WinNAT) ile internete çıkarır.
func (n *netConfigurator) SetExitServer(block netip.Prefix, on bool) error {
	if n.natOn {
		powershell("Remove-NetNat -Name " + natName + " -Confirm:$false -ErrorAction SilentlyContinue")
		for _, l := range n.fwdLUID {
			setForwarding(l, false)
		}
		n.natOn, n.fwdLUID = false, nil
	}
	if !on {
		return nil
	}
	if n.luid == 0 {
		return errors.New("arayüz LUID bulunamadı")
	}
	gw, err := n.defaultGateway(winipcfg.AddressFamily(windows.AF_INET))
	if err != nil {
		return err
	}
	n.natOn = true
	for _, l := range []winipcfg.LUID{n.luid, gw.luid} {
		ch, err := setForwarding(l, true)
		if err != nil {
			n.SetExitServer(block, false)
			return fmt.Errorf("IP yönlendirme açılamadı: %w", err)
		}
		if ch {
			n.fwdLUID = append(n.fwdLUID, l)
		}
	}
	err = powershell("Remove-NetNat -Name " + natName + " -Confirm:$false -ErrorAction SilentlyContinue; " +
		"New-NetNat -Name " + natName + " -InternalIPInterfaceAddressPrefix " + block.Masked().String() + " -ErrorAction Stop | Out-Null")
	if err != nil {
		n.SetExitServer(block, false)
		return fmt.Errorf("Windows NAT kurulamadı (başka bir NAT, ör. Docker/Hyper-V, varsa Windows yalnızca birine izin verir): %w", err)
	}
	return nil
}

// SetExitClient, internet trafiğini (IPv4 ve IPv6) tünele yönlendirir; bypass adresleri
// eski ağ geçidinden gitmeye devam eder. DNS de tünelden genel çözümleyicilere gider.
func (n *netConfigurator) SetExitClient(on bool, bypass []netip.Addr) error {
	if !on {
		if n.halves {
			for _, h := range halfRoutes {
				n.luid.DeleteRoute(h, unspec(h.Addr()))
			}
			n.halves = false
		}
		for a, g := range n.bypass {
			g.luid.DeleteRoute(netip.PrefixFrom(a, a.BitLen()), g.hop)
			delete(n.bypass, a)
		}
		if n.dns {
			for fam, m := range n.oldMetric {
				if ifc, err := n.luid.IPInterface(fam); err == nil {
					ifc.UseAutomaticMetric, ifc.Metric, ifc.SitePrefixLength = m == 0, m, 0
					ifc.Set()
				}
			}
			n.luid.FlushDNS(winipcfg.AddressFamily(windows.AF_INET))
			n.luid.FlushDNS(winipcfg.AddressFamily(windows.AF_INET6))
			n.dns, n.oldMetric = false, nil
		}
		return nil
	}
	if n.luid == 0 {
		return errors.New("arayüz LUID bulunamadı")
	}
	gw4, err := n.defaultGateway(winipcfg.AddressFamily(windows.AF_INET))
	if err != nil {
		return err
	}
	gw6, err6 := n.defaultGateway(winipcfg.AddressFamily(windows.AF_INET6)) // IPv6 yoksa bypass gerekmez
	want := map[netip.Addr]bool{}
	for _, a := range bypass {
		gw := gw4
		if a.Is6() {
			if err6 != nil {
				continue
			}
			gw = gw6
		}
		want[a] = true
		if n.bypass[a] == gw {
			continue
		}
		pfx := netip.PrefixFrom(a, a.BitLen())
		if old, ok := n.bypass[a]; ok {
			old.luid.DeleteRoute(pfx, old.hop)
		}
		if err := gw.luid.AddRoute(pfx, gw.hop, 0); err != nil && !errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
			return err
		}
		n.bypass[a] = gw
	}
	for a, g := range n.bypass {
		if !want[a] {
			g.luid.DeleteRoute(netip.PrefixFrom(a, a.BitLen()), g.hop)
			delete(n.bypass, a)
		}
	}
	if !n.halves {
		for _, h := range halfRoutes {
			if err := n.luid.AddRoute(h, unspec(h.Addr()), 0); err != nil && !errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
				if h.Addr().Is6() {
					continue // IPv6 kapalı olabilir
				}
				return err
			}
		}
		n.halves = true
	}
	if !n.dns {
		// Tünel arayüzü en öncelikli olsun ki Windows DNS'i önce ona sorsun.
		n.oldMetric = map[winipcfg.AddressFamily]uint32{}
		var v4, v6 []netip.Addr
		for _, a := range tunnelDNS {
			if a.Is6() {
				v6 = append(v6, a)
			} else {
				v4 = append(v4, a)
			}
		}
		for fam, servers := range map[winipcfg.AddressFamily][]netip.Addr{
			winipcfg.AddressFamily(windows.AF_INET): v4, winipcfg.AddressFamily(windows.AF_INET6): v6} {
			ifc, err := n.luid.IPInterface(fam)
			if err != nil {
				continue
			}
			old := ifc.Metric
			if ifc.UseAutomaticMetric {
				old = 0
			}
			n.oldMetric[fam] = old
			ifc.UseAutomaticMetric, ifc.Metric, ifc.SitePrefixLength = false, 1, 0
			ifc.Set()
			n.luid.SetDNS(fam, servers, nil)
		}
		n.dns = true
	}
	return nil
}

// SetMagicDNS, ".pnm" adlarını bir NRPT kuralıyla ProNet DNS sunucusuna (bu cihazın
// tünel adresi) yönlendirir. VPN açıkken diğer sorular zaten tünel DNS'ine gider.
func (n *netConfigurator) SetMagicDNS(server netip.Addr, _ bool) error {
	if server == n.magic {
		return nil
	}
	script := "Get-DnsClientNrptRule | Where-Object Comment -eq 'ProNet' | Remove-DnsClientNrptRule -Force"
	if server.IsValid() {
		script += "; Add-DnsClientNrptRule -Namespace '." + MagicDomain + "' -NameServers '" + server.String() + "' -Comment 'ProNet' -ErrorAction Stop; Clear-DnsClientCache"
	}
	if err := powershell(script); err != nil {
		return err
	}
	n.magic = server
	return nil
}

func (n *netConfigurator) Close() {
	n.SetMagicDNS(netip.Addr{}, false)
	n.SetExitClient(false, nil)
	n.SetExitServer(netip.Prefix{}, false)
}

// SetExitUsers: Windows'ta VPN kullanıcı başına değil, tüm bilgisayar içindir.
func (n *netConfigurator) SetExitUsers(users []UIDRange) error {
	if len(users) > 0 {
		return errors.New("kullanıcı başına VPN bu platformda yok")
	}
	return nil
}
