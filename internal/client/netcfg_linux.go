//go:build linux

package client

import (
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"golang.zx2c4.com/wireguard/tun"

	"pronetworkmanager/internal/ipam"
)

type netConfigurator struct {
	name string

	// VPN sunucusu (çıkış noktası) durumu
	natBlock   netip.Prefix      // MASQUERADE kuralları bu blok için kurulu (geçersizse kapalı)
	nat6       bool              // IPv6 MASQUERADE kuruldu
	oldSysctl  map[string]string // değiştirdiğimiz sysctl'lerin eski değerleri
	exitServer bool

	// VPN istemcisi durumu
	halves bool                  // /1 rotaları kurulu
	bypass map[netip.Addr]string // atlanan adres -> "via GW dev IF"
	dns    string                // resolvectl ile kurulu DNS ayarı ("" kapalı)

	// Kullanıcı başına VPN durumu
	rules     map[string][]string // kurulu ip rule'lar (anahtar: kural metni)
	userTable bool                // 51820 tablosunda tünel rotaları var
}

func newNetConfigurator(d tun.Device) *netConfigurator {
	name, err := d.Name()
	if err != nil {
		name = InterfaceName
	}
	return &netConfigurator{name: name, bypass: map[netip.Addr]string{}, oldSysctl: map[string]string{}}
}

func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %v: %v: %s", name, args, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func ip(args ...string) error { return run("ip", args...) }

// Apply, arayüze bu cihazın adresini görünüm bloğunun maskesiyle ve IPv6 adresini
// atar; çekirdek blokların rotalarını kendisi ekler.
func (n *netConfigurator) Apply(self netip.Addr, block netip.Prefix, self6 netip.Addr) error {
	if err := ip("addr", "flush", "dev", n.name); err != nil {
		return err
	}
	if err := ip("addr", "add", netip.PrefixFrom(self, block.Bits()).String(), "dev", n.name); err != nil {
		return err
	}
	if self6.IsValid() {
		os.WriteFile("/proc/sys/net/ipv6/conf/"+n.name+"/disable_ipv6", []byte("0"), 0o644)
		if err := ip("-6", "addr", "add", netip.PrefixFrom(self6, ipam.V6Block.Bits()).String(), "dev", n.name, "nodad"); err != nil {
			log.Printf("IPv6 adresi atanamadı (IPv6 kapalı olabilir): %v", err)
		}
	}
	if err := ip("link", "set", n.name, "up"); err != nil {
		return err
	}
	if n.userTable {
		n.userTable = false
		if err := n.addUserTable(); err != nil {
			return err
		}
	}
	if n.halves { // adres değişince çekirdek arayüzün rotalarını siler
		n.halves = false
		return n.addHalves()
	}
	return nil
}

// Kullanıcı başına VPN: tünel rotaları ayrı bir tabloda durur; yalnızca VPN'deki
// kullanıcıların (uidrange) ve işaretli servis paketlerinin (MagicDNS iletimi) trafiği
// oraya bakar. Önce ana tablo varsayılan rota hariç denenir; böylece yerel ağ ve
// ProNet adresleri her zamanki gibi gider. Servisin kendi trafiği (WireGuard, sunucu)
// kendi kullanıcısından çıktığı için tünele girmez.
const (
	userTable    = "51820"
	prioSuppress = "5200"
	prioUsers    = "5210"
)

func (n *netConfigurator) addUserTable() error {
	for _, fam := range []string{"-4", "-6"} {
		if err := ip(fam, "route", "replace", "default", "dev", n.name, "table", userTable); err != nil && fam == "-4" {
			return err
		}
	}
	n.userTable = true
	return nil
}

func (n *netConfigurator) SetExitUsers(users []UIDRange) error {
	want := map[string][]string{}
	if len(users) > 0 {
		for _, fam := range []string{"-4", "-6"} {
			want[fam+" suppress"] = []string{fam, "rule", "add", "priority", prioSuppress, "lookup", "main", "suppress_prefixlength", "0"}
			want[fam+" mark"] = []string{fam, "rule", "add", "priority", prioUsers, "fwmark", fmt.Sprintf("0x%x", tunnelMark), "lookup", userTable}
			for _, u := range users {
				r := fmt.Sprintf("%d-%d", u.From, u.To)
				want[fam+" uid "+r] = []string{fam, "rule", "add", "priority", prioUsers, "uidrange", r, "lookup", userTable}
			}
		}
		if !n.userTable {
			if err := n.addUserTable(); err != nil {
				return err
			}
		}
	}
	if n.rules == nil { // önceki (çökmüş) çalışmadan kalan kuralları temizle
		n.rules = map[string][]string{}
		for _, fam := range []string{"-4", "-6"} {
			for _, prio := range []string{prioSuppress, prioUsers} {
				for i := 0; i < 1000 && ip(fam, "rule", "del", "priority", prio) == nil; i++ {
				}
			}
		}
	}
	for k, r := range n.rules {
		if _, ok := want[k]; !ok {
			del := append([]string{r[0], "rule", "del"}, r[3:]...)
			ip(del...)
			delete(n.rules, k)
		}
	}
	for k, r := range want {
		if _, ok := n.rules[k]; ok {
			continue
		}
		if err := ip(r...); err != nil && r[0] == "-4" {
			return err
		}
		n.rules[k] = r
	}
	if len(users) == 0 && n.userTable {
		ip("-4", "route", "flush", "table", userTable)
		ip("-6", "route", "flush", "table", userTable)
		n.userTable = false
	}
	return nil
}

func (n *netConfigurator) setSysctl(path, val string) error {
	old, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(old)) == val {
		return nil
	}
	if err := os.WriteFile(path, []byte(val), 0o644); err != nil {
		return err
	}
	if _, ok := n.oldSysctl[path]; !ok {
		n.oldSysctl[path] = strings.TrimSpace(string(old))
	}
	return nil
}

// natRules, VPN sunucusunun kurduğu iptables kurallarıdır (src: istemcilerin kaynak bloğu).
func (n *netConfigurator) natRules(src string) [][]string {
	c := []string{"-m", "comment", "--comment", "pronet"}
	return [][]string{
		append([]string{"-t", "nat", "POSTROUTING", "-s", src, "!", "-o", n.name}, append(c, "-j", "MASQUERADE")...),
		append([]string{"FORWARD", "-i", n.name}, append(c, "-j", "ACCEPT")...),
		append([]string{"FORWARD", "-o", n.name, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED"}, append(c, "-j", "ACCEPT")...),
	}
}

func iptablesCmd(bin, op string, rule []string) error {
	args := []string{}
	if rule[0] == "-t" {
		args = append(args, rule[0], rule[1])
		rule = rule[2:]
	}
	args = append(args, op)
	return run(bin, append(args, rule...)...)
}

func (n *netConfigurator) addRules(bin string, rules [][]string) error {
	for _, r := range rules {
		if iptablesCmd(bin, "-C", r) == nil {
			continue // önceki çalışmadan kalmış
		}
		if err := iptablesCmd(bin, "-A", r); err != nil {
			return err
		}
	}
	return nil
}

// SetExitServer, cihazı VPN sunucusu yapar: IP yönlendirmeyi açar ve diğer cihazlardan
// gelen trafiği bu cihazın adresine çevirerek (MASQUERADE) internete çıkarır. VPN
// kullananların bu cihazın yerel ağına ulaşması tünel tarafında engellenir (nat.go).
func (n *netConfigurator) SetExitServer(block netip.Prefix, on bool) error {
	if n.exitServer {
		if n.natBlock.IsValid() {
			for _, r := range n.natRules(n.natBlock.Masked().String()) {
				iptablesCmd("iptables", "-D", r)
			}
		}
		if n.nat6 {
			for _, r := range n.natRules(ipam.V6Block.String()) {
				iptablesCmd("ip6tables", "-D", r)
			}
		}
		for p, v := range n.oldSysctl {
			os.WriteFile(p, []byte(v), 0o644)
			delete(n.oldSysctl, p)
		}
		n.natBlock, n.nat6, n.exitServer = netip.Prefix{}, false, false
	}
	if !on {
		return nil
	}
	if _, err := exec.LookPath("iptables"); err != nil {
		return fmt.Errorf("iptables bulunamadı; kurmak için: sudo apt install iptables")
	}
	n.exitServer = true
	if err := n.setSysctl("/proc/sys/net/ipv4/ip_forward", "1"); err != nil {
		n.SetExitServer(block, false)
		return fmt.Errorf("IP yönlendirme açılamadı: %w", err)
	}
	n.natBlock = block
	if err := n.addRules("iptables", n.natRules(block.Masked().String())); err != nil {
		n.SetExitServer(block, false)
		return err
	}
	// IPv6: yönlendirme açılınca çekirdek yönlendirici duyurularını (RA) yok sayar ve bu
	// cihaz kendi IPv6 internetini kaybedebilir; accept_ra=2 bunu önler. IPv6 kurulamazsa
	// VPN yine çalışır, yalnızca IPv6 trafiği VPN'den çıkamaz (istemciler IPv4'e düşer).
	if err := n.exitV6(); err != nil {
		log.Printf("VPN sunucusu IPv6 olmadan çalışıyor: %v", err)
	}
	return nil
}

func (n *netConfigurator) exitV6() error {
	if _, err := exec.LookPath("ip6tables"); err != nil {
		return err
	}
	confs, _ := filepath.Glob("/proc/sys/net/ipv6/conf/*/accept_ra")
	for _, c := range confs {
		if b, err := os.ReadFile(c); err == nil && strings.TrimSpace(string(b)) == "1" {
			n.setSysctl(c, "2")
		}
	}
	if err := n.setSysctl("/proc/sys/net/ipv6/conf/all/forwarding", "1"); err != nil {
		return err
	}
	n.nat6 = true
	return n.addRules("ip6tables", n.natRules(ipam.V6Block.String()))
}

func (n *netConfigurator) addHalves() error {
	for _, h := range halfRoutes {
		args := []string{"route", "replace", h.String(), "dev", n.name}
		if h.Addr().Is6() {
			args = append([]string{"-6"}, args...)
		}
		if err := ip(args...); err != nil {
			if h.Addr().Is6() {
				continue // IPv6 kapalı olabilir
			}
			return err
		}
	}
	n.halves = true
	return nil
}

// defaultVia, tünel dışındaki varsayılan rotanın "via GW dev IF" kısmıdır (fam: -4 / -6).
func (n *netConfigurator) defaultVia(fam string) ([]string, error) {
	out, err := exec.Command("ip", fam, "route", "show", "default").Output()
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		var via []string
		for i := 0; i+1 < len(f); i++ {
			if f[i] == "via" || f[i] == "dev" {
				via = append(via, f[i], f[i+1])
			}
		}
		if len(via) > 0 && !strings.Contains(line, "dev "+n.name) {
			return via, nil
		}
	}
	return nil, fmt.Errorf("varsayılan ağ geçidi bulunamadı")
}

func hostPrefix(a netip.Addr) string {
	return netip.PrefixFrom(a, a.BitLen()).String()
}

func delHost(a netip.Addr) {
	if a.Is6() {
		ip("-6", "route", "del", hostPrefix(a))
	} else {
		ip("route", "del", hostPrefix(a))
	}
}

// SetExitClient, internet trafiğini (IPv4 ve IPv6) tünele yönlendirir; bypass adresleri
// eski ağ geçidinden gitmeye devam eder. DNS de tünelden genel çözümleyicilere gider.
func (n *netConfigurator) SetExitClient(on bool, bypass []netip.Addr) error {
	if !on {
		if n.halves {
			for _, h := range halfRoutes {
				if h.Addr().Is6() {
					ip("-6", "route", "del", h.String(), "dev", n.name)
				} else {
					ip("route", "del", h.String(), "dev", n.name)
				}
			}
			n.halves = false
		}
		for a := range n.bypass {
			delHost(a)
			delete(n.bypass, a)
		}
		return nil
	}
	via4, err := n.defaultVia("-4")
	if err != nil {
		return err
	}
	via6, _ := n.defaultVia("-6") // IPv6 yoksa IPv6 bypass gerekmez
	want := map[netip.Addr]bool{}
	for _, a := range bypass {
		via := via4
		if a.Is6() {
			if via6 == nil {
				continue
			}
			via = via6
		}
		want[a] = true
		v := strings.Join(via, " ")
		if n.bypass[a] == v {
			continue
		}
		args := append([]string{"route", "replace", hostPrefix(a)}, via...)
		if a.Is6() {
			args = append([]string{"-6"}, args...)
		}
		if err := ip(args...); err != nil {
			return err
		}
		n.bypass[a] = v
	}
	for a := range n.bypass {
		if !want[a] {
			delHost(a)
			delete(n.bypass, a)
		}
	}
	if !n.halves {
		if err := n.addHalves(); err != nil {
			return err
		}
	}
	return nil
}

// SetMagicDNS, sistemi ProNet DNS sunucusuna (bu cihazın tünel adresi) yönlendirir:
// ".pnm" adları her zaman, VPN açıkken (all) tüm sorular oraya gider.
// server geçersizse ayar geri alınır.
func (n *netConfigurator) SetMagicDNS(server netip.Addr, all bool) error {
	want := ""
	if server.IsValid() {
		want = server.String() + strconv.FormatBool(all)
	}
	if want == n.dns {
		return nil
	}
	if _, err := exec.LookPath("resolvectl"); err != nil {
		return fmt.Errorf("resolvectl bulunamadı (systemd-resolved gerekir)")
	}
	if want == "" {
		run("resolvectl", "revert", n.name)
		n.dns = ""
		return nil
	}
	domains := []string{"domain", n.name, MagicDomain}
	_ = 0
	if all {
		domains = append(domains, "~.")
	}
	if err := run("resolvectl", "dns", n.name, server.String()); err != nil {
		return err
	}
	if err := run("resolvectl", domains...); err != nil {
		return err
	}
	run("resolvectl", "default-route", n.name, strconv.FormatBool(all))
	n.dns = want
	return nil
}

func (n *netConfigurator) Close() {
	n.SetMagicDNS(netip.Addr{}, false)
	n.SetExitUsers(nil)
	n.SetExitClient(false, nil)
	n.SetExitServer(netip.Prefix{}, false)
}
