package client

import (
	"context"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"time"

	"pronetworkmanager/internal/api"
)

// bypassResolver, VPN açıkken tünele girmemesi gereken adresleri bulur: koordinasyon
// sunucusu (netmap ve relay), STUN sunucuları ve eşlerin genel adresleri. Bunlar
// tünelden gitseydi tünelin kendisi tünelin içinden geçmeye çalışırdı.
type bypassResolver struct {
	hosts []string
	cache []netip.Addr
	at    time.Time
}

func newBypassResolver(server string) *bypassResolver {
	r := &bypassResolver{}
	if u, err := url.Parse(server); err == nil && u.Hostname() != "" {
		r.hosts = append(r.hosts, u.Hostname())
	}
	for _, s := range stunServers {
		if h, _, err := net.SplitHostPort(s); err == nil {
			r.hosts = append(r.hosts, h)
		}
	}
	return r
}

// addrs, atlanacak adresleri sıralı ve tekil olarak döndürür. Alan adları en fazla
// 5 dakikada bir yeniden çözülür (Cloudflare adresleri değişebilir).
func (r *bypassResolver) addrs(nm *api.NetMap) []netip.Addr {
	if r.cache == nil || time.Since(r.at) > 5*time.Minute {
		var out []netip.Addr
		for _, h := range r.hosts {
			if a, err := netip.ParseAddr(h); err == nil {
				out = append(out, a)
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", h)
			cancel()
			if err == nil {
				out = append(out, ips...)
			}
		}
		if len(out) > 0 || r.cache == nil {
			r.cache, r.at = out, time.Now()
		}
	}
	seen := map[netip.Addr]bool{}
	var res []netip.Addr
	add := func(a netip.Addr) {
		a = a.Unmap()
		if isPublic(a) && !seen[a] && !slices.Contains(tunnelDNS, a) { // DNS her zaman tünelden
			seen[a] = true
			res = append(res, a)
		}
	}
	for _, a := range r.cache {
		add(a)
	}
	for _, p := range nm.Peers {
		for _, e := range append(append([]string{}, p.Endpoints...), p.Endpoint) {
			if ap, err := netip.ParseAddrPort(e); err == nil {
				add(ap.Addr())
			}
		}
	}
	sort.Slice(res, func(i, j int) bool { return res[i].Less(res[j]) })
	return res
}

// halfRoutes, varsayılan rotayı silmeden onu geçersiz kılan /1 rotalarıdır (IPv4 ve IPv6).
var halfRoutes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1"),
	netip.MustParsePrefix("::/1"), netip.MustParsePrefix("8000::/1"),
}

// tunnelDNS, VPN açıkken kullanılan DNS sunucularıdır. Tünelden (VPN sunucusu üzerinden)
// gidilir; böylece sorgular yerel modeme ya da internet sağlayıcısına görünmez.
var tunnelDNS = []netip.Addr{
	netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("1.0.0.1"),
	netip.MustParseAddr("2606:4700:4700::1111"), netip.MustParseAddr("2606:4700:4700::1001"),
}

func tunnelDNSStrings() []string {
	s := make([]string, len(tunnelDNS))
	for i, a := range tunnelDNS {
		s[i] = a.String()
	}
	return s
}

// UIDRange, Linux'ta bir kullanıcı numarası aralığıdır (ikisi de dahil).
type UIDRange struct{ From, To uint32 }

// ExitUser, VPN'i kullanan bir kullanıcıdır (yalnızca Linux'ta kullanıcı başına VPN).
type ExitUser struct {
	UIDs UIDRange
	Kill bool // VPN sunucusuna ulaşılamazsa bu kullanıcının interneti kesilir
}

// ExitPlan, internet trafiğinin hangi VPN sunucusundan ve kimin için geçeceğidir.
type ExitPlan struct {
	Key string // VPN sunucusunun public key'i; boşsa VPN kapalı
	// Machine: tüm bilgisayarın trafiği (Windows ve `pronet up`). Kill bu durumda geçerlidir.
	Machine bool
	Kill    bool
	// Users: Linux'ta yalnızca bu kullanıcıların trafiği tünele girer.
	Users []ExitUser
}

// Active, planda VPN'e giren biri var mı.
func (p ExitPlan) Active() bool { return p.Key != "" && (p.Machine || len(p.Users) > 0) }
