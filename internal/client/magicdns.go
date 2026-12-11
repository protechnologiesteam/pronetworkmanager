package client

import (
	"log"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"pronetworkmanager/internal/api"
	"pronetworkmanager/internal/ipam"
)

// MagicDomain, ProNet cihaz adlarının çözüldüğü alan adıdır: "laptop.pnm".
const MagicDomain = "pnm"

// DNSLabel, bir cihaz adını DNS etiketine çevirir: küçük harf, Türkçe harfler
// ASCII'ye, diğer karakterler tireye ("Arda'nın PC'si" -> "arda-nin-pc-si").
func DNSLabel(name string) string {
	var b strings.Builder
	dash := false
	for _, r := range name {
		switch r {
		case 'ç', 'Ç':
			r = 'c'
		case 'ğ', 'Ğ':
			r = 'g'
		case 'ı', 'I', 'İ':
			r = 'i'
		case 'ö', 'Ö':
			r = 'o'
		case 'ş', 'Ş':
			r = 's'
		case 'ü', 'Ü':
			r = 'u'
		}
		if r >= 'A' && r <= 'Z' {
			r += 'a' - 'A'
		}
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			dash = false
		} else if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
	}
	s := strings.TrimRight(b.String(), "-")
	if len(s) > 63 {
		s = strings.TrimRight(s[:63], "-")
	}
	return s
}

type dnsRecord struct{ v4, v6 netip.Addr }

// MagicNames, netmap'teki her cihaza (kendisi dahil) benzersiz bir DNS etiketi verir.
// Aynı etiketi alan cihazlardan numarası küçük olan adı korur, diğerine "-numara" eklenir.
func MagicNames(nm *api.NetMap) map[string]int {
	peers := append([]api.Peer{nm.Self}, nm.Peers...)
	sort.Slice(peers, func(i, j int) bool { return peers[i].Index < peers[j].Index })
	out := map[string]int{}
	for _, p := range peers {
		l := DNSLabel(p.Name)
		if l == "" {
			l = "cihaz"
		}
		if _, dup := out[l]; dup {
			l += "-" + strconv.Itoa(p.Index)
		}
		out[l] = p.Index
	}
	return out
}

// magicDNS, bu cihazın tünel adresinde 53. portta çalışan küçük bir DNS sunucusudur.
// "*.pnm" adlarını eşlerin adreslerine çevirir, diğer soruları genel çözümleyicilere
// iletir. Yalnızca bu cihazın kendisinden gelen soruları yanıtlar (eşlere ve VPN
// kullananlara açık bir çözümleyici değildir).
type magicDNS struct {
	mu    sync.RWMutex
	names map[string]dnsRecord // "laptop.pnm." -> adresler
	conn  *net.UDPConn
	addr  netip.Addr
	self6 netip.Addr
	// tunnel: iletilen sorular tünelden gitsin (Linux'ta kullanıcı başına VPN'de
	// servisin kendi trafiği kurallara takılmaz; sorular işaretlenerek tünele sokulur).
	tunnel atomic.Bool
}

func (m *magicDNS) setTunnel(on bool) { m.tunnel.Store(on) }

func newMagicDNS() *magicDNS { return &magicDNS{names: map[string]dnsRecord{}} }

// update, adları netmap'e göre yeniler; ad -> etiket eşlemesini döndürür.
func (m *magicDNS) update(nm *api.NetMap) map[int]string {
	ips := map[int]netip.Addr{nm.Self.Index: nm.Self.IP}
	for _, p := range nm.Peers {
		ips[p.Index] = p.IP
	}
	names := map[string]dnsRecord{}
	labels := map[int]string{}
	for l, idx := range MagicNames(nm) {
		names[l+"."+MagicDomain+"."] = dnsRecord{ips[idx], ipam.V6(idx)}
		labels[idx] = l + "." + MagicDomain
	}
	m.mu.Lock()
	m.names = names
	m.mu.Unlock()
	return labels
}

// listen, sunucuyu verilen adreste (yeniden) başlatır.
func (m *magicDNS) listen(addr, self6 netip.Addr) error {
	if m.addr == addr && m.conn != nil {
		return nil
	}
	m.close()
	c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(addr, 53)))
	if err != nil {
		return err
	}
	m.conn, m.addr, m.self6 = c, addr, self6
	go m.serve(c, addr, self6)
	return nil
}

func (m *magicDNS) close() {
	if m.conn != nil {
		m.conn.Close()
		m.conn, m.addr = nil, netip.Addr{}
	}
}

func (m *magicDNS) serve(c *net.UDPConn, self, self6 netip.Addr) {
	buf := make([]byte, 1500)
	for {
		n, from, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		src := from.Addr().Unmap()
		if src != self && src != self6 && !src.IsLoopback() {
			continue // yalnızca bu cihaz sorabilir
		}
		q := append([]byte(nil), buf[:n]...)
		go func() {
			if resp := m.answer(q); resp != nil {
				c.WriteToUDPAddrPort(resp, from)
			}
		}()
	}
}

// answer, bir DNS sorusunu yanıtlar; .pnm dışındakileri genel çözümleyiciye iletir.
func (m *magicDNS) answer(q []byte) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil {
		return nil
	}
	qs, err := p.AllQuestions()
	if err != nil || len(qs) != 1 {
		return nil
	}
	name := strings.ToLower(qs[0].Name.String())
	if name != MagicDomain+"." && !strings.HasSuffix(name, "."+MagicDomain+".") {
		return forwardDNS(q, m.tunnel.Load())
	}
	m.mu.RLock()
	rec, ok := m.names[name]
	m.mu.RUnlock()
	return magicReply(h, qs[0], rec, ok || name == MagicDomain+".")
}

func magicReply(h dnsmessage.Header, q dnsmessage.Question, rec dnsRecord, exists bool) []byte {
	rh := dnsmessage.Header{ID: h.ID, Response: true, Authoritative: true, RecursionDesired: h.RecursionDesired, RecursionAvailable: true}
	if !exists {
		rh.RCode = dnsmessage.RCodeNameError
	}
	b := dnsmessage.NewBuilder(nil, rh)
	b.EnableCompression()
	b.StartQuestions()
	b.Question(q)
	b.StartAnswers()
	rr := dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}
	switch {
	case q.Type == dnsmessage.TypeA && rec.v4.Is4():
		b.AResource(rr, dnsmessage.AResource{A: rec.v4.As4()})
	case q.Type == dnsmessage.TypeAAAA && rec.v6.Is6():
		b.AAAAResource(rr, dnsmessage.AAAAResource{AAAA: rec.v6.As16()})
	}
	out, err := b.Finish()
	if err != nil {
		return nil
	}
	return out
}

// forwardDNS, soruyu sırayla genel çözümleyicilere sorar. VPN açıkken bu istekler de
// tünelden gider.
func forwardDNS(q []byte, tunnel bool) []byte {
	buf := make([]byte, 4096)
	d := net.Dialer{}
	if tunnel {
		d.Control = markTunnel
	}
	for _, a := range tunnelDNS {
		c, err := d.Dial("udp", netip.AddrPortFrom(a, 53).String())
		if err != nil {
			continue
		}
		c.SetDeadline(time.Now().Add(2 * time.Second))
		_, err = c.Write(q)
		var n int
		if err == nil {
			n, err = c.Read(buf)
		}
		c.Close()
		if err == nil {
			return append([]byte(nil), buf[:n]...)
		}
	}
	return nil
}

func logMagic(err error) {
	log.Printf("MagicDNS başlatılamadı (53. port kullanımda olabilir): %v", err)
}
