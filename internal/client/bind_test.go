package client

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestParseSTUNXorMapped(t *testing.T) {
	want := netip.MustParseAddrPort("203.0.113.7:51820")
	p := make([]byte, 32)
	binary.BigEndian.PutUint16(p[0:], 0x0101)
	binary.BigEndian.PutUint16(p[2:], 12)
	binary.BigEndian.PutUint32(p[4:], stunMagic)
	binary.BigEndian.PutUint16(p[20:], 0x0020)
	binary.BigEndian.PutUint16(p[22:], 8)
	p[25] = 0x01
	binary.BigEndian.PutUint16(p[26:], want.Port()^(stunMagic>>16))
	ip := want.Addr().As4()
	binary.BigEndian.PutUint32(p[28:], binary.BigEndian.Uint32(ip[:])^stunMagic)
	if !isSTUN(p) {
		t.Fatal("STUN yanıtı tanınmadı")
	}
	got, err := parseSTUN(p)
	if err != nil || got != want {
		t.Fatalf("got %v %v, want %v", got, err, want)
	}
	if isSTUN([]byte{1, 0, 0, 0, 0x21, 0x12, 0xa4, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}) {
		t.Fatal("WireGuard el sıkışma paketi STUN sanıldı")
	}
}

func TestPickDirect(t *testing.T) {
	cands := []string{"192.168.1.20:41700", "198.51.100.9:61234"}
	me := netip.MustParseAddrPort("203.0.113.7:40000")
	if got := pickDirect(cands, me); got != "198.51.100.9:61234" {
		t.Fatalf("farklı ağ: %s", got)
	}
	same := netip.MustParseAddrPort("198.51.100.9:50000")
	if got := pickDirect(cands, same); got != "192.168.1.20:41700" {
		t.Fatalf("aynı modem: %s", got)
	}
	if got := pickDirect([]string{"192.168.1.20:41700"}, me); got != "192.168.1.20:41700" {
		t.Fatalf("yalnız yerel: %s", got)
	}
}

func TestRelayEndpointRoundTrip(t *testing.T) {
	b := newProBind()
	ep, err := b.ParseEndpoint(relayEndpointString(7))
	if err != nil {
		t.Fatal(err)
	}
	if re, ok := ep.(relayEndpoint); !ok || re.idx != 7 {
		t.Fatalf("relay uç noktası çözülemedi: %#v", ep)
	}
	if _, ok := mustParse(t, b, "192.168.1.5:41700").(relayEndpoint); ok {
		t.Fatal("normal adres relay sanıldı")
	}
}

func mustParse(t *testing.T, b *proBind, s string) any {
	ep, err := b.ParseEndpoint(s)
	if err != nil {
		t.Fatal(err)
	}
	return ep
}
