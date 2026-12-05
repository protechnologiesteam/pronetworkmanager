package ipam

import (
	"net/netip"
	"testing"
)

func TestFirstBlockSkipsLAN(t *testing.T) {
	ex := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("192.168.2.0/24")}
	b, _ := FirstBlock(DefaultBlocks(), ex)
	if b.String() != "192.168.3.0/24" {
		t.Fatal(b)
	}
	var all []netip.Prefix
	for i := 1; i <= 9; i++ {
		all = append(all, netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 168, byte(i), 0}), 24))
	}
	if b, _ := FirstBlock(DefaultBlocks(), all); b.String() != "10.10.0.0/24" {
		t.Fatal(b)
	}
}

func TestAddrAndIndex(t *testing.T) {
	if a := Addr(netip.MustParsePrefix("10.10.3.0/24"), 2); a.String() != "10.10.3.2" {
		t.Fatal(a)
	}
	used := map[int]bool{1: true, 2: true, 4: true}
	if i, _ := FreeIndex(used); i != 3 {
		t.Fatal(i)
	}
}

func TestParseBlock(t *testing.T) {
	for in, want := range map[string]string{"10.10.3.*": "10.10.3.0/24", "192.168.4.0/24": "192.168.4.0/24"} {
		if p, err := ParseBlock(in); err != nil || p.String() != want {
			t.Fatal(in, p, err)
		}
	}
	for _, bad := range []string{"8.8.8.*", "10.10.*.*", "10.255.255.*", "abc"} {
		if _, err := ParseBlock(bad); err == nil {
			t.Fatal("reddedilmeliydi:", bad)
		}
	}
}
