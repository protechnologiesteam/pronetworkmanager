package client

import (
	"net/netip"
	"testing"

	"pronetworkmanager/internal/ipam"
)

func pkt(dst netip.Addr) []byte {
	if dst.Is4() {
		p := make([]byte, 20)
		p[0] = 0x45
		a := dst.As4()
		copy(p[16:20], a[:])
		return p
	}
	p := make([]byte, 40)
	p[0] = 0x60
	a := dst.As16()
	copy(p[24:40], a[:])
	return p
}

// VPN kullanan cihaz, VPN sunucusunun yerel ağına tünelden ulaşamamalı.
func TestAllowedFromTunnel(t *testing.T) {
	cases := map[string]bool{
		ipam.Canonical(3).String(): true,  // ProNet içi
		ipam.V6(3).String():        true,  // ProNet içi IPv6
		"8.8.8.8":                  true,  // internet
		"2606:4700:4700::1111":     true,  // IPv6 internet
		"192.168.1.1":              false, // modem paneli
		"10.0.0.5":                 false,
		"172.16.4.4":               false,
		"100.64.1.1":               false, // CGNAT
		"169.254.1.1":              false,
		"127.0.0.1":                false,
		"224.0.0.1":                false,
		"255.255.255.255":          false,
		"fd00::1":                  false, // başka ULA
		"fe80::1":                  false,
		"ff02::1":                  false,
	}
	for s, want := range cases {
		if got := allowedFromTunnel(pkt(netip.MustParseAddr(s))); got != want {
			t.Errorf("%s: %v, beklenen %v", s, got, want)
		}
	}
	if allowedFromTunnel([]byte{0x45}) || allowedFromTunnel(nil) {
		t.Error("kısa paket geçti")
	}
}
