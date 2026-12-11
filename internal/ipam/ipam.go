// Package ipam, ProNet adresleme modelini içerir.
//
// Her cihazın ağ genelinde sabit bir numarası (1..254) vardır. Her cihaz ağı
// kendi seçtiği /24 "görünüm bloğundan" görür: numarası 2 olan cihaz, bloğu
// 10.10.3.* olan cihazda 10.10.3.2, bloğu 192.168.2.* olan cihazda 192.168.2.2'dir.
// Tünel içinde paketler cihazdan bağımsız iç adreslerle (CanonicalBlock) taşınır.
package ipam

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

const MaxIndex = 254

// CanonicalBlock, tünel içindeki ortak adres alanıdır; işletim sistemine görünmez.
var CanonicalBlock = netip.MustParsePrefix("10.255.255.0/24")

// V6Block, cihazların IPv6 adres alanıdır (ULA). IPv6'da görünüm bloğu yoktur: n numaralı
// cihaz her cihazda aynı adresle (V6(n)) görünür. VPN açıkken IPv6 trafiği de bu adreslerle
// tünelden VPN sunucusuna taşınır.
var V6Block = netip.MustParsePrefix("fd50:4e4d:0:1::/64")

// V6, n numaralı cihazın IPv6 adresidir.
func V6(n int) netip.Addr {
	a := V6Block.Addr().As16()
	a[14], a[15] = byte(n>>8), byte(n)
	return netip.AddrFrom16(a)
}

var ErrFull = errors.New("ipam: ağda boş cihaz numarası kalmadı (en fazla 254)")

// DefaultBlocks, varsayılan blok sırasıdır: 192.168.1-9.*, sonra 10.10.0-255.*.
func DefaultBlocks() []netip.Prefix {
	var out []netip.Prefix
	for i := 1; i <= 9; i++ {
		out = append(out, netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 168, byte(i), 0}), 24))
	}
	for i := 0; i <= 255; i++ {
		out = append(out, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 10, byte(i), 0}), 24))
	}
	return out
}

// FirstBlock, exclude (cihazın yerel ağları) ile çakışmayan ilk bloğu döndürür.
func FirstBlock(blocks, exclude []netip.Prefix) (netip.Prefix, error) {
	for _, b := range blocks {
		if !OverlapsAny(b, exclude) {
			return b, nil
		}
	}
	return netip.Prefix{}, errors.New("ipam: uygun blok yok")
}

// ParseBlock, "10.10.3.*" veya "10.10.3.0/24" biçimindeki /24 bloğu doğrular.
func ParseBlock(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.HasSuffix(s, ".*") {
		s = strings.TrimSuffix(s, "*") + "0/24"
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || !p.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf("geçersiz blok %q (ör. 10.10.3.* veya 192.168.4.0/24)", s)
	}
	if p.Bits() != 24 {
		return netip.Prefix{}, errors.New("şimdilik yalnızca /24 bloklar destekleniyor (ör. 10.10.3.*)")
	}
	p = p.Masked()
	cgnat := netip.MustParsePrefix("100.64.0.0/10")
	if !p.Addr().IsPrivate() && !cgnat.Contains(p.Addr()) {
		return netip.Prefix{}, errors.New("blok özel bir aralıkta olmalı (10/8, 172.16/12, 192.168/16, 100.64/10)")
	}
	if p.Overlaps(CanonicalBlock) {
		return netip.Prefix{}, fmt.Errorf("%s ProNet'in iç kullanımına ayrılmış", CanonicalBlock)
	}
	return p, nil
}

// Addr, bir bloktaki n numaralı adresi döndürür.
func Addr(block netip.Prefix, n int) netip.Addr {
	b := block.Masked().Addr().As4()
	b[3] = byte(n)
	return netip.AddrFrom4(b)
}

// Canonical, n numaralı cihazın tünel içi adresidir.
func Canonical(n int) netip.Addr { return Addr(CanonicalBlock, n) }

// FreeIndex, kullanılmayan en küçük numarayı döndürür.
func FreeIndex(used map[int]bool) (int, error) {
	for i := 1; i <= MaxIndex; i++ {
		if !used[i] {
			return i, nil
		}
	}
	return 0, ErrFull
}

func OverlapsAny(p netip.Prefix, list []netip.Prefix) bool {
	for _, e := range list {
		if p.Overlaps(e) {
			return true
		}
	}
	return false
}
