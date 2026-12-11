package client

import (
	"encoding/binary"
	"net/netip"
	"sync/atomic"

	"golang.zx2c4.com/wireguard/tun"

	"pronetworkmanager/internal/ipam"
)

// natTun, işletim sistemi ile WireGuard arasında IPv4 adreslerini çevirir.
//
// İşletim sistemi tarafı:  cihazın görünüm bloğu   (ör. 10.10.3.N)
// Tünel tarafı:            ortak iç blok            (10.255.255.N)
//
// N cihaz numarasıdır ve iki tarafta aynıdır; yalnızca ilk üç oktet değişir.
// IP başlığı ve TCP/UDP checksum'ları artımlı olarak (RFC 1624) güncellenir.
type natTun struct {
	tun.Device
	m atomic.Pointer[natMap]
}

type natMap struct{ view, canon [3]byte }

func newNatTun(d tun.Device) *natTun { return &natTun{Device: d} }

func (t *natTun) SetBlocks(view, canon netip.Prefix) {
	v, c := view.Masked().Addr().As4(), canon.Masked().Addr().As4()
	t.m.Store(&natMap{view: [3]byte(v[:3]), canon: [3]byte(c[:3])})
}

// Read: işletim sisteminden çıkan paketler (görünüm -> iç).
func (t *natTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := t.Device.Read(bufs, sizes, offset)
	if m := t.m.Load(); m != nil {
		for i := 0; i < n; i++ {
			translate(bufs[i][offset:offset+sizes[i]], m.view, m.canon)
		}
	}
	return n, err
}

// Write: tünelden gelen paketler (iç -> görünüm). Hedefi ne ProNet'in kendi adresleri ne de
// genel internet olan paketler atılır: VPN kullanan bir cihaz, VPN sunucusunun bulunduğu
// yerel ağa (modem paneli, yazıcı, diğer bilgisayarlar) bu yoldan ulaşamaz.
func (t *natTun) Write(bufs [][]byte, offset int) (int, error) {
	m := t.m.Load()
	keep := bufs[:0]
	for _, b := range bufs {
		if !allowedFromTunnel(b[offset:]) {
			continue
		}
		if m != nil {
			translate(b[offset:], m.canon, m.view)
		}
		keep = append(keep, b)
	}
	if len(keep) == 0 {
		return len(bufs), nil
	}
	if _, err := t.Device.Write(keep, offset); err != nil {
		return 0, err
	}
	return len(bufs), nil
}

// allowedFromTunnel: tünelden gelen paketin hedefi ProNet'in iç adresi ya da genel
// internet mi? Özel/yerel ağlar, çok yayın ve bağlantı-yerel adresler reddedilir.
func allowedFromTunnel(p []byte) bool {
	if len(p) < 1 {
		return false
	}
	var dst netip.Addr
	switch p[0] >> 4 {
	case 4:
		if len(p) < 20 {
			return false
		}
		dst = netip.AddrFrom4([4]byte(p[16:20]))
		if ipam.CanonicalBlock.Contains(dst) {
			return true
		}
	case 6:
		if len(p) < 40 {
			return false
		}
		dst = netip.AddrFrom16([16]byte(p[24:40]))
		if ipam.V6Block.Contains(dst) {
			return true
		}
	default:
		return false
	}
	return isPublic(dst)
}

const (
	protoTCP = 6
	protoUDP = 17
)

// translate, kaynak ve hedef adreslerinden ilk üç okteti from olanları to'ya çevirir.
func translate(p []byte, from, to [3]byte) {
	if len(p) < 20 || p[0]>>4 != 4 {
		return
	}
	ihl := int(p[0]&0x0f) * 4
	if ihl < 20 || len(p) < ihl {
		return
	}
	proto := p[9]
	firstFrag := binary.BigEndian.Uint16(p[6:8])&0x1fff == 0
	var l4csum int = -1 // L4 checksum'ın pakettki yeri
	if firstFrag {
		switch {
		case proto == protoTCP && len(p) >= ihl+18:
			l4csum = ihl + 16
		case proto == protoUDP && len(p) >= ihl+8 && binary.BigEndian.Uint16(p[ihl+6:]) != 0:
			l4csum = ihl + 6
		}
	}
	for _, off := range [2]int{12, 16} {
		a := p[off : off+4]
		if a[0] != from[0] || a[1] != from[1] || a[2] != from[2] {
			continue
		}
		var old [4]byte
		copy(old[:], a)
		a[0], a[1], a[2] = to[0], to[1], to[2]
		fixChecksum(p[10:12], old[:], a)
		if l4csum >= 0 {
			fixChecksum(p[l4csum:l4csum+2], old[:], a)
			if proto == protoUDP && p[l4csum] == 0 && p[l4csum+1] == 0 {
				p[l4csum], p[l4csum+1] = 0xff, 0xff // UDP'de 0 "checksum yok" demek
			}
		}
	}
}

// fixChecksum, 16 bitlik ones-complement checksum'ı old->new değişimine göre günceller (RFC 1624).
func fixChecksum(c []byte, old, new []byte) {
	sum := uint32(^binary.BigEndian.Uint16(c))
	for i := 0; i+1 < len(old); i += 2 {
		sum += uint32(^binary.BigEndian.Uint16(old[i:]))
		sum += uint32(binary.BigEndian.Uint16(new[i:]))
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(c, ^uint16(sum))
}
