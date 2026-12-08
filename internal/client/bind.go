package client

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"

	"golang.zx2c4.com/wireguard/conn"
)

// proBind, WireGuard'ın UDP soketini sarar ve iki şey ekler:
//  1. STUN: aynı soketten STUN sorgusu gönderir, yanıtı WireGuard'a vermeden yakalar.
//     Böylece modemin bu sokete verdiği genel adres:port öğrenilir (delik açma için).
//  2. Relay: relayEndpoint'e giden paketler WebSocket relay'ine yollanır, relay'den
//     gelenler WireGuard'a o eşin relay uç noktasından gelmiş gibi verilir.
type proBind struct {
	conn.Bind

	mu       sync.Mutex
	closed   chan struct{}
	stunTx   map[[12]byte]bool
	public   netip.AddrPort // STUN ile öğrenilen genel adres
	relay    *relayClient
	relayIn  chan relayPacket
	closeOne *sync.Once
}

type relayPacket struct {
	src  int
	data []byte
}

func newProBind() *proBind {
	return &proBind{Bind: conn.NewDefaultBind(), stunTx: map[[12]byte]bool{}, relayIn: make(chan relayPacket, 256)}
}

// relayEndpoint, bir eşe relay üzerinden ulaşmayı temsil eder. WireGuard'a
// "127.250.0.<numara>:1" biçiminde verilir; ParseEndpoint bunu tanır.
type relayEndpoint struct{ idx int }

var relayPrefix = netip.MustParsePrefix("127.250.0.0/24")

func relayEndpointString(idx int) string {
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 250, 0, byte(idx)}), 1).String()
}

func (e relayEndpoint) ClearSrc()           {}
func (e relayEndpoint) SrcToString() string { return "" }
func (e relayEndpoint) DstToString() string { return relayEndpointString(e.idx) }
func (e relayEndpoint) DstToBytes() []byte  { return []byte{127, 250, 0, byte(e.idx)} }
func (e relayEndpoint) DstIP() netip.Addr   { return netip.AddrFrom4([4]byte{127, 250, 0, byte(e.idx)}) }
func (e relayEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }

func (b *proBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	if ap, err := netip.ParseAddrPort(s); err == nil && relayPrefix.Contains(ap.Addr()) {
		return relayEndpoint{int(ap.Addr().As4()[3])}, nil
	}
	return b.Bind.ParseEndpoint(s)
}

func (b *proBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actual, err := b.Bind.Open(port)
	if err != nil {
		return nil, 0, err
	}
	closed := make(chan struct{})
	b.mu.Lock()
	b.closed, b.closeOne = closed, &sync.Once{}
	b.mu.Unlock()

	out := make([]conn.ReceiveFunc, 0, len(fns)+1)
	for _, fn := range fns {
		out = append(out, b.filterSTUN(fn))
	}
	out = append(out, func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		select {
		case p := <-b.relayIn:
			sizes[0] = copy(packets[0], p.data)
			eps[0] = relayEndpoint{p.src}
			return 1, nil
		case <-closed:
			return 0, net.ErrClosed
		}
	})
	return out, actual, nil
}

func (b *proBind) Close() error {
	b.mu.Lock()
	if b.closeOne != nil {
		c := b.closed
		b.closeOne.Do(func() { close(c) })
	}
	b.mu.Unlock()
	return b.Bind.Close()
}

func (b *proBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	if re, ok := ep.(relayEndpoint); ok {
		b.mu.Lock()
		r := b.relay
		b.mu.Unlock()
		if r == nil {
			return nil // relay yok: paket düşer, WireGuard yeniden dener
		}
		for _, p := range bufs {
			r.send(re.idx, p)
		}
		return nil
	}
	return b.Bind.Send(bufs, ep)
}

// deliverRelay, relay'den gelen paketi WireGuard'a iletir.
func (b *proBind) deliverRelay(src int, data []byte) {
	select {
	case b.relayIn <- relayPacket{src, data}:
	default: // kuyruk dolu: düşür
	}
}

func (b *proBind) setRelay(r *relayClient) {
	b.mu.Lock()
	b.relay = r
	b.mu.Unlock()
}

// --- STUN (RFC 5389) ---

const stunMagic = 0x2112A442

var stunServers = []string{"stun.l.google.com:19302", "stun.cloudflare.com:3478"}

// sendSTUN, WireGuard soketinden STUN sunucularına bağlama isteği yollar.
func (b *proBind) sendSTUN() {
	for _, s := range stunServers {
		ua, err := net.ResolveUDPAddr("udp4", s)
		if err != nil {
			continue
		}
		ep, err := b.Bind.ParseEndpoint(ua.String())
		if err != nil {
			continue
		}
		var tx [12]byte
		rand.Read(tx[:])
		req := make([]byte, 20)
		binary.BigEndian.PutUint16(req[0:], 0x0001) // Binding Request
		binary.BigEndian.PutUint32(req[4:], stunMagic)
		copy(req[8:], tx[:])
		b.mu.Lock()
		if len(b.stunTx) > 64 {
			b.stunTx = map[[12]byte]bool{}
		}
		b.stunTx[tx] = true
		b.mu.Unlock()
		b.Bind.Send([][]byte{req}, ep)
	}
}

// Public, STUN ile öğrenilen genel adres:port'u döndürür (bilinmiyorsa geçersiz).
func (b *proBind) Public() netip.AddrPort {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.public
}

func isSTUN(p []byte) bool {
	return len(p) >= 20 && p[0] == 0x01 && p[1] == 0x01 && binary.BigEndian.Uint32(p[4:]) == stunMagic
}

func (b *proBind) filterSTUN(fn conn.ReceiveFunc) conn.ReceiveFunc {
	return func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		for {
			n, err := fn(packets, sizes, eps)
			if err != nil || n == 0 {
				return n, err
			}
			k := 0
			for i := 0; i < n; i++ {
				if isSTUN(packets[i][:sizes[i]]) {
					b.handleSTUN(packets[i][:sizes[i]])
					continue
				}
				if k != i {
					packets[k], packets[i] = packets[i], packets[k]
					sizes[k], eps[k] = sizes[i], eps[i]
				}
				k++
			}
			if k > 0 {
				return k, nil
			}
		}
	}
}

func (b *proBind) handleSTUN(p []byte) {
	var tx [12]byte
	copy(tx[:], p[8:20])
	b.mu.Lock()
	ok := b.stunTx[tx]
	delete(b.stunTx, tx)
	b.mu.Unlock()
	if !ok {
		return
	}
	if ap, err := parseSTUN(p); err == nil {
		b.mu.Lock()
		b.public = ap
		b.mu.Unlock()
	}
}

func parseSTUN(p []byte) (netip.AddrPort, error) {
	end := 20 + int(binary.BigEndian.Uint16(p[2:]))
	if end > len(p) {
		end = len(p)
	}
	var mapped netip.AddrPort
	for i := 20; i+4 <= end; {
		typ, l := binary.BigEndian.Uint16(p[i:]), int(binary.BigEndian.Uint16(p[i+2:]))
		v := p[i+4:]
		if i+4+l > end {
			break
		}
		v = v[:l]
		if l >= 8 && v[1] == 0x01 { // IPv4
			port := binary.BigEndian.Uint16(v[2:])
			ip := [4]byte{v[4], v[5], v[6], v[7]}
			switch typ {
			case 0x0020: // XOR-MAPPED-ADDRESS
				port ^= stunMagic >> 16
				var m [4]byte
				binary.BigEndian.PutUint32(m[:], stunMagic)
				for j := range ip {
					ip[j] ^= m[j]
				}
				return netip.AddrPortFrom(netip.AddrFrom4(ip), port), nil
			case 0x0001: // MAPPED-ADDRESS
				mapped = netip.AddrPortFrom(netip.AddrFrom4(ip), port)
			}
		}
		i += 4 + (l+3)&^3
	}
	if mapped.IsValid() {
		return mapped, nil
	}
	return netip.AddrPort{}, errors.New("STUN yanıtında adres yok")
}
