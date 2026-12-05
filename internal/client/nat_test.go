package client

import (
	"encoding/binary"
	"testing"
)

func csum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

// IPv4 + UDP paketi kurar, checksum'ları baştan hesaplar.
func udpPacket(src, dst [4]byte, payload string) []byte {
	p := make([]byte, 28+len(payload))
	p[0], p[8], p[9] = 0x45, 64, protoUDP
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	copy(p[12:], src[:])
	copy(p[16:], dst[:])
	binary.BigEndian.PutUint16(p[10:], csum(p[:20]))
	binary.BigEndian.PutUint16(p[20:], 5000)
	binary.BigEndian.PutUint16(p[22:], 53)
	binary.BigEndian.PutUint16(p[24:], uint16(8+len(payload)))
	copy(p[28:], payload)
	ph := append(append(append([]byte{}, src[:]...), dst[:]...), 0, protoUDP, 0, byte(8+len(payload)))
	binary.BigEndian.PutUint16(p[26:], csum(append(ph, p[20:]...)))
	return p
}

func TestTranslateUDP(t *testing.T) {
	view, canon := [3]byte{10, 10, 3}, [3]byte{10, 255, 255}
	got := udpPacket([4]byte{10, 10, 3, 1}, [4]byte{10, 10, 3, 2}, "merhaba ProNet")
	translate(got, view, canon)
	want := udpPacket([4]byte{10, 255, 255, 1}, [4]byte{10, 255, 255, 2}, "merhaba ProNet")
	if string(got) != string(want) {
		t.Fatalf("\ngot  %x\nwant %x", got, want)
	}
	// geri çevir: alıcı farklı blokta (192.168.2.*)
	translate(got, canon, [3]byte{192, 168, 2})
	want = udpPacket([4]byte{192, 168, 2, 1}, [4]byte{192, 168, 2, 2}, "merhaba ProNet")
	if string(got) != string(want) {
		t.Fatalf("\ngot  %x\nwant %x", got, want)
	}
}

func TestTranslateLeavesOthers(t *testing.T) {
	p := udpPacket([4]byte{8, 8, 8, 8}, [4]byte{1, 1, 1, 1}, "x")
	orig := string(p)
	translate(p, [3]byte{10, 10, 3}, [3]byte{10, 255, 255})
	if string(p) != orig {
		t.Fatal("ilgisiz paket değişti")
	}
}
