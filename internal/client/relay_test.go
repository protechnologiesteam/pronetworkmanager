package client

import (
	"bytes"
	"context"
	"testing"
	"time"
)

// İki cihaz sunucunun WebSocket relay'i üzerinden birbirine paket gönderebilmeli.
func TestRelayThroughServer(t *testing.T) {
	tn := newTestNet(t)
	join := func(name string) (*State, int) {
		st, self := tn.join(name)
		return st, self.Index
	}
	stA, idxA := join("a")
	stB, idxB := join("b")

	got := make(chan [2]any, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := newRelayClient(stA, func(int, []byte) {})
	b := newRelayClient(stB, func(src int, d []byte) { got <- [2]any{src, d} })
	go a.run(ctx)
	go b.run(ctx)

	deadline := time.After(5 * time.Second)
	for !a.connected() || !b.connected() {
		select {
		case <-deadline:
			t.Fatal("relay'e bağlanılamadı")
		case <-time.After(20 * time.Millisecond):
		}
	}
	msg := []byte("wireguard-paketi")
	for {
		a.send(idxB, msg)
		select {
		case r := <-got:
			if r[0].(int) != idxA || !bytes.Equal(r[1].([]byte), msg) {
				t.Fatalf("yanlış çerçeve: %v", r)
			}
			return
		case <-deadline:
			t.Fatal("paket relay'den gelmedi")
		case <-time.After(100 * time.Millisecond): // B'nin kaydı henüz oturmamış olabilir
		}
	}
}
