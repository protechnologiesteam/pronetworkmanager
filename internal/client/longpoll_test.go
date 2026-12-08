package client

import (
	"context"
	"testing"
	"time"

	"pronetworkmanager/internal/api"
)

// Bir cihaz long-poll ile beklerken diğeri değişiklik yapınca bekleyen istek hemen dönmeli.
func TestLongPollWakesOnChange(t *testing.T) {
	tn := newTestNet(t)
	join := func(name string) *State {
		st, _ := tn.join(name)
		return st
	}
	a, b := join("a"), join("b")

	first, err := PollNetMap(context.Background(), a, api.NetMapRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := PollNetMap(context.Background(), b, api.NetMapRequest{}); err != nil { // b çevrimiçi olsun
		t.Fatal(err)
	}
	cur, _ := PollNetMap(context.Background(), a, api.NetMapRequest{})

	done := make(chan *api.NetMap, 1)
	start := time.Now()
	go func() {
		nm, err := PollNetMap(context.Background(), a, api.NetMapRequest{Wait: true, Version: cur.Version})
		if err != nil {
			t.Error(err)
		}
		done <- nm
	}()
	time.Sleep(300 * time.Millisecond)
	select {
	case <-done:
		t.Fatal("değişiklik yokken long-poll beklemeden döndü")
	default:
	}
	if _, err := SetIPBlock(b, "10.10.7.*"); err != nil {
		t.Fatal(err)
	}
	select {
	case nm := <-done:
		if d := time.Since(start); d > 3*time.Second {
			t.Fatalf("long-poll geç döndü: %v", d)
		}
		if nm.Version <= first.Version {
			t.Fatalf("sürüm artmadı: %d -> %d", first.Version, nm.Version)
		}
		if len(nm.Peers) != 1 || nm.Peers[0].Block.String() != "10.10.7.0/24" {
			t.Fatalf("b'nin yeni bloğu görünmüyor: %+v", nm.Peers)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("long-poll değişiklikte uyanmadı")
	}
}
