package client

import (
	"context"
	"log"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/websocket"
)

// relayClient, koordinasyon sunucusunun /api/relay WebSocket'ine bağlı kalır.
// Çerçeve biçimi: [1 bayt eş numarası][WireGuard paketi]. Gönderirken numara
// hedefi, alırken kaynağı belirtir. Paketler zaten WireGuard ile şifrelidir.
type relayClient struct {
	url, origin, token string
	deliver            func(src int, data []byte)

	mu sync.Mutex
	ws *websocket.Conn
}

func relayURL(server string) string {
	u := strings.TrimRight(server, "/")
	switch {
	case strings.HasPrefix(u, "https://"):
		u = "wss://" + strings.TrimPrefix(u, "https://")
	case strings.HasPrefix(u, "http://"):
		u = "ws://" + strings.TrimPrefix(u, "http://")
	}
	return u + "/api/relay"
}

func newRelayClient(st *State, deliver func(int, []byte)) *relayClient {
	return &relayClient{url: relayURL(st.Server), origin: st.Server, token: st.Token, deliver: deliver}
}

// run, ctx bitene kadar bağlı kalmaya çalışır.
func (r *relayClient) run(ctx context.Context) {
	wait := time.Second
	for ctx.Err() == nil {
		cfg, err := websocket.NewConfig(r.url, r.origin)
		if err != nil {
			log.Printf("relay adresi geçersiz: %v", err)
			return
		}
		cfg.Header.Set("Authorization", "Bearer "+r.token)
		ws, err := websocket.DialConfig(cfg)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			if wait < 30*time.Second {
				wait *= 2
			}
			continue
		}
		wait = time.Second
		ws.PayloadType = websocket.BinaryFrame
		r.mu.Lock()
		r.ws = ws
		r.mu.Unlock()
		stop := context.AfterFunc(ctx, func() { ws.Close() })
		// Cloudflare boştaki WebSocket'i ~100 sn sonra keser: 30 sn'de bir boş çerçeve gönder
		// (sunucu 2 bayttan kısa çerçeveleri yok sayar).
		alive := make(chan struct{})
		go func() {
			t := time.NewTicker(30 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-t.C:
					r.mu.Lock()
					ws.SetWriteDeadline(time.Now().Add(5 * time.Second))
					websocket.Message.Send(ws, []byte{0})
					r.mu.Unlock()
				case <-alive:
					return
				}
			}
		}()
		for {
			var msg []byte
			if err := websocket.Message.Receive(ws, &msg); err != nil {
				break
			}
			if len(msg) > 1 {
				r.deliver(int(msg[0]), msg[1:])
			}
		}
		close(alive)
		stop()
		r.mu.Lock()
		r.ws = nil
		r.mu.Unlock()
		ws.Close()
	}
}

func (r *relayClient) connected() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.ws != nil
}

func (r *relayClient) send(dst int, p []byte) {
	frame := make([]byte, 1+len(p))
	frame[0] = byte(dst)
	copy(frame[1:], p)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ws != nil {
		r.ws.SetWriteDeadline(time.Now().Add(5 * time.Second))
		websocket.Message.Send(r.ws, frame)
	}
}
