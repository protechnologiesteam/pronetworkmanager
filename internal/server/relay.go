package server

import (
	"log"
	"net/http"
	"sync"
	"time"

	"golang.org/x/net/websocket"
)

// relayHub, doğrudan bağlanamayan cihazlar arasında WireGuard paketlerini aktarır.
// Her cihaz /api/relay'e WebSocket ile bağlanır (cloudflared üzerinden de çalışır,
// port yönlendirme gerekmez). Çerçeve: [1 bayt eş numarası][paket]. Cihaz hedefi
// yazar, sunucu bunu kaynakla değiştirip hedefe iletir. Paketler WireGuard ile
// uçtan uca şifreli olduğundan sunucu içeriği göremez.
type relayHub struct {
	mu    sync.Mutex
	conns map[relayKey]*relayConn // (ağ, cihaz numarası) -> bağlantı
}

// relayKey: numaralar ağ başına olduğundan bağlantılar ağ ile birlikte tutulur;
// relay yalnızca aynı ağdaki cihazlar arasında paket taşır.
type relayKey struct {
	net string
	idx int
}

type relayConn struct {
	ws  *websocket.Conn
	wmu sync.Mutex
}

func (c *relayConn) send(frame []byte) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	c.ws.SetWriteDeadline(time.Now().Add(5 * time.Second))
	websocket.Message.Send(c.ws, frame)
}

const relayMaxPacket = 65535

func (s *Server) handleRelay(w http.ResponseWriter, r *http.Request, n *node) {
	s.mu.Lock()
	idx, name, netID := n.Index, n.Name, n.Network
	s.mu.Unlock()
	websocket.Server{Handler: func(ws *websocket.Conn) {
		ws.PayloadType = websocket.BinaryFrame
		ws.MaxPayloadBytes = relayMaxPacket + 1
		c := &relayConn{ws: ws}
		h := &s.relay
		h.mu.Lock()
		if h.conns == nil {
			h.conns = map[relayKey]*relayConn{}
		}
		me := relayKey{netID, idx}
		if old := h.conns[me]; old != nil {
			old.ws.Close() // aynı cihazın eski bağlantısı
		}
		h.conns[me] = c
		h.mu.Unlock()
		log.Printf("relay: %s (numara %d) bağlandı", name, idx)
		defer func() {
			h.mu.Lock()
			if h.conns[me] == c {
				delete(h.conns, me)
			}
			h.mu.Unlock()
			ws.Close()
			log.Printf("relay: %s (numara %d) ayrıldı", name, idx)
		}()
		for {
			var msg []byte
			if err := websocket.Message.Receive(ws, &msg); err != nil {
				return
			}
			if len(msg) < 2 || int(msg[0]) == idx {
				continue
			}
			s.mu.Lock()
			still := s.st.Nodes[n.PublicKey] == n && n.Network == netID
			s.mu.Unlock()
			if !still {
				return // cihaz ağdan çıkarıldı ya da başka ağa geçti: bağlantıyı kapat
			}
			h.mu.Lock()
			dst := h.conns[relayKey{netID, int(msg[0])}]
			h.mu.Unlock()
			if dst == nil {
				continue // hedef relay'e bağlı değil: paket düşer
			}
			msg[0] = byte(idx)
			dst.send(msg)
		}
	}}.ServeHTTP(w, r)
}
