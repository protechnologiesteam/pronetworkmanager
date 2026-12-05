// Package server, ProNet koordinasyon sunucusudur: cihaz kaydı, numara ve
// görünüm bloğu dağıtımı, anahtar/uç nokta (netmap) dağıtımı. Trafik buradan geçmez.
package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"pronetworkmanager/internal/api"
	"pronetworkmanager/internal/ipam"
)

type node struct {
	Name          string         `json:"name"`
	PublicKey     string         `json:"public_key"`
	Index         int            `json:"index"`
	Block         netip.Prefix   `json:"block"`
	BlockManual   bool           `json:"block_manual"` // setipblock ile elle seçildi
	Endpoint      string         `json:"endpoint"`
	Token         string         `json:"token"`
	LocalPrefixes []netip.Prefix `json:"local_prefixes,omitempty"`
	Created       time.Time      `json:"created"`
	LastSeen      time.Time      `json:"last_seen"`
}

type state struct {
	AuthKey  string           `json:"auth_key"`
	AdminKey string           `json:"admin_key"`
	Nodes    map[string]*node `json:"nodes"` // public key -> node
}

type Server struct {
	mu      sync.Mutex
	path    string
	st      state
	blocks  []netip.Prefix
	exclude []netip.Prefix // --exclude: hiçbir cihazın varsayılanı olmayacak bloklar
}

func New(path, authKey string, exclude []netip.Prefix) (*Server, error) {
	s := &Server{path: path, blocks: ipam.DefaultBlocks(), exclude: exclude}
	s.st.Nodes = map[string]*node{}
	if b, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(b, &s.st); err != nil {
			return nil, fmt.Errorf("durum dosyası okunamadı: %w", err)
		}
		if s.st.Nodes == nil {
			s.st.Nodes = map[string]*node{}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if authKey != "" {
		s.st.AuthKey = authKey
	}
	if s.st.AuthKey == "" {
		s.st.AuthKey = "pnk-" + randHex(16)
	}
	if s.st.AdminKey == "" {
		s.st.AdminKey = "pna-" + randHex(16)
	}
	for _, n := range s.st.Nodes { // eski biçimden kalan kayıtlar: numara ve blok ver
		if n.Index == 0 {
			idx, err := ipam.FreeIndex(s.usedIndexesLocked())
			if err != nil {
				return nil, err
			}
			n.Index = idx
			log.Printf("%s: eski kayıt, numara %d verildi", n.Name, idx)
		}
		s.fixNodeLocked(n)
	}
	return s, s.save()
}

func (s *Server) AuthKey() string  { return s.st.AuthKey }
func (s *Server) AdminKey() string { return s.st.AdminKey }

func (s *Server) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("POST /api/register", s.handleRegister)
	m.HandleFunc("POST /api/netmap", s.auth(s.handleNetMap))
	m.HandleFunc("POST /api/setipblock", s.auth(s.handleSetIPBlock))
	s.adminRoutes(m)
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })
	return m
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req api.RegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "geçersiz istek")
		return
	}
	if req.AuthKey != s.st.AuthKey {
		writeErr(w, 401, "geçersiz auth key")
		return
	}
	if len(req.PublicKey) != 44 || req.Name == "" {
		writeErr(w, 400, "name ve public_key gerekli")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.st.Nodes[req.PublicKey]
	if !ok {
		idx, err := ipam.FreeIndex(s.usedIndexesLocked())
		if err != nil {
			writeErr(w, 503, err.Error())
			return
		}
		n = &node{PublicKey: req.PublicKey, Index: idx, Token: "pnt-" + randHex(24), Created: time.Now()}
		s.st.Nodes[req.PublicKey] = n
	}
	n.Name = req.Name
	n.Endpoint = req.Endpoint
	n.LocalPrefixes = req.LocalPrefixes
	n.LastSeen = time.Now()
	s.fixNodeLocked(n)
	if !ok {
		log.Printf("yeni cihaz: %s, numara %d, blok %s", n.Name, n.Index, n.Block)
	}
	if err := s.save(); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, api.RegisterResponse{Network: api.NetworkName, Token: n.Token, Self: viewOf(n, n)})
}

func (s *Server) handleNetMap(w http.ResponseWriter, r *http.Request, n *node) {
	var req api.NetMapRequest
	json.NewDecoder(r.Body).Decode(&req) // gövde boş olabilir (ör. `pronet status`)
	s.mu.Lock()
	defer s.mu.Unlock()
	n.LastSeen = time.Now()
	if _, err := netip.ParseAddrPort(req.Endpoint); err == nil {
		n.Endpoint = req.Endpoint
	}
	if req.LocalPrefixes != nil && !samePrefixes(n.LocalPrefixes, req.LocalPrefixes) {
		n.LocalPrefixes = req.LocalPrefixes
		if s.fixNodeLocked(n) {
			s.save()
		}
	}
	nm := api.NetMap{Network: api.NetworkName, Self: viewOf(n, n), Peers: []api.Peer{}}
	for _, o := range s.st.Nodes {
		if o != n {
			nm.Peers = append(nm.Peers, viewOf(n, o))
		}
	}
	sort.Slice(nm.Peers, func(i, j int) bool { return nm.Peers[i].Index < nm.Peers[j].Index })
	writeJSON(w, nm)
}

func (s *Server) handleSetIPBlock(w http.ResponseWriter, r *http.Request, n *node) {
	var req api.SetIPBlockRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "geçersiz istek")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.setBlockLocked(n, req.Block); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, viewOf(n, n))
}

// setBlockLocked, cihazın görünüm bloğunu değiştirir. Blok yalnızca bu cihazı etkiler.
// "auto" verilirse varsayılan (ilk çakışmayan) bloğa döner.
func (s *Server) setBlockLocked(n *node, raw string) error {
	if strings.EqualFold(strings.TrimSpace(raw), "auto") {
		n.BlockManual = false
		n.Block = netip.Prefix{}
		s.fixNodeLocked(n)
		return s.save()
	}
	block, err := ipam.ParseBlock(raw)
	if err != nil {
		return err
	}
	if ipam.OverlapsAny(block, n.LocalPrefixes) {
		return fmt.Errorf("%s bu cihazın yerel ağıyla çakışıyor", block)
	}
	log.Printf("%s: blok %s -> %s", n.Name, n.Block, block)
	n.Block, n.BlockManual = block, true
	return s.save()
}

// fixNodeLocked, bloğu olmayan ya da bloğu kendi yerel ağıyla çakışan cihaza
// varsayılan sıradaki ilk uygun bloğu verir. Değişiklik olduysa true döner.
func (s *Server) fixNodeLocked(n *node) bool {
	ex := append(append([]netip.Prefix{}, s.exclude...), n.LocalPrefixes...)
	if n.Block.IsValid() && !ipam.OverlapsAny(n.Block, n.LocalPrefixes) {
		return false
	}
	b, err := ipam.FirstBlock(s.blocks, ex)
	if err != nil {
		log.Printf("%s: uygun blok yok: %v", n.Name, err)
		return false
	}
	if n.Block.IsValid() {
		log.Printf("%s: blok %s yerel ağla çakışıyor -> %s", n.Name, n.Block, b)
	}
	n.Block, n.BlockManual = b, false
	return true
}

func (s *Server) auth(h func(http.ResponseWriter, *http.Request, *node)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		s.mu.Lock()
		var found *node
		for _, n := range s.st.Nodes {
			if tok != "" && n.Token == tok {
				found = n
				break
			}
		}
		s.mu.Unlock()
		if found == nil {
			writeErr(w, 401, "yetkisiz")
			return
		}
		h(w, r, found)
	}
}

func (s *Server) usedIndexesLocked() map[int]bool {
	u := make(map[int]bool, len(s.st.Nodes))
	for _, n := range s.st.Nodes {
		u[n.Index] = true
	}
	return u
}

func samePrefixes(a, b []netip.Prefix) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (s *Server) save() error {
	b, err := json.MarshalIndent(s.st, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// viewOf, o cihazını viewer cihazının bloğundan görüldüğü haliyle döndürür.
func viewOf(viewer, o *node) api.Peer {
	return api.Peer{Name: o.Name, PublicKey: o.PublicKey, Index: o.Index, Block: o.Block,
		IP: ipam.Addr(viewer.Block, o.Index), Endpoint: o.Endpoint,
		LastSeen: o.LastSeen, Online: time.Since(o.LastSeen) < api.OnlineAfter}
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(api.Error{Error: msg})
}
