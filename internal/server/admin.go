package server

import (
	"crypto/subtle"
	"encoding/json"
	"log"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"

	"pronetworkmanager/internal/api"
	"pronetworkmanager/internal/ipam"
)

// AdminNode, yönetim arayüzüne (masaüstü uygulaması) verilen cihaz bilgisidir.
type AdminNode struct {
	api.Peer
	LocalPrefixes []netip.Prefix `json:"local_prefixes"`
	Created       time.Time      `json:"created"`
	BlockManual   bool           `json:"block_manual"`
}

type AdminOverview struct {
	Network    string      `json:"network"`
	AuthKey    string      `json:"auth_key"`
	ServerTime time.Time   `json:"server_time"`
	Nodes      []AdminNode `json:"nodes"`
	NextIndex  int         `json:"next_index"` // 0: ağ dolu
}

func (s *Server) adminRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/admin/overview", s.admin(s.handleOverview))
	m.HandleFunc("POST /api/admin/node/setipblock", s.admin(s.handleAdminSetIPBlock))
	m.HandleFunc("POST /api/admin/node/rename", s.admin(s.handleAdminRename))
	m.HandleFunc("DELETE /api/admin/node", s.admin(s.handleAdminDelete))
}

func (s *Server) admin(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(tok), []byte(s.st.AdminKey)) != 1 {
			writeErr(w, 401, "geçersiz yönetici anahtarı")
			return
		}
		h(w, r)
	}
}

func (s *Server) handleOverview(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ov := AdminOverview{Network: api.NetworkName, AuthKey: s.st.AuthKey, ServerTime: time.Now(), Nodes: []AdminNode{}}
	for _, n := range s.st.Nodes {
		ov.Nodes = append(ov.Nodes, AdminNode{Peer: viewOf(n, n), LocalPrefixes: n.LocalPrefixes, Created: n.Created, BlockManual: n.BlockManual})
	}
	sort.Slice(ov.Nodes, func(i, j int) bool { return ov.Nodes[i].Index < ov.Nodes[j].Index })
	ov.NextIndex, _ = ipam.FreeIndex(s.usedIndexesLocked())
	writeJSON(w, ov)
}

type adminNodeReq struct {
	PublicKey string `json:"public_key"`
	Block     string `json:"block,omitempty"`
	Name      string `json:"name,omitempty"`
}

func (s *Server) readNodeReq(w http.ResponseWriter, r *http.Request) (*adminNodeReq, *node) {
	var req adminNodeReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "geçersiz istek")
		return nil, nil
	}
	n := s.st.Nodes[req.PublicKey]
	if n == nil {
		writeErr(w, 404, "cihaz bulunamadı")
		return nil, nil
	}
	return &req, n
}

func (s *Server) handleAdminSetIPBlock(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	req, n := s.readNodeReq(w, r)
	if n == nil {
		return
	}
	if err := s.setBlockLocked(n, req.Block); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, viewOf(n, n))
}

func (s *Server) handleAdminRename(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	req, n := s.readNodeReq(w, r)
	if n == nil {
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 63 {
		writeErr(w, 400, "ad 1-63 karakter olmalı")
		return
	}
	n.Name = name
	if err := s.save(); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, viewOf(n, n))
}

func (s *Server) handleAdminDelete(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, n := s.readNodeReq(w, r)
	if n == nil {
		return
	}
	delete(s.st.Nodes, n.PublicKey)
	log.Printf("%s (numara %d) ağdan çıkarıldı", n.Name, n.Index)
	if err := s.save(); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}
