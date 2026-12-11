// Package server, Pro Network Manager koordinasyon sunucusudur: hesaplar ve ağlar,
// cihaz kaydı, numara ve görünüm bloğu dağıtımı, anahtar/uç nokta (netmap) dağıtımı
// ve gerektiğinde relay. Doğrudan bağlanabilen cihazların trafiği buradan geçmez.
package server

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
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
	Network       string         `json:"network"` // ağ kimliği
	Owner         string         `json:"owner"`   // sahibinin kullanıcı kimliği
	Index         int            `json:"index"`   // ağ içinde 1..254
	Block         netip.Prefix   `json:"block"`
	BlockManual   bool           `json:"block_manual"` // setipblock ile elle seçildi
	Endpoint      string         `json:"endpoint"`
	Endpoints     []string       `json:"endpoints,omitempty"`
	TokenHash     string         `json:"token_hash"`      // cihaz anahtarının SHA-256'sı
	Token         string         `json:"token,omitempty"` // eski biçim; açılışta hash'e çevrilir
	LocalPrefixes []netip.Prefix `json:"local_prefixes,omitempty"`
	Exit          bool           `json:"exit,omitempty"` // VPN sunucusu (çıkış noktası)
	Created       time.Time      `json:"created"`
	LastSeen      time.Time      `json:"last_seen"`
}

type user struct {
	ID      string    `json:"id"` // Firebase uid
	Email   string    `json:"email"`
	Name    string    `json:"name"`
	Created time.Time `json:"created"`
}

type network struct {
	ID      string             `json:"id"`
	Name    string             `json:"name"`
	Owner   string             `json:"owner"`
	Created time.Time          `json:"created"`
	Members map[string]string  `json:"members"` // kullanıcı kimliği -> rol
	Invites map[string]*invite `json:"invites"` // e-posta -> davet
}

type invite struct {
	Role    string    `json:"role"`
	By      string    `json:"by"` // davet edenin kullanıcı kimliği
	Expires time.Time `json:"expires"`
}

type state struct {
	Users      map[string]*user    `json:"users"`
	Networks   map[string]*network `json:"networks"`
	Nodes      map[string]*node    `json:"nodes"`       // public key -> node
	UserTokens map[string]string   `json:"user_tokens"` // uygulama anahtarının SHA-256'sı -> kullanıcı
	// Eski sürümden kalanlar (okunur, sonra silinir).
	AuthKey  string `json:"auth_key,omitempty"`
	AdminKey string `json:"admin_key,omitempty"`
}

// Options, sunucunun ayarlarıdır.
type Options struct {
	Exclude  []netip.Prefix // hiçbir cihazın varsayılan bloğu olmayacak bloklar
	Owner    string         // bu e-postayla ilk giriş yapan, hesapsız eski cihazların ağının (ProNet) sahibi olur
	WebURL   string         // giriş sayfalarının adresi, ör. https://pnm.protechnologies.com.tr
	Verifier TokenVerifier  // Firebase ID token doğrulayıcı
	Mail     MailConfig     // boşsa e-postaları Firebase kendisi gönderir, davet e-postası gitmez
}

const (
	inviteTTL     = 7 * 24 * time.Hour
	legacyNetName = "ProNet"
)

type Server struct {
	mu       sync.Mutex
	path     string
	st       state
	opt      Options
	webHost  string
	blocks   []netip.Prefix
	relay    relayHub
	version  uint64        // ağ görünümü sürümü; her değişiklikte artar
	changed  chan struct{} // sürüm artınca kapatılır (long-poll uyandırma)
	logins   map[string]*login
	limiter  *rateLimiter
	mail     *mailer
	mailGate mailGate
}

func New(path string, opt Options) (*Server, error) {
	opt.WebURL = strings.TrimRight(opt.WebURL, "/")
	s := &Server{path: path, opt: opt, blocks: ipam.DefaultBlocks(), logins: map[string]*login{}, limiter: newRateLimiter()}
	m, err := newMailer(opt.Mail, opt.WebURL)
	if err != nil {
		return nil, err
	}
	s.mail = m
	if u, err := url.Parse(opt.WebURL); err == nil {
		s.webHost = strings.ToLower(u.Hostname())
	}
	if b, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(b, &s.st); err != nil {
			return nil, fmt.Errorf("durum dosyası okunamadı: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if s.st.Nodes == nil {
		s.st.Nodes = map[string]*node{}
	}
	if s.st.Users == nil {
		s.st.Users = map[string]*user{}
	}
	if s.st.Networks == nil {
		s.st.Networks = map[string]*network{}
	}
	if s.st.UserTokens == nil {
		s.st.UserTokens = map[string]string{}
	}
	if s.st.AuthKey != "" || s.st.AdminKey != "" {
		log.Printf("eski auth key ve yönetici anahtarı kaldırıldı (artık hesapla giriş yapılıyor)")
		s.st.AuthKey, s.st.AdminKey = "", ""
	}
	for _, n := range s.st.Nodes {
		if n.Token != "" { // eski biçim: anahtarı yalnızca hash olarak sakla
			n.TokenHash, n.Token = hashToken(n.Token), ""
		}
		if n.Index == 0 {
			idx, err := ipam.FreeIndex(s.usedIndexesLocked(n.Network))
			if err != nil {
				return nil, err
			}
			n.Index = idx
			log.Printf("%s: eski kayıt, numara %d verildi", n.Name, idx)
		}
		s.fixNodeLocked(n)
	}
	if c := s.legacyNodesLocked(); c > 0 {
		if opt.Owner != "" {
			log.Printf("hesapsız %d cihaz var; %s ile ilk giriş yapan kişinin %q ağına bağlanacak", c, opt.Owner, legacyNetName)
		} else {
			log.Printf("UYARI: hesapsız %d cihaz var; sahiplenmek için sunucuyu --owner <e-posta> ile başlatın", c)
		}
	}
	if opt.Verifier == nil {
		log.Printf("UYARI: Firebase doğrulayıcı yok; giriş yapılamaz")
	}
	return s, s.save()
}

// Handler: giriş sayfalarının adresine (WebURL) gelen istekler giriş sayfalarına,
// diğerleri API'ye gider. İkisinde de bilinmeyen her yol Pro Technologies 404 sayfasıdır.
func (s *Server) Handler() http.Handler {
	apiMux := http.NewServeMux()
	apiMux.HandleFunc("POST /api/login/start", s.handleLoginStart)
	apiMux.HandleFunc("POST /api/login/poll", s.handleLoginPoll)
	apiMux.HandleFunc("POST /api/netmap", s.auth(s.handleNetMap))
	apiMux.HandleFunc("POST /api/setipblock", s.auth(s.handleSetIPBlock))
	apiMux.HandleFunc("POST /api/logout", s.auth(s.handleDeviceLogout))
	apiMux.HandleFunc("POST /api/exit", s.auth(s.handleSetExit))
	apiMux.HandleFunc("GET /api/relay", s.auth(s.handleRelay))
	s.accountRoutes(apiMux)
	apiMux.HandleFunc("/", notFound)

	webMux := http.NewServeMux()
	s.webRoutes(webMux)
	webMux.HandleFunc("/", notFound)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.ToLower(r.Host)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if s.webHost != "" && host == s.webHost {
			webMux.ServeHTTP(w, r)
			return
		}
		apiMux.ServeHTTP(w, r)
	})
}

// addNodeLocked, bir cihazı (yoksa oluşturup) ağa ve sahibine bağlar, yeni cihaz anahtarı verir.
func (s *Server) addNodeLocked(netID, owner string, d *api.DeviceInfo) (*node, string, error) {
	if len(d.PublicKey) != 44 {
		return nil, "", errors.New("geçersiz public key")
	}
	name := cleanName(d.Name)
	if name == "" {
		name = "cihaz"
	}
	n, ok := s.st.Nodes[d.PublicKey]
	if ok && n.Owner != owner {
		// Başkasının cihazı: yalnızca aynı ağın yöneticisi yeniden kaydedebilir; başka
		// ağdaki bir cihaz kimse tarafından kendi ağına çekilemez.
		nw := s.st.Networks[netID]
		if n.Network != netID || nw == nil || roleRank(nw.Members[owner]) < roleRank(api.RoleAdmin) {
			return nil, "", errors.New("bu cihaz başka bir kullanıcıya ait")
		}
	}
	if ok && n.Network != netID { // başka ağdaydı: o ağdan çıkıp bu ağa yeni numarayla katılır
		delete(s.st.Nodes, d.PublicKey)
		ok = false
	}
	if !ok {
		idx, err := ipam.FreeIndex(s.usedIndexesLocked(netID))
		if err != nil {
			return nil, "", err
		}
		n = &node{PublicKey: d.PublicKey, Network: netID, Index: idx, Created: time.Now()}
		s.st.Nodes[d.PublicKey] = n
	}
	tok := "pnt-" + randHex(24)
	n.Owner, n.Name, n.TokenHash = owner, name, hashToken(tok)
	if _, err := netip.ParseAddrPort(d.Endpoint); err == nil {
		n.Endpoint = d.Endpoint
	}
	n.LocalPrefixes = d.LocalPrefixes
	n.LastSeen = time.Now()
	s.fixNodeLocked(n)
	log.Printf("cihaz eklendi: %s -> %s, numara %d, blok %s", n.Name, s.netName(netID), n.Index, n.Block)
	return n, tok, s.save()
}

func (s *Server) netName(id string) string {
	if nw := s.st.Networks[id]; nw != nil {
		return nw.Name
	}
	return legacyNetName
}

func (s *Server) handleNetMap(w http.ResponseWriter, r *http.Request, n *node) {
	var req api.NetMapRequest
	json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req) // gövde boş olabilir (ör. `pronet status`)
	if len(req.LocalPrefixes) > 32 {
		req.LocalPrefixes = req.LocalPrefixes[:32]
	}
	s.mu.Lock()
	if time.Since(n.LastSeen) >= api.OnlineAfter {
		s.bumpLocked() // cihaz yeniden çevrimiçi: eşler hemen öğrensin
	}
	n.LastSeen = time.Now()
	if _, err := netip.ParseAddrPort(req.Endpoint); err == nil && req.Endpoint != n.Endpoint {
		n.Endpoint = req.Endpoint
		s.bumpLocked()
	}
	if len(req.Endpoints) > 0 {
		var eps []string
		for _, e := range req.Endpoints {
			if _, err := netip.ParseAddrPort(e); err == nil && len(eps) < 8 {
				eps = append(eps, e)
			}
		}
		if strings.Join(eps, ",") != strings.Join(n.Endpoints, ",") {
			n.Endpoints = eps
			s.bumpLocked()
		}
	}
	if req.LocalPrefixes != nil && !samePrefixes(n.LocalPrefixes, req.LocalPrefixes) {
		n.LocalPrefixes = req.LocalPrefixes
		if s.fixNodeLocked(n) {
			s.save()
		}
	}
	// Long-poll: istemcinin bildiği sürüm güncelse bir değişiklik olana (ya da süre dolana) kadar bekle.
	if req.Wait && req.Version == s.version {
		ch := s.changed
		s.mu.Unlock()
		t := time.NewTimer(api.LongPollTimeout)
		select {
		case <-ch:
		case <-t.C:
		case <-r.Context().Done():
		}
		t.Stop()
		s.mu.Lock()
		if s.st.Nodes[n.PublicKey] != n { // beklerken ağdan çıkarıldı
			s.mu.Unlock()
			writeErr(w, 401, "yetkisiz")
			return
		}
		n.LastSeen = time.Now()
	}
	nm := api.NetMap{Network: s.netName(n.Network), NetworkID: n.Network, Version: s.version, Self: viewOf(n, n), Peers: []api.Peer{}}
	for _, o := range s.st.Nodes {
		if o != n && o.Network == n.Network { // yalnızca aynı ağ
			nm.Peers = append(nm.Peers, viewOf(n, o))
		}
	}
	s.mu.Unlock()
	sort.Slice(nm.Peers, func(i, j int) bool { return nm.Peers[i].Index < nm.Peers[j].Index })
	writeJSON(w, nm)
}

// bumpLocked, ağ değiştiğinde sürümü artırır ve bekleyen long-poll isteklerini uyandırır.
func (s *Server) bumpLocked() {
	s.version++
	if s.changed != nil {
		close(s.changed)
	}
	s.changed = make(chan struct{})
}

func (s *Server) handleSetIPBlock(w http.ResponseWriter, r *http.Request, n *node) {
	var req api.SetIPBlockRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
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

// handleSetExit: cihaz kendini VPN sunucusu yapar ya da bunu kapatır.
func (s *Server) handleSetExit(w http.ResponseWriter, r *http.Request, n *node) {
	var req api.ExitRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		writeErr(w, 400, "geçersiz istek")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.setExitLocked(n, req.Enabled)
	writeJSON(w, viewOf(n, n))
}

func (s *Server) setExitLocked(n *node, on bool) {
	if n.Exit == on {
		return
	}
	n.Exit = on
	log.Printf("%s: VPN sunucusu %v", n.Name, map[bool]string{true: "açıldı", false: "kapatıldı"}[on])
	s.save()
}

// handleDeviceLogout: cihaz kendini ağdan çıkarır (çıkış yap).
func (s *Server) handleDeviceLogout(w http.ResponseWriter, _ *http.Request, n *node) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.st.Nodes, n.PublicKey)
	log.Printf("%s (numara %d) çıkış yaptı", n.Name, n.Index)
	if err := s.save(); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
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
	ex := append(append([]netip.Prefix{}, s.opt.Exclude...), n.LocalPrefixes...)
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

// auth: cihaz anahtarı (Bearer pnt-…) ile kimlik doğrulama.
func (s *Server) auth(h func(http.ResponseWriter, *http.Request, *node)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		var found *node
		if strings.HasPrefix(tok, "pnt-") {
			hash := hashToken(tok)
			s.mu.Lock()
			for _, n := range s.st.Nodes {
				if n.TokenHash == hash {
					found = n
					break
				}
			}
			s.mu.Unlock()
		}
		if found == nil {
			writeErr(w, 401, "yetkisiz")
			return
		}
		h(w, r, found)
	}
}

func (s *Server) usedIndexesLocked(netID string) map[int]bool {
	u := map[int]bool{}
	for _, n := range s.st.Nodes {
		if n.Network == netID {
			u[n.Index] = true
		}
	}
	return u
}

func (s *Server) legacyNodesLocked() int {
	c := 0
	for _, n := range s.st.Nodes {
		if s.st.Networks[n.Network] == nil {
			c++
		}
	}
	return c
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
	s.bumpLocked() // kalıcı her değişiklik ağ görünümünü de değiştirir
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
		IP: ipam.Addr(viewer.Block, o.Index), Endpoint: o.Endpoint, Endpoints: o.Endpoints,
		Exit: o.Exit, LastSeen: o.LastSeen, Online: time.Since(o.LastSeen) < api.OnlineAfter}
}

func hashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

// cleanName, kullanıcıdan gelen adı kırpar ve kontrol karakterlerini atar.
func cleanName(s string) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, s))
	if r := []rune(s); len(r) > 48 {
		s = string(r[:48])
	}
	return s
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
