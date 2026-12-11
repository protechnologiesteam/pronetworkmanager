package server

import (
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"pronetworkmanager/internal/api"
)

const loginTTL = 10 * time.Minute

// login, tarayıcıda tamamlanmayı bekleyen bir giriştir. Linkteki kod (credit) sayfayı
// açar; sonucu almak için ayrıca yalnızca başlatan cihazın bildiği sır gerekir.
type login struct {
	credit     string
	secretHash string
	kind       string
	device     *api.DeviceInfo
	expires    time.Time
	code       string        // eşleşme kodu (ör. "K7P-2XQ")
	tries      int           // yanlış kod denemeleri
	done       chan struct{} // tamamlanınca kapatılır
	result     *api.LoginPollResponse
}

//go:embed login.html
var loginPage []byte

func (s *Server) loginURL(kind, credit string) string {
	return s.opt.WebURL + "/login/" + kind + "/" + credit
}

// handleLoginStart: uygulama (app) ya da cihaz (network) girişi başlatır.
func (s *Server) handleLoginStart(w http.ResponseWriter, r *http.Request) {
	if !s.limiter.allow(clientIP(r)) {
		writeErr(w, 429, "çok fazla deneme; biraz bekleyin")
		return
	}
	var req api.LoginStartRequest
	if !decode(w, r, &req) {
		return
	}
	switch req.Kind {
	case api.LoginApp:
		req.Device = nil
	case api.LoginNetwork:
		if req.Device == nil || len(req.Device.PublicKey) != 44 {
			writeErr(w, 400, "cihaz bilgisi gerekli")
			return
		}
	default:
		writeErr(w, 400, "geçersiz giriş türü")
		return
	}
	secret := "pns-" + randHex(24)
	l := &login{credit: randHex(16), secretHash: hashToken(secret), kind: req.Kind, device: req.Device,
		code: pairCode(), expires: time.Now().Add(loginTTL), done: make(chan struct{})}
	s.mu.Lock()
	for k, o := range s.logins { // süresi dolanları temizle
		if time.Now().After(o.expires.Add(time.Minute)) {
			delete(s.logins, k)
		}
	}
	if len(s.logins) > 1000 {
		s.mu.Unlock()
		writeErr(w, 503, "çok fazla bekleyen giriş")
		return
	}
	s.logins[l.credit] = l
	s.mu.Unlock()
	writeJSON(w, api.LoginStartResponse{URL: s.loginURL(req.Kind, l.credit), Secret: secret, Code: l.code, Expires: l.expires})
}

// handleLoginPoll: giriş tamamlanana kadar (en fazla LongPollTimeout) bekler.
func (s *Server) handleLoginPoll(w http.ResponseWriter, r *http.Request) {
	var req api.LoginPollRequest
	if !decode(w, r, &req) {
		return
	}
	credit := req.URL[strings.LastIndex(req.URL, "/")+1:]
	s.mu.Lock()
	l := s.logins[credit]
	s.mu.Unlock()
	if l == nil || l.secretHash != hashToken(req.Secret) {
		writeJSON(w, api.LoginPollResponse{Status: "expired"})
		return
	}
	t := time.NewTimer(api.LongPollTimeout)
	defer t.Stop()
	select {
	case <-l.done:
		s.mu.Lock()
		mine := s.logins[credit] == l
		delete(s.logins, credit) // sonuç yalnızca bir kez verilir
		s.mu.Unlock()
		if !mine {
			writeJSON(w, api.LoginPollResponse{Status: "expired"})
			return
		}
		writeJSON(w, l.result)
	case <-time.After(time.Until(l.expires)):
		writeJSON(w, api.LoginPollResponse{Status: "expired"})
	case <-t.C:
		writeJSON(w, api.LoginPollResponse{Status: "pending"})
	case <-r.Context().Done():
	}
}

// --- Giriş sayfaları (pnm.protechnologies.com.tr) ---

func (s *Server) webRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /login/{kind}/{credit}", s.handleLoginPage)
	m.HandleFunc("POST /login/api/session", s.handleWebSession)
	m.HandleFunc("POST /login/api/approve", s.handleWebApprove)
	m.HandleFunc("POST /login/api/reset", s.handlePasswordReset)
	m.HandleFunc("POST /login/api/verify", s.handleSendVerification)
	m.HandleFunc("GET /auth/action", s.handleActionPage)
}

// pendingLogin, sayfadan gelen kodu doğrular: geçerli, tamamlanmamış ve türü uyuşan giriş.
func (s *Server) pendingLogin(kind, credit string) *login {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.logins[credit]
	if l == nil || (kind != "" && l.kind != kind) || time.Now().After(l.expires) || l.result != nil {
		return nil
	}
	return l
}

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if s.pendingLogin(r.PathValue("kind"), r.PathValue("credit")) == nil {
		notFound(w, r) // geçersiz, kullanılmış ya da süresi dolmuş link
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer") // linkteki kod başka sitelere sızmasın
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	w.Write(loginPage)
}

type webReq struct {
	Credit     string   `json:"credit"`
	IDToken    string   `json:"id_token"`
	NetworkID  string   `json:"network_id,omitempty"`
	NewNetwork string   `json:"new_network,omitempty"`
	Accept     []string `json:"accept,omitempty"` // kabul edilen davetlerin ağ kimlikleri
	Code       string   `json:"code,omitempty"`   // uygulamada görünen eşleşme kodu
}

type webSession struct {
	Kind       string `json:"kind"`
	DeviceName string `json:"device_name,omitempty"`
	api.Me
}

// webUser: sayfanın gönderdiği Firebase ID token'ını doğrular, kullanıcıyı bulur/oluşturur.
func (s *Server) webUser(w http.ResponseWriter, r *http.Request) (*webReq, *login, *user) {
	if !s.limiter.allow(clientIP(r)) {
		writeErr(w, 429, "çok fazla deneme; biraz bekleyin")
		return nil, nil, nil
	}
	var req webReq
	if !decode(w, r, &req) {
		return nil, nil, nil
	}
	l := s.pendingLogin("", req.Credit)
	if l == nil {
		writeErr(w, 410, "bu giriş linkinin süresi dolmuş; uygulamadan yeniden başlatın")
		return nil, nil, nil
	}
	if s.opt.Verifier == nil {
		writeErr(w, 503, "giriş şu an kullanılamıyor")
		return nil, nil, nil
	}
	id, err := s.opt.Verifier.Verify(r.Context(), req.IDToken)
	if err != nil {
		log.Printf("giriş reddedildi: %v", err)
		writeErr(w, 401, "giriş doğrulanamadı")
		return nil, nil, nil
	}
	s.mu.Lock()
	u, err := s.ensureUserLocked(id)
	s.mu.Unlock()
	if err != nil {
		writeErr(w, 403, err.Error())
		return nil, nil, nil
	}
	return &req, l, u
}

func (s *Server) handleWebSession(w http.ResponseWriter, r *http.Request) {
	_, l, u := s.webUser(w, r)
	if u == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := webSession{Kind: l.kind, Me: s.meLocked(u)}
	if l.device != nil {
		out.DeviceName = cleanName(l.device.Name)
	}
	writeJSON(w, out)
}

// handleWebApprove: kullanıcı sayfada onaylar. Davetleri kabul eder, gerekirse ilk ağını
// açar; app girişinde uygulama anahtarı, network girişinde cihaz anahtarı üretir.
func (s *Server) handleWebApprove(w http.ResponseWriter, r *http.Request) {
	req, l, u := s.webUser(w, r)
	if u == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if l.result != nil || s.logins[l.credit] != l {
		writeErr(w, 410, "bu giriş zaten tamamlandı")
		return
	}
	// Eşleşme kodu: linki başkası başlatıp size göndermişse kodu bilemezsiniz;
	// kod yalnızca girişi kendi uygulamanızda başlattıysanız ekranınızdadır.
	if subtle.ConstantTimeCompare([]byte(normCode(req.Code)), []byte(normCode(l.code))) != 1 {
		l.tries++
		if l.tries >= 5 {
			delete(s.logins, l.credit)
			writeErr(w, 410, "çok fazla yanlış kod; girişi uygulamadan yeniden başlatın")
			return
		}
		writeErr(w, 403, "kod uygulamadakiyle aynı değil")
		return
	}
	// Önce her şeyi doğrula, sonra uygula (yarıda kalan değişiklik olmasın).
	member := map[string]bool{}
	for _, n := range s.networksOfLocked(u) {
		member[n.ID] = true
	}
	for _, id := range req.Accept {
		nw := s.st.Networks[id]
		if nw == nil || nw.Invites[u.Email] == nil || time.Now().After(nw.Invites[u.Email].Expires) {
			writeErr(w, 400, "bu ağa geçerli bir davetiniz yok")
			return
		}
		member[id] = true
	}
	newName := cleanName(req.NewNetwork)
	if newName == "" && len(member) == 0 {
		writeErr(w, 400, "ağınızın adını girin")
		return
	}
	if l.kind == api.LoginNetwork && newName == "" && !member[req.NetworkID] {
		writeErr(w, 400, "cihazın ekleneceği ağı seçin")
		return
	}
	if l.kind == api.LoginNetwork {
		if n := s.st.Nodes[l.device.PublicKey]; n != nil && n.Owner != u.ID {
			writeErr(w, 403, "bu cihaz başka bir kullanıcıya ait")
			return
		}
	}
	for _, id := range req.Accept {
		if err := s.acceptInviteLocked(u, id); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	netID := req.NetworkID
	if newName != "" && s.nameTakenLocked(newName, "") {
		writeErr(w, 409, errNameTaken)
		return
	}
	if newName != "" {
		netID = s.createNetworkLocked(u, newName).ID
	}
	res := &api.LoginPollResponse{Status: "done"}
	switch l.kind {
	case api.LoginApp:
		tok := "pnu-" + randHex(24)
		s.st.UserTokens[hashToken(tok)] = u.ID
		res.UserToken = tok
		log.Printf("%s uygulamaya giriş yaptı", u.Email)
	case api.LoginNetwork:
		nw := s.st.Networks[netID]
		if nw == nil || nw.Members[u.ID] == "" {
			writeErr(w, 400, "cihazın ekleneceği ağı seçin")
			return
		}
		n, tok, err := s.addNodeLocked(nw.ID, u.ID, l.device)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		self := viewOf(n, n)
		res.DeviceToken, res.Network, res.Self = tok, nw.Name, &self
	}
	if err := s.save(); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	l.result = res
	close(l.done)
	writeJSON(w, map[string]string{"network": res.Network})
}

// --- yardımcılar ---

const codeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789" // karışan karakterler (0/O, 1/I) yok

// pairCode: 6 karakterlik eşleşme kodu, okunaklı olsun diye "ABC-123" biçiminde.
func pairCode() string {
	b := make([]byte, 6)
	rand.Read(b)
	for i := range b {
		b[i] = codeAlphabet[int(b[i])%len(codeAlphabet)]
	}
	return string(b[:3]) + "-" + string(b[3:])
}

func normCode(c string) string {
	c = strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(c))
	return strings.NewReplacer("O", "0", "I", "1").Replace(c)
}

// clientIP: istek aynı makinedeki cloudflared'den geliyorsa gerçek istemci adresi
// CF-Connecting-IP başlığındadır. Başka yerden gelen isteklerde başlığa güvenilmez
// (yoksa herkes her istekte farklı bir IP yazıp sınırı atlatabilirdi).
func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		h = r.RemoteAddr
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		if cf := r.Header.Get("CF-Connecting-IP"); cf != "" {
			return cf
		}
	}
	return h
}

// rateLimiter: IP başına dakikada en fazla 30 giriş isteği.
type rateLimiter struct {
	mu   sync.Mutex
	seen map[string]*bucket
}

type bucket struct {
	start time.Time
	n     int
}

func newRateLimiter() *rateLimiter { return &rateLimiter{seen: map[string]*bucket{}} }

func (l *rateLimiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if len(l.seen) > 10000 { // yalnızca süresi dolanları at; sayaçlar toptan sıfırlanmaz
		for k, b := range l.seen {
			if now.Sub(b.start) > time.Minute {
				delete(l.seen, k)
			}
		}
		if len(l.seen) > 50000 {
			return false
		}
	}
	b := l.seen[ip]
	if b == nil || now.Sub(b.start) > time.Minute {
		b = &bucket{start: now}
		l.seen[ip] = b
	}
	b.n++
	return b.n <= 30
}
