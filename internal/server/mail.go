package server

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// MailConfig: e-postaları (doğrulama, şifre sıfırlama, davet) sunucu Brevo ile gönderir.
// Firebase'in tek kullanımlık linkleri servis hesabıyla üretilir ve bizim sayfamıza yönlenir.
type MailConfig struct {
	BrevoKeyFile       string // Brevo API anahtarının bulunduğu dosya
	ServiceAccountFile string // Firebase servis hesabı JSON dosyası
	FromEmail          string // Brevo'da doğrulanmış gönderen adresi
	FromName           string
	DownloadURL        string // davet e-postasındaki indirme bağlantısı
}

type mailer struct {
	cfg      MailConfig
	brevoKey string
	ga       *googleAdmin
	hc       *http.Client
	brevoURL string
	webURL   string
}

func newMailer(cfg MailConfig, webURL string) (*mailer, error) {
	if cfg.BrevoKeyFile == "" {
		return nil, nil // e-posta kapalı: sayfa Firebase'in kendi e-postalarını kullanır
	}
	b, err := os.ReadFile(cfg.BrevoKeyFile)
	if err != nil {
		return nil, fmt.Errorf("Brevo anahtarı okunamadı: %w", err)
	}
	if cfg.FromEmail == "" {
		return nil, errors.New("gönderen e-posta adresi (--mail-from) gerekli")
	}
	m := &mailer{cfg: cfg, brevoKey: strings.TrimSpace(string(b)), hc: &http.Client{Timeout: 15 * time.Second},
		brevoURL: "https://api.brevo.com/v3/smtp/email", webURL: webURL}
	if cfg.ServiceAccountFile != "" {
		if m.ga, err = loadGoogleAdmin(cfg.ServiceAccountFile, m.hc); err != nil {
			return nil, err
		}
	}
	return m, nil
}

func (m *mailer) send(ctx context.Context, to, subject, htmlBody, text string) error {
	body, _ := json.Marshal(map[string]any{
		"sender":      map[string]string{"email": m.cfg.FromEmail, "name": m.cfg.FromName},
		"to":          []map[string]string{{"email": to}},
		"subject":     subject,
		"htmlContent": htmlBody,
		"textContent": text,
		"headers":     map[string]string{"X-Mailin-Tag": "pronetworkmanager"},
	})
	req, _ := http.NewRequestWithContext(ctx, "POST", m.brevoURL, bytes.NewReader(body))
	req.Header.Set("api-key", m.brevoKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := m.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("Brevo HTTP %d: %s", resp.StatusCode, b)
	}
	return nil
}

// actionLink: Firebase'in ürettiği linkten tek kullanımlık kodu alır, bizim sayfamıza yönlendirir.
func (m *mailer) actionLink(ctx context.Context, requestType, email string) (string, error) {
	if m.ga == nil {
		return "", errors.New("servis hesabı yok")
	}
	link, err := m.ga.oobLink(ctx, requestType, email)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(link)
	if err != nil {
		return "", err
	}
	q := u.Query()
	code, mode := q.Get("oobCode"), q.Get("mode")
	if code == "" || mode == "" {
		return "", errors.New("Firebase linki beklenmedik biçimde")
	}
	return m.webURL + "/auth/action?" + url.Values{"mode": {mode}, "oobCode": {code}}.Encode(), nil
}

func (m *mailer) sendPasswordReset(ctx context.Context, email string) error {
	link, err := m.actionLink(ctx, "PASSWORD_RESET", email)
	if err != nil {
		return err
	}
	h, t := mailLayout("Şifreni sıfırla",
		"Pro Network Manager hesabın için bir şifre sıfırlama isteği aldık. Yeni şifreni belirlemek için aşağıdaki düğmeye tıkla.",
		"Yeni şifre belirle", link,
		"Bu bağlantı yaklaşık 1 saat geçerlidir ve yalnızca bir kez kullanılabilir. Bu isteği sen yapmadıysan bu e-postayı yok sayabilirsin; şifren değişmez.")
	return m.send(ctx, email, "Pro Network Manager şifre sıfırlama", h, t)
}

func (m *mailer) sendVerification(ctx context.Context, email string) error {
	link, err := m.actionLink(ctx, "VERIFY_EMAIL", email)
	if err != nil {
		return err
	}
	h, t := mailLayout("E-postanı doğrula",
		"Pro Network Manager'a hoş geldin! Hesabını kullanmaya başlamak için e-posta adresini doğrula.",
		"E-postamı doğrula", link,
		"Doğruladıktan sonra giriş sayfasına dönüp \"Doğruladım, devam et\" düğmesine bas. Bu hesabı sen açmadıysan bu e-postayı yok sayabilirsin.")
	return m.send(ctx, email, "Pro Network Manager e-posta doğrulama", h, t)
}

func (m *mailer) sendInvite(ctx context.Context, email, inviter, network, role string) error {
	r := "üye"
	if role == "admin" {
		r = "yönetici"
	}
	dl := m.cfg.DownloadURL
	h, t := mailLayout(network+" ağına davet edildin",
		fmt.Sprintf("%s seni Pro Network Manager'daki %s ağına %s olarak davet etti. Katılmak için uygulamayı indir, \"Giriş yap\" de ve bu e-posta adresiyle (%s) giriş yap; davet orada seni bekliyor olacak.", inviter, network, r, email),
		"Uygulamayı indir", dl,
		"Davet 7 gün geçerlidir. Bu kişiyi tanımıyorsan bu e-postayı yok sayabilirsin.")
	return m.send(ctx, email, inviter+" seni "+network+" ağına davet etti", h, t)
}

// mailLayout: e-posta istemcilerinde düzgün görünen, satır içi stilli marka şablonu.
func mailLayout(title, intro, button, link, foot string) (string, string) {
	e := html.EscapeString
	h := `<!DOCTYPE html><html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>` + e(title) + `</title></head>
<body style="margin:0;padding:0;background:#eef2f9;font-family:'Segoe UI',Helvetica,Arial,sans-serif;color:#0f172a">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#eef2f9;padding:32px 12px"><tr><td align="center">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:520px;background:#ffffff;border-radius:18px;overflow:hidden;box-shadow:0 8px 30px rgba(15,23,42,.08)">
<tr><td style="background:linear-gradient(135deg,#0047d6,#3d8bff);background-color:#0057ff;padding:26px 32px">
<div style="font-family:Consolas,'Courier New',monospace;font-size:12px;letter-spacing:4px;color:#cfe0ff;text-transform:uppercase">Pro Network Manager</div>
<div style="font-size:22px;font-weight:700;color:#ffffff;margin-top:8px">` + e(title) + `</div></td></tr>
<tr><td style="padding:28px 32px 8px;font-size:15px;line-height:1.65;color:#334155">` + e(intro) + `</td></tr>
<tr><td align="center" style="padding:18px 32px 8px">
<a href="` + e(link) + `" style="display:inline-block;background:#0057ff;color:#ffffff;text-decoration:none;font-weight:700;font-size:15px;padding:14px 28px;border-radius:12px">` + e(button) + `</a></td></tr>
<tr><td style="padding:14px 32px 0;font-size:12.5px;line-height:1.6;color:#64748b">Düğme çalışmazsa bu bağlantıyı tarayıcına yapıştır:<br><a href="` + e(link) + `" style="color:#0057ff;word-break:break-all">` + e(link) + `</a></td></tr>
<tr><td style="padding:18px 32px 28px;font-size:12.5px;line-height:1.6;color:#64748b;border-top:1px solid #e2e8f0;margin-top:18px">` + e(foot) + `</td></tr>
</table>
<div style="font-size:11px;color:#94a3b8;margin-top:18px;letter-spacing:.5px">© ` + fmt.Sprint(time.Now().Year()) + ` Pro Technologies</div>
</td></tr></table></body></html>`
	t := title + "\n\n" + intro + "\n\n" + button + ": " + link + "\n\n" + foot + "\n\n— Pro Technologies"
	return h, t
}

// --- Google servis hesabı: OAuth erişim anahtarı ve Firebase tek kullanımlık linkler ---

type googleAdmin struct {
	email, project, tokenURL string
	key                      *rsa.PrivateKey
	hc                       *http.Client
	itURL                    string

	mu      sync.Mutex
	token   string
	expires time.Time
}

func loadGoogleAdmin(path string, hc *http.Client) (*googleAdmin, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("servis hesabı okunamadı: %w", err)
	}
	var sa struct {
		ClientEmail string `json:"client_email"`
		PrivateKey  string `json:"private_key"`
		ProjectID   string `json:"project_id"`
		TokenURI    string `json:"token_uri"`
	}
	if err := json.Unmarshal(b, &sa); err != nil {
		return nil, fmt.Errorf("servis hesabı JSON'u bozuk: %w", err)
	}
	blk, _ := pem.Decode([]byte(sa.PrivateKey))
	if blk == nil {
		return nil, errors.New("servis hesabında özel anahtar yok")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("servis hesabı anahtarı RSA değil")
	}
	if sa.TokenURI == "" {
		sa.TokenURI = "https://oauth2.googleapis.com/token"
	}
	return &googleAdmin{email: sa.ClientEmail, project: sa.ProjectID, tokenURL: sa.TokenURI, key: rk, hc: hc,
		itURL: "https://identitytoolkit.googleapis.com/v1"}, nil
}

func (g *googleAdmin) accessToken(ctx context.Context) (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.token != "" && time.Now().Before(g.expires) {
		return g.token, nil
	}
	now := time.Now().Unix()
	enc := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	head := enc(map[string]string{"alg": "RS256", "typ": "JWT"}) + "." + enc(map[string]any{
		"iss": g.email, "scope": "https://www.googleapis.com/auth/identitytoolkit https://www.googleapis.com/auth/cloud-platform",
		"aud": g.tokenURL, "iat": now, "exp": now + 3600})
	sum := sha256.Sum256([]byte(head))
	sig, err := rsa.SignPKCS1v15(rand.Reader, g.key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"assertion": {head + "." + base64.RawURLEncoding.EncodeToString(sig)}}
	req, _ := http.NewRequestWithContext(ctx, "POST", g.tokenURL, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := g.hc.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
		Error       string `json:"error_description"`
	}
	json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != 200 || out.AccessToken == "" {
		return "", fmt.Errorf("Google erişim anahtarı alınamadı: HTTP %d %s", resp.StatusCode, out.Error)
	}
	g.token, g.expires = out.AccessToken, time.Now().Add(time.Duration(out.ExpiresIn-120)*time.Second)
	return g.token, nil
}

// errNoAccount: bu e-postayla bir hesap yok (şifre sıfırlamada sessizce yok sayılır).
var errNoAccount = errors.New("hesap yok")

func (g *googleAdmin) oobLink(ctx context.Context, requestType, email string) (string, error) {
	tok, err := g.accessToken(ctx)
	if err != nil {
		return "", err
	}
	body, _ := json.Marshal(map[string]any{"requestType": requestType, "email": email, "returnOobLink": true})
	req, _ := http.NewRequestWithContext(ctx, "POST", g.itURL+"/projects/"+url.PathEscape(g.project)+"/accounts:sendOobCode", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := g.hc.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var out struct {
		OobLink string `json:"oobLink"`
		Error   struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	json.NewDecoder(resp.Body).Decode(&out)
	if strings.HasPrefix(out.Error.Message, "EMAIL_NOT_FOUND") || strings.HasPrefix(out.Error.Message, "USER_NOT_FOUND") {
		return "", errNoAccount
	}
	if resp.StatusCode == 200 && out.OobLink == "" {
		// E-posta numaralandırma koruması: hesap yoksa (ya da yalnızca Google ile giriş
		// yapıyorsa) Firebase hata vermeden boş yanıt döner.
		return "", errNoAccount
	}
	if resp.StatusCode != 200 || out.OobLink == "" {
		return "", fmt.Errorf("Firebase linki üretilemedi: HTTP %d %s", resp.StatusCode, out.Error.Message)
	}
	return out.OobLink, nil
}

// --- Sayfa uç noktaları ---

// mailGate: aynı adrese dakikada en fazla bir e-posta (spam ve kötüye kullanım önlemi).
type mailGate struct {
	mu   sync.Mutex
	last map[string]time.Time
}

func (g *mailGate) allow(email string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	if g.last == nil {
		g.last = map[string]time.Time{}
	}
	for k, t := range g.last {
		if now.Sub(t) > time.Minute {
			delete(g.last, k)
		}
	}
	if _, ok := g.last[email]; ok {
		return false
	}
	g.last[email] = now
	return true
}

func (s *Server) sendAsync(what string, f func(context.Context) error) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		switch err := f(ctx); {
		case err == nil:
			log.Printf("e-posta (%s) Brevo'ya verildi", what)
		case errors.Is(err, errNoAccount):
			log.Printf("e-posta (%s) gönderilmedi: bu adresle şifreli bir hesap yok", what)
		default:
			log.Printf("e-posta (%s) gönderilemedi: %v", what, err)
		}
	}()
}

// handlePasswordReset: hesap olup olmadığını belli etmeden sıfırlama e-postası gönderir.
func (s *Server) handlePasswordReset(w http.ResponseWriter, r *http.Request) {
	if s.mail == nil || s.mail.ga == nil {
		writeErr(w, 501, "sunucu e-postası kapalı")
		return
	}
	if !s.limiter.allow(clientIP(r)) {
		writeErr(w, 429, "çok fazla deneme; biraz bekleyin")
		return
	}
	var req struct {
		Email string `json:"email"`
	}
	if !decode(w, r, &req) {
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	if !strings.Contains(email, "@") || len(email) > 254 {
		writeErr(w, 400, "geçerli bir e-posta adresi yazın")
		return
	}
	if s.mailGate.allow("reset:" + email) {
		s.sendAsync("şifre sıfırlama", func(ctx context.Context) error { return s.mail.sendPasswordReset(ctx, email) })
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// handleSendVerification: giriş yapmış ama e-postası doğrulanmamış kullanıcıya doğrulama gönderir.
func (s *Server) handleSendVerification(w http.ResponseWriter, r *http.Request) {
	if s.mail == nil || s.mail.ga == nil || s.opt.Verifier == nil {
		writeErr(w, 501, "sunucu e-postası kapalı")
		return
	}
	if !s.limiter.allow(clientIP(r)) {
		writeErr(w, 429, "çok fazla deneme; biraz bekleyin")
		return
	}
	var req struct {
		IDToken string `json:"id_token"`
	}
	if !decode(w, r, &req) {
		return
	}
	id, err := s.opt.Verifier.Verify(r.Context(), req.IDToken)
	if err != nil || id.Email == "" {
		writeErr(w, 401, "giriş doğrulanamadı")
		return
	}
	if id.EmailVerified {
		writeJSON(w, map[string]bool{"ok": true, "verified": true})
		return
	}
	if !s.mailGate.allow("verify:" + id.Email) {
		writeErr(w, 429, "az önce gönderildi; bir dakika sonra tekrar deneyin")
		return
	}
	email := id.Email
	s.sendAsync("doğrulama", func(ctx context.Context) error { return s.mail.sendVerification(ctx, email) })
	writeJSON(w, map[string]bool{"ok": true})
}

//go:embed action.html
var actionPage []byte

func (s *Server) handleActionPage(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer") // linkteki tek kullanımlık kod sızmasın
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	w.Write(actionPage)
}
