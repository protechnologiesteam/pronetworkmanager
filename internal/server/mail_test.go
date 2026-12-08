package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// Sahte Google (token + sendOobCode) ve sahte Brevo ile şifre sıfırlama ve davet e-postası.
func TestMailFlow(t *testing.T) {
	var mu sync.Mutex
	var sent []map[string]any
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "expires_in": 3600})
		case strings.HasSuffix(r.URL.Path, ":sendOobCode"):
			if r.Header.Get("Authorization") != "Bearer at" {
				w.WriteHeader(401)
				return
			}
			var b map[string]any
			json.NewDecoder(r.Body).Decode(&b)
			if b["email"] == "yok@x.com" {
				w.WriteHeader(400)
				json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"message": "EMAIL_NOT_FOUND"}})
				return
			}
			json.NewEncoder(w).Encode(map[string]string{"oobLink": "https://x.firebaseapp.com/__/auth/action?mode=resetPassword&oobCode=KOD123&apiKey=k"})
		case r.URL.Path == "/brevo":
			if r.Header.Get("api-key") != "brevo-anahtar" {
				w.WriteHeader(401)
				return
			}
			var b map[string]any
			json.NewDecoder(r.Body).Decode(&b)
			mu.Lock()
			sent = append(sent, b)
			mu.Unlock()
			w.WriteHeader(201)
		}
	}))
	defer fake.Close()

	dir := t.TempDir()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	sa, _ := json.Marshal(map[string]string{"client_email": "sa@p.iam", "project_id": "p", "token_uri": fake.URL + "/token",
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))})
	os.WriteFile(filepath.Join(dir, "sa.json"), sa, 0600)
	os.WriteFile(filepath.Join(dir, "brevo"), []byte("brevo-anahtar\n"), 0600)

	m, err := newMailer(MailConfig{BrevoKeyFile: filepath.Join(dir, "brevo"), ServiceAccountFile: filepath.Join(dir, "sa.json"),
		FromEmail: "noreply@x.com", FromName: "PNM", DownloadURL: "https://indir"}, "https://web.test")
	if err != nil {
		t.Fatal(err)
	}
	m.brevoURL, m.ga.itURL = fake.URL+"/brevo", fake.URL

	if err := m.sendPasswordReset(context.Background(), "a@x.com"); err != nil {
		t.Fatal(err)
	}
	if err := m.sendPasswordReset(context.Background(), "yok@x.com"); err != errNoAccount {
		t.Fatalf("olmayan hesap: %v", err)
	}
	if err := m.sendInvite(context.Background(), "b@x.com", "Arda", "Ev <ağı>", "admin"); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 2 {
		t.Fatalf("%d e-posta gitti, 2 bekleniyordu", len(sent))
	}
	h := sent[0]["htmlContent"].(string)
	if !strings.Contains(h, "https://web.test/auth/action?mode=resetPassword&amp;oobCode=KOD123") || strings.Contains(h, "firebaseapp") {
		t.Fatalf("sıfırlama linki bizim sayfaya yönlenmeli: %s", h)
	}
	if inv := sent[1]["htmlContent"].(string); strings.Contains(inv, "<ağı>") || !strings.Contains(inv, "https://indir") {
		t.Fatal("davet e-postası kaçışlanmamış ya da indirme linki yok")
	}
}

// Brevo kapalıyken sayfa uç noktaları 501 döner (sayfa Firebase'e geri düşer).
func TestMailDisabled(t *testing.T) {
	e := newEnv(t, filepath.Join(t.TempDir(), "s.json"), "")
	if c := e.do(true, "POST", "/login/api/reset", "", map[string]string{"email": "a@x.com"}, nil); c != 501 {
		t.Fatalf("reset: %d", c)
	}
	if c := e.do(true, "GET", "/auth/action", "", nil, nil); c != 200 {
		t.Fatalf("action sayfası: %d", c)
	}
}
