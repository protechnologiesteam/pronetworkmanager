package server

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func signJWT(t *testing.T, key *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	enc := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	head := enc(map[string]string{"alg": "RS256", "kid": kid, "typ": "JWT"}) + "." + enc(claims)
	sum := sha256.Sum256([]byte(head))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return head + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestFirebaseVerifier(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=600")
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kid": "k1", "kty": "RSA", "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}})
	}))
	defer jwks.Close()
	v := &firebaseVerifier{projectID: "proj", keysURL: jwks.URL, hc: jwks.Client(), now: time.Now}

	now := time.Now().Unix()
	good := map[string]any{"aud": "proj", "iss": "https://securetoken.google.com/proj", "sub": "uid1",
		"iat": now, "auth_time": now, "exp": now + 3600, "email": "Arda@Example.com", "email_verified": true, "name": "Arda"}
	id, err := v.Verify(context.Background(), signJWT(t, key, "k1", good))
	if err != nil {
		t.Fatal(err)
	}
	if id.UID != "uid1" || id.Email != "arda@example.com" || !id.EmailVerified || id.Name != "Arda" {
		t.Fatalf("yanlış kimlik: %+v", id)
	}

	with := func(k string, val any) map[string]any {
		c := map[string]any{}
		for a, b := range good {
			c[a] = b
		}
		c[k] = val
		return c
	}
	bad := map[string]string{
		"başka proje":    signJWT(t, key, "k1", with("aud", "baska")),
		"başka yayıncı":  signJWT(t, key, "k1", with("iss", "https://evil")),
		"süresi dolmuş":  signJWT(t, key, "k1", with("exp", now-3600)),
		"gelecekten":     signJWT(t, key, "k1", with("iat", now+3600)),
		"boş kullanıcı":  signJWT(t, key, "k1", with("sub", "")),
		"sahte imza":     signJWT(t, other, "k1", good),
		"bilinmeyen kid": signJWT(t, key, "k2", good),
		"bozuk":          "a.b.c",
		"parça eksik":    "abc",
	}
	for name, tok := range bad {
		if _, err := v.Verify(context.Background(), tok); err == nil {
			t.Errorf("%s: kabul edildi", name)
		}
	}
	// alg=none saldırısı
	parts := strings.Split(signJWT(t, key, "k1", good), ".")
	none := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","kid":"k1"}`)) + "." + parts[1] + "."
	if _, err := v.Verify(context.Background(), none); err == nil {
		t.Error("alg=none kabul edildi")
	}
}
