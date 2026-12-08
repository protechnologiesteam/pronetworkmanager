package server

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Identity, doğrulanmış bir Firebase kullanıcısıdır.
type Identity struct {
	UID           string
	Email         string
	Name          string
	EmailVerified bool
}

// TokenVerifier, tarayıcıdaki Firebase girişinden gelen ID token'ı doğrular.
type TokenVerifier interface {
	Verify(ctx context.Context, idToken string) (*Identity, error)
}

// firebaseVerifier, Firebase ID token'larını (RS256 JWT) Google'ın yayımladığı
// public anahtarlarla doğrular. Sunucuda gizli anahtar ya da Admin SDK gerekmez.
type firebaseVerifier struct {
	projectID string
	keysURL   string
	hc        *http.Client
	now       func() time.Time

	mu        sync.Mutex // keys/expires/lastFetch
	keys      map[string]*rsa.PublicKey
	expires   time.Time
	lastFetch time.Time
	fetchMu   sync.Mutex // aynı anda tek çekme; ağ isteği mu tutulmadan yapılır
}

const firebaseKeysURL = "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com"

func NewFirebaseVerifier(projectID string) TokenVerifier {
	return &firebaseVerifier{projectID: projectID, keysURL: firebaseKeysURL,
		hc: &http.Client{Timeout: 10 * time.Second}, now: time.Now}
}

// key: önbellekteki anahtarı verir. Bilinmeyen bir kid için Google'a en fazla dakikada
// bir kez yeniden sorulur; yoksa sahte kid'li tokenlarla girişler tıkanabilirdi.
func (v *firebaseVerifier) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	cached := func() (*rsa.PublicKey, bool) {
		v.mu.Lock()
		defer v.mu.Unlock()
		now := v.now()
		if k := v.keys[kid]; k != nil && now.Before(v.expires) {
			return k, true
		}
		return nil, now.Sub(v.lastFetch) < time.Minute
	}
	if k, recent := cached(); k != nil {
		return k, nil
	} else if recent {
		return nil, errors.New("token bilinmeyen bir anahtarla imzalanmış")
	}
	v.fetchMu.Lock()
	defer v.fetchMu.Unlock()
	if k, recent := cached(); k != nil { // beklerken başka istek çekmiş olabilir
		return k, nil
	} else if recent {
		return nil, errors.New("token bilinmeyen bir anahtarla imzalanmış")
	}
	v.mu.Lock()
	v.lastFetch = v.now()
	v.mu.Unlock()
	keys, ttl, err := v.fetch(ctx)
	if err != nil {
		return nil, err
	}
	v.mu.Lock()
	v.keys, v.expires = keys, v.now().Add(ttl)
	v.mu.Unlock()
	if k := keys[kid]; k != nil {
		return k, nil
	}
	return nil, errors.New("token bilinmeyen bir anahtarla imzalanmış")
}

func (v *firebaseVerifier) fetch(ctx context.Context) (map[string]*rsa.PublicKey, time.Duration, error) {
	req, _ := http.NewRequestWithContext(ctx, "GET", v.keysURL, nil)
	resp, err := v.hc.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("Firebase anahtarları alınamadı: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, 0, fmt.Errorf("Firebase anahtarları alınamadı: HTTP %d", resp.StatusCode)
	}
	var set struct {
		Keys []struct {
			Kid, Kty, N, E string
		} `json:"keys"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		return nil, 0, err
	}
	keys := map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "RSA" {
			continue
		}
		n, err1 := base64.RawURLEncoding.DecodeString(k.N)
		e, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil {
			continue
		}
		keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	}
	return keys, maxAge(resp.Header.Get("Cache-Control"), time.Hour), nil
}

func maxAge(cc string, def time.Duration) time.Duration {
	for _, p := range strings.Split(cc, ",") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(p), "max-age="); ok {
			if s, err := strconv.Atoi(v); err == nil && s > 0 {
				return time.Duration(s) * time.Second
			}
		}
	}
	return def
}

func (v *firebaseVerifier) Verify(ctx context.Context, tok string) (*Identity, error) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return nil, errors.New("geçersiz token")
	}
	var hdr struct{ Alg, Kid string }
	if err := decodeSeg(parts[0], &hdr); err != nil || hdr.Alg != "RS256" || hdr.Kid == "" {
		return nil, errors.New("geçersiz token başlığı")
	}
	key, err := v.key(ctx, hdr.Kid)
	if err != nil {
		return nil, err
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("geçersiz token imzası")
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig); err != nil {
		return nil, errors.New("token imzası doğrulanamadı")
	}
	var c struct {
		Aud           string `json:"aud"`
		Iss           string `json:"iss"`
		Sub           string `json:"sub"`
		Exp           int64  `json:"exp"`
		Iat           int64  `json:"iat"`
		AuthTime      int64  `json:"auth_time"`
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
		Name          string `json:"name"`
	}
	if err := decodeSeg(parts[1], &c); err != nil {
		return nil, errors.New("geçersiz token içeriği")
	}
	now := v.now().Unix()
	const skew = 60
	switch {
	case c.Aud != v.projectID:
		return nil, errors.New("token bu proje için değil")
	case c.Iss != "https://securetoken.google.com/"+v.projectID:
		return nil, errors.New("token yayıncısı geçersiz")
	case c.Sub == "" || len(c.Sub) > 128:
		return nil, errors.New("token kullanıcısı geçersiz")
	case c.Exp+skew < now:
		return nil, errors.New("token süresi dolmuş")
	case c.Iat-skew > now || c.AuthTime-skew > now:
		return nil, errors.New("token zamanı geçersiz")
	}
	return &Identity{UID: c.Sub, Email: strings.ToLower(c.Email), Name: c.Name, EmailVerified: c.EmailVerified}, nil
}

func decodeSeg(seg string, out any) error {
	b, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}
