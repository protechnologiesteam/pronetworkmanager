package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"pronetworkmanager/internal/api"
)

// fakeVerifier: token "uid|e-posta|doğrulandı(1/0)" biçimindedir.
type fakeVerifier struct{}

func (fakeVerifier) Verify(_ context.Context, tok string) (*Identity, error) {
	p := strings.Split(tok, "|")
	if len(p) != 3 {
		return nil, errors.New("geçersiz")
	}
	return &Identity{UID: p[0], Email: p[1], Name: p[0], EmailVerified: p[2] == "1"}, nil
}

type env struct {
	t   *testing.T
	ts  *httptest.Server
	srv *Server
}

const webHost = "pnm.test"

func newEnv(t *testing.T, path string, owner string) *env {
	t.Helper()
	srv, err := New(path, Options{Owner: owner, WebURL: "https://" + webHost, Verifier: fakeVerifier{}})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &env{t: t, ts: ts, srv: srv}
}

// do: API'ye (web=false) ya da giriş sayfalarına (web=true) istek atar.
func (e *env) do(web bool, method, path, token string, body, out any) int {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.ts.URL+path, rd)
	if web {
		req.Host = webHost
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := e.ts.Client().Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	if out != nil && resp.StatusCode < 300 {
		json.NewDecoder(resp.Body).Decode(out)
	}
	return resp.StatusCode
}

func newDevice(name string) *api.DeviceInfo {
	k, _ := wgtypes.GeneratePrivateKey()
	return &api.DeviceInfo{Name: name, PublicKey: k.PublicKey().String()}
}

func credit(url string) string { return url[strings.LastIndex(url, "/")+1:] }

// login: girişi başlatır, sayfayı açar, kimlikle onaylar ve sonucu yoklar.
func (e *env) login(kind string, dev *api.DeviceInfo, idTok string, approve map[string]any) *api.LoginPollResponse {
	e.t.Helper()
	var st api.LoginStartResponse
	if c := e.do(false, "POST", "/api/login/start", "", api.LoginStartRequest{Kind: kind, Device: dev}, &st); c != 200 {
		e.t.Fatalf("login/start: %d", c)
	}
	if !strings.HasPrefix(st.URL, "https://"+webHost+"/login/"+kind+"/") {
		e.t.Fatalf("yanlış giriş linki: %s", st.URL)
	}
	if c := e.do(true, "GET", "/login/"+kind+"/"+credit(st.URL), "", nil, nil); c != 200 {
		e.t.Fatalf("giriş sayfası: %d", c)
	}
	body := map[string]any{"credit": credit(st.URL), "id_token": idTok, "code": strings.ToLower(st.Code)}
	for k, v := range approve {
		body[k] = v
	}
	if c := e.do(true, "POST", "/login/api/approve", "", body, nil); c != 200 {
		e.t.Fatalf("onay: %d", c)
	}
	var res api.LoginPollResponse
	e.do(false, "POST", "/api/login/poll", "", api.LoginPollRequest{URL: st.URL, Secret: st.Secret}, &res)
	if res.Status != "done" {
		e.t.Fatalf("yoklama: %+v", res)
	}
	return &res
}

func (e *env) netmap(devTok string) (*api.NetMap, int) {
	var nm api.NetMap
	c := e.do(false, "POST", "/api/netmap", devTok, api.NetMapRequest{}, &nm)
	return &nm, c
}

func (e *env) me(userTok string) api.Me {
	var me api.Me
	if c := e.do(false, "GET", "/api/me", userTok, nil, &me); c != 200 {
		e.t.Fatalf("me: %d", c)
	}
	return me
}

func TestLoginFlowAndIsolation(t *testing.T) {
	e := newEnv(t, filepath.Join(t.TempDir(), "s.json"), "")
	alice, bob := "a|alice@x.com|1", "b|bob@x.com|1"

	// Hesap açılışı: ağ adı olmadan onay reddedilir.
	var st api.LoginStartResponse
	e.do(false, "POST", "/api/login/start", "", api.LoginStartRequest{Kind: api.LoginApp}, &st)
	if c := e.do(true, "POST", "/login/api/approve", "", map[string]any{"credit": credit(st.URL), "id_token": alice, "code": st.Code}, nil); c != 400 {
		t.Fatalf("ağ adı olmadan onay: %d", c)
	}
	// Doğrulanmamış e-posta reddedilir.
	if c := e.do(true, "POST", "/login/api/session", "", map[string]any{"credit": credit(st.URL), "id_token": "c|c@x.com|0"}, nil); c != 403 {
		t.Fatalf("doğrulanmamış e-posta: %d", c)
	}

	// Alice: uygulamaya giriş + ilk ağ; Bob: linkle cihaz ekleme + kendi ağı.
	aApp := e.login(api.LoginApp, nil, alice, map[string]any{"new_network": "Alice Ağı"})
	if !strings.HasPrefix(aApp.UserToken, "pnu-") {
		t.Fatalf("uygulama anahtarı yok: %+v", aApp)
	}
	aMe := e.me(aApp.UserToken)
	if len(aMe.Networks) != 1 || aMe.Networks[0].Name != "Alice Ağı" || aMe.Networks[0].Role != api.RoleOwner {
		t.Fatalf("alice ağı: %+v", aMe)
	}
	aNet := aMe.Networks[0].ID
	var aDev api.DeviceRegisterResponse
	if c := e.do(false, "POST", "/api/device/register", aApp.UserToken, api.DeviceRegisterRequest{NetworkID: aNet, Device: *newDevice("alice-pc")}, &aDev); c != 200 {
		t.Fatalf("cihaz kaydı: %d", c)
	}
	bDev := e.login(api.LoginNetwork, newDevice("bob-pc"), bob, map[string]any{"new_network": "Bob Ağı"})
	if !strings.HasPrefix(bDev.DeviceToken, "pnt-") || bDev.Network != "Bob Ağı" || bDev.Self.Index != 1 {
		t.Fatalf("bob cihazı: %+v", bDev)
	}

	// Yalıtım: her iki ağın ilk cihazı numara 1 ve birbirlerini görmezler.
	if aDev.Self.Index != 1 {
		t.Fatalf("ağ başına numara: alice %d", aDev.Self.Index)
	}
	nm, _ := e.netmap(bDev.DeviceToken)
	if len(nm.Peers) != 0 || nm.Network != "Bob Ağı" {
		t.Fatalf("bob başka ağın cihazını görüyor: %+v", nm)
	}
	var bobApp = e.login(api.LoginApp, nil, bob, nil)
	if c := e.do(false, "GET", "/api/networks/"+aNet, bobApp.UserToken, nil, nil); c != 404 {
		t.Fatalf("bob alice'in ağını görebildi: %d", c)
	}
	if c := e.do(false, "POST", "/api/device/register", bobApp.UserToken, api.DeviceRegisterRequest{NetworkID: aNet, Device: *newDevice("x")}, nil); c != 404 {
		t.Fatalf("bob alice'in ağına cihaz ekleyebildi: %d", c)
	}
	if c := e.do(false, "DELETE", "/api/networks/"+aNet+"/devices", bobApp.UserToken, api.NodeRequest{PublicKey: aDev.Self.PublicKey}, nil); c != 404 {
		t.Fatalf("bob alice'in cihazını silebildi: %d", c)
	}

	// Davet: alice bob'u üye olarak davet eder; bob linkle cihaz eklerken daveti kabul eder.
	if c := e.do(false, "POST", "/api/networks/"+aNet+"/invites", aApp.UserToken, api.InviteRequest{Email: "Bob@X.com", Role: api.RoleMember}, nil); c != 200 {
		t.Fatalf("davet: %d", c)
	}
	if inv := e.me(bobApp.UserToken).Invites; len(inv) != 1 || inv[0].ID != aNet {
		t.Fatalf("bob daveti görmüyor: %+v", inv)
	}
	b2 := e.login(api.LoginNetwork, newDevice("bob-telefon"), bob, map[string]any{"accept": []string{aNet}, "network_id": aNet})
	if b2.Network != "Alice Ağı" || b2.Self.Index != 2 {
		t.Fatalf("bob alice'in ağına katılamadı: %+v", b2)
	}
	nm, _ = e.netmap(aDev.DeviceToken)
	if len(nm.Peers) != 1 || nm.Peers[0].Name != "bob-telefon" {
		t.Fatalf("alice bob'un cihazını görmüyor: %+v", nm.Peers)
	}

	// Roller: üye davet edemez, başkasının cihazını silemez; kendi cihazını yeniden adlandırabilir.
	if c := e.do(false, "POST", "/api/networks/"+aNet+"/invites", bobApp.UserToken, api.InviteRequest{Email: "c@x.com"}, nil); c != 403 {
		t.Fatalf("üye davet edebildi: %d", c)
	}
	if c := e.do(false, "DELETE", "/api/networks/"+aNet+"/devices", bobApp.UserToken, api.NodeRequest{PublicKey: aDev.Self.PublicKey}, nil); c != 403 {
		t.Fatalf("üye başkasının cihazını sildi: %d", c)
	}
	if c := e.do(false, "POST", "/api/networks/"+aNet+"/devices/rename", bobApp.UserToken, api.NodeRequest{PublicKey: b2.Self.PublicKey, Name: "telefon"}, nil); c != 200 {
		t.Fatalf("üye kendi cihazını adlandıramadı: %d", c)
	}
	if c := e.do(false, "POST", "/api/networks/"+aNet+"/members/role", bobApp.UserToken, api.MemberRequest{UserID: "b", Role: api.RoleAdmin}, nil); c != 403 {
		t.Fatalf("üye kendini yönetici yaptı: %d", c)
	}
	if c := e.do(false, "DELETE", "/api/networks/"+aNet+"/members", aApp.UserToken, api.MemberRequest{UserID: "a"}, nil); c != 403 {
		t.Fatalf("sahip çıkarılabildi: %d", c)
	}

	// Alice bob'u çıkarınca bob'un o ağdaki cihazı da çıkar, anahtarı geçersiz olur.
	if c := e.do(false, "DELETE", "/api/networks/"+aNet+"/members", aApp.UserToken, api.MemberRequest{UserID: "b"}, nil); c != 200 {
		t.Fatalf("üye çıkarma: %d", c)
	}
	if _, c := e.netmap(b2.DeviceToken); c != 401 {
		t.Fatalf("çıkarılan üyenin cihazı hâlâ çalışıyor: %d", c)
	}
	if _, c := e.netmap(bDev.DeviceToken); c != 200 {
		t.Fatalf("bob'un kendi ağındaki cihazı etkilendi: %d", c)
	}

	// Kullanılmış giriş linki 404 döner; sayfa ve sonuç bir kez alınır.
	if c := e.do(true, "GET", "/login/app/0123456789abcdef0123456789abcdef", "", nil, nil); c != 404 {
		t.Fatalf("geçersiz link: %d", c)
	}
	// API adresinde giriş sayfası, giriş adresinde API yok.
	if c := e.do(false, "GET", "/login/app/x", "", nil, nil); c != 404 {
		t.Fatalf("API adresinde giriş sayfası: %d", c)
	}
	if c := e.do(true, "POST", "/api/netmap", aDev.DeviceToken, api.NetMapRequest{}, nil); c != 404 {
		t.Fatalf("giriş adresinde API: %d", c)
	}

	// Anahtarlar diskte açık halde durmaz.
	b, _ := os.ReadFile(e.srv.path)
	for _, tok := range []string{aApp.UserToken, aDev.DeviceToken, bDev.DeviceToken} {
		if bytes.Contains(b, []byte(tok)) {
			t.Fatal("anahtar durum dosyasında açık halde")
		}
	}
}

func TestLoginSecretRequired(t *testing.T) {
	e := newEnv(t, filepath.Join(t.TempDir(), "s.json"), "")
	var st api.LoginStartResponse
	e.do(false, "POST", "/api/login/start", "", api.LoginStartRequest{Kind: api.LoginApp}, &st)
	e.do(true, "POST", "/login/api/approve", "", map[string]any{"credit": credit(st.URL), "id_token": "a|a@x.com|1", "new_network": "N", "code": st.Code}, nil)
	var res api.LoginPollResponse
	e.do(false, "POST", "/api/login/poll", "", api.LoginPollRequest{URL: st.URL, Secret: "pns-yanlis"}, &res)
	if res.Status != "expired" || res.UserToken != "" {
		t.Fatalf("sırsız sonuç alındı: %+v", res)
	}
	// Onaylanmış link ikinci kez onaylanamaz.
	if c := e.do(true, "POST", "/login/api/approve", "", map[string]any{"credit": credit(st.URL), "id_token": "a|a@x.com|1"}, nil); c != 410 {
		t.Fatalf("ikinci onay: %d", c)
	}
}

func TestLegacyMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.json")
	k, _ := wgtypes.GeneratePrivateKey()
	old := fmt.Sprintf(`{"auth_key":"pnk-x","admin_key":"pna-y","nodes":{"%s":{"name":"pi","public_key":"%s","index":2,"block":"192.168.2.0/24","token":"pnt-eski"}}}`,
		k.PublicKey(), k.PublicKey())
	os.WriteFile(path, []byte(old), 0o600)
	e := newEnv(t, path, "owner@x.com")

	// Eski cihaz, sahip giriş yapmadan önce de çalışmaya devam eder.
	if nm, c := e.netmap("pnt-eski"); c != 200 || nm.Self.Index != 2 || nm.Network != "ProNet" {
		t.Fatalf("eski cihaz: %d %+v", c, nm)
	}
	// Başka biri sahiplenemez.
	e.login(api.LoginApp, nil, "z|z@x.com|1", map[string]any{"new_network": "Z"})
	// Sahip giriş yapınca ProNet onun olur; cihaz numarası, bloğu ve anahtarı korunur.
	own := e.login(api.LoginApp, nil, "o|owner@x.com|1", nil)
	me := e.me(own.UserToken)
	if len(me.Networks) != 1 || me.Networks[0].Name != "ProNet" || me.Networks[0].Role != api.RoleOwner {
		t.Fatalf("ProNet sahibine geçmedi: %+v", me)
	}
	var d api.NetworkDetail
	e.do(false, "GET", "/api/networks/"+me.Networks[0].ID, own.UserToken, nil, &d)
	if len(d.Devices) != 1 || d.Devices[0].Name != "pi" || d.Devices[0].Index != 2 || d.Devices[0].Owner != "owner@x.com" {
		t.Fatalf("eski cihaz taşınmadı: %+v", d.Devices)
	}
	if nm, c := e.netmap("pnt-eski"); c != 200 || nm.Self.Block.String() != "192.168.2.0/24" || nm.NetworkID != me.Networks[0].ID {
		t.Fatalf("taşınan cihaz: %d %+v", c, nm)
	}
	b, _ := os.ReadFile(path)
	if bytes.Contains(b, []byte("pnk-x")) || bytes.Contains(b, []byte("pna-y")) || bytes.Contains(b, []byte("pnt-eski")) {
		t.Fatal("eski anahtarlar durum dosyasında kaldı")
	}
}

// Eşleşme kodu olmadan (ör. başkasının gönderdiği linkle) onay verilemez; 5 yanlış denemede link ölür.
func TestPairCodeRequired(t *testing.T) {
	e := newEnv(t, filepath.Join(t.TempDir(), "s.json"), "")
	var st api.LoginStartResponse
	e.do(false, "POST", "/api/login/start", "", api.LoginStartRequest{Kind: api.LoginApp}, &st)
	if len(st.Code) != 7 {
		t.Fatalf("kod: %q", st.Code)
	}
	body := map[string]any{"credit": credit(st.URL), "id_token": "a|a@x.com|1", "new_network": "N"}
	if c := e.do(true, "POST", "/login/api/approve", "", body, nil); c != 403 {
		t.Fatalf("kodsuz onay: %d", c)
	}
	body["code"] = "ZZZ-ZZZ"
	for i := 0; i < 3; i++ {
		e.do(true, "POST", "/login/api/approve", "", body, nil)
	}
	if c := e.do(true, "POST", "/login/api/approve", "", body, nil); c != 410 {
		t.Fatalf("5. yanlış kod: %d", c)
	}
	body["code"] = st.Code
	if c := e.do(true, "POST", "/login/api/approve", "", body, nil); c != 410 {
		t.Fatalf("ölen linkle onay: %d", c)
	}
}
