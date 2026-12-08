package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"pronetworkmanager/internal/api"
	"pronetworkmanager/internal/server"
)

const testWebHost = "web.test"

// fakeVerifier: token "uid|e-posta|1" biçimindedir.
type fakeVerifier struct{}

func (fakeVerifier) Verify(_ context.Context, tok string) (*server.Identity, error) {
	p := strings.Split(tok, "|")
	if len(p) != 3 {
		return nil, errors.New("geçersiz")
	}
	return &server.Identity{UID: p[0], Email: p[1], Name: p[0], EmailVerified: p[2] == "1"}, nil
}

// testNet: tek kullanıcının tek ağına "linkle giriş" ile cihaz ekleyen test sunucusu.
type testNet struct {
	t     *testing.T
	ts    *httptest.Server
	netID string
}

func newTestNet(t *testing.T) *testNet {
	srv, err := server.New(filepath.Join(t.TempDir(), "s.json"), server.Options{WebURL: "https://" + testWebHost, Verifier: fakeVerifier{}})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &testNet{t: t, ts: ts}
}

// join: istemcinin giriş akışını çalıştırır; tarayıcı adımı doğrudan onay isteğiyle yapılır.
func (n *testNet) join(name string) (*State, *api.Peer) {
	n.t.Helper()
	k, _ := wgtypes.GeneratePrivateKey()
	st := &State{Server: n.ts.URL, Name: name, PrivateKey: k.String()}
	dev := st.Device("")
	start, err := LoginStart(st.Server, api.LoginStartRequest{Kind: api.LoginNetwork, Device: &dev})
	if err != nil {
		n.t.Fatal(err)
	}
	body := map[string]any{"credit": start.URL[strings.LastIndex(start.URL, "/")+1:], "id_token": "u|u@x.com|1", "code": start.Code}
	if n.netID == "" {
		body["new_network"] = "Test"
	} else {
		body["network_id"] = n.netID
	}
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", n.ts.URL+"/login/api/approve", bytes.NewReader(b))
	req.Host = testWebHost
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		n.t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		n.t.Fatalf("onay: %d", resp.StatusCode)
	}
	res, err := LoginWait(context.Background(), st.Server, start)
	if err != nil {
		n.t.Fatal(err)
	}
	st.Token = res.DeviceToken
	if n.netID == "" {
		nm, err := FetchNetMap(st, api.NetMapRequest{})
		if err != nil {
			n.t.Fatal(err)
		}
		n.netID = nm.NetworkID
	}
	return st, res.Self
}
