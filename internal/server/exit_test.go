package server

import (
	"path/filepath"
	"testing"

	"pronetworkmanager/internal/api"
)

func TestExitNode(t *testing.T) {
	e := newEnv(t, filepath.Join(t.TempDir(), "s.json"), "")
	alice, bob := "a|alice@x.com|1", "b|bob@x.com|1"
	aApp := e.login(api.LoginApp, nil, alice, map[string]any{"new_network": "A"})
	aNet := e.me(aApp.UserToken).Networks[0].ID
	var aDev api.DeviceRegisterResponse
	e.do(false, "POST", "/api/device/register", aApp.UserToken, api.DeviceRegisterRequest{NetworkID: aNet, Device: *newDevice("pi")}, &aDev)
	e.do(false, "POST", "/api/networks/"+aNet+"/invites", aApp.UserToken, api.InviteRequest{Email: "bob@x.com", Role: api.RoleMember}, nil)
	bDev := e.login(api.LoginNetwork, newDevice("bob-pc"), bob, map[string]any{"accept": []string{aNet}, "network_id": aNet})
	bApp := e.login(api.LoginApp, nil, bob, nil)

	// Cihaz kendini VPN sunucusu yapar; diğerleri bunu netmap'te görür.
	if c := e.do(false, "POST", "/api/exit", aDev.DeviceToken, api.ExitRequest{Enabled: true}, nil); c != 200 {
		t.Fatalf("exit: %d", c)
	}
	nm, _ := e.netmap(bDev.DeviceToken)
	if len(nm.Peers) != 1 || !nm.Peers[0].Exit {
		t.Fatalf("bob VPN sunucusunu görmüyor: %+v", nm.Peers)
	}
	// Üye başkasının cihazını VPN sunucusu yapamaz/kapatamaz; sahibi (yönetici) yapabilir.
	if c := e.do(false, "POST", "/api/networks/"+aNet+"/devices/exit", bApp.UserToken, api.ExitRequest{PublicKey: aDev.Self.PublicKey}, nil); c != 403 {
		t.Fatalf("üye başkasının VPN'ini kapattı: %d", c)
	}
	// Panelden açılamaz (sahip/yönetici bile): yalnızca cihazın kendisi açar.
	for _, tok := range []string{bApp.UserToken, aApp.UserToken} {
		if c := e.do(false, "POST", "/api/networks/"+aNet+"/devices/exit", tok, api.ExitRequest{PublicKey: bDev.Self.PublicKey, Enabled: true}, nil); c != 403 {
			t.Fatalf("panelden VPN açıldı: %d", c)
		}
	}
	e.do(false, "POST", "/api/exit", bDev.DeviceToken, api.ExitRequest{Enabled: true}, nil)
	if c := e.do(false, "POST", "/api/networks/"+aNet+"/devices/exit", aApp.UserToken, api.ExitRequest{PublicKey: aDev.Self.PublicKey}, nil); c != 200 {
		t.Fatalf("sahip VPN'i kapatamadı: %d", c)
	}
	nm, _ = e.netmap(bDev.DeviceToken)
	if nm.Peers[0].Exit || !nm.Self.Exit {
		t.Fatalf("exit durumu yanlış: %+v", nm)
	}
}
