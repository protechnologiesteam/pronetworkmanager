package main

import (
	"context"

	"pronetworkmanager/internal/api"
	"pronetworkmanager/internal/daemon"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// App, arayüze (JavaScript) açılan metotları taşır: window.go.main.App.<Metot>.
// Her metot ProNetworkManager servisine iletilir; servis isteğin hangi kullanıcıdan
// geldiğini bağlantıdan okur ve yetkiyi kendisi denetler.
type App struct {
	ctx context.Context
}

func newApp() *App { return &App{} }

func (a *App) startup(ctx context.Context) { a.ctx = ctx }

func (a *App) shutdown(context.Context) {}

// Status, arayüzün gösterdiği her şeydir.
func (a *App) Status() daemon.Status {
	var s daemon.Status
	if err := daemon.Call("Status", &s); err != nil {
		return daemon.Status{ServiceDown: true, Error: err.Error(), Peers: []api.Peer{}}
	}
	return s
}

// Login, giriş linkini servisten alır ve tarayıcıda açar; durum Status'tan izlenir.
func (a *App) Login() error {
	var r map[string]string
	if err := daemon.Call("Login", &r); err != nil {
		return err
	}
	a.openURL(r["url"])
	return nil
}

func (a *App) CancelLogin() { daemon.Call("CancelLogin", nil) }

func (a *App) Account() (*api.Me, error) {
	var me api.Me
	return &me, daemon.Call("Account", &me)
}

func (a *App) UseNetwork(netID string) error { return daemon.Call("UseNetwork", nil, netID) }

func (a *App) CreateNetwork(name string) (*api.NetworkRef, error) {
	var r api.NetworkRef
	return &r, daemon.Call("CreateNetwork", &r, name)
}

func (a *App) AcceptInvite(netID string) error { return daemon.Call("AcceptInvite", nil, netID) }

func (a *App) Network(netID string) (*api.NetworkDetail, error) {
	var r api.NetworkDetail
	return &r, daemon.Call("Network", &r, netID)
}

func (a *App) Manage(netID, method, what string, body map[string]any) error {
	return daemon.Call("Manage", nil, netID, method, what, body)
}

func (a *App) Logout() error       { return daemon.Call("Logout", nil) }
func (a *App) LeaveNetwork() error { return daemon.Call("LeaveNetwork", nil) }
func (a *App) Connect() error      { return daemon.Call("Connect", nil) }
func (a *App) Disconnect() error   { return daemon.Call("Disconnect", nil) }

func (a *App) SetBlock(block string) (string, error) {
	var r string
	err := daemon.Call("SetBlock", &r, block)
	return r, err
}

func (a *App) SetVPNServer(on bool) error           { return daemon.Call("SetVPNServer", nil, on) }
func (a *App) UseVPN(publicKey string) error        { return daemon.Call("UseVPN", nil, publicKey) }
func (a *App) SetKillSwitch(on bool) error          { return daemon.Call("SetKillSwitch", nil, on) }
func (a *App) SetForce(key string, kill bool) error { return daemon.Call("SetForce", nil, key, kill) }

// OpenURL, giriş linkini tarayıcıda açar (yalnızca servisin verdiği giriş linki).
func (a *App) OpenURL(u string) {
	if s := a.Status(); u != "" && u == s.LoginURL {
		a.openURL(u)
	}
}

// CopyText, metni panoya kopyalar.
func (a *App) CopyText(s string) error { return runtime.ClipboardSetText(a.ctx, s) }
