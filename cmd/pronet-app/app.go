package main

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"

	"pronetworkmanager/internal/api"
	"pronetworkmanager/internal/client"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// App, arayüze (JavaScript) açılan metotları taşır: window.go.main.App.<Metot>.
type App struct {
	ctx       context.Context
	statePath string

	mu         sync.Mutex
	st         *client.State
	cancel     context.CancelFunc
	done       chan struct{}
	kick       chan struct{}
	connecting bool
	nm         *api.NetMap
	lastErr    string
	lastSeen   time.Time

	loginCancel context.CancelFunc
	loginURL    string
	loginCode   string
}

func newApp() *App { return &App{statePath: client.DefaultStatePath()} }

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	if st, err := client.LoadState(a.statePath); err == nil {
		a.st = st
		if st.Token != "" {
			go a.Connect() // kayıtlı cihaz: açılışta bağlan
		}
	}
}

func (a *App) shutdown(context.Context) { a.Disconnect() }

// Status, arayüzün gösterdiği her şeydir.
type Status struct {
	Registered bool       `json:"registered"`
	LoggedIn   bool       `json:"logged_in"`
	LoggingIn  bool       `json:"logging_in"`
	LoginCode  string     `json:"login_code"`
	NetworkID  string     `json:"network_id"`
	Name       string     `json:"name"`
	Connected  bool       `json:"connected"`
	Connecting bool       `json:"connecting"`
	Network    string     `json:"network"`
	Self       *api.Peer  `json:"self"`
	Peers      []api.Peer `json:"peers"`
	Error      string     `json:"error"`
}

func (a *App) Status() Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := Status{Connecting: a.connecting, Error: a.lastErr, Peers: []api.Peer{}}
	if a.st != nil {
		s.Registered, s.Name = a.st.Token != "", a.st.Name
		s.LoggedIn, s.NetworkID = a.st.UserToken != "", a.st.NetworkID
	}
	s.LoggingIn, s.LoginCode = a.loginCancel != nil, a.loginCode
	running := a.cancel != nil
	if running && a.nm != nil {
		s.Connected = time.Since(a.lastSeen) < 30*time.Second
		s.Network, s.Self = a.nm.Network, &a.nm.Self
		s.Peers = append(s.Peers, a.nm.Peers...)
		sort.Slice(s.Peers, func(i, j int) bool {
			if s.Peers[i].Online != s.Peers[j].Online {
				return s.Peers[i].Online
			}
			return s.Peers[i].Index < s.Peers[j].Index
		})
	}
	return s
}

// Login, tarayıcıda uygulama girişini açar ve arka planda bekler; durum Status'tan izlenir.
func (a *App) Login() error {
	a.mu.Lock()
	if a.loginCancel != nil {
		u := a.loginURL
		a.mu.Unlock()
		runtime.BrowserOpenURL(a.ctx, u)
		return nil
	}
	a.mu.Unlock()
	st, _, err := client.Prepare(client.JoinOptions{StatePath: a.statePath})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	opened := make(chan error, 1)
	a.mu.Lock()
	a.st, a.loginCancel, a.lastErr = st, cancel, ""
	a.mu.Unlock()
	go func() {
		defer cancel()
		err := client.LoginApp(ctx, st, a.statePath, func(u, code string) {
			a.mu.Lock()
			a.loginURL, a.loginCode = u, code
			a.mu.Unlock()
			runtime.BrowserOpenURL(a.ctx, u)
			opened <- nil
		})
		a.mu.Lock()
		a.loginCancel, a.loginURL, a.loginCode = nil, "", ""
		if err != nil && !errors.Is(err, context.Canceled) {
			a.lastErr = err.Error()
		}
		a.mu.Unlock()
		opened <- err
		if err == nil {
			a.afterLogin()
		}
	}()
	return <-opened
}

// CancelLogin, bekleyen girişi bırakır.
func (a *App) CancelLogin() {
	a.mu.Lock()
	if a.loginCancel != nil {
		a.loginCancel()
	}
	a.mu.Unlock()
}

// afterLogin: cihaz henüz bir ağda değilse ve kullanıcının tek ağı varsa ona katılır.
func (a *App) afterLogin() {
	me, err := a.Account()
	if err != nil || len(me.Networks) != 1 {
		return
	}
	a.mu.Lock()
	has := a.st != nil && a.st.Token != ""
	a.mu.Unlock()
	if !has {
		a.UseNetwork(me.Networks[0].ID)
	}
}

func (a *App) user() (*client.State, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.st == nil || a.st.UserToken == "" {
		return nil, errors.New("önce giriş yapın")
	}
	return a.st, nil
}

// Account, hesabı, ağları ve bekleyen davetleri döndürür.
func (a *App) Account() (*api.Me, error) {
	st, err := a.user()
	if err != nil {
		return nil, err
	}
	return client.Me(st)
}

// UseNetwork, bu cihazı seçilen ağa kaydeder ve bağlanır (başka ağdaysa oraya taşır).
func (a *App) UseNetwork(netID string) error {
	st, err := a.user()
	if err != nil {
		return err
	}
	a.Disconnect()
	st, ep, err := client.Prepare(client.JoinOptions{StatePath: a.statePath})
	if err != nil {
		return err
	}
	res, err := client.RegisterDevice(st, netID, st.Device(ep))
	if err != nil {
		return err
	}
	st.Token, st.NetworkID = res.DeviceToken, netID
	if err := st.Save(a.statePath); err != nil {
		return err
	}
	a.mu.Lock()
	a.st = st
	a.mu.Unlock()
	return a.Connect()
}

// CreateNetwork, yeni bir ağ açar (sahibi giriş yapan kullanıcı).
func (a *App) CreateNetwork(name string) (*api.NetworkRef, error) {
	st, err := a.user()
	if err != nil {
		return nil, err
	}
	return client.CreateNetwork(st, strings.TrimSpace(name))
}

// AcceptInvite, bekleyen bir daveti kabul eder.
func (a *App) AcceptInvite(netID string) error {
	st, err := a.user()
	if err != nil {
		return err
	}
	_, err = client.AcceptInvite(st, netID)
	return err
}

// Network, bir ağın üyelerini, davetlerini ve cihazlarını döndürür.
func (a *App) Network(netID string) (*api.NetworkDetail, error) {
	st, err := a.user()
	if err != nil {
		return nil, err
	}
	return client.NetworkDetail(st, netID)
}

// Manage, ağda yönetim işlemi yapar. what: rename, invites, members, members/role,
// devices, devices/rename. body, sunucunun beklediği JSON nesnesidir.
func (a *App) Manage(netID, method, what string, body map[string]any) error {
	st, err := a.user()
	if err != nil {
		return err
	}
	switch method + " " + what {
	case "POST rename", "POST invites", "DELETE invites", "POST members/role", "DELETE members",
		"POST devices/rename", "DELETE devices":
	default:
		return errors.New("geçersiz işlem")
	}
	err = client.Manage(st, netID, method, what, body)
	a.mu.Lock()
	if err == nil && a.kick != nil {
		select {
		case a.kick <- struct{}{}:
		default:
		}
	}
	a.mu.Unlock()
	return err
}

// Logout, hesaptan çıkar ve bu cihazı ağdan çıkarır.
func (a *App) Logout() error {
	a.Disconnect()
	a.mu.Lock()
	st := a.st
	a.mu.Unlock()
	if st == nil {
		return nil
	}
	if st.Token != "" {
		client.DeviceLogout(st) // sunucuya ulaşılamasa da yerelde çıkılır
	}
	if st.UserToken != "" {
		client.UserLogout(st)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	st.Token, st.UserToken, st.NetworkID = "", "", ""
	a.nm, a.lastErr = nil, ""
	return st.Save(a.statePath)
}

// Connect, kayıtlı cihazla tüneli açar (zaten açıksa bir şey yapmaz).
func (a *App) Connect() error {
	a.mu.Lock()
	if a.cancel != nil || a.connecting {
		a.mu.Unlock()
		return nil
	}
	a.connecting, a.lastErr = true, ""
	a.mu.Unlock()

	st, ep, err := client.Prepare(client.JoinOptions{StatePath: a.statePath})
	if err != nil {
		a.mu.Lock()
		a.connecting, a.lastErr = false, err.Error()
		a.mu.Unlock()
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	done, kick := make(chan struct{}), make(chan struct{}, 1)
	a.mu.Lock()
	a.st, a.cancel, a.done, a.kick, a.nm = st, cancel, done, kick, nil
	a.mu.Unlock()

	hooks := &client.Hooks{
		Kick: kick,
		OnNetMap: func(nm *api.NetMap) {
			a.mu.Lock()
			a.nm, a.lastSeen, a.connecting, a.lastErr = nm, time.Now(), false, ""
			a.mu.Unlock()
		},
		OnError: func(err error) {
			a.mu.Lock()
			a.lastErr = err.Error()
			a.mu.Unlock()
		},
	}
	go func() {
		defer close(done)
		err := client.Up(ctx, st, ep, hooks)
		a.mu.Lock()
		if err != nil {
			a.lastErr = err.Error()
		}
		a.cancel, a.connecting, a.nm = nil, false, nil
		a.mu.Unlock()
	}()
	return nil
}

// Disconnect, tüneli kapatır ve kapanmasını bekler.
func (a *App) Disconnect() {
	a.mu.Lock()
	cancel, done := a.cancel, a.done
	a.mu.Unlock()
	if cancel == nil {
		return
	}
	cancel()
	<-done
}

// SetBlock, yalnızca BU cihazın ağı göreceği bloğu değiştirir ("auto" = varsayılana dön).
func (a *App) SetBlock(block string) (string, error) {
	a.mu.Lock()
	st := a.st
	a.mu.Unlock()
	if st == nil || st.Token == "" {
		return "", errors.New("cihaz henüz ağa katılmamış")
	}
	p, err := client.SetIPBlock(st, strings.TrimSpace(block))
	if err != nil {
		return "", err
	}
	a.mu.Lock()
	if a.kick != nil {
		select {
		case a.kick <- struct{}{}: // beklemeden uygula
		default:
		}
	}
	a.mu.Unlock()
	return p.Block.String(), nil
}
