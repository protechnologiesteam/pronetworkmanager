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
}

func newApp() *App { return &App{statePath: client.DefaultStatePath()} }

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	if st, err := client.LoadState(a.statePath); err == nil && st.Token != "" {
		a.st = st
		go a.Connect() // kayıtlı cihaz: açılışta bağlan
	}
}

func (a *App) shutdown(context.Context) { a.Disconnect() }

// Status, arayüzün gösterdiği her şeydir.
type Status struct {
	Registered bool       `json:"registered"`
	Server     string     `json:"server"`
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
		s.Registered, s.Server, s.Name = a.st.Token != "", a.st.Server, a.st.Name
	}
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

// Join, bu cihazı auth key ile ağa kaydeder ve bağlanır.
func (a *App) Join(server, authKey, name string) error {
	server = strings.TrimRight(strings.TrimSpace(server), "/")
	if server != "" && !strings.Contains(server, "://") {
		server = "http://" + server
	}
	if strings.TrimSpace(authKey) == "" {
		return errors.New("auth key gerekli")
	}
	a.Disconnect()
	st, _, err := client.Prepare(client.JoinOptions{StatePath: a.statePath, Server: server,
		AuthKey: strings.TrimSpace(authKey), Name: strings.TrimSpace(name)})
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.st = st
	a.mu.Unlock()
	return a.Connect()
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

// Leave, bu cihazın kayıt bilgilerini siler (ağdan ayrılır); yeniden katılmak için auth key gerekir.
func (a *App) Leave() error {
	a.Disconnect()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.st == nil {
		return nil
	}
	a.st.Token = ""
	a.nm, a.lastErr = nil, ""
	return a.st.Save(a.statePath)
}
