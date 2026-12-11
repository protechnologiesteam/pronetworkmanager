// Package daemon, Pro Network Manager'ın arka plan servisidir. Tüneli (internal/client)
// tek başına yönetir; masaüstü uygulaması ve `pronet` komutu ona yerel bir bağlantıdan
// (Linux'ta Unix soketi, Windows'ta named pipe) konuşur. Her isteğin hangi işletim sistemi
// kullanıcısından geldiği bağlantının kendisinden okunur; yetkiler burada denetlenir.
package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"pronetworkmanager/internal/api"
	"pronetworkmanager/internal/client"
)

// ServiceName, servisin (systemd birimi, Windows servisi, Linux kullanıcısı) adıdır.
const ServiceName = "ProNetworkManager"

// Identity, isteği yapan işletim sistemi kullanıcısıdır.
type Identity struct {
	Key     string // "uid:1000" ya da Windows SID'i
	Name    string
	Admin   bool   // Linux: root ya da sudo/wheel/admin grubu; Windows: Administrators
	UID     uint32 // yalnızca Linux
	Session uint32 // yalnızca Windows: isteğin geldiği oturum
}

// userPrefs, bir kullanıcının bu bilgisayardaki ayarlarıdır.
type userPrefs struct {
	Name       string `json:"name"`
	UserToken  string `json:"user_token,omitempty"` // ProNet hesap oturumu
	UseExit    string `json:"use_exit,omitempty"`   // seçtiği VPN sunucusu
	KillSwitch bool   `json:"kill_switch,omitempty"`
	UID        uint32 `json:"uid,omitempty"`
	Session    uint32 `json:"session,omitempty"` // Windows: VPN'i hangi oturumdan açtı
}

// machine, bilgisayar düzeyindeki servis ayarlarıdır.
type machine struct {
	Owner     string                `json:"owner,omitempty"` // cihazı ağa ekleyen kullanıcı
	Off       bool                  `json:"off,omitempty"`   // bağlantı elle kapatıldı
	ForceExit string                `json:"force_exit,omitempty"`
	ForceKill bool                  `json:"force_kill,omitempty"`
	Users     map[string]*userPrefs `json:"users"`
}

type login struct {
	cancel    context.CancelFunc
	url, code string
}

// Daemon, servisin durumudur.
type Daemon struct {
	dir     string
	perUser bool   // VPN kullanıcı başına mı (Linux)
	selfUID uint32 // servisin kendi kullanıcısı (Linux)

	mu         sync.Mutex
	st         *client.State
	m          machine
	cancel     context.CancelFunc
	done       chan struct{}
	kick       chan struct{}
	connecting bool
	nm         *api.NetMap
	lastErr    string
	lastSeen   time.Time
	logins     map[string]*login
}

// New, servisi verilen veri klasörüyle hazırlar.
func New(dir string) (*Daemon, error) {
	d := &Daemon{dir: dir, perUser: runtime.GOOS == "linux", selfUID: uint32(os.Getuid()),
		logins: map[string]*login{}}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if b, err := os.ReadFile(d.machinePath()); err == nil {
		json.Unmarshal(b, &d.m)
	}
	if d.m.Users == nil {
		d.m.Users = map[string]*userPrefs{}
	}
	if !d.perUser { // Windows: oturumlar yeniden başlatmada kapanır; açanın VPN'i de
		for _, u := range d.m.Users {
			u.UseExit, u.Session = "", 0
		}
	}
	if st, err := client.LoadState(d.statePath()); err == nil {
		d.st = st
	} else if st := migrateLegacy(); st != nil {
		d.st = st
		st.Save(d.statePath())
		log.Printf("eski durum dosyası içeri alındı (%s)", st.Name)
	}
	if d.st != nil {
		d.st.UserToken, d.st.UseExit, d.st.KillSwitch = "", "", false // artık kullanıcı başına
	}
	return d, nil
}

func (d *Daemon) statePath() string   { return filepath.Join(d.dir, "client.json") }
func (d *Daemon) machinePath() string { return filepath.Join(d.dir, "daemon.json") }

func (d *Daemon) saveLocked() error {
	b, _ := json.MarshalIndent(&d.m, "", "  ")
	return os.WriteFile(d.machinePath(), b, 0o600)
}

func (d *Daemon) prefsLocked(id Identity) *userPrefs {
	u := d.m.Users[id.Key]
	if u == nil {
		u = &userPrefs{}
		d.m.Users[id.Key] = u
	}
	u.Name, u.UID = id.Name, id.UID
	return u
}

// Run, kayıtlı cihazı bağlar ve ctx bitene kadar yerel istekleri yanıtlar.
func (d *Daemon) Run(ctx context.Context) error {
	ln, err := listen(d.dir)
	if err != nil {
		return err
	}
	d.mu.Lock()
	auto := d.st != nil && d.st.Token != "" && !d.m.Off
	d.mu.Unlock()
	if auto {
		go d.connect()
	}
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	log.Printf("%s servisi çalışıyor", ServiceName)
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				d.disconnect()
				return nil
			}
			log.Printf("bağlantı kabul edilemedi: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go d.serveConn(c)
	}
}

var (
	errNotJoined = errors.New("cihaz henüz ağa katılmamış")
	errDevice    = errors.New("bunu yalnızca cihazı ağa ekleyen kullanıcı ya da bir yönetici yapabilir")
	errAdmin     = errors.New("bunu yalnızca bir yönetici yapabilir")
	errForced    = errors.New("VPN bir yönetici tarafından herkese zorunlu tutuluyor")
)

// canDeviceLocked: cihaz düzeyindeki işlemler (ağ değiştirme, VPN sunucusu, blok,
// bağlantıyı kesme) cihazı ekleyene ve yöneticilere açıktır.
func (d *Daemon) canDeviceLocked(id Identity) bool {
	return id.Admin || (d.m.Owner != "" && d.m.Owner == id.Key)
}

// Status, arayüzün gösterdiği her şeydir; isteyen kullanıcıya göre hazırlanır.
type Status struct {
	Registered bool       `json:"registered"`
	LoggedIn   bool       `json:"logged_in"`
	LoggingIn  bool       `json:"logging_in"`
	LoginCode  string     `json:"login_code"`
	LoginURL   string     `json:"login_url"`
	NetworkID  string     `json:"network_id"`
	Name       string     `json:"name"`
	Connected  bool       `json:"connected"`
	Connecting bool       `json:"connecting"`
	Network    string     `json:"network"`
	Self       *api.Peer  `json:"self"`
	Peers      []api.Peer `json:"peers"`
	Error      string     `json:"error"`
	UseExit    string     `json:"use_exit"` // seçilen VPN sunucusu (public key)
	ExitVia    string     `json:"exit_via"` // bu kullanıcının interneti şu an bunun üzerinden
	ExitBlock  bool       `json:"exit_blocked"`
	KillSwitch bool       `json:"kill_switch"`

	User      string `json:"user"`       // işletim sistemi kullanıcısı
	Admin     bool   `json:"admin"`      // yönetici mi
	CanDevice bool   `json:"can_device"` // cihaz düzeyindeki işlemleri yapabilir mi
	Forced    bool   `json:"forced"`     // VPN yönetici tarafından herkese zorunlu
	ForceKill bool   `json:"force_kill"`
	VPNScope  string `json:"vpn_scope"` // "user" (Linux) ya da "machine" (Windows)
	VPNBy     string `json:"vpn_by"`    // Windows: VPN'i şu an açık tutan başka kullanıcı

	ServiceDown bool `json:"service_down"` // uygulama doldurur: servise ulaşılamıyor
}

func (d *Daemon) Status(id Identity) Status {
	d.mu.Lock()
	defer d.mu.Unlock()
	u := d.m.Users[id.Key]
	s := Status{Connecting: d.connecting, Error: d.lastErr, Peers: []api.Peer{}, User: id.Name,
		Admin: id.Admin, CanDevice: d.canDeviceLocked(id), Forced: d.m.ForceExit != "", ForceKill: d.m.ForceKill,
		VPNScope: "machine"}
	if d.perUser {
		s.VPNScope = "user"
	}
	if d.st != nil {
		s.Registered, s.Name, s.NetworkID = d.st.Token != "", d.st.Name, d.st.NetworkID
	}
	if u != nil {
		s.LoggedIn, s.UseExit, s.KillSwitch = u.UserToken != "", u.UseExit, u.KillSwitch
	}
	if s.Forced {
		s.UseExit, s.KillSwitch = d.m.ForceExit, d.m.ForceKill
	}
	if !d.perUser && !s.Forced {
		for k, o := range d.m.Users {
			if k != id.Key && o.UseExit != "" {
				s.VPNBy = o.Name
			}
		}
	}
	if l := d.logins[id.Key]; l != nil {
		s.LoggingIn, s.LoginCode, s.LoginURL = true, l.code, l.url
	}
	if d.cancel != nil && d.nm != nil {
		s.Connected = time.Since(d.lastSeen) < 30*time.Second
		self := d.nm.Self
		s.Network, s.Self = d.nm.Network, &self
		inPlan := s.Forced || (s.UseExit != "" && (d.perUser || s.VPNBy == ""))
		if inPlan {
			s.ExitVia, s.ExitBlock = d.nm.ExitVia, d.nm.ExitBlocked
		}
		s.Peers = append(s.Peers, d.nm.Peers...)
		sort.Slice(s.Peers, func(i, j int) bool {
			if s.Peers[i].Online != s.Peers[j].Online {
				return s.Peers[i].Online
			}
			return s.Peers[i].Index < s.Peers[j].Index
		})
	}
	return s
}

// plan, şu anki ayarlardan tünelin VPN planını çıkarır.
func (d *Daemon) plan() client.ExitPlan {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.m.ForceExit != "" {
		if !d.perUser {
			return client.ExitPlan{Key: d.m.ForceExit, Machine: true, Kill: d.m.ForceKill}
		}
		p := client.ExitPlan{Key: d.m.ForceExit}
		for _, r := range allUsersExcept(d.selfUID) {
			p.Users = append(p.Users, client.ExitUser{UIDs: r, Kill: d.m.ForceKill})
		}
		return p
	}
	var p client.ExitPlan
	keys := make([]string, 0, len(d.m.Users))
	for k := range d.m.Users {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		u := d.m.Users[k]
		if u.UseExit == "" || (p.Key != "" && u.UseExit != p.Key) {
			continue
		}
		p.Key = u.UseExit
		if !d.perUser {
			p.Machine, p.Kill = true, u.KillSwitch
			break
		}
		p.Users = append(p.Users, client.ExitUser{UIDs: client.UIDRange{From: u.UID, To: u.UID}, Kill: u.KillSwitch})
	}
	return p
}

// allUsersExcept, servisin kendi kullanıcısı dışındaki tüm uid aralıklarıdır.
func allUsersExcept(self uint32) []client.UIDRange {
	const max = 4294967294
	var r []client.UIDRange
	if self > 0 {
		r = append(r, client.UIDRange{From: 0, To: self - 1})
	}
	if self < max {
		r = append(r, client.UIDRange{From: self + 1, To: max})
	}
	return r
}

// Login, bu kullanıcı için tarayıcıda açılacak giriş linkini başlatır; tarayıcıyı
// uygulama açar. Giriş arka planda beklenir, durum Status'tan izlenir.
func (d *Daemon) Login(id Identity) (map[string]string, error) {
	d.mu.Lock()
	if l := d.logins[id.Key]; l != nil {
		d.mu.Unlock()
		return map[string]string{"url": l.url, "code": l.code}, nil
	}
	d.mu.Unlock()
	start, err := client.LoginStart(client.DefaultServer, api.LoginStartRequest{Kind: api.LoginApp})
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	d.mu.Lock()
	d.logins[id.Key], d.lastErr = &login{cancel: cancel, url: start.URL, code: start.Code}, ""
	d.mu.Unlock()
	go func() {
		defer cancel()
		res, err := client.LoginWait(ctx, client.DefaultServer, start)
		d.mu.Lock()
		delete(d.logins, id.Key)
		if err == nil {
			d.prefsLocked(id).UserToken = res.UserToken
			d.saveLocked()
		} else if !errors.Is(err, context.Canceled) {
			d.lastErr = err.Error()
		}
		d.mu.Unlock()
		if err == nil {
			d.afterLogin(id)
		}
	}()
	return map[string]string{"url": start.URL, "code": start.Code}, nil
}

func (d *Daemon) CancelLogin(id Identity) {
	d.mu.Lock()
	if l := d.logins[id.Key]; l != nil {
		l.cancel()
	}
	d.mu.Unlock()
}

// afterLogin: cihaz henüz bir ağda değilse ve kullanıcının tek ağı varsa ona katılır.
func (d *Daemon) afterLogin(id Identity) {
	me, err := d.Account(id)
	if err != nil || len(me.Networks) != 1 {
		return
	}
	d.mu.Lock()
	has := d.st != nil && d.st.Token != ""
	d.mu.Unlock()
	if !has {
		d.UseNetwork(id, me.Networks[0].ID)
	}
}

// userState, bu kullanıcının hesabıyla sunucuya konuşmak için durumun bir kopyasıdır.
func (d *Daemon) userState(id Identity) (*client.State, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	u := d.m.Users[id.Key]
	if u == nil || u.UserToken == "" {
		return nil, errors.New("önce giriş yapın")
	}
	st := client.State{Server: client.DefaultServer}
	if d.st != nil {
		st = *d.st
	}
	st.Server, st.UserToken = client.DefaultServer, u.UserToken
	return &st, nil
}

func (d *Daemon) Account(id Identity) (*api.Me, error) {
	st, err := d.userState(id)
	if err != nil {
		return nil, err
	}
	return client.Me(st)
}

// UseNetwork, bu cihazı seçilen ağa kaydeder ve bağlanır. Cihaz başka bir ağdaysa
// yalnızca onu ekleyen kullanıcı ya da bir yönetici taşıyabilir.
func (d *Daemon) UseNetwork(id Identity, netID string) error {
	ust, err := d.userState(id)
	if err != nil {
		return err
	}
	d.mu.Lock()
	joined := d.st != nil && d.st.Token != ""
	ok := !joined || d.canDeviceLocked(id)
	d.mu.Unlock()
	if !ok {
		return errDevice
	}
	d.disconnect()
	st, ep, err := client.Prepare(client.JoinOptions{StatePath: d.statePath()})
	if err != nil {
		return err
	}
	ust.PrivateKey = st.PrivateKey
	res, err := client.RegisterDevice(ust, netID, st.Device(ep))
	if err != nil {
		return err
	}
	st.Token, st.NetworkID = res.DeviceToken, netID
	if err := st.Save(d.statePath()); err != nil {
		return err
	}
	d.mu.Lock()
	d.st, d.m.Owner, d.m.Off = st, id.Key, false
	d.saveLocked()
	d.mu.Unlock()
	return d.connect()
}

func (d *Daemon) CreateNetwork(id Identity, name string) (*api.NetworkRef, error) {
	st, err := d.userState(id)
	if err != nil {
		return nil, err
	}
	return client.CreateNetwork(st, strings.TrimSpace(name))
}

func (d *Daemon) AcceptInvite(id Identity, netID string) error {
	st, err := d.userState(id)
	if err != nil {
		return err
	}
	_, err = client.AcceptInvite(st, netID)
	return err
}

func (d *Daemon) Network(id Identity, netID string) (*api.NetworkDetail, error) {
	st, err := d.userState(id)
	if err != nil {
		return nil, err
	}
	return client.NetworkDetail(st, netID)
}

// Manage, ağda yönetim işlemi yapar (yetkiyi sunucu kullanıcının hesabına göre denetler).
func (d *Daemon) Manage(id Identity, netID, method, what string, body map[string]any) error {
	st, err := d.userState(id)
	if err != nil {
		return err
	}
	switch method + " " + what {
	case "POST rename", "POST invites", "DELETE invites", "POST members/role", "DELETE members",
		"POST devices/rename", "DELETE devices", "POST devices/exit":
	default:
		return errors.New("geçersiz işlem")
	}
	err = client.Manage(st, netID, method, what, body)
	if err == nil {
		d.kickNow()
	}
	return err
}

// Logout, bu kullanıcının hesabından çıkar. Cihazı ekleyen kullanıcı ya da yönetici
// çıkarsa cihaz da ağdan çıkarılır.
func (d *Daemon) Logout(id Identity) error {
	d.mu.Lock()
	u := d.m.Users[id.Key]
	leave := d.st != nil && d.st.Token != "" && d.canDeviceLocked(id)
	d.mu.Unlock()
	if u != nil && u.UserToken != "" {
		if st, err := d.userState(id); err == nil {
			client.UserLogout(st)
		}
	}
	d.mu.Lock()
	if u != nil {
		u.UserToken, u.UseExit = "", ""
	}
	d.saveLocked()
	d.mu.Unlock()
	if leave {
		return d.LeaveNetwork(id)
	}
	d.kickNow()
	return nil
}

// LeaveNetwork, cihazı ağdan çıkarır.
func (d *Daemon) LeaveNetwork(id Identity) error {
	d.mu.Lock()
	ok := d.canDeviceLocked(id)
	st := d.st
	d.mu.Unlock()
	if !ok {
		return errDevice
	}
	if st == nil || st.Token == "" {
		return nil
	}
	d.disconnect()
	client.DeviceLogout(st) // sunucuya ulaşılamasa da yerelde çıkılır
	d.mu.Lock()
	defer d.mu.Unlock()
	st.Token, st.NetworkID = "", ""
	d.m.Owner, d.nm, d.lastErr = "", nil, ""
	d.saveLocked()
	return st.Save(d.statePath())
}

// Connect, kayıtlı cihazla tüneli açar.
func (d *Daemon) Connect(id Identity) error {
	d.mu.Lock()
	ok := d.canDeviceLocked(id) || d.m.Owner == ""
	if ok {
		d.m.Off = false
		d.saveLocked()
	}
	d.mu.Unlock()
	if !ok {
		return errDevice
	}
	return d.connect()
}

// Disconnect, tüneli kapatır; bilgisayardaki herkesi etkilediği için yetki ister.
func (d *Daemon) Disconnect(id Identity) error {
	d.mu.Lock()
	ok := d.canDeviceLocked(id)
	if ok {
		d.m.Off = true
		d.saveLocked()
	}
	d.mu.Unlock()
	if !ok {
		return errDevice
	}
	d.disconnect()
	return nil
}

func (d *Daemon) connect() error {
	d.mu.Lock()
	if d.cancel != nil || d.connecting {
		d.mu.Unlock()
		return nil
	}
	if d.st == nil || d.st.Token == "" {
		d.mu.Unlock()
		return errNotJoined
	}
	d.connecting, d.lastErr = true, ""
	d.mu.Unlock()

	st, ep, err := client.Prepare(client.JoinOptions{StatePath: d.statePath()})
	if err != nil {
		d.mu.Lock()
		d.connecting, d.lastErr = false, err.Error()
		d.mu.Unlock()
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	done, kick := make(chan struct{}), make(chan struct{}, 1)
	d.mu.Lock()
	d.st, d.cancel, d.done, d.kick, d.nm = st, cancel, done, kick, nil
	d.mu.Unlock()

	hooks := &client.Hooks{
		Kick: kick,
		Exit: d.plan,
		OnNetMap: func(nm *api.NetMap) {
			d.mu.Lock()
			d.nm, d.lastSeen, d.connecting, d.lastErr = nm, time.Now(), false, ""
			d.mu.Unlock()
		},
		OnError: func(err error) {
			d.mu.Lock()
			d.lastErr = err.Error()
			d.mu.Unlock()
		},
	}
	go func() {
		defer close(done)
		err := client.Up(ctx, st, ep, hooks)
		d.mu.Lock()
		if err != nil {
			d.lastErr = err.Error()
		}
		d.cancel, d.connecting, d.nm = nil, false, nil
		d.mu.Unlock()
	}()
	return nil
}

func (d *Daemon) disconnect() {
	d.mu.Lock()
	cancel, done := d.cancel, d.done
	d.mu.Unlock()
	if cancel == nil {
		return
	}
	cancel()
	<-done
}

func (d *Daemon) kickNow() {
	d.mu.Lock()
	d.kickLocked()
	d.mu.Unlock()
}

func (d *Daemon) kickLocked() {
	if d.kick != nil {
		select {
		case d.kick <- struct{}{}:
		default:
		}
	}
}

func (d *Daemon) device(id Identity) (*client.State, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.st == nil || d.st.Token == "" {
		return nil, errNotJoined
	}
	if !d.canDeviceLocked(id) {
		return nil, errDevice
	}
	st := *d.st
	st.Server = client.DefaultServer
	return &st, nil
}

// SetBlock, bu cihazın ağı göreceği bloğu değiştirir ("auto" = varsayılana dön).
func (d *Daemon) SetBlock(id Identity, block string) (string, error) {
	st, err := d.device(id)
	if err != nil {
		return "", err
	}
	p, err := client.SetIPBlock(st, strings.TrimSpace(block))
	if err != nil {
		return "", err
	}
	d.kickNow()
	return p.Block.String(), nil
}

// SetVPNServer, bu cihazı VPN sunucusu yapar ya da bunu kapatır.
func (d *Daemon) SetVPNServer(id Identity, on bool) error {
	st, err := d.device(id)
	if err != nil {
		return err
	}
	if err := client.SetExit(st, on); err != nil {
		return err
	}
	d.kickNow()
	return nil
}

// UseVPN, bu kullanıcının internet trafiğini verilen VPN sunucusu üzerinden geçirir;
// boşsa kapatır. Linux'ta yalnızca bu kullanıcıyı etkiler. Windows'ta tüm bilgisayarı
// etkiler, açanın oturumu kapanınca ya da başka kullanıcıya geçilince kapanır.
func (d *Daemon) UseVPN(id Identity, publicKey string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.st == nil || d.st.Token == "" {
		return errNotJoined
	}
	if d.m.ForceExit != "" {
		return errForced
	}
	if publicKey != "" {
		for k, o := range d.m.Users {
			if k == id.Key || o.UseExit == "" {
				continue
			}
			if !d.perUser {
				if !id.Admin {
					return errors.New("VPN şu an " + o.Name + " tarafından kullanılıyor")
				}
				o.UseExit, o.Session = "", 0 // yönetici devralır
			} else if o.UseExit != publicKey {
				return errors.New("bu bilgisayarda başka bir kullanıcı farklı bir VPN sunucusu kullanıyor; aynı anda yalnızca biri kullanılabilir")
			}
		}
	}
	u := d.prefsLocked(id)
	u.UseExit, u.Session = publicKey, id.Session
	d.kickLocked()
	return d.saveLocked()
}

// SetKillSwitch: açıksa VPN sunucusuna ulaşılamadığında bu kullanıcının interneti kesilir.
func (d *Daemon) SetKillSwitch(id Identity, on bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.m.ForceExit != "" {
		return errForced
	}
	d.prefsLocked(id).KillSwitch = on
	d.kickLocked()
	return d.saveLocked()
}

// SetForce, VPN'i bilgisayardaki herkese zorunlu kılar (publicKey boşsa kaldırır).
func (d *Daemon) SetForce(id Identity, publicKey string, kill bool) error {
	if !id.Admin {
		return errAdmin
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.m.ForceExit, d.m.ForceKill = publicKey, kill && publicKey != ""
	d.kickLocked()
	return d.saveLocked()
}

// SessionEnded (Windows): oturum kapandı ya da konsol başka oturuma geçti. O oturumdan
// açılmış VPN kapatılır (zorunlu VPN etkilenmez).
func (d *Daemon) SessionEnded(session uint32, consoleSwitch bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	changed := false
	for _, u := range d.m.Users {
		if u.UseExit == "" {
			continue
		}
		if (!consoleSwitch && u.Session == session) || (consoleSwitch && u.Session != session) {
			u.UseExit, u.Session, changed = "", 0, true
			log.Printf("%s kullanıcısının oturumu bitti; VPN kapatıldı", u.Name)
		}
	}
	if changed {
		d.kickLocked()
		d.saveLocked()
	}
}
