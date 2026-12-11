// pronet: Pro Network Manager komut satırı istemcisi.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"pronetworkmanager/internal/api"
	"pronetworkmanager/internal/client"
	"pronetworkmanager/internal/daemon"
)

const usage = `Pro Network Manager - ProNet istemcisi

Kullanım:
  pronet status
  pronet login                  bu kullanıcıyı ProNet hesabına sokar (giriş linki yazdırılır)
  pronet join <ağ>              bu cihazı hesabınızdaki bir ağa ekler
  pronet ip
  pronet setipblock <blok>      bu cihazın ağı göreceği blok: 10.10.3.*, 192.168.4.0/24 veya auto
  pronet vpn-server on|off      bu cihazı VPN sunucusu yapar: diğer cihazlar internete buradan çıkabilir
  pronet vpn <cihaz>|off        internet trafiğini o cihaz (VPN sunucusu) üzerinden geçirir
  pronet killswitch on|off      VPN sunucusuna ulaşılamazsa interneti kes (trafik doğrudan gitmesin)
  pronet force <cihaz>|off [--kill]  (yönetici) VPN'i bilgisayardaki herkese zorunlu kılar
  pronet connect | disconnect   bağlantıyı açar / keser
  pronet logout                 hesaptan çıkar (cihazı ekleyen kullanıcıysanız cihaz da ağdan çıkar)

Bu komutlar %s servisine konuşur; yönetici yetkisi gerekmez.

Servis ve hata ayıklama:
  pronet daemon                 servisi ön planda çalıştırır (systemd / Windows bunu kendisi başlatır)
  pronet service install|uninstall   (Windows, yönetici) servisi kaydeder / kaldırır
  pronet up [--state DOSYA --name AD --port 41700 --endpoint IP:PORT]
                                servis olmadan, bu terminalde bağlanır (root/yönetici)
`

func main() {
	log.SetFlags(log.Ltime)
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, usage, daemon.ServiceName)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "daemon":
		err = cmdDaemon()
	case "service":
		err = cmdService(args)
	case "up":
		err = cmdUp(args)
	case "status":
		err = cmdStatus()
	case "ip":
		err = cmdIP()
	case "login":
		err = cmdLogin()
	case "join":
		err = cmdJoin(args)
	case "setipblock":
		err = cmdSetIPBlock(args)
	case "logout":
		err = daemon.Call("Logout", nil)
	case "connect":
		err = daemon.Call("Connect", nil)
	case "disconnect":
		err = daemon.Call("Disconnect", nil)
	case "vpn-server":
		err = cmdVPNServer(args)
	case "vpn":
		err = cmdVPN(args)
	case "killswitch":
		err = cmdKillSwitch(args)
	case "force":
		err = cmdForce(args)
	default:
		fmt.Fprintf(os.Stderr, usage, daemon.ServiceName)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "hata:", err)
		os.Exit(1)
	}
}

func cmdDaemon() error {
	d, err := daemon.New(daemon.DataDir())
	if err != nil {
		return err
	}
	if daemon.IsService() {
		return daemon.RunService(d)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return d.Run(ctx)
}

func status() (*daemon.Status, error) {
	var s daemon.Status
	return &s, daemon.Call("Status", &s)
}

func cmdUp(args []string) error {
	fs := flag.NewFlagSet("up", flag.ExitOnError)
	path := fs.String("state", client.DefaultStatePath(), "durum dosyası")
	name := fs.String("name", "", "cihaz adı (varsayılan: bilgisayar adı)")
	port := fs.Int("port", 41700, "WireGuard UDP portu")
	endpoint := fs.String("endpoint", "", "diğer cihazların bu cihaza ulaşacağı IP:PORT (varsayılan: otomatik)")
	fs.Parse(args)

	st, ep, err := client.Prepare(client.JoinOptions{StatePath: *path,
		Name: *name, Port: *port, Endpoint: *endpoint})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if st.Token == "" {
		err := client.LoginDevice(ctx, st, *path, ep, func(u, code string) {
			fmt.Println("Bu cihazı ağa eklemek için tarayıcıda açıp giriş yapın:")
			fmt.Println("  " + u)
			fmt.Println("Sayfa sorduğunda bu kodu yazın:  " + code)
		})
		if err != nil {
			return err
		}
	}
	// VPN seçimi durum dosyasından okunur: `pronet vpn` çalışan servisi kesmeden değiştirir.
	exit := func() string {
		if s, err := client.LoadState(*path); err == nil {
			return s.UseExit
		}
		return st.UseExit
	}
	kill := func() bool {
		if s, err := client.LoadState(*path); err == nil {
			return s.KillSwitch
		}
		return st.KillSwitch
	}
	plan := func() client.ExitPlan {
		return client.ExitPlan{Key: exit(), Machine: true, Kill: kill()}
	}
	return client.Up(ctx, st, ep, &client.Hooks{Exit: plan})
}

func cmdStatus() error {
	s, err := status()
	if err != nil {
		return err
	}
	if !s.Registered {
		fmt.Println("Bu cihaz henüz bir ağda değil. `pronet login` ve `pronet join <ağ>` ile ekleyin.")
		return nil
	}
	durum := "bağlı değil"
	switch {
	case s.Connected:
		durum = "bağlı"
	case s.Connecting:
		durum = "bağlanıyor"
	}
	fmt.Printf("Cihaz: %s   Ağ: %s   Durum: %s\n", s.Name, s.Network, durum)
	if s.Error != "" {
		fmt.Println("Hata:", s.Error)
	}
	if s.Self == nil {
		return nil
	}
	fmt.Printf("Bu cihazın bloğu: %s (diğer cihazlar bu cihaza kendi bloklarında .%d ile ulaşır)\n", s.Self.Block, s.Self.Index)
	if s.ExitVia != "" {
		fmt.Println("İnternet şu VPN sunucusundan çıkıyor:", peerName(s, s.ExitVia))
	} else if s.ExitBlock {
		fmt.Println("VPN sunucusuna ulaşılamıyor; kill switch açık, internet kesik.")
	}
	fmt.Println()
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "BU CİHAZDAN ADRES\tAD\tDNS\tDURUM\tSON GÖRÜLME")
	row := func(p api.Peer, self bool) {
		d := "çevrimdışı"
		if p.Online {
			d = "çevrimiçi"
			if p.Relayed {
				d += " (relay)"
			}
		}
		if p.Exit {
			d += ", VPN sunucusu"
		}
		name := p.Name
		if self {
			name += " (bu cihaz)"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", p.IP, name, p.DNSName, d, ago(p.LastSeen))
	}
	row(*s.Self, true)
	for _, p := range s.Peers {
		row(p, false)
	}
	return w.Flush()
}

func peerName(s *daemon.Status, key string) string {
	for _, p := range s.Peers {
		if p.PublicKey == key {
			return p.Name
		}
	}
	return key
}

func cmdIP() error {
	s, err := status()
	if err != nil {
		return err
	}
	if s.Self == nil {
		return errors.New("bağlı değil")
	}
	fmt.Println(s.Self.IP)
	return nil
}

func cmdLogin() error {
	var r map[string]string
	if err := daemon.Call("Login", &r); err != nil {
		return err
	}
	fmt.Println("Tarayıcıda açıp giriş yapın:")
	fmt.Println("  " + r["url"])
	fmt.Println("Sayfa sorduğunda bu kodu yazın:  " + r["code"])
	for i := 0; i < 15*60; i++ {
		time.Sleep(time.Second)
		s, err := status()
		if err != nil {
			return err
		}
		if !s.LoggingIn {
			if !s.LoggedIn {
				return errors.New("giriş tamamlanmadı")
			}
			fmt.Println("Giriş yapıldı.")
			return nil
		}
	}
	return errors.New("zaman aşımı")
}

func cmdJoin(args []string) error {
	if len(args) != 1 {
		return errors.New("kullanım: pronet join <ağ adı>")
	}
	var me api.Me
	if err := daemon.Call("Account", &me); err != nil {
		return err
	}
	var names []string
	for _, n := range me.Networks {
		names = append(names, n.Name)
		if strings.EqualFold(n.Name, args[0]) || n.ID == args[0] {
			if err := daemon.Call("UseNetwork", nil, n.ID); err != nil {
				return err
			}
			fmt.Printf("Bu cihaz %s ağına eklendi.\n", n.Name)
			return nil
		}
	}
	return fmt.Errorf("%q adlı bir ağınız yok; olanlar: %s", args[0], strings.Join(names, ", "))
}

func cmdSetIPBlock(args []string) error {
	if len(args) != 1 {
		return errors.New("kullanım: pronet setipblock <blok>   ör. 10.10.3.*")
	}
	var block string
	if err := daemon.Call("SetBlock", &block, args[0]); err != nil {
		return err
	}
	fmt.Printf("Bu cihazın bloğu artık %s. Diğer cihazlar etkilenmez.\n", block)
	return nil
}

func ago(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	d := time.Since(t).Round(time.Second)
	return d.String() + " önce"
}

func onOff(s string) (bool, error) {
	switch strings.ToLower(s) {
	case "on", "aç", "ac", "1":
		return true, nil
	case "off", "kapat", "0":
		return false, nil
	}
	return false, errors.New("on ya da off yazın")
}

func isOff(s string) bool { return strings.EqualFold(s, "off") || strings.EqualFold(s, "kapat") }

func cmdVPNServer(args []string) error {
	if len(args) != 1 {
		return errors.New("kullanım: pronet vpn-server on|off")
	}
	on, err := onOff(args[0])
	if err != nil {
		return err
	}
	if err := daemon.Call("SetVPNServer", nil, on); err != nil {
		return err
	}
	if on {
		fmt.Println("Bu cihaz artık VPN sunucusu. Diğer cihazlar `pronet vpn <bu cihazın adı>` ya da uygulamadan tek tıkla bağlanabilir.")
	} else {
		fmt.Println("VPN sunucusu kapatıldı.")
	}
	return nil
}

// exitKey, ad verilen VPN sunucusunun public key'ini bulur.
func exitKey(name string) (string, error) {
	s, err := status()
	if err != nil {
		return "", err
	}
	var names []string
	for _, p := range s.Peers {
		if !p.Exit {
			continue
		}
		names = append(names, p.Name)
		if strings.EqualFold(p.Name, name) || strings.EqualFold(p.DNSName, name) {
			return p.PublicKey, nil
		}
	}
	if len(names) == 0 {
		return "", errors.New("ağda VPN sunucusu yok; bir cihazda `pronet vpn-server on` çalıştırın")
	}
	return "", fmt.Errorf("%q adlı bir VPN sunucusu yok; olanlar: %s", name, strings.Join(names, ", "))
}

func cmdVPN(args []string) error {
	if len(args) != 1 {
		return errors.New("kullanım: pronet vpn <cihaz adı>|off")
	}
	if isOff(args[0]) {
		if err := daemon.Call("UseVPN", nil, ""); err != nil {
			return err
		}
		fmt.Println("VPN kapatıldı; internet trafiğiniz doğrudan gidiyor.")
		return nil
	}
	key, err := exitKey(args[0])
	if err != nil {
		return err
	}
	if err := daemon.Call("UseVPN", nil, key); err != nil {
		return err
	}
	fmt.Printf("İnternet trafiğiniz artık %s üzerinden gidiyor.\n", args[0])
	return nil
}

func cmdKillSwitch(args []string) error {
	if len(args) != 1 {
		return errors.New("kullanım: pronet killswitch on|off")
	}
	on, err := onOff(args[0])
	if err != nil {
		return err
	}
	if err := daemon.Call("SetKillSwitch", nil, on); err != nil {
		return err
	}
	if on {
		fmt.Println("Kill switch açık: VPN sunucusuna ulaşılamazsa internetiniz kesilir.")
	} else {
		fmt.Println("Kill switch kapalı: VPN sunucusuna ulaşılamazsa internet doğrudan gider.")
	}
	return nil
}

func cmdForce(args []string) error {
	fs := flag.NewFlagSet("force", flag.ExitOnError)
	kill := fs.Bool("kill", false, "VPN sunucusuna ulaşılamazsa herkesin internetini kes")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("kullanım: pronet force <cihaz adı>|off [--kill]")
	}
	if isOff(fs.Arg(0)) {
		if err := daemon.Call("SetForce", nil, "", false); err != nil {
			return err
		}
		fmt.Println("Zorunlu VPN kaldırıldı; her kullanıcı kendi seçimini yapabilir.")
		return nil
	}
	key, err := exitKey(fs.Arg(0))
	if err != nil {
		return err
	}
	if err := daemon.Call("SetForce", nil, key, *kill); err != nil {
		return err
	}
	fmt.Printf("Bu bilgisayardaki herkesin interneti artık %s üzerinden gidiyor; kullanıcılar bunu değiştiremez.\n", fs.Arg(0))
	return nil
}
