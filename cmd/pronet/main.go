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
	"syscall"
	"text/tabwriter"
	"time"

	"pronetworkmanager/internal/api"
	"pronetworkmanager/internal/client"
)

const usage = `Pro Network Manager - ProNet istemcisi

Kullanım:
  pronet up [--name AD --port 41700 --endpoint IP:PORT]
  pronet status
  pronet ip
  pronet setipblock <blok>      bu cihazın ağı göreceği blok: 10.10.3.*, 192.168.4.0/24 veya auto
  pronet logout                 bu cihazı ağdan çıkarır (yeniden eklemek için: pronet up)

Ortak bayrak: --state DOSYA (varsayılan: %s)
`

func main() {
	log.SetFlags(log.Ltime)
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, usage, client.DefaultStatePath())
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "up":
		err = cmdUp(args)
	case "status":
		err = cmdStatus(args)
	case "ip":
		err = cmdIP(args)
	case "setipblock":
		err = cmdSetIPBlock(args)
	case "logout":
		err = cmdLogout(args)
	default:
		fmt.Fprintf(os.Stderr, usage, client.DefaultStatePath())
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "hata:", err)
		os.Exit(1)
	}
}

func loadState(fs *flag.FlagSet, args []string) (*client.State, []string, error) {
	path := fs.String("state", client.DefaultStatePath(), "durum dosyası")
	if err := fs.Parse(args); err != nil {
		return nil, nil, err
	}
	st, err := client.LoadState(*path)
	if err != nil {
		return nil, nil, errors.New("bu cihaz henüz bir ağa eklenmemiş; önce `pronet up` çalıştırın")
	}
	st.Server = client.DefaultServer
	return st, fs.Args(), nil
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
	return client.Up(ctx, st, ep, nil)
}

func cmdStatus(args []string) error {
	st, _, err := loadState(flag.NewFlagSet("status", flag.ExitOnError), args)
	if err != nil {
		return err
	}
	nm, err := client.FetchNetMap(st, api.NetMapRequest{})
	if err != nil {
		return err
	}
	fmt.Printf("Ağ: %s\nBu cihazın bloğu: %s (diğer cihazlar bu cihaza kendi bloklarında .%d ile ulaşır)\n\n",
		nm.Network, nm.Self.Block, nm.Self.Index)
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "BU CİHAZDAN ADRES\tNO\tAD\tKENDİ BLOĞU\tDURUM\tUÇ NOKTA\tSON GÖRÜLME")
	row := func(p api.Peer, self bool) {
		durum := "çevrimdışı"
		if p.Online {
			durum = "çevrimiçi"
		}
		name := p.Name
		if self {
			name += " (bu cihaz)"
		}
		fmt.Fprintf(w, "%s\t%d\t%s\t%s\t%s\t%s\t%s\n", p.IP, p.Index, name, p.Block, durum, p.Endpoint, ago(p.LastSeen))
	}
	row(nm.Self, true)
	for _, p := range nm.Peers {
		row(p, false)
	}
	return w.Flush()
}

func cmdIP(args []string) error {
	st, _, err := loadState(flag.NewFlagSet("ip", flag.ExitOnError), args)
	if err != nil {
		return err
	}
	nm, err := client.FetchNetMap(st, api.NetMapRequest{})
	if err != nil {
		return err
	}
	fmt.Println(nm.Self.IP)
	return nil
}

func cmdSetIPBlock(args []string) error {
	st, rest, err := loadState(flag.NewFlagSet("setipblock", flag.ExitOnError), args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		return errors.New("kullanım: pronet setipblock <blok>   ör. 10.10.3.*")
	}
	p, err := client.SetIPBlock(st, rest[0])
	if err != nil {
		return err
	}
	fmt.Printf("Bu cihazın bloğu artık %s; bu cihaz kendini %s olarak görür, diğerlerini aynı blokta kendi numaralarıyla.\n"+
		"Diğer cihazlar etkilenmez. Çalışan `pronet up` hemen uygular.\n", p.Block, p.IP)
	return nil
}

func ago(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	d := time.Since(t).Round(time.Second)
	return d.String() + " önce"
}

func cmdLogout(args []string) error {
	fs := flag.NewFlagSet("logout", flag.ExitOnError)
	path := fs.String("state", client.DefaultStatePath(), "durum dosyası")
	fs.Parse(args)
	st, err := client.LoadState(*path)
	if err != nil || st.Token == "" {
		return errors.New("bu cihaz bir ağda değil")
	}
	st.Server = client.DefaultServer
	if err := client.DeviceLogout(st); err != nil {
		fmt.Fprintln(os.Stderr, "uyarı: sunucuya bildirilemedi:", err)
	}
	st.Token, st.NetworkID = "", ""
	if err := st.Save(*path); err != nil {
		return err
	}
	fmt.Println("Cihaz ağdan çıkarıldı. Çalışan bir servis varsa yeniden başlatın.")
	return nil
}
