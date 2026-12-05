// pronet: ProNetworkManager komut satırı istemcisi.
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

const usage = `ProNetworkManager - ProNet istemcisi

Kullanım:
  pronet up [--server URL --authkey KEY --name AD --port 41700 --endpoint IP:PORT]
  pronet status
  pronet ip
  pronet setipblock <blok>      bu cihazın ağı göreceği blok: 10.10.3.*, 192.168.4.0/24 veya auto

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
		return nil, nil, errors.New("bu cihaz henüz ProNet'e katılmamış; önce `pronet up` çalıştırın")
	}
	return st, fs.Args(), nil
}

func cmdUp(args []string) error {
	fs := flag.NewFlagSet("up", flag.ExitOnError)
	path := fs.String("state", client.DefaultStatePath(), "durum dosyası")
	server := fs.String("server", "", "koordinasyon sunucusu, ör. http://192.168.1.150:8470")
	authKey := fs.String("authkey", "", "ağa katılma anahtarı (ilk katılımda gerekli)")
	name := fs.String("name", "", "cihaz adı (varsayılan: bilgisayar adı)")
	port := fs.Int("port", 41700, "WireGuard UDP portu")
	endpoint := fs.String("endpoint", "", "diğer cihazların bu cihaza ulaşacağı IP:PORT (varsayılan: otomatik)")
	fs.Parse(args)

	st, ep, err := client.Prepare(client.JoinOptions{StatePath: *path, Server: *server, AuthKey: *authKey,
		Name: *name, Port: *port, Endpoint: *endpoint})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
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
	fmt.Printf("Ağ: %s   Sunucu: %s\nBu cihazın bloğu: %s (diğer cihazlar bu cihaza kendi bloklarında .%d ile ulaşır)\n\n",
		nm.Network, st.Server, nm.Self.Block, nm.Self.Index)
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
		"Diğer cihazlar etkilenmez. Çalışan `pronet up` en geç %s içinde uygular.\n", p.Block, p.IP, client.PollInterval)
	return nil
}

func ago(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	d := time.Since(t).Round(time.Second)
	return d.String() + " önce"
}
