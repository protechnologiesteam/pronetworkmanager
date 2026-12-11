package client

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"pronetworkmanager/internal/api"
	"pronetworkmanager/internal/ipam"
)

const (
	InterfaceName = "ProNet"
	MTU           = 1280
	// DirectTimeout: doğrudan adreste bu süre içinde el sıkışma olmazsa relay'e geçilir.
	DirectTimeout = 5 * time.Second
	// PathCheckInterval: yolların (doğrudan/relay) ne sıklıkla gözden geçirildiği.
	PathCheckInterval = 2 * time.Second
	// STUNInterval: genel adresin ne sıklıkla yeniden sorulduğu (modem eşlemesi değişebilir).
	STUNInterval = 30 * time.Second
)

func keyHex(b64 string) (string, error) {
	k, err := wgtypes.ParseKey(b64)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(k[:]), nil
}

// Hooks, Up'ın durumunu dışarıya (ör. masaüstü uygulamasına) bildirir. Hepsi isteğe bağlıdır.
type Hooks struct {
	OnNetMap func(*api.NetMap) // her başarılı yoklamada
	OnError  func(error)       // yoklama/yapılandırma hatasında
	Kick     <-chan struct{}   // gönderildiğinde beklemeden hemen yokla (ör. blok değişince)
	// Exit, internet trafiğinin hangi VPN sunucusundan ve kimin için geçeceğini verir.
	// Her uygulamada yeniden sorulur; böylece seçim bağlantıyı kesmeden değişir. Kill
	// açıksa sunucuya ulaşılamadığında internet kesilir (trafik doğrudan gitmez).
	Exit func() ExitPlan
}

// peerPath, bir eşe şu an hangi yoldan gidildiğidir.
type peerPath struct {
	candidates string    // eşin bildirdiği adreslerin özeti; değişirse yeniden denenir
	endpoint   string    // WireGuard'a verilen uç nokta
	relay      bool      // relay üzerinden mi
	since      time.Time // bu yola ne zaman geçildi
	exit       bool      // tüm internet (0.0.0.0/0) bu eşe mi gidiyor
}

// Up, ProNet arayüzünü açar ve ctx iptal edilene kadar netmap'i takip eder.
func Up(ctx context.Context, st *State, endpoint string, hooks *Hooks) error {
	if hooks == nil {
		hooks = &Hooks{}
	}
	report := func(err error) {
		log.Print(err)
		if hooks.OnError != nil {
			hooks.OnError(err)
		}
	}
	tdev, err := tun.CreateTUN(InterfaceName, MTU)
	if err != nil {
		return fmt.Errorf("TUN arayüzü oluşturulamadı (yönetici/root yetkisi ve Windows'ta wintun.dll gerekir): %w", err)
	}
	nat := newNatTun(tdev)
	bind := newProBind()
	dev := device.NewDevice(nat, bind, device.NewLogger(device.LogLevelError, "wg: "))
	defer dev.Close()

	priv, err := keyHex(st.PrivateKey)
	if err != nil {
		return err
	}
	if err := dev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\n", priv, st.ListenPort)); err != nil {
		return err
	}
	if err := dev.Up(); err != nil {
		return err
	}

	ncfg := newNetConfigurator(tdev)
	defer ncfg.Close()

	relay := newRelayClient(st, bind.deliverRelay)
	bind.setRelay(relay)
	go relay.run(ctx)

	paths := map[string]*peerPath{} // public key -> yol
	var lastSelf netip.Addr
	var nm *api.NetMap

	// İlk yoklamadan önce genel adresi öğren (en fazla ~1 sn), böylece eşler bizi hemen bulur.
	bind.sendSTUN()
	for i := 0; i < 10 && !bind.Public().IsValid(); i++ {
		time.Sleep(100 * time.Millisecond)
	}
	endpoints := func() []string {
		eps := []string{endpoint}
		if pub := bind.Public(); pub.IsValid() && pub.String() != endpoint {
			eps = append(eps, pub.String())
		}
		return eps
	}

	// Netmap'i long-poll ile çeken döngü: sunucu değişiklik olunca hemen yanıtlar.
	type result struct {
		nm  *api.NetMap
		err error
	}
	results := make(chan result)
	var pollMu sync.Mutex
	var pollCancel context.CancelFunc
	repoll := func() { // bekleyen isteği kes, hemen yenisini gönder
		pollMu.Lock()
		if pollCancel != nil {
			pollCancel()
		}
		pollMu.Unlock()
	}
	go func() {
		var version uint64
		wait := false
		for ctx.Err() == nil {
			pctx, cancel := context.WithCancel(ctx)
			pollMu.Lock()
			pollCancel = cancel
			pollMu.Unlock()
			got, err := PollNetMap(pctx, st, api.NetMapRequest{Endpoint: endpoint, Endpoints: endpoints(),
				LocalPrefixes: LocalPrefixes(), Wait: wait, Version: version})
			interrupted := pctx.Err() != nil
			cancel()
			if interrupted {
				wait = false // kesildik (yeni adres/blok): beklemeden sor
				continue
			}
			select {
			case results <- result{got, err}:
			case <-ctx.Done():
				return
			}
			if err != nil {
				wait = false
				select {
				case <-time.After(3 * time.Second):
				case <-ctx.Done():
					return
				}
				continue
			}
			version, wait = got.Version, true
			if got.Version == 0 { // eski sunucu long-poll bilmiyor: 10 sn'de bir sor
				select {
				case <-time.After(10 * time.Second):
				case <-ctx.Done():
					return
				}
			}
		}
	}()

	var exitServer, exitServerSet bool
	var exitBlock netip.Prefix
	var exitWarned string
	bypass := newBypassResolver(st.Server)
	magic := newMagicDNS()
	defer magic.close()
	var magicWarned string
	apply := func() {
		// VPN sunucusu seçimi: yalnızca çevrimiçi ve gerçekten VPN sunucusu olan bir eş.
		var plan ExitPlan
		if hooks.Exit != nil {
			plan = hooks.Exit()
		}
		if nm.Self.Exit || !plan.Active() {
			plan = ExitPlan{}
		}
		exitKey := ""
		for _, p := range nm.Peers {
			if plan.Key != "" && p.PublicKey == plan.Key && p.Exit && p.Online {
				exitKey = plan.Key
			}
		}
		if err := updatePeers(dev, nm, paths, bind.Public(), relay.connected(), exitKey); err != nil {
			report(fmt.Errorf("WireGuard yapılandırılamadı: %w", err))
			return
		}
		if nm.Self.IP != lastSelf {
			nat.SetBlocks(nm.Self.Block, ipam.CanonicalBlock)
			if err := ncfg.Apply(nm.Self.IP, nm.Self.Block, ipam.V6(nm.Self.Index)); err != nil {
				report(fmt.Errorf("arayüz yapılandırılamadı: %w", err))
				return
			}
			log.Printf("%s: bu cihaz %s, numara %d, blok %s (bu cihazın adresi %s)",
				nm.Network, nm.Self.Name, nm.Self.Index, nm.Self.Block, nm.Self.IP)
			log.Printf("eşler: %s", describePeers(nm))
			lastSelf = nm.Self.IP
		}
		if nm.Self.Exit != exitServer || !exitServerSet || (exitServer && nm.Self.Block != exitBlock) {
			if err := ncfg.SetExitServer(nm.Self.Block, nm.Self.Exit); err != nil {
				report(fmt.Errorf("VPN sunucusu açılamadı: %w", err))
			} else {
				exitServer, exitServerSet, exitBlock = nm.Self.Exit, true, nm.Self.Block
				if exitServer {
					log.Printf("bu cihaz VPN sunucusu: diğer cihazlar internete buradan çıkabilir")
				}
			}
		}
		var via string
		blocked := false
		dnsAll := false
		switch {
		case !plan.Machine && plan.Key != "":
			// Kullanıcı başına (Linux): ulaşılabiliyorsa herkes, değilse yalnızca kill
			// switch'i açık olanlar tünele girer; tünelde internet için eş olmadığından
			// onların paketleri atılır.
			var users []UIDRange
			for _, u := range plan.Users {
				if exitKey != "" || u.Kill {
					users = append(users, u.UIDs)
				}
			}
			if err := ncfg.SetExitUsers(users); err != nil {
				if msg := err.Error(); msg != exitWarned {
					report(fmt.Errorf("VPN kuralları kurulamadı: %w", err))
					exitWarned = msg
				}
			} else {
				exitWarned = ""
				if exitKey != "" {
					via = exitKey
				} else {
					blocked = len(users) > 0
				}
				dnsAll = len(users) > 0
			}
		case plan.Key != "" && exitKey == "" && plan.Kill:
			// Kill switch: rotalar tünele gider ama tünelde internet için eş yok; paketler
			// atılır. Sunucu, STUN ve eş adresleri dışarıda kaldığı için bağlantı kendini toparlar.
			if err := ncfg.SetExitClient(true, bypass.addrs(nm)); err == nil {
				blocked, dnsAll = true, true
			}
		case exitKey != "":
			if err := ncfg.SetExitClient(true, bypass.addrs(nm)); err != nil {
				if msg := err.Error(); msg != exitWarned {
					report(fmt.Errorf("VPN rotaları kurulamadı: %w", err))
					exitWarned = msg
				}
				ncfg.SetExitClient(false, nil)
			} else {
				via, exitWarned, dnsAll = exitKey, "", true
			}
		default:
			ncfg.SetExitClient(false, nil)
			ncfg.SetExitUsers(nil)
		}
		if plan.Machine || plan.Key == "" {
			ncfg.SetExitUsers(nil)
		} else {
			ncfg.SetExitClient(false, nil)
		}
		magic.setTunnel(dnsAll)
		labels := magic.update(nm)
		var merr error
		if merr = magic.listen(nm.Self.IP, ipam.V6(nm.Self.Index)); merr == nil {
			merr = ncfg.SetMagicDNS(nm.Self.IP, dnsAll)
		}
		if merr != nil {
			if msg := merr.Error(); msg != magicWarned {
				logMagic(merr)
				magicWarned = msg
			}
		} else {
			magicWarned = ""
		}
		out := *nm
		out.Self.DNSName = labels[nm.Self.Index]
		out.ExitVia, out.ExitBlocked = via, blocked
		out.Peers = append([]api.Peer(nil), nm.Peers...)
		for i := range out.Peers {
			if p := paths[out.Peers[i].PublicKey]; p != nil {
				out.Peers[i].Relayed = p.relay
			}
			out.Peers[i].DNSName = labels[out.Peers[i].Index]
		}
		if hooks.OnNetMap != nil {
			hooks.OnNetMap(&out)
		}
	}

	check := time.NewTicker(PathCheckInterval) // doğrudan yol tutmadıysa relay'e geçiş
	defer check.Stop()
	stun := time.NewTicker(STUNInterval)
	defer stun.Stop()
	lastPublic := bind.Public()
	for {
		select {
		case <-ctx.Done():
			log.Printf("ProNet kapatılıyor")
			return nil
		case r := <-results:
			if r.err != nil {
				report(fmt.Errorf("netmap alınamadı: %w", r.err))
				continue
			}
			nm = r.nm
			apply()
		case <-check.C:
			if nm != nil {
				apply()
			}
			if pub := bind.Public(); pub != lastPublic { // genel adres değişti/ilk kez öğrenildi
				lastPublic = pub
				repoll()
			}
		case <-stun.C:
			bind.sendSTUN()
		case <-hooks.Kick:
			repoll()
		}
	}
}

// updatePeers, eşleri tünel içi (ortak) adresleriyle WireGuard'a tanıtır ve her eş
// için yol seçer: önce doğrudan (aynı NAT arkasındaysa yerel, değilse genel adres;
// iki taraf da birbirine keepalive yolladığı için modemlerde delik açılır),
// DirectTimeout içinde el sıkışma olmazsa relay.
func updatePeers(dev *device.Device, nm *api.NetMap, paths map[string]*peerPath, myPublic netip.AddrPort, relayUp bool, exitKey string) error {
	hs, err := lastHandshakes(dev)
	if err != nil {
		return err
	}
	var b strings.Builder
	seen := map[string]bool{}
	for _, p := range nm.Peers {
		h, err := keyHex(p.PublicKey)
		if err != nil {
			return err
		}
		seen[h] = true
		cands := p.Endpoints
		if len(cands) == 0 && p.Endpoint != "" {
			cands = []string{p.Endpoint} // eski sürüm istemci
		}
		key := strings.Join(cands, ",")
		path := paths[h]
		isExit := exitKey != "" && p.PublicKey == exitKey
		switch {
		case path == nil || path.candidates != key:
			path = &peerPath{candidates: key, endpoint: pickDirect(cands, myPublic), since: time.Now()}
			if path.endpoint == "" && relayUp {
				path.endpoint, path.relay = relayEndpointString(p.Index), true
			}
			paths[h] = path
			log.Printf("%s: %s", p.Name, describePath(path))
		case !path.relay && relayUp && time.Since(path.since) > DirectTimeout && !hs[h].After(path.since):
			path.endpoint, path.relay, path.since = relayEndpointString(p.Index), true, time.Now()
			log.Printf("%s: doğrudan bağlantı kurulamadı, %s", p.Name, describePath(path))
		case path.exit != isExit:
		default:
			continue // değişiklik yok
		}
		path.exit = isExit
		fmt.Fprintf(&b, "public_key=%s\n", h)
		if path.endpoint != "" {
			fmt.Fprintf(&b, "endpoint=%s\n", path.endpoint)
		}
		fmt.Fprintf(&b, "persistent_keepalive_interval=25\nreplace_allowed_ips=true\nallowed_ip=%s/32\nallowed_ip=%s/128\n", ipam.Canonical(p.Index), ipam.V6(p.Index))
		if isExit {
			b.WriteString("allowed_ip=0.0.0.0/0\nallowed_ip=::/0\n")
		}
	}
	for h := range paths {
		if !seen[h] {
			fmt.Fprintf(&b, "public_key=%s\nremove=true\n", h)
			delete(paths, h)
		}
	}
	if b.Len() == 0 {
		return nil
	}
	return dev.IpcSet(b.String())
}

// pickDirect, eşin adayları içinden doğrudan denenecek adresi seçer.
func pickDirect(cands []string, myPublic netip.AddrPort) string {
	var local, public string
	var publicIP netip.Addr
	for _, c := range cands {
		ap, err := netip.ParseAddrPort(c)
		if err != nil {
			continue
		}
		if isPublic(ap.Addr()) {
			if public == "" {
				public, publicIP = c, ap.Addr()
			}
		} else if local == "" {
			local = c
		}
	}
	switch {
	case public != "" && myPublic.IsValid() && publicIP == myPublic.Addr() && local != "":
		return local // aynı modemin arkasındayız
	case public != "":
		return public
	default:
		return local
	}
}

func isPublic(a netip.Addr) bool {
	return a.IsGlobalUnicast() && !a.IsPrivate() && !isCGNAT(net.IP(a.AsSlice()))
}

func describePath(p *peerPath) string {
	switch {
	case p.relay:
		return "relay üzerinden"
	case p.endpoint == "":
		return "adres yok"
	default:
		return "doğrudan " + p.endpoint
	}
}

// lastHandshakes, her eşin son el sıkışma zamanını döndürür (anahtar: hex public key).
func lastHandshakes(dev *device.Device) (map[string]time.Time, error) {
	out := map[string]time.Time{}
	s, err := dev.IpcGet()
	if err != nil {
		return nil, err
	}
	var cur string
	var sec int64
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), "=")
		switch k {
		case "public_key":
			cur = v
		case "last_handshake_time_sec":
			sec, _ = strconv.ParseInt(v, 10, 64)
			if sec > 0 && cur != "" {
				out[cur] = time.Unix(sec, 0)
			}
		}
	}
	return out, nil
}

func describePeers(nm *api.NetMap) string {
	s := make([]string, len(nm.Peers))
	for i, p := range nm.Peers {
		s[i] = fmt.Sprintf("%s=%s", p.Name, p.IP)
	}
	return strings.Join(s, " ")
}
