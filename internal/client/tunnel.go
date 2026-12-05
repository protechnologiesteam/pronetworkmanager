package client

import (
	"context"
	"encoding/hex"
	"fmt"
	"log"
	"net/netip"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"pronetworkmanager/internal/api"
	"pronetworkmanager/internal/ipam"
)

const (
	InterfaceName = "ProNet"
	MTU           = 1280
	PollInterval  = 10 * time.Second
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
	dev := device.NewDevice(nat, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "wg: "))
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

	var lastPeers string
	var lastSelf netip.Addr
	apply := func() {
		nm, err := FetchNetMap(st, api.NetMapRequest{Endpoint: endpoint, LocalPrefixes: LocalPrefixes()})
		if err != nil {
			report(fmt.Errorf("netmap alınamadı: %w", err))
			return
		}
		peerCfg, err := buildPeerConfig(nm)
		if err != nil {
			report(fmt.Errorf("netmap işlenemedi: %w", err))
			return
		}
		if peerCfg != lastPeers {
			if err := dev.IpcSet("replace_peers=true\n" + peerCfg); err != nil {
				report(fmt.Errorf("WireGuard yapılandırılamadı: %w", err))
				return
			}
			lastPeers = peerCfg
			log.Printf("%d eş: %s", len(nm.Peers), describePeers(nm))
		}
		if nm.Self.IP != lastSelf {
			nat.SetBlocks(nm.Self.Block, ipam.CanonicalBlock)
			if err := ncfg.Apply(nm.Self.IP, nm.Self.Block); err != nil {
				report(fmt.Errorf("arayüz yapılandırılamadı: %w", err))
				return
			}
			log.Printf("%s: bu cihaz %s, numara %d, blok %s (bu cihazın adresi %s)",
				nm.Network, nm.Self.Name, nm.Self.Index, nm.Self.Block, nm.Self.IP)
			log.Printf("eşler: %s", describePeers(nm))
			lastSelf = nm.Self.IP
		}
		if hooks.OnNetMap != nil {
			hooks.OnNetMap(nm)
		}
	}

	apply()
	t := time.NewTicker(PollInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			log.Printf("ProNet kapatılıyor")
			return nil
		case <-t.C:
			apply()
		case <-hooks.Kick:
			apply()
		}
	}
}

// buildPeerConfig, eşleri tünel içi (ortak) adresleriyle WireGuard'a tanıtır.
func buildPeerConfig(nm *api.NetMap) (string, error) {
	var b strings.Builder
	for _, p := range nm.Peers {
		h, err := keyHex(p.PublicKey)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "public_key=%s\n", h)
		if p.Endpoint != "" {
			fmt.Fprintf(&b, "endpoint=%s\n", p.Endpoint)
		}
		fmt.Fprintf(&b, "persistent_keepalive_interval=25\nallowed_ip=%s/32\n", ipam.Canonical(p.Index))
	}
	return b.String(), nil
}

func describePeers(nm *api.NetMap) string {
	s := make([]string, len(nm.Peers))
	for i, p := range nm.Peers {
		s[i] = fmt.Sprintf("%s=%s", p.Name, p.IP)
	}
	return strings.Join(s, " ")
}
