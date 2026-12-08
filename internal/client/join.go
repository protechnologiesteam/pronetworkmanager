package client

import (
	"context"
	"fmt"
	"log"
	"os"
	"strconv"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"pronetworkmanager/internal/api"
)

// DefaultServer, Pro Network Manager koordinasyon sunucusudur. Sabittir ve arayüzde gösterilmez.
const DefaultServer = "https://pnmserver.protechnologies.com.tr"

// JoinOptions, cihazı hazırlamak için gerekenlerdir. Boş alanlar kayıtlı durumdan alınır.
type JoinOptions struct {
	StatePath string
	Name      string // boşsa bilgisayar adı
	Port      int    // 0 ise 41700
	Endpoint  string // boşsa otomatik bulunur
}

// Prepare, durumu yükler (yoksa oluşturur), gerekirse WireGuard anahtarı üretir ve
// diğer cihazların bu cihaza ulaşacağı uç noktayı döndürür. Sunucuya kayıt yapmaz:
// cihaz anahtarı yoksa önce giriş (LoginDevice ya da uygulamada RegisterDevice) gerekir.
func Prepare(o JoinOptions) (*State, string, error) {
	st, err := LoadState(o.StatePath)
	if err != nil {
		st = &State{}
	}
	st.Server = DefaultServer // sabit; kullanıcı değiştiremez
	if o.Name != "" {
		st.Name = o.Name
	}
	if st.Name == "" {
		st.Name, _ = os.Hostname()
	}
	if o.Port != 0 {
		st.ListenPort = o.Port
	}
	if st.ListenPort == 0 {
		st.ListenPort = 41700
	}
	if st.PrivateKey == "" {
		k, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			return nil, "", err
		}
		st.PrivateKey = k.String()
	}
	if _, err := wgtypes.ParseKey(st.PrivateKey); err != nil {
		return nil, "", err
	}
	ep := o.Endpoint
	if ep == "" {
		lip, err := LocalIPToward(st.Server)
		if err != nil {
			return nil, "", fmt.Errorf("yerel IP bulunamadı: %w", err)
		}
		ep = lip + ":" + strconv.Itoa(st.ListenPort)
	}
	return st, ep, st.Save(o.StatePath)
}

// Device, bu cihazın sunucuya kendini tanıtma bilgisidir.
func (st *State) Device(endpoint string) api.DeviceInfo {
	k, _ := wgtypes.ParseKey(st.PrivateKey)
	return api.DeviceInfo{Name: st.Name, PublicKey: k.PublicKey().String(), Endpoint: endpoint, LocalPrefixes: LocalPrefixes()}
}

// LoginDevice, cihazı "linkle giriş" ile ağa ekler: giriş linkini ve eşleşme kodunu show'a verir,
// kullanıcı tarayıcıda giriş yapıp onaylayınca cihaz anahtarını kaydeder.
func LoginDevice(ctx context.Context, st *State, statePath, endpoint string, show func(url, code string)) error {
	dev := st.Device(endpoint)
	start, err := LoginStart(st.Server, api.LoginStartRequest{Kind: api.LoginNetwork, Device: &dev})
	if err != nil {
		return err
	}
	show(start.URL, start.Code)
	res, err := LoginWait(ctx, st.Server, start)
	if err != nil {
		return err
	}
	st.Token = res.DeviceToken
	if res.Self != nil {
		log.Printf("%s ağına eklendi: %s -> %s", res.Network, res.Self.Name, res.Self.IP)
	}
	return st.Save(statePath)
}

// LoginApp, uygulamaya (hesaba) giriş yapar: linki ve kodu show'a verir, giriş bitince
// uygulama oturum anahtarını kaydeder.
func LoginApp(ctx context.Context, st *State, statePath string, show func(url, code string)) error {
	start, err := LoginStart(st.Server, api.LoginStartRequest{Kind: api.LoginApp})
	if err != nil {
		return err
	}
	show(start.URL, start.Code)
	res, err := LoginWait(ctx, st.Server, start)
	if err != nil {
		return err
	}
	st.UserToken = res.UserToken
	return st.Save(statePath)
}
