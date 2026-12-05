package client

import (
	"errors"
	"fmt"
	"log"
	"os"
	"strconv"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"pronetworkmanager/internal/api"
)

// JoinOptions, cihazı ağa hazırlamak için gerekenlerdir. Boş alanlar kayıtlı durumdan alınır.
type JoinOptions struct {
	StatePath string
	Server    string // ör. http://192.168.1.150:8470
	AuthKey   string // ilk katılımda (ya da yeniden kayıtta) gerekli
	Name      string // boşsa bilgisayar adı
	Port      int    // 0 ise 41700
	Endpoint  string // boşsa otomatik bulunur
}

// Prepare, durumu yükler (yoksa oluşturur), gerekirse anahtar üretip sunucuya kaydolur
// ve diğer cihazların bu cihaza ulaşacağı uç noktayı döndürür. Komut satırı ve
// masaüstü uygulaması bu fonksiyonu ortak kullanır.
func Prepare(o JoinOptions) (*State, string, error) {
	st, err := LoadState(o.StatePath)
	if err != nil {
		st = &State{}
	}
	if o.Server != "" {
		st.Server = o.Server
	}
	if st.Server == "" {
		return nil, "", errors.New("sunucu adresi gerekli")
	}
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
	priv, err := wgtypes.ParseKey(st.PrivateKey)
	if err != nil {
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

	if st.Token == "" || o.AuthKey != "" {
		if o.AuthKey == "" {
			return nil, "", errors.New("ilk katılımda auth key gerekli")
		}
		resp, err := Register(st.Server, api.RegisterRequest{
			AuthKey: o.AuthKey, Name: st.Name, PublicKey: priv.PublicKey().String(), Endpoint: ep,
			LocalPrefixes: LocalPrefixes(),
		})
		if err != nil {
			return nil, "", err
		}
		st.Token = resp.Token
		log.Printf("%s ağına kaydedildi: %s -> %s", resp.Network, resp.Self.Name, resp.Self.IP)
	}
	return st, ep, st.Save(o.StatePath)
}
