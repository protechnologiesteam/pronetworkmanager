// Package api, ProNet koordinasyon sunucusu ile istemci arasındaki ortak tipleri içerir.
package api

import (
	"net/netip"
	"time"
)

const (
	NetworkName = "ProNet"
	OnlineAfter = 45 * time.Second
)

type RegisterRequest struct {
	AuthKey   string `json:"auth_key"`
	Name      string `json:"name"`
	PublicKey string `json:"public_key"`
	Endpoint  string `json:"endpoint,omitempty"`
	// LocalPrefixes, cihazın bağlı olduğu yerel ağlar; bu bloklar dağıtımda dolu sayılır.
	LocalPrefixes []netip.Prefix `json:"local_prefixes,omitempty"`
}

// NetMapRequest, her yoklamada gönderilir: uç nokta ve güncel yerel ağlar.
type NetMapRequest struct {
	Endpoint      string         `json:"endpoint,omitempty"`
	LocalPrefixes []netip.Prefix `json:"local_prefixes,omitempty"`
}

type RegisterResponse struct {
	Network string `json:"network"`
	Token   string `json:"token"`
	Self    Peer   `json:"self"`
}

// Peer bir cihazdır. IP, cihazın isteği yapan cihazın bloğunda göründüğü adrestir
// (Self için: kendi bloğundaki kendi adresi). Block, cihazın kendi görünüm bloğudur.
type Peer struct {
	Name      string       `json:"name"`
	PublicKey string       `json:"public_key"`
	Index     int          `json:"index"`
	Block     netip.Prefix `json:"block"`
	IP        netip.Addr   `json:"ip"`
	Endpoint  string       `json:"endpoint,omitempty"`
	LastSeen  time.Time    `json:"last_seen"`
	Online    bool         `json:"online"`
}

type NetMap struct {
	Network string `json:"network"`
	Self    Peer   `json:"self"`
	Peers   []Peer `json:"peers"`
}

type SetIPBlockRequest struct {
	Block string `json:"block"`
}

type Error struct {
	Error string `json:"error"`
}
