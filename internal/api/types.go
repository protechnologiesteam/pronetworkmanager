// Package api, Pro Network Manager koordinasyon sunucusu ile istemci arasındaki ortak tipleri içerir.
package api

import (
	"net/netip"
	"time"
)

const (
	OnlineAfter = 45 * time.Second
	// LongPollTimeout, sunucunun değişiklik beklerken isteği en fazla açık tuttuğu süre.
	LongPollTimeout = 25 * time.Second
)

// Roller: owner ağın sahibidir; admin cihaz/üye/davet yönetir; member yalnızca kendi cihazlarını.
const (
	RoleOwner  = "owner"
	RoleAdmin  = "admin"
	RoleMember = "member"
)

// Giriş türleri: app = uygulamaya (hesaba) giriş, network = linkle cihaz ekleme.
const (
	LoginApp     = "app"
	LoginNetwork = "network"
)

// DeviceInfo, ağa eklenecek cihazın kendini tanıtmasıdır.
type DeviceInfo struct {
	Name      string `json:"name"`
	PublicKey string `json:"public_key"`
	Endpoint  string `json:"endpoint,omitempty"`
	// LocalPrefixes, cihazın bağlı olduğu yerel ağlar; bu bloklar dağıtımda dolu sayılır.
	LocalPrefixes []netip.Prefix `json:"local_prefixes,omitempty"`
}

// LoginStartRequest: giriş başlatılır; sunucu bir giriş linki (credit) ve yoklama sırrı verir.
// Kind=network ise Device dolu olmalıdır (giriş bitince bu cihaz ağa eklenir).
type LoginStartRequest struct {
	Kind   string      `json:"kind"`
	Device *DeviceInfo `json:"device,omitempty"`
}

type LoginStartResponse struct {
	URL     string    `json:"url"`    // tarayıcıda açılacak giriş sayfası
	Secret  string    `json:"secret"` // yalnızca başlatan bilir; sonucu almak için gerekir
	Code    string    `json:"code"`   // eşleşme kodu: uygulamada gösterilir, sayfada girilir (oltalamaya karşı)
	Expires time.Time `json:"expires"`
}

type LoginPollRequest struct {
	URL    string `json:"url"`
	Secret string `json:"secret"`
}

// LoginPollResponse: Status pending | done | expired.
// app girişinde UserToken, network girişinde DeviceToken ve Self dolar.
type LoginPollResponse struct {
	Status      string `json:"status"`
	UserToken   string `json:"user_token,omitempty"`
	DeviceToken string `json:"device_token,omitempty"`
	Network     string `json:"network,omitempty"` // ağın adı
	Self        *Peer  `json:"self,omitempty"`
}

// User, giriş yapmış kişidir.
type User struct {
	ID    string `json:"id"`
	Email string `json:"email"`
	Name  string `json:"name"`
}

// NetworkRef, kullanıcının üye olduğu (ya da davet edildiği) bir ağdır.
type NetworkRef struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Role  string `json:"role"`
	Owner string `json:"owner,omitempty"` // ağı kuran kişinin adı (yoksa e-postası)
}

// Me, uygulamaya giriş yapmış kullanıcının hesabıdır.
type Me struct {
	User     User         `json:"user"`
	Networks []NetworkRef `json:"networks"`
	Invites  []NetworkRef `json:"invites"` // bekleyen davetler (Role: önerilen rol)
}

// DeviceRegisterRequest: uygulamaya giriş yapmış kullanıcı bu cihazı bir ağına ekler.
type DeviceRegisterRequest struct {
	NetworkID string     `json:"network_id"`
	Device    DeviceInfo `json:"device"`
}

type DeviceRegisterResponse struct {
	Network     string `json:"network"`
	DeviceToken string `json:"device_token"`
	Self        Peer   `json:"self"`
}

// NetworkDetail, bir ağın yönetim görünümüdür (üyeler, davetler, cihazlar).
type NetworkDetail struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	MyRole  string   `json:"my_role"`
	Members []Member `json:"members"`
	Invites []Invite `json:"invites"`
	Devices []Device `json:"devices"`
}

type Member struct {
	User
	Role string `json:"role"`
}

type Invite struct {
	Email   string    `json:"email"`
	Role    string    `json:"role"`
	By      string    `json:"by"` // davet edenin e-postası
	Expires time.Time `json:"expires"`
}

// Device, yönetim görünümündeki cihazdır (IP'si cihazın kendi bloğundadır).
type Device struct {
	Peer
	Owner       string    `json:"owner"` // sahibinin e-postası
	OwnerName   string    `json:"owner_name"`
	Created     time.Time `json:"created"`
	BlockManual bool      `json:"block_manual"`
}

type NameRequest struct {
	Name string `json:"name"`
}

type InviteRequest struct {
	Email string `json:"email"`
	Role  string `json:"role"`
}

type MemberRequest struct {
	UserID string `json:"user_id"`
	Role   string `json:"role,omitempty"`
}

type NodeRequest struct {
	PublicKey string `json:"public_key"`
	Name      string `json:"name,omitempty"`
}

// NetMapRequest, her yoklamada gönderilir: uç nokta ve güncel yerel ağlar.
type NetMapRequest struct {
	Endpoint string `json:"endpoint,omitempty"` // eski sürümler için: tek (yerel) adres
	// Endpoints, cihaza ulaşılabilecek adaylar: yerel adres ve STUN ile öğrenilen genel adres.
	Endpoints     []string       `json:"endpoints,omitempty"`
	LocalPrefixes []netip.Prefix `json:"local_prefixes,omitempty"`
	// Wait ve Version: long-poll. Wait doğruysa ve sunucunun sürümü Version'a eşitse,
	// sunucu ağda bir değişiklik olana kadar (en fazla LongPollTimeout) yanıtı bekletir.
	Wait    bool   `json:"wait,omitempty"`
	Version uint64 `json:"version,omitempty"`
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
	Endpoints []string     `json:"endpoints,omitempty"`
	// Relayed, istemcinin kendisinin doldurduğu bilgidir: bu eşe relay üzerinden mi gidiliyor.
	Relayed bool `json:"relayed,omitempty"`
	// DNSName, istemcinin doldurduğu MagicDNS adıdır (ör. "laptop.pnm").
	DNSName string `json:"dns_name,omitempty"`
	// Exit: cihaz VPN sunucusudur (çıkış noktası); diğer cihazlar internet trafiklerini
	// onun üzerinden geçirebilir.
	Exit     bool      `json:"exit,omitempty"`
	LastSeen time.Time `json:"last_seen"`
	Online   bool      `json:"online"`
}

type NetMap struct {
	Network   string `json:"network"`    // ağın adı
	NetworkID string `json:"network_id"` // ağın kimliği
	Version   uint64 `json:"version"`
	Self      Peer   `json:"self"`
	Peers     []Peer `json:"peers"`
	// ExitVia, istemcinin kendisinin doldurduğu bilgidir: internet trafiği şu an bu
	// VPN sunucusunun (public key) üzerinden gidiyor. Boşsa doğrudan.
	ExitVia string `json:"exit_via,omitempty"`
	// ExitBlocked: VPN sunucusuna ulaşılamıyor ve kill switch açık; internet kesik.
	ExitBlocked bool `json:"exit_blocked,omitempty"`
}

// ExitRequest, bir cihazın VPN sunucusu olmasını açar/kapatır. PublicKey yalnızca
// yönetim panelinden (başka bir cihaz için) gönderilir.
type ExitRequest struct {
	PublicKey string `json:"public_key,omitempty"`
	Enabled   bool   `json:"enabled"`
}

type SetIPBlockRequest struct {
	Block string `json:"block"`
}

type Error struct {
	Error string `json:"error"`
}
