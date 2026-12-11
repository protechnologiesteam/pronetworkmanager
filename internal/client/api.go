package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"

	"pronetworkmanager/internal/api"
)

var httpc = &http.Client{Timeout: 10 * time.Second}

// pollc, long-poll istekleri içindir: süre bağlamla (context) sınırlanır.
var pollc = &http.Client{}

func call(method, server, path, token string, body, out any) error {
	return callCtx(context.Background(), httpc, method, server, path, token, body, out)
}

func callCtx(ctx context.Context, hc *http.Client, method, server, path, token string, body, out any) error {
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(server, "/")+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		var e api.Error
		json.NewDecoder(resp.Body).Decode(&e)
		return fmt.Errorf("sunucu %d: %s", resp.StatusCode, e.Error)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// --- Giriş ---

func LoginStart(server string, req api.LoginStartRequest) (*api.LoginStartResponse, error) {
	var out api.LoginStartResponse
	return &out, call("POST", server, "/api/login/start", "", req, &out)
}

// LoginWait, tarayıcıdaki giriş tamamlanana ya da süresi dolana kadar bekler.
func LoginWait(ctx context.Context, server string, st *api.LoginStartResponse) (*api.LoginPollResponse, error) {
	for {
		var out api.LoginPollResponse
		pctx, cancel := context.WithTimeout(ctx, api.LongPollTimeout+15*time.Second)
		err := callCtx(pctx, pollc, "POST", server, "/api/login/poll", "", api.LoginPollRequest{URL: st.URL, Secret: st.Secret}, &out)
		cancel()
		switch {
		case ctx.Err() != nil:
			return nil, ctx.Err()
		case err != nil:
			select { // ağ hatası: kısa bekleyip yeniden dene
			case <-time.After(3 * time.Second):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		case out.Status == "done":
			return &out, nil
		case out.Status == "expired":
			return nil, ErrLoginExpired
		}
	}
}

var ErrLoginExpired = errors.New("giriş linkinin süresi doldu; yeniden deneyin")

// --- Hesap (uygulama anahtarı) ---

func Me(st *State) (*api.Me, error) {
	var out api.Me
	return &out, call("GET", st.Server, "/api/me", st.UserToken, nil, &out)
}

func RegisterDevice(st *State, netID string, dev api.DeviceInfo) (*api.DeviceRegisterResponse, error) {
	var out api.DeviceRegisterResponse
	return &out, call("POST", st.Server, "/api/device/register", st.UserToken, api.DeviceRegisterRequest{NetworkID: netID, Device: dev}, &out)
}

func CreateNetwork(st *State, name string) (*api.NetworkRef, error) {
	var out api.NetworkRef
	return &out, call("POST", st.Server, "/api/networks", st.UserToken, api.NameRequest{Name: name}, &out)
}

func AcceptInvite(st *State, netID string) (*api.Me, error) {
	var out api.Me
	return &out, call("POST", st.Server, "/api/invites/"+url.PathEscape(netID)+"/accept", st.UserToken, nil, &out)
}

func NetworkDetail(st *State, netID string) (*api.NetworkDetail, error) {
	var out api.NetworkDetail
	return &out, call("GET", st.Server, "/api/networks/"+url.PathEscape(netID), st.UserToken, nil, &out)
}

// Manage, bir ağda yönetim işlemi yapar (ör. "POST", "invites", api.InviteRequest{...}).
func Manage(st *State, netID, method, what string, body any) error {
	var out map[string]any
	return call(method, st.Server, "/api/networks/"+url.PathEscape(netID)+"/"+what, st.UserToken, body, &out)
}

// UserLogout, uygulama oturumunu kapatır.
func UserLogout(st *State) error {
	var out map[string]any
	return call("POST", st.Server, "/api/me/logout", st.UserToken, nil, &out)
}

// DeviceLogout, bu cihazı ağdan çıkarır.
func DeviceLogout(st *State) error {
	var out map[string]any
	return call("POST", st.Server, "/api/logout", st.Token, nil, &out)
}

func FetchNetMap(st *State, req api.NetMapRequest) (*api.NetMap, error) {
	var out api.NetMap
	return &out, call("POST", st.Server, "/api/netmap", st.Token, req, &out)
}

// PollNetMap, long-poll ile netmap ister: sunucu ağda değişiklik olana kadar bekletir.
func PollNetMap(ctx context.Context, st *State, req api.NetMapRequest) (*api.NetMap, error) {
	ctx, cancel := context.WithTimeout(ctx, api.LongPollTimeout+15*time.Second)
	defer cancel()
	var out api.NetMap
	return &out, callCtx(ctx, pollc, "POST", st.Server, "/api/netmap", st.Token, req, &out)
}

func SetIPBlock(st *State, block string) (*api.Peer, error) {
	var out api.Peer
	return &out, call("POST", st.Server, "/api/setipblock", st.Token, api.SetIPBlockRequest{Block: block}, &out)
}

// SetExit, bu cihazın VPN sunucusu olmasını açar/kapatır.
func SetExit(st *State, on bool) error {
	var out api.Peer
	return call("POST", st.Server, "/api/exit", st.Token, api.ExitRequest{Enabled: on}, &out)
}

// LocalIPToward, sunucuya giderken kullanılan yerel IP'yi bulur (paket göndermez).
func LocalIPToward(server string) (string, error) {
	u, err := url.Parse(server)
	if err != nil {
		return "", err
	}
	ip, err := localIPFor(u.Hostname())
	if err != nil {
		return "", err
	}
	// Sunucu aynı makinedeyse (127.0.0.1) yerel adres de loopback çıkar;
	// diğer cihazlar buna ulaşamaz. Bu durumda varsayılan rotadaki LAN IP'sini kullan.
	// Aynı şekilde sunucuya Tailscale gibi başka bir VPN üzerinden gidiliyorsa
	// (CGNAT 100.64.0.0/10) o adres de yerel ağdaki cihazlar için kullanışsızdır.
	if ip.IsLoopback() || isCGNAT(ip) {
		return localIPForStr("1.1.1.1")
	}
	return ip.String(), nil
}

func localIPForStr(host string) (string, error) {
	ip, err := localIPFor(host)
	if err != nil {
		return "", err
	}
	return ip.String(), nil
}

// localIPFor, host'a giderken kullanılacak yerel IP'yi bulur (UDP "dial" paket göndermez).
func localIPFor(host string) (net.IP, error) {
	c, err := net.Dial("udp", net.JoinHostPort(host, "80"))
	if err != nil {
		return nil, err
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).IP, nil
}

// LocalPrefixes, cihazın bağlı olduğu yerel IPv4 ağlarını döndürür
// (ProNet arayüzü, loopback ve link-local hariç).
func LocalPrefixes() []netip.Prefix {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	seen := map[netip.Prefix]bool{}
	out := []netip.Prefix{}
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 || ifc.Name == InterfaceName {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || ipn.IP.To4() == nil {
				continue
			}
			ip, _ := netip.AddrFromSlice(ipn.IP.To4())
			if ip.IsLinkLocalUnicast() {
				continue
			}
			ones, bits := ipn.Mask.Size()
			if bits == 128 {
				ones -= 96
			}
			p := netip.PrefixFrom(ip, ones).Masked()
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

func isCGNAT(ip net.IP) bool {
	v4 := ip.To4()
	return v4 != nil && v4[0] == 100 && v4[1]&0xc0 == 64
}
