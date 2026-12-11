package server

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/mail"
	"sort"
	"strings"
	"time"

	"pronetworkmanager/internal/api"
)

// ensureUserLocked, doğrulanmış Firebase kimliğinden kullanıcıyı bulur ya da oluşturur.
// Sunucunun --owner e-postasıyla ilk giriş yapan kişi, hesapsız eski cihazların
// "ProNet" ağının sahibi olur.
func (s *Server) ensureUserLocked(id *Identity) (*user, error) {
	if !id.EmailVerified || id.Email == "" {
		return nil, errors.New("e-posta adresi doğrulanmamış")
	}
	u := s.st.Users[id.UID]
	if u == nil {
		u = &user{ID: id.UID, Created: time.Now()}
		s.st.Users[id.UID] = u
		log.Printf("yeni hesap: %s", id.Email)
	}
	u.Email = id.Email
	if n := cleanName(id.Name); n != "" {
		u.Name = n
	} else if u.Name == "" {
		u.Name, _, _ = strings.Cut(id.Email, "@")
	}
	if s.opt.Owner != "" && strings.EqualFold(s.opt.Owner, u.Email) && s.legacyNodesLocked() > 0 {
		nw := s.createNetworkLocked(u, legacyNetName)
		for _, n := range s.st.Nodes {
			if s.st.Networks[n.Network] == nil || n.Network == "" {
				n.Network, n.Owner = nw.ID, u.ID
			}
		}
		log.Printf("eski cihazlar %s ağına ve %s hesabına bağlandı", nw.Name, u.Email)
	}
	return u, s.save()
}

// errNameTaken: ağ adları benzersizdir (büyük/küçük harf ayrımı yapılmaz).
var errNameTaken = "bu adla bir ağ zaten var; başka bir ad seçin"

func (s *Server) nameTakenLocked(name, exceptID string) bool {
	for _, nw := range s.st.Networks {
		if nw.ID != exceptID && strings.EqualFold(strings.ToLower(nw.Name), strings.ToLower(name)) {
			return true
		}
	}
	return false
}

// refLocked, ağın kullanıcıya gösterilen özetidir (kurucusuyla).
func (s *Server) refLocked(nw *network, role string) api.NetworkRef {
	ref := api.NetworkRef{ID: nw.ID, Name: nw.Name, Role: role}
	if o := s.st.Users[nw.Owner]; o != nil {
		ref.Owner = o.Name
		if ref.Owner == "" {
			ref.Owner = o.Email
		}
	}
	return ref
}

func (s *Server) createNetworkLocked(owner *user, name string) *network {
	nw := &network{ID: "n" + randHex(6), Name: name, Owner: owner.ID, Created: time.Now(),
		Members: map[string]string{owner.ID: api.RoleOwner}, Invites: map[string]*invite{}}
	s.st.Networks[nw.ID] = nw
	log.Printf("yeni ağ: %s (sahibi %s)", nw.Name, owner.Email)
	return nw
}

// pendingInvitesLocked, kullanıcının e-postasına gelmiş geçerli davetleri döndürür.
func (s *Server) pendingInvitesLocked(u *user) []api.NetworkRef {
	out := []api.NetworkRef{}
	for _, nw := range s.st.Networks {
		if inv := nw.Invites[u.Email]; inv != nil && time.Now().Before(inv.Expires) && nw.Members[u.ID] == "" {
			out = append(out, s.refLocked(nw, inv.Role))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *Server) networksOfLocked(u *user) []api.NetworkRef {
	out := []api.NetworkRef{}
	for _, nw := range s.st.Networks {
		if r := nw.Members[u.ID]; r != "" {
			out = append(out, s.refLocked(nw, r))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// acceptInviteLocked, kullanıcının bir ağa gelen davetini kabul eder.
func (s *Server) acceptInviteLocked(u *user, netID string) error {
	nw := s.st.Networks[netID]
	if nw == nil {
		return errors.New("ağ bulunamadı")
	}
	inv := nw.Invites[u.Email]
	if inv == nil || time.Now().After(inv.Expires) {
		return errors.New("bu ağa geçerli bir davetiniz yok")
	}
	nw.Members[u.ID] = inv.Role
	delete(nw.Invites, u.Email)
	log.Printf("%s, %s ağına katıldı (%s)", u.Email, nw.Name, inv.Role)
	return nil
}

func (s *Server) meLocked(u *user) api.Me {
	return api.Me{User: api.User{ID: u.ID, Email: u.Email, Name: u.Name},
		Networks: s.networksOfLocked(u), Invites: s.pendingInvitesLocked(u)}
}

// --- Uygulama (kullanıcı anahtarı pnu-…) ile yönetim API'si ---

func (s *Server) accountRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/me", s.userAuth(s.handleMe))
	m.HandleFunc("POST /api/me/logout", s.userAuth(s.handleUserLogout))
	m.HandleFunc("POST /api/device/register", s.userAuth(s.handleDeviceRegister))
	m.HandleFunc("POST /api/networks", s.userAuth(s.handleCreateNetwork))
	m.HandleFunc("POST /api/invites/{net}/accept", s.userAuth(s.handleAcceptInvite))
	m.HandleFunc("GET /api/networks/{net}", s.member(api.RoleMember, s.handleNetworkDetail))
	m.HandleFunc("POST /api/networks/{net}/rename", s.member(api.RoleOwner, s.handleRenameNetwork))
	m.HandleFunc("POST /api/networks/{net}/invites", s.member(api.RoleAdmin, s.handleInvite))
	m.HandleFunc("DELETE /api/networks/{net}/invites", s.member(api.RoleAdmin, s.handleCancelInvite))
	m.HandleFunc("POST /api/networks/{net}/members/role", s.member(api.RoleAdmin, s.handleSetRole))
	m.HandleFunc("DELETE /api/networks/{net}/members", s.member(api.RoleMember, s.handleRemoveMember))
	m.HandleFunc("POST /api/networks/{net}/devices/rename", s.member(api.RoleMember, s.handleRenameDevice))
	m.HandleFunc("DELETE /api/networks/{net}/devices", s.member(api.RoleMember, s.handleRemoveDevice))
	m.HandleFunc("POST /api/networks/{net}/devices/exit", s.member(api.RoleMember, s.handleDeviceExit))
}

func (s *Server) userAuth(h func(http.ResponseWriter, *http.Request, *user)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		var u *user
		if strings.HasPrefix(tok, "pnu-") {
			s.mu.Lock()
			u = s.st.Users[s.st.UserTokens[hashToken(tok)]]
			s.mu.Unlock()
		}
		if u == nil {
			writeErr(w, 401, "oturum geçersiz; yeniden giriş yapın")
			return
		}
		h(w, r, u)
	}
}

func roleRank(r string) int {
	switch r {
	case api.RoleOwner:
		return 3
	case api.RoleAdmin:
		return 2
	case api.RoleMember:
		return 1
	}
	return 0
}

// member: isteği yapan kullanıcının {net} ağında en az min rolüne sahip olmasını şart koşar.
// Üye olunmayan ağ "bulunamadı" döner (ağların varlığı sızdırılmaz).
func (s *Server) member(min string, h func(http.ResponseWriter, *http.Request, *user, *network, string)) http.HandlerFunc {
	return s.userAuth(func(w http.ResponseWriter, r *http.Request, u *user) {
		s.mu.Lock()
		nw := s.st.Networks[r.PathValue("net")]
		role := ""
		if nw != nil {
			role = nw.Members[u.ID]
		}
		s.mu.Unlock()
		if role == "" {
			writeErr(w, 404, "ağ bulunamadı")
			return
		}
		if roleRank(role) < roleRank(min) {
			writeErr(w, 403, "bu işlem için yetkiniz yok")
			return
		}
		h(w, r, u, nw, role)
	})
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(v); err != nil {
		writeErr(w, 400, "geçersiz istek")
		return false
	}
	return true
}

func (s *Server) handleMe(w http.ResponseWriter, _ *http.Request, u *user) {
	s.mu.Lock()
	defer s.mu.Unlock()
	writeJSON(w, s.meLocked(u))
}

func (s *Server) handleUserLogout(w http.ResponseWriter, r *http.Request, u *user) {
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.st.UserTokens, hashToken(tok))
	s.save()
	writeJSON(w, map[string]bool{"ok": true})
}

// handleDeviceRegister: uygulamaya giriş yapmış kullanıcı bu cihazı üye olduğu bir ağa ekler.
func (s *Server) handleDeviceRegister(w http.ResponseWriter, r *http.Request, u *user) {
	var req api.DeviceRegisterRequest
	if !decode(w, r, &req) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	nw := s.st.Networks[req.NetworkID]
	if nw == nil || nw.Members[u.ID] == "" {
		writeErr(w, 404, "ağ bulunamadı")
		return
	}
	if n := s.st.Nodes[req.Device.PublicKey]; n != nil && n.Network == nw.ID && n.Owner != u.ID && roleRank(nw.Members[u.ID]) < roleRank(api.RoleAdmin) {
		writeErr(w, 403, "bu cihaz başka bir kullanıcıya ait")
		return
	}
	n, tok, err := s.addNodeLocked(nw.ID, u.ID, &req.Device)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, api.DeviceRegisterResponse{Network: nw.Name, DeviceToken: tok, Self: viewOf(n, n)})
}

func (s *Server) handleCreateNetwork(w http.ResponseWriter, r *http.Request, u *user) {
	var req api.NameRequest
	if !decode(w, r, &req) {
		return
	}
	name := cleanName(req.Name)
	if name == "" {
		writeErr(w, 400, "ağ adı gerekli")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.nameTakenLocked(name, "") {
		writeErr(w, 409, errNameTaken)
		return
	}
	nw := s.createNetworkLocked(u, name)
	if err := s.save(); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, s.refLocked(nw, api.RoleOwner))
}

func (s *Server) handleAcceptInvite(w http.ResponseWriter, r *http.Request, u *user) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.acceptInviteLocked(u, r.PathValue("net")); err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	s.save()
	writeJSON(w, s.meLocked(u))
}

func (s *Server) handleNetworkDetail(w http.ResponseWriter, _ *http.Request, u *user, nw *network, role string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := api.NetworkDetail{ID: nw.ID, Name: nw.Name, MyRole: role, Members: []api.Member{}, Invites: []api.Invite{}, Devices: []api.Device{}}
	for uid, r := range nw.Members {
		if m := s.st.Users[uid]; m != nil {
			d.Members = append(d.Members, api.Member{User: api.User{ID: m.ID, Email: m.Email, Name: m.Name}, Role: r})
		}
	}
	sort.Slice(d.Members, func(i, j int) bool {
		if a, b := roleRank(d.Members[i].Role), roleRank(d.Members[j].Role); a != b {
			return a > b
		}
		return d.Members[i].Email < d.Members[j].Email
	})
	if roleRank(role) >= roleRank(api.RoleAdmin) {
		for email, inv := range nw.Invites {
			if time.Now().Before(inv.Expires) {
				by := ""
				if b := s.st.Users[inv.By]; b != nil {
					by = b.Email
				}
				d.Invites = append(d.Invites, api.Invite{Email: email, Role: inv.Role, By: by, Expires: inv.Expires})
			}
		}
		sort.Slice(d.Invites, func(i, j int) bool { return d.Invites[i].Email < d.Invites[j].Email })
	}
	for _, n := range s.st.Nodes {
		if n.Network != nw.ID {
			continue
		}
		dev := api.Device{Peer: viewOf(n, n), Created: n.Created, BlockManual: n.BlockManual}
		dev.Endpoint, dev.Endpoints = "", nil // yönetim görünümünde adresler gösterilmez
		if o := s.st.Users[n.Owner]; o != nil {
			dev.Owner, dev.OwnerName = o.Email, o.Name
		}
		d.Devices = append(d.Devices, dev)
	}
	sort.Slice(d.Devices, func(i, j int) bool { return d.Devices[i].Index < d.Devices[j].Index })
	writeJSON(w, d)
}

func (s *Server) handleRenameNetwork(w http.ResponseWriter, r *http.Request, _ *user, nw *network, _ string) {
	var req api.NameRequest
	if !decode(w, r, &req) {
		return
	}
	name := cleanName(req.Name)
	if name == "" {
		writeErr(w, 400, "ağ adı gerekli")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.nameTakenLocked(name, nw.ID) {
		writeErr(w, 409, errNameTaken)
		return
	}
	nw.Name = name
	s.save()
	writeJSON(w, map[string]bool{"ok": true})
}

func validRole(r string) bool { return r == api.RoleAdmin || r == api.RoleMember }

func (s *Server) handleInvite(w http.ResponseWriter, r *http.Request, u *user, nw *network, _ string) {
	var req api.InviteRequest
	if !decode(w, r, &req) {
		return
	}
	addr, err := mail.ParseAddress(strings.TrimSpace(req.Email))
	if err != nil {
		writeErr(w, 400, "geçersiz e-posta adresi")
		return
	}
	email := strings.ToLower(addr.Address)
	if req.Role == "" {
		req.Role = api.RoleMember
	}
	if !validRole(req.Role) {
		writeErr(w, 400, "rol admin ya da member olmalı")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for uid := range nw.Members {
		if m := s.st.Users[uid]; m != nil && m.Email == email {
			writeErr(w, 409, "bu kişi zaten üye")
			return
		}
	}
	if len(nw.Invites) >= 100 {
		writeErr(w, 429, "çok fazla bekleyen davet")
		return
	}
	nw.Invites[email] = &invite{Role: req.Role, By: u.ID, Expires: time.Now().Add(inviteTTL)}
	log.Printf("%s, %s ağına %s olarak davet edildi", email, nw.Name, req.Role)
	s.save()
	if s.mail != nil && s.mailGate.allow("invite:"+email) {
		inviter, netName, role := u.Name, nw.Name, req.Role
		if inviter == "" {
			inviter = u.Email
		}
		s.sendAsync("davet", func(ctx context.Context) error { return s.mail.sendInvite(ctx, email, inviter, netName, role) })
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) handleCancelInvite(w http.ResponseWriter, r *http.Request, _ *user, nw *network, _ string) {
	var req api.InviteRequest
	if !decode(w, r, &req) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(nw.Invites, strings.ToLower(strings.TrimSpace(req.Email)))
	s.save()
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) handleSetRole(w http.ResponseWriter, r *http.Request, u *user, nw *network, myRole string) {
	var req api.MemberRequest
	if !decode(w, r, &req) {
		return
	}
	if !validRole(req.Role) {
		writeErr(w, 400, "rol admin ya da member olmalı")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	myRole = nw.Members[u.ID] // kontrolden bu yana değişmiş olabilir
	cur := nw.Members[req.UserID]
	switch {
	case s.st.Networks[nw.ID] != nw || roleRank(myRole) < roleRank(api.RoleAdmin):
		writeErr(w, 403, "bu işlem için yetkiniz yok")
		return
	case cur == api.RoleAdmin && myRole != api.RoleOwner:
		writeErr(w, 403, "bir yöneticinin rolünü yalnızca ağın sahibi değiştirebilir")
		return
	case cur == "":
		writeErr(w, 404, "üye bulunamadı")
		return
	case cur == api.RoleOwner:
		writeErr(w, 403, "ağın sahibinin rolü değiştirilemez")
		return
	case req.UserID == u.ID:
		writeErr(w, 403, "kendi rolünüzü değiştiremezsiniz")
		return
	}
	nw.Members[req.UserID] = req.Role
	s.save()
	writeJSON(w, map[string]bool{"ok": true})
}

// handleRemoveMember: admin bir üyeyi çıkarır; üye kendini çıkarabilir (ağdan ayrılma).
// Üyenin o ağdaki cihazları da çıkarılır.
func (s *Server) handleRemoveMember(w http.ResponseWriter, r *http.Request, u *user, nw *network, myRole string) {
	var req api.MemberRequest
	if !decode(w, r, &req) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	myRole = nw.Members[u.ID] // kontrolden bu yana değişmiş olabilir
	target := nw.Members[req.UserID]
	switch {
	case s.st.Networks[nw.ID] != nw || myRole == "":
		writeErr(w, 404, "ağ bulunamadı")
		return
	case target == api.RoleAdmin && req.UserID != u.ID && myRole != api.RoleOwner:
		writeErr(w, 403, "bir yöneticiyi yalnızca ağın sahibi çıkarabilir")
		return
	case target == "":
		writeErr(w, 404, "üye bulunamadı")
		return
	case target == api.RoleOwner:
		writeErr(w, 403, "ağın sahibi çıkarılamaz")
		return
	case req.UserID != u.ID && roleRank(myRole) < roleRank(api.RoleAdmin):
		writeErr(w, 403, "bu işlem için yetkiniz yok")
		return
	}
	delete(nw.Members, req.UserID)
	for k, n := range s.st.Nodes {
		if n.Network == nw.ID && n.Owner == req.UserID {
			delete(s.st.Nodes, k)
		}
	}
	s.save()
	writeJSON(w, map[string]bool{"ok": true})
}

// canManageDevice: admin her cihazı, üye yalnızca kendi cihazlarını yönetir.
func (s *Server) deviceFor(w http.ResponseWriter, r *http.Request, u *user, nw *network, role string) (*api.NodeRequest, *node) {
	var req api.NodeRequest
	if !decode(w, r, &req) {
		return nil, nil
	}
	n := s.st.Nodes[req.PublicKey]
	if n == nil || n.Network != nw.ID {
		writeErr(w, 404, "cihaz bulunamadı")
		return nil, nil
	}
	if n.Owner != u.ID && roleRank(role) < roleRank(api.RoleAdmin) {
		writeErr(w, 403, "bu cihaz size ait değil")
		return nil, nil
	}
	return &req, n
}

func (s *Server) handleRenameDevice(w http.ResponseWriter, r *http.Request, u *user, nw *network, role string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	req, n := s.deviceFor(w, r, u, nw, role)
	if n == nil {
		return
	}
	name := cleanName(req.Name)
	if name == "" {
		writeErr(w, 400, "ad boş olamaz")
		return
	}
	n.Name = name
	s.save()
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) handleRemoveDevice(w http.ResponseWriter, r *http.Request, u *user, nw *network, role string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, n := s.deviceFor(w, r, u, nw, role)
	if n == nil {
		return
	}
	delete(s.st.Nodes, n.PublicKey)
	log.Printf("%s (numara %d) %s ağından çıkarıldı", n.Name, n.Index, nw.Name)
	s.save()
	writeJSON(w, map[string]bool{"ok": true})
}

// handleDeviceExit: panelden bir cihazın VPN sunucusunu KAPATIR (sahibi ya da yönetici).
// Açmak yalnızca cihazın kendisinden (kendi arayüzü/komut satırı, /api/exit) yapılabilir.
func (s *Server) handleDeviceExit(w http.ResponseWriter, r *http.Request, u *user, nw *network, role string) {
	var req api.ExitRequest
	if !decode(w, r, &req) {
		return
	}
	if req.Enabled {
		writeErr(w, 403, "VPN sunucusu yalnızca cihazın kendi arayüzünden açılabilir")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.st.Nodes[req.PublicKey]
	if n == nil || n.Network != nw.ID {
		writeErr(w, 404, "cihaz bulunamadı")
		return
	}
	if n.Owner != u.ID && roleRank(role) < roleRank(api.RoleAdmin) {
		writeErr(w, 403, "bu cihaz size ait değil")
		return
	}
	s.setExitLocked(n, req.Enabled)
	writeJSON(w, map[string]bool{"ok": true})
}
