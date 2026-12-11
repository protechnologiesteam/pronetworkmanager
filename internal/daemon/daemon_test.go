package daemon

import (
	"testing"

	"pronetworkmanager/internal/client"
)

func testDaemon(t *testing.T, perUser bool) *Daemon {
	d, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	d.perUser, d.selfUID = perUser, 990
	d.st = &client.State{Token: "pnt-x", Name: "pc"}
	d.m.Owner = "uid:1000"
	return d
}

var (
	owner = Identity{Key: "uid:1000", Name: "arda", UID: 1000, Session: 1}
	guest = Identity{Key: "uid:1001", Name: "misafir", UID: 1001, Session: 2}
	admin = Identity{Key: "uid:0", Name: "root", Admin: true, Session: 3}
)

func TestDevicePermissions(t *testing.T) {
	d := testDaemon(t, true)
	if _, err := d.device(guest); err != errDevice {
		t.Fatalf("misafir cihaz işlemi yapabildi: %v", err)
	}
	if err := d.Disconnect(guest); err != errDevice {
		t.Fatalf("misafir bağlantıyı kesebildi: %v", err)
	}
	if err := d.LeaveNetwork(guest); err != errDevice {
		t.Fatalf("misafir cihazı ağdan çıkarabildi: %v", err)
	}
	if _, err := d.device(owner); err != nil {
		t.Fatal(err)
	}
	if _, err := d.device(admin); err != nil {
		t.Fatal(err)
	}
	if err := d.SetForce(guest, "K", false); err != errAdmin {
		t.Fatalf("misafir zorunlu VPN açabildi: %v", err)
	}
}

func TestPerUserPlan(t *testing.T) {
	d := testDaemon(t, true)
	if err := d.UseVPN(guest, "K"); err != nil {
		t.Fatal(err)
	}
	d.SetKillSwitch(guest, true)
	p := d.plan()
	if p.Key != "K" || p.Machine || len(p.Users) != 1 || p.Users[0].UIDs != (client.UIDRange{From: 1001, To: 1001}) || !p.Users[0].Kill {
		t.Fatalf("plan: %+v", p)
	}
	if err := d.UseVPN(owner, "L"); err == nil {
		t.Fatal("aynı anda iki farklı VPN sunucusu seçilebildi")
	}
	if err := d.UseVPN(owner, "K"); err != nil {
		t.Fatal(err)
	}
	if p := d.plan(); len(p.Users) != 2 {
		t.Fatalf("plan: %+v", p)
	}
	if err := d.SetForce(admin, "M", true); err != nil {
		t.Fatal(err)
	}
	if err := d.UseVPN(guest, ""); err != errForced {
		t.Fatalf("zorunlu VPN kapatılabildi: %v", err)
	}
	p = d.plan()
	if p.Key != "M" || len(p.Users) != 2 || p.Users[0].UIDs.To != 989 || p.Users[1].UIDs.From != 991 || !p.Users[0].Kill {
		t.Fatalf("zorunlu plan: %+v", p)
	}
	if s := d.Status(guest); !s.Forced || s.UseExit != "M" || s.Admin {
		t.Fatalf("durum: %+v", s)
	}
}

func TestMachinePlanSessions(t *testing.T) {
	d := testDaemon(t, false)
	if err := d.UseVPN(owner, "K"); err != nil {
		t.Fatal(err)
	}
	if err := d.UseVPN(guest, "K"); err == nil {
		t.Fatal("başka kullanıcının VPN'i devralınabildi")
	}
	if s := d.Status(guest); s.VPNBy != "arda" {
		t.Fatalf("vpn_by: %q", s.VPNBy)
	}
	if p := d.plan(); !p.Machine || p.Key != "K" {
		t.Fatalf("plan: %+v", p)
	}
	d.SessionEnded(2, true) // konsol misafire geçti
	if p := d.plan(); p.Key != "" {
		t.Fatalf("kullanıcı değişince VPN kapanmadı: %+v", p)
	}
	d.UseVPN(owner, "K")
	d.SessionEnded(1, false) // arda oturumu kapattı
	if p := d.plan(); p.Key != "" {
		t.Fatalf("oturum kapanınca VPN kapanmadı: %+v", p)
	}
}
