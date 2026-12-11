package client

import (
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"pronetworkmanager/internal/api"
)

func TestDNSLabel(t *testing.T) {
	for in, want := range map[string]string{
		"Arda'nın PC'si": "arda-nin-pc-si", "İSTANBUL Şube": "istanbul-sube",
		"bogurtlenpi": "bogurtlenpi", "  --  ": "", "Laptop 2": "laptop-2",
	} {
		if got := DNSLabel(in); got != want {
			t.Errorf("DNSLabel(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMagicDNSAnswer(t *testing.T) {
	nm := &api.NetMap{Self: api.Peer{Name: "PC", Index: 1, IP: netip.MustParseAddr("10.1.0.1")},
		Peers: []api.Peer{{Name: "Pi", Index: 2, IP: netip.MustParseAddr("10.1.0.2")},
			{Name: "pi", Index: 3, IP: netip.MustParseAddr("10.1.0.3")}}}
	m := newMagicDNS()
	labels := m.update(nm)
	if labels[2] != "pi.pnm" || labels[3] != "pi-3.pnm" || labels[1] != "pc.pnm" {
		t.Fatalf("labels: %v", labels)
	}
	ask := func(name string, typ dnsmessage.Type) (dnsmessage.RCode, []dnsmessage.Resource) {
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 7, RecursionDesired: true})
		b.StartQuestions()
		b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: typ, Class: dnsmessage.ClassINET})
		q, _ := b.Finish()
		var msg dnsmessage.Message
		if err := msg.Unpack(m.answer(q)); err != nil {
			t.Fatal(err)
		}
		return msg.Header.RCode, msg.Answers
	}
	rc, ans := ask("PI-3.pnm.", dnsmessage.TypeA)
	if rc != dnsmessage.RCodeSuccess || len(ans) != 1 || ans[0].Body.(*dnsmessage.AResource).A != [4]byte{10, 1, 0, 3} {
		t.Fatalf("A: %v %v", rc, ans)
	}
	if _, ans := ask("pi.pnm.", dnsmessage.TypeAAAA); len(ans) != 1 {
		t.Fatalf("AAAA: %v", ans)
	}
	if rc, _ := ask("yok.pnm.", dnsmessage.TypeA); rc != dnsmessage.RCodeNameError {
		t.Fatalf("NXDOMAIN bekleniyordu: %v", rc)
	}
}
