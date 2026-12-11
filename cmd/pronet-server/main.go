// pronet-server: Pro Network Manager koordinasyon sunucusu (API, giriş sayfaları, relay).
package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"net/netip"
	"strings"

	"pronetworkmanager/internal/server"
)

func main() {
	listen := flag.String("listen", ":8470", "HTTP dinleme adresi")
	statePath := flag.String("state", "pronet-server.json", "durum dosyası")
	exclude := flag.String("exclude", "", "hiçbir cihazın varsayılan bloğu olmayacak bloklar, virgülle (ör. 192.168.1.0/24)")
	owner := flag.String("owner", "", "bu e-postayla ilk giriş yapan kişi, hesapsız eski cihazların ProNet ağının sahibi olur")
	webURL := flag.String("web-url", "https://pnm.protechnologies.com.tr", "giriş sayfalarının adresi")
	project := flag.String("firebase-project", "proconnect-by-protech", "Firebase proje kimliği")
	brevoKey := flag.String("brevo-key-file", "", "Brevo API anahtarı dosyası (boşsa e-postaları Firebase gönderir, davet e-postası gitmez)")
	saFile := flag.String("google-credentials", "", "Firebase servis hesabı JSON dosyası (doğrulama/sıfırlama e-postaları için)")
	mailFrom := flag.String("mail-from", "noreply@protechnologies.com.tr", "Brevo'da doğrulanmış gönderen adresi")
	mailName := flag.String("mail-name", "Pro Network Manager", "gönderen adı")
	download := flag.String("download-url", "https://github.com/protechnologiesteam/pronetworkmanager/releases/latest", "davet e-postasındaki indirme bağlantısı")
	wipe := flag.Bool("wipe-firebase-users", false, "Firebase'deki TÜM giriş hesaplarını kalıcı olarak sil ve çık (--google-credentials gerekir)")
	flag.Parse()
	if *wipe {
		n, err := server.WipeFirebaseUsers(context.Background(), *saFile)
		log.Printf("Firebase: %d hesap silindi", n)
		if err != nil {
			log.Fatal(err)
		}
		return
	}

	var ex []netip.Prefix
	for _, s := range strings.Split(*exclude, ",") {
		if s = strings.TrimSpace(s); s != "" {
			ex = append(ex, netip.MustParsePrefix(s))
		}
	}
	srv, err := server.New(*statePath, server.Options{Exclude: ex, Owner: strings.ToLower(strings.TrimSpace(*owner)),
		WebURL: *webURL, Verifier: server.NewFirebaseVerifier(*project),
		Mail: server.MailConfig{BrevoKeyFile: *brevoKey, ServiceAccountFile: *saFile, FromEmail: *mailFrom,
			FromName: *mailName, DownloadURL: *download}})
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("Pro Network Manager sunucusu %s üzerinde; giriş sayfaları %s", *listen, *webURL)
	log.Fatal(http.ListenAndServe(*listen, srv.Handler()))
}
