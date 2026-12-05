// pronet-server: ProNet koordinasyon sunucusu ve yönetim API'si.
package main

import (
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
	authKey := flag.String("authkey", "", "cihazların katılırken kullanacağı anahtar (boşsa üretilir)")
	exclude := flag.String("exclude", "", "hiçbir cihazın varsayılan bloğu olmayacak bloklar, virgülle (ör. 192.168.1.0/24)")
	flag.Parse()

	var ex []netip.Prefix
	for _, s := range strings.Split(*exclude, ",") {
		if s = strings.TrimSpace(s); s != "" {
			ex = append(ex, netip.MustParsePrefix(s))
		}
	}
	srv, err := server.New(*statePath, *authKey, ex)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("ProNet koordinasyon sunucusu %s üzerinde", *listen)
	log.Printf("Auth key (cihaz katılımı): %s", srv.AuthKey())
	log.Printf("Yönetici anahtarı (yönetim uygulaması): %s", srv.AdminKey())
	log.Fatal(http.ListenAndServe(*listen, srv.Handler()))
}
