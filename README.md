# ProNetworkManager

Pro Technologies — WireGuard tabanlı sanal ağ (mesh VPN). İlk ağın adı **ProNet**.

## Mimari

```
          ┌──────────────────────┐
          │   pronet-server      │  koordinasyon: kayıt, IP dağıtımı,
          │   (HTTP, :8443)      │  public key + uç nokta dağıtımı
          └─────▲──────────▲─────┘
       netmap   │          │   netmap   (her 10 sn)
          ┌─────┴───┐  ┌───┴─────┐
          │ pronet  │◄═╪═►pronet │  trafik doğrudan cihazlar arası,
          │ (cihaz A)│  │(cihaz B)│  WireGuard (UDP 41700)
          └─────────┘  └─────────┘
```

Trafik sunucudan geçmez; sunucu sadece kimin kim olduğunu ve nerede olduğunu dağıtır.

## IP dağıtımı

- Sıra: `192.168.1.*` → `192.168.2.*` → … → `192.168.9.*` → `10.10.0.*` → `10.10.1.*` → …
- Bir blok dolunca bir sonrakine geçilir.
- `pronet setipblock <blok>` cihazı başka bir bloğa taşır (`10.10.3.*`, `10.10.*.*`, `192.168.4.0/24`).
- Cihazlar farklı bloklarda olabilir. Her eşe /32 rota eklendiği için birbirlerine yine ulaşırlar.
- **Uyarı:** Yerel LAN'ınız `192.168.x.0/24` ise ProNet bloğuyla çakışabilir. Sunucuyu `--exclude 192.168.1.0/24` ile başlatın.

## Derleme

Go 1.22+ gerekir.

```sh
go mod tidy
go test ./...
go build -o bin/ ./cmd/...
# Linux için çapraz derleme:
GOOS=linux GOARCH=amd64 go build -o bin/linux/ ./cmd/...
```

Windows'ta `pronet.exe` dosyasının yanında **wintun.dll** olmalı (https://www.wintun.net, amd64 sürümü).

## Kullanım

```sh
# Sunucu (bir makinede)
pronet-server --listen :8443 --exclude 192.168.1.0/24
#   -> Auth key: pnk-...

# Her cihazda (Windows: yönetici terminali, Linux: sudo)
pronet up --server http://SUNUCU_IP:8443 --authkey pnk-... --name laptop

# Başka bir terminalde
pronet status
pronet ip
pronet setipblock 10.10.3.*
```

Windows ağ profili "Genel" olduğundan ping (ICMP) varsayılan olarak engellenir. Test için:
`New-NetFirewallRule -DisplayName "ProNet ICMP" -Protocol ICMPv4 -IcmpType 8 -InterfaceAlias ProNet -Action Allow`

## Yol haritası

- [x] Temel mesh: kayıt, IP dağıtımı, `setipblock`, WireGuard tünelleri (Windows/Linux)
- [ ] NAT traversal (STUN / UDP hole punching)
- [ ] Relay sunucusu (doğrudan bağlantı kurulamazsa)
- [ ] MagicDNS benzeri isim çözümleme
- [ ] Arka plan servisi (Windows service / systemd)
- [ ] TLS + gerçek kimlik doğrulama, ACL'ler
- [ ] Arayüz
