# Pro Network Manager

Pro Technologies — WireGuard tabanlı sanal ağ (mesh VPN). Her kullanıcı kendi ağlarını oluşturur ve yönetir; **ProNet** bu ağlardan birinin adıdır.

## Mimari

```
          ┌──────────────────────┐
          │   pronet-server      │  koordinasyon: kayıt, IP dağıtımı,
          │                      │  hesaplar, ağlar, public key + uç nokta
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
- **Uyarı:** Yerel LAN'ınız `192.168.x.0/24` ise ProNet bloğuyla çakışabilir. Sunucu `--exclude 192.168.1.0/24` ile başlatılarak bu blok varsayılan dağıtımdan çıkarılabilir.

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

## Hesaplar ve ağlar

- Giriş Firebase hesabıyla **tarayıcıda** yapılır. Auth key ve admin key yoktur; web paneli yoktur.
- Her kullanıcının kendi ağları vardır. Bir ağdaki roller: **sahip**, **yönetici**, **üye**.
- Sahip ve yöneticiler e-posta adresiyle davet oluşturur. Davet edilen kişiye indirme bağlantısı içeren bir davet e-postası gider (sunucuda Brevo ayarlıysa). Aynı e-postayla giriş yapınca daveti kabul eder.
- Giriş sayfaları: `https://pnm.protechnologies.com.tr/login/app/<kod>` (masaüstü uygulaması) ve `https://pnm.protechnologies.com.tr/login/network/<kod>` (CLI ile cihaz kaydı).

## Kullanım

### Komut satırı

```sh
# Her cihazda (Windows: yönetici terminali, Linux: sudo)
pronet up
#   Cihaz kayıtlı değilse bir giriş linki basar. Linki tarayıcıda açın,
#   giriş yapın ve cihazın katılacağı ağı seçin; kayıt tamamlanınca tünel açılır.

# Başka bir terminalde
pronet status            # ağ ve eşlerin durumu
pronet ip                # bu cihazın ağ IP'si
pronet setipblock 10.10.3.*
pronet logout            # cihazın oturumunu kapatır
```

### Masaüstü uygulaması

1. **Giriş yap** düğmesi tarayıcıda giriş sayfasını açar.
2. Giriş sonrası mevcut ağlarınızdan birini seçin veya yeni ağ oluşturun.
3. Bekleyen davetler uygulamada görünür ve buradan kabul edilir.
4. Sahip/yönetici olduğunuz ağlarda **ağ yönetimi**: üyeleri ve rollerini düzenleme, davet oluşturma/iptal etme, cihaz kaldırma.
5. **Çıkış** ile oturum kapatılır.

### Sunucu (yalnızca işletmeciler için)

Koordinasyon sunucusu Pro Technologies tarafından işletilir; kullanıcıların sunucu adresi girmesi gerekmez. Kendi kurulumunuz için bayraklar (`cmd/pronet-server/main.go`):

| Bayrak | Varsayılan | Açıklama |
|---|---|---|
| `--listen` | `:8470` | HTTP dinleme adresi |
| `--state` | `pronet-server.json` | durum dosyası |
| `--exclude` | — | hiçbir cihazın varsayılan bloğu olmayacak bloklar, virgülle |
| `--owner` | — | bu e-postayla ilk giriş yapan kişi, hesapsız eski cihazların ProNet ağının sahibi olur |
| `--web-url` | `https://pnm.protechnologies.com.tr` | giriş sayfalarının adresi |
| `--firebase-project` | `proconnect-by-protech` | Firebase proje kimliği |

Windows ağ profili "Genel" olduğundan ping (ICMP) varsayılan olarak engellenir. Test için:
`New-NetFirewallRule -DisplayName "ProNet ICMP" -Protocol ICMPv4 -IcmpType 8 -InterfaceAlias ProNet -Action Allow`

## Yol haritası

- [x] Temel mesh: kayıt, IP dağıtımı, `setipblock`, WireGuard tünelleri (Windows/Linux)
- [ ] NAT traversal (STUN / UDP hole punching)
- [ ] Relay sunucusu (doğrudan bağlantı kurulamazsa)
- [ ] MagicDNS benzeri isim çözümleme
- [ ] Arka plan servisi (Windows service / systemd)
- [x] Hesap sistemi: Firebase girişi, kullanıcı başına ağlar, roller, davetler
- [x] Masaüstü uygulaması
- [ ] TLS, ACL'ler
