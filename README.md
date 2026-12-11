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

## Kurulum

- **Windows:** `ProNetworkManager-Setup-<sürüm>.exe` sürümler sayfasından indirilir. Kurulum bir kez yönetici onayı ister ve **ProNetworkManager** servisini kaydeder. Uygulama sonrasında yönetici yetkisi istemeden açılır.
- **Debian / Ubuntu / Raspberry Pi OS:** `sudo apt install ./pronetworkmanager_<sürüm>_<mimari>.deb`. Kaldırmak için `sudo apt purge pronetworkmanager`.
- **Diğer Linux dağıtımları:** `curl -fsSL https://github.com/protechnologiesteam/pronetworkmanager/releases/latest/download/install.sh | sudo sh`. Kaldırmak için `sudo sh /usr/lib/ProNetworkManager/uninstall.sh`.

Her kurulum temiz başlar: önceki hesap oturumları ve cihaz anahtarları silinir.

## Servis

Ağı her zaman çalışan **ProNetworkManager** servisi yönetir. Masaüstü uygulaması ve `pronet` komutu ona yerel bir bağlantıdan konuşur (Windows'ta named pipe, Linux'ta `/run/ProNetworkManager/pnm.sock`). Servis isteği yapan işletim sistemi kullanıcısını bağlantının kendisinden okur ve yetkiyi ona göre verir.

- **Linux:** servis root değil, yalnızca ağ yetkileri (`CAP_NET_ADMIN`, `CAP_NET_RAW`, `CAP_NET_BIND_SERVICE`) olan `ProNetworkManager` kullanıcısıyla çalışır. VPN kullanıcı başınadır: yalnızca açan kullanıcının trafiği tünelden gider.
- **Windows:** servis SYSTEM olarak, kısıtlı bir yetki listesiyle çalışır. VPN tüm bilgisayarı etkiler; açan kullanıcının oturumu kapanınca ya da başka kullanıcıya geçilince kapanır.
- Her kullanıcı kendi ProNet hesabıyla girer. Cihazın ağını değiştirmek, onu VPN sunucusu yapmak ve bağlantıyı kesmek cihazı ekleyen kullanıcıya ve yöneticilere açıktır.
- Yönetici VPN'i bilgisayardaki herkese zorunlu kılabilir (`pronet force <cihaz>`).
- **MagicDNS:** her cihaza `<ad>.pnm` adıyla ulaşılır.

## Kullanım

### Komut satırı

```sh
pronet status                # ağ ve eşlerin durumu
pronet login                 # hesabınıza giriş (bağlantıyı tarayıcıda açın)
pronet join <ağ>             # bu cihazı ağa ekler
pronet vpn <cihaz>|off       # internet trafiğinizi bir VPN sunucusundan geçirir
pronet vpn-server on|off     # bu cihazı VPN sunucusu yapar
pronet killswitch on|off     # VPN düşerse internetiniz kesilsin
pronet force <cihaz>|off     # (yönetici) VPN'i herkese zorunlu kılar
pronet setipblock 10.10.3.*
pronet logout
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
