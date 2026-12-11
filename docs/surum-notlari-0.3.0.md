# Pro Network Manager 0.3.0

## Yenilikler
- **Arka plan servisi:** Ağı artık her zaman çalışan ProNetworkManager servisi yönetiyor. Uygulama yönetici şifresi ya da UAC onayı istemeden açılıyor.
  - Linux'ta servis root değil, yalnızca ağ yetkileri olan ayrı bir kullanıcıyla çalışıyor.
  - Windows'ta servis SYSTEM olarak, kısıtlı yetkilerle çalışıyor.
- **Kurulum paketleri:**
  - Windows için kurulum sihirbazı.
  - Debian, Ubuntu ve Raspberry Pi OS için `.deb` paketi.
  - Diğer dağıtımlar için `install.sh`; kendi kaldırma betiğini de kuruyor.
- **VPN:**
  - Herhangi bir cihaz kendi arayüzünden VPN sunucusu olabiliyor; diğer cihazlar tek tıkla onun üzerinden internete çıkıyor.
  - Linux'ta VPN yalnızca açan kullanıcıyı etkiliyor.
  - Yöneticiler VPN'i bilgisayardaki herkese zorunlu kılabiliyor.
- **Kill switch:** VPN sunucusuna ulaşılamazsa trafik şifresiz, doğrudan gitmiyor.
- **Sızıntı koruması:** VPN açıkken IPv6 ve DNS de tünelden gidiyor. VPN kullananlar, VPN sunucusunun yerel ağına ulaşamıyor.
- **MagicDNS:** Cihazlara `<ad>.pnm` adıyla ulaşılabiliyor.
- **Ağ adları ve kurucular:** Aynı adda iki ağ açılamıyor. Ağ listesinde her ağın kurucusu görünüyor.
- **Arayüz:** Sekmeli yeni arayüz ve yeni uygulama simgesi.

## Bilinen sınırlar
- Linux paketleri şimdilik yalnızca arm64 için hazır.
- Windows'ta exe dosyasının kendi simgesi henüz yok. Kısayollar ve kurulum yeni simgeyi kullanıyor.
