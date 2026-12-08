# v0.2.0-pre dağıtım adımları

## 1. Cloudflare: tünel ve DNS
- cloudflared yapılandırmasına `pnm.protechnologies.com.tr` için bir ingress kuralı ekleyin; hedef, koordinasyon sunucusunun dinlediği **8470** portu olsun (örn. `service: http://localhost:8470`).
- Giriş sayfaları ve API aynı porttan sunulur; sunucu bunları `Host` başlığına göre ayırır. Ayrı bir port veya kural gerekmez.
- Cloudflare DNS'te `pnm.protechnologies.com.tr` için tünele işaret eden CNAME kaydını oluşturun (örn. `cloudflared tunnel route dns <tünel> pnm.protechnologies.com.tr`).
- cloudflared'i yeniden başlatın.

## 2. Firebase konsolu (proje: `proconnect-by-protech`)
- Authentication > Settings > Authorized domains bölümüne `pnm.protechnologies.com.tr` ekleyin.
- Authentication > Sign-in method altında **Google** ve **E-posta/Şifre** sağlayıcılarının açık olduğunu doğrulayın.

## 3. Sunucuyu başlatma
- Yeni sürümü kurun ve sunucuyu kendi e-postanızla başlatın:
  ```
  pronet-server --owner <e-postanız>
  ```
- Bu e-postayla ilk giriş yaptığınızda, hesapsız eski cihazlar size ait "ProNet" adlı ağa taşınır.
- (Varsayılanlar: `--listen :8470`, `--web-url https://pnm.protechnologies.com.tr`, `--firebase-project proconnect-by-protech`.)

## 4. Pi (istemci)
- İstemciyi yeni sürümle yeniden kurun.
- `pronet up` çalıştırın; çıkan giriş linkini tarayıcıda açıp giriş yaparak cihazı onaylayın.

## Kontrol listesi
- [ ] `https://pnm.protechnologies.com.tr` tarayıcıda giriş sayfasını açıyor
- [ ] Google ile ve e-posta/şifre ile giriş çalışıyor; e-posta doğrulaması isteniyor
- [ ] Sunucu `--owner` ile çalışıyor, ilk girişten sonra "ProNet" ağı hesabınızda görünüyor
- [ ] Eski cihazlar bağlı ve çalışmaya devam ediyor
- [ ] Pi'de `pronet up` linki onaylandı, cihaz ağda görünüyor
- [ ] Masaüstü uygulamasında giriş, ağ seçimi ve yönetim çalışıyor
- [ ] Davet edilen bir e-posta hesabı giriş yapınca ağa katılabiliyor

## E-posta (Brevo)

Doğrulama, şifre sıfırlama ve davet e-postalarını sunucu Brevo ile gönderir. İki dosya gerekir; ikisi de gizlidir, kimseyle paylaşmayın ve depoya koymayın:

1. **Brevo API anahtarı:** Brevo → SMTP & API → API Keys → yeni anahtar. Anahtarı tek satır olarak Pi'deki sunucu klasörüne `brevo.key` adıyla kaydedin.
2. **Gönderen adresi:** Brevo → Senders & Domains bölümünde `protechnologies.com.tr` alan adını (ya da `noreply@protechnologies.com.tr` adresini) doğrulayın. Başka bir adres kullanacaksanız sunucuya `--mail-from` verin.
3. **Firebase servis hesabı:** Firebase konsolu → Proje ayarları → Hizmet hesapları → "Yeni özel anahtar oluştur". İnen JSON'u sunucu klasörüne `firebase-sa.json` adıyla kaydedin. Sunucu bunu yalnızca tek kullanımlık doğrulama/sıfırlama linkleri üretmek için kullanır.
4. `sudo sh sunucu-servis-kur.sh` ile servisi yeniden kurun. Servis başlarken iki dosyanın izinlerini 600 yapar.

Dosyalar yoksa sunucu yine çalışır; o durumda doğrulama ve sıfırlama e-postalarını Firebase kendi şablonuyla gönderir, davet e-postası gitmez.
