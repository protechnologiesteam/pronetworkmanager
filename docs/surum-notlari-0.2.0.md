# Pro Network Manager v0.2.0

## English

v0.1.0-pre joined devices with a shared auth key. This release replaces that with real user accounts.

### What's new
- **Accounts:** sign in from your browser with Google or email/password. Email verification is required.
- **Your own networks:** every user owns and manages their own networks.
- **Roles:** owner, admin and member.
- **Invitations:** invite people by email; they get an invitation email with a download link and see the invite when they sign in.
- **Branded emails:** verification, password reset and invitation emails come from Pro Network Manager, and their links open our own redesigned pages.
- **Redesigned sign-in:** separate sign-in / sign-up tabs, password strength meter, show/hide password, and a proper "forgot password" flow.
- **Pairing code:** every sign-in shows a short code in the app or terminal that must be entered on the sign-in page, so a sign-in link sent by someone else cannot be used to take over your account.
- **Desktop app:** sign in, pick or create a network, accept invites, and manage members, roles, invites and devices.
- **CLI:** `pronet up` prints a sign-in link and code to approve the device; `pronet logout` removes the device.
- **Isolation:** relay traffic and the netmap are isolated per network.
- **Faster updates:** clients receive changes quickly via long-poll.

### Security
- A device that belongs to another user can no longer be moved into your network.
- Only the owner can demote or remove an admin.
- Hardened rate limiting, Firebase key fetching and request size limits.

### Removed
- Auth keys and the admin key have been removed completely.

### Upgrading
- Existing devices keep working. Devices that joined without an account are moved into a network named "ProNet", owned by the email address given to the server with `--owner`, once that person signs in.

---

## Türkçe

v0.1.0-pre'de cihazlar ortak bir auth key ile katılıyordu. Bu sürüm bunun yerine gerçek kullanıcı hesapları getiriyor.

### Yenilikler
- **Hesaplar:** tarayıcıda Google veya e-posta/şifre ile giriş. E-posta doğrulaması zorunludur.
- **Kendi ağlarınız:** her kullanıcı kendi ağlarına sahip olur ve onları yönetir.
- **Roller:** sahip, yönetici ve üye.
- **Davetler:** kişileri e-posta adresiyle davet edin; davetliye indirme bağlantısı içeren bir davet e-postası gider, giriş yapınca daveti görür.
- **Markalı e-postalar:** doğrulama, şifre sıfırlama ve davet e-postaları Pro Network Manager adıyla gelir; bağlantıları yeniden tasarlanan kendi sayfalarımızı açar.
- **Yenilenen giriş ekranı:** ayrı giriş / hesap oluştur sekmeleri, şifre gücü göstergesi, şifreyi göster/gizle ve düzgün bir "şifremi unuttum" akışı.
- **Eşleşme kodu:** her girişte uygulamada ya da terminalde kısa bir kod görünür ve giriş sayfasında bu kod istenir; böylece başkasının gönderdiği bir giriş linkiyle hesabınız ele geçirilemez.
- **Masaüstü uygulaması:** giriş yapma, ağ seçme ya da oluşturma, davet kabul etme; üyeleri, rolleri, davetleri ve cihazları yönetme.
- **CLI:** `pronet up` cihazı onaylamak için giriş linki ve kod gösterir; `pronet logout` cihazı ağdan çıkarır.
- **Yalıtım:** relay trafiği ve netmap ağ başına yalıtılmıştır.
- **Hızlı güncellemeler:** istemciler değişiklikleri long-poll ile hızla alır.

### Güvenlik
- Başka bir kullanıcıya ait cihaz artık sizin ağınıza taşınamaz.
- Bir yöneticiyi yalnızca ağın sahibi düşürebilir ya da çıkarabilir.
- İstek sınırlama, Firebase anahtar çekme ve istek boyutu sınırları sağlamlaştırıldı.

### Kaldırılanlar
- Auth key ve admin key tamamen kaldırıldı.

### Yükseltme
- Mevcut cihazlar çalışmaya devam eder. Hesapsız katılmış cihazlar, sunucuya `--owner` ile verilen e-posta adresinin sahibi giriş yaptığında onun "ProNet" adlı ağına taşınır.
