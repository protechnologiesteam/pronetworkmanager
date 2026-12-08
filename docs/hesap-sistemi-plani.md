# Hesap sistemi planı

Durum: **plan** (kod yok). Tarih: 2026-12-06.

## Kararlar

| Konu | Karar |
|---|---|
| Giriş | Sunucuya gömülü, **Firebase Authentication** ile (Google + e-posta/şifre). Ayrı hesap servisi (ProConnect) yok; ileride taşınabilir. |
| Firebase projesi | Öncekiyle aynı: `proconnect-by-protech` |
| Ağ yapısı | **Herkesin kendi ağı** (Tailscale'deki tailnet gibi). Bir kişi birden fazla ağa üye olabilir. Senin ağın: **ProNet**. |
| Uygulamada giriş | **Tarayıcıda açılır**; giriş bitince uygulama kendiliğinden bağlanır. Ekransız cihazlar (Pi) link yazdırır. |
| Auth key (`pnk-…`) | **Tamamen kalkar.** Her cihaz bir kullanıcının girişiyle eklenir. Yönetici anahtarı (`pna-…`) da kalkar. |

Firebase web ayarları (herkese açık bilgilerdir, gizli değildir):

```js
{
  apiKey: "AIzaSyDR2l7a-ctLiPejxTsiAHAqrgkohD1bYzE",
  authDomain: "proconnect-by-protech.firebaseapp.com",
  projectId: "proconnect-by-protech",
  storageBucket: "proconnect-by-protech.firebasestorage.app",
  messagingSenderId: "925267506927",
  appId: "1:925267506927:web:8ffdebaf34fac79b5f8d1a"
}
```

## Genel akış

```
Uygulama ──1. "Giriş yap"──► sunucu: giriş kodu üret (cihazın public key'i ile)
   │                               │
   │ 2. tarayıcıda aç: https://pnm.protechnologies.com.tr/login/network/<credit>
   ▼                               ▼
Tarayıcı ──3. Firebase ile giriş (Google / e-posta)──► Firebase
   │ 4. ID token + kod + seçilen ağ ──► sunucu: token'ı doğrula, cihazı kullanıcıya ve ağa bağla
   ▼
Uygulama ──5. kodu yoklar (long-poll) ──► cihaz anahtarını alır, tüneli açar
```

- Sunucu Firebase ID token'ını **kendisi doğrular**: Google'ın public anahtarları (RS256), `aud = proconnect-by-protech`, `iss`, süre. Firebase Admin SDK ve sunucu tarafı gizli anahtar gerekmez.
- E-posta/şifre ile girişte `email_verified` şartı aranır.
- Uygulamanın kendisi hiçbir zaman şifre ya da Google oturumu görmez; sadece sunucunun verdiği cihaz anahtarını alır.

## Giriş sayfaları (karar)

Giriş sayfaları **`pnm.protechnologies.com.tr`** adresinde; `pnmserver.…` yalnızca API olarak kalır ve tarayıcıya 404 döner. İki giriş yolu var, `<credit>` tek kullanımlık giriş kodudur:

| Adres | Ne için |
|---|---|
| `pnm.protechnologies.com.tr/login/app/<credit>` | **Uygulamaya giriş:** masaüstü (ileride Android) uygulaması bu linki açar; kullanıcı hesabına girer, uygulama bu hesapla çalışır (ağ yönetimi: cihazlar, üyeler, davetler). |
| `pnm.protechnologies.com.tr/login/network/<credit>` | **Linkle giriş:** bir cihazı ağa ekleme. Uygulama ve `pronet up` bu linki açar/yazdırır. |

- Aynı sunucu, isteğin geldiği adrese bakarak (Host başlığı) ayırır: `pnm.…` → giriş sayfaları, `pnmserver.…` → API.
- Bu iki yol dışında `pnm.…` altındaki her sayfa ve süresi dolmuş/kullanılmış kodlar Pro Technologies 404 sayfasını döndürür.
- Gerekenler: cloudflared'e `pnm.protechnologies.com.tr → http://localhost:8470` kuralı, DNS kaydı, Firebase Console'da **Authorized domains** listesine `pnm.protechnologies.com.tr` eklenmesi.

## Veri modeli (sunucu)

```
users     uid (Firebase) → e-posta, ad, oluşturulma
networks  id → ad ("ProNet"), sahip uid, oluşturulma
members   (ağ, uid) → rol: owner | admin | member
invites   (ağ, e-posta) → rol, davet eden, son geçerlilik
nodes     public key → ağ, sahibi uid, ad, numara, blok, uç noktalar, cihaz anahtarı (yalnızca hash'i saklanır)
logins    giriş kodu → cihaz bilgisi, durum, son geçerlilik (bellekte, 10 dk)
```

- **Numaralar ve bloklar ağ başına:** her ağın 1..254 numarası kendine ait. Görünüm bloğu kuralları aynen sürer.
- **Cihazlar yalnızca kendi ağlarını görür.** Netmap, relay ve long-poll ağ ile sınırlanır; relay farklı ağlardaki cihazlar arasında paket taşımaz.
- **Bir cihaz aynı anda tek ağdadır.** Ağ değiştirmek yeniden giriş demektir.
- Cihaz anahtarları diskte **SHA-256 hash** olarak saklanır; sunucu dosyası sızsa bile anahtarlar kullanılamaz.

## Roller

| İşlem | owner | admin | member |
|---|:-:|:-:|:-:|
| Ağdaki cihazları görmek, bağlanmak | ✓ | ✓ | ✓ |
| Kendi cihazını yeniden adlandırmak, kendi bloğunu değiştirmek, kendi cihazını çıkarmak | ✓ | ✓ | ✓ |
| Başkasının cihazını yeniden adlandırmak / çıkarmak | ✓ | ✓ | |
| Davet göndermek / iptal etmek | ✓ | ✓ | |
| Üye çıkarmak, rol değiştirmek | ✓ | ✓ (owner hariç) | |
| Ağı silmek, sahipliği devretmek | ✓ | | |

## Davet

- Admin, uygulamadan bir e-posta adresini davet eder (rol seçerek). Davet 7 gün geçerli.
- Davet edilen kişi o e-postayla giriş yapınca, giriş sayfasında davet edildiği ağ çıkar; kabul ederse üye olur.
- Davet e-postası gönderilmez (karar): davet eden kişi daveti kendisi haber verir.

## İlk giriş ve ağ seçimi

- Hiç ağı olmayan biri ilk kez giriş yapınca (hesap açılışı) giriş sayfası **ağın adını sorar**; ağ bu adla açılır. Ad sonradan değiştirilebilir. (Davetle gelen ve ağı olan kişiye sorulmaz; isterse sonradan kendi ağını açabilir.)
- Birden fazla ağa üye olan kişi, giriş sayfasında cihazı hangi ağa ekleyeceğini seçer.

## Uygulama (masaüstü) değişiklikleri

- Katılma formu (auth key) kalkar, yerine **"Giriş yap"** düğmesi gelir. Tarayıcı açılır, giriş bitince uygulama kendiliğinden bağlanır.
- Üstte giriş yapan kişi ve ağın adı görünür. "Çıkış yap" cihazı ağdan çıkarır.
- Yeni bölümler (yetkiye göre görünür):
  - **Cihazlar:** ağdaki tüm cihazlar, sahipleri; adlandırma ve çıkarma.
  - **Üyeler:** üyeler, roller, bekleyen davetler; davet et.
- Yönetim istekleri cihaz anahtarıyla, **cihazın sahibinin yetkisiyle** yapılır. Ayrı bir web paneli ya da yönetici anahtarı yok.

## Komut satırı (`pronet`) ve Pi

- `pronet up` kayıtlı değilse bir giriş linki yazdırır ve giriş yapılana kadar bekler; link başka bir cihazdan (telefon) açılabilir.
- `pronet logout`: cihazı ağdan çıkarır.

## Geçiş (mevcut ProNet)

- Sunucu ilk açılışta `--owner <e-posta>` ile başlatılır. O e-postayla ilk giriş yapan kişi **ProNet**'in sahibi olur.
- Mevcut cihazlar (Bilgisayar, Pi) ProNet'e ve sahibe bağlanır; numaraları ve blokları korunur, yeniden giriş gerekmez.
- `pnk-…` ve `pna-…` anahtarları geçersiz olur ve durum dosyasından silinir.

## Güvenlik notları

- ID token doğrulaması zorunlu; doğrulanamayan token reddedilir.
- Giriş kodları tek kullanımlık, 10 dakika geçerli ve tahmin edilemeyecek uzunlukta olur. Giriş sayfası, onaylanacak cihazın adını ve bilgisayar adını gösterir; kullanıcı tanımadığı bir cihazı onaylamaz.
- Giriş ve davet uç noktalarında istek sınırlaması (rate limit) uygulanır.
- Ağlar arası yalıtım testlerle doğrulanır: A ağındaki cihaz, B ağının netmap'ini, relay'ini ve yönetim işlemlerini kullanamaz.

## Aşamalar

1. **Sunucu modeli:** kullanıcı, ağ, üye, davet; ağ başına numara ve blok; Firebase token doğrulama. Ağlar arası yalıtım testleri.
2. **Giriş akışı:** giriş kodu, giriş sayfası (Firebase Google + e-posta), onay, yoklama.
3. **İstemci:** uygulamada "Giriş yap", `pronet up` için link; auth key kodunun kaldırılması.
4. **Yönetim:** uygulamada Cihazlar ve Üyeler bölümleri, davetler, roller.
5. **Geçiş ve kurulum:** `--owner` ile mevcut ProNet'in taşınması, cloudflared/DNS/Firebase alan adı ayarları, Pi güncellemesi.
6. **Ön sürüm:** GitHub'a gönderme ve sürüm notları.

## Açık sorular

1. ~~Giriş sayfasının adresi~~ → `pnm.protechnologies.com.tr/login/app/<credit>` (uygulamaya giriş) ve `/login/network/<credit>` (linkle cihaz ekleme).
2. ~~Yeni kullanıcıların ilk ağının adı~~ → hesap açılışında kullanıcıya sorulur.
3. ~~Cihaz anahtarının süresi~~ → şimdilik **sınırsız** (çıkış yapılana ya da cihaz çıkarılana kadar geçerli).
4. ~~Davet e-postası~~ → gönderilmez; davet eden kişi haber verir.
