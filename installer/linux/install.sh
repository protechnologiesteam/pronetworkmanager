#!/bin/sh
# Pro Network Manager kurulum betiği (deb olmayan dağıtımlar dahil).
# Kullanım: curl -fsSL .../install.sh | sudo sh
set -eu

REPO_URL=https://github.com/protechnologiesteam/pronetworkmanager/releases/latest/download
SVC_USER=ProNetworkManager
STATE_DIR=/var/lib/ProNetworkManager
LIB_DIR=/usr/lib/ProNetworkManager
UNIT=/usr/lib/systemd/system/ProNetworkManager.service
SYSUSERS=/usr/lib/sysusers.d/ProNetworkManager.conf
POLKIT=/usr/share/polkit-1/rules.d/50-ProNetworkManager.rules
DESKTOP=/usr/share/applications/ProNetworkManager.desktop

bilgi() { printf '==> %s\n' "$*"; }
hata() { printf 'Hata: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || hata "Bu betik root yetkisi ister. 'sudo sh install.sh' ile çalıştırın."
command -v curl >/dev/null 2>&1 || hata "curl bulunamadı, lütfen önce curl kurun."
command -v systemctl >/dev/null 2>&1 || hata "systemd bulunamadı; Pro Network Manager systemd gerektirir."

case "$(uname -m)" in
    x86_64|amd64) ARCH=amd64 ;;
    aarch64|arm64) ARCH=arm64 ;;
    *) hata "Desteklenmeyen mimari: $(uname -m)" ;;
esac

# --- Bağımlılıklar ---
bilgi "Bağımlılıklar kuruluyor..."
if command -v apt-get >/dev/null 2>&1; then
    apt-get update -q || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y libwebkit2gtk-4.1-0 libgtk-3-0 iptables \
        || bilgi "Uyarı: bazı bağımlılıklar kurulamadı."
elif command -v dnf >/dev/null 2>&1; then
    dnf install -y webkit2gtk4.1 gtk3 iptables || bilgi "Uyarı: bazı bağımlılıklar kurulamadı."
elif command -v pacman >/dev/null 2>&1; then
    pacman -S --needed --noconfirm webkit2gtk-4.1 gtk3 iptables || bilgi "Uyarı: bazı bağımlılıklar kurulamadı."
else
    bilgi "Uyarı: paket yöneticisi tanınmadı; webkit2gtk-4.1, gtk3 ve iptables'ı elle kurun."
fi

# --- İndirme ve doğrulama ---
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM
TARBALL=pronetworkmanager-linux-$ARCH.tar.gz

bilgi "İndiriliyor: $TARBALL"
curl -fL --proto '=https' --tlsv1.2 -o "$TMP/$TARBALL" "$REPO_URL/$TARBALL" || hata "İndirme başarısız."
curl -fL --proto '=https' --tlsv1.2 -o "$TMP/$TARBALL.sha256" "$REPO_URL/$TARBALL.sha256" || hata "Sağlama dosyası indirilemedi."

BEKLENEN=$(awk '{print $1; exit}' "$TMP/$TARBALL.sha256")
if command -v sha256sum >/dev/null 2>&1; then
    GERCEK=$(sha256sum "$TMP/$TARBALL" | awk '{print $1}')
else
    GERCEK=$(shasum -a 256 "$TMP/$TARBALL" | awk '{print $1}')
fi
[ -n "$BEKLENEN" ] && [ "$BEKLENEN" = "$GERCEK" ] || hata "SHA-256 doğrulaması başarısız! Dosya bozuk veya değiştirilmiş."
bilgi "SHA-256 doğrulandı."

mkdir "$TMP/x"
tar -xzf "$TMP/$TARBALL" -C "$TMP/x"
SRC=$TMP/x
[ -f "$SRC/pronet" ] || SRC=$(dirname "$(find "$TMP/x" -type f -name pronet | head -n1)")
[ -f "$SRC/pronet" ] && [ -f "$SRC/ProNetworkManager" ] || hata "Arşivde pronet veya ProNetworkManager ikilisi yok."

# --- Dosyaları yerleştir ---
bilgi "Dosyalar kuruluyor..."
systemctl stop ProNetworkManager 2>/dev/null || true
install -d /usr/bin /usr/lib/systemd/system /usr/lib/sysusers.d /usr/share/polkit-1/rules.d /usr/share/applications "$LIB_DIR"
install -m 0755 "$SRC/pronet" /usr/bin/pronet
install -m 0755 "$SRC/ProNetworkManager" /usr/bin/ProNetworkManager

cat > "$UNIT" <<'EOF'
[Unit]
Description=Pro Network Manager
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/pronet daemon
User=ProNetworkManager
Group=ProNetworkManager
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE
StateDirectory=ProNetworkManager
StateDirectoryMode=0700
RuntimeDirectory=ProNetworkManager
RuntimeDirectoryMode=0755
ProtectSystem=strict
ProtectHome=yes
NoNewPrivileges=yes
DeviceAllow=/dev/net/tun rw
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
chmod 0644 "$UNIT"

echo 'u ProNetworkManager - "Pro Network Manager" /var/lib/ProNetworkManager' > "$SYSUSERS"
chmod 0644 "$SYSUSERS"

cat > "$POLKIT" <<'EOF'
// Pro Network Manager servisinin systemd-resolved üzerinden DNS ayarlamasına izin verir.
polkit.addRule(function(action, subject) {
    if (subject.user == "ProNetworkManager" &&
        action.id.indexOf("org.freedesktop.resolve1.") == 0) {
        return polkit.Result.YES;
    }
});
EOF
chmod 0644 "$POLKIT"

cat > "$DESKTOP" <<'EOF'
[Desktop Entry]
Type=Application
Name=Pro Network Manager
Exec=/usr/bin/ProNetworkManager
Icon=ProNetworkManager
Terminal=false
Categories=Network;
EOF
chmod 0644 "$DESKTOP"

install -d /usr/share/icons/hicolor/scalable/apps
cat > /usr/share/icons/hicolor/scalable/apps/ProNetworkManager.svg <<'SVG'
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 200" width="512" height="512">
  <title>Pro Network Manager</title>
  <defs>
    <linearGradient id="g" x1="40" y1="30" x2="160" y2="170" gradientUnits="userSpaceOnUse">
      <stop offset="0" stop-color="#2a9bff"/>
      <stop offset="1" stop-color="#0a66f5"/>
    </linearGradient>
  </defs>
  <rect width="200" height="200" rx="44" fill="#0b1630"/>
  <path d="M100 30 L158 52 L158 100 Q158 150 100 172 Q42 150 42 100 L42 52 Z" fill="none" stroke="url(#g)" stroke-width="10" stroke-linejoin="round"/>
  <g fill="none" stroke-linecap="round" stroke-linejoin="round" stroke-width="6">
    <path d="M100 124 L100 98 L122 76" stroke="url(#g)"/>
    <path d="M100 98 L80 80" stroke="url(#g)"/>
    <path d="M100 124 L82 124 L74 116" stroke="#1fd2ff"/>
    <path d="M100 124 L118 124" stroke="#1fd2ff"/>
  </g>
  <circle cx="126" cy="72" r="7.5" fill="none" stroke="#2a9bff" stroke-width="5"/>
  <circle cx="76" cy="76" r="7.5" fill="none" stroke="#2a9bff" stroke-width="5"/>
  <circle cx="70" cy="112" r="6.5" fill="none" stroke="#1fd2ff" stroke-width="4.5"/>
  <circle cx="124" cy="124" r="6.5" fill="none" stroke="#1fd2ff" stroke-width="4.5"/>
  <circle cx="100" cy="124" r="11" fill="url(#g)"/>
</svg>
SVG
chmod 0644 /usr/share/icons/hicolor/scalable/apps/ProNetworkManager.svg
gtk-update-icon-cache -q /usr/share/icons/hicolor 2>/dev/null || true

# --- Servis kullanıcısı ---
bilgi "Servis kullanıcısı hazırlanıyor..."
if ! getent passwd "$SVC_USER" >/dev/null 2>&1; then
    if command -v systemd-sysusers >/dev/null 2>&1; then
        systemd-sysusers "$SYSUSERS"
    else
        useradd --system --badname --no-create-home --home-dir "$STATE_DIR" \
            --shell /usr/sbin/nologin --comment "Pro Network Manager" "$SVC_USER" \
        || useradd --system --no-create-home --home-dir "$STATE_DIR" \
            --shell /usr/sbin/nologin --comment "Pro Network Manager" "$SVC_USER"
    fi
fi
getent passwd "$SVC_USER" >/dev/null 2>&1 || hata "$SVC_USER kullanıcısı oluşturulamadı."

# --- Temiz başlangıç: eski hesap oturumları ve cihaz anahtarları silinir ---
systemctl stop ProNetworkManager 2>/dev/null || true
rm -rf "$STATE_DIR" /root/.config/ProNet
install -d -m 0700 -o "$SVC_USER" -g "$SVC_USER" "$STATE_DIR"

# --- Eski kurulum kalıntıları ---
systemctl disable --now pronet.service 2>/dev/null || true
rm -f /etc/systemd/system/pronet.service
rm -f /usr/local/bin/pronet-app /usr/local/bin/pronet-arayuz /usr/local/lib/pronet/arayuz-root
rm -f /usr/share/applications/pronet*.desktop

# --- Kaldırma betiği ---
cat > "$LIB_DIR/uninstall.sh" <<'EOF'
#!/bin/sh
# Pro Network Manager'ı kaldırır. Kullanım: sudo sh /usr/lib/ProNetworkManager/uninstall.sh [--purge]
set -u
if [ "$(id -u)" -ne 0 ]; then
    echo "Hata: kaldırma işlemi root yetkisi ister (sudo kullanın)." >&2
    exit 1
fi
echo "==> Pro Network Manager servisi durduruluyor..."
systemctl disable --now ProNetworkManager 2>/dev/null || true
echo "==> Dosyalar siliniyor..."
rm -f /usr/bin/pronet /usr/bin/ProNetworkManager \
      /usr/lib/systemd/system/ProNetworkManager.service \
      /usr/lib/sysusers.d/ProNetworkManager.conf \
      /usr/share/polkit-1/rules.d/50-ProNetworkManager.rules \
      /usr/share/applications/ProNetworkManager.desktop \
      /usr/share/icons/hicolor/scalable/apps/ProNetworkManager.svg
systemctl daemon-reload 2>/dev/null || true
if [ "${1:-}" = "--purge" ]; then
    echo "==> Ayarlar ve servis kullanıcısı siliniyor..."
    rm -rf /var/lib/ProNetworkManager
    userdel ProNetworkManager 2>/dev/null || true
else
    echo "Not: ayarlar /var/lib/ProNetworkManager içinde bırakıldı (silmek için --purge)."
fi
rm -rf /usr/lib/ProNetworkManager
echo "Pro Network Manager kaldırıldı."
EOF
chmod 0755 "$LIB_DIR/uninstall.sh"

# --- Servisi başlat ---
bilgi "Servis başlatılıyor..."
systemctl daemon-reload && systemctl enable --now ProNetworkManager

bilgi "Pro Network Manager kuruldu."
echo "Arayüzü uygulama menüsünden veya 'ProNetworkManager' komutuyla açabilirsiniz."
echo "Kaldırmak için: sudo sh $LIB_DIR/uninstall.sh"
