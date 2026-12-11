#!/bin/sh
# Pro Network Manager .deb paketi üretir.
# Kullanım: build-deb.sh ARCH BINDIR   (ör. build-deb.sh amd64 ./dist/linux-amd64)
# VERSION ortam değişkeni (varsayılan 0.3.0).
set -eu

if [ $# -ne 2 ]; then
    echo "Kullanım: $0 ARCH BINDIR" >&2
    exit 2
fi

ARCH=$1
BINDIR=$2
VERSION=${VERSION:-0.3.0}
HERE=$(cd "$(dirname "$0")" && pwd)

for b in pronet ProNetworkManager; do
    if [ ! -f "$BINDIR/$b" ]; then
        echo "Hata: $BINDIR/$b bulunamadı" >&2
        exit 1
    fi
done

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT INT TERM
ROOT=$WORK/pkg

install -d "$ROOT/DEBIAN" \
    "$ROOT/usr/bin" \
    "$ROOT/usr/lib/systemd/system" \
    "$ROOT/usr/lib/sysusers.d" \
    "$ROOT/usr/share/polkit-1/rules.d" \
    "$ROOT/usr/share/applications"

install -m 0755 "$BINDIR/pronet" "$ROOT/usr/bin/pronet"
install -m 0755 "$BINDIR/ProNetworkManager" "$ROOT/usr/bin/ProNetworkManager"
install -m 0644 "$HERE/ProNetworkManager.service" "$ROOT/usr/lib/systemd/system/ProNetworkManager.service"
install -m 0644 "$HERE/sysusers.conf" "$ROOT/usr/lib/sysusers.d/ProNetworkManager.conf"
install -m 0644 "$HERE/50-ProNetworkManager.rules" "$ROOT/usr/share/polkit-1/rules.d/50-ProNetworkManager.rules"
install -m 0644 "$HERE/ProNetworkManager.desktop" "$ROOT/usr/share/applications/ProNetworkManager.desktop"
install -D -m 0644 "$HERE/../ProNetworkManager-icon.svg" "$ROOT/usr/share/icons/hicolor/scalable/apps/ProNetworkManager.svg"
for s in 16 32 48 64 128 256 512; do
    install -D -m 0644 "$HERE/../icons/icon-$s.png" "$ROOT/usr/share/icons/hicolor/${s}x${s}/apps/ProNetworkManager.png"
done

SIZE=$(du -sk "$ROOT/usr" | cut -f1)

cat > "$ROOT/DEBIAN/control" <<EOF
Package: pronetworkmanager
Version: $VERSION
Architecture: $ARCH
Maintainer: Pro Technologies Team <noreply@protechnologies.invalid>
Installed-Size: $SIZE
Depends: libwebkit2gtk-4.1-0, libgtk-3-0, iptables
Recommends: systemd-resolved
Section: net
Priority: optional
Description: Pro Network Manager
 Mesh VPN istemcisi: arka plan servisi (pronet daemon) ve masaüstü arayüzü.
EOF

cat > "$ROOT/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "configure" ]; then
    systemd-sysusers /usr/lib/sysusers.d/ProNetworkManager.conf || systemd-sysusers || true

    # Her kurulum temiz başlar: eski hesap oturumları ve cihaz anahtarları silinir.
    systemctl stop ProNetworkManager 2>/dev/null || true
    rm -rf /var/lib/ProNetworkManager /root/.config/ProNet
    install -d -m 0700 -o ProNetworkManager -g ProNetworkManager /var/lib/ProNetworkManager

    # Eski kurulumun kalıntıları
    if [ -f /etc/systemd/system/pronet.service ] || [ -f /lib/systemd/system/pronet.service ] || [ -f /usr/lib/systemd/system/pronet.service ]; then
        systemctl disable --now pronet.service 2>/dev/null || true
    fi
    rm -f /etc/systemd/system/pronet.service
    rm -f /usr/local/bin/pronet-app /usr/local/bin/pronet-arayuz /usr/local/lib/pronet/arayuz-root
    rm -f /usr/share/applications/pronet*.desktop

    systemctl daemon-reload && systemctl enable --now ProNetworkManager
fi
exit 0
EOF

cat > "$ROOT/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
systemctl disable --now ProNetworkManager 2>/dev/null || true
exit 0
EOF

cat > "$ROOT/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "purge" ]; then
    rm -rf /var/lib/ProNetworkManager
    if getent passwd ProNetworkManager >/dev/null 2>&1; then
        userdel ProNetworkManager || true
    fi
fi
systemctl daemon-reload 2>/dev/null || true
exit 0
EOF

chmod 0755 "$ROOT/DEBIAN/postinst" "$ROOT/DEBIAN/prerm" "$ROOT/DEBIAN/postrm"

OUT=pronetworkmanager_${VERSION}_${ARCH}.deb
dpkg-deb --root-owner-group --build "$ROOT" "$OUT"
echo "Paket hazır: $OUT"
