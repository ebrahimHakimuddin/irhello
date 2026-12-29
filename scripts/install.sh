#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
    echo "Please run as root: sudo $0" >&2
    exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ ! -x "$ROOT_DIR/build/irhello-system" || ! -f "$ROOT_DIR/build/pam_irhello.so" ]]; then
    echo "Build artifacts missing. Run 'make' first." >&2
    exit 1
fi

# Sanity-check that system binary has NO user-writable home RPATH
if readelf -d "$ROOT_DIR/build/irhello-system" | grep -q '/home/'; then
    echo "SECURITY ERROR: build/irhello-system contains a /home/ RPATH!" >&2
    exit 1
fi

echo "Installing hardened irhello & irhellod binaries -> /usr/local/bin/"
install -o root -g root -Dm755 "$ROOT_DIR/build/irhello-system" /usr/local/bin/irhello
install -o root -g root -Dm755 "$ROOT_DIR/build/irhellod-system" /usr/local/bin/irhellod

echo "Installing systemd socket activation units -> /usr/lib/systemd/system/"
install -o root -g root -Dm644 "$ROOT_DIR/systemd/irhellod.socket" /usr/lib/systemd/system/irhellod.socket
sed 's|/usr/bin/irhellod|/usr/local/bin/irhellod|g' "$ROOT_DIR/systemd/irhellod.service" > /tmp/irhellod.service.inst
install -o root -g root -Dm644 /tmp/irhellod.service.inst /usr/lib/systemd/system/irhellod.service
rm -f /tmp/irhellod.service.inst
systemctl daemon-reload
systemctl enable --now irhellod.socket

echo "Installing safe PAM setup helper -> /usr/local/bin/irhello-pam"
install -o root -g root -Dm755 "$ROOT_DIR/scripts/pam-setup.sh" /usr/local/bin/irhello-pam

if [[ -x "$ROOT_DIR/build/irhello-ui-system" ]]; then
    echo "Installing hardened KDE UI & app icons -> /usr/local/bin/irhello-ui"
    install -o root -g root -Dm755 "$ROOT_DIR/build/irhello-ui-system" /usr/local/bin/irhello-ui
    install -o root -g root -Dm644 "$ROOT_DIR/irhello-ui.desktop" /usr/share/applications/irhello-ui.desktop
    install -o root -g root -Dm644 "$ROOT_DIR/assets/irhello.png" /usr/share/icons/hicolor/512x512/apps/irhello.png
    install -o root -g root -Dm644 "$ROOT_DIR/assets/icons/irhello-256.png" /usr/share/icons/hicolor/256x256/apps/irhello.png
    install -o root -g root -Dm644 "$ROOT_DIR/assets/icons/irhello-128.png" /usr/share/icons/hicolor/128x128/apps/irhello.png
    install -o root -g root -Dm644 "$ROOT_DIR/assets/icons/irhello-64.png" /usr/share/icons/hicolor/64x64/apps/irhello.png
    install -o root -g root -Dm644 "$ROOT_DIR/assets/icons/irhello-48.png" /usr/share/icons/hicolor/48x48/apps/irhello.png
    command -v gtk-update-icon-cache >/dev/null && gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi

echo "Installing hardened PAM module -> /usr/lib/security/pam_irhello.so"
install -o root -g root -Dm755 "$ROOT_DIR/build/pam_irhello.so" /usr/lib/security/pam_irhello.so

echo "Installing SHA-256 verified ONNX models -> /usr/share/irhello/models/"
install -o root -g root -Dm644 "$ROOT_DIR/models/face_detection_yunet_2023mar.onnx" /usr/share/irhello/models/face_detection_yunet_2023mar.onnx
install -o root -g root -Dm644 "$ROOT_DIR/models/arcface_w600k_r50.onnx" /usr/share/irhello/models/arcface_w600k_r50.onnx

if [[ -d "$ROOT_DIR/third_party/onnxruntime/lib" ]]; then
    echo "Installing root-owned libonnxruntime -> /usr/local/lib/irhello/"
    install -o root -g root -dm755 /usr/local/lib/irhello
    cp -a "$ROOT_DIR/third_party/onnxruntime/lib"/libonnxruntime.so* /usr/local/lib/irhello/
    chown -R root:root /usr/local/lib/irhello
    chmod 755 /usr/local/lib/irhello
fi

install -o root -g root -dm755 /etc/irhello
install -o root -g root -dm700 /etc/irhello/users

if [[ ! -f /etc/irhello/config.ini ]]; then
    echo "Installing default config -> /etc/irhello/config.ini"
    install -o root -g root -Dm644 "$ROOT_DIR/config.ini" /etc/irhello/config.ini
else
    echo "Keeping existing /etc/irhello/config.ini"
fi

if [[ ! -f /etc/irhello/hmac.key ]]; then
    echo "Generating 256-bit HMAC key -> /etc/irhello/hmac.key (0600 root:root)"
    umask 077
    head -c 32 /dev/urandom > /etc/irhello/hmac.key
    chown root:root /etc/irhello/hmac.key
    chmod 600 /etc/irhello/hmac.key
fi

echo ""
echo "Running system security audit..."
/usr/local/bin/irhello security-check --user "${SUDO_USER:-$USER}" || true

echo ""
echo "Installation complete!"
echo "Recommended next step (guided setup + safe PAM wiring):"
echo "  sudo irhello-pam wizard"
echo ""
echo "Or configure targets individually:"
echo "  sudo irhello enroll --user \${SUDO_USER:-$USER} --label primary"
echo "  sudo irhello test --user \${SUDO_USER:-$USER}"
echo "  sudo irhello-pam enable recommended   # enables sudo + kde lock screen + polkit-1"
echo "  sudo irhello-pam status"
echo "  journalctl -t irhello -f              # live auth audit log"
