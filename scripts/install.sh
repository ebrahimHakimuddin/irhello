#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
    echo "Please run as root: sudo $0" >&2
    exit 1
fi

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ ! -x "$ROOT_DIR/build/irhello-system" || ! -x "$ROOT_DIR/build/irhellod-system" || ! -f "$ROOT_DIR/build/pam_irhello.so" ]]; then
    echo "Build artifacts missing. Run 'make' first." >&2
    exit 1
fi

# Whitelist RUNPATH across ALL installed ELF binaries (only empty or /usr/local/lib/irhello allowed)
for elf in "$ROOT_DIR/build/irhello-system" "$ROOT_DIR/build/irhellod-system" "$ROOT_DIR/build/irhello-ui-system"; do
    [[ -f "$elf" ]] || continue
    rp="$(readelf -d "$elf" | sed -n 's/.*\(RUNPATH\|RPATH\).*\[\(.*\)\]/\2/p')"
    if [[ -n "$rp" && "$rp" != "/usr/local/lib/irhello" ]]; then
        echo "SECURITY ERROR: unexpected RUNPATH '$rp' in $elf!" >&2
        exit 1
    fi
done

echo "Installing hardened irhello & irhellod binaries -> /usr/local/bin/"
install -o root -g root -Dm755 "$ROOT_DIR/build/irhello-system" /usr/local/bin/irhello
install -o root -g root -Dm755 "$ROOT_DIR/build/irhellod-system" /usr/local/bin/irhellod

echo "Installing systemd socket activation units & pacman hook..."
install -o root -g root -Dm644 "$ROOT_DIR/systemd/irhellod.socket" /usr/lib/systemd/system/irhellod.socket
sed 's|/usr/bin/irhellod|/usr/local/bin/irhellod|g' "$ROOT_DIR/systemd/irhellod.service" | \
    install -o root -g root -Dm644 /dev/stdin /usr/lib/systemd/system/irhellod.service
install -o root -g root -Dm644 "$ROOT_DIR/systemd/irhello-restart.hook" /usr/share/libalpm/hooks/irhello-restart.hook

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
install -o root -g root -Dm644 "$ROOT_DIR/models/MiniFASNetV2.onnx" /usr/share/irhello/models/MiniFASNetV2.onnx
install -o root -g root -Dm644 "$ROOT_DIR/models/ocec_s.onnx" /usr/share/irhello/models/ocec_s.onnx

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
    install -o root -g root -Dm644 "$ROOT_DIR/config.ini" /etc/irhello/config.ini
fi

/usr/local/bin/irhello migrate-store || true

if ! grep -qE '^pinned_usb_vid[[:space:]]*=[[:space:]]*[0-9a-fA-F]{4}' /etc/irhello/config.ini ||
   ! grep -qE '^device_path[[:space:]]*=[[:space:]]*/dev/v4l/by-path/' /etc/irhello/config.ini ||
   { ! grep -qE '^rgb_device_path[[:space:]]*=[[:space:]]*/dev/v4l/by-path/' /etc/irhello/config.ini &&
     ! grep -qE '^require_rgb_antispoof[[:space:]]*=[[:space:]]*(false|0|no|off)[[:space:]]*$' /etc/irhello/config.ini; }; then
    /usr/local/bin/irhello pin-camera || true
fi

# Repair any legacy PAM entries lacking pam_faillock preauth
for t in sudo kde polkit-1 plasmalogin; do
    if [[ -f "/etc/pam.d/$t" ]] && grep -q 'pam_irhello\.so' "/etc/pam.d/$t"; then
        if ! grep -q 'pam_faillock\.so.*# irhello-managed' "/etc/pam.d/$t"; then
            /usr/local/bin/irhello-pam enable "$t" || true
        fi
    fi
done

if grep -qs 'pam_irhello\.so' /etc/pam.d/polkit-1; then
    echo "WARNING: face approval is enabled for admin prompts (polkit-1). Any program running under your"
    echo "         account can request one. To switch it off: sudo irhello-pam disable polkit-1"
fi

systemctl daemon-reload
systemctl enable --now irhellod.socket
systemctl try-restart irhellod.service || true

echo ""
echo "Installation complete! Open 'IR Hello' from your Application Launcher."
