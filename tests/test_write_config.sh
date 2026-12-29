#!/usr/bin/env bash
# `irhello write-config` as root of a namespace with a private /etc/irhello.
set -euo pipefail
bin="$1"; cfg=/etc/irhello/config.ini; fails=0
check() { if ! eval "$2"; then echo "FAIL $1"; fails=1; fi; }
printf '%s\n' 'device_path = /dev/v4l/by-path/x' 'rgb_device_path = /dev/v4l/by-path/rgb' \
    'pinned_usb_vid = 0408' 'pinned_usb_pid = 546a' \
    'lockout_seconds = 3600' 'max_failures = 2' 'min_ir_pulse_delta = 40' 'match_threshold = 0.72' > "$cfg"
cp "$cfg" "$cfg.orig"

for bad in nan inf -inf abc 1e999; do
    check "rejects $bad" "! echo 'detect_threshold = $bad' | '$bin' write-config 2>/dev/null && cmp -s $cfg $cfg.orig"
done
check "rejects oversized input" "! head -c 40000 /dev/zero | tr '\0' '#' | '$bin' write-config 2>/dev/null && cmp -s $cfg $cfg.orig"
check "rejects empty input" "! '$bin' write-config </dev/null 2>/dev/null"

printf '%s\n' 'timeout_ms = 4000' 'lockout_seconds = 60' 'max_failures = 9' 'min_ir_pulse_delta = 1' \
    'pinned_usb_vid = dead' 'device_path = /dev/video9' 'rgb_device_path = /dev/video0' \
    'require_rgb_antispoof = false' 'require_open_eyes = false' 'verify_hardware = false' | "$bin" write-config
has() { grep -qxF -- "$1" "$cfg"; }
check "applies UI settings" "has 'timeout_ms = 4000'"
check "keeps settings the UI did not send" "has 'match_threshold = 0.72'"
check "keeps hardened values" "has 'lockout_seconds = 3600' && has 'max_failures = 2' && has 'min_ir_pulse_delta = 40'"
check "keeps the camera pin & neural checks" "has 'pinned_usb_vid = 0408' && has 'device_path = /dev/v4l/by-path/x' && has 'rgb_device_path = /dev/v4l/by-path/rgb' && has 'require_rgb_antispoof = true' && has 'require_open_eyes = true' && has 'verify_hardware = true'"
check "file mode 0644, no leftovers" "[[ \$(stat -c %a $cfg) == 644 && -z \$(find /etc/irhello -name '*.tmp.*') ]]"
check "root cannot redirect pin-camera" "! '$bin' pin-camera --config /etc/irhello/elsewhere >/dev/null 2>&1 && [[ ! -e /etc/irhello/elsewhere ]]"

(( fails )) || echo ok
exit "$fails"
