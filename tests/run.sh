#!/usr/bin/env bash
# `make check`. Needs no root. Never opens the camera and never touches the real /etc, PAM setup,
# journal or running daemon: privileged code runs in a user + mount namespace with private copies.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
ROOT="$PWD"
: "${CC:=cc}" "${CXX:=g++}"
W="$(mktemp -d /tmp/irhello-check.XXXXXX)"
trap 'rm -rf "$W"' EXIT
chmod 755 "$W"
# Suites do not depend on each other: they run side by side and print one after the other.
pids=(); names=()
run() { names+=("$1"); shift; "$@" > "$W/${#pids[@]}.log" 2>&1 & pids+=($!); }
skip() { echo "== SKIPPED: $*"; }
finish() {
    local i rc=0
    for i in "${!pids[@]}"; do
        if wait "${pids[$i]}"; then echo "== PASS ${names[$i]}"; else rc=1; echo "== FAIL ${names[$i]}"; fi
        sed 's/^/     /' "$W/$i.log"
    done
    exit "$rc"
}
policy() { $CC $CFLAGS tests/test_session_policy.c src/session_policy.c $wraps -lsystemd -o "$W/policy" && "$W/policy"; }
live() { $CC $CFLAGS tests/live_policy.c src/session_policy.c -lsystemd -o "$W/live" && "$W/live" "$W/live.sock"; }
verifier() { $CXX $CXXFLAGS tests/test_verifier.cpp src/verifier.cpp src/liveness.cpp -o "$W/verifier" && "$W/verifier"; }
pam_module() {
    $CC -std=gnu11 -O1 -Wall -Wextra -Isrc -fPIC -shared -DIRHELLO_SOCKET_PATH="\"$W/fake.sock\"" \
        src/pam_irhello.c tests/pam_module_stubs.c -Wl,--wrap=explicit_bzero -lpam -o "$W/pam_irhello.so" &&
        $CC -std=gnu11 -O1 -Wall -Wextra tests/test_pam_module.c -lpam -o "$W/pam" &&
        "$W/pam" "$W/pam.d" "$W/pam_irhello.so" "$W/fake.sock"
}
core() {
    $CXX -std=c++20 -O1 -Wall -Wextra -Isrc tests/test_core.cpp \
        build/{security,config,camera,face_engine,liveness,store}.o \
        "$(make -s --no-print-directory print-ort-lib)" -lonnxruntime -lcrypto -o "$W/core" && ns core "$W/core"
}

CFLAGS="-std=gnu11 -O1 -g -Wall -Wextra -Isrc -fsanitize=address,undefined"
CXXFLAGS="-std=c++20 -O1 -g -Wall -Wextra -Isrc -fsanitize=address,undefined"

wraps=""
for f in sd_pid_get_session sd_peer_get_session sd_pid_get_owner_uid sd_peer_get_owner_uid sd_pid_get_unit \
    sd_peer_get_unit sd_seat_get_active sd_session_is_remote sd_session_is_active sd_session_get_uid \
    sd_session_get_seat sd_session_get_class sd_uid_get_sessions sd_bus_new sd_bus_set_address \
    sd_bus_set_bus_client sd_bus_start sd_bus_is_ready sd_bus_process sd_bus_wait \
    sd_bus_get_property_trivial sd_bus_set_method_call_timeout sd_bus_close_unref \
    geteuid getsockopt; do wraps+=" -Wl,--wrap=$f"; done
run "session policy (scripted logind)" policy
run "session policy (this machine)" live

mkdir "$W/pam.d"
printf '#!/bin/sh\n[ "$(tr -d "\\000")" = s3cret ]\n' > "$W/authtok.sh"; chmod 755 "$W/authtok.sh"
printf 'auth sufficient %s\nauth required pam_exec.so quiet expose_authtok %s\n' "$W/pam_irhello.so" "$W/authtok.sh" > "$W/pam.d/sudo"
printf 'auth sufficient %s\nauth required pam_deny.so\n' "$W/pam_irhello.so" > "$W/pam.d/kde"
run "PAM module (fake daemon)" pam_module
run "verification loop (scripted camera)" verifier

# Private /etc/irhello and /etc/pam.d, no syslog, models owned by the namespace's root
cat > "$W/ns.sh" <<'NS'
set -e
mkdir -p "$W/ns/$1/etc" "$W/ns/$1/pamd" "$W/ns/$1/creds"
chmod 700 "$W/ns/$1/creds"
head -c 32 /dev/urandom > "$W/ns/$1/creds/master_key"
chmod 600 "$W/ns/$1/creds/master_key"
export CREDENTIALS_DIRECTORY="$W/ns/$1/creds"
mount --bind "$W/ns/$1/etc" /etc/irhello
mount --bind "$W/ns/$1/pamd" /etc/pam.d
shift
mount --bind /dev/null /run/systemd/journal/dev-log
[ ! -d /usr/share/irhello/models ] || mount --bind "$ROOT/models" /usr/share/irhello/models
exec "$@"
NS
export W ROOT
if ! unshare -Urm true 2>/dev/null || [[ ! -d /etc/irhello ]]; then
    skip "remaining tests need unprivileged user namespaces and an existing /etc/irhello"
    finish
fi
ns() { unshare -Urm bash "$W/ns.sh" "$@"; }  # ns <private dir name> <command...>

run "config, store, camera identity, liveness, limits" core
run "irhello write-config" ns wcfg bash tests/test_write_config.sh "$ROOT/build/irhello"
if [[ -f /usr/lib/security/pam_irhello.so && -x /usr/bin/irhello ]]; then
    run "irhello-pam" ns pamsetup bash tests/test_pam_setup.sh "$ROOT/scripts/pam-setup.sh" "$W"
else
    skip "irhello-pam (irhello is not installed)"
fi
if unshare --map-auto --map-root-user -m true 2>/dev/null && [[ -f models/arcface_w600k_r50.onnx && -f models/MiniFASNetV2.onnx && -f models/ocec_s.onnx && -d /usr/share/irhello/models ]]; then
    printf 'device_path = /dev/v4l/by-path/none\nrgb_device_path = /dev/v4l/by-path/none-rgb\npinned_usb_vid = 0\npinned_usb_pid = 0\n' > "$W/daemon.ini"
    run "irhellod end to end" unshare --map-auto --map-root-user -m bash "$W/ns.sh" daemon bash -c '
        cp "$W/daemon.ini" /etc/irhello/config.ini; chmod 644 /etc/irhello/config.ini
        install -dm700 /etc/irhello/users
        exec python3 -I tests/test_daemon.py "$ROOT/build/irhellod" "$W/d.sock" "$1"' _ "$(id -un)"
else
    skip "irhellod end to end (needs subordinate UIDs and the ONNX models)"
fi
finish
