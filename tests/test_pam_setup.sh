#!/usr/bin/env bash
# Runs scripts/pam-setup.sh as root of a namespace with private /etc/pam.d and /etc/irhello.
set -euo pipefail
tool="$1"; work="$2"; fails=0
check() { if ! eval "$2"; then echo "FAIL $1"; fails=1; fi; }

mkdir -p "$work/stub"
printf '#!/bin/sh\nexit 0\n' > "$work/stub/systemctl"; chmod +x "$work/stub/systemctl"
export PATH="$work/stub:$PATH"
vendor() { printf '#%%PAM-1.0\nauth\t\tinclude\t\tsystem-auth\n-auth optional pam_x.so\naccount\t\tinclude\t\tsystem-auth\n'; }
for t in sudo kde polkit-1 plasmalogin; do vendor > "/etc/pam.d/$t"; done
printf 'device_path = /dev/v4l/by-path/x\nrgb_device_path = /dev/v4l/by-path/rgb\npinned_usb_vid = 0408\npinned_usb_pid = 546a\n' > /etc/irhello/config.ini
: > /etc/irhello/master.key.cred

"$tool" enable recommended >/dev/null
check "recommended enables kde" "grep -q pam_irhello.so /etc/pam.d/kde"
check "recommended leaves sudo and polkit alone" "! grep -q pam_irhello.so /etc/pam.d/sudo /etc/pam.d/polkit-1"
check "order: header, faillock, irhello, vendor" \
    "[[ \$(awk '{print \$1\":\"\$3}' /etc/pam.d/kde | head -4 | tr '\n' ' ') == '#%PAM-1.0: auth:pam_faillock.so auth:pam_irhello.so auth:system-auth ' ]]"

# legacy entry without faillock, no header line
printf 'auth sufficient pam_irhello.so\nauth include system-auth\n' > /etc/pam.d/sudo
"$tool" enable sudo >/dev/null
check "repairs legacy entry" "[[ \$(grep -c irhello-managed /etc/pam.d/sudo) == 2 && \$(grep -c pam_irhello /etc/pam.d/sudo) == 1 ]]"
check "works without a header line" "head -1 /etc/pam.d/sudo | grep -q pam_faillock && tail -1 /etc/pam.d/sudo | grep -q system-auth"

"$tool" disable kde >/dev/null
check "disable restores the original" "cmp -s /etc/pam.d/kde <(vendor)"

# A stack without its own auth lines would accept anyone: refuse to build one
printf '#%%PAM-1.0\naccount include system-auth\n' > /etc/pam.d/kde; cp /etc/pam.d/kde "$work/before"
check "refuses a file without auth lines" "! '$tool' enable kde >/dev/null 2>&1 && cmp -s /etc/pam.d/kde '$work/before'"

vendor > /etc/pam.d/kde
fake() { printf '#!/bin/bash\n%s\n' "$2" > "$work/stub/$1"; chmod +x "$work/stub/$1"; }
unchanged() { ! "$tool" "$1" "$2" >/dev/null 2>&1 && cmp -s "/etc/pam.d/$2" "$3" && ! compgen -G '/etc/pam.d/.*irhello*' >/dev/null; }
vendor > "$work/kde"; cp /etc/pam.d/sudo "$work/sudo"
fake grep 'exit 2'
check "grep read error aborts" "unchanged enable kde '$work/kde' && unchanged disable sudo '$work/sudo'"
rm "$work/stub/grep"
fake awk 'exit 2'
check "awk failure aborts" "unchanged enable kde '$work/kde' && unchanged disable sudo '$work/sudo'"
fake awk '[[ -n ${ADDED+x} ]] || exec /usr/bin/awk "$@"; printf "%s" "$ADDED"'
check "silently truncated rewrite is caught" "unchanged enable kde '$work/kde' && unchanged disable sudo '$work/sudo'"
rm "$work/stub/awk"

(( fails )) || echo ok
exit "$fails"
