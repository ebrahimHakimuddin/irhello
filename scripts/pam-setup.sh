#!/usr/bin/env bash
set -euo pipefail

TARGETS=(sudo kde polkit-1 plasmalogin)
BACKUP_DIR="/etc/irhello/pam-backups"
PAM_FAILLOCK_LINE="auth       required     pam_faillock.so  preauth  # irhello-managed"
PAM_LINE="auth       sufficient   pam_irhello.so            # irhello-managed"

find_irhello_bin() {
    if [[ -x /usr/bin/irhello ]]; then
        echo "/usr/bin/irhello"
    elif [[ -x /usr/local/bin/irhello ]]; then
        echo "/usr/local/bin/irhello"
    else
        echo ""
    fi
}

usage() {
    cat <<'EOF'
irhello-pam - Safe PAM integration manager for irhello (Arch Linux + KDE Plasma)

Usage:
  irhello-pam status
  sudo irhello-pam enable  <sudo|kde|polkit-1|plasmalogin|recommended|all>
  sudo irhello-pam disable <sudo|kde|polkit-1|plasmalogin|all>
  sudo irhello-pam sync --enable <csv|none> --disable <csv|none>
  sudo irhello-pam guided-setup --user <USER>
  sudo irhello-pam wizard [--user USER]

Targets:
  sudo         Terminal sudo prompts (requires Enter consent before IR scan)
  kde          KDE Plasma lock screen (/etc/pam.d/kde)
  polkit-1     GUI admin/Polkit dialogs (opt-in; less strict since pkexec shares polkit-1)
  plasmalogin  Plasma Login Manager boot screen (KWallet won't auto-unlock)
  recommended  Enables sudo + kde (recommended security posture)
  all          Enables all four targets
EOF
}

require_root() {
    if [[ $EUID -ne 0 ]]; then
        echo "Error: this action requires root (use sudo or pkexec)." >&2
        exit 1
    fi
}

is_valid_target() {
    local t="$1"
    for x in "${TARGETS[@]}"; do
        [[ "$x" == "$t" ]] && return 0
    done
    return 1
}

is_valid_username() {
    [[ "$1" =~ ^[a-zA-Z0-9._-]{1,64}$ && "$1" != "." && "$1" != ".." ]]
}

# True ONLY when BOTH pam_faillock preauth AND pam_irhello.so are installed
is_enabled() {
    local t="$1"
    local etc_file="/etc/pam.d/$t"
    [[ -f "$etc_file" ]] &&
        grep -qE '^[[:space:]]*auth[[:space:]]+required[[:space:]]+pam_faillock\.so[[:space:]]+preauth.*# irhello-managed' "$etc_file" &&
        grep -qE '^[[:space:]]*auth[[:space:]]+sufficient[[:space:]]+pam_irhello\.so' "$etc_file"
}

has_any_irhello_entry() {
    local t="$1"
    local etc_file="/etc/pam.d/$t"
    [[ -f "$etc_file" ]] && grep -qE 'pam_irhello\.so|# irhello-managed' "$etc_file"
}

target_desc() {
    case "$1" in
        sudo)        echo "Terminal sudo prompts (Enter consent + active local seat0)" ;;
        kde)         echo "KDE Plasma lock screen" ;;
        polkit-1)    echo "GUI admin prompts (opt-in; weaker isolation for pkexec)" ;;
        plasmalogin) echo "Plasma Login Manager (boot login; KWallet won't auto-unlock)" ;;
    esac
}

cmd_status() {
    echo "=== irhello PAM integration status ==="
    if [[ -f /usr/lib/security/pam_irhello.so ]]; then
        echo "PAM module:  installed (/usr/lib/security/pam_irhello.so)"
    else
        echo "PAM module:  NOT installed"
    fi
    local bin
    bin="$(find_irhello_bin)"
    if [[ -n "$bin" ]]; then
        echo "CLI binary:  installed ($bin)"
    else
        echo "CLI binary:  NOT installed"
    fi
    if [[ -S /run/irhello/auth.sock ]]; then
        echo "Auth socket: ACTIVE (/run/irhello/auth.sock via irhellod.socket)"
    else
        echo "Auth socket: INACTIVE (enable with: sudo systemctl enable --now irhellod.socket)"
    fi
    echo ""
    printf "  %-13s %-14s %s\n" "TARGET" "STATUS" "DESCRIPTION"
    printf "  %-13s %-14s %s\n" "------" "------" "-----------"
    for t in "${TARGETS[@]}"; do
        local st="disabled"
        if is_enabled "$t"; then
            st="ENABLED"
        elif has_any_irhello_entry "$t"; then
            st="NEEDS-REPAIR"
        fi
        printf "  %-13s %-14s %s\n" "$t" "$st" "$(target_desc "$t")"
    done
}

preflight_enable() {
    if [[ ! -f /usr/lib/security/pam_irhello.so ]]; then
        echo "Error: /usr/lib/security/pam_irhello.so is missing." >&2
        exit 1
    fi
    local bin
    bin="$(find_irhello_bin)"
    if [[ -z "$bin" ]]; then
        echo "Error: irhello binary is missing." >&2
        exit 1
    fi
    if [[ ! -f /etc/irhello/config.ini || ! -f /etc/irhello/hmac.key ]]; then
        echo "Error: /etc/irhello/config.ini or hmac.key missing." >&2
        exit 1
    fi

    # Require pinned hardware camera before enabling PAM (auto-pin if empty)
    if grep -qE '^pinned_usb_vid[[:space:]]*=[[:space:]]*$' /etc/irhello/config.ini ||
       grep -qE '^pinned_usb_pid[[:space:]]*=[[:space:]]*$' /etc/irhello/config.ini ||
       grep -qE '^device_path[[:space:]]*=[[:space:]]*$' /etc/irhello/config.ini; then
        echo "Pinning built-in IR camera USB hardware ID in /etc/irhello/config.ini..."
        if ! "$bin" pin-camera; then
            echo "Error: refused to enable PAM without a pinned built-in IR camera." >&2
            exit 1
        fi
    fi

    if [[ -f /usr/lib/systemd/system/irhellod.socket ]] && ! systemctl is-active --quiet irhellod.socket; then
        echo "Enabling irhellod.socket..."
        systemctl daemon-reload
        systemctl enable --now irhellod.socket
    fi
}

backup_file() {
    local src="$1"
    local name="$2"
    install -o root -g root -dm700 "$BACKUP_DIR"
    local ts
    ts="$(date +%Y%m%d-%H%M%S)"
    cp -a "$src" "${BACKUP_DIR}/${name}.${ts}.bak"
}

enable_one() {
    local t="$1"
    local etc_file="/etc/pam.d/$t"
    local usr_file="/usr/lib/pam.d/$t"

    if is_enabled "$t"; then
        echo "  [=] $t: already enabled (with faillock preauth)"
        return 0
    fi

    if [[ ! -f "$etc_file" ]]; then
        if [[ -f "$usr_file" ]]; then
            cp -a "$usr_file" "$etc_file"
            chown root:root "$etc_file"
            chmod 644 "$etc_file"
        else
            echo "  [!] $t: neither $etc_file nor $usr_file exists, skipping." >&2
            return 1
        fi
    fi

    backup_file "$etc_file" "$t"

    # Strip any legacy/partial irhello lines before cleanly inserting both lines
    local cleaned
    cleaned="$(mktemp "/etc/pam.d/.${t}.clean.XXXXXX")"
    grep -vE 'pam_irhello\.so|# irhello-managed' "$etc_file" > "$cleaned" || true

    local tmp
    tmp="$(mktemp "/etc/pam.d/.${t}.irhello.XXXXXX")"
    awk -v fl="$PAM_FAILLOCK_LINE" -v line="$PAM_LINE" '
        BEGIN { inserted = 0 }
        /^#%PAM-1\.0/ && !inserted {
            print $0
            print fl
            print line
            inserted = 1
            next
        }
        { print $0 }
    ' "$cleaned" > "$tmp"

    if ! head -n 1 "$cleaned" | grep -q '^#%PAM-1\.0'; then
        {
            echo "$PAM_FAILLOCK_LINE"
            echo "$PAM_LINE"
            cat "$cleaned"
        } > "$tmp"
    fi

    rm -f "$cleaned"
    chown root:root "$tmp"
    chmod 644 "$tmp"
    mv "$tmp" "$etc_file"
    echo "  [+] $t: ENABLED ($etc_file)"
}

disable_one() {
    local t="$1"
    local etc_file="/etc/pam.d/$t"
    local usr_file="/usr/lib/pam.d/$t"

    if [[ ! -f "$etc_file" ]] || ! has_any_irhello_entry "$t"; then
        echo "  [=] $t: already disabled"
        return 0
    fi

    backup_file "$etc_file" "$t"

    local tmp
    tmp="$(mktemp "/etc/pam.d/.${t}.irhello.XXXXXX")"
    grep -vE 'pam_irhello\.so|# irhello-managed' "$etc_file" > "$tmp" || true
    chown root:root "$tmp"
    chmod 644 "$tmp"
    mv "$tmp" "$etc_file"

    if [[ -f "$usr_file" ]] && cmp -s "$etc_file" "$usr_file"; then
        rm -f "$etc_file"
        echo "  [-] $t: DISABLED (restored clean vendor default $usr_file)"
    else
        echo "  [-] $t: DISABLED ($etc_file)"
    fi
}

expand_targets() {
    local arg="$1"
    case "$arg" in
        recommended) echo "sudo kde" ;;
        all)         echo "${TARGETS[*]}" ;;
        *)
            if is_valid_target "$arg"; then
                echo "$arg"
            else
                echo "Error: unknown target '$arg'. Valid: sudo, kde, polkit-1, plasmalogin, recommended, all" >&2
                return 1
            fi
            ;;
    esac
}

cmd_sync() {
    require_root
    local en_csv="none"
    local dis_csv="none"
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --enable)  en_csv="$2"; shift 2 ;;
            --disable) dis_csv="$2"; shift 2 ;;
            *) echo "Unknown option: $1" >&2; exit 1 ;;
        esac
    done

    if [[ "$en_csv" != "none" && -n "$en_csv" ]]; then
        preflight_enable
        IFS=',' read -r -a en_arr <<< "$en_csv"
        for t in "${en_arr[@]}"; do
            [[ -z "$t" ]] && continue
            is_valid_target "$t" || { echo "Invalid target: $t" >&2; exit 1; }
            enable_one "$t"
        done
    fi

    if [[ "$dis_csv" != "none" && -n "$dis_csv" ]]; then
        IFS=',' read -r -a dis_arr <<< "$dis_csv"
        for t in "${dis_arr[@]}"; do
            [[ -z "$t" ]] && continue
            is_valid_target "$t" || { echo "Invalid target: $t" >&2; exit 1; }
            disable_one "$t"
        done
    fi
}

cmd_guided_setup() {
    require_root
    local target_user=""
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --user) target_user="$2"; shift 2 ;;
            *) shift ;;
        esac
    done
    if ! is_valid_username "$target_user"; then
        echo "Error: invalid username" >&2
        exit 1
    fi

    preflight_enable
    local bin
    bin="$(find_irhello_bin)"
    "$bin" security-check --user "$target_user"
    "$bin" enroll --user "$target_user" --label primary
    "$bin" test --user "$target_user"
    enable_one sudo
    enable_one kde
}

cmd_wizard() {
    require_root
    local target_user="${SUDO_USER:-$USER}"
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --user) target_user="$2"; shift 2 ;;
            *) shift ;;
        esac
    done
    if ! is_valid_username "$target_user"; then
        echo "Error: invalid username" >&2
        exit 1
    fi

    echo "============================================================"
    echo "  IR Hello — Guided High-Security PAM Setup Wizard"
    echo "============================================================"
    echo "Target user: $target_user"
    echo ""

    echo "[Step 1/4] Pinning IR camera USB ID & checking security invariants..."
    preflight_enable
    local bin
    bin="$(find_irhello_bin)"
    if ! "$bin" security-check --user "$target_user"; then
        echo "Security check reported an issue above. Fix it before enabling PAM." >&2
        exit 1
    fi

    echo ""
    echo "[Step 2/4] Checking enrolled HMAC-signed IR face model..."
    if [[ ! -f "/etc/irhello/users/${target_user}.faces" ]]; then
        read -r -p "Look at your laptop's IR camera and press Enter to enroll now..." _
        "$bin" enroll --user "$target_user" --label primary
    else
        "$bin" list --user "$target_user"
        read -r -p "Add another angle/lighting model now? [y/N]: " add_more
        if [[ "${add_more,,}" == "y" ]]; then
            read -r -p "Model label (e.g. glasses, dim): " lbl
            "$bin" enroll --user "$target_user" --label "${lbl:-extra}"
        fi
    fi

    echo ""
    echo "[Step 3/4] Mandatory live verification test before editing PAM..."
    read -r -p "Look at the IR camera and press Enter to run live verification test..." _
    if ! "$bin" test --user "$target_user"; then
        echo "Live verification did not match. PAM was NOT modified." >&2
        exit 1
    fi

    echo ""
    echo "[Step 4/4] Choose which system prompts should use IR Hello:"
    for t in "${TARGETS[@]}"; do
        local def="y/N"
        [[ "$t" == "sudo" || "$t" == "kde" ]] && def="Y/n"
        local cur="disabled"
        is_enabled "$t" && cur="currently ENABLED"
        read -r -p "  Enable $t — $(target_desc "$t") [$cur]? [$def]: " ans
        ans="${ans,,}"
        if [[ "$t" == "sudo" || "$t" == "kde" ]]; then
            if [[ -z "$ans" || "$ans" == "y" || "$ans" == "yes" ]]; then
                enable_one "$t"
            else
                disable_one "$t"
            fi
        else
            if [[ "$ans" == "y" || "$ans" == "yes" ]]; then
                enable_one "$t"
            else
                disable_one "$t"
            fi
        fi
    done

    echo ""
    cmd_status
}

main() {
    if [[ $# -lt 1 ]]; then
        usage
        exit 1
    fi

    local cmd="$1"
    shift

    case "$cmd" in
        status)
            cmd_status
            ;;
        enable)
            require_root
            if [[ $# -lt 1 ]]; then usage; exit 1; fi
            preflight_enable
            for arg in "$@"; do
                local expanded
                expanded="$(expand_targets "$arg")" || exit 1
                for t in $expanded; do
                    enable_one "$t"
                done
            done
            ;;
        disable)
            require_root
            if [[ $# -lt 1 ]]; then usage; exit 1; fi
            for arg in "$@"; do
                local expanded
                expanded="$(expand_targets "$arg")" || exit 1
                for t in $expanded; do
                    disable_one "$t"
                done
            done
            ;;
        sync)
            cmd_sync "$@"
            ;;
        guided-setup)
            cmd_guided_setup "$@"
            ;;
        wizard)
            cmd_wizard "$@"
            ;;
        -h|--help|help)
            usage
            ;;
        *)
            echo "Unknown command: $cmd" >&2
            usage
            exit 1
            ;;
    esac
}

main "$@"
