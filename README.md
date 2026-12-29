<p align="center">
  <img src="assets/irhello.png" alt="IR Hello Logo" width="128" height="128" />
</p>

<h1 align="center">IR Hello (<code>irhello</code>)</h1>

<p align="center">
  Native C++20 dual-sensor (Active-IR + RGB) neural facial authentication for Linux with TPM 2.0 sealed templates, KDE Plasma 6 UI, and hardened PAM module.
</p>

> [!WARNING]
> **100% AI-Generated — No Guarantees**
>
> This entire project (C++20 V4L2/UVC driver, ONNX recognition pipeline, liveness checks, C PAM module, KDE Frameworks 6 UI, setup scripts, and AUR packaging) was **100% AI-generated**.
> There is **no guarantee** that it will work on any other machine, IR camera, or Linux configuration. Because it integrates with PAM, always keep a working password and an open root shell while testing, and review the source before trusting it with system authentication.

### Tested On (Non-Invasive Hardware Profile)
- **Laptop:** HP ZBook Power 16 inch G11 A Mobile Workstation PC
- **Cameras:** Quanta Computer HP 5MP / IR Camera (`USB 0408:546a`, `uvcvideo`, `removable=fixed` — dual `640×480 GREY` IR with MS-XU Unit `7` Selector `0x06` active 850 nm flood + companion `640×480 YUYV` RGB)
- **TPM:** Hardware TPM 2.0 (`/dev/tpmrm0`, `systemd-creds --with-key=host+tpm2`)
- **OS & Desktop:** Arch Linux (rolling), Linux 6.18 LTS, KDE Plasma 6 (Wayland, `plasmalogin`)

---

## Features & Security Architecture (`v2.0.2`)

- **Zero Python / `dlib` runtime:** Pure C++20 + ONNX Runtime CPU — immune to Arch Python version upgrades.
- **4 SHA-256-Pinned ONNX Models:**
  - **YuNet** (`face_detection_yunet_2023mar.onnx`, ~5.5 ms) — face detection + 5-point landmarks on both IR and RGB.
  - **InsightFace ArcFace ResNet50** (`arcface_w600k_r50.onnx`, 512-d, ~43 ms) — identity matching (`match_threshold = 0.70`, PAM floor `0.60`) + cross-modal RGB↔IR binding.
  - **MiniFASNet-V2** (`MiniFASNetV2.onnx`, ~4.3 ms) — neural presentation-attack detection on the `2.7×` RGB face crop to block printed photos, cutouts, and 2D screen replays.
  - **OCEC-S** (`ocec_s.onnx`, ~0.7 ms batched) — neural open-eye detector run on the synchronized RGB frame (matching its native RGB training domain) with brightness-normalized IR fallback for IR-only / dark-room modes, rejecting sleeping/closed-eye unlocks.
- **Dual-Sensor Anti-Downgrade & Active-IR Liveness (`src/liveness.cpp`, `src/verifier.cpp`):**
  - Pairs alternating IR-flood-ON and IR-flood-OFF frames (`ΔIR >= 25.0`, at most 2 frames apart) and subtracts ambient IR before recognition.
  - Enforces Laplacian sharpness, eye & mouth local texture, lower/upper IR albedo occlusion guards, glossy-print specular limits, anti-shoulder-surfing (on both IR and RGB), same-landmark raw temporal MAD, and **3 consecutive** verified matching lit frames.
  - **Anti-downgrade invariants:** strict RGB anti-spoofing is required by default (`allow_dark_ir_fallback = false`), because indoor LED lights emit almost no 850 nm IR (making a taped RGB lens in an LED-lit room indistinguishable from a pitch-black room); your laptop display backlight normally illuminates your face in dark rooms, and you fall back cleanly to password in pitch darkness. RGB `EBUSY` (e.g. during a video call) falls back to password with zero lockout penalty. Admins who explicitly opt into `allow_dark_ir_fallback = true` (or IR-only laptops via `pin-camera --ir-only`) use raised compensating thresholds (`sim >= 0.75`, `ΔIR >= 35.0`, `4` consecutive hits, and mandatory IR open-eye verification).
  - **Cross-sensor binding:** verifies single-face RGB/IR geometry agreement plus cross-modal ArcFace similarity (`cosine(emb_ir, emb_rgb)`) on the confirming hit to defeat split-sensor spoofing.
  - **Honest limit:** 2D dual-sensor IR+RGB still lacks 3D structured-light depth hardware (unlike Apple Face ID).
- **Physical Camera Cover:** Detects when a mechanical bezel shutter blocks the IR sensor (6 consecutive pitch-black frames, ~0.45 s), asks you to open it, waits up to 5 s, and unlocks seamlessly when opened (zero lockout penalty).
- **Dual Hardware Identity Pinning (`src/security.cpp`):** Verifies both opened camera fds via `/sys/dev/char/81:<minor>` to require `uvcvideo`, `removable = fixed`, matching USB `VID:PID`, `/dev/v4l/by-path/` nodes, and the **exact same physical USB parent device** for IR and companion RGB.
- **TPM 2.0 Sealed Key & AES-256-GCM Encrypted Face Store (`v4-aes256gcm`):**
  - Seals a 256-bit master key to your laptop's **TPM 2.0 + host key** (`systemd-creds --with-key=host+tpm2 --tpm2-pcrs=""`, falling back cleanly to `--with-key=host` on non-TPM machines) in `/etc/irhello/master.key.cred` (`0600`). No fragile PCR bindings, so Arch kernel/BIOS updates won't break enrollment.
  - `irhellod.service` loads it into non-swappable RAMFS via `LoadCredentialEncrypted=` while keeping `/etc/irhello` read-only and never exposing `/dev/tpmrm0` (`systemd-analyze security`: `1.1 OK`).
  - Every `/etc/irhello/users/<user>.faces` file is encrypted at rest with **HKDF-SHA256** (fresh per-write 128-bit salt + username domain info) and **AES-256-GCM** (`AAD = "v4-aes256gcm\nuser=<user>\n"`). `sudo irhello migrate-store` safely upgrades verified legacy `v3` stores and removes legacy plaintext `hmac.key`.
- **Daemon + PAM module:** `pam_irhello.so` sends `VERIFY <user> <service>` to the socket-activated, sandboxed `irhellod` over `/run/irhello/auth.sock`. On miss, timeout, or error it returns `PAM_IGNORE` for clean password fallback.
- **Local sessions only (`src/session_policy.c`):** PAM and daemon share one kernel-verified `sd-login` policy (`seat0`, non-remote). `sudo` and `polkit-1` are opt-in and additionally blocked during any remote session or while the screen is locked (`LockedHint` checked under a bounded 1.0 s non-blocking D-Bus deadline inside `irhellod`).
- **Lockout:** Biometrics lock for 5 minutes after 3 failures. Aborting a scan after a face was seen counts as a failure.
- **Native KDE Frameworks 6 UI (`irhello-ui`):** Live flicker-free IR preview, landmark & alignment overlay, live `ΔIR`/sharpness/eye-open/similarity telemetry, TPM 2.0 & store status, enrollment, tuning (`0.60–0.85`), and `pkexec`-backed PAM target toggles.

---

## Installation (Arch Linux — Manual `makepkg`)

> **Note:** An AUR `PKGBUILD` + `.SRCINFO` is included in [`aur/`](aur/). Until it is published on the AUR, install it cleanly as a proper pacman-tracked package using `makepkg`:

```bash
git clone https://github.com/ebrahimHakimuddin/irhello.git
cd irhello/aur
makepkg -si
```

`makepkg -si` automatically installs dependencies (`onnxruntime-cpu`, `v4l-utils`, Qt6/KF6), downloads and SHA-256-verifies all 4 ONNX models (YuNet, ArcFace ResNet50 512-d, MiniFASNet-V2, and OCEC-S), builds the hardened binaries and `pam_irhello.so`, installs the **IR Hello** KDE app + icons, pins your built-in IR + companion RGB cameras, and seals your TPM 2.0 / host master key (`/etc/irhello/master.key.cred`).

To uninstall cleanly later (automatically disables PAM hooks before removal):
```bash
sudo pacman -Rns irhello
```

### Build from Source (without `makepkg`)

```bash
git clone https://github.com/ebrahimHakimuddin/irhello.git
cd irhello
./scripts/fetch-models.sh
make USE_SYSTEM_ORT=1 -j$(nproc)   # requires Arch package: onnxruntime-cpu
sudo ./scripts/install.sh
```

---

## Step-by-Step Setup & PAM Wiring

### 1. Probe your IR camera (optional, recommended on new hardware)
```bash
irhello probe --save /tmp/ir_frame.pgm
irhello probe-emitter
irhello security-check
```
Then pin the camera (the setup wizard also does this for you). PAM refuses to use an unpinned camera:
```bash
sudo irhello pin-camera
```

### 2. Run the Guided PAM Setup Wizard
The wizard checks security invariants, enrolls your AES-256-GCM encrypted IR face model into `/etc/irhello/users/`, requires a passing live verification test before editing any PAM file, saves timestamped backups in `/etc/irhello/pam-backups/`, and lets you toggle each target:

```bash
sudo irhello-pam wizard
```

Or use the **System & PAM** tab inside the **IR Hello** KDE app (`irhello-ui`), or wire targets via CLI:

```bash
sudo irhello enroll --user "$USER" --label primary
sudo irhello test --user "$USER"

# Recommended: KDE lock screen only
sudo irhello-pam enable recommended

# Opt-in targets (read "Which targets are safe?" below first):
sudo irhello-pam enable sudo
sudo irhello-pam enable polkit-1     # GUI admin dialogs
sudo irhello-pam enable plasmalogin  # Boot login screen (KWallet won't auto-unlock)
```

#### Which targets are safe?

- **`kde` (recommended):** unlocks a session that is already yours.
- **`sudo` and `polkit-1` (opt-in):** the "Press Enter to scan" step is a convenience, **not a security boundary**. Any program running under your account can start `sudo`, open its own terminal and press Enter. If you are looking at the screen at that moment, your face gives it root. irhello blocks remote logins, locked screens and other users, but it cannot tell you apart from software running as you. Keep the password for these if that matters to you.
- At the `sudo` prompt you can also type your password straight away (it is not echoed). `echo "$pw" | sudo -S …` works too.

### 3. Verify Safely (Keep One Working Terminal Open)
```bash
irhello-pam status
loginctl lock-session
sudo -k && sudo whoami   # if you enabled sudo
pkexec whoami            # if you enabled polkit-1
journalctl -t irhello -f
```

### 4. Instant Rollback
```bash
sudo irhello-pam disable all
```

## License

[MIT](LICENSE)
