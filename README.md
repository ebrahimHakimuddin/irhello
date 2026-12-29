<p align="center">
  <img src="assets/irhello.png" alt="IR Hello Logo" width="128" height="128" />
</p>

<h1 align="center">IR Hello (<code>irhello</code>)</h1>

<p align="center">
  Native C++20 active-IR facial authentication for Linux with a KDE Plasma 6 UI and hardened PAM module.
</p>

> [!WARNING]
> **100% AI-Generated — No Guarantees**
>
> This entire project (C++20 V4L2/UVC driver, ONNX recognition pipeline, liveness checks, C PAM module, KDE Frameworks 6 UI, setup scripts, and AUR packaging) was **100% AI-generated**.
> There is **no guarantee** that it will work on any other machine, IR camera, or Linux configuration. Because it integrates with PAM, always keep a working password and an open root shell while testing, and review the source before trusting it with system authentication.

### Tested On (Non-Invasive Hardware Profile)
- **Laptop:** HP ZBook Power 16 inch G11 A Mobile Workstation PC
- **IR Camera:** Quanta Computer HP 5MP / IR Camera (`USB 0408:546a`, `uvcvideo`, `640×480 GREY`, MS-XU Unit `7` Selector `0x06`, alternating active 850 nm IR flood)
- **OS & Desktop:** Arch Linux (rolling), Linux 6.18 LTS, KDE Plasma 6 (Wayland, `plasmalogin`)

---

## Features & Security Architecture

- **Zero Python / `dlib` runtime:** Pure C++20 + ONNX Runtime CPU — immune to Arch Python version upgrades.
- **512-d ArcFace ResNet50 + YuNet:** Runs `face_detection_yunet_2023mar.onnx` (~7 ms) + closed-form 5-point similarity alignment + InsightFace `arcface_w600k_r50.onnx` (~43 ms) on CPU.
- **Active 850 nm IR Liveness & Anti-Spoofing (`src/liveness.cpp`):**
  - Pairs alternating IR-flood-ON and IR-flood-OFF frames and enforces a face-ROI active IR reflectance jump (`ΔIR >= 25.0`), rejecting phone/monitor screens and passive photos.
  - Performs ambient subtraction (`clamp(F_lit - F_dark, 0, 255)`) before recognition.
  - Enforces Laplacian sharpness, glossy-print specular saturation limits, face geometry sanity, anti-shoulder-surfing (rejects a second prominent face), and non-identical temporal frame anti-replay across **3 consecutive** matching frames (`cosine >= 0.50`).
- **Physical Camera Cover Fast-Fail:** Detects when a mechanical bezel shutter blocks the IR sensor (6 consecutive pitch-black frames, ~0.45 s) and immediately falls back to password without a lockout penalty.
- **Hardware Identity Pinning (`src/security.cpp`):** Verifies the opened camera `fd` via `/sys/dev/char/81:<minor>` to require the real `uvcvideo` kernel driver (blocking `v4l2loopback` virtual cameras) and optionally pin a specific USB `VID:PID`.
- **Cryptographic Integrity:** Pins SHA-256 hashes of both ONNX models and signs `/etc/irhello/users/<user>.faces` with **HMAC-SHA256** using a root-only 256-bit key (`/etc/irhello/hmac.key`, `0600`).
- **Hardened PAM Boundary (`src/pam_irhello.c`):** Verifies root ownership, invokes `verify-pam` via `execve()` with a sanitized minimal environment, enforces a 5 s watchdog, locks out biometrics for 5 minutes after 3 consecutive failures, logs to `LOG_AUTHPRIV`, and returns `PAM_IGNORE` on miss/timeout so `faillock` never trips.
- **Native KDE Frameworks 6 UI (`irhello-ui`):** Live flicker-free IR preview, landmark & alignment overlay, live `ΔIR`/sharpness/similarity telemetry, enrollment, tuning, and `pkexec`-backed PAM target toggles.

---

## Installation (Arch Linux — Manual `makepkg`)

> **Note:** An AUR `PKGBUILD` + `.SRCINFO` is included in [`aur/`](aur/). Until it is published on the AUR, install it cleanly as a proper pacman-tracked package using `makepkg`:

```bash
git clone https://github.com/ebrahimHakimuddin/irhello.git
cd irhello/aur
makepkg -si
```

`makepkg -si` automatically installs dependencies (`onnxruntime-cpu`, `v4l-utils`, Qt6/KF6), downloads and SHA-256-verifies both ONNX models (YuNet + ArcFace ResNet50 512-d), builds the hardened binaries and `pam_irhello.so`, installs the **IR Hello** KDE app + icons, and generates `/etc/irhello/hmac.key`.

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
If your laptop uses a different IR camera USB ID, you can pin it in `/etc/irhello/config.ini` (`pinned_usb_vid` / `pinned_usb_pid`, found via `lsusb`).

### 2. Run the Guided PAM Setup Wizard
The wizard checks security invariants, enrolls your HMAC-signed IR face model into `/etc/irhello/users/`, requires a passing live verification test before editing any PAM file, saves timestamped backups in `/etc/irhello/pam-backups/`, and lets you toggle each target:

```bash
sudo irhello-pam wizard
```

Or use the **System & PAM** tab inside the **IR Hello** KDE app (`irhello-ui`), or wire targets via CLI:

```bash
sudo irhello enroll --user "$USER" --label primary
sudo irhello test --user "$USER"

# Recommended: sudo + KDE lock screen + Polkit GUI admin (keeps password at boot for KWallet)
sudo irhello-pam enable recommended

# Or pick individual targets:
sudo irhello-pam enable sudo
sudo irhello-pam enable kde          # KDE Plasma lock screen
sudo irhello-pam enable polkit-1     # GUI admin dialogs
sudo irhello-pam enable plasmalogin  # Boot login screen (KWallet won't auto-unlock)
```

### 3. Verify Safely (Keep One Working Terminal Open)
```bash
irhello-pam status
sudo -k && sudo whoami
pkexec whoami
loginctl lock-session
journalctl -t irhello -f
```

### 4. Instant Rollback
```bash
sudo irhello-pam disable all
```

## License

[MIT](LICENSE)
