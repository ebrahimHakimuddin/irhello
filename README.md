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
  - Pairs alternating IR-flood-ON and IR-flood-OFF frames and enforces a face-ROI active IR reflectance jump (`ΔIR >= 25.0`, dark and lit frame at most 2 frames apart), rejecting phone/monitor screens and passive photos.
  - Performs ambient subtraction (`clamp(F_lit - F_dark, 0, 255)`) before recognition.
  - Enforces Laplacian sharpness, eye-region texture, glossy-print specular saturation limits, face geometry sanity, anti-shoulder-surfing (rejects a second prominent face), and a minimum frame-to-frame change measured in raw camera levels, across **3 consecutive** matching lit frames (`cosine >= 0.50`). Any miss starts the count over.
  - **Limits:** this is a single 2D IR camera without depth. It does not detect closed eyes and cannot rule out a good IR-reflective print or mask.
- **Physical Camera Cover:** Detects when a mechanical bezel shutter blocks the IR sensor (6 consecutive pitch-black frames, ~0.45 s), asks you to open it, waits up to 5 s, and otherwise falls back to the password without a lockout penalty.
- **Hardware Identity Pinning (`src/security.cpp`):** Verifies the opened camera `fd` via `/sys/dev/char/81:<minor>` to require the real `uvcvideo` kernel driver (blocking `v4l2loopback` virtual cameras) and a device the kernel reports as built in (`removable = fixed`). PAM also requires a pinned USB `VID:PID` and a `/dev/v4l/by-path/` device, which `irhello pin-camera` sets up.
- **Cryptographic Integrity:** Pins SHA-256 hashes of both ONNX models and signs `/etc/irhello/users/<user>.faces` with **HMAC-SHA256** using a root-only 256-bit key (`/etc/irhello/hmac.key`, `0600`). The signature covers the user name, so one user's file is not valid for another.
- **Daemon + PAM module:** `pam_irhello.so` sends `VERIFY <user> <service>` to the socket-activated, sandboxed `irhellod` over `/run/irhello/auth.sock`. The daemon keeps the models loaded, owns the camera and the face store, and exits when idle. On a miss, timeout or error the module returns `PAM_IGNORE`, so you simply get the password prompt.
- **Local sessions only (`src/session_policy.c`):** PAM module and daemon both apply the same logind rules to the kernel-verified requester: it must belong to the user holding the active local `seat0` session. `sudo` and `polkit-1` are additionally refused while that user has a remote (SSH) login or the screen is locked. If a lookup fails, the request is refused.
- **Lockout:** biometrics are locked for 5 minutes after 3 failures. Aborting a scan after a face was seen counts as a failure. The counter lives in `/run` and is reset by a reboot.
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
Then pin the camera (the setup wizard also does this for you). PAM refuses to use an unpinned camera:
```bash
sudo irhello pin-camera
```

### 2. Run the Guided PAM Setup Wizard
The wizard checks security invariants, enrolls your HMAC-signed IR face model into `/etc/irhello/users/`, requires a passing live verification test before editing any PAM file, saves timestamped backups in `/etc/irhello/pam-backups/`, and lets you toggle each target:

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
