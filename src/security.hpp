#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace irhello {

// Pinned SHA-256 hashes of verified ONNX models
constexpr const char* kYuNetModelFile = "face_detection_yunet_2023mar.onnx";
constexpr const char* kYuNetSha256 =
    "8f2383e4dd3cfbb4553ea8718107fc0423210dc964f9f4280604804ed2552fa4";
constexpr const char* kRecModelFile = "arcface_w600k_r50.onnx";
constexpr const char* kRecModelSha256 =
    "4c06341c33c2ca1f86781dab0e829f88ad5b64be9fba56e56bc9ebdefc619e43";
constexpr const char* kAntiSpoofModelFile = "MiniFASNetV2.onnx";
constexpr const char* kAntiSpoofSha256 =
    "b32929adc2d9c34b9486f8c4c7bc97c1b69bc0ea9befefc380e4faae4e463907";
constexpr const char* kEyeModelFile = "ocec_s.onnx";
constexpr const char* kEyeSha256 =
    "9a346a08b256ad70725044cd2aa582858e108c6f45d42a9c3415afc604ba9b64";

constexpr const char* kSystemMasterCredPath = "/etc/irhello/master.key.cred";
constexpr const char* kSystemMasterMetaPath = "/etc/irhello/master.key.meta";
constexpr const char* kMasterCredName = "master_key";

// RAII 256-bit key container: non-copyable, always wiped with OPENSSL_cleanse on destruction
class SecureKey {
public:
    SecureKey() = default;
    ~SecureKey();

    SecureKey(const SecureKey&) = delete;
    SecureKey& operator=(const SecureKey&) = delete;
    SecureKey(SecureKey&& other) noexcept;
    SecureKey& operator=(SecureKey&& other) noexcept;

    uint8_t* data() { return bytes_.data(); }
    const uint8_t* data() const { return bytes_.data(); }
    static constexpr size_t size() { return 32; }
    bool valid() const { return valid_; }
    void set_valid(bool v) { valid_ = v; }
    void wipe();

private:
    std::array<uint8_t, 32> bytes_{};
    bool valid_ = false;
};

struct MasterKeyMeta {
    std::string backend;      // "host+tpm2", "host", "plaintext-local", or ""
    std::string cred_sha256;  // SHA-256 of master.key.cred
};

// File / permission checks
bool verify_root_owned_secure(const std::string& path, bool require_private,
                              bool allow_symlink, std::string& err);
bool verify_file_sha256(const std::string& path, const std::string& expected_hex,
                        std::string& err);
std::string compute_file_sha256_hex(const std::string& path, std::string& err);

// Replaces path in one step via a private temporary file in the same directory (+ dir fsync)
bool write_file_atomic(const std::string& path, const std::string& content, unsigned mode,
                       std::string& err);

// TPM 2.0 / systemd-creds master key lifecycle
bool has_tpm2_hardware();
bool load_master_key(const std::string& legacy_or_local_key_path, bool strict_root,
                     SecureKey& out_key, std::string& out_backend, std::string& err);
bool seal_master_key_cred(const SecureKey& key, const std::string& cred_path,
                          const std::string& meta_path, bool prefer_tpm2,
                          std::string& out_backend, std::string& err);
bool ensure_system_master_cred(std::string& out_backend, std::string& err);
MasterKeyMeta read_master_key_meta(const std::string& meta_path = kSystemMasterMetaPath);
bool secure_delete_file(const std::string& path, std::string& err);

// OpenSSL EVP HKDF-SHA256 + AES-256-GCM AEAD helpers (v4-aes256gcm face store)
bool derive_store_dek(const SecureKey& master, const uint8_t* salt, size_t salt_len,
                      const std::string& username, SecureKey& out_dek, std::string& err);
bool aes256_gcm_encrypt(const SecureKey& dek, const uint8_t* iv12,
                        const std::string& aad, const std::string& plaintext,
                        std::string& out_ciphertext, uint8_t out_tag16[16],
                        std::string& err);
bool aes256_gcm_decrypt(const SecureKey& dek, const uint8_t* iv12,
                        const std::string& aad, const std::string& ciphertext,
                        const uint8_t tag16[16], std::string& out_plaintext,
                        std::string& err);

// Legacy v3 HMAC-SHA256 helpers (retained for tamper-verified v3 -> v4 migration & local fallback)
bool ensure_hmac_key(const std::string& key_path, std::vector<uint8_t>& out_key,
                     std::string& err);
bool load_hmac_key(const std::string& key_path, bool require_root_owned,
                   std::vector<uint8_t>& out_key, std::string& err);
std::string compute_hmac_sha256_hex(const std::vector<uint8_t>& key,
                                    const std::string& data);
bool constant_time_hex_eq(const std::string& a, const std::string& b);

// UVC hardware identity (used to pin IR + companion RGB to the exact same physical built-in USB device)
struct UvcHardwareId {
    std::string usb_dev_syspath;  // canonical /sys/devices/.../usbX/X-1
    std::string v4l_syspath;      // canonical /sys/devices/.../video4linux/videoN
    std::string vid;
    std::string pid;
    bool is_fixed = false;
};

// True only if the kernel reports the USB device (a sysfs directory) as built into the machine
bool usb_device_is_fixed(const std::string& usb_dev_dir, std::string& err);
// Hardware camera identity check using opened fd (TOCTOU-resistant)
bool inspect_uvc_hardware_fd(int fd, UvcHardwareId& out, std::string& err);
bool verify_uvc_hardware_fd(int fd, const std::string& expected_vid,
                            const std::string& expected_pid, bool require_fixed_usb,
                            std::string& err, UvcHardwareId* out_hw = nullptr);
// Verifies companion RGB fd belongs to the exact same physical built-in USB device as IR (different v4l node)
bool verify_companion_uvc_fd(int rgb_fd, const UvcHardwareId& ir_hw, bool require_fixed_usb,
                             std::string& err);
bool detect_uvc_usb_ids(const std::string& dev_path, std::string& out_vid,
                        std::string& out_pid, std::string& out_bypath,
                        std::string& err);
// Finds a /dev/v4l/by-path/... companion RGB (non-IR YUYV) node on the same USB device as ir_dev_path
bool detect_companion_rgb_bypath(const std::string& ir_dev_path, std::string& out_rgb_bypath,
                                 std::string& err);

// Per-user biometric rate-limiting / lockout
struct LockoutStatus {
    bool locked = false;
    int failures = 0;
    int retry_after_sec = 0;
};

LockoutStatus check_lockout(const std::string& username, int max_failures,
                            int lockout_seconds);
void record_auth_failure(const std::string& username, int max_failures,
                         int lockout_seconds);
void clear_lockout(const std::string& username);

// Syslog (LOG_AUTHPRIV) audit logging
void audit_log(int priority, const std::string& message);

}  // namespace irhello
