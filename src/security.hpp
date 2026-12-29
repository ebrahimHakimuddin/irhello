#pragma once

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

// File / permission checks
bool verify_root_owned_secure(const std::string& path, bool require_private,
                              bool allow_symlink, std::string& err);
bool verify_file_sha256(const std::string& path, const std::string& expected_hex,
                        std::string& err);

// Replaces path in one step via a private temporary file in the same directory
bool write_file_atomic(const std::string& path, const std::string& content, unsigned mode,
                       std::string& err);

// HMAC-SHA256 helpers for tamper-evident face stores
bool ensure_hmac_key(const std::string& key_path, std::vector<uint8_t>& out_key,
                     std::string& err);
bool load_hmac_key(const std::string& key_path, bool require_root_owned,
                   std::vector<uint8_t>& out_key, std::string& err);
std::string compute_hmac_sha256_hex(const std::vector<uint8_t>& key,
                                    const std::string& data);
bool constant_time_hex_eq(const std::string& a, const std::string& b);

// True only if the kernel reports the USB device (a sysfs directory) as built into the machine
bool usb_device_is_fixed(const std::string& usb_dev_dir, std::string& err);
// Hardware camera identity check using opened fd (TOCTOU-resistant)
bool verify_uvc_hardware_fd(int fd, const std::string& expected_vid,
                            const std::string& expected_pid, bool require_fixed_usb,
                            std::string& err);
bool detect_uvc_usb_ids(const std::string& dev_path, std::string& out_vid,
                        std::string& out_pid, std::string& out_bypath,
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
