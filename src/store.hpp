#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "face_engine.hpp"

namespace irhello {

struct StoredFace {
    int id = 0;
    std::string created_at;
    std::string label;
    Embedding embedding{};
};

class FaceStore {
public:
    FaceStore(std::string store_dir, std::string hmac_key_path = "");

    std::string user_file_path(const std::string& username) const;

    // Loads faces.
    // - Supports v4-aes256gcm (authenticated & encrypted with HKDF + master key).
    // - When allow_legacy_v3=true, can also read HMAC-SHA256-verified v3-arcface512 files.
    // - When strict_security=true, requires root ownership, 0600 perms, and valid AEAD/HMAC.
    bool load_user_checked(const std::string& username, bool strict_security,
                           std::vector<StoredFace>& out, std::string& err,
                           bool allow_legacy_v3 = false) const;

    std::vector<StoredFace> load_user(const std::string& username) const;

    // Always writes v4-aes256gcm atomically with 0600 perms + dir fsync
    bool add_face(const std::string& username, const std::string& label,
                  const Embedding& emb, int& out_id, std::string& err) const;
    bool remove_face(const std::string& username, int id, std::string& err) const;
    bool clear_user(const std::string& username, std::string& err) const;

    // Tamper-safe migration of all valid v3-arcface512 files in store_dir_ to v4-aes256gcm.
    // Refuses tampered v3 files without overwriting them; returns true only if every file is clean.
    bool migrate_all_v3_to_v4(int& out_migrated, int& out_already_v4, std::string& err) const;

private:
    bool save_user(const std::string& username, const std::vector<StoredFace>& faces,
                   std::string& err) const;
    std::string store_dir_;
    std::string hmac_key_path_;
};

}  // namespace irhello
