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

    // Loads faces; when strict_security=true, requires root ownership, 0600 perms,
    // and valid HMAC-SHA256 signature.
    bool load_user_checked(const std::string& username, bool strict_security,
                           std::vector<StoredFace>& out, std::string& err) const;

    std::vector<StoredFace> load_user(const std::string& username) const;

    bool add_face(const std::string& username, const std::string& label,
                  const Embedding& emb, int& out_id, std::string& err) const;
    bool remove_face(const std::string& username, int id, std::string& err) const;
    bool clear_user(const std::string& username, std::string& err) const;

private:
    bool save_user(const std::string& username, const std::vector<StoredFace>& faces,
                   std::string& err) const;
    std::string store_dir_;
    std::string hmac_key_path_;
};

}  // namespace irhello
