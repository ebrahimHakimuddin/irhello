#include "store.hpp"

#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <sstream>

#include "security.hpp"

namespace fs = std::filesystem;

namespace irhello {

namespace {

constexpr const char* kHmacPrefix = "# HMAC-SHA256:";
constexpr const char* kHeaderPrefix = "# irhello face embeddings v3-arcface512 user=";

bool is_valid_username(const std::string& u) {
    if (u.empty() || u.size() > 64) return false;
    for (char c : u) {
        if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '-' || c == '.')) {
            return false;
        }
    }
    return u != "." && u != "..";
}

std::string iso_now() {
    auto now = std::chrono::system_clock::now();
    std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm tm{};
    localtime_r(&t, &tm);
    std::ostringstream oss;
    oss << std::put_time(&tm, "%Y-%m-%dT%H:%M:%S");
    return oss.str();
}

std::string sanitize_label(const std::string& s) {
    std::string out;
    for (char c : s) {
        if (c == '|' || c == '\n' || c == '\r') out.push_back('_');
        else out.push_back(c);
    }
    return out.empty() ? "default" : out;
}

std::string serialize_faces_body(const std::string& username,
                                 const std::vector<StoredFace>& faces) {
    std::ostringstream out;
    out << kHeaderPrefix << username << "\n";
    out << std::setprecision(7);
    for (const auto& f : faces) {
        out << f.id << '|' << f.created_at << '|' << sanitize_label(f.label) << '|';
        for (size_t i = 0; i < f.embedding.size(); ++i) {
            if (i > 0) out << ',';
            out << f.embedding[i];
        }
        out << '\n';
    }
    return out.str();
}

}  // namespace

FaceStore::FaceStore(std::string store_dir, std::string hmac_key_path)
    : store_dir_(std::move(store_dir)), hmac_key_path_(std::move(hmac_key_path)) {}

std::string FaceStore::user_file_path(const std::string& username) const {
    if (!is_valid_username(username)) return "";
    return (fs::path(store_dir_) / (username + ".faces")).string();
}

bool FaceStore::load_user_checked(const std::string& username, bool strict_security,
                                  std::vector<StoredFace>& out, std::string& err) const {
    out.clear();
    std::string path = user_file_path(username);
    if (path.empty()) {
        err = "Invalid username";
        return false;
    }
    if (!fs::exists(path)) {
        return true;  // Empty store is not a tamper error
    }

    if (strict_security) {
        if (!verify_root_owned_secure(store_dir_, true, false, err)) return false;
        if (!verify_root_owned_secure(path, true, false, err)) return false;
    }

    std::ifstream in(path);
    if (!in.is_open()) {
        err = "Failed to open " + path;
        return false;
    }

    std::ostringstream body_buf;
    std::string found_hmac;
    std::string line;
    bool first_line = true;
    while (std::getline(in, line)) {
        // The signature covers this line, so another user's signed file cannot be renamed to ours
        if (first_line && line != kHeaderPrefix + username) {
            err = "Security violation: face store " + path + " was not created for user '" +
                  username + "'";
            return false;
        }
        first_line = false;
        if (line.rfind(kHmacPrefix, 0) == 0) {
            found_hmac = line.substr(std::strlen(kHmacPrefix));
            continue;
        }
        body_buf << line << '\n';

        if (line.empty() || line[0] == '#') continue;
        std::vector<std::string> parts;
        std::stringstream ss(line);
        std::string item;
        while (std::getline(ss, item, '|')) parts.push_back(item);
        if (parts.size() != 4) continue;

        StoredFace f;
        try {
            f.id = std::stoi(parts[0]);
            f.created_at = parts[1];
            f.label = parts[2];

            std::stringstream vs(parts[3]);
            std::string num;
            size_t idx = 0;
            bool finite_ok = true;
            double norm2 = 0.0;
            while (std::getline(vs, num, ',') && idx < f.embedding.size()) {
                float val = std::stof(num);
                if (!std::isfinite(val)) {
                    finite_ok = false;
                    break;
                }
                f.embedding[idx++] = val;
                norm2 += static_cast<double>(val) * val;
            }
            if (finite_ok && idx == f.embedding.size() && norm2 > 1e-6) {
                float inv = static_cast<float>(1.0 / std::sqrt(norm2));
                for (float& v : f.embedding) v *= inv;
                out.push_back(std::move(f));
            }
        } catch (...) {
            continue;
        }
    }

    // Verify HMAC-SHA256 when required (strict PAM) or when signature & key exist
    if (strict_security || (!found_hmac.empty() && !hmac_key_path_.empty() && fs::exists(hmac_key_path_))) {
        if (found_hmac.empty()) {
            out.clear();
            err = "Security violation: face store " + path + " is missing HMAC-SHA256 signature (re-enroll as root)";
            return false;
        }
        std::vector<uint8_t> key;
        if (!load_hmac_key(hmac_key_path_, strict_security, key, err)) {
            out.clear();
            return false;
        }
        std::string expected = compute_hmac_sha256_hex(key, body_buf.str());
        if (!constant_time_hex_eq(found_hmac, expected)) {
            out.clear();
            err = "Security violation: HMAC-SHA256 verification FAILED for " + path + " (possible tampering)";
            return false;
        }
    }

    return true;
}

std::vector<StoredFace> FaceStore::load_user(const std::string& username) const {
    std::vector<StoredFace> faces;
    std::string err;
    load_user_checked(username, false, faces, err);
    return faces;
}

bool FaceStore::save_user(const std::string& username, const std::vector<StoredFace>& faces,
                          std::string& err) const {
    std::string path = user_file_path(username);
    if (path.empty()) {
        err = "Invalid username: " + username;
        return false;
    }

    std::error_code ec;
    fs::create_directories(store_dir_, ec);
    if (ec) {
        err = "Failed to create store directory " + store_dir_ + ": " + ec.message();
        return false;
    }
    ::chmod(store_dir_.c_str(), 0700);

    std::string body = serialize_faces_body(username, faces);
    std::string hmac_line;
    if (!hmac_key_path_.empty()) {
        std::vector<uint8_t> key;
        if (!ensure_hmac_key(hmac_key_path_, key, err)) {
            return false;
        }
        std::string mac = compute_hmac_sha256_hex(key, body);
        if (mac.empty()) {
            err = "Failed computing HMAC-SHA256";
            return false;
        }
        hmac_line = std::string(kHmacPrefix) + mac + "\n";
    }

    std::string tmp_path = path + ".tmp";
    std::ofstream out(tmp_path, std::ios::trunc);
    if (!out.is_open()) {
        err = "Failed to write " + tmp_path;
        return false;
    }
    out << body << hmac_line;
    out.close();
    if (!out.good()) {
        err = "Failed writing embeddings file";
        return false;
    }

    ::chmod(tmp_path.c_str(), 0600);
    fs::rename(tmp_path, path, ec);
    if (ec) {
        err = "Failed to commit embeddings file: " + ec.message();
        return false;
    }
    return true;
}

bool FaceStore::add_face(const std::string& username, const std::string& label,
                         const Embedding& emb, int& out_id, std::string& err) const {
    std::string path = user_file_path(username);
    if (path.empty()) {
        err = "Invalid username: " + username;
        return false;
    }
    std::vector<StoredFace> faces;
    if (fs::exists(path)) {
        if (!load_user_checked(username, geteuid() == 0, faces, err)) {
            err += " (run 'irhello remove --user " + username + " all' to reset an unreadable store)";
            return false;
        }
    }
    int next_id = 1;
    for (const auto& f : faces) next_id = std::max(next_id, f.id + 1);

    StoredFace nf;
    nf.id = next_id;
    nf.created_at = iso_now();
    nf.label = sanitize_label(label);
    nf.embedding = emb;
    faces.push_back(std::move(nf));

    if (!save_user(username, faces, err)) return false;
    out_id = next_id;
    return true;
}

bool FaceStore::remove_face(const std::string& username, int id, std::string& err) const {
    // Root must only ever re-sign models whose existing signature is valid
    std::vector<StoredFace> faces;
    if (!load_user_checked(username, geteuid() == 0, faces, err)) return false;
    auto before = faces.size();
    faces.erase(std::remove_if(faces.begin(), faces.end(),
                               [id](const StoredFace& f) { return f.id == id; }),
                faces.end());
    if (faces.size() == before) {
        err = "No enrolled face with ID " + std::to_string(id);
        return false;
    }
    return save_user(username, faces, err);
}

bool FaceStore::clear_user(const std::string& username, std::string& err) const {
    std::string path = user_file_path(username);
    if (path.empty()) {
        err = "Invalid username";
        return false;
    }
    std::error_code ec;
    fs::remove(path, ec);
    if (ec) {
        err = "Failed to remove " + path + ": " + ec.message();
        return false;
    }
    return true;
}

}  // namespace irhello
