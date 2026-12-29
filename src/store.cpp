#include "store.hpp"
#include "security.hpp"

#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <sys/stat.h>
#include <syslog.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <locale>
#include <sstream>

namespace fs = std::filesystem;

namespace irhello {

namespace {

constexpr char kV4Magic[16] = {'I', 'R', 'H', 'E', 'L', 'L', 'O', '-',
                               'V', '4', '-', 'G', 'C', 'M', '\0', '\x01'};
constexpr size_t kV4HeaderBytes = 64;
constexpr size_t kV4MaxCiphertextBytes = 1024 * 1024;  // 1 MiB safety cap
constexpr const char* kV4TextHeaderPrefix = "# irhello face embeddings v4-aes256gcm user=";
constexpr const char* kV3TextHeaderPrefix = "# irhello face embeddings v3-arcface512 user=";
constexpr const char* kHmacPrefix = "# HMAC-SHA256:";

bool is_safe_username(const std::string& u) {
    if (u.empty() || u.size() > 64 || u == "." || u == "..") return false;
    for (char c : u) {
        if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '-' || c == '.')) {
            return false;
        }
    }
    return true;
}

std::string iso_now() {
    std::time_t t = std::time(nullptr);
    std::tm tm{};
    localtime_r(&t, &tm);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%S", &tm);
    return buf;
}

std::string sanitize_label(const std::string& lbl) {
    std::string out;
    for (char c : lbl) {
        if (c == '|' || c == '\n' || c == '\r' || c == '#') out.push_back('_');
        else out.push_back(c);
    }
    return out.empty() ? "default" : out;
}

std::string make_v4_aad(const std::string& username) {
    return "v4-aes256gcm\nuser=" + username + "\n";
}

uint32_t read_le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

void write_le32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xff);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xff);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xff);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xff);
}

std::string serialize_v4_plaintext(const std::string& username,
                                   const std::vector<StoredFace>& faces) {
    std::ostringstream oss;
    oss.imbue(std::locale::classic());
    oss << kV4TextHeaderPrefix << username << "\n";
    oss << std::setprecision(9);
    for (const auto& f : faces) {
        oss << f.id << "|" << f.created_at << "|" << sanitize_label(f.label) << "|";
        for (size_t i = 0; i < f.embedding.size(); ++i) {
            if (i > 0) oss << ",";
            oss << f.embedding[i];
        }
        oss << "\n";
    }
    return oss.str();
}

bool parse_face_record_line(const std::string& line, StoredFace& out) {
    std::stringstream ss(line);
    ss.imbue(std::locale::classic());
    std::string id_s, ts, lbl, vec_s;
    if (!std::getline(ss, id_s, '|')) return false;
    if (!std::getline(ss, ts, '|')) return false;
    if (!std::getline(ss, lbl, '|')) return false;
    if (!std::getline(ss, vec_s)) return false;

    try {
        out.id = std::stoi(id_s);
    } catch (...) {
        return false;
    }
    out.created_at = ts;
    out.label = lbl;

    std::stringstream vs(vec_s);
    vs.imbue(std::locale::classic());
    std::string item;
    size_t idx = 0;
    double norm2 = 0.0;
    while (std::getline(vs, item, ',') && idx < out.embedding.size()) {
        try {
            float v = std::stof(item);
            if (!std::isfinite(v)) return false;
            out.embedding[idx] = v;
            norm2 += static_cast<double>(v) * v;
            ++idx;
        } catch (...) {
            return false;
        }
    }
    if (idx != out.embedding.size() || norm2 < 1e-6) return false;
    const float inv_norm = static_cast<float>(1.0 / std::sqrt(norm2));
    for (float& v : out.embedding) v *= inv_norm;
    return true;
}

bool read_raw_file(const std::string& path, std::string& out, std::string& err) {
    std::ifstream in(path, std::ios::binary);
    if (!in.is_open()) {
        err = "Cannot open face store " + path;
        return false;
    }
    out.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    return true;
}

bool parse_v4_blob(const std::string& raw, const std::string& username,
                   const std::string& key_path, bool strict_security,
                   std::vector<StoredFace>& out, std::string& err) {
    if (raw.size() < kV4HeaderBytes) {
        err = "Corrupted v4 face store (truncated header)";
        return false;
    }
    const auto* hdr = reinterpret_cast<const uint8_t*>(raw.data());
    const uint8_t* salt = hdr + 16;
    const uint8_t* iv = hdr + 32;
    const uint8_t* tag = hdr + 44;
    const uint32_t ct_len = read_le32(hdr + 60);
    if (ct_len > kV4MaxCiphertextBytes || raw.size() != kV4HeaderBytes + ct_len) {
        err = "Corrupted v4 face store (ciphertext length mismatch)";
        return false;
    }

    SecureKey master;
    std::string backend;
    if (!load_master_key(key_path, strict_security, master, backend, err)) {
        return false;
    }
    SecureKey dek;
    if (!derive_store_dek(master, salt, 16, username, dek, err)) {
        return false;
    }

    std::string ciphertext = raw.substr(kV4HeaderBytes, ct_len);
    std::string plaintext;
    if (!aes256_gcm_decrypt(dek, iv, make_v4_aad(username), ciphertext, tag, plaintext, err)) {
        return false;
    }

    bool ok = true;
    std::istringstream in(plaintext);
    std::string first_line;
    const std::string expected_header = std::string(kV4TextHeaderPrefix) + username;
    if (!std::getline(in, first_line) || first_line != expected_header) {
        err = "Security violation: decrypted v4 face store header mismatch for user '" + username + "'";
        ok = false;
    } else {
        std::string line;
        while (std::getline(in, line)) {
            if (line.empty() || line[0] == '#') continue;
            StoredFace sf;
            if (!parse_face_record_line(line, sf)) {
                err = "Corrupted face record inside v4 face store";
                ok = false;
                break;
            }
            out.push_back(std::move(sf));
        }
    }

    if (!plaintext.empty()) {
        OPENSSL_cleanse(plaintext.data(), plaintext.size());
    }
    if (!ok) out.clear();
    return ok;
}

bool parse_v3_text(const std::string& raw, const std::string& path, const std::string& username,
                   const std::string& hmac_key_path, bool strict_security,
                   std::vector<StoredFace>& out, std::string& err) {
    std::istringstream in(raw);
    std::ostringstream body_buf;
    std::string line;
    std::string found_hmac;
    std::string header_line;

    while (std::getline(in, line)) {
        if (line.rfind(kHmacPrefix, 0) == 0) {
            found_hmac = line.substr(std::strlen(kHmacPrefix));
            continue;
        }
        if (header_line.empty()) header_line = line;
        body_buf << line << "\n";
        if (line.empty() || line[0] == '#') continue;

        StoredFace sf;
        if (parse_face_record_line(line, sf)) {
            out.push_back(std::move(sf));
        }
    }

    const std::string expected_header = std::string(kV3TextHeaderPrefix) + username;
    if (header_line != expected_header) {
        out.clear();
        err = "Security violation: face store " + path + " is not bound to user '" + username + "'";
        return false;
    }

    if (strict_security || !found_hmac.empty()) {
        if (hmac_key_path.empty()) {
            out.clear();
            err = "Security violation: legacy v3 HMAC key path not configured";
            return false;
        }
        if (found_hmac.empty()) {
            out.clear();
            err = "Security violation: unsigned legacy v3 face store " + path;
            return false;
        }
        std::vector<uint8_t> key;
        if (!load_hmac_key(hmac_key_path, strict_security, key, err)) {
            out.clear();
            return false;
        }
        std::string expected = compute_hmac_sha256_hex(key, body_buf.str());
        OPENSSL_cleanse(key.data(), key.size());
        if (!constant_time_hex_eq(found_hmac, expected)) {
            out.clear();
            err = "Security violation: legacy v3 HMAC-SHA256 verification FAILED for " + path;
            return false;
        }
    }
    return true;
}

}  // namespace

FaceStore::FaceStore(std::string store_dir, std::string hmac_key_path)
    : store_dir_(std::move(store_dir)), hmac_key_path_(std::move(hmac_key_path)) {}

std::string FaceStore::user_file_path(const std::string& username) const {
    if (!is_safe_username(username)) return "";
    return (fs::path(store_dir_) / (username + ".faces")).string();
}

bool FaceStore::load_user_checked(const std::string& username, bool strict_security,
                                  std::vector<StoredFace>& out, std::string& err,
                                  bool allow_legacy_v3) const {
    out.clear();
    std::string path = user_file_path(username);
    if (path.empty()) {
        err = "Invalid username";
        return false;
    }

    if (!fs::exists(path)) {
        return true;  // No enrolled faces yet
    }

    if (strict_security) {
        if (!verify_root_owned_secure(store_dir_, true, false, err)) return false;
        if (!verify_root_owned_secure(path, true, false, err)) return false;
    }

    std::string raw;
    if (!read_raw_file(path, raw, err)) return false;

    if (raw.size() >= sizeof(kV4Magic) &&
        std::memcmp(raw.data(), kV4Magic, sizeof(kV4Magic)) == 0) {
        return parse_v4_blob(raw, username, hmac_key_path_, strict_security, out, err);
    }

    if (raw.rfind(kV3TextHeaderPrefix, 0) == 0) {
        if (strict_security && !allow_legacy_v3) {
            err = "Unmigrated v3 face store " + path + " (run 'sudo irhello migrate-store')";
            return false;
        }
        return parse_v3_text(raw, path, username, hmac_key_path_, strict_security, out, err);
    }

    err = "Security violation: unrecognized or corrupted face store format in " + path;
    return false;
}

std::vector<StoredFace> FaceStore::load_user(const std::string& username) const {
    std::vector<StoredFace> faces;
    std::string err;
    load_user_checked(username, false, faces, err, true);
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

    const bool strict_root = (geteuid() == 0);
    if (strict_root && !fs::exists(kSystemMasterCredPath) &&
        std::getenv("CREDENTIALS_DIRECTORY") == nullptr) {
        std::string backend;
        if (!ensure_system_master_cred(backend, err)) return false;
    }

    SecureKey master;
    std::string backend;
    if (!load_master_key(hmac_key_path_, strict_root, master, backend, err)) {
        return false;
    }

    uint8_t salt[16];
    uint8_t iv[12];
    if (RAND_bytes(salt, sizeof(salt)) != 1 || RAND_bytes(iv, sizeof(iv)) != 1) {
        err = "RAND_bytes failed generating salt/IV";
        return false;
    }

    SecureKey dek;
    if (!derive_store_dek(master, salt, sizeof(salt), username, dek, err)) {
        return false;
    }

    std::string plaintext = serialize_v4_plaintext(username, faces);
    std::string ciphertext;
    uint8_t tag[16]{};
    bool enc_ok = aes256_gcm_encrypt(dek, iv, make_v4_aad(username), plaintext, ciphertext, tag, err);
    if (!plaintext.empty()) OPENSSL_cleanse(plaintext.data(), plaintext.size());
    if (!enc_ok) return false;
    if (ciphertext.size() > kV4MaxCiphertextBytes) {
        err = "Face store payload exceeds 1 MiB limit";
        return false;
    }

    std::string blob(kV4HeaderBytes + ciphertext.size(), '\0');
    auto* hdr = reinterpret_cast<uint8_t*>(blob.data());
    std::memcpy(hdr + 0, kV4Magic, sizeof(kV4Magic));
    std::memcpy(hdr + 16, salt, sizeof(salt));
    std::memcpy(hdr + 32, iv, sizeof(iv));
    std::memcpy(hdr + 44, tag, sizeof(tag));
    write_le32(hdr + 60, static_cast<uint32_t>(ciphertext.size()));
    std::memcpy(blob.data() + kV4HeaderBytes, ciphertext.data(), ciphertext.size());

    return write_file_atomic(path, blob, 0600, err);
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
        if (!load_user_checked(username, geteuid() == 0, faces, err, true)) {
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
    std::vector<StoredFace> faces;
    if (!load_user_checked(username, geteuid() == 0, faces, err, true)) return false;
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

bool FaceStore::migrate_all_v3_to_v4(int& out_migrated, int& out_already_v4,
                                     std::string& err) const {
    out_migrated = 0;
    out_already_v4 = 0;
    if (!fs::exists(store_dir_)) return true;

    std::error_code ec;
    bool all_clean = true;
    std::string first_err;

    for (const auto& entry : fs::directory_iterator(store_dir_, ec)) {
        if (entry.path().extension() != ".faces") continue;
        const std::string path = entry.path().string();
        const std::string username = entry.path().stem().string();
        if (!is_safe_username(username)) continue;

        std::string ferr;
        if (geteuid() == 0 && !verify_root_owned_secure(path, true, false, ferr)) {
            all_clean = false;
            if (first_err.empty()) first_err = ferr;
            audit_log(LOG_CRIT, "migrate-store refused insecure file " + path + ": " + ferr);
            continue;
        }

        std::string raw;
        if (!read_raw_file(path, raw, ferr)) {
            all_clean = false;
            if (first_err.empty()) first_err = ferr;
            continue;
        }

        if (raw.size() >= sizeof(kV4Magic) &&
            std::memcmp(raw.data(), kV4Magic, sizeof(kV4Magic)) == 0) {
            std::vector<StoredFace> check_faces;
            if (!load_user_checked(username, geteuid() == 0, check_faces, ferr, false)) {
                all_clean = false;
                if (first_err.empty()) first_err = ferr;
                continue;
            }
            ++out_already_v4;
            continue;
        }

        // Legacy v3: MUST pass strict HMAC verification before re-encrypting to v4!
        std::vector<StoredFace> v3_faces;
        if (!parse_v3_text(raw, path, username, hmac_key_path_, geteuid() == 0, v3_faces, ferr)) {
            all_clean = false;
            if (first_err.empty()) first_err = ferr;
            audit_log(LOG_CRIT, "migrate-store refused tampered v3 file " + path + ": " + ferr);
            continue;
        }

        if (!save_user(username, v3_faces, ferr)) {
            all_clean = false;
            if (first_err.empty()) first_err = ferr;
            continue;
        }
        ++out_migrated;
    }

    if (!all_clean) err = first_err;
    return all_clean;
}

}  // namespace irhello
