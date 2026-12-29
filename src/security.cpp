#include "security.hpp"

#include <fcntl.h>
#include <linux/videodev2.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <poll.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <syslog.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <sstream>

namespace fs = std::filesystem;

namespace irhello {

namespace {

std::string bytes_to_hex(const unsigned char* data, size_t len) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (size_t i = 0; i < len; ++i) {
        oss << std::setw(2) << static_cast<int>(data[i]);
    }
    return oss.str();
}

std::string trim_lower(std::string s) {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.pop_back();
    size_t i = 0;
    while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i]))) ++i;
    s = s.substr(i);
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string sanitize_user(const std::string& u) {
    std::string out;
    for (char c : u) {
        if (std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '-' || c == '.') {
            out.push_back(c);
        }
    }
    return out.empty() ? "unknown" : out;
}

std::string read_sysfs_attr(const fs::path& p) {
    std::ifstream f(p);
    std::string s;
    std::getline(f, s);
    return trim_lower(s);
}

void fsync_parent_dir(const std::string& path) {
    fs::path dir = fs::path(path).parent_path();
    if (dir.empty()) dir = ".";
    int dfd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd >= 0) {
        ::fsync(dfd);
        ::close(dfd);
    }
}

// Runs a binary directly via fork() + execve() with a minimal sanitized environment,
// bounded timeout, SIGPIPE protection, and captured stderr diagnostics.
bool run_exec_binary(const char* bin, const std::vector<std::string>& args,
                     const uint8_t* stdin_data, size_t stdin_len,
                     std::vector<uint8_t>* stdout_out, size_t max_out,
                     int& exit_code, std::string& err, int timeout_ms = 10000) {
    exit_code = -1;
    int in_pipe[2] = {-1, -1};
    int out_pipe[2] = {-1, -1};
    int err_pipe[2] = {-1, -1};
    if (::pipe2(in_pipe, O_CLOEXEC) != 0) {
        err = std::string("pipe2(in) failed: ") + std::strerror(errno);
        return false;
    }
    if (::pipe2(err_pipe, O_CLOEXEC) != 0) {
        ::close(in_pipe[0]); ::close(in_pipe[1]);
        err = std::string("pipe2(err) failed: ") + std::strerror(errno);
        return false;
    }
    if (stdout_out && ::pipe2(out_pipe, O_CLOEXEC) != 0) {
        ::close(in_pipe[0]); ::close(in_pipe[1]);
        ::close(err_pipe[0]); ::close(err_pipe[1]);
        err = std::string("pipe2(out) failed: ") + std::strerror(errno);
        return false;
    }

    std::vector<char*> argv;
    argv.reserve(args.size() + 2);
    argv.push_back(const_cast<char*>(bin));
    for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
    argv.push_back(nullptr);

    static char kEnvPath[] = "PATH=/usr/bin:/bin";
    static char kEnvLocale[] = "LC_ALL=C";
    char* const envp[] = {kEnvPath, kEnvLocale, nullptr};

    // Guard parent against SIGPIPE if child exits early while we write stdin
    auto prev_sigpipe = ::signal(SIGPIPE, SIG_IGN);

    pid_t pid = ::fork();
    if (pid < 0) {
        ::signal(SIGPIPE, prev_sigpipe);
        ::close(in_pipe[0]); ::close(in_pipe[1]);
        ::close(err_pipe[0]); ::close(err_pipe[1]);
        if (stdout_out) { ::close(out_pipe[0]); ::close(out_pipe[1]); }
        err = std::string("fork() failed: ") + std::strerror(errno);
        return false;
    }

    if (pid == 0) {
        ::signal(SIGPIPE, SIG_DFL);
        if (stdin_data && stdin_len > 0) {
            ::dup2(in_pipe[0], STDIN_FILENO);
        } else {
            int dn = ::open("/dev/null", O_RDONLY);
            if (dn >= 0) { ::dup2(dn, STDIN_FILENO); ::close(dn); }
        }
        if (stdout_out) {
            ::dup2(out_pipe[1], STDOUT_FILENO);
        } else {
            int dn = ::open("/dev/null", O_WRONLY);
            if (dn >= 0) { ::dup2(dn, STDOUT_FILENO); ::close(dn); }
        }
        ::dup2(err_pipe[1], STDERR_FILENO);
        ::execve(bin, argv.data(), envp);
        ::_exit(127);
    }

    ::close(in_pipe[0]);
    ::close(err_pipe[1]);
    if (stdout_out) ::close(out_pipe[1]);

    if (stdin_data && stdin_len > 0) {
        size_t off = 0;
        while (off < stdin_len) {
            ssize_t n = ::write(in_pipe[1], stdin_data + off, stdin_len - off);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            off += static_cast<size_t>(n);
        }
    }
    ::close(in_pipe[1]);

    if (stdout_out) stdout_out->clear();
    std::string err_text;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    int out_fd = stdout_out ? out_pipe[0] : -1;
    int err_fd = err_pipe[0];
    bool timed_out = false;

    while (out_fd >= 0 || err_fd >= 0) {
        auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(
                       deadline - std::chrono::steady_clock::now())
                       .count();
        if (rem <= 0) {
            timed_out = true;
            break;
        }
        pollfd pfds[2];
        nfds_t nf = 0;
        int out_idx = -1, err_idx = -1;
        if (out_fd >= 0) { out_idx = static_cast<int>(nf); pfds[nf++] = {out_fd, POLLIN, 0}; }
        if (err_fd >= 0) { err_idx = static_cast<int>(nf); pfds[nf++] = {err_fd, POLLIN, 0}; }
        int pr = ::poll(pfds, nf, static_cast<int>(rem));
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) {
            timed_out = true;
            break;
        }
        if (out_idx >= 0 && (pfds[out_idx].revents & (POLLIN | POLLHUP | POLLERR))) {
            uint8_t buf[256];
            ssize_t n = ::read(out_fd, buf, sizeof(buf));
            if (n > 0) {
                size_t take = std::min(static_cast<size_t>(n),
                                       max_out > stdout_out->size() ? max_out - stdout_out->size() : 0);
                stdout_out->insert(stdout_out->end(), buf, buf + take);
                OPENSSL_cleanse(buf, sizeof(buf));
            } else if (n == 0 || errno != EINTR) {
                ::close(out_fd);
                out_fd = -1;
            }
        }
        if (err_idx >= 0 && (pfds[err_idx].revents & (POLLIN | POLLHUP | POLLERR))) {
            char buf[256];
            ssize_t n = ::read(err_fd, buf, sizeof(buf));
            if (n > 0) {
                if (err_text.size() < 256) {
                    err_text.append(buf, std::min<size_t>(static_cast<size_t>(n), 256 - err_text.size()));
                }
            } else if (n == 0 || errno != EINTR) {
                ::close(err_fd);
                err_fd = -1;
            }
        }
    }
    if (out_fd >= 0) ::close(out_fd);
    if (err_fd >= 0) ::close(err_fd);

    if (timed_out) {
        ::kill(pid, SIGKILL);
    }
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    ::signal(SIGPIPE, prev_sigpipe);

    while (!err_text.empty() && (err_text.back() == '\n' || err_text.back() == '\r')) err_text.pop_back();
    if (timed_out) {
        err = std::string(bin) + " timed out";
        return false;
    }
    if (WIFEXITED(status)) {
        exit_code = WEXITSTATUS(status);
        if (exit_code != 0 && !err_text.empty()) err = err_text;
        return exit_code == 0;
    }
    err = std::string(bin) + " terminated abnormally";
    return false;
}

bool read_exact_key_file(const std::string& path, bool require_root, SecureKey& out,
                         std::string& err) {
    if (require_root) {
        if (!verify_root_owned_secure(path, true, false, err)) return false;
    }
    int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        err = "Cannot open key file " + path + ": " + std::strerror(errno);
        return false;
    }
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        ::close(fd);
        err = "Key path is not a regular file: " + path;
        return false;
    }
    if (require_root && (st.st_uid != 0 || (st.st_mode & 0077) != 0)) {
        ::close(fd);
        err = "Insecure key file permissions: " + path;
        return false;
    }
    if (st.st_size != static_cast<off_t>(SecureKey::size())) {
        ::close(fd);
        err = "Invalid key length in " + path;
        return false;
    }
    uint8_t buf[SecureKey::size()];
    size_t off = 0;
    while (off < sizeof(buf)) {
        ssize_t n = ::read(fd, buf + off, sizeof(buf) - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        off += static_cast<size_t>(n);
    }
    ::close(fd);
    if (off != sizeof(buf)) {
        OPENSSL_cleanse(buf, sizeof(buf));
        err = "Short read on key file " + path;
        return false;
    }
    std::memcpy(out.data(), buf, sizeof(buf));
    OPENSSL_cleanse(buf, sizeof(buf));
    out.set_valid(true);
    return true;
}

}  // namespace

// ======================== SecureKey ========================

SecureKey::~SecureKey() {
    wipe();
}

SecureKey::SecureKey(SecureKey&& other) noexcept : bytes_(other.bytes_), valid_(other.valid_) {
    other.wipe();
}

SecureKey& SecureKey::operator=(SecureKey&& other) noexcept {
    if (this != &other) {
        wipe();
        bytes_ = other.bytes_;
        valid_ = other.valid_;
        other.wipe();
    }
    return *this;
}

void SecureKey::wipe() {
    OPENSSL_cleanse(bytes_.data(), bytes_.size());
    valid_ = false;
}

// ======================== File & SHA-256 ========================

bool verify_root_owned_secure(const std::string& path, bool require_private,
                              bool allow_symlink, std::string& err) {
    struct stat st{};
    int r = allow_symlink ? ::stat(path.c_str(), &st) : ::lstat(path.c_str(), &st);
    if (r != 0) {
        err = "Cannot stat " + path;
        return false;
    }
    if (!allow_symlink && S_ISLNK(st.st_mode)) {
        err = "Refusing symlink: " + path;
        return false;
    }
    if (st.st_uid != 0) {
        err = "Security violation: " + path + " is not owned by root";
        return false;
    }
    if (require_private) {
        if ((st.st_mode & 0077) != 0) {
            err = "Security violation: " + path + " must not be group/world accessible (need 0600/0700)";
            return false;
        }
    } else {
        if ((st.st_mode & 0022) != 0) {
            err = "Security violation: " + path + " must not be group/world writable";
            return false;
        }
    }
    return true;
}

bool write_file_atomic(const std::string& path, const std::string& content, unsigned mode,
                       std::string& err) {
    const std::string tmp = path + ".tmp." + std::to_string(getpid());
    ::unlink(tmp.c_str());
    int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        err = "Cannot create " + tmp + ": " + std::strerror(errno);
        return false;
    }
    size_t off = 0;
    while (off < content.size()) {
        ssize_t n = ::write(fd, content.data() + off, content.size() - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        off += static_cast<size_t>(n);
    }
    bool ok = off == content.size() && ::fchmod(fd, mode) == 0 && ::fsync(fd) == 0;
    ok = (::close(fd) == 0) && ok;
    if (!ok || ::rename(tmp.c_str(), path.c_str()) != 0) {
        err = "Cannot write " + path + ": " + std::strerror(errno);
        ::unlink(tmp.c_str());
        return false;
    }
    fsync_parent_dir(path);
    return true;
}

std::string compute_file_sha256_hex(const std::string& path, std::string& err) {
    std::ifstream in(path, std::ios::binary);
    if (!in.is_open()) {
        err = "Failed to open file for SHA-256 verification: " + path;
        return "";
    }

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) {
        err = "EVP_MD_CTX_new failed";
        return "";
    }
    if (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1) {
        EVP_MD_CTX_free(ctx);
        err = "EVP_DigestInit_ex failed";
        return "";
    }

    char buf[65536];
    while (in.good()) {
        in.read(buf, sizeof(buf));
        std::streamsize n = in.gcount();
        if (n > 0 && EVP_DigestUpdate(ctx, buf, static_cast<size_t>(n)) != 1) {
            EVP_MD_CTX_free(ctx);
            err = "EVP_DigestUpdate failed";
            return "";
        }
    }

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    bool ok = EVP_DigestFinal_ex(ctx, digest, &dlen) == 1;
    EVP_MD_CTX_free(ctx);
    if (!ok || dlen != 32) {
        err = "EVP_DigestFinal_ex failed";
        return "";
    }
    return bytes_to_hex(digest, dlen);
}

bool verify_file_sha256(const std::string& path, const std::string& expected_hex,
                        std::string& err) {
    std::string actual = compute_file_sha256_hex(path, err);
    if (actual.empty()) return false;
    if (!constant_time_hex_eq(actual, trim_lower(expected_hex))) {
        err = "SHA-256 mismatch for " + path + " (got " + actual + ")";
        return false;
    }
    return true;
}

bool secure_delete_file(const std::string& path, std::string& err) {
    struct stat st{};
    if (::lstat(path.c_str(), &st) != 0) {
        if (errno == ENOENT) return true;
        err = "Cannot stat " + path + ": " + std::strerror(errno);
        return false;
    }
    if (S_ISREG(st.st_mode) && st.st_size > 0) {
        int fd = ::open(path.c_str(), O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd >= 0) {
            std::vector<uint8_t> zeros(static_cast<size_t>(std::min<off_t>(st.st_size, 4096)), 0);
            off_t rem = st.st_size;
            while (rem > 0) {
                size_t chunk = static_cast<size_t>(std::min<off_t>(rem, static_cast<off_t>(zeros.size())));
                ssize_t n = ::write(fd, zeros.data(), chunk);
                if (n <= 0) break;
                rem -= n;
            }
            ::fsync(fd);
            ::close(fd);
        }
    }
    if (::unlink(path.c_str()) != 0 && errno != ENOENT) {
        err = "Cannot unlink " + path + ": " + std::strerror(errno);
        return false;
    }
    fsync_parent_dir(path);
    return true;
}

// ======================== TPM 2.0 / systemd-creds Master Key ========================

bool has_tpm2_hardware() {
    if (!fs::exists("/dev/tpmrm0") && !fs::exists("/dev/tpm0")) return false;
    if (fs::exists("/usr/bin/systemd-analyze")) {
        int rc = -1;
        std::string err;
        if (run_exec_binary("/usr/bin/systemd-analyze", {"has-tpm2", "--quiet"},
                            nullptr, 0, nullptr, 0, rc, err)) {
            return true;
        }
    }
    return fs::exists("/dev/tpmrm0");
}

MasterKeyMeta read_master_key_meta(const std::string& meta_path) {
    MasterKeyMeta m;
    std::ifstream in(meta_path);
    if (!in.is_open()) return m;
    std::string line;
    while (std::getline(in, line)) {
        auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string k = trim_lower(line.substr(0, eq));
        std::string v = trim_lower(line.substr(eq + 1));
        if (k == "backend") m.backend = v;
        else if (k == "cred_sha256") m.cred_sha256 = v;
    }
    return m;
}

bool seal_master_key_cred(const SecureKey& key, const std::string& cred_path,
                          const std::string& meta_path, bool prefer_tpm2,
                          std::string& out_backend, std::string& err) {
    if (!key.valid()) {
        err = "Cannot seal an uninitialized master key";
        return false;
    }
    if (!fs::exists("/usr/bin/systemd-creds")) {
        err = "Missing /usr/bin/systemd-creds (required for sealed credentials)";
        return false;
    }

    std::error_code ec;
    fs::create_directories(fs::path(cred_path).parent_path(), ec);
    if (ec) {
        err = "Cannot create credential directory: " + ec.message();
        return false;
    }

    const std::string tmp = cred_path + ".tmp." + std::to_string(getpid());
    auto try_encrypt = [&](const std::string& mode_flag, bool with_empty_pcrs) -> bool {
        ::unlink(tmp.c_str());
        std::vector<std::string> args = {
            "encrypt",
            "--with-key=" + mode_flag,
            std::string("--name=") + kMasterCredName,
        };
        if (with_empty_pcrs) args.emplace_back("--tpm2-pcrs=");
        args.emplace_back("-");
        args.push_back(tmp);

        int rc = -1;
        std::string exec_err;
        if (!run_exec_binary("/usr/bin/systemd-creds", args, key.data(), SecureKey::size(),
                             nullptr, 0, rc, exec_err)) {
            ::unlink(tmp.c_str());
            return false;
        }
        if (::chmod(tmp.c_str(), 0600) != 0) {
            ::unlink(tmp.c_str());
            return false;
        }
        // Verify round-trip decrypt before committing!
        std::vector<uint8_t> check_out;
        int dec_rc = -1;
        if (!run_exec_binary("/usr/bin/systemd-creds",
                             {"decrypt", std::string("--name=") + kMasterCredName,
                              "--refuse-null", tmp, "-"},
                             nullptr, 0, &check_out, 64, dec_rc, exec_err)) {
            OPENSSL_cleanse(check_out.data(), check_out.size());
            ::unlink(tmp.c_str());
            return false;
        }
        bool match = (check_out.size() == SecureKey::size() &&
                      CRYPTO_memcmp(check_out.data(), key.data(), SecureKey::size()) == 0);
        OPENSSL_cleanse(check_out.data(), check_out.size());
        if (!match) {
            ::unlink(tmp.c_str());
            return false;
        }
        return true;
    };

    out_backend.clear();
    if (prefer_tpm2 && has_tpm2_hardware() && try_encrypt("host+tpm2", true)) {
        out_backend = "host+tpm2";
    } else if (try_encrypt("host", false)) {
        out_backend = "host";
    } else {
        err = "systemd-creds failed to seal master key (tried " +
              std::string(prefer_tpm2 ? "host+tpm2 and host" : "host") + ")";
        return false;
    }

    // Ensure sealed credential bytes hit disk before atomic rename (and before any legacy key wipe)
    int tfd = ::open(tmp.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (tfd < 0) {
        err = "Failed to open " + tmp + " for fsync: " + std::strerror(errno);
        ::unlink(tmp.c_str());
        return false;
    }
    int fsync_rc = ::fsync(tfd);
    int fsync_err = errno;
    ::close(tfd);
    if (fsync_rc != 0) {
        err = "Failed to fsync " + tmp + ": " + std::strerror(fsync_err);
        ::unlink(tmp.c_str());
        return false;
    }
    if (::rename(tmp.c_str(), cred_path.c_str()) != 0) {
        err = "Failed to commit " + cred_path + ": " + std::strerror(errno);
        ::unlink(tmp.c_str());
        return false;
    }
    fsync_parent_dir(cred_path);

    if (!meta_path.empty()) {
        std::string sha_err;
        std::string sha = compute_file_sha256_hex(cred_path, sha_err);
        std::ostringstream ms;
        ms << "backend = " << out_backend << "\n"
           << "cred_sha256 = " << sha << "\n";
        std::string meta_err;
        write_file_atomic(meta_path, ms.str(), 0644, meta_err);
    }
    return true;
}

bool ensure_system_master_cred(std::string& out_backend, std::string& err) {
    if (geteuid() != 0) {
        err = "ensure_system_master_cred requires root";
        return false;
    }
    if (fs::exists(kSystemMasterCredPath)) {
        SecureKey existing;
        if (!load_master_key("", true, existing, out_backend, err)) {
            return false;
        }
        return true;
    }

    // Refuse to silently mint a brand-new key if v4-encrypted face stores already exist (would
    // make every existing store report "tampering"). Require explicit `sudo irhello rekey --reset`.
    std::error_code ec;
    if (fs::exists("/etc/irhello/users")) {
        for (const auto& entry : fs::directory_iterator("/etc/irhello/users", ec)) {
            if (entry.path().extension() != ".faces") continue;
            std::ifstream f(entry.path(), std::ios::binary);
            char magic[16]{};
            if (f.read(magic, sizeof(magic)) &&
                std::memcmp(magic, "IRHELLO-V4-GCM\0\x01", 16) == 0) {
                err = "Sealed master key /etc/irhello/master.key.cred is missing, but v4 encrypted "
                      "face store(s) already exist. Restore the key or run 'sudo irhello rekey --reset'.";
                return false;
            }
        }
    }

    SecureKey fresh;
    if (RAND_bytes(fresh.data(), static_cast<int>(SecureKey::size())) != 1) {
        err = "RAND_bytes failed generating master key";
        return false;
    }
    fresh.set_valid(true);
    return seal_master_key_cred(fresh, kSystemMasterCredPath, kSystemMasterMetaPath,
                                true, out_backend, err);
}

bool load_master_key(const std::string& legacy_or_local_key_path, bool strict_root,
                     SecureKey& out_key, std::string& out_backend, std::string& err) {
    out_key.wipe();
    out_backend.clear();

    // 1. Systemd LoadCredentialEncrypted RAMFS (irhellod + isolated make check tests)
    if (const char* cred_dir = std::getenv("CREDENTIALS_DIRECTORY"); cred_dir && cred_dir[0] != '\0') {
        fs::path cred_file = fs::path(cred_dir) / kMasterCredName;
        if (fs::exists(cred_file)) {
            if (!read_exact_key_file(cred_file.string(), strict_root, out_key, err)) {
                return false;
            }
            auto meta = read_master_key_meta();
            out_backend = meta.backend.empty() ? "credential-ramfs" : meta.backend;
            return true;
        }
    }

    // 2. Root CLI path: unseal /etc/irhello/master.key.cred in memory via systemd-creds
    if (geteuid() == 0 && fs::exists(kSystemMasterCredPath)) {
        if (!verify_root_owned_secure(kSystemMasterCredPath, true, false, err)) {
            return false;
        }
        std::vector<uint8_t> raw;
        int rc = -1;
        std::string exec_err;
        if (!run_exec_binary("/usr/bin/systemd-creds",
                             {"decrypt", std::string("--name=") + kMasterCredName,
                              "--refuse-null", kSystemMasterCredPath, "-"},
                             nullptr, 0, &raw, 64, rc, exec_err)) {
            if (!raw.empty()) OPENSSL_cleanse(raw.data(), raw.size());
            err = "Failed to decrypt TPM/host sealed master key " +
                  std::string(kSystemMasterCredPath) +
                  (exec_err.empty() ? " (exit=" + std::to_string(rc) + ")" : ": " + exec_err);
            return false;
        }
        if (raw.size() != SecureKey::size()) {
            if (!raw.empty()) OPENSSL_cleanse(raw.data(), raw.size());
            err = "Unexpected decrypted master key length (" + std::to_string(raw.size()) + ")";
            return false;
        }
        std::memcpy(out_key.data(), raw.data(), SecureKey::size());
        OPENSSL_cleanse(raw.data(), raw.size());
        out_key.set_valid(true);
        auto meta = read_master_key_meta();
        out_backend = meta.backend.empty() ? "systemd-creds" : meta.backend;
        return true;
    }

    // 3. Unprivileged local/dev store fallback (never allowed as root or in strict PAM mode)
    if (!strict_root && geteuid() != 0 && !legacy_or_local_key_path.empty()) {
        if (!fs::exists(legacy_or_local_key_path)) {
            std::error_code ec;
            fs::create_directories(fs::path(legacy_or_local_key_path).parent_path(), ec);
            if (RAND_bytes(out_key.data(), static_cast<int>(SecureKey::size())) != 1) {
                err = "RAND_bytes failed generating local key";
                return false;
            }
            std::string bytes(reinterpret_cast<const char*>(out_key.data()), SecureKey::size());
            bool ok = write_file_atomic(legacy_or_local_key_path, bytes, 0600, err);
            OPENSSL_cleanse(bytes.data(), bytes.size());
            if (!ok) {
                out_key.wipe();
                return false;
            }
            out_key.set_valid(true);
            out_backend = "plaintext-local";
            return true;
        }
        if (!read_exact_key_file(legacy_or_local_key_path, false, out_key, err)) {
            return false;
        }
        out_backend = "plaintext-local";
        return true;
    }

    err = "No sealed master key available (run 'sudo irhello migrate-store')";
    return false;
}

// ======================== HKDF-SHA256 + AES-256-GCM ========================

bool derive_store_dek(const SecureKey& master, const uint8_t* salt, size_t salt_len,
                      const std::string& username, SecureKey& out_dek, std::string& err) {
    out_dek.wipe();
    if (!master.valid() || !salt || salt_len == 0) {
        err = "Invalid HKDF inputs";
        return false;
    }

    std::string info = std::string("irhello-face-store-v4") + '\0' + username;
    EVP_KDF* kdf = EVP_KDF_fetch(nullptr, "HKDF", nullptr);
    if (!kdf) {
        err = "EVP_KDF_fetch(HKDF) failed";
        return false;
    }
    EVP_KDF_CTX* kctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if (!kctx) {
        err = "EVP_KDF_CTX_new failed";
        return false;
    }

    char digest_name[] = "SHA256";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest_name, 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY,
                                          const_cast<uint8_t*>(master.data()),
                                          SecureKey::size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,
                                          const_cast<uint8_t*>(salt), salt_len),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO,
                                          info.data(), info.size()),
        OSSL_PARAM_construct_end(),
    };

    bool ok = (EVP_KDF_derive(kctx, out_dek.data(), SecureKey::size(), params) == 1);
    EVP_KDF_CTX_free(kctx);
    if (!ok) {
        out_dek.wipe();
        err = "HKDF-SHA256 key derivation failed";
        return false;
    }
    out_dek.set_valid(true);
    return true;
}

bool aes256_gcm_encrypt(const SecureKey& dek, const uint8_t* iv12,
                        const std::string& aad, const std::string& plaintext,
                        std::string& out_ciphertext, uint8_t out_tag16[16],
                        std::string& err) {
    if (!dek.valid() || !iv12 || !out_tag16) {
        err = "Invalid AES-256-GCM encrypt inputs";
        return false;
    }

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        err = "EVP_CIPHER_CTX_new failed";
        return false;
    }

    bool ok = false;
    do {
        if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) break;
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) != 1) break;
        if (EVP_EncryptInit_ex(ctx, nullptr, nullptr, dek.data(), iv12) != 1) break;

        int len = 0;
        if (!aad.empty()) {
            if (EVP_EncryptUpdate(ctx, nullptr, &len,
                                  reinterpret_cast<const unsigned char*>(aad.data()),
                                  static_cast<int>(aad.size())) != 1) {
                break;
            }
        }

        out_ciphertext.resize(plaintext.size());
        int ct_len = 0;
        if (!plaintext.empty()) {
            if (EVP_EncryptUpdate(ctx,
                                  reinterpret_cast<unsigned char*>(out_ciphertext.data()), &len,
                                  reinterpret_cast<const unsigned char*>(plaintext.data()),
                                  static_cast<int>(plaintext.size())) != 1) {
                break;
            }
            ct_len = len;
        }
        int final_len = 0;
        if (EVP_EncryptFinal_ex(ctx,
                                reinterpret_cast<unsigned char*>(out_ciphertext.data()) + ct_len,
                                &final_len) != 1) {
            break;
        }
        out_ciphertext.resize(static_cast<size_t>(ct_len + final_len));
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, out_tag16) != 1) break;
        ok = true;
    } while (false);

    EVP_CIPHER_CTX_free(ctx);
    if (!ok) {
        out_ciphertext.clear();
        err = "AES-256-GCM encryption failed";
    }
    return ok;
}

bool aes256_gcm_decrypt(const SecureKey& dek, const uint8_t* iv12,
                        const std::string& aad, const std::string& ciphertext,
                        const uint8_t tag16[16], std::string& out_plaintext,
                        std::string& err) {
    out_plaintext.clear();
    if (!dek.valid() || !iv12 || !tag16) {
        err = "Invalid AES-256-GCM decrypt inputs";
        return false;
    }

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        err = "EVP_CIPHER_CTX_new failed";
        return false;
    }

    bool ok = false;
    do {
        if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) break;
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) != 1) break;
        if (EVP_DecryptInit_ex(ctx, nullptr, nullptr, dek.data(), iv12) != 1) break;

        int len = 0;
        if (!aad.empty()) {
            if (EVP_DecryptUpdate(ctx, nullptr, &len,
                                  reinterpret_cast<const unsigned char*>(aad.data()),
                                  static_cast<int>(aad.size())) != 1) {
                break;
            }
        }

        out_plaintext.resize(ciphertext.size());
        int pt_len = 0;
        if (!ciphertext.empty()) {
            if (EVP_DecryptUpdate(ctx,
                                  reinterpret_cast<unsigned char*>(out_plaintext.data()), &len,
                                  reinterpret_cast<const unsigned char*>(ciphertext.data()),
                                  static_cast<int>(ciphertext.size())) != 1) {
                break;
            }
            pt_len = len;
        }

        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16,
                                const_cast<uint8_t*>(tag16)) != 1) {
            break;
        }

        int final_len = 0;
        if (EVP_DecryptFinal_ex(ctx,
                                reinterpret_cast<unsigned char*>(out_plaintext.data()) + pt_len,
                                &final_len) != 1) {
            break;
        }
        out_plaintext.resize(static_cast<size_t>(pt_len + final_len));
        ok = true;
    } while (false);

    EVP_CIPHER_CTX_free(ctx);
    if (!ok) {
        if (!out_plaintext.empty()) {
            OPENSSL_cleanse(out_plaintext.data(), out_plaintext.size());
            out_plaintext.clear();
        }
        err = "Security violation: AES-256-GCM authentication FAILED (tampering or wrong key/user)";
    }
    return ok;
}

// ======================== Legacy v3 HMAC-SHA256 ========================

bool ensure_hmac_key(const std::string& key_path, std::vector<uint8_t>& out_key,
                     std::string& err) {
    if (fs::exists(key_path)) {
        return load_hmac_key(key_path, geteuid() == 0, out_key, err);
    }

    std::error_code ec;
    fs::create_directories(fs::path(key_path).parent_path(), ec);
    if (ec) {
        err = "Failed to create key directory: " + ec.message();
        return false;
    }

    out_key.resize(32);
    if (RAND_bytes(out_key.data(), static_cast<int>(out_key.size())) != 1) {
        err = "RAND_bytes failed generating HMAC key";
        return false;
    }

    const std::string bytes(out_key.begin(), out_key.end());
    return write_file_atomic(key_path, bytes, 0600, err);
}

bool load_hmac_key(const std::string& key_path, bool require_root_owned,
                   std::vector<uint8_t>& out_key, std::string& err) {
    if (require_root_owned) {
        if (!verify_root_owned_secure(key_path, true, false, err)) {
            return false;
        }
    }
    std::ifstream in(key_path, std::ios::binary);
    if (!in.is_open()) {
        err = "Missing HMAC key: " + key_path;
        return false;
    }
    out_key.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    if (out_key.size() < 32) {
        err = "Invalid HMAC key length in " + key_path;
        return false;
    }
    return true;
}

std::string compute_hmac_sha256_hex(const std::vector<uint8_t>& key,
                                    const std::string& data) {
    unsigned char mac[EVP_MAX_MD_SIZE];
    unsigned int mlen = 0;
    unsigned char* res = HMAC(EVP_sha256(),
                              key.data(), static_cast<int>(key.size()),
                              reinterpret_cast<const unsigned char*>(data.data()), data.size(),
                              mac, &mlen);
    if (!res || mlen != 32) return "";
    return bytes_to_hex(mac, mlen);
}

bool constant_time_hex_eq(const std::string& a, const std::string& b) {
    if (a.size() != b.size() || a.empty()) return false;
    return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

// ======================== UVC Hardware Identity ========================

bool usb_device_is_fixed(const std::string& usb_dev_dir, std::string& err) {
    const std::string removable = read_sysfs_attr(fs::path(usb_dev_dir) / "removable");
    if (removable == "fixed") return true;
    err = "Security violation: USB camera is not reported as built-in (removable=" +
          (removable.empty() ? "<missing>" : removable) + ")";
    return false;
}

bool inspect_uvc_hardware_fd(int fd, UvcHardwareId& out, std::string& err) {
    out = UvcHardwareId{};
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISCHR(st.st_mode)) {
        err = "Camera fd is not a character device";
        return false;
    }
    unsigned int maj = major(st.st_rdev);
    unsigned int min = minor(st.st_rdev);
    if (maj != 81) {
        err = "Refusing non-V4L2 character device (major=" + std::to_string(maj) + ")";
        return false;
    }

    fs::path sys_char = fs::path("/sys/dev/char") / (std::to_string(maj) + ":" + std::to_string(min));
    std::error_code ec;
    fs::path v4l_dir = fs::canonical(sys_char, ec);
    if (ec) {
        err = "Cannot resolve sysfs node for camera device";
        return false;
    }

    fs::path driver_target = fs::canonical(v4l_dir / "device" / "driver", ec);
    if (ec || driver_target.filename() != "uvcvideo") {
        err = "Security violation: camera driver is not uvcvideo (virtual/loopback cameras are blocked)";
        return false;
    }

    fs::path usb_dev = fs::canonical(v4l_dir / "device" / "..", ec);
    if (ec) {
        err = "Cannot resolve USB parent device in sysfs";
        return false;
    }

    out.v4l_syspath = v4l_dir.string();
    out.usb_dev_syspath = usb_dev.string();
    out.vid = read_sysfs_attr(usb_dev / "idVendor");
    out.pid = read_sysfs_attr(usb_dev / "idProduct");
    std::string fix_err;
    out.is_fixed = usb_device_is_fixed(out.usb_dev_syspath, fix_err);
    return true;
}

bool verify_uvc_hardware_fd(int fd, const std::string& expected_vid,
                            const std::string& expected_pid, bool require_fixed_usb,
                            std::string& err, UvcHardwareId* out_hw) {
    UvcHardwareId hw;
    if (!inspect_uvc_hardware_fd(fd, hw, err)) return false;

    if (require_fixed_usb && !hw.is_fixed) {
        std::string fix_err;
        usb_device_is_fixed(hw.usb_dev_syspath, fix_err);
        err = fix_err;
        return false;
    }

    if (!expected_vid.empty() && !expected_pid.empty()) {
        if (hw.vid != trim_lower(expected_vid) || hw.pid != trim_lower(expected_pid)) {
            err = "Security violation: camera USB ID " + hw.vid + ":" + hw.pid +
                  " does not match pinned hardware " + expected_vid + ":" + expected_pid;
            return false;
        }
    }
    if (out_hw) *out_hw = std::move(hw);
    return true;
}

bool verify_companion_uvc_fd(int rgb_fd, const UvcHardwareId& ir_hw, bool require_fixed_usb,
                             std::string& err) {
    UvcHardwareId rgb_hw;
    if (!inspect_uvc_hardware_fd(rgb_fd, rgb_hw, err)) return false;

    if (require_fixed_usb && !rgb_hw.is_fixed) {
        std::string fix_err;
        usb_device_is_fixed(rgb_hw.usb_dev_syspath, fix_err);
        err = fix_err;
        return false;
    }
    if (!ir_hw.usb_dev_syspath.empty() && rgb_hw.usb_dev_syspath != ir_hw.usb_dev_syspath) {
        err = "Security violation: RGB camera is not on the same physical built-in USB device as IR";
        return false;
    }
    if (!ir_hw.v4l_syspath.empty() && rgb_hw.v4l_syspath == ir_hw.v4l_syspath) {
        err = "Security violation: RGB camera cannot alias the IR video node";
        return false;
    }
    if (!ir_hw.vid.empty() && !ir_hw.pid.empty() &&
        (rgb_hw.vid != ir_hw.vid || rgb_hw.pid != ir_hw.pid)) {
        err = "Security violation: RGB camera USB ID does not match IR camera";
        return false;
    }
    return true;
}

bool detect_uvc_usb_ids(const std::string& dev_path, std::string& out_vid,
                        std::string& out_pid, std::string& out_bypath,
                        std::string& err) {
    int fd = ::open(dev_path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        err = "Cannot open video device " + dev_path + ": " + std::strerror(errno);
        return false;
    }
    UvcHardwareId hw;
    bool ok = inspect_uvc_hardware_fd(fd, hw, err);
    ::close(fd);
    if (!ok) return false;
    if (hw.vid.empty() || hw.pid.empty()) {
        err = "Could not read USB idVendor/idProduct from sysfs";
        return false;
    }
    out_vid = hw.vid;
    out_pid = hw.pid;

    out_bypath.clear();
    std::error_code ec;
    fs::path real_dev = fs::canonical(dev_path, ec);
    if (!ec && fs::exists("/dev/v4l/by-path")) {
        for (const auto& entry : fs::directory_iterator("/dev/v4l/by-path", ec)) {
            if (entry.path().filename().string().find("usbv2") != std::string::npos) continue;
            fs::path target = fs::canonical(entry.path(), ec);
            if (!ec && target == real_dev) {
                out_bypath = entry.path().string();
                break;
            }
        }
    }
    return true;
}

bool detect_companion_rgb_bypath(const std::string& ir_dev_path, std::string& out_rgb_bypath,
                                 std::string& err) {
    out_rgb_bypath.clear();
    int ir_fd = ::open(ir_dev_path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (ir_fd < 0) {
        err = "Cannot open IR device " + ir_dev_path;
        return false;
    }
    UvcHardwareId ir_hw;
    bool ok = inspect_uvc_hardware_fd(ir_fd, ir_hw, err);
    ::close(ir_fd);
    if (!ok) return false;

    std::error_code ec;
    if (!fs::exists("/dev/v4l/by-path")) {
        err = "/dev/v4l/by-path does not exist";
        return false;
    }

    std::vector<fs::path> entries;
    for (const auto& e : fs::directory_iterator("/dev/v4l/by-path", ec)) {
        if (e.path().filename().string().find("usbv2") != std::string::npos) continue;
        entries.push_back(e.path());
    }
    std::sort(entries.begin(), entries.end());

    for (const auto& p : entries) {
        int fd = ::open(p.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) continue;
        std::string ver_err;
        if (!verify_companion_uvc_fd(fd, ir_hw, false, ver_err)) {
            ::close(fd);
            continue;
        }
        v4l2_capability cap{};
        if (::ioctl(fd, VIDIOC_QUERYCAP, &cap) != 0) {
            ::close(fd);
            continue;
        }
        uint32_t caps = (cap.capabilities & V4L2_CAP_DEVICE_CAPS) ? cap.device_caps : cap.capabilities;
        if (!(caps & V4L2_CAP_VIDEO_CAPTURE) || !(caps & V4L2_CAP_STREAMING)) {
            ::close(fd);
            continue;
        }
        bool has_yuyv = false;
        v4l2_fmtdesc fm{};
        fm.type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
        for (fm.index = 0; ::ioctl(fd, VIDIOC_ENUM_FMT, &fm) == 0; ++fm.index) {
            if (fm.pixelformat == V4L2_PIX_FMT_YUYV) {
                has_yuyv = true;
                break;
            }
        }
        ::close(fd);
        if (has_yuyv) {
            out_rgb_bypath = p.string();
            return true;
        }
    }

    err = "No companion YUYV RGB camera found on the same built-in USB device as " + ir_dev_path;
    return false;
}

// ======================== Lockout & Audit ========================

LockoutStatus check_lockout(const std::string& username, int max_failures,
                            int lockout_seconds) {
    LockoutStatus st;
    if (max_failures <= 0 || lockout_seconds <= 0) return st;

    fs::path p = fs::path("/run/irhello/lockout") / ("lockout_" + sanitize_user(username));
    std::ifstream in(p);
    if (!in.is_open()) return st;

    int fails = 0;
    long long last_ts = 0;
    if (!(in >> fails >> last_ts)) return st;

    long long now = static_cast<long long>(std::time(nullptr));
    long long elapsed = now - last_ts;
    if (elapsed < 0 || elapsed >= lockout_seconds) {
        return st;
    }
    st.failures = fails;
    if (fails >= max_failures) {
        st.locked = true;
        st.retry_after_sec = static_cast<int>(lockout_seconds - elapsed);
    }
    return st;
}

void record_auth_failure(const std::string& username, int max_failures,
                         int lockout_seconds) {
    if (geteuid() != 0 || max_failures <= 0 || lockout_seconds <= 0) return;

    std::error_code ec;
    fs::create_directories("/run/irhello/lockout", ec);
    ::chmod("/run/irhello", 0755);
    ::chmod("/run/irhello/lockout", 0700);

    fs::path p = fs::path("/run/irhello/lockout") / ("lockout_" + sanitize_user(username));
    int fails = 0;
    long long last_ts = 0;
    long long now = static_cast<long long>(std::time(nullptr));

    {
        std::ifstream in(p);
        if (in.is_open() && (in >> fails >> last_ts)) {
            if (now - last_ts >= lockout_seconds) fails = 0;
        }
    }
    ++fails;

    std::string tmp = p.string() + ".tmp";
    std::ofstream out(tmp, std::ios::trunc);
    if (out.is_open()) {
        out << fails << " " << now << "\n";
        out.close();
        ::chmod(tmp.c_str(), 0600);
        fs::rename(tmp, p, ec);
    }
}

void clear_lockout(const std::string& username) {
    if (geteuid() != 0) return;
    std::error_code ec;
    fs::remove(fs::path("/run/irhello/lockout") / ("lockout_" + sanitize_user(username)), ec);
}

void audit_log(int priority, const std::string& message) {
    openlog("irhello", LOG_PID | LOG_NDELAY, LOG_AUTHPRIV);
    syslog(priority, "%s", message.c_str());
    closelog();
}

}  // namespace irhello
