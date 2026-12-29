#include "kde_ui.hpp"
#include "auth_limits.h"
#include "liveness.hpp"
#include "security.hpp"

#include <KAboutData>
#include <KLocalizedString>
#include <KMessageWidget>
#include <KSeparator>
#include <KTitleWidget>
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QDoubleSpinBox>
#include <QEventLoop>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QIcon>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMessageBox>
#include <QMutexLocker>
#include <QPainter>
#include <QPainterPath>
#include <QProcess>
#include <QProgressBar>
#include <QPushButton>
#include <QSlider>
#include <QSpinBox>
#include <QSplitter>
#include <QTabWidget>
#include <QTimer>
#include <QVBoxLayout>

#include <poll.h>
#include <pwd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <clocale>
#include <cmath>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <memory>
#include <sstream>

namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;

namespace irhello_ui {

namespace {

std::string current_username() {
    // Always derive username from kernel UID (never trust SUDO_USER/USER env vars)
    if (passwd* pw = getpwuid(getuid())) {
        if (pw->pw_name && *pw->pw_name) return pw->pw_name;
    }
    return "root";
}

bool frame_is_usable(const irhello::Frame& f, const irhello::Config& cfg) {
    return f.stats.mean >= cfg.min_frame_mean &&
           f.stats.mean <= cfg.max_frame_mean &&
           f.stats.stdev >= cfg.min_frame_stdev;
}

QImage gray_to_qimage(const std::vector<uint8_t>& buf, int w, int h) {
    QImage img(w, h, QImage::Format_Grayscale8);
    for (int y = 0; y < h; ++y) {
        std::memcpy(img.scanLine(y), buf.data() + static_cast<size_t>(y) * w,
                    static_cast<size_t>(w));
    }
    return img;
}

QIcon load_app_icon(const std::string& argv0) {
    QIcon themed = QIcon::fromTheme(QStringLiteral("irhello"));
    if (!themed.isNull()) return themed;

    std::vector<fs::path> candidates = {
        "/usr/share/icons/hicolor/256x256/apps/irhello.png",
        "/usr/local/share/icons/hicolor/256x256/apps/irhello.png",
        "./assets/irhello.png",
    };
    if (!argv0.empty()) {
        std::error_code ec;
        fs::path exe = fs::weakly_canonical(argv0, ec);
        if (!ec) {
            candidates.insert(candidates.begin(), exe.parent_path().parent_path() / "assets" / "irhello.png");
        }
    }
    for (const auto& p : candidates) {
        if (fs::exists(p)) {
            QIcon img(QString::fromStdString(p.string()));
            if (!img.isNull()) return img;
        }
    }
    return QIcon::fromTheme(QStringLiteral("preferences-desktop-user-password"));
}

std::string find_installed_tool(const std::string& name) {
    if (fs::exists("/usr/bin/" + name)) return "/usr/bin/" + name;
    if (fs::exists("/usr/local/bin/" + name)) return "/usr/local/bin/" + name;
    return "";
}

struct ToolResult {
    bool ok = false;     // ran to completion with exit code 0
    int exit_code = -1;  // -1 if it did not start, crashed or timed out
    QString out;
    QString err;
};

ToolResult run_tool(const QString& program, const QStringList& args, int timeout_ms,
                    const std::string& input = {}) {
    auto proc = std::make_unique<QProcess>();
    QEventLoop loop;
    bool finished = false;
    bool failed_to_start = false;
    bool timed_out = false;

    QObject::connect(proc.get(), &QProcess::finished, &loop,
                     [&](int, QProcess::ExitStatus) {
                         finished = true;
                         loop.quit();
                     });
    QObject::connect(proc.get(), &QProcess::errorOccurred, &loop,
                     [&](QProcess::ProcessError err) {
                         if (err == QProcess::FailedToStart) {
                             failed_to_start = true;
                             loop.quit();
                         }
                     });

    QTimer timer;
    timer.setSingleShot(true);
    QObject::connect(&timer, &QTimer::timeout, &loop, [&]() {
        timed_out = true;
        loop.quit();
    });

    proc->start(program, args);
    if (!input.empty()) proc->write(input.data(), static_cast<qint64>(input.size()));
    proc->closeWriteChannel();

    if (!finished && !failed_to_start && proc->state() != QProcess::NotRunning) {
        timer.start(timeout_ms);
        // Keep Wayland pings & window repainting responsive while blocking duplicate UI clicks
        loop.exec(QEventLoop::ExcludeUserInputEvents);
    }
    timer.stop();

    ToolResult res;
    if (failed_to_start || proc->error() == QProcess::FailedToStart) {
        res.err = QStringLiteral("Could not start %1: %2").arg(program, proc->errorString());
        return res;
    }
    if (timed_out || !finished) {
        // A pkexec child already runs as root and may ignore our kill(). Let it finish in the
        // background instead of blocking the UI; callers re-read the real system state afterwards.
        res.err = QStringLiteral("%1 did not finish in time. Check the current state before retrying.")
                      .arg(program);
        QProcess* late = proc.release();
        QObject::connect(late, &QProcess::finished, late, &QObject::deleteLater);
        late->kill();
        return res;
    }
    res.out = QString::fromUtf8(proc->readAllStandardOutput()).trimmed();
    res.err = QString::fromUtf8(proc->readAllStandardError()).trimmed();
    if (proc->exitStatus() == QProcess::NormalExit) {
        res.exit_code = proc->exitCode();
        res.ok = res.exit_code == 0;
    }
    return res;
}

struct DaemonFaceMeta {
    int id = 0;
    std::string created_at;
    std::string label;
};

int connect_daemon_sock() {
    int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, "/run/irhello/auth.sock", sizeof(addr.sun_path) - 1);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        ::close(fd);
        return -1;
    }
    return fd;
}

bool read_sock_line(int fd, std::string& out, int timeout_ms) {
    out.clear();
    pollfd pfd{fd, POLLIN, 0};
    char ch = 0;
    while (out.size() < 256) {
        int pr = ::poll(&pfd, 1, timeout_ms);
        if (pr <= 0) return false;
        ssize_t n = ::recv(fd, &ch, 1, 0);
        if (n <= 0) return !out.empty();
        if (ch == '\n') return true;
        if (ch != '\r') out.push_back(ch);
    }
    return true;
}

bool query_daemon_models(const std::string& user, std::vector<DaemonFaceMeta>& out) {
    out.clear();
    int fd = connect_daemon_sock();
    if (fd < 0) return false;
    std::string req = "LIST " + user + "\n";
    if (::send(fd, req.data(), req.size(), MSG_NOSIGNAL) != static_cast<ssize_t>(req.size())) {
        ::close(fd);
        return false;
    }
    std::string line;
    while (read_sock_line(fd, line, 2000)) {
        if (line == "END") break;
        if (line.rfind("MODEL ", 0) == 0) {
            std::stringstream ss(line.substr(6));
            std::string p1, p2, p3;
            if (std::getline(ss, p1, '|') && std::getline(ss, p2, '|') && std::getline(ss, p3)) {
                try {
                    out.push_back({std::stoi(p1), p2, p3});
                } catch (...) {}
            }
        }
    }
    ::close(fd);
    return true;
}

struct DaemonStatusInfo {
    bool reachable = false;
    std::string store_format;
    std::string key_backend;
    std::string tpm2_available;
    std::string rgb_antispoof;
    std::string open_eyes;
};

DaemonStatusInfo query_daemon_status() {
    DaemonStatusInfo info;
    int fd = connect_daemon_sock();
    if (fd < 0) return info;
    const std::string req = "STATUS\n";
    if (::send(fd, req.data(), req.size(), MSG_NOSIGNAL) != static_cast<ssize_t>(req.size())) {
        ::close(fd);
        return info;
    }
    std::string line;
    while (read_sock_line(fd, line, 1500)) {
        if (line == "END") {
            info.reachable = true;
            break;
        }
        auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string k = line.substr(0, eq);
        std::string v = line.substr(eq + 1);
        if (k == "STORE_FORMAT") info.store_format = v;
        else if (k == "KEY_BACKEND") info.key_backend = v;
        else if (k == "TPM2_AVAILABLE") info.tpm2_available = v;
        else if (k == "RGB_ANTISPOOF") info.rgb_antispoof = v;
        else if (k == "OPEN_EYES") info.open_eyes = v;
    }
    ::close(fd);
    return info;
}

std::string verify_via_daemon(const std::string& user) {
    int fd = connect_daemon_sock();
    if (fd < 0) return "NO_DAEMON";
    std::string req = "VERIFY " + user + " kde\n";
    if (::send(fd, req.data(), req.size(), MSG_NOSIGNAL) != static_cast<ssize_t>(req.size())) {
        ::close(fd);
        return "ERR";
    }
    using Clock = std::chrono::steady_clock;
    auto deadline = Clock::now() + std::chrono::milliseconds(IRHELLO_START_TIMEOUT_MS);
    std::string line;
    std::string result = "NO_MATCH";
    while (true) {
        auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
        if (rem <= 0 || !read_sock_line(fd, line, static_cast<int>(rem))) break;
        if (line == "SCANNING") {
            deadline = Clock::now() + std::chrono::milliseconds(IRHELLO_PAM_SCAN_WAIT_MS);
            continue;
        }
        if (line == "COVER_WAIT") continue;
        result = line;
        break;
    }
    ::close(fd);
    return result;
}

}  // namespace

// ======================== CameraWorker ========================

CameraWorker::CameraWorker(irhello::Config cfg, std::string models_dir, std::string username,
                           QObject* parent)
    : QThread(parent),
      models_dir_(std::move(models_dir)),
      username_(std::move(username)),
      cfg_(std::move(cfg)) {}

CameraWorker::~CameraWorker() {
    request_stop();
    wait();
}

void CameraWorker::request_stop() {
    stop_.store(true);
}

void CameraWorker::update_config(const irhello::Config& cfg) {
    QMutexLocker lk(&mutex_);
    cfg_ = cfg;
}

void CameraWorker::update_enrolled(const std::vector<irhello::StoredFace>& faces) {
    QMutexLocker lk(&mutex_);
    enrolled_ = faces;
}

void CameraWorker::start_enrollment(const std::string& label, int samples) {
    QMutexLocker lk(&mutex_);
    enrolling_ = true;
    enroll_label_ = label.empty() ? "default" : label;
    enroll_target_ = std::max(1, samples);
    enroll_samples_.clear();
}

void CameraWorker::run() {
    irhello::Config local_cfg;
    {
        QMutexLocker lk(&mutex_);
        local_cfg = cfg_;
    }

    irhello::FaceEngine engine;
    std::string err;
    if (!engine.init(models_dir_, local_cfg.num_threads, err)) {
        emit statusError(QString::fromStdString(err));
        return;
    }

    irhello::IrCamera cam;
    if (!cam.open(local_cfg, err)) {
        emit statusError(QString::fromStdString(err));
        return;
    }
    if (local_cfg.check_privacy_shutter) {
        if (auto priv = cam.is_privacy_shutter_closed(); priv.has_value() && *priv) {
            emit statusError(QStringLiteral("Hardware camera privacy shutter is closed."));
            return;
        }
    }
    if (!cam.start_streaming(err)) {
        emit statusError(QString::fromStdString(err));
        return;
    }

    int frame_idx = 0;
    int pitch_black_streak = 0;
    bool reported_cover_closed = false;
    auto last_enroll_time = Clock::now() - std::chrono::seconds(1);
    irhello::DarkFramePair dark_pair;
    std::optional<irhello::Frame> prev_raw_frame;

    while (!stop_.load()) {
        irhello::Frame f;
        if (!cam.grab_frame(f, 200, err)) {
            continue;
        }
        ++frame_idx;

        std::vector<irhello::StoredFace> enrolled_copy;
        bool do_enroll = false;
        int enroll_target = 3;
        std::string enroll_label;
        {
            QMutexLocker lk(&mutex_);
            local_cfg = cfg_;
            enrolled_copy = enrolled_;
            do_enroll = enrolling_;
            enroll_target = enroll_target_;
            enroll_label = enroll_label_;
        }

        if (frame_idx <= local_cfg.warmup_frames) continue;

        bool is_pitch_black = f.stats.mean <= local_cfg.cover_closed_max_mean &&
                              f.stats.max_val <= local_cfg.cover_closed_max_pixel &&
                              f.stats.stdev <= 3.0;
        if (is_pitch_black) {
            ++pitch_black_streak;
            if (!reported_cover_closed && local_cfg.cover_closed_frames > 0 &&
                pitch_black_streak >= local_cfg.cover_closed_frames) {
                reported_cover_closed = true;
                emit coverClosedChanged(true);
            }
        } else if (f.stats.mean > local_cfg.dark_frame_max_mean) {
            pitch_black_streak = 0;
            if (reported_cover_closed) {
                reported_cover_closed = false;
                emit coverClosedChanged(false);
            }
        }

        if (f.stats.mean <= local_cfg.dark_frame_max_mean) {
            dark_pair.store(std::move(f), frame_idx);
            continue;
        }
        if (!frame_is_usable(f, local_cfg)) continue;

        auto t0 = Clock::now();
        const irhello::Frame* fresh_dark = dark_pair.adjacent_to(frame_idx);
        irhello::Frame proc = (local_cfg.use_ambient_subtraction && fresh_dark != nullptr)
                                  ? irhello::subtract_ir_ambient(f, *fresh_dark)
                                  : f;
        auto norm = irhello::normalize_ir_frame(proc);

        LiveFrameUpdate upd;
        upd.ir_image = gray_to_qimage(norm, static_cast<int>(proc.width), static_cast<int>(proc.height));
        upd.mean = f.stats.mean;
        upd.stdev = f.stats.stdev;
        upd.has_enrolled = !enrolled_copy.empty();

        auto faces = engine.detect(proc, static_cast<float>(local_cfg.detect_threshold));
        if (!faces.empty()) {
            const auto& best = *std::max_element(
                faces.begin(), faces.end(),
                [](const irhello::FaceDetection& a, const irhello::FaceDetection& b) {
                    return (a.w * a.h * a.score) < (b.w * b.h * b.score);
                });

            upd.has_face = true;
            upd.box_x = best.x;
            upd.box_y = best.y;
            upd.box_w = best.w;
            upd.box_h = best.h;
            upd.det_score = best.score;
            upd.landmarks = best.landmarks;

            std::vector<uint8_t> aligned;
            auto emb = engine.extract_embedding(proc, best, &aligned);
            if (aligned.size() == 112 * 112) {
                upd.aligned_face = gray_to_qimage(aligned, 112, 112);
            }

            auto raw_aligned = irhello::FaceEngine::align_raw(f, best);
            std::optional<std::vector<uint8_t>> prev_raw_aligned;
            if (prev_raw_frame) {
                prev_raw_aligned = irhello::FaceEngine::align_raw(*prev_raw_frame, best);
            }
            auto live = irhello::evaluate_liveness(
                f, fresh_dark, faces, best, aligned, raw_aligned,
                prev_raw_aligned ? &*prev_raw_aligned : nullptr, local_cfg);
            if (live.passed && local_cfg.require_open_eyes) {
                auto eyes = engine.classify_eyes_ir(proc, best);
                upd.eye_open_min = std::min(eyes.right_prob, eyes.left_prob);
                if (!eyes.ok || eyes.right_prob < static_cast<float>(local_cfg.min_eye_open_prob) ||
                    eyes.left_prob < static_cast<float>(local_cfg.min_eye_open_prob)) {
                    live.passed = false;
                    live.reject_reason = "eyes closed";
                }
            }
            upd.liveness_ok = live.passed;
            upd.ir_delta = live.ir_delta;
            upd.sharpness = live.sharpness;
            upd.liveness_reason = live.reject_reason;
            // Like the verifier, compare against the last accepted frame
            if (live.passed) prev_raw_frame = f;

            if (emb) {
                if (!enrolled_copy.empty()) {
                    float top_sim = -1.0f;
                    std::string top_lbl;
                    for (const auto& sf : enrolled_copy) {
                        float s = irhello::FaceEngine::cosine_similarity(*emb, sf.embedding);
                        if (s > top_sim) {
                            top_sim = s;
                            top_lbl = sf.label;
                        }
                    }
                    upd.similarity = top_sim;
                    upd.match_label = top_lbl;
                    upd.matched = live.passed &&
                                  (top_sim >= static_cast<float>(local_cfg.match_threshold));
                }

                // Handle live enrollment sample collection (requires liveness pass!)
                if (do_enroll && live.passed &&
                    Clock::now() - last_enroll_time >= std::chrono::milliseconds(300)) {
                    bool accept = true;
                    int captured_count = 0;
                    bool finished = false;
                    irhello::Embedding avg{};
                    {
                        QMutexLocker lk(&mutex_);
                        if (!enroll_samples_.empty()) {
                            float self_sim =
                                irhello::FaceEngine::cosine_similarity(enroll_samples_[0], *emb);
                            if (self_sim < 0.65f) accept = false;
                        }
                        if (accept) {
                            enroll_samples_.push_back(*emb);
                            last_enroll_time = Clock::now();
                            captured_count = static_cast<int>(enroll_samples_.size());
                            if (captured_count >= enroll_target) {
                                for (const auto& e : enroll_samples_) {
                                    for (size_t i = 0; i < avg.size(); ++i) avg[i] += e[i];
                                }
                                double norm2 = 0.0;
                                for (float v : avg) norm2 += static_cast<double>(v) * v;
                                float inv = static_cast<float>(1.0 / std::sqrt(norm2));
                                for (float& v : avg) v *= inv;
                                enrolling_ = false;
                                enroll_samples_.clear();
                                finished = true;
                            }
                        }
                    }
                    if (accept) {
                        emit enrollmentProgress(captured_count, enroll_target);
                    }
                    if (finished) {
                        irhello::FaceStore store(local_cfg.resolve_store_dir(),
                                                 local_cfg.resolve_hmac_key_path());
                        int new_id = 0;
                        std::string serr;
                        if (store.add_face(username_, enroll_label, avg, new_id, serr)) {
                            emit enrollmentFinished(
                                true,
                                QStringLiteral("Enrolled AES-256-GCM encrypted model #%1 ('%2').")
                                    .arg(new_id)
                                    .arg(QString::fromStdString(enroll_label)));
                        } else {
                            emit enrollmentFinished(false, QString::fromStdString(serr));
                        }
                    }
                }
            }
        }

        upd.inference_ms = static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t0).count());
        emit frameReady(upd);
    }

    cam.close();
}

// ======================== IrVideoWidget ========================

IrVideoWidget::IrVideoWidget(QWidget* parent) : QWidget(parent) {
    setMinimumSize(480, 360);
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
}

void IrVideoWidget::setUpdate(const LiveFrameUpdate& update) {
    last_ = update;
    has_frame_ = !update.ir_image.isNull();
    QWidget::update();
}

void IrVideoWidget::setMirrored(bool mirrored) {
    mirrored_ = mirrored;
    update();
}

void IrVideoWidget::clearFeed(const QString& placeholder) {
    has_frame_ = false;
    placeholder_ = placeholder;
    update();
}

void IrVideoWidget::paintEvent(QPaintEvent*) {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing, true);
    p.setRenderHint(QPainter::SmoothPixmapTransform, true);

    // Rounded dark frame canvas
    QPainterPath clip;
    clip.addRoundedRect(rect().adjusted(1, 1, -1, -1), 10, 10);
    p.setClipPath(clip);
    p.fillRect(rect(), QColor(18, 20, 24));

    if (!has_frame_) {
        p.setPen(QColor(180, 185, 195));
        p.drawText(rect(), Qt::AlignCenter, placeholder_);
        p.setClipping(false);
        p.setPen(QPen(palette().color(QPalette::Mid), 1));
        p.drawRoundedRect(rect().adjusted(1, 1, -1, -1), 10, 10);
        return;
    }

    QImage img = mirrored_ ? last_.ir_image.flipped(Qt::Horizontal) : last_.ir_image;
    const QSize scaled = img.size().scaled(size(), Qt::KeepAspectRatio);
    const QRect target((width() - scaled.width()) / 2, (height() - scaled.height()) / 2,
                       scaled.width(), scaled.height());
    p.drawImage(target, img);

    const double sx = static_cast<double>(target.width()) / img.width();
    const double sy = static_cast<double>(target.height()) / img.height();

    auto mapX = [&](float x) {
        float mx = mirrored_ ? (static_cast<float>(img.width()) - x) : x;
        return target.left() + mx * sx;
    };
    auto mapY = [&](float y) { return target.top() + y * sy; };

    if (last_.has_face) {
        QColor accent = !last_.liveness_ok
                            ? QColor(243, 156, 18)  // amber when liveness check fails/waits
                            : (!last_.has_enrolled
                                   ? palette().color(QPalette::Highlight)
                                   : (last_.matched ? QColor(46, 204, 113) : QColor(231, 76, 60)));

        double bx = mirrored_ ? mapX(last_.box_x + last_.box_w) : mapX(last_.box_x);
        double by = mapY(last_.box_y);
        double bw = last_.box_w * sx;
        double bh = last_.box_h * sy;
        QRectF faceRect(bx, by, bw, bh);

        p.setPen(QPen(accent, 2.5));
        p.setBrush(Qt::NoBrush);
        p.drawRoundedRect(faceRect, 8, 8);

        // Landmarks
        p.setPen(Qt::NoPen);
        p.setBrush(QColor(0, 229, 255, 220));
        for (const auto& pt : last_.landmarks) {
            p.drawEllipse(QPointF(mapX(pt.x), mapY(pt.y)), 3.2, 3.2);
        }

        // Status pill above bounding box
        QString badge;
        if (!last_.liveness_ok) {
            badge = QStringLiteral("LIVENESS: %1")
                        .arg(QString::fromStdString(last_.liveness_reason));
        } else if (!last_.has_enrolled) {
            badge = QStringLiteral("LIVE IR · dIR +%1").arg(last_.ir_delta, 0, 'f', 0);
        } else if (last_.matched) {
            badge = QStringLiteral("VERIFIED · %1 (%2) · dIR +%3")
                        .arg(last_.similarity, 0, 'f', 2)
                        .arg(QString::fromStdString(last_.match_label))
                        .arg(last_.ir_delta, 0, 'f', 0);
        } else {
            badge = QStringLiteral("NO MATCH · %1 · dIR +%2")
                        .arg(last_.similarity, 0, 'f', 2)
                        .arg(last_.ir_delta, 0, 'f', 0);
        }

        QFont bf = font();
        bf.setBold(true);
        bf.setPointSize(9);
        p.setFont(bf);
        QFontMetrics fm(bf);
        QRect br = fm.boundingRect(badge).adjusted(-8, -4, 8, 4);
        QRectF pill(faceRect.left(), std::max(target.top() + 8.0, faceRect.top() - br.height() - 6),
                    br.width(), br.height());
        p.setBrush(QColor(accent.red(), accent.green(), accent.blue(), 215));
        p.drawRoundedRect(pill, 5, 5);
        p.setPen(Qt::white);
        p.drawText(pill, Qt::AlignCenter, badge);

        // Aligned 112x112 face crop inset
        if (!last_.aligned_face.isNull() && target.width() > 260) {
            QImage inset = mirrored_ ? last_.aligned_face.flipped(Qt::Horizontal) : last_.aligned_face;
            QRect insetRect(target.left() + 12, target.top() + 12, 96, 96);
            p.drawImage(insetRect, inset);
            p.setPen(QPen(accent, 2));
            p.setBrush(Qt::NoBrush);
            p.drawRoundedRect(insetRect, 6, 6);
        }
    }

    p.setClipping(false);
    p.setPen(QPen(palette().color(QPalette::Mid), 1));
    p.drawRoundedRect(rect().adjusted(1, 1, -1, -1), 10, 10);
}

// ======================== MainWindow ========================

MainWindow::MainWindow(const std::string& argv0, const std::string& config_path, QWidget* parent)
    : KMainWindow(parent),
      argv0_(argv0),
      config_path_(config_path),
      username_(current_username()),
      cfg_(irhello::Config::load(config_path)) {
    setWindowTitle(QStringLiteral("IR Hello — Face Authentication"));
    setWindowIcon(load_app_icon(argv0_));
    resize(1040, 660);

    buildUi();
    reloadEnrolledList();
    refreshSystemStatus();
    startCamera();
}

MainWindow::~MainWindow() {
    stopCamera();
}

void MainWindow::buildUi() {
    auto* central = new QWidget(this);
    auto* root = new QVBoxLayout(central);
    root->setContentsMargins(12, 10, 12, 12);
    root->setSpacing(10);

    // Native KDE KTitleWidget header
    title_widget_ = new KTitleWidget(central);
    title_widget_->setText(QStringLiteral("IR Hello — Face Authentication"));
    title_widget_->setComment(
        QStringLiteral("Native IR biometric authentication for %1 · YuNet + ArcFace R50 512-d (ONNX Runtime)")
            .arg(QString::fromStdString(username_)));
    title_widget_->setIcon(load_app_icon(argv0_));
    title_widget_->setIconSize(QSize(40, 40));
    root->addWidget(title_widget_);

    banner_ = new KMessageWidget(central);
    banner_->setCloseButtonVisible(true);
    banner_->hide();
    root->addWidget(banner_);

    // Main horizontal split: Live IR Feed | Controls
    auto* splitter = new QSplitter(Qt::Horizontal, central);
    splitter->setChildrenCollapsible(false);

    // --- Left pane: Live IR preview ---
    auto* left_pane = new QWidget(splitter);
    auto* left_lay = new QVBoxLayout(left_pane);
    left_lay->setContentsMargins(0, 0, 6, 0);
    left_lay->setSpacing(8);

    video_widget_ = new IrVideoWidget(left_pane);
    left_lay->addWidget(video_widget_, 1);

    auto* cam_bar = new QHBoxLayout();
    toggle_cam_btn_ = new QPushButton(QIcon::fromTheme(QStringLiteral("media-playback-pause")),
                                      QStringLiteral("Pause Camera"), left_pane);
    connect(toggle_cam_btn_, &QPushButton::clicked, this, &MainWindow::onToggleCamera);
    cam_bar->addWidget(toggle_cam_btn_);

    mirror_check_ = new QCheckBox(QStringLiteral("Mirror Preview"), left_pane);
    mirror_check_->setChecked(true);
    connect(mirror_check_, &QCheckBox::toggled, video_widget_, &IrVideoWidget::setMirrored);
    cam_bar->addWidget(mirror_check_);
    cam_bar->addStretch();

    telemetry_label_ = new QLabel(QStringLiteral("Waiting for IR frames..."), left_pane);
    telemetry_label_->setStyleSheet(QStringLiteral("color: palette(placeholderText);"));
    cam_bar->addWidget(telemetry_label_);
    left_lay->addLayout(cam_bar);

    // --- Right pane: Tabbed KDE panel ---
    auto* tabs = new QTabWidget(splitter);
    tabs->setMinimumWidth(360);

    // Tab 1: Face Models
    auto* faces_tab = new QWidget(tabs);
    auto* faces_lay = new QVBoxLayout(faces_tab);
    faces_lay->setSpacing(10);

    auto* enroll_box = new QGroupBox(QStringLiteral("Enroll New Face Model"), faces_tab);
    auto* enroll_lay = new QVBoxLayout(enroll_box);

    auto* lbl_row = new QHBoxLayout();
    lbl_row->addWidget(new QLabel(QStringLiteral("Label:"), enroll_box));
    label_input_ = new QLineEdit(QStringLiteral("primary"), enroll_box);
    label_input_->setPlaceholderText(QStringLiteral("e.g. primary, glasses, low-light"));
    lbl_row->addWidget(label_input_);
    enroll_lay->addLayout(lbl_row);

    auto* btn_row = new QHBoxLayout();
    enroll_btn_ = new QPushButton(QIcon::fromTheme(QStringLiteral("list-add-user")),
                                  QStringLiteral("Enroll Face"), enroll_box);
    connect(enroll_btn_, &QPushButton::clicked, this, &MainWindow::onEnrollClicked);
    btn_row->addWidget(enroll_btn_);

    test_btn_ = new QPushButton(QIcon::fromTheme(QStringLiteral("checkmark")),
                                QStringLiteral("Test Unlock"), enroll_box);
    connect(test_btn_, &QPushButton::clicked, this, &MainWindow::onTestUnlockClicked);
    btn_row->addWidget(test_btn_);
    enroll_lay->addLayout(btn_row);

    enroll_progress_ = new QProgressBar(enroll_box);
    enroll_progress_->setRange(0, 3);
    enroll_progress_->setValue(0);
    enroll_progress_->hide();
    enroll_lay->addWidget(enroll_progress_);

    faces_lay->addWidget(enroll_box);

    auto* list_box = new QGroupBox(QStringLiteral("Enrolled Face Models"), faces_tab);
    auto* list_lay = new QVBoxLayout(list_box);

    faces_list_ = new QListWidget(list_box);
    list_lay->addWidget(faces_list_, 1);

    auto* rm_row = new QHBoxLayout();
    remove_btn_ = new QPushButton(QIcon::fromTheme(QStringLiteral("edit-delete")),
                                  QStringLiteral("Remove Selected"), list_box);
    connect(remove_btn_, &QPushButton::clicked, this, &MainWindow::onRemoveSelected);
    rm_row->addWidget(remove_btn_);

    clear_btn_ = new QPushButton(QIcon::fromTheme(QStringLiteral("edit-clear-all")),
                                 QStringLiteral("Clear All"), list_box);
    connect(clear_btn_, &QPushButton::clicked, this, &MainWindow::onClearAll);
    rm_row->addWidget(clear_btn_);
    list_lay->addLayout(rm_row);

    faces_lay->addWidget(list_box, 1);
    tabs->addTab(faces_tab, QIcon::fromTheme(QStringLiteral("user-identity")),
                 QStringLiteral("Faces"));

    // Tab 2: Tuning & Hardware
    auto* tune_tab = new QWidget(tabs);
    auto* tune_lay = new QVBoxLayout(tune_tab);
    auto* form = new QFormLayout();
    form->setSpacing(8);

    auto* match_row = new QHBoxLayout();
    match_slider_ = new QSlider(Qt::Horizontal, tune_tab);
    match_slider_->setRange(60, 85);
    match_slider_->setValue(std::clamp(static_cast<int>(std::lround(cfg_.match_threshold * 100)), 60, 85));
    match_val_label_ = new QLabel(QString::number(cfg_.match_threshold, 'f', 2), tune_tab);
    match_val_label_->setMinimumWidth(36);
    match_row->addWidget(match_slider_);
    match_row->addWidget(match_val_label_);
    form->addRow(QStringLiteral("Match threshold:"), match_row);

    auto* det_row = new QHBoxLayout();
    detect_slider_ = new QSlider(Qt::Horizontal, tune_tab);
    detect_slider_->setRange(40, 90);
    detect_slider_->setValue(static_cast<int>(std::lround(cfg_.detect_threshold * 100)));
    detect_val_label_ = new QLabel(QString::number(cfg_.detect_threshold, 'f', 2), tune_tab);
    detect_val_label_->setMinimumWidth(36);
    det_row->addWidget(detect_slider_);
    det_row->addWidget(detect_val_label_);
    form->addRow(QStringLiteral("Detection threshold:"), det_row);

    req_matches_spin_ = new QSpinBox(tune_tab);
    req_matches_spin_->setRange(1, 5);
    req_matches_spin_->setValue(cfg_.required_matches);
    form->addRow(QStringLiteral("Required matches:"), req_matches_spin_);

    timeout_spin_ = new QSpinBox(tune_tab);
    timeout_spin_->setRange(1000, IRHELLO_MAX_TIMEOUT_MS);
    timeout_spin_->setSingleStep(250);
    timeout_spin_->setSuffix(QStringLiteral(" ms"));
    timeout_spin_->setValue(cfg_.timeout_ms);
    form->addRow(QStringLiteral("Auth timeout:"), timeout_spin_);

    min_mean_spin_ = new QDoubleSpinBox(tune_tab);
    min_mean_spin_->setRange(0.0, 200.0);
    min_mean_spin_->setValue(cfg_.min_frame_mean);
    form->addRow(QStringLiteral("Min IR brightness:"), min_mean_spin_);

    max_mean_spin_ = new QDoubleSpinBox(tune_tab);
    max_mean_spin_->setRange(50.0, 255.0);
    max_mean_spin_->setValue(cfg_.max_frame_mean);
    form->addRow(QStringLiteral("Max IR brightness:"), max_mean_spin_);

    min_stdev_spin_ = new QDoubleSpinBox(tune_tab);
    min_stdev_spin_->setRange(0.0, 100.0);
    min_stdev_spin_->setValue(cfg_.min_frame_stdev);
    form->addRow(QStringLiteral("Min IR contrast:"), min_stdev_spin_);

    tune_lay->addLayout(form);
    tune_lay->addWidget(new KSeparator(Qt::Horizontal, tune_tab));

    privacy_check_ = new QCheckBox(QStringLiteral("Respect hardware privacy shutter"), tune_tab);
    privacy_check_->setChecked(cfg_.check_privacy_shutter);
    tune_lay->addWidget(privacy_check_);

    lid_check_ = new QCheckBox(QStringLiteral("Skip when laptop lid is closed"), tune_tab);
    lid_check_->setChecked(cfg_.check_lid_state);
    tune_lay->addWidget(lid_check_);

    tune_lay->addStretch();

    auto* save_btn = new QPushButton(QIcon::fromTheme(QStringLiteral("document-save")),
                                     QStringLiteral("Save Configuration"), tune_tab);
    connect(save_btn, &QPushButton::clicked, this, &MainWindow::onSaveConfig);
    tune_lay->addWidget(save_btn);

    connect(match_slider_, &QSlider::valueChanged, this, &MainWindow::onTuningChanged);
    connect(detect_slider_, &QSlider::valueChanged, this, &MainWindow::onTuningChanged);
    connect(req_matches_spin_, &QSpinBox::valueChanged, this, &MainWindow::onTuningChanged);
    connect(timeout_spin_, &QSpinBox::valueChanged, this, &MainWindow::onTuningChanged);
    connect(min_mean_spin_, &QDoubleSpinBox::valueChanged, this, &MainWindow::onTuningChanged);
    connect(max_mean_spin_, &QDoubleSpinBox::valueChanged, this, &MainWindow::onTuningChanged);
    connect(min_stdev_spin_, &QDoubleSpinBox::valueChanged, this, &MainWindow::onTuningChanged);

    tabs->addTab(tune_tab, QIcon::fromTheme(QStringLiteral("configure")), QStringLiteral("Tuning"));

    // Tab 3: System & PAM
    auto* sys_tab = new QWidget(tabs);
    auto* sys_lay = new QVBoxLayout(sys_tab);
    sys_lay->setSpacing(8);

    system_status_label_ = new QLabel(sys_tab);
    system_status_label_->setTextFormat(Qt::RichText);
    system_status_label_->setWordWrap(true);
    system_status_label_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    sys_lay->addWidget(system_status_label_);

    auto* pam_box = new QGroupBox(QStringLiteral("Wire Into System Authentication (PAM)"), sys_tab);
    auto* pam_lay = new QVBoxLayout(pam_box);

    pam_sudo_check_ = new QCheckBox(
        QStringLiteral("Terminal sudo (/etc/pam.d/sudo) — opt-in (any app you run could request it)"),
        pam_box);
    pam_sudo_check_->setToolTip(QStringLiteral(
        "Software running under your account can start sudo and press Enter by itself.\n"
        "If you happen to be looking at the screen, your face would approve it."));
    pam_kde_check_ = new QCheckBox(QStringLiteral("KDE Lock Screen (/etc/pam.d/kde)"), pam_box);
    pam_polkit_check_ = new QCheckBox(
        QStringLiteral("GUI Admin Prompts (/etc/pam.d/polkit-1) — opt-in (any app you run could request it)"),
        pam_box);
    pam_plasmalogin_check_ = new QCheckBox(
        QStringLiteral("Plasma Login Screen (/etc/pam.d/plasmalogin) — KWallet won't auto-unlock"),
        pam_box);

    pam_lay->addWidget(pam_sudo_check_);
    pam_lay->addWidget(pam_kde_check_);
    pam_lay->addWidget(pam_polkit_check_);
    pam_lay->addWidget(pam_plasmalogin_check_);

    auto* pam_btn_row = new QHBoxLayout();
    apply_pam_btn_ = new QPushButton(QIcon::fromTheme(QStringLiteral("dialog-ok-apply")),
                                     QStringLiteral("Apply PAM Targets"), pam_box);
    connect(apply_pam_btn_, &QPushButton::clicked, this, &MainWindow::onApplyPamTargets);
    pam_btn_row->addWidget(apply_pam_btn_);

    disable_pam_btn_ = new QPushButton(QIcon::fromTheme(QStringLiteral("edit-undo")),
                                       QStringLiteral("Disable All (Rollback)"), pam_box);
    connect(disable_pam_btn_, &QPushButton::clicked, this, &MainWindow::onDisableAllPam);
    pam_btn_row->addWidget(disable_pam_btn_);
    pam_lay->addLayout(pam_btn_row);

    sys_enroll_btn_ = new QPushButton(QIcon::fromTheme(QStringLiteral("list-add-user")),
                                      QStringLiteral("Enroll Face into System PAM (pkexec)"),
                                      pam_box);
    connect(sys_enroll_btn_, &QPushButton::clicked, this, &MainWindow::onEnrollSystemPam);
    pam_lay->addWidget(sys_enroll_btn_);

    quick_setup_btn_ = new QPushButton(QIcon::fromTheme(QStringLiteral("tools-wizard")),
                                       QStringLiteral("One-Click Guided Setup (Enroll + Recommended PAM)"),
                                       pam_box);
    connect(quick_setup_btn_, &QPushButton::clicked, this, &MainWindow::onQuickGuidedSetup);
    pam_lay->addWidget(quick_setup_btn_);

    sys_lay->addWidget(pam_box);

    auto* pam_hint = new QLabel(
        QStringLiteral(
            "<small>Everything above runs graphically via KDE Polkit (<code>pkexec</code>) — no terminal needed. "
            "Backups are saved in <code>/etc/irhello/pam-backups/</code> and audit logs appear in "
            "<code>journalctl -t irhello</code>.</small>"),
        sys_tab);
    pam_hint->setWordWrap(true);
    pam_hint->setTextInteractionFlags(Qt::TextSelectableByMouse);
    sys_lay->addWidget(pam_hint);

    auto* audit_btn = new QPushButton(QIcon::fromTheme(QStringLiteral("security-high")),
                                      QStringLiteral("Run Security & Hardware Audit"), sys_tab);
    connect(audit_btn, &QPushButton::clicked, this, &MainWindow::onRunSecurityAudit);
    sys_lay->addWidget(audit_btn);
    sys_lay->addStretch();

    tabs->addTab(sys_tab, QIcon::fromTheme(QStringLiteral("security-high")),
                 QStringLiteral("System & PAM"));

    splitter->addWidget(left_pane);
    splitter->addWidget(tabs);
    splitter->setStretchFactor(0, 3);
    splitter->setStretchFactor(1, 2);

    root->addWidget(splitter, 1);
    setCentralWidget(central);
}

void MainWindow::startCamera() {
    if (worker_) return;

    video_widget_->clearFeed(QStringLiteral("Starting IR camera..."));
    worker_ = new CameraWorker(cfg_, cfg_.resolve_models_dir(argv0_), username_, this);
    worker_->update_enrolled(enrolled_);

    connect(worker_, &CameraWorker::frameReady, this, &MainWindow::onFrameReady);
    connect(worker_, &CameraWorker::statusError, this, &MainWindow::onCameraError);
    connect(worker_, &CameraWorker::coverClosedChanged, this, [this](bool closed) {
        cover_closed_ = closed;
        if (closed) {
            test_mode_active_ = false;
            video_widget_->clearFeed(
                QStringLiteral("Camera cover is closed\n\nSlide open the camera cover and try again"));
            showBanner(QStringLiteral("Camera cover is closed — slide open the camera cover and try again."),
                       KMessageWidget::Warning);
        } else {
            banner_->animatedHide();
        }
    });
    connect(worker_, &CameraWorker::enrollmentProgress, this, &MainWindow::onEnrollmentProgress);
    connect(worker_, &CameraWorker::enrollmentFinished, this, &MainWindow::onEnrollmentFinished);

    worker_->start();
    toggle_cam_btn_->setText(QStringLiteral("Pause Camera"));
    toggle_cam_btn_->setIcon(QIcon::fromTheme(QStringLiteral("media-playback-pause")));
}

void MainWindow::stopCamera() {
    cover_closed_ = false;
    if (!worker_) return;
    CameraWorker* w = worker_;
    worker_ = nullptr;
    w->disconnect(this);
    w->request_stop();
    w->wait();
    w->deleteLater();

    video_widget_->clearFeed(QStringLiteral("Camera paused"));
    toggle_cam_btn_->setText(QStringLiteral("Start Camera"));
    toggle_cam_btn_->setIcon(QIcon::fromTheme(QStringLiteral("media-playback-start")));
}

void MainWindow::onToggleCamera() {
    if (worker_) stopCamera();
    else startCamera();
}

void MainWindow::onFrameReady(const LiveFrameUpdate& update) {
    video_widget_->setUpdate(update);

    QString tel = QStringLiteral("dIR +%1 · sharp %2 · %3 ms")
                      .arg(update.ir_delta, 0, 'f', 1)
                      .arg(update.sharpness, 0, 'f', 0)
                      .arg(update.inference_ms);
    if (update.eye_open_min >= 0.0f) {
        tel += QStringLiteral(" · eye %1").arg(update.eye_open_min, 0, 'f', 2);
    }
    if (update.has_face && update.has_enrolled) {
        tel += QStringLiteral(" · sim %1").arg(update.similarity, 0, 'f', 3);
    }
    telemetry_label_->setText(tel);

    if (test_mode_active_ && update.has_face && update.liveness_ok && update.matched) {
        ++test_hits_;
        if (test_hits_ >= cfg_.required_matches) {
            test_mode_active_ = false;
            test_hits_ = 0;
            showBanner(
                QStringLiteral("Verified as '%1' (model '%2', sim %3, dIR +%4, %5 ms).")
                    .arg(QString::fromStdString(username_))
                    .arg(QString::fromStdString(update.match_label))
                    .arg(update.similarity, 0, 'f', 3)
                    .arg(update.ir_delta, 0, 'f', 1)
                    .arg(update.inference_ms),
                KMessageWidget::Positive);
        }
    }
}

void MainWindow::onCameraError(const QString& msg) {
    showBanner(msg, KMessageWidget::Error);
    stopCamera();
}

void MainWindow::onEnrollClicked() {
    if (cover_closed_) {
        showBanner(QStringLiteral("Camera cover is closed — open the camera cover and try again."),
                   KMessageWidget::Warning);
        return;
    }
    // When installed system-wide, enroll directly into the real root PAM store!
    if (!find_installed_tool("irhello").empty() && fs::exists("/run/irhello/auth.sock")) {
        onEnrollSystemPam();
        return;
    }
    if (!worker_) startCamera();
    if (!worker_) return;

    const std::string lbl = label_input_->text().trimmed().toStdString();
    enroll_btn_->setEnabled(false);
    enroll_progress_->setRange(0, 3);
    enroll_progress_->setValue(0);
    enroll_progress_->show();
    showBanner(QStringLiteral("Look straight at the IR camera to capture 3 samples..."),
               KMessageWidget::Information);

    worker_->start_enrollment(lbl.empty() ? "primary" : lbl, 3);
}

void MainWindow::onEnrollmentProgress(int captured, int total) {
    enroll_progress_->setRange(0, total);
    enroll_progress_->setValue(captured);
}

void MainWindow::onEnrollmentFinished(bool ok, const QString& msg) {
    enroll_btn_->setEnabled(true);
    enroll_progress_->hide();
    reloadEnrolledList();
    refreshSystemStatus();
    showBanner(msg, ok ? KMessageWidget::Positive : KMessageWidget::Error);
}

void MainWindow::onTestUnlockClicked() {
    if (cover_closed_) {
        showBanner(QStringLiteral("Camera cover is closed — open the camera cover and try again."),
                   KMessageWidget::Warning);
        return;
    }
    // When irhellod is active, test the REAL production PAM auth path directly!
    if (fs::exists("/run/irhello/auth.sock") && system_model_count_ > 0) {
        const bool was_running = (worker_ != nullptr);
        stopCamera();
        showBanner(QStringLiteral("Verifying live IR face via irhellod..."),
                   KMessageWidget::Information);

        // Run socket call on a worker thread so Wayland repainting & pings stay responsive
        std::string res;
        bool done = false;
        QEventLoop loop;
        QThread* t = QThread::create([&]() { res = verify_via_daemon(username_); });
        QObject::connect(t, &QThread::finished, &loop, [&]() {
            done = true;
            loop.quit();
        });
        t->start();
        if (!done) loop.exec(QEventLoop::ExcludeUserInputEvents);
        t->wait();
        delete t;

        if (was_running) startCamera();
        refreshSystemStatus();

        if (res == "OK") {
            showBanner(QStringLiteral("Verified via irhellod! Real PAM face unlock is working."),
                       KMessageWidget::Positive);
        } else if (res == "COVER_CLOSED") {
            showBanner(QStringLiteral("Camera cover is closed — open the camera cover and try again."),
                       KMessageWidget::Warning);
        } else if (res.rfind("LOCKED", 0) == 0) {
            showBanner(QStringLiteral("Biometric auth temporarily locked after failed attempts — enter password."),
                       KMessageWidget::Warning);
        } else if (res == "BUSY") {
            showBanner(QStringLiteral("IR scanner is currently busy with another verification — try again in a moment."),
                       KMessageWidget::Warning);
        } else if (res == "SKIP") {
            showBanner(QStringLiteral("Verification skipped by irhellod policy (check journalctl -t irhello)."),
                       KMessageWidget::Warning);
        } else if (res == "NO_DAEMON") {
            showBanner(QStringLiteral("Could not connect to irhellod socket (/run/irhello/auth.sock)."),
                       KMessageWidget::Error);
        } else {
            showBanner(QStringLiteral("Face did not match (%1). Try enrolling another angle or adjusting lighting.")
                           .arg(QString::fromStdString(res)),
                       KMessageWidget::Warning);
        }
        return;
    }

    if (enrolled_.empty()) {
        showBanner(QStringLiteral("Enroll at least one face model before testing unlock."),
                   KMessageWidget::Warning);
        return;
    }
    if (!worker_) startCamera();
    test_mode_active_ = true;
    test_hits_ = 0;
    showBanner(QStringLiteral("Testing unlock — look at the IR camera..."),
               KMessageWidget::Information);
}

void MainWindow::reloadEnrolledList() {
    irhello::FaceStore store(cfg_.resolve_store_dir(), cfg_.resolve_hmac_key_path());
    enrolled_ = store.load_user(username_);

    faces_list_->clear();
    std::vector<DaemonFaceMeta> sys_models;
    if (query_daemon_models(username_, sys_models)) {
        system_model_count_ = static_cast<int>(sys_models.size());
        for (const auto& f : sys_models) {
            auto* item = new QListWidgetItem(
                QIcon::fromTheme(QStringLiteral("security-high")),
                QStringLiteral("#%1  %2  (%3)  [System PAM]")
                    .arg(f.id)
                    .arg(QString::fromStdString(f.label))
                    .arg(QString::fromStdString(f.created_at)),
                faces_list_);
            item->setData(Qt::UserRole, f.id);
        }
    } else {
        system_model_count_ = 0;
        for (const auto& f : enrolled_) {
            auto* item = new QListWidgetItem(
                QIcon::fromTheme(QStringLiteral("face-smile")),
                QStringLiteral("#%1  %2  (%3)")
                    .arg(f.id)
                    .arg(QString::fromStdString(f.label))
                    .arg(QString::fromStdString(f.created_at)),
                faces_list_);
            item->setData(Qt::UserRole, f.id);
        }
    }

    if (worker_) worker_->update_enrolled(enrolled_);
}

void MainWindow::onRemoveSelected() {
    auto* item = faces_list_->currentItem();
    if (!item) return;
    int id = item->data(Qt::UserRole).toInt();

    const std::string cli_tool = find_installed_tool("irhello");
    if (!cli_tool.empty() && fs::exists("/run/irhello/auth.sock")) {
        const bool was_running = (worker_ != nullptr);
        stopCamera();
        const ToolResult res = run_tool(QStringLiteral("pkexec"),
                   {QString::fromStdString(cli_tool),
                    QStringLiteral("remove"),
                    QStringLiteral("--user"), QString::fromStdString(username_),
                    QString::number(id)}, 60000);
        if (was_running) startCamera();
        reloadEnrolledList();
        refreshSystemStatus();
        if (res.ok) {
            showBanner(QStringLiteral("Removed system PAM face model #%1.").arg(id),
                       KMessageWidget::Information);
        } else {
            showBanner(res.err.isEmpty() ? QStringLiteral("Removal cancelled or failed.") : res.err,
                       KMessageWidget::Warning);
        }
        return;
    }

    irhello::FaceStore store(cfg_.resolve_store_dir(), cfg_.resolve_hmac_key_path());
    std::string err;
    if (!store.remove_face(username_, id, err)) {
        showBanner(QString::fromStdString(err), KMessageWidget::Error);
        return;
    }
    reloadEnrolledList();
    refreshSystemStatus();
    showBanner(QStringLiteral("Removed face model #%1.").arg(id), KMessageWidget::Information);
}

void MainWindow::onClearAll() {
    const int count = faces_list_->count();
    if (count == 0) return;
    auto ans = QMessageBox::question(
        this, QStringLiteral("Clear Enrolled Faces"),
        QStringLiteral("Remove all %1 enrolled face models for '%2'?")
            .arg(count)
            .arg(QString::fromStdString(username_)));
    if (ans != QMessageBox::Yes) return;

    const std::string cli_tool = find_installed_tool("irhello");
    if (!cli_tool.empty() && fs::exists("/run/irhello/auth.sock")) {
        const bool was_running = (worker_ != nullptr);
        stopCamera();
        const ToolResult res = run_tool(QStringLiteral("pkexec"),
                   {QString::fromStdString(cli_tool),
                    QStringLiteral("remove"),
                    QStringLiteral("--user"), QString::fromStdString(username_),
                    QStringLiteral("all")}, 60000);
        if (was_running) startCamera();
        reloadEnrolledList();
        refreshSystemStatus();
        if (res.ok) {
            showBanner(QStringLiteral("Cleared all system PAM face models."),
                       KMessageWidget::Information);
        } else {
            showBanner(res.err.isEmpty() ? QStringLiteral("Clear cancelled or failed.") : res.err,
                       KMessageWidget::Warning);
        }
        return;
    }

    irhello::FaceStore store(cfg_.resolve_store_dir(), cfg_.resolve_hmac_key_path());
    std::string err;
    if (!store.clear_user(username_, err)) {
        showBanner(QString::fromStdString(err), KMessageWidget::Error);
        return;
    }
    reloadEnrolledList();
    refreshSystemStatus();
    showBanner(QStringLiteral("Cleared all enrolled face models."), KMessageWidget::Information);
}

void MainWindow::onTuningChanged() {
    cfg_.match_threshold = match_slider_->value() / 100.0;
    cfg_.detect_threshold = detect_slider_->value() / 100.0;
    cfg_.required_matches = req_matches_spin_->value();
    cfg_.timeout_ms = timeout_spin_->value();
    cfg_.min_frame_mean = min_mean_spin_->value();
    cfg_.max_frame_mean = max_mean_spin_->value();
    cfg_.min_frame_stdev = min_stdev_spin_->value();
    cfg_.check_privacy_shutter = privacy_check_->isChecked();
    cfg_.check_lid_state = lid_check_->isChecked();

    match_val_label_->setText(QString::number(cfg_.match_threshold, 'f', 2));
    detect_val_label_->setText(QString::number(cfg_.detect_threshold, 'f', 2));

    if (worker_) worker_->update_config(cfg_);
}

void MainWindow::onSaveConfig() {
    onTuningChanged();
    const bool sys_installed = !find_installed_tool("irhello").empty() &&
                               fs::exists("/etc/irhello/config.ini");

    if (sys_installed && geteuid() != 0 && config_path_.empty()) {
        const bool was_running = (worker_ != nullptr);
        stopCamera();
        const std::string cli_tool = find_installed_tool("irhello");
        const ToolResult res = run_tool(QStringLiteral("pkexec"),
                                        {QString::fromStdString(cli_tool), QStringLiteral("write-config")},
                                        60000, cfg_.to_ini());
        if (was_running) startCamera();
        if (res.ok) {
            showBanner(QStringLiteral("Saved validated system configuration to /etc/irhello/config.ini."),
                       KMessageWidget::Positive);
        } else {
            showBanner(res.err.isEmpty() ? QStringLiteral("Saving system config was cancelled or failed.")
                                         : res.err,
                       KMessageWidget::Warning);
        }
        return;
    }

    std::string target = config_path_;
    if (target.empty()) {
        if (geteuid() == 0) target = "/etc/irhello/config.ini";
        else if (const char* home = std::getenv("HOME"))
            target = std::string(home) + "/.config/irhello/config.ini";
        else target = "./config.ini";
    }
    std::error_code ec;
    fs::create_directories(fs::path(target).parent_path(), ec);
    std::ofstream f(target, std::ios::trunc);
    if (!f.is_open()) {
        showBanner(QStringLiteral("Failed to save config to %1").arg(QString::fromStdString(target)),
                   KMessageWidget::Error);
        return;
    }
    f << cfg_.to_ini();
    showBanner(QStringLiteral("Saved configuration to %1").arg(QString::fromStdString(target)),
               KMessageWidget::Positive);
}

void MainWindow::refreshSystemStatus() {
    bool pam_ok = fs::exists("/usr/lib/security/pam_irhello.so");
    std::string models_dir = cfg_.resolve_models_dir(argv0_);
    std::string sha_err;
    bool models_ok =
        irhello::verify_file_sha256(
            (fs::path(models_dir) / irhello::kYuNetModelFile).string(),
            irhello::kYuNetSha256, sha_err) &&
        irhello::verify_file_sha256(
            (fs::path(models_dir) / irhello::kRecModelFile).string(),
            irhello::kRecModelSha256, sha_err) &&
        irhello::verify_file_sha256(
            (fs::path(models_dir) / irhello::kAntiSpoofModelFile).string(),
            irhello::kAntiSpoofSha256, sha_err) &&
        irhello::verify_file_sha256(
            (fs::path(models_dir) / irhello::kEyeModelFile).string(),
            irhello::kEyeSha256, sha_err);
    auto lo = irhello::check_lockout(username_, cfg_.max_failures, cfg_.lockout_seconds);
    auto dstat = query_daemon_status();

    QString hw_pin = (!cfg_.pinned_usb_vid.empty() && !cfg_.pinned_usb_pid.empty())
                         ? QStringLiteral("uvcvideo %1:%2%3")
                               .arg(QString::fromStdString(cfg_.pinned_usb_vid))
                               .arg(QString::fromStdString(cfg_.pinned_usb_pid))
                               .arg(cfg_.rgb_device_path.empty() ? QStringLiteral(" (IR only)")
                                                                 : QStringLiteral(" (Dual IR+RGB)"))
                         : QStringLiteral("uvcvideo (anti-loopback)");
    QString key_info = dstat.reachable
                           ? QStringLiteral("%1 (%2, TPM2=%3)")
                                 .arg(QString::fromStdString(dstat.store_format))
                                 .arg(QString::fromStdString(dstat.key_backend))
                                 .arg(QString::fromStdString(dstat.tpm2_available))
                           : QStringLiteral("v4-aes256gcm (daemon inactive)");
    QString liveness_info =
        (dstat.reachable && dstat.rgb_antispoof == "no") || (!dstat.reachable && !cfg_.require_rgb_antispoof)
            ? QStringLiteral("Active IR Pulse + OCEC-S Open-Eye (IR-only mode)")
            : QStringLiteral("Active IR Pulse + OCEC-S Open-Eye + MiniFASNet-V2 RGB");
    bool sock_ok = fs::exists("/run/irhello/auth.sock");
    QString html = QStringLiteral(
                       "<table cellspacing='4'>"
                       "<tr><td><b>User:</b></td><td>%1</td></tr>"
                       "<tr><td><b>Hardware Pin:</b></td><td><code>%2</code></td></tr>"
                       "<tr><td><b>Neural Liveness:</b></td><td>%3</td></tr>"
                       "<tr><td><b>Key &amp; Store:</b></td><td><code>%4</code></td></tr>"
                       "<tr><td><b>Model SHA-256:</b></td><td>%5</td></tr>"
                       "<tr><td><b>Face Store:</b></td><td><code>%6</code> (%7)</td></tr>"
                       "<tr><td><b>Lockout:</b></td><td>%8 (max %9 fails / %10s)</td></tr>"
                       "<tr><td><b>PAM &amp; Daemon:</b></td><td>%11 · %12</td></tr>"
                       "</table>")
                       .arg(QString::fromStdString(username_))
                       .arg(hw_pin)
                       .arg(liveness_info)
                       .arg(key_info)
                       .arg(models_ok ? QStringLiteral("All 4 ONNX Models VERIFIED")
                                      : QStringLiteral("VERIFICATION FAILED"))
                       .arg(QString::fromStdString(cfg_.resolve_store_dir()))
                       .arg(system_model_count_ > 0 ? QStringLiteral("%1 PAM models").arg(system_model_count_)
                                                    : QStringLiteral("%1 local").arg(enrolled_.size()))
                       .arg(lo.locked ? QStringLiteral("LOCKED (%1s left)").arg(lo.retry_after_sec)
                                      : QStringLiteral("Active / Unlocked"))
                       .arg(cfg_.max_failures)
                       .arg(cfg_.lockout_seconds)
                       .arg(pam_ok ? QStringLiteral("pam_irhello.so OK")
                                   : QStringLiteral("not installed"))
                       .arg(sock_ok ? QStringLiteral("irhellod socket ACTIVE")
                                    : QStringLiteral("irhellod.socket inactive"));
    system_status_label_->setText(html);
    refreshPamCheckboxes();
}

void MainWindow::refreshPamCheckboxes() {
    auto is_pam_wired = [](const std::string& target) -> bool {
        std::ifstream in("/etc/pam.d/" + target);
        if (!in.is_open()) return false;
        std::string line;
        while (std::getline(in, line)) {
            if (line.find("pam_irhello.so") != std::string::npos &&
                line.find("auth") != std::string::npos &&
                line.find("sufficient") != std::string::npos) {
                return true;
            }
        }
        return false;
    };

    const bool installed = !find_installed_tool("irhello-pam").empty() &&
                           fs::exists("/usr/lib/security/pam_irhello.so");

    pam_sudo_check_->setChecked(is_pam_wired("sudo"));
    pam_kde_check_->setChecked(is_pam_wired("kde"));
    pam_polkit_check_->setChecked(is_pam_wired("polkit-1"));
    pam_plasmalogin_check_->setChecked(is_pam_wired("plasmalogin"));

    pam_sudo_check_->setEnabled(installed);
    pam_kde_check_->setEnabled(installed);
    pam_polkit_check_->setEnabled(installed);
    pam_plasmalogin_check_->setEnabled(installed);
    apply_pam_btn_->setEnabled(installed);
    disable_pam_btn_->setEnabled(installed);
    sys_enroll_btn_->setEnabled(installed);
    quick_setup_btn_->setEnabled(installed);
}

void MainWindow::onApplyPamTargets() {
    const std::string pam_tool = find_installed_tool("irhello-pam");
    if (pam_tool.empty()) {
        showBanner(QStringLiteral("Install irhello first (via paru -S irhello or sudo ./scripts/install.sh)."),
                   KMessageWidget::Warning);
        return;
    }

    QStringList enable_list;
    QStringList disable_list;
    auto classify = [&](QCheckBox* cb, const QString& name) {
        if (cb->isChecked()) enable_list << name;
        else disable_list << name;
    };
    classify(pam_sudo_check_, QStringLiteral("sudo"));
    classify(pam_kde_check_, QStringLiteral("kde"));
    classify(pam_polkit_check_, QStringLiteral("polkit-1"));
    classify(pam_plasmalogin_check_, QStringLiteral("plasmalogin"));

    const QString en_csv = enable_list.isEmpty() ? QStringLiteral("none") : enable_list.join(',');
    const QString dis_csv = disable_list.isEmpty() ? QStringLiteral("none") : disable_list.join(',');

    const bool was_running = (worker_ != nullptr);
    stopCamera();

    const ToolResult res = run_tool(QStringLiteral("pkexec"),
               {QString::fromStdString(pam_tool), QStringLiteral("sync"),
                QStringLiteral("--enable"), en_csv,
                QStringLiteral("--disable"), dis_csv}, 60000);

    if (was_running) startCamera();
    refreshSystemStatus();
    if (res.ok) {
        showBanner(QStringLiteral("Updated PAM targets successfully (backups saved in /etc/irhello/pam-backups)."),
                   KMessageWidget::Positive);
    } else {
        showBanner(res.err.isEmpty() ? QStringLiteral("PAM update cancelled or failed.") : res.err,
                   KMessageWidget::Warning);
    }
}

void MainWindow::onDisableAllPam() {
    const std::string pam_tool = find_installed_tool("irhello-pam");
    if (pam_tool.empty()) return;
    const bool was_running = (worker_ != nullptr);
    stopCamera();
    const ToolResult res = run_tool(QStringLiteral("pkexec"),
               {QString::fromStdString(pam_tool),
                QStringLiteral("disable"), QStringLiteral("all")}, 60000);
    if (was_running) startCamera();
    refreshSystemStatus();
    if (res.ok) {
        showBanner(QStringLiteral("Disabled IR Hello on all PAM services (clean password-only rollback)."),
                   KMessageWidget::Information);
    } else {
        showBanner(res.err.isEmpty() ? QStringLiteral("Rollback cancelled or failed.") : res.err,
                   KMessageWidget::Error);
    }
}

void MainWindow::onEnrollSystemPam() {
    if (cover_closed_) {
        showBanner(QStringLiteral("Camera cover is closed — open the camera cover and try again."),
                   KMessageWidget::Warning);
        return;
    }
    const std::string cli_tool = find_installed_tool("irhello");
    if (cli_tool.empty()) return;
    const bool was_running = (worker_ != nullptr);
    stopCamera();

    QString lbl = label_input_->text().trimmed();
    if (lbl.isEmpty()) lbl = QStringLiteral("primary");

    showBanner(QStringLiteral("Look at the IR camera after authenticating to enroll into root PAM store..."),
               KMessageWidget::Information);
    QApplication::processEvents();

    const ToolResult res = run_tool(QStringLiteral("pkexec"),
               {QString::fromStdString(cli_tool),
                QStringLiteral("enroll"),
                QStringLiteral("--user"), QString::fromStdString(username_),
                QStringLiteral("--label"), lbl}, 60000);

    if (was_running) startCamera();
    reloadEnrolledList();
    refreshSystemStatus();

    if (res.ok) {
        showBanner(QStringLiteral("Enrolled AES-256-GCM encrypted face model into /etc/irhello/users/%1.faces.")
                       .arg(QString::fromStdString(username_)),
                   KMessageWidget::Positive);
    } else if (res.exit_code == 3) {
        showBanner(QStringLiteral("Camera cover is closed — open the camera cover and try again."),
                   KMessageWidget::Warning);
    } else {
        showBanner(res.err.isEmpty() ? QStringLiteral("System enrollment cancelled or failed.") : res.err,
                   KMessageWidget::Error);
    }
}

void MainWindow::onQuickGuidedSetup() {
    if (cover_closed_) {
        showBanner(QStringLiteral("Camera cover is closed — open the camera cover and try again."),
                   KMessageWidget::Warning);
        return;
    }
    const std::string cli_tool = find_installed_tool("irhello");
    const std::string pam_tool = find_installed_tool("irhello-pam");
    if (cli_tool.empty() || pam_tool.empty()) return;

    auto confirm = QMessageBox::question(
        this, QStringLiteral("IR Hello — Guided Setup"),
        QStringLiteral(
            "This will authenticate once via KDE Polkit (pkexec) to:\n\n"
            "  1. Pin your built-in IR camera USB hardware ID\n"
            "  2. Enroll your live IR face into the root AES-256-GCM encrypted PAM store\n"
            "  3. Run a mandatory live IR verification test\n"
            "  4. Enable IR Hello for the KDE Lock Screen\n"
            "     (sudo, admin prompts and boot login keep asking for your password unless you opt in)\n\n"
            "Make sure your camera cover is open and you are facing the laptop. Continue?"));
    if (confirm != QMessageBox::Yes) return;

    const bool was_running = (worker_ != nullptr);
    stopCamera();

    showBanner(QStringLiteral("Look at the IR camera after entering your password — enrolling, testing & wiring PAM..."),
               KMessageWidget::Information);
    QApplication::processEvents();

    const ToolResult res = run_tool(QStringLiteral("pkexec"),
               {QString::fromStdString(pam_tool), QStringLiteral("guided-setup"),
                QStringLiteral("--user"), QString::fromStdString(username_)}, 90000);

    if (was_running) startCamera();
    reloadEnrolledList();
    refreshSystemStatus();

    if (res.ok) {
        showBanner(QStringLiteral("Guided setup complete! IR Hello is active for the KDE Lock Screen."),
                   KMessageWidget::Positive);
    } else if (res.exit_code == 3) {
        showBanner(QStringLiteral("Camera cover is closed — open the camera cover and try again."),
                   KMessageWidget::Warning);
    } else {
        const QString out = res.err.isEmpty() ? res.out : res.err;
        showBanner(out.isEmpty() ? QStringLiteral("Guided setup was cancelled or failed (PAM unchanged).")
                                 : out.right(260),
                   KMessageWidget::Error);
    }
}

void MainWindow::onRunSecurityAudit() {
    std::string cli_tool = find_installed_tool("irhello");
    if (cli_tool.empty()) cli_tool = argv0_;
    const bool was_running = (worker_ != nullptr);
    stopCamera();

    const ToolResult res = run_tool(QString::fromStdString(cli_tool),
               {QStringLiteral("security-check"), QStringLiteral("--user"),
                QString::fromStdString(username_)}, 15000);
    QString out = res.out + QStringLiteral("\n");
    const ToolResult sec = run_tool(QStringLiteral("systemd-analyze"),
                                    {QStringLiteral("security"), QStringLiteral("irhellod.service")}, 5000);
    const QStringList secLines = sec.out.split('\n', Qt::SkipEmptyParts);
    if (!secLines.isEmpty()) {
        out += QStringLiteral("\nSystemd sandbox: ") + secLines.last().trimmed() + QStringLiteral("\n");
    }

    if (was_running) startCamera();

    QMessageBox box(this);
    box.setWindowTitle(QStringLiteral("IR Hello — Security & Hardware Audit"));
    box.setIcon(res.ok ? QMessageBox::Information : QMessageBox::Warning);
    box.setText(res.ok ? QStringLiteral("All security checks passed.")
                                     : QStringLiteral("One or more security checks reported an issue."));
    box.setDetailedText(out + (res.err.isEmpty() ? QString() : ("\n" + res.err)));
    box.exec();
}

void MainWindow::onCopyInstallCmd() {
    QString cmd = QStringLiteral(
        "cd ~/Development/irhello && sudo ./scripts/install.sh && sudo irhello-pam wizard");
    QApplication::clipboard()->setText(cmd);
    showBanner(QStringLiteral("Copied install & guided PAM wizard command to clipboard."),
               KMessageWidget::Positive);
}

void MainWindow::showBanner(const QString& text, int type) {
    banner_->setMessageType(static_cast<KMessageWidget::MessageType>(type));
    banner_->setText(text);
    banner_->animatedShow();
}

}  // namespace irhello_ui

int main(int argc, char** argv) {
    QApplication app(argc, argv);
    // Keep C decimal formatting ('.') for config/face-store parsing regardless of desktop locale
    std::setlocale(LC_NUMERIC, "C");

    KLocalizedString::setApplicationDomain("irhello");
    KAboutData about(
        QStringLiteral("irhello-ui"),
        QStringLiteral("IR Hello"),
        QStringLiteral("2.0.2"),
        QStringLiteral("Native KDE IR Face Authentication for Linux"),
        KAboutLicense::MIT);
    KAboutData::setApplicationData(about);

    qRegisterMetaType<irhello_ui::LiveFrameUpdate>("irhello_ui::LiveFrameUpdate");

    std::string config_path;
    for (int i = 1; i < argc; ++i) {
        if (std::string(argv[i]) == "--config" && i + 1 < argc) {
            config_path = argv[++i];
        }
    }

    // KMainWindow sets Qt::WA_DeleteOnClose by default, so it must be heap-allocated.
    auto* win = new irhello_ui::MainWindow(argv[0], config_path);
    win->show();
    return app.exec();
}
