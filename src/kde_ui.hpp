#pragma once

#include <KMainWindow>
#include <QImage>
#include <QMutex>
#include <QThread>
#include <atomic>
#include <optional>
#include <string>
#include <vector>

#include "camera.hpp"
#include "config.hpp"
#include "face_engine.hpp"
#include "store.hpp"

class KMessageWidget;
class KTitleWidget;
class QCheckBox;
class QDoubleSpinBox;
class QLabel;
class QLineEdit;
class QListWidget;
class QProgressBar;
class QPushButton;
class QSlider;
class QSpinBox;

namespace irhello_ui {

struct LiveFrameUpdate {
    QImage ir_image;
    QImage aligned_face;
    bool has_face = false;
    float box_x = 0.0f;
    float box_y = 0.0f;
    float box_w = 0.0f;
    float box_h = 0.0f;
    float det_score = 0.0f;
    std::array<irhello::Point2f, 5> landmarks{};
    bool has_enrolled = false;
    bool matched = false;
    bool liveness_ok = false;
    double ir_delta = 0.0;
    double sharpness = 0.0;
    std::string liveness_reason;
    float similarity = -1.0f;
    std::string match_label;
    double mean = 0.0;
    double stdev = 0.0;
    int inference_ms = 0;
};

class CameraWorker : public QThread {
    Q_OBJECT

public:
    CameraWorker(irhello::Config cfg, std::string models_dir, std::string username,
                 QObject* parent = nullptr);
    ~CameraWorker() override;

    void request_stop();
    void update_config(const irhello::Config& cfg);
    void update_enrolled(const std::vector<irhello::StoredFace>& faces);
    void start_enrollment(const std::string& label, int samples);

signals:
    void frameReady(const irhello_ui::LiveFrameUpdate& update);
    void statusError(const QString& message);
    void coverClosedChanged(bool closed);
    void enrollmentProgress(int captured, int total);
    void enrollmentFinished(bool ok, const QString& message);

protected:
    void run() override;

private:
    std::atomic<bool> stop_{false};
    std::string models_dir_;
    std::string username_;

    QMutex mutex_;
    irhello::Config cfg_;
    std::vector<irhello::StoredFace> enrolled_;
    bool enrolling_ = false;
    std::string enroll_label_;
    int enroll_target_ = 3;
    std::vector<irhello::Embedding> enroll_samples_;
};

class IrVideoWidget : public QWidget {
    Q_OBJECT

public:
    explicit IrVideoWidget(QWidget* parent = nullptr);

    void setUpdate(const LiveFrameUpdate& update);
    void setMirrored(bool mirrored);
    void clearFeed(const QString& placeholder);

protected:
    void paintEvent(QPaintEvent* event) override;
    QSize sizeHint() const override { return {640, 480}; }

private:
    LiveFrameUpdate last_;
    bool has_frame_ = false;
    bool mirrored_ = true;
    QString placeholder_ = QStringLiteral("Starting IR camera...");
};

class MainWindow : public KMainWindow {
    Q_OBJECT

public:
    explicit MainWindow(const std::string& argv0, const std::string& config_path,
                        QWidget* parent = nullptr);
    ~MainWindow() override;

private slots:
    void onFrameReady(const irhello_ui::LiveFrameUpdate& update);
    void onCameraError(const QString& msg);
    void onToggleCamera();
    void onEnrollClicked();
    void onEnrollmentProgress(int captured, int total);
    void onEnrollmentFinished(bool ok, const QString& msg);
    void onTestUnlockClicked();
    void onRemoveSelected();
    void onClearAll();
    void onSaveConfig();
    void onTuningChanged();
    void onCopyInstallCmd();
    void onApplyPamTargets();
    void onDisableAllPam();
    void onEnrollSystemPam();
    void onQuickGuidedSetup();
    void onRunSecurityAudit();

private:
    void buildUi();
    void startCamera();
    void stopCamera();
    void reloadEnrolledList();
    void refreshSystemStatus();
    void refreshPamCheckboxes();
    void showBanner(const QString& text, int type);

    std::string argv0_;
    std::string config_path_;
    std::string username_;
    irhello::Config cfg_;
    std::vector<irhello::StoredFace> enrolled_;

    CameraWorker* worker_ = nullptr;
    bool test_mode_active_ = false;
    int test_hits_ = 0;
    bool cover_closed_ = false;
    int system_model_count_ = 0;

    // KDE & Qt widgets
    KTitleWidget* title_widget_ = nullptr;
    KMessageWidget* banner_ = nullptr;
    IrVideoWidget* video_widget_ = nullptr;
    QLabel* telemetry_label_ = nullptr;
    QPushButton* toggle_cam_btn_ = nullptr;
    QCheckBox* mirror_check_ = nullptr;

    // Face models tab
    QLineEdit* label_input_ = nullptr;
    QPushButton* enroll_btn_ = nullptr;
    QPushButton* test_btn_ = nullptr;
    QProgressBar* enroll_progress_ = nullptr;
    QListWidget* faces_list_ = nullptr;
    QPushButton* remove_btn_ = nullptr;
    QPushButton* clear_btn_ = nullptr;

    // Tuning tab
    QSlider* match_slider_ = nullptr;
    QLabel* match_val_label_ = nullptr;
    QSlider* detect_slider_ = nullptr;
    QLabel* detect_val_label_ = nullptr;
    QSpinBox* req_matches_spin_ = nullptr;
    QSpinBox* timeout_spin_ = nullptr;
    QDoubleSpinBox* min_mean_spin_ = nullptr;
    QDoubleSpinBox* max_mean_spin_ = nullptr;
    QDoubleSpinBox* min_stdev_spin_ = nullptr;
    QCheckBox* privacy_check_ = nullptr;
    QCheckBox* lid_check_ = nullptr;
    QCheckBox* ssh_check_ = nullptr;

    // System & PAM tab
    QLabel* system_status_label_ = nullptr;
    QCheckBox* pam_sudo_check_ = nullptr;
    QCheckBox* pam_kde_check_ = nullptr;
    QCheckBox* pam_polkit_check_ = nullptr;
    QCheckBox* pam_plasmalogin_check_ = nullptr;
    QPushButton* apply_pam_btn_ = nullptr;
    QPushButton* disable_pam_btn_ = nullptr;
    QPushButton* sys_enroll_btn_ = nullptr;
    QPushButton* quick_setup_btn_ = nullptr;
};

}  // namespace irhello_ui

Q_DECLARE_METATYPE(irhello_ui::LiveFrameUpdate)
