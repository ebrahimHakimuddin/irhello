#include <SDL2/SDL.h>
#include <pwd.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#include "camera.hpp"
#include "config.hpp"
#include "face_engine.hpp"
#include "store.hpp"

using Clock = std::chrono::steady_clock;

namespace {

std::string current_username() {
    if (const char* sudo_user = std::getenv("SUDO_USER")) {
        if (*sudo_user) return sudo_user;
    }
    if (passwd* pw = getpwuid(getuid())) {
        if (pw->pw_name) return pw->pw_name;
    }
    if (const char* user = std::getenv("USER")) {
        if (*user) return user;
    }
    return "root";
}

bool frame_is_usable(const irhello::Frame& f, const irhello::Config& cfg) {
    return f.stats.mean >= cfg.min_frame_mean &&
           f.stats.mean <= cfg.max_frame_mean &&
           f.stats.stdev >= cfg.min_frame_stdev;
}

void draw_rect(std::vector<uint32_t>& argb, int w, int h,
               int x0, int y0, int rw, int rh, uint32_t color, int thickness = 2) {
    auto put = [&](int x, int y) {
        if (x >= 0 && x < w && y >= 0 && y < h) {
            argb[static_cast<size_t>(y) * w + x] = color;
        }
    };
    for (int t = 0; t < thickness; ++t) {
        for (int x = x0; x < x0 + rw; ++x) {
            put(x, y0 + t);
            put(x, y0 + rh - 1 - t);
        }
        for (int y = y0; y < y0 + rh; ++y) {
            put(x0 + t, y);
            put(x0 + rw - 1 - t, y);
        }
    }
}

void draw_dot(std::vector<uint32_t>& argb, int w, int h,
              int cx, int cy, int r, uint32_t color) {
    for (int dy = -r; dy <= r; ++dy) {
        for (int dx = -r; dx <= r; ++dx) {
            if (dx * dx + dy * dy <= r * r) {
                int x = cx + dx;
                int y = cy + dy;
                if (x >= 0 && x < w && y >= 0 && y < h) {
                    argb[static_cast<size_t>(y) * w + x] = color;
                }
            }
        }
    }
}

}  // namespace

int main(int argc, char** argv) {
    std::string config_path;
    std::string user = current_username();
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--config" && i + 1 < argc) config_path = argv[++i];
        else if (a == "--user" && i + 1 < argc) user = argv[++i];
    }

    irhello::Config cfg = irhello::Config::load(config_path);
    irhello::FaceStore store(cfg.resolve_store_dir());
    auto enrolled = store.load_user(user);

    irhello::FaceEngine engine;
    std::string err;
    if (!engine.init(cfg.resolve_models_dir(argv[0]), cfg.num_threads, err)) {
        std::cerr << "Engine error: " << err << "\n";
        return 1;
    }

    irhello::IrCamera cam;
    if (!cam.open(cfg, err)) {
        std::cerr << "Camera error: " << err << "\n";
        return 1;
    }
    if (!cam.start_streaming(err)) {
        std::cerr << "Stream error: " << err << "\n";
        return 1;
    }

    if (SDL_Init(SDL_INIT_VIDEO) != 0) {
        std::cerr << "SDL_Init failed: " << SDL_GetError() << "\n";
        return 1;
    }

    const int W = static_cast<int>(cam.width());
    const int H = static_cast<int>(cam.height());
    SDL_Window* win = SDL_CreateWindow(
        "irhello live IR preview (ESC / Q to quit)",
        SDL_WINDOWPOS_CENTERED, SDL_WINDOWPOS_CENTERED,
        W, H, SDL_WINDOW_SHOWN | SDL_WINDOW_RESIZABLE);
    if (!win) {
        std::cerr << "SDL_CreateWindow failed: " << SDL_GetError() << "\n";
        SDL_Quit();
        return 1;
    }

    SDL_Renderer* ren = SDL_CreateRenderer(
        win, -1, SDL_RENDERER_ACCELERATED | SDL_RENDERER_PRESENTVSYNC);
    if (!ren) {
        ren = SDL_CreateRenderer(win, -1, SDL_RENDERER_SOFTWARE);
    }
    SDL_Texture* tex = SDL_CreateTexture(
        ren, SDL_PIXELFORMAT_ARGB8888, SDL_TEXTUREACCESS_STREAMING, W, H);

    std::vector<uint32_t> argb(static_cast<size_t>(W) * H, 0xFF000000u);
    std::cout << "Live IR preview running (user='" << user << "', enrolled=" << enrolled.size()
              << ", threshold=" << cfg.match_threshold << "). Press Q or ESC to close.\n";

    bool running = true;
    while (running) {
        SDL_Event ev;
        while (SDL_PollEvent(&ev)) {
            if (ev.type == SDL_QUIT) running = false;
            else if (ev.type == SDL_KEYDOWN &&
                     (ev.key.keysym.sym == SDLK_ESCAPE || ev.key.keysym.sym == SDLK_q)) {
                running = false;
            }
        }

        irhello::Frame f;
        if (!cam.grab_frame(f, 100, err)) continue;
        // Skip dark flood-off frames so preview stays rock-steady without strobing!
        if (!frame_is_usable(f, cfg)) continue;

        auto t0 = Clock::now();
        auto norm = irhello::normalize_ir_frame(f);
        for (size_t i = 0; i < norm.size(); ++i) {
            uint32_t v = norm[i];
            argb[i] = 0xFF000000u | (v << 16) | (v << 8) | v;
        }

        auto faces = engine.detect(f, static_cast<float>(cfg.detect_threshold));
        std::ostringstream title;
        title << "irhello IR preview | " << user;

        if (!faces.empty()) {
            const auto& best = *std::max_element(
                faces.begin(), faces.end(),
                [](const irhello::FaceDetection& a, const irhello::FaceDetection& b) {
                    return (a.w * a.h * a.score) < (b.w * b.h * b.score);
                });

            std::vector<uint8_t> aligned;
            auto emb = engine.extract_embedding(f, best, &aligned);
            float top_sim = -1.0f;
            std::string top_label;
            if (emb && !enrolled.empty()) {
                for (const auto& sf : enrolled) {
                    float sim = irhello::FaceEngine::cosine_similarity(*emb, sf.embedding);
                    if (sim > top_sim) {
                        top_sim = sim;
                        top_label = sf.label;
                    }
                }
            }

            bool matched = (top_sim >= static_cast<float>(cfg.match_threshold));
            uint32_t box_color = enrolled.empty()
                                     ? 0xFF00D4FFu   // cyan when no enrolled model yet
                                     : (matched ? 0xFF22DD55u : 0xFFFF4444u);

            draw_rect(argb, W, H,
                      static_cast<int>(best.x), static_cast<int>(best.y),
                      static_cast<int>(best.w), static_cast<int>(best.h),
                      box_color, 3);
            for (const auto& pt : best.landmarks) {
                draw_dot(argb, W, H, static_cast<int>(pt.x), static_cast<int>(pt.y), 3, 0xFF00E5FFu);
            }

            // Draw 112x112 aligned crop inset in top-left corner
            if (aligned.size() == 112 * 112 && W > 130 && H > 130) {
                const int ox = 10, oy = 10;
                for (int y = 0; y < 112; ++y) {
                    for (int x = 0; x < 112; ++x) {
                        uint32_t v = aligned[static_cast<size_t>(y) * 112 + x];
                        argb[static_cast<size_t>(oy + y) * W + (ox + x)] =
                            0xFF000000u | (v << 16) | (v << 8) | v;
                    }
                }
                draw_rect(argb, W, H, ox - 2, oy - 2, 116, 116, box_color, 2);
            }

            auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                          Clock::now() - t0)
                          .count();
            title << " | det=" << std::fixed << std::setprecision(2) << best.score;
            if (!enrolled.empty()) {
                title << " | sim=" << std::setprecision(3) << top_sim
                      << (matched ? " [MATCH: " + top_label + "]" : " [NO MATCH]");
            } else {
                title << " | not enrolled";
            }
            title << " | " << ms << "ms";
        } else {
            title << " | no face detected (mean=" << std::fixed << std::setprecision(1)
                  << f.stats.mean << ")";
        }

        SDL_SetWindowTitle(win, title.str().c_str());
        SDL_UpdateTexture(tex, nullptr, argb.data(), W * static_cast<int>(sizeof(uint32_t)));
        SDL_RenderClear(ren);
        SDL_RenderCopy(ren, tex, nullptr, nullptr);
        SDL_RenderPresent(ren);
    }

    SDL_DestroyTexture(tex);
    SDL_DestroyRenderer(ren);
    SDL_DestroyWindow(win);
    SDL_Quit();
    cam.close();
    return 0;
}
