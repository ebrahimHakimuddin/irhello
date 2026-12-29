#pragma once

#include <sys/types.h>

#include <mutex>
#include <unordered_map>

namespace irhello {

// Caps concurrent daemon connections in total and per user. The last slots are reserved for root,
// so unprivileged users can never block sudo or polkit, no matter how many UIDs they control.
class ConnectionLimiter {
public:
    static constexpr int kMaxTotal = 8;
    static constexpr int kReservedForRoot = 2;
    static constexpr int kMaxPerUser = 2;

    bool try_acquire(uid_t uid) {
        std::lock_guard<std::mutex> lk(mutex_);
        if (total_ >= kMaxTotal) return false;
        if (uid != 0) {
            if (total_ >= kMaxTotal - kReservedForRoot) return false;
            auto it = per_uid_.find(uid);
            if (it != per_uid_.end() && it->second >= kMaxPerUser) return false;
        }
        ++per_uid_[uid];
        ++total_;
        return true;
    }

    void release(uid_t uid) {
        std::lock_guard<std::mutex> lk(mutex_);
        auto it = per_uid_.find(uid);
        if (it == per_uid_.end()) return;
        if (--it->second == 0) per_uid_.erase(it);
        --total_;
    }

    int active() const {
        std::lock_guard<std::mutex> lk(mutex_);
        return total_;
    }

private:
    mutable std::mutex mutex_;
    std::unordered_map<uid_t, int> per_uid_;
    int total_ = 0;
};

}  // namespace irhello
