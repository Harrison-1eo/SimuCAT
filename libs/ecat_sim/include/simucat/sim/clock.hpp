#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>

namespace simucat::sim {

// Abstract simulation clock supporting both real-time host execution and deterministic virtual lockstep.
class ISimClock {
public:
    virtual ~ISimClock() = default;
    [[nodiscard]] virtual uint64_t now_ns() const noexcept = 0;
};

// Deterministic step clock for L1 unit tests, CI, and jitter-free virtual bus stepping.
class VirtualStepClock final : public ISimClock {
public:
    explicit VirtualStepClock(uint64_t start_ns = 0) noexcept : now_ns_(start_ns) {}

    [[nodiscard]] uint64_t now_ns() const noexcept override {
        return now_ns_.load(std::memory_order_relaxed);
    }

    void set_ns(uint64_t ns) noexcept {
        now_ns_.store(ns, std::memory_order_relaxed);
    }

    uint64_t advance_ns(uint64_t delta_ns) noexcept {
        return now_ns_.fetch_add(delta_ns, std::memory_order_relaxed) + delta_ns;
    }

private:
    std::atomic<uint64_t> now_ns_;
};

// Monotonic host wall-clock in nanoseconds.  Real-time captures need an epoch
// compatible with libpcap (UTC Unix time), while DC/live logic needs a clock
// that never jumps backward.  Sampling system_clock and clamping to the last
// returned value provides both: a forward host clock correction is observed
// immediately, a backward correction never rewinds simulation time.
class RealTimeClock final : public ISimClock {
public:
    RealTimeClock() noexcept : last_ns_(wall_now_ns()) {}

    [[nodiscard]] uint64_t now_ns() const noexcept override {
        const uint64_t observed = wall_now_ns();
        for (;;) {
            uint64_t previous = last_ns_.load(std::memory_order_relaxed);
            if (observed <= previous) return previous;
            if (last_ns_.compare_exchange_weak(previous, observed,
                                               std::memory_order_acq_rel,
                                               std::memory_order_relaxed)) {
                return observed;
            }
        }
    }

private:
    static uint64_t wall_now_ns() noexcept {
        const auto since_epoch =
            std::chrono::system_clock::now().time_since_epoch();
        if (since_epoch.count() <= 0) return 0U;
        const auto nanos =
            std::chrono::duration_cast<std::chrono::nanoseconds>(since_epoch).count();
        return nanos > 0 ? static_cast<uint64_t>(nanos) : 0U;
    }

    mutable std::atomic<uint64_t> last_ns_;
};

}  // namespace simucat::sim
