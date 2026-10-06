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

// Monotonic host wall-clock in nanoseconds (for live SOEM/IgH/UDP/UnixSocket execution).
class RealTimeClock final : public ISimClock {
public:
    RealTimeClock() noexcept : epoch_(std::chrono::steady_clock::now()) {}

    [[nodiscard]] uint64_t now_ns() const noexcept override {
        const auto elapsed = std::chrono::steady_clock::now() - epoch_;
        return static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(elapsed).count());
    }

private:
    std::chrono::steady_clock::time_point epoch_;
};

}  // namespace simucat::sim
