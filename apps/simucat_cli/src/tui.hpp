#pragma once

#include <cstdint>
#include <deque>
#include <string>
#include <termios.h>
#include <vector>

#include <cstdio>

namespace simucat::sim {
class TopologyGraph;
}

namespace simucat_cli {

namespace sim = simucat::sim;

// Counters the CLI already tracks for the running service; the monitor only
// displays them.
struct TuiStats {
    uint64_t frames_processed = 0;
    uint64_t rx_frames = 0;
    uint64_t tx_frames = 0;
    uint64_t tx_wkc_sum = 0;
    uint64_t last_tx_wkc = 0;
    uint64_t dropped_oversize = 0;
};

// Read-only terminal monitor for `simucat run --tui`.  It samples the bus
// through const accessors only and never mutates simulator state.
class TuiMonitor {
public:
    TuiMonitor(std::string transport_description, std::string pcap_description);
    ~TuiMonitor();

    TuiMonitor(const TuiMonitor&) = delete;
    TuiMonitor& operator=(const TuiMonitor&) = delete;

    // Enters the alternate screen, hides the cursor, captures stderr so
    // simulator warnings cannot scribble over the panel, and disables stdin
    // line buffering/echo.  Returns false (with `error` set) when stdout is
    // not a terminal.
    bool enter(std::string& error);

    // Restores the terminal and replays any captured stderr output.  Safe to
    // call more than once.
    void leave();

    // Non-blocking stdin poll.  Sets the quit flag on q / Q / Esc / Ctrl+C.
    void poll_input();
    [[nodiscard]] bool quit_requested() const noexcept { return quit_requested_; }

    // Samples the bus every 100 ms and repaints at most every 200 ms.
    void tick(const sim::TopologyGraph& bus, const TuiStats& stats, uint64_t now_monotonic_ns);

    [[nodiscard]] bool active() const noexcept { return active_; }

private:
    struct SlaveSample {
        bool valid = false;
        uint8_t al_state = 0;
        uint16_t al_status_code = 0;
        uint16_t error_code = 0;
        bool brake_released = true;
    };

    void sample_slaves(const sim::TopologyGraph& bus);
    void render(const sim::TopologyGraph& bus, const TuiStats& stats);
    void push_event(const std::string& text);

    std::string transport_;
    std::string pcap_;
    bool active_ = false;
    bool colors_ = false;
    bool termios_saved_ = false;
    bool quit_requested_ = false;
    struct termios saved_termios_{};
    int saved_stderr_ = -1;
    std::FILE* captured_stderr_ = nullptr;

    std::vector<SlaveSample> last_;
    std::deque<std::string> events_;
    uint64_t start_ns_ = 0;
    uint64_t last_sample_ns_ = 0;
    uint64_t last_render_ns_ = 0;
    uint64_t samples_ = 0;
};
}  // namespace simucat_cli
