#include "tui.hpp"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <poll.h>
#include <sstream>
#include <sys/ioctl.h>
#include <unistd.h>

#include "cli_util.hpp"
#include "simucat/sim/cia402_servo.hpp"
#include "simucat/sim/topology_graph.hpp"

#ifndef SIMUCAT_VERSION
#define SIMUCAT_VERSION "unknown"
#endif

namespace simucat_cli {

namespace {

uint64_t steady_now_ns() {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count());
}

std::string al_state_label(sim::AlState state) {
    switch (state) {
        case sim::AlState::Init: return "INIT";
        case sim::AlState::PreOp: return "PREOP";
        case sim::AlState::Boot: return "BOOT";
        case sim::AlState::SafeOp: return "SAFEOP";
        case sim::AlState::Op: return "OP";
    }
    return "UNKNOWN";
}

const char* al_state_color(sim::AlState state) {
    switch (state) {
        case sim::AlState::Init: return "\x1b[2m";
        case sim::AlState::PreOp: return "\x1b[33m";
        case sim::AlState::Boot: return "\x1b[35m";
        case sim::AlState::SafeOp: return "\x1b[36m";
        case sim::AlState::Op: return "\x1b[32m";
    }
    return "\x1b[31m";
}

std::string format_uptime(uint64_t seconds) {
    std::ostringstream out;
    const uint64_t h = seconds / 3600ULL;
    const uint64_t m = (seconds % 3600ULL) / 60ULL;
    const uint64_t s = seconds % 60ULL;
    out << std::setw(2) << std::setfill('0') << h << ':' << std::setw(2) << m << ':'
        << std::setw(2) << s;
    return out.str();
}

std::string hex4(uint16_t value) {
    std::ostringstream out;
    out << "0x" << std::hex << std::setw(4) << std::setfill('0') << value;
    return out.str();
}

std::string clipped(const std::string& value, std::size_t max_bytes) {
    if (value.size() <= max_bytes) return value;
    std::size_t n = max_bytes;
    while (n > 0U && (static_cast<unsigned char>(value[n]) & 0xC0U) == 0x80U) --n;
    return value.substr(0U, n);
}

}  // namespace

TuiMonitor::TuiMonitor(std::string transport_description, std::string pcap_description)
    : transport_(std::move(transport_description)), pcap_(std::move(pcap_description)) {}

TuiMonitor::~TuiMonitor() { leave(); }

bool TuiMonitor::enter(std::string& error) {
    if (active_) return true;
    if (::isatty(STDOUT_FILENO) == 0) {
        error = "--tui requires an interactive terminal (stdout is not a TTY)";
        return false;
    }
    std::cout.flush();
    std::cerr.flush();
    if (::isatty(STDIN_FILENO) != 0 && ::tcgetattr(STDIN_FILENO, &saved_termios_) == 0) {
        struct termios raw = saved_termios_;
        raw.c_lflag &= static_cast<tcflag_t>(~(ICANON | ECHO));
        raw.c_cc[VMIN] = 0;
        raw.c_cc[VTIME] = 0;
        if (::tcsetattr(STDIN_FILENO, TCSANOW, &raw) == 0) termios_saved_ = true;
    }
    // Warnings and errors emitted while the panel owns the screen are captured
    // and replayed by leave(), so they cannot corrupt the display and are not
    // lost either.
    saved_stderr_ = ::dup(STDERR_FILENO);
    captured_stderr_ = std::tmpfile();
    if (saved_stderr_ >= 0 && captured_stderr_ != nullptr) {
        (void)::dup2(::fileno(captured_stderr_), STDERR_FILENO);
    }
    const char* no_color = std::getenv("NO_COLOR");
    const char* term = std::getenv("TERM");
    colors_ = (no_color == nullptr || no_color[0] == '\0') &&
              (term == nullptr || std::strcmp(term, "dumb") != 0);
    start_ns_ = steady_now_ns();
    last_sample_ns_ = 0U;
    last_render_ns_ = 0U;
    quit_requested_ = false;
    events_.clear();
    last_.clear();
    std::cout << "\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H" << std::flush;
    active_ = true;
    push_event("monitor attached (read-only)");
    return true;
}

void TuiMonitor::leave() {
    if (!active_ && saved_stderr_ < 0 && captured_stderr_ == nullptr) return;
    std::cout << "\x1b[0m\x1b[?25h\x1b[?1049l" << std::flush;
    if (termios_saved_) {
        (void)::tcsetattr(STDIN_FILENO, TCSANOW, &saved_termios_);
        termios_saved_ = false;
    }
    if (saved_stderr_ >= 0) {
        (void)::dup2(saved_stderr_, STDERR_FILENO);
        ::close(saved_stderr_);
        saved_stderr_ = -1;
    }
    if (captured_stderr_ != nullptr) {
        std::fflush(captured_stderr_);
        std::rewind(captured_stderr_);
        char buffer[512];
        std::size_t n = 0U;
        while ((n = std::fread(buffer, 1U, sizeof(buffer), captured_stderr_)) > 0U) {
            const ssize_t ignored = ::write(STDERR_FILENO, buffer, n);
            (void)ignored;
        }
        std::fclose(captured_stderr_);
        captured_stderr_ = nullptr;
    }
    active_ = false;
}

void TuiMonitor::poll_input() {
    if (!active_) return;
    struct pollfd pfd {};
    pfd.fd = STDIN_FILENO;
    pfd.events = POLLIN;
    const int ready = ::poll(&pfd, 1, 0);
    if (ready <= 0 || (pfd.revents & POLLIN) == 0) return;
    char buffer[32];
    const ssize_t n = ::read(STDIN_FILENO, buffer, sizeof(buffer));
    for (ssize_t i = 0; i < n; ++i) {
        const char c = buffer[i];
        if (c == 'q' || c == 'Q' || c == 0x1b || c == 0x03) quit_requested_ = true;
    }
}

void TuiMonitor::push_event(const std::string& text) {
    const std::time_t now = std::time(nullptr);
    std::tm local{};
    localtime_r(&now, &local);
    char stamp[16];
    std::strftime(stamp, sizeof(stamp), "%H:%M:%S", &local);
    events_.push_back(std::string(stamp) + "  " + text);
    while (events_.size() > 64U) events_.pop_front();
}

void TuiMonitor::sample_slaves(const sim::TopologyGraph& bus) {
    const std::size_t n = bus.slave_count();
    if (last_.size() != n) last_.assign(n, SlaveSample{});
    for (std::size_t i = 0U; i < n; ++i) {
        const auto& node = bus.slave(i);
        SlaveSample cur;
        cur.valid = true;
        cur.al_state = static_cast<uint8_t>(node.esc.al_state());
        cur.al_status_code = node.esc.al_status_code();
        const auto* servo = dynamic_cast<const sim::Cia402ServoDevice*>(node.behavior.get());
        if (servo != nullptr) {
            cur.error_code = servo->error_code();
            cur.brake_released = servo->brake_released();
        }
        const std::string label = "#" + std::to_string(i) + " " + safe_for_terminal(node.name);
        const SlaveSample& prev = last_[i];
        if (!prev.valid) {
            push_event(label + "  AL=" + al_state_label(node.esc.al_state()) +
                       " (0x" + std::to_string(cur.al_state) + ")");
        } else {
            if (prev.al_state != cur.al_state) {
                push_event(label + "  AL: " +
                           al_state_label(static_cast<sim::AlState>(prev.al_state)) + " -> " +
                           al_state_label(node.esc.al_state()));
            }
            if (prev.al_status_code != cur.al_status_code) {
                push_event(label + "  AL status code: " + hex4(prev.al_status_code) + " -> " +
                           hex4(cur.al_status_code));
            }
            if (prev.error_code != cur.error_code) {
                push_event(label + "  603Fh error: " + hex4(prev.error_code) + " -> " +
                           hex4(cur.error_code));
            }
            if (prev.brake_released != cur.brake_released) {
                push_event(label + std::string(cur.brake_released ? "  brake released"
                                                                  : "  brake engaged"));
            }
        }
        last_[i] = cur;
    }
    ++samples_;
}

void TuiMonitor::tick(const sim::TopologyGraph& bus, const TuiStats& stats,
                      uint64_t now_monotonic_ns) {
    if (!active_) return;
    poll_input();
    if (now_monotonic_ns - last_sample_ns_ >= 100'000'000ULL) {
        sample_slaves(bus);
        last_sample_ns_ = now_monotonic_ns;
    }
    if (now_monotonic_ns - last_render_ns_ >= 200'000'000ULL) {
        render(bus, stats);
        last_render_ns_ = now_monotonic_ns;
    }
}

void TuiMonitor::render(const sim::TopologyGraph& bus, const TuiStats& stats) {
    struct winsize ws {};
    std::size_t cols = 110U;
    std::size_t rows = 30U;
    if (::ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0) {
        if (ws.ws_col > 0U) cols = ws.ws_col;
        if (ws.ws_row > 0U) rows = ws.ws_row;
    }
    if (cols < 60U) cols = 60U;
    if (cols > 160U) cols = 160U;

    const uint64_t now = steady_now_ns();
    const uint64_t up_ns = now > start_ns_ ? now - start_ns_ : 0U;

    std::ostringstream out;
    out << "\x1b[H\x1b[2J";
    out << clipped(" SimuCAT " + std::string(SIMUCAT_VERSION) +
                       " - live bus monitor (read-only)   up " + format_uptime(up_ns / 1'000'000'000ULL) +
                       "   frames=" + std::to_string(stats.frames_processed) +
                       " rx=" + std::to_string(stats.rx_frames) +
                       " tx=" + std::to_string(stats.tx_frames) +
                       " wkc_last=" + std::to_string(stats.last_tx_wkc),
                   cols)
        << "\n";
    out << clipped(" transport: " + transport_ + "   pcap: " + pcap_, cols) << "\n";
    out << std::string(cols, '-') << "\n";
    out << " EtherCAT bus (" << bus.slave_count() << " slave(s))\n";

    for (std::size_t i = 0U; i < bus.slave_count(); ++i) {
        const auto& node = bus.slave(i);
        const sim::AlState state = node.esc.al_state();
        const std::string state_text = al_state_label(state);
        std::string name = clipped(safe_for_terminal(node.name), 16U);
        std::ostringstream line;
        line << "   #" << i << " " << std::left << std::setw(16) << std::setfill(' ') << name
             << " [";
        std::string prefix = line.str();
        std::ostringstream tail;
        tail << "]" ;
        const char* color = colors_ ? al_state_color(state) : "";
        const char* reset = colors_ ? "\x1b[0m" : "";
        out << prefix << color << std::left << std::setw(6) << state_text << reset << tail.str();
        const auto* servo = dynamic_cast<const sim::Cia402ServoDevice*>(node.behavior.get());
        const auto& dc = node.esc.dc_state();
        if (servo != nullptr) {
            out << " SW=0x" << std::hex << std::setw(4) << std::setfill('0') << servo->statusword()
                << std::dec
                << " Err=0x" << std::hex << std::setw(4) << std::setfill('0') << servo->error_code()
                << std::dec
                << " Pos=" << servo->actual_position()
                << " Vel=" << servo->actual_velocity()
                << " FErr=" << servo->following_error()
                << " brake=" << (servo->brake_released() ? "released" : "engaged")
                << " SYNC0=" << dc.sync0_count
                << " DC=" << dc.system_time_delay_ns << "ns";
        } else {
            out << " (no servo model) SYNC0=" << dc.sync0_count;
        }
        out << "\n";
    }

    out << std::string(cols, '-') << "\n";
    out << " Events (AL transitions, AL status codes, 603Fh errors, brake changes)\n";
    std::size_t max_events = rows > 12U ? rows - 12U : 4U;
    if (max_events > 10U) max_events = 10U;
    const std::size_t first =
        events_.size() > max_events ? events_.size() - max_events : 0U;
    for (std::size_t i = first; i < events_.size(); ++i) {
        out << "   " << clipped(events_[i], cols > 3U ? cols - 3U : cols) << "\n";
    }
    out << std::string(cols, '-') << "\n";
    out << " q / Ctrl+C: stop the service   |   read-only: the monitor never changes bus state\n";
    std::cout << out.str() << std::flush;
}

}  // namespace simucat_cli
