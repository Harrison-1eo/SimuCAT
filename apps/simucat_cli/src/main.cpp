#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <cmath>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#if defined(__APPLE__)
#include <mach-o/dyld.h>
#endif

#ifndef O_DIRECTORY
#define O_DIRECTORY 0
#endif

#include "simucat/esi/esi_model.hpp"
#include "simucat/proto/endian.hpp"
#include "simucat/proto/pcap_recorder.hpp"
#include "simucat/sii/sii_compiler.hpp"
#include "simucat/sim/cia402_servo.hpp"
#include "simucat/sim/clock.hpp"
#include "simucat/sim/mini_master.hpp"
#include "simucat/sim/topology_graph.hpp"
#include "simucat/sim/topology_loader.hpp"
#include "simucat/sim/transport.hpp"

using namespace simucat;

#ifndef SIMUCAT_VERSION
#define SIMUCAT_VERSION "0.1.0"
#endif

namespace {

std::atomic<bool> g_stop_requested{false};
std::atomic<int> g_signal_number{0};
static_assert(std::atomic<bool>::is_always_lock_free, "Signal flag must be lock-free");
static_assert(std::atomic<int>::is_always_lock_free, "Signal number must be lock-free");
constexpr uint64_t kDefaultPcapMaxBytes = 256ULL * 1024ULL * 1024ULL;
// Global PCAP header (24) + record header (16) + one minimum Ethernet frame.
constexpr uint64_t kMinUsefulPcapQuotaBytes = 24ULL + 16ULL + 60ULL;

// Reference demo acceptance is deliberately independent of any user-editable
// following-error window.  A topology that relaxes its own safety thresholds
// must not be able to make the demo pass without actually tracking.
constexpr int64_t kDemoTrackingToleranceCounts = 65536;

void handle_signal(int signal_number) {
    g_signal_number.store(signal_number, std::memory_order_relaxed);
    g_stop_requested.store(true, std::memory_order_relaxed);
}

bool install_signal_handlers() {
    struct sigaction action{};
    action.sa_handler = handle_signal;
    sigemptyset(&action.sa_mask);
    action.sa_flags = 0;  // interrupt poll() promptly; the loop checks the flag
    for (const int sig : {SIGINT, SIGTERM, SIGHUP, SIGQUIT}) {
        if (::sigaction(sig, &action, nullptr) != 0) return false;
    }
    return true;
}

void reset_signal_state() {
    g_signal_number.store(0, std::memory_order_relaxed);
    g_stop_requested.store(false, std::memory_order_release);
}

int stopped_exit_status() {
    const int sig = g_signal_number.load(std::memory_order_relaxed);
    return sig == 0 ? 0 : 128 + sig;
}

struct PcapAbortGuard {
    proto::PcapRecorder* recorder = nullptr;
    ~PcapAbortGuard() {
        if (recorder != nullptr) (void)recorder->abort();
    }
};

// Terminal-safe text preserving valid UTF-8.  Escape C0, DEL, C1 controls
// (U+0080..U+009F, including the 8-bit CSI U+009B), and malformed UTF-8.
std::string safe_for_terminal(const std::string& value) {
    std::string out;
    out.reserve(value.size());
    std::size_t i = 0U;
    while (i < value.size()) {
        const unsigned char first = static_cast<unsigned char>(value[i]);
        if (first < 0x80U) {
            if (first < 0x20U || first == 0x7FU) {
                out.push_back('?');
            } else {
                out.push_back(static_cast<char>(first));
            }
            ++i;
            continue;
        }
        std::size_t length = 0U;
        uint32_t codepoint = 0U;
        if ((first & 0xE0U) == 0xC0U) {
            length = 2U;
            codepoint = first & 0x1FU;
        } else if ((first & 0xF0U) == 0xE0U) {
            length = 3U;
            codepoint = first & 0x0FU;
        } else if ((first & 0xF8U) == 0xF0U) {
            length = 4U;
            codepoint = first & 0x07U;
        } else {
            out.push_back('?');
            ++i;
            continue;
        }
        if (i + length > value.size()) {
            out.push_back('?');
            ++i;
            continue;
        }
        bool valid = true;
        for (std::size_t k = 1U; k < length; ++k) {
            const unsigned char continuation = static_cast<unsigned char>(value[i + k]);
            if ((continuation & 0xC0U) != 0x80U) {
                valid = false;
                break;
            }
            codepoint = (codepoint << 6U) | (continuation & 0x3FU);
        }
        if (!valid ||
            (length == 2U && codepoint < 0x80U) ||
            (length == 3U && (codepoint < 0x800U ||
                              (codepoint >= 0xD800U && codepoint <= 0xDFFFU))) ||
            (length == 4U && (codepoint < 0x10000U || codepoint > 0x10FFFFU))) {
            out.push_back('?');
            ++i;
            continue;
        }
        // Bidi/direction controls can visually reorder trusted-looking labels
        // in a terminal even though they are not C0/C1 bytes.
        const bool bidi_control =
            codepoint == 0x061CU || codepoint == 0x200EU || codepoint == 0x200FU ||
            (codepoint >= 0x202AU && codepoint <= 0x202EU) ||
            (codepoint >= 0x2066U && codepoint <= 0x2069U);
        if ((codepoint >= 0x80U && codepoint <= 0x9FU) || codepoint == 0x7FU ||
            bidi_control) {
            out.push_back('?');
        } else {
            out.append(value, i, length);
        }
        i += length;
    }
    return out;
}

std::string errno_detail(int error_number) {
    if (error_number == 0) return {};
    return " [errno " + std::to_string(error_number) + ": " +
           safe_for_terminal(std::strerror(error_number)) + "]";
}

std::filesystem::path parent_directory(const std::filesystem::path& path) {
    std::filesystem::path parent = path.parent_path();
    if (parent.empty()) parent = ".";
    return parent;
}

bool fsync_parent_directory(const std::filesystem::path& path, std::string& error) {
    const std::filesystem::path parent = parent_directory(path);
    const int fd = ::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        error = "cannot open output directory: " + std::string(std::strerror(errno));
        return false;
    }
    int rc = ::fsync(fd);
    const int sync_errno = errno;
    const int close_rc = ::close(fd);
    if (rc != 0) {
#ifndef __linux__
        if (sync_errno == EINVAL || sync_errno == ENOTSUP) return true;
#endif
        error = "cannot fsync output directory: " + std::string(std::strerror(sync_errno));
        return false;
    }
    if (close_rc != 0) {
        error = "cannot close output directory: " + std::string(std::strerror(errno));
        return false;
    }
    return true;
}

bool write_binary_atomic(const std::string& path, std::span<const uint8_t> data,
                         bool force, std::string& error, std::string& warning) {
    auto add_warning = [&warning](std::string message) {
        if (warning.empty()) {
            warning = std::move(message);
        } else {
            warning += "; ";
            warning += message;
        }
    };
    struct stat existing{};
    if (::lstat(path.c_str(), &existing) == 0) {
        if (!S_ISREG(existing.st_mode)) {
            error = "output path is not a regular file";
            return false;
        }
        if (!force) {
            error = "output file already exists (use --force to replace)";
            return false;
        }
    } else if (errno != ENOENT) {
        error = std::string("cannot inspect output path: ") + std::strerror(errno);
        return false;
    }

    // A short random name in the destination directory keeps the final
    // basename limit (255 bytes) independent of the temporary name.
    const std::filesystem::path target(path);
    const std::filesystem::path parent = parent_directory(target);
    const std::string pattern = (parent / ".simucat-sii-XXXXXX").string();
    std::vector<char> writable(pattern.begin(), pattern.end());
    writable.push_back('\0');
    const int fd = ::mkstemp(writable.data());
    if (fd < 0) {
        error = std::string("cannot create temporary output: ") + std::strerror(errno);
        return false;
    }
    if (::fcntl(fd, F_SETFD, FD_CLOEXEC) < 0 || ::fchmod(fd, 0600) < 0) {
        error = std::string("cannot secure temporary output: ") + std::strerror(errno);
        ::close(fd);
        (void)::unlink(writable.data());
        return false;
    }
    std::size_t written = 0U;
    while (written < data.size()) {
        const ssize_t n = ::write(fd, data.data() + written, data.size() - written);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            error = std::string("cannot write temporary output: ") +
                    std::strerror(n < 0 ? errno : EIO);
            ::close(fd);
            (void)::unlink(writable.data());
            return false;
        }
        written += static_cast<std::size_t>(n);
    }
    if (::fsync(fd) != 0) {
        error = std::string("cannot fsync temporary output: ") + std::strerror(errno);
        ::close(fd);
        (void)::unlink(writable.data());
        return false;
    }
    if (::close(fd) != 0) {
        error = std::string("cannot close temporary output: ") + std::strerror(errno);
        (void)::unlink(writable.data());
        return false;
    }

    if (force) {
        if (::rename(writable.data(), path.c_str()) != 0) {
            error = std::string("cannot publish output: ") + std::strerror(errno);
            (void)::unlink(writable.data());
            return false;
        }
    } else {
        if (::link(writable.data(), path.c_str()) != 0) {
            error = std::string("cannot publish output: ") + std::strerror(errno);
            (void)::unlink(writable.data());
            return false;
        }
        // The destination is published now.  Temp cleanup and durability are
        // best-effort warnings and must never turn this into a reported
        // publication failure that invites a destructive retry.
        if (::unlink(writable.data()) != 0 && errno != ENOENT) {
            add_warning(std::string("output published but temporary file cleanup failed: ") +
                        std::strerror(errno));
        }
    }
    std::string sync_detail;
    if (!fsync_parent_directory(target, sync_detail)) {
        add_warning("output published but directory fsync failed: " + sync_detail);
    }
    return true;
}

bool parse_ipv4_literal(const std::string& text, in_addr& address) {
    return !text.empty() && ::inet_pton(AF_INET, text.c_str(), &address) == 1;
}

bool same_existing_file(const std::string& a, const std::string& b) {
    std::error_code ec;
    return std::filesystem::exists(a, ec) && !ec &&
           std::filesystem::exists(b, ec) && !ec &&
           std::filesystem::equivalent(a, b, ec) && !ec;
}

bool pcap_collides_with_topology_inputs(const std::string& topo_path,
                                        const simucat::sim::TopologyConfig& config,
                                        const std::string& pcap_path) {
    if (pcap_path.empty()) return false;
    if (same_existing_file(topo_path, pcap_path)) return true;
    for (const auto& slave : config.slaves) {
        if (!slave.esi_path.empty() && same_existing_file(slave.esi_path, pcap_path)) {
            return true;
        }
    }
    return false;
}

bool is_ipv4_loopback(const in_addr& address) {
    return (ntohl(address.s_addr) & 0xFF000000U) == 0x7F000000U;
}

std::optional<uint64_t> parse_u64_strict(const std::string& s, uint64_t min_val, uint64_t max_val) {
    // CLI numeric options are decimal.  Base 0 accepted leading-zero values as
    // octal (e.g. --alias 0101 became 65 and --step 020000 became 8192), a
    // surprising and potentially unsafe interpretation for real hardware.
    if (s.empty()) return std::nullopt;
    uint64_t v = 0U;
    const char* begin = s.data();
    const char* end = begin + s.size();
    const auto [ptr, ec] = std::from_chars(begin, end, v, 10);
    if (ec != std::errc{} || ptr != end || v < min_val || v > max_val) return std::nullopt;
    return v;
}

std::optional<std::filesystem::path> current_executable_path() {
    std::error_code ec;
#if defined(__linux__)
    const std::filesystem::path path = std::filesystem::read_symlink("/proc/self/exe", ec);
    if (!ec && !path.empty()) return path;
#elif defined(__APPLE__)
    uint32_t size = 0U;
    (void)_NSGetExecutablePath(nullptr, &size);
    if (size == 0U) return std::nullopt;
    std::vector<char> buffer(size, '\0');
    if (_NSGetExecutablePath(buffer.data(), &size) != 0) return std::nullopt;
    const std::filesystem::path path(buffer.data());
    const std::filesystem::path canonical = std::filesystem::weakly_canonical(path, ec);
    if (!ec && !canonical.empty()) return canonical;
    return path;
#else
    (void)ec;
#endif
    return std::nullopt;
}

std::string default_topology_path() {
    // Security order: explicit environment override, executable-adjacent
    // installation data, configure-time install prefix, then the current
    // working directory.  A privileged service must not prefer a cwd file
    // over its own installed topology.
    if (const char* override_path = std::getenv("SIMUCAT_TOPOLOGY")) {
        if (*override_path != '\0') return override_path;
    }
    const std::filesystem::path relative = "devices/topologies/lexium18me_3axis_csp.yaml";
    const std::filesystem::path tail = "share/simucat/devices/topologies/lexium18me_3axis_csp.yaml";
    std::error_code ec;
    if (const auto executable = current_executable_path(); executable.has_value()) {
        const std::filesystem::path exe_dir = executable->parent_path();
        const std::filesystem::path beside_exe = exe_dir / tail;
        if (std::filesystem::is_regular_file(beside_exe, ec)) return beside_exe.string();
        const std::filesystem::path prefix =
            exe_dir.parent_path() / tail;  // <prefix>/bin/simucat -> <prefix>/share/...
        if (std::filesystem::is_regular_file(prefix, ec)) return prefix.string();
    }
#ifdef SIMUCAT_INSTALL_DATADIR
    const std::filesystem::path installed =
        std::filesystem::path(SIMUCAT_INSTALL_DATADIR) / "devices/topologies/lexium18me_3axis_csp.yaml";
    if (std::filesystem::is_regular_file(installed, ec)) return installed.string();
#endif
    if (std::filesystem::is_regular_file(relative, ec)) return relative.string();
    return relative.string();
}

bool private_directory_candidate(const std::filesystem::path& path) {
    struct stat st{};
    if (::lstat(path.c_str(), &st) != 0 || !S_ISDIR(st.st_mode) ||
        st.st_uid != ::geteuid() || (st.st_mode & 0077U) != 0U) {
        return false;
    }
    return ::access(path.c_str(), W_OK | X_OK) == 0;
}

bool ensure_private_fallback_directory(const std::filesystem::path& dir, std::string& error) {
    struct stat st{};
    if (::lstat(dir.c_str(), &st) == 0) {
        if (!S_ISDIR(st.st_mode) || st.st_uid != ::geteuid()) {
            error = "fallback runtime path is not a private directory owned by the current user";
            return false;
        }
        if ((st.st_mode & 0077U) != 0U) {
            if (::chmod(dir.c_str(), 0700) != 0) {
                error = "cannot restrict fallback runtime directory: " +
                        std::string(std::strerror(errno));
                return false;
            }
        }
        return true;
    }
    if (errno != ENOENT) {
        error = "cannot inspect fallback runtime directory: " + std::string(std::strerror(errno));
        return false;
    }
    if (::mkdir(dir.c_str(), 0700) != 0 && errno != EEXIST) {
        error = "cannot create fallback runtime directory: " + std::string(std::strerror(errno));
        return false;
    }
    if (::lstat(dir.c_str(), &st) != 0 || !S_ISDIR(st.st_mode) ||
        st.st_uid != ::geteuid() || (st.st_mode & 0077U) != 0U) {
        error = "fallback runtime directory is not private and owned by the current user";
        return false;
    }
    return true;
}

std::string default_unix_socket_path(std::string& error) {
    const auto try_existing = [](const std::filesystem::path& dir, std::string& out) {
        if (!private_directory_candidate(dir)) return false;
        out = (dir / "simucat.sock").string();
        return true;
    };

    if (const char* xdg = std::getenv("XDG_RUNTIME_DIR"); xdg != nullptr && *xdg != '\0') {
        std::string result;
        if (try_existing(xdg, result)) return result;
    }
    const std::filesystem::path run_user =
        std::filesystem::path("/run/user") / std::to_string(static_cast<unsigned long>(::geteuid()));
    std::string result;
    if (try_existing(run_user, result)) return result;

    const char* tmpdir = std::getenv("TMPDIR");
    const std::filesystem::path base =
        (tmpdir != nullptr && *tmpdir != '\0') ? std::filesystem::path(tmpdir) : std::filesystem::path("/tmp");
    const std::filesystem::path fallback =
        base / ("simucat-" + std::to_string(static_cast<unsigned long>(::geteuid())));
    if (!ensure_private_fallback_directory(fallback, error)) return {};
    return (fallback / "simucat.sock").string();
}

void print_command_usage(const std::string& command) {
    if (command == "inspect-esi") {
        std::cout << "Usage: simucat inspect-esi --esi <file.xml> [--require-phase1]\n";
    } else if (command == "sii-compile") {
        std::cout << "Usage: simucat sii-compile --esi <file.xml> --out <file.bin>\n"
                  << "                            [--alias <0..65535>] [--device <name>] [--force]\n";
    } else if (command == "demo-lexium3") {
        std::cout << "Usage: simucat demo-lexium3 [--topology <yaml>] [--pcap <file.pcap>]\n"
                  << "                              [--cycles <50..500>] [--force]\n"
                  << "                              [--pcap-max-bytes <N>|0]\n"
                  << "  pcap: N byte quota stops appending but keeps the service alive and saves a valid prefix; 0=unlimited\n";
    } else if (command == "run") {
        std::cout << "Usage: simucat run --topology <yaml> [--transport udp|unix|tap|veth]\n"
                  << "                 [--pcap <file.pcap>] [--force] [--pcap-max-bytes <N>|0]\n"
                  << "  udp:  [--bind <ipv4>] [--port <1..65535>]\n"
                  << "        [--peer-ip <ipv4> --peer-port <1..65535>]\n"
                  << "        [--allow-unauthenticated]\n"
                  << "        (without a fixed peer, or for any bind outside 127/8, the explicit\n"
                  << "         --allow-unauthenticated opt-in is required; discovery is unauthenticated)\n"
                  << "  unix: [--socket <path>] (default: $XDG_RUNTIME_DIR/simucat.sock,\n"
                  << "         /run/user/<uid>/simucat.sock, or a private per-user fallback)\n"
                  << "  tap|veth: [--interface <ifname>]\n"
                  << "  pcap: [--pcap <file>] [--pcap-max-bytes <N>|0] (default 256 MiB; 0=unlimited;\n"
                  << "        reaching the quota stops capture without stopping the service)\n";
    }
}

void print_usage() {
    std::cout
        << "SimuCAT v" << SIMUCAT_VERSION << " - Open-Source EtherCAT Virtual Bus Engine (Phase 1)\n"
        << "Usage:\n"
        << "  simucat demo-lexium3 [--topology <yaml>] [--pcap <file.pcap>] [--cycles <N>] [--force]\n"
        << "                      [--pcap-max-bytes <N>|0]\n"
        << "  simucat run --topology <yaml> [--transport udp|unix|tap|veth]\n"
        << "              [--bind <ipv4>] [--port <port>] [--peer-ip <ipv4> --peer-port <port>]\n"
        << "              [--allow-unauthenticated] [--socket <path>] [--interface <ifname>]\n"
        << "              [--pcap <file.pcap>] [--force] [--pcap-max-bytes <N>|0]\n"
        << "  simucat sii-compile --esi <file.xml> --out <file.bin> [--alias <N>] [--device <name>] [--force]\n"
        << "  simucat inspect-esi --esi <file.xml> [--require-phase1]\n"
        << "  simucat --version\n"
        << "  simucat <command> --help\n";
}

int cmd_inspect_esi(const std::string& esi_path, bool require_phase1) {
    auto res = simucat::esi::parse_esi_file(esi_path);
    if (!res.ok) {
        std::cerr << "Error: " << safe_for_terminal(res.error) << "\n";
        return 1;
    }
    std::cout << "Vendor: 0x" << std::hex << std::setw(8) << std::setfill('0') << res.file.vendor.id
              << std::dec << " (" << safe_for_terminal(res.file.vendor.name) << ")\n";
    bool phase1_capable = true;
    for (const auto& d : res.file.devices) {
        const std::string capability = simucat::esi::phase1_device_error(d);
        if (!capability.empty()) phase1_capable = false;
        std::cout << "Device: " << safe_for_terminal(d.name) << " (" << safe_for_terminal(d.type_name) << ")\n"
                  << "  ProductCode=0x" << std::hex << d.product_code
                  << " Revision=0x" << d.revision_no << std::dec
                  << " Physics=" << safe_for_terminal(d.physics) << " Profile=" << d.profile_no << "\n"
                  << "  SMs=" << d.sync_managers.size()
                  << " FMMUs=" << d.fmmus.size()
                  << " RxPDOs=" << d.rx_pdos.size()
                  << " TxPDOs=" << d.tx_pdos.size()
                  << " DcOpModes=" << d.dc_op_modes.size()
                  << " Objects=" << d.objects.size() << "\n"
                  << "  Phase1Capable=" << (capability.empty() ? "yes" : "no") << "\n";
        if (!capability.empty()) {
            std::cout << "  Phase1Reason=" << safe_for_terminal(capability) << "\n";
            if (require_phase1) {
                std::cerr << "Error: device is not Phase 1 capable: "
                          << safe_for_terminal(capability) << "\n";
            }
        }
    }
    if (require_phase1 && !phase1_capable) return 1;
    return 0;
}

int cmd_sii_compile(const std::string& esi_path, const std::string& out_path, uint16_t alias,
                    const std::string& device_name, bool force_output) {
    if (same_existing_file(esi_path, out_path)) {
        std::cerr << "--out must not resolve to the input ESI file\n";
        return 1;
    }
    auto res = simucat::esi::parse_esi_file(esi_path);
    if (!res.ok || res.file.devices.empty()) {
        std::cerr << "Error parsing ESI: " << safe_for_terminal(res.error) << "\n";
        return 1;
    }
    const simucat::esi::EsiDevice* selected = nullptr;
    if (!device_name.empty()) {
        selected = res.file.find_device_by_name(device_name);
        if (!selected) {
            std::cerr << "Error: ESI device '" << safe_for_terminal(device_name) << "' was not found\n";
            return 1;
        }
    } else if (res.file.devices.size() == 1U) {
        selected = &res.file.devices.front();
    } else {
        std::cerr << "Error: ESI contains " << res.file.devices.size()
                  << " devices; select one with --device <name>\n";
        return 1;
    }
    if (const std::string capability = simucat::esi::phase1_device_error(*selected);
        !capability.empty()) {
        std::cerr << "Error: ESI device is not Phase 1 capable: "
                  << safe_for_terminal(capability) << "\n";
        return 1;
    }
    simucat::sii::SiiCompileOptions opts;
    opts.station_alias = alias;
    auto compiled = simucat::sii::SiiCompiler::compile_checked(*selected, opts);
    if (!compiled.ok) {
        std::cerr << "Error compiling SII: " << safe_for_terminal(compiled.error) << "\n";
        return 1;
    }
    const auto& bin = compiled.image;
    auto summary = simucat::sii::SiiCompiler::parse(bin);
    if (!summary.valid) {
        std::cerr << "Error: generated SII failed validation: "
                  << safe_for_terminal(summary.error) << "\n";
        return 1;
    }

    std::string write_error;
    std::string write_warning;
    if (!write_binary_atomic(out_path, bin, force_output, write_error, write_warning)) {
        std::cerr << "Error writing output file: " << safe_for_terminal(out_path)
                  << ": " << safe_for_terminal(write_error) << "\n";
        return 1;
    }
    if (!write_warning.empty()) {
        std::cerr << "[SimuCAT] Warning: " << safe_for_terminal(write_warning) << "\n";
    }
    std::cout << "Compiled SII image -> " << safe_for_terminal(out_path)
              << " (" << bin.size() << " bytes)\n"
              << "  CRC-8: 0x" << std::hex << static_cast<int>(summary.stored_crc)
              << " (" << (summary.crc_ok ? "OK" : "MISMATCH") << ")" << std::dec << "\n"
              << "  Device: " << safe_for_terminal(summary.device_name)
              << " | Strings=" << summary.strings.size()
              << " | SMs=" << summary.sync_managers.size()
              << " | RxPDOs=" << summary.rx_pdos.size()
              << " | TxPDOs=" << summary.tx_pdos.size() << "\n";
    return summary.crc_ok ? 0 : 1;
}

int cmd_demo_lexium3(const std::string& topo_path, const std::string& pcap_path,
                     int motion_cycles, bool force_pcap, uint64_t pcap_max_bytes) {
    using namespace simucat;
    reset_signal_state();
    if (!install_signal_handlers()) {
        std::cerr << "Failed to install signal handlers: " << std::strerror(errno) << "\n";
        return 1;
    }

    auto loaded = sim::TopologyLoader::parse_file(topo_path);
    if (!loaded.ok) {
        std::cerr << "Failed to parse topology: " << safe_for_terminal(loaded.error) << "\n";
        return 1;
    }
    if (pcap_collides_with_topology_inputs(topo_path, loaded.config, pcap_path)) {
        std::cerr << "--pcap must not resolve to the topology or any referenced ESI input\n";
        return 1;
    }

    // A deterministic virtual clock still needs a Unix-epoch starting point so
    // demo captures have realistic libpcap timestamps rather than 1970.
    const int64_t wall_epoch_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    sim::VirtualStepClock clock(wall_epoch_ns > 0
                                    ? static_cast<uint64_t>(wall_epoch_ns)
                                    : 1'000'000'000ULL);
    proto::PcapRecorder recorder;                   // Outlives TopologyGraph safely
    sim::TopologyGraph bus(clock);

    std::string err;
    if (!sim::TopologyLoader::build_bus(loaded.config, bus, err)) {
        std::cerr << "Failed to build bus: " << safe_for_terminal(err) << "\n";
        return 1;
    }

    // Open output only after topology/ESI validation and bus construction.
    if (!pcap_path.empty() &&
        !recorder.open_atomic(pcap_path, false, force_pcap, pcap_max_bytes)) {
        std::cerr << "Failed to open pcap file: " << safe_for_terminal(pcap_path)
                  << " (" << safe_for_terminal(recorder.last_error()) << ")\n";
        return 1;
    }
    if (recorder.is_open()) bus.set_pcap_recorder(&recorder);
    PcapAbortGuard pcap_guard{recorder.is_open() ? &recorder : nullptr};

    sim::LockstepTransport transport([&](std::span<uint8_t> frame) { bus.process_frame(frame); });
    sim::MiniMaster master(transport);

    // 1. Scan & address assignment
    const uint16_t count = master.scan_bus();
    if (count != 3U) {
        std::cerr << "Expected 3 slaves, found " << count << "\n";
        return 1;
    }
    if (!master.assign_station_addresses(count, 0x1001U)) {
        std::cerr << "Address assignment failed\n";
        return 1;
    }

    const std::vector<uint16_t> addrs = {0x1001U, 0x1002U, 0x1003U};
    std::cout << "[SimuCAT] Discovered " << count << " slaves on virtual bus ("
              << safe_for_terminal(loaded.config.name) << ")\n";

    // 2. Read SII identity & transition INIT -> PREOP
    for (std::size_t i = 0; i < addrs.size(); ++i) {
        auto id = master.read_sii_identity(addrs[i]);
        if (!id) {
            std::cerr << "Failed SII read on slave " << i << "\n";
            return 1;
        }
        std::cout << "  Slave " << i << " (0x" << std::hex << addrs[i]
                  << "): Vendor=0x" << id->vendor_id
                  << " Product=0x" << id->product_code
                  << " Serial=" << std::dec << id->serial_no << "\n";
        if (!master.request_al_state(addrs[i], sim::AlState::PreOp)) {
            std::cerr << "Failed INIT -> PREOP on slave " << i << "\n";
            return 1;
        }
    }

    // 3. Verify CoE SDO in PREOP, then configure FMMUs for the factory PDOs.
    // LXM18ME factory mapping: RxPDO 1701h = 12 bytes, TxPDO 1B01h = 28 bytes.
    // Logical process image: 3 * 12B outputs, then 3 * 28B inputs.
    constexpr uint32_t kRxBytesPerAxis = 12U;
    constexpr uint32_t kTxBytesPerAxis = 28U;
    constexpr uint32_t kRxBase = 0x00000000U;
    constexpr uint32_t kTxBase = kRxBytesPerAxis * 3U;
    std::vector<uint8_t> image(kTxBase + kTxBytesPerAxis * 3U, 0U);

    for (std::size_t i = 0; i < addrs.size(); ++i) {
        auto dev_name = master.sdo_upload(addrs[i], 0x1008U, 0U);
        if (!dev_name.ok) {
            std::cerr << "CoE SDO upload 0x1008 failed on slave " << i << "\n";
            return 1;
        }
        auto rx_assign = master.sdo_upload(addrs[i], 0x1C12U, 1U);
        auto tx_assign = master.sdo_upload(addrs[i], 0x1C13U, 1U);
        if (!rx_assign.ok || rx_assign.data.size() != 2U || !tx_assign.ok || tx_assign.data.size() != 2U ||
            proto::read_u16_le(rx_assign.data.data()) != 0x1701U ||
            proto::read_u16_le(tx_assign.data.data()) != 0x1B01U) {
            std::cerr << "Unexpected factory PDO assignment on slave " << i << "\n";
            return 1;
        }
        // The factory RxPDO has no mode field; select CSP through SDO.
        const std::array<uint8_t, 1> csp_mode = {8U};
        if (!master.sdo_download(addrs[i], 0x6060U, 0U, csp_mode).ok) {
            std::cerr << "Setting CSP mode failed on slave " << i << "\n";
            return 1;
        }

        sim::FmmuEntry f_out{};
        f_out.logical_start_addr = kRxBase + static_cast<uint32_t>(i) * kRxBytesPerAxis;
        f_out.length = kRxBytesPerAxis;
        f_out.logical_start_bit = 0U;
        f_out.logical_stop_bit = 7U;
        f_out.physical_start_addr = 0x1800U;
        f_out.physical_start_bit = 0U;
        f_out.type = 0x02U;  // Write
        f_out.activate = 0x01U;

        sim::FmmuEntry f_in{};
        f_in.logical_start_addr = kTxBase + static_cast<uint32_t>(i) * kTxBytesPerAxis;
        f_in.length = kTxBytesPerAxis;
        f_in.logical_start_bit = 0U;
        f_in.logical_stop_bit = 7U;
        f_in.physical_start_addr = 0x1C00U;
        f_in.physical_start_bit = 0U;
        f_in.type = 0x01U;  // Read
        f_in.activate = 0x01U;

        if (!master.configure_fmmu(addrs[i], 0U, f_out) || !master.configure_fmmu(addrs[i], 1U, f_in)) {
            std::cerr << "FMMU config failed on slave " << i << "\n";
            return 1;
        }
    }

    // 4. Configure DC SYNC0 (1 ms) & transition PREOP -> SAFEOP -> OP
    const uint32_t cycle_ns = loaded.config.cycle_time_us * 1000U;
    if (!master.configure_dc_chain(addrs, cycle_ns, 2'000'000ULL)) {
        std::cerr << "DC chain configuration failed\n";
        return 1;
    }

    for (uint16_t a : addrs) {
        if (!master.request_al_state(a, sim::AlState::SafeOp)) {
            std::cerr << "PREOP -> SAFEOP failed on 0x" << std::hex << a << std::dec << "\n";
            return 1;
        }
        if (!master.request_al_state(a, sim::AlState::Op)) {
            std::cerr << "SAFEOP -> OP failed on 0x" << std::hex << a << std::dec << "\n";
            return 1;
        }
    }

    // Advance virtual clock to mid-cycle before first SYNC0 (500 us phase shift, standard EtherCAT DC practice)
    clock.advance_ns(2'500'000ULL);

    // 5. Run CiA 402 enable sequence + synchronized 3-axis CSP trajectory
    auto set_axis_cmd = [&](std::size_t axis, uint16_t cw, int32_t target_pos) {
        uint8_t* p = image.data() + axis * kRxBytesPerAxis;
        std::fill(p, p + kRxBytesPerAxis, 0U);
        proto::write_u16_le(p + 0, cw);
        proto::write_i32_le(p + 2, target_pos);
    };
    auto axis_input = [&](std::size_t axis) -> const uint8_t* {
        return image.data() + kTxBase + axis * kTxBytesPerAxis;
    };
    auto get_axis_pos = [&](std::size_t axis) -> int32_t {
        return proto::read_i32_le(axis_input(axis) + 4);  // 1B01h maps 6064h at byte 4
    };
    auto get_axis_sw = [&](std::size_t axis) -> uint16_t {
        return proto::read_u16_le(axis_input(axis) + 2);  // 1B01h maps 6041h at byte 2
    };
    auto get_axis_error = [&](std::size_t axis) -> uint16_t {
        return proto::read_u16_le(axis_input(axis) + 0);  // 1B01h maps 603Fh at byte 0
    };
    auto get_axis_ferr = [&](std::size_t axis) -> int32_t {
        return proto::read_i32_le(axis_input(axis) + 10); // 1B01h maps 60F4h at byte 10
    };

    // The lead-in must cover the 50 ms Z-axis brake-release window.  At 1 ms
    // that is 60 cycles as before; at 125 us it must be 480 cycles.  Do not
    // keep a fixed 60-cycle lead-in when the cycle time is shorter.
    const uint64_t lead_cycles =
        std::max<uint64_t>(60ULL, (60'000'000ULL + cycle_ns - 1ULL) / cycle_ns);
    const int total_cycles = motion_cycles + static_cast<int>(lead_cycles);
    std::array<int32_t, 3> cmd_pos = {0, 0, 0};
    // The trajectory is a fixed velocity profile, not a fixed number of counts
    // per loop.  Accumulate velocity*time so legal 125 us and 250 us cycle
    // settings produce the same physical speed as 1 ms.  Short total motion
    // windows cannot reach the 1 ms profile's 60 Mcounts/s within the model's
    // acceleration limit, so scale the speed down to preserve tracking headroom.
    const double motion_seconds =
        static_cast<double>(motion_cycles) * static_cast<double>(cycle_ns) * 1e-9;
    double accel_limit = static_cast<double>(std::numeric_limits<double>::max());
    for (const auto& slave : loaded.config.slaves) {
        accel_limit = std::min(accel_limit, slave.servo_cfg.max_acceleration_cps2);
    }
    double speed_scale = 1.0;
    // Keep the documented 1 ms reference trajectory fixed: relaxation of a
    // user-supplied velocity/acceleration limit must still fail acceptance.
    // Only sub-ms legal cycles get a lower speed so the same 50-cycle run has
    // enough acceleration time to track within the fixed tolerance.
    if (cycle_ns < 1'000'000U && motion_seconds > 0.0 &&
        std::isfinite(accel_limit) && accel_limit > 0.0 && accel_limit < 1e100) {
        const double tracking_limit =
            0.8 * std::sqrt(2.0 * accel_limit * static_cast<double>(kDemoTrackingToleranceCounts));
        const double time_limit = 0.5 * accel_limit * motion_seconds;
        speed_scale = std::min({1.0, tracking_limit / 60'000'000.0,
                                time_limit / 60'000'000.0});
    }
    std::array<double, 3> trajectory_accum{0.0, 0.0, 0.0};

    for (int cyc = 0; cyc < total_cycles; ++cyc) {
        if (g_stop_requested.load(std::memory_order_acquire)) {
            std::cerr << "[SimuCAT] Demo interrupted by signal; discarding partial capture\n";
            return stopped_exit_status();
        }
        uint16_t cw = 0x000FU;
        if (cyc == 0) cw = 0x0006U;       // Shutdown
        else if (cyc == 1) cw = 0x0007U;  // Switch On
        else cw = 0x000FU;                // Enable Operation

        // After the brake release window, move 3 axes at distinct 23-bit encoder velocities
        if (static_cast<uint64_t>(cyc) >= lead_cycles) {
            // Stay comfortably inside the hardware-legal 60C5h acceleration
            // range (UINT32_MAX counts/s^2) so the reference trajectory is
            // followed without relying on an out-of-range YAML value.
            // At 1 ms these are 60000/30000/-15000 counts per cycle.
            trajectory_accum[0] += 60'000'000.0 * speed_scale * static_cast<double>(cycle_ns);
            trajectory_accum[1] += 30'000'000.0 * speed_scale * static_cast<double>(cycle_ns);
            trajectory_accum[2] -= 15'000'000.0 * speed_scale * static_cast<double>(cycle_ns);
            for (std::size_t a = 0; a < 3U; ++a) {
                cmd_pos[a] = static_cast<int32_t>(trajectory_accum[a] / 1'000'000'000.0);
            }
        }

        for (std::size_t a = 0; a < 3U; ++a) {
            set_axis_cmd(a, cw, cmd_pos[a]);
        }

        auto wkcs = master.cyclic_dc_lrw(addrs[0], kRxBase, image);
        if (!wkcs || wkcs->first != 3U || wkcs->second != 9U) {
            std::cerr << "Cyclic WKC mismatch at cycle " << cyc << "\n";
            return 1;
        }
        clock.advance_ns(cycle_ns);
        bus.step_now();
    }

    if (g_stop_requested.load(std::memory_order_acquire)) {
        std::cerr << "[SimuCAT] Demo interrupted by signal; discarding partial capture\n";
        return stopped_exit_status();
    }
    if (recorder.quota_reached()) {
        std::cout << "[SimuCAT] " << recorder.stop_reason()
                  << "; continuing without further capture\n";
    }

    // Read final feedback frame
    auto final_wkc = master.cyclic_dc_lrw(addrs[0], kRxBase, image);
    if (!final_wkc || final_wkc->first != 3U || final_wkc->second != 9U) {
        std::cerr << "Final process-data read failed\n";
        return 1;
    }

    std::cout << "[SimuCAT] Completed " << total_cycles << " DC SYNC0 cycles ("
              << (static_cast<double>(cycle_ns) / 1.0e6) << " ms):\n";
    bool ok = true;
    for (std::size_t a = 0; a < 3U; ++a) {
        const uint16_t sw = get_axis_sw(a);
        const uint16_t err_code = get_axis_error(a);
        const int32_t pos = get_axis_pos(a);
        const int32_t ferr = get_axis_ferr(a);
        const int64_t delta = static_cast<int64_t>(pos) - static_cast<int64_t>(cmd_pos[a]);
        const int64_t abs_ferr = ferr < 0 ? -static_cast<int64_t>(ferr) : static_cast<int64_t>(ferr);
        const auto* servo = dynamic_cast<const sim::Cia402ServoDevice*>(bus.slave(a).behavior.get());
        const bool brake_released = servo != nullptr && servo->brake_released();
        const bool sync_ok = bus.slave(a).esc.dc_state().sync0_count >= static_cast<uint64_t>(total_cycles);
        const bool telemetry_consistent =
            servo != nullptr && servo->actual_position() == pos && servo->following_error() == ferr;
        const int64_t moved = static_cast<int64_t>(pos) -
                              static_cast<int64_t>(loaded.config.slaves[a].servo_cfg.initial_position);
        const bool healthy = ((sw & 0x006FU) == 0x0027U) &&
                             ((sw & 0x1400U) == 0x1400U) &&
                             err_code == 0U && brake_released && sync_ok &&
                             telemetry_consistent && moved != 0 &&
                             delta >= -kDemoTrackingToleranceCounts &&
                             delta <= kDemoTrackingToleranceCounts &&
                             abs_ferr <= kDemoTrackingToleranceCounts;
        ok = ok && healthy;
        std::cout << "  Axis " << a << " (" << safe_for_terminal(bus.slave(a).name) << ")"
                  << " SW=0x" << std::hex << std::setw(4) << std::setfill('0') << sw << std::dec
                  << " Err=0x" << std::hex << std::setw(4) << std::setfill('0') << err_code << std::dec
                  << " Pos=" << pos << " counts (Cmd=" << cmd_pos[a] << ", FErr=" << ferr << ")"
                  << " SYNC0=" << bus.slave(a).esc.dc_state().sync0_count
                  << " DC_Delay=" << bus.slave(a).esc.dc_state().system_time_delay_ns << "ns\n";
    }

    if (g_stop_requested.load(std::memory_order_acquire)) {
        std::cerr << "[SimuCAT] Demo interrupted by signal; discarding partial capture\n";
        return stopped_exit_status();
    }
    if (bus.pcap_write_errors() != 0U) {
        std::cerr << "[SimuCAT] Demo failed: PCAP write failures: " << bus.pcap_write_errors() << "\n";
        return 1;
    }
    if (!ok) {
        std::cerr << "[SimuCAT] Demo failed: at least one axis is not in a healthy tracking state\n";
        return 1;
    }
    if (!pcap_path.empty() && recorder.packet_count() == 0U) {
        std::cerr << "[SimuCAT] Demo failed: --pcap produced no frames\n";
        return 1;
    }

    // Publish only after every acceptance check has passed.  On any earlier
    // return the guard aborts the private temporary file and leaves an
    // existing --force destination untouched.
    if (recorder.is_open()) {
        const bool pcap_closed = recorder.close();
        if (!pcap_closed) {
            std::cerr << "[SimuCAT] Demo failed: PCAP finalization failed: "
                      << recorder.last_error() << "\n";
            return 1;
        }
        pcap_guard.recorder = nullptr;
        const std::string pcap_warning = recorder.last_warning();
        if (!pcap_warning.empty()) {
            std::cerr << "[SimuCAT] Warning: PCAP published with post-publication warning: "
                      << safe_for_terminal(pcap_warning) << "\n";
        }
        std::cout << "[SimuCAT] Recorded " << recorder.packet_count() << " packets ("
                  << recorder.byte_count() << " bytes) -> " << safe_for_terminal(pcap_path) << "\n";
        if (recorder.quota_reached()) {
            std::cout << "[SimuCAT] Capture stopped cleanly at the byte quota; the saved prefix is valid.\n";
        }
    }
    return 0;
}

class ServingTransport final : public sim::ITransport {
public:
    explicit ServingTransport(sim::ITransport& inner) : inner_(inner) {}

    void watch_capture(proto::PcapRecorder* recorder) { quota_recorder_ = recorder; }
    [[nodiscard]] bool quota_announced() const noexcept { return quota_announced_; }

    bool send_frame(std::span<const uint8_t> frame) override {
        announce_quota();
        if (!inner_.send_frame(frame)) {
            std::string detail = inner_.last_error();
            if (detail.empty()) detail = "send_frame returned false";
            set_last_error("send_frame failed: " + detail,
                           inner_.last_errno() != 0 ? inner_.last_errno() : EIO);
            inner_.close();
            return false;
        }
        ++tx_frames_;
        std::vector<uint8_t> parsed_frame(frame.begin(), frame.end());
        if (auto view = proto::FrameView::parse(parsed_frame); view.has_value()) {
            uint64_t wkc = 0U;
            const std::size_t datagrams = view->datagram_count();
            for (std::size_t i = 0U; i < datagrams; ++i) {
                const auto datagram = view->datagram_at(i);
                if (datagram.has_value()) wkc += datagram->wkc();
            }
            last_tx_wkc_ = wkc;
            tx_wkc_sum_ += wkc;
            tx_datagrams_ += datagrams;
        }
        return true;
    }

    std::optional<std::size_t> recv_frame(std::span<uint8_t> buffer, int timeout_ms) override {
        announce_quota();
        const auto received = inner_.recv_frame(buffer, timeout_ms);
        if (!received.has_value()) {
            const std::string detail = inner_.last_error();
            if (!detail.empty()) {
                // An oversized datagram is a dropped packet, not a dead
                // transport.  Log it (once) and keep serving other frames;
                // actual socket/poll errors still fail the service below.
                if (inner_.last_errno() == EMSGSIZE) {
                    ++dropped_oversize_;
                    if (!oversize_warned_) {
                        oversize_warned_ = true;
                        std::cerr << "[SimuCAT] Warning: dropped oversized transport frame: "
                                  << safe_for_terminal(detail) << "\n";
                    }
                    inner_.clear_last_error();
                    return std::nullopt;
                }
                set_last_error("recv_frame failed: " + detail,
                               inner_.last_errno() != 0 ? inner_.last_errno() : EIO);
                inner_.close();
            }
            return std::nullopt;
        }
        if (*received > proto::kMaxEthFrameSize) {
            ++dropped_oversize_;
            if (!oversize_warned_) {
                oversize_warned_ = true;
                std::cerr << "[SimuCAT] Warning: dropped oversized transport frame (>"
                          << proto::kMaxEthFrameSize << " bytes)\n";
            }
            return std::nullopt;
        }
        ++rx_frames_;
        return received;
    }

    void close() override { inner_.close(); }
    [[nodiscard]] bool is_open() const noexcept override { return inner_.is_open(); }
    [[nodiscard]] std::string description() const override { return inner_.description(); }

    [[nodiscard]] uint64_t rx_frames() const noexcept { return rx_frames_; }
    [[nodiscard]] uint64_t tx_frames() const noexcept { return tx_frames_; }
    [[nodiscard]] uint64_t tx_datagrams() const noexcept { return tx_datagrams_; }
    [[nodiscard]] uint64_t tx_wkc_sum() const noexcept { return tx_wkc_sum_; }
    [[nodiscard]] uint64_t last_tx_wkc() const noexcept { return last_tx_wkc_; }
    [[nodiscard]] uint64_t dropped_oversize() const noexcept { return dropped_oversize_; }

private:
    void announce_quota() {
        if (quota_recorder_ != nullptr && !quota_announced_ &&
            quota_recorder_->quota_reached()) {
            quota_announced_ = true;
            std::cerr << "[SimuCAT] " << quota_recorder_->stop_reason()
                      << "; continuing service without further capture\n" << std::flush;
        }
    }

    sim::ITransport& inner_;
    proto::PcapRecorder* quota_recorder_ = nullptr;
    bool quota_announced_ = false;
    uint64_t rx_frames_ = 0U;
    uint64_t tx_frames_ = 0U;
    uint64_t tx_datagrams_ = 0U;
    uint64_t tx_wkc_sum_ = 0U;
    uint64_t last_tx_wkc_ = 0U;
    uint64_t dropped_oversize_ = 0U;
    bool oversize_warned_ = false;
};

int cmd_run(const std::string& topo_path,
            const std::string& transport_kind,
            const std::string& bind_ip,
            uint16_t udp_port,
            const std::string& socket_path,
            const std::string& ifname,
            const std::string& pcap_path,
            bool force_pcap,
            const std::string& peer_ip,
            uint16_t peer_port,
            bool allow_unauthenticated,
            uint64_t pcap_max_bytes) {
    using namespace simucat;
    reset_signal_state();
    if (!install_signal_handlers()) {
        std::cerr << "Failed to install signal handlers: " << std::strerror(errno) << "\n";
        return 1;
    }

    auto loaded = sim::TopologyLoader::parse_file(topo_path);
    if (!loaded.ok) {
        std::cerr << "Failed to parse topology: " << safe_for_terminal(loaded.error) << "\n";
        return 1;
    }
    if (pcap_collides_with_topology_inputs(topo_path, loaded.config, pcap_path)) {
        std::cerr << "--pcap must not resolve to the topology or any referenced ESI input\n";
        return 1;
    }

    sim::RealTimeClock clock;
    proto::PcapRecorder recorder;  // Outlives TopologyGraph safely
    sim::TopologyGraph bus(clock);

    std::string err;
    if (!sim::TopologyLoader::build_bus(loaded.config, bus, err)) {
        std::cerr << "Failed to build bus: " << safe_for_terminal(err) << "\n";
        return 1;
    }

    std::unique_ptr<sim::ITransport> transport;
    if (transport_kind == "udp") {
        auto udp = std::make_unique<sim::UdpTransport>();
        if (!udp->open(bind_ip, udp_port, peer_ip, peer_port, true, allow_unauthenticated)) {
            std::cerr << "Failed to open UDP transport on " << safe_for_terminal(bind_ip)
                      << ":" << udp_port << ": " << safe_for_terminal(udp->last_error())
                      << errno_detail(udp->last_errno()) << "\n";
            return 1;
        }
        transport = std::move(udp);
    } else if (transport_kind == "unix") {
        auto ux = std::make_unique<sim::UnixSocketTransport>();
        if (!ux->open(socket_path)) {
            std::cerr << "Failed to open Unix socket '" << safe_for_terminal(socket_path)
                      << "': " << safe_for_terminal(ux->last_error())
                      << errno_detail(ux->last_errno()) << "\n";
            return 1;
        }
        transport = std::move(ux);
    }
#ifdef __linux__
    else if (transport_kind == "tap") {
        auto tap = std::make_unique<sim::TapTransport>();
        if (!tap->open(ifname)) {
            std::cerr << "Failed to open TAP interface '" << safe_for_terminal(ifname)
                      << "': " << safe_for_terminal(tap->last_error())
                      << errno_detail(tap->last_errno()) << "\n";
            return 1;
        }
        transport = std::move(tap);
    } else if (transport_kind == "veth") {
        auto veth = std::make_unique<sim::VethRawTransport>();
        if (!veth->open(ifname)) {
            std::cerr << "Failed to open veth AF_PACKET interface '"
                      << safe_for_terminal(ifname) << "': "
                      << safe_for_terminal(veth->last_error())
                      << errno_detail(veth->last_errno()) << "\n";
            return 1;
        }
        transport = std::move(veth);
    }
#endif
    else {
        std::cerr << "Unsupported transport on this platform: "
                  << safe_for_terminal(transport_kind) << "\n";
        return 1;
    }

    // Bind/open the transport first, then create the capture.  Invalid
    // topology, ESI, transport arguments or address conflicts must never
    // truncate or replace an existing capture file.
    if (!pcap_path.empty()) {
        if (!recorder.open_atomic(pcap_path, true, force_pcap, pcap_max_bytes)) {
            std::cerr << "Failed to open pcap: " << safe_for_terminal(pcap_path)
                      << " (" << safe_for_terminal(recorder.last_error()) << ")\n";
            transport->close();
            return 1;
        }
        bus.set_pcap_recorder(&recorder);
    }

    if (transport_kind == "udp" && allow_unauthenticated) {
        if (peer_ip.empty()) {
            std::cerr << "[SimuCAT] WARNING: unauthenticated UDP discovery enabled; "
                         "the first sender is permanently pinned and is not authenticated. "
                         "Use only on loopback or an isolated trusted network.\n";
        } else {
            std::cerr << "[SimuCAT] WARNING: --allow-unauthenticated permits UDP traffic "
                         "without authentication; the fixed peer is filtered by source only.\n";
        }
        std::cerr << std::flush;
    }

    const std::string initial_transport_description = transport->description();
    std::cout << "[SimuCAT] Serving " << bus.slave_count() << " slaves on "
              << safe_for_terminal(initial_transport_description) << " (Ctrl+C to stop)...\n";
    if (recorder.is_open()) {
        std::cout << "[SimuCAT] PCAP capture: " << safe_for_terminal(pcap_path)
                  << " (max_bytes=" << pcap_max_bytes
                  << (pcap_max_bytes == 0 ? ", unlimited" : "") << ")\n";
    } else {
        std::cout << "[SimuCAT] PCAP capture: disabled\n";
    }
    std::cout << std::flush;

    ServingTransport serving(*transport);
    if (recorder.is_open()) serving.watch_capture(&recorder);
    bus.serve_transport(serving, g_stop_requested, 1);

    const int received_signal = g_signal_number.load(std::memory_order_relaxed);
    if (received_signal != 0) {
        std::cout << "[SimuCAT] Received signal " << received_signal
                  << "; shutting down and finalizing outputs.\n";
    }

    bool pcap_closed = true;
    if (recorder.is_open()) {
        if (recorder.quota_reached()) {
            std::cout << "[SimuCAT] " << recorder.stop_reason() << "\n"
                      << "[SimuCAT] Saving the complete valid prefix before shutdown.\n";
        }
        pcap_closed = recorder.close();
        if (!pcap_closed) {
            std::cerr << "[SimuCAT] PCAP finalization failed: "
                      << safe_for_terminal(recorder.last_error()) << "\n";
        }
        const std::string pcap_warning = recorder.last_warning();
        if (!pcap_warning.empty()) {
            std::cerr << "[SimuCAT] Warning: PCAP published with post-publication warning: "
                      << safe_for_terminal(pcap_warning) << "\n";
        }
    }

    bool failed = false;
    const std::string transport_error = serving.last_error();
    if (!transport_error.empty()) {
        std::cerr << "[SimuCAT] Transport error: " << safe_for_terminal(transport_error)
                  << errno_detail(serving.last_errno()) << "\n";
        failed = true;
    } else if (received_signal == 0 && !transport->is_open()) {
        std::cerr << "[SimuCAT] Transport closed unexpectedly without an error\n";
        failed = true;
    }
    if (bus.pcap_write_errors() != 0U) {
        std::cerr << "[SimuCAT] PCAP write failures: " << bus.pcap_write_errors() << "\n";
        failed = true;
    }
    if (!pcap_closed) failed = true;

    const std::string final_transport_description =
        transport->is_open() ? transport->description() : initial_transport_description;
    std::cout << "[SimuCAT] Stopped: transport="
              << safe_for_terminal(final_transport_description)
              << " processed=" << bus.frames_processed()
              << " rx_frames=" << serving.rx_frames()
              << " tx_frames=" << serving.tx_frames()
              << " tx_datagrams=" << serving.tx_datagrams()
              << " tx_wkc_sum=" << serving.tx_wkc_sum()
              << " last_tx_wkc=" << serving.last_tx_wkc()
              << " dropped_oversize=" << serving.dropped_oversize();
    if (!pcap_path.empty()) {
        std::cout << " pcap_packets=" << recorder.packet_count()
                  << " pcap_bytes=" << recorder.byte_count();
    }
    std::cout << "\n" << std::flush;

    if (failed) return 1;
    return stopped_exit_status();
}

}  // namespace

int main(int argc, char** argv) {
    constexpr int kUsageError = 2;
    if (argc < 2) {
        print_usage();
        return kUsageError;
    }
    const std::string subcmd = argv[1];
    if (subcmd == "--help" || subcmd == "-h") {
        if (argc != 2) {
            std::cerr << "Unexpected argument after " << safe_for_terminal(subcmd) << "\n";
            return kUsageError;
        }
        print_usage();
        return 0;
    }
    if (subcmd == "--version" || subcmd == "-V") {
        if (argc != 2) {
            std::cerr << "--version does not accept extra arguments\n";
            return kUsageError;
        }
        std::cout << "SimuCAT " << SIMUCAT_VERSION << "\n";
        return 0;
    }
    if (subcmd != "inspect-esi" && subcmd != "sii-compile" &&
        subcmd != "demo-lexium3" && subcmd != "run") {
        std::cerr << "Unknown command: " << safe_for_terminal(subcmd) << "\n";
        print_usage();
        return kUsageError;
    }
    if (argc == 3 && (std::string(argv[2]) == "--help" || std::string(argv[2]) == "-h")) {
        print_command_usage(subcmd);
        return 0;
    }

    std::map<std::string, std::string> options;
    for (int i = 2; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg.size() < 3U || arg.rfind("--", 0) != 0) {
            std::cerr << "Unexpected argument: " << safe_for_terminal(arg) << "\n";
            return kUsageError;
        }
        std::string name = arg;
        std::string value;
        const auto eq = arg.find('=');
        const auto is_boolean_option = [](const std::string& option) {
            return option == "--force" || option == "--allow-unauthenticated" ||
                   option == "--require-phase1";
        };
        const bool is_boolean_flag = is_boolean_option(arg);
        if (eq != std::string::npos) {
            name = arg.substr(0, eq);
            value = arg.substr(eq + 1);
            if (is_boolean_option(name)) {
                std::cerr << safe_for_terminal(name) << " does not take a value\n";
                return kUsageError;
            }
        } else if (is_boolean_flag) {
            value = "true";
        } else {
            if (i + 1 >= argc || std::string(argv[i + 1]).rfind("--", 0) == 0) {
                std::cerr << "Missing value for option " << safe_for_terminal(name) << "\n";
                return kUsageError;
            }
            value = argv[++i];
        }
        if (options.find(name) != options.end()) {
            std::cerr << "Duplicate option: " << safe_for_terminal(name) << "\n";
            return kUsageError;
        }
        options.emplace(name, std::move(value));
    }
    auto opt = [&](const std::string& name, const std::string& def = "") -> std::string {
        const auto it = options.find(name);
        return it == options.end() ? def : it->second;
    };
    auto reject_unknown = [&](const std::vector<std::string>& allowed) -> bool {
        for (const auto& [name, _] : options) {
            bool found = false;
            for (const auto& a : allowed) found = found || name == a;
            if (!found) {
                std::cerr << "Unknown option for " << safe_for_terminal(subcmd) << ": "
                          << safe_for_terminal(name) << "\n";
                return false;
            }
        }
        return true;
    };

    if (subcmd == "inspect-esi") {
        if (!reject_unknown({"--esi", "--require-phase1"})) return kUsageError;
        const auto esi = opt("--esi");
        if (esi.empty()) {
            std::cerr << "inspect-esi requires --esi <file.xml>\n";
            return kUsageError;
        }
        return cmd_inspect_esi(esi, options.count("--require-phase1") != 0U);
    }
    if (subcmd == "sii-compile") {
        if (!reject_unknown({"--esi", "--out", "--alias", "--device", "--force"})) return kUsageError;
        const auto esi = opt("--esi");
        const auto out = opt("--out");
        const auto alias_opt = parse_u64_strict(opt("--alias", "0"), 0ULL, 65535ULL);
        if (esi.empty() || out.empty() || !alias_opt) {
            std::cerr << "Invalid arguments for sii-compile\n";
            print_command_usage(subcmd);
            return kUsageError;
        }
        return cmd_sii_compile(esi, out, static_cast<uint16_t>(*alias_opt), opt("--device"),
                               options.count("--force") != 0U);
    }
    if (subcmd == "demo-lexium3") {
        if (!reject_unknown({"--topology", "--pcap", "--cycles", "--force", "--pcap-max-bytes"}))
            return kUsageError;
        const auto topo = opt("--topology", default_topology_path());
        const auto pcap = opt("--pcap");
        if (options.count("--force") != 0U && pcap.empty()) {
            std::cerr << "--force requires --pcap\n";
            return kUsageError;
        }
        const auto cycles_opt = parse_u64_strict(opt("--cycles", "50"), 50ULL, 500ULL);
        if (!cycles_opt) {
            std::cerr << "Invalid --cycles value (expected 50..500 motion cycles)\n";
            return kUsageError;
        }
        const auto pcap_max_opt = parse_u64_strict(
            opt("--pcap-max-bytes", std::to_string(kDefaultPcapMaxBytes)),
            0ULL, std::numeric_limits<uint64_t>::max());
        if (!pcap_max_opt) {
            std::cerr << "Invalid --pcap-max-bytes value (expected a non-negative integer; 0=unlimited)\n";
            return kUsageError;
        }
        if (options.count("--pcap-max-bytes") != 0U && pcap.empty()) {
            std::cerr << "--pcap-max-bytes requires --pcap\n";
            return kUsageError;
        }
        if (!pcap.empty() && *pcap_max_opt != 0U &&
            *pcap_max_opt < kMinUsefulPcapQuotaBytes) {
            std::cerr << "--pcap-max-bytes is too small to hold one captured frame\n";
            return kUsageError;
        }
        if (!pcap.empty() && same_existing_file(topo, pcap)) {
            std::cerr << "--pcap must not resolve to the topology input file\n";
            return kUsageError;
        }
        return cmd_demo_lexium3(topo, pcap, static_cast<int>(*cycles_opt),
                                options.count("--force") != 0U, *pcap_max_opt);
    }
    if (subcmd == "run") {
        const auto tr = opt("--transport", "udp");
        std::vector<std::string> allowed = {"--topology", "--transport", "--pcap",
                                            "--force", "--pcap-max-bytes"};
        if (tr == "udp") {
            allowed.push_back("--bind");
            allowed.push_back("--port");
            allowed.push_back("--peer-ip");
            allowed.push_back("--peer-port");
            allowed.push_back("--allow-unauthenticated");
        } else if (tr == "unix") {
            allowed.push_back("--socket");
        } else if (tr == "tap" || tr == "veth") {
            allowed.push_back("--interface");
        } else {
            std::cerr << "Unsupported --transport value: " << safe_for_terminal(tr) << "\n";
            return kUsageError;
        }
        if (!reject_unknown(allowed)) return kUsageError;
        const auto pcap = opt("--pcap");
        if (options.count("--force") != 0U && pcap.empty()) {
            std::cerr << "--force requires --pcap\n";
            return kUsageError;
        }
        const auto pcap_max_opt = parse_u64_strict(
            opt("--pcap-max-bytes", std::to_string(kDefaultPcapMaxBytes)),
            0ULL, std::numeric_limits<uint64_t>::max());
        if (!pcap_max_opt) {
            std::cerr << "Invalid --pcap-max-bytes value (expected a non-negative integer; 0=unlimited)\n";
            return kUsageError;
        }
        if (options.count("--pcap-max-bytes") != 0U && pcap.empty()) {
            std::cerr << "--pcap-max-bytes requires --pcap\n";
            return kUsageError;
        }
        if (!pcap.empty() && *pcap_max_opt != 0U &&
            *pcap_max_opt < kMinUsefulPcapQuotaBytes) {
            std::cerr << "--pcap-max-bytes is too small to hold one captured frame\n";
            return kUsageError;
        }
        const auto topo = opt("--topology", default_topology_path());
        if (!pcap.empty() && same_existing_file(topo, pcap)) {
            std::cerr << "--pcap must not resolve to the topology input file\n";
            return kUsageError;
        }
        const auto ifname = opt("--interface", "veth-sim");
        if ((tr == "tap" || tr == "veth") && ifname.empty()) {
            std::cerr << "--interface must not be empty\n";
            return kUsageError;
        }

        std::string sock;
        if (tr == "unix") {
            if (options.count("--socket") != 0U) {
                sock = opt("--socket");
                if (sock.empty()) {
                    std::cerr << "--socket must not be empty\n";
                    return kUsageError;
                }
            } else {
                std::string path_error;
                sock = default_unix_socket_path(path_error);
                if (sock.empty()) {
                    std::cerr << "Cannot select a private default Unix socket path: "
                              << safe_for_terminal(path_error) << "\n";
                    return 1;
                }
            }
        }

        std::string bind = opt("--bind", "127.0.0.1");
        if (bind.empty()) {
            std::cerr << "--bind must not be empty (default is 127.0.0.1)\n";
            return kUsageError;
        }
        uint16_t udp_port = 34980U;
        std::string peer_ip;
        uint16_t peer_port = 0U;
        const bool allow_unauthenticated = options.count("--allow-unauthenticated") != 0U;

        if (tr == "udp") {
            in_addr bind_address{};
            if (!parse_ipv4_literal(bind, bind_address)) {
                std::cerr << "Invalid UDP --bind IPv4 address: " << safe_for_terminal(bind) << "\n";
                return kUsageError;
            }
            const auto port_opt = parse_u64_strict(opt("--port", "34980"), 1ULL, 65535ULL);
            if (!port_opt) {
                std::cerr << "Invalid --port value (expected 1..65535)\n";
                return kUsageError;
            }
            udp_port = static_cast<uint16_t>(*port_opt);

            const bool have_peer_ip = options.count("--peer-ip") != 0U;
            const bool have_peer_port = options.count("--peer-port") != 0U;
            if (have_peer_ip != have_peer_port) {
                std::cerr << "UDP peer requires both --peer-ip <ipv4> and --peer-port <port>; "
                             "half-configured peers are not ignored\n";
                return kUsageError;
            }
            if (have_peer_ip) {
                peer_ip = opt("--peer-ip");
                in_addr peer_address{};
                if (!parse_ipv4_literal(peer_ip, peer_address)) {
                    std::cerr << "Invalid --peer-ip IPv4 address: "
                              << safe_for_terminal(peer_ip) << "\n";
                    return kUsageError;
                }
                const auto peer_port_opt = parse_u64_strict(opt("--peer-port"), 1ULL, 65535ULL);
                if (!peer_port_opt) {
                    std::cerr << "Invalid --peer-port value (expected 1..65535)\n";
                    return kUsageError;
                }
                peer_port = static_cast<uint16_t>(*peer_port_opt);
            } else {
                peer_ip.clear();
                peer_port = 0U;
            }

            const bool loopback_bind = is_ipv4_loopback(bind_address);
            if (!allow_unauthenticated && (peer_ip.empty() || !loopback_bind)) {
                if (peer_ip.empty()) {
                    std::cerr << "Refusing UDP without a fixed peer: specify --peer-ip <ipv4> "
                                 "--peer-port <port> for a fixed loopback peer, or explicitly pass "
                                 "--allow-unauthenticated to enable unauthenticated first-packet "
                                 "discovery (loopback or an isolated trusted network only).\n";
                } else {
                    std::cerr << "Refusing UDP on non-loopback bind '" << safe_for_terminal(bind)
                              << "': use a 127/8 bind with a fixed peer, or explicitly pass "
                                 "--allow-unauthenticated on an isolated trusted network.\n";
                }
                return kUsageError;
            }
        }

        return cmd_run(topo, tr, bind, udp_port, sock, ifname, pcap,
                       options.count("--force") != 0U, peer_ip, peer_port,
                       allow_unauthenticated, *pcap_max_opt);
    }

    return kUsageError;
}
