#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cmath>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <string>
#include <vector>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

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
static_assert(std::atomic<bool>::is_always_lock_free, "Signal flag must be lock-free");

// Reference demo acceptance is deliberately independent of any user-editable
// following-error window.  A topology that relaxes its own safety thresholds
// must not be able to make the demo pass without actually tracking.
constexpr int64_t kDemoTrackingToleranceCounts = 131072;

void handle_signal(int) {
    g_stop_requested.store(true, std::memory_order_relaxed);
}

struct PcapAbortGuard {
    proto::PcapRecorder* recorder = nullptr;
    ~PcapAbortGuard() {
        if (recorder != nullptr) (void)recorder->abort();
    }
};

std::string safe_for_terminal(std::string value) {
    for (char& c : value) {
        const unsigned char u = static_cast<unsigned char>(c);
        if (u < 0x20U || u == 0x7FU) c = '?';
    }
    return value;
}

bool write_binary_atomic(const std::string& path, std::span<const uint8_t> data,
                         bool force, std::string& error) {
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
    std::string pattern = path + ".tmp.XXXXXX";
    std::vector<char> writable(pattern.begin(), pattern.end());
    writable.push_back('\0');
    const int fd = ::mkstemp(writable.data());
    if (fd < 0) {
        error = std::string("cannot create temporary output: ") + std::strerror(errno);
        return false;
    }
    (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
    std::size_t written = 0U;
    while (written < data.size()) {
        const ssize_t n = ::write(fd, data.data() + written, data.size() - written);
        if (n <= 0) {
            error = std::string("cannot write temporary output: ") + std::strerror(errno);
            ::close(fd);
            (void)::unlink(writable.data());
            return false;
        }
        written += static_cast<std::size_t>(n);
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
        (void)::unlink(writable.data());
    }
    return true;
}

std::optional<uint64_t> parse_u64_strict(const std::string& s, uint64_t min_val, uint64_t max_val) {
    if (s.empty() || s[0] == '-') return std::nullopt;
    try {
        std::size_t idx = 0;
        const unsigned long long v = std::stoull(s, &idx, 0);
        if (idx != s.size() || v < min_val || v > max_val) return std::nullopt;
        return static_cast<uint64_t>(v);
    } catch (...) {
        return std::nullopt;
    }
}

std::string default_topology_path() {
    if (const char* override_path = std::getenv("SIMUCAT_TOPOLOGY")) {
        if (*override_path != '\0') return override_path;
    }
    const std::string relative = "devices/topologies/lexium18me_3axis_csp.yaml";
    std::error_code ec;
    if (std::filesystem::exists(relative, ec)) return relative;
#ifdef __linux__
    const std::filesystem::path executable = std::filesystem::read_symlink("/proc/self/exe", ec);
    if (!ec && !executable.empty()) {
        const std::filesystem::path beside =
            executable.parent_path().parent_path() / "share/simucat/devices/topologies/lexium18me_3axis_csp.yaml";
        if (std::filesystem::exists(beside, ec)) return beside.string();
    }
#endif
#ifdef SIMUCAT_INSTALL_DATADIR
    const std::filesystem::path installed =
        std::filesystem::path(SIMUCAT_INSTALL_DATADIR) / "devices/topologies/lexium18me_3axis_csp.yaml";
    if (std::filesystem::exists(installed, ec)) return installed.string();
#endif
    return relative;
}

void print_command_usage(const std::string& command) {
    if (command == "inspect-esi") {
        std::cout << "Usage: simucat inspect-esi --esi <file.xml>\n";
    } else if (command == "sii-compile") {
        std::cout << "Usage: simucat sii-compile --esi <file.xml> --out <file.bin>\n"
                  << "                            [--alias <0..65535>] [--device <name>] [--force]\n";
    } else if (command == "demo-lexium3") {
        std::cout << "Usage: simucat demo-lexium3 [--topology <yaml>] [--pcap <file.pcap>]\n"
                  << "                              [--cycles <50..500>] [--force]\n";
    } else if (command == "run") {
        std::cout << "Usage: simucat run --topology <yaml> [--transport udp|unix|tap|veth]\n"
                  << "                 [--pcap <file.pcap>] [--force]\n"
                  << "  udp:  [--bind <ip>] [--port <1..65535>] [--allow-unauthenticated]\n"
                  << "  unix: [--socket <path>]\n"
                  << "  tap|veth: [--interface <ifname>]\n";
    }
}

void print_usage() {
    std::cout
        << "SimuCAT v" << SIMUCAT_VERSION << " - Open-Source EtherCAT Virtual Bus Engine (Phase 1)\n"
        << "Usage:\n"
        << "  simucat demo-lexium3 [--topology <yaml>] [--pcap <file.pcap>] [--cycles <N>] [--force]\n"
        << "  simucat run --topology <yaml> [--transport udp|unix|tap|veth]\n"
        << "              [--bind <ip>] [--port <port>] [--socket <path>] [--interface <ifname>]\n"
        << "              [--pcap <file.pcap>] [--force] [--allow-unauthenticated]\n"
        << "  simucat sii-compile --esi <file.xml> --out <file.bin> [--alias <N>] [--device <name>] [--force]\n"
        << "  simucat inspect-esi --esi <file.xml>\n"
        << "  simucat --version\n"
        << "  simucat <command> --help\n";
}

int cmd_inspect_esi(const std::string& esi_path) {
    auto res = simucat::esi::parse_esi_file(esi_path);
    if (!res.ok) {
        std::cerr << "Error: " << res.error << "\n";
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
                  << " Objects=" << d.objects.size() << "\n";
        if (!capability.empty()) {
            std::cerr << "Error: device is not Phase 1 capable: " << capability << "\n";
        }
    }
    return phase1_capable ? 0 : 1;
}

int cmd_sii_compile(const std::string& esi_path, const std::string& out_path, uint16_t alias,
                    const std::string& device_name, bool force_output) {
    auto res = simucat::esi::parse_esi_file(esi_path);
    if (!res.ok || res.file.devices.empty()) {
        std::cerr << "Error parsing ESI: " << res.error << "\n";
        return 1;
    }
    const simucat::esi::EsiDevice* selected = nullptr;
    if (!device_name.empty()) {
        selected = res.file.find_device_by_name(device_name);
        if (!selected) {
            std::cerr << "Error: ESI device '" << device_name << "' was not found\n";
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
        std::cerr << "Error: ESI device is not Phase 1 capable: " << capability << "\n";
        return 1;
    }
    simucat::sii::SiiCompileOptions opts;
    opts.station_alias = alias;
    auto compiled = simucat::sii::SiiCompiler::compile_checked(*selected, opts);
    if (!compiled.ok) {
        std::cerr << "Error compiling SII: " << compiled.error << "\n";
        return 1;
    }
    const auto& bin = compiled.image;
    auto summary = simucat::sii::SiiCompiler::parse(bin);
    if (!summary.valid) {
        std::cerr << "Error: generated SII failed validation: " << summary.error << "\n";
        return 1;
    }

    std::string write_error;
    if (!write_binary_atomic(out_path, bin, force_output, write_error)) {
        std::cerr << "Error writing output file: " << out_path << ": " << write_error << "\n";
        return 1;
    }
    std::cout << "Compiled SII image -> " << out_path << " (" << bin.size() << " bytes)\n"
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
                     int motion_cycles, bool force_pcap) {
    using namespace simucat;

    auto loaded = sim::TopologyLoader::parse_file(topo_path);
    if (!loaded.ok) {
        std::cerr << "Failed to parse topology: " << loaded.error << "\n";
        return 1;
    }

    sim::VirtualStepClock clock(1'000'000'000ULL);  // Start at 1.0 s
    proto::PcapRecorder recorder;                   // Outlives TopologyGraph safely
    sim::TopologyGraph bus(clock);

    std::string err;
    if (!sim::TopologyLoader::build_bus(loaded.config, bus, err)) {
        std::cerr << "Failed to build bus: " << err << "\n";
        return 1;
    }

    // Open output only after topology/ESI validation and bus construction.
    if (!pcap_path.empty() &&
        !recorder.open_atomic(pcap_path, false, force_pcap)) {
        std::cerr << "Failed to open pcap file: " << pcap_path
                  << " (" << recorder.last_error() << ")\n";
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

    const int total_cycles = motion_cycles + 60;  // 60 lead-in cycles + requested motion cycles
    std::array<int32_t, 3> cmd_pos = {0, 0, 0};

    for (int cyc = 0; cyc < total_cycles; ++cyc) {
        uint16_t cw = 0x000FU;
        if (cyc == 0) cw = 0x0006U;       // Shutdown
        else if (cyc == 1) cw = 0x0007U;  // Switch On
        else cw = 0x000FU;                // Enable Operation

        // After brake release window (cyc >= 55), move 3 axes at distinct 23-bit encoder velocities
        if (cyc >= 60) {
            cmd_pos[0] += 83886;   // Axis X: +0.01 rev/ms (10 rev/s)
            cmd_pos[1] += 41943;   // Axis Y: +0.005 rev/ms (5 rev/s)
            cmd_pos[2] -= 20971;   // Axis Z: -0.0025 rev/ms (-2.5 rev/s)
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
        const bool healthy = ((sw & 0x006FU) == 0x0027U) && ((sw & 0x1000U) != 0U) &&
                             err_code == 0U && brake_released && sync_ok &&
                             telemetry_consistent &&
                             delta >= -kDemoTrackingToleranceCounts &&
                             delta <= kDemoTrackingToleranceCounts &&
                             abs_ferr <= kDemoTrackingToleranceCounts;
        ok = ok && healthy;
        std::cout << "  Axis " << a << " (" << bus.slave(a).name << ")"
                  << " SW=0x" << std::hex << std::setw(4) << std::setfill('0') << sw << std::dec
                  << " Err=0x" << std::hex << std::setw(4) << std::setfill('0') << err_code << std::dec
                  << " Pos=" << pos << " counts (Cmd=" << cmd_pos[a] << ", FErr=" << ferr << ")"
                  << " SYNC0=" << bus.slave(a).esc.dc_state().sync0_count
                  << " DC_Delay=" << bus.slave(a).esc.dc_state().system_time_delay_ns << "ns\n";
    }

    if (bus.pcap_write_errors() != 0U) {
        std::cerr << "[SimuCAT] Demo failed: PCAP write failures: " << bus.pcap_write_errors() << "\n";
        return 1;
    }
    if (!ok) {
        std::cerr << "[SimuCAT] Demo failed: at least one axis is not in a healthy tracking state\n";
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
        std::cout << "[SimuCAT] Recorded " << recorder.packet_count() << " packets ("
                  << recorder.byte_count() << " bytes) -> " << pcap_path << "\n";
    }
    return 0;
}

int cmd_run(const std::string& topo_path,
            const std::string& transport_kind,
            const std::string& bind_ip,
            uint16_t udp_port,
            const std::string& socket_path,
            const std::string& ifname,
            const std::string& pcap_path,
            bool force_pcap) {
    using namespace simucat;

    auto loaded = sim::TopologyLoader::parse_file(topo_path);
    if (!loaded.ok) {
        std::cerr << "Failed to parse topology: " << loaded.error << "\n";
        return 1;
    }

    sim::RealTimeClock clock;
    proto::PcapRecorder recorder;  // Outlives TopologyGraph safely
    sim::TopologyGraph bus(clock);

    std::string err;
    if (!sim::TopologyLoader::build_bus(loaded.config, bus, err)) {
        std::cerr << "Failed to build bus: " << err << "\n";
        return 1;
    }

    (void)ifname;
    std::unique_ptr<sim::ITransport> transport;
    if (transport_kind == "udp") {
        auto udp = std::make_unique<sim::UdpTransport>();
        if (!udp->open(bind_ip, udp_port)) {
            std::cerr << "Failed to bind UDP transport on " << bind_ip << ":" << udp_port << "\n";
            return 1;
        }
        transport = std::move(udp);
    } else if (transport_kind == "unix") {
        auto ux = std::make_unique<sim::UnixSocketTransport>();
        if (!ux->open(socket_path)) {
            std::cerr << "Failed to open Unix socket: " << socket_path << "\n";
            return 1;
        }
        transport = std::move(ux);
    }
#ifdef __linux__
    else if (transport_kind == "tap") {
        auto tap = std::make_unique<sim::TapTransport>();
        if (!tap->open(ifname)) {
            std::cerr << "Failed to open TAP interface: " << ifname << "\n";
            return 1;
        }
        transport = std::move(tap);
    } else if (transport_kind == "veth") {
        auto veth = std::make_unique<sim::VethRawTransport>();
        if (!veth->open(ifname)) {
            std::cerr << "Failed to open veth AF_PACKET interface: " << ifname << "\n";
            return 1;
        }
        transport = std::move(veth);
    }
#endif
    else {
        std::cerr << "Unsupported transport on this platform: " << transport_kind << "\n";
        return 1;
    }

    // Bind/open the transport first, then create the capture.  Invalid
    // topology, ESI, transport arguments or address conflicts must never
    // truncate or replace an existing capture file.
    if (!pcap_path.empty()) {
        if (!recorder.open_atomic(pcap_path, true, force_pcap)) {
            std::cerr << "Failed to open pcap: " << pcap_path
                      << " (" << recorder.last_error() << ")\n";
            return 1;
        }
        bus.set_pcap_recorder(&recorder);
    }

    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    std::cout << "[SimuCAT] Serving " << bus.slave_count() << " slaves on "
              << transport->description() << " (Ctrl+C to stop)...\n"
              << std::flush;
    bus.serve_transport(*transport, g_stop_requested, 1);
    std::cout << "[SimuCAT] Stopped after processing " << bus.frames_processed() << " frames.\n";
    bool pcap_closed = true;
    if (recorder.is_open()) {
        pcap_closed = recorder.close();
        if (!pcap_closed) {
            std::cerr << "[SimuCAT] PCAP finalization failed: " << recorder.last_error() << "\n";
        }
    }
    if (bus.pcap_write_errors() != 0U || !pcap_closed) {
        std::cerr << "[SimuCAT] PCAP write failures: " << bus.pcap_write_errors() << "\n";
        return 1;
    }
    return 0;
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
            std::cerr << "Unexpected argument after " << subcmd << "\n";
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
        std::cerr << "Unknown command: " << subcmd << "\n";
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
            std::cerr << "Unexpected argument: " << arg << "\n";
            return kUsageError;
        }
        std::string name = arg;
        std::string value;
        const auto eq = arg.find('=');
        const bool is_boolean_flag = (arg == "--force" || arg == "--allow-unauthenticated");
        if (eq != std::string::npos) {
            name = arg.substr(0, eq);
            value = arg.substr(eq + 1);
            if (name == "--force" || name == "--allow-unauthenticated") {
                std::cerr << name << " does not take a value\n";
                return kUsageError;
            }
        } else if (is_boolean_flag) {
            value = "true";
        } else {
            if (i + 1 >= argc || std::string(argv[i + 1]).rfind("--", 0) == 0) {
                std::cerr << "Missing value for option " << name << "\n";
                return kUsageError;
            }
            value = argv[++i];
        }
        if (options.find(name) != options.end()) {
            std::cerr << "Duplicate option: " << name << "\n";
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
                std::cerr << "Unknown option for " << subcmd << ": " << name << "\n";
                return false;
            }
        }
        return true;
    };

    if (subcmd == "inspect-esi") {
        if (!reject_unknown({"--esi"})) return kUsageError;
        const auto esi = opt("--esi");
        if (esi.empty()) {
            std::cerr << "inspect-esi requires --esi <file.xml>\n";
            return kUsageError;
        }
        return cmd_inspect_esi(esi);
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
        if (!reject_unknown({"--topology", "--pcap", "--cycles", "--force"})) return kUsageError;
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
        return cmd_demo_lexium3(topo, pcap, static_cast<int>(*cycles_opt),
                                options.count("--force") != 0U);
    }
    if (subcmd == "run") {
        const auto tr = opt("--transport", "udp");
        std::vector<std::string> allowed = {"--topology", "--transport", "--pcap", "--force"};
        if (tr == "udp") {
            allowed.push_back("--bind");
            allowed.push_back("--port");
            allowed.push_back("--allow-unauthenticated");
        } else if (tr == "unix") {
            allowed.push_back("--socket");
        } else if (tr == "tap" || tr == "veth") {
            allowed.push_back("--interface");
        } else {
            std::cerr << "Unsupported --transport value: " << tr << "\n";
            return kUsageError;
        }
        if (!reject_unknown(allowed)) return kUsageError;
        const auto pcap = opt("--pcap");
        if (options.count("--force") != 0U && pcap.empty()) {
            std::cerr << "--force requires --pcap\n";
            return kUsageError;
        }
        const auto topo = opt("--topology", default_topology_path());
        const auto bind = opt("--bind", "127.0.0.1");
        const auto port_opt = parse_u64_strict(opt("--port", "34980"), 1ULL, 65535ULL);
        if (!port_opt) {
            std::cerr << "Invalid --port value (expected 1..65535)\n";
            return kUsageError;
        }
        const auto sock = opt("--socket", "/tmp/simucat.sock");
        const auto ifname = opt("--interface", "veth-sim");
        if (tr == "udp" && (bind == "0.0.0.0" || bind.empty())) {
            if (options.count("--allow-unauthenticated") == 0U) {
                std::cerr << "Refusing unauthenticated all-interface UDP bind; use 127.0.0.1 "
                             "or explicitly add --allow-unauthenticated on an isolated network.\n";
                return kUsageError;
            }
            std::cerr << "Warning: UDP is bound to all interfaces without authentication; "
                         "use 127.0.0.1 or a trusted isolated network only.\n";
        }
        return cmd_run(topo, tr, bind, static_cast<uint16_t>(*port_opt), sock, ifname,
                       pcap, options.count("--force") != 0U);
    }

    return kUsageError;
}
