#include <atomic>
#include <cmath>
#include <csignal>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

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

namespace {

std::atomic<bool> g_stop_requested{false};
static_assert(std::atomic<bool>::is_always_lock_free, "Signal flag must be lock-free");

void handle_signal(int) {
    g_stop_requested.store(true, std::memory_order_relaxed);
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

void print_usage() {
    std::cout
        << "SimuCAT v0.1.0 - Open-Source EtherCAT Virtual Bus Engine (Phase 1)\n"
        << "Usage:\n"
        << "  simucat demo-lexium3 [--topology <yaml>] [--pcap <file.pcap>] [--cycles <N>]\n"
        << "  simucat run --topology <yaml> [--transport udp|unix|tap|veth]\n"
        << "              [--bind <ip>] [--port <port>] [--socket <path>] [--interface <ifname>] [--pcap <file.pcap>]\n"
        << "  simucat sii-compile --esi <file.xml> --out <file.bin> [--alias <N>]\n"
        << "  simucat inspect-esi --esi <file.xml>\n";
}

int cmd_inspect_esi(const std::string& esi_path) {
    auto res = simucat::esi::parse_esi_file(esi_path);
    if (!res.ok) {
        std::cerr << "Error: " << res.error << "\n";
        return 1;
    }
    std::cout << "Vendor: 0x" << std::hex << std::setw(8) << std::setfill('0') << res.file.vendor.id
              << std::dec << " (" << res.file.vendor.name << ")\n";
    for (const auto& d : res.file.devices) {
        std::cout << "Device: " << d.name << " (" << d.type_name << ")\n"
                  << "  ProductCode=0x" << std::hex << d.product_code
                  << " Revision=0x" << d.revision_no << std::dec
                  << " Physics=" << d.physics << " Profile=" << d.profile_no << "\n"
                  << "  SMs=" << d.sync_managers.size()
                  << " FMMUs=" << d.fmmus.size()
                  << " RxPDOs=" << d.rx_pdos.size()
                  << " TxPDOs=" << d.tx_pdos.size()
                  << " DcOpModes=" << d.dc_op_modes.size()
                  << " Objects=" << d.objects.size() << "\n";
    }
    return 0;
}

int cmd_sii_compile(const std::string& esi_path, const std::string& out_path, uint16_t alias) {
    auto res = simucat::esi::parse_esi_file(esi_path);
    if (!res.ok || res.file.devices.empty()) {
        std::cerr << "Error parsing ESI: " << res.error << "\n";
        return 1;
    }
    simucat::sii::SiiCompileOptions opts;
    opts.station_alias = alias;
    auto bin = simucat::sii::SiiCompiler::compile(res.file.devices.front(), opts);
    auto summary = simucat::sii::SiiCompiler::parse(bin);

    std::ofstream ofs(out_path, std::ios::binary | std::ios::trunc);
    if (!ofs.is_open()) {
        std::cerr << "Error opening output file: " << out_path << "\n";
        return 1;
    }
    ofs.write(reinterpret_cast<const char*>(bin.data()), static_cast<std::streamsize>(bin.size()));
    if (!ofs.good()) {
        std::cerr << "Error writing output file: " << out_path << "\n";
        return 1;
    }
    std::cout << "Compiled SII image -> " << out_path << " (" << bin.size() << " bytes)\n"
              << "  CRC-8: 0x" << std::hex << static_cast<int>(summary.stored_crc)
              << " (" << (summary.crc_ok ? "OK" : "MISMATCH") << ")" << std::dec << "\n"
              << "  Device: " << summary.device_name
              << " | Strings=" << summary.strings.size()
              << " | SMs=" << summary.sync_managers.size()
              << " | RxPDOs=" << summary.rx_pdos.size()
              << " | TxPDOs=" << summary.tx_pdos.size() << "\n";
    return summary.crc_ok ? 0 : 1;
}

int cmd_demo_lexium3(const std::string& topo_path, const std::string& pcap_path, int motion_cycles) {
    using namespace simucat;

    auto loaded = sim::TopologyLoader::parse_file(topo_path);
    if (!loaded.ok) {
        std::cerr << "Failed to parse topology: " << loaded.error << "\n";
        return 1;
    }

    sim::VirtualStepClock clock(1'000'000'000ULL);  // Start at 1.0 s
    proto::PcapRecorder recorder;                   // Outlives TopologyGraph safely
    sim::TopologyGraph bus(clock);

    if (!pcap_path.empty()) {
        if (!recorder.open(pcap_path, false)) {
            std::cerr << "Failed to open pcap file: " << pcap_path << "\n";
            return 1;
        }
        bus.set_pcap_recorder(&recorder);
    }

    std::string err;
    if (!sim::TopologyLoader::build_bus(loaded.config, bus, err)) {
        std::cerr << "Failed to build bus: " << err << "\n";
        return 1;
    }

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
    std::cout << "[SimuCAT] Discovered " << count << " slaves on virtual bus (" << loaded.config.name << ")\n";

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

    // 3. Verify CoE SDO & Complete Access in PREOP, then configure FMMUs
    // Layout per axis: RxPDO = 8 bytes (SM2 @ 0x1100), TxPDO = 22 bytes (SM3 @ 0x1400)
    // Logical Process Image: [0..23] = 3*8B RxPDO Outputs, [24..89] = 3*22B TxPDO Inputs (total 90B)
    constexpr uint32_t kRxBytesPerAxis = 8U;
    constexpr uint32_t kTxBytesPerAxis = 22U;
    constexpr uint32_t kRxBase = 0x00000000U;
    constexpr uint32_t kTxBase = kRxBytesPerAxis * 3U;  // 24
    std::vector<uint8_t> image(kTxBase + kTxBytesPerAxis * 3U, 0U);

    for (std::size_t i = 0; i < addrs.size(); ++i) {
        auto dev_name = master.sdo_upload(addrs[i], 0x1008U, 0U);
        if (!dev_name.ok) {
            std::cerr << "CoE SDO upload 0x1008 failed on slave " << i << "\n";
            return 1;
        }

        // Write 0x1C12 Complete Access (sub0=1 padded + 0x1600)
        std::array<uint8_t, 4> ca_1c12 = {0x01U, 0x00U, 0x00U, 0x16U};
        if (!master.sdo_download(addrs[i], 0x1C12U, 0U, ca_1c12, true).ok) {
            std::cerr << "CoE Complete Access 0x1C12 failed on slave " << i << "\n";
            return 1;
        }

        sim::FmmuEntry f_out{};
        f_out.logical_start_addr = kRxBase + static_cast<uint32_t>(i) * kRxBytesPerAxis;
        f_out.length = kRxBytesPerAxis;
        f_out.logical_start_bit = 0U;
        f_out.logical_stop_bit = 7U;
        f_out.physical_start_addr = 0x1100U;
        f_out.physical_start_bit = 0U;
        f_out.type = 0x02U;  // Write
        f_out.activate = 0x01U;

        sim::FmmuEntry f_in{};
        f_in.logical_start_addr = kTxBase + static_cast<uint32_t>(i) * kTxBytesPerAxis;
        f_in.length = kTxBytesPerAxis;
        f_in.logical_start_bit = 0U;
        f_in.logical_stop_bit = 7U;
        f_in.physical_start_addr = 0x1400U;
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
    auto set_axis_cmd = [&](std::size_t axis, uint16_t cw, int32_t target_pos, int8_t mode = 8) {
        uint8_t* p = image.data() + axis * kRxBytesPerAxis;
        proto::write_u16_le(p + 0, cw);
        proto::write_i32_le(p + 2, target_pos);
        p[6] = static_cast<uint8_t>(mode);
        p[7] = 0U;
    };
    auto get_axis_pos = [&](std::size_t axis) -> int32_t {
        const uint8_t* p = image.data() + kTxBase + axis * kTxBytesPerAxis;
        return proto::read_i32_le(p + 2);
    };
    auto get_axis_sw = [&](std::size_t axis) -> uint16_t {
        const uint8_t* p = image.data() + kTxBase + axis * kTxBytesPerAxis;
        return proto::read_u16_le(p + 0);
    };

    const int total_cycles = std::max(motion_cycles, 10) + 60;  // Includes Z-axis 50ms brake release + enable
    std::array<int32_t, 3> cmd_pos = {0, 0, 0};

    for (int cyc = 0; cyc < total_cycles; ++cyc) {
        uint16_t cw = 0x000FU;
        if (cyc == 0) cw = 0x0006U;       // Shutdown
        else if (cyc == 1) cw = 0x0007U;  // Switch On
        else cw = 0x000FU;                // Enable Operation

        // After brake release window (cyc >= 55), move 3 axes at distinct 23-bit encoder velocities
        if (cyc >= 55) {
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
    master.cyclic_dc_lrw(addrs[0], kRxBase, image);

    std::cout << "[SimuCAT] Completed " << total_cycles << " DC SYNC0 cycles (1 ms):\n";
    for (std::size_t a = 0; a < 3U; ++a) {
        std::cout << "  Axis " << a << " (" << bus.slave(a).name << ")"
                  << " SW=0x" << std::hex << std::setw(4) << std::setfill('0') << get_axis_sw(a) << std::dec
                  << " Pos=" << get_axis_pos(a) << " counts"
                  << " (Cmd=" << cmd_pos[a] << ")"
                  << " SYNC0=" << bus.slave(a).esc.dc_state().sync0_count
                  << " DC_Delay=" << bus.slave(a).esc.dc_state().system_time_delay_ns << "ns\n";
    }

    if (recorder.is_open()) {
        recorder.close();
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
            const std::string& pcap_path) {
    using namespace simucat;

    auto loaded = sim::TopologyLoader::parse_file(topo_path);
    if (!loaded.ok) {
        std::cerr << "Failed to parse topology: " << loaded.error << "\n";
        return 1;
    }

    sim::RealTimeClock clock;
    proto::PcapRecorder recorder;  // Outlives TopologyGraph safely
    sim::TopologyGraph bus(clock);

    if (!pcap_path.empty()) {
        if (!recorder.open(pcap_path, true)) {
            std::cerr << "Failed to open pcap: " << pcap_path << "\n";
            return 1;
        }
        bus.set_pcap_recorder(&recorder);
    }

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

    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    std::cout << "[SimuCAT] Serving " << bus.slave_count() << " slaves on "
              << transport->description() << " (Ctrl+C to stop)...\n";
    bus.serve_transport(*transport, g_stop_requested, 1);
    std::cout << "[SimuCAT] Stopped after processing " << bus.frames_processed() << " frames.\n";
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        print_usage();
        return 1;
    }
    const std::string subcmd = argv[1];
    auto get_arg = [&](const std::string& flag, const std::string& def = "") -> std::string {
        for (int i = 2; i + 1 < argc; ++i) {
            if (flag == argv[i]) return argv[i + 1];
        }
        return def;
    };

    if (subcmd == "--help" || subcmd == "-h") {
        print_usage();
        return 0;
    }
    if (subcmd == "inspect-esi") {
        const auto esi = get_arg("--esi");
        if (esi.empty()) { print_usage(); return 1; }
        return cmd_inspect_esi(esi);
    }
    if (subcmd == "sii-compile") {
        const auto esi = get_arg("--esi");
        const auto out = get_arg("--out");
        const auto alias_opt = parse_u64_strict(get_arg("--alias", "0"), 0ULL, 65535ULL);
        if (esi.empty() || out.empty() || !alias_opt) {
            std::cerr << "Invalid arguments for sii-compile\n";
            print_usage();
            return 1;
        }
        return cmd_sii_compile(esi, out, static_cast<uint16_t>(*alias_opt));
    }
    if (subcmd == "demo-lexium3") {
        const auto topo = get_arg("--topology", "devices/topologies/lexium18me_3axis_csp.yaml");
        const auto pcap = get_arg("--pcap", "");
        const auto cycles_opt = parse_u64_strict(get_arg("--cycles", "50"), 1ULL, 100000ULL);
        if (!cycles_opt) {
            std::cerr << "Invalid --cycles value (expected 1..100000)\n";
            return 1;
        }
        return cmd_demo_lexium3(topo, pcap, static_cast<int>(*cycles_opt));
    }
    if (subcmd == "run") {
        const auto topo = get_arg("--topology", "devices/topologies/lexium18me_3axis_csp.yaml");
        const auto tr = get_arg("--transport", "udp");
        const auto bind = get_arg("--bind", "127.0.0.1");
        const auto port_opt = parse_u64_strict(get_arg("--port", "34980"), 1ULL, 65535ULL);
        if (!port_opt) {
            std::cerr << "Invalid --port value (expected 1..65535)\n";
            return 1;
        }
        const auto sock = get_arg("--socket", "/tmp/simucat.sock");
        const auto ifname = get_arg("--interface", "veth-sim");
        const auto pcap = get_arg("--pcap", "");
        return cmd_run(topo, tr, bind, static_cast<uint16_t>(*port_opt), sock, ifname, pcap);
    }

    print_usage();
    return 1;
}
