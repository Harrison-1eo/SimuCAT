#include "test_framework.hpp"

#include <array>
#include <atomic>
#include <cstdio>
#include <filesystem>
#include <thread>
#include <unistd.h>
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

using namespace simucat;

TEST_CASE("InMemoryTransport, UnixSocketTransport, and UdpTransport loopback") {
    // 1. InMemoryTransport threaded pair
    {
        auto [m_tr, b_tr] = sim::InMemoryTransport::create_pair();
        sim::VirtualStepClock clock(0);
        sim::TopologyGraph bus(clock);
        bus.add_slave("s0", nullptr);
        bus.add_slave("s1", nullptr);
        bus.connect_daisy_chain(300U);

        std::atomic<bool> stop{false};
        std::thread bus_thread([&]() { bus.serve_transport(*b_tr, stop, 5); });

        sim::MiniMaster master(*m_tr, 500);
        CHECK_EQ(master.scan_bus(), 2U);
        CHECK(master.assign_station_addresses(2, 0x1001U));

        stop.store(true);
        b_tr->close();
        bus_thread.join();
    }

    // 2. UnixSocketTransport POSIX AF_UNIX datagram pair
    {
        const std::string suffix = std::to_string(static_cast<unsigned long>(::getpid()));
        const std::string sock_bus = "/tmp/simucat_test_bus_" + suffix + ".sock";
        const std::string sock_mst = "/tmp/simucat_test_mst_" + suffix + ".sock";
        sim::UnixSocketTransport bus_tr;
        sim::UnixSocketTransport mst_tr;
        REQUIRE(bus_tr.open(sock_bus));
        REQUIRE(mst_tr.open(sock_mst, sock_bus));

        sim::VirtualStepClock clock(0);
        sim::TopologyGraph bus(clock);
        bus.add_slave("s0", nullptr);

        std::atomic<bool> stop{false};
        std::thread bus_thread([&]() { bus.serve_transport(bus_tr, stop, 5); });

        sim::MiniMaster master(mst_tr, 500);
        CHECK_EQ(master.scan_bus(), 1U);

        stop.store(true);
        bus_thread.join();
        mst_tr.close();
        bus_tr.close();
    }

    // 3. UdpTransport EtherCAT-over-UDP loopback (ephemeral ports) + invalid peer rejection
    {
        sim::UdpTransport bad_tr;
        CHECK(!bad_tr.open("127.0.0.1", 0U, "not_an_ip", 34980U));

        sim::UdpTransport bus_tr;
        sim::UdpTransport mst_tr;
        REQUIRE(bus_tr.open("127.0.0.1", 0U, "", 0U, true, true));
        REQUIRE(mst_tr.open("127.0.0.1", 0U, "127.0.0.1", bus_tr.bound_port()));

        sim::VirtualStepClock clock(0);
        sim::TopologyGraph bus(clock);
        bus.add_slave("s0", nullptr);
        bus.add_slave("s1", nullptr);
        bus.add_slave("s2", nullptr);
        bus.connect_daisy_chain(300U);

        std::atomic<bool> stop{false};
        std::thread bus_thread([&]() { bus.serve_transport(bus_tr, stop, 5); });

        sim::MiniMaster master(mst_tr, 500);
        CHECK_EQ(master.scan_bus(), 3U);

        stop.store(true);
        bus_thread.join();
    }

    // 4. FreeRun mode (require_dc_sync0=false, no SYNC0 configured) drives servo via SM2 LRW!
    {
        auto esi_res = esi::parse_esi_file("devices/esi/lexium18me_reference.xml");
        REQUIRE(esi_res.ok);
        auto sii_bin = sii::SiiCompiler::compile(esi_res.file.devices[0]);
        sim::VirtualStepClock clock(0);
        sim::TopologyGraph bus(clock);
        auto& node = bus.add_slave("free_axis", std::make_unique<sim::Cia402ServoDevice>(), esi_res.file.devices[0], sii_bin);
        node.esc.set_require_dc_sync0_for_op(false);

        sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
        sim::MiniMaster master(tr);
        CHECK(master.assign_station_addresses(1, 0x1001U));
        CHECK(master.request_al_state(0x1001U, sim::AlState::PreOp));
        CHECK(master.configure_fmmu(0x1001U, 0, sim::FmmuEntry{0, 12, 0, 7, 0x1800U, 0, 0x02U, 0x01U}));
        CHECK(master.configure_fmmu(0x1001U, 1, sim::FmmuEntry{12, 28, 0, 7, 0x1C00U, 0, 0x01U, 0x01U}));
        CHECK(master.request_al_state(0x1001U, sim::AlState::SafeOp));
        CHECK(master.request_al_state(0x1001U, sim::AlState::Op));

        std::array<uint8_t, 40> img{};
        for (int cyc = 0; cyc < 15; ++cyc) {
            const uint16_t cw = (cyc == 0) ? 0x0006U : (cyc == 1) ? 0x0007U : 0x000FU;
            proto::write_u16_le(img.data(), cw);
            proto::write_i32_le(img.data() + 2, (cyc >= 3) ? 10'000 : 0);
            CHECK_EQ(*master.lrw(0U, img), 3U);
            clock.advance_ns(1'000'000ULL);
        }
        CHECK_EQ(*master.lrw(0U, img), 3U);
        CHECK_EQ(proto::read_u16_le(img.data() + 12 + 2) & 0x006FU, 0x0027U);
        CHECK_NEAR(proto::read_i32_le(img.data() + 12 + 4), 10'000, 100);
    }

    // 5. TopologyLoader rejects unknown slave types
    {
        auto parsed = sim::TopologyLoader::parse_string("slaves:\n  - name: bad\n    type: unknown_device\n");
        REQUIRE(parsed.ok);
        sim::VirtualStepClock clock(0);
        sim::TopologyGraph bus(clock);
        std::string err;
        CHECK(!sim::TopologyLoader::build_bus(parsed.config, bus, err));
    }
}

TEST_CASE("Full Phase 1 E2E: 3-Axis Lexium 18ME YAML topology, DC SYNC0, CSP motion, fault & recovery") {
    auto loaded = sim::TopologyLoader::parse_file("devices/topologies/lexium18me_3axis_csp.yaml");
    REQUIRE(loaded.ok);
    CHECK_EQ(loaded.config.slaves.size(), 3U);
    CHECK_EQ(loaded.config.wire_delay_ns, 300U);
    CHECK_EQ(loaded.config.cycle_time_us, 1000U);

    sim::VirtualStepClock clock(1'000'000'000ULL);
    const std::string pcap_path = (std::filesystem::temp_directory_path() /
                                   ("simucat_e2e_test_" + std::to_string(::getpid()) + ".pcap"))
                                      .string();
    proto::PcapRecorder recorder;  // Outlives TopologyGraph safely
    REQUIRE(recorder.open(pcap_path));
    sim::TopologyGraph bus(clock);
    bus.set_pcap_recorder(&recorder);

    std::string err;
    REQUIRE(sim::TopologyLoader::build_bus(loaded.config, bus, err));
    REQUIRE(bus.slave_count() == 3U);

    sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
    sim::MiniMaster master(tr);

    // 1. Scan & assign station addresses
    CHECK_EQ(master.scan_bus(), 3U);
    CHECK(master.assign_station_addresses(3U, 0x1001U));
    const std::vector<uint16_t> addrs = {0x1001U, 0x1002U, 0x1003U};

    // 2. Verify SII identities and transition INIT -> PREOP
    for (std::size_t i = 0; i < 3U; ++i) {
        auto id = master.read_sii_identity(addrs[i]);
        REQUIRE(id.has_value());
        CHECK_EQ(id->vendor_id, 0x00000BC6U);
        CHECK_EQ(id->product_code, 0x00096041U);
        CHECK_EQ(id->serial_no, 180001U + static_cast<uint32_t>(i));
        CHECK(master.request_al_state(addrs[i], sim::AlState::PreOp));
    }

    // 3. Configure FMMUs (3 axes x 12B RxPDO Outputs + 3 axes x 28B TxPDO Inputs = 120B image)
    constexpr uint32_t kRxLen = 12U;
    constexpr uint32_t kTxLen = 28U;
    constexpr uint32_t kTxBase = kRxLen * 3U;
    std::vector<uint8_t> image(kTxBase + kTxLen * 3U, 0U);

    for (std::size_t i = 0; i < 3U; ++i) {
        sim::FmmuEntry fo{static_cast<uint32_t>(i * kRxLen), kRxLen, 0, 7, 0x1800U, 0, 0x02U, 0x01U};
        sim::FmmuEntry fi{kTxBase + static_cast<uint32_t>(i * kTxLen), kTxLen, 0, 7, 0x1C00U, 0, 0x01U, 0x01U};
        CHECK(master.configure_fmmu(addrs[i], 0U, fo));
        CHECK(master.configure_fmmu(addrs[i], 1U, fi));
    }

    // 4. Verify entering OP with active DC but an invalid zero SYNC0 cycle is rejected.
    // The loader now applies its 1 ms cycle to the ESC at on_init, so clear it
    // explicitly to exercise the OP DC-cycle validation.
    std::array<uint8_t, 4> zero_cycle{};
    CHECK_EQ(*master.fpwr(addrs[0], 0x09A0U, zero_cycle), 1U);
    CHECK(master.request_al_state(addrs[0], sim::AlState::SafeOp));
    CHECK(!master.request_al_state(addrs[0], sim::AlState::Op));
    CHECK_EQ(*master.read_al_status_code(addrs[0]), sim::al_status::kDcInvalidSyncCycleTime);
    CHECK(master.request_al_state(addrs[0], sim::AlState::SafeOp, true));

    // 5. Configure DC SYNC0 (1ms) and bring all 3 axes to OP
    CHECK(master.configure_dc_chain(addrs, 1'000'000U, 2'000'000ULL));
    CHECK_EQ(bus.slave(0).esc.dc_state().system_time_delay_ns, 0U);
    CHECK_EQ(bus.slave(1).esc.dc_state().system_time_delay_ns, 300U);
    CHECK_EQ(bus.slave(2).esc.dc_state().system_time_delay_ns, 600U);

    for (std::size_t i = 0; i < 3U; ++i) {
        if (i > 0U) CHECK(master.request_al_state(addrs[i], sim::AlState::SafeOp));
        CHECK(master.request_al_state(addrs[i], sim::AlState::Op));
    }

    auto set_cmd = [&](std::size_t a, uint16_t cw, int32_t pos) {
        uint8_t* p = image.data() + a * kRxLen;
        proto::write_u16_le(p + 0, cw);
        proto::write_i32_le(p + 2, pos);
    };
    auto get_sw = [&](std::size_t a) -> uint16_t {
        return proto::read_u16_le(image.data() + kTxBase + a * kTxLen + 2);
    };
    auto get_pos = [&](std::size_t a) -> int32_t {
        return proto::read_i32_le(image.data() + kTxBase + a * kTxLen + 4);
    };

    // 6. Advance to mid-cycle before first SYNC0 (500 us phase shift) & run 100 synchronized 1ms cycles
    clock.advance_ns(2'500'000ULL);
    std::array<int32_t, 3> cmd = {0, 0, 0};

    for (int cyc = 0; cyc < 100; ++cyc) {
        const uint16_t cw = (cyc == 0) ? 0x0006U : (cyc == 1) ? 0x0007U : 0x000FU;
        if (cyc >= 55) {  // After Axis Z 50ms holding brake releases
            cmd[0] += 60000;
            cmd[1] += 30000;
            cmd[2] -= 15000;
        }
        for (std::size_t a = 0; a < 3U; ++a) set_cmd(a, cw, cmd[a]);

        auto wkcs = master.cyclic_dc_lrw(addrs[0], 0U, image);
        REQUIRE(wkcs.has_value());
        CHECK_EQ(wkcs->first, 3U);   // FRMW 0x0910 across 3 slaves
        CHECK_EQ(wkcs->second, 9U);  // LRW: 3 slaves * (+1 read +2 write) = 9!

        clock.advance_ns(1'000'000ULL);
        bus.step_now();
    }

    // Read final feedback
    master.cyclic_dc_lrw(addrs[0], 0U, image);
    for (std::size_t a = 0; a < 3U; ++a) {
        CHECK_EQ(get_sw(a) & 0x006FU, 0x0027U);  // OperationEnabled
        CHECK_NEAR(get_pos(a), cmd[a], 200'000);
        CHECK_EQ(bus.slave(a).esc.dc_state().sync0_count, 100U);
    }

    // 7. Quick Stop all 3 axes and return cleanly to INIT
    for (int cyc = 0; cyc < 100; ++cyc) {
        for (std::size_t a = 0; a < 3U; ++a) set_cmd(a, 0x0002U, cmd[a]);
        master.cyclic_dc_lrw(addrs[0], 0U, image);
        clock.advance_ns(1'000'000ULL);
        bus.step_now();
    }
    master.cyclic_dc_lrw(addrs[0], 0U, image);
    for (std::size_t a = 0; a < 3U; ++a) {
        CHECK_EQ(get_sw(a) & 0x004FU, 0x0040U);  // SwitchOnDisabled after QuickStop
        CHECK(master.request_al_state(addrs[a], sim::AlState::Init));
    }

    recorder.close();
    CHECK(recorder.packet_count() > 250U);
    std::remove(pcap_path.c_str());
}

int main() {
    return simucat::test::run_all_tests("test_transport_and_e2e");
}
