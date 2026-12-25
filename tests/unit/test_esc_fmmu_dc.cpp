#include "test_framework.hpp"

#include <array>
#include <cmath>
#include <vector>

#include "simucat/esi/esi_model.hpp"
#include "simucat/proto/endian.hpp"
#include "simucat/sii/sii_compiler.hpp"
#include "simucat/sim/clock.hpp"
#include "simucat/sim/mini_master.hpp"
#include "simucat/sim/topology_graph.hpp"

using namespace simucat;

TEST_CASE("ESC AL State Machine, error handling, alias, and SII controller") {
    auto esi_res = esi::parse_esi_file("devices/esi/lexium18me_reference.xml");
    REQUIRE(esi_res.ok);
    sii::SiiCompileOptions opts;
    opts.station_alias = 0x0065U;
    opts.serial_number = 7777U;
    auto sii_bin = sii::SiiCompiler::compile(esi_res.file.devices[0], opts);

    sim::VirtualStepClock clock(0);
    sim::TopologyGraph bus(clock);
    auto& node = bus.add_slave("s0", nullptr, esi_res.file.devices[0], sii_bin);
    node.esc.set_require_dc_sync0_for_op(true);

    sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
    sim::MiniMaster master(tr);

    CHECK_EQ(master.scan_bus(), 1U);
    CHECK(master.assign_station_addresses(1, 0x1001U));

    // Check Station Alias loaded from SII & enable alias addressing via DL Control 0x0103 bit 0
    CHECK_EQ(node.esc.station_alias(), 0x0065U);
    std::array<uint8_t, 1> dl_alias = {0x01U};
    CHECK_EQ(*master.fpwr(0x1001U, 0x0103U, dl_alias), 1U);
    std::array<uint8_t, 2> st_by_alias{};
    CHECK_EQ(*master.fprd(0x0065U, 0x0130U, st_by_alias), 1U);
    CHECK_EQ(proto::read_u16_le(st_by_alias.data()), 0x0001U);  // INIT

    // SII read via ESC 0x0502..0x050F
    auto id = master.read_sii_identity(0x1001U);
    REQUIRE(id.has_value());
    CHECK_EQ(id->vendor_id, 0x00000BC6U);
    CHECK_EQ(id->product_code, 0x00096041U);
    CHECK_EQ(id->serial_no, 7777U);

    // Invalid jump INIT -> OP must fail with AL Error flag (0x10) and AL Status Code 0x0011
    CHECK(!master.request_al_state(0x1001U, sim::AlState::Op));
    CHECK_EQ(*master.read_al_status(0x1001U), 0x0011U);  // INIT | ERROR
    CHECK_EQ(*master.read_al_status_code(0x1001U), sim::al_status::kInvalidStateChange);

    // Acknowledge error and transition INIT -> PREOP -> SAFEOP
    CHECK(master.request_al_state(0x1001U, sim::AlState::Init, true));
    CHECK_EQ(*master.read_al_status(0x1001U), 0x0001U);
    CHECK(master.request_al_state(0x1001U, sim::AlState::PreOp));
    CHECK(master.request_al_state(0x1001U, sim::AlState::SafeOp));

    // Entering OP without a DC SYNC cycle time must fail with the ETG code
    // 0x0035 "Invalid DC SYNC cycle time" (not 0x001A Synchronization error).
    CHECK(!master.request_al_state(0x1001U, sim::AlState::Op));
    CHECK_EQ(*master.read_al_status(0x1001U), 0x0014U);  // SAFEOP | ERROR
    CHECK_EQ(*master.read_al_status_code(0x1001U), 0x0035U);
    CHECK_EQ(*master.read_al_status_code(0x1001U), sim::al_status::kDcInvalidSyncCycleTime);

    // Ack error, enable DC SYNC0, then enter OP cleanly
    CHECK(master.request_al_state(0x1001U, sim::AlState::SafeOp, true));
    CHECK(master.configure_dc_chain({0x1001U}, 1'000'000U));
    CHECK(master.request_al_state(0x1001U, sim::AlState::Op));
    CHECK_EQ(*master.read_al_status(0x1001U), 0x0008U);

    // ETG.1000.6 Table 17 Transition OP: direct OP -> PREOP is a valid master request
    CHECK(master.request_al_state(0x1001U, sim::AlState::PreOp));
    CHECK_EQ(*master.read_al_status(0x1001U), 0x0002U);
    CHECK_EQ(*master.read_al_status_code(0x1001U), sim::al_status::kNoError);
}

TEST_CASE("Bit-level FMMU mapping across non-byte-aligned boundaries and LRW WKC") {
    sim::VirtualStepClock clock(0);
    sim::TopologyGraph bus(clock);
    auto& s0 = bus.add_slave("s0", nullptr);
    bus.add_slave("s1", nullptr);
    bus.connect_daisy_chain(300U);

    sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
    sim::MiniMaster master(tr);
    CHECK(master.assign_station_addresses(2, 0x1001U));

    // Map 6 bits starting at logical byte 0 bit 3 -> physical 0x1100 bit 5 (WRITE) on Slave 0
    sim::FmmuEntry f_wr{};
    f_wr.logical_start_addr = 0x00000000U;
    f_wr.length = 2U;  // spans byte 0 bits [3..7] (5 bits) + byte 1 bit [0..0] (1 bit) = 6 bits!
    f_wr.logical_start_bit = 3U;
    f_wr.logical_stop_bit = 0U;
    f_wr.physical_start_addr = 0x1100U;
    f_wr.physical_start_bit = 5U;
    f_wr.type = 0x02U;  // Write
    f_wr.activate = 0x01U;
    CHECK(master.configure_fmmu(0x1001U, 0, f_wr));

    // Map 5 bits from physical 0x1400 bit 2 -> logical byte 2 bit 4..bit 0 of byte 3 (READ) on Slave 0
    sim::FmmuEntry f_rd{};
    f_rd.logical_start_addr = 0x00000002U;
    f_rd.length = 2U;
    f_rd.logical_start_bit = 4U;
    f_rd.logical_stop_bit = 0U;
    f_rd.physical_start_addr = 0x1400U;
    f_rd.physical_start_bit = 2U;
    f_rd.type = 0x01U;  // Read
    f_rd.activate = 0x01U;
    CHECK(master.configure_fmmu(0x1001U, 1, f_rd));

    // Preload Slave 0 physical 0x1400 with bit pattern 0b01110100 (bits [2..6] = 0b11101 = 29)
    std::array<uint8_t, 1> inp = {0x74U};
    CHECK_EQ(*master.fpwr(0x1001U, 0x1400U, inp), 1U);

    // Map byte-aligned Read-only on Slave 1 at logical byte 4 (length 2) -> WKC += 1
    sim::FmmuEntry f_s1{};
    f_s1.logical_start_addr = 4U;
    f_s1.length = 2U;
    f_s1.logical_start_bit = 0U;
    f_s1.logical_stop_bit = 7U;
    f_s1.physical_start_addr = 0x1400U;
    f_s1.physical_start_bit = 0U;
    f_s1.type = 0x01U;
    f_s1.activate = 0x01U;
    CHECK(master.configure_fmmu(0x1002U, 0, f_s1));
    std::array<uint8_t, 2> s1_in = {0xCD, 0xAB};
    CHECK_EQ(*master.fpwr(0x1002U, 0x1400U, s1_in), 1U);

    // Send LRW covering logical [0..5]:
    // Put 6-bit value 0b101101 at logical byte 0 bit 3..byte 1 bit 0:
    // byte 0 bits [3..7] = 0b01101 -> (0x0D << 3) = 0x68; byte 1 bit 0 = 1 -> 0x01
    std::array<uint8_t, 6> img = {0x68U, 0x01U, 0x00U, 0x00U, 0x00U, 0x00U};
    auto wkc = master.lrw(0x00000000U, img);
    REQUIRE(wkc.has_value());
    // Slave 0 did BOTH read (+1) and write (+2) = +3; Slave 1 did read (+1) -> total WKC == 4!
    CHECK_EQ(*wkc, 4U);

    // Verify physical 0x1100 bits [5..7] = low 3 bits of 0b101101 (0b101 -> 0xA0),
    // and 0x1101 bits [0..2] = high 3 bits (0b101 -> 0x05)
    CHECK_EQ(s0.esc.read_u8(0x1100U), 0xA0U);
    CHECK_EQ(s0.esc.read_u8(0x1101U), 0x05U);

    // Verify logical byte 2 bits [4..7] + byte 3 bit 0 received 5-bit pattern 0b11101:
    // low 4 bits = 0b1101 -> byte 2 = 0xD0; high 1 bit = 1 -> byte 3 = 0x01
    CHECK_EQ(img[2], 0xD0U);
    CHECK_EQ(img[3], 0x01U);

    // Verify Slave 1 read bytes 4..5
    CHECK_EQ(img[4], 0xCDU);
    CHECK_EQ(img[5], 0xABU);
}

TEST_CASE("Process Data Watchdog expires in OP and falls back to SAFEOP with 0x001B") {
    auto esi_res = esi::parse_esi_file("devices/esi/lexium18me_reference.xml");
    REQUIRE(esi_res.ok);
    auto sii_bin = sii::SiiCompiler::compile(esi_res.file.devices[0]);

    sim::VirtualStepClock clock(1'000'000'000ULL);
    sim::TopologyGraph bus(clock);
    auto& node = bus.add_slave("s0", nullptr, esi_res.file.devices[0], sii_bin);
    node.esc.set_require_dc_sync0_for_op(false);

    sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
    sim::MiniMaster master(tr);
    CHECK(master.assign_station_addresses(1, 0x1001U));

    // Set PD Watchdog to 20 ms (200 ticks * 100 us)
    std::array<uint8_t, 2> wdog_ms{};
    proto::write_u16_le(wdog_ms.data(), 200U);
    CHECK_EQ(*master.fpwr(0x1001U, 0x0420U, wdog_ms), 1U);

    CHECK(master.request_al_state(0x1001U, sim::AlState::PreOp));
    CHECK(master.request_al_state(0x1001U, sim::AlState::SafeOp));
    CHECK(master.request_al_state(0x1001U, sim::AlState::Op));
    // PD watchdog status is the 16-bit 0x0440 register, bit0 = PD OK.
    CHECK_EQ(node.esc.read_u16(0x0440U), 0x0001U);

    // Keep alive at +10ms via a COMPLETE 12-byte SM2 write -> stays in OP.
    clock.advance_ns(10'000'000ULL);
    std::array<uint8_t, 12> out{};
    CHECK_EQ(*master.fpwr(0x1001U, 0x1800U, out), 1U);
    bus.step_now();
    CHECK(node.esc.al_state() == sim::AlState::Op);
    CHECK(!node.esc.pd_watchdog_expired());

    // 15ms after that valid write is still inside the 20ms window.
    clock.advance_ns(15'000'000ULL);
    bus.step_now();
    CHECK(node.esc.al_state() == sim::AlState::Op);

    // A one-byte SM2 write 19ms after the valid write is not a complete SM
    // buffer write and must not reset the watchdog; two more ms expire it.
    clock.advance_ns(4'000'000ULL);
    std::array<uint8_t, 1> partial{};
    CHECK_EQ(*master.fpwr(0x1001U, 0x1800U, partial), 1U);
    bus.step_now();
    CHECK(node.esc.al_state() == sim::AlState::Op);
    clock.advance_ns(2'000'000ULL);
    bus.step_now();
    CHECK(node.esc.pd_watchdog_expired());
    CHECK(node.esc.al_state() == sim::AlState::SafeOp);
    CHECK(node.esc.al_error());
    CHECK_EQ(node.esc.al_status_code(), sim::al_status::kSmWatchdog);
    CHECK_EQ(node.esc.read_u16(0x0440U), 0x0000U);  // PD OK cleared; high byte reserved
}

TEST_CASE("DC propagation delay, FRMW drift compensation, and 1ms SYNC0 firing") {
    sim::VirtualStepClock clock(10'000'000ULL);
    sim::TopologyGraph bus(clock);
    for (int i = 0; i < 3; ++i) {
        bus.add_slave("s" + std::to_string(i), nullptr);
    }
    bus.connect_daisy_chain(300U);
    bus.slave(1).esc.set_clock_drift_ppm(50.0);   // +50 ppm drift
    bus.slave(2).esc.set_clock_drift_ppm(-30.0);  // -30 ppm drift

    int sync0_hits[3] = {0, 0, 0};
    for (int i = 0; i < 3; ++i) {
        bus.slave(static_cast<std::size_t>(i)).esc.set_sync0_callback([&sync0_hits, i](double dt, uint64_t) {
            if (std::abs(dt - 0.001) < 1e-9) {
                ++sync0_hits[i];
            }
        });
    }

    sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
    sim::MiniMaster master(tr);
    CHECK(master.assign_station_addresses(3, 0x1001U));

    const std::vector<uint16_t> addrs = {0x1001U, 0x1002U, 0x1003U};
    CHECK(master.configure_dc_chain(addrs, 1'000'000U, 2'000'000ULL));

    // Exact physical propagation delays recovered via BWR 0x0900: 0 ns, 300 ns, 600 ns!
    CHECK_EQ(bus.slave(0).esc.dc_state().system_time_delay_ns, 0U);
    CHECK_EQ(bus.slave(1).esc.dc_state().system_time_delay_ns, 300U);
    CHECK_EQ(bus.slave(2).esc.dc_state().system_time_delay_ns, 600U);

    // Advance to mid-cycle before first SYNC0 (aligned_start = 13.0ms; step at 12.5ms -> 13.5ms .. 32.5ms)
    clock.advance_ns(2'500'000ULL);
    for (int k = 0; k < 20; ++k) {
        std::array<uint8_t, 8> dc_buf{};
        auto wkc = master.frmw(0x1001U, 0x0910U, dc_buf);
        REQUIRE(wkc.has_value());
        CHECK_EQ(*wkc, 3U);
        clock.advance_ns(1'000'000ULL);
        bus.step_now();
    }

    // All 3 slaves fired 20 synchronized 1ms SYNC0 interrupts, and drift stays tightly locked!
    CHECK_EQ(sync0_hits[0], 20);
    CHECK_EQ(sync0_hits[1], 20);
    CHECK_EQ(sync0_hits[2], 20);
    CHECK(std::abs(bus.slave(1).esc.dc_state().last_system_time_diff_ns) < 200);
    CHECK(std::abs(bus.slave(2).esc.dc_state().last_system_time_diff_ns) < 200);
}

TEST_CASE("Security & spec regressions: high-addr FMMU, empty SM1 WKC=0, RO WKC=0, ring safety, epoch jump") {
    auto esi_res = esi::parse_esi_file("devices/esi/lexium18me_reference.xml");
    REQUIRE(esi_res.ok);
    auto sii_bin = sii::SiiCompiler::compile(esi_res.file.devices[0]);

    sim::VirtualStepClock clock(1'000'000ULL);
    sim::TopologyGraph bus(clock);
    auto& s0 = bus.add_slave("s0", nullptr, esi_res.file.devices[0], sii_bin);
    bus.add_slave("s1", nullptr, esi_res.file.devices[0], sii_bin);
    bus.connect(0, 1, 1, 0, 300U);
    // Deliberately form a ring loop (s1 Port 1 -> s0 Port 2) to verify zero infinite recursion!
    bus.connect(1, 1, 0, 2, 300U);

    sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
    sim::MiniMaster master(tr);
    CHECK_EQ(master.scan_bus(), 2U);
    CHECK(master.assign_station_addresses(2, 0x1001U));

    // 1. Reading empty SM1 mailbox must return WKC == 0 (no stale bytes)
    std::array<uint8_t, 128> mbx_buf{};
    CHECK_EQ(*master.fprd(0x1001U, 0x1400U, mbx_buf), 0U);
    // The mailbox-empty guard must also cover broadcast OR reads and FMMU
    // logical reads (both paths previously returned stale bytes with WKC > 0).
    std::array<uint8_t, 32> brd_buf{};
    CHECK_EQ(*master.brd(0x1400U, brd_buf), 0U);
    CHECK(master.configure_fmmu(0x1001U, 1U,
                                sim::FmmuEntry{128U, 128U, 0U, 7U, 0x1400U, 0U, 0x01U, 0x01U}));
    CHECK_EQ(*master.lrd(128U, mbx_buf), 0U);

    // 2. Writing strictly read-only register 0x0000 must return WKC == 0
    std::array<uint8_t, 2> ro_wr = {0x99, 0x99};
    CHECK_EQ(*master.fpwr(0x1001U, 0x0000U, ro_wr), 0U);
    CHECK_EQ(s0.esc.read_u8(0x0000U), 0x04U);

    // 3. Bit-level FMMU at high logical address >= 0x20000000 (0x80000000) works without 32-bit overflow!
    sim::FmmuEntry hi_fmmu{0x80000000U, 1U, 2U, 5U, 0x1100U, 1U, 0x02U, 0x01U};
    CHECK(master.configure_fmmu(0x1001U, 0, hi_fmmu));
    std::array<uint8_t, 1> bits = {0x3CU};  // bits [2..5] = 0b1111
    CHECK_EQ(*master.lwr(0x80000000U, bits), 1U);
    CHECK_EQ(s0.esc.read_u8(0x1100U), 0x1EU);  // shifted to phys bits [1..4]

    // 4. Crafted 32-bit wraparound LWR at 0xFFFFFFF0 len 32 must not crash or corrupt memory
    std::array<uint8_t, 32> wrap_buf{};
    CHECK_EQ(*master.lwr(0xFFFFFFF0U, wrap_buf), 0U);

    // 5. Large 0x0920 epoch offset jump while SYNC0 is armed must NOT trigger a 1000-tick burst!
    int burst_hits = 0;
    s0.esc.set_sync0_callback([&](double, uint64_t) { ++burst_hits; });
    CHECK(master.configure_dc_chain({0x1001U, 0x1002U}, 1'000'000U, 2'000'000ULL));
    std::array<uint8_t, 8> big_off{};
    proto::write_i64_le(big_off.data(), 850'000'000'000'000'000LL);  // ~27 years epoch offset!
    CHECK_EQ(*master.fpwr(0x1001U, 0x0920U, big_off), 1U);
    clock.advance_ns(1'000'000ULL);
    bus.step_now();
    CHECK(burst_hits <= 2);
}

int main() {
    return simucat::test::run_all_tests("test_esc_fmmu_dc");
}
