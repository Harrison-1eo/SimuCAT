#include "test_framework.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <unistd.h>
#include <new>
#include <string>
#include <thread>
#include <vector>

#if defined(__linux__)
#include <fcntl.h>
#include <filesystem>
#include <unistd.h>
#endif

#include "simucat/esi/esi_model.hpp"
#include "simucat/proto/ecat_frame.hpp"
#include "simucat/proto/endian.hpp"
#include "simucat/sii/sii_compiler.hpp"
#include "simucat/sim/clock.hpp"
#include "simucat/sim/device_behavior.hpp"
#include "simucat/sim/esc_core.hpp"
#include "simucat/sim/mini_master.hpp"
#include "simucat/sim/topology_graph.hpp"
#include "simucat/sim/transport.hpp"

using namespace simucat;

namespace {
thread_local int g_alloc_fail_after = -1;

// ET1100 only allows Start/Length/Control writes while the SM is disabled.
bool write_sm_field(sim::MiniMaster& master, std::size_t sm_index, uint16_t offset,
                    std::span<const uint8_t> value) {
    const uint16_t base = static_cast<uint16_t>(0x0800U + sm_index * 8U);
    std::array<uint8_t, 1> off{0U};
    auto w = master.fpwr(0x1001U, static_cast<uint16_t>(base + 6U), off);
    if (!w || *w != 1U) return false;
    w = master.fpwr(0x1001U, static_cast<uint16_t>(base + offset), value);
    if (!w || *w != 1U) return false;
    std::array<uint8_t, 1> on{1U};
    w = master.fpwr(0x1001U, static_cast<uint16_t>(base + 6U), on);
    return w && *w == 1U;
}

bool write_sm_config(sim::MiniMaster& master, std::size_t sm_index, uint16_t start,
                     uint16_t length, uint8_t control) {
    const uint16_t base = static_cast<uint16_t>(0x0800U + sm_index * 8U);
    std::array<uint8_t, 1> off{0U};
    auto w = master.fpwr(0x1001U, static_cast<uint16_t>(base + 6U), off);
    if (!w || *w != 1U) return false;
    std::array<uint8_t, 2> st{}, len{};
    proto::write_u16_le(st.data(), start);
    proto::write_u16_le(len.data(), length);
    w = master.fpwr(0x1001U, base, st);
    if (!w || *w != 1U) return false;
    w = master.fpwr(0x1001U, static_cast<uint16_t>(base + 2U), len);
    if (!w || *w != 1U) return false;
    w = master.fpwr(0x1001U, static_cast<uint16_t>(base + 4U), std::span<const uint8_t>(&control, 1U));
    if (!w || *w != 1U) return false;
    std::array<uint8_t, 1> on{1U};
    w = master.fpwr(0x1001U, static_cast<uint16_t>(base + 6U), on);
    return w && *w == 1U;
}
}

// Allocation-failure injection used by the FrameBuilder strong-exception test.
// The test executable is self-contained, so replacing global new/delete here is
// deterministic and does not affect library code in other test binaries.
void* operator new(std::size_t size) {
    if (g_alloc_fail_after == 0) {
        g_alloc_fail_after = -1;
        throw std::bad_alloc{};
    }
    if (g_alloc_fail_after > 0) --g_alloc_fail_after;
    void* p = std::malloc(size == 0U ? 1U : size);
    if (!p) throw std::bad_alloc{};
    return p;
}
void* operator new[](std::size_t size) { return ::operator new(size); }
void operator delete(void* p) noexcept { std::free(p); }
void operator delete[](void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }
void operator delete[](void* p, std::size_t) noexcept { std::free(p); }

namespace {

class CountingBehavior final : public sim::IDeviceBehavior {
public:
    int cycles = 0;
    std::vector<double> dts;
    std::vector<std::vector<uint8_t>> rx_snapshots;

    void on_init(sim::DeviceContext&) override {}
    void on_cycle_step(double dt_sec, sim::DeviceContext& ctx) override {
        ++cycles;
        dts.push_back(dt_sec);
        rx_snapshots.emplace_back(ctx.rx_pdo.begin(), ctx.rx_pdo.end());
    }
    std::string inspect_state_json() const override { return "{}"; }
};

}  // namespace

TEST_CASE("FrameBuilder keeps a consistent datagram list when reserve throws") {
    proto::FrameBuilder fb;
    std::array<uint8_t, 32> payload{};
    payload.fill(0x5AU);
    for (int i = 0; i < 32; ++i) {
        REQUIRE(fb.add_datagram(proto::Command::BRD, static_cast<uint8_t>(i), 0U, 0x1300U,
                                payload));
    }
    REQUIRE(fb.datagram_count() == 32U);

    const auto check_unchanged = [&]() {
        CHECK_EQ(fb.datagram_count(), 32U);
        auto frame = fb.build();
        const auto view = proto::FrameView::parse(frame);
        REQUIRE(view.has_value());
        CHECK_EQ(view->datagram_count(), 32U);
    };

    // Fail the second allocation: dgram_offsets_.reserve has succeeded but
    // payload_buf_.reserve throws.  The old implementation had already pushed
    // the offset and could make build() read beyond payload_buf_.
    bool threw = false;
    g_alloc_fail_after = 1;
    try {
        (void)fb.add_datagram(proto::Command::BRD, 99U, 0U, 0x1300U, payload);
    } catch (const std::bad_alloc&) {
        threw = true;
    }
    g_alloc_fail_after = -1;
    CHECK(threw);
    check_unchanged();

    // Fail the first allocation in the same path as well.
    threw = false;
    g_alloc_fail_after = 0;
    try {
        (void)fb.add_datagram(proto::Command::BRD, 99U, 0U, 0x1300U, payload);
    } catch (const std::bad_alloc&) {
        threw = true;
    }
    g_alloc_fail_after = -1;
    CHECK(threw);
    check_unchanged();
    CHECK(fb.add_datagram(proto::Command::BRD, 99U, 0U, 0x1300U, payload));
    CHECK_EQ(fb.datagram_count(), 33U);
}

TEST_CASE("FrameView rejects reserved bits and builder enforces command length rules") {
    proto::FrameBuilder good_builder;
    std::array<uint8_t, 16> payload{};
    REQUIRE(good_builder.add_datagram(proto::Command::BRD, 1U, 0U, 0U, payload));
    auto good = good_builder.build();
    REQUIRE(proto::FrameView::parse(good).has_value());

    for (unsigned bit = 11; bit <= 13; ++bit) {
        auto bad = good;
        const uint16_t lf = proto::read_u16_le(bad.data() + 16U + 6U);
        proto::write_u16_le(bad.data() + 16U + 6U,
                            static_cast<uint16_t>(lf | (1U << bit)));
        CHECK(!proto::FrameView::parse(bad).has_value());
    }
    {
        auto bad = good;
        const uint16_t hdr = proto::read_u16_le(bad.data() + 14U);
        proto::write_u16_le(bad.data() + 14U, static_cast<uint16_t>(hdr | 0x0800U));
        CHECK(!proto::FrameView::parse(bad).has_value());
    }
    {
        proto::FrameBuilder fb;
        std::array<uint8_t, 33> too_long{};
        CHECK(!fb.add_datagram(proto::Command::BRD, 1U, 0U, 0U, too_long));
        CHECK_EQ(fb.datagram_count(), 0U);
        std::array<uint8_t, 1> nop_payload{1U};
        CHECK(!fb.add_datagram(proto::Command::NOP, 1U, 0U, 0U, nop_payload));
        CHECK(!fb.add_datagram(proto::Command::LRD, 1U, 0U, 0U, payload));
        CHECK(!fb.add_logical_datagram(proto::Command::FPRD, 1U, 0U, payload));
    }
    {
        proto::FrameBuilder max_frame;
        std::array<uint8_t, 1486> max_payload{};
        REQUIRE(max_frame.add_datagram(proto::Command::FPWR, 1U, 0x1001U, 0x1000U,
                                       max_payload));
        auto frame = max_frame.build();
        CHECK_EQ(frame.size(), proto::kMaxEthFrameSize);
        auto view = proto::FrameView::parse(frame);
        REQUIRE(view.has_value());
        CHECK_EQ(view->datagram_at(0)->data_length(), 1486U);
    }
}

TEST_CASE("PD RX events are coalesced per slave per frame with real elapsed dt") {
    sim::VirtualStepClock clock(0);
    sim::TopologyGraph bus(clock);
    bus.set_master_wire_delay_ns(0U);
    auto behavior = std::make_unique<CountingBehavior>();
    auto* counting = behavior.get();
    auto& node = bus.add_slave("axis", std::move(behavior));

    sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
    sim::MiniMaster master(tr);
    REQUIRE(master.assign_station_addresses(1, 0x1001U));

    // SM2: 8 bytes at 0x1000, ECAT-write process outputs, enabled.
    std::array<uint8_t, 2> start{};
    proto::write_u16_le(start.data(), 0x1000U);
    std::array<uint8_t, 2> len{};
    proto::write_u16_le(len.data(), 8U);
    std::array<uint8_t, 1> control{0x24U};
    std::array<uint8_t, 1> active{0x01U};
    REQUIRE(master.fpwr(0x1001U, 0x0810U, start));
    REQUIRE(master.fpwr(0x1001U, 0x0812U, len));
    REQUIRE(master.fpwr(0x1001U, 0x0814U, control));
    REQUIRE(master.fpwr(0x1001U, 0x0816U, active));
    node.esc.set_require_dc_sync0_for_op(false);

    // First frame: three direct FPWR datagrams target overlapping parts of SM2.
    // The device must run once, after all three writes, and see the final PDO.
    clock.advance_ns(5'000'000ULL);
    proto::FrameBuilder direct;
    std::array<uint8_t, 4> d0{1U, 2U, 3U, 4U};
    std::array<uint8_t, 4> d1{5U, 6U, 7U, 8U};
    std::array<uint8_t, 2> d2{9U, 10U};
    REQUIRE(direct.add_datagram(proto::Command::FPWR, 1U, 0x1001U, 0x1000U, d0));
    REQUIRE(direct.add_datagram(proto::Command::FPWR, 2U, 0x1001U, 0x1004U, d1));
    REQUIRE(direct.add_datagram(proto::Command::FPWR, 3U, 0x1001U, 0x1000U, d2));
    REQUIRE(master.transact_frame(direct).has_value());
    CHECK_EQ(counting->cycles, 1);
    REQUIRE(counting->dts.size() == 1U);
    CHECK(counting->dts[0] > 0.0049 && counting->dts[0] < 0.0051);
    const std::vector<uint8_t> expected_direct{9U, 10U, 3U, 4U, 5U, 6U, 7U, 8U};
    REQUIRE(counting->rx_snapshots.size() == 1U);
    CHECK(counting->rx_snapshots[0] == expected_direct);

    // Same timestamp again: dt must be exactly zero, not a fallback 1 ms.
    proto::FrameBuilder direct_again;
    REQUIRE(direct_again.add_datagram(proto::Command::FPWR, 4U, 0x1001U, 0x1000U, d0));
    REQUIRE(direct_again.add_datagram(proto::Command::FPWR, 5U, 0x1001U, 0x1004U, d1));
    REQUIRE(master.transact_frame(direct_again).has_value());
    CHECK_EQ(counting->cycles, 2);
    REQUIRE(counting->dts.size() == 2U);
    CHECK_EQ(counting->dts[1], 0.0);

    // Install a valid 8-byte write FMMU for logical 0..8 -> SM2, then send two
    // LWR datagrams in one frame.  Both touch SM2 but still produce one event.
    CHECK(master.configure_fmmu(0x1001U, 0U,
                                sim::FmmuEntry{0U, 8U, 0U, 7U, 0x1000U, 0U, 0x02U, 0x01U}));
    clock.advance_ns(2'000'000ULL);
    proto::FrameBuilder logical;
    std::array<uint8_t, 4> l0{0xA0U, 0xA1U, 0xA2U, 0xA3U};
    std::array<uint8_t, 4> l1{0xB0U, 0xB1U, 0xB2U, 0xB3U};
    REQUIRE(logical.add_logical_datagram(proto::Command::LWR, 6U, 0U, l0));
    REQUIRE(logical.add_logical_datagram(proto::Command::LWR, 7U, 4U, l1));
    REQUIRE(master.transact_frame(logical).has_value());
    CHECK_EQ(counting->cycles, 3);
    REQUIRE(counting->dts.size() == 3U);
    CHECK(counting->dts[2] > 0.0019 && counting->dts[2] < 0.0021);
    const std::vector<uint8_t> expected_logical{0xA0U, 0xA1U, 0xA2U, 0xA3U,
                                                 0xB0U, 0xB1U, 0xB2U, 0xB3U};
    REQUIRE(counting->rx_snapshots.size() == 3U);
    CHECK(counting->rx_snapshots[2] == expected_logical);
    CHECK(!node.esc.pd_rx_event_pending());
}

TEST_CASE("AL status codes use the ETG numeric values for SM, FMMU and DC failures") {
    auto esi_res = esi::parse_esi_file("devices/esi/lexium18me_reference.xml");
    REQUIRE(esi_res.ok);
    const auto sii = sii::SiiCompiler::compile(esi_res.file.devices[0]);

    // SM0 mailbox length below the required frame size -> 0x0016.
    {
        sim::VirtualStepClock clock(1'000'000ULL);
        sim::TopologyGraph bus(clock);
        auto& node = bus.add_slave("s", nullptr, esi_res.file.devices[0], sii);
        sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
        sim::MiniMaster master(tr);
        REQUIRE(master.assign_station_addresses(1, 0x1001U));
        std::array<uint8_t, 2> short_len{};
        proto::write_u16_le(short_len.data(), 8U);
        REQUIRE(write_sm_field(master, 0U, 2U, short_len));
        CHECK(!master.request_al_state(0x1001U, sim::AlState::PreOp));
        CHECK_EQ(node.esc.al_status_code(), 0x0016U);
        CHECK_EQ(node.esc.al_status_code(), sim::al_status::kInvalidMailboxConfig);
    }

    // SM1 overlapping SM0 is a mailbox configuration error: mailbox codes have
    // priority over the generic SM overlap code 0x0017.
    {
        sim::VirtualStepClock clock(1'000'000ULL);
        sim::TopologyGraph bus(clock);
        auto& node = bus.add_slave("s", nullptr, esi_res.file.devices[0], sii);
        sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
        sim::MiniMaster master(tr);
        REQUIRE(master.assign_station_addresses(1, 0x1001U));
        const auto sm0 = node.esc.read_sm(0);
        std::array<uint8_t, 2> overlap_start{};
        proto::write_u16_le(overlap_start.data(), sm0.start_addr);
        REQUIRE(write_sm_field(master, 1U, 0U, overlap_start));
        CHECK(!master.request_al_state(0x1001U, sim::AlState::PreOp));
        CHECK_EQ(node.esc.al_status_code(), 0x0016U);
        CHECK_EQ(node.esc.al_status_code(), sim::al_status::kInvalidMailboxConfig);
    }

    // SM0 out-of-DPRAM range is also an invalid mailbox configuration.
    {
        sim::VirtualStepClock clock(1'000'000ULL);
        sim::TopologyGraph bus(clock);
        auto& node = bus.add_slave("s", nullptr, esi_res.file.devices[0], sii);
        sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
        sim::MiniMaster master(tr);
        REQUIRE(master.assign_station_addresses(1, 0x1001U));
        std::array<uint8_t, 2> bad_start{};
        proto::write_u16_le(bad_start.data(), 0x0100U);
        REQUIRE(write_sm_field(master, 0U, 0U, bad_start));
        CHECK(!master.request_al_state(0x1001U, sim::AlState::PreOp));
        CHECK_EQ(node.esc.al_status_code(), 0x0016U);
    }

    // Out-of-DPRAM non-mailbox SM range -> 0x0017.
    {
        sim::VirtualStepClock clock(1'000'000ULL);
        sim::TopologyGraph bus(clock);
        auto& node = bus.add_slave("s", nullptr, esi_res.file.devices[0], sii);
        sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
        sim::MiniMaster master(tr);
        REQUIRE(master.assign_station_addresses(1, 0x1001U));
        REQUIRE(write_sm_config(master, 3U, 0x0600U, 8U, 0x24U));
        CHECK(!master.request_al_state(0x1001U, sim::AlState::PreOp));
        CHECK_EQ(node.esc.al_status_code(), 0x0017U);
    }

    // Non-mailbox process SM overlap -> generic SM configuration error 0x0017.
    {
        sim::VirtualStepClock clock(1'000'000ULL);
        sim::TopologyGraph bus(clock);
        auto& node = bus.add_slave("s", nullptr, esi_res.file.devices[0], sii);
        sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
        sim::MiniMaster master(tr);
        REQUIRE(master.assign_station_addresses(1, 0x1001U));
        const auto sm2 = node.esc.read_sm(2);
        REQUIRE(write_sm_config(master, 3U, sm2.start_addr, 8U, 0x24U));
        CHECK(!master.request_al_state(0x1001U, sim::AlState::PreOp));
        CHECK_EQ(node.esc.al_status_code(), 0x0017U);
    }

    // Invalid SM2 output / SM3 input configuration -> 0x001D / 0x001E.
    {
        sim::VirtualStepClock clock(1'000'000ULL);
        sim::TopologyGraph bus(clock);
        auto& node = bus.add_slave("s", nullptr, esi_res.file.devices[0], sii);
        sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
        sim::MiniMaster master(tr);
        REQUIRE(master.assign_station_addresses(1, 0x1001U));
        const auto sm2 = node.esc.read_sm(2);
        REQUIRE(write_sm_config(master, 2U, sm2.start_addr, 0U, sm2.control));
        REQUIRE(master.request_al_state(0x1001U, sim::AlState::PreOp));
        CHECK(!master.request_al_state(0x1001U, sim::AlState::SafeOp));
        CHECK_EQ(node.esc.al_status_code(), 0x001DU);
        CHECK_EQ(node.esc.al_status_code(), sim::al_status::kInvalidOutputConfig);
    }
    {
        sim::VirtualStepClock clock(1'000'000ULL);
        sim::TopologyGraph bus(clock);
        auto& node = bus.add_slave("s", nullptr, esi_res.file.devices[0], sii);
        sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
        sim::MiniMaster master(tr);
        REQUIRE(master.assign_station_addresses(1, 0x1001U));
        const auto sm3 = node.esc.read_sm(3);
        REQUIRE(write_sm_config(master, 3U, sm3.start_addr, 0U, sm3.control));
        REQUIRE(master.request_al_state(0x1001U, sim::AlState::PreOp));
        CHECK(!master.request_al_state(0x1001U, sim::AlState::SafeOp));
        CHECK_EQ(node.esc.al_status_code(), 0x001EU);
        CHECK_EQ(node.esc.al_status_code(), sim::al_status::kInvalidInputConfig);
    }

    // Invalid read-only FMMU -> 0x001E, invalid write FMMU -> 0x001D.
    {
        sim::VirtualStepClock clock(1'000'000ULL);
        sim::TopologyGraph bus(clock);
        auto& node = bus.add_slave("s", nullptr, esi_res.file.devices[0], sii);
        sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
        sim::MiniMaster master(tr);
        REQUIRE(master.assign_station_addresses(1, 0x1001U));
        CHECK(master.configure_fmmu(0x1001U, 0U,
                                    sim::FmmuEntry{0U, 4U, 0U, 7U, 0x0100U, 0U, 0x01U, 0x01U}));
        REQUIRE(master.request_al_state(0x1001U, sim::AlState::PreOp));
        CHECK(!master.request_al_state(0x1001U, sim::AlState::SafeOp));
        CHECK_EQ(node.esc.al_status_code(), 0x001EU);
    }
    {
        sim::VirtualStepClock clock(1'000'000ULL);
        sim::TopologyGraph bus(clock);
        auto& node = bus.add_slave("s", nullptr, esi_res.file.devices[0], sii);
        sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
        sim::MiniMaster master(tr);
        REQUIRE(master.assign_station_addresses(1, 0x1001U));
        CHECK(master.configure_fmmu(0x1001U, 0U,
                                    sim::FmmuEntry{0U, 4U, 0U, 7U, 0x0100U, 0U, 0x02U, 0x01U}));
        REQUIRE(master.request_al_state(0x1001U, sim::AlState::PreOp));
        CHECK(!master.request_al_state(0x1001U, sim::AlState::SafeOp));
        CHECK_EQ(node.esc.al_status_code(), 0x001DU);
    }

    // Physically aliased FMMUs are legal (ET1100 permits multiple FMMUs to
    // map the same physical memory).  Both logical ranges write their data
    // in ascending FMMU order.
    {
        sim::VirtualStepClock clock(1'000'000ULL);
        sim::TopologyGraph bus(clock);
        auto& node = bus.add_slave("s", nullptr, esi_res.file.devices[0], sii);
        sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
        sim::MiniMaster master(tr);
        REQUIRE(master.assign_station_addresses(1, 0x1001U));
        CHECK(master.configure_fmmu(0x1001U, 0U,
                                    sim::FmmuEntry{0U, 4U, 0U, 7U, 0x1100U, 0U, 0x02U, 0x01U}));
        CHECK(master.configure_fmmu(0x1001U, 1U,
                                    sim::FmmuEntry{4U, 4U, 0U, 7U, 0x1102U, 0U, 0x02U, 0x01U}));
        REQUIRE(master.request_al_state(0x1001U, sim::AlState::PreOp));
        CHECK(master.request_al_state(0x1001U, sim::AlState::SafeOp));
        std::array<uint8_t, 8> data{1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U};
        CHECK_EQ(*master.lwr(0U, data), 1U);
        CHECK_EQ(node.esc.read_u8(0x1100U), 1U);
        CHECK_EQ(node.esc.read_u8(0x1101U), 2U);
        CHECK_EQ(node.esc.read_u8(0x1102U), 5U);
        CHECK_EQ(node.esc.read_u8(0x1103U), 6U);
        CHECK_EQ(node.esc.read_u8(0x1104U), 7U);
        CHECK_EQ(node.esc.read_u8(0x1105U), 8U);
    }

    // DC SYNC0 cycle time zero -> 0x0035, not 0x001A Synchronization error.
    {
        sim::VirtualStepClock clock(1'000'000ULL);
        sim::TopologyGraph bus(clock);
        auto& node = bus.add_slave("s", nullptr, esi_res.file.devices[0], sii);
        node.esc.set_require_dc_sync0_for_op(true);
        sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
        sim::MiniMaster master(tr);
        REQUIRE(master.assign_station_addresses(1, 0x1001U));
        REQUIRE(master.request_al_state(0x1001U, sim::AlState::PreOp));
        REQUIRE(master.request_al_state(0x1001U, sim::AlState::SafeOp));
        CHECK(!master.request_al_state(0x1001U, sim::AlState::Op));
        CHECK_EQ(node.esc.al_status_code(), 0x0035U);
        CHECK_EQ(node.esc.al_status_code(), sim::al_status::kDcInvalidSyncCycleTime);
    }
}

TEST_CASE("FMMU overlap is legal and uses the lowest matching FMMU per direction") {
    auto esi_res = esi::parse_esi_file("devices/esi/lexium18me_reference.xml");
    REQUIRE(esi_res.ok);
    auto sii = sii::SiiCompiler::compile(esi_res.file.devices[0]);
    REQUIRE(!sii.empty());
    sim::VirtualStepClock clock(1'000'000ULL);
    sim::TopologyGraph bus(clock);
    auto& node = bus.add_slave("s", nullptr, esi_res.file.devices[0], sii);
    sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
    sim::MiniMaster master(tr);
    REQUIRE(master.assign_station_addresses(1, 0x1001U));
    REQUIRE(master.request_al_state(0x1001U, sim::AlState::PreOp));

    auto entry = [](uint32_t logical, uint16_t physical, uint8_t type) {
        sim::FmmuEntry f{};
        f.logical_start_addr = logical;
        f.length = 4U;
        f.logical_start_bit = 0U;
        f.logical_stop_bit = 7U;
        f.physical_start_addr = physical;
        f.physical_start_bit = 0U;
        f.type = type;
        f.activate = 1U;
        return f;
    };
    CHECK(master.configure_fmmu(0x1001U, 0U, entry(0U, 0x1200U, 0x01U)));
    CHECK(master.configure_fmmu(0x1001U, 1U, entry(0U, 0x1300U, 0x01U)));
    CHECK(master.configure_fmmu(0x1001U, 2U, entry(4U, 0x1200U, 0x02U)));
    CHECK(master.configure_fmmu(0x1001U, 3U, entry(4U, 0x1300U, 0x02U)));
    CHECK(master.configure_fmmu(0x1001U, 4U, entry(8U, 0x1500U, 0x01U)));
    CHECK(master.configure_fmmu(0x1001U, 5U, entry(8U, 0x1400U, 0x02U)));
    CHECK(master.configure_fmmu(0x1001U, 6U, entry(12U, 0x1200U, 0x00U)));
    std::array<uint8_t, 4> low_read{0xA1U, 0xA2U, 0xA3U, 0xA4U};
    std::array<uint8_t, 4> high_read{0xB1U, 0xB2U, 0xB3U, 0xB4U};
    std::array<uint8_t, 4> comp_read{0xC1U, 0xC2U, 0xC3U, 0xC4U};
    CHECK_EQ(*master.fpwr(0x1001U, 0x1200U, low_read), 1U);
    CHECK_EQ(*master.fpwr(0x1001U, 0x1300U, high_read), 1U);
    CHECK_EQ(*master.fpwr(0x1001U, 0x1500U, comp_read), 1U);
    REQUIRE(master.request_al_state(0x1001U, sim::AlState::SafeOp));

    std::array<uint8_t, 4> out{};
    CHECK_EQ(*master.lrd(0U, out), 1U);
    CHECK(out == low_read);

    std::array<uint8_t, 4> write_data{0x11U, 0x22U, 0x33U, 0x44U};
    CHECK_EQ(*master.lwr(4U, write_data), 1U);
    CHECK_EQ(node.esc.read_u8(0x1200U), 0x11U);
    CHECK_EQ(node.esc.read_u32(0x1300U), 0xB4B3B2B1U);

    std::array<uint8_t, 4> read_write{0x51U, 0x52U, 0x53U, 0x54U};
    CHECK_EQ(*master.lrw(8U, read_write), 3U);  // read (+1) and write (+2)
    CHECK(read_write == comp_read);
    CHECK_EQ(node.esc.read_u8(0x1400U), 0x51U);
    CHECK_EQ(node.esc.read_u32(0x1500U), 0xC4C3C2C1U);
}

TEST_CASE("PREOP active FMMU is validated before logical datagrams") {
    sim::VirtualStepClock clock(1'000'000ULL);
    sim::TopologyGraph bus(clock);
    auto& node = bus.add_slave("s", nullptr);
    sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
    sim::MiniMaster master(tr);
    REQUIRE(master.assign_station_addresses(1, 0x1001U));
    REQUIRE(node.esc.al_state() == sim::AlState::Init);

    // Malicious active write FMMU maps logical 0 to the station-address
    // register 0x0010 outside the approved DPRAM window.
    REQUIRE(master.configure_fmmu(0x1001U, 0U,
                                  sim::FmmuEntry{0U, 2U, 0U, 7U, 0x0010U, 0U, 0x02U, 0x01U}));
    std::array<uint8_t, 2> evil{0x34U, 0x12U};
    const auto write = master.lwr(0U, evil);
    REQUIRE(write.has_value());
    CHECK_EQ(*write, 0U);
    CHECK_EQ(node.esc.station_address(), 0x1001U);

    std::array<uint8_t, 2> readback{0xAAU, 0xBBU};
    const auto read = master.lrd(0U, readback);
    REQUIRE(read.has_value());
    CHECK_EQ(*read, 0U);
    CHECK_EQ(readback[0], 0xAAU);
    CHECK_EQ(readback[1], 0xBBU);

    // A valid mapping installed afterwards is accepted and still works.
    REQUIRE(master.configure_fmmu(0x1001U, 0U,
                                  sim::FmmuEntry{0U, 2U, 0U, 7U, 0x1000U, 0U, 0x02U, 0x01U}));
    std::array<uint8_t, 2> ok{0x5AU, 0xA5U};
    const auto valid = master.lwr(0U, ok);
    REQUIRE(valid.has_value());
    CHECK_EQ(*valid, 1U);
    CHECK_EQ(node.esc.read_u8(0x1000U), 0x5AU);
    CHECK_EQ(node.esc.read_u8(0x1001U), 0xA5U);
}

TEST_CASE("DC timestamps propagate along physical paths for branches, delays and rings") {
    auto send_bwr = [](sim::TopologyGraph& bus, sim::MiniMaster& master) {
        std::array<uint8_t, 4> zero{};
        auto wkc = master.bwr(0x0900U, zero);
        if (wkc) CHECK_EQ(*wkc, bus.slave_count());
    };

    // Branch A is split as 100+200 ns, branch B is one 300 ns link.  Both
    // leaves have the same physical path length and must receive identical
    // timestamps; DFS order must not leak branch A's round trip into branch B.
    {
        sim::VirtualStepClock clock(1'000'000ULL);
        sim::TopologyGraph bus(clock);
        bus.set_master_wire_delay_ns(0U);
        for (int i = 0; i < 4; ++i) bus.add_slave("s" + std::to_string(i), nullptr);
        REQUIRE(bus.connect(0U, 1U, 1U, 0U, 100U));
        REQUIRE(bus.connect(1U, 1U, 3U, 0U, 200U));
        REQUIRE(bus.connect(0U, 2U, 2U, 0U, 300U));
        sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
        sim::MiniMaster master(tr);
        REQUIRE(master.assign_station_addresses(4, 0x1001U));
        const uint64_t t0 = clock.now_ns();
        send_bwr(bus, master);
        const auto& d0 = bus.slave(0).esc.dc_state();
        const auto& d1 = bus.slave(1).esc.dc_state();
        const auto& d2 = bus.slave(2).esc.dc_state();
        const auto& d3 = bus.slave(3).esc.dc_state();
        CHECK_EQ(d1.rx_time_port[0], static_cast<uint32_t>(t0 + 100U));
        CHECK_EQ(d3.rx_time_port[0], static_cast<uint32_t>(t0 + 300U));
        CHECK_EQ(d2.rx_time_port[0], static_cast<uint32_t>(t0 + 300U));  // equal-depth leaf
        CHECK_EQ(d0.rx_time_port[1], static_cast<uint32_t>(t0 + 600U));
        CHECK_EQ(d0.rx_time_port[2], static_cast<uint32_t>(t0 + 600U));  // equal-length branches
        CHECK_EQ(d1.rx_time_port[1], static_cast<uint32_t>(t0 + 500U));
    }

    // Ring: 0.P1 -> 1.P0 -> 1.P1 -> 0.P2.  State visits remain bounded, each
    // slave is processed once, and timestamps follow the two physical paths.
    {
        sim::VirtualStepClock clock(2'000'000ULL);
        sim::TopologyGraph bus(clock);
        bus.set_master_wire_delay_ns(0U);
        bus.add_slave("s0", nullptr);
        bus.add_slave("s1", nullptr);
        REQUIRE(bus.connect(0U, 1U, 1U, 0U, 300U));
        REQUIRE(bus.connect(1U, 1U, 0U, 2U, 300U));
        sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
        sim::MiniMaster master(tr);
        REQUIRE(master.assign_station_addresses(2, 0x1001U));
        const uint64_t t0 = clock.now_ns();
        const uint64_t frames_before = bus.frames_processed();
        send_bwr(bus, master);
        CHECK_EQ(bus.frames_processed(), frames_before + 1U);
        const auto& d0 = bus.slave(0).esc.dc_state();
        const auto& d1 = bus.slave(1).esc.dc_state();
        // Both directions of the ring are physical paths: the root forwards
        // out both ports at t0, so the other slave sees the frame at both
        // ingress ports after 300 ns, and the return paths reach the root
        // ports after 600 ns.  Later looped-around DFS events must not
        // overwrite these earliest physical arrivals.
        CHECK_EQ(d0.rx_time_port[0], static_cast<uint32_t>(t0));
        CHECK_EQ(d1.rx_time_port[0], static_cast<uint32_t>(t0 + 300U));
        CHECK_EQ(d1.rx_time_port[1], static_cast<uint32_t>(t0 + 300U));
        CHECK_EQ(d0.rx_time_port[1], static_cast<uint32_t>(t0 + 600U));
        CHECK_EQ(d0.rx_time_port[2], static_cast<uint32_t>(t0 + 600U));
    }
}

TEST_CASE("Ring PCAP response timestamp uses the earliest physical return") {
    sim::VirtualStepClock clock(1'000'000ULL);
    sim::TopologyGraph bus(clock);
    bus.set_master_wire_delay_ns(0U);
    bus.add_slave("s0", nullptr);
    bus.add_slave("s1", nullptr);
    REQUIRE(bus.connect(0U, 1U, 1U, 0U, 300'000U));
    REQUIRE(bus.connect(1U, 1U, 0U, 2U, 300'000U));
    sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
    sim::MiniMaster master(tr);
    REQUIRE(master.assign_station_addresses(2, 0x1001U));

    const std::string path = (std::filesystem::temp_directory_path() /
                              ("simucat_esc_ring_timing_" + std::to_string(::getpid()) + ".pcap"))
                                 .string();
    proto::PcapRecorder recorder;
    REQUIRE(recorder.open(path, true));
    bus.set_pcap_recorder(&recorder);
    std::array<uint8_t, 4> zero{};
    auto wkc = master.bwr(0x0900U, zero);
    REQUIRE(wkc.has_value());
    CHECK_EQ(*wkc, 2U);
    CHECK_EQ(recorder.packet_count(), 2U);
    REQUIRE(recorder.close());

    std::ifstream in(path, std::ios::binary);
    REQUIRE(in.is_open());
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(in)),
                               std::istreambuf_iterator<char>());
    REQUIRE(bytes.size() >= 24U + 2U * 16U);
    const uint32_t len1 = proto::read_u32_le(bytes.data() + 24U + 8U);
    REQUIRE(bytes.size() >= 24U + 16U + len1 + 16U);
    const uint64_t ts1 = static_cast<uint64_t>(proto::read_u32_le(bytes.data() + 24U)) * 1'000'000'000ULL +
                         static_cast<uint64_t>(proto::read_u32_le(bytes.data() + 28U)) * 1'000ULL;
    const std::size_t p2 = 24U + 16U + len1;
    const uint64_t ts2 = static_cast<uint64_t>(proto::read_u32_le(bytes.data() + p2)) * 1'000'000'000ULL +
                         static_cast<uint64_t>(proto::read_u32_le(bytes.data() + p2 + 4U)) * 1'000ULL;
    // Two parallel 300 us root links: the frame reaches both neighbours after
    // 300 us and all returns reach the root ports after 600 us.  That is the
    // physical shortest round trip; DFS unwind sums used to report 1.8 ms.
    CHECK_EQ(ts2 - ts1, 600'000ULL);
    std::remove(path.c_str());
}

TEST_CASE("DC SYNC1 is derived from SYNC0 plus relative delay and 0998 is read-only") {
    sim::VirtualStepClock clock(0);
    sim::TopologyGraph bus(clock);
    bus.set_master_wire_delay_ns(0U);
    auto& node = bus.add_slave("s", nullptr);
    sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
    sim::MiniMaster master(tr);
    REQUIRE(master.assign_station_addresses(1, 0x1001U));

    std::array<uint8_t, 8> start{};
    proto::write_u64_le(start.data(), 10'000'000ULL);
    CHECK_EQ(*master.fpwr(0x1001U, 0x0990U, start), 1U);
    std::array<uint8_t, 4> cycle{};
    proto::write_u32_le(cycle.data(), 1'000'000U);
    CHECK_EQ(*master.fpwr(0x1001U, 0x09A0U, cycle), 1U);
    std::array<uint8_t, 4> delay{};
    proto::write_u32_le(delay.data(), 250'000U);
    CHECK_EQ(*master.fpwr(0x1001U, 0x09A4U, delay), 1U);
    std::array<uint8_t, 1> activation{0x07U};  // SyncOut + SYNC0 + SYNC1
    CHECK_EQ(*master.fpwr(0x1001U, 0x0981U, activation), 1U);

    auto& esc = node.esc;
    CHECK_EQ(esc.read_u64(0x0998U), 10'250'000ULL);
    // Start writes must refresh the public read-only mirrors immediately.
    std::array<uint8_t, 8> shifted_start{};
    proto::write_u64_le(shifted_start.data(), 10'500'000ULL);
    CHECK_EQ(*master.fpwr(0x1001U, 0x0990U, shifted_start), 1U);
    CHECK_EQ(esc.dc_state().next_sync0_time_ns, 10'500'000ULL);
    CHECK_EQ(esc.read_u64(0x0998U), 10'750'000ULL);
    CHECK_EQ(*master.fpwr(0x1001U, 0x0990U, start), 1U);
    CHECK_EQ(esc.read_u64(0x0998U), 10'250'000ULL);

    // Cycle=0 makes SYNC1 inactive: 0x0984 pending and 0x0998 must clear.
    std::array<uint8_t, 4> off_cycle{};
    CHECK_EQ(*master.fpwr(0x1001U, 0x09A0U, off_cycle), 1U);
    CHECK(!esc.dc_state().sync1_active());
    CHECK_EQ(esc.read_u8(0x0984U) & 0x02U, 0U);
    CHECK_EQ(esc.read_u64(0x0998U), 0U);
    CHECK_EQ(*master.fpwr(0x1001U, 0x09A0U, cycle), 1U);
    CHECK(esc.dc_state().sync1_active());
    CHECK_EQ(esc.read_u8(0x0984U) & 0x02U, 0x02U);
    CHECK_EQ(esc.read_u64(0x0998U), 10'250'000ULL);

    int hits = 0;
    double last_dt = 0.0;
    uint64_t last_time = 0;
    node.esc.set_sync1_callback([&](double dt, uint64_t time_ns) {
        ++hits;
        last_dt = dt;
        last_time = time_ns;
    });
    CHECK(esc.dc_state().sync1_active());
    CHECK_EQ(esc.dc_state().sync1_delay_ns, 250'000U);
    CHECK_EQ(esc.read_u8(0x0984U) & 0x02U, 0x02U);  // first SYNC1 pulse pending
    CHECK_EQ(esc.read_u64(0x0998U), 10'250'000ULL);  // Next SYNC1 Pulse

    // 0x0998..0x099F is read-only Next SYNC1 Pulse, not a start-time register.
    std::array<uint8_t, 8> bogus{};
    proto::write_u64_le(bogus.data(), 99'000'000ULL);
    const auto ro_write = master.fpwr(0x1001U, 0x0998U, bogus);
    REQUIRE(ro_write.has_value());
    CHECK_EQ(*ro_write, 0U);
    CHECK_EQ(esc.read_u64(0x0998U), 10'250'000ULL);

    esc.step_time(10'249'999ULL);
    CHECK_EQ(hits, 0);
    esc.step_time(10'250'000ULL);
    CHECK_EQ(hits, 1);
    CHECK_NEAR(last_dt, 0.001, 1e-12);
    CHECK_EQ(last_time, 10'250'000ULL);
    CHECK_EQ(esc.read_u8(0x0984U) & 0x02U, 0U);  // first pulse happened
    CHECK_EQ(esc.read_u64(0x0998U), 11'250'000ULL);
    esc.step_time(10'500'000ULL);
    CHECK_EQ(hits, 1);
    esc.step_time(11'250'000ULL);
    CHECK_EQ(hits, 2);
    CHECK_EQ(esc.dc_state().sync1_count, 2U);
    CHECK_EQ(esc.read_u8(0x098FU), 0x00U);
}

TEST_CASE("SYNC0 period change after start preserves phase and refreshes read-only mirrors") {
    sim::VirtualStepClock clock(0);
    sim::TopologyGraph bus(clock);
    bus.set_master_wire_delay_ns(0U);
    auto& node = bus.add_slave("s", nullptr);
    sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
    sim::MiniMaster master(tr);
    REQUIRE(master.assign_station_addresses(1, 0x1001U));
    auto& esc = node.esc;

    std::array<uint8_t, 8> start{};
    proto::write_u64_le(start.data(), 10'000'000ULL);
    CHECK_EQ(*master.fpwr(0x1001U, 0x0990U, start), 1U);
    std::array<uint8_t, 4> cycle1{};
    proto::write_u32_le(cycle1.data(), 1'000'000U);
    CHECK_EQ(*master.fpwr(0x1001U, 0x09A0U, cycle1), 1U);
    std::array<uint8_t, 4> delay{};
    proto::write_u32_le(delay.data(), 250'000U);
    CHECK_EQ(*master.fpwr(0x1001U, 0x09A4U, delay), 1U);
    std::array<uint8_t, 1> activation{0x07U};
    CHECK_EQ(*master.fpwr(0x1001U, 0x0981U, activation), 1U);

    int hits = 0;
    uint64_t last_fire = 0;
    esc.set_sync0_callback([&](double, uint64_t time_ns) {
        ++hits;
        last_fire = time_ns;
    });

    clock.advance_ns(10'000'000ULL);
    bus.step_now();
    CHECK_EQ(hits, 1);
    CHECK_EQ(last_fire, 10'000'000ULL);
    CHECK_EQ(esc.dc_state().next_sync0_time_ns, 11'000'000ULL);
    // SYNC1 delay is 250 us, so the pending pulse from the 10 ms SYNC0 is next.
    CHECK_EQ(esc.read_u64(0x0998U), 10'250'000ULL);

    clock.advance_ns(250'000ULL);  // now 10.25 ms, after the first pulse
    bus.step_now();
    CHECK_EQ(hits, 1);

    // Extend the period after a pulse; next tick must stay on the old phase
    // (start + k*new_cycle) and be strictly after now: 10 + 1*2 = 12 ms.
    std::array<uint8_t, 4> cycle2{};
    proto::write_u32_le(cycle2.data(), 2'000'000U);
    CHECK_EQ(*master.fpwr(0x1001U, 0x09A0U, cycle2), 1U);
    CHECK_EQ(esc.dc_state().next_sync0_time_ns, 12'000'000ULL);
    CHECK_EQ(esc.read_u64(0x0998U), 12'250'000ULL);
    bus.step_now();  // must not immediately fire an elapsed start tick
    CHECK_EQ(hits, 1);

    clock.advance_ns(1'750'000ULL);  // now 12.0 ms
    bus.step_now();
    CHECK_EQ(hits, 2);
    CHECK_EQ(last_fire, 12'000'000ULL);
    CHECK_EQ(esc.dc_state().next_sync0_time_ns, 14'000'000ULL);
    CHECK_EQ(esc.read_u64(0x0998U), 12'250'000ULL);  // pending pulse from 12 ms SYNC0

    clock.advance_ns(250'000ULL);  // now 12.25 ms
    bus.step_now();
    CHECK_EQ(hits, 2);

    // Shrink the period after start too: start10 + k*1 first >12.25 is 13 ms.
    CHECK_EQ(*master.fpwr(0x1001U, 0x09A0U, cycle1), 1U);
    CHECK_EQ(esc.dc_state().next_sync0_time_ns, 13'000'000ULL);
    CHECK_EQ(esc.read_u64(0x0998U), 13'250'000ULL);
    bus.step_now();
    CHECK_EQ(hits, 2);
    clock.advance_ns(750'000ULL);  // now 13.0 ms
    bus.step_now();
    CHECK_EQ(hits, 3);
    CHECK_EQ(last_fire, 13'000'000ULL);
    CHECK_EQ(esc.dc_state().next_sync0_time_ns, 14'000'000ULL);
    CHECK_EQ(esc.read_u64(0x0998U), 13'250'000ULL);  // pending pulse from 13 ms SYNC0
}

TEST_CASE("Runtime clock drift change reanchors without rewinding earlier timestamps") {
    sim::EscCore esc;
    REQUIRE(esc.set_clock_drift_ppm(5'000.0));  // +0.5%
    esc.step_time(1'000'000ULL);
    esc.step_time(2'000'000ULL);
    const uint64_t local_before = esc.dc_state().local_time_ns;
    CHECK_EQ(local_before, 2'005'000ULL);

    REQUIRE(esc.set_clock_drift_ppm(10'000.0));  // +1%, applied from now only
    // A same-virtual-time next frame arrives at a root timestamp just below
    // the previous frame's last latch.  It must use the old-rate segment, not
    // fall back to raw bus time (which used to rewind RX by milliseconds).
    esc.latch_dc_port_time(0U, 1'999'000ULL);
    CHECK_EQ(esc.dc_state().local_time_ns, local_before);
    CHECK_EQ(esc.dc_state().rx_time_epu, 2'003'995ULL);
    CHECK_EQ(esc.dc_state().rx_time_port[0], 2'003'995U);

    // Future timestamps use the re-anchored new rate.
    esc.latch_dc_port_time(1U, 2'001'000ULL);
    CHECK_EQ(esc.dc_state().rx_time_port[1], 2'006'010U);
    CHECK_EQ(esc.dc_state().local_time_ns, 2'006'010ULL);
}

TEST_CASE("Runtime drift mapping stays bounded across many re-anchors") {
    sim::EscCore esc;
    REQUIRE(esc.set_clock_drift_ppm(1'000.0));
    for (int i = 1; i <= 200; ++i) {
        esc.step_time(static_cast<uint64_t>(i) * static_cast<uint64_t>(1'000'000));
        REQUIRE(esc.set_clock_drift_ppm((i % 2) == 0 ? 2'000.0 : -2'000.0));
        CHECK(esc.clock_segment_count() <= 16U);
    }
    CHECK(esc.clock_segment_count() > 1U);

    // Multiple ppm changes at the same bus timestamp replace the last segment
    // instead of growing the mapping.
    const auto before = esc.clock_segment_count();
    for (int i = 1; i <= 100; ++i) {
        REQUIRE(esc.set_clock_drift_ppm(100.0 + i));
    }
    CHECK_EQ(esc.clock_segment_count(), before);
}

TEST_CASE("PDI watchdog is configurable, latches expiry, counts and write-clears") {
    auto esi_res = esi::parse_esi_file("devices/esi/lexium18me_reference.xml");
    REQUIRE(esi_res.ok);
    const auto sii = sii::SiiCompiler::compile(esi_res.file.devices[0]);
    sim::VirtualStepClock clock(0);
    sim::TopologyGraph bus(clock);
    bus.set_master_wire_delay_ns(0U);
    auto& node = bus.add_slave("s", nullptr, esi_res.file.devices[0], sii);
    sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
    sim::MiniMaster master(tr);
    REQUIRE(master.assign_station_addresses(1, 0x1001U));

    std::array<uint8_t, 2> wdog{};
    proto::write_u16_le(wdog.data(), 100U);
    CHECK_EQ(*master.fpwr(0x1001U, 0x0410U, wdog), 1U);
    // INIT disarms PDI: neither configuration nor kick nor device cycles arm.
    node.esc.kick_pdi_watchdog(clock.now_ns());
    clock.advance_ns(50'000'000ULL);
    bus.step_now();
    CHECK(!node.esc.pdi_watchdog_expired());
    CHECK_EQ(node.esc.pdi_watchdog_counter(), 0U);
    CHECK_EQ(node.esc.read_u16(0x0110U) & 0x0002U, 0x0002U);

    REQUIRE(master.request_al_state(0x1001U, sim::AlState::PreOp));
    CHECK_EQ(*master.fpwr(0x1001U, 0x0410U, wdog), 1U);
    CHECK_EQ(node.esc.pdi_watchdog_timeout_ns(), 10'000'000ULL);
    CHECK(!node.esc.pdi_watchdog_expired());

    clock.advance_ns(9'000'000ULL);
    bus.step_now();
    CHECK(!node.esc.pdi_watchdog_expired());
    CHECK_EQ(node.esc.read_u16(0x0110U) & 0x0002U, 0x0002U);
    clock.advance_ns(2'000'000ULL);
    bus.step_now();
    CHECK(node.esc.pdi_watchdog_expired());
    CHECK_EQ(node.esc.pdi_watchdog_counter(), 1U);
    CHECK_EQ(node.esc.read_u8(0x0443U), 1U);
    CHECK_EQ(node.esc.read_u8(0x0441U), 0U);
    // PDI expiry is in DL Status 0x0110 bit1 and must not corrupt the 16-bit
    // PD watchdog status (only bit0 is defined; bits15..1 reserved zero).
    CHECK_EQ(node.esc.read_u16(0x0110U) & 0x0002U, 0U);
    CHECK_EQ(node.esc.read_u16(0x0440U), 0x0001U);

    // 0x0440..0x0441 is one read-only 16-bit status register; neither byte
    // may be used as a write-to-clear PDI counter.
    std::array<uint8_t, 1> pollute{0x7FU};
    const auto ro_write = master.fpwr(0x1001U, 0x0441U, pollute);
    REQUIRE(ro_write.has_value());
    CHECK_EQ(*ro_write, 0U);
    CHECK_EQ(node.esc.read_u8(0x0441U), 0U);

    // Write either watchdog counter address to clear both counters.
    std::array<uint8_t, 1> clear{0U};
    CHECK_EQ(*master.fpwr(0x1001U, 0x0442U, clear), 1U);
    CHECK_EQ(node.esc.pdi_watchdog_counter(), 0U);
    CHECK_EQ(node.esc.read_u8(0x0442U), 0U);
    CHECK_EQ(node.esc.read_u8(0x0443U), 0U);

    node.esc.kick_pdi_watchdog(clock.now_ns());
    CHECK(!node.esc.pdi_watchdog_expired());
    CHECK_EQ(node.esc.read_u16(0x0110U) & 0x0002U, 0x0002U);
    CHECK_EQ(node.esc.read_u16(0x0440U), 0x0001U);
    clock.advance_ns(10'000'000ULL);
    bus.step_now();
    CHECK(node.esc.pdi_watchdog_expired());
    CHECK_EQ(node.esc.pdi_watchdog_counter(), 1U);
    CHECK_EQ(node.esc.read_u8(0x0443U), 1U);
    CHECK_EQ(*master.fpwr(0x1001U, 0x0443U, clear), 1U);
    CHECK_EQ(node.esc.pdi_watchdog_counter(), 0U);
    CHECK_EQ(node.esc.read_u8(0x0443U), 0U);
    CHECK_EQ(node.esc.read_u8(0x0442U), 0U);

    std::array<uint8_t, 2> disabled{};
    CHECK_EQ(*master.fpwr(0x1001U, 0x0410U, disabled), 1U);
    CHECK_EQ(node.esc.pdi_watchdog_timeout_ns(), 0ULL);
    CHECK(!node.esc.pdi_watchdog_expired());  // disabling clears the expired latch
    CHECK_EQ(node.esc.read_u16(0x0110U) & 0x0002U, 0x0002U);
    node.esc.kick_pdi_watchdog(clock.now_ns());
    clock.advance_ns(100'000'000ULL);
    bus.step_now();
    CHECK(!node.esc.pdi_watchdog_expired());
    CHECK_EQ(node.esc.pdi_watchdog_counter(), 0U);
}

TEST_CASE("PDI timeout runs after due SYNC0 catch-up device cycles") {
    auto esi_res = esi::parse_esi_file("devices/esi/lexium18me_reference.xml");
    REQUIRE(esi_res.ok);
    const auto sii = sii::SiiCompiler::compile(esi_res.file.devices[0]);
    sim::VirtualStepClock clock(0);
    sim::TopologyGraph bus(clock);
    bus.set_master_wire_delay_ns(0U);
    auto behavior = std::make_unique<CountingBehavior>();
    auto* counting = behavior.get();
    auto& node = bus.add_slave("axis", std::move(behavior), esi_res.file.devices[0], sii);
    sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
    sim::MiniMaster master(tr);
    REQUIRE(master.assign_station_addresses(1, 0x1001U));

    std::array<uint8_t, 2> wdog{};
    proto::write_u16_le(wdog.data(), 100U);  // 100 * 100 us = 10 ms
    CHECK_EQ(*master.fpwr(0x1001U, 0x0410U, wdog), 1U);
    REQUIRE(master.request_al_state(0x1001U, sim::AlState::PreOp));
    CHECK_EQ(*master.fpwr(0x1001U, 0x0410U, wdog), 1U);

    std::array<uint8_t, 8> start{};
    proto::write_u64_le(start.data(), 10'000'000ULL);
    CHECK_EQ(*master.fpwr(0x1001U, 0x0990U, start), 1U);
    std::array<uint8_t, 4> cycle{};
    proto::write_u32_le(cycle.data(), 1'000'000U);
    CHECK_EQ(*master.fpwr(0x1001U, 0x09A0U, cycle), 1U);
    std::array<uint8_t, 1> activation{0x03U};
    CHECK_EQ(*master.fpwr(0x1001U, 0x0981U, activation), 1U);

    // One step catches up three due SYNC0 pulses (10, 11, 12 ms).  Their
    // device cycles are PDI activity at the current clock; the PDI watchdog
    // must not be declared expired before those due events are advanced.
    clock.advance_ns(12'000'000ULL);
    bus.step_now();
    CHECK_EQ(counting->cycles, 3);
    CHECK_EQ(node.esc.dc_state().sync0_count, 3U);
    CHECK(!node.esc.pdi_watchdog_expired());
    CHECK_EQ(node.esc.pdi_watchdog_counter(), 0U);
    CHECK_EQ(node.esc.read_u16(0x0110U) & 0x0002U, 0x0002U);
}

TEST_CASE("FreeRun PD event is fixed at SM2 write time across same-frame DC activation") {
    sim::VirtualStepClock clock(0);
    sim::TopologyGraph bus(clock);
    bus.set_master_wire_delay_ns(0U);
    auto behavior = std::make_unique<CountingBehavior>();
    auto* counting = behavior.get();
    auto& node = bus.add_slave("axis", std::move(behavior));
    sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
    sim::MiniMaster master(tr);
    REQUIRE(master.assign_station_addresses(1, 0x1001U));

    std::array<uint8_t, 2> sm_start{};
    proto::write_u16_le(sm_start.data(), 0x1000U);
    std::array<uint8_t, 2> sm_len{};
    proto::write_u16_le(sm_len.data(), 8U);
    std::array<uint8_t, 1> sm_control{0x24U};
    std::array<uint8_t, 1> sm_active{0x01U};
    REQUIRE(master.fpwr(0x1001U, 0x0810U, sm_start));
    REQUIRE(master.fpwr(0x1001U, 0x0812U, sm_len));
    REQUIRE(master.fpwr(0x1001U, 0x0814U, sm_control));
    REQUIRE(master.fpwr(0x1001U, 0x0816U, sm_active));

    clock.advance_ns(5'000'000ULL);
    proto::FrameBuilder first;
    std::array<uint8_t, 8> pdo{0x11U, 0x22U, 0x33U, 0x44U,
                               0x55U, 0x66U, 0x77U, 0x88U};
    std::array<uint8_t, 8> start{};
    proto::write_u64_le(start.data(), 20'000'000ULL);
    std::array<uint8_t, 4> cycle{};
    proto::write_u32_le(cycle.data(), 1'000'000U);
    std::array<uint8_t, 1> activate{0x03U};
    REQUIRE(first.add_datagram(proto::Command::FPWR, 1U, 0x1001U, 0x1000U, pdo));
    REQUIRE(first.add_datagram(proto::Command::FPWR, 2U, 0x1001U, 0x0990U, start));
    REQUIRE(first.add_datagram(proto::Command::FPWR, 3U, 0x1001U, 0x09A0U, cycle));
    REQUIRE(first.add_datagram(proto::Command::FPWR, 4U, 0x1001U, 0x0981U, activate));
    REQUIRE(master.transact_frame(first).has_value());
    CHECK(node.esc.dc_state().sync0_active());
    CHECK_EQ(counting->cycles, 1);  // SM2 write happened in FreeRun
    REQUIRE(counting->dts.size() == 1U);
    CHECK(counting->dts[0] > 0.0049 && counting->dts[0] < 0.0051);

    // A further SM2 write while DC SYNC0 is active is a DC event and must not
    // run the FreeRun fallback.
    proto::FrameBuilder active_write;
    REQUIRE(active_write.add_datagram(proto::Command::FPWR, 5U, 0x1001U, 0x1000U, pdo));
    REQUIRE(master.transact_frame(active_write).has_value());
    CHECK_EQ(counting->cycles, 1);

    clock.advance_ns(15'000'000ULL);  // exactly the first programmed SYNC0
    bus.step_now();
    CHECK_EQ(counting->cycles, 2);

    // SM2 write while SYNC0 is active, then deactivate SYNC0 in the same
    // frame: still a DC-path event and no FreeRun cycle.
    proto::FrameBuilder deactivate;
    std::array<uint8_t, 1> off{0x00U};
    REQUIRE(deactivate.add_datagram(proto::Command::FPWR, 6U, 0x1001U, 0x1000U, pdo));
    REQUIRE(deactivate.add_datagram(proto::Command::FPWR, 7U, 0x1001U, 0x0981U, off));
    REQUIRE(master.transact_frame(deactivate).has_value());
    CHECK(!node.esc.dc_state().sync0_active());
    CHECK_EQ(counting->cycles, 2);

    // Now SYNC0 is inactive at SM2-write time, so the next write is FreeRun.
    proto::FrameBuilder freerun;
    REQUIRE(freerun.add_datagram(proto::Command::FPWR, 8U, 0x1001U, 0x1000U, pdo));
    REQUIRE(master.transact_frame(freerun).has_value());
    CHECK_EQ(counting->cycles, 3);
}

TEST_CASE("Topology rejects overwriting the root master port and survives bad sends") {
    sim::VirtualStepClock clock(0);
    sim::TopologyGraph bus(clock);
    bus.add_slave("s0", nullptr);
    bus.add_slave("s1", nullptr);
    CHECK(!bus.connect(0U, 0U, 1U, 0U, 300U));
    CHECK(!bus.connect(1U, 1U, 0U, 0U, 300U));
    CHECK(bus.slave(0).esc.port_link(0U));
    CHECK_EQ(bus.slave(0).port_connection(0U).target_slave, -1);
    CHECK(bus.connect(0U, 1U, 1U, 0U, 300U));
    CHECK(bus.slave(0).esc.port_link(0U));

    class BadSendTransport final : public sim::ITransport {
    public:
        explicit BadSendTransport(std::vector<uint8_t> frame) : frame_(std::move(frame)) {}
        bool send_frame(std::span<const uint8_t>) override {
            send_attempts.fetch_add(1);
            return false;
        }
        std::optional<std::size_t> recv_frame(std::span<uint8_t> buffer, int) override {
            if (!sent_) {
                sent_ = true;
                std::memcpy(buffer.data(), frame_.data(), frame_.size());
                return frame_.size();
            }
            return std::nullopt;  // caller's stop flag was set after the first delivery
        }
        void close() override { open_ = false; }
        bool is_open() const noexcept override { return open_; }
        std::string description() const override { return "bad-send"; }
        std::atomic<int> send_attempts{0};

    private:
        std::vector<uint8_t> frame_;
        bool sent_ = false;
        bool open_ = true;
    };

    proto::FrameBuilder fb;
    std::array<uint8_t, 2> data{};
    REQUIRE(fb.add_datagram(proto::Command::BRD, 1U, 0U, 0x0000U, data));
    auto frame = fb.build();
    BadSendTransport transport(frame);
    std::atomic<bool> stop{false};
    // The fake recv returns immediately, so poll until the failed send has
    // been recorded, then stop the event loop.
    std::thread worker([&]() { bus.serve_transport(transport, stop, 0); });
    for (int i = 0; i < 1000 && transport.send_attempts.load() == 0; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    stop.store(true);
    worker.join();
    CHECK_EQ(transport.send_attempts.load(), 1);
    CHECK_EQ(bus.send_errors(), 1U);
    CHECK(!bus.last_error().empty());
    CHECK_EQ(bus.frames_processed(), 1U);

    // A new serve_transport session starts with no stale error, and last_error
    // is returned by value so the caller owns a stable copy after join.
    class StopOnRecvTransport final : public sim::ITransport {
    public:
        explicit StopOnRecvTransport(std::atomic<bool>& stop) : stop_(&stop) {}
        bool send_frame(std::span<const uint8_t>) override { return true; }
        std::optional<std::size_t> recv_frame(std::span<uint8_t>, int) override {
            stop_->store(true);
            return std::nullopt;
        }
        void close() override { open_ = false; }
        bool is_open() const noexcept override { return open_; }
        std::string description() const override { return "stop-on-recv"; }

    private:
        std::atomic<bool>* stop_;
        bool open_ = true;
    };
    std::atomic<bool> stop2{false};
    StopOnRecvTransport quiet(stop2);
    bus.serve_transport(quiet, stop2, 0);
    CHECK(bus.last_error().empty());
}

#if defined(__linux__)
TEST_CASE("serve_transport uses a fresh pcap-error baseline for each session") {
    sim::VirtualStepClock clock(0);
    sim::TopologyGraph bus(clock);
    bus.add_slave("s", nullptr);
    proto::FrameBuilder fb;
    std::array<uint8_t, 2> data{};
    REQUIRE(fb.add_datagram(proto::Command::BRD, 1U, 0U, 0x0000U, data));
    auto frame = fb.build();

    const std::string bad_path = "/tmp/simucat_esc_stale_pcap.pcap";
    std::remove(bad_path.c_str());
    proto::PcapRecorder bad;
    REQUIRE(bad.open(bad_path, true));
    int temp_fd = -1;
    for (const auto& entry : std::filesystem::directory_iterator("/proc/self/fd")) {
        std::error_code ec;
        const auto target = std::filesystem::read_symlink(entry.path(), ec);
        if (ec) continue;
        const std::string name = target.filename().string();
        if (name.rfind(".simucat-pcap-", 0) == 0) {
            temp_fd = std::stoi(entry.path().filename().string());
            break;
        }
    }
    REQUIRE(temp_fd >= 2);
    const int full_fd = ::open("/dev/full", O_WRONLY | O_CLOEXEC);
    REQUIRE(full_fd >= 0);
    REQUIRE(::dup2(full_fd, temp_fd) >= 0);
    ::close(full_fd);

    bus.set_pcap_recorder(&bad);
    auto first = frame;
    REQUIRE(bus.process_frame(first));
    CHECK(bus.pcap_write_errors() > 0U);  // old cumulative failure from this bus
    bad.abort();
    bus.set_pcap_recorder(nullptr);
    std::remove(bad_path.c_str());

    const std::string good_path = "/tmp/simucat_esc_fresh_pcap.pcap";
    std::remove(good_path.c_str());
    proto::PcapRecorder good;
    REQUIRE(good.open(good_path));
    bus.set_pcap_recorder(&good);

    class OneFrameTransport final : public sim::ITransport {
    public:
        OneFrameTransport(std::vector<uint8_t> frame, std::atomic<bool>& stop)
            : frame_(std::move(frame)), stop_(&stop) {}
        bool send_frame(std::span<const uint8_t>) override {
            ++send_calls;
            return true;
        }
        std::optional<std::size_t> recv_frame(std::span<uint8_t> buffer, int) override {
            ++recv_calls;
            if (!delivered_) {
                std::memcpy(buffer.data(), frame_.data(), frame_.size());
                delivered_ = true;
                return frame_.size();
            }
            stop_->store(true);
            return std::nullopt;
        }
        void close() override { open_ = false; }
        bool is_open() const noexcept override { return open_; }
        std::string description() const override { return "one-frame"; }
        int send_calls = 0;
        int recv_calls = 0;

    private:
        std::vector<uint8_t> frame_;
        std::atomic<bool>* stop_;
        bool delivered_ = false;
        bool open_ = true;
    };

    std::atomic<bool> stop{false};
    OneFrameTransport transport(frame, stop);
    const uint64_t before_frames = bus.frames_processed();
    bus.serve_transport(transport, stop, 0);
    CHECK_EQ(transport.recv_calls, 2);  // old failure would have broken after the first
    CHECK_EQ(transport.send_calls, 1);
    CHECK(bus.last_error().empty());
    CHECK_EQ(bus.frames_processed(), before_frames + 1U);
    (void)good.close();
    std::remove(good_path.c_str());
}
#endif

TEST_CASE("FRMW reference order only writes and counts slaves after the reference") {
    auto make_chain = [](sim::TopologyGraph& bus) {
        for (int i = 0; i < 3; ++i) bus.add_slave("s" + std::to_string(i), nullptr);
        bus.connect_daisy_chain(300U);
    };
    auto preload = [](sim::MiniMaster& master, std::array<uint32_t, 3> values) {
        for (uint16_t i = 0; i < 3U; ++i) {
            std::array<uint8_t, 4> bytes{};
            proto::write_u32_le(bytes.data(), values[i]);
            if (!master.fpwr(static_cast<uint16_t>(0x1001U + i), 0x1300U, bytes)) return false;
        }
        return true;
    };
    auto send_frmw = [](sim::MiniMaster& master, uint16_t adp,
                        std::array<uint8_t, 4>& data) {
        proto::FrameBuilder fb;
        if (!fb.add_datagram(proto::Command::FRMW, 1U, adp, 0x1300U, data)) return false;
        auto rx = master.transact_frame(fb);
        if (!rx) return false;
        auto view = proto::FrameView::parse(*rx);
        if (!view) return false;
        auto dg = view->datagram_at(0);
        if (!dg) return false;
        if (dg->wkc() != 2U) return false;
        std::memcpy(data.data(), dg->data().data(), data.size());
        return true;
    };

    // Middle reference: s0 before the reference is untouched; s2 after writes.
    {
        sim::VirtualStepClock clock(1'000'000ULL);
        sim::TopologyGraph bus(clock);
        make_chain(bus);
        sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
        sim::MiniMaster master(tr);
        REQUIRE(master.assign_station_addresses(3, 0x1001U));
        REQUIRE(preload(master, {0x11111111U, 0x22222222U, 0x33333333U}));
        std::array<uint8_t, 4> data{};
        REQUIRE(send_frmw(master, 0x1002U, data));
        CHECK_EQ(proto::read_u32_le(data.data()), 0x22222222U);
        CHECK_EQ(bus.slave(0).esc.read_u32(0x1300U), 0x11111111U);
        CHECK_EQ(bus.slave(1).esc.read_u32(0x1300U), 0x22222222U);
        CHECK_EQ(bus.slave(2).esc.read_u32(0x1300U), 0x22222222U);
    }

    // Last reference: only the reference reads/counts; no slave follows it.
    {
        sim::VirtualStepClock clock(1'000'000ULL);
        sim::TopologyGraph bus(clock);
        make_chain(bus);
        sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
        sim::MiniMaster master(tr);
        REQUIRE(master.assign_station_addresses(3, 0x1001U));
        REQUIRE(preload(master, {0xAAAAAAAAU, 0xBBBBBBBBU, 0xCCCCCCCCU}));
        std::array<uint8_t, 4> data{};
        proto::FrameBuilder fb;
        REQUIRE(fb.add_datagram(proto::Command::FRMW, 1U, 0x1003U, 0x1300U, data));
        auto rx = master.transact_frame(fb);
        REQUIRE(rx.has_value());
        auto view = proto::FrameView::parse(*rx);
        REQUIRE(view.has_value());
        auto dg = view->datagram_at(0);
        REQUIRE(dg.has_value());
        CHECK_EQ(dg->wkc(), 1U);
        CHECK_EQ(proto::read_u32_le(dg->data().data()), 0xCCCCCCCCU);
        CHECK_EQ(bus.slave(0).esc.read_u32(0x1300U), 0xAAAAAAAAU);
        CHECK_EQ(bus.slave(1).esc.read_u32(0x1300U), 0xBBBBBBBBU);
        CHECK_EQ(bus.slave(2).esc.read_u32(0x1300U), 0xCCCCCCCCU);
    }

    // Branch: the datagram visits root s0 then branch s1 reference then s2.
    {
        sim::VirtualStepClock clock(1'000'000ULL);
        sim::TopologyGraph bus(clock);
        bus.add_slave("s0", nullptr);
        bus.add_slave("s1", nullptr);
        bus.add_slave("s2", nullptr);
        REQUIRE(bus.connect(0U, 1U, 1U, 0U, 100U));
        REQUIRE(bus.connect(0U, 2U, 2U, 0U, 300U));
        sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
        sim::MiniMaster master(tr);
        REQUIRE(master.assign_station_addresses(3, 0x1001U));
        REQUIRE(preload(master, {0x11111111U, 0x22222222U, 0x33333333U}));
        std::array<uint8_t, 4> data{};
        REQUIRE(send_frmw(master, 0x1002U, data));
        CHECK_EQ(proto::read_u32_le(data.data()), 0x22222222U);
        CHECK_EQ(bus.slave(0).esc.read_u32(0x1300U), 0x11111111U);
        CHECK_EQ(bus.slave(1).esc.read_u32(0x1300U), 0x22222222U);
        CHECK_EQ(bus.slave(2).esc.read_u32(0x1300U), 0x22222222U);
    }

    // ARMW without an ADP==0 reference must not write any slave.
    {
        sim::VirtualStepClock clock(1'000'000ULL);
        sim::TopologyGraph bus(clock);
        make_chain(bus);
        sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
        sim::MiniMaster master(tr);
        REQUIRE(master.assign_station_addresses(3, 0x1001U));
        REQUIRE(preload(master, {0x11111111U, 0x22222222U, 0x33333333U}));
        proto::FrameBuilder fb;
        std::array<uint8_t, 4> data{};
        REQUIRE(fb.add_datagram(proto::Command::ARMW, 1U, 1U, 0x1300U, data));
        auto rx = master.transact_frame(fb);
        REQUIRE(rx.has_value());
        auto view = proto::FrameView::parse(*rx);
        REQUIRE(view.has_value());
        CHECK_EQ(view->datagram_at(0)->wkc(), 0U);
        CHECK_EQ(bus.slave(0).esc.read_u32(0x1300U), 0x11111111U);
        CHECK_EQ(bus.slave(1).esc.read_u32(0x1300U), 0x22222222U);
        CHECK_EQ(bus.slave(2).esc.read_u32(0x1300U), 0x33333333U);
    }
}

TEST_CASE("All 15 datagram commands produce the ETG WKC counts on three slaves") {
    sim::VirtualStepClock clock(1'000'000ULL);
    sim::TopologyGraph bus(clock);
    for (int i = 0; i < 3; ++i) bus.add_slave("s" + std::to_string(i), nullptr);
    bus.connect_daisy_chain(300U);
    sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
    sim::MiniMaster master(tr);
    REQUIRE(master.assign_station_addresses(3, 0x1001U));

    auto transact = [&](proto::FrameBuilder& fb, std::vector<uint8_t>& rx) {
        auto response = master.transact_frame(fb);
        if (!response) return std::optional<proto::FrameView>{};
        rx = std::move(*response);
        return proto::FrameView::parse(rx);
    };

    {
        proto::FrameBuilder fb;
        REQUIRE(fb.add_datagram(proto::Command::NOP, 1U, 0U, 0U, {}));
        std::vector<uint8_t> rx;
        auto v = transact(fb, rx);
        REQUIRE(v.has_value());
        CHECK_EQ(v->datagram_at(0)->wkc(), 0U);
    }
    {
        std::array<uint8_t, 2> value{};
        auto w = master.aprd(0U, 0x0000U, value);
        REQUIRE(w.has_value());
        CHECK_EQ(*w, 1U);
        CHECK_EQ(proto::read_u16_le(value.data()), 0x0204U);
    }
    {
        std::array<uint8_t, 2> value{0xFEU, 0xCAU};
        auto w = master.apwr(0U, 0x1324U, value);
        REQUIRE(w.has_value());
        CHECK_EQ(*w, 1U);
        CHECK_EQ(bus.slave(0).esc.read_u16(0x1324U), 0xCAFEU);
    }
    {
        proto::FrameBuilder fb;
        std::array<uint8_t, 2> value{0x34U, 0x12U};
        REQUIRE(fb.add_datagram(proto::Command::APRW, 1U, 0U, 0x1324U, value));
        std::vector<uint8_t> rx;
        auto v = transact(fb, rx);
        REQUIRE(v.has_value());
        auto dg = v->datagram_at(0);
        REQUIRE(dg.has_value());
        CHECK_EQ(dg->wkc(), 3U);
        CHECK_EQ(proto::read_u16_le(dg->data().data()), 0xCAFEU);
        CHECK_EQ(bus.slave(0).esc.read_u16(0x1324U), 0x1234U);
    }
    {
        std::array<uint8_t, 2> value{0xEFU, 0xBEU};
        auto w = master.fpwr(0x1002U, 0x1324U, value);
        REQUIRE(w.has_value());
        CHECK_EQ(*w, 1U);
        value = {};
        w = master.fprd(0x1002U, 0x1324U, value);
        REQUIRE(w.has_value());
        CHECK_EQ(*w, 1U);
        CHECK_EQ(proto::read_u16_le(value.data()), 0xBEEFU);
    }
    {
        proto::FrameBuilder fb;
        std::array<uint8_t, 2> value{0x11U, 0x22U};
        REQUIRE(fb.add_datagram(proto::Command::FPRW, 1U, 0x1002U, 0x1324U, value));
        std::vector<uint8_t> rx;
        auto v = transact(fb, rx);
        REQUIRE(v.has_value());
        auto dg = v->datagram_at(0);
        REQUIRE(dg.has_value());
        CHECK_EQ(dg->wkc(), 3U);
        CHECK_EQ(proto::read_u16_le(dg->data().data()), 0xBEEFU);
        CHECK_EQ(bus.slave(1).esc.read_u16(0x1324U), 0x2211U);
    }
    {
        std::array<uint8_t, 2> value{};
        auto w = master.brd(0x0000U, value);
        REQUIRE(w.has_value());
        CHECK_EQ(*w, 3U);
        CHECK_EQ(value[0], 0x04U);
    }
    {
        std::array<uint8_t, 2> value{0x55U, 0x66U};
        auto w = master.bwr(0x1400U, value);
        REQUIRE(w.has_value());
        CHECK_EQ(*w, 3U);
        for (int i = 0; i < 3; ++i) {
            CHECK_EQ(bus.slave(static_cast<std::size_t>(i)).esc.read_u16(0x1400U), 0x6655U);
        }
    }
    {
        for (uint16_t i = 0; i < 3U; ++i) {
            std::array<uint8_t, 1> bit{static_cast<uint8_t>(1U << i)};
            REQUIRE(master.fpwr(static_cast<uint16_t>(0x1001U + i), 0x1402U, bit));
        }
        proto::FrameBuilder fb;
        std::array<uint8_t, 1> value{0U};
        REQUIRE(fb.add_datagram(proto::Command::BRW, 1U, 0U, 0x1402U, value));
        std::vector<uint8_t> rx;
        auto v = transact(fb, rx);
        REQUIRE(v.has_value());
        auto dg = v->datagram_at(0);
        REQUIRE(dg.has_value());
        CHECK_EQ(dg->wkc(), 9U);
        CHECK_EQ(dg->data()[0], 0x07U);
    }
    {
        std::array<uint8_t, 4> pre{};
        proto::write_u32_le(pre.data(), 0x11223344U);
        REQUIRE(master.fpwr(0x1001U, 0x1410U, pre));
        proto::FrameBuilder fb;
        std::array<uint8_t, 4> value{};
        REQUIRE(fb.add_datagram(proto::Command::ARMW, 1U, 0U, 0x1410U, value));
        std::vector<uint8_t> rx;
        auto v = transact(fb, rx);
        REQUIRE(v.has_value());
        auto dg = v->datagram_at(0);
        REQUIRE(dg.has_value());
        CHECK_EQ(dg->wkc(), 3U);
        CHECK_EQ(proto::read_u32_le(dg->data().data()), 0x11223344U);
        CHECK_EQ(bus.slave(1).esc.read_u32(0x1410U), 0x11223344U);
        CHECK_EQ(bus.slave(2).esc.read_u32(0x1410U), 0x11223344U);
    }
    {
        std::array<uint8_t, 4> pre{};
        proto::write_u32_le(pre.data(), 0x55667788U);
        REQUIRE(master.fpwr(0x1001U, 0x1420U, pre));
        proto::FrameBuilder fb;
        std::array<uint8_t, 4> value{};
        REQUIRE(fb.add_datagram(proto::Command::FRMW, 1U, 0x1001U, 0x1420U, value));
        std::vector<uint8_t> rx;
        auto v = transact(fb, rx);
        REQUIRE(v.has_value());
        auto dg = v->datagram_at(0);
        REQUIRE(dg.has_value());
        CHECK_EQ(dg->wkc(), 3U);
        CHECK_EQ(bus.slave(1).esc.read_u32(0x1420U), 0x55667788U);
        CHECK_EQ(bus.slave(2).esc.read_u32(0x1420U), 0x55667788U);
    }

    for (uint16_t i = 0; i < 3U; ++i) {
        const uint16_t station = static_cast<uint16_t>(0x1001U + i);
        REQUIRE(master.configure_fmmu(station, 0U,
                                      sim::FmmuEntry{0U, 4U, 0U, 7U, 0x1500U, 0U, 0x01U, 0x01U}));
        REQUIRE(master.configure_fmmu(station, 1U,
                                      sim::FmmuEntry{4U, 4U, 0U, 7U, 0x1510U, 0U, 0x02U, 0x01U}));
        REQUIRE(master.configure_fmmu(station, 2U,
                                      sim::FmmuEntry{8U, 4U, 0U, 7U, 0x1520U, 0U, 0x03U, 0x01U}));
        std::array<uint8_t, 4> value{};
        proto::write_u32_le(value.data(), 0x10000000U + i);
        REQUIRE(master.fpwr(station, 0x1500U, value));
        proto::write_u32_le(value.data(), 0x55667788U);
        REQUIRE(master.fpwr(station, 0x1520U, value));
    }
    {
        std::array<uint8_t, 4> value{};
        auto w = master.lrd(0U, value);
        REQUIRE(w.has_value());
        CHECK_EQ(*w, 3U);
    }
    {
        std::array<uint8_t, 4> value{0xA0U, 0xA1U, 0xA2U, 0xA3U};
        auto w = master.lwr(4U, value);
        REQUIRE(w.has_value());
        CHECK_EQ(*w, 3U);
        for (uint16_t i = 0; i < 3U; ++i) {
            CHECK_EQ(bus.slave(i).esc.read_u32(0x1510U), 0xA3A2A1A0U);
        }
    }
    {
        std::array<uint8_t, 4> value{};
        proto::write_u32_le(value.data(), 0xCAFEBABEU);
        auto w = master.lrw(8U, value);
        REQUIRE(w.has_value());
        CHECK_EQ(*w, 9U);
        // Logical read data is written back into the datagram after each
        // slave, so the first slave receives the new image and later slaves
        // receive the old image read by their predecessor (all three still
        // contribute both read and write WKC).
        CHECK_EQ(proto::read_u32_le(value.data()), 0x55667788U);
        CHECK_EQ(bus.slave(0).esc.read_u32(0x1520U), 0xCAFEBABEU);
        CHECK_EQ(bus.slave(1).esc.read_u32(0x1520U), 0x55667788U);
        CHECK_EQ(bus.slave(2).esc.read_u32(0x1520U), 0x55667788U);
    }
}

TEST_CASE("Routing cache keeps max-size topology frame throughput independent of Dijkstra") {
    sim::VirtualStepClock clock(0);
    sim::TopologyGraph bus(clock);
    for (int i = 0; i < 256; ++i) bus.add_slave("s" + std::to_string(i), nullptr);
    bus.connect_daisy_chain(300U);
    proto::FrameBuilder fb;
    std::array<uint8_t, 2> data{};
    REQUIRE(fb.add_datagram(proto::Command::BRD, 1U, 0U, 0x0000U, data));
    auto frame = fb.build();
    {
        auto copy = frame;
        REQUIRE(bus.process_frame(copy));
    }
    CHECK_EQ(bus.routing_cache_rebuilds(), 1U);
    constexpr int kFrames = 2000;
    bool all_ok = true;
    const auto start = std::chrono::steady_clock::now();
    for (int i = 0; i < kFrames; ++i) {
        auto copy = frame;
        all_ok = bus.process_frame(copy) && all_ok;
    }
    const auto elapsed = std::chrono::steady_clock::now() - start;
    CHECK(all_ok);
    CHECK_EQ(bus.routing_cache_rebuilds(), 1U);  // no per-frame Dijkstra
#if defined(__SANITIZE_ADDRESS__)
    // Sanitizer instrumentation dominates this tight in-memory loop.
    CHECK(elapsed < std::chrono::milliseconds(5000));
#else
    CHECK(elapsed < std::chrono::milliseconds(500));
#endif
}

TEST_CASE("load_sii_image reports whether the candidate SII layout was applied") {
    auto esi_res = esi::parse_esi_file("devices/esi/lexium18me_reference.xml");
    REQUIRE(esi_res.ok);
    const auto sii = sii::SiiCompiler::compile(esi_res.file.devices[0]);

    sim::EscCore bad;
    CHECK(!bad.load_sii_image({}));
    CHECK(!bad.sii_apply_ok());

    sim::EscCore good;
    CHECK(good.load_sii_image(sii));
    CHECK(good.sii_apply_ok());
}

TEST_CASE("DC special writes: 0900 FPWR latch, 0910 direct time, 0990/0984 mirrors") {
    sim::VirtualStepClock clock(1'000'000ULL);
    sim::TopologyGraph bus(clock);
    auto& node = bus.add_slave("s", nullptr);
    sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
    sim::MiniMaster master(tr);
    REQUIRE(master.assign_station_addresses(1, 0x1001U));

    std::array<uint8_t, 4> latch{};
    auto w = master.fpwr(0x1001U, 0x0900U, latch);
    REQUIRE(w.has_value());
    CHECK_EQ(*w, 1U);
    const uint32_t t1 = node.esc.dc_state().rx_time_port[0];
    CHECK(t1 != 0U);
    clock.advance_ns(2'000'000ULL);
    w = master.fpwr(0x1001U, 0x0900U, latch);
    REQUIRE(w.has_value());
    CHECK_EQ(*w, 1U);
    CHECK(node.esc.dc_state().rx_time_port[0] > t1);
    auto aw = master.apwr(0U, 0x0900U, latch);
    REQUIRE(aw.has_value());
    CHECK_EQ(*aw, 1U);

    const uint64_t requested = node.esc.dc_state().system_time_ns() + 123'456'789ULL;
    std::array<uint8_t, 8> time_bytes{};
    proto::write_u64_le(time_bytes.data(), requested);
    w = master.fpwr(0x1001U, 0x0910U, time_bytes);
    REQUIRE(w.has_value());
    CHECK_EQ(*w, 1U);
    CHECK_EQ(node.esc.dc_state().system_time_ns(), requested);

    const uint64_t start = requested + 10'000'000ULL;
    std::array<uint8_t, 8> start_bytes{};
    proto::write_u64_le(start_bytes.data(), start);
    std::array<uint8_t, 4> cyc{};
    proto::write_u32_le(cyc.data(), 1'000'000U);
    const std::array<uint8_t, 1> activate{0x03U};
    REQUIRE(master.fpwr(0x1001U, 0x0990U, start_bytes).value_or(0) == 1U);
    REQUIRE(master.fpwr(0x1001U, 0x09A0U, cyc).value_or(0) == 1U);
    REQUIRE(master.fpwr(0x1001U, 0x0981U, activate).value_or(0) == 1U);
    CHECK_EQ(node.esc.read_u64(0x0990U), start);
    CHECK((node.esc.read_u8(0x0984U) & 0x01U) != 0U);
    // The last processed frame was stamped at root-arrival = clock + 300 ns;
    // advance by that same bus offset plus the remaining wall delta to reach
    // the programmed system-time instant exactly.
    clock.advance_ns(start - node.esc.dc_state().system_time_ns() + 300ULL);
    bus.step_now();
    CHECK_EQ(node.esc.dc_state().sync0_count, 1U);
    CHECK_EQ(node.esc.read_u64(0x0990U), start + 1'000'000ULL);
    CHECK((node.esc.read_u8(0x0984U) & 0x01U) == 0U);
}

TEST_CASE("DC start-time rewrite, 0984 setter consistency, and per-slave 0900 latch") {
    // Active 0x0990 rewrite into the past sets 0x2D and must not rewind the
    // schedule or replay historical SYNC0 pulses.
    {
        sim::VirtualStepClock clock(0);
        sim::TopologyGraph bus(clock);
        bus.set_master_wire_delay_ns(0U);
        auto& node = bus.add_slave("s", nullptr);
        sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
        sim::MiniMaster master(tr);
        REQUIRE(master.assign_station_addresses(1, 0x1001U));
        std::array<uint8_t, 8> start{};
        proto::write_u64_le(start.data(), 10'000'000ULL);
        std::array<uint8_t, 4> cyc{};
        proto::write_u32_le(cyc.data(), 1'000'000U);
        const std::array<uint8_t, 1> act{0x03U};
        REQUIRE(master.fpwr(0x1001U, 0x0990U, start).value_or(0) == 1U);
        REQUIRE(master.fpwr(0x1001U, 0x09A0U, cyc).value_or(0) == 1U);
        REQUIRE(master.fpwr(0x1001U, 0x0981U, act).value_or(0) == 1U);
        clock.advance_ns(10'000'000ULL);
        bus.step_now();
        CHECK_EQ(node.esc.dc_state().sync0_count, 1U);
        std::array<uint8_t, 8> past{};
        proto::write_u64_le(past.data(), 5'000'000ULL);
        auto bad = master.fpwr(0x1001U, 0x0990U, past);
        REQUIRE(bad.has_value());
        CHECK_EQ(*bad, 1U);
        CHECK(node.esc.al_error());
        CHECK_EQ(node.esc.al_status_code(), sim::al_status::kSync0StartTimeError);
        CHECK_EQ(node.esc.dc_state().sync0_count, 1U);
        CHECK_EQ(node.esc.dc_state().next_sync0_time_ns, 11'000'000ULL);
    }

    // Setting the cycle through the C++ setter after activation equals the
    // 0x09A0 register path, including the first-SYNC0-pending bit.
    {
        sim::VirtualStepClock clock(0);
        sim::TopologyGraph bus(clock);
        auto& node = bus.add_slave("s", nullptr);
        sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
        sim::MiniMaster master(tr);
        REQUIRE(master.assign_station_addresses(1, 0x1001U));
        std::array<uint8_t, 8> start{};
        proto::write_u64_le(start.data(), 10'000'000ULL);
        REQUIRE(master.fpwr(0x1001U, 0x0990U, start).value_or(0) == 1U);
        const std::array<uint8_t, 1> act{0x03U};
        REQUIRE(master.fpwr(0x1001U, 0x0981U, act).value_or(0) == 1U);
        CHECK(!node.esc.dc_state().sync0_active());
        CHECK(node.esc.set_dc_sync0_cycle_time_ns(1'000'000U));
        CHECK(node.esc.dc_state().sync0_active());
        CHECK_EQ(node.esc.dc_state().sync0_count, 0U);
        CHECK((node.esc.read_u8(0x0984U) & 0x01U) != 0U);
    }

    // An addressed FPWR 0x0900 latches only that slave; WKC=0 hits nobody.
    {
        sim::VirtualStepClock clock(1'000'000ULL);
        sim::TopologyGraph bus(clock);
        bus.set_master_wire_delay_ns(0U);
        auto& a = bus.add_slave("a", nullptr);
        auto& b = bus.add_slave("b", nullptr);
        bus.connect(0, 1, 1, 0, 0U);
        sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
        sim::MiniMaster master(tr);
        REQUIRE(master.assign_station_addresses(2, 0x1001U));
        std::array<uint8_t, 4> latch{};
        CHECK(master.bwr(0x0900U, latch).has_value());
        const auto a_epu = a.esc.dc_state().rx_time_epu;
        const auto b_epu = b.esc.dc_state().rx_time_epu;
        CHECK(a_epu != 0U);
        CHECK(b_epu != 0U);
        clock.advance_ns(2'000'000ULL);
        auto one = master.fpwr(0x1002U, 0x0900U, latch);
        REQUIRE(one.has_value());
        CHECK_EQ(*one, 1U);
        CHECK_EQ(a.esc.dc_state().rx_time_epu, a_epu);
        CHECK(b.esc.dc_state().rx_time_epu > b_epu);
        const auto a_after = a.esc.dc_state().rx_time_epu;
        const auto b_after = b.esc.dc_state().rx_time_epu;
        auto miss = master.fpwr(0x9999U, 0x0900U, latch);
        REQUIRE(miss.has_value());
        CHECK_EQ(*miss, 0U);
        CHECK_EQ(a.esc.dc_state().rx_time_epu, a_after);
        CHECK_EQ(b.esc.dc_state().rx_time_epu, b_after);
    }
}

int main() {
    return simucat::test::run_all_tests("test_esc_hardening");
}
