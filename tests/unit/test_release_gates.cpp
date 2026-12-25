#include "test_framework.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cmath>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <pthread.h>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

#include <sys/stat.h>
#include <unistd.h>

#include "simucat/esi/esi_model.hpp"
#include "simucat/proto/ecat_frame.hpp"
#include "simucat/proto/endian.hpp"
#include "simucat/proto/pcap_recorder.hpp"
#include "simucat/sii/sii_compiler.hpp"
#include "simucat/sim/cia402_servo.hpp"
#include "simucat/sim/clock.hpp"
#include "simucat/sim/coe_engine.hpp"
#include "simucat/sim/mini_master.hpp"
#include "simucat/sim/topology_graph.hpp"
#include "simucat/sim/topology_loader.hpp"

using namespace simucat;

namespace {

struct ServoStage {
    sim::CoeObjectDict od;
    std::unique_ptr<sim::Cia402ServoDevice> servo;
    std::array<uint8_t, 12> rx{};
    std::array<uint8_t, 28> tx{};

    explicit ServoStage(sim::Cia402ServoConfig cfg = {})
        : servo(std::make_unique<sim::Cia402ServoDevice>(std::move(cfg))) {
        sim::DeviceContext ctx{};
        ctx.od = &od;
        ctx.rx_pdo = rx;
        ctx.tx_pdo = tx;
        servo->on_init(ctx);
        servo->on_al_state_change(sim::AlState::SafeOp, sim::AlState::Op);
    }

    void step(uint16_t cw, int32_t target, double dt = 0.001) {
        proto::write_u16_le(rx.data(), cw);
        proto::write_i32_le(rx.data() + 2, target);
        sim::DeviceContext ctx{};
        ctx.od = &od;
        ctx.rx_pdo = rx;
        ctx.tx_pdo = tx;
        servo->on_cycle_step(dt, ctx);
    }

    void enable() {
        step(0x0006U, 0);
        step(0x0007U, 0);
        step(0x000FU, 0);
    }
};

struct OneAxisRig {
    sim::VirtualStepClock clock{0};
    sim::TopologyGraph bus{clock};
    std::unique_ptr<sim::LockstepTransport> tr;
    std::unique_ptr<sim::MiniMaster> master;

    explicit OneAxisRig(bool enter_preop = true) {
        auto parsed = esi::parse_esi_file("devices/esi/lexium18me_reference.xml");
        if (!parsed.ok) throw std::runtime_error(parsed.error);
        auto sii = sii::SiiCompiler::compile(parsed.file.devices.front());
        auto& node = bus.add_slave("axis", std::make_unique<sim::Cia402ServoDevice>(),
                                   parsed.file.devices.front(), sii);
        node.esc.set_require_dc_sync0_for_op(false);
        tr = std::make_unique<sim::LockstepTransport>(
            [this](std::span<uint8_t> f) { bus.process_frame(f); });
        master = std::make_unique<sim::MiniMaster>(*tr);
        if (!master->assign_station_addresses(1, 0x1001U)) throw std::runtime_error("address failed");
        if (enter_preop && !master->request_al_state(0x1001U, sim::AlState::PreOp)) {
            throw std::runtime_error("preop failed");
        }
    }

    bool configure_process_fmmus() {
        sim::FmmuEntry rx{0U, 12U, 0U, 7U, 0x1800U, 0U, 0x02U, 0x01U};
        sim::FmmuEntry tx{12U, 28U, 0U, 7U, 0x1C00U, 0U, 0x01U, 0x01U};
        return master->configure_fmmu(0x1001U, 0U, rx) &&
               master->configure_fmmu(0x1001U, 1U, tx);
    }
};

bool set_sm_length(sim::MiniMaster& master, uint16_t station, uint16_t base,
                   uint16_t length) {
    std::array<uint8_t, 1> off{0U};
    auto w = master.fpwr(station, static_cast<uint16_t>(base + 6U), off);
    if (!w || *w != 1U) return false;
    std::array<uint8_t, 2> len{};
    proto::write_u16_le(len.data(), length);
    w = master.fpwr(station, static_cast<uint16_t>(base + 2U), len);
    if (!w || *w != 1U) return false;
    std::array<uint8_t, 1> on{1U};
    w = master.fpwr(station, static_cast<uint16_t>(base + 6U), on);
    return w && *w == 1U;
}

struct DeepCall {
    sim::TopologyGraph* bus = nullptr;
    bool parsed = false;
    bool result = false;
};

void* deep_forward_entry(void* arg) {
    auto* call = static_cast<DeepCall*>(arg);
    proto::FrameBuilder builder;
    const std::array<uint8_t, 2> data{0U, 0U};
    builder.add_datagram(proto::Command::BRD, 1U, 0U, 0x0130U, data);
    auto frame = builder.build();
    call->parsed = !frame.empty();
    call->result = call->bus->process_frame(frame);
    return nullptr;
}

}  // namespace

TEST_CASE("CSP statusword keeps manual bits 10/12 set and supports QuickStop transition 16") {
    // BRU5135401_04 p.89: in CSP mode 6041h bit10 (target reached) and bit12
    // (drive follows command) are always 1, including disabled/fault states.
    constexpr uint16_t kCspAlways = 0x1400U;
    ServoStage h;
    CHECK((h.servo->statusword() & kCspAlways) == kCspAlways);
    h.step(0x0006U, 0);
    CHECK((h.servo->statusword() & kCspAlways) == kCspAlways);
    h.step(0x0007U, 0);
    CHECK((h.servo->statusword() & kCspAlways) == kCspAlways);
    h.step(0x000FU, 0);
    CHECK(h.servo->pds_state() == sim::Cia402State::OperationEnabled);
    CHECK((h.servo->statusword() & kCspAlways) == kCspAlways);

    int32_t target = 0;
    for (int i = 0; i < 10; ++i) {
        target += 20'000;
        h.step(0x000FU, target);
    }
    REQUIRE(h.servo->actual_velocity() > 0);
    CHECK((h.servo->statusword() & kCspAlways) == kCspAlways);

    h.step(0x0002U, target);  // Quick Stop, with actual velocity still present
    REQUIRE(h.servo->pds_state() == sim::Cia402State::QuickStopActive);
    CHECK((h.servo->statusword() & kCspAlways) == kCspAlways);

    // CiA 402 transition 16: release Quick Stop and command Enable Operation.
    h.step(0x000FU, target);
    CHECK(h.servo->pds_state() == sim::Cia402State::OperationEnabled);
    CHECK((h.servo->statusword() & kCspAlways) == kCspAlways);

    h.step(0x0002U, target);
    REQUIRE(h.servo->pds_state() == sim::Cia402State::QuickStopActive);
    for (int i = 0; i < 200 && h.servo->pds_state() != sim::Cia402State::SwitchOnDisabled; ++i) {
        h.step(0x0002U, target);
    }
    CHECK(h.servo->pds_state() == sim::Cia402State::SwitchOnDisabled);

    ServoStage faulted;
    faulted.enable();
    faulted.servo->inject_fault(sim::cia402_err::kExternalFault);
    faulted.step(0x000FU, 0);
    CHECK((faulted.servo->statusword() & kCspAlways) == kCspAlways);
    for (int i = 0; i < 20; ++i) faulted.step(0x000FU, 0);
    CHECK(faulted.servo->pds_state() == sim::Cia402State::Fault);
    CHECK((faulted.servo->statusword() & kCspAlways) == kCspAlways);
}

TEST_CASE("Invalid PDO mode and invalid soft limits enter fault reaction with controlled deceleration") {
    for (int kind = 0; kind < 2; ++kind) {
        ServoStage h;
        h.enable();
        int32_t target = 0;
        for (int i = 0; i < 20; ++i) {
            target += 10'000;
            h.step(0x000FU, target);
        }
        const int32_t v_before = h.servo->actual_velocity();
        REQUIRE(v_before > 0);
        if (kind == 0) {
            h.od.set_i8(0x6060U, 0U, 9);
        } else {
            h.od.set_i32(0x607DU, 1U, 5000);
            h.od.set_i32(0x607DU, 2U, -5000);
        }
        h.step(0x000FU, target);
        CHECK(h.servo->pds_state() == sim::Cia402State::FaultReactionActive);
        CHECK_EQ(h.servo->error_code(), sim::cia402_err::kParameterIncompatible);
        CHECK_EQ(h.od.get_i8(0x6061U, 0U), 8);
        CHECK_EQ(h.servo->actual_velocity(), v_before);  // this cycle did not freeze velocity
        const int32_t pos_before = h.servo->actual_position();

        h.step(0x000FU, target);
        CHECK(h.servo->actual_velocity() < v_before);
        CHECK(h.servo->actual_velocity() > 0);  // configured deceleration, not instant stop
        CHECK(h.servo->actual_position() >= pos_before);
        for (int i = 0; i < 100 && h.servo->pds_state() != sim::Cia402State::Fault; ++i) {
            h.step(0x000FU, target);
        }
        CHECK(h.servo->pds_state() == sim::Cia402State::Fault);
    }
}

TEST_CASE("CiA 402 option and configuration object validation") {
    ServoStage h;
    auto* qs = h.od.find_entry(0x605AU, 0U);
    auto* fr = h.od.find_entry(0x605EU, 0U);
    auto* max_vel = h.od.find_entry(0x607FU, 0U);
    auto* decel = h.od.find_entry(0x6085U, 0U);
    REQUIRE(qs != nullptr && qs->on_write);
    REQUIRE(fr != nullptr && fr->on_write);
    REQUIRE(max_vel != nullptr);          // 607F=0 is legal; no zero rejector
    REQUIRE(decel != nullptr && decel->on_write);

    const std::array<uint8_t, 2> option6{6U, 0U};
    const std::array<uint8_t, 2> option2{2U, 0U};
    CHECK_EQ(qs->on_write(option6), 0U);
    CHECK_EQ(qs->on_write(option2), 0U);
    // 605Eh is documented by the vendor as -5..4; option 6 is not valid
    // for the fault-reaction object even though 605Ah defines it.
    CHECK_EQ(fr->on_write(option6), sim::sdo_abort::kValueRangeExceeded);
    CHECK_EQ(fr->on_write(option2), 0U);

    const std::array<uint8_t, 4> zero4{0U, 0U, 0U, 0U};
    const std::array<uint8_t, 4> one4{1U, 0U, 0U, 0U};
    CHECK_EQ(decel->on_write(zero4), 0U);  // manual: 6085=0 is forced to 1 on commit
    CHECK(decel->on_commit);
    decel->on_commit(zero4);
    CHECK_EQ(h.od.get_u32(0x6085U, 0U), 1U);
    CHECK_EQ(decel->on_write(one4), 0U);
}

TEST_CASE("PDO mapping rejects wrong access modes, wrong PDO direction and TOCTOU SM shortening") {
    {
        OneAxisRig rig;
        auto& od = rig.bus.slave(0).od;
        od.add_u16(0x2100U, 0U, "Write-only Tx leak", 0xCAFEU, sim::OdAccess::WO, false, true);
        od.add_u16(0x2101U, 0U, "PreOP-only Rx", 1U, sim::OdAccess::RW_PreOp, true, false);

        // 1C12 can only select an RxPDO, not 1A00.
        std::array<uint8_t, 2> wrong_pdo{};
        proto::write_u16_le(wrong_pdo.data(), 0x1A00U);
        auto bad_assign = rig.master->sdo_download(0x1001U, 0x1C12U, 1U, wrong_pdo);
        CHECK(!bad_assign.ok);
        CHECK_EQ(bad_assign.abort_code, sim::sdo_abort::kGeneralParamIncompat);

        // Map a PreOP-only object into the active RxPDO.
        std::vector<uint8_t> ca_rx{1U, 0U, 0x00U, 0x16U};
        REQUIRE(rig.master->sdo_download(0x1001U, 0x1C12U, 0U, ca_rx, true).ok);
        std::array<uint8_t, 4> bad_rx{};
        proto::write_u32_le(bad_rx.data(), 0x21010010U);
        auto rx_rejected = rig.master->sdo_download(0x1001U, 0x1600U, 1U, bad_rx);
        CHECK(!rx_rejected.ok);
        CHECK_EQ(rx_rejected.abort_code, sim::sdo_abort::kReadOnlyObject);

        // Map a WO object into TxPDO: pack_tx_pdo would leak it.
        std::vector<uint8_t> ca_tx{1U, 0U, 0x00U, 0x1AU};
        REQUIRE(rig.master->sdo_download(0x1001U, 0x1C13U, 0U, ca_tx, true).ok);
        std::array<uint8_t, 4> bad_tx{};
        proto::write_u32_le(bad_tx.data(), 0x21000010U);
        auto tx_rejected = rig.master->sdo_download(0x1001U, 0x1A00U, 1U, bad_tx);
        CHECK(!tx_rejected.ok);
        CHECK_EQ(tx_rejected.abort_code, sim::sdo_abort::kCannotMapToPdo);
    }
    {
        OneAxisRig rig;
        REQUIRE(rig.configure_process_fmmus());
        REQUIRE(rig.master->request_al_state(0x1001U, sim::AlState::SafeOp));
        REQUIRE(rig.master->request_al_state(0x1001U, sim::AlState::Op));
        const auto before = rig.bus.slave(0).esc.read_sm(2);
        std::array<uint8_t, 2> short_len{};
        proto::write_u16_le(short_len.data(), 2U);
        auto write = rig.master->fpwr(0x1001U, 0x0812U, short_len);
        CHECK(write.has_value());
        CHECK_EQ(*write, 0U);  // configuration write is rejected during OP
        CHECK_EQ(rig.bus.slave(0).esc.read_sm(2).length, before.length);
    }
    {
        OneAxisRig rig;
        REQUIRE(rig.configure_process_fmmus());
        // ET1100 requires disabling an SM before Start/Length/Control can be
        // changed.  Do the complete disable -> shrink -> enable -> SAFEOP
        // sequence in one frame; the transition must revalidate the layout.
        proto::FrameBuilder builder;
        std::array<uint8_t, 1> off{0U};
        std::array<uint8_t, 1> on{1U};
        std::array<uint8_t, 2> short_len{};
        proto::write_u16_le(short_len.data(), 2U);
        std::array<uint8_t, 2> safeop{};
        proto::write_u16_le(safeop.data(), static_cast<uint16_t>(sim::AlState::SafeOp));
        REQUIRE(builder.add_datagram(proto::Command::FPWR, 1U, 0x1001U, 0x0816U, off));
        REQUIRE(builder.add_datagram(proto::Command::FPWR, 2U, 0x1001U, 0x0812U, short_len));
        REQUIRE(builder.add_datagram(proto::Command::FPWR, 3U, 0x1001U, 0x0816U, on));
        REQUIRE(builder.add_datagram(proto::Command::FPWR, 4U, 0x1001U, 0x0120U, safeop));
        auto frame = builder.build();
        REQUIRE(!frame.empty());
        REQUIRE(rig.tr->send_frame(frame));
        CHECK(rig.bus.slave(0).esc.al_state() == sim::AlState::PreOp);
        CHECK(rig.bus.slave(0).esc.al_error());
        CHECK_EQ(rig.bus.slave(0).esc.al_status_code(), sim::al_status::kInvalidOutputConfig);
    }
}

TEST_CASE("AL validates SM direction/ranges/overlap and FMMU ranges; SII Reload is blocked in OP") {
    {
        OneAxisRig rig;
        // SM1 is MBoxIn/ECAT-read; switching its direction to ECAT-write must
        // be rejected immediately by the PREOP transactional SM validation.
        const std::array<uint8_t, 1> wrong_dir{0x26U};
        CHECK_EQ(*rig.master->fpwr(0x1001U, 0x080CU, wrong_dir), 0U);
        CHECK_EQ(rig.bus.slave(0).esc.read_sm(1).control & 0x0CU, 0U);
    }
    {
        OneAxisRig rig;
        // SM2 in register space (outside process RAM) must be rejected.
        std::array<uint8_t, 2> bad_start{};
        proto::write_u16_le(bad_start.data(), 0x0100U);
        CHECK_EQ(*rig.master->fpwr(0x1001U, 0x0810U, bad_start), 0U);
        CHECK_EQ(rig.bus.slave(0).esc.read_sm(2).start_addr, 0x1800U);
    }
    {
        OneAxisRig rig;
        // SM3 with ECAT-write direction is not a process-data input.  The
        // required disable -> write -> enable sequence stages the invalid
        // configuration; PREOP->SAFEOP must reject the resulting layout.
        const std::array<uint8_t, 1> wrong_control{0x24U};
        const std::array<uint8_t, 1> off{0U};
        const std::array<uint8_t, 1> on{1U};
        CHECK_EQ(*rig.master->fpwr(0x1001U, 0x081EU, off), 1U);
        CHECK_EQ(*rig.master->fpwr(0x1001U, 0x081CU, wrong_control), 1U);
        CHECK_EQ(*rig.master->fpwr(0x1001U, 0x081EU, on), 1U);
        CHECK(!rig.master->request_al_state(0x1001U, sim::AlState::SafeOp));
    }
    {
        OneAxisRig rig;
        sim::FmmuEntry bad{};
        bad.logical_start_addr = 0U;
        bad.length = 4U;
        bad.logical_start_bit = 0U;
        bad.logical_stop_bit = 7U;
        bad.physical_start_addr = 0x0100U;  // register space, not DPRAM
        bad.physical_start_bit = 0U;
        bad.type = 0x02U;
        bad.activate = 0x01U;
        CHECK(rig.master->configure_fmmu(0x1001U, 0U, bad));
        CHECK(!rig.master->request_al_state(0x1001U, sim::AlState::SafeOp));
    }
    {
        OneAxisRig rig;
        REQUIRE(rig.configure_process_fmmus());
        REQUIRE(rig.master->request_al_state(0x1001U, sim::AlState::SafeOp));
        REQUIRE(rig.master->request_al_state(0x1001U, sim::AlState::Op));
        const auto before = rig.bus.slave(0).esc.read_sm(2);
        const std::array<uint8_t, 2> reload{0x00U, 0x04U};
        CHECK_EQ(*rig.master->fpwr(0x1001U, 0x0502U, reload), 1U);
        std::array<uint8_t, 2> ctrl{};
        CHECK_EQ(*rig.master->fprd(0x1001U, 0x0502U, ctrl), 1U);
        CHECK((proto::read_u16_le(ctrl.data()) & 0x0800U) != 0U);
        CHECK_EQ(rig.bus.slave(0).esc.read_sm(2).length, before.length);
        CHECK(rig.bus.slave(0).esc.al_state() == sim::AlState::Op);
    }
    {
        OneAxisRig rig;
        REQUIRE(rig.configure_process_fmmus());
        REQUIRE(rig.master->request_al_state(0x1001U, sim::AlState::SafeOp));
        REQUIRE(rig.master->request_al_state(0x1001U, sim::AlState::Op));
        sim::FmmuEntry bad = rig.bus.slave(0).esc.read_fmmu(0);
        bad.physical_start_addr = 0x0100U;
        CHECK(!rig.master->configure_fmmu(0x1001U, 0U, bad));  // cannot rewrite FMMU in OP
    }
}

TEST_CASE("Mailbox completion requires a complete frame from SM start") {
    OneAxisRig rig;
    auto& node = rig.bus.slave(0);
    auto* od = &node.od;
    auto* esc = &node.esc;
    (void)od;
    const auto sm0 = esc->read_sm(0);
    const auto sm1 = esc->read_sm(1);
    // Build an expedited upload request for 0x1000:0 (CoE header + SDO).
    std::vector<uint8_t> sdo(10U, 0U);
    proto::write_u16_le(sdo.data(), 0x2000U);  // CoE SDO Request (service 2)
    sdo[2] = 0x40U;                            // Upload initiate, expedited
    proto::write_u16_le(sdo.data() + 3, 0x1000U);
    sdo[5] = 0U;
    std::vector<uint8_t> mbx(sm0.length, 0U);
    sim::MailboxHeader hdr{static_cast<uint16_t>(sdo.size()), 0x1001U, 0, 0, sim::MailboxType::CoE, 1};
    hdr.encode(mbx);
    std::copy(sdo.begin(), sdo.end(), mbx.begin() + 6);
    auto sent = rig.master->fpwr(0x1001U, sm0.start_addr, mbx);
    REQUIRE(sent.has_value());
    CHECK_EQ(*sent, 1U);
    REQUIRE((esc->read_sm(1).status & 0x08U) != 0U);

    // Reading only the last byte / a short prefix must not consume the reply.
    std::array<uint8_t, 1> tail{};
    CHECK_EQ(*rig.master->fprd(0x1001U, static_cast<uint16_t>(sm1.start_addr + sm1.length - 1U), tail), 1U);
    CHECK((esc->read_sm(1).status & 0x08U) != 0U);
    std::array<uint8_t, 6> prefix{};
    CHECK_EQ(*rig.master->fprd(0x1001U, sm1.start_addr, prefix), 1U);
    CHECK((esc->read_sm(1).status & 0x08U) != 0U);

    // A tail write into SM0 must not replay the stored request.
    std::array<uint8_t, 1> tail_write{0U};
    const auto write = rig.master->fpwr(0x1001U,
                                        static_cast<uint16_t>(sm0.start_addr + sm0.length - 1U),
                                        tail_write);
    CHECK(write.has_value());
    std::vector<uint8_t> full(sm1.length, 0U);
    CHECK_EQ(*rig.master->fprd(0x1001U, sm1.start_addr, full), 1U);
    CHECK((esc->read_sm(1).status & 0x08U) == 0U);  // no replay response was queued
}

TEST_CASE("DC SYNC0 schedule survives any register write order and re-arms on period change") {
    sim::VirtualStepClock clock(0);
    sim::TopologyGraph bus(clock);
    bus.add_slave("s", nullptr);
    sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
    sim::MiniMaster master(tr);
    REQUIRE(master.assign_station_addresses(1, 0x1001U));
    auto& esc = bus.slave(0).esc;

    std::array<uint8_t, 8> start{};
    proto::write_u64_le(start.data(), 10'000'000ULL);
    auto w1 = master.fpwr(0x1001U, 0x0990U, start);
    REQUIRE(w1.has_value());
    CHECK_EQ(*w1, 1U);

    // Deliberately write activation before the cycle time (cycle is still 0).
    const std::array<uint8_t, 1> activate{0x03U};
    auto w2 = master.fpwr(0x1001U, 0x0981U, activate);
    REQUIRE(w2.has_value());
    CHECK_EQ(*w2, 1U);

    std::array<uint8_t, 4> cycle{};
    proto::write_u32_le(cycle.data(), 1'000'000U);
    auto w3 = master.fpwr(0x1001U, 0x09A0U, cycle);
    REQUIRE(w3.has_value());
    CHECK_EQ(*w3, 1U);

    auto dc = esc.dc_state();
    CHECK(dc.sync0_armed);
    CHECK_EQ(dc.next_sync0_time_ns, 10'000'000ULL);  // explicit start was not lost
    clock.advance_ns(9'999'000ULL);
    bus.step_now();
    CHECK_EQ(esc.dc_state().sync0_count, 0U);
    clock.advance_ns(1'000ULL);
    bus.step_now();
    CHECK(esc.dc_state().sync0_count >= 1U);

    std::array<uint8_t, 4> cycle2{};
    proto::write_u32_le(cycle2.data(), 2'000'000U);
    auto w4 = master.fpwr(0x1001U, 0x09A0U, cycle2);
    REQUIRE(w4.has_value());
    CHECK_EQ(*w4, 1U);
    auto dc2 = esc.dc_state();
    CHECK_EQ(dc2.sync0_cycle_time_ns, 2'000'000U);
    CHECK(dc2.sync0_armed);
    CHECK(dc2.next_sync0_time_ns >= 10'000'000ULL);
    CHECK_EQ((dc2.next_sync0_time_ns - 10'000'000ULL) % 2'000'000ULL, 0U);
    bus.step_now();
    auto dc3 = esc.dc_state();
    CHECK(dc3.next_sync0_time_ns > 10'000'000ULL);
    CHECK_EQ((dc3.next_sync0_time_ns - 10'000'000ULL) % 2'000'000ULL, 0U);
}

TEST_CASE("FreeRun watchdog fallback decelerates even with no DC SYNC0 or new SM2 traffic") {
    auto parsed = esi::parse_esi_file("devices/esi/lexium18me_reference.xml");
    REQUIRE(parsed.ok);
    auto sii = sii::SiiCompiler::compile(parsed.file.devices.front());
    sim::VirtualStepClock clock(0);
    sim::TopologyGraph bus(clock);
    sim::Cia402ServoConfig cfg;
    cfg.brake_engage_ms = 10.0;
    cfg.quick_stop_decel_cps2 = 100'000'000.0;
    auto& node = bus.add_slave("axis", std::make_unique<sim::Cia402ServoDevice>(cfg),
                               parsed.file.devices.front(), sii);
    node.esc.set_require_dc_sync0_for_op(false);
    auto* servo = dynamic_cast<sim::Cia402ServoDevice*>(node.behavior.get());
    REQUIRE(servo != nullptr);
    sim::LockstepTransport tr([&](std::span<uint8_t> f) { bus.process_frame(f); });
    sim::MiniMaster master(tr);
    REQUIRE(master.assign_station_addresses(1, 0x1001U));
    REQUIRE(master.request_al_state(0x1001U, sim::AlState::PreOp));
    std::array<uint8_t, 2> wdog{};
    proto::write_u16_le(wdog.data(), 200U);  // 20 ms
    CHECK_EQ(*master.fpwr(0x1001U, 0x0420U, wdog), 1U);
    sim::FmmuEntry rx{0U, 12U, 0U, 7U, 0x1800U, 0U, 0x02U, 0x01U};
    sim::FmmuEntry tx{12U, 28U, 0U, 7U, 0x1C00U, 0U, 0x01U, 0x01U};
    REQUIRE(master.configure_fmmu(0x1001U, 0U, rx));
    REQUIRE(master.configure_fmmu(0x1001U, 1U, tx));
    REQUIRE(master.request_al_state(0x1001U, sim::AlState::SafeOp));
    REQUIRE(master.request_al_state(0x1001U, sim::AlState::Op));

    auto send_pdo = [&](uint16_t cw, int32_t target) {
        std::array<uint8_t, 12> pdo{};
        proto::write_u16_le(pdo.data(), cw);
        proto::write_i32_le(pdo.data() + 2, target);
        auto w = master.fpwr(0x1001U, 0x1800U, pdo);
        CHECK(w.has_value());
        if (w) CHECK_EQ(*w, 1U);
        clock.advance_ns(1'000'000ULL);
        bus.step_now();
    };
    send_pdo(0x0006U, 0);
    send_pdo(0x0007U, 0);
    send_pdo(0x000FU, 0);
    REQUIRE(servo->pds_state() == sim::Cia402State::OperationEnabled);
    int32_t target = 0;
    for (int i = 0; i < 10; ++i) {
        target += 20'000;
        send_pdo(0x000FU, target);
    }
    const int32_t v_before = servo->actual_velocity();
    REQUIRE(v_before > 0);

    // No more process data: only advance the virtual clock and the bus clock.
    clock.advance_ns(25'000'000ULL);
    bus.step_now();
    CHECK(node.esc.al_state() == sim::AlState::SafeOp);
    CHECK(node.esc.al_error());
    CHECK_EQ(node.esc.al_status_code(), sim::al_status::kSmWatchdog);
    CHECK(servo->pds_state() == sim::Cia402State::QuickStopActive);
    CHECK(servo->actual_velocity() < v_before);
    CHECK(servo->actual_velocity() > 0);

    for (int i = 0; i < 400 && servo->pds_state() != sim::Cia402State::SwitchOnDisabled; ++i) {
        clock.advance_ns(1'000'000ULL);
        bus.step_now();
    }
    CHECK(servo->pds_state() == sim::Cia402State::SwitchOnDisabled);
    CHECK(!servo->brake_released());
}

TEST_CASE("Topology YAML parser is strict about duplicate keys, names, nesting and size") {
    const std::string base =
        "name: t\nbus:\n  cycle_time_us: 1000\nslaves:\n"
        "  - name: a\n    type: cia402_servo\n    station_alias: 7\n";
    CHECK(sim::TopologyLoader::parse_string(base).ok);
    CHECK(!sim::TopologyLoader::parse_string("name: a\nname: b\nslaves:\n  - name: a\n    type: x\n").ok);
    CHECK(!sim::TopologyLoader::parse_string(
        "slaves:\n  - name: a\n    type: x\n    name: b\n").ok);
    CHECK(!sim::TopologyLoader::parse_string(
        "slaves:\n  - name: a\n    type: x\n  - name: a\n    type: x\n").ok);
    CHECK(!sim::TopologyLoader::parse_string(
        "slaves:\n  - name: a\n    type: x\n    station_alias: 7\n"
        "  - name: b\n    type: x\n    station_alias: 7\n").ok);
    CHECK(!sim::TopologyLoader::parse_string(
        "slaves:\n  - name: a\n    type: x\n    servo: 1\n").ok);
    CHECK(!sim::TopologyLoader::parse_string(
        "slaves:\n  - name: a\n      type: x\n").ok);
    CHECK(!sim::TopologyLoader::parse_string(
        "slaves:\n  - name: a\n    type: x\n    servo:\n      encoder_counts_per_rev: 1\n").ok);

    std::string too_many = "slaves:\n";
    for (int i = 0; i < 257; ++i) {
        too_many += "  - name: a" + std::to_string(i) + "\n    type: x\n";
    }
    auto result = sim::TopologyLoader::parse_string(too_many);
    CHECK(!result.ok);
    CHECK(result.error.find("maximum") != std::string::npos);
}

TEST_CASE("Iterative forwarding survives a 256-node chain on a small pthread stack") {
    sim::VirtualStepClock clock(0);
    sim::TopologyGraph bus(clock);
    for (std::size_t i = 0; i < sim::TopologyGraph::kMaxTopologySlaves; ++i) {
        bus.add_slave("s" + std::to_string(i), nullptr);
    }
    bus.connect_daisy_chain(0);
    DeepCall call;
    call.bus = &bus;
    pthread_attr_t attr{};
    REQUIRE(pthread_attr_init(&attr) == 0);
#if defined(__SANITIZE_ADDRESS__)
    constexpr std::size_t kWorkerStack = 256U * 1024U;
#else
    constexpr std::size_t kWorkerStack = 64U * 1024U;
#endif
    REQUIRE(pthread_attr_setstacksize(&attr, kWorkerStack) == 0);
    pthread_t tid{};
    const int rc = pthread_create(&tid, &attr, deep_forward_entry, &call);
    pthread_attr_destroy(&attr);
    REQUIRE(rc == 0);
    pthread_join(tid, nullptr);
    CHECK(call.parsed);
    CHECK(call.result);
    CHECK_EQ(bus.frames_processed(), 1U);

    bool threw = false;
    try {
        bus.add_slave("overflow", nullptr);
    } catch (const std::length_error&) {
        threw = true;
    }
    CHECK(threw);
}

TEST_CASE("PcapRecorder atomic output refuses overwrite/symlink and enforces byte quota") {
    namespace fs = std::filesystem;
    const auto dir = fs::temp_directory_path() /
                     ("simucat_pcap_gate_" + std::to_string(static_cast<unsigned long>(::getpid())));
    std::error_code ec;
    fs::remove_all(dir, ec);
    REQUIRE(fs::create_directories(dir));
    const auto file = dir / "out.pcap";
    const std::array<uint8_t, 60> frame{};
    {
        proto::PcapRecorder rec;
        REQUIRE(rec.open_atomic(file.string(), false, false, 1024U * 1024U));
        CHECK(rec.write_packet(1'000'000ULL, frame));
        CHECK(rec.close());
    }
    struct stat st{};
    REQUIRE(::stat(file.string().c_str(), &st) == 0);
    CHECK_EQ(static_cast<unsigned>(st.st_mode & 0777U), 0600U);
    {
        proto::PcapRecorder rec;
        CHECK(!rec.open_atomic(file.string(), false, false));
        CHECK(rec.last_error().find("exists") != std::string::npos);
    }
    const auto target = dir / "target";
    const auto link = dir / "link.pcap";
    {
        std::ofstream out(target);
        out << "keep";
    }
    fs::create_symlink(target, link);
    {
        proto::PcapRecorder rec;
        CHECK(!rec.open_atomic(link.string(), false, true));
    }
    {
        std::ifstream in(target);
        std::string value;
        std::getline(in, value);
        CHECK_EQ(value, std::string("keep"));
    }
    const auto quota_path = dir / "quota.pcap";
    {
        proto::PcapRecorder rec;
        REQUIRE(rec.open_atomic(quota_path.string(), false, false, 32U));
        // Reaching the quota stops appending but is not a bus/capture-write
        // failure: the server keeps running and close publishes the valid prefix.
        CHECK(rec.write_packet(1'000'000ULL, frame));
        CHECK(rec.quota_reached());
        CHECK(rec.close());
        REQUIRE(fs::exists(quota_path));
        CHECK(fs::file_size(quota_path) >= 24U);
    }
    const auto abort_path = dir / "abort.pcap";
    {
        std::ofstream out(abort_path);
        out << "OLD-ABORT";
    }
    {
        proto::PcapRecorder rec;
        REQUIRE(rec.open_atomic(abort_path.string(), false, true));
        CHECK(rec.write_packet(1'000'000ULL, frame));
        // Deliberately leave the atomic capture uncommitted; the destructor
        // must discard the temporary file instead of replacing the old one.
    }
    {
        std::ifstream in(abort_path);
        std::string value;
        std::getline(in, value);
        CHECK_EQ(value, std::string("OLD-ABORT"));
    }
    fs::remove_all(dir, ec);
}

TEST_CASE("Reference ESI capability gate rejects incomplete devices and 6091 stays read-only") {
    const char* incomplete = R"(<EtherCATInfo><Vendor><Id>#x1</Id><Name>V</Name></Vendor>
        <Descriptions><Devices><Device Physics="YY"><Type ProductCode="#x1" RevisionNo="#x1">D</Type>
        <Sm StartAddress="#x1000" DefaultSize="64" ControlByte="#x26" Enable="1">MBoxOut</Sm>
        <Profile><Dictionary><Objects><Object><Index>#x1000</Index><Name>X</Name><Type>UDINT</Type>
        <BitSize>32</BitSize><Flags><Access>ro</Access></Flags></Object></Objects></Dictionary></Profile>
        </Device></Devices></Descriptions></EtherCATInfo>)";
    auto parsed = esi::parse_esi_string(incomplete);
    REQUIRE(parsed.ok);
    CHECK(!esi::phase1_device_error(parsed.file.devices.front()).empty());
    CHECK(sii::SiiCompiler::compile_checked(parsed.file.devices.front()).ok == false);

    auto ref = esi::parse_esi_file("devices/esi/lexium18me_reference.xml");
    REQUIRE(ref.ok);
    CHECK(esi::phase1_device_error(ref.file.devices.front()).empty());
    OneAxisRig rig;
    const auto* gear = rig.bus.slave(0).od.find_entry(0x6091U, 1U);
    REQUIRE(gear != nullptr);
    CHECK(gear->access == sim::OdAccess::RO);
    std::array<uint8_t, 4> value{2U, 0U, 0U, 0U};
    auto wr = rig.master->sdo_download(0x1001U, 0x6091U, 1U, value);
    CHECK(!wr.ok);
    CHECK_EQ(wr.abort_code, sim::sdo_abort::kReadOnlyObject);
}

TEST_CASE("ESI shared DataType expansion and corrupt SII references are bounded/rejected") {
    std::string xml =
        "<?xml version=\"1.0\"?><EtherCATInfo><Vendor><Id>#x1</Id><Name>V</Name></Vendor>"
        "<Descriptions><Devices><Device Physics=\"YY\"><Type ProductCode=\"#x1\" RevisionNo=\"#x1\">D</Type>"
        "<Sm StartAddress=\"#x1000\" DefaultSize=\"64\" ControlByte=\"#x26\" Enable=\"1\">MBoxOut</Sm>"
        "<Profile><Dictionary><DataTypes><DataType><Name>DT_HUGE</Name><BitSize>80</BitSize>";
    for (int i = 0; i < 200; ++i) {
        xml += "<SubItem><SubIdx>" + std::to_string(i % 256) +
               "</SubIdx><Name>s</Name><Type>USINT</Type><BitSize>8</BitSize></SubItem>";
    }
    xml += "</DataType></DataTypes><Objects>";
    for (int i = 0; i < 400; ++i) {
        xml += "<Object><Index>" + std::to_string(0x2000 + i) +
               "</Index><Name>o</Name><Type>DT_HUGE</Type></Object>";
    }
    xml += "</Objects></Dictionary></Profile></Device></Devices></Descriptions></EtherCATInfo>";
    auto huge = esi::parse_esi_string(xml);
    CHECK(!huge.ok);
    CHECK(huge.error.find("expansion") != std::string::npos);

    auto ref = esi::parse_esi_file("devices/esi/lexium18me_reference.xml");
    REQUIRE(ref.ok);
    const auto image = sii::SiiCompiler::compile(ref.file.devices.front());
    REQUIRE(!image.empty());
    std::size_t pos = 128U;
    std::size_t rx_payload = 0U;
    while (pos + 4U <= image.size()) {
        const uint16_t type = static_cast<uint16_t>(image[pos] | (image[pos + 1U] << 8U));
        if (type == sii::kCatEnd) break;
        const uint16_t words = static_cast<uint16_t>(image[pos + 2U] | (image[pos + 3U] << 8U));
        if (type == sii::kCatRxPdo) {
            rx_payload = pos + 4U;
            break;
        }
        pos += 4U + static_cast<std::size_t>(words) * 2U;
    }
    REQUIRE(rx_payload != 0U);

    auto bad_name = image;
    bad_name[rx_payload + 5U] = 0xFFU;
    auto name_summary = sii::SiiCompiler::parse(bad_name);
    CHECK(!name_summary.valid);
    CHECK(!name_summary.structure_ok);

    auto bad_sm = image;
    bad_sm[rx_payload + 3U] = 0xFEU;
    auto sm_summary = sii::SiiCompiler::parse(bad_sm);
    CHECK(!sm_summary.valid);
    CHECK(!sm_summary.structure_ok);
}

TEST_CASE("Topology defaults are order-independent and duplicate keys span servo block") {
    auto late = sim::TopologyLoader::parse_string(
        "slaves:\n  - name: a\n    type: cia402_servo\n"
        "bus:\n  require_dc_sync0: false\n");
    REQUIRE(late.ok);
    CHECK(!late.config.require_dc_sync0);
    CHECK(!late.config.slaves[0].require_dc_sync0);
    auto early = sim::TopologyLoader::parse_string(
        "bus:\n  require_dc_sync0: false\nslaves:\n  - name: a\n    type: cia402_servo\n");
    REQUIRE(early.ok);
    CHECK(!early.config.slaves[0].require_dc_sync0);
    auto explicit_true = sim::TopologyLoader::parse_string(
        "bus:\n  require_dc_sync0: false\nslaves:\n  - name: a\n    type: cia402_servo\n"
        "    require_dc_sync0: true\n");
    REQUIRE(explicit_true.ok);
    CHECK(explicit_true.config.slaves[0].require_dc_sync0);

    auto duplicate_across_blocks = sim::TopologyLoader::parse_string(
        "slaves:\n  - name: a\n    type: cia402_servo\n    station_alias: 1\n"
        "    servo:\n      station_alias: 2\n");
    CHECK(!duplicate_across_blocks.ok);
}

TEST_CASE("CoE SDO Info rejects unsupported list types and unknown services reply") {
    sim::CoeObjectDict od;
    od.add_u32(0x1000U, 0U, "Device type", 0x00020192U, sim::OdAccess::RO);
    sim::CoeEngine engine(od, 128U);
    sim::MailboxHeader hdr{};
    std::vector<uint8_t> reply;
    auto send = [&reply](sim::MailboxType, std::span<const uint8_t> body) {
        reply.assign(body.begin(), body.end());
    };

    std::array<uint8_t, 8> odlist{0x00U, 0x80U, 0x01U, 0U, 0U, 0U, 0x04U, 0U};
    engine.on_mailbox_message(hdr, odlist, send);
    REQUIRE(reply.size() >= 10U);
    CHECK_EQ(reply[2], 0x07U);  // SDO Info Error response
    CHECK_EQ(proto::read_u32_le(reply.data() + 6), sim::sdo_abort::kValueRangeExceeded);

    // ListType=0: echoed ListType word (0) comes first, then five lengths.
    reply.clear();
    std::array<uint8_t, 8> lengths{0x00U, 0x80U, 0x01U, 0U, 0U, 0U, 0x00U, 0U};
    engine.on_mailbox_message(hdr, lengths, send);
    REQUIRE(reply.size() == 18U);
    CHECK_EQ(reply[2], 0x02U);  // Get OD List response
    CHECK_EQ(proto::read_u16_le(reply.data() + 6), 0U);   // echoed ListType
    CHECK_EQ(proto::read_u16_le(reply.data() + 8), 1U);   // List 1: all objects

    reply.clear();
    const std::array<uint8_t, 4> unknown{0x00U, 0x60U, 0x00U, 0x00U};  // CoE service 6
    engine.on_mailbox_message(hdr, unknown, send);
    REQUIRE(reply.size() == 10U);
    CHECK_EQ(reply[2], 0x80U);  // SDO Abort
    CHECK_EQ(proto::read_u32_le(reply.data() + 6), sim::sdo_abort::kCommandSpecifierInvalid);
}

TEST_CASE("Mailbox TX saturation leaves SM0 available again after SM1 is drained") {
    OneAxisRig rig;
    auto& esc = rig.bus.slave(0).esc;
    const auto sm0 = esc.read_sm(0);
    const auto sm1 = esc.read_sm(1);
    const std::array<uint8_t, 8> dummy{};
    for (std::size_t i = 0; i < sim::EscCore::kMaxMailboxTxQueue * 2U && !esc.mailbox_tx_queue_full(); ++i) {
        if (!esc.push_mailbox_tx(dummy)) break;
    }
    REQUIRE(esc.mailbox_tx_queue_full());

    // The full queue rejects a new SM0 write with WKC 0, but must not claim
    // SM0 Mailbox Full; otherwise a compliant master would wait forever.
    std::array<uint8_t, 8> request{};
    auto rejected = rig.master->fpwr(0x1001U, sm0.start_addr, request);
    REQUIRE(rejected.has_value());
    CHECK_EQ(*rejected, 0U);
    CHECK((esc.read_sm(0).status & 0x08U) == 0U);

    for (std::size_t guard = 0; guard < sim::EscCore::kMaxMailboxTxQueue + 8U; ++guard) {
        if (esc.mailbox_tx_queue_size() == 0U &&
            (esc.read_sm(1).status & 0x08U) == 0U) {
            break;
        }
        std::vector<uint8_t> buffer(sm1.length, 0U);
        auto read = rig.master->fprd(0x1001U, sm1.start_addr, buffer);
        CHECK(read.has_value());
        if (!read) break;
    }
    CHECK_EQ(esc.mailbox_tx_queue_size(), 0U);
    CHECK((esc.read_sm(1).status & 0x08U) == 0U);

    auto accepted = rig.master->fpwr(0x1001U, sm0.start_addr, request);
    REQUIRE(accepted.has_value());
    CHECK_EQ(*accepted, 1U);

    // INIT also clears any residual SM0 mailbox status.
    CHECK(rig.master->request_al_state(0x1001U, sim::AlState::Init));
    CHECK((esc.read_sm(0).status & 0x08U) == 0U);
}

TEST_CASE("PREOP refuses sub-24 mailbox shrink and INIT aborts segmented SDO state") {
    OneAxisRig rig;
    auto& node = rig.bus.slave(0);
    auto& esc = node.esc;
    const auto original = esc.read_sm(1).length;
    std::array<uint8_t, 2> tiny{};
    proto::write_u16_le(tiny.data(), 23U);
    auto rejected_small = rig.master->fpwr(0x1001U, 0x080AU, tiny);
    REQUIRE(rejected_small.has_value());
    CHECK_EQ(*rejected_small, 0U);
    CHECK_EQ(esc.read_sm(1).length, original);
    CHECK(set_sm_length(*rig.master, 0x1001U, 0x0808U, 24U));
    CHECK_EQ(esc.read_sm(1).length, 24U);

    // Moving SM1 into register space must be rejected in PREOP as well; the
    // old length-only guard allowed a later mailbox reply to corrupt SM config.
    std::array<uint8_t, 2> register_start{};
    proto::write_u16_le(register_start.data(), 0x0800U);
    auto rejected_start = rig.master->fpwr(0x1001U, 0x0808U, register_start);
    REQUIRE(rejected_start.has_value());
    CHECK_EQ(*rejected_start, 0U);
    CHECK_EQ(esc.read_sm(1).start_addr, 0x1400U);

    node.od.add_string(0x2000U, 0U, "Long test string", std::string(40U, 'x'), sim::OdAccess::RW);
    sim::MailboxHeader hdr{};
    std::vector<uint8_t> reply;
    auto send = [&reply](sim::MailboxType, std::span<const uint8_t> body) {
        reply.assign(body.begin(), body.end());
    };
    const std::array<uint8_t, 10> initiate{
        0x00U, 0x20U,  // CoE SDO request service
        0x21U, 0x00U, 0x20U, 0x00U,  // download initiate 0x2000:0
        40U, 0U, 0U, 0U
    };
    node.coe.on_mailbox_message(hdr, initiate, send);
    REQUIRE(reply.size() >= 4U);
    CHECK_EQ(static_cast<unsigned>(reply[2] >> 5U), 3U);  // Download Initiate response

    REQUIRE(rig.master->request_al_state(0x1001U, sim::AlState::Init));
    reply.clear();
    const std::array<uint8_t, 10> segment{
        0x00U, 0x20U,
        0x00U, 'x', 'x', 'x', 'x', 'x', 'x', 'x'
    };
    node.coe.on_mailbox_message(hdr, segment, send);
    REQUIRE(reply.size() >= 4U);
    CHECK_EQ(reply[2], 0x80U);  // SDO Abort after INIT discarded the session
}

TEST_CASE("Real-hardware probe SDO sequence (6502, 1C32/1C33, 2013:6, 203F) succeeds against SimuCAT") {
    OneAxisRig rig;
    auto modes = rig.master->sdo_upload(0x1001U, 0x6502U, 0U);
    REQUIRE(modes.ok);
    REQUIRE(modes.data.size() == 4U);
    const uint32_t supported = proto::read_u32_le(modes.data.data());
    CHECK_EQ(supported, 0x00000080U);
    CHECK((supported & 0x80U) != 0U);  // Bit 7 = CSP

    auto sm2_sup = rig.master->sdo_upload(0x1001U, 0x1C32U, 4U);
    auto sm3_sup = rig.master->sdo_upload(0x1001U, 0x1C33U, 4U);
    REQUIRE(sm2_sup.ok && sm3_sup.ok);
    CHECK_EQ(proto::read_u16_le(sm2_sup.data.data()), 0x0004U);
    CHECK_EQ(proto::read_u16_le(sm3_sup.data.data()), 0x0004U);

    const std::array<uint8_t, 2> dc_mode{2U, 0U};
    CHECK(rig.master->sdo_download(0x1001U, 0x1C32U, 1U, dc_mode).ok);
    CHECK(rig.master->sdo_download(0x1001U, 0x1C33U, 1U, dc_mode).ok);

    const std::array<uint8_t, 1> csp_mode{8U};
    CHECK(rig.master->sdo_download(0x1001U, 0x6060U, 0U, csp_mode).ok);

    // Vendor C13.05 (2013h:06) set to 2 for non-RT host and restored to 1 on exit.
    const std::array<uint8_t, 2> sync2{2U, 0U};
    const std::array<uint8_t, 2> sync1{1U, 0U};
    CHECK(rig.master->sdo_download(0x1001U, 0x2013U, 6U, sync2).ok);
    auto rb_sync = rig.master->sdo_upload(0x1001U, 0x2013U, 6U);
    REQUIRE(rb_sync.ok);
    CHECK_EQ(proto::read_u16_le(rb_sync.data.data()), 2U);
    CHECK(rig.master->sdo_download(0x1001U, 0x2013U, 6U, sync1).ok);

    auto err203f = rig.master->sdo_upload(0x1001U, 0x203FU, 0U);
    REQUIRE(err203f.ok);
    REQUIRE(err203f.data.size() == 4U);  // official DS402 type is UDINT
    CHECK_EQ(proto::read_u32_le(err203f.data.data()), 0U);

    // Verify optional fixed PDO 1702h (19B) / 1B02h (25B) can be assigned in PREOP,
    // SAFEOP is rejected while SM2 is still 12B, and succeeds after resizing SM2 to 19B.
    std::vector<uint8_t> assign_1702{1U, 0U, 0x02U, 0x17U};
    std::vector<uint8_t> assign_1b02{1U, 0U, 0x02U, 0x1BU};
    CHECK(rig.master->sdo_download(0x1001U, 0x1C12U, 0U, assign_1702, true).ok);
    CHECK(rig.master->sdo_download(0x1001U, 0x1C13U, 0U, assign_1b02, true).ok);
    CHECK_EQ(rig.bus.slave(0).od.rx_pdo_byte_size(), 19U);
    CHECK_EQ(rig.bus.slave(0).od.tx_pdo_byte_size(), 25U);
    CHECK(!rig.master->request_al_state(0x1001U, sim::AlState::SafeOp));
    CHECK_EQ(rig.bus.slave(0).esc.al_status_code(), sim::al_status::kInvalidOutputConfig);
    CHECK(rig.master->request_al_state(0x1001U, sim::AlState::PreOp, true));
    CHECK(set_sm_length(*rig.master, 0x1001U, 0x0810U, 19U));
    CHECK(rig.master->request_al_state(0x1001U, sim::AlState::SafeOp));
}

TEST_CASE("SAFEOP/OP SM re-enable validates the complete candidate and rolls back") {
    OneAxisRig rig;
    REQUIRE(rig.configure_process_fmmus());
    REQUIRE(rig.master->request_al_state(0x1001U, sim::AlState::SafeOp));
    REQUIRE(rig.master->request_al_state(0x1001U, sim::AlState::Op));
    auto& esc = rig.bus.slave(0).esc;

    const std::array<uint8_t, 1> off{0U};
    const std::array<uint8_t, 1> on{1U};
    std::array<uint8_t, 2> zero_start{};
    std::array<uint8_t, 2> giant_len{};
    proto::write_u16_le(giant_len.data(), 0xFFFFU);
    const std::array<uint8_t, 1> ctrl{0x24U};
    CHECK_EQ(*rig.master->fpwr(0x1001U, 0x0816U, off), 1U);
    CHECK_EQ(*rig.master->fpwr(0x1001U, 0x0810U, zero_start), 1U);
    CHECK_EQ(*rig.master->fpwr(0x1001U, 0x0812U, giant_len), 1U);
    CHECK_EQ(*rig.master->fpwr(0x1001U, 0x0814U, ctrl), 1U);
    auto enable = rig.master->fpwr(0x1001U, 0x0816U, on);
    REQUIRE(enable.has_value());
    CHECK_EQ(*enable, 0U);  // rejected: candidate would cover the whole ESC
    CHECK(esc.al_error());
    CHECK(esc.al_status_code() != sim::al_status::kNoError);
    CHECK_EQ(esc.read_sm(2).activate & 0x01U, 0U);  // rolled back to disabled state
    CHECK(esc.al_state() == sim::AlState::Op);     // no state change on this write

    // A single wide datagram that both changes an unrelated register and
    // re-enables an invalid SM must roll back the whole overwritten image when
    // the candidate is rejected (not just the 0x0800 block).
    {
        OneAxisRig wide;
        REQUIRE(wide.configure_process_fmmus());
        REQUIRE(wide.master->request_al_state(0x1001U, sim::AlState::SafeOp));
        REQUIRE(wide.master->request_al_state(0x1001U, sim::AlState::Op));
        auto& wesc = wide.bus.slave(0).esc;
        for (const uint16_t activate_addr : {uint16_t{0x0806U}, uint16_t{0x080EU},
                                             uint16_t{0x0816U}, uint16_t{0x081EU}}) {
            CHECK_EQ(*wide.master->fpwr(0x1001U, activate_addr, off), 1U);
        }
        CHECK_EQ(*wide.master->fpwr(0x1001U, 0x0810U, zero_start), 1U);
        CHECK_EQ(*wide.master->fpwr(0x1001U, 0x0812U, giant_len), 1U);
        std::vector<uint8_t> wide_write(0x0816U - 0x0680U + 1U, 0U);
        for (std::size_t i = 0; i < wide_write.size(); ++i) {
            wide_write[i] = wesc.read_u8(static_cast<uint16_t>(0x0680U + i));
        }
        const uint16_t register_before = wesc.read_u16(0x0680U);
        proto::write_u16_le(wide_write.data(), 0x1234U);
        wide_write.back() = 1U;
        auto result = wide.master->fpwr(0x1001U, 0x0680U, wide_write);
        REQUIRE(result.has_value());
        CHECK_EQ(*result, 0U);
        CHECK(wide.bus.slave(0).esc.al_error());
        CHECK_EQ(wide.bus.slave(0).esc.read_u16(0x0680U), register_before);
        CHECK_EQ(wesc.read_sm(2).activate & 0x01U, 0U);
    }
}

int main() {
    return simucat::test::run_all_tests("test_release_gates");
}
