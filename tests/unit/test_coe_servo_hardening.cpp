#include "test_framework.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "simucat/esi/esi_model.hpp"
#include "simucat/proto/endian.hpp"
#include "simucat/sii/sii_compiler.hpp"
#include "simucat/sim/cia402_servo.hpp"
#include "simucat/sim/clock.hpp"
#include "simucat/sim/coe_engine.hpp"
#include "simucat/sim/mailbox_router.hpp"
#include "simucat/sim/mini_master.hpp"
#include "simucat/sim/topology_graph.hpp"
#include "simucat/sim/topology_loader.hpp"

using namespace simucat;
using namespace simucat::sim;

namespace {

struct Rig {
    VirtualStepClock clock{0};
    TopologyGraph bus{clock};
    std::unique_ptr<LockstepTransport> tr;
    std::unique_ptr<MiniMaster> master;

    Rig() {
        auto esi_res = esi::parse_esi_file("devices/esi/lexium18me_reference.xml");
        auto sii_bin = sii::SiiCompiler::compile(esi_res.file.devices[0]);
        bus.add_slave("axis_0", std::make_unique<Cia402ServoDevice>(), esi_res.file.devices[0], sii_bin);
        tr = std::make_unique<LockstepTransport>([this](std::span<uint8_t> f) { bus.process_frame(f); });
        master = std::make_unique<MiniMaster>(*tr);
        master->assign_station_addresses(1, 0x1001U);
        master->request_al_state(0x1001U, AlState::PreOp);
    }

    CoeObjectDict& od() { return bus.slave(0).od; }
};

struct MutatingRig {
    VirtualStepClock clock{0};
    TopologyGraph bus{clock};
    std::unique_ptr<LockstepTransport> tr;
    std::unique_ptr<MiniMaster> master;
    unsigned corrupt_mode = 0U;  // 1=index, 2=counter, 4=subindex

    MutatingRig() {
        auto esi_res = esi::parse_esi_file("devices/esi/lexium18me_reference.xml");
        auto sii_bin = sii::SiiCompiler::compile(esi_res.file.devices[0]);
        bus.add_slave("axis_0", std::make_unique<Cia402ServoDevice>(), esi_res.file.devices[0], sii_bin);
        tr = std::make_unique<LockstepTransport>([this](std::span<uint8_t> f) {
            bus.process_frame(f);
            if (corrupt_mode == 0U) return;
            auto view = proto::FrameView::parse(f);
            if (!view) return;
            auto dg = view->datagram_at(0);
            if (!dg || dg->cmd() != proto::Command::FPRD || dg->ado() != 0x1400U) return;
            auto data = dg->data();
            if (data.size() < 12U) return;
            if ((corrupt_mode & 1U) != 0U) data[9] ^= 0x01U;
            if ((corrupt_mode & 2U) != 0U) {
                const uint8_t counter = static_cast<uint8_t>((data[5] >> 4U) & 0x07U);
                const uint8_t bad = (counter == 1U) ? 2U : 1U;
                data[5] = static_cast<uint8_t>((data[5] & 0x8FU) | (bad << 4U));
            }
            if ((corrupt_mode & 4U) != 0U) data[11] ^= 0x01U;
        });
        master = std::make_unique<MiniMaster>(*tr);
        master->assign_station_addresses(1, 0x1001U);
        master->request_al_state(0x1001U, AlState::PreOp);
    }
};

struct ServoRig {
    CoeObjectDict od;
    std::unique_ptr<Cia402ServoDevice> servo;
    std::vector<uint8_t> rx;
    std::vector<uint8_t> tx;

    explicit ServoRig(Cia402ServoConfig cfg = {}) : rx(64U, 0U), tx(64U, 0U) {
        servo = std::make_unique<Cia402ServoDevice>(cfg);
        DeviceContext ctx{0, nullptr, &od, nullptr,
                          std::span<const uint8_t>(rx.data(), rx.size()),
                          std::span<uint8_t>(tx.data(), tx.size())};
        servo->on_init(ctx);
        // Most legacy cases exercise 60FE output shaping; explicitly grant
        // the manual's C04.59 gate.  The gate itself has dedicated tests.
        od.set_u16(0x2004U, 0x5AU, 2U);
        servo->on_al_state_change(AlState::SafeOp, AlState::Op);
    }

    void step_raw(uint16_t cw, int32_t target, double dt = 0.001, uint16_t probe_function = 0U) {
        std::fill(rx.begin(), rx.end(), 0U);
        proto::write_u16_le(rx.data() + 0, cw);
        proto::write_i32_le(rx.data() + 2, target);
        proto::write_u16_le(rx.data() + 6, probe_function);
        DeviceContext ctx{0, nullptr, &od, nullptr,
                          std::span<const uint8_t>(rx.data(), rx.size()),
                          std::span<uint8_t>(tx.data(), tx.size())};
        servo->on_cycle_step(dt, ctx);
    }

    void step_no_pdo(double dt = 0.001) {
        DeviceContext ctx{0, nullptr, &od, nullptr, std::span<const uint8_t>(),
                          std::span<uint8_t>(tx.data(), tx.size())};
        servo->on_cycle_step(dt, ctx);
    }

    void enable(int32_t hold = 0) {
        step_raw(0x0006U, hold);
        step_raw(0x0007U, hold);
        step_raw(0x000FU, hold);
    }
};

Cia402ServoConfig free_motion_config() {
    Cia402ServoConfig cfg;
    cfg.max_velocity_cps = 100'000'000.0;
    cfg.following_error_window = 0U;
    cfg.enable_soft_limits = false;
    cfg.enable_hw_limits = false;
    cfg.enable_jump_threshold = 2'000'000'000U;
    cfg.brake_release_ms = 0.0;
    return cfg;
}

// Small CoE mailbox helper for direct engine / router tests.
struct CapturedReplies {
    std::vector<std::vector<uint8_t>> replies;
    bool fail_next = false;

    IMailboxProtocolHandler::SendReplyFn callback() {
        return [this](MailboxType, std::span<const uint8_t> body) -> bool {
            if (fail_next) {
                fail_next = false;
                return false;
            }
            replies.emplace_back(body.begin(), body.end());
            return true;
        };
    }
};

std::vector<uint8_t> sdo_payload(uint8_t cmd, uint16_t index, uint8_t sub,
                                 std::initializer_list<uint8_t> tail = {}) {
    std::vector<uint8_t> out{0x00U, 0x20U, cmd,
                             static_cast<uint8_t>(index & 0xFFU),
                             static_cast<uint8_t>((index >> 8U) & 0xFFU), sub};
    out.insert(out.end(), tail.begin(), tail.end());
    return out;
}

std::vector<uint8_t> normal_download_payload(uint16_t index, uint8_t sub,
                                             std::span<const uint8_t> data,
                                             bool complete_access = false) {
    std::vector<uint8_t> out{0x00U, 0x20U,
                             static_cast<uint8_t>(0x21U | (complete_access ? 0x10U : 0x00U)),
                             static_cast<uint8_t>(index & 0xFFU),
                             static_cast<uint8_t>((index >> 8U) & 0xFFU), sub};
    const std::size_t off = out.size();
    out.resize(off + 4U);
    proto::write_u32_le(out.data() + off, static_cast<uint32_t>(data.size()));
    out.insert(out.end(), data.begin(), data.end());
    return out;
}

bool set_sm_length(MiniMaster& master, uint16_t station, uint16_t base,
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

std::vector<uint8_t> info_payload(uint8_t opcode, uint16_t index, uint8_t sub,
                                  std::initializer_list<uint8_t> tail = {}) {
    std::vector<uint8_t> out{0x00U, 0x80U, opcode, 0U, 0U, 0U,
                             static_cast<uint8_t>(index & 0xFFU),
                             static_cast<uint8_t>((index >> 8U) & 0xFFU), sub};
    out.insert(out.end(), tail.begin(), tail.end());
    return out;
}

}  // namespace

TEST_CASE("A: fixed RO PDO mappings remain readonly through Complete Access") {
    Rig rig;
    auto& od = rig.od();

    std::array<uint8_t, 4> word{};
    proto::write_u32_le(word.data(), 0x60400010U);
    auto single = rig.master->sdo_download(0x1001U, 0x1702U, 1U, word);
    CHECK(!single.ok);
    CHECK_EQ(single.abort_code, sdo_abort::kReadOnlyObject);

    // Complete Access subindex 0 (count + 7 entries) to the fixed 1702h must
    // be rejected, not silently turned into a writable dynamic mapping.
    std::vector<uint8_t> ca1702(2U + 7U * 4U, 0U);
    ca1702[0] = 7U;
    for (uint8_t i = 1U; i <= 7U; ++i) {
        proto::write_u32_le(ca1702.data() + 2U + (i - 1U) * 4U, od.get_u32(0x1702U, i));
    }
    auto ca0 = rig.master->sdo_download(0x1001U, 0x1702U, 0U, ca1702, true);
    CHECK(!ca0.ok);
    CHECK_EQ(ca0.abort_code, sdo_abort::kReadOnlyObject);

    std::vector<uint8_t> raw1702(ca1702.begin() + 2, ca1702.end());
    auto ca1 = rig.master->sdo_download(0x1001U, 0x1702U, 1U, raw1702, true);
    CHECK(!ca1.ok);
    CHECK_EQ(ca1.abort_code, sdo_abort::kReadOnlyObject);

    // TxPDO 1B01h is also a fixed RO object.
    auto ro_tx = rig.master->sdo_download(0x1001U, 0x1B01U, 1U, word);
    CHECK(!ro_tx.ok);
    CHECK_EQ(ro_tx.abort_code, sdo_abort::kReadOnlyObject);
    std::vector<uint8_t> ca1b01(2U + 9U * 4U, 0U);
    ca1b01[0] = 9U;
    for (uint8_t i = 1U; i <= 9U; ++i) {
        proto::write_u32_le(ca1b01.data() + 2U + (i - 1U) * 4U, od.get_u32(0x1B01U, i));
    }
    auto ca_tx0 = rig.master->sdo_download(0x1001U, 0x1B01U, 0U, ca1b01, true);
    CHECK(!ca_tx0.ok);
    CHECK_EQ(ca_tx0.abort_code, sdo_abort::kReadOnlyObject);

    // Creating a new subindex in a fixed RO mapping object is not allowed either.
    auto new_sub = rig.master->sdo_download(0x1001U, 0x1702U, 9U, word);
    CHECK(!new_sub.ok);
    CHECK_EQ(new_sub.abort_code, sdo_abort::kReadOnlyObject);

    // The rejected CA attempts must not have changed access flags or mapping data.
    for (uint8_t i = 0U; i <= 10U; ++i) {
        const auto* e = od.find_entry(0x1702U, i);
        if (e != nullptr) CHECK(e->access == OdAccess::RO);
    }
    for (uint8_t i = 0U; i <= 10U; ++i) {
        const auto* e = od.find_entry(0x1B01U, i);
        if (e != nullptr) CHECK(e->access == OdAccess::RO);
    }
    CHECK_EQ(od.get_u32(0x1702U, 1U), 0x60400010U);
    CHECK_EQ(od.get_u32(0x1B01U, 1U), 0x603F0010U);

    // The genuinely writable dynamic mapping still accepts CA.
    std::vector<uint8_t> ca1600(2U + 2U * 4U, 0U);
    ca1600[0] = 2U;
    proto::write_u32_le(ca1600.data() + 2U, 0x60400010U);
    proto::write_u32_le(ca1600.data() + 6U, 0x607A0020U);
    auto dynamic_ok = rig.master->sdo_download(0x1001U, 0x1600U, 0U, ca1600, true);
    CHECK(dynamic_ok.ok);
    CHECK_EQ(od.get_u32(0x1600U, 1U), 0x60400010U);
    CHECK(od.find_entry(0x1600U, 1U)->access == OdAccess::RW_PreOp);
}

TEST_CASE("B: zero-length SDO download uses normal size 0 and never CA-clears U32") {
    Rig rig;
    auto& od = rig.od();
    od.add_string(0x2000U, 0U, "Empty string", std::string(), OdAccess::RW);
    od.add_u32(0x2001U, 0U, "Keep value", 0x11223344U, OdAccess::RW);

    const std::span<const uint8_t> empty;
    auto dl_empty = rig.master->sdo_download(0x1001U, 0x2000U, 0U, empty);
    REQUIRE(dl_empty.ok);
    REQUIRE(od.find_entry(0x2000U, 0U) != nullptr);
    CHECK(od.find_entry(0x2000U, 0U)->data.empty());

    auto up_empty = rig.master->sdo_upload(0x1001U, 0x2000U, 0U);
    REQUIRE(up_empty.ok);
    CHECK(up_empty.data.empty());

    // Old MiniMaster encoded an empty expedited download as 0x33 (the n=4
    // spill set complete-access).  That cleared a four-byte object instead of
    // reporting a length error.  It must be rejected and leave the value intact.
    auto dl_u32 = rig.master->sdo_download(0x1001U, 0x2001U, 0U, empty);
    CHECK(!dl_u32.ok);
    CHECK_EQ(dl_u32.abort_code, sdo_abort::kDataTypeTooLow);
    CHECK_EQ(od.get_u32(0x2001U, 0U), 0x11223344U);
}

TEST_CASE("R1/R2: CA VAR access/padding parity and sparse-record CA rejection") {
    Rig rig;
    auto& od = rig.od();
    auto ca_u32 = rig.master->sdo_upload(0x1001U, 0x1000U, 0U, true);
    REQUIRE(ca_u32.ok);
    CHECK_EQ(ca_u32.data.size(), 4U);
    CHECK_EQ(proto::read_u32_le(ca_u32.data.data()), 0x00020192U);

    // 0x1001 is a U8 VAR: Complete Access upload uses its raw one byte, no
    // record-style 16-bit sub0 padding.
    auto ca_u8 = rig.master->sdo_upload(0x1001U, 0x1001U, 0U, true);
    REQUIRE(ca_u8.ok);
    CHECK_EQ(ca_u8.data.size(), 1U);

    // CA write to a RO VAR must take the ordinary RO rejection path.
    std::array<uint8_t, 4> four{};
    auto ro_ca = rig.master->sdo_download(0x1001U, 0x1000U, 0U, four, true);
    CHECK(!ro_ca.ok);
    CHECK_EQ(ro_ca.abort_code, sdo_abort::kReadOnlyObject);
    std::array<uint8_t, 1> one{1U};
    auto ro_ca8 = rig.master->sdo_download(0x1001U, 0x1001U, 0U, one, true);
    CHECK(!ro_ca8.ok);
    CHECK_EQ(ro_ca8.abort_code, sdo_abort::kReadOnlyObject);

    // WO VAR: upload aborts exactly like normal upload; CA write is allowed.
    od.add_u8(0x2100U, 0U, "WO VAR", 0U, OdAccess::WO);
    auto wo_up = rig.master->sdo_upload(0x1001U, 0x2100U, 0U, true);
    CHECK(!wo_up.ok);
    CHECK_EQ(wo_up.abort_code, sdo_abort::kWriteOnlyObject);
    auto wo_dl = rig.master->sdo_download(0x1001U, 0x2100U, 0U, one, true);
    CHECK(wo_dl.ok);
    CHECK_EQ(od.get_u8(0x2100U, 0U), 1U);

    // Dense byte-aligned record CA golden: 1018h is 2-byte padded sub0 + 4xU32.
    auto ca1018 = rig.master->sdo_upload(0x1001U, 0x1018U, 0U, true);
    REQUIRE(ca1018.ok);
    CHECK_EQ(ca1018.data.size(), 18U);
    CHECK_EQ(ca1018.data[0], 4U);
    CHECK_EQ(ca1018.data[1], 0U);
    CHECK_EQ(proto::read_u32_le(ca1018.data.data() + 2U), od.get_u32(0x1018U, 1U));

    // Sparse/bit-packed official records have no byte-exact CA layout in this
    // model; both directions must abort 06040043 instead of returning a
    // plausible but wrong-length blob.
    for (const uint16_t idx : std::array<uint16_t, 2>{0x1C32U, 0x1C33U}) {
        auto up = rig.master->sdo_upload(0x1001U, idx, 0U, true);
        CHECK(!up.ok);
        CHECK_EQ(up.abort_code, sdo_abort::kGeneralParamIncompat);
        auto up1 = rig.master->sdo_upload(0x1001U, idx, 1U, true);
        CHECK(!up1.ok);
        CHECK_EQ(up1.abort_code, sdo_abort::kGeneralParamIncompat);
        std::vector<uint8_t> blob(37U, 0U);
        auto down = rig.master->sdo_download(0x1001U, idx, 0U, blob, true);
        CHECK(!down.ok);
        CHECK_EQ(down.abort_code, sdo_abort::kGeneralParamIncompat);
    }
    // 2013h is now a complete dense 0..19 record, so Complete Access is valid
    // and sub0 must match the actual subitem count.
    auto ca2013 = rig.master->sdo_upload(0x1001U, 0x2013U, 0U, true);
    REQUIRE(ca2013.ok);
    CHECK_EQ(ca2013.data.size(), 40U);  // 2-byte padded sub0 + 19 x U16
    CHECK_EQ(ca2013.data[0], 19U);
    CHECK_EQ(ca2013.data[1], 0U);
    auto norm2013 = rig.master->sdo_upload(0x1001U, 0x2013U, 6U);
    REQUIRE(norm2013.ok);
    CHECK_EQ(norm2013.data.size(), 2U);
    // Normal single-subindex access remains usable on those records.
    auto norm = rig.master->sdo_upload(0x1001U, 0x1C32U, 2U);
    REQUIRE(norm.ok);
    CHECK_EQ(norm.data.size(), 4U);
}

TEST_CASE("C: CSP acceleration uses config * 6091 gear; 60C5/6 stay profile-only; torque limits clamp proxy") {
    {
        Cia402ServoConfig cfg = free_motion_config();
        cfg.gear_motor_revs = 2U;
        cfg.gear_shaft_revs = 1U;
        cfg.max_acceleration_cps2 = 1'000'000.0;
        cfg.max_deceleration_cps2 = 1'000'000.0;
        ServoRig h(cfg);
        CHECK_EQ(h.od.get_u32(0x60C5U, 0U), 1'000'000U);
        CHECK_EQ(h.od.get_u32(0x60C6U, 0U), 1'000'000U);
        // 60C5/60C6 are profile-mode (PP/PV/HM) limits in the manual, not
        // CSP limits.  Setting them to 1 must not slow the configured CSP law.
        h.od.set_u32(0x60C5U, 0U, 1U);
        h.od.set_u32(0x60C6U, 0U, 1U);
        h.enable();
        h.step_raw(0x000FU, 10'000'000);
        // Motor accel = 1e6 * 2 = 2e6 counts/s^2 -> 2000 counts/s in 1 ms,
        // i.e. 1000 user counts/s after the 2:1 gear.
        CHECK_NEAR(h.servo->actual_velocity(), 1000.0, 100.0);
        h.step_raw(0x000FU, 10'000'000);
        CHECK_NEAR(h.servo->actual_velocity(), 2000.0, 200.0);
        CHECK_NEAR(h.servo->config().max_acceleration_cps2, 2'000'000.0, 1.0);
    }
    {
        // The configured max_deceleration_cps2 (not 60C6h) bounds the
        // braking side, still converted with the 6091h gear ratio.
        Cia402ServoConfig cfg = free_motion_config();
        cfg.max_acceleration_cps2 = 1'000'000'000.0;
        cfg.max_deceleration_cps2 = 100'000.0;
        ServoRig h(cfg);
        h.od.set_u32(0x60C6U, 0U, 1U);  // profile object must not change CSP braking
        h.enable();
        h.step_raw(0x000FU, 100'000'000);
        h.step_raw(0x000FU, 100'000'000);
        const int32_t v_before = h.servo->actual_velocity();
        REQUIRE(v_before > 1'000'000);
        h.step_raw(0x000FU, h.servo->actual_position());
        const int32_t v_after = h.servo->actual_velocity();
        CHECK_NEAR(static_cast<double>(v_before - v_after), 100.0, 5.0);
    }
    {
        Cia402ServoConfig cfg = free_motion_config();
        cfg.max_acceleration_cps2 = 1'000'000.0;
        cfg.max_deceleration_cps2 = 1'000'000.0;
        ServoRig h(cfg);
        h.enable();
        h.od.set_u16(0x60E0U, 0U, 500U);
        h.od.set_u16(0x60E1U, 0U, 500U);
        h.od.set_u16(0x6072U, 0U, 4000U);
        h.step_raw(0x000FU, 10'000'000);
        // 500 = 50 % torque -> 50 % of the configured acceleration.
        CHECK_NEAR(h.servo->actual_velocity(), 500.0, 100.0);
        CHECK(std::abs(static_cast<int>(h.od.get_i16(0x6077U, 0U))) <= 500);

        // 6072h is an absolute cap below 60E0h/60E1h.
        h.od.set_u16(0x60E0U, 0U, 3000U);
        h.od.set_u16(0x60E1U, 0U, 3000U);
        h.od.set_u16(0x6072U, 0U, 250U);
        const int32_t before = h.servo->actual_velocity();
        h.step_raw(0x000FU, 10'000'000);
        const int32_t after = h.servo->actual_velocity();
        CHECK_NEAR(static_cast<double>(after - before), 250.0, 60.0);
    }
}

TEST_CASE("D: PDO 6060 invalid is ignored per manual; other rejected PDO writes latch and fault") {
    {
        ServoRig h;
        h.enable();
        // Switch the active RxPDO to a one-byte 6060h mapping.
        h.od.set_u8(0x1C12U, 0U, 1U);
        h.od.set_u16(0x1C12U, 1U, 0x1600U);
        h.od.set_u8(0x1600U, 0U, 1U);
        h.od.set_u32(0x1600U, 1U, 0x60600008U);
        h.od.rebuild_pdo_maps();
        REQUIRE(h.od.rx_pdo_byte_size() == 1U);

        std::fill(h.rx.begin(), h.rx.end(), 0U);
        h.rx[0] = 9U;  // unsupported mode via PDO: manual says "change invalid"
        DeviceContext ctx{0, nullptr, &h.od, nullptr,
                          std::span<const uint8_t>(h.rx.data(), 1U),
                          std::span<uint8_t>(h.tx.data(), h.tx.size())};
        h.servo->on_cycle_step(0.001, ctx);

        CHECK(h.servo->pds_state() == Cia402State::OperationEnabled);
        CHECK_EQ(h.servo->error_code(), 0U);
        CHECK_EQ(h.od.get_u16(0x603FU, 0U), 0U);
        CHECK_EQ(h.od.get_u16(0x6041U, 0U), h.servo->statusword());
        CHECK_EQ(h.od.get_i8(0x6060U, 0U), 8);   // candidate ignored
        CHECK_EQ(h.servo->last_pdo_reject_abort_code(), 0U);
        CHECK_EQ(h.od.pdo_write_failure_count(), 0U);
        CHECK(!h.od.pdo_write_failure().has_value());
    }
    {
        // A rejected PDO write with a normal validator is NOT silently
        // swallowed: it is latched and turns into FaultReaction + 603F/6041.
        ServoRig h;
        h.enable();
        h.od.set_u8(0x1C12U, 0U, 1U);
        h.od.set_u16(0x1C12U, 1U, 0x1600U);
        h.od.set_u8(0x1600U, 0U, 1U);
        h.od.set_u32(0x1600U, 1U, 0x60E00010U);
        h.od.rebuild_pdo_maps();
        REQUIRE(h.od.rx_pdo_byte_size() == 2U);

        std::fill(h.rx.begin(), h.rx.end(), 0U);
        proto::write_u16_le(h.rx.data(), 5000U);  // 60E0h > 4000 range
        DeviceContext ctx{0, nullptr, &h.od, nullptr,
                          std::span<const uint8_t>(h.rx.data(), 2U),
                          std::span<uint8_t>(h.tx.data(), h.tx.size())};
        h.servo->on_cycle_step(0.001, ctx);

        CHECK(h.servo->pds_state() == Cia402State::FaultReactionActive ||
              h.servo->pds_state() == Cia402State::Fault);
        CHECK_EQ(h.servo->error_code(), cia402_err::kParameterIncompatible);
        CHECK_EQ(h.od.get_u16(0x603FU, 0U), cia402_err::kParameterIncompatible);
        CHECK_EQ(h.od.get_u16(0x6041U, 0U), h.servo->statusword());
        CHECK_EQ(h.od.get_u16(0x60E0U, 0U), 3000U);  // candidate not applied
        CHECK_EQ(h.servo->last_pdo_reject_abort_code(), sdo_abort::kValueRangeExceeded);
        CHECK(h.od.pdo_write_failure_count() >= 1U);
        CHECK(!h.od.pdo_write_failure().has_value());  // consumed into the fault
    }
    {
        // Direct OD mutation stays fail-closed for an unsupported mode.
        ServoRig h;
        h.enable();
        h.od.set_i8(0x6060U, 0U, 9);
        h.step_raw(0x000FU, 0);
        CHECK(h.servo->pds_state() == Cia402State::FaultReactionActive ||
              h.servo->pds_state() == Cia402State::Fault);
        CHECK_EQ(h.servo->error_code(), cia402_err::kParameterIncompatible);
    }
}

TEST_CASE("E: SDO Info ObjDesc/EntryDesc fragments, type-0 counts, and error channel") {
    Rig rig;
    auto& od = rig.od();
    const std::string long_name(120U, 'N');
    od.add_string(0x2400U, 0U, long_name, "x", OdAccess::RW);
    od.add_u16(0x2401U, 0U, "Entry host", 0U, OdAccess::RO);
    od.add_u16(0x2401U, 1U, long_name, 7U, OdAccess::RW);

    std::array<uint8_t, 2> sz32{};
    proto::write_u16_le(sz32.data(), 32U);
    CHECK(set_sm_length(*rig.master, 0x1001U, 0x0808U, 32U));

    auto odesc = rig.master->sdo_info_obj_desc(0x1001U, 0x2400U, 0x1000U, 256U, 0x1400U, 32U);
    REQUIRE(odesc.ok);
    CHECK_EQ(odesc.index, 0x2400U);
    CHECK_EQ(odesc.name, long_name);

    auto edesc = rig.master->sdo_info_entry_desc(0x1001U, 0x2401U, 1U, 0x1000U, 256U, 0x1400U, 32U);
    REQUIRE(edesc.ok);
    CHECK_EQ(edesc.index, 0x2401U);
    CHECK_EQ(edesc.sub_index, 1U);
    CHECK_EQ(edesc.name, long_name);
    CHECK_EQ(edesc.bit_length, 16U);

    std::array<uint8_t, 2> sz256{};
    proto::write_u16_le(sz256.data(), 256U);
    CHECK(set_sm_length(*rig.master, 0x1001U, 0x0808U, 256U));

    auto counts = rig.master->sdo_info_object_counts(0x1001U);
    REQUIRE(counts.ok);
    CHECK(counts.indices.empty());
    auto all = rig.master->sdo_info_od_list(0x1001U, 1U);
    REQUIRE(all.ok);
    CHECK_EQ(counts.counts[0], static_cast<uint16_t>(all.indices.size()));
    auto rx_list = rig.master->sdo_info_od_list(0x1001U, 2U);
    auto tx_list = rig.master->sdo_info_od_list(0x1001U, 3U);
    REQUIRE(rx_list.ok && tx_list.ok);
    CHECK_EQ(counts.counts[1], static_cast<uint16_t>(rx_list.indices.size()));
    CHECK_EQ(counts.counts[2], static_cast<uint16_t>(tx_list.indices.size()));
    CHECK(counts.counts[3] == 0U);
    CHECK(counts.counts[4] == 0U);

    auto bad_list = rig.master->sdo_info_od_list(0x1001U, 4U);
    CHECK(!bad_list.ok);
    CHECK_EQ(bad_list.abort_code, sdo_abort::kValueRangeExceeded);
    auto missing = rig.master->sdo_info_obj_desc(0x1001U, 0x9999U);
    CHECK(!missing.ok);
    CHECK_EQ(missing.abort_code, sdo_abort::kObjectNotExist);
    auto missing_entry = rig.master->sdo_info_entry_desc(0x1001U, 0x2401U, 99U);
    CHECK(!missing_entry.ok);
    CHECK_EQ(missing_entry.abort_code, sdo_abort::kSubIndexNotExist);

    // Server boundary: a mailbox too small to carry even the fixed ObjDesc
    // header plus one name byte returns an SDO Info Error, never truncated data.
    {
        CoeObjectDict tiny_od;
        tiny_od.add_string(0x2000U, 0U, "longname-longname-longname", "x", OdAccess::RO);
        CoeEngine engine(tiny_od, 18U);
        CapturedReplies captured;
        MailboxHeader hdr{};
        auto req = info_payload(0x03U, 0x2000U, 0U);
        engine.on_mailbox_message(hdr, req, captured.callback());
        REQUIRE(captured.replies.size() == 1U);
        CHECK_EQ(captured.replies[0][2], 0x07U);
        CHECK_EQ(proto::read_u32_le(captured.replies[0].data() + 6), sdo_abort::kDataTypeTooHigh);
    }
    // Server boundary: EntryDesc fixed header (22 bytes with mailbox header)
    // leaves zero room for a non-empty name at a 22-byte mailbox.
    {
        CoeObjectDict tiny_od;
        tiny_od.add_u16(0x2000U, 0U, "obj", 0U, OdAccess::RO);
        tiny_od.add_u16(0x2000U, 1U, "entry-long-name", 1U, OdAccess::RW);
        CoeEngine engine(tiny_od, 22U);
        CapturedReplies captured;
        MailboxHeader hdr{};
        auto req = info_payload(0x05U, 0x2000U, 1U, {0U});
        engine.on_mailbox_message(hdr, req, captured.callback());
        REQUIRE(captured.replies.size() == 1U);
        CHECK_EQ(captured.replies[0][2], 0x07U);
        CHECK_EQ(proto::read_u32_le(captured.replies[0].data() + 6), sdo_abort::kDataTypeTooHigh);
    }
    // Raw fragment flags from a 32-byte-mailbox ObjDesc response.
    {
        CoeObjectDict long_od;
        long_od.add_string(0x2000U, 0U, long_name, "x", OdAccess::RO);
        CoeEngine engine(long_od, 32U);
        CapturedReplies captured;
        MailboxHeader hdr{};
        auto req = info_payload(0x03U, 0x2000U, 0U);
        engine.on_mailbox_message(hdr, req, captured.callback());
        REQUIRE(captured.replies.size() > 1U);
        for (std::size_t i = 0; i < captured.replies.size(); ++i) {
            const auto& r = captured.replies[i];
            CHECK(r.size() <= 32U - kMailboxHeaderSize);
            CHECK_EQ(r[4], static_cast<uint8_t>(captured.replies.size() - 1U - i));
            const bool more = i + 1U < captured.replies.size();
            CHECK_EQ((r[2] & 0x80U) != 0U, more);
        }
    }
}

TEST_CASE("F: OD metadata corrections for 6091/607D and related records") {
    Rig rig;
    auto& od = rig.od();
    const auto* gear = od.find_object(0x6091U);
    REQUIRE(gear != nullptr);
    CHECK_EQ(gear->object_code, 8U);  // ARRAY
    CHECK_EQ(gear->data_type, coe_type::kUint32);
    CHECK(od.find_entry(0x6091U, 1U)->access == OdAccess::RO);
    CHECK(od.find_entry(0x6091U, 2U)->access == OdAccess::RO);
    // Object-level RO takes precedence: the contradictory DT6091 RPDO flag is
    // not advertised/usable as a mapping permission.
    CHECK(!od.find_entry(0x6091U, 1U)->rx_pdo_mappable);
    CHECK(!od.find_entry(0x6091U, 2U)->rx_pdo_mappable);
    std::array<uint8_t, 4> gear_map{};
    proto::write_u32_le(gear_map.data(), 0x60910120U);
    auto gear_map_reject = rig.master->sdo_download(0x1001U, 0x1600U, 1U, gear_map);
    CHECK(!gear_map_reject.ok);
    CHECK_EQ(gear_map_reject.abort_code, sdo_abort::kCannotMapToPdo);

    const auto* limits = od.find_object(0x607DU);
    REQUIRE(limits != nullptr);
    CHECK_EQ(limits->object_code, 9U);
    CHECK_EQ(limits->data_type, coe_type::kInt32);
    CHECK(od.find_entry(0x607DU, 1U)->rx_pdo_mappable);
    CHECK(od.find_entry(0x607DU, 2U)->rx_pdo_mappable);

    const auto* sync = od.find_object(0x1C32U);
    REQUIRE(sync != nullptr);
    CHECK_EQ(sync->object_code, 9U);
    CHECK_EQ(sync->data_type, coe_type::kUint16);
    CHECK(od.find_entry(0x1C32U, 1U)->access == OdAccess::RW);
    CHECK_EQ(od.get_u16(0x1C32U, 4U), 0x0004U);
    CHECK(!sync->subs.empty());
    CHECK_EQ(sync->subs.rbegin()->first, 19U);

    const auto* rx_assign = od.find_object(0x1C12U);
    REQUIRE(rx_assign != nullptr);
    CHECK_EQ(rx_assign->object_code, 8U);
    CHECK_EQ(rx_assign->data_type, coe_type::kUint16);
    const auto* sm_types = od.find_object(0x1C00U);
    REQUIRE(sm_types != nullptr);
    CHECK_EQ(sm_types->object_code, 8U);
    CHECK_EQ(sm_types->data_type, coe_type::kUint8);

    const auto* outputs = od.find_object(0x60FEU);
    REQUIRE(outputs != nullptr);
    CHECK_EQ(outputs->object_code, 9U);
    CHECK_EQ(outputs->data_type, coe_type::kUint32);
    CHECK(od.find_entry(0x60FEU, 1U)->rx_pdo_mappable);
    CHECK(od.find_entry(0x60FEU, 2U)->rx_pdo_mappable);

    CHECK(od.find_entry(0x60C5U, 0U)->rx_pdo_mappable);
    CHECK(od.find_entry(0x60C6U, 0U)->rx_pdo_mappable);
    CHECK(od.find_entry(0x6072U, 0U)->rx_pdo_mappable);

    // ensure_object is authoritative for existing objects (the old behaviour
    // left ARRAY/RECORD metadata from the generic ESI load unchanged).
    CoeObjectDict direct;
    direct.ensure_object(0x1234U, "old", 7U, coe_type::kUint8);
    auto& replaced = direct.ensure_object(0x1234U, "new", 8U, coe_type::kUint32);
    CHECK_EQ(replaced.object_code, 8U);
    CHECK_EQ(replaced.data_type, coe_type::kUint32);
    CHECK_EQ(replaced.name, "new");

    // Default config is now inside the UDINT range; 60C5 reads back exactly.
    ServoRig h;
    CHECK_EQ(h.od.get_u32(0x60C5U, 0U), 4294967295U);
    CHECK_EQ(h.od.get_u32(0x60C6U, 0U), 4294967295U);
}

TEST_CASE("G: following error warning and 60F4 update on every cycle path") {
    {
        Cia402ServoConfig cfg = free_motion_config();
        cfg.max_velocity_cps = 2'000.0;
        cfg.following_error_window = 1'000U;
        cfg.following_error_timeout_ms = 65535U;
        ServoRig h(cfg);
        h.enable();
        h.step_raw(0x000FU, 5'000'000);
        CHECK((h.servo->statusword() & 0x2000U) != 0U);
        CHECK_EQ(h.od.get_i32(0x60F4U, 0U), h.servo->following_error());

        // Normal disable with the target at the actual position must clear the
        // stale warning bit on that very cycle.
        const int32_t at_pos = h.servo->actual_position();
        h.step_raw(0x0007U, at_pos);
        CHECK(h.servo->pds_state() == Cia402State::SwitchedOn);
        CHECK_EQ(h.od.get_i32(0x60F4U, 0U), 0);
        CHECK((h.servo->statusword() & 0x2000U) == 0U);
    }
    {
        Cia402ServoConfig cfg = free_motion_config();
        cfg.max_velocity_cps = 2'000.0;
        cfg.following_error_window = 1'000U;
        cfg.following_error_timeout_ms = 65535U;
        cfg.quick_stop_decel_cps2 = 100.0;  // keep a short QSA phase observable
        ServoRig h(cfg);
        h.enable();
        h.step_raw(0x000FU, 5'000'000);
        REQUIRE((h.servo->statusword() & 0x2000U) != 0U);
        const int32_t at_pos = h.servo->actual_position();
        h.step_raw(0x0002U, at_pos);
        CHECK(h.servo->pds_state() == Cia402State::QuickStopActive);
        CHECK_EQ(h.od.get_i32(0x60F4U, 0U), at_pos - h.servo->actual_position());
        CHECK((h.servo->statusword() & 0x2000U) == 0U);
    }
    {
        Cia402ServoConfig cfg = free_motion_config();
        cfg.max_velocity_cps = 2'000.0;
        cfg.following_error_window = 1'000U;
        cfg.following_error_timeout_ms = 65535U;
        ServoRig h(cfg);
        h.enable();
        h.step_raw(0x000FU, 5'000'000);
        REQUIRE((h.servo->statusword() & 0x2000U) != 0U);
        const int32_t at_pos = h.servo->actual_position();
        h.servo->inject_fault(cia402_err::kExternalFault);
        h.step_raw(0x000FU, at_pos);
        CHECK(h.servo->pds_state() == Cia402State::FaultReactionActive ||
              h.servo->pds_state() == Cia402State::Fault);
        CHECK_EQ(h.od.get_i32(0x60F4U, 0U), at_pos - h.servo->actual_position());
        CHECK((h.servo->statusword() & 0x2000U) == 0U);
        CHECK_EQ(h.od.get_u16(0x603FU, 0U), cia402_err::kExternalFault);
    }
}

TEST_CASE("G2: gear ratio >=2 extreme following error is clamped in user units, not motor counts") {
    Cia402ServoConfig cfg;
    cfg.gear_motor_revs = 2U;
    cfg.gear_shaft_revs = 1U;
    cfg.initial_position = -2'000'000'000;
    cfg.enable_soft_limits = false;
    cfg.enable_hw_limits = false;
    ServoRig h(cfg);
    h.step_raw(0x0006U, 0);
    h.step_raw(0x0007U, 0);
    h.step_raw(0x000FU, 2'000'000'000);
    CHECK_EQ(h.servo->error_code(), cia402_err::kFollowingError);
    CHECK_EQ(h.servo->following_error(), 2147483647);
    // 60F4 in the TxPDO is the same user-unit clamped value.
    const std::size_t ferr_off = 10U;  // 1B01 mapping: 603F,6041,6064,6077,60F4
    CHECK_EQ(proto::read_i32_le(h.tx.data() + ferr_off), 2147483647);
}

TEST_CASE("H1: touch probe edges latch positions, counters, status, and TxPDO") {
    ServoRig h;
    h.enable();
    // Move to a non-zero position first and settle.
    for (int i = 0; i < 20; ++i) h.step_raw(0x000FU, 50'000);
    const int32_t at_pos = h.servo->actual_position();

    // Probe 1, one-shot, rising edge only.
    const uint16_t fn = 0x0001U | 0x0004U;
    h.step_raw(0x000FU, at_pos, 0.001, fn);
    CHECK_EQ(h.servo->touch_probe_status() & 0x0001U, 0x0001U);
    h.servo->inject_touch_probe_edge(1U, true);
    h.step_raw(0x000FU, at_pos, 0.001, fn);
    CHECK_EQ(h.od.get_i32(0x60BAU, 0U), h.servo->actual_position());
    CHECK_EQ(h.od.get_u16(0x60D5U, 0U), 1U);
    CHECK_EQ(h.servo->touch_probe_counter(1U, true), 1U);
    CHECK((h.od.get_u16(0x60B9U, 0U) & 0x0002U) != 0U);
    CHECK((h.od.get_u16(0x60B9U, 0U) & 0x0001U) == 0U);  // one-shot cleared enable
    CHECK_EQ(proto::read_u16_le(h.tx.data() + 14U), h.od.get_u16(0x60B9U, 0U));

    // Re-arm; stored flags clear on the enable rising edge.
    h.step_raw(0x000FU, at_pos, 0.001, 0U);
    h.step_raw(0x000FU, at_pos, 0.001, fn);
    CHECK((h.od.get_u16(0x60B9U, 0U) & 0x0002U) == 0U);
    h.servo->inject_touch_probe_edge(1U, true);
    h.step_raw(0x000FU, at_pos, 0.001, fn);
    CHECK_EQ(h.od.get_u16(0x60D5U, 0U), 2U);

    // Probe 1 falling edge.
    const uint16_t fn1_fall = 0x0001U | 0x0008U;
    h.step_raw(0x000FU, at_pos, 0.001, fn1_fall);
    h.servo->inject_touch_probe_edge(1U, false);
    h.step_raw(0x000FU, at_pos, 0.001, fn1_fall);
    CHECK_EQ(h.od.get_i32(0x60BBU, 0U), h.servo->actual_position());
    CHECK_EQ(h.od.get_u16(0x60D6U, 0U), 1U);
    CHECK((h.od.get_u16(0x60B9U, 0U) & 0x0004U) != 0U);

    // Probe 2 continuous, both edges.
    const uint16_t fn2 = 0x0010U | 0x0020U | 0x0040U | 0x0080U;
    h.step_raw(0x000FU, at_pos, 0.001, fn2);
    h.servo->inject_touch_probe_edge(2U, true);
    h.step_raw(0x000FU, at_pos, 0.001, fn2);
    CHECK_EQ(h.od.get_i32(0x60BCU, 0U), h.servo->actual_position());
    CHECK_EQ(h.od.get_u16(0x60D7U, 0U), 1U);
    CHECK((h.od.get_u16(0x60B9U, 0U) & 0x0100U) != 0U);
    h.step_raw(0x000FU, at_pos, 0.001, fn2);  // continuous stays enabled
    h.servo->inject_touch_probe_edge(2U, false);
    h.step_raw(0x000FU, at_pos, 0.001, fn2);
    CHECK_EQ(h.od.get_i32(0x60BDU, 0U), h.servo->actual_position());
    CHECK_EQ(h.od.get_u16(0x60D8U, 0U), 1U);
    CHECK((h.od.get_u16(0x60B9U, 0U) & 0x0400U) != 0U);

    // DI level injection derives the edge too (manual: DI5 -> probe 1,
    // DI4 -> probe 2).
    h.step_raw(0x000FU, at_pos, 0.001, 0x0009U);  // probe1 one-shot falling
    CHECK(h.servo->set_digital_input_level(5U, true));  // rising not selected
    h.step_raw(0x000FU, at_pos, 0.001, 0x0009U);
    CHECK_EQ(h.od.get_u16(0x60D6U, 0U), 1U);
    CHECK(h.servo->set_digital_input_level(5U, false));  // falling edge again
    h.step_raw(0x000FU, at_pos, 0.001, 0x0009U);
    CHECK_EQ(h.od.get_u16(0x60D6U, 0U), 2U);
    // DI4 must drive probe 2's counters, not probe 1.
    const uint16_t p1pos_before_di4 = h.od.get_u16(0x60D5U, 0U);
    h.step_raw(0x000FU, at_pos, 0.001, 0U);  // re-arm probe2's one-shot
    h.step_raw(0x000FU, at_pos, 0.001, 0x0050U);  // probe2 enable + rising
    CHECK(h.servo->set_digital_input_level(4U, true));
    h.step_raw(0x000FU, at_pos, 0.001, 0x0050U);
    CHECK_EQ(h.od.get_u16(0x60D7U, 0U), 2U);
    CHECK_EQ(h.od.get_u16(0x60D5U, 0U), p1pos_before_di4);
    CHECK(!h.servo->set_digital_input_level(3U, true));
}

TEST_CASE("H2: 60FE physical outputs apply the 60FE:2 mask and read back logically") {
    ServoRig h;
    h.enable();
    h.od.set_u32(0x60FEU, 1U, 0x00070000U);
    h.od.set_u32(0x60FEU, 2U, 0x00070000U);
    h.step_no_pdo();
    CHECK_EQ(h.servo->physical_outputs(), 0x00070000U);
    CHECK_EQ(h.servo->digital_outputs(), 0x00070000U);

    h.od.set_u32(0x60FEU, 2U, 0x00020000U);
    h.step_no_pdo();
    CHECK_EQ(h.servo->digital_outputs(), 0x00020000U);
    CHECK_EQ(h.od.get_u32(0x60FEU, 1U), 0x00020000U);  // logical readback

    h.od.set_u32(0x60FEU, 2U, 0x00000000U);
    h.step_no_pdo();
    CHECK_EQ(h.servo->digital_outputs(), 0U);
    CHECK_EQ(h.od.get_u32(0x60FEU, 1U), 0U);
    CHECK_EQ(h.od.get_u8(0x60FEU, 0U), 2U);
    // The raw command was retained internally: re-enabling the mask restores it.
    h.od.set_u32(0x60FEU, 2U, 0x00070000U);
    h.step_no_pdo();
    CHECK_EQ(h.servo->digital_outputs(), 0x00070000U);

    // R8: the new raw command equals the current logical readback, while the
    // previously stored command differs.  A write must still be observed via
    // the on_write/on_direct_write hook (never by readback comparison).
    h.od.set_u32(0x60FEU, 2U, 0x00020000U);
    h.step_no_pdo();
    REQUIRE(h.od.get_u32(0x60FEU, 1U) == 0x00020000U);
    h.od.set_u32(0x60FEU, 1U, 0x00020000U);  // equal to readback; differs from 0x70000
    h.od.set_u32(0x60FEU, 2U, 0x00070000U);
    h.step_no_pdo();
    CHECK_EQ(h.servo->digital_outputs(), 0x00020000U);
}

TEST_CASE("H3: 605A option 6 holds, 2 completes; 605E negative winds down to Fault; manual ranges") {
    auto make_moving = [](Cia402ServoConfig& cfg) {
        cfg = free_motion_config();
        cfg.max_velocity_cps = 1'000'000.0;
        cfg.max_acceleration_cps2 = 1'000'000'000.0;
        cfg.max_deceleration_cps2 = 1'000'000'000.0;
    };
    {
        Cia402ServoConfig cfg;
        make_moving(cfg);
        ServoRig h(cfg);
        h.enable();
        h.step_raw(0x000FU, 5'000'000);
        h.step_raw(0x000FU, 5'000'000);
        REQUIRE(h.servo->actual_velocity() > 0);
        h.od.set_i16(0x605AU, 0U, 6);
        h.step_raw(0x0002U, 5'000'000);
        CHECK(h.servo->pds_state() == Cia402State::QuickStopActive);
        for (int i = 0; i < 100; ++i) h.step_raw(0x0002U, 5'000'000);
        CHECK(h.servo->pds_state() == Cia402State::QuickStopActive);
        CHECK_EQ(h.servo->actual_velocity(), 0);
        // Transition 16 returns from a held quick stop to OperationEnabled.
        h.step_raw(0x000FU, h.servo->actual_position());
        CHECK(h.servo->pds_state() == Cia402State::OperationEnabled);

        h.od.set_i16(0x605AU, 0U, 2);
        h.step_raw(0x0002U, h.servo->actual_position());
        for (int i = 0; i < 100 && h.servo->pds_state() != Cia402State::SwitchOnDisabled; ++i) {
            h.step_raw(0x0002U, h.servo->actual_position());
        }
        CHECK(h.servo->pds_state() == Cia402State::SwitchOnDisabled);
    }
    {
        Cia402ServoConfig cfg;
        make_moving(cfg);
        ServoRig h(cfg);
        h.enable();
        h.step_raw(0x000FU, 5'000'000);
        h.step_raw(0x000FU, 5'000'000);
        h.od.set_i16(0x605EU, 0U, -3);  // manual: 6085 ramp, hold DB during stop
        h.servo->inject_fault(cia402_err::kExternalFault);
        for (int i = 0; i < 100 && h.servo->pds_state() != Cia402State::Fault; ++i) {
            h.step_raw(0x000FU, 5'000'000);
        }
        // "Hold DB" is the power-stage state during the fault reaction.  Once
        // the axis has stopped, the PDS is Fault (6041h low nibble 0x8), not a
        // permanently held FaultReactionActive state (0xF).
        CHECK(h.servo->pds_state() == Cia402State::Fault);
        CHECK_EQ(h.servo->statusword() & 0x000FU, 0x0008U);
        CHECK_EQ(h.servo->actual_velocity(), 0);

        h.step_raw(0x0000U, 0);
        h.step_raw(0x0080U, 0);
        CHECK(h.servo->pds_state() == Cia402State::SwitchOnDisabled);
        CHECK_EQ(h.servo->error_code(), 0U);
    }
    {
        Cia402ServoConfig cfg;
        make_moving(cfg);
        ServoRig h(cfg);
        h.enable();
        h.step_raw(0x000FU, 5'000'000);
        h.od.set_i16(0x605EU, 0U, 2);
        h.servo->inject_fault(cia402_err::kExternalFault);
        for (int i = 0; i < 100 && h.servo->pds_state() != Cia402State::Fault; ++i) {
            h.step_raw(0x000FU, 5'000'000);
        }
        CHECK(h.servo->pds_state() == Cia402State::Fault);
    }
    {
        ServoRig h;
        auto* qs = h.od.find_entry(0x605AU, 0U);
        auto* fr = h.od.find_entry(0x605EU, 0U);
        REQUIRE(qs != nullptr && qs->on_write && fr != nullptr && fr->on_write);
        const std::array<uint8_t, 2> opt6{6U, 0U};
        const std::array<uint8_t, 2> opt2{2U, 0U};
        const std::array<uint8_t, 2> opt1{1U, 0U};
        const std::array<uint8_t, 2> opt5{5U, 0U};
        const std::array<uint8_t, 2> opt4{4U, 0U};
        const std::array<uint8_t, 2> bad{99U, 0U};
        const std::array<uint8_t, 2> neg3{0xFDU, 0xFFU};  // -3
        const std::array<uint8_t, 2> neg2{0xFEU, 0xFFU};  // -2
        CHECK_EQ(qs->on_write(opt6), 0U);
        CHECK_EQ(qs->on_write(opt2), 0U);
        CHECK_EQ(qs->on_write(opt1), sdo_abort::kValueRangeExceeded);
        CHECK_EQ(qs->on_write(opt5), sdo_abort::kValueRangeExceeded);
        CHECK_EQ(qs->on_write(opt4), sdo_abort::kValueRangeExceeded);
        CHECK_EQ(qs->on_write(bad), sdo_abort::kValueRangeExceeded);
        CHECK_EQ(fr->on_write(neg3), 0U);
        CHECK_EQ(fr->on_write(opt2), 0U);
        CHECK_EQ(fr->on_write(opt4), 0U);
        CHECK_EQ(fr->on_write(opt6), sdo_abort::kValueRangeExceeded);
        CHECK_EQ(fr->on_write(opt5), sdo_abort::kValueRangeExceeded);
        CHECK_EQ(fr->on_write(neg2), sdo_abort::kValueRangeExceeded);
        CHECK_EQ(fr->on_write(opt1), sdo_abort::kValueRangeExceeded);
        CHECK_EQ(fr->on_write(bad), sdo_abort::kValueRangeExceeded);
    }
}

TEST_CASE("I: invalid 607D writes abort with 06090030, cycle time follows topology, sync mode DC-only") {
    Rig rig;
    auto& od = rig.od();
    od.set_i32(0x607DU, 1U, -1000);
    od.set_i32(0x607DU, 2U, 1000);
    std::array<uint8_t, 4> bad_min{};
    proto::write_i32_le(bad_min.data(), 2000);
    auto min_reject = rig.master->sdo_download(0x1001U, 0x607DU, 1U, bad_min);
    CHECK(!min_reject.ok);
    CHECK_EQ(min_reject.abort_code, sdo_abort::kValueRangeExceeded);
    CHECK_EQ(od.get_i32(0x607DU, 1U), -1000);
    CHECK_EQ(od.get_i32(0x607DU, 2U), 1000);

    std::array<uint8_t, 4> bad_max{};
    proto::write_i32_le(bad_max.data(), -2000);
    auto max_reject = rig.master->sdo_download(0x1001U, 0x607DU, 2U, bad_max);
    CHECK(!max_reject.ok);
    CHECK_EQ(max_reject.abort_code, sdo_abort::kValueRangeExceeded);
    CHECK_EQ(od.get_i32(0x607DU, 2U), 1000);

    // Complete Access with sub0 + min=5 + max=-5.
    std::vector<uint8_t> ca_bad(10U, 0U);
    ca_bad[0] = 2U;
    proto::write_i32_le(ca_bad.data() + 2U, 5);
    proto::write_i32_le(ca_bad.data() + 6U, -5);
    auto ca_reject = rig.master->sdo_download(0x1001U, 0x607DU, 0U, ca_bad, true);
    CHECK(!ca_reject.ok);
    CHECK_EQ(ca_reject.abort_code, sdo_abort::kValueRangeExceeded);
    CHECK_EQ(od.get_i32(0x607DU, 1U), -1000);
    CHECK_EQ(od.get_i32(0x607DU, 2U), 1000);

    std::vector<uint8_t> ca_ok(10U, 0U);
    ca_ok[0] = 2U;
    proto::write_i32_le(ca_ok.data() + 2U, -5000);
    proto::write_i32_le(ca_ok.data() + 6U, 5000);
    auto ca_accept = rig.master->sdo_download(0x1001U, 0x607DU, 0U, ca_ok, true);
    REQUIRE(ca_accept.ok);
    CHECK_EQ(od.get_i32(0x607DU, 1U), -5000);
    CHECK_EQ(od.get_i32(0x607DU, 2U), 5000);

    // 1C32/1C33 sync mode: only DC SYNC0 (2, mask 0x0004) is compatible.
    const std::array<uint8_t, 2> free_run{0U, 0U};
    const std::array<uint8_t, 2> dc{2U, 0U};
    auto bad_mode = rig.master->sdo_download(0x1001U, 0x1C32U, 1U, free_run);
    CHECK(!bad_mode.ok);
    CHECK_EQ(bad_mode.abort_code, sdo_abort::kGeneralParamIncompat);
    CHECK(rig.master->sdo_download(0x1001U, 0x1C32U, 1U, dc).ok);
    CHECK(rig.master->sdo_download(0x1001U, 0x1C33U, 1U, dc).ok);

    // Cycle time comes from the device's topology cycle_time_us; setter updates both.
    ServoRig h;
    CHECK_EQ(h.od.get_u32(0x1C32U, 2U), 1'000'000U);
    CHECK_EQ(h.od.get_u32(0x1C33U, 2U), 1'000'000U);
    h.servo->set_cycle_time_us(2500U);
    CHECK_EQ(h.od.get_u32(0x1C32U, 2U), 2'500'000U);
    CHECK_EQ(h.od.get_u32(0x1C33U, 2U), 2'500'000U);

    Cia402ServoConfig cfg;
    Cia402ServoDevice preset(cfg);
    preset.set_cycle_time_us(500U);
    CoeObjectDict od2;
    std::vector<uint8_t> tx2(64U, 0U);
    DeviceContext ctx{0, nullptr, &od2, nullptr, std::span<const uint8_t>(),
                      std::span<uint8_t>(tx2.data(), tx2.size())};
    preset.on_init(ctx);
    CHECK_EQ(od2.get_u32(0x1C32U, 2U), 500'000U);
    CHECK_EQ(od2.get_u32(0x1C33U, 2U), 500'000U);

    // Loader integration: a topology cycle_time_us of 2 ms must reach both
    // freshly built servo's 1C32/1C33 cycle-time objects through the setter.
    auto loaded = TopologyLoader::parse_file("devices/topologies/lexium18me_3axis_csp.yaml");
    REQUIRE(loaded.ok);
    loaded.config.cycle_time_us = 2000U;
    VirtualStepClock loader_clock{0};
    TopologyGraph loader_bus{loader_clock};
    std::string err;
    REQUIRE(TopologyLoader::build_bus(loaded.config, loader_bus, err));
    CHECK_EQ(loader_bus.slave(0).od.get_u32(0x1C32U, 2U), 2'000'000U);
    CHECK_EQ(loader_bus.slave(0).od.get_u32(0x1C33U, 2U), 2'000'000U);
    CHECK_EQ(loader_bus.slave(0).esc.dc_state().sync0_cycle_time_ns, 2'000'000U);
    CHECK_EQ(loader_bus.slave(0).esc.read_u32(0x09A0U), 2'000'000U);
}

TEST_CASE("R3: 607D requires min < max (manual Er84.1 equals invalid)") {
    Rig rig;
    auto& od = rig.od();
    std::array<uint8_t, 4> value{};
    proto::write_i32_le(value.data(), 5000);
    auto max_dl = rig.master->sdo_download(0x1001U, 0x607DU, 2U, value);
    REQUIRE(max_dl.ok);
    CHECK_EQ(od.get_i32(0x607DU, 2U), 5000);
    proto::write_i32_le(value.data(), 5000);
    auto equal_dl = rig.master->sdo_download(0x1001U, 0x607DU, 1U, value);
    CHECK(!equal_dl.ok);
    CHECK_EQ(equal_dl.abort_code, sdo_abort::kValueRangeExceeded);
    CHECK(od.get_i32(0x607DU, 1U) < 5000);

    std::vector<uint8_t> ca_equal(10U, 0U);
    ca_equal[0] = 2U;
    proto::write_i32_le(ca_equal.data() + 2U, 7000);
    proto::write_i32_le(ca_equal.data() + 6U, 7000);
    auto ca_reject = rig.master->sdo_download(0x1001U, 0x607DU, 0U, ca_equal, true);
    CHECK(!ca_reject.ok);
    CHECK_EQ(ca_reject.abort_code, sdo_abort::kValueRangeExceeded);
    CHECK_EQ(od.get_i32(0x607DU, 2U), 5000);

    // min > max is also rejected and rolled back.
    proto::write_i32_le(value.data(), 8000);
    auto bad = rig.master->sdo_download(0x1001U, 0x607DU, 1U, value);
    CHECK(!bad.ok);
    CHECK_EQ(bad.abort_code, sdo_abort::kValueRangeExceeded);
}

TEST_CASE("R6: PDO write of 607D validates the whole object atomically and latches 06090030") {
    auto configure_limits_mapping = [](ServoRig& h) {
        h.od.set_u8(0x1C12U, 0U, 1U);
        h.od.set_u16(0x1C12U, 1U, 0x1600U);
        h.od.set_u8(0x1600U, 0U, 2U);
        h.od.set_u32(0x1600U, 1U, 0x607D0120U);
        h.od.set_u32(0x1600U, 2U, 0x607D0220U);
        h.od.rebuild_pdo_maps();
    };
    {
        Cia402ServoConfig cfg = free_motion_config();
        cfg.enable_soft_limits = false;  // show it is not just the cycle integer check
        ServoRig h(cfg);
        h.enable();
        configure_limits_mapping(h);
        REQUIRE(h.od.rx_pdo_byte_size() == 8U);
        const int32_t old_min = h.od.get_i32(0x607DU, 1U);
        const int32_t old_max = h.od.get_i32(0x607DU, 2U);
        std::fill(h.rx.begin(), h.rx.end(), 0U);
        proto::write_i32_le(h.rx.data(), 5000);
        proto::write_i32_le(h.rx.data() + 4U, 1000);  // min > max
        DeviceContext ctx{0, nullptr, &h.od, nullptr,
                          std::span<const uint8_t>(h.rx.data(), 8U),
                          std::span<uint8_t>(h.tx.data(), h.tx.size())};
        h.servo->on_cycle_step(0.001, ctx);
        CHECK_EQ(h.od.get_i32(0x607DU, 1U), old_min);  // atomic rollback
        CHECK_EQ(h.od.get_i32(0x607DU, 2U), old_max);
        CHECK(h.od.pdo_write_failure_count() >= 1U);
        CHECK_EQ(h.servo->last_pdo_reject_abort_code(), sdo_abort::kValueRangeExceeded);
        CHECK(h.servo->pds_state() == Cia402State::FaultReactionActive ||
              h.servo->pds_state() == Cia402State::Fault);
        CHECK_EQ(h.servo->error_code(), cia402_err::kParameterIncompatible);
        CHECK_EQ(h.od.get_u16(0x603FU, 0U), cia402_err::kParameterIncompatible);
    }
    {
        Cia402ServoConfig cfg = free_motion_config();
        ServoRig h(cfg);
        h.enable();
        configure_limits_mapping(h);
        std::fill(h.rx.begin(), h.rx.end(), 0U);
        proto::write_i32_le(h.rx.data(), -100);
        proto::write_i32_le(h.rx.data() + 4U, 100);
        DeviceContext ctx{0, nullptr, &h.od, nullptr,
                          std::span<const uint8_t>(h.rx.data(), 8U),
                          std::span<uint8_t>(h.tx.data(), h.tx.size())};
        h.servo->on_cycle_step(0.001, ctx);
        CHECK_EQ(h.od.get_i32(0x607DU, 1U), -100);
        CHECK_EQ(h.od.get_i32(0x607DU, 2U), 100);
        CHECK_EQ(h.od.pdo_write_failure_count(), 0U);
        CHECK_EQ(h.servo->error_code(), 0U);
        CHECK(h.servo->pds_state() == Cia402State::OperationEnabled);
    }
}

TEST_CASE("J: malformed new SDO clears old segment, send failure does not advance, resets and padding") {
    // 1. Malformed upload-initiate aborts a previous segmented upload session.
    {
        CoeObjectDict od;
        od.add_string(0x2000U, 0U, "Long", std::string(40U, 'A'), OdAccess::RW);
        CoeEngine engine(od, 24U);
        CapturedReplies captured;
        MailboxHeader hdr{};
        auto init = sdo_payload(0x40U, 0x2000U, 0U, {0U, 0U, 0U, 0U});
        engine.on_mailbox_message(hdr, init, captured.callback());
        REQUIRE(captured.replies.size() == 1U);
        CHECK_EQ(captured.replies[0][2] >> 5U, 2U);

        // Malformed (3-byte) upload initiate: must discard the old session first.
        std::vector<uint8_t> malformed{0x00U, 0x20U, 0x40U, 0x00U, 0x20U};
        captured.replies.clear();
        engine.on_mailbox_message(hdr, malformed, captured.callback());
        REQUIRE(captured.replies.size() == 1U);
        CHECK_EQ(captured.replies[0][2], 0x80U);
        CHECK_EQ(proto::read_u32_le(captured.replies[0].data() + 6),
                 sdo_abort::kDataTypeTooLow);

        auto seg = sdo_payload(0x60U, 0x2000U, 0U, {0U, 0U, 0U, 0U});
        captured.replies.clear();
        engine.on_mailbox_message(hdr, seg, captured.callback());
        REQUIRE(captured.replies.size() == 1U);
        CHECK_EQ(captured.replies[0][2], 0x80U);
        CHECK_EQ(proto::read_u32_le(captured.replies[0].data() + 6),
                 sdo_abort::kCommandSpecifierInvalid);
    }
    // 2. A failed upload-segment reply must not advance offset/toggle.
    {
        CoeObjectDict od;
        const std::string value(30U, 'B');
        od.add_string(0x2000U, 0U, "Long", value, OdAccess::RW);
        CoeEngine engine(od, 24U);
        CapturedReplies captured;
        MailboxHeader hdr{};
        auto init = sdo_payload(0x40U, 0x2000U, 0U, {0U, 0U, 0U, 0U});
        engine.on_mailbox_message(hdr, init, captured.callback());
        REQUIRE(captured.replies.size() == 1U);
        const std::size_t first_chunk = captured.replies[0].size() - 10U;
        REQUIRE(first_chunk > 0U);
        REQUIRE(first_chunk < value.size());

        auto seg0 = sdo_payload(0x60U, 0x2000U, 0U, {0U, 0U, 0U, 0U});
        captured.fail_next = true;
        captured.replies.clear();
        engine.on_mailbox_message(hdr, seg0, captured.callback());
        CHECK(captured.replies.empty());
        // Same toggle retry must now succeed and yield the first segment data.
        engine.on_mailbox_message(hdr, seg0, captured.callback());
        REQUIRE(captured.replies.size() == 1U);
        CHECK_EQ(captured.replies[0][2] >> 5U, 0U);
        const std::string expected = value.substr(first_chunk, 7U);
        const std::string got(reinterpret_cast<const char*>(captured.replies[0].data() + 3),
                              std::min<std::size_t>(7U, expected.size()));
        CHECK_EQ(got, expected.substr(0, got.size()));
    }
    // 3. is_preop_provider unset fails closed for PreOP-only objects.
    {
        CoeObjectDict od;
        od.add_u8(0x2300U, 0U, "PreOp only", 0U, OdAccess::RW_PreOp);
        CoeEngine engine(od, 128U);
        CapturedReplies captured;
        MailboxHeader hdr{};
        const std::array<uint8_t, 5> value{0x01U, 0U, 0U, 0U, 0U};
        // expedited download, size 1 (n=3): 0x23 | (3<<2) | 1 = 0x2F
        auto dl = sdo_payload(0x2FU, 0x2300U, 0U,
                              {value[0], 0U, 0U, 0U});
        engine.on_mailbox_message(hdr, dl, captured.callback());
        REQUIRE(captured.replies.size() == 1U);
        CHECK_EQ(captured.replies[0][2], 0x80U);
        CHECK_EQ(proto::read_u32_le(captured.replies[0].data() + 6),
                 sdo_abort::kInvalidStateForAccess);
    }
    // 4. pack_tx_pdo zeroes padding and unmapped bytes.
    {
        CoeObjectDict od;
        od.add_u8(0x1C13U, 0U, "n", 1U, OdAccess::RO);
        od.add_u16(0x1C13U, 1U, "pdo", 0x1A00U, OdAccess::RO);
        od.add_u8(0x1A00U, 0U, "count", 2U, OdAccess::RO);
        od.add_u32(0x1A00U, 1U, "mapped", 0x20000008U, OdAccess::RO);
        od.add_u32(0x1A00U, 2U, "pad", 0x00000008U, OdAccess::RO);
        od.add_u8(0x2000U, 0U, "byte", 0x5AU, OdAccess::RO, false, true);
        od.rebuild_pdo_maps();
        std::array<uint8_t, 4> out{};
        out.fill(0xFFU);
        od.pack_tx_pdo(out);
        CHECK_EQ(out[0], 0x5AU);
        CHECK_EQ(out[1], 0U);
        CHECK_EQ(out[2], 0U);
        CHECK_EQ(out[3], 0U);
    }
    // 5. on_init fully resets runtime state (probe counters, fault latches, flags).
    {
        ServoRig h;
        h.enable();
        h.od.set_u16(0x60B8U, 0U, 0x0005U);
        h.step_raw(0x000FU, 0, 0.001, 0x0005U);
        h.servo->inject_touch_probe_edge(1U, true);
        h.step_raw(0x000FU, 0, 0.001, 0x0005U);
        REQUIRE(h.od.get_u16(0x60D5U, 0U) == 1U);
        h.servo->inject_fault(cia402_err::kExternalFault);
        h.step_raw(0x000FU, 0);
        REQUIRE(h.servo->error_code() != 0U);

        DeviceContext ctx{0, nullptr, &h.od, nullptr,
                          std::span<const uint8_t>(h.rx.data(), h.rx.size()),
                          std::span<uint8_t>(h.tx.data(), h.tx.size())};
        h.servo->on_init(ctx);
        CHECK(h.servo->pds_state() == Cia402State::SwitchOnDisabled);
        CHECK_EQ(h.servo->error_code(), 0U);
        CHECK_EQ(h.servo->following_error(), 0);
        CHECK_EQ(h.servo->actual_velocity(), 0);
        CHECK_EQ(h.servo->digital_inputs(), 0U);
        CHECK_EQ(h.od.get_u16(0x60D5U, 0U), 0U);
        CHECK_EQ(h.od.get_u16(0x60B9U, 0U), 0U);
        CHECK_EQ(h.servo->touch_probe_status(), 0U);
        CHECK_EQ(h.od.get_u16(0x6041U, 0U), h.servo->statusword());
    }
}

TEST_CASE("J2: malformed/wrong-direction segments clear session; failed final reply rolls back commit") {
    // 1. payload<2 clears an active segmented upload.
    {
        CoeObjectDict od;
        od.add_string(0x2000U, 0U, "Long", std::string(40U, 'A'), OdAccess::RW);
        CoeEngine engine(od, 24U);
        CapturedReplies captured;
        MailboxHeader hdr{};
        auto init = sdo_payload(0x40U, 0x2000U, 0U, {0U, 0U, 0U, 0U});
        engine.on_mailbox_message(hdr, init, captured.callback());
        REQUIRE(captured.replies.size() == 1U);
        const std::vector<uint8_t> tiny{0x00U};
        captured.replies.clear();
        engine.on_mailbox_message(hdr, tiny, captured.callback());
        REQUIRE(captured.replies.size() == 1U);
        CHECK_EQ(captured.replies[0][2], 0x80U);
        CHECK_EQ(proto::read_u32_le(captured.replies[0].data() + 6), sdo_abort::kDataTypeTooLow);

        auto seg = sdo_payload(0x60U, 0x2000U, 0U, {0U, 0U, 0U, 0U});
        captured.replies.clear();
        engine.on_mailbox_message(hdr, seg, captured.callback());
        REQUIRE(captured.replies.size() == 1U);
        CHECK_EQ(proto::read_u32_le(captured.replies[0].data() + 6),
                 sdo_abort::kCommandSpecifierInvalid);
    }
    // 2. An active upload receiving a download segment clears the session.
    {
        CoeObjectDict od;
        od.add_string(0x2000U, 0U, "Long", std::string(40U, 'A'), OdAccess::RW);
        CoeEngine engine(od, 24U);
        CapturedReplies captured;
        MailboxHeader hdr{};
        auto init = sdo_payload(0x40U, 0x2000U, 0U, {0U, 0U, 0U, 0U});
        engine.on_mailbox_message(hdr, init, captured.callback());
        REQUIRE(captured.replies.size() == 1U);

        auto wrong_dir = sdo_payload(0x00U, 0x2000U, 0U, {0U, 0U, 0U, 0U});
        captured.replies.clear();
        engine.on_mailbox_message(hdr, wrong_dir, captured.callback());
        REQUIRE(captured.replies.size() == 1U);
        CHECK_EQ(captured.replies[0][2], 0x80U);
        CHECK_EQ(proto::read_u32_le(captured.replies[0].data() + 6),
                 sdo_abort::kCommandSpecifierInvalid);

        auto seg = sdo_payload(0x60U, 0x2000U, 0U, {0U, 0U, 0U, 0U});
        captured.replies.clear();
        engine.on_mailbox_message(hdr, seg, captured.callback());
        REQUIRE(captured.replies.size() == 1U);
        CHECK_EQ(captured.replies[0][2], 0x80U);
        CHECK_EQ(proto::read_u32_le(captured.replies[0].data() + 6),
                 sdo_abort::kCommandSpecifierInvalid);
    }
    // 3. Final download segment commits, then a failed reply rolls it back;
    //    retrying the same toggle produces exactly one effective update.
    {
        const std::string old_value(22U, 'O');
        const std::string new_value(22U, 'C');
        CoeObjectDict od;
        od.add_string(0x2000U, 0U, "Download", old_value, OdAccess::RW);
        CoeEngine engine(od, 24U);
        CapturedReplies captured;
        MailboxHeader hdr{};

        // Build the SDO body explicitly: cmd, index, sub, total(4), inline 8.
        std::vector<uint8_t> init_body{0x21U, 0x00U, 0x20U, 0x00U};
        const std::size_t sz_off = init_body.size();
        init_body.resize(sz_off + 4U);
        proto::write_u32_le(init_body.data() + sz_off, 22U);
        init_body.insert(init_body.end(), new_value.begin(), new_value.begin() + 8);
        std::vector<uint8_t> init_payload{0x00U, 0x20U};
        init_payload.insert(init_payload.end(), init_body.begin(), init_body.end());
        engine.on_mailbox_message(hdr, init_payload, captured.callback());
        REQUIRE(captured.replies.size() == 1U);

        auto make_segment = [&](uint8_t toggle, bool last, std::size_t offset) {
            std::vector<uint8_t> payload{0x00U, 0x20U,
                                         static_cast<uint8_t>((toggle << 4U) |
                                                              (last ? 0x01U : 0x00U))};
            payload.insert(payload.end(), new_value.begin() + static_cast<std::ptrdiff_t>(offset),
                           new_value.begin() + static_cast<std::ptrdiff_t>(offset + 7));
            return payload;
        };

        captured.replies.clear();
        engine.on_mailbox_message(hdr, make_segment(0U, false, 8U), captured.callback());
        REQUIRE(captured.replies.size() == 1U);
        CHECK_EQ(captured.replies[0][2] >> 5U, 1U);

        captured.replies.clear();
        captured.fail_next = true;
        engine.on_mailbox_message(hdr, make_segment(1U, true, 15U), captured.callback());
        CHECK(captured.replies.empty());
        // Failed reply => the tentative OD commit was rolled back.
        CHECK_EQ(std::string(od.find_entry(0x2000U, 0U)->data.begin(),
                             od.find_entry(0x2000U, 0U)->data.end()),
                 old_value);

        engine.on_mailbox_message(hdr, make_segment(1U, true, 15U), captured.callback());
        REQUIRE(captured.replies.size() == 1U);
        CHECK_EQ(captured.replies[0][2] >> 5U, 1U);
        CHECK_EQ(std::string(od.find_entry(0x2000U, 0U)->data.begin(),
                             od.find_entry(0x2000U, 0U)->data.end()),
                 new_value);
    }
}

TEST_CASE("F1/F2: failed SDO ACK/CA rolls back OD and deferred 60FE side effects") {
    auto prepare = [](ServoRig& h) {
        h.od.set_u32(0x60FEU, 1U, 0x00010000U);
        h.od.set_u32(0x60FEU, 2U, 0x00070000U);
        h.step_no_pdo();
        REQUIRE(h.servo->digital_outputs() == 0x00010000U);
        REQUIRE(h.od.get_u32(0x60FEU, 1U) == 0x00010000U);
    };
    const std::array<uint8_t, 4> new_cmd{0x00U, 0x00U, 0x06U, 0x00U};  // 0x00060000

    // CA with truncated data (06070013) must not leak the sub1 candidate into
    // the deferred 60FE output state.
    {
        ServoRig h;
        h.enable();
        prepare(h);
        CoeEngine engine(h.od, 128U);
        CapturedReplies cap;
        MailboxHeader hdr{};
        std::vector<uint8_t> bad_ca{2U, 0U, 0x00U, 0x00U, 0x06U, 0x00U};
        auto payload = normal_download_payload(0x60FEU, 0U, bad_ca, true);
        engine.on_mailbox_message(hdr, payload, cap.callback());
        REQUIRE(cap.replies.size() == 1U);
        CHECK_EQ(cap.replies[0][2], 0x80U);
        CHECK_EQ(proto::read_u32_le(cap.replies[0].data() + 6), sdo_abort::kDataTypeTooLow);
        h.step_no_pdo();
        CHECK_EQ(h.servo->digital_outputs(), 0x00010000U);
        CHECK_EQ(h.od.get_u32(0x60FEU, 1U), 0x00010000U);
    }
    // Expedited ACK failure: rollback; a later successful ACK commits.
    {
        ServoRig h;
        h.enable();
        prepare(h);
        CoeEngine engine(h.od, 128U);
        CapturedReplies cap;
        MailboxHeader hdr{};
        auto payload = sdo_payload(0x23U, 0x60FEU, 1U,
                                   {new_cmd[0], new_cmd[1], new_cmd[2], new_cmd[3]});
        cap.fail_next = true;
        engine.on_mailbox_message(hdr, payload, cap.callback());
        CHECK(cap.replies.empty());
        h.step_no_pdo();
        CHECK_EQ(h.servo->digital_outputs(), 0x00010000U);
        CHECK_EQ(h.od.get_u32(0x60FEU, 1U), 0x00010000U);

        engine.on_mailbox_message(hdr, payload, cap.callback());
        REQUIRE(cap.replies.size() == 1U);
        h.step_no_pdo();
        CHECK_EQ(h.servo->digital_outputs(), 0x00060000U);
        CHECK_EQ(h.od.get_u32(0x60FEU, 1U), 0x00060000U);
    }
    // Inline normal download ACK failure.
    {
        ServoRig h;
        h.enable();
        prepare(h);
        CoeEngine engine(h.od, 128U);
        CapturedReplies cap;
        MailboxHeader hdr{};
        auto payload = normal_download_payload(0x60FEU, 1U, new_cmd, false);
        cap.fail_next = true;
        engine.on_mailbox_message(hdr, payload, cap.callback());
        CHECK(cap.replies.empty());
        h.step_no_pdo();
        CHECK_EQ(h.servo->digital_outputs(), 0x00010000U);
        CHECK_EQ(h.od.get_u32(0x60FEU, 1U), 0x00010000U);

        engine.on_mailbox_message(hdr, payload, cap.callback());
        REQUIRE(cap.replies.size() == 1U);
        h.step_no_pdo();
        CHECK_EQ(h.servo->digital_outputs(), 0x00060000U);
        CHECK_EQ(h.od.get_u32(0x60FEU, 1U), 0x00060000U);
    }
    // Final segmented download segment ACK failure: rollback commit + shadow;
    // retrying the same toggle succeeds without duplicate side effects.
    {
        ServoRig h;
        h.enable();
        prepare(h);
        CoeEngine engine(h.od, 128U);
        CapturedReplies cap;
        MailboxHeader hdr{};
        std::vector<uint8_t> init{0x00U, 0x20U, 0x21U, 0xFEU, 0x60U, 0x01U,
                                  0x04U, 0x00U, 0x00U, 0x00U};
        engine.on_mailbox_message(hdr, init, cap.callback());
        REQUIRE(cap.replies.size() == 1U);
        CHECK_EQ(cap.replies[0][2], 0x60U);
        cap.replies.clear();

        std::vector<uint8_t> seg{0x00U, 0x20U, 0x07U, 0x00U, 0x00U, 0x06U, 0x00U,
                                 0x00U, 0x00U, 0x00U};  // toggle0,n3,last; 4 data
        cap.fail_next = true;
        engine.on_mailbox_message(hdr, seg, cap.callback());
        CHECK(cap.replies.empty());
        h.step_no_pdo();
        CHECK_EQ(h.servo->digital_outputs(), 0x00010000U);
        CHECK_EQ(h.od.get_u32(0x60FEU, 1U), 0x00010000U);

        engine.on_mailbox_message(hdr, seg, cap.callback());
        REQUIRE(cap.replies.size() == 1U);
        h.step_no_pdo();
        CHECK_EQ(h.servo->digital_outputs(), 0x00060000U);
        CHECK_EQ(h.od.get_u32(0x60FEU, 1U), 0x00060000U);
    }
}

TEST_CASE("F3: record CA invokes writable sub0 validation and rolls back on later failure") {
    Rig rig;
    auto& od = rig.od();
    od.add_u8(0x2500U, 0U, "Record count", 3U, OdAccess::RW);
    od.add_u16(0x2500U, 1U, "Record value", 7U, OdAccess::RW);
    auto* count = od.find_entry(0x2500U, 0U);
    auto* value = od.find_entry(0x2500U, 1U);
    REQUIRE(count != nullptr && value != nullptr);
    count->on_write = [](std::span<const uint8_t> data) -> uint32_t {
        if (data.size() != 1U) return sdo_abort::kDataTypeLengthMismatch;
        return data[0] <= 5U ? 0U : sdo_abort::kValueRangeExceeded;
    };
    value->on_write = [](std::span<const uint8_t> data) -> uint32_t {
        if (data.size() != 2U) return sdo_abort::kDataTypeLengthMismatch;
        return proto::read_u16_le(data.data()) <= 8U ? 0U : sdo_abort::kValueRangeExceeded;
    };

    std::vector<uint8_t> ca_bad_sub0{9U, 0U, 8U, 0U};
    auto reject0 = rig.master->sdo_download(0x1001U, 0x2500U, 0U, ca_bad_sub0, true);
    CHECK(!reject0.ok);
    CHECK_EQ(reject0.abort_code, sdo_abort::kValueRangeExceeded);
    CHECK_EQ(od.get_u8(0x2500U, 0U), 3U);
    CHECK_EQ(od.get_u16(0x2500U, 1U), 7U);

    // sub0 passes, sub1 fails: sub0 must not be committed (atomic rollback).
    std::vector<uint8_t> ca_bad_sub1{4U, 0U, 9U, 0U};
    auto reject1 = rig.master->sdo_download(0x1001U, 0x2500U, 0U, ca_bad_sub1, true);
    CHECK(!reject1.ok);
    CHECK_EQ(reject1.abort_code, sdo_abort::kValueRangeExceeded);
    CHECK_EQ(od.get_u8(0x2500U, 0U), 3U);
    CHECK_EQ(od.get_u16(0x2500U, 1U), 7U);

    std::vector<uint8_t> ca_ok{4U, 0U, 8U, 0U};
    auto accepted = rig.master->sdo_download(0x1001U, 0x2500U, 0U, ca_ok, true);
    REQUIRE(accepted.ok);
    CHECK_EQ(od.get_u8(0x2500U, 0U), 4U);
    CHECK_EQ(od.get_u16(0x2500U, 1U), 8U);
}

TEST_CASE("F5/F6: cycle rejects direct-injected invalid options; 60FE mask is DO1..DO3 only") {
    {
        Cia402ServoConfig cfg = free_motion_config();
        ServoRig h(cfg);
        h.enable();
        h.od.set_i16(0x605AU, 0U, 1);  // unsupported: needs 6084/609A profile ramp
        const int32_t before = h.servo->actual_position();
        h.step_raw(0x000FU, 5'000'000);
        CHECK(h.servo->pds_state() == Cia402State::FaultReactionActive ||
              h.servo->pds_state() == Cia402State::Fault);
        CHECK_EQ(h.servo->error_code(), cia402_err::kParameterIncompatible);
        CHECK_EQ(h.servo->actual_position(), before);  // physics update was blocked
    }
    {
        Cia402ServoConfig cfg = free_motion_config();
        ServoRig h(cfg);
        h.enable();
        h.od.set_i16(0x605EU, 0U, 6);  // outside manual -5..4
        h.step_raw(0x000FU, 1'000'000);
        CHECK(h.servo->pds_state() == Cia402State::FaultReactionActive ||
              h.servo->pds_state() == Cia402State::Fault);
        CHECK_EQ(h.servo->error_code(), cia402_err::kParameterIncompatible);
    }
    {
        Cia402ServoConfig cfg = free_motion_config();
        ServoRig h(cfg);
        h.enable();
        auto* mask = h.od.find_entry(0x60FEU, 2U);
        REQUIRE(mask != nullptr && mask->on_write);
        const std::array<uint8_t, 4> bad{0x01U, 0x00U, 0x00U, 0x00U};
        const std::array<uint8_t, 4> good{0x00U, 0x00U, 0x07U, 0x00U};
        CHECK_EQ(mask->on_write(bad), sdo_abort::kValueRangeExceeded);
        CHECK_EQ(mask->on_write(good), 0U);

        // Direct injection that bypasses on_write is still masked to the
        // three manual physical output bits (DO1..DO3 = bits16..18).
        h.od.set_u32(0x60FEU, 1U, 0x00070001U);
        h.od.set_u32(0x60FEU, 2U, 0x00070001U);
        h.step_no_pdo();
        CHECK_EQ(h.servo->digital_outputs(), 0x00070000U);
    }
}

TEST_CASE("F4: MiniMaster rejects mismatched SDO response index/sub/abort and counter replay") {
    MutatingRig rig;
    rig.corrupt_mode = 1U;  // request 1001, response index flipped to 1000
    auto wrong_index = rig.master->sdo_upload(0x1001U, 0x1001U, 0U);
    CHECK(!wrong_index.ok);
    rig.corrupt_mode = 0U;
    auto good_upload = rig.master->sdo_upload(0x1001U, 0x1001U, 0U);
    REQUIRE(good_upload.ok);
    REQUIRE(good_upload.data.size() == 1U);

    // Abort index must match the request too (otherwise it is not our abort).
    std::array<uint8_t, 4> value{};
    rig.corrupt_mode = 1U;
    auto wrong_abort = rig.master->sdo_download(0x1001U, 0x1001U, 0U, value);
    CHECK(!wrong_abort.ok);
    CHECK_EQ(wrong_abort.abort_code, 0U);
    rig.corrupt_mode = 0U;
    auto real_abort = rig.master->sdo_download(0x1001U, 0x1001U, 0U, value);
    CHECK(!real_abort.ok);
    CHECK_EQ(real_abort.abort_code, sdo_abort::kReadOnlyObject);

    rig.corrupt_mode = 4U;  // response subindex flipped
    auto wrong_sub = rig.master->sdo_upload(0x1001U, 0x1001U, 0U);
    CHECK(!wrong_sub.ok);
    rig.corrupt_mode = 0U;
    auto good_after_sub = rig.master->sdo_upload(0x1001U, 0x1001U, 0U);
    CHECK(good_after_sub.ok);

    // Any non-successor mailbox counter is rejected (covers old replay, not
    // just equality with the last counter).
    rig.corrupt_mode = 2U;
    auto bad_counter = rig.master->sdo_upload(0x1001U, 0x1001U, 0U);
    CHECK(!bad_counter.ok);
    rig.corrupt_mode = 0U;

    // A deliberate peer restart can be resynced explicitly.
    rig.master->reset_mailbox_counters();
    auto after_reset = rig.master->sdo_upload(0x1001U, 0x1001U, 0U);
    REQUIRE(after_reset.ok);
}

TEST_CASE("K: CoE segments use mailbox-sized payloads and round-trip through SOEM-style framing") {
    // Direct server boundary: a >7-byte non-final segment must be accepted.
    // 80-byte object, initial SDO inline 8 bytes, then 60 bytes (non-last),
    // then the remaining 12 bytes (last).
    CoeObjectDict od;
    std::vector<uint8_t> value(80U);
    for (std::size_t i = 0U; i < value.size(); ++i) value[i] = static_cast<uint8_t>(i * 3U + 1U);
    od.add_string(0x2000U, 0U, "Long segmented target",
                  std::string(value.begin(), value.end()), OdAccess::RW);
    CoeEngine engine(od, 128U);
    CapturedReplies captured;
    MailboxHeader hdr{};
    std::vector<uint8_t> init{0x00U, 0x20U, 0x21U, 0x00U, 0x20U, 0x00U};
    uint8_t size_le[4]{};
    proto::write_u32_le(size_le, static_cast<uint32_t>(value.size()));
    init.insert(init.end(), size_le, size_le + 4U);
    init.insert(init.end(), value.begin(), value.begin() + 8);
    engine.on_mailbox_message(hdr, init, captured.callback());
    REQUIRE(captured.replies.size() == 1U);
    CHECK_EQ(captured.replies[0][2] >> 5U, 3U);

    std::vector<uint8_t> seg{0x00U, 0x20U, 0x00U};  // SCS=0, toggle=0, n=0, c=0
    seg.insert(seg.end(), value.begin() + 8, value.begin() + 68);
    captured.replies.clear();
    engine.on_mailbox_message(hdr, seg, captured.callback());
    REQUIRE(captured.replies.size() == 1U);
    CHECK_EQ(captured.replies[0][2] >> 5U, 1U);
    CHECK_EQ(captured.replies[0][2], 0x20U);

    std::vector<uint8_t> last{0x00U, 0x20U, 0x11U};  // toggle=1, n=0, c=1
    last.insert(last.end(), value.begin() + 68, value.end());
    captured.replies.clear();
    engine.on_mailbox_message(hdr, last, captured.callback());
    REQUIRE(captured.replies.size() == 1U);
    CHECK_EQ(captured.replies[0][2] >> 5U, 1U);
    const auto* ent = od.find_entry(0x2000U, 0U);
    REQUIRE(ent != nullptr);
    CHECK(ent->data == value);

    // Server upload path: first chunk 112 bytes for a 128-byte mailbox; the
    // next CoE segment can carry up to 119 bytes, so 200 bytes fit in one
    // non-minimal segment.  A 24-byte mailbox still works via 7-byte padding.
    od.add_string(0x2001U, 0U, "Long upload source",
                  std::string(300U, 'Q'), OdAccess::RO);
    auto req = sdo_payload(0x40U, 0x2001U, 0U, {0U, 0U, 0U, 0U});
    captured.replies.clear();
    engine.on_mailbox_message(hdr, req, captured.callback());
    REQUIRE(captured.replies.size() == 1U);
    CHECK_EQ(captured.replies[0][2] >> 5U, 2U);
    std::vector<uint8_t> collected;
    const auto& first_upload = captured.replies[0];
    collected.insert(collected.end(), first_upload.begin() + 10, first_upload.end());
    auto upload_seg = [&](uint8_t toggle) {
        auto q = sdo_payload(static_cast<uint8_t>(0x60U | (toggle << 4U)), 0x2001U, 0U);
        captured.replies.clear();
        engine.on_mailbox_message(hdr, q, captured.callback());
        CHECK_EQ(captured.replies.size(), 1U);
        if (!captured.replies.empty() && captured.replies[0].size() >= 3U) {
            const auto& r = captured.replies[0];
            collected.insert(collected.end(), r.begin() + 3, r.end());
        }
    };
    upload_seg(0U);
    REQUIRE(captured.replies.size() == 1U);
    CHECK_EQ(captured.replies[0][2] & 0x01U, 0U);
    upload_seg(1U);
    REQUIRE(captured.replies.size() == 1U);
    CHECK_EQ(captured.replies[0][2] & 0x01U, 1U);
    CHECK_EQ(collected.size(), 300U);
    CHECK(collected == std::vector<uint8_t>(300U, 'Q'));

    // End-to-end MiniMaster path with the 256-byte reference mailbox.
    Rig rig;
    std::vector<uint8_t> long_value(400U);
    for (std::size_t i = 0; i < long_value.size(); ++i) long_value[i] = static_cast<uint8_t>(i);
    rig.od().add_string(0x3000U, 0U, "MiniMaster long object",
                        std::string(long_value.begin(), long_value.end()), OdAccess::RW);
    auto dl = rig.master->sdo_download(0x1001U, 0x3000U, 0U, long_value);
    REQUIRE(dl.ok);
    const auto* got = rig.od().find_entry(0x3000U, 0U);
    REQUIRE(got != nullptr);
    CHECK(got->data == long_value);
    auto ul = rig.master->sdo_upload(0x1001U, 0x3000U, 0U);
    REQUIRE(ul.ok);
    CHECK(ul.data == long_value);
}

TEST_CASE("L: manual-only CSP semantics: forced DO gate, DI4/5, 605C, feedback and zero normalization") {
    // 6085=0 and 60C5/60C6=0 are forced to 1 after commit.
    {
        ServoRig h;
        REQUIRE(h.od.find_entry(0x2004U, 0U) != nullptr);
        CHECK_EQ(h.od.get_u8(0x2004U, 0U), 0x5AU);
        REQUIRE(h.od.find_entry(0x2004U, 0x5AU) != nullptr);
        const std::array<uint8_t, 4> zero{};
        auto* qd = h.od.find_entry(0x6085U, 0U);
        REQUIRE(qd != nullptr && qd->on_write && qd->on_commit);
        CHECK_EQ(qd->on_write(zero), 0U);
        qd->on_commit(zero);
        CHECK_EQ(h.od.get_u32(0x6085U, 0U), 1U);
        for (const uint16_t idx : {uint16_t{0x60C5U}, uint16_t{0x60C6U}}) {
            auto* e = h.od.find_entry(idx, 0U);
            REQUIRE(e != nullptr && e->on_write && e->on_commit);
            CHECK_EQ(e->on_write(zero), 0U);
            e->on_commit(zero);
            CHECK_EQ(h.od.get_u32(idx, 0U), 1U);
        }
    }

    // 60FE is ignored until the manual C04.59 gate 2004:5A equals 2.
    {
        ServoRig h;
        h.od.set_u16(0x2004U, 0x5AU, 0U);
        h.od.set_u32(0x60FEU, 1U, 0x00070000U);
        h.od.set_u32(0x60FEU, 2U, 0x00070000U);
        h.step_no_pdo();
        CHECK_EQ(h.servo->digital_outputs(), 0U);
        h.od.set_u16(0x2004U, 0x5AU, 2U);
        h.step_no_pdo();
        CHECK_EQ(h.servo->digital_outputs(), 0x00070000U);
    }

    // DI4/DI5 levels are visible in 60FD bits 19/20 (not just internal state).
    {
        ServoRig h;
        h.servo->set_digital_input_level(4U, true);
        h.step_no_pdo();
        CHECK((h.od.get_u32(0x60FDU, 0U) & (1U << 19U)) != 0U);
        h.servo->set_digital_input_level(5U, true);
        h.step_no_pdo();
        CHECK((h.od.get_u32(0x60FDU, 0U) & (1U << 20U)) != 0U);
    }

    // 605C=-4 performs a ramp stop instead of an instantaneous disable.
    {
        Cia402ServoConfig cfg = free_motion_config();
        ServoRig h(cfg);
        h.enable();
        h.step_raw(0x000FU, 5'000'000);
        h.step_raw(0x000FU, 5'000'000);
        h.od.set_i16(0x605CU, 0U, -4);
        h.step_raw(0x0007U, 5'000'000);
        CHECK(h.servo->actual_velocity() > 0);
        CHECK(h.servo->pds_state() == Cia402State::OperationEnabled);
    }

    // 6062/6063/60FC/6074 are coherent demand/actual feedback objects.
    {
        ServoRig h;
        h.enable();
        h.step_raw(0x000FU, 25'000);
        CHECK_EQ(h.od.get_i32(0x6062U, 0U), 25'000);
        CHECK_EQ(h.od.get_i32(0x6063U, 0U), h.servo->actual_position());
        CHECK_EQ(h.od.get_i32(0x60FCU, 0U), 25'000);
        CHECK_EQ(h.od.get_i16(0x6074U, 0U), h.servo->torque_demand());
    }
}

int main() {
    return simucat::test::run_all_tests("test_coe_servo_hardening");
}
