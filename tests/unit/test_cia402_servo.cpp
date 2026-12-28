#include "test_framework.hpp"

#include <array>
#include <cmath>
#include <memory>

#include "simucat/proto/endian.hpp"
#include "simucat/sim/cia402_servo.hpp"
#include "simucat/sim/coe_engine.hpp"

using namespace simucat;

namespace {

struct ServoHarness {
    sim::CoeObjectDict od;
    std::unique_ptr<sim::Cia402ServoDevice> servo;
    std::array<uint8_t, 8> rx{};
    std::array<uint8_t, 22> tx{};

    explicit ServoHarness(sim::Cia402ServoConfig cfg = {}) {
        servo = std::make_unique<sim::Cia402ServoDevice>(cfg);
        sim::DeviceContext ctx{0, nullptr, &od, nullptr, rx, tx};
        servo->on_init(ctx);
        servo->on_al_state_change(sim::AlState::SafeOp, sim::AlState::Op);
    }

    void step(uint16_t cw, int32_t target_pos, double dt_sec = 0.001, int8_t mode = 8) {
        proto::write_u16_le(rx.data() + 0, cw);
        proto::write_i32_le(rx.data() + 2, target_pos);
        rx[6] = static_cast<uint8_t>(mode);
        rx[7] = 0U;
        sim::DeviceContext ctx{0, nullptr, &od, nullptr, rx, tx};
        servo->on_cycle_step(dt_sec, ctx);
    }

    void enable_drive(int32_t hold_pos = 0) {
        step(0x0006U, hold_pos);  // Shutdown -> ReadyToSwitchOn
        step(0x0007U, hold_pos);  // SwitchOn -> SwitchedOn
        step(0x000FU, hold_pos);  // EnableOp -> OperationEnabled
    }
};

}  // namespace

TEST_CASE("CiA 402 state machine transitions and Quick Stop deceleration") {
    ServoHarness h;
    CHECK(h.servo->pds_state() == sim::Cia402State::SwitchOnDisabled);

    h.step(0x0006U, 0);
    CHECK(h.servo->pds_state() == sim::Cia402State::ReadyToSwitchOn);
    CHECK_EQ(h.servo->statusword() & 0x006FU, 0x0021U);

    h.step(0x0007U, 0);
    CHECK(h.servo->pds_state() == sim::Cia402State::SwitchedOn);
    CHECK_EQ(h.servo->statusword() & 0x006FU, 0x0023U);

    h.step(0x000FU, 0);
    CHECK(h.servo->pds_state() == sim::Cia402State::OperationEnabled);
    CHECK_EQ(h.servo->statusword() & 0x006FU, 0x0027U);
    CHECK((h.servo->statusword() & 0x1000U) != 0U);  // Drive follows command

    // Accelerate to +83,886,000 counts/s (10 rev/s) over 10 cycles
    int32_t cmd = 0;
    for (int i = 0; i < 15; ++i) {
        cmd += 83886;
        h.step(0x000FU, cmd);
    }
    CHECK(h.servo->actual_velocity() > 50'000'000);

    // Issue Quick Stop (bit 2 = 0 -> 0x0002)
    h.step(0x0002U, cmd);
    CHECK(h.servo->pds_state() == sim::Cia402State::QuickStopActive ||
          h.servo->pds_state() == sim::Cia402State::SwitchOnDisabled);

    for (int i = 0; i < 50; ++i) {
        h.step(0x0002U, cmd);
    }
    CHECK(h.servo->pds_state() == sim::Cia402State::SwitchOnDisabled);
    CHECK_EQ(h.servo->actual_velocity(), 0);
}

TEST_CASE("23-bit CSP tracking, electronic gear ratio, and first-cycle jump protection") {
    // 1. Electronic gear ratio 2:1 (2 motor revs per 1 shaft rev)
    sim::Cia402ServoConfig cfg;
    cfg.gear_motor_revs = 2U;
    cfg.gear_shaft_revs = 1U;
    ServoHarness h(cfg);
    h.enable_drive(0);

    // Move user target smoothly by 0.5 shaft rev (4,194,304 user counts -> 1.0 full motor rev = 8,388,608 motor counts)
    constexpr int32_t kHalfRev = 4'194'304;
    for (int i = 1; i <= 100; ++i) {
        const int32_t t = (kHalfRev * i) / 100;
        h.step(0x000FU, t);
    }
    // Hold 50 cycles so the sudden 83.8M cps hard-stop decelerates cleanly at 5e9 cps^2 and settles dead-on
    for (int i = 0; i < 50; ++i) h.step(0x000FU, kHalfRev);
    CHECK_NEAR(h.od.get_i32(0x6064U, 0U), kHalfRev, 100);
    CHECK_NEAR(h.servo->actual_position(), kHalfRev, 100);

    // 2. Enable first-cycle jump protection: commanding huge step on enable trips 0x8611!
    ServoHarness h2;
    h2.step(0x0006U, 0);
    h2.step(0x0007U, 0);
    h2.step(0x000FU, 5'000'000);  // > 1,048,576 jump threshold!
    CHECK(h2.servo->pds_state() == sim::Cia402State::FaultReactionActive ||
          h2.servo->pds_state() == sim::Cia402State::Fault);
    CHECK_EQ(h2.servo->error_code(), sim::cia402_err::kFollowingError);
}

TEST_CASE("Following error window + timeout trips 0x8611 and Fault Reset recovers") {
    sim::Cia402ServoConfig cfg;
    cfg.max_velocity_cps = 10'000'000.0;        // Cap speed so step creates following error
    cfg.following_error_window = 50'000U;
    cfg.following_error_timeout_ms = 3U;        // Must sustain violation for 3 ms
    ServoHarness h(cfg);
    h.enable_drive(0);

    // Command step of 200,000 counts (exceeds 50k window, speed cap can only move 10k/ms)
    h.step(0x000FU, 200'000);  // 1 ms -> not tripped yet
    CHECK(h.servo->pds_state() == sim::Cia402State::OperationEnabled);
    h.step(0x000FU, 200'000);  // 2 ms -> not tripped yet
    CHECK(h.servo->pds_state() == sim::Cia402State::OperationEnabled);
    h.step(0x000FU, 200'000);  // 3 ms -> TRIPS!
    CHECK(h.servo->pds_state() == sim::Cia402State::FaultReactionActive ||
          h.servo->pds_state() == sim::Cia402State::Fault);
    CHECK_EQ(h.servo->error_code(), sim::cia402_err::kFollowingError);

    // Settle to Fault state
    for (int i = 0; i < 20; ++i) h.step(0x000FU, 200'000);
    CHECK(h.servo->pds_state() == sim::Cia402State::Fault);

    // Rising edge of bit 7 (0x0080) resets Fault -> SwitchOnDisabled
    h.step(0x0000U, h.servo->actual_position());
    h.step(0x0080U, h.servo->actual_position());
    CHECK(h.servo->pds_state() == sim::Cia402State::SwitchOnDisabled);
    CHECK_EQ(h.servo->error_code(), 0U);
}

TEST_CASE("Soft limits, virtual hardware limits (0x60FD), and Z-axis brake release delay") {
    sim::Cia402ServoConfig cfg;
    cfg.soft_limit_min = -100'000;
    cfg.soft_limit_max =  100'000;
    cfg.brake_release_ms = 50.0;
    // This case covers the explicit legacy-clamping simulator mode; the
    // manual-default alarm behavior is tested separately below.
    cfg.fault_on_soft_limit = false;
    ServoHarness h(cfg);
    h.enable_drive(0);

    // enable_drive already ran 1 ms in OperationEnabled; during next 48 ms (total 49 ms), brake stays engaged!
    CHECK(!h.servo->brake_released());
    for (int ms = 1; ms <= 48; ++ms) {
        h.step(0x000FU, ms * 500);
    }
    CHECK(!h.servo->brake_released());
    CHECK_EQ(h.servo->actual_position(), 0);

    // At 50 ms brake releases, subsequent cycles track smoothly!
    h.step(0x000FU, 25'000);
    CHECK(h.servo->brake_released());
    for (int i = 0; i < 15; ++i) h.step(0x000FU, 50'000);
    CHECK_NEAR(h.servo->actual_position(), 50'000, 1000);

    // Command beyond soft_limit_max (100,000) -> clamped to 100,000
    for (int i = 0; i < 20; ++i) h.step(0x000FU, 150'000);
    CHECK_NEAR(h.servo->actual_position(), 100'000, 1000);

    // Positive hardware limit switch -> 0x60FD bit 1 set, motion further in
    // that direction is inhibited, and the manual's ALF2.0 warning (603F
    // 0x5443 / 203F 0x0F20) is reported without a 0x7300 fault.
    h.servo->set_forced_hw_limits(false, true, false);
    h.step(0x000FU, 120'000);
    CHECK((h.servo->digital_inputs() & 0x02U) != 0U);
    CHECK_EQ(h.servo->error_code(), 0U);
    CHECK_EQ(h.servo->warning_code(), sim::cia402_err::kHardwareLimit);
    CHECK((h.servo->statusword() & 0x0080U) != 0U);
    CHECK_EQ(h.od.get_u16(0x603FU, 0U), sim::cia402_err::kHardwareLimit);
    CHECK_EQ(h.od.get_u32(0x203FU, 0U), sim::cia402_err::kManufacturerPosTravelWarning);
}

TEST_CASE("Default soft-limit behavior alarms on actual-position overrun (BRU5135401_04 5.2.2)") {
    sim::Cia402ServoConfig cfg;
    cfg.soft_limit_min = -100'000;
    cfg.soft_limit_max = 100'000;
    ServoHarness h(cfg);
    h.enable_drive(0);
    for (int i = 0; i < 100; ++i) h.step(0x000FU, 180'000);
    CHECK(h.servo->actual_position() > 100'000);
    CHECK(h.servo->pds_state() == sim::Cia402State::FaultReactionActive ||
          h.servo->pds_state() == sim::Cia402State::Fault);
    CHECK_EQ(h.servo->error_code(), sim::cia402_err::kSoftLimitExceed);
}

TEST_CASE("CiA 402 regressions: soft-limit clamp no false 0x8611, extreme int32 jump UBSan, gear+limit scaling, brake engage") {
    // 1. Soft-limit clamping far beyond following_error_window must clamp WITHOUT tripping 0x8611!
    sim::Cia402ServoConfig cfg;
    cfg.soft_limit_min = -100'000;
    cfg.soft_limit_max =  100'000;
    cfg.following_error_window = 50'000U;
    cfg.fault_on_soft_limit = false;
    cfg.brake_engage_ms = 10.0;
    cfg.brake_release_ms = 5.0;
    ServoHarness h(cfg);
    h.enable_drive(0);
    for (int i = 0; i < 6; ++i) h.step(0x000FU, 0);
    CHECK(h.servo->brake_released());
    CHECK((h.servo->statusword() & 0x0010U) != 0U);  // Bit 4: Voltage Enabled

    // Smoothly ramp past soft_limit_max (100,000) up to 500,000 (> soft_limit_max + following_error_window):
    // must clamp cleanly to 100,000 with NO false 0x8611 following error fault!
    for (int i = 1; i <= 25; ++i) h.step(0x000FU, i * 20'000);
    CHECK_EQ(h.servo->error_code(), 0U);
    CHECK(h.servo->pds_state() == sim::Cia402State::OperationEnabled);
    CHECK_NEAR(h.servo->actual_position(), 100'000, 100);

    // Disable operation triggers 10ms brake engage delay before entering SwitchedOn!
    for (int i = 0; i < 9; ++i) h.step(0x0007U, 100'000);
    CHECK(h.servo->pds_state() == sim::Cia402State::OperationEnabled);
    h.step(0x0007U, 100'000);
    CHECK(h.servo->pds_state() == sim::Cia402State::SwitchedOn);
    CHECK(!h.servo->brake_released());

    // 2. Extreme int32 jump (+2e9 vs -2e9) on enable must fault 0x8611 with ZERO signed-overflow UB!
    sim::Cia402ServoConfig cfg2;
    cfg2.initial_position = -2'000'000'000;
    cfg2.enable_soft_limits = false;
    cfg2.enable_hw_limits = false;
    ServoHarness h2(cfg2);
    h2.step(0x0006U, 0);
    h2.step(0x0007U, 0);
    h2.step(0x000FU, 2'000'000'000);
    CHECK_EQ(h2.servo->error_code(), sim::cia402_err::kFollowingError);
    CHECK_EQ(h2.servo->following_error(), 2147483647);

    // 3. Gear ratio 10:1 keeps soft limits consistent in user units!
    sim::Cia402ServoConfig cfg3;
    cfg3.gear_motor_revs = 10U;
    cfg3.gear_shaft_revs = 1U;
    cfg3.soft_limit_min = -50'000;
    cfg3.soft_limit_max =  50'000;
    cfg3.following_error_window = 200'000U;
    ServoHarness h3(cfg3);
    h3.enable_drive(0);
    for (int i = 0; i < 30; ++i) h3.step(0x000FU, 40'000);
    CHECK_EQ(h3.servo->error_code(), 0U);
    CHECK_NEAR(h3.od.get_i32(0x6064U, 0U), 40'000, 100);
    CHECK_NEAR(h3.servo->actual_position(), 40'000, 100);
}

TEST_CASE("CiA 402 6502h CSP bit 7, 1C32/1C33 sync objects, 2013:6 C13.05, and 203Fh fault code") {
    ServoHarness h;
    // IEC 61800-7-201 / CiA 402-2: 6502h uses bit (mode - 1), so CSP (mode 8) is bit 7 (0x80).
    CHECK_EQ(h.od.get_u32(0x6502U, 0U), 0x00000080U);
    CHECK_EQ(h.od.get_u16(0x1C32U, 1U), 2U);
    CHECK_EQ(h.od.get_u32(0x1C32U, 2U), 1'000'000U);
    CHECK_EQ(h.od.get_u16(0x1C32U, 4U), 0x0004U);
    CHECK_EQ(h.od.get_u16(0x1C33U, 1U), 2U);
    CHECK_EQ(h.od.get_u16(0x1C33U, 4U), 0x0004U);
    CHECK_EQ(h.od.get_u16(0x2013U, 6U), 1U);
    CHECK_EQ(h.od.get_u8(0x2013U, 0U), 19U);
    CHECK(h.od.find_entry(0x2013U, 19U) != nullptr);
    CHECK_EQ(h.od.find_entry(0x203FU, 0U)->data.size(), 4U);
    CHECK_EQ(h.od.get_u32(0x203FU, 0U), 0U);
    for (uint8_t i = 1U; i <= 19U; ++i) {
        const auto* entry = h.od.find_entry(0x2013U, i);
        REQUIRE(entry != nullptr);
        const bool rw = i == 2U || i == 3U || i == 4U || i == 6U || i == 7U ||
                        i == 8U || i == 9U || i == 17U || i == 18U;
        CHECK(entry->access == (rw ? sim::OdAccess::RW : sim::OdAccess::RO));
    }
    CHECK_EQ(h.od.get_u16(0x2013U, 3U), 8U);
    CHECK_EQ(h.od.get_u16(0x2013U, 7U), 3000U);
    CHECK_EQ(h.od.get_u16(0x2013U, 8U), 5U);
    CHECK_EQ(h.od.get_u16(0x2013U, 17U), 1U);
    CHECK_EQ(h.od.get_u16(0x2013U, 18U), 5U);

    auto* c1305 = h.od.find_entry(0x2013U, 6U);
    REQUIRE(c1305 != nullptr && c1305->on_write);
    const std::array<uint8_t, 2> sync2{2U, 0U};
    const std::array<uint8_t, 2> vendor_sync{0U, 0U};
    const std::array<uint8_t, 2> invalid_sync{3U, 0U};
    CHECK_EQ(c1305->on_write(sync2), 0U);
    CHECK_EQ(c1305->on_write(vendor_sync), 0U);  // 0 is legal vendor mode
    CHECK_EQ(c1305->on_write(invalid_sync), sim::sdo_abort::kValueRangeExceeded);

    // Fault code is mirrored into both 603Fh and 203Fh.
    h.enable_drive(0);
    h.servo->inject_fault(sim::cia402_err::kExternalFault);
    h.step(0x000FU, 0);
    CHECK_EQ(h.od.get_u16(0x603FU, 0U), sim::cia402_err::kExternalFault);
    CHECK_EQ(h.od.find_entry(0x203FU, 0U)->data.size(), 4U);  // UDINT, not 16-bit
    // No manufacturer low-word mapping was specified for the generic injected
    // external fault; keep 203F zero rather than mirroring 603F.
    CHECK_EQ(h.od.get_u32(0x203FU, 0U), 0U);
}

int main() {
    return simucat::test::run_all_tests("test_cia402_servo");
}
