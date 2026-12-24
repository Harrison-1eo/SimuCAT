#include "simucat/sim/cia402_servo.hpp"

#include <algorithm>
#include <cmath>
#include <sstream>

namespace simucat::sim {

namespace {

[[nodiscard]] int32_t clamp_i32(double v) noexcept {
    if (std::isnan(v)) return 0;
    return static_cast<int32_t>(std::clamp(v, -2147483648.0, 2147483647.0));
}

}  // namespace

const char* cia402_state_name(Cia402State st) noexcept {
    switch (st) {
        case Cia402State::NotReadyToSwitchOn:  return "NotReadyToSwitchOn";
        case Cia402State::SwitchOnDisabled:    return "SwitchOnDisabled";
        case Cia402State::ReadyToSwitchOn:     return "ReadyToSwitchOn";
        case Cia402State::SwitchedOn:          return "SwitchedOn";
        case Cia402State::OperationEnabled:    return "OperationEnabled";
        case Cia402State::QuickStopActive:     return "QuickStopActive";
        case Cia402State::FaultReactionActive: return "FaultReactionActive";
        case Cia402State::Fault:               return "Fault";
    }
    return "Unknown";
}

Cia402ServoDevice::Cia402ServoDevice(Cia402ServoConfig cfg)
    : cfg_(std::move(cfg)),
      brake_released_(cfg_.brake_release_ms <= 0.0) {
    pos_counts_ = static_cast<double>(cfg_.initial_position) * compute_position_scale();
}

int32_t Cia402ServoDevice::actual_position() const noexcept {
    return clamp_i32(pos_counts_ / compute_position_scale());
}

int32_t Cia402ServoDevice::actual_velocity() const noexcept {
    return clamp_i32(vel_cps_ / compute_position_scale());
}

int32_t Cia402ServoDevice::following_error() const noexcept {
    return clamp_i32(static_cast<double>(following_error_) / compute_position_scale());
}

double Cia402ServoDevice::compute_position_scale() const noexcept {
    // LXM18ME: motor_position = load_position * gear ratio (6091h).
    // The real drive has no 6092h feed-constant object.
    const double gear = static_cast<double>(std::max<uint32_t>(1U, cfg_.gear_motor_revs)) /
                        static_cast<double>(std::max<uint32_t>(1U, cfg_.gear_shaft_revs));
    return gear;
}

void Cia402ServoDevice::on_init(DeviceContext& ctx) {
    state_ = Cia402State::SwitchOnDisabled;
    error_code_ = cia402_err::kNoError;
    const double scale = compute_position_scale();
    pos_counts_ = static_cast<double>(cfg_.initial_position) * scale;
    vel_cps_ = 0.0;
    following_error_ = 0;
    following_error_warning_ = false;
    brake_released_ = (cfg_.brake_release_ms <= 0.0);
    brake_engaging_ = false;
    brake_timer_ms_ = 0.0;
    following_err_timer_ms_ = 0.0;
    statusword_ = compute_statusword();

    if (ctx.od) {
        if (ctx.esi) {
            ctx.od->load_esi_device(*ctx.esi);
        }
        populate_object_dictionary(*ctx.od);
        ctx.od->set_u16(0x6041U, 0U, statusword_);
        ctx.od->set_i32(0x6064U, 0U, cfg_.initial_position);
        ctx.od->set_i32(0x607AU, 0U, cfg_.initial_position);
        ctx.od->rebuild_pdo_maps();
    }
    if (ctx.od && !ctx.tx_pdo.empty()) {
        ctx.od->pack_tx_pdo(ctx.tx_pdo);
    }
}

void Cia402ServoDevice::populate_object_dictionary(CoeObjectDict& od) {
    // CoE Mandatory Identity & Device Information (values follow the official
    // LXM18ME V001 ESI where a value is device-specific).
    od.add_u32(0x1000U, 0U, "Device Type", 0x00020192U, OdAccess::RO);
    od.add_u8(0x1001U, 0U, "Error Register", 0U, OdAccess::RO);
    od.add_string(0x1008U, 0U, "Manufacturer Device Name", "LXM18ME-DRIVER", OdAccess::RO);
    od.add_string(0x1009U, 0U, "Manufacturer Hardware Version", "V001", OdAccess::RO);
    od.add_string(0x100AU, 0U, "Manufacturer Software Version", "V512", OdAccess::RO);

    od.ensure_object(0x1018U, "Identity Object", 9U, coe_type::kUint32);
    od.add_u8(0x1018U, 0U, "Number of Entries", 4U, OdAccess::RO);
    od.add_u32(0x1018U, 1U, "Vendor ID", cfg_.vendor_id, OdAccess::RO);
    od.add_u32(0x1018U, 2U, "Product Code", cfg_.product_code, OdAccess::RO);
    od.add_u32(0x1018U, 3U, "Revision Number", cfg_.revision_no, OdAccess::RO);
    od.add_u32(0x1018U, 4U, "Serial Number", cfg_.serial_no, OdAccess::RO);

    // SyncManager Communication Type (0x1C00)
    od.add_u8(0x1C00U, 0U, "Number of used SM channels", 4U, OdAccess::RO);
    od.add_u8(0x1C00U, 1U, "SM0 Type", 1U, OdAccess::RO);
    od.add_u8(0x1C00U, 2U, "SM1 Type", 2U, OdAccess::RO);
    od.add_u8(0x1C00U, 3U, "SM2 Type", 3U, OdAccess::RO);
    od.add_u8(0x1C00U, 4U, "SM3 Type", 4U, OdAccess::RO);

    auto add_mapping = [&od](uint16_t index, const char* name, uint8_t count,
                             bool writable, std::initializer_list<uint32_t> values) {
        od.add_u8(index, 0U, "Number of Entries", count,
                  writable ? OdAccess::RW_PreOp : OdAccess::RO);
        uint8_t sub = 1U;
        for (const uint32_t value : values) {
            od.add_u32(index, sub++, name, value,
                       writable ? OdAccess::RW_PreOp : OdAccess::RO);
        }
    };

    // Reference-fixture variable/default PDO mappings for the LXM18ME profile.
    add_mapping(0x1600U, "RxPDO Mapping 1", 3U, true,
                {0x60400010U, 0x607A0020U, 0x60B80010U});
    add_mapping(0x1A00U, "TxPDO Mapping 1", 7U, true,
                {0x60410010U, 0x60640020U, 0x60B90010U, 0x60BA0020U,
                 0x60BC0020U, 0x603F0010U, 0x60FD0020U});
    add_mapping(0x1701U, "Fixed RxPDO 1", 4U, false,
                {0x60400010U, 0x607A0020U, 0x60B80010U, 0x60FE0120U});
    add_mapping(0x1702U, "Fixed RxPDO 2", 7U, false,
                {0x60400010U, 0x607A0020U, 0x60FF0020U, 0x60710010U,
                 0x60600008U, 0x60B80010U, 0x607F0020U});
    add_mapping(0x1703U, "Fixed RxPDO 3", 7U, false,
                {0x60400010U, 0x607A0020U, 0x60FF0020U, 0x60600008U,
                 0x60B80010U, 0x60E00010U, 0x60E10010U});
    add_mapping(0x1704U, "Fixed RxPDO 4", 9U, false,
                {0x60400010U, 0x607A0020U, 0x60FF0020U, 0x60710010U,
                 0x60600008U, 0x60B80010U, 0x607F0020U, 0x60E00010U,
                 0x60E10010U});
    add_mapping(0x1705U, "Fixed RxPDO 5", 8U, false,
                {0x60400010U, 0x607A0020U, 0x60FF0020U, 0x60600008U,
                 0x60B80010U, 0x60E00010U, 0x60E10010U, 0x60B20010U});
    add_mapping(0x1B01U, "Fixed TxPDO 1", 9U, false,
                {0x603F0010U, 0x60410010U, 0x60640020U, 0x60770010U,
                 0x60F40020U, 0x60B90010U, 0x60BA0020U, 0x60BC0020U, 0x60FD0020U});
    add_mapping(0x1B02U, "Fixed TxPDO 2", 9U, false,
                {0x603F0010U, 0x60410010U, 0x60640020U, 0x60770010U,
                 0x60610008U, 0x60B90010U, 0x60BA0020U, 0x60BC0020U, 0x60FD0020U});
    add_mapping(0x1B03U, "Fixed TxPDO 3", 10U, false,
                {0x603F0010U, 0x60410010U, 0x60640020U, 0x60770010U,
                 0x60F40020U, 0x60610008U, 0x60B90010U, 0x60BA0020U,
                 0x60BC0020U, 0x60FD0020U});
    add_mapping(0x1B04U, "Fixed TxPDO 4", 10U, false,
                {0x603F0010U, 0x60410010U, 0x60640020U, 0x60770010U,
                 0x60610008U, 0x60F40020U, 0x60B90010U, 0x60BA0020U,
                 0x60BC0020U, 0x606C0020U});

    // Factory PDO assignment of the real drive.
    od.add_u8(0x1C12U, 0U, "Number of Assigned RxPDOs", 1U, OdAccess::RW_PreOp);
    od.add_u16(0x1C12U, 1U, "RxPDO1", 0x1701U, OdAccess::RW_PreOp);
    od.add_u8(0x1C13U, 0U, "Number of Assigned TxPDOs", 1U, OdAccess::RW_PreOp);
    od.add_u16(0x1C13U, 1U, "TxPDO1", 0x1B01U, OdAccess::RW_PreOp);

    // SyncManager 2/3 Synchronization Parameters (ETG.1020 1C32h/1C33h), matching
    // real LXM18ME hardware (sync mode 2 = DC SYNC0, supported mask 0x0004).
    auto add_sm_sync = [&od](uint16_t idx, const char* obj_name) {
        od.ensure_object(idx, obj_name, 9U, coe_type::kUint16);
        od.add_u8(idx, 0U, "Number of Entries", 4U, OdAccess::RO);
        od.add_u16(idx, 1U, "Sync type", 2U, OdAccess::RW_PreOp);
        od.add_u32(idx, 2U, "Cycle time", 1'000'000U, OdAccess::RW_PreOp);
        od.add_u32(idx, 3U, "Shift time", 0U, OdAccess::RO);
        od.add_u16(idx, 4U, "Sync types supported", 0x0004U, OdAccess::RO);
        if (auto* e = od.find_entry(idx, 1U)) {
            e->on_write = [](std::span<const uint8_t> data) -> uint32_t {
                if (data.size() != 2U) return sdo_abort::kDataTypeLengthMismatch;
                const uint16_t mode = proto::read_u16_le(data.data());
                return (mode == 0U || mode == 1U || mode == 2U)
                           ? 0U
                           : sdo_abort::kValueRangeExceeded;
            };
        }
    };
    add_sm_sync(0x1C32U, "SM2 output synchronization");
    add_sm_sync(0x1C33U, "SM3 input synchronization");

    // Lexium 18ME manufacturer objects observed on real hardware:
    // - 2013h:06 (C13.05): EtherCAT sync tolerance (1 = strict <1us, 2 = relaxed >1us)
    // - 203Fh:00: manufacturer error code (uint16 on real firmware)
    od.ensure_object(0x2013U, "Communication sync parameters", 9U, coe_type::kUint16);
    od.add_u8(0x2013U, 0U, "Number of Entries", 6U, OdAccess::RO);
    od.add_u16(0x2013U, 6U, "C13.05 Sync setting", 1U, OdAccess::RW);
    if (auto* e = od.find_entry(0x2013U, 6U)) {
        e->on_write = [](std::span<const uint8_t> data) -> uint32_t {
            if (data.size() != 2U) return sdo_abort::kDataTypeLengthMismatch;
            const uint16_t val = proto::read_u16_le(data.data());
            return (val == 1U || val == 2U) ? 0U : sdo_abort::kValueRangeExceeded;
        };
    }
    od.add_u16(0x203FU, 0U, "Manufacturer error code", 0U, OdAccess::RO, false, true);

    // CiA 402 motion/control objects.
    od.add_u16(0x603FU, 0U, "Error Code", 0U, OdAccess::RO, false, true);
    od.add_u16(0x6040U, 0U, "Controlword", 0U, OdAccess::RW, true, false);
    od.add_u16(0x6041U, 0U, "Statusword", statusword_, OdAccess::RO, false, true);
    od.add_i16(0x605AU, 0U, "Quick Stop Option Code", 2, OdAccess::RW);
    od.add_i16(0x605EU, 0U, "Fault Reaction Option Code", 2, OdAccess::RW);
    od.add_i8(0x6060U, 0U, "Modes of Operation", 8, OdAccess::RW, true, false);
    auto validate_option = [](std::span<const uint8_t> data, bool quick_stop) -> uint32_t {
        if (data.size() != 2U) return sdo_abort::kDataTypeLengthMismatch;
        const int16_t code = static_cast<int16_t>(proto::read_u16_le(data.data()));
        // Phase 1 implements only option 2 (ramp down on 6085h and then
        // disable the drive).  Do not advertise or accept other option codes
        // whose state transitions/ramps are not implemented.
        const bool ok = quick_stop ? (code == 2) : (code == 2);
        return ok ? 0U : sdo_abort::kValueRangeExceeded;
    };
    if (auto* e = od.find_entry(0x605AU, 0U)) {
        e->on_write = [validate_option](std::span<const uint8_t> data) { return validate_option(data, true); };
    }
    if (auto* e = od.find_entry(0x605EU, 0U)) {
        e->on_write = [validate_option](std::span<const uint8_t> data) { return validate_option(data, false); };
    }
    od.add_i8(0x6061U, 0U, "Modes of Operation Display", 8, OdAccess::RO, false, true);
    od.add_i32(0x6064U, 0U, "Position actual value", cfg_.initial_position, OdAccess::RO, false, true);
    od.add_u32(0x6065U, 0U, "Following error window", cfg_.following_error_window, OdAccess::RW);
    od.add_u16(0x6066U, 0U, "Following error time out", cfg_.following_error_timeout_ms, OdAccess::RW);
    od.add_i32(0x606CU, 0U, "Velocity actual value", 0, OdAccess::RO, false, true);
    od.add_i16(0x6071U, 0U, "Target torque", 0, OdAccess::RW, true, false);
    od.add_i16(0x6077U, 0U, "Torque actual value", 0, OdAccess::RO, false, true);
    od.add_i32(0x607AU, 0U, "Target position", cfg_.initial_position, OdAccess::RW, true, false);

    od.ensure_object(0x607DU, "Software position limit", 9U, coe_type::kInt32);
    od.add_u8(0x607DU, 0U, "Number of Entries", 2U, OdAccess::RO);
    od.add_i32(0x607DU, 1U, "Min position limit", cfg_.soft_limit_min, OdAccess::RW);
    od.add_i32(0x607DU, 2U, "Max position limit", cfg_.soft_limit_max, OdAccess::RW);

    od.add_u32(0x607FU, 0U, "Max profile velocity",
               static_cast<uint32_t>(std::clamp(cfg_.max_velocity_cps, 0.0, 4294967295.0)),
               OdAccess::RW, true, false);
    od.add_u32(0x6085U, 0U, "Quick stop deceleration",
               static_cast<uint32_t>(std::clamp(cfg_.quick_stop_decel_cps2, 1.0, 4294967295.0)),
               OdAccess::RW);
    for (const uint16_t idx : std::array<uint16_t, 2>{0x607FU, 0x6085U}) {
        if (auto* e = od.find_entry(idx, 0U)) {
            e->on_write = [](std::span<const uint8_t> data) -> uint32_t {
                if (data.size() != 4U) return sdo_abort::kDataTypeLengthMismatch;
                return proto::read_u32_le(data.data()) == 0U ? sdo_abort::kValueRangeExceeded : 0U;
            };
        }
    }

    // LXM18ME exposes gear ratio read-only (no 6092 feed constant / no 60C2).
    od.ensure_object(0x6091U, "Gear ratio", 8U, coe_type::kUint32);
    od.add_u8(0x6091U, 0U, "Number of Entries", 2U, OdAccess::RO);
    od.add_u32(0x6091U, 1U, "Motor revolutions", cfg_.gear_motor_revs, OdAccess::RO);
    od.add_u32(0x6091U, 2U, "Shaft revolutions", cfg_.gear_shaft_revs, OdAccess::RO);

    od.add_i16(0x60B2U, 0U, "Torque offset", 0, OdAccess::RW, true, false);
    od.add_u16(0x60B8U, 0U, "Touch probe function", 0U, OdAccess::RW, true, false);
    od.add_u16(0x60B9U, 0U, "Touch probe status", 0U, OdAccess::RO, false, true);
    od.add_i32(0x60BAU, 0U, "Touch probe pos1 pos value", 0, OdAccess::RO, false, true);
    od.add_i32(0x60BCU, 0U, "Touch probe pos2 pos value", 0, OdAccess::RO, false, true);
    od.add_u16(0x60E0U, 0U, "Positive torque limit value", 3000U, OdAccess::RW, true, false);
    od.add_u16(0x60E1U, 0U, "Negative torque limit value", 3000U, OdAccess::RW, true, false);
    od.add_u32(0x60FEU, 1U, "Physical outputs", 0U, OdAccess::RW, true, false);

    od.add_i32(0x60F4U, 0U, "Following error actual value", 0, OdAccess::RO, false, true);
    od.add_u32(0x60FDU, 0U, "Digital inputs", 0U, OdAccess::RO, false, true);
    od.add_i32(0x60FFU, 0U, "Target velocity", 0, OdAccess::RW, true, false);
    // IEC 61800-7-201 / CiA 402-2 6502h: bit (mode - 1), so mode 8 (CSP) is bit 7 (0x80).
    od.add_u32(0x6502U, 0U, "Supported drive modes", 0x00000080U, OdAccess::RO);

    // SDO mode writes must fail for unsupported modes.  PDO writes to 6060 are
    // ignored by the cycle logic, matching the LXM18ME manual (mode unchanged).
    if (auto* mode_entry = od.find_entry(0x6060U, 0U)) {
        mode_entry->on_write = [](std::span<const uint8_t> data) -> uint32_t {
            if (data.size() != 1U) return sdo_abort::kDataTypeLengthMismatch;
            return (data[0] == 8U) ? 0U : sdo_abort::kValueRangeExceeded;
        };
    }
}

void Cia402ServoDevice::on_al_state_change(AlState /*old_state*/, AlState new_state) {
    al_state_ = new_state;
    if (new_state != AlState::Op) {
        // Losing OP must not teleport the axis to zero speed. Keep a
        // QuickStopActive trajectory so following cycles decelerate, then
        // apply the configured brake-engagement delay.
        if (state_ == Cia402State::OperationEnabled) {
            state_ = Cia402State::QuickStopActive;
            brake_engaging_ = false;
        } else if (state_ == Cia402State::SwitchedOn) {
            state_ = Cia402State::SwitchOnDisabled;
            vel_cps_ = 0.0;
            brake_engaging_ = false;
            brake_released_ = (cfg_.brake_release_ms <= 0.0);
        }
        statusword_ = compute_statusword();
    }
}

void Cia402ServoDevice::trigger_fault(uint16_t code) noexcept {
    error_code_ = code;
    if (state_ != Cia402State::Fault && state_ != Cia402State::FaultReactionActive) {
        state_ = Cia402State::FaultReactionActive;
    }
}

void Cia402ServoDevice::set_forced_hw_limits(bool neg_active, bool pos_active, bool home_active) noexcept {
    forced_neg_limit_ = neg_active;
    forced_pos_limit_ = pos_active;
    forced_home_switch_ = home_active;
}

void Cia402ServoDevice::inject_fault(uint16_t error_code) noexcept {
    trigger_fault(error_code);
}

uint16_t Cia402ServoDevice::compute_statusword() const noexcept {
    // Remote (9) and voltage enabled (4) are always available on the
    // simulated drive.  Target-reached (10) and drive-follows-command (12)
    // are derived from the actual CSP state below, never asserted blindly.
    uint16_t sw = static_cast<uint16_t>(0x0200U | 0x0010U);
    switch (state_) {
        case Cia402State::NotReadyToSwitchOn:
            sw |= 0x0000U;
            break;
        case Cia402State::SwitchOnDisabled:
            sw |= 0x0040U;
            break;
        case Cia402State::ReadyToSwitchOn:
            sw |= 0x0021U;
            break;
        case Cia402State::SwitchedOn:
            sw |= 0x0023U;
            break;
        case Cia402State::OperationEnabled:
            sw |= 0x0027U;
            break;
        case Cia402State::QuickStopActive:
            sw |= 0x0007U;
            break;
        case Cia402State::FaultReactionActive:
            sw |= 0x000FU;
            break;
        case Cia402State::Fault:
            sw |= 0x0008U;
            break;
    }

    if (state_ == Cia402State::OperationEnabled) {
        if (!following_error_warning_ && !brake_engaging_) {
            sw |= 0x1000U;  // Bit 12: drive follows command
        }
        const double motor_window = static_cast<double>(cfg_.following_error_window) *
                                    compute_position_scale();
        const double abs_ferr = std::abs(static_cast<double>(following_error_));
        const bool in_window = cfg_.following_error_window == 0U
                                   ? abs_ferr == 0.0
                                   : abs_ferr <= motor_window;
        if (brake_released_ && !brake_engaging_ && in_window &&
            std::abs(vel_cps_) <= 1.0) {
            sw |= 0x0400U;  // Bit 10: target reached / standstill in window
        }
    }
    if (cfg_.enable_soft_limits && cfg_.soft_limit_min < cfg_.soft_limit_max &&
        (pos_counts_ <= static_cast<double>(cfg_.soft_limit_min) * compute_position_scale() ||
         pos_counts_ >= static_cast<double>(cfg_.soft_limit_max) * compute_position_scale())) {
        sw |= 0x0800U;  // Bit 11: internal software limit reached
    }
    if (error_code_ == cia402_err::kFollowingError || following_error_warning_) {
        sw |= 0x2000U;  // Bit 13: following error flag in CSP
    }
    return sw;
}

void Cia402ServoDevice::update_deceleration(double decel_cps2, double dt_sec) {
    if (dt_sec <= 0.0) return;
    const double max_dv = std::max(1.0, decel_cps2) * dt_sec;
    if (std::abs(vel_cps_) <= max_dv) {
        vel_cps_ = 0.0;
    } else if (vel_cps_ > 0.0) {
        vel_cps_ -= max_dv;
    } else {
        vel_cps_ += max_dv;
    }
    pos_counts_ += vel_cps_ * dt_sec;
}

bool Cia402ServoDevice::finish_stop_with_brake(Cia402State next_state, double dt_sec) {
    vel_cps_ = 0.0;
    if (cfg_.brake_engage_ms > 0.0 && brake_released_) {
        if (!brake_engaging_) {
            brake_engaging_ = true;
            brake_timer_ms_ = 0.0;
        }
        brake_timer_ms_ += dt_sec * 1000.0;
        if (brake_timer_ms_ < cfg_.brake_engage_ms) return false;
        brake_engaging_ = false;
        brake_released_ = false;
    } else {
        brake_released_ = (cfg_.brake_release_ms <= 0.0);
    }
    state_ = next_state;
    return true;
}

void Cia402ServoDevice::update_pds_state_machine(uint16_t cw, double dt_sec) {
    const bool bit_switch_on    = (cw & 0x0001U) != 0U;
    const bool bit_enable_volt  = (cw & 0x0002U) != 0U;
    const bool bit_quick_stop_n = (cw & 0x0004U) != 0U;  // active low
    const bool bit_enable_op    = (cw & 0x0008U) != 0U;
    const bool bit_fault_reset  = (cw & 0x0080U) != 0U;
    const bool fault_reset_edge = bit_fault_reset && ((last_controlword_ & 0x0080U) == 0U);
    last_controlword_ = cw;

    just_entered_op_enabled_ = false;

    switch (state_) {
        case Cia402State::NotReadyToSwitchOn:
            state_ = Cia402State::SwitchOnDisabled;
            break;

        case Cia402State::SwitchOnDisabled:
            // Shutdown: 0xxx x110 (fault_reset=0, enable_volt=1, quick_stop_n=1, switch_on=0)
            if (!bit_fault_reset && bit_enable_volt && bit_quick_stop_n && !bit_switch_on) {
                state_ = Cia402State::ReadyToSwitchOn;
            }
            break;

        case Cia402State::ReadyToSwitchOn:
            if (!bit_enable_volt || !bit_quick_stop_n) {
                state_ = Cia402State::SwitchOnDisabled;
            } else if (!bit_fault_reset && bit_switch_on) {
                state_ = Cia402State::SwitchedOn;
            }
            break;

        case Cia402State::SwitchedOn:
            if (!bit_enable_volt || !bit_quick_stop_n) {
                state_ = Cia402State::SwitchOnDisabled;
            } else if (!bit_switch_on) {
                state_ = Cia402State::ReadyToSwitchOn;
            } else if (!bit_fault_reset && bit_enable_op) {
                state_ = Cia402State::OperationEnabled;
                just_entered_op_enabled_ = true;
                has_prev_target_ = false;
                following_err_timer_ms_ = 0.0;
                brake_engaging_ = false;
                if (cfg_.brake_release_ms > 0.0) {
                    brake_released_ = false;
                    brake_timer_ms_ = 0.0;
                } else {
                    brake_released_ = true;
                }
            }
            break;

        case Cia402State::OperationEnabled:
            if (!bit_enable_volt) {
                state_ = Cia402State::SwitchOnDisabled;
                brake_engaging_ = false;
                brake_released_ = (cfg_.brake_release_ms <= 0.0);
                vel_cps_ = 0.0;
            } else if (!bit_quick_stop_n) {
                state_ = Cia402State::QuickStopActive;
                brake_engaging_ = false;
                update_deceleration(cfg_.quick_stop_decel_cps2, dt_sec);
                if (std::abs(vel_cps_) <= 1e-3) {
                    vel_cps_ = 0.0;
                    if (quick_stop_option_ != 5 && quick_stop_option_ != 6 && quick_stop_option_ != 7) {
                        (void)finish_stop_with_brake(Cia402State::SwitchOnDisabled, dt_sec);
                    }
                }
            } else if (!bit_switch_on || !bit_enable_op) {
                // If holding brake engage delay is configured, decelerate and hold torque until brake engages
                if (cfg_.brake_engage_ms > 0.0 && brake_released_) {
                    if (!brake_engaging_) {
                        brake_engaging_ = true;
                        brake_timer_ms_ = 0.0;
                    }
                    update_deceleration(cfg_.quick_stop_decel_cps2, dt_sec);
                    brake_timer_ms_ += dt_sec * 1000.0;
                    if (brake_timer_ms_ >= cfg_.brake_engage_ms) {
                        brake_engaging_ = false;
                        brake_released_ = false;
                        vel_cps_ = 0.0;
                        state_ = !bit_switch_on ? Cia402State::ReadyToSwitchOn : Cia402State::SwitchedOn;
                    }
                } else {
                    state_ = !bit_switch_on ? Cia402State::ReadyToSwitchOn : Cia402State::SwitchedOn;
                    brake_released_ = (cfg_.brake_release_ms <= 0.0);
                    vel_cps_ = 0.0;
                }
            } else {
                brake_engaging_ = false;
            }
            break;

    // A quick stop request (bit 2 low) may be released early: CiA 402
    // transition 16 returns QSA to OperationEnabled when enable operation is
    // commanded again.  Otherwise option 2 ramps to zero and disables the
    // drive after the configured brake delay.
    case Cia402State::QuickStopActive:
        if (!bit_enable_volt) {
            state_ = Cia402State::SwitchOnDisabled;
            vel_cps_ = 0.0;
            brake_released_ = (cfg_.brake_release_ms <= 0.0);
        } else if (bit_quick_stop_n && bit_switch_on && bit_enable_op) {
            state_ = Cia402State::OperationEnabled;
            just_entered_op_enabled_ = true;
            has_prev_target_ = false;
            following_err_timer_ms_ = 0.0;
            brake_engaging_ = false;
        } else {
            update_deceleration(cfg_.quick_stop_decel_cps2, dt_sec);
            if (std::abs(vel_cps_) <= 1e-3) {
                vel_cps_ = 0.0;
                (void)finish_stop_with_brake(Cia402State::SwitchOnDisabled, dt_sec);
            }
        }
        break;

        case Cia402State::FaultReactionActive:
            update_deceleration(cfg_.quick_stop_decel_cps2, dt_sec);
            if (std::abs(vel_cps_) <= 1e-3) {
                (void)finish_stop_with_brake(Cia402State::Fault, dt_sec);
            }
            break;

        case Cia402State::Fault:
            vel_cps_ = 0.0;
            if (fault_reset_edge) {
                error_code_ = cia402_err::kNoError;
                following_error_warning_ = false;
                following_err_timer_ms_ = 0.0;
                state_ = Cia402State::SwitchOnDisabled;
            }
            break;
    }
}

void Cia402ServoDevice::update_csp_physics(double motor_target, double scale, double dt_sec) {
    if (dt_sec <= 0.0 || brake_engaging_) return;

    const double motor_jump_thresh = static_cast<double>(cfg_.enable_jump_threshold) * scale;
    const double motor_ferr_window = static_cast<double>(cfg_.following_error_window) * scale;
    const double motor_soft_min = static_cast<double>(cfg_.soft_limit_min) * scale;
    const double motor_soft_max = static_cast<double>(cfg_.soft_limit_max) * scale;

    // 1. First-cycle enable jump protection: reject dangerous command step on enable!
    if (just_entered_op_enabled_) {
        const double jump = std::abs(motor_target - pos_counts_);
        if (jump > motor_jump_thresh) {
            following_error_ = clamp_i32(motor_target - pos_counts_);
            following_error_warning_ = true;
            trigger_fault(cia402_err::kEnableJumpError);
            return;
        }
    }

    // 2. Z-axis / vertical holding brake release delay. The commanded
    // position error is still monitored while the brake is physically holding
    // the axis; a release delay must not mask an unsafe motion request.
    if (!brake_released_) {
        brake_timer_ms_ += dt_sec * 1000.0;
        vel_cps_ = 0.0;
        const double ferr = motor_target - pos_counts_;
        following_error_ = clamp_i32(ferr);
        if (cfg_.following_error_window > 0U && std::abs(ferr) > motor_ferr_window) {
            following_error_warning_ = true;
            following_err_timer_ms_ += dt_sec * 1000.0;
            if (following_err_timer_ms_ >= static_cast<double>(cfg_.following_error_timeout_ms)) {
                trigger_fault(cia402_err::kFollowingError);
                return;
            }
        } else {
            following_error_warning_ = false;
            following_err_timer_ms_ = 0.0;
        }
        if (brake_timer_ms_ >= cfg_.brake_release_ms) {
            brake_released_ = true;
        }
        return;
    }

    // 3. Soft limits (0x607D, scaled consistently with gear ratio & feed constant)
    double clamped_target = motor_target;
    if (cfg_.enable_soft_limits && cfg_.soft_limit_min < cfg_.soft_limit_max) {
        if (clamped_target < motor_soft_min || clamped_target > motor_soft_max) {
            if (cfg_.fault_on_soft_limit) {
                trigger_fault(cia402_err::kSoftLimitExceed);
                return;
            }
            clamped_target = std::clamp(clamped_target, motor_soft_min, motor_soft_max);
        }
    }

    // 4. Virtual hardware limit switches (0x60FD)
    const double motor_hw_neg = static_cast<double>(cfg_.hw_limit_neg) * scale;
    const double motor_hw_pos = static_cast<double>(cfg_.hw_limit_pos) * scale;
    const bool neg_lim = forced_neg_limit_ || (cfg_.enable_hw_limits && pos_counts_ <= motor_hw_neg);
    const bool pos_lim = forced_pos_limit_ || (cfg_.enable_hw_limits && pos_counts_ >= motor_hw_pos);
    if ((neg_lim && motor_target < pos_counts_) || (pos_lim && motor_target > pos_counts_)) {
        trigger_fault(cia402_err::kHardwareLimit);
        return;
    }

    // 5. Velocity & acceleration limited CSP servo loop (velocity feedforward + relative stopping-distance damping)
    const double err = clamped_target - pos_counts_;
    const double abs_err = std::abs(err);
    const double v_ff = has_prev_target_ ? ((clamped_target - prev_target_counts_) / dt_sec) : 0.0;
    prev_target_counts_ = clamped_target;
    has_prev_target_ = true;

    double v_rel_des = err / dt_sec;
    const double max_dv = cfg_.max_acceleration_cps2 * dt_sec;
    const double one_tick_dist = max_dv * dt_sec;
    if (abs_err > one_tick_dist) {
        // Exact discrete-time deadbeat stopping curve: d = 0.5*a*dt^2*N*(N+1) -> zero overshoot!
        const double v_brake =
            std::sqrt(2.0 * cfg_.max_acceleration_cps2 * abs_err + 0.25 * max_dv * max_dv) - 0.5 * max_dv;
        v_rel_des = std::clamp(v_rel_des, -v_brake, v_brake);
    }
    const double desired_vel = v_ff + v_rel_des;
    const double lim_vel = std::clamp(desired_vel, -cfg_.max_velocity_cps, cfg_.max_velocity_cps);
    const double dv = std::clamp(lim_vel - vel_cps_, -max_dv, max_dv);
    const double prev_vel = vel_cps_;
    vel_cps_ += dv;
    pos_counts_ += vel_cps_ * dt_sec;

    // Torque proxy (proportional to acceleration in 0.1% rated torque units)
    const double accel = (vel_cps_ - prev_vel) / dt_sec;
    torque_actual_ = static_cast<int16_t>(
        std::clamp((accel / std::max(1.0, cfg_.max_acceleration_cps2)) * 1000.0, -3000.0, 3000.0));

    // 6. Following error calculation against active (clamped) target & window/timeout check (0x60F4 / 0x6065 / 0x6066)
    const double ferr = clamped_target - pos_counts_;
    following_error_ = clamp_i32(ferr);

    if (cfg_.following_error_window > 0U && std::abs(ferr) > motor_ferr_window) {
        following_error_warning_ = true;
        following_err_timer_ms_ += dt_sec * 1000.0;
        if (following_err_timer_ms_ >= static_cast<double>(cfg_.following_error_timeout_ms)) {
            trigger_fault(cia402_err::kFollowingError);
        }
    } else {
        following_error_warning_ = false;
        following_err_timer_ms_ = 0.0;
    }
}

void Cia402ServoDevice::on_cycle_step(double dt_sec, DeviceContext& ctx) {
    if (!ctx.od) return;

    // 1. Unpack RxPDO (SM2) into Object Dictionary if in OP
    if (al_state_ == AlState::Op && !ctx.rx_pdo.empty()) {
        ctx.od->unpack_rx_pdo(ctx.rx_pdo);
    }

    // Sync live configurable parameters from OD (allows live SDO tuning!)
    quick_stop_option_ = ctx.od->get_i16(0x605AU, 0U);
    cfg_.following_error_window = ctx.od->get_u32(0x6065U, 0U);
    cfg_.following_error_timeout_ms = ctx.od->get_u16(0x6066U, 0U);
    cfg_.soft_limit_min = ctx.od->get_i32(0x607DU, 1U);
    cfg_.soft_limit_max = ctx.od->get_i32(0x607DU, 2U);
    cfg_.gear_motor_revs = std::max<uint32_t>(1U, ctx.od->get_u32(0x6091U, 1U));
    cfg_.gear_shaft_revs = std::max<uint32_t>(1U, ctx.od->get_u32(0x6091U, 2U));
    const double scale = compute_position_scale();

    const uint32_t max_vel_od = ctx.od->get_u32(0x607FU, 0U);
    cfg_.max_velocity_cps = static_cast<double>(max_vel_od) * scale;
    const uint32_t qstop_od = ctx.od->get_u32(0x6085U, 0U);
    cfg_.quick_stop_decel_cps2 = static_cast<double>(qstop_od) * scale;

    const uint16_t cw = ctx.od->get_u16(0x6040U, 0U);
    const int8_t req_mode = ctx.od->get_i8(0x6060U, 0U);
    if (req_mode == 8) {
        mode_display_ = 8;
    }

    const int32_t raw_target = ctx.od->get_i32(0x607AU, 0U);
    const double motor_target = static_cast<double>(raw_target) * scale;

    // 2. Step CiA 402 state machine (only execute drive commands while EtherCAT is in OP)
    if (al_state_ == AlState::Op) {
        // Unsupported mode or an invalid soft-limit / deceleration
        // configuration is a fail-closed condition for every write path (SDO,
        // PDO, Complete Access, or direct OD mutation).  Do not integrate the
        // normal CSP law; the fault reaction below performs the configured
        // 0x6085 deceleration instead of an unphysical instantaneous stop.
        const bool invalid_mode = (req_mode != 8);
        const bool invalid_soft_limits = cfg_.enable_soft_limits &&
                                         (cfg_.soft_limit_min >= cfg_.soft_limit_max);
        const bool invalid_decel = (qstop_od == 0U);
        update_pds_state_machine(cw, dt_sec);
        if (invalid_mode) {
            trigger_fault(cia402_err::kParameterIncompatible);
        } else if (invalid_soft_limits || invalid_decel) {
            trigger_fault(cia402_err::kParameterIncompatible);
        } else if (state_ == Cia402State::OperationEnabled && mode_display_ == 8) {
            update_csp_physics(motor_target, scale, dt_sec);
        }
    } else if (state_ == Cia402State::FaultReactionActive || state_ == Cia402State::QuickStopActive) {
        update_deceleration(cfg_.quick_stop_decel_cps2, dt_sec);
        if (std::abs(vel_cps_) <= 1e-3) {
            const Cia402State next = (state_ == Cia402State::FaultReactionActive)
                                         ? Cia402State::Fault
                                         : Cia402State::SwitchOnDisabled;
            (void)finish_stop_with_brake(next, dt_sec);
        }
    }

    // 3. Update digital inputs (0x60FD: bit 0 = neg hw limit, bit 1 = pos hw limit, bit 2 = home)
    uint32_t din = 0U;
    const double motor_hw_neg = static_cast<double>(cfg_.hw_limit_neg) * scale;
    const double motor_hw_pos = static_cast<double>(cfg_.hw_limit_pos) * scale;
    if (forced_neg_limit_ || (cfg_.enable_hw_limits && pos_counts_ <= motor_hw_neg)) {
        din |= 0x00000001U;
    }
    if (forced_pos_limit_ || (cfg_.enable_hw_limits && pos_counts_ >= motor_hw_pos)) {
        din |= 0x00000002U;
    }
    if (forced_home_switch_) {
        din |= 0x00000004U;
    }
    digital_inputs_ = din;

    // 4. Write updated telemetry back into Object Dictionary & pack TxPDO (SM3)
    statusword_ = compute_statusword();
    const int32_t user_pos = actual_position();
    const int32_t user_vel = actual_velocity();
    const int32_t user_ferr = following_error();

    ctx.od->set_u8(0x1001U, 0U, (error_code_ != 0U) ? 0x01U : 0x00U);
    ctx.od->set_u16(0x203FU, 0U, error_code_);
    ctx.od->set_u16(0x603FU, 0U, error_code_);
    ctx.od->set_u16(0x6041U, 0U, statusword_);
    ctx.od->set_i8(0x6061U, 0U, mode_display_);
    ctx.od->set_i32(0x6064U, 0U, user_pos);
    ctx.od->set_i32(0x606CU, 0U, user_vel);
    ctx.od->set_i16(0x6077U, 0U, torque_actual_);
    ctx.od->set_i32(0x60F4U, 0U, user_ferr);
    ctx.od->set_u32(0x60FDU, 0U, digital_inputs_);

    if (!ctx.tx_pdo.empty()) {
        ctx.od->pack_tx_pdo(ctx.tx_pdo);
    }
}

std::string Cia402ServoDevice::inspect_state_json() const {
    std::ostringstream oss;
    oss << "{"
        << "\"axis\":\"" << cfg_.axis_name << "\","
        << "\"pds_state\":\"" << cia402_state_name(state_) << "\","
        << "\"statusword\":" << statusword_ << ","
        << "\"error_code\":" << error_code_ << ","
        << "\"position\":" << actual_position() << ","
        << "\"velocity\":" << actual_velocity() << ","
        << "\"following_error\":" << following_error() << ","
        << "\"digital_inputs\":" << digital_inputs_ << ","
        << "\"brake_released\":" << (brake_released_ ? "true" : "false")
        << "}";
    return oss.str();
}

bool Cia402ServoDevice::handle_command(const std::string& cmd, const std::map<std::string, std::string>& args) {
    if (cmd == "set_hw_limit") {
        auto neg_it = args.find("neg");
        auto pos_it = args.find("pos");
        auto home_it = args.find("home");
        if (neg_it != args.end()) forced_neg_limit_ = (neg_it->second == "1" || neg_it->second == "true");
        if (pos_it != args.end()) forced_pos_limit_ = (pos_it->second == "1" || pos_it->second == "true");
        if (home_it != args.end()) forced_home_switch_ = (home_it->second == "1" || home_it->second == "true");
        return true;
    }
    if (cmd == "inject_fault") {
        uint16_t code = cia402_err::kExternalFault;
        if (auto it = args.find("code"); it != args.end()) {
            try {
                code = static_cast<uint16_t>(std::stoul(it->second, nullptr, 0));
            } catch (...) {
                return false;
            }
        }
        inject_fault(code);
        return true;
    }
    return false;
}

}  // namespace simucat::sim
