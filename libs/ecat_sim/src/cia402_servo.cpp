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
    return clamp_i32(pos_counts_);
}

int32_t Cia402ServoDevice::actual_velocity() const noexcept {
    return clamp_i32(vel_cps_);
}

double Cia402ServoDevice::compute_position_scale() const noexcept {
    const double gear = static_cast<double>(std::max<uint32_t>(1U, cfg_.gear_motor_revs)) /
                        static_cast<double>(std::max<uint32_t>(1U, cfg_.gear_shaft_revs));
    const double feed_num = static_cast<double>(std::max<uint32_t>(1U, cfg_.encoder_counts_per_rev)) *
                            static_cast<double>(std::max<uint32_t>(1U, feed_shaft_revs_));
    const double feed_den = static_cast<double>(std::max<uint32_t>(1U, cfg_.feed_constant));
    return gear * (feed_num / feed_den);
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
    // CoE Mandatory Identity & Device Information
    od.add_u32(0x1000U, 0U, "Device Type", 0x00020192U, OdAccess::RO);  // CiA 402 Servo
    od.add_u8(0x1001U, 0U, "Error Register", 0U, OdAccess::RO);
    od.add_string(0x1008U, 0U, "Manufacturer Device Name", "Lexium 18ME", OdAccess::RO);
    od.add_string(0x1009U, 0U, "Manufacturer Hardware Version", "1.0.0", OdAccess::RO);
    od.add_string(0x100AU, 0U, "Manufacturer Software Version", "SimuCAT-0.1.0", OdAccess::RO);

    od.ensure_object(0x1018U, "Identity Object", 9U, coe_type::kUint32);
    od.add_u8(0x1018U, 0U, "Number of Entries", 4U, OdAccess::RO);
    od.add_u32(0x1018U, 1U, "Vendor ID", cfg_.vendor_id, OdAccess::RO);
    od.add_u32(0x1018U, 2U, "Product Code", cfg_.product_code, OdAccess::RO);
    od.add_u32(0x1018U, 3U, "Revision Number", cfg_.revision_no, OdAccess::RO);
    od.add_u32(0x1018U, 4U, "Serial Number", cfg_.serial_no, OdAccess::RO);

    // SyncManager Communication Type (0x1C00)
    od.ensure_object(0x1C00U, "Sync Manager Communication Type", 8U, coe_type::kUint8);
    od.add_u8(0x1C00U, 0U, "Number of used SM channels", 4U, OdAccess::RO);
    od.add_u8(0x1C00U, 1U, "SM0 Type", 1U, OdAccess::RO);  // Mailbox Rx
    od.add_u8(0x1C00U, 2U, "SM1 Type", 2U, OdAccess::RO);  // Mailbox Tx
    od.add_u8(0x1C00U, 3U, "SM2 Type", 3U, OdAccess::RO);  // Process Data Outputs
    od.add_u8(0x1C00U, 4U, "SM3 Type", 4U, OdAccess::RO);  // Process Data Inputs

    // Default RxPDO1 (0x1600): Controlword(16) + TargetPosition(32) + ModesOfOperation(8) + Padding(8) = 8 bytes
    od.ensure_object(0x1600U, "RxPDO Mapping 1 (CSP)", 9U, coe_type::kUint32);
    od.add_u8(0x1600U, 0U, "Number of Entries", 4U, OdAccess::RW_PreOp);
    od.add_u32(0x1600U, 1U, "Controlword",        0x60400010U, OdAccess::RW_PreOp);
    od.add_u32(0x1600U, 2U, "Target Position",    0x607A0020U, OdAccess::RW_PreOp);
    od.add_u32(0x1600U, 3U, "Modes of Operation", 0x60600008U, OdAccess::RW_PreOp);
    od.add_u32(0x1600U, 4U, "Padding",            0x00000008U, OdAccess::RW_PreOp);

    // Default TxPDO1 (0x1A00): Statusword(16) + PosActual(32) + VelActual(32) + ModeDisplay(8) + Pad(8) + ErrorCode(16) + DigitalInputs(32) + FollowingError(32) = 22 bytes
    od.ensure_object(0x1A00U, "TxPDO Mapping 1 (CSP)", 9U, coe_type::kUint32);
    od.add_u8(0x1A00U, 0U, "Number of Entries", 8U, OdAccess::RW_PreOp);
    od.add_u32(0x1A00U, 1U, "Statusword",                 0x60410010U, OdAccess::RW_PreOp);
    od.add_u32(0x1A00U, 2U, "Position Actual Value",      0x60640020U, OdAccess::RW_PreOp);
    od.add_u32(0x1A00U, 3U, "Velocity Actual Value",      0x606C0020U, OdAccess::RW_PreOp);
    od.add_u32(0x1A00U, 4U, "Modes of Operation Display", 0x60610008U, OdAccess::RW_PreOp);
    od.add_u32(0x1A00U, 5U, "Padding",                    0x00000008U, OdAccess::RW_PreOp);
    od.add_u32(0x1A00U, 6U, "Error Code",                 0x603F0010U, OdAccess::RW_PreOp);
    od.add_u32(0x1A00U, 7U, "Digital Inputs",             0x60FD0020U, OdAccess::RW_PreOp);
    od.add_u32(0x1A00U, 8U, "Following Error Actual",     0x60F40020U, OdAccess::RW_PreOp);

    // SM2 / SM3 PDO Assignment
    od.ensure_object(0x1C12U, "SM2 PDO Assignment", 8U, coe_type::kUint16);
    od.add_u8(0x1C12U, 0U, "Number of Assigned RxPDOs", 1U, OdAccess::RW_PreOp);
    od.add_u16(0x1C12U, 1U, "RxPDO1", 0x1600U, OdAccess::RW_PreOp);

    od.ensure_object(0x1C13U, "SM3 PDO Assignment", 8U, coe_type::kUint16);
    od.add_u8(0x1C13U, 0U, "Number of Assigned TxPDOs", 1U, OdAccess::RW_PreOp);
    od.add_u16(0x1C13U, 1U, "TxPDO1", 0x1A00U, OdAccess::RW_PreOp);

    // CiA 402 Motion Control Objects (0x603F..0x6502)
    od.add_u16(0x603FU, 0U, "Error Code", 0U, OdAccess::RO, false, true);
    od.add_u16(0x6040U, 0U, "Controlword", 0U, OdAccess::RW, true, false);
    od.add_u16(0x6041U, 0U, "Statusword", statusword_, OdAccess::RO, false, true);
    od.add_i16(0x605AU, 0U, "Quick Stop Option Code", 2, OdAccess::RW);
    od.add_i8(0x6060U, 0U, "Modes of Operation", 8, OdAccess::RW, true, false);  // 8 = CSP
    od.add_i8(0x6061U, 0U, "Modes of Operation Display", 8, OdAccess::RO, false, true);
    od.add_i32(0x6064U, 0U, "Position Actual Value", cfg_.initial_position, OdAccess::RO, false, true);
    od.add_u32(0x6065U, 0U, "Following Error Window", cfg_.following_error_window, OdAccess::RW);
    od.add_u16(0x6066U, 0U, "Following Error Time Out", cfg_.following_error_timeout_ms, OdAccess::RW);
    od.add_i32(0x606CU, 0U, "Velocity Actual Value", 0, OdAccess::RO, false, true);
    od.add_i16(0x6077U, 0U, "Torque Actual Value", 0, OdAccess::RO, false, true);
    od.add_i32(0x607AU, 0U, "Target Position", cfg_.initial_position, OdAccess::RW, true, false);

    // Software Position Limits (0x607D)
    od.ensure_object(0x607DU, "Software Position Limit", 8U, coe_type::kInt32);
    od.add_u8(0x607DU, 0U, "Number of Entries", 2U, OdAccess::RO);
    od.add_i32(0x607DU, 1U, "Min Position Limit", cfg_.soft_limit_min, OdAccess::RW);
    od.add_i32(0x607DU, 2U, "Max Position Limit", cfg_.soft_limit_max, OdAccess::RW);

    od.add_u32(0x607FU, 0U, "Max Profile Velocity", static_cast<uint32_t>(std::min<double>(cfg_.max_velocity_cps, 4e9)), OdAccess::RW);
    od.add_u32(0x6085U, 0U, "Quick Stop Deceleration", static_cast<uint32_t>(std::min<double>(cfg_.quick_stop_decel_cps2, 4e9)), OdAccess::RW);

    // Electronic Gear Ratio (0x6091) & Feed Constant (0x6092)
    od.ensure_object(0x6091U, "Gear Ratio", 8U, coe_type::kUint32);
    od.add_u8(0x6091U, 0U, "Number of Entries", 2U, OdAccess::RO);
    od.add_u32(0x6091U, 1U, "Motor Revolutions", cfg_.gear_motor_revs, OdAccess::RW);
    od.add_u32(0x6091U, 2U, "Shaft Revolutions", cfg_.gear_shaft_revs, OdAccess::RW);

    od.ensure_object(0x6092U, "Feed Constant", 8U, coe_type::kUint32);
    od.add_u8(0x6092U, 0U, "Number of Entries", 2U, OdAccess::RO);
    od.add_u32(0x6092U, 1U, "Feed", cfg_.feed_constant, OdAccess::RW);
    od.add_u32(0x6092U, 2U, "Shaft Revolutions", 1U, OdAccess::RW);

    // Interpolation Time Period (0x60C2): 1ms default
    od.ensure_object(0x60C2U, "Interpolation Time Period", 9U, coe_type::kUint8);
    od.add_u8(0x60C2U, 0U, "Number of Entries", 2U, OdAccess::RO);
    od.add_u8(0x60C2U, 1U, "Interpolation Time Period Value", 1U, OdAccess::RW);
    od.add_i8(0x60C2U, 2U, "Interpolation Time Index", -3, OdAccess::RW);

    od.add_i32(0x60F4U, 0U, "Following Error Actual Value", 0, OdAccess::RO, false, true);
    od.add_u32(0x60FDU, 0U, "Digital Inputs", 0U, OdAccess::RO, false, true);
    od.add_u32(0x6502U, 0U, "Supported Drive Modes", 0x000000A5U, OdAccess::RO);
}

void Cia402ServoDevice::on_al_state_change(AlState /*old_state*/, AlState new_state) {
    al_state_ = new_state;
    if (new_state != AlState::Op) {
        // Leaving OP safely disables power stage (QuickStop / SwitchOnDisabled)
        if (state_ == Cia402State::OperationEnabled || state_ == Cia402State::SwitchedOn) {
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
    uint16_t sw = 0x0200U;  // Bit 9: Remote (EtherCAT control active)
    switch (state_) {
        case Cia402State::NotReadyToSwitchOn:
            sw |= 0x0000U;
            break;
        case Cia402State::SwitchOnDisabled:
            sw |= 0x0040U;
            break;
        case Cia402State::ReadyToSwitchOn:
            sw |= 0x0031U;  // Bit 4 Voltage Enabled (0x0010) + 0x0021
            break;
        case Cia402State::SwitchedOn:
            sw |= 0x0033U;  // Bit 4 Voltage Enabled (0x0010) + 0x0023
            break;
        case Cia402State::OperationEnabled:
            sw |= 0x0037U;  // Bit 4 Voltage Enabled (0x0010) + 0x0027
            // Bit 12 (0x1000): Drive Follows Command Value in CSP
            if (brake_released_ && !brake_engaging_) {
                sw |= 0x1000U;
            }
            if (std::abs(following_error_) <= 100 && std::abs(vel_cps_) < 10.0) {
                sw |= 0x0400U;  // Target reached
            }
            break;
        case Cia402State::QuickStopActive:
            sw |= 0x0017U;  // Bit 4 Voltage Enabled (0x0010) + 0x0007
            break;
        case Cia402State::FaultReactionActive:
            sw |= 0x000FU;
            break;
        case Cia402State::Fault:
            sw |= 0x0008U;
            break;
    }

    if (error_code_ == cia402_err::kFollowingError || following_error_warning_) {
        sw |= 0x2000U;  // Bit 13: Following error flag in CSP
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
                    if (quick_stop_option_ != 5 && quick_stop_option_ != 6) {
                        state_ = Cia402State::SwitchOnDisabled;
                        brake_released_ = (cfg_.brake_release_ms <= 0.0);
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

        case Cia402State::QuickStopActive:
            if (!bit_enable_volt) {
                state_ = Cia402State::SwitchOnDisabled;
                vel_cps_ = 0.0;
                brake_released_ = (cfg_.brake_release_ms <= 0.0);
            } else {
                update_deceleration(cfg_.quick_stop_decel_cps2, dt_sec);
                if (std::abs(vel_cps_) <= 1e-3) {
                    vel_cps_ = 0.0;
                    if (quick_stop_option_ == 5 || quick_stop_option_ == 6) {
                        // Stay in QuickStopActive (hold standstill)
                    } else {
                        state_ = Cia402State::SwitchOnDisabled;
                        brake_released_ = (cfg_.brake_release_ms <= 0.0);
                    }
                }
            }
            break;

        case Cia402State::FaultReactionActive:
            update_deceleration(cfg_.quick_stop_decel_cps2, dt_sec);
            if (std::abs(vel_cps_) <= 1e-3) {
                vel_cps_ = 0.0;
                state_ = Cia402State::Fault;
                brake_released_ = (cfg_.brake_release_ms <= 0.0);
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

    // 2. Z-axis / vertical holding brake release delay
    if (!brake_released_) {
        brake_timer_ms_ += dt_sec * 1000.0;
        vel_cps_ = 0.0;
        following_error_ = clamp_i32(motor_target - pos_counts_);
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
    const uint32_t max_vel_od = ctx.od->get_u32(0x607FU, 0U);
    if (max_vel_od > 0U) cfg_.max_velocity_cps = static_cast<double>(max_vel_od);
    const uint32_t qstop_od = ctx.od->get_u32(0x6085U, 0U);
    if (qstop_od > 0U) cfg_.quick_stop_decel_cps2 = static_cast<double>(qstop_od);
    cfg_.gear_motor_revs = std::max<uint32_t>(1U, ctx.od->get_u32(0x6091U, 1U));
    cfg_.gear_shaft_revs = std::max<uint32_t>(1U, ctx.od->get_u32(0x6091U, 2U));
    cfg_.feed_constant = std::max<uint32_t>(1U, ctx.od->get_u32(0x6092U, 1U));
    feed_shaft_revs_ = std::max<uint32_t>(1U, ctx.od->get_u32(0x6092U, 2U));

    const uint16_t cw = ctx.od->get_u16(0x6040U, 0U);
    const int8_t req_mode = ctx.od->get_i8(0x6060U, 0U);
    if (req_mode == 8) {
        mode_display_ = 8;
    }

    // Scale user target position by unified gear ratio & feed constant (0x6091 / 0x6092)
    const double scale = compute_position_scale();
    const int32_t raw_target = ctx.od->get_i32(0x607AU, 0U);
    const double motor_target = static_cast<double>(raw_target) * scale;

    // 2. Step CiA 402 state machine (only execute drive commands while EtherCAT is in OP)
    if (al_state_ == AlState::Op) {
        update_pds_state_machine(cw, dt_sec);
        if (state_ == Cia402State::OperationEnabled && mode_display_ == 8) {
            update_csp_physics(motor_target, scale, dt_sec);
        }
    } else if (state_ == Cia402State::FaultReactionActive || state_ == Cia402State::QuickStopActive) {
        update_deceleration(cfg_.quick_stop_decel_cps2, dt_sec);
        if (std::abs(vel_cps_) <= 1e-3) {
            vel_cps_ = 0.0;
            brake_released_ = (cfg_.brake_release_ms <= 0.0);
            state_ = (state_ == Cia402State::FaultReactionActive)
                         ? Cia402State::Fault
                         : Cia402State::SwitchOnDisabled;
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
    const int32_t user_pos = clamp_i32(pos_counts_ / scale);
    const int32_t user_vel = clamp_i32(vel_cps_ / scale);
    const int32_t user_ferr = clamp_i32(static_cast<double>(following_error_) / scale);

    ctx.od->set_u8(0x1001U, 0U, (error_code_ != 0U) ? 0x01U : 0x00U);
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
        << "\"following_error\":" << following_error_ << ","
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
