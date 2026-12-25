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

[[nodiscard]] bool allowed_quick_stop_option(int16_t code) noexcept {
    return code == 0 || code == 2 || code == 3 || code == 6 || code == 7;
}

[[nodiscard]] bool allowed_fault_reaction_option(int16_t code) noexcept {
    // Manual 605Eh: -5..4.  -2 and 1 require the unmodeled 6084/609A ramp.
    return code >= -5 && code <= 4 && code != -2 && code != 1;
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
      initial_cfg_(cfg_),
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
    return clamp_i32(following_error_ / compute_position_scale());
}

double Cia402ServoDevice::compute_position_scale() const noexcept {
    // LXM18ME: motor_position = load_position * gear ratio (6091h).
    // The real drive has no 6092h feed-constant object.
    const double gear = static_cast<double>(std::max<uint32_t>(1U, cfg_.gear_motor_revs)) /
                        static_cast<double>(std::max<uint32_t>(1U, cfg_.gear_shaft_revs));
    return gear;
}

void Cia402ServoDevice::on_init(DeviceContext& ctx) {
    // Re-initialisation must be a complete runtime reset: no controlword
    // edge, latched fault/probe value, pending PDO rejection or stale elapsed
    // timer from the previous session may survive it.  Configuration values
    // are restored from the construction-time snapshot because on_cycle_step
    // converts OD user units into internal motor counts.
    cfg_ = initial_cfg_;
    od_ = ctx.od;
    esc_ = ctx.esc;
    al_state_ = AlState::Init;
    state_ = Cia402State::SwitchOnDisabled;
    error_code_ = cia402_err::kNoError;
    manufacturer_error_code_ = 0U;
    warning_code_ = 0U;
    manufacturer_warning_code_ = 0U;
    last_controlword_ = 0U;
    statusword_ = 0U;
    mode_display_ = 8;

    const double scale = compute_position_scale();
    pos_counts_ = static_cast<double>(cfg_.initial_position) * scale;
    vel_cps_ = 0.0;
    prev_target_counts_ = 0.0;
    has_prev_target_ = false;
    torque_actual_ = 0;
    following_error_ = 0;
    following_error_warning_ = false;
    position_demand_ = cfg_.initial_position;
    torque_demand_ = 0;
    velocity_offset_cps_ = 0.0;
    torque_offset_ = 0;
    just_entered_op_enabled_ = false;
    brake_released_ = (cfg_.brake_release_ms <= 0.0);
    brake_engaging_ = false;
    brake_timer_ms_ = 0.0;
    following_err_timer_ms_ = 0.0;
    digital_inputs_ = 0U;
    forced_neg_limit_ = false;
    forced_pos_limit_ = false;
    forced_home_switch_ = false;
    quick_stop_option_ = 2;
    fault_reaction_option_ = 2;
    disable_operation_option_ = 0;
    torque_limit_pos_ = 3000U;
    torque_limit_neg_ = 3000U;
    max_torque_limit_ = 3000U;

    touch_probe_previous_function_ = 0U;
    touch_probe_status_ = 0U;
    touch_probe_positions_.fill(0);
    touch_probe_counters_.fill(0U);
    touch_probe_pending_edges_ = 0U;
    touch_probe_input_levels_ = 0U;
    physical_outputs_ = 0U;
    digital_output_command_ = 0U;
    digital_output_readback_ = 0U;
    last_pdo_reject_abort_ = 0U;
    statusword_ = compute_statusword();

    if (ctx.od) {
        if (ctx.esi) {
            ctx.od->load_esi_device(*ctx.esi);
        }
        populate_object_dictionary(*ctx.od);
        ctx.od->clear_pdo_write_failure();
        ctx.od->set_u16(0x6041U, 0U, statusword_);
        ctx.od->set_i32(0x6064U, 0U, cfg_.initial_position);
        ctx.od->set_i32(0x607AU, 0U, cfg_.initial_position);
        ctx.od->set_u16(0x60B9U, 0U, 0U);
        ctx.od->set_i32(0x60BAU, 0U, 0);
        ctx.od->set_i32(0x60BBU, 0U, 0);
        ctx.od->set_i32(0x60BCU, 0U, 0);
        ctx.od->set_i32(0x60BDU, 0U, 0);
        ctx.od->set_u16(0x60D5U, 0U, 0U);
        ctx.od->set_u16(0x60D6U, 0U, 0U);
        ctx.od->set_u16(0x60D7U, 0U, 0U);
        ctx.od->set_u16(0x60D8U, 0U, 0U);
        ctx.od->set_u16(0x2004U, 0x5AU, 0U);
        ctx.od->set_u32(0x60FEU, 1U, 0U);
        ctx.od->set_u32(0x60FEU, 2U, 0U);
        ctx.od->rebuild_pdo_maps();
    }
    if (ctx.od && !ctx.tx_pdo.empty()) {
        ctx.od->pack_tx_pdo(ctx.tx_pdo);
    }
    // TopologyLoader calls set_cycle_time_us before add_slave() attaches the
    // EscCore, so replay the configured cycle now that esc_ is bound.  This
    // keeps the 1C32/1C33 image and the actual DC 0x09A0 timebase coherent.
    if (esc_ != nullptr) {
        (void)esc_->set_dc_sync0_cycle_time_ns(cycle_time_us_ * 1000U);
    }
}

bool Cia402ServoDevice::set_cycle_time_us(uint32_t cycle_time_us) {
    // Lexium 18ME manual BRU5135401_04 (C13.05): the EtherCAT sync cycle must
    // be a positive multiple of 125 us.  Reject invalid cycle settings rather
    // than reporting a plausible cycle-time object for a cycle the DC engine
    // cannot actually use.
    if (cycle_time_us == 0U || cycle_time_us > 1'000'000U ||
        (cycle_time_us % 125U) != 0U) {
        return false;
    }
    const uint32_t ns = cycle_time_us * 1000U;
    cycle_time_us_ = cycle_time_us;
    if (od_ != nullptr) {
        od_->set_u32(0x1C32U, 2U, ns);
        od_->set_u32(0x1C32U, 10U, ns);
        od_->set_u32(0x1C33U, 2U, ns);
        od_->set_u32(0x1C33U, 10U, ns);
    }
    if (esc_ != nullptr) {
        (void)esc_->set_dc_sync0_cycle_time_ns(ns);
    }
    return true;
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

    // SyncManager Communication Type (0x1C00): ARRAY of USINT values.
    od.ensure_object(0x1C00U, "Sync manager type", 8U, coe_type::kUint8);
    od.add_u8(0x1C00U, 0U, "Number of used SM channels", 4U, OdAccess::RO);
    od.add_u8(0x1C00U, 1U, "SM0 Type", 1U, OdAccess::RO);
    od.add_u8(0x1C00U, 2U, "SM1 Type", 2U, OdAccess::RO);
    od.add_u8(0x1C00U, 3U, "SM2 Type", 3U, OdAccess::RO);
    od.add_u8(0x1C00U, 4U, "SM3 Type", 4U, OdAccess::RO);

    auto add_mapping = [&od](uint16_t index, const char* name, uint8_t count,
                             bool writable, std::initializer_list<uint32_t> values) {
        // The real ESI defines ten 32-bit mapping slots; unused ones are
        // zero.  Keep the same layout so Complete Access uploads match the
        // official object size.
        od.ensure_object(index, name, 9U, coe_type::kUint32);
        od.add_u8(index, 0U, "Number of Entries", count,
                  writable ? OdAccess::RW_PreOp : OdAccess::RO);
        uint8_t sub = 1U;
        for (const uint32_t value : values) {
            od.add_u32(index, sub++, name, value,
                       writable ? OdAccess::RW_PreOp : OdAccess::RO);
        }
        for (uint8_t pad = sub; pad <= 10U; ++pad) {
            od.add_u32(index, pad, name, 0U,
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
    od.ensure_object(0x1C12U, "RxPDO assign", 8U, coe_type::kUint16);
    od.ensure_object(0x1C13U, "TxPDO assign", 8U, coe_type::kUint16);
    od.add_u8(0x1C12U, 0U, "Number of Assigned RxPDOs", 1U, OdAccess::RW_PreOp);
    od.add_u16(0x1C12U, 1U, "RxPDO1", 0x1701U, OdAccess::RW_PreOp);
    od.add_u8(0x1C13U, 0U, "Number of Assigned TxPDOs", 1U, OdAccess::RW_PreOp);
    od.add_u16(0x1C13U, 1U, "TxPDO1", 0x1B01U, OdAccess::RW_PreOp);

    // SyncManager 2/3 Synchronization Parameters (ETG.1020 1C32h/1C33h), matching
    // real LXM18ME hardware (sync mode 2 = DC SYNC0, supported mask 0x0004).
    auto add_sm_sync = [&od, this](uint16_t idx, const char* obj_name) {
        od.ensure_object(idx, obj_name, 9U, coe_type::kUint16);
        const uint32_t cycle_ns = cycle_time_us_ > (0xFFFFFFFFU / 1000U)
                                      ? 0xFFFFFFFFU
                                      : cycle_time_us_ * 1000U;
        // Official LXM18ME V001 ESI DT1C32/DT1C33 layout: Sync mode, Cycle
        // time, supported mask and optional ETG.1020 diagnostic fields.
        const OdAccess sync_mode_access = idx == 0x1C33U ? OdAccess::RW_PreOp : OdAccess::RW;
        const OdAccess cycle_time_access = idx == 0x1C32U ? OdAccess::RW_PreOp : OdAccess::RW;
        od.add_u8(idx, 0U, "Number of Entries", static_cast<uint8_t>(19U), OdAccess::RO);
        od.add_u16(idx, 1U, "Sync mode", 2U, sync_mode_access);
        od.add_u32(idx, 2U, "Cycle time", cycle_ns, cycle_time_access);
        od.add_u32(idx, 3U, "Shift time", 0U, OdAccess::RO);
        od.add_u16(idx, 4U, "Sync modes supported", 0x0004U, OdAccess::RO);
        od.add_u32(idx, 5U, "Minimum cycle time", 0U, OdAccess::RO);
        od.add_u32(idx, 6U, "Calc and copy time", 0U, OdAccess::RO);
        od.add_u16(idx, 8U, "Get Cycle Time", 0U, OdAccess::RW);
        od.add_u32(idx, 9U, "Delay Time", 0U, OdAccess::RO);
        od.add_u32(idx, 10U, "Sync0 Cycle Time", cycle_ns, OdAccess::RW);
        od.add_u16(idx, 11U, "SmEventMissedCounter", 0U, OdAccess::RO);
        od.add_u16(idx, 12U, "Cycle exceed counter", 0U, OdAccess::RO);
        const std::array<uint8_t, 1> sync_err0{0U};
        od.add_entry(idx, 19U, "Sync Error", coe_type::kBool, 1U, OdAccess::RO,
                     sync_err0);
        if (auto* e = od.find_entry(idx, 1U)) {
            e->on_write = [](std::span<const uint8_t> data) -> uint32_t {
                if (data.size() != 2U) return sdo_abort::kDataTypeLengthMismatch;
                const uint16_t mode = proto::read_u16_le(data.data());
                // Only DC SYNC0 (sync type 2, mask bit 0x0004) is implemented;
                // FreeRun/SM-event/DC SYNC1+ are incompatible with this drive.
                return (mode == 2U) ? 0U : sdo_abort::kGeneralParamIncompat;
            };
        }
        for (const uint8_t sub : std::array<uint8_t, 2>{2U, 10U}) {
            if (auto* e = od.find_entry(idx, sub)) {
                e->on_write = [](std::span<const uint8_t> data) -> uint32_t {
                    if (data.size() != 4U) return sdo_abort::kDataTypeLengthMismatch;
                    const uint32_t ns = proto::read_u32_le(data.data());
                    // Manual C13.05: the sync cycle must be a positive integer
                    // multiple of 125 us.  Also reject values above the
                    // topology loader's one-second limit before narrowing to
                    // microseconds.
                    if (ns == 0U || ns > 1'000'000'000U || (ns % 125'000U) != 0U) {
                        return sdo_abort::kValueRangeExceeded;
                    }
                    return 0U;
                };
                // The two sync objects and both cycle fields are views of one
                // hardware setting.  Commit (never a rejected write) updates
                // the canonical value in all of them and the DC scheduler.
                e->on_commit = [this](std::span<const uint8_t> data) {
                    if (data.size() == 4U) {
                        (void)set_cycle_time_us(proto::read_u32_le(data.data()) / 1000U);
                    }
                };
            }
        }
    };
    add_sm_sync(0x1C32U, "SM2 output synchronization");
    add_sm_sync(0x1C33U, "SM3 input synchronization");

    // Lexium 18ME manufacturer objects observed on real hardware:
    // - 2013h:06 (C13.05): EtherCAT sync tolerance (0 vendor, 1 strict, 2 relaxed)
    // - 203Fh:00: manufacturer error code (UDINT on the real device/ESI)
    //
    // The official V001 ESI defines DT2013 as a 0..19 record.  After loading
    // that ESI, preserve all of its subitems and make sub0 match the actual
    // populated count; never leave "count=6 with 19 entries".  For the
    // reference fixture fill the missing diagnostic slots consistently.
    od.ensure_object(0x2013U, "Communication sync parameters", 9U, coe_type::kUint16);
    for (uint8_t i = 1U; i <= 19U; ++i) {
        if (od.find_entry(0x2013U, i) == nullptr) {
            // Official DT2013 gives 2/3/6/7/8/9/17/18 write access and the
            // following non-zero defaults.  The reference fixture omitted
            // these slots; its placeholders must preserve the real metadata.
            const bool rw = i == 2U || i == 3U || i == 4U || i == 6U || i == 7U ||
                            i == 8U || i == 9U || i == 17U || i == 18U;
            uint16_t def = 0U;
            if (i == 3U) def = 8U;
            else if (i == 6U) def = 1U;
            else if (i == 7U) def = 3000U;
            else if (i == 8U) def = 5U;
            else if (i == 17U) def = 1U;
            else if (i == 18U) def = 5U;
            od.add_u16(0x2013U, i, "SubIndex " + std::to_string(i), def,
                       rw ? OdAccess::RW : OdAccess::RO);
        }
    }
    od.add_u8(0x2013U, 0U, "Number of Entries", 19U, OdAccess::RO);
    // The manual p.178 lists 2013:04 (C13.03 sync detection mode) as writable;
    // the vendor ESI marks it ro.  Follow the controller manual (the same
    // conflict also affects newer manual-only 1A/1B/1E entries, which the
    // official V001 ESI does not define; those remain out of this record).
    if (auto* sync4 = od.find_entry(0x2013U, 4U)) sync4->access = OdAccess::RW;
    od.add_u16(0x2013U, 6U, "C13.05 Sync setting", 1U, OdAccess::RW);
    if (auto* e = od.find_entry(0x2013U, 6U)) {
        e->on_write = [](std::span<const uint8_t> data) -> uint32_t {
            if (data.size() != 2U) return sdo_abort::kDataTypeLengthMismatch;
            const uint16_t val = proto::read_u16_le(data.data());
            // 0 is documented as vendor-specific mode and is a valid stored
            // value even though the simulation only distinguishes 1/2.
            return (val <= 2U) ? 0U : sdo_abort::kValueRangeExceeded;
        };
    }
    od.add_u32(0x203FU, 0U, "Manufacturer error code", 0U, OdAccess::RO, false, true);

    // CiA 402 motion/control objects.
    od.add_u16(0x603FU, 0U, "Error Code", 0U, OdAccess::RO, false, true);
    od.add_u16(0x6040U, 0U, "Controlword", 0U, OdAccess::RW, true, false);
    od.add_u16(0x6041U, 0U, "Statusword", statusword_, OdAccess::RO, false, true);
    od.add_i16(0x605AU, 0U, "Quick Stop Option Code", 2, OdAccess::RW);
    od.add_i16(0x605CU, 0U, "Disable Operation Option Code", 0, OdAccess::RW);
    od.add_i16(0x605EU, 0U, "Fault Reaction Option Code", 2, OdAccess::RW);
    od.add_i8(0x6060U, 0U, "Modes of Operation", 8, OdAccess::RW, true, false);
    auto validate_option = [](std::span<const uint8_t> data, bool quick_stop) -> uint32_t {
        if (data.size() != 2U) return sdo_abort::kDataTypeLengthMismatch;
        const int16_t code = static_cast<int16_t>(proto::read_u16_le(data.data()));
        // Manual 605Ah: 0,1,2,3,5,6,7; we implement 0 (free), 2 (6085 ramp),
        // 3 (immediate) and 6/7 (6085 ramp / immediate and hold position).
        // Options 1 and 5 require the 6084h/609Ah profile ramp which is not
        // modeled, so they are rejected instead of silently using 6085h.
        // Manual 605Eh: -5..4.  -2 and 1 need 6084h/609Ah and are rejected.
        const bool ok = quick_stop ? allowed_quick_stop_option(code)
                                   : allowed_fault_reaction_option(code);
        return ok ? 0U : sdo_abort::kValueRangeExceeded;
    };
    if (auto* e = od.find_entry(0x605AU, 0U)) {
        e->on_write = [validate_option](std::span<const uint8_t> data) { return validate_option(data, true); };
    }
    if (auto* e = od.find_entry(0x605EU, 0U)) {
        e->on_write = [validate_option](std::span<const uint8_t> data) { return validate_option(data, false); };
    }
    if (auto* e = od.find_entry(0x605CU, 0U)) {
        e->on_write = [](std::span<const uint8_t> data) -> uint32_t {
            if (data.size() != 2U) return sdo_abort::kDataTypeLengthMismatch;
            const auto code = static_cast<int16_t>(proto::read_u16_le(data.data()));
            // -2 and +1 require unmodelled 6084h/609Ah ramps; fail closed
            // instead of silently applying the 6085h quick-stop ramp.
            const bool supported = code == -4 || code == -3 || code == -1 || code == 0;
            return supported ? 0U : sdo_abort::kValueRangeExceeded;
        };
    }
    od.add_i8(0x6061U, 0U, "Modes of Operation Display", 8, OdAccess::RO, false, true);
    od.add_i32(0x6062U, 0U, "Position demand value", cfg_.initial_position, OdAccess::RO, false, true);
    od.add_i32(0x6063U, 0U, "Position actual value (encoder units)",
               clamp_i32(static_cast<double>(cfg_.initial_position) * compute_position_scale()),
               OdAccess::RO, false, true);
    od.add_i32(0x6064U, 0U, "Position actual value", cfg_.initial_position, OdAccess::RO, false, true);
    od.add_u32(0x6065U, 0U, "Following error window", cfg_.following_error_window, OdAccess::RW);
    od.add_u16(0x6066U, 0U, "Following error time out", cfg_.following_error_timeout_ms, OdAccess::RW);
    od.add_i32(0x606CU, 0U, "Velocity actual value", 0, OdAccess::RO, false, true);
    od.add_i16(0x6071U, 0U, "Target torque", 0, OdAccess::RW, true, false);
    od.add_i16(0x6074U, 0U, "Torque demand", 0, OdAccess::RO, false, true);
    od.add_i16(0x6077U, 0U, "Torque actual value", 0, OdAccess::RO, false, true);
    od.add_i32(0x607AU, 0U, "Target position", cfg_.initial_position, OdAccess::RW, true, false);

    od.ensure_object(0x607DU, "Software position limit", 9U, coe_type::kInt32);
    od.add_u8(0x607DU, 0U, "Number of Entries", 2U, OdAccess::RO);
    od.add_i32(0x607DU, 1U, "Min position limit", cfg_.soft_limit_min, OdAccess::RW, true, false);
    od.add_i32(0x607DU, 2U, "Max position limit", cfg_.soft_limit_max, OdAccess::RW, true, false);
    if (auto* limit_obj = od.find_object(0x607DU)) {
        // 06090030 on SDO/Complete Access; cyclic PDO writes that bypass the
        // object-level check remain fail-closed in on_cycle_step().
        limit_obj->validate = [](const OdObject& object) -> uint32_t {
            auto it_min = object.subs.find(1U);
            auto it_max = object.subs.find(2U);
            if (it_min == object.subs.end() || it_max == object.subs.end() ||
                it_min->second.data.size() < 4U || it_max->second.data.size() < 4U) {
                return sdo_abort::kGeneralParamIncompat;
            }
            const int32_t min_value = proto::read_i32_le(it_min->second.data.data());
            const int32_t max_value = proto::read_i32_le(it_max->second.data.data());
            // BRU5135401_04: 607D min >= max is Er84.1 (soft-limit setup
            // error), so equal limits are invalid too.
            return (min_value >= max_value) ? sdo_abort::kValueRangeExceeded : 0U;
        };
    }

    od.add_u32(0x607FU, 0U, "Max profile velocity",
               static_cast<uint32_t>(std::clamp(cfg_.max_velocity_cps, 0.0, 4294967295.0)),
               OdAccess::RW, true, false);
    od.add_u32(0x6085U, 0U, "Quick stop deceleration",
               static_cast<uint32_t>(std::clamp(cfg_.quick_stop_decel_cps2, 1.0, 4294967295.0)),
               OdAccess::RW);
    // 607Fh accepts 0 (manual range starts at 0).  6085h (and 60C5h/60C6h
    // below) are explicitly forced from 0 to 1 by the manual, not rejected.
    if (auto* e = od.find_entry(0x6085U, 0U)) {
        e->on_write = [](std::span<const uint8_t> data) -> uint32_t {
            return data.size() == 4U ? 0U : sdo_abort::kDataTypeLengthMismatch;
        };
        e->on_commit = [this](std::span<const uint8_t> data) {
            if (data.size() == 4U && proto::read_u32_le(data.data()) == 0U) {
                od_->set_u32(0x6085U, 0U, 1U);
            }
        };
    }

    // CiA 402 profile-mode maximum acceleration/deceleration (60C5h/60C6h).
    // The manual scopes these to PP/PV/HM, not CSP; expose them as compatible
    // U32 objects/defaults without using them to clamp CSP (which is governed
    // by Cia402ServoConfig max_acceleration_cps2/max_deceleration_cps2).
    od.add_u32(0x60C5U, 0U, "Max acceleration",
               static_cast<uint32_t>(std::clamp(cfg_.max_acceleration_cps2, 1.0, 4294967295.0)),
               OdAccess::RW, true, false);
    od.add_u32(0x60C6U, 0U, "Max deceleration",
               static_cast<uint32_t>(std::clamp(cfg_.max_deceleration_cps2, 1.0, 4294967295.0)),
               OdAccess::RW, true, false);
    for (const uint16_t idx : std::array<uint16_t, 2>{0x60C5U, 0x60C6U}) {
        if (auto* e = od.find_entry(idx, 0U)) {
            e->on_write = [](std::span<const uint8_t> data) -> uint32_t {
                return data.size() == 4U ? 0U : sdo_abort::kDataTypeLengthMismatch;
            };
            e->on_commit = [this, idx](std::span<const uint8_t> data) {
                if (data.size() == 4U && proto::read_u32_le(data.data()) == 0U) {
                    od_->set_u32(idx, 0U, 1U);
                }
            };
        }
    }
    od.add_u16(0x6072U, 0U, "Max torque", 3000U, OdAccess::RW, true, false);

    // LXM18ME exposes gear ratio read-only (no 6092 feed constant / no 60C2).
    od.ensure_object(0x6091U, "Gear ratio", 8U, coe_type::kUint32);
    od.add_u8(0x6091U, 0U, "Number of Entries", 2U, OdAccess::RO);
    // Object-level Access is RO in the official V001 ESI; the object's RO
    // semantics take precedence over its DT6091 per-subitem PDO flag.  Do not
    // advertise these read-only entries as mappable (that would be
    // contradictory and unenforceable), and never turn them into RW.
    od.add_u32(0x6091U, 1U, "Motor revolutions", cfg_.gear_motor_revs, OdAccess::RO, false, false);
    od.add_u32(0x6091U, 2U, "Shaft revolutions", cfg_.gear_shaft_revs, OdAccess::RO, false, false);

    od.add_u8(0x607EU, 0U, "Polarity", 0U, OdAccess::RW, true, false);
    od.add_i32(0x60B0U, 0U, "Position offset", 0, OdAccess::RW, true, false);
    od.add_i32(0x60B1U, 0U, "Velocity offset", 0, OdAccess::RW, true, false);
    od.add_i16(0x60B2U, 0U, "Torque offset", 0, OdAccess::RW, true, false);
    if (auto* torque_offset = od.find_entry(0x60B2U, 0U)) {
        torque_offset->on_write = [](std::span<const uint8_t> data) -> uint32_t {
            if (data.size() != 2U) return sdo_abort::kDataTypeLengthMismatch;
            const int16_t value = static_cast<int16_t>(proto::read_u16_le(data.data()));
            return (value >= -4000 && value <= 4000) ? 0U : sdo_abort::kValueRangeExceeded;
        };
    }
    od.add_u16(0x60B8U, 0U, "Touch probe function", 0U, OdAccess::RW, true, false);
    od.add_u16(0x60B9U, 0U, "Touch probe status", 0U, OdAccess::RO, false, true);
    od.add_i32(0x60BAU, 0U, "Touch probe pos1 pos value", 0, OdAccess::RO, false, true);
    od.add_i32(0x60BBU, 0U, "Touch probe pos1 neg value", 0, OdAccess::RO, false, true);
    od.add_i32(0x60BCU, 0U, "Touch probe pos2 pos value", 0, OdAccess::RO, false, true);
    od.add_i32(0x60BDU, 0U, "Touch probe pos2 neg value", 0, OdAccess::RO, false, true);
    od.add_i32(0x60FCU, 0U, "Position demand internal value",
               clamp_i32(static_cast<double>(cfg_.initial_position) * compute_position_scale()),
               OdAccess::RO, false, true);
    od.add_u16(0x60D5U, 0U, "Touch probe 1 pos counter", 0U, OdAccess::RO, false, true);
    od.add_u16(0x60D6U, 0U, "Touch probe 1 neg counter", 0U, OdAccess::RO, false, true);
    od.add_u16(0x60D7U, 0U, "Touch probe 2 pos counter", 0U, OdAccess::RO, false, true);
    od.add_u16(0x60D8U, 0U, "Touch probe 2 neg counter", 0U, OdAccess::RO, false, true);

    od.add_u16(0x60E0U, 0U, "Positive torque limit value", 3000U, OdAccess::RW, true, false);
    od.add_u16(0x60E1U, 0U, "Negative torque limit value", 3000U, OdAccess::RW, true, false);
    for (const uint16_t idx : std::array<uint16_t, 3>{0x6072U, 0x60E0U, 0x60E1U}) {
        if (auto* e = od.find_entry(idx, 0U)) {
            e->on_write = [](std::span<const uint8_t> data) -> uint32_t {
                if (data.size() != 2U) return sdo_abort::kDataTypeLengthMismatch;
                const uint16_t value = proto::read_u16_le(data.data());
                return value <= 4000U ? 0U : sdo_abort::kValueRangeExceeded;
            };
        }
    }

    // BRU5135401_04 p.102: forced EtherCAT DO output requires C04.59
    // (2004.5Ah) == 2 before the 60FE:1/60FE:2 sequence.  This object is a
    // manual-only extension (not present in the V001 ESI), kept explicitly.
    // Add the manual-only C04.59 gate as a proper subindex of 2004h.  The
    // reference ESI has no 2004 object; official ESI 2004 has sub0=54.  Make
    // sub0/maxSubIndex reflect the newly introduced 5Ah entry in both paths.
    if (od.find_object(0x2004U) == nullptr) {
        od.ensure_object(0x2004U, "C04.59 manual extension", 9U, coe_type::kUint16);
    }
    if (auto* sub0 = od.find_entry(0x2004U, 0U); sub0 == nullptr) {
        od.add_u8(0x2004U, 0U, "Number of Entries", 0x5AU, OdAccess::RO);
    } else if (!sub0->data.empty()) {
        sub0->data[0] = 0x5AU;
    }
    od.add_u16(0x2004U, 0x5AU, "C04.59 EtherCAT forced DO enable", 0U, OdAccess::RW);

    od.ensure_object(0x60FEU, "Digital outputs", 9U, coe_type::kUint32);
    od.add_u8(0x60FEU, 0U, "Number of Entries", 2U, OdAccess::RO);
    od.add_u32(0x60FEU, 1U, "Physical outputs", 0U, OdAccess::RW, true, false);
    od.add_u32(0x60FEU, 2U, "Bit Mask", 0U, OdAccess::RW, true, false);
    if (auto* out = od.find_entry(0x60FEU, 1U)) {
        // on_write is pure validation only.  The device shadow command is
        // changed in on_commit (after SDO ACK queued / PDO commit) or
        // on_direct_write (programmatic OD setters), so an aborted/rolled-back
        // write cannot leak a new output command into the next cycle.
        out->on_write = [](std::span<const uint8_t> data) -> uint32_t {
            if (data.size() != 4U) return sdo_abort::kDataTypeLengthMismatch;
            const uint32_t value = proto::read_u32_le(data.data());
            return (value & ~0x00070000U) == 0U ? 0U : sdo_abort::kValueRangeExceeded;
        };
        out->on_commit = [this](std::span<const uint8_t> data) {
            if (data.size() == 4U) {
                digital_output_command_ = proto::read_u32_le(data.data());
            }
        };
        out->on_direct_write = [this](std::span<const uint8_t> data) {
            if (data.size() >= 4U) {
                digital_output_command_ = proto::read_u32_le(data.data());
            }
        };
    }
    if (auto* mask = od.find_entry(0x60FEU, 2U)) {
        // LXM18ME exposes DO1..DO3 at bits 16..18 only.
        mask->on_write = [](std::span<const uint8_t> data) -> uint32_t {
            if (data.size() != 4U) return sdo_abort::kDataTypeLengthMismatch;
            const uint32_t value = proto::read_u32_le(data.data());
            return (value & ~0x00070000U) == 0U ? 0U : sdo_abort::kValueRangeExceeded;
        };
    }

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

void Cia402ServoDevice::trigger_fault(uint16_t code, uint32_t manufacturer_code) noexcept {
    error_code_ = code;
    manufacturer_error_code_ = manufacturer_code;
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
    // simulated drive.  In CSP mode the Lexium 18ME manual (BRU5135401_04
    // p.89) defines target-reached (bit 10) and drive-follows-command (bit 12)
    // as always 1.  Do not derive them from transient motion/error state.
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

    if (mode_display_ == 8) {
        sw = static_cast<uint16_t>(sw | 0x0400U | 0x1000U);
    }
    if (following_error_warning_ || warning_code_ != 0U) sw |= 0x0080U;  // bit 7: warning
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
    double effective_decel = std::max(1.0, decel_cps2);
    // Torque limits also bound the deceleration/torque available while a stop
    // ramp is active (manual: 60E0h/60E1h/6072h limit torque in all modes).
    const double tpos = static_cast<double>(std::min(torque_limit_pos_, max_torque_limit_));
    const double tneg = static_cast<double>(std::min(torque_limit_neg_, max_torque_limit_));
    const double apos = std::max(0.0, cfg_.max_acceleration_cps2) *
                        std::min(1.0, tpos / 1000.0);
    const double aneg = std::max(0.0, cfg_.max_deceleration_cps2) *
                        std::min(1.0, tneg / 1000.0);
    if (vel_cps_ > 0.0) {
        effective_decel = std::min(effective_decel, aneg);
    } else if (vel_cps_ < 0.0) {
        effective_decel = std::min(effective_decel, apos);
    }
    const double max_dv = effective_decel * dt_sec;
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

bool Cia402ServoDevice::quick_stop_holds_position() const noexcept {
    // Manual 605Ah: 5/6/7 "保持位置锁定状态" (ramp 6084/609A, ramp 6085,
    // immediate torque stop respectively).  Options 0/1/2/3 end in the
    // disabled/free-running state.
    return quick_stop_option_ == 5 || quick_stop_option_ == 6 || quick_stop_option_ == 7;
}

bool Cia402ServoDevice::fault_reaction_holds_position() const noexcept {
    // Manual 605Eh: only the negative codes (-5..-1) keep the drive in the
    // holding/DB state; the positive codes 0..4 complete in Fault.
    return fault_reaction_option_ < 0;
}

void Cia402ServoDevice::step_stop_deceleration(double dt_sec, double decel_cps2, bool immediate) {
    if (immediate) {
        vel_cps_ = 0.0;
    } else {
        update_deceleration(decel_cps2, dt_sec);
    }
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
                const bool immediate = (quick_stop_option_ == 0 ||
                                        quick_stop_option_ == 3 ||
                                        quick_stop_option_ == 7);
                step_stop_deceleration(dt_sec, cfg_.quick_stop_decel_cps2, immediate);
                if (std::abs(vel_cps_) <= 1e-3) {
                    vel_cps_ = 0.0;
                    if (!quick_stop_holds_position()) {
                        (void)finish_stop_with_brake(Cia402State::SwitchOnDisabled, dt_sec);
                    }
                }
            } else if (!bit_switch_on || !bit_enable_op) {
                // Disable-operation stopping follows 605Ch.  -4/-2/1 are ramp
                // stops (6084/609A are not modeled, so 6085's ramp is used as
                // the conservative approximation); -3/-1/0 are immediate/free
                // stops in this kinematic model.
                const bool ramp_stop = disable_operation_option_ == -4;
                if (ramp_stop) {
                    update_deceleration(cfg_.quick_stop_decel_cps2, dt_sec);
                    if (std::abs(vel_cps_) > 1e-3) break;
                }
                vel_cps_ = 0.0;

                // A holding brake must only engage after standstill.  If the
                // configured engage delay is active, wait before completing
                // the PDS transition, as the manual requires for the brake.
                if (cfg_.brake_engage_ms > 0.0 && brake_released_) {
                    if (!brake_engaging_) {
                        brake_engaging_ = true;
                        brake_timer_ms_ = 0.0;
                    }
                    brake_timer_ms_ += dt_sec * 1000.0;
                    if (brake_timer_ms_ >= cfg_.brake_engage_ms) {
                        brake_engaging_ = false;
                        brake_released_ = false;
                        state_ = !bit_switch_on ? Cia402State::ReadyToSwitchOn : Cia402State::SwitchedOn;
                    }
                } else {
                    state_ = !bit_switch_on ? Cia402State::ReadyToSwitchOn : Cia402State::SwitchedOn;
                    brake_released_ = (cfg_.brake_release_ms <= 0.0);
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
            const bool immediate = (quick_stop_option_ == 0 ||
                                    quick_stop_option_ == 3 ||
                                    quick_stop_option_ == 7);
            step_stop_deceleration(dt_sec, cfg_.quick_stop_decel_cps2, immediate);
            if (std::abs(vel_cps_) <= 1e-3) {
                vel_cps_ = 0.0;
                if (!quick_stop_holds_position()) {
                    (void)finish_stop_with_brake(Cia402State::SwitchOnDisabled, dt_sec);
                }
            }
        }
        break;

        case Cia402State::FaultReactionActive: {
            const int16_t option = fault_reaction_option_;
            const bool immediate = (option == 0 || option == 3 || option == 4 ||
                                    option == 7 || option == -1 || option == -4 ||
                                    option == -5);
            step_stop_deceleration(dt_sec, cfg_.quick_stop_decel_cps2, immediate);
            if (std::abs(vel_cps_) <= 1e-3) {
                vel_cps_ = 0.0;
                // "Hold DB" in 605Eh describes the motor-output state during
                // the stop, not a permanently held PDS state.  Once the fault
                // reaction has finished, the CiA 402 PDS is in Fault and reset
                // is handled by the bit-7 edge there.
                (void)finish_stop_with_brake(Cia402State::Fault, dt_sec);
            }
            break;
        }

        case Cia402State::Fault:
            vel_cps_ = 0.0;
            if (fault_reset_edge) {
                error_code_ = cia402_err::kNoError;
                manufacturer_error_code_ = 0U;
                warning_code_ = 0U;
                manufacturer_warning_code_ = 0U;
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
    const double motor_soft_min = static_cast<double>(cfg_.soft_limit_min) * scale;
    const double motor_soft_max = static_cast<double>(cfg_.soft_limit_max) * scale;

    // 60E0h/60E1h (directional) and 6072h (absolute) are in 0.1 % rated
    // torque.  With the kinematic torque proxy 1000 == max acceleration, they
    // directly cap the positive/negative acceleration used below.
    const double torque_pos = static_cast<double>(std::min(torque_limit_pos_, max_torque_limit_));
    const double torque_neg = static_cast<double>(std::min(torque_limit_neg_, max_torque_limit_));
    // The torque proxy maps 1000 (100 % of the configured acceleration) to
    // the rated torque reference.  A limit above 1000 therefore cannot make
    // the axis accelerate faster than 60C5/60C6; a lower limit scales the
    // available acceleration proportionally (0 means no motion in that
    // direction).  Default 3000 leaves 60C5/60C6 as the effective maximum.
    const double a_pos = std::max(0.0, cfg_.max_acceleration_cps2) *
                         std::min(1.0, torque_pos / 1000.0);
    const double a_neg = std::max(0.0, cfg_.max_deceleration_cps2) *
                         std::min(1.0, torque_neg / 1000.0);

    // 1. First-cycle enable jump protection: reject dangerous command step on enable!
    if (just_entered_op_enabled_) {
        const double jump = std::abs(motor_target - pos_counts_);
        if (jump > motor_jump_thresh) {
            following_error_ = motor_target - pos_counts_;
            following_error_warning_ = true;
            trigger_fault(cia402_err::kEnableJumpError,
                          cia402_err::kManufacturerFollowingError);
            return;
        }
    }

    // 2. Z-axis / vertical holding brake release delay.  Following-error
    // telemetry/timeout is evaluated uniformly after the state machine step,
    // so this early return must not bypass it.
    if (!brake_released_) {
        brake_timer_ms_ += dt_sec * 1000.0;
        vel_cps_ = 0.0;
        if (brake_timer_ms_ >= cfg_.brake_release_ms) {
            brake_released_ = true;
        }
        return;
    }

    // 3. Soft limits (0x607D).  The Lexium manual compares the ACTUAL position
    // feedback against the limits and alarms/stops after it is exceeded; it
    // does not merely clamp a target before motion.  The clamping fallback is
    // retained only when the user explicitly sets fault_on_soft_limit=false.
    const bool soft_limits_valid = cfg_.enable_soft_limits &&
                                   cfg_.soft_limit_min < cfg_.soft_limit_max;
    double clamped_target = motor_target;
    if (soft_limits_valid) {
        const bool actual_outside =
            pos_counts_ < motor_soft_min || pos_counts_ > motor_soft_max;
        if (actual_outside && cfg_.fault_on_soft_limit) {
            trigger_fault(cia402_err::kSoftLimitExceed);
            return;
        }
        if (!cfg_.fault_on_soft_limit) {
            clamped_target = std::clamp(clamped_target, motor_soft_min, motor_soft_max);
        }
    }

    // 4. Virtual hardware limit switches (0x60FD).  P-OT/N-OT only inhibit the
    // blocked direction and raise the manual's ALF2.0/ALF2.1 warning; they do
    // not turn the drive into a 0x7300 fault.
    const double motor_hw_neg = static_cast<double>(cfg_.hw_limit_neg) * scale;
    const double motor_hw_pos = static_cast<double>(cfg_.hw_limit_pos) * scale;
    const bool neg_lim = forced_neg_limit_ || (cfg_.enable_hw_limits && pos_counts_ <= motor_hw_neg);
    const bool pos_lim = forced_pos_limit_ || (cfg_.enable_hw_limits && pos_counts_ >= motor_hw_pos);
    if (neg_lim && clamped_target < pos_counts_) clamped_target = pos_counts_;
    if (pos_lim && clamped_target > pos_counts_) clamped_target = pos_counts_;

    // 5. Velocity & acceleration limited CSP servo loop (velocity feedforward + relative stopping-distance damping)
    const double err = clamped_target - pos_counts_;
    const double abs_err = std::abs(err);
    const double v_ff = has_prev_target_ ? ((clamped_target - prev_target_counts_) / dt_sec) : 0.0;
    prev_target_counts_ = clamped_target;
    has_prev_target_ = true;

    double v_rel_des = err / dt_sec;
    // Braking towards a positive error needs negative acceleration (a_neg),
    // and vice versa.  The exact discrete-time deadbeat stopping curve gives
    // zero overshoot: d = 0.5*a*dt^2*N*(N+1).
    const double a_brake = (err >= 0.0) ? a_neg : a_pos;
    const double max_dv_brake = a_brake * dt_sec;
    const double one_tick_dist = max_dv_brake * dt_sec;
    if (abs_err > one_tick_dist) {
        const double v_brake =
            std::sqrt(2.0 * a_brake * abs_err + 0.25 * max_dv_brake * max_dv_brake) - 0.5 * max_dv_brake;
        v_rel_des = std::clamp(v_rel_des, -v_brake, v_brake);
    }
    const double desired_vel = v_ff + velocity_offset_cps_ + v_rel_des;
    const double lim_vel = std::clamp(desired_vel, -cfg_.max_velocity_cps, cfg_.max_velocity_cps);
    const double dv = std::clamp(lim_vel - vel_cps_, -a_neg * dt_sec, a_pos * dt_sec);
    const double prev_vel = vel_cps_;
    vel_cps_ += dv;
    pos_counts_ += vel_cps_ * dt_sec;

    // Torque proxy (proportional to acceleration in 0.1% rated torque units),
    // clamped by 60E0h/60E1h/6072h.  The reference is the matching accel or
    // decel limit so the proxy reaches exactly the configured percentage.
    const double accel = (vel_cps_ - prev_vel) / dt_sec;
    const double torque_ref = accel >= 0.0 ? cfg_.max_acceleration_cps2
                                           : cfg_.max_deceleration_cps2;
    const double torque_value =
        (accel / std::max(1.0, torque_ref)) * 1000.0 + static_cast<double>(torque_offset_);
    torque_actual_ = static_cast<int16_t>(
        std::clamp(std::round(torque_value), -static_cast<double>(torque_neg),
                   static_cast<double>(torque_pos)));

    // New actual-position crossing of a software limit is checked after the
    // integration step, matching the manual's feedback-based comparison.
    if (soft_limits_valid && cfg_.fault_on_soft_limit &&
        (pos_counts_ < motor_soft_min || pos_counts_ > motor_soft_max)) {
        trigger_fault(cia402_err::kSoftLimitExceed);
        return;
    }

    // Following error telemetry/warning/timeout is evaluated uniformly every
    // cycle in on_cycle_step(), including brake hold, QuickStop, FaultReaction
    // and non-OP paths.
}

void Cia402ServoDevice::on_cycle_step(double dt_sec, DeviceContext& ctx) {
    if (!ctx.od) return;

    // 1. Unpack RxPDO (SM2) into Object Dictionary if in OP
    if (al_state_ == AlState::Op && !ctx.rx_pdo.empty()) {
        ctx.od->unpack_rx_pdo(ctx.rx_pdo);
    }
    // A rejected cyclic write never applied its candidate value.  Remember
    // the latched validation failure and turn it into a visible CiA 402
    // fault after this cycle's state-machine step (exactly like an invalid
    // SDO-configured mode); silently keeping the old value is not acceptable.
    bool pdo_write_rejected = false;
    uint32_t pdo_reject_mfr_code = cia402_err::kManufacturerParameterRange;
    if (auto failure = ctx.od->take_pdo_write_failure()) {
        last_pdo_reject_abort_ = failure->abort_code;
        pdo_write_rejected = true;
        if (failure->index == 0x607DU) {
            pdo_reject_mfr_code = cia402_err::kManufacturerSoftLimitSetup;
        }
    }

    // Sync live configurable parameters from OD (allows live SDO tuning!)
    const int16_t quick_option_od = ctx.od->get_i16(0x605AU, 0U);
    const int16_t disable_option_od = ctx.od->get_i16(0x605CU, 0U);
    const int16_t fault_option_od = ctx.od->get_i16(0x605EU, 0U);
    const bool invalid_quick_option = !allowed_quick_stop_option(quick_option_od);
    const bool invalid_disable_option =
        !(disable_option_od == -4 || disable_option_od == -3 ||
          disable_option_od == -1 || disable_option_od == 0);
    const bool invalid_fault_option = !allowed_fault_reaction_option(fault_option_od);
    const bool invalid_options =
        invalid_quick_option || invalid_disable_option || invalid_fault_option;
    // Direct OD injection bypasses on_write; never execute an unsupported
    // branch.  Use safe option semantics for this cycle and raise 0x6320.
    quick_stop_option_ = invalid_quick_option ? 2 : quick_option_od;
    disable_operation_option_ = invalid_disable_option ? 0 : disable_option_od;
    fault_reaction_option_ = invalid_fault_option ? 2 : fault_option_od;
    cfg_.following_error_window = ctx.od->get_u32(0x6065U, 0U);
    cfg_.following_error_timeout_ms = ctx.od->get_u16(0x6066U, 0U);
    cfg_.soft_limit_min = ctx.od->get_i32(0x607DU, 1U);
    cfg_.soft_limit_max = ctx.od->get_i32(0x607DU, 2U);
    cfg_.gear_motor_revs = std::max<uint32_t>(1U, ctx.od->get_u32(0x6091U, 1U));
    cfg_.gear_shaft_revs = std::max<uint32_t>(1U, ctx.od->get_u32(0x6091U, 2U));
    const double scale = compute_position_scale();

    auto read_u16_or = [&ctx](uint16_t idx, uint16_t fallback) -> uint16_t {
        if (ctx.od->find_entry(idx, 0U) == nullptr) return fallback;
        return ctx.od->get_u16(idx, 0U);
    };
    torque_limit_pos_ = read_u16_or(0x60E0U, 3000U);
    torque_limit_neg_ = read_u16_or(0x60E1U, 3000U);
    max_torque_limit_ = read_u16_or(0x6072U, 3000U);

    const uint32_t max_vel_od = ctx.od->get_u32(0x607FU, 0U);
    cfg_.max_velocity_cps = static_cast<double>(max_vel_od) * scale;
    // 60C5h/60C6h are profile-mode (PP/PV/HM) acceleration/deceleration
    // limits in the manual; CSP is driven by the device configuration
    // (YAML) max_acceleration_cps2/max_deceleration_cps2 scaled by 6091h.
    // The two objects remain available as compatible OD entries for future
    // profile modes but must not silently cap CSP motion.
    cfg_.max_acceleration_cps2 = std::max(0.0, initial_cfg_.max_acceleration_cps2) * scale;
    cfg_.max_deceleration_cps2 = std::max(0.0, initial_cfg_.max_deceleration_cps2) * scale;
    uint32_t qstop_od = ctx.od->get_u32(0x6085U, 0U);
    if (qstop_od == 0U) {
        qstop_od = 1U;  // manual: 6085 value 0 is forced to 1
        ctx.od->set_u32(0x6085U, 0U, 1U);
    }
    cfg_.quick_stop_decel_cps2 = static_cast<double>(qstop_od) * scale;

    update_digital_outputs(*ctx.od);

    const uint16_t cw = ctx.od->get_u16(0x6040U, 0U);
    const int8_t req_mode = ctx.od->get_i8(0x6060U, 0U);
    if (req_mode == 8) {
        mode_display_ = 8;
    }

    const int32_t raw_target = ctx.od->get_i32(0x607AU, 0U);
    const int32_t position_offset = ctx.od->get_i32(0x60B0U, 0U);
    const uint8_t polarity = ctx.od->get_u8(0x607EU, 0U);
    double commanded_position = static_cast<double>(raw_target) +
                                static_cast<double>(position_offset);
    // Manual 607Eh: bit7 inverts the CSP position command.  In CSP, 60B1 is
    // an external velocity feedforward only when C01.13 (2001:14)=5 and
    // C01.14 (2001:15)>0; bit6 is its polarity.  Likewise 60B2 needs
    // C01.16 (2001:17)=5 and C01.17 (2001:18)>0.  Defaults disable both.
    if ((polarity & 0x80U) != 0U) commanded_position = -commanded_position;
    position_demand_ = clamp_i32(commanded_position);
    const auto od_u16_or_zero = [&ctx](uint16_t idx, uint8_t sub) -> uint16_t {
        return ctx.od->find_entry(idx, sub) == nullptr ? 0U : ctx.od->get_u16(idx, sub);
    };
    const uint16_t vff_source = od_u16_or_zero(0x2001U, 0x14U);
    const uint16_t vff_gain = od_u16_or_zero(0x2001U, 0x15U);
    velocity_offset_cps_ = 0.0;
    if (vff_source == 5U && vff_gain > 0U) {
        velocity_offset_cps_ =
            static_cast<double>(ctx.od->get_i32(0x60B1U, 0U)) * scale *
            (static_cast<double>(vff_gain) / 1000.0);
        if ((polarity & 0x40U) != 0U) velocity_offset_cps_ = -velocity_offset_cps_;
    }
    const uint16_t tff_source = od_u16_or_zero(0x2001U, 0x17U);
    const uint16_t tff_gain = od_u16_or_zero(0x2001U, 0x18U);
    torque_offset_ = 0;
    if (tff_source == 5U && tff_gain > 0U) {
        torque_offset_ = static_cast<int16_t>(std::clamp(
            std::round(static_cast<double>(ctx.od->get_i16(0x60B2U, 0U)) *
                       static_cast<double>(tff_gain) / 1000.0),
            -4000.0, 4000.0));
    }
    const double motor_target = commanded_position * scale;

    // Torque telemetry is a per-cycle observation, not a latched historical
    // value.  A cycle that does not execute the CSP model (disabled, stopped,
    // braking, fault reaction or non-OP) reports zero instead of stale torque.
    torque_actual_ = 0;
    torque_demand_ = 0;

    // A rejected cyclic PDO value is a fault condition before any drive command
    // in this frame is allowed to take effect.  Enabling and integrating one
    // CSP cycle first would produce unintended motion from a frame that the
    // object dictionary already rejected.
    if (pdo_write_rejected) {
        trigger_fault(cia402_err::kParameterIncompatible, pdo_reject_mfr_code);
    }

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
        const bool invalid_decel = false;  // 6085=0 is normalized to 1 above
        update_pds_state_machine(cw, dt_sec);
        if (invalid_mode) {
            trigger_fault(cia402_err::kParameterIncompatible,
                          cia402_err::kManufacturerParameterRange);
        } else if (invalid_soft_limits) {
            trigger_fault(cia402_err::kParameterIncompatible,
                          cia402_err::kManufacturerSoftLimitSetup);
        } else if (invalid_decel || invalid_options) {
            trigger_fault(cia402_err::kParameterIncompatible,
                          cia402_err::kManufacturerParameterRange);
        } else if (state_ == Cia402State::OperationEnabled && mode_display_ == 8) {
            update_csp_physics(motor_target, scale, dt_sec);
        }
    } else if (state_ == Cia402State::FaultReactionActive ||
               state_ == Cia402State::QuickStopActive) {
        if (state_ == Cia402State::FaultReactionActive) {
            const bool immediate = (fault_reaction_option_ == 0 ||
                                    fault_reaction_option_ == 3 ||
                                    fault_reaction_option_ == 4 ||
                                    fault_reaction_option_ == 7 ||
                                    fault_reaction_option_ == -1 ||
                                    fault_reaction_option_ == -4 ||
                                    fault_reaction_option_ == -5);
            step_stop_deceleration(dt_sec, cfg_.quick_stop_decel_cps2, immediate);
            if (std::abs(vel_cps_) <= 1e-3) {
                vel_cps_ = 0.0;
                (void)finish_stop_with_brake(Cia402State::Fault, dt_sec);
            }
        } else {
            const bool immediate = (quick_stop_option_ == 0 ||
                                    quick_stop_option_ == 3 ||
                                    quick_stop_option_ == 7);
            step_stop_deceleration(dt_sec, cfg_.quick_stop_decel_cps2, immediate);
            if (std::abs(vel_cps_) <= 1e-3) {
                vel_cps_ = 0.0;
                if (!quick_stop_holds_position()) {
                    (void)finish_stop_with_brake(Cia402State::SwitchOnDisabled, dt_sec);
                }
            }
        }
    }

    // 3. Touch probe capture (60B8h..60BDh/60D5h..60D8h).  Runs every cycle so
    // injected DI4/DI5 edges are deterministic and independent of a real DI.
    update_touch_probes(*ctx.od);

    // 4. Update digital inputs (0x60FD: bit 0 = neg hw limit, bit 1 = pos hw limit, bit 2 = home)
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
    // Manual 60FD: DI1..DI5 are bits 16..20; DI4/DI5 are the two touch-probe
    // inputs.  Expose their injected levels in the TxPDO status (previous code
    // stored them internally but never wrote them to 60FD).
    // Manual BRU5135401_04: DI4 is TouchProbe2 and DI5 is TouchProbe1.
    // touch_probe_input_levels_ bit0=probe1 bit1=probe2; 60FD bit19=DI4,
    // bit20=DI5.
    if ((touch_probe_input_levels_ & 0x02U) != 0U) din |= (1U << 19U);
    if ((touch_probe_input_levels_ & 0x01U) != 0U) din |= (1U << 20U);
    digital_inputs_ = din;
    warning_code_ = 0U;
    manufacturer_warning_code_ = 0U;
    if (forced_pos_limit_ || (cfg_.enable_hw_limits && pos_counts_ >= motor_hw_pos)) {
        warning_code_ = cia402_err::kHardwareLimit;  // ALF2.0 positive over-travel
        manufacturer_warning_code_ = cia402_err::kManufacturerPosTravelWarning;
    } else if (forced_neg_limit_ ||
               (cfg_.enable_hw_limits && pos_counts_ <= motor_hw_neg)) {
        warning_code_ = 0x5444U;  // ALF2.1 negative over-travel
        manufacturer_warning_code_ = cia402_err::kManufacturerNegTravelWarning;
    }

    // 5. Following-error telemetry and bit 13 are recomputed on EVERY cycle
    // path (OperationEnabled, brake hold, QuickStop, FaultReaction, disabled
    // and non-OP), never left stale from an earlier CSP cycle.
    double monitored_target = motor_target;
    if (cfg_.enable_soft_limits && cfg_.soft_limit_min < cfg_.soft_limit_max) {
        monitored_target = std::clamp(monitored_target,
                                      static_cast<double>(cfg_.soft_limit_min) * scale,
                                      static_cast<double>(cfg_.soft_limit_max) * scale);
    }
    update_following_error_telemetry(monitored_target, scale, dt_sec,
                                     state_ == Cia402State::OperationEnabled);

    // 6. Write updated telemetry back into Object Dictionary & pack TxPDO (SM3)
    statusword_ = compute_statusword();
    const int32_t user_pos = actual_position();
    const int32_t user_vel = actual_velocity();
    const int32_t user_ferr = following_error();
    torque_demand_ = torque_actual_;  // ideal torque loop: demand == actual proxy
    const int32_t encoder_pos_actual =
        clamp_i32(static_cast<double>(user_pos) * compute_position_scale());
    const int32_t encoder_pos_demand =
        clamp_i32(static_cast<double>(position_demand_) * compute_position_scale());

    const uint16_t bus_error = error_code_ != 0U ? error_code_ : warning_code_;
    ctx.od->set_u8(0x1001U, 0U, (bus_error != 0U) ? 0x01U : 0x00U);
    ctx.od->set_u32(0x203FU, 0U, error_code_ != 0U ? manufacturer_error_code_
                                                   : manufacturer_warning_code_);
    ctx.od->set_u16(0x603FU, 0U, bus_error);
    ctx.od->set_u16(0x6041U, 0U, statusword_);
    ctx.od->set_i8(0x6061U, 0U, mode_display_);
    ctx.od->set_i32(0x6062U, 0U, position_demand_);
    ctx.od->set_i32(0x6063U, 0U, encoder_pos_actual);
    ctx.od->set_i32(0x6064U, 0U, user_pos);
    ctx.od->set_i32(0x606CU, 0U, user_vel);
    ctx.od->set_i16(0x6074U, 0U, torque_demand_);
    ctx.od->set_i16(0x6077U, 0U, torque_actual_);
    ctx.od->set_i32(0x60FCU, 0U, encoder_pos_demand);
    ctx.od->set_i32(0x60F4U, 0U, user_ferr);
    ctx.od->set_u32(0x60FDU, 0U, digital_inputs_);

    if (!ctx.tx_pdo.empty()) {
        ctx.od->pack_tx_pdo(ctx.tx_pdo);
    }
}

void Cia402ServoDevice::update_digital_outputs(CoeObjectDict& od) {
    auto* sub1 = od.find_entry(0x60FEU, 1U);
    const auto* sub2 = od.find_entry(0x60FEU, 2U);
    uint32_t mask = 0U;
    if (sub2 != nullptr && sub2->data.size() >= 4U) {
        mask = proto::read_u32_le(sub2->data.data());
    }
    // digital_output_command_ is captured by the on_commit/on_direct_write
    // hooks; no read-back comparison is involved.  Only DO1..DO3 (bits
    // 16..18, manual) selected by the 60FE:2 bit mask are driven, and only
    // after C04.59 (2004:5A) has been set to 2.
    const bool forced_enable = od.get_u16(0x2004U, 0x5AU) == 2U;
    physical_outputs_ = forced_enable
                            ? (digital_output_command_ & mask & 0x00070000U)
                            : 0U;
    digital_output_readback_ = physical_outputs_;
    if (sub1 != nullptr && sub1->data.size() >= 4U) {
        proto::write_u32_le(sub1->data.data(), physical_outputs_);
    }
}

void Cia402ServoDevice::update_touch_probes(CoeObjectDict& od) {
    uint16_t function = od.get_u16(0x60B8U, 0U);
    uint16_t status = touch_probe_status_;

    // Re-enabling a probe clears its "edge stored" flags (CiA 402 60B9h).
    if ((function & 0x0001U) != 0U && (touch_probe_previous_function_ & 0x0001U) == 0U) {
        status = static_cast<uint16_t>(status & ~0x0006U);
    }
    if ((function & 0x0010U) != 0U && (touch_probe_previous_function_ & 0x0010U) == 0U) {
        status = static_cast<uint16_t>(status & ~0x0600U);
    }

    // Process pending injected edges.  Index: 0=p1 rising, 1=p1 falling,
    // 2=p2 rising, 3=p2 falling (same layout as 60BA/BB/BC/BD and 60D5..D8).
    for (uint8_t slot = 0U; slot < 4U; ++slot) {
        const uint8_t bit = static_cast<uint8_t>(1U << slot);
        if ((touch_probe_pending_edges_ & bit) == 0U) continue;
        const bool probe2 = (slot >= 2U);
        const bool rising = (slot == 0U || slot == 2U);
        const uint16_t enable_bit = probe2 ? 0x0010U : 0x0001U;
        const uint16_t continuous_bit = probe2 ? 0x0020U : 0x0002U;
        const uint16_t edge_bit = rising ? (probe2 ? 0x0040U : 0x0004U)
                                         : (probe2 ? 0x0080U : 0x0008U);
        if ((function & enable_bit) == 0U || (function & edge_bit) == 0U) continue;

        touch_probe_positions_[slot] = actual_position();
        touch_probe_counters_[slot] = static_cast<uint16_t>(touch_probe_counters_[slot] + 1U);
        const uint16_t stored_bit = probe2 ? (rising ? 0x0200U : 0x0400U)
                                            : (rising ? 0x0002U : 0x0004U);
        status = static_cast<uint16_t>(status | stored_bit);

        if ((function & continuous_bit) == 0U) {
            // One-shot probe: the drive clears the enable bit after capture.
            function = static_cast<uint16_t>(function & ~enable_bit);
            od.set_u16(0x60B8U, 0U, function);
        }
    }
    touch_probe_pending_edges_ = 0U;

    status = static_cast<uint16_t>(status & ~(0x0001U | 0x0100U));
    if ((function & 0x0001U) != 0U) status = static_cast<uint16_t>(status | 0x0001U);
    if ((function & 0x0010U) != 0U) status = static_cast<uint16_t>(status | 0x0100U);
    touch_probe_status_ = status;
    touch_probe_previous_function_ = function;

    od.set_u16(0x60B9U, 0U, status);
    od.set_i32(0x60BAU, 0U, touch_probe_positions_[0]);
    od.set_i32(0x60BBU, 0U, touch_probe_positions_[1]);
    od.set_i32(0x60BCU, 0U, touch_probe_positions_[2]);
    od.set_i32(0x60BDU, 0U, touch_probe_positions_[3]);
    od.set_u16(0x60D5U, 0U, touch_probe_counters_[0]);
    od.set_u16(0x60D6U, 0U, touch_probe_counters_[1]);
    od.set_u16(0x60D7U, 0U, touch_probe_counters_[2]);
    od.set_u16(0x60D8U, 0U, touch_probe_counters_[3]);
}

void Cia402ServoDevice::update_following_error_telemetry(double target_counts,
                                                         double scale,
                                                         double dt_sec,
                                                         bool monitor_timeout) {
    const double ferr = target_counts - pos_counts_;
    following_error_ = ferr;
    const double window = static_cast<double>(cfg_.following_error_window) * scale;
    const bool over = cfg_.following_error_window > 0U && std::abs(ferr) > window;
    if (over) {
        following_error_warning_ = true;
        if (monitor_timeout) {
            following_err_timer_ms_ += std::max(0.0, dt_sec) * 1000.0;
            if (following_err_timer_ms_ >= static_cast<double>(cfg_.following_error_timeout_ms)) {
                trigger_fault(cia402_err::kFollowingError,
                              cia402_err::kManufacturerFollowingError);
            }
        } else {
            following_err_timer_ms_ = 0.0;
        }
    } else {
        following_error_warning_ = false;
        following_err_timer_ms_ = 0.0;
    }
}

void Cia402ServoDevice::inject_touch_probe_edge(uint8_t probe_number, bool rising) {
    if (probe_number < 1U || probe_number > 2U) return;
    const uint8_t slot = static_cast<uint8_t>((probe_number - 1U) * 2U + (rising ? 0U : 1U));
    touch_probe_pending_edges_ = static_cast<uint8_t>(touch_probe_pending_edges_ | (1U << slot));
}

void Cia402ServoDevice::set_touch_probe_input(uint8_t probe_number, bool active_level) {
    if (probe_number < 1U || probe_number > 2U) return;
    const uint8_t bit = static_cast<uint8_t>(1U << (probe_number - 1U));
    const bool previous = (touch_probe_input_levels_ & bit) != 0U;
    if (active_level) {
        touch_probe_input_levels_ = static_cast<uint8_t>(touch_probe_input_levels_ | bit);
    } else {
        touch_probe_input_levels_ = static_cast<uint8_t>(touch_probe_input_levels_ & ~bit);
    }
    if (previous != active_level) {
        inject_touch_probe_edge(probe_number, active_level);
    }
}

bool Cia402ServoDevice::set_digital_input_level(uint8_t di_number, bool active_level) {
    if (di_number == 4U) {
        set_touch_probe_input(2U, active_level);  // manual: DI4 = TouchProbe2
        return true;
    }
    if (di_number == 5U) {
        set_touch_probe_input(1U, active_level);  // manual: DI5 = TouchProbe1
        return true;
    }
    return false;
}

uint16_t Cia402ServoDevice::touch_probe_counter(uint8_t probe_number, bool rising) const noexcept {
    if (probe_number < 1U || probe_number > 2U) return 0U;
    const std::size_t slot = static_cast<std::size_t>((probe_number - 1U) * 2U + (rising ? 0U : 1U));
    return touch_probe_counters_[slot];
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
        << "\"digital_outputs\":" << physical_outputs_ << ","
        << "\"touch_probe_status\":" << touch_probe_status_ << ","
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
