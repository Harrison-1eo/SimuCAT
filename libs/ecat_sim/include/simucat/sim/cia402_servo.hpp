#pragma once

#include <array>
#include <cstdint>
#include <map>
#include <string>

#include "simucat/sim/device_behavior.hpp"

namespace simucat::sim {

// CiA 402 Power Drive System (PDS) states
enum class Cia402State : uint8_t {
    NotReadyToSwitchOn = 0,
    SwitchOnDisabled,
    ReadyToSwitchOn,
    SwitchedOn,
    OperationEnabled,
    QuickStopActive,
    FaultReactionActive,
    Fault,
};

[[nodiscard]] const char* cia402_state_name(Cia402State st) noexcept;

// Configuration parameters for Lexium 18ME (and general CiA 402 servos)
struct Cia402ServoConfig {
    std::string axis_name = "axis_0";
    uint32_t vendor_id = 0x00000BC6U;       // Schneider Electric (LXM18ME V001)
    uint32_t product_code = 0x00096041U;    // LXM18ME_EtherCAT
    uint32_t revision_no = 0x00000001U;
    uint32_t serial_no = 0U;

    // 23-bit optical encoder = 8,388,608 counts/rev.  Position/velocity
    // telemetry and the CiA 402 objects use user (shaft) units.  The 6091h
    // gear ratio converts these to internal motor counts.
    uint32_t gear_motor_revs = 1U;
    uint32_t gear_shaft_revs = 1U;

    int32_t initial_position = 0;
    double max_velocity_cps = 104'857'600.0;        // ESI default for object 607Fh
    double max_acceleration_cps2 = 4'294'967'295.0; // 60C5, user units (UDINT max)
    double max_deceleration_cps2 = 4'294'967'295.0; // 60C6, user units (UDINT max)
    double quick_stop_decel_cps2 = 2'147'483'647.0; // ESI default for object 6085h

    // Safety & protection limits (ESI defaults where available)
    uint32_t following_error_window = 1'048'576U;   // 6065h: 0x100000
    uint16_t following_error_timeout_ms = 0U;       // 6066h: 0 = immediate trip on violation
    uint32_t enable_jump_threshold = 1'048'576U;    // simulator first-cycle jump protection

    bool enable_soft_limits = true;
    int32_t soft_limit_min = INT32_MIN;
    int32_t soft_limit_max = INT32_MAX;
    // Lexium 18ME manual: exceeding 607Dh limits is an alarm/stop condition.
    // false is retained as an explicitly documented simulation-only clamping
    // fallback, not the default device behavior.
    bool fault_on_soft_limit = true;                // false = clamp, true = fault 0x8612

    bool enable_hw_limits = true;
    int32_t hw_limit_neg = -120'000'000;
    int32_t hw_limit_pos =  120'000'000;

    // Holding brake delay (e.g., Z-axis vertical brake: 50ms)
    double brake_release_ms = 0.0;
    double brake_engage_ms = 0.0;
};

// Standard CiA 402 Error Codes (0x603F)
namespace cia402_err {
inline constexpr uint16_t kNoError          = 0x0000U;
// 0x5443/0x5444 are the manual's positive/negative over-travel WARNINGS
// (ALF2.0/ALF2.1), not a 0x7300 fault.  Legacy name kept for source
// compatibility; the hardware-limit path treats it as a warning.
inline constexpr uint16_t kHardwareLimit    = 0x5443U;
inline constexpr uint16_t kFollowingError   = 0x8611U;
// The manual describes soft-limit over-travel as alarm/stop but does not
// assign a distinct 603F code.  0x8612 is a clearly documented SimuCAT
// extension for that behavior.
inline constexpr uint16_t kSoftLimitExceed  = 0x8612U;
inline constexpr uint16_t kEnableJumpError  = 0x8611U;  // Lexium reports following/cmd jump as 0x8611
inline constexpr uint16_t kExternalFault         = 0xFF00U;  // manual user-defined exception
inline constexpr uint16_t kParameterIncompatible = 0x6320U;
// 203Fh is a 32-bit manufacturer code; low 16 bits are the vendor error code.
inline constexpr uint32_t kManufacturerFollowingError = 0x00000470U;
inline constexpr uint32_t kManufacturerParameterRange = 0x00000031U;
inline constexpr uint32_t kManufacturerSoftLimitSetup = 0x00000841U;
inline constexpr uint32_t kManufacturerPosTravelWarning = 0x00000F20U;
inline constexpr uint32_t kManufacturerNegTravelWarning = 0x00000F21U;
}  // namespace cia402_err

// Schneider Lexium 18ME 23-bit CSP CiA 402 Servo Drive Model
class Cia402ServoDevice final : public IDeviceBehavior {
public:
    explicit Cia402ServoDevice(Cia402ServoConfig cfg = {});

    void on_init(DeviceContext& ctx) override;
    void on_al_state_change(AlState old_state, AlState new_state) override;
    void on_cycle_step(double dt_sec, DeviceContext& ctx) override;
    [[nodiscard]] std::string inspect_state_json() const override;
    bool handle_command(const std::string& cmd, const std::map<std::string, std::string>& args) override;

    // Telemetry getters for unit tests and CLI monitoring (clamped to int32_t to prevent UB)
    [[nodiscard]] Cia402State pds_state() const noexcept { return state_; }
    [[nodiscard]] uint16_t statusword() const noexcept { return statusword_; }
    [[nodiscard]] uint16_t error_code() const noexcept { return error_code_; }
    [[nodiscard]] uint32_t manufacturer_error_code() const noexcept { return manufacturer_error_code_; }
    [[nodiscard]] uint16_t warning_code() const noexcept { return warning_code_; }
    [[nodiscard]] int16_t torque_demand() const noexcept { return torque_demand_; }
    [[nodiscard]] int32_t actual_position() const noexcept;
    [[nodiscard]] int32_t actual_velocity() const noexcept;
    // Following error in user units, matching 0x60F4h.
    [[nodiscard]] int32_t following_error() const noexcept;
    [[nodiscard]] uint32_t digital_inputs() const noexcept { return digital_inputs_; }
    [[nodiscard]] bool brake_released() const noexcept { return brake_released_; }
    [[nodiscard]] const Cia402ServoConfig& config() const noexcept { return cfg_; }

    // This is the topology cycle_time_us propagated by the loader; the
    // 1C32h/1C33h Cycle Time objects are programmed from it in nanoseconds.
    bool set_cycle_time_us(uint32_t cycle_time_us);
    [[nodiscard]] uint32_t cycle_time_us() const noexcept { return cycle_time_us_; }

    // Programmatic fault/limit injection helpers
    void set_forced_hw_limits(bool neg_active, bool pos_active, bool home_active = false) noexcept;
    void inject_fault(uint16_t error_code) noexcept;

    // Touch-probe / DI injection.  probe_number is 1 or 2.  An injected edge
    // is processed by the next on_cycle_step() using the 60B8h function bits
    // (enable, edge selection, one-shot/continuous) exactly like a real DI4/DI5
    // edge.  set_touch_probe_input() models a level change and derives the
    // edge; set_digital_input_level() accepts the physical DI number (4 or 5).
    void inject_touch_probe_edge(uint8_t probe_number, bool rising);
    void set_touch_probe_input(uint8_t probe_number, bool active_level);
    bool set_digital_input_level(uint8_t di_number, bool active_level);
    [[nodiscard]] uint16_t touch_probe_status() const noexcept { return touch_probe_status_; }
    [[nodiscard]] uint16_t touch_probe_counter(uint8_t probe_number, bool rising) const noexcept;

    // Logical state of the 60FEh physical outputs after applying the 60FE:2
    // force mask to 60FE:1 (bits 16..18 are DO1..DO3 on the real drive).
    [[nodiscard]] uint32_t digital_outputs() const noexcept { return physical_outputs_; }
    [[nodiscard]] uint32_t physical_outputs() const noexcept { return physical_outputs_; }
    [[nodiscard]] uint32_t last_pdo_reject_abort_code() const noexcept { return last_pdo_reject_abort_; }

private:
    void populate_object_dictionary(CoeObjectDict& od);
    void update_pds_state_machine(uint16_t controlword, double dt_sec);
    void update_csp_physics(double motor_target, double scale, double dt_sec);
    void update_deceleration(double decel_cps2, double dt_sec);
    bool finish_stop_with_brake(Cia402State next_state, double dt_sec);
    void trigger_fault(uint16_t code, uint32_t manufacturer_code = 0U) noexcept;
    [[nodiscard]] double compute_position_scale() const noexcept;
    [[nodiscard]] uint16_t compute_statusword() const noexcept;
    void update_touch_probes(CoeObjectDict& od);
    void update_digital_outputs(CoeObjectDict& od);
    void update_following_error_telemetry(double target_counts, double scale, double dt_sec,
                                         bool monitor_timeout);
    [[nodiscard]] bool quick_stop_holds_position() const noexcept;
    [[nodiscard]] bool fault_reaction_holds_position() const noexcept;
    void step_stop_deceleration(double dt_sec, double decel_cps2, bool immediate);

    Cia402ServoConfig cfg_;
    Cia402ServoConfig initial_cfg_;
    Cia402State state_ = Cia402State::NotReadyToSwitchOn;
    AlState al_state_ = AlState::Init;

    uint16_t last_controlword_ = 0;
    uint16_t statusword_ = 0;
    uint16_t error_code_ = 0;
    uint32_t manufacturer_error_code_ = 0;
    uint16_t warning_code_ = 0;
    uint32_t manufacturer_warning_code_ = 0;
    int8_t mode_display_ = 8;  // CSP
    int16_t quick_stop_option_ = 2;
    int16_t fault_reaction_option_ = 2;
    int16_t disable_operation_option_ = 0;

    uint16_t torque_limit_pos_ = 3000;  // 60E0h (0.1 % rated torque)
    uint16_t torque_limit_neg_ = 3000;  // 60E1h
    uint16_t max_torque_limit_ = 3000;  // 6072h

    CoeObjectDict* od_ = nullptr;
    EscCore* esc_ = nullptr;
    uint32_t cycle_time_us_ = 1000U;

    double pos_counts_ = 0.0;
    double vel_cps_ = 0.0;
    double prev_target_counts_ = 0.0;
    bool has_prev_target_ = false;
    int16_t torque_actual_ = 0;
    // Stored in motor counts as double: clamping to int32 before applying a
    // gear ratio > 1 would halve/extreme-shrink the user-unit following error
    // (and 60F4).  The telemetry getter clamps in user units.
    double following_error_ = 0.0;
    bool following_error_warning_ = false;
    int32_t position_demand_ = 0;
    int16_t torque_demand_ = 0;
    double velocity_offset_cps_ = 0.0;
    int16_t torque_offset_ = 0;

    bool just_entered_op_enabled_ = false;
    bool brake_released_ = true;
    bool brake_engaging_ = false;
    double brake_timer_ms_ = 0.0;
    double following_err_timer_ms_ = 0.0;

    uint32_t digital_inputs_ = 0;
    bool forced_neg_limit_ = false;
    bool forced_pos_limit_ = false;
    bool forced_home_switch_ = false;

    // Touch probe state: positions/counters indexed [probe1 pos, probe1 neg,
    // probe2 pos, probe2 neg]. pending bits use the same order.
    uint16_t touch_probe_previous_function_ = 0;
    uint16_t touch_probe_status_ = 0;
    std::array<int32_t, 4> touch_probe_positions_{};
    std::array<uint16_t, 4> touch_probe_counters_{};
    uint8_t touch_probe_pending_edges_ = 0;
    uint8_t touch_probe_input_levels_ = 0;

    // 60FEh physical outputs: logical (masked) state.  The raw command is kept
    // separately so the OD readback of 60FE:1 can show the actually applied
    // outputs rather than the unmasked command.
    uint32_t physical_outputs_ = 0;
    uint32_t digital_output_command_ = 0;
    uint32_t digital_output_readback_ = 0;
    uint32_t last_pdo_reject_abort_ = 0;
};

}  // namespace simucat::sim
