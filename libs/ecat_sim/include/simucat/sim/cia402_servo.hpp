#pragma once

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
    double max_acceleration_cps2 = 5'000'000'000.0; // rapid servo response
    double quick_stop_decel_cps2 = 2'147'483'647.0; // ESI default for object 6085h

    // Safety & protection limits (ESI defaults where available)
    uint32_t following_error_window = 1'048'576U;   // 6065h: 0x100000
    uint16_t following_error_timeout_ms = 0U;       // 6066h: 0 = immediate trip on violation
    uint32_t enable_jump_threshold = 1'048'576U;    // simulator first-cycle jump protection

    bool enable_soft_limits = true;
    int32_t soft_limit_min = INT32_MIN;
    int32_t soft_limit_max = INT32_MAX;
    bool fault_on_soft_limit = false;               // false = clamp, true = fault 0x8612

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
inline constexpr uint16_t kHardwareLimit    = 0x7300U;
inline constexpr uint16_t kFollowingError   = 0x8611U;
inline constexpr uint16_t kSoftLimitExceed  = 0x8612U;
inline constexpr uint16_t kEnableJumpError  = 0x8611U;  // Lexium reports following/cmd jump as 0x8611
inline constexpr uint16_t kExternalFault         = 0xFF01U;
inline constexpr uint16_t kParameterIncompatible = 0x6320U;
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
    [[nodiscard]] int32_t actual_position() const noexcept;
    [[nodiscard]] int32_t actual_velocity() const noexcept;
    // Following error in user units, matching 0x60F4h.
    [[nodiscard]] int32_t following_error() const noexcept;
    [[nodiscard]] uint32_t digital_inputs() const noexcept { return digital_inputs_; }
    [[nodiscard]] bool brake_released() const noexcept { return brake_released_; }
    [[nodiscard]] const Cia402ServoConfig& config() const noexcept { return cfg_; }

    // Programmatic fault/limit injection helpers
    void set_forced_hw_limits(bool neg_active, bool pos_active, bool home_active = false) noexcept;
    void inject_fault(uint16_t error_code) noexcept;

private:
    void populate_object_dictionary(CoeObjectDict& od);
    void update_pds_state_machine(uint16_t controlword, double dt_sec);
    void update_csp_physics(double motor_target, double scale, double dt_sec);
    void update_deceleration(double decel_cps2, double dt_sec);
    bool finish_stop_with_brake(Cia402State next_state, double dt_sec);
    void trigger_fault(uint16_t code) noexcept;
    [[nodiscard]] double compute_position_scale() const noexcept;
    [[nodiscard]] uint16_t compute_statusword() const noexcept;

    Cia402ServoConfig cfg_;
    Cia402State state_ = Cia402State::NotReadyToSwitchOn;
    AlState al_state_ = AlState::Init;

    uint16_t last_controlword_ = 0;
    uint16_t statusword_ = 0;
    uint16_t error_code_ = 0;
    int8_t mode_display_ = 8;  // CSP
    int16_t quick_stop_option_ = 2;
    uint32_t feed_shaft_revs_ = 1U;

    double pos_counts_ = 0.0;
    double vel_cps_ = 0.0;
    double prev_target_counts_ = 0.0;
    bool has_prev_target_ = false;
    int16_t torque_actual_ = 0;
    int32_t following_error_ = 0;
    bool following_error_warning_ = false;

    bool just_entered_op_enabled_ = false;
    bool brake_released_ = true;
    bool brake_engaging_ = false;
    double brake_timer_ms_ = 0.0;
    double following_err_timer_ms_ = 0.0;

    uint32_t digital_inputs_ = 0;
    bool forced_neg_limit_ = false;
    bool forced_pos_limit_ = false;
    bool forced_home_switch_ = false;
};

}  // namespace simucat::sim
