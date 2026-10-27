#pragma once

#include <cstdint>
#include <map>
#include <span>
#include <string>

#include "simucat/esi/esi_model.hpp"
#include "simucat/sim/coe_engine.hpp"
#include "simucat/sim/esc_core.hpp"

namespace simucat::sim {

// Context passed to IDeviceBehavior hooks (mirrors Phase 2 Plugin ABI).
struct DeviceContext {
    uint16_t slave_index = 0;
    const esi::EsiDevice* esi = nullptr;
    CoeObjectDict* od = nullptr;
    EscCore* esc = nullptr;
    std::span<const uint8_t> rx_pdo;
    std::span<uint8_t> tx_pdo;
};

// Abstract device behavior interface (Phase 1: Cia402ServoDevice; Phase 2: Generic/MDP/IO/Plugin ABI).
class IDeviceBehavior {
public:
    virtual ~IDeviceBehavior() = default;

    virtual void on_init(DeviceContext& ctx) = 0;
    virtual uint16_t validate_al_transition(AlState /*old_state*/, AlState /*new_state*/) {
        return al_status::kNoError;
    }
    virtual void on_al_state_change(AlState /*old_state*/, AlState /*new_state*/) {}
    virtual void on_cycle_step(double dt_sec, DeviceContext& ctx) = 0;

    // Returns a JSON-formatted snapshot of internal telemetry for CLI/TUI/tests.
    [[nodiscard]] virtual std::string inspect_state_json() const = 0;

    // Runtime command hook (e.g., inject limit switch, inject fault, release brake).
    virtual bool handle_command(const std::string& /*cmd*/, const std::map<std::string, std::string>& /*args*/) {
        return false;
    }
};

}  // namespace simucat::sim
