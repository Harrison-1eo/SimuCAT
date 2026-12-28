#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "simucat/sim/cia402_servo.hpp"
#include "simucat/sim/clock.hpp"
#include "simucat/sim/topology_graph.hpp"

namespace simucat::sim {

struct TopologySlaveSpec {
    std::string name;
    std::string type = "cia402_servo";
    std::string esi_path;
    std::string esi_device;  // optional name/type when the ESI contains multiple devices
    uint16_t station_alias = 0;
    uint32_t serial_number = 0;
    bool require_dc_sync0 = true;
    double clock_drift_ppm = 0.0;
    Cia402ServoConfig servo_cfg;
};

struct TopologyConfig {
    std::string name;
    uint32_t wire_delay_ns = 300U;
    uint32_t cycle_time_us = 1000U;
    bool require_dc_sync0 = true;
    std::vector<TopologySlaveSpec> slaves;
};

struct TopologyLoadResult {
    bool ok = false;
    TopologyConfig config;
    std::string error;
};

// Zero-dependency YAML loader for SimuCAT topology configuration files.
class TopologyLoader {
public:
    [[nodiscard]] static TopologyLoadResult parse_file(const std::string& yaml_path);
    [[nodiscard]] static TopologyLoadResult parse_string(const std::string& yaml_text,
                                                         const std::string& base_dir = ".");

    // Instantiates a complete TopologyGraph (compiling ESI -> SII and attaching CiA402 servo models).
    [[nodiscard]] static bool build_bus(const TopologyConfig& cfg,
                                        TopologyGraph& bus,
                                        std::string& error_out);
};

}  // namespace simucat::sim
