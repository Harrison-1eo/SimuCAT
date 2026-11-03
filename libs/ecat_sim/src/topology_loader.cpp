#include "simucat/sim/topology_loader.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <sstream>

#include "simucat/esi/esi_model.hpp"
#include "simucat/sii/sii_compiler.hpp"

namespace simucat::sim {

namespace {

std::string trim(std::string_view sv) {
    std::size_t a = 0;
    while (a < sv.size() && std::isspace(static_cast<unsigned char>(sv[a]))) ++a;
    std::size_t b = sv.size();
    while (b > a && std::isspace(static_cast<unsigned char>(sv[b - 1]))) --b;
    return std::string(sv.substr(a, b - a));
}

std::string strip_comment(std::string_view line) {
    bool in_single = false;
    bool in_double = false;
    for (std::size_t i = 0; i < line.size(); ++i) {
        const char c = line[i];
        if (c == '\'' && !in_double) in_single = !in_single;
        else if (c == '"' && !in_single) in_double = !in_double;
        else if (c == '#' && !in_single && !in_double) {
            return std::string(line.substr(0, i));
        }
    }
    return std::string(line);
}

std::string unquote(std::string s) {
    s = trim(s);
    if (s.size() >= 2 && ((s.front() == '"' && s.back() == '"') || (s.front() == '\'' && s.back() == '\''))) {
        return s.substr(1, s.size() - 2);
    }
    return s;
}

bool parse_bool_val(const std::string& s) {
    std::string l = unquote(s);
    std::transform(l.begin(), l.end(), l.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return l == "true" || l == "1" || l == "yes" || l == "on";
}

void apply_slave_kv(TopologySlaveSpec& sp, const std::string& key, const std::string& raw_val, const std::string& base_dir) {
    const std::string val = unquote(raw_val);
    if (key == "name") {
        sp.name = val;
        sp.servo_cfg.axis_name = val;
    } else if (key == "type") {
        sp.type = val;
    } else if (key == "esi") {
        std::filesystem::path p(val);
        if (p.is_relative() && !base_dir.empty()) {
            sp.esi_path = (std::filesystem::path(base_dir) / p).lexically_normal().string();
        } else {
            sp.esi_path = val;
        }
    } else if (key == "station_alias") {
        sp.station_alias = static_cast<uint16_t>(std::stoul(val, nullptr, 0));
    } else if (key == "serial_number") {
        sp.serial_number = static_cast<uint32_t>(std::stoul(val, nullptr, 0));
        sp.servo_cfg.serial_no = sp.serial_number;
    } else if (key == "require_dc_sync0") {
        sp.require_dc_sync0 = parse_bool_val(val);
    } else if (key == "clock_drift_ppm") {
        sp.clock_drift_ppm = std::stod(val);
    } else if (key == "encoder_counts_per_rev") {
        sp.servo_cfg.encoder_counts_per_rev = static_cast<uint32_t>(std::stoul(val, nullptr, 0));
        sp.servo_cfg.feed_constant = sp.servo_cfg.encoder_counts_per_rev;
    } else if (key == "initial_position") {
        sp.servo_cfg.initial_position = static_cast<int32_t>(std::stol(val, nullptr, 0));
    } else if (key == "max_velocity_cps") {
        sp.servo_cfg.max_velocity_cps = std::stod(val);
    } else if (key == "max_acceleration_cps2") {
        sp.servo_cfg.max_acceleration_cps2 = std::stod(val);
    } else if (key == "quick_stop_decel_cps2") {
        sp.servo_cfg.quick_stop_decel_cps2 = std::stod(val);
    } else if (key == "following_error_window") {
        sp.servo_cfg.following_error_window = static_cast<uint32_t>(std::stoul(val, nullptr, 0));
    } else if (key == "following_error_timeout_ms") {
        sp.servo_cfg.following_error_timeout_ms = static_cast<uint16_t>(std::stoul(val, nullptr, 0));
    } else if (key == "enable_jump_threshold") {
        sp.servo_cfg.enable_jump_threshold = static_cast<uint32_t>(std::stoul(val, nullptr, 0));
    } else if (key == "soft_limit_min") {
        sp.servo_cfg.soft_limit_min = static_cast<int32_t>(std::stol(val, nullptr, 0));
    } else if (key == "soft_limit_max") {
        sp.servo_cfg.soft_limit_max = static_cast<int32_t>(std::stol(val, nullptr, 0));
    } else if (key == "enable_soft_limits") {
        sp.servo_cfg.enable_soft_limits = parse_bool_val(val);
    } else if (key == "fault_on_soft_limit") {
        sp.servo_cfg.fault_on_soft_limit = parse_bool_val(val);
    } else if (key == "enable_hw_limits") {
        sp.servo_cfg.enable_hw_limits = parse_bool_val(val);
    } else if (key == "hw_limit_neg") {
        sp.servo_cfg.hw_limit_neg = static_cast<int32_t>(std::stol(val, nullptr, 0));
    } else if (key == "hw_limit_pos") {
        sp.servo_cfg.hw_limit_pos = static_cast<int32_t>(std::stol(val, nullptr, 0));
    } else if (key == "brake_release_ms") {
        sp.servo_cfg.brake_release_ms = std::stod(val);
    } else if (key == "brake_engage_ms") {
        sp.servo_cfg.brake_engage_ms = std::stod(val);
    } else if (key == "gear_motor_revs") {
        sp.servo_cfg.gear_motor_revs = static_cast<uint32_t>(std::stoul(val, nullptr, 0));
    } else if (key == "gear_shaft_revs") {
        sp.servo_cfg.gear_shaft_revs = static_cast<uint32_t>(std::stoul(val, nullptr, 0));
    } else if (key == "feed_constant") {
        sp.servo_cfg.feed_constant = static_cast<uint32_t>(std::stoul(val, nullptr, 0));
    }
}

}  // namespace

TopologyLoadResult TopologyLoader::parse_file(const std::string& yaml_path) {
    std::ifstream ifs(yaml_path);
    if (!ifs.is_open()) {
        TopologyLoadResult res;
        res.error = "Failed to open topology YAML file: " + yaml_path;
        return res;
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    const std::string base_dir = std::filesystem::path(yaml_path).parent_path().string();
    return parse_string(oss.str(), base_dir);
}

TopologyLoadResult TopologyLoader::parse_string(const std::string& yaml_text, const std::string& base_dir) {
    TopologyLoadResult res;
    std::istringstream iss(yaml_text);
    std::string raw_line;
    std::string section;
    int line_no = 0;

    try {
        while (std::getline(iss, raw_line)) {
            ++line_no;
            const std::string cleaned = strip_comment(raw_line);
            const std::string trimmed = trim(cleaned);
            if (trimmed.empty()) continue;

            std::size_t indent = 0;
            while (indent < cleaned.size() && cleaned[indent] == ' ') ++indent;

            if (indent == 0) {
                const auto colon = trimmed.find(':');
                if (colon == std::string::npos) continue;
                const std::string key = trim(trimmed.substr(0, colon));
                const std::string val = unquote(trimmed.substr(colon + 1));
                if (val.empty()) {
                    section = key;
                } else {
                    section.clear();
                    if (key == "name") res.config.name = val;
                }
                continue;
            }

            if (section == "bus") {
                const auto colon = trimmed.find(':');
                if (colon == std::string::npos) continue;
                const std::string key = trim(trimmed.substr(0, colon));
                const std::string val = unquote(trimmed.substr(colon + 1));
                if (key == "wire_delay_ns") res.config.wire_delay_ns = static_cast<uint32_t>(std::stoul(val, nullptr, 0));
                else if (key == "cycle_time_us") res.config.cycle_time_us = static_cast<uint32_t>(std::stoul(val, nullptr, 0));
                else if (key == "require_dc_sync0") res.config.require_dc_sync0 = parse_bool_val(val);
            } else if (section == "slaves") {
                if (trimmed.rfind("- ", 0) == 0) {
                    TopologySlaveSpec sp;
                    sp.require_dc_sync0 = res.config.require_dc_sync0;
                    res.config.slaves.push_back(std::move(sp));
                    const std::string rest = trim(trimmed.substr(2));
                    const auto colon = rest.find(':');
                    if (colon != std::string::npos) {
                        const std::string key = trim(rest.substr(0, colon));
                        const std::string val = rest.substr(colon + 1);
                        apply_slave_kv(res.config.slaves.back(), key, val, base_dir);
                    }
                } else if (!res.config.slaves.empty()) {
                    const auto colon = trimmed.find(':');
                    if (colon == std::string::npos) continue;
                    const std::string key = trim(trimmed.substr(0, colon));
                    const std::string val = trimmed.substr(colon + 1);
                    if (key == "servo" || key == "config") {
                        continue;  // Nested mapping header; child keys applied directly to slave
                    }
                    apply_slave_kv(res.config.slaves.back(), key, val, base_dir);
                }
            }
        }
    } catch (const std::exception& ex) {
        res.ok = false;
        res.error = "YAML parse error at line " + std::to_string(line_no) + ": " + ex.what();
        return res;
    }

    res.ok = true;
    return res;
}

bool TopologyLoader::build_bus(const TopologyConfig& cfg, TopologyGraph& bus, std::string& error_out) {
    bus.set_master_wire_delay_ns(cfg.wire_delay_ns);

    for (std::size_t i = 0; i < cfg.slaves.size(); ++i) {
        const auto& sp = cfg.slaves[i];
        if (sp.type != "cia402_servo" && sp.type != "lexium18me") {
            error_out = "Unsupported Phase 1 slave type '" + sp.type + "' for slave '" + sp.name + "'";
            return false;
        }
        const uint32_t effective_serial =
            (sp.serial_number != 0U) ? sp.serial_number : static_cast<uint32_t>(1001U + i);

        std::optional<esi::EsiDevice> esi_dev;
        std::vector<uint8_t> sii_img;

        if (!sp.esi_path.empty()) {
            auto parsed = esi::parse_esi_file(sp.esi_path);
            if (!parsed.ok || parsed.file.devices.empty()) {
                error_out = "Failed to load ESI '" + sp.esi_path + "': " + parsed.error;
                return false;
            }
            esi_dev = parsed.file.devices.front();
            sii::SiiCompileOptions opts;
            opts.station_alias = sp.station_alias;
            opts.serial_number = effective_serial;
            sii_img = sii::SiiCompiler::compile(*esi_dev, opts);
        }

        Cia402ServoConfig scfg = sp.servo_cfg;
        if (scfg.axis_name.empty()) {
            scfg.axis_name = sp.name.empty() ? ("axis_" + std::to_string(i)) : sp.name;
        }
        if (esi_dev.has_value()) {
            scfg.vendor_id = esi_dev->vendor_id;
            scfg.product_code = esi_dev->product_code;
            scfg.revision_no = esi_dev->revision_no;
        }
        scfg.serial_no = effective_serial;

        auto behavior = std::make_unique<Cia402ServoDevice>(scfg);
        auto& node = bus.add_slave(
            sp.name.empty() ? scfg.axis_name : sp.name,
            std::move(behavior),
            std::move(esi_dev),
            std::move(sii_img));
        node.esc.set_require_dc_sync0_for_op(sp.require_dc_sync0);
        node.esc.set_clock_drift_ppm(sp.clock_drift_ppm);
    }

    bus.connect_daisy_chain(cfg.wire_delay_ns);
    return true;
}

}  // namespace simucat::sim
