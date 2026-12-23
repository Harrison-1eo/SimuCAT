#include "simucat/sim/topology_loader.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>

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
        else if (c == '#' && !in_single && !in_double) return std::string(line.substr(0, i));
    }
    return std::string(line);
}

std::string unquote(std::string s) {
    s = trim(s);
    const bool leading_quote = !s.empty() && (s.front() == '"' || s.front() == '\'');
    const bool trailing_quote = !s.empty() && (s.back() == '"' || s.back() == '\'');
    if (leading_quote || trailing_quote) {
        if (s.size() < 2U || s.front() != s.back()) {
            throw std::invalid_argument("unclosed quote in topology value");
        }
        return s.substr(1, s.size() - 2);
    }
    return s;
}

long long parse_integer(std::string_view raw, long long min_value, long long max_value,
                        const char* key) {
    const std::string s = unquote(std::string(raw));
    if (s.empty()) throw std::invalid_argument(std::string(key) + " is empty");
    std::size_t used = 0;
    long long value = 0;
    try {
        value = std::stoll(s, &used, 0);
    } catch (const std::exception&) {
        throw std::invalid_argument(std::string(key) + " is not an integer");
    }
    if (used != s.size() || value < min_value || value > max_value) {
        throw std::invalid_argument(std::string(key) + " is out of range or has trailing data");
    }
    return value;
}

double parse_finite_double(std::string_view raw, double min_value, double max_value,
                           const char* key) {
    const std::string s = unquote(std::string(raw));
    if (s.empty()) throw std::invalid_argument(std::string(key) + " is empty");
    std::size_t used = 0;
    double value = 0.0;
    try {
        value = std::stod(s, &used);
    } catch (const std::exception&) {
        throw std::invalid_argument(std::string(key) + " is not a number");
    }
    if (used != s.size() || !std::isfinite(value) || value < min_value || value > max_value) {
        throw std::invalid_argument(std::string(key) + " is not a finite in-range number");
    }
    return value;
}

bool parse_bool_value(std::string_view raw, const char* key) {
    std::string l = unquote(std::string(raw));
    std::transform(l.begin(), l.end(), l.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (l == "true" || l == "1" || l == "yes" || l == "on") return true;
    if (l == "false" || l == "0" || l == "no" || l == "off") return false;
    throw std::invalid_argument(std::string(key) + " must be a boolean");
}

void apply_slave_kv(TopologySlaveSpec& sp, const std::string& key, const std::string& raw_val,
                    const std::string& base_dir) {
    const std::string val = unquote(raw_val);
    if (key == "name") {
        sp.name = val;
        sp.servo_cfg.axis_name = val;
    } else if (key == "type") {
        sp.type = val;
    } else if (key == "esi") {
        std::filesystem::path p(val);
        sp.esi_path = (p.is_relative() && !base_dir.empty())
                          ? ((std::filesystem::path(base_dir) / p).lexically_normal().string())
                          : val;
    } else if (key == "esi_device") {
        sp.esi_device = val;
    } else if (key == "station_alias") {
        sp.station_alias = static_cast<uint16_t>(parse_integer(val, 0, 65535, "station_alias"));
    } else if (key == "serial_number") {
        sp.serial_number = static_cast<uint32_t>(
            parse_integer(val, 0, std::numeric_limits<uint32_t>::max(), "serial_number"));
        sp.servo_cfg.serial_no = sp.serial_number;
    } else if (key == "require_dc_sync0") {
        sp.require_dc_sync0 = parse_bool_value(val, "require_dc_sync0");
    } else if (key == "clock_drift_ppm") {
        sp.clock_drift_ppm = parse_finite_double(val, -10000.0, 10000.0, "clock_drift_ppm");
    } else if (key == "initial_position") {
        sp.servo_cfg.initial_position = static_cast<int32_t>(
            parse_integer(val, std::numeric_limits<int32_t>::min(),
                          std::numeric_limits<int32_t>::max(), "initial_position"));
    } else if (key == "max_velocity_cps") {
        sp.servo_cfg.max_velocity_cps =
            parse_finite_double(val, 1.0, 4.0e12, "max_velocity_cps");
    } else if (key == "max_acceleration_cps2") {
        sp.servo_cfg.max_acceleration_cps2 =
            parse_finite_double(val, 1.0, 4.0e15, "max_acceleration_cps2");
    } else if (key == "quick_stop_decel_cps2") {
        sp.servo_cfg.quick_stop_decel_cps2 =
            parse_finite_double(val, 1.0, 4.0e15, "quick_stop_decel_cps2");
    } else if (key == "following_error_window") {
        sp.servo_cfg.following_error_window = static_cast<uint32_t>(
            parse_integer(val, 0, std::numeric_limits<uint32_t>::max(), "following_error_window"));
    } else if (key == "following_error_timeout_ms") {
        sp.servo_cfg.following_error_timeout_ms = static_cast<uint16_t>(
            parse_integer(val, 0, 65535, "following_error_timeout_ms"));
    } else if (key == "enable_jump_threshold") {
        sp.servo_cfg.enable_jump_threshold = static_cast<uint32_t>(
            parse_integer(val, 0, std::numeric_limits<uint32_t>::max(), "enable_jump_threshold"));
    } else if (key == "soft_limit_min") {
        sp.servo_cfg.soft_limit_min = static_cast<int32_t>(
            parse_integer(val, std::numeric_limits<int32_t>::min(),
                          std::numeric_limits<int32_t>::max(), "soft_limit_min"));
    } else if (key == "soft_limit_max") {
        sp.servo_cfg.soft_limit_max = static_cast<int32_t>(
            parse_integer(val, std::numeric_limits<int32_t>::min(),
                          std::numeric_limits<int32_t>::max(), "soft_limit_max"));
    } else if (key == "enable_soft_limits") {
        sp.servo_cfg.enable_soft_limits = parse_bool_value(val, "enable_soft_limits");
    } else if (key == "fault_on_soft_limit") {
        sp.servo_cfg.fault_on_soft_limit = parse_bool_value(val, "fault_on_soft_limit");
    } else if (key == "enable_hw_limits") {
        sp.servo_cfg.enable_hw_limits = parse_bool_value(val, "enable_hw_limits");
    } else if (key == "hw_limit_neg") {
        sp.servo_cfg.hw_limit_neg = static_cast<int32_t>(
            parse_integer(val, std::numeric_limits<int32_t>::min(),
                          std::numeric_limits<int32_t>::max(), "hw_limit_neg"));
    } else if (key == "hw_limit_pos") {
        sp.servo_cfg.hw_limit_pos = static_cast<int32_t>(
            parse_integer(val, std::numeric_limits<int32_t>::min(),
                          std::numeric_limits<int32_t>::max(), "hw_limit_pos"));
    } else if (key == "brake_release_ms") {
        sp.servo_cfg.brake_release_ms =
            parse_finite_double(val, 0.0, 600000.0, "brake_release_ms");
    } else if (key == "brake_engage_ms") {
        sp.servo_cfg.brake_engage_ms =
            parse_finite_double(val, 0.0, 600000.0, "brake_engage_ms");
    } else if (key == "gear_motor_revs") {
        sp.servo_cfg.gear_motor_revs = static_cast<uint32_t>(
            parse_integer(val, 1, std::numeric_limits<uint32_t>::max(), "gear_motor_revs"));
    } else if (key == "gear_shaft_revs") {
        sp.servo_cfg.gear_shaft_revs = static_cast<uint32_t>(
            parse_integer(val, 1, std::numeric_limits<uint32_t>::max(), "gear_shaft_revs"));
    } else {
        throw std::invalid_argument("unknown slave key '" + key + "'");
    }
}

void validate_slave(const TopologySlaveSpec& sp, const std::string& where) {
    if (sp.servo_cfg.enable_soft_limits &&
        sp.servo_cfg.soft_limit_min >= sp.servo_cfg.soft_limit_max) {
        throw std::invalid_argument(where + ": soft_limit_min must be less than soft_limit_max");
    }
    if (sp.servo_cfg.enable_hw_limits &&
        sp.servo_cfg.hw_limit_neg > sp.servo_cfg.hw_limit_pos) {
        throw std::invalid_argument(where + ": hw_limit_neg must not exceed hw_limit_pos");
    }
}

}  // namespace

TopologyLoadResult TopologyLoader::parse_file(const std::string& yaml_path) {
    std::error_code regular_error;
    if (!std::filesystem::is_regular_file(yaml_path, regular_error)) {
        TopologyLoadResult res;
        res.error = "Topology YAML path is not a regular file: " + yaml_path;
        return res;
    }
    std::ifstream ifs(yaml_path);
    if (!ifs.is_open()) {
        TopologyLoadResult res;
        res.error = "Failed to open topology YAML file: " + yaml_path;
        return res;
    }
    ifs.seekg(0, std::ios::end);
    const std::streamoff input_size = ifs.tellg();
    if (input_size < 0 || input_size > static_cast<std::streamoff>(8U * 1024U * 1024U)) {
        TopologyLoadResult res;
        res.error = "Topology YAML exceeds the 8 MiB limit or cannot be sized";
        return res;
    }
    ifs.seekg(0, std::ios::beg);
    std::ostringstream oss;
    oss << ifs.rdbuf();
    if (ifs.bad()) {
        TopologyLoadResult res;
        res.error = "Failed while reading topology YAML file: " + yaml_path;
        return res;
    }
    const std::string base_dir = std::filesystem::path(yaml_path).parent_path().string();
    return parse_string(oss.str(), base_dir);
}

TopologyLoadResult TopologyLoader::parse_string(const std::string& yaml_text,
                                                const std::string& base_dir) {
    TopologyLoadResult res;
    if (yaml_text.size() > 8U * 1024U * 1024U) {
        res.error = "Topology YAML exceeds the 8 MiB limit";
        return res;
    }
    std::istringstream iss(yaml_text);
    std::string raw_line;
    std::string section;
    std::string subsection;
    std::size_t item_indent = 0;
    std::size_t subsection_indent = 0;
    bool have_slave = false;
    std::set<std::string> top_keys;
    std::set<std::string> bus_keys;
    std::set<std::string> slave_keys;
    std::vector<bool> require_dc_explicit;
    int line_no = 0;

    auto parse_kv = [](const std::string& text, std::string& key, std::string& val) {
        const auto colon = text.find(':');
        if (colon == std::string::npos) {
            throw std::invalid_argument("expected 'key: value'");
        }
        key = trim(text.substr(0, colon));
        val = trim(text.substr(colon + 1));
        if (key.empty()) throw std::invalid_argument("empty key");
    };
    auto insert_unique = [](std::set<std::string>& keys, const std::string& key,
                            const char* scope) {
        if (!keys.insert(key).second) {
            throw std::invalid_argument(std::string("duplicate ") + scope + " key '" + key + "'");
        }
    };

    try {
        while (std::getline(iss, raw_line)) {
            ++line_no;
            const std::string cleaned = strip_comment(raw_line);
            const std::string trimmed = trim(cleaned);
            if (trimmed.empty()) continue;

            std::size_t indent = 0;
            while (indent < cleaned.size() && cleaned[indent] == ' ') ++indent;
            if (indent < cleaned.size() && cleaned[indent] == '\t') {
                throw std::invalid_argument("tabs are not allowed for indentation");
            }

            if (indent == 0) {
                std::string key;
                std::string raw_val;
                parse_kv(trimmed, key, raw_val);
                const bool is_section = raw_val.empty();
                insert_unique(top_keys, key, "top-level");
                if (is_section) {
                    if (key != "bus" && key != "slaves") {
                        throw std::invalid_argument("unknown top-level section '" + key + "'");
                    }
                    section = key;
                    subsection.clear();
                    have_slave = false;
                } else {
                    if (key != "name") {
                        throw std::invalid_argument("unknown top-level key '" + key + "'");
                    }
                    const std::string value = unquote(raw_val);
                    if (value.empty()) throw std::invalid_argument("topology name is empty");
                    res.config.name = value;
                    section.clear();
                    subsection.clear();
                    have_slave = false;
                }
                continue;
            }

            if (section == "bus") {
                if (indent != 2U) {
                    throw std::invalid_argument("bus entries must be indented by two spaces");
                }
                std::string key;
                std::string raw_val;
                parse_kv(trimmed, key, raw_val);
                insert_unique(bus_keys, key, "bus");
                const std::string val = unquote(raw_val);
                if (key == "wire_delay_ns") {
                    res.config.wire_delay_ns = static_cast<uint32_t>(
                        parse_integer(val, 0, 1000000, "wire_delay_ns"));
                } else if (key == "cycle_time_us") {
                    res.config.cycle_time_us = static_cast<uint32_t>(
                        parse_integer(val, 1, 1000000, "cycle_time_us"));
                } else if (key == "require_dc_sync0") {
                    res.config.require_dc_sync0 = parse_bool_value(val, "require_dc_sync0");
                } else {
                    throw std::invalid_argument("unknown bus key '" + key + "'");
                }
                continue;
            }

            if (section == "slaves") {
                if (trimmed.rfind("- ", 0) == 0) {
                    if (indent != 2U) {
                        throw std::invalid_argument("slave list items must be indented by two spaces");
                    }
                    if (res.config.slaves.size() >= TopologyGraph::kMaxTopologySlaves) {
                        throw std::invalid_argument("topology exceeds the maximum of " +
                                                    std::to_string(TopologyGraph::kMaxTopologySlaves) +
                                                    " slaves");
                    }
                    TopologySlaveSpec sp;
                    res.config.slaves.push_back(std::move(sp));
                    require_dc_explicit.push_back(false);
                    have_slave = true;
                    item_indent = indent;
                    subsection.clear();
                    slave_keys.clear();

                    std::string key;
                    std::string raw_val;
                    parse_kv(trim(trimmed.substr(2)), key, raw_val);
                    const std::string val = unquote(raw_val);
                    insert_unique(slave_keys, key, "slave");
                    if (key == "require_dc_sync0") require_dc_explicit.back() = true;
                    if (key == "servo" || key == "config") {
                        if (!val.empty()) {
                            throw std::invalid_argument("slave '" + key + "' must be a mapping");
                        }
                        subsection = key;
                        subsection_indent = indent;
                    } else {
                        apply_slave_kv(res.config.slaves.back(), key, val, base_dir);
                    }
                    continue;
                }

                if (!have_slave) {
                    throw std::invalid_argument("slave key without a preceding '- name:' item");
                }
                std::string key;
                std::string raw_val;
                parse_kv(trimmed, key, raw_val);
                if (key == "require_dc_sync0") require_dc_explicit.back() = true;

                if (!subsection.empty() && indent > subsection_indent) {
                    if (indent != subsection_indent + 2U) {
                        throw std::invalid_argument("servo/config entries have inconsistent indentation");
                    }
                    const std::string val = unquote(raw_val);
                    insert_unique(slave_keys, key, "slave");
                    apply_slave_kv(res.config.slaves.back(), key, val, base_dir);
                    continue;
                }
                if (indent != item_indent + 2U) {
                    throw std::invalid_argument("slave entries have inconsistent indentation");
                }
                subsection.clear();
                const std::string val = unquote(raw_val);
                insert_unique(slave_keys, key, "slave");
                if (key == "servo" || key == "config") {
                    if (!val.empty()) {
                        throw std::invalid_argument("slave '" + key + "' must be a mapping");
                    }
                    subsection = key;
                    subsection_indent = indent;
                } else {
                    apply_slave_kv(res.config.slaves.back(), key, val, base_dir);
                }
                continue;
            }

            throw std::invalid_argument("indented content outside a known section");
        }

        if (res.config.slaves.empty()) {
            throw std::invalid_argument("topology contains no slaves");
        }
        if (res.config.slaves.size() > TopologyGraph::kMaxTopologySlaves) {
            throw std::invalid_argument("topology exceeds the maximum of " +
                                        std::to_string(TopologyGraph::kMaxTopologySlaves) + " slaves");
        }

        std::set<std::string> names;
        std::set<uint16_t> aliases;
        std::set<uint32_t> serials;
        for (std::size_t i = 0; i < res.config.slaves.size(); ++i) {
            const auto& slave = res.config.slaves[i];
            if (!require_dc_explicit[i]) {
                res.config.slaves[i].require_dc_sync0 = res.config.require_dc_sync0;
            }
            if (slave.name.empty()) {
                throw std::invalid_argument("slave[" + std::to_string(i) + "] has no name");
            }
            if (slave.type.empty()) {
                throw std::invalid_argument("slave[" + std::to_string(i) + "] has no type");
            }
            if (!names.insert(slave.name).second) {
                throw std::invalid_argument("duplicate slave name '" + slave.name + "'");
            }
            if (slave.station_alias != 0U && !aliases.insert(slave.station_alias).second) {
                throw std::invalid_argument("duplicate station_alias " +
                                            std::to_string(slave.station_alias));
            }
            if (slave.serial_number != 0U && !serials.insert(slave.serial_number).second) {
                throw std::invalid_argument("duplicate serial_number " +
                                            std::to_string(slave.serial_number));
            }
            validate_slave(slave, "slave[" + std::to_string(i) + "]");
        }
    } catch (const std::exception& ex) {
        res.ok = false;
        res.error = "YAML parse error at line " + std::to_string(line_no) + ": " + ex.what();
        return res;
    }

    res.ok = true;
    return res;
}

bool TopologyLoader::build_bus(const TopologyConfig& cfg, TopologyGraph& bus,
                               std::string& error_out) {
    error_out.clear();
    if (cfg.slaves.empty()) {
        error_out = "topology contains no slave definitions";
        return false;
    }
    if (cfg.slaves.size() > TopologyGraph::kMaxTopologySlaves) {
        error_out = "topology exceeds the maximum of " +
                    std::to_string(TopologyGraph::kMaxTopologySlaves) + " slaves";
        return false;
    }
    if (cfg.cycle_time_us == 0U) {
        error_out = "cycle_time_us must be greater than zero";
        return false;
    }
    if (cfg.cycle_time_us > 1'000'000U) {
        error_out = "cycle_time_us exceeds the 1 second maximum";
        return false;
    }
    if (cfg.wire_delay_ns > 1'000'000U) {
        error_out = "wire_delay_ns exceeds the 1 ms maximum";
        return false;
    }

    std::set<std::string> slave_names;
    std::set<uint16_t> station_aliases;
    std::set<uint32_t> serial_numbers;
    for (std::size_t i = 0; i < cfg.slaves.size(); ++i) {
        const auto& sp = cfg.slaves[i];
        if (sp.name.empty() || sp.type.empty()) {
            error_out = "slave[" + std::to_string(i) + "] must have a name and type";
            return false;
        }
        if (!slave_names.insert(sp.name).second) {
            error_out = "duplicate slave name '" + sp.name + "'";
            return false;
        }
        if (sp.station_alias != 0U && !station_aliases.insert(sp.station_alias).second) {
            error_out = "duplicate station_alias " + std::to_string(sp.station_alias);
            return false;
        }
        if (sp.serial_number != 0U && !serial_numbers.insert(sp.serial_number).second) {
            error_out = "duplicate serial_number " + std::to_string(sp.serial_number);
            return false;
        }
    }

    struct Prepared {
        const esi::EsiDevice* esi = nullptr;
        std::vector<uint8_t> sii;
    };
    std::vector<Prepared> prepared(cfg.slaves.size());
    std::map<std::string, esi::EsiFile> esi_cache;
    std::uintmax_t total_esi_bytes = 0U;

    // Fully validate and compile all ESI/SII inputs before mutating the bus, so
    // a failure cannot leave a half-built topology behind.
    for (std::size_t i = 0; i < cfg.slaves.size(); ++i) {
        const auto& sp = cfg.slaves[i];
        if (sp.type != "cia402_servo" && sp.type != "lexium18me") {
            error_out = "Unsupported Phase 1 slave type '" + sp.type + "' for slave '" + sp.name + "'";
            return false;
        }
        if (sp.esi_path.empty()) {
            error_out = "Phase 1 servo topology requires an ESI file (missing esi for slave '" + sp.name + "')";
            return false;
        }
        try {
            validate_slave(sp, "slave[" + std::to_string(i) + "]");
        } catch (const std::exception& ex) {
            error_out = ex.what();
            return false;
        }

        const uint32_t effective_serial =
            (sp.serial_number != 0U) ? sp.serial_number : static_cast<uint32_t>(1001U + i);
        std::error_code canonical_error;
        std::string cache_key = std::filesystem::weakly_canonical(sp.esi_path, canonical_error).string();
        if (canonical_error) cache_key = sp.esi_path;
        auto cache_it = esi_cache.find(cache_key);
        if (cache_it == esi_cache.end()) {
            std::error_code size_error;
            const auto input_size = std::filesystem::file_size(sp.esi_path, size_error);
            constexpr std::uintmax_t kMaxTotalEsiBytes = 32U * 1024U * 1024U;
            if (size_error || input_size > kMaxTotalEsiBytes ||
                total_esi_bytes + input_size > kMaxTotalEsiBytes) {
                error_out = "ESI inputs exceed the 32 MiB distinct-file limit or cannot be sized";
                return false;
            }
            auto parsed = esi::parse_esi_file(sp.esi_path);
            if (!parsed.ok || parsed.file.devices.empty()) {
                error_out = "Failed to load ESI '" + sp.esi_path + "': " + parsed.error;
                return false;
            }
            total_esi_bytes += input_size;
            cache_it = esi_cache.emplace(cache_key, std::move(parsed.file)).first;
        }

        const esi::EsiFile& parsed_file = cache_it->second;
        const esi::EsiDevice* selected = nullptr;
        if (!sp.esi_device.empty()) {
            selected = parsed_file.find_device_by_name(sp.esi_device);
            if (!selected) {
                error_out = "ESI device '" + sp.esi_device + "' not found in '" + sp.esi_path + "'";
                return false;
            }
        } else if (parsed_file.devices.size() == 1U) {
            selected = &parsed_file.devices.front();
        } else {
            error_out = "ESI '" + sp.esi_path + "' contains multiple devices; set esi_device for slave '" +
                        sp.name + "'";
            return false;
        }
        if (const std::string capability = esi::phase1_device_error(*selected);
            !capability.empty()) {
            error_out = "Selected ESI device is not usable for Phase 1: " + capability;
            return false;
        }
        sii::SiiCompileOptions opts;
        opts.station_alias = sp.station_alias;
        opts.serial_number = effective_serial;
        auto compiled = sii::SiiCompiler::compile_checked(*selected, opts);
        if (!compiled.ok) {
            error_out = "Failed to compile SII for slave '" + sp.name + "': " + compiled.error;
            return false;
        }
        prepared[i].esi = selected;
        prepared[i].sii = std::move(compiled.image);
    }

    bus.set_master_wire_delay_ns(cfg.wire_delay_ns);
    for (std::size_t i = 0; i < cfg.slaves.size(); ++i) {
        const auto& sp = cfg.slaves[i];
        const uint32_t effective_serial =
            (sp.serial_number != 0U) ? sp.serial_number : static_cast<uint32_t>(1001U + i);

        Cia402ServoConfig scfg = sp.servo_cfg;
        if (scfg.axis_name.empty()) {
            scfg.axis_name = sp.name.empty() ? ("axis_" + std::to_string(i)) : sp.name;
        }
        if (prepared[i].esi != nullptr) {
            scfg.vendor_id = prepared[i].esi->vendor_id;
            scfg.product_code = prepared[i].esi->product_code;
            scfg.revision_no = prepared[i].esi->revision_no;
        }
        scfg.serial_no = effective_serial;

        auto behavior = std::make_unique<Cia402ServoDevice>(scfg);
        auto& node = bus.add_slave(
            sp.name.empty() ? scfg.axis_name : sp.name,
            std::move(behavior),
            std::optional<esi::EsiDevice>(*prepared[i].esi),
            std::move(prepared[i].sii));
        node.esc.set_require_dc_sync0_for_op(sp.require_dc_sync0);
        node.esc.set_clock_drift_ppm(sp.clock_drift_ppm);
    }

    bus.connect_daisy_chain(cfg.wire_delay_ns);
    return true;
}

}  // namespace simucat::sim
