#include "simucat/sim/topology_loader.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <limits>
#include <locale>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

#include "simucat/esi/esi_model.hpp"
#include "simucat/sii/sii_compiler.hpp"

namespace simucat::sim {

namespace {

// 607Fh/6085h/60C5h/60C6h are CoE UDINT objects. Values above this bound would
// be silently truncated when the servo reads its configuration back from the
// object dictionary, so reject them at the YAML/loader boundary instead.
constexpr double kMaxServoU32Parameter = 4294967295.0;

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
    // Quoting only starts when the first non-space character of a mapping
    // value is a quote.  After a plain scalar has begun, quotes are ordinary
    // scalar characters: `rock 'n roll # comment` must still strip the comment.
    bool expecting_scalar = false;
    for (std::size_t i = 0; i < line.size(); ++i) {
        const char c = line[i];
        if (in_double) {
            if (c == '\\' && i + 1U < line.size()) {
                ++i;
                continue;
            }
            if (c == '"') in_double = false;
            continue;
        }
        if (in_single) {
            if (c == '\'') {
                if (i + 1U < line.size() && line[i + 1U] == '\'') {
                    ++i;
                    continue;
                }
                in_single = false;
            }
            continue;
        }
        if (c == ' ' || c == '\t') continue;
        if (c == '#' && (i == 0U || line[i - 1U] == ' ' || line[i - 1U] == '\t')) {
            // YAML comments start only at a token boundary (" #"), not in
            // "name#suffix" where the '#' is part of the scalar.
            return std::string(line.substr(0, i));
        }
        if ((c == '\'' || c == '"') && expecting_scalar) {
            in_single = c == '\'';
            in_double = c == '"';
            expecting_scalar = false;
            continue;
        }
        if (c == ':' &&
            (i + 1U == line.size() || line[i + 1U] == ' ' || line[i + 1U] == '\t')) {
            expecting_scalar = true;
            continue;
        }
        expecting_scalar = false;
    }
    return std::string(line);
}

void append_yaml_codepoint(std::string& out, uint32_t cp) {
    if (cp > 0x10FFFFU || (cp >= 0xD800U && cp <= 0xDFFFU)) {
        throw std::invalid_argument("invalid Unicode escape in quoted scalar");
    }
    if (cp <= 0x7FU) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFU) {
        out.push_back(static_cast<char>(0xC0U | (cp >> 6U)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else if (cp <= 0xFFFFU) {
        out.push_back(static_cast<char>(0xE0U | (cp >> 12U)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else {
        out.push_back(static_cast<char>(0xF0U | (cp >> 18U)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 12U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    }
}

std::string unquote(std::string s) {
    s = trim(s);
    if (s.empty()) return {};
    const char quote = s.front();
    if (quote != '"' && quote != '\'') {
        if (quote == '{' || quote == '[' || quote == '&' || quote == '*' || quote == '!' ||
            quote == '|' || quote == '>' || quote == '%' || quote == '@' || quote == '`' ||
            quote == '?') {
            throw std::invalid_argument("unsupported YAML syntax in scalar value");
        }
        if (s.size() >= 2U && s[0] == '-' && (s[1] == ' ' || s[1] == '\t')) {
            throw std::invalid_argument("unsupported YAML sequence in scalar value");
        }
        for (std::size_t i = 0; i < s.size(); ++i) {
            if (s[i] == ':' && i + 1U < s.size() &&
                (s[i + 1U] == ' ' || s[i + 1U] == '\t')) {
                throw std::invalid_argument("unsupported nested mapping in scalar value");
            }
        }
        return s;
    }
    std::string out;
    if (quote == '\'') {
        for (std::size_t i = 1U; i < s.size(); ++i) {
            if (s[i] == '\'') {
                if (i + 1U < s.size() && s[i + 1U] == '\'') {
                    out.push_back('\'');
                    ++i;
                    continue;
                }
                if (i + 1U != s.size()) {
                    throw std::invalid_argument("trailing data after single-quoted scalar");
                }
                return out;
            }
            out.push_back(s[i]);
        }
        throw std::invalid_argument("unclosed quote in topology value");
    }
    for (std::size_t i = 1U; i < s.size(); ++i) {
        const char c = s[i];
        if (c == '"') {
            if (i + 1U != s.size()) {
                throw std::invalid_argument("trailing data after double-quoted scalar");
            }
            return out;
        }
        if (c != '\\') {
            out.push_back(c);
            continue;
        }
        if (++i >= s.size()) throw std::invalid_argument("unclosed escape in quoted scalar");
        const char esc = s[i];
        switch (esc) {
            case '"': out.push_back('"'); break;
            case '\\': out.push_back('\\'); break;
            case '/': out.push_back('/'); break;
            case '0': out.push_back('\0'); break;
            case 'a': out.push_back('\a'); break;
            case 'b': out.push_back('\b'); break;
            case 't': out.push_back('\t'); break;
            case 'n': out.push_back('\n'); break;
            case 'v': out.push_back('\v'); break;
            case 'f': out.push_back('\f'); break;
            case 'r': out.push_back('\r'); break;
            case 'e': out.push_back('\x1B'); break;
            case ' ': out.push_back(' '); break;
            case 'x':
            case 'u':
            case 'U': {
                const std::size_t digits = (esc == 'x') ? 2U : (esc == 'u') ? 4U : 8U;
                if (i + digits >= s.size()) {
                    throw std::invalid_argument("truncated Unicode escape in quoted scalar");
                }
                uint32_t cp = 0U;
                for (std::size_t k = 0U; k < digits; ++k) {
                    const char h = s[++i];
                    uint32_t d = 0U;
                    if (h >= '0' && h <= '9') d = static_cast<uint32_t>(h - '0');
                    else if (h >= 'a' && h <= 'f') d = static_cast<uint32_t>(h - 'a' + 10);
                    else if (h >= 'A' && h <= 'F') d = static_cast<uint32_t>(h - 'A' + 10);
                    else throw std::invalid_argument("invalid hex digit in quoted scalar escape");
                    cp = (cp << 4U) | d;
                }
                append_yaml_codepoint(out, cp);
                break;
            }
            default:
                throw std::invalid_argument("unsupported escape sequence in quoted scalar");
        }
    }
    throw std::invalid_argument("unclosed quote in topology value");
}

long long parse_integer(std::string_view raw, long long min_value, long long max_value,
                        const char* key) {
    const std::string s = trim(raw);
    if (s.empty()) throw std::invalid_argument(std::string(key) + " is empty");
    std::size_t i = 0U;
    bool negative = false;
    if (s[i] == '+' || s[i] == '-') {
        negative = s[i] == '-';
        ++i;
        if (i == s.size()) throw std::invalid_argument(std::string(key) + " is not an integer");
    }
    int base = 10;
    if (i + 1U < s.size() && s[i] == '0' && (s[i + 1U] == 'x' || s[i + 1U] == 'X')) {
        base = 16;
        i += 2U;
        if (i == s.size()) throw std::invalid_argument(std::string(key) + " is not an integer");
    } else if (base == 10 && s[i] == '0' && i + 1U < s.size()) {
        // Legacy octal is ambiguous (010 used to become 8). Reject it instead
        // of silently changing the configured value.
        throw std::invalid_argument(std::string(key) +
                                    " uses ambiguous leading-zero decimal syntax");
    }
    const uint64_t positive_limit =
        static_cast<uint64_t>(std::numeric_limits<long long>::max());
    const uint64_t limit = negative ? positive_limit + 1ULL : positive_limit;
    uint64_t magnitude = 0U;
    for (; i < s.size(); ++i) {
        const char c = s[i];
        uint64_t digit = 0U;
        if (c >= '0' && c <= '9') digit = static_cast<uint64_t>(c - '0');
        else if (base == 16 && c >= 'a' && c <= 'f') digit = static_cast<uint64_t>(c - 'a' + 10);
        else if (base == 16 && c >= 'A' && c <= 'F') digit = static_cast<uint64_t>(c - 'A' + 10);
        else throw std::invalid_argument(std::string(key) + " is not an integer");
        if (digit >= static_cast<uint64_t>(base) ||
            magnitude > (limit - digit) / static_cast<uint64_t>(base)) {
            throw std::invalid_argument(std::string(key) + " is out of range");
        }
        magnitude = magnitude * static_cast<uint64_t>(base) + digit;
    }
    long long value = 0;
    if (negative) {
        value = (magnitude == positive_limit + 1ULL)
                    ? std::numeric_limits<long long>::min()
                    : -static_cast<long long>(magnitude);
    } else {
        value = static_cast<long long>(magnitude);
    }
    if (value < min_value || value > max_value) {
        throw std::invalid_argument(std::string(key) + " is out of range");
    }
    return value;
}

double parse_finite_double(std::string_view raw, double min_value, double max_value,
                           const char* key) {
    const std::string s = trim(raw);
    if (s.empty()) throw std::invalid_argument(std::string(key) + " is empty");
    std::string_view view = s;
    if (view.front() == '+') view.remove_prefix(1U);

    // Keep the accepted syntax consistent across standard libraries: stream
    // extraction also accepts hexadecimal floating-point values on libc++.
    std::size_t pos = view.starts_with('-') ? 1U : 0U;
    bool has_digits = false;
    while (pos < view.size() && view[pos] >= '0' && view[pos] <= '9') {
        has_digits = true;
        ++pos;
    }
    if (pos < view.size() && view[pos] == '.') {
        ++pos;
        while (pos < view.size() && view[pos] >= '0' && view[pos] <= '9') {
            has_digits = true;
            ++pos;
        }
    }
    if (!has_digits) {
        throw std::invalid_argument(std::string(key) + " is not a finite in-range number");
    }
    if (pos < view.size() && (view[pos] == 'e' || view[pos] == 'E')) {
        ++pos;
        if (pos < view.size() && (view[pos] == '+' || view[pos] == '-')) ++pos;
        const std::size_t exponent_start = pos;
        while (pos < view.size() && view[pos] >= '0' && view[pos] <= '9') ++pos;
        if (pos == exponent_start) {
            throw std::invalid_argument(std::string(key) + " is not a finite in-range number");
        }
    }
    if (pos != view.size()) {
        throw std::invalid_argument(std::string(key) + " is not a finite in-range number");
    }

    double value = 0.0;
    std::istringstream input{std::string(view)};
    input.imbue(std::locale::classic());
    input >> value;
    if (view.empty() || input.fail() || !input.eof() ||
        !std::isfinite(value) || value < min_value || value > max_value) {
        throw std::invalid_argument(std::string(key) + " is not a finite in-range number");
    }
    return value;
}

bool parse_bool_value(std::string_view raw, const char* key) {
    std::string l = trim(raw);
    std::transform(l.begin(), l.end(), l.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (l == "true" || l == "1" || l == "yes" || l == "on") return true;
    if (l == "false" || l == "0" || l == "no" || l == "off") return false;
    throw std::invalid_argument(std::string(key) + " must be a boolean");
}

void apply_slave_kv(TopologySlaveSpec& sp, const std::string& key, const std::string& val,
                    const std::string& base_dir) {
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
            parse_finite_double(val, 1.0, kMaxServoU32Parameter, "max_velocity_cps");
    } else if (key == "max_acceleration_cps2") {
        sp.servo_cfg.max_acceleration_cps2 =
            parse_finite_double(val, 1.0, kMaxServoU32Parameter, "max_acceleration_cps2");
    } else if (key == "max_deceleration_cps2") {
        sp.servo_cfg.max_deceleration_cps2 =
            parse_finite_double(val, 1.0, kMaxServoU32Parameter, "max_deceleration_cps2");
    } else if (key == "quick_stop_decel_cps2") {
        sp.servo_cfg.quick_stop_decel_cps2 =
            parse_finite_double(val, 1.0, kMaxServoU32Parameter, "quick_stop_decel_cps2");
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
    const auto& cfg = sp.servo_cfg;
    const auto check_u32_parameter = [&where](double value, const char* key) {
        if (!std::isfinite(value) || value < 1.0 || value > kMaxServoU32Parameter) {
            throw std::invalid_argument(where + ": " + key +
                                        " must be within the UDINT range 1..4294967295");
        }
    };
    check_u32_parameter(cfg.max_velocity_cps, "max_velocity_cps");
    check_u32_parameter(cfg.max_acceleration_cps2, "max_acceleration_cps2");
    check_u32_parameter(cfg.max_deceleration_cps2, "max_deceleration_cps2");
    check_u32_parameter(cfg.quick_stop_decel_cps2, "quick_stop_decel_cps2");
    if (!std::isfinite(sp.clock_drift_ppm) || sp.clock_drift_ppm < -10000.0 ||
        sp.clock_drift_ppm > 10000.0) {
        throw std::invalid_argument(where + ": clock_drift_ppm must be finite and within +/-10000");
    }
    if (cfg.gear_motor_revs == 0U || cfg.gear_shaft_revs == 0U) {
        throw std::invalid_argument(where + ": gear ratio components must be non-zero");
    }
    if (!std::isfinite(cfg.brake_release_ms) || cfg.brake_release_ms < 0.0 ||
        !std::isfinite(cfg.brake_engage_ms) || cfg.brake_engage_ms < 0.0 ||
        cfg.brake_release_ms > 3'600'000.0 || cfg.brake_engage_ms > 3'600'000.0) {
        throw std::invalid_argument(where + ": brake delays must be finite and in 0..3600000 ms");
    }
    if (cfg.enable_soft_limits && cfg.soft_limit_min >= cfg.soft_limit_max) {
        throw std::invalid_argument(where + ": soft_limit_min must be less than soft_limit_max");
    }
    if (cfg.enable_hw_limits && cfg.hw_limit_neg >= cfg.hw_limit_pos) {
        throw std::invalid_argument(where + ": hw_limit_neg must be less than hw_limit_pos");
    }
    if (cfg.enable_soft_limits &&
        (cfg.initial_position <= cfg.soft_limit_min ||
         cfg.initial_position >= cfg.soft_limit_max)) {
        throw std::invalid_argument(
            where + ": initial_position must lie strictly inside the enabled soft limits");
    }
    if (cfg.enable_hw_limits &&
        (cfg.initial_position <= cfg.hw_limit_neg ||
         cfg.initial_position >= cfg.hw_limit_pos)) {
        throw std::invalid_argument(
            where + ": initial_position must lie strictly inside the enabled hardware limits");
    }
}

// TopologyGraph::add_slave takes std::optional<EsiDevice> by value, so each
// added slave needs one deep copy of the selected ESI device. Estimate the
// dynamic bytes before copying and enforce a per-build budget; this prevents
// a topology with hundreds of slaves sharing a large ESI from amplifying into
// hundreds of MiB. (Preflight below deliberately passes no ESI copy.)
constexpr std::uint64_t kMaxBuildEsiCopyBytes = 64ULL * 1024ULL * 1024ULL;
// Keep the retained EsiFile cache (all devices, selected or not) tighter than
// the per-build copy budget: a handful of 16 MiB expanded unselected devices
// is already enough to reproduce the mixed-file OOM amplification.
constexpr std::uint64_t kMaxParsedEsiCacheBytes = 32ULL * 1024ULL * 1024ULL;

// add_slave() -> CoeObjectDict::load_esi_device() materializes one default
// byte buffer per dictionary entry from its bit size: (bits + 7) / 8. Count
// both the object rows and all expanded sub-items as an upper bound so a
// small ESI with many wide objects cannot multiply by the number of slaves.
std::uint64_t estimated_esi_device_od_default_bytes(const esi::EsiDevice& device) noexcept {
    std::uint64_t total = 0U;
    for (const auto& object : device.objects) {
        total += (static_cast<std::uint64_t>(object.bit_size) + 7ULL) / 8ULL;
        for (const auto& sub : object.sub_items) {
            total += (static_cast<std::uint64_t>(sub.bit_size) + 7ULL) / 8ULL;
        }
    }
    return total;
}

std::uint64_t estimated_esi_device_copy_bytes(const esi::EsiDevice& device) noexcept {
    std::uint64_t total = sizeof(esi::EsiDevice);
    const auto add_string = [&total](const std::string& value) {
        total += value.size() + 1U;
    };
    add_string(device.vendor_name);
    add_string(device.group_type);
    add_string(device.name);
    add_string(device.type_name);
    add_string(device.physics);
    total += device.eeprom_config_data.size();
    for (const auto& fmmu : device.fmmus) total += sizeof(fmmu);
    for (const auto& sm : device.sync_managers) total += sizeof(sm);
    const auto add_pdo = [&total, &add_string](const esi::EsiPdo& pdo) {
        total += sizeof(pdo) + pdo.excludes.size() * sizeof(uint16_t);
        add_string(pdo.name);
        for (const auto& entry : pdo.entries) {
            total += sizeof(entry);
            add_string(entry.name);
            add_string(entry.data_type);
        }
    };
    for (const auto& pdo : device.rx_pdos) add_pdo(pdo);
    for (const auto& pdo : device.tx_pdos) add_pdo(pdo);
    for (const auto& mode : device.dc_op_modes) {
        total += sizeof(mode);
        add_string(mode.name);
        add_string(mode.desc);
    }
    const auto add_subitems =
        [&total, &add_string](const std::vector<esi::EsiObjectSubItem>& items) {
            for (const auto& sub : items) {
                total += sizeof(sub);
                add_string(sub.name);
                add_string(sub.type);
                add_string(sub.default_data);
                add_string(sub.default_string);
                add_string(sub.access);
                add_string(sub.access_restriction);
                add_string(sub.pdo_mapping);
            }
        };
    for (const auto& type : device.data_types) {
        total += sizeof(type);
        add_string(type.name);
        add_string(type.base_type);
        add_subitems(type.sub_items);
    }
    for (const auto& object : device.objects) {
        total += sizeof(object);
        add_string(object.name);
        add_string(object.type);
        add_string(object.default_data);
        add_string(object.default_string);
        add_string(object.access);
        add_string(object.pdo_mapping);
        add_subitems(object.sub_items);
    }
    return total;
}

// The ESI cache retains every parsed EsiFile until build_bus returns. Charge
// all devices in each file, not only the selected one, to the same build
// memory budget; a mixed file with a tiny selected device and a huge
// unselected device must not bypass the per-slave bounds.
std::uint64_t estimated_esi_file_bytes(const esi::EsiFile& file) noexcept {
    std::uint64_t total = sizeof(esi::EsiFile) + file.vendor.name.size() + 1U;
    for (const auto& device : file.devices) {
        total += estimated_esi_device_copy_bytes(device);
    }
    return total;
}

}  // namespace

TopologyLoadResult TopologyLoader::parse_file(const std::string& yaml_path) {
    TopologyLoadResult res;
    // Open once and validate the opened inode with fstat.  The earlier
    // is_regular_file -> ifstream sequence could be raced with a FIFO (block)
    // or an ever-growing file (read past the 8 MiB budget).
    const int fd = ::open(yaml_path.c_str(), O_RDONLY | O_NONBLOCK);
    if (fd < 0) {
        res.error = "Failed to open topology YAML file: " + yaml_path;
        return res;
    }
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        ::close(fd);
        res.error = "Topology YAML path is not a regular file: " + yaml_path;
        return res;
    }
    if (st.st_size < 0 || static_cast<uint64_t>(st.st_size) > 8ULL * 1024ULL * 1024ULL) {
        ::close(fd);
        res.error = "Topology YAML exceeds the 8 MiB limit";
        return res;
    }
    std::string content;
    std::array<char, 65536U> buf{};
    for (;;) {
        const ssize_t n = ::read(fd, buf.data(), buf.size());
        if (n < 0) {
            if (errno == EINTR) continue;
            ::close(fd);
            res.error = "Failed while reading topology YAML file: " + yaml_path;
            return res;
        }
        if (n == 0) break;
        if (content.size() + static_cast<std::size_t>(n) > 8ULL * 1024ULL * 1024ULL) {
            ::close(fd);
            res.error = "Topology YAML exceeds the 8 MiB limit";
            return res;
        }
        content.append(buf.data(), static_cast<std::size_t>(n));
    }
    ::close(fd);
    const std::string base_dir = std::filesystem::path(yaml_path).parent_path().string();
    return parse_string(content, base_dir);
}

TopologyLoadResult TopologyLoader::parse_string(const std::string& yaml_text,
                                                const std::string& base_dir) {
    TopologyLoadResult res;
    if (yaml_text.size() > 8U * 1024U * 1024U) {
        res.error = "Topology YAML exceeds the 8 MiB limit";
        return res;
    }
    std::string yaml_body = yaml_text;
    if (yaml_body.size() >= 3U &&
        static_cast<unsigned char>(yaml_body[0]) == 0xEFU &&
        static_cast<unsigned char>(yaml_body[1]) == 0xBBU &&
        static_cast<unsigned char>(yaml_body[2]) == 0xBFU) {
        yaml_body.erase(0U, 3U);
    }
    std::istringstream iss(yaml_body);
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
        if (colon + 1U < text.size() && text[colon + 1U] != ' ' && text[colon + 1U] != '\t') {
            throw std::invalid_argument("expected whitespace after ':' in 'key: value'");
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
                    const long long cycle_us = parse_integer(val, 1, 1000000, "cycle_time_us");
                    // BRU5135401_04 C13.05: the Lexium 18ME sync cycle must be
                    // a positive integer multiple of 125 us (otherwise Er74.0).
                    if ((cycle_us % 125LL) != 0LL) {
                        throw std::invalid_argument(
                            "cycle_time_us must be a multiple of 125 (Lexium 18ME C13.05)");
                    }
                    res.config.cycle_time_us = static_cast<uint32_t>(cycle_us);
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
    if (bus.slave_count() >
        TopologyGraph::kMaxTopologySlaves - cfg.slaves.size()) {
        error_out = "existing bus plus topology would exceed the maximum of " +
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
    if ((cfg.cycle_time_us % 125U) != 0U) {
        error_out = "cycle_time_us must be a multiple of 125 (Lexium 18ME C13.05)";
        return false;
    }
    if (cfg.wire_delay_ns > 1'000'000U) {
        error_out = "wire_delay_ns exceeds the 1 ms maximum";
        return false;
    }

    std::set<std::string> slave_names;
    std::set<uint16_t> station_aliases;
    std::set<uint32_t> serial_numbers;
    std::vector<uint32_t> effective_serials(cfg.slaves.size(), 0U);

    // Nodes already on the caller's bus participate in the same namespace.
    // Without this, appending a topology could duplicate an existing name or
    // reuse serial 1001/alias that a previous build already assigned.
    for (std::size_t i = 0; i < bus.slave_count(); ++i) {
        const auto& existing = bus.slave(i);
        if (!existing.name.empty()) slave_names.insert(existing.name);
        const uint16_t existing_alias = existing.esc.station_alias();
        if (existing_alias != 0U) station_aliases.insert(existing_alias);
        if (existing.esc.sii_image().size() >= 32U) {
            const auto summary = sii::SiiCompiler::parse(existing.esc.sii_image());
            if (summary.serial_no != 0U) serial_numbers.insert(summary.serial_no);
        }
        if (auto* servo =
                dynamic_cast<Cia402ServoDevice*>(existing.behavior.get())) {
            if (servo->config().serial_no != 0U) {
                serial_numbers.insert(servo->config().serial_no);
            }
        }
    }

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
        if (sp.serial_number != 0U) {
            if (!serial_numbers.insert(sp.serial_number).second) {
                error_out = "duplicate serial_number " + std::to_string(sp.serial_number);
                return false;
            }
            effective_serials[i] = sp.serial_number;
        }
    }

    // Derive omitted serials from the absolute bus index, then skip any
    // already-used value (existing nodes and explicit config serials).
    for (std::size_t i = 0; i < cfg.slaves.size(); ++i) {
        if (effective_serials[i] != 0U) continue;
        uint64_t candidate = 1001ULL +
                             static_cast<uint64_t>(bus.slave_count()) + i;
        while (candidate <= std::numeric_limits<uint32_t>::max() &&
               serial_numbers.find(static_cast<uint32_t>(candidate)) !=
                   serial_numbers.end()) {
            ++candidate;
        }
        if (candidate > std::numeric_limits<uint32_t>::max()) {
            error_out = "no free default serial_number remains for slave[" +
                        std::to_string(i) + "]";
            return false;
        }
        effective_serials[i] = static_cast<uint32_t>(candidate);
        serial_numbers.insert(effective_serials[i]);
    }

    struct Prepared {
        const esi::EsiDevice* esi = nullptr;
        std::vector<uint8_t> sii;
        sii::SiiSummary summary;
        Cia402ServoConfig servo_cfg;
        std::string node_name;
    };
    std::vector<Prepared> prepared(cfg.slaves.size());
    std::map<std::string, esi::EsiFile> esi_cache;
    std::uintmax_t total_esi_bytes = 0U;
    std::uint64_t total_esi_copy_bytes = 0U;
    std::uint64_t total_parsed_esi_bytes = 0U;

    // Fully validate and compile all ESI/SII inputs. The temporary graph below
    // is also completely built before the caller's bus is touched.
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

        const uint32_t effective_serial = effective_serials[i];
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
            const std::uint64_t cached_file_bytes =
                estimated_esi_file_bytes(parsed.file);
            if (cached_file_bytes >
                kMaxParsedEsiCacheBytes - total_parsed_esi_bytes) {
                error_out = "Parsed ESI cache (including unselected devices) for this build "
                            "exceeds the 32 MiB safety budget";
                return false;
            }
            total_parsed_esi_bytes += cached_file_bytes;
            if (cached_file_bytes >
                kMaxBuildEsiCopyBytes - total_esi_copy_bytes) {
                error_out = "Parsed ESI cache (including unselected devices) for this build "
                            "exceeds the 64 MiB safety budget";
                return false;
            }
            total_esi_copy_bytes += cached_file_bytes;
            total_esi_bytes += input_size;
            cache_it = esi_cache.emplace(cache_key, std::move(parsed.file)).first;
        }

        const esi::EsiFile& parsed_file = cache_it->second;
        const esi::EsiDevice* selected = nullptr;
        if (!sp.esi_device.empty()) {
            std::string selection_error;
            selected = parsed_file.find_device_unique(sp.esi_device, &selection_error);
            if (!selected) {
                error_out = selection_error + " in '" + sp.esi_path + "'";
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
        const std::uint64_t copy_bytes = estimated_esi_device_copy_bytes(*selected);
        const std::uint64_t od_default_bytes =
            estimated_esi_device_od_default_bytes(*selected);
        const std::uint64_t copy_budget_remaining =
            kMaxBuildEsiCopyBytes - total_esi_copy_bytes;
        if (copy_bytes > copy_budget_remaining ||
            od_default_bytes > copy_budget_remaining - copy_bytes) {
            error_out = "EsiDevice copies and OD default-data materialization for this build "
                        "exceed the 64 MiB safety budget";
            return false;
        }
        total_esi_copy_bytes += copy_bytes + od_default_bytes;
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
        prepared[i].summary = sii::SiiCompiler::parse(prepared[i].sii);
        if (!prepared[i].summary.valid || !prepared[i].summary.structure_ok ||
            !prepared[i].summary.crc_ok) {
            error_out = "Compiled SII failed validation for slave '" + sp.name + "': " +
                        prepared[i].summary.error;
            return false;
        }

        Cia402ServoConfig scfg = sp.servo_cfg;
        if (scfg.axis_name.empty()) {
            scfg.axis_name = sp.name.empty() ? ("axis_" + std::to_string(i)) : sp.name;
        }
        scfg.vendor_id = selected->vendor_id;
        scfg.product_code = selected->product_code;
        scfg.revision_no = selected->revision_no;
        scfg.serial_no = effective_serial;
        prepared[i].servo_cfg = scfg;
        prepared[i].node_name = sp.name.empty() ? scfg.axis_name : sp.name;
    }

    const auto verify_applied_sii = [](const SlaveNode& node, const Prepared& p,
                                       std::string& why) -> bool {
        if (!node.esc.sii_apply_ok()) {
            why = "EscCore rejected the compiled SII and did not apply its SM layout";
            return false;
        }
        if (node.esc.sii_image() != p.sii) {
            why = "EscCore did not retain the compiled SII image";
            return false;
        }
        if (p.summary.sync_managers.size() > EscCore::kMaxSm) {
            why = "compiled SII declares more than 8 SyncManagers";
            return false;
        }
        if (node.esc.station_alias() != p.summary.station_alias) {
            why = "compiled SII station alias was not applied";
            return false;
        }
        for (std::size_t sm_idx = 0U; sm_idx < EscCore::kMaxSm; ++sm_idx) {
            const auto live = node.esc.read_sm(sm_idx);
            esi::EsiSyncManager expected{};
            if (sm_idx < p.summary.sync_managers.size()) {
                expected = p.summary.sync_managers[sm_idx];
            }
            if (live.start_addr != expected.start_address ||
                live.length != expected.default_size ||
                live.control != expected.control_byte ||
                live.activate != expected.enable) {
                why = "compiled SII SyncManager " + std::to_string(sm_idx) +
                      " was not applied";
                return false;
            }
        }
        return true;
    };

    const auto make_behavior = [&prepared, &cfg](std::size_t i) {
        auto behavior = std::make_unique<Cia402ServoDevice>(prepared[i].servo_cfg);
        if (!behavior->set_cycle_time_us(cfg.cycle_time_us)) {
            throw std::invalid_argument("invalid cycle_time_us for servo");
        }
        return behavior;
    };

    // Transactional preflight: construct and validate the SII-applied live SM
    // registers in a temporary graph. This deliberately omits the EsiDevice
    // and behavior: add_slave takes them by value and a second full copy per
    // slave would double peak memory. The real add_slave below performs the
    // one budgeted EsiDevice copy and its behavior initialization.
    VirtualStepClock preflight_clock(0);
    TopologyGraph preflight(preflight_clock);
    preflight.set_master_wire_delay_ns(cfg.wire_delay_ns);
    for (std::size_t i = 0; i < cfg.slaves.size(); ++i) {
        auto& node = preflight.add_slave(
            prepared[i].node_name,
            nullptr,
            std::nullopt,
            prepared[i].sii);
        node.esc.set_require_dc_sync0_for_op(cfg.slaves[i].require_dc_sync0);
        if (!node.esc.set_clock_drift_ppm(cfg.slaves[i].clock_drift_ppm)) {
            error_out = "invalid clock_drift_ppm for slave '" + cfg.slaves[i].name + "'";
            return false;
        }
        std::string why;
        if (!verify_applied_sii(node, prepared[i], why)) {
            error_out = "Preflight SII application failed for slave '" +
                        prepared[i].node_name + "': " + why;
            return false;
        }
    }
    preflight.connect_daisy_chain(cfg.wire_delay_ns);

    // The capacity check above makes every add_slave on the real bus
    // non-throwing; all ESI/SII and register-level checks already passed.
    bus.set_master_wire_delay_ns(cfg.wire_delay_ns);
    for (std::size_t i = 0; i < cfg.slaves.size(); ++i) {
        auto& node = bus.add_slave(
            prepared[i].node_name,
            make_behavior(i),
            std::optional<esi::EsiDevice>(*prepared[i].esi),
            prepared[i].sii);
        node.esc.set_require_dc_sync0_for_op(cfg.slaves[i].require_dc_sync0);
        if (!node.esc.set_clock_drift_ppm(cfg.slaves[i].clock_drift_ppm)) {
            error_out = "invalid clock_drift_ppm for slave '" + cfg.slaves[i].name + "'";
            return false;
        }
        std::string why;
        if (!verify_applied_sii(node, prepared[i], why)) {
            error_out = "SII application failed for slave '" + prepared[i].node_name +
                        "': " + why;
            return false;
        }
    }

    bus.connect_daisy_chain(cfg.wire_delay_ns);
    return true;
}

}  // namespace simucat::sim
