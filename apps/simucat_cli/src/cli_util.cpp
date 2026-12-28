#include "cli_util.hpp"

#include <cstring>
#include <iomanip>
#include <iostream>
#include <sstream>

namespace simucat_cli {

std::string safe_for_terminal(const std::string& value) {
    std::string out;
    out.reserve(value.size());
    std::size_t i = 0U;
    while (i < value.size()) {
        const unsigned char first = static_cast<unsigned char>(value[i]);
        if (first < 0x80U) {
            if (first < 0x20U || first == 0x7FU) {
                out.push_back('?');
            } else {
                out.push_back(static_cast<char>(first));
            }
            ++i;
            continue;
        }
        std::size_t length = 0U;
        uint32_t codepoint = 0U;
        if ((first & 0xE0U) == 0xC0U) {
            length = 2U;
            codepoint = first & 0x1FU;
        } else if ((first & 0xF0U) == 0xE0U) {
            length = 3U;
            codepoint = first & 0x0FU;
        } else if ((first & 0xF8U) == 0xF0U) {
            length = 4U;
            codepoint = first & 0x07U;
        } else {
            out.push_back('?');
            ++i;
            continue;
        }
        if (i + length > value.size()) {
            out.push_back('?');
            ++i;
            continue;
        }
        bool valid = true;
        for (std::size_t k = 1U; k < length; ++k) {
            const unsigned char continuation = static_cast<unsigned char>(value[i + k]);
            if ((continuation & 0xC0U) != 0x80U) {
                valid = false;
                break;
            }
            codepoint = (codepoint << 6U) | (continuation & 0x3FU);
        }
        if (!valid ||
            (length == 2U && codepoint < 0x80U) ||
            (length == 3U && (codepoint < 0x800U ||
                              (codepoint >= 0xD800U && codepoint <= 0xDFFFU))) ||
            (length == 4U && (codepoint < 0x10000U || codepoint > 0x10FFFFU))) {
            out.push_back('?');
            ++i;
            continue;
        }
        // Bidi/direction controls can visually reorder trusted-looking labels
        // in a terminal even though they are not C0/C1 bytes.
        const bool bidi_control =
            codepoint == 0x061CU || codepoint == 0x200EU || codepoint == 0x200FU ||
            (codepoint >= 0x202AU && codepoint <= 0x202EU) ||
            (codepoint >= 0x2066U && codepoint <= 0x2069U);
        if ((codepoint >= 0x80U && codepoint <= 0x9FU) || codepoint == 0x7FU ||
            bidi_control) {
            out.push_back('?');
        } else {
            out.append(value, i, length);
        }
        i += length;
    }
    return out;
}

std::string errno_detail(int error_number) {
    if (error_number == 0) return {};
    return " [errno " + std::to_string(error_number) + ": " +
           safe_for_terminal(std::strerror(error_number)) + "]";
}

namespace {

// Single-quoted, single-line value.  safe_for_terminal() has already replaced
// every control/format character, so the only remaining hazard is the quote.
std::string quoted(const std::string& value) {
    std::string out = "'";
    for (const char c : safe_for_terminal(value)) {
        if (c == '\'') {
            out += "\\'";
        } else {
            out.push_back(c);
        }
    }
    out.push_back('\'');
    return out;
}

}  // namespace

std::string format_diag(const char* code, const DiagFields& fields, const std::string& detail) {
    std::ostringstream out;
    out << "[SimuCAT][DIAG] code=" << code << " slave=";
    if (fields.slave.has_value()) {
        out << *fields.slave;
    } else {
        out << '-';
    }
    out << " name=" << (fields.slave_name.empty() ? std::string("-") : quoted(fields.slave_name));
    out << " object=";
    if (fields.object_index.has_value()) {
        out << "0x" << std::hex << std::uppercase << std::setw(4) << std::setfill('0')
            << *fields.object_index << std::dec;
        if (fields.object_sub.has_value()) {
            out << ":" << static_cast<unsigned>(*fields.object_sub);
        }
    } else {
        out << '-';
    }
    out << " abort=";
    if (fields.abort_code.has_value()) {
        out << "0x" << std::hex << std::uppercase << std::setw(8) << std::setfill('0')
            << *fields.abort_code << std::dec;
    } else {
        out << '-';
    }
    out << " expected=" << (fields.expected.empty() ? std::string("-") : quoted(fields.expected))
        << " actual=" << (fields.actual.empty() ? std::string("-") : quoted(fields.actual));
    if (!detail.empty()) out << " detail=" << quoted(detail);
    return out.str();
}

int emit_diag(const char* code, const DiagFields& fields, const std::string& detail) {
    std::cerr << format_diag(code, fields, detail) << "\n";
    return 1;
}

}  // namespace simucat_cli
