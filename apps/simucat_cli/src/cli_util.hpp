#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

namespace simucat_cli {

// Terminal-safe text preserving valid UTF-8.  Escapes C0, DEL, C1 controls
// (U+0080..U+009F, including the 8-bit CSI U+009B), bidi controls and
// malformed UTF-8 to '?'.
std::string safe_for_terminal(const std::string& value);

std::string errno_detail(int error_number);

// The five fields every error line carries: which slave, which object, which
// SDO abort code, what was expected and what actually happened.  A field that
// does not apply to a given failure is printed as "-", so every diagnostic
// line has the same machine-greppable shape.
struct DiagFields {
    std::optional<std::size_t> slave;
    std::string slave_name;
    std::optional<uint16_t> object_index;
    std::optional<uint8_t> object_sub;
    std::optional<uint32_t> abort_code;
    std::string expected;
    std::string actual;
};

// Formats one single-line diagnostic:
//   [SimuCAT][DIAG] code=<code> slave=<n|-> name=<name|-> object=<0xIIII[:S]|->
//                   abort=<0xCCCCCCCC|-> expected='<...>' actual='<...>' detail='<...>'
// Every interpolated value passes through safe_for_terminal(), so untrusted
// topology/ESI/transport text can never inject terminal control sequences.
std::string format_diag(const char* code, const DiagFields& fields, const std::string& detail);

// Writes format_diag(...) + newline to stderr and returns 1, so call sites can
// simply `return emit_diag(...)`.
int emit_diag(const char* code, const DiagFields& fields, const std::string& detail);

}  // namespace simucat_cli
