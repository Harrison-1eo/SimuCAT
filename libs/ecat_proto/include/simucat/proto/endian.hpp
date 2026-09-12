#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace simucat::proto {

[[nodiscard]] inline uint16_t read_u16_le(const uint8_t* p) noexcept {
    return static_cast<uint16_t>(
        static_cast<uint16_t>(p[0]) |
        static_cast<uint16_t>(static_cast<uint16_t>(p[1]) << 8U));
}

[[nodiscard]] inline int16_t read_i16_le(const uint8_t* p) noexcept {
    return static_cast<int16_t>(read_u16_le(p));
}

[[nodiscard]] inline uint32_t read_u32_le(const uint8_t* p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8U) |
           (static_cast<uint32_t>(p[2]) << 16U) |
           (static_cast<uint32_t>(p[3]) << 24U);
}

[[nodiscard]] inline int32_t read_i32_le(const uint8_t* p) noexcept {
    return static_cast<int32_t>(read_u32_le(p));
}

[[nodiscard]] inline uint64_t read_u64_le(const uint8_t* p) noexcept {
    return static_cast<uint64_t>(read_u32_le(p)) |
           (static_cast<uint64_t>(read_u32_le(p + 4)) << 32U);
}

[[nodiscard]] inline int64_t read_i64_le(const uint8_t* p) noexcept {
    return static_cast<int64_t>(read_u64_le(p));
}

[[nodiscard]] inline uint16_t read_u16_be(const uint8_t* p) noexcept {
    return static_cast<uint16_t>(
        (static_cast<uint16_t>(p[0]) << 8U) |
        static_cast<uint16_t>(p[1]));
}

inline void write_u16_le(uint8_t* p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFU);
    p[1] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
}

inline void write_i16_le(uint8_t* p, int16_t v) noexcept {
    write_u16_le(p, static_cast<uint16_t>(v));
}

inline void write_u32_le(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFU);
    p[1] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
    p[2] = static_cast<uint8_t>((v >> 16U) & 0xFFU);
    p[3] = static_cast<uint8_t>((v >> 24U) & 0xFFU);
}

inline void write_i32_le(uint8_t* p, int32_t v) noexcept {
    write_u32_le(p, static_cast<uint32_t>(v));
}

inline void write_u64_le(uint8_t* p, uint64_t v) noexcept {
    write_u32_le(p, static_cast<uint32_t>(v & 0xFFFFFFFFULL));
    write_u32_le(p + 4, static_cast<uint32_t>((v >> 32U) & 0xFFFFFFFFULL));
}

inline void write_i64_le(uint8_t* p, int64_t v) noexcept {
    write_u64_le(p, static_cast<uint64_t>(v));
}

inline void write_u16_be(uint8_t* p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 8U) & 0xFFU);
    p[1] = static_cast<uint8_t>(v & 0xFFU);
}

}  // namespace simucat::proto
