#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

#include "simucat/proto/endian.hpp"

namespace simucat::proto {

inline constexpr uint16_t kEtherTypeEtherCAT = 0x88A4U;
inline constexpr uint8_t  kEcatFrameTypeCommands = 0x01U;

inline constexpr std::size_t kEthHeaderSize = 14U;
inline constexpr std::size_t kEcatHeaderSize = 2U;
inline constexpr std::size_t kDatagramHeaderSize = 10U;
inline constexpr std::size_t kDatagramWkcSize = 2U;
inline constexpr std::size_t kDatagramOverhead = kDatagramHeaderSize + kDatagramWkcSize;
inline constexpr std::size_t kMinEthFrameSize = 60U;
inline constexpr std::size_t kMaxEthFrameSize = 1514U;
inline constexpr std::size_t kMaxEcatPayloadSize = kMaxEthFrameSize - kEthHeaderSize - kEcatHeaderSize;  // 1498

inline constexpr std::array<uint8_t, 6> kBroadcastMac = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
inline constexpr std::array<uint8_t, 6> kDefaultMasterMac = {0x02, 0x53, 0x49, 0x4D, 0x55, 0x01};

// ETG.1000.4 Table 11: EtherCAT Datagram Commands
enum class Command : uint8_t {
    NOP  = 0x00,
    APRD = 0x01,
    APWR = 0x02,
    APRW = 0x03,
    FPRD = 0x04,
    FPWR = 0x05,
    FPRW = 0x06,
    BRD  = 0x07,
    BWR  = 0x08,
    BRW  = 0x09,
    LRD  = 0x0A,
    LWR  = 0x0B,
    LRW  = 0x0C,
    ARMW = 0x0D,
    FRMW = 0x0E,
};

[[nodiscard]] constexpr bool is_valid_command(uint8_t raw) noexcept {
    return raw <= static_cast<uint8_t>(Command::FRMW);
}

[[nodiscard]] constexpr std::string_view command_name(Command cmd) noexcept {
    switch (cmd) {
        case Command::NOP:  return "NOP";
        case Command::APRD: return "APRD";
        case Command::APWR: return "APWR";
        case Command::APRW: return "APRW";
        case Command::FPRD: return "FPRD";
        case Command::FPWR: return "FPWR";
        case Command::FPRW: return "FPRW";
        case Command::BRD:  return "BRD";
        case Command::BWR:  return "BWR";
        case Command::BRW:  return "BRW";
        case Command::LRD:  return "LRD";
        case Command::LWR:  return "LWR";
        case Command::LRW:  return "LRW";
        case Command::ARMW: return "ARMW";
        case Command::FRMW: return "FRMW";
    }
    return "UNKNOWN";
}

[[nodiscard]] constexpr bool is_auto_increment_cmd(Command cmd) noexcept {
    return cmd == Command::APRD || cmd == Command::APWR ||
           cmd == Command::APRW || cmd == Command::ARMW;
}

[[nodiscard]] constexpr bool is_configured_addr_cmd(Command cmd) noexcept {
    return cmd == Command::FPRD || cmd == Command::FPWR ||
           cmd == Command::FPRW || cmd == Command::FRMW;
}

[[nodiscard]] constexpr bool is_broadcast_cmd(Command cmd) noexcept {
    return cmd == Command::BRD || cmd == Command::BWR || cmd == Command::BRW;
}

[[nodiscard]] constexpr bool is_logical_cmd(Command cmd) noexcept {
    return cmd == Command::LRD || cmd == Command::LWR || cmd == Command::LRW;
}

// ETG.1000.4 restricts the data length of broadcast and read-multiple-write
// commands to 32 bytes. Other commands are limited only by the Ethernet frame.
[[nodiscard]] constexpr std::size_t max_command_data_length(Command cmd) noexcept {
    switch (cmd) {
        case Command::NOP:
            return 0U;
        case Command::BRD:
        case Command::BWR:
        case Command::BRW:
        case Command::ARMW:
        case Command::FRMW:
            return 32U;
        default:
            return kMaxEcatPayloadSize - kDatagramOverhead;
    }
}

// Zero-copy mutable view of a single EtherCAT datagram inside an Ethernet frame.
class DatagramView {
public:
    [[nodiscard]] Command cmd() const noexcept { return static_cast<Command>(raw_[0]); }
    [[nodiscard]] uint8_t raw_cmd() const noexcept { return raw_[0]; }
    [[nodiscard]] uint8_t idx() const noexcept { return raw_[1]; }

    // Position / Node / Broadcast addressing: ADP (offset 2..3), ADO (offset 4..5)
    [[nodiscard]] uint16_t adp() const noexcept { return read_u16_le(raw_.data() + 2); }
    void set_adp(uint16_t val) noexcept { write_u16_le(raw_.data() + 2, val); }
    void increment_adp() noexcept { set_adp(static_cast<uint16_t>(adp() + 1U)); }

    [[nodiscard]] uint16_t ado() const noexcept { return read_u16_le(raw_.data() + 4); }
    void set_ado(uint16_t val) noexcept { write_u16_le(raw_.data() + 4, val); }

    // Logical addressing (LRD/LWR/LRW): 32-bit logical address (offset 2..5)
    [[nodiscard]] uint32_t logical_addr() const noexcept { return read_u32_le(raw_.data() + 2); }
    void set_logical_addr(uint32_t val) noexcept { write_u32_le(raw_.data() + 2, val); }

    // Length & flags (offset 6..7)
    [[nodiscard]] uint16_t len_flags() const noexcept { return read_u16_le(raw_.data() + 6); }
    [[nodiscard]] uint16_t data_length() const noexcept { return static_cast<uint16_t>(len_flags() & 0x07FFU); }
    [[nodiscard]] bool circulating() const noexcept { return (len_flags() & 0x4000U) != 0U; }
    void set_circulating(bool c) noexcept {
        uint16_t lf = len_flags();
        if (c) {
            lf = static_cast<uint16_t>(lf | 0x4000U);
        } else {
            lf = static_cast<uint16_t>(lf & ~0x4000U);
        }
        write_u16_le(raw_.data() + 6, lf);
    }
    [[nodiscard]] bool more() const noexcept { return (len_flags() & 0x8000U) != 0U; }

    [[nodiscard]] uint16_t irq() const noexcept { return read_u16_le(raw_.data() + 8); }
    void set_irq(uint16_t val) noexcept { write_u16_le(raw_.data() + 8, val); }

    [[nodiscard]] std::span<uint8_t> data() noexcept {
        return raw_.subspan(kDatagramHeaderSize, data_length());
    }
    [[nodiscard]] std::span<const uint8_t> data() const noexcept {
        return raw_.subspan(kDatagramHeaderSize, data_length());
    }

    [[nodiscard]] uint16_t wkc() const noexcept {
        return read_u16_le(raw_.data() + kDatagramHeaderSize + data_length());
    }
    void set_wkc(uint16_t val) noexcept {
        write_u16_le(raw_.data() + kDatagramHeaderSize + data_length(), val);
    }
    void add_wkc(uint16_t delta) noexcept {
        set_wkc(static_cast<uint16_t>(wkc() + delta));
    }

    [[nodiscard]] std::size_t total_size() const noexcept {
        return kDatagramOverhead + data_length();
    }

private:
    friend class FrameView;
    explicit DatagramView(std::span<uint8_t> raw) noexcept : raw_(raw) {}

    std::span<uint8_t> raw_;
};

// Zero-copy validator and iterator over an Ethernet II + EtherCAT frame (EtherType 0x88A4).
class FrameView {
public:
    // Validates the entire frame structure and datagram chain before returning.
    [[nodiscard]] static std::optional<FrameView> parse(std::span<uint8_t> eth_frame) noexcept;

    [[nodiscard]] static bool is_ethercat_frame(std::span<const uint8_t> eth_frame) noexcept;

    [[nodiscard]] uint16_t ecat_length() const noexcept { return ecat_len_; }
    [[nodiscard]] uint8_t  ecat_type() const noexcept { return ecat_type_; }
    [[nodiscard]] std::size_t datagram_count() const noexcept { return dgram_count_; }

    [[nodiscard]] std::span<uint8_t> raw_frame() noexcept { return frame_; }
    [[nodiscard]] std::span<const uint8_t> raw_frame() const noexcept { return frame_; }

    // Iterates all datagrams zero-allocation in place.
    template <typename Fn>
    void for_each_datagram(Fn&& fn) {
        std::size_t pos = kEthHeaderSize + kEcatHeaderSize;
        const std::size_t end = kEthHeaderSize + kEcatHeaderSize + ecat_len_;
        while (pos < end) {
            const uint16_t lf = read_u16_le(frame_.data() + pos + 6);
            const std::size_t dlen = static_cast<std::size_t>(lf & 0x07FFU);
            const std::size_t total = kDatagramOverhead + dlen;
            DatagramView dg(frame_.subspan(pos, total));
            fn(dg);
            pos += total;
            if ((lf & 0x8000U) == 0U) {
                break;
            }
        }
    }

    // Convenience: returns the N-th datagram (0-based), or nullopt if out of range.
    [[nodiscard]] std::optional<DatagramView> datagram_at(std::size_t index) noexcept;

private:
    FrameView(std::span<uint8_t> frame, uint16_t ecat_len, uint8_t ecat_type, std::size_t dgram_count) noexcept
        : frame_(frame), ecat_len_(ecat_len), ecat_type_(ecat_type), dgram_count_(dgram_count) {}

    std::span<uint8_t> frame_;
    uint16_t ecat_len_ = 0;
    uint8_t ecat_type_ = 0;
    std::size_t dgram_count_ = 0;
};

// Builder for constructing single- or multi-datagram EtherCAT Ethernet II frames.
class FrameBuilder {
public:
    FrameBuilder(std::array<uint8_t, 6> dst_mac = kBroadcastMac,
                 std::array<uint8_t, 6> src_mac = kDefaultMasterMac);

    void reset();

    // Adds a position/node/broadcast datagram (returns index of added datagram).
    bool add_datagram(Command cmd,
                      uint8_t idx,
                      uint16_t adp,
                      uint16_t ado,
                      std::span<const uint8_t> payload,
                      uint16_t irq = 0,
                      uint16_t wkc = 0);

    // Adds a logical addressing datagram (LRD/LWR/LRW).
    bool add_logical_datagram(Command cmd,
                              uint8_t idx,
                              uint32_t logical_addr,
                              std::span<const uint8_t> payload,
                              uint16_t irq = 0,
                              uint16_t wkc = 0);

    // Finalizes EtherCAT length header, MORE bits, and minimum 60-byte Ethernet padding.
    [[nodiscard]] std::vector<uint8_t> build() const;

    // Finalizes directly into caller-provided buffer (zero extra heap allocation if reserved).
    void build_into(std::vector<uint8_t>& out) const;

    [[nodiscard]] std::size_t datagram_count() const noexcept { return dgram_offsets_.size(); }

private:
    bool append_raw_datagram(Command cmd,
                             uint8_t idx,
                             uint32_t raw_addr,
                             std::span<const uint8_t> payload,
                             uint16_t irq,
                             uint16_t wkc);

    std::array<uint8_t, 6> dst_mac_;
    std::array<uint8_t, 6> src_mac_;
    std::vector<uint8_t> payload_buf_;
    std::vector<std::size_t> dgram_offsets_;
};

}  // namespace simucat::proto
