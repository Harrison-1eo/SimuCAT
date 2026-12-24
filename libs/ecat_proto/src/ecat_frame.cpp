#include "simucat/proto/ecat_frame.hpp"

#include <algorithm>
#include <cstring>

namespace simucat::proto {

bool FrameView::is_ethercat_frame(std::span<const uint8_t> eth_frame) noexcept {
    if (eth_frame.size() < kEthHeaderSize + kEcatHeaderSize) {
        return false;
    }
    return read_u16_be(eth_frame.data() + 12) == kEtherTypeEtherCAT;
}

std::optional<FrameView> FrameView::parse(std::span<uint8_t> eth_frame) noexcept {
    if (!is_ethercat_frame(eth_frame) || eth_frame.size() > kMaxEthFrameSize) {
        return std::nullopt;
    }

    const uint16_t ecat_hdr = read_u16_le(eth_frame.data() + kEthHeaderSize);
    const uint16_t ecat_len = static_cast<uint16_t>(ecat_hdr & 0x07FFU);
    const uint8_t ecat_type = static_cast<uint8_t>((ecat_hdr >> 12U) & 0x0FU);

    if (ecat_type != kEcatFrameTypeCommands) {
        return std::nullopt;
    }
    if ((ecat_hdr & 0x0800U) != 0U || ecat_len > kMaxEcatPayloadSize ||
        ecat_len < kDatagramOverhead) {
        return std::nullopt;
    }

    const std::size_t payload_start = kEthHeaderSize + kEcatHeaderSize;
    const std::size_t payload_end = payload_start + ecat_len;
    if (payload_end > eth_frame.size()) {
        return std::nullopt;
    }

    std::size_t pos = payload_start;
    std::size_t count = 0;
    bool expect_more = true;

    while (expect_more) {
        if (pos + kDatagramOverhead > payload_end) {
            return std::nullopt;
        }
        const uint8_t raw_cmd = eth_frame[pos];
        if (!is_valid_command(raw_cmd)) {
            return std::nullopt;
        }
        const uint16_t lf = read_u16_le(eth_frame.data() + pos + 6);
        if ((lf & 0x3800U) != 0U) {
            return std::nullopt;
        }
        const std::size_t dlen = static_cast<std::size_t>(lf & 0x07FFU);
        if (dlen > max_command_data_length(static_cast<Command>(raw_cmd))) {
            return std::nullopt;
        }
        const std::size_t total = kDatagramOverhead + dlen;
        if (pos + total > payload_end) {
            return std::nullopt;
        }
        pos += total;
        ++count;
        expect_more = (lf & 0x8000U) != 0U;
    }

    // Strict check: datagram chain must match ecat_len exactly (no malformed trailing bytes inside EtherCAT payload).
    if (pos != payload_end || count == 0) {
        return std::nullopt;
    }

    return FrameView(eth_frame, ecat_len, ecat_type, count);
}

std::optional<DatagramView> FrameView::datagram_at(std::size_t index) noexcept {
    if (index >= dgram_count_) {
        return std::nullopt;
    }
    std::size_t pos = kEthHeaderSize + kEcatHeaderSize;
    for (std::size_t i = 0; i <= index; ++i) {
        const uint16_t lf = read_u16_le(frame_.data() + pos + 6);
        const std::size_t dlen = static_cast<std::size_t>(lf & 0x07FFU);
        const std::size_t total = kDatagramOverhead + dlen;
        if (i == index) {
            return DatagramView(frame_.subspan(pos, total));
        }
        pos += total;
    }
    return std::nullopt;
}

FrameBuilder::FrameBuilder(std::array<uint8_t, 6> dst_mac, std::array<uint8_t, 6> src_mac)
    : dst_mac_(dst_mac), src_mac_(src_mac) {
    payload_buf_.reserve(256);
    dgram_offsets_.reserve(8);
}

void FrameBuilder::reset() {
    payload_buf_.clear();
    dgram_offsets_.clear();
}

bool FrameBuilder::add_datagram(Command cmd,
                                uint8_t idx,
                                uint16_t adp,
                                uint16_t ado,
                                std::span<const uint8_t> payload,
                                uint16_t irq,
                                uint16_t wkc) {
    if (!is_valid_command(static_cast<uint8_t>(cmd)) || is_logical_cmd(cmd)) {
        return false;
    }
    const uint32_t raw_addr = static_cast<uint32_t>(adp) | (static_cast<uint32_t>(ado) << 16U);
    return append_raw_datagram(cmd, idx, raw_addr, payload, irq, wkc);
}

bool FrameBuilder::add_logical_datagram(Command cmd,
                                        uint8_t idx,
                                        uint32_t logical_addr,
                                        std::span<const uint8_t> payload,
                                        uint16_t irq,
                                        uint16_t wkc) {
    if (!is_logical_cmd(cmd)) {
        return false;
    }
    return append_raw_datagram(cmd, idx, logical_addr, payload, irq, wkc);
}

bool FrameBuilder::append_raw_datagram(Command cmd,
                                       uint8_t idx,
                                       uint32_t raw_addr,
                                       std::span<const uint8_t> payload,
                                       uint16_t irq,
                                       uint16_t wkc) {
    if (!is_valid_command(static_cast<uint8_t>(cmd)) ||
        payload.size() > max_command_data_length(cmd) || payload.size() > 0x07FFU) {
        return false;
    }
    const std::size_t needed = kDatagramOverhead + payload.size();
    if (payload_buf_.size() + needed > kMaxEcatPayloadSize) {
        return false;
    }

    const std::size_t offset = payload_buf_.size();
    // Strong exception guarantee: reserve both containers before changing
    // either logical size.  If the second allocation throws, the builder is
    // still exactly the state it had before this call (the first reserve only
    // changes capacity).  Pushing the offset before growing payload_buf_ could
    // otherwise leave an offset record pointing beyond the payload buffer.
    dgram_offsets_.reserve(dgram_offsets_.size() + 1U);
    payload_buf_.reserve(offset + needed);
    dgram_offsets_.push_back(offset);
    payload_buf_.resize(offset + needed, 0U);

    uint8_t* p = payload_buf_.data() + offset;
    p[0] = static_cast<uint8_t>(cmd);
    p[1] = idx;
    write_u32_le(p + 2, raw_addr);
    write_u16_le(p + 6, static_cast<uint16_t>(payload.size() & 0x07FFU));
    write_u16_le(p + 8, irq);
    if (!payload.empty()) {
        std::memcpy(p + kDatagramHeaderSize, payload.data(), payload.size());
    }
    write_u16_le(p + kDatagramHeaderSize + payload.size(), wkc);
    return true;
}

std::vector<uint8_t> FrameBuilder::build() const {
    std::vector<uint8_t> out;
    build_into(out);
    return out;
}

void FrameBuilder::build_into(std::vector<uint8_t>& out) const {
    out.clear();
    if (dgram_offsets_.empty() || payload_buf_.empty()) {
        return;
    }
    const std::size_t raw_total = kEthHeaderSize + kEcatHeaderSize + payload_buf_.size();
    const std::size_t padded_total = std::max(raw_total, kMinEthFrameSize);
    out.assign(padded_total, 0U);

    // Ethernet II header
    std::memcpy(out.data(), dst_mac_.data(), 6);
    std::memcpy(out.data() + 6, src_mac_.data(), 6);
    write_u16_be(out.data() + 12, kEtherTypeEtherCAT);

    // EtherCAT 2-byte header: bits 0..10 length, bits 12..15 type (0x1)
    const uint16_t ecat_hdr = static_cast<uint16_t>(
        (payload_buf_.size() & 0x07FFU) |
        (static_cast<uint16_t>(kEcatFrameTypeCommands) << 12U));
    write_u16_le(out.data() + kEthHeaderSize, ecat_hdr);

    // Copy datagrams and set MORE bit on all datagrams except the last one
    if (!payload_buf_.empty()) {
        uint8_t* dst = out.data() + kEthHeaderSize + kEcatHeaderSize;
        std::memcpy(dst, payload_buf_.data(), payload_buf_.size());
        for (std::size_t i = 0; i + 1 < dgram_offsets_.size(); ++i) {
            const std::size_t off = dgram_offsets_[i];
            const uint16_t lf = read_u16_le(dst + off + 6);
            write_u16_le(dst + off + 6, static_cast<uint16_t>(lf | 0x8000U));
        }
    }
}

}  // namespace simucat::proto
