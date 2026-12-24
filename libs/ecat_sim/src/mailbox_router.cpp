#include "simucat/sim/mailbox_router.hpp"

#include <cstring>

#include "simucat/proto/endian.hpp"
#include "simucat/sim/esc_core.hpp"

namespace simucat::sim {

bool MailboxHeader::decode(std::span<const uint8_t> raw, MailboxHeader& out) noexcept {
    if (raw.size() < kMailboxHeaderSize) return false;
    out.length = proto::read_u16_le(raw.data() + 0);
    out.address = proto::read_u16_le(raw.data() + 2);
    out.channel = static_cast<uint8_t>(raw[4] & 0x3FU);
    out.priority = static_cast<uint8_t>((raw[4] >> 6U) & 0x03U);
    out.type = static_cast<MailboxType>(raw[5] & 0x0FU);
    out.counter = static_cast<uint8_t>((raw[5] >> 4U) & 0x07U);
    return true;
}

void MailboxHeader::encode(std::span<uint8_t> out) const noexcept {
    if (out.size() < kMailboxHeaderSize) return;
    proto::write_u16_le(out.data() + 0, length);
    proto::write_u16_le(out.data() + 2, address);
    out[4] = static_cast<uint8_t>((channel & 0x3FU) | ((priority & 0x03U) << 6U));
    out[5] = static_cast<uint8_t>((static_cast<uint8_t>(type) & 0x0FU) | ((counter & 0x07U) << 4U));
}

MailboxRouter::MailboxRouter(EscCore& esc) : esc_(esc) {
    handlers_.fill(nullptr);
}

void MailboxRouter::register_handler(MailboxType type, IMailboxProtocolHandler* handler) {
    const auto idx = static_cast<std::size_t>(type);
    if (idx < handlers_.size()) {
        handlers_[idx] = handler;
    }
}

uint8_t MailboxRouter::next_tx_counter() noexcept {
    // ETG.1000.6: Mailbox counter rolls 1..7 (0 is unused)
    tx_counter_ = static_cast<uint8_t>((tx_counter_ % 7U) + 1U);
    return tx_counter_;
}

bool MailboxRouter::send_mailbox(MailboxType type, uint16_t address, std::span<const uint8_t> payload) {
    std::vector<uint8_t> frame(kMailboxHeaderSize + payload.size(), 0U);
    MailboxHeader hdr;
    hdr.length = static_cast<uint16_t>(payload.size());
    hdr.address = address;
    hdr.channel = 0;
    hdr.priority = 0;
    hdr.type = type;
    hdr.counter = static_cast<uint8_t>((tx_counter_ % 7U) + 1U);
    hdr.encode(frame);
    if (!payload.empty()) {
        std::memcpy(frame.data() + kMailboxHeaderSize, payload.data(), payload.size());
    }
    if (!esc_.push_mailbox_tx(frame)) return false;
    tx_counter_ = hdr.counter;
    return true;
}

void MailboxRouter::on_sm0_receive(std::span<const uint8_t> sm0_raw) {
    MailboxHeader hdr;
    if (!MailboxHeader::decode(sm0_raw, hdr)) {
        return;
    }
    const uint16_t reply_addr = (hdr.address != 0U) ? hdr.address : esc_.station_address();
    if (hdr.length == 0U || kMailboxHeaderSize + hdr.length > sm0_raw.size()) {
        // Send Mailbox Error: Invalid Size (detail = 0x0004)
        std::array<uint8_t, 4> err_body{};
        proto::write_u16_le(err_body.data() + 0,
                            static_cast<uint16_t>(static_cast<uint8_t>(hdr.type)));  // Type = original service
        proto::write_u16_le(err_body.data() + 2, 0x0004U);  // Detail = Invalid Size
        send_mailbox(MailboxType::Error, reply_addr, err_body);
        return;
    }

    const auto payload = sm0_raw.subspan(kMailboxHeaderSize, hdr.length);
    const auto idx = static_cast<std::size_t>(hdr.type);
    if (idx >= handlers_.size() || handlers_[idx] == nullptr) {
        // Send Mailbox Error: Unsupported Protocol (detail = 0x0002)
        std::array<uint8_t, 4> err_body{};
        proto::write_u16_le(err_body.data() + 0,
                            static_cast<uint16_t>(static_cast<uint8_t>(hdr.type)));  // Type = original service
        proto::write_u16_le(err_body.data() + 2, 0x0002U);  // Detail = Unsupported Protocol
        send_mailbox(MailboxType::Error, reply_addr, err_body);
        return;
    }

    auto reply_fn = [this, reply_addr](MailboxType type, std::span<const uint8_t> body) {
        return send_mailbox(type, reply_addr, body);
    };
    handlers_[idx]->on_mailbox_message(hdr, payload, reply_fn);
}

}  // namespace simucat::sim
