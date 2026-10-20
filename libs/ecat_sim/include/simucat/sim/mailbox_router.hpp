#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <span>
#include <vector>

namespace simucat::sim {

// ETG.1000.6 Standard Mailbox Protocol Types
enum class MailboxType : uint8_t {
    Error = 0x00,
    AoE   = 0x01,
    EoE   = 0x02,
    CoE   = 0x03,
    FoE   = 0x04,
    SoE   = 0x05,
    VoE   = 0x0F,
};

inline constexpr std::size_t kMailboxHeaderSize = 6U;

struct MailboxHeader {
    uint16_t length = 0;
    uint16_t address = 0;
    uint8_t channel = 0;
    uint8_t priority = 0;
    MailboxType type = MailboxType::Error;
    uint8_t counter = 0;

    static bool decode(std::span<const uint8_t> raw, MailboxHeader& out) noexcept;
    void encode(std::span<uint8_t> out) const noexcept;
};

// Protocol handler interface for MailboxRouter (Phase 1: CoE; Phase 2: +FoE/+EoE/+SoE).
class IMailboxProtocolHandler {
public:
    using SendReplyFn = std::function<void(MailboxType type, std::span<const uint8_t> payload)>;

    virtual ~IMailboxProtocolHandler() = default;
    virtual void on_mailbox_message(const MailboxHeader& hdr,
                                    std::span<const uint8_t> payload,
                                    const SendReplyFn& send_reply) = 0;
};

class EscCore;

// Routes SM0 incoming mailbox frames by protocol type and wraps replies into SM1.
class MailboxRouter {
public:
    explicit MailboxRouter(EscCore& esc);

    void register_handler(MailboxType type, IMailboxProtocolHandler* handler);

    // Processes raw SM0 buffer written by master.
    void on_sm0_receive(std::span<const uint8_t> sm0_raw);

    // Pushes an unsolicited or reply mailbox frame to SM1.
    bool send_mailbox(MailboxType type, uint16_t address, std::span<const uint8_t> payload);

private:
    uint8_t next_tx_counter() noexcept;

    EscCore& esc_;
    std::array<IMailboxProtocolHandler*, 16> handlers_{};
    uint8_t tx_counter_ = 0;
};

}  // namespace simucat::sim
