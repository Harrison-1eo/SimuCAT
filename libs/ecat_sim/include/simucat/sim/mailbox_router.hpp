#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <span>
#include <type_traits>
#include <utility>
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
    // Returns false when the mailbox reply could not be queued (TX queue
    // full/backpressure).  Protocol handlers must not advance fragmented
    // transfer state in that case.
    //
    // The wrapper accepts both bool-returning callbacks (backpressure-aware)
    // and legacy void-returning callbacks (treated as "queued successfully").
    class SendReply {
    public:
        SendReply() = default;
        SendReply(const SendReply&) = default;
        SendReply(SendReply&&) noexcept = default;
        SendReply& operator=(const SendReply&) = default;
        SendReply& operator=(SendReply&&) noexcept = default;

        template <typename F,
                  std::enable_if_t<
                      !std::is_same_v<std::decay_t<F>, SendReply> &&
                      std::is_invocable_v<F&, MailboxType, std::span<const uint8_t>>,
                      int> = 0>
        SendReply(F&& f) {  // NOLINT(google-explicit-constructor): callable compatibility
            using R = std::invoke_result_t<F&, MailboxType, std::span<const uint8_t>>;
            if constexpr (std::is_void_v<R>) {
                auto callable = std::forward<F>(f);
                fn_ = [callable = std::move(callable)](MailboxType type,
                                                       std::span<const uint8_t> payload) mutable {
                    callable(type, payload);
                    return true;
                };
            } else {
                auto callable = std::forward<F>(f);
                fn_ = [callable = std::move(callable)](MailboxType type,
                                                       std::span<const uint8_t> payload) mutable {
                    return static_cast<bool>(callable(type, payload));
                };
            }
        }

        bool operator()(MailboxType type, std::span<const uint8_t> payload) const {
            return fn_ ? fn_(type, payload) : false;
        }
        [[nodiscard]] explicit operator bool() const noexcept { return static_cast<bool>(fn_); }

    private:
        std::function<bool(MailboxType, std::span<const uint8_t>)> fn_;
    };
    using SendReplyFn = SendReply;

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
