#pragma once

#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace simucat::sim {

// Cross-platform L2 Ethernet frame transport interface.
// Supports InMemory/Lockstep (macOS/CI), UnixSocket, EtherCAT-over-UDP (0x88A4),
// and Linux TAP / veth AF_PACKET (#ifdef __linux__).
class ITransport {
public:
    virtual ~ITransport() = default;

    // Sends a raw Ethernet II frame (starting at destination MAC).
    virtual bool send_frame(std::span<const uint8_t> frame) = 0;

    // Receives a raw Ethernet II frame into `buffer`.
    // timeout_ms < 0: block indefinitely; 0: non-blocking poll; > 0: wait up to timeout_ms.
    virtual std::optional<std::size_t> recv_frame(std::span<uint8_t> buffer, int timeout_ms) = 0;

    virtual void close() = 0;
    [[nodiscard]] virtual bool is_open() const noexcept = 0;
    [[nodiscard]] virtual std::string description() const = 0;

    // Last fatal transport error.  Normal timeouts and packets dropped by a
    // source/credential filter do not populate this.  The value is reset by a
    // successful open(), not by close(), so event-loop owners can report why
    // a transport closed.
    [[nodiscard]] virtual std::string last_error() const;
    [[nodiscard]] virtual int last_errno() const noexcept;
    // Acknowledge a handled per-frame error (for example an oversized
    // datagram) so the next idle timeout is not mistaken for a new failure.
    void clear_last_error() const;

protected:
    void set_last_error(std::string message, int error_number = 0) const;

private:
    mutable std::mutex error_mutex_;
    mutable std::string last_error_;
    mutable int last_errno_ = 0;
};

// Thread-safe bidirectional in-memory frame queue endpoint pair.
class InMemoryTransport final : public ITransport {
public:
    static std::pair<std::unique_ptr<InMemoryTransport>, std::unique_ptr<InMemoryTransport>> create_pair();

    ~InMemoryTransport() override;

    bool send_frame(std::span<const uint8_t> frame) override;
    std::optional<std::size_t> recv_frame(std::span<uint8_t> buffer, int timeout_ms) override;
    void close() override;
    [[nodiscard]] bool is_open() const noexcept override;
    [[nodiscard]] std::string description() const override { return "inmemory"; }

private:
    struct Channel {
        std::mutex mtx;
        std::condition_variable cv;
        std::deque<std::vector<uint8_t>> queue;
        bool closed = false;
    };

    InMemoryTransport(std::shared_ptr<Channel> tx, std::shared_ptr<Channel> rx)
        : tx_(std::move(tx)), rx_(std::move(rx)) {}

    std::shared_ptr<Channel> tx_;
    std::shared_ptr<Channel> rx_;
};

// Synchronous zero-thread lockstep transport: send_frame immediately invokes bus handler
// and buffers the processed return frame for recv_frame. Ideal for deterministic L1 tests.
class LockstepTransport final : public ITransport {
public:
    using FrameHandler = std::function<void(std::span<uint8_t>)>;

    explicit LockstepTransport(FrameHandler handler) : handler_(std::move(handler)) {}

    bool send_frame(std::span<const uint8_t> frame) override;
    std::optional<std::size_t> recv_frame(std::span<uint8_t> buffer, int timeout_ms) override;
    void close() override { open_ = false; }
    [[nodiscard]] bool is_open() const noexcept override { return open_; }
    [[nodiscard]] std::string description() const override { return "lockstep"; }

private:
    FrameHandler handler_;
    std::vector<uint8_t> last_response_;
    bool has_response_ = false;
    bool open_ = true;
};

// POSIX AF_UNIX datagram socket transport for macOS / Linux local multi-process IPC.
class UnixSocketTransport final : public ITransport {
public:
    UnixSocketTransport() = default;
    ~UnixSocketTransport() override;

    // Binds local_path (unlinking only one provably stale socket) and
    // optionally pins peer_path.  A pinned peer records its socket dev/ino/uid
    // and must still be that same inode when sending; a replaced pathname is
    // never followed for a new send.
    bool open(const std::string& local_path, const std::string& peer_path = "");

    bool send_frame(std::span<const uint8_t> frame) override;
    std::optional<std::size_t> recv_frame(std::span<uint8_t> buffer, int timeout_ms) override;
    void close() override;
    [[nodiscard]] bool is_open() const noexcept override { return fd_ >= 0; }
    [[nodiscard]] std::string description() const override { return "unix://" + local_path_; }

private:
    int fd_ = -1;
    std::string local_path_;
    std::string peer_path_;
    bool has_peer_ = false;
    bool peer_pinned_ = false;
    bool connected_ = false;
    uint64_t local_device_ = 0;
    uint64_t local_inode_ = 0;
    uint64_t peer_device_ = 0;
    uint64_t peer_inode_ = 0;
    uint32_t peer_uid_ = 0;
};

// EtherCAT-over-UDP transport (default port 0x88A4 = 34980).
// Exchanges raw EtherCAT payloads (starting at 2-byte EtherCAT header) over UDP while presenting
// standard Ethernet II frames on the ITransport interface, or full Ethernet frames in raw mode.
class UdpTransport final : public ITransport {
public:
    static constexpr uint16_t kDefaultEcatUdpPort = 0x88A4U;  // 34980

    UdpTransport() = default;
    ~UdpTransport() override;

    // `peer_ip` and `peer_port` must be supplied together.  A bound socket
    // with neither is fail-closed (packets are discarded) unless the caller
    // explicitly opts into unauthenticated first-packet discovery with
    // allow_dynamic_peer=true.  With a configured peer, packets from every
    // other source are dropped and the peer is never re-pinned.
    bool open(const std::string& bind_ip,
              uint16_t bind_port,
              const std::string& peer_ip = "",
              uint16_t peer_port = 0,
              bool strip_eth_header = true,
              bool allow_dynamic_peer = false);

    bool send_frame(std::span<const uint8_t> frame) override;
    std::optional<std::size_t> recv_frame(std::span<uint8_t> buffer, int timeout_ms) override;
    void close() override;
    [[nodiscard]] bool is_open() const noexcept override { return fd_ >= 0; }
    [[nodiscard]] uint16_t bound_port() const noexcept { return bound_port_; }
    [[nodiscard]] const std::string& bound_ip() const noexcept { return bound_ip_; }
    [[nodiscard]] const std::string& peer_ip() const noexcept { return peer_ip_; }
    [[nodiscard]] uint16_t peer_port() const noexcept { return peer_port_; }
    [[nodiscard]] bool dynamic_peer_allowed() const noexcept { return allow_dynamic_peer_; }
    [[nodiscard]] std::string description() const override;

private:
    int fd_ = -1;
    uint16_t bound_port_ = 0;
    std::string bound_ip_;
    bool strip_eth_header_ = true;
    bool has_peer_ = false;
    bool allow_dynamic_peer_ = false;
    bool dynamic_peer_pinned_ = false;
    uint32_t peer_addr_be_ = 0;
    uint16_t peer_port_be_ = 0;
    uint16_t peer_port_ = 0;
    std::string peer_ip_;
    bool peer_pinned_ = false;
};

#ifdef __linux__
// Linux TAP (/dev/net/tun) L2 Ethernet transport for WSL2 / Linux / Docker.
class TapTransport final : public ITransport {
public:
    TapTransport() = default;
    ~TapTransport() override;

    bool open(const std::string& ifname);
    bool send_frame(std::span<const uint8_t> frame) override;
    std::optional<std::size_t> recv_frame(std::span<uint8_t> buffer, int timeout_ms) override;
    void close() override;
    [[nodiscard]] bool is_open() const noexcept override { return fd_ >= 0; }
    [[nodiscard]] std::string description() const override { return "tap://" + ifname_; }

private:
    int fd_ = -1;
    std::string ifname_;
};

// Linux AF_PACKET SOCK_RAW transport bound to a veth or physical interface.
// It captures ETH_P_ALL (needed for PACKET_OUTGOING) and filters EtherCAT 0x88A4 itself.
class VethRawTransport final : public ITransport {
public:
    VethRawTransport() = default;
    ~VethRawTransport() override;

    bool open(const std::string& ifname);
    bool send_frame(std::span<const uint8_t> frame) override;
    std::optional<std::size_t> recv_frame(std::span<uint8_t> buffer, int timeout_ms) override;
    void close() override;
    [[nodiscard]] bool is_open() const noexcept override { return fd_ >= 0; }
    [[nodiscard]] std::string description() const override { return "veth://" + ifname_; }

private:
    int fd_ = -1;
    int lock_fd_ = -1;
    int ifindex_ = 0;
    std::string ifname_;
    // Outgoing AF_PACKET copies are delivered back to every packet socket on
    // this interface.  Track exactly what this instance transmitted (FIFO) so
    // its own response copies can be suppressed without dropping locally
    // generated EtherCAT master requests (which are also PACKET_OUTGOING).
    // Constraint: a local master sharing the interface must use a distinct
    // frame/MAC; a byte-identical frame emitted concurrently is inherently
    // indistinguishable at the AF_PACKET boundary.  Overflow fails closed.
    struct SentFrame {
        std::chrono::steady_clock::time_point when;
        std::vector<uint8_t> data;
    };
    std::mutex sent_mutex_;
    // Entries expire after a short grace period instead of permanently
    // exhausting a hard limit after a burst or scheduling stall.
    std::deque<SentFrame> sent_frames_;
};
#endif

}  // namespace simucat::sim
