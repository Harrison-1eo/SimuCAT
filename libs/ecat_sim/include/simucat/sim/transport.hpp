#pragma once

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

    // Binds local_path (unlinking any stale file) and optionally sets default peer_path.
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
    uint64_t local_device_ = 0;
    uint64_t local_inode_ = 0;
};

// EtherCAT-over-UDP transport (default port 0x88A4 = 34980).
// Exchanges raw EtherCAT payloads (starting at 2-byte EtherCAT header) over UDP while presenting
// standard Ethernet II frames on the ITransport interface, or full Ethernet frames in raw mode.
class UdpTransport final : public ITransport {
public:
    static constexpr uint16_t kDefaultEcatUdpPort = 0x88A4U;  // 34980

    UdpTransport() = default;
    ~UdpTransport() override;

    bool open(const std::string& bind_ip,
              uint16_t bind_port,
              const std::string& peer_ip = "",
              uint16_t peer_port = 0,
              bool strip_eth_header = true);

    bool send_frame(std::span<const uint8_t> frame) override;
    std::optional<std::size_t> recv_frame(std::span<uint8_t> buffer, int timeout_ms) override;
    void close() override;
    [[nodiscard]] bool is_open() const noexcept override { return fd_ >= 0; }
    [[nodiscard]] uint16_t bound_port() const noexcept { return bound_port_; }
    [[nodiscard]] std::string description() const override;

private:
    int fd_ = -1;
    uint16_t bound_port_ = 0;
    bool strip_eth_header_ = true;
    bool has_peer_ = false;
    uint32_t peer_addr_be_ = 0;
    uint16_t peer_port_be_ = 0;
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

// Linux AF_PACKET SOCK_RAW transport bound to a veth or physical interface (ETH_P_ALL / 0x88A4).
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
    int ifindex_ = 0;
    std::string ifname_;
};
#endif

}  // namespace simucat::sim
