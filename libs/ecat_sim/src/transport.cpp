#include "simucat/sim/transport.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstring>

#include "simucat/proto/ecat_frame.hpp"

#ifdef __linux__
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/if_tun.h>
#include <net/if.h>
#include <sys/ioctl.h>
#endif

namespace simucat::sim {

namespace {

int poll_fd_in(int fd, int timeout_ms) noexcept {
    pollfd pfd{};
    pfd.fd = fd;
    pfd.events = POLLIN;
    int pr = 0;
    do {
        pr = ::poll(&pfd, 1, timeout_ms);
    } while (pr < 0 && errno == EINTR);
    return (pr > 0 && (pfd.revents & POLLIN) != 0) ? 1 : 0;
}

}  // namespace

// ------------------------- InMemoryTransport -------------------------

std::pair<std::unique_ptr<InMemoryTransport>, std::unique_ptr<InMemoryTransport>>
InMemoryTransport::create_pair() {
    auto ch_a = std::make_shared<Channel>();
    auto ch_b = std::make_shared<Channel>();
    auto end_a = std::unique_ptr<InMemoryTransport>(new InMemoryTransport(ch_a, ch_b));
    auto end_b = std::unique_ptr<InMemoryTransport>(new InMemoryTransport(ch_b, ch_a));
    return {std::move(end_a), std::move(end_b)};
}

InMemoryTransport::~InMemoryTransport() {
    close();
}

bool InMemoryTransport::send_frame(std::span<const uint8_t> frame) {
    if (!tx_) return false;
    std::lock_guard<std::mutex> lock(tx_->mtx);
    if (tx_->closed) return false;
    tx_->queue.emplace_back(frame.begin(), frame.end());
    tx_->cv.notify_one();
    return true;
}

std::optional<std::size_t> InMemoryTransport::recv_frame(std::span<uint8_t> buffer, int timeout_ms) {
    if (!rx_) return std::nullopt;
    std::unique_lock<std::mutex> lock(rx_->mtx);
    auto ready = [&]() { return !rx_->queue.empty() || rx_->closed; };
    if (timeout_ms < 0) {
        rx_->cv.wait(lock, ready);
    } else if (timeout_ms == 0) {
        if (!ready()) return std::nullopt;
    } else {
        if (!rx_->cv.wait_for(lock, std::chrono::milliseconds(timeout_ms), ready)) {
            return std::nullopt;
        }
    }
    if (rx_->queue.empty()) {
        return std::nullopt;
    }
    auto pkt = std::move(rx_->queue.front());
    rx_->queue.pop_front();
    const std::size_t n = std::min(buffer.size(), pkt.size());
    std::memcpy(buffer.data(), pkt.data(), n);
    return n;
}

void InMemoryTransport::close() {
    if (tx_) {
        std::lock_guard<std::mutex> lock(tx_->mtx);
        tx_->closed = true;
        tx_->cv.notify_all();
    }
    if (rx_) {
        std::lock_guard<std::mutex> lock(rx_->mtx);
        rx_->closed = true;
        rx_->cv.notify_all();
    }
}

bool InMemoryTransport::is_open() const noexcept {
    if (!tx_ || !rx_) return false;
    std::lock_guard<std::mutex> lock(tx_->mtx);
    return !tx_->closed;
}

// ------------------------- LockstepTransport -------------------------

bool LockstepTransport::send_frame(std::span<const uint8_t> frame) {
    if (!open_ || !handler_) return false;
    last_response_.assign(frame.begin(), frame.end());
    handler_(last_response_);
    has_response_ = true;
    return true;
}

std::optional<std::size_t> LockstepTransport::recv_frame(std::span<uint8_t> buffer, int /*timeout_ms*/) {
    if (!open_ || !has_response_) return std::nullopt;
    const std::size_t n = std::min(buffer.size(), last_response_.size());
    std::memcpy(buffer.data(), last_response_.data(), n);
    has_response_ = false;
    return n;
}

// ------------------------- UnixSocketTransport -------------------------

UnixSocketTransport::~UnixSocketTransport() {
    close();
}

bool UnixSocketTransport::open(const std::string& local_path, const std::string& peer_path) {
    close();
    if (local_path.empty() || local_path.size() >= sizeof(sockaddr_un::sun_path)) {
        return false;
    }
    int fd = ::socket(AF_UNIX, SOCK_DGRAM, 0);
    if (fd < 0) return false;

    ::unlink(local_path.c_str());
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, local_path.c_str(), sizeof(addr.sun_path) - 1);

    if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        ::close(fd);
        return false;
    }

    fd_ = fd;
    local_path_ = local_path;
    peer_path_ = peer_path;
    has_peer_ = !peer_path.empty();
    return true;
}

bool UnixSocketTransport::send_frame(std::span<const uint8_t> frame) {
    if (fd_ < 0 || !has_peer_ || peer_path_.size() >= sizeof(sockaddr_un::sun_path)) {
        return false;
    }
    sockaddr_un dst{};
    dst.sun_family = AF_UNIX;
    std::strncpy(dst.sun_path, peer_path_.c_str(), sizeof(dst.sun_path) - 1);
    const ssize_t sent = ::sendto(
        fd_, frame.data(), frame.size(), 0,
        reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
    return sent == static_cast<ssize_t>(frame.size());
}

std::optional<std::size_t> UnixSocketTransport::recv_frame(std::span<uint8_t> buffer, int timeout_ms) {
    if (fd_ < 0 || poll_fd_in(fd_, timeout_ms) <= 0) return std::nullopt;

    sockaddr_un src{};
    socklen_t srclen = sizeof(src);
    const ssize_t n = ::recvfrom(
        fd_, buffer.data(), buffer.size(), 0,
        reinterpret_cast<sockaddr*>(&src), &srclen);
    if (n <= 0) return std::nullopt;

    if (src.sun_path[0] != '\0') {
        peer_path_ = src.sun_path;
        has_peer_ = true;
    }
    return static_cast<std::size_t>(n);
}

void UnixSocketTransport::close() {
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
    if (!local_path_.empty()) {
        ::unlink(local_path_.c_str());
        local_path_.clear();
    }
    has_peer_ = false;
}

// ------------------------- UdpTransport -------------------------

UdpTransport::~UdpTransport() {
    close();
}

bool UdpTransport::open(const std::string& bind_ip,
                        uint16_t bind_port,
                        const std::string& peer_ip,
                        uint16_t peer_port,
                        bool strip_eth_header) {
    close();
    int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return false;

    int reuse = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(bind_port);
    if (bind_ip.empty() || bind_ip == "0.0.0.0") {
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
    } else if (::inet_pton(AF_INET, bind_ip.c_str(), &addr.sin_addr) != 1) {
        ::close(fd);
        return false;
    }

    if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        ::close(fd);
        return false;
    }

    sockaddr_in actual{};
    socklen_t alen = sizeof(actual);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&actual), &alen) == 0) {
        bound_port_ = ntohs(actual.sin_port);
    } else {
        bound_port_ = bind_port;
    }

    has_peer_ = false;
    if (!peer_ip.empty()) {
        in_addr paddr{};
        if (peer_port == 0 || ::inet_pton(AF_INET, peer_ip.c_str(), &paddr) != 1) {
            ::close(fd);
            return false;
        }
        peer_addr_be_ = paddr.s_addr;
        peer_port_be_ = htons(peer_port);
        has_peer_ = true;
    }
    fd_ = fd;
    strip_eth_header_ = strip_eth_header;
    return true;
}

bool UdpTransport::send_frame(std::span<const uint8_t> frame) {
    if (fd_ < 0 || !has_peer_) return false;
    std::span<const uint8_t> wire = frame;
    if (strip_eth_header_) {
        if (frame.size() < proto::kEthHeaderSize + proto::kEcatHeaderSize) {
            return false;
        }
        wire = frame.subspan(proto::kEthHeaderSize);
    }
    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = peer_addr_be_;
    dst.sin_port = peer_port_be_;
    const ssize_t sent = ::sendto(
        fd_, wire.data(), wire.size(), 0,
        reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
    return sent == static_cast<ssize_t>(wire.size());
}

std::optional<std::size_t> UdpTransport::recv_frame(std::span<uint8_t> buffer, int timeout_ms) {
    if (fd_ < 0 || poll_fd_in(fd_, timeout_ms) <= 0) return std::nullopt;

    sockaddr_in src{};
    socklen_t srclen = sizeof(src);
    if (!strip_eth_header_) {
        const ssize_t n = ::recvfrom(
            fd_, buffer.data(), buffer.size(), 0,
            reinterpret_cast<sockaddr*>(&src), &srclen);
        if (n <= 0) return std::nullopt;
        peer_addr_be_ = src.sin_addr.s_addr;
        peer_port_be_ = src.sin_port;
        has_peer_ = true;
        return static_cast<std::size_t>(n);
    }

    if (buffer.size() <= proto::kEthHeaderSize) return std::nullopt;
    const ssize_t n = ::recvfrom(
        fd_, buffer.data() + proto::kEthHeaderSize, buffer.size() - proto::kEthHeaderSize, 0,
        reinterpret_cast<sockaddr*>(&src), &srclen);
    if (n <= 0) return std::nullopt;

    peer_addr_be_ = src.sin_addr.s_addr;
    peer_port_be_ = src.sin_port;
    has_peer_ = true;

    // Synthesize Ethernet II header (EtherType 0x88A4) around UDP EtherCAT payload,
    // zero-padding to Ethernet minimum 60 bytes so PCAP captures pass Wireshark validation.
    std::memcpy(buffer.data(), proto::kBroadcastMac.data(), 6);
    std::memcpy(buffer.data() + 6, proto::kDefaultMasterMac.data(), 6);
    proto::write_u16_be(buffer.data() + 12, proto::kEtherTypeEtherCAT);
    std::size_t total = proto::kEthHeaderSize + static_cast<std::size_t>(n);
    if (total < proto::kMinEthFrameSize && buffer.size() >= proto::kMinEthFrameSize) {
        std::memset(buffer.data() + total, 0, proto::kMinEthFrameSize - total);
        total = proto::kMinEthFrameSize;
    }
    return total;
}

void UdpTransport::close() {
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
    has_peer_ = false;
}

std::string UdpTransport::description() const {
    return "udp://:" + std::to_string(bound_port_);
}

#ifdef __linux__
// ------------------------- TapTransport (Linux) -------------------------

TapTransport::~TapTransport() {
    close();
}

bool TapTransport::open(const std::string& ifname) {
    close();
    int fd = ::open("/dev/net/tun", O_RDWR);
    if (fd < 0) return false;

    ifreq ifr{};
    ifr.ifr_flags = IFF_TAP | IFF_NO_PI;
    if (!ifname.empty()) {
        std::strncpy(ifr.ifr_name, ifname.c_str(), IFNAMSIZ - 1);
    }
    if (::ioctl(fd, TUNSETIFF, &ifr) < 0) {
        ::close(fd);
        return false;
    }
    fd_ = fd;
    ifname_ = ifr.ifr_name;
    return true;
}

bool TapTransport::send_frame(std::span<const uint8_t> frame) {
    if (fd_ < 0) return false;
    const ssize_t n = ::write(fd_, frame.data(), frame.size());
    return n == static_cast<ssize_t>(frame.size());
}

std::optional<std::size_t> TapTransport::recv_frame(std::span<uint8_t> buffer, int timeout_ms) {
    if (fd_ < 0 || poll_fd_in(fd_, timeout_ms) <= 0) return std::nullopt;
    const ssize_t n = ::read(fd_, buffer.data(), buffer.size());
    if (n <= 0) return std::nullopt;
    return static_cast<std::size_t>(n);
}

void TapTransport::close() {
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
}

// ------------------------- VethRawTransport (Linux) -------------------------

VethRawTransport::~VethRawTransport() {
    close();
}

bool VethRawTransport::open(const std::string& ifname) {
    close();
    int fd = ::socket(AF_PACKET, SOCK_RAW, htons(proto::kEtherTypeEtherCAT));
    if (fd < 0) return false;

    const unsigned int idx = ::if_nametoindex(ifname.c_str());
    if (idx == 0) {
        ::close(fd);
        return false;
    }

    sockaddr_ll sll{};
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(proto::kEtherTypeEtherCAT);
    sll.sll_ifindex = static_cast<int>(idx);
    if (::bind(fd, reinterpret_cast<sockaddr*>(&sll), sizeof(sll)) < 0) {
        ::close(fd);
        return false;
    }

    // Enable promiscuous mode so unicast EtherCAT frames (e.g., IgH / custom masters) are received
    packet_mreq mreq{};
    mreq.mr_ifindex = static_cast<int>(idx);
    mreq.mr_type = PACKET_MR_PROMISC;
    ::setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mreq, sizeof(mreq));

    fd_ = fd;
    ifindex_ = static_cast<int>(idx);
    ifname_ = ifname;
    return true;
}

bool VethRawTransport::send_frame(std::span<const uint8_t> frame) {
    if (fd_ < 0) return false;
    sockaddr_ll sll{};
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(proto::kEtherTypeEtherCAT);
    sll.sll_ifindex = ifindex_;
    const ssize_t n = ::sendto(
        fd_, frame.data(), frame.size(), 0,
        reinterpret_cast<const sockaddr*>(&sll), sizeof(sll));
    return n == static_cast<ssize_t>(frame.size());
}

std::optional<std::size_t> VethRawTransport::recv_frame(std::span<uint8_t> buffer, int timeout_ms) {
    if (fd_ < 0) return std::nullopt;
    const auto deadline = (timeout_ms > 0)
                              ? (std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms))
                              : std::chrono::steady_clock::time_point{};
    while (true) {
        int rem_ms = timeout_ms;
        if (timeout_ms > 0) {
            const auto now = std::chrono::steady_clock::now();
            if (now >= deadline) return std::nullopt;
            rem_ms = static_cast<int>(
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
            if (rem_ms <= 0) rem_ms = 1;
        }
        if (poll_fd_in(fd_, rem_ms) <= 0) return std::nullopt;
        sockaddr_ll sll{};
        socklen_t slen = sizeof(sll);
        const ssize_t n = ::recvfrom(
            fd_, buffer.data(), buffer.size(), 0,
            reinterpret_cast<sockaddr*>(&sll), &slen);
        if (n <= 0) return std::nullopt;
        // Skip our own transmitted frames looped back by AF_PACKET without forfeiting timeout budget
        if (sll.sll_pkttype == PACKET_OUTGOING) {
            if (timeout_ms == 0) return std::nullopt;
            continue;
        }
        return static_cast<std::size_t>(n);
    }
}

void VethRawTransport::close() {
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
    ifindex_ = 0;
}
#endif

}  // namespace simucat::sim
