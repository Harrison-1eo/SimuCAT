#include "simucat/sim/transport.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstring>

#include "simucat/proto/ecat_frame.hpp"

#ifdef __linux__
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
    if (!tx_ || frame.empty() || frame.size() > proto::kMaxEthFrameSize) return false;
    std::lock_guard<std::mutex> lock(tx_->mtx);
    if (tx_->closed) return false;
    if (tx_->queue.size() >= 1024U) return false;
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
    if (pkt.size() > buffer.size()) return std::nullopt;
    const std::size_t n = pkt.size();
    std::memcpy(buffer.data(), pkt.data(), n);
    return n;
}

void InMemoryTransport::close() {
    if (!tx_ || !rx_) return;
    // Lock both channels in a fixed deadlock-avoiding order.  The previous
    // nested tx-then-rx ordering was an ABBA deadlock when both endpoints closed.
    std::scoped_lock lock(tx_->mtx, rx_->mtx);
    tx_->closed = true;
    rx_->closed = true;
    tx_->cv.notify_all();
    rx_->cv.notify_all();
}

bool InMemoryTransport::is_open() const noexcept {
    if (!tx_ || !rx_) return false;
    std::lock_guard<std::mutex> lock(tx_->mtx);
    return !tx_->closed;
}

// ------------------------- LockstepTransport -------------------------

bool LockstepTransport::send_frame(std::span<const uint8_t> frame) {
    if (!open_ || !handler_ || frame.empty() || frame.size() > proto::kMaxEthFrameSize) return false;
    last_response_.assign(frame.begin(), frame.end());
    handler_(last_response_);
    has_response_ = true;
    return true;
}

std::optional<std::size_t> LockstepTransport::recv_frame(std::span<uint8_t> buffer, int /*timeout_ms*/) {
    if (!open_ || !has_response_) return std::nullopt;
    if (last_response_.size() > buffer.size()) {
        has_response_ = false;
        return std::nullopt;
    }
    const std::size_t n = last_response_.size();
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

    struct stat existing{};
    if (::lstat(local_path.c_str(), &existing) == 0) {
        if (!S_ISSOCK(existing.st_mode)) {
            errno = EADDRINUSE;
            return false;
        }
        // Never delete another user's socket, even if it is stale.
        if (existing.st_uid != ::geteuid()) {
            errno = EPERM;
            return false;
        }
        // Only remove a stale socket: probe whether a peer currently answers.
        int probe = ::socket(AF_UNIX, SOCK_DGRAM, 0);
        if (probe < 0) return false;
        sockaddr_un probe_addr{};
        probe_addr.sun_family = AF_UNIX;
        std::strncpy(probe_addr.sun_path, local_path.c_str(), sizeof(probe_addr.sun_path) - 1U);
        const socklen_t probe_len = static_cast<socklen_t>(
            offsetof(sockaddr_un, sun_path) + local_path.size() + 1U);
        const int rc = ::connect(probe, reinterpret_cast<const sockaddr*>(&probe_addr), probe_len);
        const int probe_errno = errno;
        ::close(probe);
        if (rc == 0) {
            errno = EADDRINUSE;  // live socket: never steal it
            return false;
        }
        if (probe_errno != ECONNREFUSED && probe_errno != ENOENT) return false;
        // Avoid deleting a path that was replaced since lstat().
        struct stat again{};
        if (::lstat(local_path.c_str(), &again) != 0 ||
            again.st_dev != existing.st_dev || again.st_ino != existing.st_ino ||
            again.st_uid != ::geteuid()) {
            errno = EAGAIN;
            return false;
        }
        if (::unlink(local_path.c_str()) < 0 && errno != ENOENT) return false;
    }

    int fd = ::socket(AF_UNIX, SOCK_DGRAM, 0);
    if (fd < 0) return false;

#ifdef SO_PASSCRED
    // Ask the kernel to attach SCM_CREDENTIALS to every received datagram.
    const int one = 1;
    if (::setsockopt(fd, SOL_SOCKET, SO_PASSCRED, &one, sizeof(one)) < 0) {
        ::close(fd);
        return false;
    }
#endif

    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, local_path.c_str(), sizeof(addr.sun_path) - 1U);
    const socklen_t addr_len = static_cast<socklen_t>(
        offsetof(sockaddr_un, sun_path) + local_path.size() + 1U);
    if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), addr_len) < 0) {
        ::close(fd);
        return false;
    }

    struct stat bound{};
    if (::lstat(local_path.c_str(), &bound) != 0 || !S_ISSOCK(bound.st_mode) ||
        bound.st_uid != ::geteuid()) {
        ::close(fd);
        return false;
    }
    if (::chmod(local_path.c_str(), 0600) != 0) {
        ::close(fd);
        struct stat current{};
        if (::lstat(local_path.c_str(), &current) == 0 && current.st_ino == bound.st_ino &&
            current.st_dev == bound.st_dev) {
            (void)::unlink(local_path.c_str());
        }
        return false;
    }
    struct stat secured{};
    if (::lstat(local_path.c_str(), &secured) != 0 || secured.st_ino != bound.st_ino ||
        secured.st_dev != bound.st_dev || secured.st_uid != ::geteuid() ||
        (secured.st_mode & 0077U) != 0U) {
        ::close(fd);
        struct stat current{};
        if (::lstat(local_path.c_str(), &current) == 0 && current.st_ino == bound.st_ino &&
            current.st_dev == bound.st_dev) {
            (void)::unlink(local_path.c_str());
        }
        return false;
    }

    const int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0) (void)::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);

    fd_ = fd;
    local_path_ = local_path;
    peer_path_ = peer_path;
    has_peer_ = !peer_path.empty();
    peer_pinned_ = has_peer_;
    local_device_ = static_cast<uint64_t>(bound.st_dev);
    local_inode_ = static_cast<uint64_t>(bound.st_ino);
    return true;
}

bool UnixSocketTransport::send_frame(std::span<const uint8_t> frame) {
    if (fd_ < 0 || !has_peer_ || peer_path_.size() >= sizeof(sockaddr_un::sun_path) ||
        frame.empty() || frame.size() > proto::kMaxEthFrameSize) {
        return false;
    }
    sockaddr_un dst{};
    dst.sun_family = AF_UNIX;
    std::strncpy(dst.sun_path, peer_path_.c_str(), sizeof(dst.sun_path) - 1U);
    const ssize_t sent = ::sendto(
        fd_, frame.data(), frame.size(), 0,
        reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
    return sent == static_cast<ssize_t>(frame.size());
}

std::optional<std::size_t> UnixSocketTransport::recv_frame(std::span<uint8_t> buffer, int timeout_ms) {
    if (fd_ < 0 || buffer.empty() || poll_fd_in(fd_, timeout_ms) <= 0) return std::nullopt;

    sockaddr_un src{};
    alignas(cmsghdr) char control[256]{};
    msghdr msg{};
    msg.msg_name = &src;
    msg.msg_namelen = sizeof(src);
    msg.msg_control = control;
    msg.msg_controllen = sizeof(control);
#ifdef __linux__
    iovec iov{};
    iov.iov_base = buffer.data();
    iov.iov_len = buffer.size();
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    const ssize_t n = ::recvmsg(fd_, &msg, MSG_TRUNC);
    if (n <= 0 || static_cast<std::size_t>(n) > buffer.size() ||
        (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) != 0) {
        return std::nullopt;
    }
#else
    // On macOS/BSD, passing MSG_TRUNC as an input flag to recvmsg() echoes
    // MSG_TRUNC in msg_flags even when the datagram fits.  Detect oversized
    // datagrams portably via a 1-byte overflow sentinel iovec.
    uint8_t overflow_sentinel = 0U;
    iovec iov[2]{};
    iov[0].iov_base = buffer.data();
    iov[0].iov_len = buffer.size();
    iov[1].iov_base = &overflow_sentinel;
    iov[1].iov_len = 1U;
    msg.msg_iov = iov;
    msg.msg_iovlen = 2;
    const ssize_t n = ::recvmsg(fd_, &msg, 0);
    if (n <= 0 || static_cast<std::size_t>(n) > buffer.size() ||
        (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) != 0) {
        return std::nullopt;
    }
#endif

#ifdef SO_PASSCRED
    bool have_credentials = false;
    for (const cmsghdr* cmsg = CMSG_FIRSTHDR(&msg); cmsg != nullptr;
         cmsg = CMSG_NXTHDR(&msg, const_cast<cmsghdr*>(cmsg))) {
        if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_CREDENTIALS) {
            if (cmsg->cmsg_len < CMSG_LEN(sizeof(ucred))) return std::nullopt;
            ucred cred{};
            std::memcpy(&cred, CMSG_DATA(cmsg), sizeof(cred));
            // The kernel-attested SCM_CREDENTIALS uid is the local trust boundary.
            if (cred.uid != ::geteuid()) return std::nullopt;
            have_credentials = true;
        }
    }
    if (!have_credentials) return std::nullopt;
#endif

    const socklen_t srclen = msg.msg_namelen;
    if (srclen <= offsetof(sockaddr_un, sun_path)) return std::nullopt;
    std::size_t path_capacity = static_cast<std::size_t>(srclen - offsetof(sockaddr_un, sun_path));
    path_capacity = std::min(path_capacity, sizeof(src.sun_path));
    const void* nul = std::memchr(src.sun_path, 0, path_capacity);
    // On Linux abstract sockets begin with a leading NUL (path_len == 0 -> rejected);
    // on macOS/BSD msg_namelen may omit the trailing NUL terminator.
    const std::size_t path_len = (nul != nullptr)
        ? static_cast<std::size_t>(static_cast<const char*>(nul) - src.sun_path)
        : path_capacity;
    if (path_len == 0U) return std::nullopt;
    std::string source_path(src.sun_path, path_len);

    if (peer_pinned_) {
        if (source_path != peer_path_) return std::nullopt;
    } else {
        peer_path_ = std::move(source_path);
        has_peer_ = true;
        peer_pinned_ = true;
    }
    return static_cast<std::size_t>(n);
}

void UnixSocketTransport::close() {
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
    if (!local_path_.empty()) {
        struct stat st{};
        if (::lstat(local_path_.c_str(), &st) == 0 && S_ISSOCK(st.st_mode) &&
            static_cast<uint64_t>(st.st_dev) == local_device_ &&
            static_cast<uint64_t>(st.st_ino) == local_inode_) {
            (void)::unlink(local_path_.c_str());
        }
        local_path_.clear();
    }
    has_peer_ = false;
    peer_pinned_ = false;
    local_device_ = 0;
    local_inode_ = 0;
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

    // Do not set SO_REUSEADDR: a second simulator instance must not silently
    // steal the packets of the first one. Single-instance UDP servers need a
    // real bind conflict.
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

    const int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0) (void)::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);

    has_peer_ = false;
    peer_pinned_ = false;
    if (!peer_ip.empty()) {
        in_addr paddr{};
        if (peer_port == 0 || ::inet_pton(AF_INET, peer_ip.c_str(), &paddr) != 1) {
            ::close(fd);
            return false;
        }
        peer_addr_be_ = paddr.s_addr;
        peer_port_be_ = htons(peer_port);
        has_peer_ = true;
        peer_pinned_ = true;
    }
    fd_ = fd;
    strip_eth_header_ = strip_eth_header;
    return true;
}

bool UdpTransport::send_frame(std::span<const uint8_t> frame) {
    if (fd_ < 0 || !has_peer_ || frame.empty() || frame.size() > proto::kMaxEthFrameSize) {
        return false;
    }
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
    if (fd_ < 0 || buffer.empty() || poll_fd_in(fd_, timeout_ms) <= 0) return std::nullopt;
    const auto source_allowed = [this](const sockaddr_in& src) {
        if (peer_pinned_) {
            return src.sin_addr.s_addr == peer_addr_be_ && src.sin_port == peer_port_be_;
        }
        peer_addr_be_ = src.sin_addr.s_addr;
        peer_port_be_ = src.sin_port;
        has_peer_ = true;
        peer_pinned_ = true;
        return true;
    };

    const auto recv_udp_checked = [this](uint8_t* dst, std::size_t cap,
                                         sockaddr_in& src) -> std::optional<std::size_t> {
#ifdef __linux__
        socklen_t srclen = sizeof(src);
        const ssize_t n = ::recvfrom(
            fd_, dst, cap, MSG_TRUNC,
            reinterpret_cast<sockaddr*>(&src), &srclen);
        if (n <= 0 || static_cast<std::size_t>(n) > cap) return std::nullopt;
        return static_cast<std::size_t>(n);
#else
        uint8_t overflow_sentinel = 0U;
        iovec iov[2]{};
        iov[0].iov_base = dst;
        iov[0].iov_len = cap;
        iov[1].iov_base = &overflow_sentinel;
        iov[1].iov_len = 1U;
        msghdr msg{};
        msg.msg_name = &src;
        msg.msg_namelen = sizeof(src);
        msg.msg_iov = iov;
        msg.msg_iovlen = 2;
        const ssize_t n = ::recvmsg(fd_, &msg, 0);
        if (n <= 0 || static_cast<std::size_t>(n) > cap ||
            (msg.msg_flags & MSG_TRUNC) != 0) {
            return std::nullopt;
        }
        return static_cast<std::size_t>(n);
#endif
    };

    sockaddr_in src{};
    if (!strip_eth_header_) {
        const auto n = recv_udp_checked(buffer.data(), buffer.size(), src);
        if (!n.has_value() || !source_allowed(src)) {
            return std::nullopt;
        }
        return *n;
    }

    if (buffer.size() <= proto::kEthHeaderSize) return std::nullopt;
    const auto n = recv_udp_checked(buffer.data() + proto::kEthHeaderSize,
                                    buffer.size() - proto::kEthHeaderSize, src);
    if (!n.has_value() || !source_allowed(src)) {
        return std::nullopt;
    }

    // Synthesize Ethernet II header (EtherType 0x88A4) around UDP EtherCAT payload,
    // zero-padding to Ethernet minimum 60 bytes so PCAP captures pass Wireshark validation.
    std::memcpy(buffer.data(), proto::kBroadcastMac.data(), 6);
    std::memcpy(buffer.data() + 6, proto::kDefaultMasterMac.data(), 6);
    proto::write_u16_be(buffer.data() + 12, proto::kEtherTypeEtherCAT);
    std::size_t total = proto::kEthHeaderSize + *n;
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
    peer_pinned_ = false;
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
    if (ifname.size() >= IFNAMSIZ) return false;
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
    if (fd_ < 0 || frame.empty() || frame.size() > proto::kMaxEthFrameSize) return false;
    const ssize_t n = ::write(fd_, frame.data(), frame.size());
    return n == static_cast<ssize_t>(frame.size());
}

std::optional<std::size_t> TapTransport::recv_frame(std::span<uint8_t> buffer, int timeout_ms) {
    if (fd_ < 0 || buffer.empty() || poll_fd_in(fd_, timeout_ms) <= 0) return std::nullopt;
    const ssize_t n = ::recv(fd_, buffer.data(), buffer.size(), MSG_TRUNC);
    if (n <= 0 || static_cast<std::size_t>(n) > buffer.size()) return std::nullopt;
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
    if (::setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) < 0) {
        ::close(fd);
        return false;
    }

    fd_ = fd;
    ifindex_ = static_cast<int>(idx);
    ifname_ = ifname;
    return true;
}

bool VethRawTransport::send_frame(std::span<const uint8_t> frame) {
    if (fd_ < 0 || frame.empty() || frame.size() > proto::kMaxEthFrameSize) return false;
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
            fd_, buffer.data(), buffer.size(), MSG_TRUNC,
            reinterpret_cast<sockaddr*>(&sll), &slen);
        if (n <= 0 || static_cast<std::size_t>(n) > buffer.size()) return std::nullopt;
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
