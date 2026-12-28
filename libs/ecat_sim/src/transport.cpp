#include "simucat/sim/transport.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstdlib>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <filesystem>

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

enum class WaitResult { Ready, Timeout, Fatal };

struct WaitOutcome {
    WaitResult result = WaitResult::Timeout;
    int error_number = 0;
    int revents = 0;
};

// A POLLHUP/POLLERR/POLLNVAL socket is not an idle timeout.  Propagate it as
// a fatal transport error so serve loops and the CLI cannot silently spin or
// exit as though nothing happened.
WaitOutcome wait_readable(int fd, int timeout_ms) noexcept {
    WaitOutcome out{};
    pollfd pfd{};
    pfd.fd = fd;
    pfd.events = POLLIN;
    const int pr = ::poll(&pfd, 1, timeout_ms);
    if (pr < 0) {
        out.error_number = errno;
        // An interrupting signal must make the event loop observe its stop
        // flag promptly rather than restarting the full poll timeout.
        if (errno != EINTR) out.result = WaitResult::Fatal;
        return out;
    }
    out.revents = pfd.revents;
    if (pr == 0) return out;
    if ((pfd.revents & POLLNVAL) != 0) {
        out.result = WaitResult::Fatal;
        out.error_number = EBADF;
        return out;
    }
    if ((pfd.revents & POLLERR) != 0) {
        out.result = WaitResult::Fatal;
        out.error_number = EIO;
        return out;
    }
    if ((pfd.revents & POLLHUP) != 0) {
        out.result = WaitResult::Fatal;
        out.error_number = EPIPE;
        return out;
    }
    if ((pfd.revents & POLLIN) != 0) out.result = WaitResult::Ready;
    return out;
}

bool configure_nonblocking_cloexec(int fd) noexcept {
    const int fd_flags = ::fcntl(fd, F_GETFD, 0);
    if (fd_flags < 0 || ::fcntl(fd, F_SETFD, fd_flags | FD_CLOEXEC) < 0) return false;
    const int status_flags = ::fcntl(fd, F_GETFL, 0);
    if (status_flags < 0 || ::fcntl(fd, F_SETFL, status_flags | O_NONBLOCK) < 0) return false;
    return true;
}

socklen_t unix_address_length(const std::string& path) noexcept {
    return static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + path.size() + 1U);
}

std::string parent_directory(const std::string& path) {
    const std::size_t slash = path.find_last_of('/');
    if (slash == std::string::npos) return ".";
    if (slash == 0U) return "/";
    return path.substr(0U, slash);
}

// Reject a symlink component we do not trust.  Root-owned system symlinks
// such as macOS /tmp -> /private/tmp and symlinks owned by the current euid
// are allowed; a different unprivileged owner could retarget the path after
// validation and redirect bind()/unlink() to another directory.
bool trusted_directory_components(const std::string& dir, int& error_number) {
    std::string absolute = dir;
    if (absolute.empty() || absolute.front() != '/') {
        std::error_code ec;
        const std::filesystem::path cwd = std::filesystem::current_path(ec);
        if (ec) {
            error_number = ec.value() != 0 ? ec.value() : EACCES;
            return false;
        }
        absolute = cwd.string();
        if (absolute.empty() || absolute.back() != '/') absolute.push_back('/');
        absolute += dir;
    }

    std::size_t cursor = 0U;
    std::string prefix;
    if (!absolute.empty() && absolute.front() == '/') {
        prefix = "/";
        cursor = 1U;
    }
    while (cursor < absolute.size()) {
        while (cursor < absolute.size() && absolute[cursor] == '/') ++cursor;
        if (cursor >= absolute.size()) break;
        const std::size_t slash = absolute.find('/', cursor);
        const std::size_t end = slash == std::string::npos ? absolute.size() : slash;
        const std::string component = absolute.substr(cursor, end - cursor);
        cursor = end;
        if (prefix.empty() || prefix.back() != '/') prefix.push_back('/');
        prefix += component;
        struct stat st{};
        if (::lstat(prefix.c_str(), &st) != 0) {
            error_number = errno;
            return false;
        }
        if (S_ISLNK(st.st_mode)) {
            if (st.st_uid != ::geteuid() && st.st_uid != 0) {
                error_number = EACCES;
                return false;
            }
            continue;
        }
        // The owner of a directory can rename or unlink entries even when the
        // mode bits are 0755 (group/other read-only).  Only our own directories
        // and root-owned ancestors are trusted for the bind/unlink lifetime.
        if (st.st_uid != ::geteuid() && st.st_uid != 0) {
            error_number = EACCES;
            return false;
        }
        if (!S_ISDIR(st.st_mode)) {
            error_number = ENOTDIR;
            return false;
        }
    }
    return true;
}

// Refuse directory layouts in which another user can rename or unlink our
// socket.  Walk every ancestor of the resolved parent directory: any
// group/world-writable component must be sticky and owned by us or root.
// Restricting only the direct parent is insufficient because a foreign-owned
// sticky ancestor still lets its owner rename our private child directory.
bool socket_directory_safe(const std::string& path, int& error_number) {
    const std::string dir = parent_directory(path);
    if (!trusted_directory_components(dir, error_number)) return false;
    char* resolved = ::realpath(dir.c_str(), nullptr);
    if (resolved == nullptr) {
        error_number = errno;
        return false;
    }
    std::unique_ptr<char, decltype(&std::free)> guard(resolved, &std::free);
    std::string current(resolved);
    for (;;) {
        struct stat st{};
        if (::lstat(current.c_str(), &st) != 0) {
            error_number = errno;
            return false;
        }
        if (!S_ISDIR(st.st_mode)) {
            error_number = ENOTDIR;
            return false;
        }
        // Owner can modify the directory independent of group/world write
        // bits.  An ancestor owned by another unprivileged user is not a
        // stable pathname trust boundary.
        if (st.st_uid != ::geteuid() && st.st_uid != 0) {
            error_number = EACCES;
            return false;
        }
        if ((st.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
            // A sticky world/group-writable directory is only a trust boundary
            // if its owner is ourselves or root; another owner can remove or
            // replace entries despite the sticky bit.
            if ((st.st_mode & S_ISVTX) == 0 ||
                (st.st_uid != ::geteuid() && st.st_uid != 0)) {
                error_number = EACCES;
                return false;
            }
        }
        if (current == "/") break;
        const std::size_t slash = current.find_last_of('/');
        if (slash == std::string::npos) {
            error_number = EINVAL;
            return false;
        }
        if (slash == 0U) {
            current = "/";
        } else {
            current.resize(slash);
        }
    }
    return true;
}

struct SocketIdentity {
    uint64_t device = 0;
    uint64_t inode = 0;
    uint32_t uid = 0;
};

bool stat_owned_socket(const std::string& path,
                       SocketIdentity& identity,
                       int& error_number,
                       std::string& reason) {
    struct stat st{};
    if (::lstat(path.c_str(), &st) != 0) {
        error_number = errno;
        reason = "cannot stat Unix socket '" + path + "': " + std::strerror(error_number);
        return false;
    }
    if (!S_ISSOCK(st.st_mode)) {
        error_number = EPROTOTYPE;
        reason = "Unix socket path is not a socket: " + path;
        return false;
    }
    if (st.st_uid != ::geteuid()) {
        error_number = EPERM;
        reason = "Unix socket is not owned by the current user: " + path;
        return false;
    }
    identity.device = static_cast<uint64_t>(st.st_dev);
    identity.inode = static_cast<uint64_t>(st.st_ino);
    identity.uid = static_cast<uint32_t>(st.st_uid);
    return true;
}

bool unlink_if_identity(const std::string& path, uint64_t device, uint64_t inode) {
    struct stat st{};
    if (::lstat(path.c_str(), &st) != 0 || !S_ISSOCK(st.st_mode) ||
        static_cast<uint64_t>(st.st_dev) != device ||
        static_cast<uint64_t>(st.st_ino) != inode) {
        return false;
    }
    return ::unlink(path.c_str()) == 0;
}

}  // namespace

// ------------------------- ITransport error state -------------------------

std::string ITransport::last_error() const {
    std::lock_guard<std::mutex> lock(error_mutex_);
    return last_error_;
}

int ITransport::last_errno() const noexcept {
    std::lock_guard<std::mutex> lock(error_mutex_);
    return last_errno_;
}

void ITransport::set_last_error(std::string message, int error_number) const {
    std::lock_guard<std::mutex> lock(error_mutex_);
    last_error_ = std::move(message);
    last_errno_ = error_number;
}

void ITransport::clear_last_error() const {
    std::lock_guard<std::mutex> lock(error_mutex_);
    last_error_.clear();
    last_errno_ = 0;
}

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
    const auto& pkt = rx_->queue.front();
    if (pkt.size() > buffer.size()) {
        // Leave the datagram queued for a correctly sized retry, but never
        // report an oversized receive as an ordinary idle timeout.
        set_last_error("in-memory frame exceeds receive buffer", EMSGSIZE);
        return std::nullopt;
    }
    const std::size_t n = pkt.size();
    std::memcpy(buffer.data(), pkt.data(), n);
    rx_->queue.pop_front();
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
        // Keep the response for a larger retry and expose EMSGSIZE instead of
        // silently discarding it like an ordinary empty receive.
        set_last_error("lockstep response exceeds receive buffer", EMSGSIZE);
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
    clear_last_error();
    if (local_path.empty() || local_path.size() >= sizeof(sockaddr_un::sun_path)) {
        set_last_error("Unix local socket path is empty or too long", ENAMETOOLONG);
        return false;
    }
    if (peer_path.size() >= sizeof(sockaddr_un::sun_path)) {
        set_last_error("Unix peer socket path is too long", ENAMETOOLONG);
        return false;
    }
    if (!peer_path.empty() && peer_path == local_path) {
        set_last_error("Unix local and peer socket paths must differ", EINVAL);
        return false;
    }

    int saved_errno = 0;
    if (!socket_directory_safe(local_path, saved_errno)) {
        set_last_error("refusing Unix socket in an unsafe directory: " +
                           parent_directory(local_path) + ": " + std::strerror(saved_errno),
                       saved_errno);
        return false;
    }

    SocketIdentity peer_identity{};
    if (!peer_path.empty()) {
        std::string why;
        if (!stat_owned_socket(peer_path, peer_identity, saved_errno, why)) {
            set_last_error(why, saved_errno);
            return false;
        }
    }

    struct stat existing{};
    if (::lstat(local_path.c_str(), &existing) == 0) {
        if (!S_ISSOCK(existing.st_mode)) {
            set_last_error("Unix socket path already exists and is not a socket: " + local_path,
                           EADDRINUSE);
            return false;
        }
        // Never delete another user's socket, even if it is stale.
        if (existing.st_uid != ::geteuid()) {
            set_last_error("refusing to replace another user's Unix socket: " + local_path, EPERM);
            return false;
        }
        // Only remove a stale socket: probe whether a peer currently answers.
        int probe = ::socket(AF_UNIX, SOCK_DGRAM, 0);
        if (probe < 0) {
            saved_errno = errno;
            set_last_error("cannot create Unix socket probe: " + std::string(std::strerror(saved_errno)),
                           saved_errno);
            return false;
        }
        if (!configure_nonblocking_cloexec(probe)) {
            saved_errno = errno;
            ::close(probe);
            set_last_error("cannot configure Unix socket probe: " +
                               std::string(std::strerror(saved_errno)),
                           saved_errno);
            return false;
        }
        sockaddr_un probe_addr{};
        probe_addr.sun_family = AF_UNIX;
        std::memcpy(probe_addr.sun_path, local_path.c_str(), local_path.size() + 1U);
        const int rc = ::connect(probe, reinterpret_cast<const sockaddr*>(&probe_addr),
                                 unix_address_length(local_path));
        const int probe_errno = errno;
        ::close(probe);
        if (rc == 0) {
            set_last_error("Unix socket is already in use: " + local_path, EADDRINUSE);
            return false;
        }
        if (probe_errno != ECONNREFUSED && probe_errno != ENOENT) {
            set_last_error("cannot probe existing Unix socket '" + local_path + "': " +
                               std::strerror(probe_errno),
                           probe_errno);
            return false;
        }
        // Avoid deleting a path that was replaced since lstat().
        struct stat again{};
        if (::lstat(local_path.c_str(), &again) != 0 ||
            again.st_dev != existing.st_dev || again.st_ino != existing.st_ino ||
            again.st_uid != ::geteuid()) {
            set_last_error("Unix socket path changed while checking stale path", EAGAIN);
            return false;
        }
        if (::unlink(local_path.c_str()) < 0 && errno != ENOENT) {
            saved_errno = errno;
            set_last_error("cannot remove stale Unix socket: " + std::string(std::strerror(saved_errno)),
                           saved_errno);
            return false;
        }
    } else if (errno != ENOENT) {
        saved_errno = errno;
        set_last_error("cannot inspect Unix socket path: " + std::string(std::strerror(saved_errno)),
                       saved_errno);
        return false;
    }

    int socket_type = SOCK_DGRAM;
#ifdef SOCK_CLOEXEC
    socket_type |= SOCK_CLOEXEC;
#endif
    int fd = ::socket(AF_UNIX, socket_type, 0);
    if (fd < 0) {
        saved_errno = errno;
        set_last_error("cannot create Unix socket: " + std::string(std::strerror(saved_errno)),
                       saved_errno);
        return false;
    }
    if (!configure_nonblocking_cloexec(fd)) {
        saved_errno = errno;
        ::close(fd);
        set_last_error("cannot configure Unix socket: " + std::string(std::strerror(saved_errno)),
                       saved_errno);
        return false;
    }

#ifdef SO_PASSCRED
    // Ask the kernel to attach SCM_CREDENTIALS to every received datagram.
    const int one = 1;
    if (::setsockopt(fd, SOL_SOCKET, SO_PASSCRED, &one, sizeof(one)) < 0) {
        saved_errno = errno;
        ::close(fd);
        set_last_error("cannot enable Unix socket credentials: " +
                           std::string(std::strerror(saved_errno)),
                       saved_errno);
        return false;
    }
#endif

    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, local_path.c_str(), local_path.size() + 1U);
    if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), unix_address_length(local_path)) < 0) {
        saved_errno = errno;
        ::close(fd);
        set_last_error("cannot bind Unix socket '" + local_path + "': " + std::strerror(saved_errno),
                       saved_errno);
        return false;
    }

    // An AF_UNIX socket fd's fstat() refers to the socket object, not the
    // filesystem inode linked by bind(); fchmod(fd) therefore did not protect
    // the pathname inode.  On Linux open the socket path with O_PATH (which
    // pins the actual filesystem inode without following a symlink), verify
    // it, then chmod through that pinned descriptor via procfs.  On other
    // POSIX systems the parent-directory check above (private or sticky)
    // protects the pathname while chmod + lstat revalidation runs.
    struct stat bound{};
    if (::lstat(local_path.c_str(), &bound) != 0 || !S_ISSOCK(bound.st_mode) ||
        bound.st_uid != ::geteuid()) {
        saved_errno = errno != 0 ? errno : EACCES;
        ::close(fd);
        set_last_error("cannot verify newly bound Unix socket path", saved_errno);
        return false;
    }
#ifdef __linux__
    const int path_fd = ::open(local_path.c_str(), O_PATH | O_NOFOLLOW | O_CLOEXEC);
    if (path_fd < 0) {
        saved_errno = errno;
        ::close(fd);
        (void)unlink_if_identity(local_path, static_cast<uint64_t>(bound.st_dev),
                                 static_cast<uint64_t>(bound.st_ino));
        set_last_error("cannot pin bound Unix socket pathname: " +
                           std::string(std::strerror(saved_errno)),
                       saved_errno);
        return false;
    }
    struct stat pinned{};
    if (::fstat(path_fd, &pinned) != 0 || !S_ISSOCK(pinned.st_mode) ||
        pinned.st_dev != bound.st_dev || pinned.st_ino != bound.st_ino ||
        pinned.st_uid != ::geteuid()) {
        saved_errno = errno != 0 ? errno : EAGAIN;
        ::close(path_fd);
        ::close(fd);
        (void)unlink_if_identity(local_path, static_cast<uint64_t>(bound.st_dev),
                                 static_cast<uint64_t>(bound.st_ino));
        set_last_error("Unix socket path changed while pinning its inode", saved_errno);
        return false;
    }
    const std::string proc_path = "/proc/self/fd/" + std::to_string(path_fd);
    if (::chmod(proc_path.c_str(), 0600) != 0) {
        saved_errno = errno;
        ::close(path_fd);
        ::close(fd);
        (void)unlink_if_identity(local_path, static_cast<uint64_t>(bound.st_dev),
                                 static_cast<uint64_t>(bound.st_ino));
        set_last_error("cannot secure Unix socket permissions: " +
                           std::string(std::strerror(saved_errno)),
                       saved_errno);
        return false;
    }
    ::close(path_fd);
#else
    if (::chmod(local_path.c_str(), 0600) != 0) {
        saved_errno = errno;
        ::close(fd);
        (void)unlink_if_identity(local_path, static_cast<uint64_t>(bound.st_dev),
                                 static_cast<uint64_t>(bound.st_ino));
        set_last_error("cannot secure Unix socket permissions: " +
                           std::string(std::strerror(saved_errno)),
                       saved_errno);
        return false;
    }
#endif
    struct stat secured{};
    if (::lstat(local_path.c_str(), &secured) != 0 || !S_ISSOCK(secured.st_mode) ||
        secured.st_dev != bound.st_dev || secured.st_ino != bound.st_ino ||
        secured.st_uid != ::geteuid() || (secured.st_mode & 0077U) != 0U) {
        saved_errno = errno != 0 ? errno : EAGAIN;
        (void)::close(fd);
        (void)unlink_if_identity(local_path, static_cast<uint64_t>(bound.st_dev),
                                 static_cast<uint64_t>(bound.st_ino));
        set_last_error("Unix socket path changed while securing it", saved_errno);
        return false;
    }
    bound = secured;
    const uint64_t local_device = static_cast<uint64_t>(bound.st_dev);
    const uint64_t local_inode = static_cast<uint64_t>(bound.st_ino);

    bool connected = false;
    if (!peer_path.empty()) {
        sockaddr_un dst{};
        dst.sun_family = AF_UNIX;
        std::memcpy(dst.sun_path, peer_path.c_str(), peer_path.size() + 1U);
        if (::connect(fd, reinterpret_cast<const sockaddr*>(&dst),
                      unix_address_length(peer_path)) != 0) {
            saved_errno = errno;
            (void)::close(fd);
            (void)unlink_if_identity(local_path, local_device, local_inode);
            set_last_error("cannot connect Unix peer '" + peer_path + "': " +
                               std::strerror(saved_errno),
                           saved_errno);
            return false;
        }
        connected = true;
        SocketIdentity again{};
        std::string why;
        if (!stat_owned_socket(peer_path, again, saved_errno, why)) {
            (void)::close(fd);
            (void)unlink_if_identity(local_path, local_device, local_inode);
            set_last_error(why, saved_errno);
            return false;
        }
        if (again.device != peer_identity.device || again.inode != peer_identity.inode ||
            again.uid != peer_identity.uid) {
            (void)::close(fd);
            (void)unlink_if_identity(local_path, local_device, local_inode);
            set_last_error("Unix peer path was replaced while connecting", ESTALE);
            return false;
        }
    }

    fd_ = fd;
    local_path_ = local_path;
    peer_path_ = peer_path;
    has_peer_ = !peer_path.empty();
    peer_pinned_ = has_peer_;
    connected_ = connected;
    local_device_ = local_device;
    local_inode_ = local_inode;
    peer_device_ = peer_identity.device;
    peer_inode_ = peer_identity.inode;
    peer_uid_ = peer_identity.uid;
    return true;
}

bool UnixSocketTransport::send_frame(std::span<const uint8_t> frame) {
    if (fd_ < 0 || !has_peer_ || peer_path_.size() >= sizeof(sockaddr_un::sun_path) ||
        frame.empty() || frame.size() > proto::kMaxEthFrameSize) {
        set_last_error("Unix send_frame called without a valid peer or frame", EINVAL);
        return false;
    }

    SocketIdentity current{};
    int saved_errno = 0;
    std::string why;
    if (!stat_owned_socket(peer_path_, current, saved_errno, why)) {
        set_last_error("pinned Unix peer is no longer usable: " + why, saved_errno);
        return false;
    }
    if (current.device != peer_device_ || current.inode != peer_inode_ ||
        current.uid != peer_uid_) {
        set_last_error("pinned Unix peer was replaced; refusing to send to new inode", ESTALE);
        return false;
    }

    const int send_flags =
#ifdef MSG_NOSIGNAL
        MSG_NOSIGNAL;
#else
        0;
#endif
    ssize_t sent = -1;
    if (connected_) {
        do {
            sent = ::send(fd_, frame.data(), frame.size(), send_flags);
        } while (sent < 0 && errno == EINTR);
    } else {
        sockaddr_un dst{};
        dst.sun_family = AF_UNIX;
        std::memcpy(dst.sun_path, peer_path_.c_str(), peer_path_.size() + 1U);
        do {
            sent = ::sendto(fd_, frame.data(), frame.size(), send_flags,
                            reinterpret_cast<const sockaddr*>(&dst),
                            unix_address_length(peer_path_));
        } while (sent < 0 && errno == EINTR);
    }
    if (sent < 0) {
        saved_errno = errno;
        set_last_error("Unix send failed: " + std::string(std::strerror(saved_errno)), saved_errno);
        return false;
    }
    if (sent != static_cast<ssize_t>(frame.size())) {
        set_last_error("Unix send was short", EIO);
        return false;
    }
    return true;
}

std::optional<std::size_t> UnixSocketTransport::recv_frame(std::span<uint8_t> buffer, int timeout_ms) {
    if (fd_ < 0 || buffer.empty()) return std::nullopt;
    const WaitOutcome waited = wait_readable(fd_, timeout_ms);
    if (waited.result == WaitResult::Timeout) return std::nullopt;
    if (waited.result == WaitResult::Fatal) {
        set_last_error("Unix socket poll failed (revents=" + std::to_string(waited.revents) +
                           "): " + std::strerror(waited.error_number),
                       waited.error_number);
        close();
        return std::nullopt;
    }

    sockaddr_un src{};
    alignas(cmsghdr) char control[256]{};
    msghdr msg{};
    msg.msg_name = &src;
    msg.msg_namelen = sizeof(src);
    msg.msg_control = control;
    msg.msg_controllen = sizeof(control);
    ssize_t n = -1;
#ifdef __linux__
    iovec iov{};
    iov.iov_base = buffer.data();
    iov.iov_len = buffer.size();
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    do {
        n = ::recvmsg(fd_, &msg, MSG_TRUNC);
    } while (n < 0 && errno == EINTR);
    if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
        const int e = errno;
        if (e == ECONNRESET) {
            // macOS may report a reset after a datagram peer exits immediately
            // after receiving its reply.  This affects only that peer; the
            // bound service socket remains usable for subsequent clients.
            clear_last_error();
            return std::nullopt;
        }
        set_last_error("Unix recvmsg failed: " + std::string(std::strerror(e)), e);
        close();
        return std::nullopt;
    }
    if (n <= 0) return std::nullopt;
    if (static_cast<std::size_t>(n) > buffer.size() ||
        (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) != 0) {
        set_last_error("Unix datagram exceeds receive buffer or control space", EMSGSIZE);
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
    do {
        n = ::recvmsg(fd_, &msg, 0);
    } while (n < 0 && errno == EINTR);
    if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
        const int e = errno;
        if (e == ECONNRESET) {
            clear_last_error();
            return std::nullopt;
        }
        set_last_error("Unix recvmsg failed: " + std::string(std::strerror(e)), e);
        close();
        return std::nullopt;
    }
    if (n <= 0) return std::nullopt;
    if (static_cast<std::size_t>(n) > buffer.size() ||
        (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) != 0) {
        set_last_error("Unix datagram exceeds receive buffer or control space", EMSGSIZE);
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

    SocketIdentity source_identity{};
    int identity_errno = 0;
    std::string identity_why;
    if (peer_pinned_) {
        if (source_path != peer_path_) return std::nullopt;
        if (!stat_owned_socket(source_path, source_identity, identity_errno, identity_why)) {
            return std::nullopt;
        }
        if (source_identity.device != peer_device_ || source_identity.inode != peer_inode_ ||
            source_identity.uid != peer_uid_) {
            return std::nullopt;
        }
    } else {
        // Unix-socket authentication is the kernel-attested same-uid
        // credential plus a private socket directory.  An unconfigured local
        // peer is pinned on its first valid same-uid datagram and can never be
        // re-pinned afterwards.
        if (!stat_owned_socket(source_path, source_identity, identity_errno, identity_why)) {
            return std::nullopt;
        }
        // Re-check after connect() to narrow the pathname swap window; the
        // connected destination itself stays tied to the original inode.
        if (::connect(fd_, reinterpret_cast<const sockaddr*>(&src), msg.msg_namelen) != 0) {
            const int e = errno;
            set_last_error("cannot pin dynamic Unix peer: " + std::string(std::strerror(e)), e);
            return std::nullopt;
        }
        SocketIdentity after{};
        if (!stat_owned_socket(source_path, after, identity_errno, identity_why) ||
            after.device != source_identity.device || after.inode != source_identity.inode) {
            set_last_error("dynamic Unix peer path changed while pinning", ESTALE);
            return std::nullopt;
        }
        peer_path_ = source_path;
        peer_device_ = source_identity.device;
        peer_inode_ = source_identity.inode;
        peer_uid_ = source_identity.uid;
        has_peer_ = true;
        peer_pinned_ = true;
        connected_ = true;
    }
    return static_cast<std::size_t>(n);
}

void UnixSocketTransport::close() {
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
    if (!local_path_.empty()) {
        int dir_errno = 0;
        // Do not perform an identity check followed by an unlink in a
        // directory another user can rewrite.  In private/sticky directories
        // another user cannot swap the inode we just inspected.
        if (socket_directory_safe(local_path_, dir_errno) && local_device_ != 0U &&
            local_inode_ != 0U) {
            (void)unlink_if_identity(local_path_, local_device_, local_inode_);
        }
        local_path_.clear();
    }
    has_peer_ = false;
    peer_pinned_ = false;
    connected_ = false;
    local_device_ = 0;
    local_inode_ = 0;
    peer_device_ = 0;
    peer_inode_ = 0;
    peer_uid_ = 0;
    peer_path_.clear();
}

// ------------------------- UdpTransport -------------------------

UdpTransport::~UdpTransport() {
    close();
}

bool UdpTransport::open(const std::string& bind_ip,
                        uint16_t bind_port,
                        const std::string& peer_ip,
                        uint16_t peer_port,
                        bool strip_eth_header,
                        bool allow_dynamic_peer) {
    close();
    clear_last_error();

    // Invalid half-configured peers used to be silently ignored.  Make both
    // asymmetric combinations a hard configuration error.
    if (peer_ip.empty() != (peer_port == 0U)) {
        set_last_error("UDP peer requires both peer_ip and peer_port", EINVAL);
        return false;
    }
    if (bind_ip.size() > 64U) {
        set_last_error("UDP bind address is too long", EINVAL);
        return false;
    }

    int saved_errno = 0;
    in_addr peer_addr{};
    if (!peer_ip.empty()) {
        if (::inet_pton(AF_INET, peer_ip.c_str(), &peer_addr) != 1) {
            set_last_error("invalid UDP peer IPv4 address: " + peer_ip, EINVAL);
            return false;
        }
    }

    int socket_type = SOCK_DGRAM;
#ifdef SOCK_CLOEXEC
    socket_type |= SOCK_CLOEXEC;
#endif
    int fd = ::socket(AF_INET, socket_type, 0);
    if (fd < 0) {
        saved_errno = errno;
        set_last_error("cannot create UDP socket: " + std::string(std::strerror(saved_errno)),
                       saved_errno);
        return false;
    }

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
        set_last_error("invalid UDP bind IPv4 address: " + bind_ip, EINVAL);
        return false;
    }

    if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        saved_errno = errno;
        ::close(fd);
        set_last_error("cannot bind UDP " + (bind_ip.empty() ? std::string("0.0.0.0") : bind_ip) +
                           ":" + std::to_string(bind_port) + ": " +
                           std::strerror(saved_errno),
                       saved_errno);
        return false;
    }

    sockaddr_in actual{};
    socklen_t alen = sizeof(actual);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&actual), &alen) != 0 || alen < sizeof(actual)) {
        saved_errno = errno != 0 ? errno : EIO;
        ::close(fd);
        set_last_error("cannot inspect bound UDP address: " + std::string(std::strerror(saved_errno)),
                       saved_errno);
        return false;
    }
    char ipbuf[INET_ADDRSTRLEN]{};
    if (::inet_ntop(AF_INET, &actual.sin_addr, ipbuf, sizeof(ipbuf)) == nullptr) {
        saved_errno = errno != 0 ? errno : EIO;
        ::close(fd);
        set_last_error("cannot format bound UDP address", saved_errno);
        return false;
    }
    if (!configure_nonblocking_cloexec(fd)) {
        saved_errno = errno;
        ::close(fd);
        set_last_error("cannot configure UDP socket: " + std::string(std::strerror(saved_errno)),
                       saved_errno);
        return false;
    }

    fd_ = fd;
    bound_port_ = ntohs(actual.sin_port);
    bound_ip_ = ipbuf;
    strip_eth_header_ = strip_eth_header;
    allow_dynamic_peer_ = allow_dynamic_peer;
    dynamic_peer_pinned_ = false;
    has_peer_ = !peer_ip.empty();
    peer_pinned_ = has_peer_;
    if (has_peer_) {
        peer_addr_be_ = peer_addr.s_addr;
        peer_port_ = peer_port;
        peer_port_be_ = htons(peer_port);
        char peerbuf[INET_ADDRSTRLEN]{};
        if (::inet_ntop(AF_INET, &peer_addr, peerbuf, sizeof(peerbuf)) == nullptr) {
            close();
            set_last_error("cannot format UDP peer address", EIO);
            return false;
        }
        peer_ip_ = peerbuf;
    }
    return true;
}

bool UdpTransport::send_frame(std::span<const uint8_t> frame) {
    if (fd_ < 0) {
        set_last_error("UDP send_frame called on a closed transport", EBADF);
        return false;
    }
    if (!has_peer_ || peer_port_ == 0U) {
        set_last_error("UDP send_frame requires a configured or pinned peer", ENOTCONN);
        return false;
    }
    if (frame.empty() || frame.size() > proto::kMaxEthFrameSize) {
        set_last_error("UDP send_frame received an invalid frame size", EMSGSIZE);
        return false;
    }
    std::span<const uint8_t> wire = frame;
    if (strip_eth_header_) {
        if (frame.size() < proto::kEthHeaderSize + proto::kEcatHeaderSize) {
            set_last_error("UDP send_frame frame is too short to strip Ethernet header", EMSGSIZE);
            return false;
        }
        wire = frame.subspan(proto::kEthHeaderSize);
    }
    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = peer_addr_be_;
    dst.sin_port = peer_port_be_;
    ssize_t sent = -1;
    do {
        sent = ::sendto(fd_, wire.data(), wire.size(), 0,
                        reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
    } while (sent < 0 && errno == EINTR);
    if (sent < 0) {
        const int e = errno;
        set_last_error("UDP send failed: " + std::string(std::strerror(e)), e);
        return false;
    }
    if (sent != static_cast<ssize_t>(wire.size())) {
        set_last_error("UDP send was short", EIO);
        return false;
    }
    return true;
}

std::optional<std::size_t> UdpTransport::recv_frame(std::span<uint8_t> buffer, int timeout_ms) {
    if (fd_ < 0 || buffer.empty()) return std::nullopt;
    const WaitOutcome waited = wait_readable(fd_, timeout_ms);
    if (waited.result == WaitResult::Timeout) return std::nullopt;
    if (waited.result == WaitResult::Fatal) {
        set_last_error("UDP poll failed (revents=" + std::to_string(waited.revents) +
                           "): " + std::strerror(waited.error_number),
                       waited.error_number);
        close();
        return std::nullopt;
    }

    const auto source_allowed = [this](const sockaddr_in& src) {
        if (peer_pinned_) {
            return src.sin_addr.s_addr == peer_addr_be_ && src.sin_port == peer_port_be_;
        }
        // Default is fail-closed: an unconfigured socket does not remember the
        // first source at all.  Only explicit allow_dynamic_peer opts in to
        // unauthenticated discovery, after which the first source is pinned.
        if (!allow_dynamic_peer_) return false;
        peer_addr_be_ = src.sin_addr.s_addr;
        peer_port_be_ = src.sin_port;
        peer_port_ = ntohs(src.sin_port);
        char peerbuf[INET_ADDRSTRLEN]{};
        if (::inet_ntop(AF_INET, &src.sin_addr, peerbuf, sizeof(peerbuf)) != nullptr) {
            peer_ip_ = peerbuf;
        } else {
            peer_ip_.clear();
        }
        has_peer_ = true;
        peer_pinned_ = true;
        dynamic_peer_pinned_ = true;
        return true;
    };

    const auto recv_udp_checked = [this](uint8_t* dst, std::size_t cap,
                                         sockaddr_in& src,
                                         int flags) -> std::optional<std::size_t> {
#ifdef __linux__
        socklen_t srclen = sizeof(src);
        const ssize_t n = ::recvfrom(
            fd_, dst, cap, MSG_TRUNC | flags,
            reinterpret_cast<sockaddr*>(&src), &srclen);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return std::nullopt;
            const int e = errno;
            set_last_error("UDP recvfrom failed: " + std::string(std::strerror(e)), e);
            return std::nullopt;
        }
        if (static_cast<std::size_t>(n) > cap) {
            set_last_error("UDP datagram exceeds receive buffer", EMSGSIZE);
            return std::nullopt;
        }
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
        const ssize_t n = ::recvmsg(fd_, &msg, flags);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return std::nullopt;
            const int e = errno;
            set_last_error("UDP recvmsg failed: " + std::string(std::strerror(e)), e);
            return std::nullopt;
        }
        if (static_cast<std::size_t>(n) > cap || (msg.msg_flags & MSG_TRUNC) != 0) {
            set_last_error("UDP datagram exceeds receive buffer", EMSGSIZE);
            return std::nullopt;
        }
        return static_cast<std::size_t>(n);
#endif
    };

    // Inspect from a maximum-size scratch buffer.  This is the key ordering
    // rule: check who sent a datagram BEFORE reacting to its size.  With a
    // fixed peer, an oversized datagram from any other source is consumed and
    // discarded so it cannot occupy the socket queue forever and starve the
    // legitimate peer; an allowed peer's too-small-buffer case remains queued
    // for the caller's larger retry.  Dynamic discovery is deliberately not
    // pinned on an undersized packet (existing contract).
    std::array<uint8_t, 65536U> scratch{};
    sockaddr_in src{};
    const auto peeked = recv_udp_checked(scratch.data(), scratch.size(), src, MSG_PEEK);
    if (!peeked.has_value()) return std::nullopt;

    if ((peer_pinned_ || !allow_dynamic_peer_) && !source_allowed(src)) {
        sockaddr_in ignored{};
        (void)recv_udp_checked(scratch.data(), scratch.size(), ignored, 0);
        clear_last_error();
        return std::nullopt;
    }

    const std::size_t total = *peeked + (strip_eth_header_ ? proto::kEthHeaderSize : 0U);
    if (total > proto::kMaxEthFrameSize) {
        // Not even a legal maximum Ethernet frame: drop and consume it for a
        // pinned peer too.  Keeping it for a larger retry would permanently
        // wedge MiniMaster's fixed ~1.5 KiB receive buffer behind a valid peer.
        sockaddr_in ignored{};
        (void)recv_udp_checked(scratch.data(), scratch.size(), ignored, 0);
        clear_last_error();
        return std::nullopt;
    }
    if (total > buffer.size()) {
        set_last_error(strip_eth_header_
                           ? "UDP receive buffer is too small for Ethernet header and payload"
                           : "UDP receive buffer is too small for datagram",
                       EMSGSIZE);
        return std::nullopt;
    }
    if (!peer_pinned_ && allow_dynamic_peer_ && !source_allowed(src)) return std::nullopt;

    // Consume the peeked datagram and copy it from the full scratch buffer.
    sockaddr_in consumed_src{};
    const auto n = recv_udp_checked(scratch.data(), scratch.size(), consumed_src, 0);
    if (!n.has_value() || *n != *peeked) return std::nullopt;

    if (!strip_eth_header_) {
        std::memcpy(buffer.data(), scratch.data(), *n);
        return *n;
    }

    // Synthesize Ethernet II header (EtherType 0x88A4) around the UDP
    // EtherCAT payload, zero-padding to the Ethernet 60-byte minimum.
    std::memcpy(buffer.data(), proto::kBroadcastMac.data(), 6);
    std::memcpy(buffer.data() + 6, proto::kDefaultMasterMac.data(), 6);
    proto::write_u16_be(buffer.data() + 12, proto::kEtherTypeEtherCAT);
    std::memcpy(buffer.data() + proto::kEthHeaderSize, scratch.data(), *n);
    std::size_t out_size = proto::kEthHeaderSize + *n;
    if (out_size < proto::kMinEthFrameSize && buffer.size() >= proto::kMinEthFrameSize) {
        std::memset(buffer.data() + out_size, 0, proto::kMinEthFrameSize - out_size);
        out_size = proto::kMinEthFrameSize;
    }
    return out_size;
}

void UdpTransport::close() {
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
    bound_port_ = 0;
    bound_ip_.clear();
    has_peer_ = false;
    peer_pinned_ = false;
    allow_dynamic_peer_ = false;
    dynamic_peer_pinned_ = false;
    peer_addr_be_ = 0;
    peer_port_be_ = 0;
    peer_port_ = 0;
    peer_ip_.clear();
}

std::string UdpTransport::description() const {
    std::string result = "udp://" + (bound_ip_.empty() ? std::string("0.0.0.0") : bound_ip_) +
                         ":" + std::to_string(bound_port_);
    if (peer_pinned_ && !peer_ip_.empty()) {
        result += " peer=" + peer_ip_ + ":" + std::to_string(peer_port_);
        if (dynamic_peer_pinned_) result += " (unauthenticated discovery pinned)";
    } else if (allow_dynamic_peer_) {
        result += " peer=dynamic(unauthenticated discovery)";
    } else {
        result += " peer=none(receive-disabled)";
    }
    return result;
}

#ifdef __linux__
// ------------------------- TapTransport (Linux) -------------------------

TapTransport::~TapTransport() {
    close();
}

bool TapTransport::open(const std::string& ifname) {
    close();
    clear_last_error();
    if (ifname.empty() || ifname.size() >= IFNAMSIZ) {
        set_last_error("TAP interface name is empty or too long", ifname.empty() ? EINVAL : ENAMETOOLONG);
        return false;
    }
    int fd = ::open("/dev/net/tun", O_RDWR | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        const int e = errno;
        set_last_error("cannot open /dev/net/tun: " + std::string(std::strerror(e)), e);
        return false;
    }
    if (!configure_nonblocking_cloexec(fd)) {
        const int e = errno;
        ::close(fd);
        set_last_error("cannot configure TAP fd: " + std::string(std::strerror(e)), e);
        return false;
    }

    ifreq ifr{};
    ifr.ifr_flags = IFF_TAP | IFF_NO_PI;
    std::memcpy(ifr.ifr_name, ifname.c_str(), ifname.size() + 1U);
    if (::ioctl(fd, TUNSETIFF, &ifr) < 0) {
        const int e = errno;
        ::close(fd);
        set_last_error("TUNSETIFF failed for TAP '" + ifname + "': " + std::strerror(e), e);
        return false;
    }
    fd_ = fd;
    ifname_ = ifr.ifr_name;
    return true;
}

bool TapTransport::send_frame(std::span<const uint8_t> frame) {
    if (fd_ < 0) {
        set_last_error("TAP send_frame called on a closed transport", EBADF);
        return false;
    }
    if (frame.empty() || frame.size() > proto::kMaxEthFrameSize) {
        set_last_error("TAP send_frame received an invalid frame size", EMSGSIZE);
        return false;
    }
    ssize_t n = -1;
    do {
        n = ::write(fd_, frame.data(), frame.size());
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
        const int e = errno;
        set_last_error("TAP write failed: " + std::string(std::strerror(e)), e);
        return false;
    }
    if (n != static_cast<ssize_t>(frame.size())) {
        set_last_error("TAP write was short", EIO);
        return false;
    }
    return true;
}

std::optional<std::size_t> TapTransport::recv_frame(std::span<uint8_t> buffer, int timeout_ms) {
    if (fd_ < 0 || buffer.empty()) return std::nullopt;
    const WaitOutcome waited = wait_readable(fd_, timeout_ms);
    if (waited.result == WaitResult::Timeout) return std::nullopt;
    if (waited.result == WaitResult::Fatal) {
        set_last_error("TAP poll failed (revents=" + std::to_string(waited.revents) +
                           "): " + std::strerror(waited.error_number),
                       waited.error_number);
        close();
        return std::nullopt;
    }

    // TAP fds are character devices, not sockets: recv()/recvfrom() fail with
    // ENOTSOCK.  readv() with a one-byte overflow sentinel detects a packet
    // larger than the caller's buffer without silently truncating it.
    uint8_t overflow_sentinel = 0U;
    iovec iov[2]{};
    iov[0].iov_base = buffer.data();
    iov[0].iov_len = buffer.size();
    iov[1].iov_base = &overflow_sentinel;
    iov[1].iov_len = 1U;
    ssize_t n = -1;
    do {
        n = ::readv(fd_, iov, 2);
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) return std::nullopt;
        const int e = errno;
        set_last_error("TAP readv failed: " + std::string(std::strerror(e)), e);
        return std::nullopt;
    }
    if (n == 0) {
        set_last_error("TAP interface was closed by the kernel (EOF)", EPIPE);
        close();
        return std::nullopt;
    }
    if (static_cast<std::size_t>(n) > buffer.size()) {
        set_last_error("TAP frame exceeds receive buffer", EMSGSIZE);
        return std::nullopt;
    }
    return static_cast<std::size_t>(n);
}

void TapTransport::close() {
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
    ifname_.clear();
}

// ------------------------- VethRawTransport (Linux) -------------------------

VethRawTransport::~VethRawTransport() {
    close();
}

bool VethRawTransport::open(const std::string& ifname) {
    close();
    clear_last_error();
    if (ifname.empty() || ifname.size() >= IFNAMSIZ) {
        set_last_error("veth interface name is empty or too long", ifname.empty() ? EINVAL : ENAMETOOLONG);
        return false;
    }

    const unsigned int idx = ::if_nametoindex(ifname.c_str());
    if (idx == 0) {
        const int e = errno != 0 ? errno : ENODEV;
        set_last_error("cannot resolve interface '" + ifname + "': " + std::strerror(e), e);
        return false;
    }

    // Exclusive per-interface lock in the Linux abstract Unix namespace.  It
    // lives only while this fd is open and is automatically released if the
    // process exits or crashes, avoiding stale lock files.
    const std::string lock_name = "simucat-veth-" + std::to_string(idx);
    int lock_fd = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (lock_fd < 0) {
        const int e = errno;
        set_last_error("cannot create veth ownership lock: " + std::string(std::strerror(e)), e);
        return false;
    }
    sockaddr_un lock_addr{};
    lock_addr.sun_family = AF_UNIX;
    lock_addr.sun_path[0] = '\0';
    std::memcpy(lock_addr.sun_path + 1, lock_name.data(), lock_name.size());
    const socklen_t lock_len = static_cast<socklen_t>(
        offsetof(sockaddr_un, sun_path) + 1U + lock_name.size());
    if (::bind(lock_fd, reinterpret_cast<const sockaddr*>(&lock_addr), lock_len) != 0) {
        const int e = errno;
        ::close(lock_fd);
        set_last_error(e == EADDRINUSE
                           ? "veth interface '" + ifname + "' is already owned by another SimuCAT instance"
                           : "cannot acquire veth ownership lock for '" + ifname + "': " +
                                 std::strerror(e),
                       e);
        return false;
    }

    int socket_type = SOCK_RAW;
#ifdef SOCK_CLOEXEC
    socket_type |= SOCK_CLOEXEC;
#endif
#ifdef SOCK_NONBLOCK
    socket_type |= SOCK_NONBLOCK;
#endif
    // Bind ETH_P_ALL, not just 0x88A4: protocol-specific AF_PACKET taps do
    // not receive PACKET_OUTGOING copies on Linux, which would hide a local
    // master sharing this interface.  Userspace filters EtherType below.
    int fd = ::socket(AF_PACKET, socket_type, htons(ETH_P_ALL));
    if (fd < 0) {
        const int e = errno;
        ::close(lock_fd);
        set_last_error("cannot create AF_PACKET socket for '" + ifname + "': " +
                           std::strerror(e),
                       e);
        return false;
    }
    if (!configure_nonblocking_cloexec(fd)) {
        const int e = errno;
        ::close(fd);
        ::close(lock_fd);
        set_last_error("cannot configure AF_PACKET socket: " + std::string(std::strerror(e)), e);
        return false;
    }

    sockaddr_ll sll{};
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex = static_cast<int>(idx);
    if (::bind(fd, reinterpret_cast<sockaddr*>(&sll), sizeof(sll)) < 0) {
        const int e = errno;
        ::close(fd);
        ::close(lock_fd);
        set_last_error("cannot bind AF_PACKET to '" + ifname + "': " + std::strerror(e), e);
        return false;
    }

    // Enable promiscuous mode so unicast EtherCAT frames (e.g., IgH / custom masters) are received.
    packet_mreq mreq{};
    mreq.mr_ifindex = static_cast<int>(idx);
    mreq.mr_type = PACKET_MR_PROMISC;
    if (::setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) < 0) {
        const int e = errno;
        ::close(fd);
        ::close(lock_fd);
        set_last_error("cannot enable promiscuous mode on '" + ifname + "': " +
                           std::strerror(e),
                       e);
        return false;
    }

    {
        std::lock_guard<std::mutex> lock(sent_mutex_);
        sent_frames_.clear();
    }
    fd_ = fd;
    lock_fd_ = lock_fd;
    ifindex_ = static_cast<int>(idx);
    ifname_ = ifname;
    return true;
}

bool VethRawTransport::send_frame(std::span<const uint8_t> frame) {
    if (fd_ < 0) {
        set_last_error("veth send_frame called on a closed transport", EBADF);
        return false;
    }
    if (frame.empty() || frame.size() > proto::kMaxEthFrameSize) {
        set_last_error("veth send_frame received an invalid frame size", EMSGSIZE);
        return false;
    }
    sockaddr_ll sll{};
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(proto::kEtherTypeEtherCAT);
    sll.sll_ifindex = ifindex_;
    std::lock_guard<std::mutex> lock(sent_mutex_);
    // Record before sendto while holding the same mutex the receive path
    // uses, so an immediate PACKET_OUTGOING echo cannot escape suppression.
    // Expire old entries after 2 s; if the queue is still full, fail closed
    // for this send.  The TTL makes ENOBUFS temporary after a burst or paused
    // receiver without forgetting an in-flight echo.
    const auto now = std::chrono::steady_clock::now();
    while (!sent_frames_.empty() &&
           now - sent_frames_.front().when > std::chrono::seconds(2)) {
        sent_frames_.pop_front();
    }
    if (sent_frames_.size() >= 4096U) {
        // TTL pruning above makes this temporary; do NOT evict a frame whose
        // echo is still in flight, because that could make our own response
        // look like a new master request (fail-open duplication).
        set_last_error("veth outgoing frame tracking limit reached", ENOBUFS);
        return false;
    }
    sent_frames_.push_back(SentFrame{now, std::vector<uint8_t>(frame.begin(), frame.end())});

    ssize_t n = -1;
    do {
        n = ::sendto(fd_, frame.data(), frame.size(), 0,
                     reinterpret_cast<const sockaddr*>(&sll), sizeof(sll));
    } while (n < 0 && errno == EINTR);
    if (n < 0) {
        const int e = errno;
        sent_frames_.pop_back();
        set_last_error("veth send failed: " + std::string(std::strerror(e)), e);
        return false;
    }
    if (n != static_cast<ssize_t>(frame.size())) {
        sent_frames_.pop_back();
        set_last_error("veth send was short", EIO);
        return false;
    }
    return true;
}

std::optional<std::size_t> VethRawTransport::recv_frame(std::span<uint8_t> buffer, int timeout_ms) {
    if (fd_ < 0 || buffer.empty()) return std::nullopt;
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
        const WaitOutcome waited = wait_readable(fd_, rem_ms);
        if (waited.result == WaitResult::Timeout) return std::nullopt;
        if (waited.result == WaitResult::Fatal) {
            set_last_error("veth poll failed (revents=" + std::to_string(waited.revents) +
                               "): " + std::strerror(waited.error_number),
                           waited.error_number);
            close();
            return std::nullopt;
        }

        sockaddr_ll sll{};
        socklen_t slen = sizeof(sll);
        const ssize_t n = ::recvfrom(
            fd_, buffer.data(), buffer.size(), MSG_TRUNC,
            reinterpret_cast<sockaddr*>(&sll), &slen);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                if (timeout_ms == 0) return std::nullopt;
                continue;
            }
            const int e = errno;
            set_last_error("veth recvfrom failed: " + std::string(std::strerror(e)), e);
            return std::nullopt;
        }
        if (n == 0) {
            set_last_error("veth returned an empty packet", EIO);
            return std::nullopt;
        }
        if (static_cast<std::size_t>(n) > buffer.size()) {
            set_last_error("veth frame exceeds receive buffer", EMSGSIZE);
            return std::nullopt;
        }
        if (static_cast<std::size_t>(n) < proto::kEthHeaderSize ||
            proto::read_u16_be(buffer.data() + 12) != proto::kEtherTypeEtherCAT) {
            // ETH_P_ALL capture sees every protocol on the interface; only
            // EtherCAT frames are valid here.
            if (timeout_ms == 0) return std::nullopt;
            continue;
        }

        if (sll.sll_pkttype == PACKET_OUTGOING) {
            // Suppress only the loopback copy of a frame this instance sent.
            // Keeping other outgoing packets is essential for a local master
            // sharing the same veth interface: its requests are also delivered
            // with sll_pkttype=PACKET_OUTGOING.
            bool own_copy = false;
            {
                std::lock_guard<std::mutex> lock(sent_mutex_);
                const auto it = std::find_if(
                    sent_frames_.begin(), sent_frames_.end(),
                    [&](const SentFrame& sent) {
                        return sent.data.size() == static_cast<std::size_t>(n) &&
                               std::memcmp(sent.data.data(), buffer.data(), sent.data.size()) == 0;
                    });
                if (it != sent_frames_.end()) {
                    sent_frames_.erase(it);
                    own_copy = true;
                }
            }
            if (own_copy) {
                if (timeout_ms == 0) return std::nullopt;
                continue;
            }
        }
        return static_cast<std::size_t>(n);
    }
}

void VethRawTransport::close() {
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
    if (lock_fd_ >= 0) {
        ::close(lock_fd_);
        lock_fd_ = -1;
    }
    ifindex_ = 0;
    {
        std::lock_guard<std::mutex> lock(sent_mutex_);
        sent_frames_.clear();
    }
}
#endif

}  // namespace simucat::sim
