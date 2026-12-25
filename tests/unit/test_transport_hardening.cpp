#include "test_framework.hpp"

#include <arpa/inet.h>
#include <array>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <new>
#include <thread>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#endif

#include "simucat/proto/endian.hpp"
#include "simucat/proto/pcap_recorder.hpp"
#include "simucat/sim/clock.hpp"
#include "simucat/sim/transport.hpp"

using namespace simucat;

namespace {

struct TempDir {
    std::filesystem::path path;

    explicit TempDir(const std::string& tag) {
        std::string pattern = (std::filesystem::temp_directory_path() /
                               (tag + "_" + std::to_string(static_cast<unsigned long>(::getpid())) +
                                "_XXXXXX"))
                                  .string();
        std::vector<char> writable(pattern.begin(), pattern.end());
        writable.push_back('\0');
        char* created = ::mkdtemp(writable.data());
        if (created != nullptr) path = created;
    }

    ~TempDir() {
        if (!path.empty()) {
            std::error_code ec;
            std::filesystem::remove_all(path, ec);
        }
    }
};

std::vector<uint8_t> read_file(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    return std::vector<uint8_t>(std::istreambuf_iterator<char>(in),
                                std::istreambuf_iterator<char>());
}

struct ScopedEnvironment {
    std::string name;
    std::string previous;
    bool had_previous = false;

    ScopedEnvironment(std::string variable_name, const std::string& value)
        : name(std::move(variable_name)) {
        if (const char* old = std::getenv(name.c_str()); old != nullptr) {
            had_previous = true;
            previous = old;
        }
        ::setenv(name.c_str(), value.c_str(), 1);
    }

    ~ScopedEnvironment() {
        if (had_previous) {
            ::setenv(name.c_str(), previous.c_str(), 1);
        } else {
            ::unsetenv(name.c_str());
        }
    }
};

}  // namespace

TEST_CASE("InMemory and lockstep oversized receives report EMSGSIZE and preserve the frame") {
    auto [sender, receiver] = sim::InMemoryTransport::create_pair();
    const std::array<uint8_t, 60> frame{};
    REQUIRE(sender->send_frame(frame));
    std::array<uint8_t, 8> small{};
    CHECK(!receiver->recv_frame(small, 100).has_value());
    CHECK_EQ(receiver->last_errno(), EMSGSIZE);
    CHECK(!receiver->last_error().empty());
    std::array<uint8_t, 100> large{};
    const auto got = receiver->recv_frame(large, 100);
    REQUIRE(got.has_value());
    CHECK_EQ(*got, frame.size());
    CHECK_EQ(large[14], frame[14]);

    bool response_seen = false;
    sim::LockstepTransport lockstep([&](std::span<uint8_t> response) {
        response_seen = true;
        response[0] = 0x5AU;
    });
    REQUIRE(lockstep.send_frame(frame));
    CHECK(response_seen);
    CHECK(!lockstep.recv_frame(small, 0).has_value());
    CHECK_EQ(lockstep.last_errno(), EMSGSIZE);
    CHECK(!lockstep.last_error().empty());
    const auto locked = lockstep.recv_frame(large, 0);
    REQUIRE(locked.has_value());
    CHECK_EQ(*locked, frame.size());
    CHECK_EQ(large[0], static_cast<uint8_t>(0x5AU));
}

TEST_CASE("UDP is fail-closed by default and only explicit discovery pins a peer") {
    sim::UdpTransport receiver;
    REQUIRE(receiver.open("127.0.0.1", 0U, "", 0U, false));
    CHECK(receiver.is_open());
    CHECK(receiver.bound_port() != 0U);
    CHECK_EQ(receiver.bound_ip(), std::string("127.0.0.1"));
    CHECK(receiver.description().find("peer=none(receive-disabled)") != std::string::npos);

    sim::UdpTransport sender;
    REQUIRE(sender.open("127.0.0.1", 0U, "127.0.0.1", receiver.bound_port(), false));
    const std::array<uint8_t, 20> packet{};
    CHECK(sender.send_frame(packet));
    std::array<uint8_t, 100> rx{};
    CHECK(!receiver.recv_frame(rx, 80).has_value());
    CHECK(receiver.last_error().empty());  // a dropped unconfigured source is not a socket error
    CHECK(receiver.peer_ip().empty());     // no first-packet pin happened

    sim::UdpTransport dynamic_peer;
    REQUIRE(dynamic_peer.open("127.0.0.1", 0U, "", 0U, false, true));
    CHECK(dynamic_peer.description().find("dynamic(unauthenticated discovery)") !=
          std::string::npos);
    sim::UdpTransport dynamic_sender;
    REQUIRE(dynamic_sender.open("127.0.0.1", 0U, "127.0.0.1", dynamic_peer.bound_port(), false));
    CHECK(dynamic_sender.send_frame(packet));
    auto got = dynamic_peer.recv_frame(rx, 200);
    REQUIRE(got.has_value());
    CHECK_EQ(*got, packet.size());
    CHECK_EQ(dynamic_peer.peer_ip(), std::string("127.0.0.1"));
    CHECK_EQ(dynamic_peer.peer_port(), dynamic_sender.bound_port());
    CHECK(dynamic_peer.description().find(
              "peer=127.0.0.1:" + std::to_string(dynamic_sender.bound_port())) !=
          std::string::npos);
    CHECK(dynamic_peer.description().find("discovery pinned") != std::string::npos);
    CHECK(sender.description().find("peer=127.0.0.1:" +
                                    std::to_string(receiver.bound_port())) !=
          std::string::npos);
    std::array<uint8_t, 20> reply{};
    reply[0] = 0x5AU;
    CHECK(dynamic_peer.send_frame(reply));
    auto reply_got = dynamic_sender.recv_frame(rx, 200);
    REQUIRE(reply_got.has_value());
    CHECK_EQ(rx[0], static_cast<uint8_t>(0x5AU));

    sim::UdpTransport attacker;
    REQUIRE(attacker.open("127.0.0.1", 0U, "127.0.0.1", dynamic_peer.bound_port(), false));
    CHECK(attacker.send_frame(packet));
    CHECK(!dynamic_peer.recv_frame(rx, 80).has_value());  // first packet permanently pinned
    CHECK_EQ(dynamic_peer.peer_port(), dynamic_sender.bound_port());

    dynamic_peer.close();
    CHECK(!dynamic_peer.is_open());
    CHECK_EQ(dynamic_peer.bound_port(), 0U);
    CHECK(dynamic_peer.bound_ip().empty());
    CHECK(dynamic_peer.peer_ip().empty());
    CHECK_EQ(dynamic_peer.peer_port(), 0U);

    sim::UdpTransport bad;
    CHECK(!bad.open("127.0.0.1", 0U, "127.0.0.1", 0U));
    CHECK_EQ(bad.last_errno(), EINVAL);
    CHECK(!bad.last_error().empty());
    CHECK(!bad.open("127.0.0.1", 0U, "", 34980U));
    CHECK_EQ(bad.last_errno(), EINVAL);
    CHECK(!bad.open("not-an-ip", 0U));
    CHECK_EQ(bad.last_errno(), EINVAL);
    const std::array<uint8_t, 60> frame{};
    CHECK(!bad.send_frame(frame));
    CHECK(!bad.last_error().empty());
}

TEST_CASE("UDP raw mode keeps a ready frame for every undersized buffer") {
    sim::UdpTransport receiver;
    REQUIRE(receiver.open("127.0.0.1", 0U, "", 0U, false, true));
    sim::UdpTransport sender;
    REQUIRE(sender.open("127.0.0.1", 0U, "127.0.0.1", receiver.bound_port(), false));

    std::array<uint8_t, 60> frame{};
    frame[0] = 0x42U;
    frame[12] = 0x88U;
    frame[13] = 0xA4U;
    frame[14] = 0xCDU;
    REQUIRE(sender.send_frame(frame));

    std::array<uint8_t, 100> probe{};
    for (std::size_t capacity = 1U; capacity < frame.size(); ++capacity) {
        const auto small = std::span<uint8_t>(probe.data(), capacity);
        CHECK(!receiver.recv_frame(small, 300).has_value());
        CHECK_EQ(receiver.last_errno(), EMSGSIZE);
        CHECK(!receiver.last_error().empty());
        CHECK(receiver.peer_ip().empty());
    }

    std::array<uint8_t, 100> full{};
    const auto received = receiver.recv_frame(full, 300);
    REQUIRE(received.has_value());
    CHECK_EQ(*received, frame.size());
    CHECK_EQ(full[0], static_cast<uint8_t>(0x42));
    CHECK_EQ(full[12], static_cast<uint8_t>(0x88));
    CHECK_EQ(full[13], static_cast<uint8_t>(0xA4));
    CHECK_EQ(full[14], static_cast<uint8_t>(0xCD));
    receiver.clear_last_error();
    CHECK(receiver.last_error().empty());
}

TEST_CASE("UDP fixed peer drops an oversized outsider before measuring size") {
    sim::UdpTransport receiver;
    REQUIRE(receiver.open("127.0.0.1", 0U, "", 0U, true, true));
    sim::UdpTransport sender;
    REQUIRE(sender.open("127.0.0.1", 0U, "127.0.0.1", receiver.bound_port()));
    std::array<uint8_t, 20> first{};
    REQUIRE(sender.send_frame(first));
    std::array<uint8_t, 1514> rx{};
    auto pinned = receiver.recv_frame(rx, 300);
    REQUIRE(pinned.has_value());

    // Send a >1514-byte UDP datagram from a different source port.  The
    // public send_frame correctly refuses illegal Ethernet sizes, so use an
    // ordinary UDP socket as the hostile sender.
    const int attacker_fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    REQUIRE(attacker_fd >= 0);
    sockaddr_in dest{};
    dest.sin_family = AF_INET;
    dest.sin_port = htons(receiver.bound_port());
    REQUIRE(::inet_pton(AF_INET, "127.0.0.1", &dest.sin_addr) == 1);
    std::array<uint8_t, 2000> oversized{};
    REQUIRE(::sendto(attacker_fd, oversized.data(), oversized.size(), 0,
                     reinterpret_cast<sockaddr*>(&dest), sizeof(dest)) ==
            static_cast<ssize_t>(oversized.size()));
    ::close(attacker_fd);
    CHECK(!receiver.recv_frame(rx, 300).has_value());  // consumed and dropped
    CHECK_EQ(receiver.last_errno(), 0);

    std::array<uint8_t, 60> legit{};
    legit[14] = 0x5AU;  // first UDP payload byte after the stripped Ethernet header
    REQUIRE(sender.send_frame(legit));
    auto got = receiver.recv_frame(rx, 300);
    REQUIRE(got.has_value());
    CHECK_EQ(*got, legit.size());
    CHECK_EQ(rx[14], static_cast<uint8_t>(0x5AU));  // strip mode prepends the Ethernet header

    // An oversized datagram from the *pinned* peer (same source port) is not a
    // legal Ethernet frame at all.  It must be consumed/dropped rather than
    // permanently wedging a 1514-byte caller behind EMSGSIZE.
    const uint16_t pinned_port = sender.bound_port();
    sender.close();
    const int peer_fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    REQUIRE(peer_fd >= 0);
    sockaddr_in peer_addr{};
    peer_addr.sin_family = AF_INET;
    peer_addr.sin_port = htons(pinned_port);
    REQUIRE(::inet_pton(AF_INET, "127.0.0.1", &peer_addr.sin_addr) == 1);
    REQUIRE(::bind(peer_fd, reinterpret_cast<sockaddr*>(&peer_addr), sizeof(peer_addr)) == 0);
    REQUIRE(::sendto(peer_fd, oversized.data(), oversized.size(), 0,
                     reinterpret_cast<sockaddr*>(&dest), sizeof(dest)) ==
            static_cast<ssize_t>(oversized.size()));
    ::close(peer_fd);
    CHECK(!receiver.recv_frame(rx, 300).has_value());
    CHECK_EQ(receiver.last_errno(), 0);

    sim::UdpTransport sender2;
    REQUIRE(sender2.open("127.0.0.1", pinned_port, "127.0.0.1", receiver.bound_port()));
    std::array<uint8_t, 60> legit2{};
    legit2[14] = 0x77U;
    REQUIRE(sender2.send_frame(legit2));
    auto got2 = receiver.recv_frame(rx, 300);
    REQUIRE(got2.has_value());
    CHECK_EQ(*got2, legit2.size());
    CHECK_EQ(rx[14], static_cast<uint8_t>(0x77U));
}

TEST_CASE("UDP strip mode keeps a ready frame for a larger buffer after EMSGSIZE") {
    sim::UdpTransport receiver;
    REQUIRE(receiver.open("127.0.0.1", 0U, "", 0U, true, true));
    sim::UdpTransport sender;
    REQUIRE(sender.open("127.0.0.1", 0U, "127.0.0.1", receiver.bound_port()));

    std::array<uint8_t, 60> frame{};
    frame[0] = 0x01U;
    frame[12] = 0x88U;
    frame[13] = 0xA4U;
    frame[14] = 0xABU;
    REQUIRE(sender.send_frame(frame));

    // Try every undersized capacity, including both the <=14 header-short
    // case and 15..59 payload-short cases.  None may consume the datagram.
    std::array<uint8_t, 100> probe{};
    for (std::size_t capacity = 1U; capacity < frame.size(); ++capacity) {
        const auto tiny = std::span<uint8_t>(probe.data(), capacity);
        CHECK(!receiver.recv_frame(tiny, 300).has_value());
        CHECK_EQ(receiver.last_errno(), EMSGSIZE);
        CHECK(!receiver.last_error().empty());
        CHECK(receiver.peer_ip().empty());  // too-small input must not pin discovery
    }

    std::array<uint8_t, 100> full{};
    const auto received = receiver.recv_frame(full, 300);
    REQUIRE(received.has_value());
    CHECK_EQ(*received, frame.size());
    CHECK_EQ(full[12], static_cast<uint8_t>(0x88));
    CHECK_EQ(full[13], static_cast<uint8_t>(0xA4));
    CHECK_EQ(full[14], static_cast<uint8_t>(0xAB));
    receiver.clear_last_error();
    CHECK(receiver.last_error().empty());
}

TEST_CASE("Unix sockets pin peer identity and refuse replacement, unsafe paths, and long names") {
    TempDir dir("transport_unix");
    REQUIRE(!dir.path.empty());
    const std::filesystem::path bus_path = dir.path / "bus.sock";
    const std::filesystem::path master_path = dir.path / "master.sock";

    sim::UnixSocketTransport bus;
    sim::UnixSocketTransport master;
    REQUIRE(bus.open(bus_path.string()));
    struct stat st{};
    REQUIRE(::lstat(bus_path.c_str(), &st) == 0);
    CHECK_EQ(static_cast<unsigned>(st.st_mode & 0777U), 0600U);
    REQUIRE(master.open(master_path.string(), bus_path.string()));

    std::array<uint8_t, 20> payload{};
    payload[0] = 0xAAU;
    CHECK(master.send_frame(payload));
    std::array<uint8_t, 100> rx{};
    auto got = bus.recv_frame(rx, 300);
    REQUIRE(got.has_value());
    CHECK_EQ(*got, payload.size());
    CHECK_EQ(rx[0], static_cast<uint8_t>(0xAA));

    std::array<uint8_t, 20> reply{};
    reply[0] = 0x55U;
    CHECK(bus.send_frame(reply));
    auto back = master.recv_frame(rx, 300);
    REQUIRE(back.has_value());
    CHECK_EQ(*back, reply.size());
    CHECK_EQ(rx[0], static_cast<uint8_t>(0x55));

    // Replace the pinned peer's pathname with a different socket inode.  The
    // master must verify dev/ino and stop sending instead of following the path.
    REQUIRE(::unlink(bus_path.c_str()) == 0);
    sim::UnixSocketTransport replacement;
    REQUIRE(replacement.open(bus_path.string()));
    CHECK(!master.send_frame(payload));
    CHECK(!master.last_error().empty());
    CHECK(master.last_error().find("replaced") != std::string::npos);

    replacement.close();
    master.close();
    bus.close();

    // A close must not unlink a different inode (for example a regular file
    // that replaced the socket pathname while the transport was open).
    const std::filesystem::path victim = dir.path / "victim.sock";
    {
        sim::UnixSocketTransport local;
        REQUIRE(local.open(victim.string()));
        REQUIRE(::unlink(victim.c_str()) == 0);
        std::ofstream out(victim);
        out << "keep";
        local.close();
    }
    CHECK(std::filesystem::is_regular_file(victim));
    CHECK_EQ(read_file(victim).size(), 4U);

    std::string overlong(sizeof(sockaddr_un::sun_path) + 4U, 'x');
    sim::UnixSocketTransport long_peer;
    CHECK(!long_peer.open((dir.path / "long.sock").string(), overlong));
    CHECK_EQ(long_peer.last_errno(), ENAMETOOLONG);
    CHECK(!long_peer.last_error().empty());

    const std::filesystem::path shared = dir.path / "shared";
    REQUIRE(std::filesystem::create_directory(shared));
    REQUIRE(::chmod(shared.c_str(), 0777) == 0);
    sim::UnixSocketTransport unsafe;
    CHECK(!unsafe.open((shared / "x.sock").string()));
    CHECK_EQ(unsafe.last_errno(), EACCES);
    CHECK(!std::filesystem::exists(shared / "x.sock"));

    // A sticky writable directory owned by the current user remains safe.
    const std::filesystem::path owned_sticky = dir.path / "owned_sticky";
    REQUIRE(std::filesystem::create_directory(owned_sticky));
    REQUIRE(::chmod(owned_sticky.c_str(), 01777) == 0);
    {
        sim::UnixSocketTransport allowed;
        CHECK(allowed.open((owned_sticky / "ok.sock").string()));
        allowed.close();
    }
    CHECK(!std::filesystem::exists(owned_sticky / "ok.sock"));

    // A symlink owned by the current euid is trusted (and leaves the target
    // usable), while the default system symlinks remain trusted via owner root.
    const std::filesystem::path symlink_target = dir.path / "symlink_target";
    REQUIRE(std::filesystem::create_directory(symlink_target));
    REQUIRE(::chmod(symlink_target.c_str(), 0700) == 0);
    const std::filesystem::path user_symlink = dir.path / "user_symlink";
    std::filesystem::create_directory_symlink(symlink_target, user_symlink);
    REQUIRE(std::filesystem::is_symlink(user_symlink));
    {
        sim::UnixSocketTransport linked;
        CHECK(linked.open((user_symlink / "ok.sock").string()));
        linked.close();
    }
    CHECK(!std::filesystem::exists(symlink_target / "ok.sock"));

    // A sticky writable directory owned by another non-root UID is unsafe
    // even though the sticky bit prevents ordinary users from unlinking:
    // the directory owner can remove/replace another user's socket.
    const std::filesystem::path foreign = dir.path / "foreign";
    REQUIRE(std::filesystem::create_directory(foreign));
    REQUIRE(::chmod(foreign.c_str(), 01777) == 0);
#ifdef __linux__
    if (::geteuid() == 0) {
        const std::filesystem::path private_child = foreign / "private";
        REQUIRE(std::filesystem::create_directory(private_child));
        REQUIRE(::chown(private_child.c_str(), 1000, 1000) == 0);
        REQUIRE(::chmod(private_child.c_str(), 0700) == 0);
        REQUIRE(::chown(symlink_target.c_str(), 1000, 1000) == 0);
        REQUIRE(::chmod(symlink_target.c_str(), 0700) == 0);
        const std::filesystem::path foreign_symlink = dir.path / "foreign_symlink";
        std::filesystem::create_directory_symlink(symlink_target, foreign_symlink);
        REQUIRE(std::filesystem::is_symlink(foreign_symlink));
        REQUIRE(::lchown(foreign_symlink.c_str(), 1234, 1234) == 0);
        const std::filesystem::path root_symlink = dir.path / "root_symlink";
        std::filesystem::create_directory_symlink(symlink_target, root_symlink);
        REQUIRE(std::filesystem::is_symlink(root_symlink));
        REQUIRE(::chmod(dir.path.c_str(), 0755) == 0);
        REQUIRE(::chown(foreign.c_str(), 1234, 1234) == 0);
        REQUIRE(::chmod(foreign.c_str(), 01777) == 0);
        const bool switched = ::seteuid(1000) == 0;
        bool opened = false;
        int open_errno = 0;
        bool nested_opened = false;
        int nested_errno = 0;
        bool foreign_symlink_opened = false;
        int foreign_symlink_errno = 0;
        bool root_symlink_opened = false;
        int root_symlink_errno = 0;
        if (switched) {
            sim::UnixSocketTransport foreign_socket;
            opened = foreign_socket.open((foreign / "denied.sock").string());
            open_errno = foreign_socket.last_errno();
            if (opened) foreign_socket.close();

            // Our own 0700 child beneath a foreign-owned 1777 sticky ancestor:
            // the ancestor owner can rename this child directory, so the
            // entire resolved chain must be checked, not only the direct parent.
            sim::UnixSocketTransport nested_socket;
            nested_opened = nested_socket.open((private_child / "nested.sock").string());
            nested_errno = nested_socket.last_errno();
            if (nested_opened) nested_socket.close();

            // An unprivileged foreign symlink owner can retarget the path.
            sim::UnixSocketTransport foreign_link_socket;
            foreign_symlink_opened =
                foreign_link_socket.open((foreign_symlink / "bad.sock").string());
            foreign_symlink_errno = foreign_link_socket.last_errno();
            if (foreign_symlink_opened) foreign_link_socket.close();

            // Root-owned system symlinks (macOS /tmp -> /private/tmp) stay usable.
            sim::UnixSocketTransport root_link_socket;
            root_symlink_opened =
                root_link_socket.open((root_symlink / "ok.sock").string());
            root_symlink_errno = root_link_socket.last_errno();
            if (root_symlink_opened) root_link_socket.close();
        }
        const bool restored = ::seteuid(0) == 0;
        CHECK(switched);
        CHECK(restored);
        if (switched) {
            CHECK(!opened);
            CHECK_EQ(open_errno, EACCES);
            std::error_code exists_ec;
            CHECK(!std::filesystem::exists(foreign / "denied.sock", exists_ec));
            CHECK(!nested_opened);
            CHECK_EQ(nested_errno, EACCES);
            // After returning to euid 0 a container with a narrow capability
            // set may lack CAP_DAC_OVERRIDE and cannot stat a UID-1000 0700
            // child.  The open attempt already returned EACCES and created
            // nothing; a permission-denied exists() is therefore not a throw.
            exists_ec.clear();
            CHECK(!std::filesystem::exists(private_child / "nested.sock", exists_ec));
            CHECK(!foreign_symlink_opened);
            CHECK_EQ(foreign_symlink_errno, EACCES);
            exists_ec.clear();
            CHECK(!std::filesystem::exists(foreign_symlink / "bad.sock", exists_ec));
            CHECK(root_symlink_opened);
            CHECK_EQ(root_symlink_errno, 0);
            exists_ec.clear();
            CHECK(!std::filesystem::exists(symlink_target / "ok.sock", exists_ec));
        }
    }
#endif
}

TEST_CASE("RealTimeClock reports Unix epoch and remains monotonic") {
    const uint64_t before = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::system_clock::now().time_since_epoch())
            .count());
    sim::RealTimeClock clock;
    const uint64_t first = clock.now_ns();
    CHECK(first > 1'600'000'000'000'000'000ULL);
    CHECK(first / 1'000'000'000ULL > 1'600'000'000ULL);
    CHECK(first + 1'000'000'000ULL >= before);
    const uint64_t second = clock.now_ns();
    CHECK(second >= first);
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
    CHECK(clock.now_ns() >= second);

    // The recorder consumes that epoch directly: PCAP timestamps must not be 1970.
    TempDir dir("clock_pcap");
    REQUIRE(!dir.path.empty());
    const auto pcap = dir.path / "wall.pcap";
    proto::PcapRecorder rec;
    REQUIRE(rec.open_atomic(pcap.string(), false, false, 0U));
    const std::array<uint8_t, 60> frame{};
    REQUIRE(rec.write_packet(first, frame));
    REQUIRE(rec.close());
    const auto bytes = read_file(pcap);
    REQUIRE(bytes.size() >= 40U);
    CHECK(proto::read_u32_le(bytes.data() + 24U) > 1'600'000'000U);
}

TEST_CASE("PCAP quota stops recording cleanly and publishes only the complete prefix") {
    TempDir dir("pcap_quota");
    REQUIRE(!dir.path.empty());
    const auto quota_path = dir.path / "quota.pcap";
    const std::array<uint8_t, 60> frame{};
    constexpr uint64_t kOnePacket = 24U + 16U + 60U;

    proto::PcapRecorder rec;
    REQUIRE(rec.open_atomic(quota_path.string(), false, false, kOnePacket));
    CHECK_EQ(rec.max_bytes(), kOnePacket);
    CHECK(rec.write_packet(1'700'000'000'000'000'000ULL, frame));
    CHECK(rec.quota_reached());  // exactly full is already a quota stop
    CHECK(rec.write_packet(1'700'000'001'000'000'000ULL, frame));
    CHECK(rec.quota_reached());
    CHECK(rec.stop_reason().find("quota") != std::string::npos);
    CHECK_EQ(rec.packet_count(), 1U);
    CHECK_EQ(rec.byte_count(), kOnePacket);
    CHECK(rec.close());
    const auto bytes = read_file(quota_path);
    REQUIRE(bytes.size() == kOnePacket);
    CHECK_EQ(proto::read_u32_le(bytes.data()), 0xA1B2C3D4U);
    CHECK_EQ(proto::read_u32_le(bytes.data() + 28U), 0U);  // usec of the saved prefix
    CHECK_EQ(proto::read_u32_le(bytes.data() + 32U), 60U);

    // A forced replacement is atomically replaced by the valid quota prefix,
    // never left as the old content that could produce a stale/passing audit.
    const auto overwrite_path = dir.path / "overwrite.pcap";
    {
        std::ofstream old(overwrite_path);
        old << "OLD-CAPTURE";
    }
    proto::PcapRecorder overwritten;
    REQUIRE(overwritten.open_atomic(overwrite_path.string(), false, true, kOnePacket));
    CHECK(overwritten.write_packet(1'700'000'000'000'000'000ULL, frame));
    CHECK(overwritten.write_packet(1'700'000'001'000'000'000ULL, frame));
    CHECK(overwritten.close());
    CHECK_EQ(read_file(overwrite_path).size(), kOnePacket);
    CHECK_EQ(proto::read_u32_le(read_file(overwrite_path).data()), 0xA1B2C3D4U);

    // 255-byte basename is legal (NAME_MAX), including the .pcap suffix.
    const std::string long_name = std::string(250U, 'a') + ".pcap";
    CHECK_EQ(long_name.size(), 255U);
    const auto long_path = dir.path / long_name;
    proto::PcapRecorder long_rec;
    REQUIRE(long_rec.open_atomic(long_path.string(), false, false, 0U));
    CHECK(long_rec.write_packet(1'700'000'000'000'000'000ULL, frame));
    CHECK(long_rec.close());
    CHECK(std::filesystem::is_regular_file(long_path));
    CHECK_EQ(read_file(long_path).size(), 24U + 16U + 60U);

    // Quota zero means unlimited.
    const auto unlimited_path = dir.path / "unlimited.pcap";
    proto::PcapRecorder unlimited;
    REQUIRE(unlimited.open_atomic(unlimited_path.string(), false, false, 0U));
    for (int i = 0; i < 4; ++i) CHECK(unlimited.write_packet(1'700'000'000'000'000'000ULL, frame));
    CHECK(!unlimited.quota_reached());
    CHECK(unlimited.close());
    CHECK_EQ(read_file(unlimited_path).size(), 24U + 4U * (16U + 60U));
}

TEST_CASE("PCAP post-publication faults are warnings, not false close results") {
    TempDir dir("pcap_post_publish");
    REQUIRE(!dir.path.empty());
    const std::array<uint8_t, 60> frame{};
    const auto fsync_path = dir.path / "fsync-warning.pcap";
    {
        std::ofstream old(fsync_path);
        old << "OLD-CAPTURE";
    }

    // The destination is already renamed when directory fsync fails.  close
    // must still report publication, while preserving a queryable warning.
    {
        ScopedEnvironment fault("SIMUCAT_TEST_ONLY_PCAP_POST_PUBLISH_FAULT", "fsync-parent");
        proto::PcapRecorder rec;
        REQUIRE(rec.open_atomic(fsync_path.string(), false, true, 0U));
        CHECK(rec.last_warning().empty());
        CHECK(rec.write_packet(1'700'000'000'000'000'000ULL, frame));
        CHECK(rec.close());
        CHECK(rec.last_error().empty());
        CHECK(rec.last_warning().find("fsync") != std::string::npos);
    }
    const auto fsync_bytes = read_file(fsync_path);
    CHECK_EQ(fsync_bytes.size(), 24U + 16U + 60U);
    CHECK_EQ(proto::read_u32_le(fsync_bytes.data()), 0xA1B2C3D4U);

    // The exclusive-link publication also succeeds before unlink(temp) is
    // attempted.  A failed cleanup is a warning and can leave the temp file;
    // it must never turn close() into false after the final path exists.
    const auto unlink_path = dir.path / "unlink-warning.pcap";
    {
        ScopedEnvironment fault("SIMUCAT_TEST_ONLY_PCAP_POST_PUBLISH_FAULT", "unlink-temp");
        proto::PcapRecorder rec;
        REQUIRE(rec.open_atomic(unlink_path.string(), false, false, 0U));
        CHECK(rec.write_packet(1'700'000'000'000'000'000ULL, frame));
        CHECK(rec.close());
        CHECK(rec.last_error().empty());
        CHECK(rec.last_warning().find("temporary file cleanup") != std::string::npos);
    }
    CHECK(std::filesystem::is_regular_file(unlink_path));
    CHECK_EQ(read_file(unlink_path).size(), 24U + 16U + 60U);
    bool leftover_temp = false;
    for (const auto& entry : std::filesystem::directory_iterator(dir.path)) {
        if (entry.path().filename().string().rfind(".simucat-pcap-", 0) == 0U) {
            leftover_temp = true;
        }
    }
    CHECK(leftover_temp);
}

TEST_CASE("PCAP exception after fclose leaves no stale FILE and no leaked temp") {
    TempDir dir("pcap_fclose_exception");
    REQUIRE(!dir.path.empty());
    const auto path = dir.path / "throw.pcap";
    const std::array<uint8_t, 60> frame{};
    {
        ScopedEnvironment fault("SIMUCAT_TEST_ONLY_PCAP_POST_PUBLISH_FAULT", "throw-after-fclose");
        proto::PcapRecorder rec;
        REQUIRE(rec.open_atomic(path.string(), false, false, 0U));
        REQUIRE(rec.write_packet(1'700'000'000'000'000'000ULL, frame));
        bool threw = false;
        try {
            (void)rec.close();
        } catch (const std::bad_alloc&) {
            threw = true;
        }
        CHECK(threw);
        CHECK(!rec.is_open());
        CHECK(!std::filesystem::exists(path));  // never published
        // rec's destructor runs next.  It must not fclose the consumed FILE*
        // and must remove the private temporary file.
    }
    CHECK(!std::filesystem::exists(path));
    bool leftover_temp = false;
    for (const auto& entry : std::filesystem::directory_iterator(dir.path)) {
        if (entry.path().filename().string().rfind(".simucat-pcap-", 0) == 0U) {
            leftover_temp = true;
        }
    }
    CHECK(!leftover_temp);
}

#ifdef __linux__
TEST_CASE("TAP transport uses readv and is non-blocking; exercise receive when privileges allow") {
    std::string suffix = std::to_string(static_cast<unsigned long>(::getpid()));
    if (suffix.size() > 8U) suffix = suffix.substr(suffix.size() - 8U);
    const std::string ifname = "sc" + suffix;
    sim::TapTransport tap;
    if (!tap.open(ifname)) {
        // /dev/net/tun or CAP_NET_ADMIN is absent in many containers.
        CHECK(!tap.last_error().empty());
        CHECK(tap.last_errno() != 0);
        return;
    }
    std::array<uint8_t, 2048> rx{};
    CHECK(!tap.recv_frame(rx, 10).has_value());
    CHECK(tap.last_error().empty());  // a readv timeout must not look like ENOTSOCK

    bool up = false;
    const int ctl = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (ctl >= 0) {
        ifreq ifr{};
        std::memcpy(ifr.ifr_name, ifname.c_str(), ifname.size() + 1U);
        if (::ioctl(ctl, SIOCGIFFLAGS, &ifr) == 0) {
            ifr.ifr_flags = static_cast<short>(ifr.ifr_flags | IFF_UP);
            up = ::ioctl(ctl, SIOCSIFFLAGS, &ifr) == 0;
        }
        ::close(ctl);
    }
    if (!up) {
        tap.close();
        return;
    }

    const unsigned int index = ::if_nametoindex(ifname.c_str());
    const int raw = ::socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (raw < 0 || index == 0U) {
        if (raw >= 0) ::close(raw);
        tap.close();
        return;
    }
    sockaddr_ll sll{};
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex = static_cast<int>(index);
    std::array<uint8_t, 60> frame{};
    frame[0] = 0xFFU;
    frame[1] = 0xFFU;
    frame[2] = 0xFFU;
    frame[3] = 0xFFU;
    frame[4] = 0xFFU;
    frame[5] = 0xFFU;
    frame[12] = 0x88U;
    frame[13] = 0xA4U;
    const ssize_t sent = ::sendto(raw, frame.data(), frame.size(), 0,
                                  reinterpret_cast<const sockaddr*>(&sll), sizeof(sll));
    ::close(raw);
    CHECK_EQ(sent, static_cast<ssize_t>(frame.size()));
    if (sent == static_cast<ssize_t>(frame.size())) {
        const auto got = tap.recv_frame(rx, 300);
        REQUIRE(got.has_value());
        CHECK_EQ(*got, frame.size());
        CHECK(std::memcmp(rx.data(), frame.data(), frame.size()) == 0);
    }
    tap.close();
}

TEST_CASE("Veth AF_PACKET transport is exclusive per interface when privileges allow") {
    sim::VethRawTransport first;
    if (!first.open("lo")) {
        CHECK(!first.last_error().empty());
        CHECK(first.last_errno() != 0);
        return;
    }
    CHECK(first.last_error().empty());
    sim::VethRawTransport second;
    CHECK(!second.open("lo"));
    CHECK_EQ(second.last_errno(), EADDRINUSE);
    CHECK(second.last_error().find("already owned") != std::string::npos);

    first.close();
    CHECK(second.open("lo"));
    second.close();

    // Loopback is not a veth: its AF_PACKET copies do not carry the same
    // PACKET_OUTGOING semantics.  When CAP_NET_ADMIN is available, exercise a
    // real pair, including a local master sharing one endpoint's interface.
    std::string suffix = std::to_string(static_cast<unsigned long>(::getpid()));
    if (suffix.size() > 5U) suffix = suffix.substr(suffix.size() - 5U);
    const std::string if_a = "v" + suffix + "a";
    const std::string if_b = "v" + suffix + "b";
    const std::string add = "ip link add " + if_a + " type veth peer name " + if_b +
                            " >/dev/null 2>&1";
    if (std::system(add.c_str()) != 0) return;  // no ip/CAP_NET_ADMIN: skip
    struct LinkGuard {
        std::string name;
        ~LinkGuard() {
            const std::string command = "ip link del " + name + " >/dev/null 2>&1";
            const int ignored_status = std::system(command.c_str());
            (void)ignored_status;
        }
    } link_guard{if_a};
    const std::string up_a = "ip link set " + if_a + " up";
    const std::string up_b = "ip link set " + if_b + " up";
    if (std::system(up_a.c_str()) != 0 || std::system(up_b.c_str()) != 0) return;

    sim::VethRawTransport a;
    sim::VethRawTransport b;
    REQUIRE(a.open(if_a));
    REQUIRE(b.open(if_b));
    std::array<uint8_t, 60> frame{};
    frame[12] = 0x88U;
    frame[13] = 0xA4U;
    frame[14] = 0x11U;
    REQUIRE(a.send_frame(frame));
    std::array<uint8_t, 100> rx{};
    auto at_b = b.recv_frame(rx, 300);
    REQUIRE(at_b.has_value());
    CHECK_EQ(*at_b, frame.size());
    CHECK_EQ(rx[14], static_cast<uint8_t>(0x11U));
    // Its own transmitted copy is in PACKET_OUTGOING and must be skipped.
    CHECK(!a.recv_frame(rx, 60).has_value());

    // A locally generated master frame on the same interface is also
    // PACKET_OUTGOING, but was not sent by this instance and must be accepted.
    const int raw = ::socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    REQUIRE(raw >= 0);
    sockaddr_ll sll{};
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(0x88A4U);
    sll.sll_ifindex = static_cast<int>(::if_nametoindex(if_a.c_str()));
    std::array<uint8_t, 60> local_master{};
    local_master[12] = 0x88U;
    local_master[13] = 0xA4U;
    local_master[14] = 0x22U;
    const ssize_t sent = ::sendto(raw, local_master.data(), local_master.size(), 0,
                                  reinterpret_cast<const sockaddr*>(&sll), sizeof(sll));
    ::close(raw);
    CHECK_EQ(sent, static_cast<ssize_t>(local_master.size()));
    REQUIRE(sent == static_cast<ssize_t>(local_master.size()));
    auto local_at_a = a.recv_frame(rx, 300);
    REQUIRE(local_at_a.has_value());
    CHECK_EQ(*local_at_a, local_master.size());
    CHECK_EQ(rx[14], static_cast<uint8_t>(0x22U));
}
#endif

int main() {
    return simucat::test::run_all_tests("test_transport_hardening");
}
