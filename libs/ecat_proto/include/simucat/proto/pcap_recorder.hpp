#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <mutex>
#include <span>
#include <string>

namespace simucat::proto {

// Native zero-dependency standard libpcap (.pcap) file writer.
// Produces LINKTYPE_ETHERNET (1) captures readable directly by Wireshark and tshark.
class PcapRecorder {
public:
    static constexpr std::size_t kSnapLen = 65535U;

    PcapRecorder() = default;
    ~PcapRecorder();

    PcapRecorder(const PcapRecorder&) = delete;
    PcapRecorder& operator=(const PcapRecorder&) = delete;

    // Opens a new .pcap file and writes the 24-byte global header.
    bool open(const std::string& filepath, bool auto_flush = false);
    void close();

    [[nodiscard]] bool is_open() const noexcept { return open_.load(std::memory_order_acquire); }

    // Appends one Ethernet frame with a nanosecond timestamp (converted to sec/usec).
    bool write_packet(uint64_t timestamp_ns, std::span<const uint8_t> frame);

    void flush();

    [[nodiscard]] uint64_t packet_count() const noexcept { return packet_count_.load(std::memory_order_relaxed); }
    [[nodiscard]] uint64_t byte_count() const noexcept { return byte_count_.load(std::memory_order_relaxed); }

private:
    mutable std::mutex mutex_;
    std::ofstream file_;
    bool auto_flush_ = false;
    std::atomic<bool> open_{false};
    std::atomic<uint64_t> packet_count_{0};
    std::atomic<uint64_t> byte_count_{0};
    uint64_t last_timestamp_ns_ = 0;
};

}  // namespace simucat::proto
