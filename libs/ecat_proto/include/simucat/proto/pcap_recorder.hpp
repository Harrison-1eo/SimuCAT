#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <mutex>
#include <span>
#include <string>

namespace simucat::proto {

// Native zero-dependency standard libpcap (.pcap) file writer.
// Produces LINKTYPE_ETHERNET (1) captures readable directly by Wireshark and tshark.
class PcapRecorder {
public:
    static constexpr std::size_t kSnapLen = 65535U;
    static constexpr uint64_t kDefaultMaxBytes = 256ULL * 1024ULL * 1024ULL;

    PcapRecorder() = default;
    ~PcapRecorder();

    PcapRecorder(const PcapRecorder&) = delete;
    PcapRecorder& operator=(const PcapRecorder&) = delete;

    // Opens/replaces filepath securely using the atomic writer below.
    bool open(const std::string& filepath, bool auto_flush = false);

    // Secure CLI writer: writes a private temporary file (O_EXCL, mode 0600)
    // and atomically publishes it on close().  Existing paths are rejected
    // unless overwrite is true; symlinks/FIFOs/directories are never followed.
    // A byte quota (0 = no quota) stops appending once the next complete packet
    // would not fit.  The recorder keeps returning true for those intentionally
    // dropped packets so a live event loop does not mistake a clean quota stop
    // for a disk error; callers can inspect quota_reached()/stop_reason().
    bool open_atomic(const std::string& filepath,
                     bool auto_flush = false,
                     bool overwrite = false,
                     uint64_t max_bytes = kDefaultMaxBytes);
    // Publishes the temporary file atomically (or flushes the legacy file).
    // A quota-stopped capture publishes its complete, valid prefix.  Returns
    // false only when publication did not happen and the destination is
    // untouched (a pre-publish write/finalize error).  After rename/link has
    // succeeded, close returns true even if the best-effort directory fsync
    // or temporary-file unlink subsequently fails; inspect last_warning().
    bool close();
    // Discards an atomic capture without publishing.  The destructor also
    // aborts an uncommitted atomic capture; a failed CLI run must not replace
    // an existing capture with a partial one.
    bool abort();

    [[nodiscard]] bool is_open() const noexcept { return open_.load(std::memory_order_acquire); }
    [[nodiscard]] std::string last_error() const;
    // Non-fatal post-publication conditions (for example a failed directory
    // fsync or leftover temporary file); empty when the publish was clean.
    // These are warnings only because close() has already returned true.
    [[nodiscard]] std::string last_warning() const;
    // Non-fatal clean stop reason (currently the byte quota); empty otherwise.
    [[nodiscard]] std::string stop_reason() const;
    [[nodiscard]] bool quota_reached() const noexcept {
        return quota_reached_.load(std::memory_order_acquire);
    }
    [[nodiscard]] uint64_t max_bytes() const noexcept { return max_bytes_; }

    // Appends one Ethernet frame with a nanosecond timestamp (converted to sec/usec).
    bool write_packet(uint64_t timestamp_ns, std::span<const uint8_t> frame);

    void flush();

    [[nodiscard]] uint64_t packet_count() const noexcept { return packet_count_.load(std::memory_order_relaxed); }
    [[nodiscard]] uint64_t byte_count() const noexcept { return byte_count_.load(std::memory_order_relaxed); }

private:
    bool close_locked();
    bool abort_locked() noexcept;
    mutable std::mutex mutex_;
    std::FILE* file_ = nullptr;
    bool auto_flush_ = false;
    bool atomic_ = false;
    bool overwrite_ = false;
    std::string final_path_;
    std::string temp_path_;
    std::string error_;
    std::string warning_;
    uint64_t max_bytes_ = 0;
    std::atomic<bool> open_{false};
    std::atomic<bool> quota_reached_{false};
    std::atomic<uint64_t> packet_count_{0};
    std::atomic<uint64_t> byte_count_{0};
    uint64_t last_timestamp_ns_ = 0;
};

}  // namespace simucat::proto
