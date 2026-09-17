#include "simucat/proto/pcap_recorder.hpp"

#include <algorithm>
#include <array>

#include "simucat/proto/endian.hpp"

namespace simucat::proto {

PcapRecorder::~PcapRecorder() {
    close();
}

bool PcapRecorder::open(const std::string& filepath, bool auto_flush) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (file_.is_open()) {
        file_.close();
        open_.store(false, std::memory_order_release);
    }
    file_.open(filepath, std::ios::binary | std::ios::trunc);
    if (!file_.is_open()) {
        return false;
    }
    auto_flush_ = auto_flush;
    packet_count_.store(0U, std::memory_order_relaxed);
    byte_count_.store(0U, std::memory_order_relaxed);
    last_timestamp_ns_ = 0;

    // Standard libpcap Global Header (24 bytes, little-endian microsecond format)
    std::array<uint8_t, 24> hdr{};
    write_u32_le(hdr.data() + 0, 0xA1B2C3D4U);  // magic_number
    write_u16_le(hdr.data() + 4, 2U);           // version_major
    write_u16_le(hdr.data() + 6, 4U);           // version_minor
    write_i32_le(hdr.data() + 8, 0);            // thiszone
    write_u32_le(hdr.data() + 12, 0U);          // sigfigs
    write_u32_le(hdr.data() + 16, static_cast<uint32_t>(kSnapLen));  // snaplen
    write_u32_le(hdr.data() + 20, 1U);          // network = LINKTYPE_ETHERNET

    file_.write(reinterpret_cast<const char*>(hdr.data()), static_cast<std::streamsize>(hdr.size()));
    if (!file_.good()) {
        file_.close();
        return false;
    }
    byte_count_.fetch_add(hdr.size(), std::memory_order_relaxed);
    open_.store(true, std::memory_order_release);
    if (auto_flush_) {
        file_.flush();
    }
    return true;
}

void PcapRecorder::close() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (file_.is_open()) {
        file_.flush();
        file_.close();
    }
    open_.store(false, std::memory_order_release);
}

bool PcapRecorder::write_packet(uint64_t timestamp_ns, std::span<const uint8_t> frame) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!file_.is_open() || frame.empty()) {
        return false;
    }
    if (timestamp_ns < last_timestamp_ns_) {
        timestamp_ns = last_timestamp_ns_;
    }
    last_timestamp_ns_ = timestamp_ns;

    const uint32_t ts_sec = static_cast<uint32_t>(timestamp_ns / 1'000'000'000ULL);
    const uint32_t ts_usec = static_cast<uint32_t>((timestamp_ns % 1'000'000'000ULL) / 1'000ULL);
    const std::size_t incl_size = std::min(frame.size(), kSnapLen);
    const uint32_t incl_len = static_cast<uint32_t>(incl_size);
    const uint32_t orig_len = static_cast<uint32_t>(std::min<std::size_t>(frame.size(), 0xFFFFFFFFULL));

    std::array<uint8_t, 16> phdr{};
    write_u32_le(phdr.data() + 0, ts_sec);
    write_u32_le(phdr.data() + 4, ts_usec);
    write_u32_le(phdr.data() + 8, incl_len);
    write_u32_le(phdr.data() + 12, orig_len);

    file_.write(reinterpret_cast<const char*>(phdr.data()), static_cast<std::streamsize>(phdr.size()));
    file_.write(reinterpret_cast<const char*>(frame.data()), static_cast<std::streamsize>(incl_size));
    if (!file_.good()) {
        return false;
    }

    packet_count_.fetch_add(1U, std::memory_order_relaxed);
    byte_count_.fetch_add(phdr.size() + incl_size, std::memory_order_relaxed);
    if (auto_flush_) {
        file_.flush();
    }
    return true;
}

void PcapRecorder::flush() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (file_.is_open()) {
        file_.flush();
    }
}

}  // namespace simucat::proto
