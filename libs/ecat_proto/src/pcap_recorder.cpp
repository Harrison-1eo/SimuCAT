#include "simucat/proto/pcap_recorder.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#include "simucat/proto/endian.hpp"

namespace simucat::proto {

namespace {

bool write_global_header(std::FILE* file) {
    std::array<uint8_t, 24> hdr{};
    write_u32_le(hdr.data() + 0, 0xA1B2C3D4U);  // magic_number
    write_u16_le(hdr.data() + 4, 2U);           // version_major
    write_u16_le(hdr.data() + 6, 4U);           // version_minor
    write_i32_le(hdr.data() + 8, 0);            // thiszone
    write_u32_le(hdr.data() + 12, 0U);          // sigfigs
    write_u32_le(hdr.data() + 16, static_cast<uint32_t>(PcapRecorder::kSnapLen));  // snaplen
    write_u32_le(hdr.data() + 20, 1U);          // network = LINKTYPE_ETHERNET
    return std::fwrite(hdr.data(), 1U, hdr.size(), file) == hdr.size();
}

}  // namespace

PcapRecorder::~PcapRecorder() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (atomic_) {
        (void)abort_locked();
    } else {
        (void)close_locked();
    }
}

bool PcapRecorder::open(const std::string& filepath, bool auto_flush) {
    // All public entry points use the secure atomic path.  `open` replaces an
    // existing regular file but never follows symlinks or writes through
    // special files; the old direct-ofstream writer was intentionally removed.
    return open_atomic(filepath, auto_flush, true, 0);
}

bool PcapRecorder::open_atomic(const std::string& filepath,
                               bool auto_flush,
                               bool overwrite,
                               uint64_t max_bytes) {
    std::lock_guard<std::mutex> lock(mutex_);
    (void)close_locked();
    error_.clear();
    if (filepath.empty()) {
        error_ = "empty PCAP output path";
        return false;
    }

    struct stat existing{};
    if (::lstat(filepath.c_str(), &existing) == 0) {
        if (!S_ISREG(existing.st_mode)) {
            error_ = "PCAP output path is not a regular file";
            return false;
        }
        if (!overwrite) {
            error_ = "PCAP output already exists (use --force to replace)";
            return false;
        }
    } else if (errno != ENOENT) {
        error_ = "cannot inspect PCAP output path: " + std::string(std::strerror(errno));
        return false;
    }

    std::string pattern = filepath + ".tmp.XXXXXX";
    std::vector<char> writable(pattern.begin(), pattern.end());
    writable.push_back('\0');
    const int fd = ::mkstemp(writable.data());
    if (fd < 0) {
        error_ = "cannot create temporary PCAP file: " + std::string(std::strerror(errno));
        return false;
    }
    (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
    std::FILE* file = ::fdopen(fd, "wb");
    if (!file) {
        error_ = "cannot open temporary PCAP stream: " + std::string(std::strerror(errno));
        ::close(fd);
        ::unlink(writable.data());
        return false;
    }

    file_ = file;
    auto_flush_ = auto_flush;
    atomic_ = true;
    overwrite_ = overwrite;
    final_path_ = filepath;
    temp_path_ = writable.data();
    max_bytes_ = max_bytes;
    packet_count_.store(0U, std::memory_order_relaxed);
    byte_count_.store(0U, std::memory_order_relaxed);
    last_timestamp_ns_ = 0;

    if (!write_global_header(file_)) {
        error_ = "cannot write PCAP global header";
        (void)close_locked();
        return false;
    }
    byte_count_.fetch_add(24U, std::memory_order_relaxed);
    if (auto_flush_ && std::fflush(file_) != 0) {
        error_ = "cannot flush PCAP global header";
        (void)close_locked();
        return false;
    }
    open_.store(true, std::memory_order_release);
    return true;
}

bool PcapRecorder::close_locked() noexcept {
    bool ok = error_.empty();
    if (file_) {
        if (std::fflush(file_) != 0 || std::ferror(file_) != 0) ok = false;
        if (std::fclose(file_) != 0) ok = false;
        file_ = nullptr;
    }
    open_.store(false, std::memory_order_release);

    if (atomic_) {
        const bool overwrite = overwrite_;
        const std::string final_path = final_path_;
        const std::string temp_path = temp_path_;
        atomic_ = false;
        overwrite_ = false;
        final_path_.clear();
        temp_path_.clear();
        if (!ok) {
            if (!temp_path.empty()) (void)::unlink(temp_path.c_str());
            if (error_.empty()) error_ = "PCAP write failed";
            return false;
        }
        if (overwrite) {
            if (::rename(temp_path.c_str(), final_path.c_str()) != 0) {
                error_ = "cannot publish PCAP: " + std::string(std::strerror(errno));
                (void)::unlink(temp_path.c_str());
                return false;
            }
        } else {
            if (::link(temp_path.c_str(), final_path.c_str()) != 0) {
                error_ = "cannot publish PCAP exclusively: " + std::string(std::strerror(errno));
                (void)::unlink(temp_path.c_str());
                return false;
            }
            (void)::unlink(temp_path.c_str());
        }
    }
    return ok;
}

bool PcapRecorder::close() {
    std::lock_guard<std::mutex> lock(mutex_);
    return close_locked();
}

bool PcapRecorder::abort_locked() noexcept {
    if (file_) {
        (void)std::fclose(file_);
        file_ = nullptr;
    }
    open_.store(false, std::memory_order_release);
    if (atomic_ && !temp_path_.empty()) (void)::unlink(temp_path_.c_str());
    atomic_ = false;
    overwrite_ = false;
    final_path_.clear();
    temp_path_.clear();
    return true;
}

bool PcapRecorder::abort() {
    std::lock_guard<std::mutex> lock(mutex_);
    return abort_locked();
}

std::string PcapRecorder::last_error() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return error_;
}

bool PcapRecorder::write_packet(uint64_t timestamp_ns, std::span<const uint8_t> frame) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!file_ || frame.empty()) {
        error_ = "PCAP recorder is not open";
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

    if (max_bytes_ != 0U &&
        byte_count_.load(std::memory_order_relaxed) + 16U + incl_size > max_bytes_) {
        error_ = "PCAP byte quota exceeded";
        return false;
    }

    std::array<uint8_t, 16> phdr{};
    write_u32_le(phdr.data() + 0, ts_sec);
    write_u32_le(phdr.data() + 4, ts_usec);
    write_u32_le(phdr.data() + 8, incl_len);
    write_u32_le(phdr.data() + 12, orig_len);

    if (std::fwrite(phdr.data(), 1U, phdr.size(), file_) != phdr.size() ||
        std::fwrite(frame.data(), 1U, incl_size, file_) != incl_size) {
        error_ = "PCAP write failed";
        return false;
    }

    packet_count_.fetch_add(1U, std::memory_order_relaxed);
    byte_count_.fetch_add(phdr.size() + incl_size, std::memory_order_relaxed);
    if (auto_flush_ && std::fflush(file_) != 0) {
        error_ = "PCAP flush failed";
        return false;
    }
    return true;
}

void PcapRecorder::flush() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (file_ && std::fflush(file_) != 0) {
        error_ = "PCAP flush failed";
    }
}

}  // namespace simucat::proto
