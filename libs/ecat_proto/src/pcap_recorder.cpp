#include "simucat/proto/pcap_recorder.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <new>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#include "simucat/proto/endian.hpp"

namespace simucat::proto {

namespace {

#ifndef O_DIRECTORY
#define O_DIRECTORY 0
#endif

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

std::string parent_directory(const std::string& path) {
    const std::size_t slash = path.find_last_of('/');
    if (slash == std::string::npos) return ".";
    if (slash == 0U) return "/";
    return path.substr(0U, slash);
}

std::string short_temp_template(const std::string& final_path, const char* tag) {
    const std::string dir = parent_directory(final_path);
    if (dir == "/") return "/" + std::string(tag) + ".XXXXXX";
    return dir + "/" + tag + ".XXXXXX";
}

// Return 0, or an errno value.  Directory fsync makes the rename/link durable
// after the payload itself has been fsynced.
int sync_parent_directory(const std::string& path, std::string& detail) {
    const std::string dir = parent_directory(path);
    int fd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        detail = "cannot open parent directory: " + std::string(std::strerror(errno));
        return errno;
    }
    int rc = ::fsync(fd);
    const int sync_errno = errno;
    const int close_rc = ::close(fd);
    if (rc != 0) {
#ifndef __linux__
        // Some filesystems on macOS do not support directory fsync.
        if (sync_errno == EINVAL || sync_errno == ENOTSUP) return 0;
#endif
        detail = "cannot fsync parent directory: " + std::string(std::strerror(sync_errno));
        return sync_errno;
    }
    if (close_rc != 0) {
        detail = "cannot close parent directory: " + std::string(std::strerror(errno));
        return errno;
    }
    return 0;
}

enum class PostPublishFault { None, FsyncParent, UnlinkTemp, ThrowAfterFclose };

// Deterministic test-only seam read by the recorder unit tests; the release
// CLI never sets it.  The fsync-parent and unlink-temp values only populate
// last_warning() after a successful publication and can never turn close()
// into false or remove the destination.  throw-after-fclose models an
// allocation failure after fclose so the cleanup/exception path stays tested;
// the variable is deliberately named TEST_ONLY to keep it out of product
// configuration.
PostPublishFault injected_post_publish_fault() noexcept {
    const char* value = std::getenv("SIMUCAT_TEST_ONLY_PCAP_POST_PUBLISH_FAULT");
    if (value == nullptr) return PostPublishFault::None;
    if (std::strcmp(value, "fsync-parent") == 0) return PostPublishFault::FsyncParent;
    if (std::strcmp(value, "unlink-temp") == 0) return PostPublishFault::UnlinkTemp;
    if (std::strcmp(value, "throw-after-fclose") == 0) {
        return PostPublishFault::ThrowAfterFclose;
    }
    return PostPublishFault::None;
}

}  // namespace

PcapRecorder::~PcapRecorder() {
    try {
        std::lock_guard<std::mutex> lock(mutex_);
        if (atomic_) {
            (void)abort_locked();
        } else {
            (void)close_locked();
        }
    } catch (...) {
        // close_locked() releases file_ into a local (already closed) before
        // any string operation can throw.  Be defensive if an earlier stage
        // throws, but never fclose a pointer that close_locked already
        // consumed; that used to be a double-fclose UB.
        if (file_) {
            std::FILE* file = file_;
            file_ = nullptr;
            (void)std::fclose(file);
        }
        // If an exception escaped before publication, discard the private
        // temporary file rather than leaking it.
        if (atomic_ && !temp_path_.empty()) {
            const int saved_errno = errno;
            (void)::unlink(temp_path_.c_str());
            errno = saved_errno;
        }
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
    if (!close_locked()) {
        // Do not silently discard the previous capture's publication error.
        return false;
    }
    error_.clear();
    warning_.clear();
    quota_reached_.store(false, std::memory_order_release);
    if (filepath.empty()) {
        error_ = "empty PCAP output path";
        return false;
    }
    if (max_bytes != 0U && max_bytes < 24U) {
        error_ = "PCAP byte quota is smaller than the 24-byte global header";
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

    // Keep the temporary basename short and in the target directory, so a
    // legal 255-byte final basename never turns into an overlong temp name.
    std::string pattern = short_temp_template(filepath, ".simucat-pcap-");
    std::vector<char> writable(pattern.begin(), pattern.end());
    writable.push_back('\0');
    const int fd = ::mkstemp(writable.data());
    if (fd < 0) {
        error_ = "cannot create temporary PCAP file: " + std::string(std::strerror(errno));
        return false;
    }
    (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
    if (::fchmod(fd, 0600) != 0) {
        error_ = "cannot secure temporary PCAP file: " + std::string(std::strerror(errno));
        (void)::close(fd);
        (void)::unlink(writable.data());
        return false;
    }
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
        (void)abort_locked();
        return false;
    }
    byte_count_.fetch_add(24U, std::memory_order_relaxed);
    if (auto_flush_ && std::fflush(file_) != 0) {
        error_ = "cannot flush PCAP global header";
        (void)abort_locked();
        return false;
    }
    open_.store(true, std::memory_order_release);
    return true;
}

bool PcapRecorder::close_locked() {
    bool ok = error_.empty();
    const PostPublishFault injected = injected_post_publish_fault();

    // Consume the stream pointer before any operation that can throw.  All
    // error text is assigned after fclose, so an allocation failure can never
    // leave file_ pointing at an already-closed FILE.
    std::FILE* file = file_;
    file_ = nullptr;
    if (file) {
        int failure_stage = 0;  // 1=fflush, 2=ferror, 3=fsync, 4=fclose
        int failure_errno = 0;
        if (std::fflush(file) != 0) {
            ok = false;
            if (failure_stage == 0) {
                failure_stage = 1;
                failure_errno = errno != 0 ? errno : EIO;
            }
        }
        if (std::ferror(file) != 0) {
            ok = false;
            if (failure_stage == 0) failure_stage = 2;
        }
        if (ok) {
            const int fd = ::fileno(file);
            if (fd < 0 || ::fsync(fd) != 0) {
                ok = false;
                if (failure_stage == 0) {
                    failure_stage = 3;
                    failure_errno = errno != 0 ? errno : EIO;
                }
            }
        }
        if (std::fclose(file) != 0) {
            ok = false;
            if (failure_stage == 0) {
                failure_stage = 4;
                failure_errno = errno != 0 ? errno : EIO;
            }
        }
        open_.store(false, std::memory_order_release);
        if (injected == PostPublishFault::ThrowAfterFclose) {
            // Regression seam for allocation failures that used to escape
            // after fclose with file_ still pointing at the closed stream.
            throw std::bad_alloc{};
        }
        if (!ok && error_.empty()) {
            switch (failure_stage) {
                case 1:
                    error_ = "PCAP flush failed";
                    break;
                case 2:
                    error_ = "PCAP stream error";
                    break;
                case 3:
                    error_ = "PCAP fsync failed: " + std::string(std::strerror(failure_errno));
                    break;
                case 4:
                    error_ = "PCAP close failed";
                    break;
                default:
                    error_ = "PCAP write failed";
                    break;
            }
        }
    } else {
        open_.store(false, std::memory_order_release);
    }

    if (!atomic_) return ok;

    const bool overwrite = overwrite_;
    std::string final_path = final_path_;
    std::string temp_path = temp_path_;
    if (!ok) {
        if (!temp_path.empty()) (void)::unlink(temp_path.c_str());
        atomic_ = false;
        overwrite_ = false;
        final_path_.clear();
        temp_path_.clear();
        if (error_.empty()) error_ = "PCAP write failed";
        return false;  // destination was never touched
    }

    if (overwrite) {
        if (::rename(temp_path.c_str(), final_path.c_str()) != 0) {
            const int publish_errno = errno;
            (void)::unlink(temp_path.c_str());
            atomic_ = false;
            overwrite_ = false;
            final_path_.clear();
            temp_path_.clear();
            error_ = "cannot publish PCAP: " + std::string(std::strerror(publish_errno));
            return false;
        }
    } else {
        if (::link(temp_path.c_str(), final_path.c_str()) != 0) {
            const int publish_errno = errno;
            (void)::unlink(temp_path.c_str());
            atomic_ = false;
            overwrite_ = false;
            final_path_.clear();
            temp_path_.clear();
            error_ = "cannot publish PCAP exclusively: " + std::string(std::strerror(publish_errno));
            return false;
        }
    }

    // From this point onward the destination is published.  Nothing below may
    // turn close() into false: durability and temp-cleanup problems are
    // reported as warnings so callers do not retry/abort a published capture.
    const auto record_warning = [this](std::string message) {
        if (warning_.empty()) {
            warning_ = std::move(message);
        } else {
            warning_ += "; ";
            warning_ += message;
        }
    };

    if (!overwrite) {
        if (injected == PostPublishFault::UnlinkTemp) {
            record_warning("PCAP published but temporary file cleanup was injected to fail");
        } else if (::unlink(temp_path.c_str()) != 0 && errno != ENOENT) {
            const int cleanup_errno = errno;
            record_warning("PCAP published but temporary file cleanup failed: " +
                           std::string(std::strerror(cleanup_errno)));
        }
    }
    if (injected == PostPublishFault::FsyncParent) {
        record_warning("PCAP published but directory fsync was injected to fail");
    } else {
        std::string sync_detail;
        if (sync_parent_directory(final_path, sync_detail) != 0) {
            record_warning("PCAP published but directory fsync failed: " + sync_detail);
        }
    }

    atomic_ = false;
    overwrite_ = false;
    final_path_.clear();
    temp_path_.clear();
    return true;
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
    warning_.clear();
    quota_reached_.store(false, std::memory_order_release);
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

std::string PcapRecorder::last_warning() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return warning_;
}

std::string PcapRecorder::stop_reason() const {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!error_.empty()) return error_;
    if (quota_reached_.load(std::memory_order_acquire)) {
        return "PCAP byte quota reached (" + std::to_string(max_bytes_) +
               " bytes); recording stopped; saved prefix is valid";
    }
    return {};
}

bool PcapRecorder::write_packet(uint64_t timestamp_ns, std::span<const uint8_t> frame) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!file_) {
        error_ = "PCAP recorder is not open";
        return false;
    }
    // An empty caller-provided frame is an argument error, not a fatal file
    // error: returning false must not poison a valid capture's pending close.
    if (frame.empty()) return false;
    if (quota_reached_.load(std::memory_order_acquire)) return true;
    if (timestamp_ns < last_timestamp_ns_) {
        timestamp_ns = last_timestamp_ns_;
    }

    const uint32_t ts_sec = static_cast<uint32_t>(timestamp_ns / 1'000'000'000ULL);
    const uint32_t ts_usec = static_cast<uint32_t>((timestamp_ns % 1'000'000'000ULL) / 1'000ULL);
    const std::size_t incl_size = std::min(frame.size(), kSnapLen);
    const uint32_t incl_len = static_cast<uint32_t>(incl_size);
    const uint32_t orig_len = static_cast<uint32_t>(std::min<std::size_t>(frame.size(), 0xFFFFFFFFULL));
    const uint64_t packet_bytes = 16U + static_cast<uint64_t>(incl_size);
    const uint64_t used = byte_count_.load(std::memory_order_relaxed);
    if (max_bytes_ != 0U &&
        (used > max_bytes_ || packet_bytes > max_bytes_ - used)) {
        quota_reached_.store(true, std::memory_order_release);
        return true;  // intentional clean stop, not a storage error
    }
    last_timestamp_ns_ = timestamp_ns;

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
    const uint64_t new_used =
        byte_count_.fetch_add(packet_bytes, std::memory_order_relaxed) + packet_bytes;
    if (max_bytes_ != 0U && new_used >= max_bytes_) {
        // Exact-boundary fill is already a quota stop; there is no room for a
        // subsequent packet even if the caller never attempts one.
        quota_reached_.store(true, std::memory_order_release);
    }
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
