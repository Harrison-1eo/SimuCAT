#include "simucat/sim/esc_core.hpp"

#include <algorithm>
#include <cmath>
#include <cstring>

#include "simucat/proto/endian.hpp"
#include "simucat/sii/sii_compiler.hpp"

namespace simucat::sim {

namespace {

bool ranges_overlap(uint64_t a_start, uint64_t a_len, uint64_t b_start, uint64_t b_len) noexcept {
    if (a_len == 0U || b_len == 0U) return false;
    return a_start < (b_start + b_len) && b_start < (a_start + a_len);
}

constexpr uint64_t kProcessRamStart = 0x1000ULL;
constexpr uint64_t kProcessRamEnd = 0x5000ULL;
// 0x0440:0x0441 is the 16-bit PD watchdog status register.  Only bit 0 is
// defined (PD watchdog OK); bits 15..1 are reserved and must read as zero.
// PDI watchdog status lives in DL Status 0x0110 bit 1.
constexpr uint8_t kWdogStatusPdOk = 0x01U;

bool sm_range_valid(const SyncManagerConfig& sm) noexcept {
    const uint64_t start = sm.start_addr;
    const uint64_t end = start + sm.length;
    return start >= kProcessRamStart && end <= kProcessRamEnd && end >= start;
}

uint16_t validate_sync_managers(const std::array<SyncManagerConfig, EscCore::kMaxSm>& sms,
                                bool require_mailboxes,
                                bool require_process_data) noexcept {
    if (require_mailboxes) {
        const auto valid_mailbox = [](const SyncManagerConfig& sm, bool ecat_write) {
            // CoE SDO Info responses (for example a ListType-0 reply) need
            // 24 bytes including the 6-byte mailbox header.  Keep the default
            // mailbox contract conservative so no generated reply is silently
            // rejected by push_mailbox_tx().
            const unsigned direction = sm.control & 0x0CU;
           const bool direction_ok = direction == (ecat_write ? 0x04U : 0x00U);
           return sm.enabled() && sm.is_mailbox() && sm.length >= 24U &&
                   direction_ok && sm_range_valid(sm);
        };
        // ETG mailbox configuration errors have priority over generic SM
        // configuration errors.  This includes a mailbox SM out of DPRAM range
        // or overlapping SM0/SM1 or a process SM.
        if (!valid_mailbox(sms[0], true)) return al_status::kInvalidMailboxConfig;
        if (!valid_mailbox(sms[1], false)) return al_status::kInvalidMailboxConfig;
        for (std::size_t mbox = 0; mbox < 2U; ++mbox) {
            for (std::size_t j = 0; j < sms.size(); ++j) {
                if (j == mbox || !sms[j].enabled()) continue;
                if (ranges_overlap(sms[mbox].start_addr, sms[mbox].length,
                                   sms[j].start_addr, sms[j].length)) {
                    return al_status::kInvalidMailboxConfig;
                }
            }
        }
    }

    // Any remaining enabled SM has to live in the process-data RAM, and
    // cannot alias another enabled SM.  Register/DPRAM aliasing silently
    // corrupts control registers or mailbox buffers on a real ET1100.
    for (std::size_t i = 0; i < sms.size(); ++i) {
        if (require_mailboxes && i < 2U) continue;  // validated above
        if (!sms[i].enabled()) continue;
        // Reserved operation modes and directions must not pass as ordinary
        // process-data SyncManagers.  Only mailbox mode (10b) or normal mode
        // (00b), and direction 00b/01b are defined by ET1100.
        const unsigned mode = sms[i].control & 0x03U;
        const unsigned direction = sms[i].control & 0x0CU;
        if ((mode != 0x00U && mode != 0x02U) ||
            (direction != 0x00U && direction != 0x04U)) {
            return al_status::kInvalidSmConfig;
        }
        if (!sm_range_valid(sms[i])) return al_status::kInvalidSmConfig;
        for (std::size_t j = 0; j < i; ++j) {
            if (require_mailboxes && j < 2U) continue;
            if (sms[j].enabled() &&
                ranges_overlap(sms[i].start_addr, sms[i].length,
                               sms[j].start_addr, sms[j].length)) {
                return al_status::kInvalidSmConfig;
            }
        }
    }

    if (require_process_data) {
        const auto valid_process = [](const SyncManagerConfig& sm, bool ecat_write) {
            const unsigned direction = sm.control & 0x0CU;
            const bool direction_ok = direction == (ecat_write ? 0x04U : 0x00U);
            return sm.enabled() && (sm.control & 0x03U) == 0x00U && sm.length >= 2U &&
                   direction_ok && sm_range_valid(sm);
        };
        if (!valid_process(sms[2], true)) return al_status::kInvalidOutputConfig;
        if (!valid_process(sms[3], false)) return al_status::kInvalidInputConfig;
    }
    return al_status::kNoError;
}

struct FmmuSpan {
    uint64_t logical_begin = 0;
    uint64_t logical_end = 0;  // exclusive
    uint64_t physical_begin = 0;
    uint64_t physical_end = 0;  // exclusive
};

bool fmmu_span(const FmmuEntry& f, FmmuSpan& out) noexcept {
    if ((f.activate & 0x01U) == 0U) return true;
    if (f.length == 0U || (f.activate & 0xFEU) != 0U) return false;
    if (f.logical_start_bit > 7U || f.logical_stop_bit > 7U ||
        f.physical_start_bit > 7U) {
        return false;
    }
    if ((f.type & 0xFCU) != 0U) return false;

    const int64_t bit_count =
        static_cast<int64_t>(f.length - 1U) * 8 +
        static_cast<int64_t>(f.logical_stop_bit) -
        static_cast<int64_t>(f.logical_start_bit) + 1;
    if (bit_count <= 0) return false;

    const uint64_t logical_begin = static_cast<uint64_t>(f.logical_start_addr) * 8ULL +
                                   f.logical_start_bit;
    const uint64_t logical_end = logical_begin + static_cast<uint64_t>(bit_count);
    // Logical address space is 32-bit; do not wrap past its end.
    if (logical_end > (1ULL << 35)) return false;

    const uint64_t physical_begin =
        static_cast<uint64_t>(f.physical_start_addr) * 8ULL + f.physical_start_bit;
    const uint64_t physical_end = physical_begin + static_cast<uint64_t>(bit_count);
    // Process data is only valid in the 16 KiB DPRAM window.  Mapping the
    // register space would bypass every register side-effect/read-only guard.
    if (physical_begin < kProcessRamStart * 8ULL || physical_end > kProcessRamEnd * 8ULL) {
        return false;
    }
    out = {logical_begin, logical_end, physical_begin, physical_end};
    return true;
}

uint16_t fmmu_error_code(const FmmuEntry& f) noexcept {
    // Output mappings (write capable) report 0x001D; input mappings
    // (read-only) report 0x001E.  A type with neither direction set is an
    // invalid SyncManager/FMMU type (0x001C).
    if ((f.type & 0x02U) != 0U) return al_status::kInvalidOutputConfig;
    if ((f.type & 0x01U) != 0U) return al_status::kInvalidInputConfig;
    return al_status::kInvalidSmTypes;
}

uint16_t validate_fmmus(const std::array<FmmuEntry, EscCore::kMaxFmmu>& fmmus) noexcept {
    std::array<FmmuSpan, EscCore::kMaxFmmu> spans{};
    for (std::size_t i = 0; i < fmmus.size(); ++i) {
        if ((fmmus[i].activate & 0x01U) == 0U) continue;
        if (!fmmu_span(fmmus[i], spans[i])) return fmmu_error_code(fmmus[i]);
    }
    // ET1100 explicitly allows multiple FMMUs to point at the same physical
    // memory and allows logical overlap.  For a read or write access the
    // lowest-numbered matching FMMU of that direction wins; process_logical()
    // implements that selection.  Overlap is therefore not an AL error.
    return al_status::kNoError;
}

bool is_ecat_readonly_reg(uint16_t addr) noexcept {
    // ESC info (0x0000..0x000F), Station Alias (0x0012..0x0013),
    // DL Status (0x0110..0x0111), AL Status/Code (0x0130..0x0135),
    // Watchdog Status is a read-only 16-bit register at 0x0440..0x0441.
    // Counters are 0x0442 (PD) and 0x0443 (PDI), both write-to-clear.
    // DC RO regs (0x0900..0x091F, 0x092C..0x092F, 0x0984, 0x098E..0x098F,
    // 0x0998..0x099F Next SYNC1 Pulse)
    if (addr <= 0x000FU ||
        (addr >= 0x0012U && addr <= 0x0013U) ||
        (addr >= 0x0110U && addr <= 0x0111U) ||
        (addr >= 0x0130U && addr <= 0x0135U) ||
        (addr >= 0x0440U && addr <= 0x0441U) ||
        (addr >= 0x0900U && addr <= 0x091FU) ||
        (addr >= 0x092CU && addr <= 0x092FU) ||
        addr == 0x0984U ||
        (addr >= 0x098EU && addr <= 0x098FU) ||
        (addr >= 0x0998U && addr <= 0x099FU)) {
        return true;
    }
    // Protect SM Status (+5) and SM PDI Control (+7) in 0x0800..0x083F
    if (addr >= 0x0800U && addr <= 0x083FU) {
        const uint16_t sub = static_cast<uint16_t>((addr - 0x0800U) % 8U);
        if (sub == 5U || sub == 7U) return true;
    }
    return false;
}

bool is_valid_al_state(uint8_t raw) noexcept {
    return raw == static_cast<uint8_t>(AlState::Init) ||
           raw == static_cast<uint8_t>(AlState::PreOp) ||
           raw == static_cast<uint8_t>(AlState::Boot) ||
           raw == static_cast<uint8_t>(AlState::SafeOp) ||
           raw == static_cast<uint8_t>(AlState::Op);
}

bool is_valid_esm_transition(AlState from, AlState to) noexcept {
    if (to == from) return true;
    if (to == AlState::Init) return true;  // Any state -> INIT is always allowed
    switch (from) {
        case AlState::Init:
            return to == AlState::PreOp || to == AlState::Boot;
        case AlState::Boot:
            return to == AlState::Init;
        case AlState::PreOp:
            return to == AlState::SafeOp;
        case AlState::SafeOp:
            return to == AlState::PreOp || to == AlState::Op;
        case AlState::Op:
            // ETG.1000.6 Table 17: OP -> SAFEOP (OS), OP -> PREOP (OP), OP -> INIT (OI)
            return to == AlState::SafeOp || to == AlState::PreOp;
    }
    return false;
}

}  // namespace

EscCore::EscCore() {
    mem_.fill(0U);

    // ET1100 Hardware Info Registers (0x0000..0x000F)
    mem_[0x0000] = 0x04U;  // Type: ET1100 / Beckhoff IP Core
    mem_[0x0001] = 0x02U;  // Revision
    proto::write_u16_le(&mem_[0x0002], 0x0000U);  // Build
    mem_[0x0004] = static_cast<uint8_t>(kMaxFmmu);  // 8 FMMUs
    mem_[0x0005] = static_cast<uint8_t>(kMaxSm);    // 8 SyncManagers
    mem_[0x0006] = 16U;                             // 16 KB Process Data RAM (0x1000..0x4FFF)
    mem_[0x0007] = 0x0FU;                           // Port 0=MII (11), Port 1=MII (11), Port 2/3=NC
    // Features: Bit0=0 (bit FMMU supported), Bit2=1 (DC), Bit3=1 (DC 64-bit),
    //           Bit6=1 (Enhanced Link MII), Bit8=1 (Enhanced Sync Activation)
    proto::write_u16_le(&mem_[0x0008], 0x014CU);

    // Watchdog defaults (ET1100 power-on values)
    proto::write_u16_le(&mem_[0x0400], 2498U);  // ~100 us tick (25MHz / 2500)
    proto::write_u16_le(&mem_[0x0410], 1000U);  // 100 ms PDI watchdog
    proto::write_u16_le(&mem_[0x0420], 1000U);  // 100 ms Process Data watchdog
    mem_[0x0440] = 0x01U;  // 16-bit PD watchdog status: bit0 OK, 0x0441 reserved

    // SII EEPROM Controller defaults: bit 6 (0x0040) = 8-byte read capability
    proto::write_u16_le(&mem_[0x0502], 0x0040U);

    // DC Speed Counter defaults
    proto::write_u16_le(&mem_[0x0930], 0x1000U);
    mem_[0x0934] = 4U;
    mem_[0x0935] = 12U;

    update_dl_status_reg();
    update_al_status_regs();
}

bool EscCore::set_clock_drift_ppm(double ppm) {
    if (!std::isfinite(ppm) || ppm < -10000.0 || ppm > 10000.0) return false;
    if (ppm == clock_drift_ppm_) return true;
    if (has_clock_anchor_) {
        // Freeze the local time accumulated under the old rate and start a new
        // segment at the last bus timestamp.  Earlier bus timestamps (for
        // example a same-virtual-time next frame whose root arrival is just
        // below the previous return latch) still resolve through the old
        // segment instead of falling back to raw bus time.
        clock_anchor_bus_ns_ = last_bus_time_ns_;
        clock_anchor_local_ns_ = dc_.local_time_ns;
        drift_accum_ns_ = 0.0;
        ClockSegment seg{last_bus_time_ns_, dc_.local_time_ns, ppm};
        if (!clock_segments_.empty() &&
            clock_segments_.back().bus_begin_ns == last_bus_time_ns_) {
            clock_segments_.back() = seg;
        } else {
            clock_segments_.push_back(seg);
            if (clock_segments_.size() > kMaxClockSegments) {
                clock_segments_.erase(clock_segments_.begin());
            }
        }
    }
    clock_drift_ppm_ = ppm;
    return true;
}

bool EscCore::apply_sii_configuration() {
    const auto summary = sii::SiiCompiler::parse(sii_image_);
    if (!summary.valid || sii_image_.size() < 16U) {
        sii_apply_ok_ = false;
        return false;
    }
    if (summary.sync_managers.size() > kMaxSm) {
        sii_apply_ok_ = false;
        return false;
    }

    // Validate the complete candidate before touching live registers, so a
    // failed Reload can never leave a half-applied SyncManager layout.
    std::array<SyncManagerConfig, kMaxSm> candidate{};
    for (std::size_t i = 0; i < summary.sync_managers.size(); ++i) {
        const auto& sm = summary.sync_managers[i];
        candidate[i].start_addr = sm.start_address;
        candidate[i].length = sm.default_size;
        candidate[i].control = sm.control_byte;
        candidate[i].activate = sm.enable;
    }
    if (validate_sync_managers(candidate, true, false) != al_status::kNoError) {
        sii_apply_ok_ = false;
        return false;
    }

    // Load configured station alias from SII Word 0x0004 (byte offset 8).
    proto::write_u16_le(&mem_[0x0012], proto::read_u16_le(&sii_image_[8]));
    // Initialize default SyncManagers from the SyncM category. Clear unused
    // channels as well: a Reload must not leave stale SM4..SM7 configuration.
    for (std::size_t i = 0; i < kMaxSm; ++i) {
        const std::size_t base = 0x0800U + i * 8U;
        proto::write_u16_le(&mem_[base + 0], candidate[i].start_addr);
        proto::write_u16_le(&mem_[base + 2], candidate[i].length);
        mem_[base + 4] = candidate[i].control;
        mem_[base + 5] = 0U;
        mem_[base + 6] = candidate[i].activate;
        mem_[base + 7] = 0U;
    }
    sii_apply_ok_ = true;
    return true;
}

bool EscCore::load_sii_image(std::vector<uint8_t> image) {
    sii_image_ = std::move(image);
    // Bit 7 (0x0080) of 0x0502 indicates 2-byte EEPROM word addressing (>16 Kbit / >2048 bytes)
    const uint16_t sii_ctrl = static_cast<uint16_t>(
        0x0040U | ((sii_image_.size() > 2048U) ? 0x0080U : 0x0000U));
    proto::write_u16_le(&mem_[0x0502], sii_ctrl);
    const bool applied = apply_sii_configuration();
    sii_apply_ok_ = applied;
    return applied;
}

void EscCore::begin_frame() {
    in_frame_ = true;
    dc_latch_requested_ = false;
    pd_rx_pending_ = false;
    pd_rx_pending_freerun_ = false;
    // ET1100 Table 65: SII Write Enable is automatically cleared at the next
    // SOF.  Keeping it across frames allowed a later half-write to reuse an
    // old write-enable grant.
    mem_[0x0502] = static_cast<uint8_t>(mem_[0x0502] & ~0x01U);
    const auto sm2 = read_sm(2);
    const bool valid = sm2.enabled() && !sm2.is_mailbox() &&
                       static_cast<std::size_t>(sm2.start_addr) + sm2.length <= kMemorySize;
    sm2_frame_coverage_.assign(valid ? static_cast<std::size_t>(sm2.length) : 0U, 0U);
}

void EscCore::end_frame() {
    if (!in_frame_) return;
    in_frame_ = false;
    if (!pd_rx_pending_) return;
    pd_rx_pending_ = false;
    pd_rx_event_was_freerun_ = pd_rx_pending_freerun_;
    pd_rx_pending_freerun_ = false;
    if (on_pd_rx_) {
        on_pd_rx_(sm2_rx_pdo());
    }
}

void EscCore::set_port_link(uint8_t port, bool link_up) noexcept {
    if (port < 4U) {
        port_links_[port] = link_up;
        // Dynamically mark port implemented (MII = 0b11) in 0x0007 Port Descriptor if connected
        if (link_up) {
            mem_[0x0007] = static_cast<uint8_t>(mem_[0x0007] | (0x03U << (port * 2U)));
        }
        update_dl_status_reg();
    }
}

bool EscCore::port_link(uint8_t port) const noexcept {
    return (port < 4U) ? port_links_[port] : false;
}

void EscCore::update_dl_status_reg() noexcept {
    // Bit 0: PDI operational (1), Bit 1: PDI Watchdog OK (0 after PDI watchdog
    // expiry), Bit 2: Enhanced Link (1).  PDI watchdog state is NOT in 0x0440.
    uint16_t st = static_cast<uint16_t>(0x0005U |
                                        (pdi_wdog_expired_ ? 0U : 0x0002U));
    for (uint8_t p = 0; p < 4U; ++p) {
        if (port_links_[p]) {
            st = static_cast<uint16_t>(st | (1U << (4U + p)));        // Physical link on Port p
            st = static_cast<uint16_t>(st | (1U << (9U + 2U * p)));   // Communication on Port p
        } else {
            st = static_cast<uint16_t>(st | (1U << (8U + 2U * p)));   // Loop closed on Port p
        }
    }
    proto::write_u16_le(&mem_[0x0110], st);
}

void EscCore::update_al_status_regs() noexcept {
    uint16_t st = static_cast<uint16_t>(al_state_);
    if (al_error_) {
        st = static_cast<uint16_t>(st | kAlErrorFlag);
    }
    proto::write_u16_le(&mem_[0x0130], st);
    proto::write_u16_le(&mem_[0x0134], al_status_code_);
}

bool EscCore::set_dc_sync0_cycle_time_ns(uint32_t cycle_time_ns) {
    if (cycle_time_ns == 0U) return false;
    proto::write_u32_le(&mem_[0x09A0], cycle_time_ns);
    dc_.sync0_cycle_time_ns = cycle_time_ns;
    restart_dc_sync0_schedule();
    if (dc_.sync0_active()) dc_.sync0_first_pulse_pending = true;
    if (dc_.sync1_active() && dc_.sync1_count == 0U) {
        dc_.sync1_first_pulse_pending = true;
    }
    update_dc_system_time_regs();
    return true;
}

uint64_t EscCore::next_sync1_pulse_ns() const noexcept {
    if (!dc_.sync1_active() || !dc_.sync0_armed) return 0U;
    if (!pending_sync1_pulses_.empty()) return pending_sync1_pulses_.front();
    return dc_.next_sync0_time_ns + dc_.sync1_delay_ns;
}

void EscCore::update_dc_system_time_regs() noexcept {
    proto::write_u64_le(&mem_[0x0910], dc_.system_time_ns());
    proto::write_u64_le(&mem_[0x0918], dc_.rx_time_epu);
    for (std::size_t p = 0; p < 4U; ++p) {
        proto::write_u32_le(&mem_[0x0900U + p * 4U], dc_.rx_time_port[p]);
    }
    // 0x092C System Time Difference: ET1100 sign-magnitude
    // bit 31 = 1 when local_sys < expected_ref (last_system_time_diff_ns > 0), 0 when local_sys >= expected_ref
    uint32_t diff_reg = 0;
    if (dc_.last_system_time_diff_ns > 0) {
        const uint32_t mag = static_cast<uint32_t>(
            std::min<int64_t>(0x7FFFFFFFLL, static_cast<int64_t>(dc_.last_system_time_diff_ns)));
        diff_reg = mag | 0x80000000U;
    } else {
        const uint32_t mag = static_cast<uint32_t>(
            std::min<int64_t>(0x7FFFFFFFLL, -static_cast<int64_t>(dc_.last_system_time_diff_ns)));
        diff_reg = mag;
    }
    proto::write_u32_le(&mem_[0x092C], diff_reg);

    // 0x0984 Activation Status.  bit0 is "First SYNC0 pulse is pending", not
    // "SYNC0 is enabled"; it clears once the first pulse has been generated.
    uint8_t act_st = 0;
    if (dc_.sync0_active() && dc_.sync0_first_pulse_pending) act_st |= 0x01U;
    if (!dc_.sync1_active()) {
        dc_.sync1_first_pulse_pending = false;
        pending_sync1_pulses_.clear();
    }
    // 0x0984 bit1: First SYNC1 pulse pending (only while SYNC1 is active;
    // cleared after the first pulse).
    if (dc_.sync1_active() && dc_.sync1_first_pulse_pending) act_st |= 0x02U;
    mem_[0x0984] = act_st;
    // 0x0990 readback is the NEXT SYNC0 pulse time (ET1100 Table 114), not
    // the last written Start Time.  Keep the programmed start in dc_state;
    // the register view follows the running schedule.
    const uint64_t next_sync0_readback =
        (dc_.sync0_active() && dc_.sync0_armed) ? dc_.next_sync0_time_ns
                                                : dc_.sync0_start_time_ns;
    proto::write_u64_le(&mem_[0x0990], next_sync0_readback);
    // 0x0998..0x099F: read-only Next SYNC1 Pulse, derived from SYNC0+delay.
    proto::write_u64_le(&mem_[0x0998], next_sync1_pulse_ns());
}

uint16_t EscCore::station_address() const noexcept {
    return proto::read_u16_le(&mem_[0x0010]);
}

uint16_t EscCore::station_alias() const noexcept {
    return proto::read_u16_le(&mem_[0x0012]);
}

bool EscCore::alias_enabled() const noexcept {
    // DL Control 0x0100 bit 24 == byte 0x0103 bit 0
    return (mem_[0x0103] & 0x01U) != 0U;
}

uint16_t EscCore::read_u16(uint16_t addr) const noexcept {
    if (static_cast<std::size_t>(addr) + 2U > kMemorySize) return 0U;
    return proto::read_u16_le(&mem_[addr]);
}

uint32_t EscCore::read_u32(uint16_t addr) const noexcept {
    if (static_cast<std::size_t>(addr) + 4U > kMemorySize) return 0U;
    return proto::read_u32_le(&mem_[addr]);
}

uint64_t EscCore::read_u64(uint16_t addr) const noexcept {
    if (static_cast<std::size_t>(addr) + 8U > kMemorySize) return 0U;
    return proto::read_u64_le(&mem_[addr]);
}

FmmuEntry EscCore::read_fmmu(std::size_t idx) const noexcept {
    FmmuEntry f{};
    if (idx >= kMaxFmmu) return f;
    const std::size_t base = 0x0600U + idx * 16U;
    f.logical_start_addr = proto::read_u32_le(&mem_[base + 0]);
    f.length = proto::read_u16_le(&mem_[base + 4]);
    f.logical_start_bit = static_cast<uint8_t>(mem_[base + 6] & 0x07U);
    f.logical_stop_bit = static_cast<uint8_t>(mem_[base + 7] & 0x07U);
    f.physical_start_addr = proto::read_u16_le(&mem_[base + 8]);
    f.physical_start_bit = static_cast<uint8_t>(mem_[base + 10] & 0x07U);
    f.type = mem_[base + 11];
    f.activate = mem_[base + 12];
    return f;
}

SyncManagerConfig EscCore::read_sm(std::size_t idx) const noexcept {
    SyncManagerConfig sm{};
    if (idx >= kMaxSm) return sm;
    const std::size_t base = 0x0800U + idx * 8U;
    sm.start_addr = proto::read_u16_le(&mem_[base + 0]);
    sm.length = proto::read_u16_le(&mem_[base + 2]);
    sm.control = mem_[base + 4];
    sm.status = mem_[base + 5];
    sm.activate = mem_[base + 6];
    sm.pdi_control = mem_[base + 7];
    return sm;
}

std::span<const uint8_t> EscCore::sm2_rx_pdo() const noexcept {
    const auto sm2 = read_sm(2);
    if (!sm2.enabled() || static_cast<std::size_t>(sm2.start_addr) + sm2.length > kMemorySize) {
        return {};
    }
    return std::span<const uint8_t>(&mem_[sm2.start_addr], sm2.length);
}

std::span<uint8_t> EscCore::sm3_tx_pdo() noexcept {
    const auto sm3 = read_sm(3);
    if (!sm3.enabled() || static_cast<std::size_t>(sm3.start_addr) + sm3.length > kMemorySize) {
        return {};
    }
    return std::span<uint8_t>(&mem_[sm3.start_addr], sm3.length);
}

bool EscCore::push_mailbox_tx(std::span<const uint8_t> frame) {
    const auto sm1 = read_sm(1);
    if (!sm1.enabled() || frame.empty() || frame.size() > sm1.length) {
        return false;
    }
    if (static_cast<std::size_t>(sm1.start_addr) + sm1.length > kMemorySize) {
        return false;
    }
    if (mbx_tx_queue_.size() >= kMaxMailboxTxQueue ||
        frame.size() > kMaxMailboxTxQueueBytes ||
        mbx_tx_queued_bytes_ > kMaxMailboxTxQueueBytes - frame.size()) {
        return false;
    }
    mbx_tx_queued_bytes_ += frame.size();
    mbx_tx_queue_.emplace_back(frame.begin(), frame.end());
    try_load_next_tx_mailbox();
    return true;
}

void EscCore::try_load_next_tx_mailbox() {
    const auto sm1 = read_sm(1);
    if (!sm1.enabled() || mbx_tx_queue_.empty()) {
        return;
    }
    if (static_cast<std::size_t>(sm1.start_addr) + sm1.length > kMemorySize) {
        return;
    }
    // If SM1 Mailbox Full (bit 3 = 0x08) is already set, wait until master reads it
    if ((mem_[0x0808 + 5] & 0x08U) != 0U) {
        return;
    }
    auto msg = std::move(mbx_tx_queue_.front());
    mbx_tx_queue_.pop_front();
    mbx_tx_queued_bytes_ -= std::min(mbx_tx_queued_bytes_, msg.size());

    std::memset(&mem_[sm1.start_addr], 0, sm1.length);
    const std::size_t n = std::min<std::size_t>(msg.size(), sm1.length);
    std::memcpy(&mem_[sm1.start_addr], msg.data(), n);
    // Set SM1 Status: Mailbox Full (bit 3) + Interrupt Write (bit 0)
    mem_[0x0808 + 5] = static_cast<uint8_t>(mem_[0x0808 + 5] | 0x09U);
}

void EscCore::restart_dc_sync0_schedule() noexcept {
    // Any SYNC0 phase/period change invalidates derived SYNC1 pulse events
    // that were queued from the previous schedule.
    pending_sync1_pulses_.clear();
    if (!dc_.sync0_active() || dc_.sync0_cycle_time_ns == 0U) {
        dc_.sync0_armed = false;
        dc_.sync0_first_pulse_pending = false;
        dc_.sync1_first_pulse_pending = false;
        return;
    }
    const uint64_t cycle = dc_.sync0_cycle_time_ns;
    const uint64_t now = dc_.system_time_ns();
    if (dc_.sync0_start_programmed) {
        const uint64_t start = dc_.sync0_start_time_ns;
        if (start > now || (start == now && dc_.sync0_count == 0U)) {
            dc_.next_sync0_time_ns = start;
        } else if (start == now) {
            // The schedule has already emitted its first tick; a period write
            // at exactly that timestamp must schedule the following phase tick.
            dc_.next_sync0_time_ns = start + cycle;
        } else {
            // Preserve the original phase (start + k*cycle) but choose the
            // first tick strictly after now.  The old ceil formula could
            // return an already elapsed start tick immediately after the
            // first pulse when a shorter period was programmed.
            const uint64_t ticks = (now - start) / cycle + 1ULL;
            dc_.next_sync0_time_ns = start + ticks * cycle;
        }
    } else {
        dc_.next_sync0_time_ns = now + cycle;
    }
    dc_.sync0_armed = true;
}

uint64_t EscCore::local_time_at(uint64_t bus_time_ns) const noexcept {
    // DC receive timestamps must represent the physical path arrival time even
    // when branches are visited in an order that is not monotonically
    // increasing in bus time or a runtime ppm change re-anchors at a later
    // return timestamp.  Use the piecewise clock-rate mapping so an earlier
    // bus timestamp resolves through the segment that was current then.
    if (!has_clock_anchor_) return bus_time_ns;
    if (clock_segments_.empty()) {
        if (bus_time_ns < clock_anchor_bus_ns_) return bus_time_ns;
        const uint64_t elapsed = bus_time_ns - clock_anchor_bus_ns_;
        const double correction =
            static_cast<double>(elapsed) * (clock_drift_ppm_ * 1e-6);
        return clock_anchor_local_ns_ + elapsed +
               static_cast<uint64_t>(static_cast<int64_t>(correction));
    }
    const ClockSegment* seg = nullptr;
    for (const auto& candidate : clock_segments_) {
        if (candidate.bus_begin_ns > bus_time_ns) break;
        seg = &candidate;
    }
    if (seg == nullptr) {
        // The oldest segment was compacted away.  Extrapolate backwards with
        // its rate so a timestamp below the retained window still resolves
        // continuously instead of falling back to raw bus time.
        const auto& first = clock_segments_.front();
        const uint64_t back = first.bus_begin_ns - bus_time_ns;
        const double rate = std::isfinite(first.ppm) ? (1.0 + first.ppm * 1e-6) : 1.0;
        const double value = static_cast<double>(first.local_begin_ns) -
                             static_cast<double>(back) * rate;
        return value > 0.0 ? static_cast<uint64_t>(value) : 0U;
    }
    const uint64_t elapsed = bus_time_ns - seg->bus_begin_ns;
    double correction = 0.0;
    if (std::isfinite(seg->ppm) && seg->ppm != 0.0) {
        correction = static_cast<double>(elapsed) * (seg->ppm * 1e-6);
    }
    return seg->local_begin_ns + elapsed +
           static_cast<uint64_t>(static_cast<int64_t>(correction));
}

void EscCore::advance_local_clock(uint64_t bus_time_ns) {
    if (!has_clock_anchor_) {
        has_clock_anchor_ = true;
        last_bus_time_ns_ = bus_time_ns;
        dc_.local_time_ns = bus_time_ns;
        clock_anchor_bus_ns_ = bus_time_ns;
        clock_anchor_local_ns_ = bus_time_ns;
        drift_accum_ns_ = 0.0;
        clock_segments_.clear();
        clock_segments_.push_back(ClockSegment{bus_time_ns, bus_time_ns, clock_drift_ppm_});
        return;
    }
    if (bus_time_ns >= last_bus_time_ns_) {
        const uint64_t delta_ns = bus_time_ns - last_bus_time_ns_;
        last_bus_time_ns_ = bus_time_ns;
        dc_.local_time_ns += delta_ns;
        if (std::isfinite(clock_drift_ppm_) && clock_drift_ppm_ != 0.0 && delta_ns > 0ULL) {
            drift_accum_ns_ += static_cast<double>(delta_ns) * (clock_drift_ppm_ * 1e-6);
            const int64_t whole = static_cast<int64_t>(drift_accum_ns_);
            if (whole != 0) {
                dc_.local_time_ns += static_cast<uint64_t>(whole);
                drift_accum_ns_ -= static_cast<double>(whole);
            }
        }
    }
}

void EscCore::latch_dc_port_time(uint8_t port, uint64_t bus_time_ns) noexcept {
    if (port >= 4U) return;
    advance_local_clock(bus_time_ns);
    // Use the bus-time-specific conversion even if a sibling branch was
    // already visited at a later DFS cursor value.
    const uint64_t local_ns = local_time_at(bus_time_ns);
    dc_.rx_time_port[port] = static_cast<uint32_t>(local_ns & 0xFFFFFFFFULL);
    if (port == 0U) {
        dc_.rx_time_epu = local_ns;
    }
    update_dc_system_time_regs();
}

void EscCore::handle_dc_frmw_write(std::span<const uint8_t> ref_time_bytes) {
    if (ref_time_bytes.size() < 4U) return;
    const uint64_t local_sys = dc_.system_time_ns();
    int64_t diff = 0;

    if (ref_time_bytes.size() >= 8U) {
        const uint64_t ref_time = proto::read_u64_le(ref_time_bytes.data());
        const uint64_t expected_local = ref_time + dc_.system_time_delay_ns;
        const uint64_t raw_diff = expected_local - local_sys;
        // Interpret the modular difference without ever converting an
        // out-of-range uint64 value to a signed integer.
        if (raw_diff <= 0x7FFFFFFFULL) {
            diff = static_cast<int64_t>(raw_diff);
        } else if (raw_diff >= 0xFFFFFFFF80000000ULL) {
            diff = -static_cast<int64_t>(0ULL - raw_diff);
        } else {
            diff = (raw_diff & 0x8000000000000000ULL) != 0U ? -0x7FFFFFFFLL : 0x7FFFFFFFLL;
        }
    } else {
        // 32-bit FRMW 0x0910 (common in SOEM!)
        const uint32_t ref_low = proto::read_u32_le(ref_time_bytes.data());
        const uint32_t expected_low = ref_low + dc_.system_time_delay_ns;
        const uint32_t local_low = static_cast<uint32_t>(local_sys & 0xFFFFFFFFULL);
        const uint32_t raw_diff = expected_low - local_low;
        if (raw_diff <= 0x7FFFFFFFU) {
            diff = static_cast<int64_t>(raw_diff);
        } else {
            diff = -static_cast<int64_t>(0x100000000ULL - raw_diff);
        }
    }

    diff = std::clamp<int64_t>(diff, -0x7FFFFFFFLL, 0x7FFFFFFFLL);
    dc_.last_system_time_diff_ns = static_cast<int32_t>(diff);

    // Proportional-integral PLL convergence. Use the clamped magnitude so the
    // negation can never overflow, and saturate the accumulated correction.
    const int64_t abs_diff = diff < 0 ? -diff : diff;
    const int64_t step = (abs_diff <= 2) ? diff : (diff / 2);
    constexpr int64_t kMaxPllCorrectionNs = 1LL << 40;
    dc_.pll_drift_correction_ns =
        std::clamp(dc_.pll_drift_correction_ns + step,
                   -kMaxPllCorrectionNs, kMaxPllCorrectionNs);
    update_dc_system_time_regs();
}

void EscCore::handle_sii_command() {
    uint16_t ctrl = proto::read_u16_le(&mem_[0x0502]);
    const uint8_t cmd = static_cast<uint8_t>((ctrl >> 8U) & 0x07U);
    const uint32_t word_addr = proto::read_u32_le(&mem_[0x0504]);
    const std::size_t byte_addr = static_cast<std::size_t>(word_addr) * 2U;

    // Clear previous error & busy bits, keep bit 6 (8-byte read) & bit 7 (2-byte addr if >2KB)
    const uint16_t cap_bits = static_cast<uint16_t>(0x0040U | ((sii_image_.size() > 2048U) ? 0x0080U : 0x0000U));
    const bool write_enabled = (ctrl & 0x0001U) != 0U;
    ctrl = static_cast<uint16_t>((ctrl & 0x003FU) | cap_bits);

    if (cmd == 0x01U) {
        // SII Read (8 bytes into 0x0508..0x050F)
        std::memset(&mem_[0x0508], 0xFF, 8U);
        if (byte_addr < sii_image_.size()) {
            const std::size_t avail = std::min<std::size_t>(8U, sii_image_.size() - byte_addr);
            std::memcpy(&mem_[0x0508], sii_image_.data() + byte_addr, avail);
        } else {
            ctrl = static_cast<uint16_t>(ctrl | 0x2000U);  // Acknowledge / address error
        }
    } else if (cmd == 0x02U) {
        // SII Write (2 bytes from 0x0508..0x0509); ET1100 clears Write Enable bit 0 after write
        ctrl = static_cast<uint16_t>(ctrl & ~0x0001U);
        if (!write_enabled) {
            ctrl = static_cast<uint16_t>(ctrl | 0x4000U);  // Error Write Enable
        } else if (byte_addr + 2U <= sii_image_.size()) {
            sii_image_[byte_addr] = mem_[0x0508];
            sii_image_[byte_addr + 1U] = mem_[0x0509];
        } else {
            ctrl = static_cast<uint16_t>(ctrl | 0x2000U);  // Acknowledge / address error
        }
    } else if (cmd == 0x04U) {
        // ET1100 Table 65: Command[10:8] == 100b is Reload.  The command
        // verifies the CRC-8 and reloads the configuration derived from the
        // EEPROM image.  It is a configuration operation and must not rewrite
        // live SM registers while process data is active.
        ctrl = static_cast<uint16_t>(ctrl & ~0x0001U);
        if (al_state_ == AlState::SafeOp || al_state_ == AlState::Op ||
            !apply_sii_configuration()) {
            ctrl = static_cast<uint16_t>(ctrl | 0x0800U);  // checksum/format/state error
        }
    } else if (cmd != 0x00U) {
        // 011b is reserved by ET1100 Table 65 (as are all other undefined
        // command values).  Fail the command instead of silently accepting it
        // and, for example, allowing an accidental reload-like write.
        ctrl = static_cast<uint16_t>(ctrl | 0x0800U);
    }

    // Command completed synchronously (busy bit 15 = 0)
    proto::write_u16_le(&mem_[0x0502], ctrl);
}

void EscCore::handle_al_control_write(uint16_t req) {
    const uint8_t req_state_raw = static_cast<uint8_t>(req & kAlStateMask);
    const bool ack = (req & kAlErrorFlag) != 0U;

    if (ack && al_error_) {
        al_error_ = false;
        al_status_code_ = al_status::kNoError;
        update_al_status_regs();
    }

    if (req_state_raw == 0U) {
        // ETG ESM: requested state 0 means "no state change". This is also the
        // legal ACK-only form (0x10), which must not set an error.
        update_al_status_regs();
        return;
    }

    if (!is_valid_al_state(req_state_raw)) {
        al_error_ = true;
        al_status_code_ = al_status::kUnknownRequestedState;
        update_al_status_regs();
        return;
    }

    const auto target = static_cast<AlState>(req_state_raw);

    // If an unacknowledged error is active and master isn't returning to INIT or acknowledging, refuse upward transition
    if (al_error_ && !ack && target != AlState::Init) {
        update_al_status_regs();
        return;
    }

    if (target == AlState::Boot) {
        // Phase 1: Bootstrap/FoE is introduced in Phase 2
        al_error_ = true;
        al_status_code_ = al_status::kBootstrapNotSupported;
        update_al_status_regs();
        return;
    }

    if (!is_valid_esm_transition(al_state_, target)) {
        al_error_ = true;
        al_status_code_ = al_status::kInvalidStateChange;
        update_al_status_regs();
        return;
    }

    std::array<SyncManagerConfig, kMaxSm> sms{};
    for (std::size_t i = 0; i < kMaxSm; ++i) sms[i] = read_sm(i);

    // Validate mailbox SyncManagers before PREOP and all process-data
    // SyncManagers before SAFEOP.  These checks are repeated on SAFEOP->OP so
    // a configuration invalidated while in SAFEOP cannot be bypassed.
    if (target == AlState::PreOp && al_state_ == AlState::Init) {
        const uint16_t err = validate_sync_managers(sms, true, false);
        if (err != al_status::kNoError) {
            al_error_ = true;
            al_status_code_ = err;
            update_al_status_regs();
            return;
        }
    }

    if (target == AlState::SafeOp || target == AlState::Op) {
        uint16_t err = validate_sync_managers(sms, true, true);
        if (err != al_status::kNoError) {
            al_error_ = true;
            al_status_code_ = err;
            update_al_status_regs();
            return;
        }
        std::array<FmmuEntry, kMaxFmmu> fmmus{};
        for (std::size_t i = 0; i < kMaxFmmu; ++i) fmmus[i] = read_fmmu(i);
        err = validate_fmmus(fmmus);
        if (err != al_status::kNoError) {
            al_error_ = true;
            al_status_code_ = err;
            update_al_status_regs();
            return;
        }
    }

    if (target == AlState::Op) {
        // Check DC SYNC0 requirement if configured (e.g., Lexium 18ME CSP mode)
        if (require_dc_sync0_for_op_) {
            if (dc_.sync0_cycle_time_ns == 0U) {
                al_error_ = true;
                al_status_code_ = al_status::kDcInvalidSyncCycleTime;  // 0x0035
                update_al_status_regs();
                return;
            }
            if ((dc_.activation_reg & 0x03U) != 0x03U) {
                al_error_ = true;
                al_status_code_ = al_status::kPllError;  // 0x0032
                update_al_status_regs();
                return;
            }
        }
    }

    // Optional device-level validation hook
    if (al_validator_) {
        const uint16_t err = al_validator_(al_state_, target);
        if (err != al_status::kNoError) {
            al_error_ = true;
            al_status_code_ = err;
            update_al_status_regs();
            return;
        }
    }

    const AlState prev = al_state_;
    al_state_ = target;
    al_error_ = false;
    al_status_code_ = al_status::kNoError;

    if (al_state_ == AlState::Init) {
        mbx_tx_queue_.clear();
        mbx_tx_queued_bytes_ = 0U;
        mem_[0x0808 + 5] = static_cast<uint8_t>(mem_[0x0808 + 5] & ~0x09U);
        mem_[0x0800 + 5] = static_cast<uint8_t>(mem_[0x0800 + 5] & ~0x08U);
        pd_rx_seen_ = false;
        pd_wdog_expired_ = false;
        mem_[0x0440] = kWdogStatusPdOk;
        mem_[0x0441] = 0U;
        // INIT has no PDI application task; disarm until PREOP.  Device cycles
        // and kicks in INIT must not arm the PDI watchdog.
        pdi_wdog_armed_ = false;
        pdi_wdog_expired_ = false;
    } else if (al_state_ == AlState::PreOp) {
        pd_rx_seen_ = false;
        pd_wdog_expired_ = false;
        mem_[0x0440] = kWdogStatusPdOk;
        mem_[0x0441] = 0U;
        pdi_wdog_armed_ = true;
        pdi_wdog_expired_ = false;
        last_pdi_activity_ns_ = last_bus_time_ns_;
    } else if (al_state_ == AlState::SafeOp && prev == AlState::PreOp) {
        // Start a fresh watchdog window in SafeOp; it arms on first SM2 write.
        pd_rx_seen_ = false;
        pd_wdog_expired_ = false;
        mem_[0x0440] = kWdogStatusPdOk;
        mem_[0x0441] = 0U;
    } else if (al_state_ == AlState::Op) {
        pd_wdog_expired_ = false;
        mem_[0x0440] = kWdogStatusPdOk;
        mem_[0x0441] = 0U;
        // Arm PD watchdog from entry into OP
        last_pd_rx_ns_ = last_bus_time_ns_;
        pd_rx_seen_ = true;
    }

    // PDI watchdog status is reflected in DL Status 0x0110 bit 1.
    update_dl_status_reg();
    update_al_status_regs();
    if (prev != al_state_ && on_al_state_change_) {
        on_al_state_change_(prev, al_state_);
    }
}

void EscCore::raise_al_error(AlState fallback_state, uint16_t status_code) {
    const AlState prev = al_state_;
    al_state_ = fallback_state;
    al_error_ = true;
    al_status_code_ = status_code;
    update_al_status_regs();
    if (prev != al_state_ && on_al_state_change_) {
        on_al_state_change_(prev, al_state_);
    }
}

void EscCore::reset_pd_watchdog(uint64_t bus_time_ns) noexcept {
    last_pd_rx_ns_ = bus_time_ns;
    pd_rx_seen_ = true;
    pd_wdog_expired_ = false;
    mem_[0x0440] = kWdogStatusPdOk;
    mem_[0x0441] = 0U;
}

uint64_t EscCore::pd_watchdog_timeout_ns() const noexcept {
    const uint16_t wdog_time = proto::read_u16_le(&mem_[0x0420]);
    if (wdog_time == 0U) return 0ULL;
    const uint16_t div = proto::read_u16_le(&mem_[0x0400]);
    // ET1100 formula: tick_ns = (div + 2) * 40 ns (25 MHz base clock)
    const uint64_t tick_ns = (static_cast<uint64_t>(div) + 2ULL) * 40ULL;
    return static_cast<uint64_t>(wdog_time) * tick_ns;
}

uint64_t EscCore::pdi_watchdog_timeout_ns() const noexcept {
    const uint16_t wdog_time = proto::read_u16_le(&mem_[0x0410]);
    if (wdog_time == 0U) return 0ULL;
    const uint16_t div = proto::read_u16_le(&mem_[0x0400]);
    const uint64_t tick_ns = (static_cast<uint64_t>(div) + 2ULL) * 40ULL;
    return static_cast<uint64_t>(wdog_time) * tick_ns;
}

void EscCore::kick_pdi_watchdog(uint64_t bus_time_ns) noexcept {
    // PDI watchdog is disabled in INIT.  Neither a kick nor a Topology device
    // cycle may re-arm it there.
    if (al_state_ == AlState::Init) return;
    last_pdi_activity_ns_ = bus_time_ns;
    pdi_wdog_expired_ = false;
    pdi_wdog_armed_ = true;
    update_dl_status_reg();
}

bool EscCore::read_physical(uint16_t ado, std::span<uint8_t> out, bool bitwise_or) {
    if (out.empty() || static_cast<std::size_t>(ado) + out.size() > kMemorySize) {
        return false;
    }

    // ET1100 SM1 Mailbox Read Guard: reading an empty SM1 mailbox must fail with WKC +0
    const auto sm1 = read_sm(1);
    const bool sm1_valid_bounds = sm1.enabled() && sm1.is_mailbox() &&
                                  (static_cast<std::size_t>(sm1.start_addr) + sm1.length <= kMemorySize);
    if (sm1_valid_bounds &&
        ranges_overlap(ado, out.size(), sm1.start_addr, sm1.length)) {
        if ((mem_[0x0808 + 5] & 0x08U) == 0U) {
            return false;
        }
    }

    // Refresh dynamic DC registers if read overlaps 0x0900..0x09FF
    if (ranges_overlap(ado, out.size(), 0x0900U, 0x0100U)) {
        update_dc_system_time_regs();
    }

    if (bitwise_or) {
        for (std::size_t i = 0; i < out.size(); ++i) {
            out[i] |= mem_[ado + i];
        }
    } else {
        std::memcpy(out.data(), &mem_[ado], out.size());
    }

    // Clear SM1 full only when the master reads the mailbox frame starting at
    // SM1.0 and supplies at least 6 + declared mailbox length bytes.  Merely
    // touching the last byte (or reading a short prefix) must not consume a
    // response or advance the queue.
    if (!bitwise_or && sm1_valid_bounds && (mem_[0x0808 + 5] & 0x08U) != 0U &&
        ado == sm1.start_addr && out.size() >= 6U) {
        const uint16_t mbx_len = proto::read_u16_le(&mem_[sm1.start_addr]);
        const std::size_t frame_bytes = 6U + static_cast<std::size_t>(mbx_len);
        if (frame_bytes <= sm1.length && out.size() >= frame_bytes) {
            mem_[0x0808 + 5] = static_cast<uint8_t>(mem_[0x0808 + 5] & ~0x09U);
            try_load_next_tx_mailbox();
        }
    }

    return true;
}

bool EscCore::write_physical(uint16_t ado, std::span<const uint8_t> in, uint64_t bus_time_ns) {
    if (in.empty() || static_cast<std::size_t>(ado) + in.size() > kMemorySize) {
        return false;
    }

    // FMMU and SyncManager configuration is only writable before process data
    // operation.  Rejecting these writes in SAFEOP/OP closes the time-of-check
    // gap where a master could shrink/swap an already validated mapping.
    if ((al_state_ == AlState::SafeOp || al_state_ == AlState::Op) &&
        ranges_overlap(ado, in.size(), 0x0600U, 0x0080U)) {
        return false;
    }

    // A write to a currently enabled SyncManager's Start/Length/Control is
    // ignored per ET1100 (Activate.0 must be 0).  In particular, a master may
    // change a genuinely disabled SM while in SAFEOP/OP; only its activation
    // controls whether it is live.  Status and PDI-control bytes remain
    // read-only.
    if (ranges_overlap(ado, in.size(), 0x0800U, 0x0040U)) {
        for (std::size_t i = 0; i < kMaxSm; ++i) {
            const auto sm = read_sm(i);
            // Use the raw Activate.0 bit, not enabled(): an activate=1 SM with
            // length 0/1 is still in configuration-pending state and must not
            // be editable without first clearing Activate.0.
            if ((sm.activate & 0x01U) == 0U) continue;
            const uint16_t base = static_cast<uint16_t>(0x0800U + i * 8U);
            if (ranges_overlap(ado, in.size(), base, 6U)) return false;
        }
    }

    // Keep an atomic before/after view of SyncManager state for the
    // SAFEOP/OP disable -> edit -> re-enable validation below.
    std::array<uint8_t, 0x40U> sm_memory_before{};
    std::memcpy(sm_memory_before.data(), &mem_[0x0800], sm_memory_before.size());
    std::array<uint8_t, kMaxSm> sm_activate_before{};
    for (std::size_t i = 0; i < kMaxSm; ++i) {
        sm_activate_before[i] = read_sm(i).activate;
    }
    // If a wide datagram both mutates other registers and re-enables an SM,
    // a failed candidate validation must undo the whole datagram's RAM image,
    // not only the 0x0800 block.
    std::vector<uint8_t> write_region_before;
    if ((al_state_ == AlState::SafeOp || al_state_ == AlState::Op) &&
        ranges_overlap(ado, in.size(), 0x0800U, 0x0040U)) {
        write_region_before.assign(&mem_[ado], &mem_[ado] + in.size());
    }

    // ET1100: BWR/APWR/FPWR access to 0x0900 latches the port receive
    // timestamps (the data itself is not writable).  A direct 8-byte write of
    // the System Time register 0x0910 is also a legal time-control input.
    const bool dc_latch_write = ranges_overlap(ado, in.size(), 0x0900U, 4U);
    const bool dc_system_time_write = ado == 0x0910U && in.size() == 8U;

    // Copy bytes into memory, protecting strictly read-only hardware info & status registers
    bool any_written = false;
    for (std::size_t i = 0; i < in.size(); ++i) {
        const uint16_t addr = static_cast<uint16_t>(ado + i);
        if (is_ecat_readonly_reg(addr)) {
            continue;
        }
        // ET1100 watchdog counters 0x0442 (PD) and 0x0443 (PDI) are both
        // cleared by a write to either counter.
        if (addr == 0x0442U || addr == 0x0443U) {
            pd_wdog_counter_ = 0U;
            pdi_wdog_counter_ = 0U;
            mem_[0x0442] = 0U;
            mem_[0x0443] = 0U;
            any_written = true;
            continue;
        }
        mem_[addr] = in[i];
        any_written = true;
    }

    if (dc_latch_write) {
        any_written = true;  // timestamp latch is a write side effect, not RAM data
    }
    if (dc_system_time_write) {
        const uint64_t requested_time = proto::read_u64_le(in.data());
        const uint64_t local_plus_pll =
            dc_.local_time_ns + static_cast<uint64_t>(dc_.pll_drift_correction_ns);
        const uint64_t offset_bits = requested_time - local_plus_pll;
        std::memcpy(&dc_.system_time_offset_ns, &offset_bits, sizeof(offset_bits));
        dc_.last_system_time_diff_ns = 0;
        dc_.pll_drift_correction_ns = 0;
        update_dc_system_time_regs();
        any_written = true;
    }
    if (!any_written) {
        return false;
    }

    // While an SM is disabled its configuration may be temporarily invalid:
    // masters disable the SM, write Start/Length/Control, then re-enable it.
    // In PREOP the complete layout is checked atomically on PREOP->SAFEOP (and
    // the PREOP entry).  In SAFEOP/OP no state transition occurs on an SM
    // Activate write, so a 0 -> 1 re-enable itself must validate the complete
    // candidate atomically or an attacker can bypass the earlier AL gate.
    if (al_state_ == AlState::SafeOp || al_state_ == AlState::Op) {
        std::array<SyncManagerConfig, kMaxSm> sms_after{};
        bool newly_activated = false;
        for (std::size_t i = 0; i < kMaxSm; ++i) {
            sms_after[i] = read_sm(i);
            if ((sm_activate_before[i] & 0x01U) == 0U &&
                (sms_after[i].activate & 0x01U) != 0U) {
                newly_activated = true;
            }
        }
        if (newly_activated) {
            const uint16_t err = validate_sync_managers(sms_after, true, true);
            if (err != al_status::kNoError) {
                if (write_region_before.size() == in.size()) {
                    std::memcpy(&mem_[ado], write_region_before.data(), in.size());
                } else {
                    std::memcpy(&mem_[0x0800], sm_memory_before.data(), sm_memory_before.size());
                }
                al_error_ = true;
                al_status_code_ = err;
                update_al_status_regs();
                return false;
            }
        }
    }
    if (dc_latch_write) dc_latch_requested_ = true;
    const uint64_t wlen = in.size();

    // Side-effect: AL Control (0x0120..0x0121)
    if (ranges_overlap(ado, wlen, 0x0120U, 2U)) {
        handle_al_control_write(proto::read_u16_le(&mem_[0x0120]));
    }

    // Side-effect: SII Control/Status (0x0502..0x0503)
    if (ranges_overlap(ado, wlen, 0x0502U, 2U)) {
        handle_sii_command();
    }

    // Side-effect: DC registers
    if (ranges_overlap(ado, wlen, 0x0920U, 8U)) {
        dc_.system_time_offset_ns = proto::read_i64_le(&mem_[0x0920]);
        dc_.pll_drift_correction_ns = 0;
        // Re-anchor SYNC0 safely if large epoch offset jumped far past next_sync0_time_ns
        if (dc_.sync0_active() && dc_.sync0_armed) {
            const uint64_t sys = dc_.system_time_ns();
            const uint64_t cyc = dc_.sync0_cycle_time_ns;
            if (sys > dc_.next_sync0_time_ns && (sys - dc_.next_sync0_time_ns) > cyc * 16ULL) {
                dc_.next_sync0_time_ns = ((sys + cyc - 1ULL) / cyc) * cyc;
            }
        }
        update_dc_system_time_regs();
    }
    if (ranges_overlap(ado, wlen, 0x0928U, 4U)) {
        dc_.system_time_delay_ns = proto::read_u32_le(&mem_[0x0928]);
    }
    if (ranges_overlap(ado, wlen, 0x0990U, 8U)) {
        const uint64_t requested_start = proto::read_u64_le(&mem_[0x0990]);
        if (dc_.sync0_active() && requested_start <= dc_.system_time_ns()) {
            // Also reject a past start-time rewrite while SYNC0 is already
            // running; otherwise it rewinds next_sync0_time_ns and replays a
            // batch of historical pulses (manual p.135, AL code 0x2D).
            al_error_ = true;
            al_status_code_ = al_status::kSync0StartTimeError;
            update_al_status_regs();
            // Keep the previously accepted start/next schedule intact.
            update_dc_system_time_regs();
        } else {
            dc_.sync0_start_time_ns = requested_start;
            dc_.sync0_start_programmed = true;
            if (dc_.sync0_active()) {
                dc_.next_sync0_time_ns = dc_.sync0_start_time_ns;
                dc_.sync0_armed = true;
            }
            pending_sync1_pulses_.clear();
            update_dc_system_time_regs();
        }
    }
    if (ranges_overlap(ado, wlen, 0x09A0U, 4U)) {
        dc_.sync0_cycle_time_ns = proto::read_u32_le(&mem_[0x09A0]);
        // A period change while active must re-arm against the explicit start
        // time (or the current time when no start was programmed); retaining
        // the old phase is not a legal hardware configuration transition.
        restart_dc_sync0_schedule();
        if (dc_.sync0_active()) dc_.sync0_first_pulse_pending = true;
        if (dc_.sync1_active() && dc_.sync1_count == 0U) {
            dc_.sync1_first_pulse_pending = true;
        }
        update_dc_system_time_regs();
    }
    if (ranges_overlap(ado, wlen, 0x09A4U, 4U)) {
        // 0x09A4 is the SYNC1 delay relative to SYNC0, not an independent
        // SYNC1 period.  0x0998..0x099F is read-only and ignored above.
        dc_.sync1_delay_ns = proto::read_u32_le(&mem_[0x09A4]);
        pending_sync1_pulses_.clear();
        update_dc_system_time_regs();
    }
    if (ranges_overlap(ado, wlen, 0x0981U, 1U)) {
        const bool was_sync1_active = dc_.sync1_active();
        const bool was_sync0_active = dc_.sync0_active();
        const uint8_t previous_activation = dc_.activation_reg;
        dc_.activation_reg = mem_[0x0981];
        if (dc_.sync0_active() && !was_sync0_active) {
            dc_.sync0_first_pulse_pending = true;
            if (dc_.sync0_start_programmed &&
                dc_.sync0_start_time_ns <= dc_.system_time_ns()) {
                // The manual's 0x990-0x920 start time must be far enough in
                // the future when DC (0x981=0x03) is enabled.  Do not leave
                // the invalid activation armed: fail closed to the previous
                // register value and report 0x2D.
                al_error_ = true;
                al_status_code_ = al_status::kSync0StartTimeError;
                dc_.activation_reg = previous_activation;
                mem_[0x0981] = previous_activation;
                dc_.sync0_armed = false;
                dc_.sync0_first_pulse_pending = false;
                update_al_status_regs();
            }
        }
        if (!dc_.sync0_active()) {
            dc_.sync0_armed = false;
            dc_.sync0_first_pulse_pending = false;
        } else if (!dc_.sync0_armed) {
            // The master may write start -> activation -> cycle.  The start
            // value must survive the temporary cycle==0 / inactive state.
            restart_dc_sync0_schedule();
        }
        if (!dc_.sync1_active()) {
            pending_sync1_pulses_.clear();
            dc_.sync1_first_pulse_pending = false;
        } else if (!was_sync1_active) {
            pending_sync1_pulses_.clear();
            dc_.sync1_first_pulse_pending = true;
        }
        update_dc_system_time_regs();
    }
    if (ranges_overlap(ado, wlen, 0x0410U, 2U)) {
        if (proto::read_u16_le(&mem_[0x0410]) == 0U) {
            pdi_wdog_armed_ = false;
            pdi_wdog_expired_ = false;  // disabled matches DL Status bit1 OK
        } else if (al_state_ != AlState::Init) {
            pdi_wdog_armed_ = true;
            pdi_wdog_expired_ = false;
            last_pdi_activity_ns_ = last_bus_time_ns_;
        }
        update_dl_status_reg();
    }
    if (ranges_overlap(ado, wlen, 0x0420U, 2U)) {
        const uint16_t timeout = proto::read_u16_le(&mem_[0x0420]);
        if (timeout == 0U) {
            // Disabling the PD watchdog must clear its expired latch and
            // 0x0440 status instead of leaving a false "not OK" forever.
            pd_wdog_expired_ = false;
            pd_wdog_counter_ = 0U;
            pd_rx_seen_ = false;
            mem_[0x0442] = 0U;
            mem_[0x0440] = kWdogStatusPdOk;
            mem_[0x0441] = 0U;
        } else if (al_state_ == AlState::Op) {
            last_pd_rx_ns_ = last_bus_time_ns_;
            pd_rx_seen_ = true;
            pd_wdog_expired_ = false;
            mem_[0x0440] = kWdogStatusPdOk;
        }
    }

    // Side-effect: SM0 Mailbox Out write.  A complete mailbox frame must begin
    // at SM0.0 and carry 6 + declared length bytes; tail writes must not
    // replay the previously stored request.
    const auto sm0 = read_sm(0);
    if (sm0.enabled() && sm0.is_mailbox() &&
        static_cast<std::size_t>(sm0.start_addr) + sm0.length <= kMemorySize &&
        ado == sm0.start_addr && wlen >= 6U) {
        const uint16_t mbx_len = proto::read_u16_le(&mem_[sm0.start_addr]);
        const std::size_t frame_bytes = 6U + static_cast<std::size_t>(mbx_len);
        if (frame_bytes <= sm0.length && wlen >= frame_bytes) {
            // If the reply queue is saturated, reject this mailbox write with
            // WKC=0 and do not claim PDI ownership (SM0 Full stays clear).  A
            // master can retry after draining SM1; leaving Full set without a
            // pending consumer would permanently deadlock SOEM's mailbox
            // handshake.
            if (mailbox_tx_queue_full()) {
                return false;
            }
            mem_[0x0800 + 5] = static_cast<uint8_t>(mem_[0x0800 + 5] | 0x08U);
            if (on_mailbox_rx_) {
                on_mailbox_rx_(std::span<const uint8_t>(&mem_[sm0.start_addr], sm0.length));
            }
            // PDI consumed SM0 mailbox -> clear Mailbox Full bit so master can send next request
            mem_[0x0800 + 5] = static_cast<uint8_t>(mem_[0x0800 + 5] & ~0x08U);
        }
    }

    // Side-effect: SM2 Process Data Outputs write.  Trigger only once the
    // complete output image has been written, possibly by several datagrams
    // in the same frame.  A partial write must not extend the watchdog.
    const auto sm2 = read_sm(2);
    const uint64_t sm2_begin = sm2.start_addr;
    const uint64_t sm2_end = sm2_begin + sm2.length;
    const uint64_t write_end = static_cast<uint64_t>(ado) + wlen;
    const bool sm2_valid = sm2.enabled() && !sm2.is_mailbox() && sm2.length > 0U &&
                           sm2_end <= kMemorySize;
    bool sm2_complete_write = false;
    if (sm2_valid && ado < sm2_end && write_end > sm2_begin) {
        if (in_frame_) {
            if (sm2_frame_coverage_.size() != sm2.length) {
                sm2_frame_coverage_.assign(sm2.length, 0U);
            }
            const uint64_t lo = std::max<uint64_t>(ado, sm2_begin);
            const uint64_t hi = std::min<uint64_t>(write_end, sm2_end);
            if (lo < hi) {
                std::fill(sm2_frame_coverage_.begin() +
                              static_cast<std::ptrdiff_t>(lo - sm2_begin),
                          sm2_frame_coverage_.begin() +
                              static_cast<std::ptrdiff_t>(hi - sm2_begin),
                          0xFFU);
            }
            sm2_complete_write =
                std::all_of(sm2_frame_coverage_.begin(), sm2_frame_coverage_.end(),
                            [](uint8_t bits) { return bits == 0xFFU; });
        } else {
            sm2_complete_write = ado <= sm2_begin && sm2_end <= write_end;
        }
    }
    if (sm2_complete_write) {
        if (sm2.watchdog_enabled()) {
            reset_pd_watchdog(bus_time_ns);
        }
        if (on_pd_rx_) {
            const bool freerun_now = !dc_.sync0_active();
            if (in_frame_) {
                pd_rx_pending_ = true;
                pd_rx_pending_freerun_ =
                    static_cast<bool>(pd_rx_pending_freerun_ || freerun_now);
            } else {
                pd_rx_event_was_freerun_ = freerun_now;
                on_pd_rx_(sm2_rx_pdo());
            }
        }
    }

    return true;
}

void EscCore::process_logical(proto::DatagramView& dg, uint64_t bus_time_ns) {
    const auto cmd = dg.cmd();
    const bool allow_read = (cmd == proto::Command::LRD || cmd == proto::Command::LRW);
    const bool allow_write = (cmd == proto::Command::LWR || cmd == proto::Command::LRW);
    const uint64_t dg_addr = dg.logical_addr();
    auto dg_data = dg.data();
    const uint64_t dg_len = dg_data.size();
    if (dg_len == 0U || dg_addr + dg_len > 0x100000000ULL) return;

    // FMMUs are normally validated on SAFEOP/OP entry, but PREOP masters may
    // still write FMMU registers and send logical datagrams.  Revalidate the
    // complete live mapping before every logical access so an active FMMU can
    // never escape the approved DPRAM window.  ET1100 permits overlapping
    // FMMUs and physical aliases: for each direction the lowest-numbered
    // matching FMMU owns a logical bit, which is implemented below with
    // per-direction ownership masks.
    std::array<FmmuEntry, kMaxFmmu> fmmu_snapshot{};
    for (std::size_t i = 0; i < kMaxFmmu; ++i) fmmu_snapshot[i] = read_fmmu(i);
    if (validate_fmmus(fmmu_snapshot) != al_status::kNoError) return;

    bool any_read = false;
    bool any_write = false;

    // The SM1 mailbox-empty read guard must also apply to logical reads via an
    // FMMU, not only physical APRD/FPRD/BRD paths.  Otherwise an FMMU could
    // expose stale mailbox bytes with a positive WKC while the mailbox is empty.
    const auto sm1 = read_sm(1);
    const bool sm1_valid_bounds = sm1.enabled() && sm1.is_mailbox() &&
                                  (static_cast<std::size_t>(sm1.start_addr) + sm1.length <= kMemorySize);
    const bool sm1_readable = sm1_valid_bounds && (mem_[0x0808 + 5] & 0x08U) != 0U;

    const auto sm2 = read_sm(2);
    const bool sm2_valid = sm2.enabled() &&
                           (static_cast<std::size_t>(sm2.start_addr) + sm2.length <= kMemorySize);
    // An ET1100 SyncManager watchdog trigger requires a complete write of the
    // SM buffer, not merely a write that overlaps it.  Track which SM2 bits a
    // logical write datagram actually covers; bit-level FMMUs may only cover a
    // subset of a byte, so this is a bit-exact bitmap.
    std::vector<uint8_t> local_sm2_coverage;
    std::vector<uint8_t>* sm2_write_coverage = nullptr;
    if (sm2_valid && allow_write) {
        if (in_frame_) {
            if (sm2_frame_coverage_.size() != sm2.length) {
                sm2_frame_coverage_.assign(sm2.length, 0U);
            }
            sm2_write_coverage = &sm2_frame_coverage_;
        } else {
            local_sm2_coverage.assign(sm2.length, 0U);
            sm2_write_coverage = &local_sm2_coverage;
        }
    }

    // For LRW the incoming datagram bytes carry the write data while the same
    // bytes later receive read data.  Preserve the original write source.
    std::vector<uint8_t> input_copy;
    if (allow_read && allow_write) input_copy.assign(dg_data.begin(), dg_data.end());
    const uint8_t* write_source = input_copy.empty() ? dg_data.data() : input_copy.data();

    std::vector<uint8_t> read_output(dg_data.begin(), dg_data.end());
    std::vector<uint8_t> read_claimed(dg_data.size(), 0U);
    std::vector<uint8_t> write_claimed(dg_data.size(), 0U);

    const auto for_each_mapped_bit = [&](const FmmuEntry& f, auto&& fn) {
        const uint64_t log_bit_begin =
            f.logical_start_addr * 8ULL + f.logical_start_bit;
        const uint64_t log_bit_end =
            (f.logical_start_addr + f.length - 1ULL) * 8ULL + f.logical_stop_bit;
        const uint64_t dg_bit_begin = dg_addr * 8ULL;
        const uint64_t dg_bit_end = (dg_addr + dg_len) * 8ULL - 1ULL;
        if (log_bit_begin > dg_bit_end || log_bit_end < dg_bit_begin) return;
        const uint64_t first_lbit = std::max(log_bit_begin, dg_bit_begin);
        const uint64_t last_lbit = std::min(log_bit_end, dg_bit_end);
        const uint64_t phys_bit_begin =
            static_cast<uint64_t>(f.physical_start_addr) * 8ULL + f.physical_start_bit;
        for (uint64_t lbit = first_lbit; lbit <= last_lbit; ++lbit) {
            const uint64_t pbit = phys_bit_begin + (lbit - log_bit_begin);
            const uint64_t pbyte = pbit >> 3U;
            if (pbyte >= kMemorySize) continue;
            const std::size_t dg_idx = static_cast<std::size_t>((lbit >> 3U) - dg_addr);
            const uint8_t lshift = static_cast<uint8_t>(lbit & 7U);
            const uint8_t pshift = static_cast<uint8_t>(pbit & 7U);
            fn(dg_idx, lshift, static_cast<uint16_t>(pbyte), pshift);
        }
    };

    // Read pass: lower-numbered FMMUs claim each logical bit first.  Reads
    // run before any writes so an LRW returns the previously stored data.
    if (allow_read) {
        for (const auto& f : fmmu_snapshot) {
            if ((f.activate & 0x01U) == 0U || f.length == 0U ||
                (f.type & 0x01U) == 0U) {
                continue;
            }
            if (sm1_valid_bounds && !sm1_readable &&
                ranges_overlap(f.physical_start_addr, f.length, sm1.start_addr, sm1.length)) {
                continue;
            }
            for_each_mapped_bit(f, [&](std::size_t idx, uint8_t lshift,
                                       uint16_t paddr, uint8_t pshift) {
                const uint8_t bit = static_cast<uint8_t>(1U << lshift);
                if ((read_claimed[idx] & bit) != 0U) return;
                read_claimed[idx] = static_cast<uint8_t>(read_claimed[idx] | bit);
                const bool value = (mem_[paddr] & static_cast<uint8_t>(1U << pshift)) != 0U;
                if (value) {
                    read_output[idx] = static_cast<uint8_t>(read_output[idx] | bit);
                } else {
                    read_output[idx] = static_cast<uint8_t>(read_output[idx] & ~bit);
                }
                any_read = true;
            });
        }
    }
    if (any_read) {
        std::copy(read_output.begin(), read_output.end(), dg_data.begin());
    }

    // Write pass: again the lowest-numbered FMMU of the write direction wins.
    if (allow_write) {
        for (const auto& f : fmmu_snapshot) {
            if ((f.activate & 0x01U) == 0U || f.length == 0U ||
                (f.type & 0x02U) == 0U) {
                continue;
            }
            for_each_mapped_bit(f, [&](std::size_t idx, uint8_t lshift,
                                       uint16_t paddr, uint8_t pshift) {
                const uint8_t bit = static_cast<uint8_t>(1U << lshift);
                if ((write_claimed[idx] & bit) != 0U) return;
                if (is_ecat_readonly_reg(paddr)) return;
                write_claimed[idx] = static_cast<uint8_t>(write_claimed[idx] | bit);
                const bool value = (write_source[idx] & bit) != 0U;
                if (value) {
                    mem_[paddr] = static_cast<uint8_t>(mem_[paddr] |
                                                       static_cast<uint8_t>(1U << pshift));
                } else {
                    mem_[paddr] = static_cast<uint8_t>(mem_[paddr] &
                                                       ~static_cast<uint8_t>(1U << pshift));
                }
                any_write = true;
                if (sm2_write_coverage != nullptr && !sm2_write_coverage->empty() &&
                    paddr >= sm2.start_addr &&
                    paddr < static_cast<uint32_t>(sm2.start_addr) + sm2.length) {
                    (*sm2_write_coverage)[static_cast<std::size_t>(paddr - sm2.start_addr)] |=
                        static_cast<uint8_t>(1U << pshift);
                }
            });
        }
    }

    const bool sm2_complete_write =
        sm2_write_coverage != nullptr && !sm2_write_coverage->empty() &&
        std::all_of(sm2_write_coverage->begin(), sm2_write_coverage->end(),
                    [](uint8_t bits) { return bits == 0xFFU; });
    if (sm2_complete_write) {
        if (sm2.watchdog_enabled()) {
            reset_pd_watchdog(bus_time_ns);
        }
        if (on_pd_rx_) {
            const bool freerun_now = !dc_.sync0_active();
            if (in_frame_) {
                pd_rx_pending_ = true;
                pd_rx_pending_freerun_ =
                    static_cast<bool>(pd_rx_pending_freerun_ || freerun_now);
            } else {
                pd_rx_event_was_freerun_ = freerun_now;
                on_pd_rx_(sm2_rx_pdo());
            }
        }
    }

    // Exact ETG.1000.4 logical WKC rules
    if (cmd == proto::Command::LRD) {
        if (any_read) dg.add_wkc(1U);
    } else if (cmd == proto::Command::LWR) {
        if (any_write) dg.add_wkc(1U);
    } else if (cmd == proto::Command::LRW) {
        uint16_t delta = 0;
        if (any_read) delta = static_cast<uint16_t>(delta + 1U);
        if (any_write) delta = static_cast<uint16_t>(delta + 2U);
        if (delta > 0U) dg.add_wkc(delta);
    }
}


void EscCore::process_datagram(proto::DatagramView& dg, uint64_t bus_time_ns) {
    bool frmw_reference_seen = false;
    process_datagram_impl(dg, bus_time_ns, frmw_reference_seen);
}

void EscCore::process_datagram(proto::DatagramView& dg, uint64_t bus_time_ns,
                               bool& frmw_reference_seen) {
    process_datagram_impl(dg, bus_time_ns, frmw_reference_seen);
}

void EscCore::process_datagram_impl(proto::DatagramView& dg, uint64_t bus_time_ns,
                                    bool& frmw_reference_seen) {
    advance_local_clock(bus_time_ns);

    const auto cmd = dg.cmd();
    if (cmd == proto::Command::NOP) {
        return;
    }

    if (proto::is_logical_cmd(cmd)) {
        process_logical(dg, bus_time_ns);
        return;
    }

    const uint16_t adp = dg.adp();
    const uint16_t ado = dg.ado();
    auto data = dg.data();

    // Auto-increment commands: check ADP == 0, then unconditionally ADP += 1
    if (proto::is_auto_increment_cmd(cmd)) {
        const bool hit = (adp == 0U);
        dg.increment_adp();

        if (cmd == proto::Command::APRD) {
            if (hit && read_physical(ado, data, false)) {
                dg.add_wkc(1U);
            }
        } else if (cmd == proto::Command::APWR) {
            if (hit && write_physical(ado, data, bus_time_ns)) {
                dg.add_wkc(1U);
            }
        } else if (cmd == proto::Command::APRW) {
            if (hit && data.size() <= 2048U) {
                std::array<uint8_t, 2048U> old_buf{};
                auto old_span = std::span<uint8_t>(old_buf.data(), data.size());
                const bool r_ok = read_physical(ado, old_span, false);
                const bool w_ok = write_physical(ado, data, bus_time_ns);
                if (r_ok) std::memcpy(data.data(), old_buf.data(), data.size());
                uint16_t delta = 0;
                if (r_ok) delta = static_cast<uint16_t>(delta + 1U);
                if (w_ok) delta = static_cast<uint16_t>(delta + 2U);
                dg.add_wkc(delta);
            }
        } else if (cmd == proto::Command::ARMW) {
            if (hit) {
                // Reference slave reads into datagram (+1)
                if (read_physical(ado, data, false)) {
                    dg.add_wkc(1U);
                    frmw_reference_seen = true;
                }
            } else if (frmw_reference_seen) {
                // Only slaves after the reference in datagram order write.
                if (ado == 0x0910U) {
                    if (data.size() >= 4U) {
                        handle_dc_frmw_write(data);
                        dg.add_wkc(1U);
                    }
                } else if (write_physical(ado, data, bus_time_ns)) {
                    dg.add_wkc(1U);
                }
            }
        }
        return;
    }

    // Configured station address commands (FPRD/FPWR/FPRW/FRMW)
    if (proto::is_configured_addr_cmd(cmd)) {
        const uint16_t my_addr = station_address();
        const uint16_t my_alias = station_alias();
        const bool addr_match = (adp != 0U) &&
                                ((my_addr != 0U && adp == my_addr) ||
                                 (alias_enabled() && my_alias != 0U && adp == my_alias));

        if (cmd == proto::Command::FPRD) {
            if (addr_match && read_physical(ado, data, false)) {
                dg.add_wkc(1U);
            }
        } else if (cmd == proto::Command::FPWR) {
            if (addr_match && write_physical(ado, data, bus_time_ns)) {
                dg.add_wkc(1U);
            }
        } else if (cmd == proto::Command::FPRW) {
            if (addr_match && data.size() <= 2048U) {
                std::array<uint8_t, 2048U> old_buf{};
                auto old_span = std::span<uint8_t>(old_buf.data(), data.size());
                const bool r_ok = read_physical(ado, old_span, false);
                const bool w_ok = write_physical(ado, data, bus_time_ns);
                if (r_ok) std::memcpy(data.data(), old_buf.data(), data.size());
                uint16_t delta = 0;
                if (r_ok) delta = static_cast<uint16_t>(delta + 1U);
                if (w_ok) delta = static_cast<uint16_t>(delta + 2U);
                dg.add_wkc(delta);
            }
        } else if (cmd == proto::Command::FRMW) {
            if (addr_match && !frmw_reference_seen) {
                // Reference slave reads into datagram (+1)
                if (read_physical(ado, data, false)) {
                    dg.add_wkc(1U);
                    frmw_reference_seen = true;
                }
            } else if (frmw_reference_seen) {
                // Only slaves after the reference in datagram order write.
                if (ado == 0x0910U) {
                    if (data.size() >= 4U) {
                        handle_dc_frmw_write(data);
                        dg.add_wkc(1U);
                    }
                } else if (write_physical(ado, data, bus_time_ns)) {
                    dg.add_wkc(1U);
                }
            }
        }
        return;
    }

    // Broadcast commands (BRD/BWR/BRW) — ADP is incremented by 1 per slave in ETG.1000.4!
    if (proto::is_broadcast_cmd(cmd)) {
        dg.increment_adp();
        if (cmd == proto::Command::BRD) {
            if (read_physical(ado, data, true)) {
                dg.add_wkc(1U);
            }
        } else if (cmd == proto::Command::BWR) {
            // 0x0900 is a latch side effect, not writable RAM; write_physical
            // accepts all writing commands that overlap it (ET1100 Table 95).
            if (write_physical(ado, data, bus_time_ns)) {
                dg.add_wkc(1U);
            }
        } else if (cmd == proto::Command::BRW) {
            if (data.size() <= 2048U) {
                std::array<uint8_t, 2048U> old_buf{};
                auto old_span = std::span<uint8_t>(old_buf.data(), data.size());
                const bool r_ok = read_physical(ado, old_span, false);
                const bool w_ok = write_physical(ado, data, bus_time_ns);
                if (r_ok) {
                    for (std::size_t i = 0; i < data.size(); ++i) {
                        data[i] |= old_buf[i];
                    }
                }
                uint16_t delta = 0;
                if (r_ok) delta = static_cast<uint16_t>(delta + 1U);
                if (w_ok) delta = static_cast<uint16_t>(delta + 2U);
                dg.add_wkc(delta);
            }
        }
    }
}

void EscCore::step_time(uint64_t bus_time_ns) {
    advance_local_clock(bus_time_ns);
    const uint64_t sys_time = dc_.system_time_ns();

    // 1. Check Process Data Watchdog in process-data states.  In SAFEPOP it
    // only starts after the first valid SM2 write (reset_pd_watchdog), so a
    // mere state transition never produces a spurious timeout.
    if ((al_state_ == AlState::Op ||
         (al_state_ == AlState::SafeOp && !al_error_)) && pd_rx_seen_ &&
        !pd_wdog_expired_) {
        const auto sm2 = read_sm(2);
        const uint64_t timeout_ns = pd_watchdog_timeout_ns();
        if (sm2.enabled() && sm2.watchdog_enabled() && timeout_ns > 0ULL &&
            bus_time_ns > last_pd_rx_ns_ && (bus_time_ns - last_pd_rx_ns_) >= timeout_ns) {
            pd_wdog_expired_ = true;
            pd_rx_seen_ = false;
            if (pd_wdog_counter_ != 255U) ++pd_wdog_counter_;
            // Only bit0 of the 16-bit PD watchdog status is defined.
            mem_[0x0440] = 0U;
            mem_[0x0441] = 0U;
            mem_[0x0442] = pd_wdog_counter_;
            raise_al_error(AlState::SafeOp, al_status::kSmWatchdog);
        }
    }

    // 2. Fire DC SYNC0 cyclic events (with modular skip guard against epoch jumps or host stalls)
    if (dc_.sync0_active() && dc_.sync0_armed) {
        const uint64_t cyc = dc_.sync0_cycle_time_ns;
        const double dt_sec = static_cast<double>(cyc) * 1e-9;
        // Unsigned modular difference handles 64-bit wraparound cleanly
        const int64_t lag = static_cast<int64_t>(sys_time - dc_.next_sync0_time_ns);
        if (lag >= 0) {
            constexpr uint64_t kMaxCatchupTicks = 16ULL;
            const uint64_t ulag = static_cast<uint64_t>(lag);
            if (ulag >= cyc * kMaxCatchupTicks) {
                // Skip far-stale cycles by modular alignment to the most recent cycle tick
                const uint64_t skipped = (ulag / cyc);
                dc_.next_sync0_time_ns += skipped * cyc;
            }
            for (uint64_t guard = 0; guard < kMaxCatchupTicks; ++guard) {
                if (static_cast<int64_t>(sys_time - dc_.next_sync0_time_ns) < 0) break;
                ++dc_.sync0_count;
                dc_.sync0_first_pulse_pending = false;
                mem_[0x098E] = static_cast<uint8_t>(dc_.sync0_count & 0x01U);
                const uint64_t fire_time = dc_.next_sync0_time_ns;
                dc_.next_sync0_time_ns += cyc;
                if (dc_.sync1_active()) {
                    pending_sync1_pulses_.push_back(fire_time + dc_.sync1_delay_ns);
                }
                if (on_sync0_) {
                    on_sync0_(dt_sec, fire_time);
                }
            }
        }
    }

    // 3. SYNC1 is derived: deliver pulses queued from earlier SYNC0 events
    // plus the 0x09A4 relative delay.
    if (!dc_.sync1_active()) {
        pending_sync1_pulses_.clear();
    } else {
        const double sync1_dt_sec =
            static_cast<double>(dc_.sync0_cycle_time_ns) * 1e-9;
        while (!pending_sync1_pulses_.empty() &&
               static_cast<int64_t>(sys_time - pending_sync1_pulses_.front()) >= 0) {
            const uint64_t fire_time = pending_sync1_pulses_.front();
            pending_sync1_pulses_.pop_front();
            ++dc_.sync1_count;
            mem_[0x098F] = static_cast<uint8_t>(dc_.sync1_count & 0x01U);
            dc_.sync1_first_pulse_pending = false;
            if (on_sync1_) {
                on_sync1_(sync1_dt_sec, fire_time);
            }
        }
    }

    // 4. PDI watchdog (0x0410 / counter 0x0443): independent local-application
    // heartbeat.  Checked after advancing all due SYNC0/SYNC1 events so a
    // catch-up step that runs device cycles (which kick PDI at the current
    // clock) does not falsely expire and increment the counter first.
    if (pdi_wdog_armed_ && !pdi_wdog_expired_) {
        const uint64_t timeout_ns = pdi_watchdog_timeout_ns();
        if (timeout_ns > 0ULL && bus_time_ns > last_pdi_activity_ns_ &&
            (bus_time_ns - last_pdi_activity_ns_) >= timeout_ns) {
            pdi_wdog_expired_ = true;
            if (pdi_wdog_counter_ != 255U) ++pdi_wdog_counter_;
            mem_[0x0443] = pdi_wdog_counter_;
            // PDI watchdog status is DL Status 0x0110 bit 1.
            update_dl_status_reg();
        }
    }

    update_dc_system_time_regs();
}

}  // namespace simucat::sim
