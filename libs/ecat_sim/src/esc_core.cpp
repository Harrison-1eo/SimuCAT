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

bool is_ecat_readonly_reg(uint16_t addr) noexcept {
    // ESC info (0x0000..0x000F), Station Alias (0x0012..0x0013),
    // DL Status (0x0110..0x0111), AL Status/Code (0x0130..0x0135),
    // Watchdog Status (0x0440..0x0441; 0x0442..0x0443 are write-to-clear counters),
    // DC RO regs (0x0900..0x091F, 0x092C..0x092F, 0x0984, 0x098E..0x098F)
    if (addr <= 0x000FU ||
        (addr >= 0x0012U && addr <= 0x0013U) ||
        (addr >= 0x0110U && addr <= 0x0111U) ||
        (addr >= 0x0130U && addr <= 0x0135U) ||
        (addr >= 0x0440U && addr <= 0x0441U) ||
        (addr >= 0x0900U && addr <= 0x091FU) ||
        (addr >= 0x092CU && addr <= 0x092FU) ||
        addr == 0x0984U ||
        (addr >= 0x098EU && addr <= 0x098FU)) {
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
    proto::write_u16_le(&mem_[0x0440], 0x0001U);  // PD Watchdog active/OK

    // SII EEPROM Controller defaults: bit 6 (0x0040) = 8-byte read capability
    proto::write_u16_le(&mem_[0x0502], 0x0040U);

    // DC Speed Counter defaults
    proto::write_u16_le(&mem_[0x0930], 0x1000U);
    mem_[0x0934] = 4U;
    mem_[0x0935] = 12U;

    update_dl_status_reg();
    update_al_status_regs();
}

void EscCore::load_sii_image(std::vector<uint8_t> image) {
    sii_image_ = std::move(image);
    // Bit 7 (0x0080) of 0x0502 indicates 2-byte EEPROM word addressing (>16 Kbit / >2048 bytes)
    uint16_t sii_ctrl = static_cast<uint16_t>(0x0040U | ((sii_image_.size() > 2048U) ? 0x0080U : 0x0000U));
    proto::write_u16_le(&mem_[0x0502], sii_ctrl);

    if (sii_image_.size() >= 16U) {
        // Load configured station alias from SII Word 0x0004 (byte offset 8)
        const uint16_t alias = proto::read_u16_le(&sii_image_[8]);
        proto::write_u16_le(&mem_[0x0012], alias);
    }
    // Initialize default SyncManagers from SII SyncM category (if present) so slaves start ready
    const auto summary = sii::SiiCompiler::parse(sii_image_);
    if (summary.valid) {
        for (std::size_t i = 0; i < summary.sync_managers.size() && i < kMaxSm; ++i) {
            const auto& sm = summary.sync_managers[i];
            const std::size_t base = 0x0800U + i * 8U;
            proto::write_u16_le(&mem_[base + 0], sm.start_address);
            proto::write_u16_le(&mem_[base + 2], sm.default_size);
            mem_[base + 4] = sm.control_byte;
            mem_[base + 5] = 0U;
            mem_[base + 6] = sm.enable;
            mem_[base + 7] = 0U;
        }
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
    // Bit 0: PDI operational (1), Bit 1: PDI Watchdog OK (1), Bit 2: Enhanced Link (1)
    uint16_t st = 0x0007U;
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

    // 0x0984 Activation Status
    uint8_t act_st = 0;
    if (dc_.sync0_active()) act_st |= 0x01U;
    if ((dc_.activation_reg & 0x05U) == 0x05U && dc_.sync1_cycle_time_ns > 0) act_st |= 0x02U;
    mem_[0x0984] = act_st;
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

    std::memset(&mem_[sm1.start_addr], 0, sm1.length);
    const std::size_t n = std::min<std::size_t>(msg.size(), sm1.length);
    std::memcpy(&mem_[sm1.start_addr], msg.data(), n);
    // Set SM1 Status: Mailbox Full (bit 3) + Interrupt Write (bit 0)
    mem_[0x0808 + 5] = static_cast<uint8_t>(mem_[0x0808 + 5] | 0x09U);
}

void EscCore::advance_local_clock(uint64_t bus_time_ns) noexcept {
    if (!has_clock_anchor_) {
        has_clock_anchor_ = true;
        last_bus_time_ns_ = bus_time_ns;
        dc_.local_time_ns = bus_time_ns;
        drift_accum_ns_ = 0.0;
        return;
    }
    if (bus_time_ns >= last_bus_time_ns_) {
        const uint64_t delta_ns = bus_time_ns - last_bus_time_ns_;
        last_bus_time_ns_ = bus_time_ns;
        dc_.local_time_ns += delta_ns;
        if (clock_drift_ppm_ != 0.0 && delta_ns > 0ULL) {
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
    const uint64_t local_ns = dc_.local_time_ns;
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
        diff = static_cast<int64_t>(expected_local - local_sys);
    } else {
        // 32-bit FRMW 0x0910 (common in SOEM!)
        const uint32_t ref_low = proto::read_u32_le(ref_time_bytes.data());
        const uint32_t expected_low = ref_low + dc_.system_time_delay_ns;
        const uint32_t local_low = static_cast<uint32_t>(local_sys & 0xFFFFFFFFULL);
        diff = static_cast<int32_t>(expected_low - local_low);
    }

    dc_.last_system_time_diff_ns = static_cast<int32_t>(
        std::clamp<int64_t>(diff, -0x7FFFFFFFLL, 0x7FFFFFFFLL));

    // Proportional-integral PLL convergence (mutually exclusive to prevent oscillation at |diff| == 2)
    if (std::abs(diff) <= 2) {
        dc_.pll_drift_correction_ns += diff;
    } else {
        dc_.pll_drift_correction_ns += (diff / 2);
    }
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
        // SII Reload & CRC-8 verification
        if (sii_image_.size() >= 16U) {
            const uint8_t computed = sii::compute_sii_crc8(std::span<const uint8_t>(sii_image_.data(), 14U));
            if (computed != sii_image_[14]) {
                ctrl = static_cast<uint16_t>(ctrl | 0x0800U);  // Checksum error bit 11
            } else {
                const uint16_t alias = proto::read_u16_le(&sii_image_[8]);
                proto::write_u16_le(&mem_[0x0012], alias);
            }
        } else {
            ctrl = static_cast<uint16_t>(ctrl | 0x0800U);
        }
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

    // Validate SyncManager configuration when entering PREOP/SAFEOP/OP
    if (target == AlState::PreOp && al_state_ == AlState::Init) {
        const auto sm0 = read_sm(0);
        const auto sm1 = read_sm(1);
        if (sm0.enabled() != sm1.enabled()) {
            al_error_ = true;
            al_status_code_ = al_status::kInvalidMailboxConfig;
            update_al_status_regs();
            return;
        }
    }

    if (target == AlState::Op) {
        // Check DC SYNC0 requirement if configured (e.g., Lexium 18ME CSP mode)
        if (require_dc_sync0_for_op_) {
            if ((dc_.activation_reg & 0x03U) != 0x03U) {
                al_error_ = true;
                al_status_code_ = al_status::kPllError;  // 0x0032
                update_al_status_regs();
                return;
            }
            if (dc_.sync0_cycle_time_ns == 0U) {
                al_error_ = true;
                al_status_code_ = al_status::kSyncError;  // 0x001A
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
        mem_[0x0808 + 5] = static_cast<uint8_t>(mem_[0x0808 + 5] & ~0x08U);
        pd_rx_seen_ = false;
        pd_wdog_expired_ = false;
        proto::write_u16_le(&mem_[0x0440], 0x0001U);
    } else if (al_state_ == AlState::Op) {
        pd_wdog_expired_ = false;
        proto::write_u16_le(&mem_[0x0440], 0x0001U);
        // Arm PD watchdog from entry into OP
        last_pd_rx_ns_ = last_bus_time_ns_;
        pd_rx_seen_ = true;
    }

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
    proto::write_u16_le(&mem_[0x0440], 0x0001U);
}

uint64_t EscCore::pd_watchdog_timeout_ns() const noexcept {
    const uint16_t wdog_time = proto::read_u16_le(&mem_[0x0420]);
    if (wdog_time == 0U) return 0ULL;
    const uint16_t div = proto::read_u16_le(&mem_[0x0400]);
    // ET1100 formula: tick_ns = (div + 2) * 40 ns (25 MHz base clock)
    const uint64_t tick_ns = (static_cast<uint64_t>(div) + 2ULL) * 40ULL;
    return static_cast<uint64_t>(wdog_time) * tick_ns;
}

bool EscCore::read_physical(uint16_t ado, std::span<uint8_t> out, bool bitwise_or) {
    if (out.empty() || static_cast<std::size_t>(ado) + out.size() > kMemorySize) {
        return false;
    }

    // ET1100 SM1 Mailbox Read Guard: reading an empty SM1 mailbox must fail with WKC +0
    const auto sm1 = read_sm(1);
    const bool sm1_valid_bounds = sm1.enabled() && sm1.is_mailbox() &&
                                  (static_cast<std::size_t>(sm1.start_addr) + sm1.length <= kMemorySize);
    if (!bitwise_or && sm1_valid_bounds &&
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

    // Clear SM1 Mailbox Full bit (0x08) on non-broadcast read completing SM1 buffer
    if (!bitwise_or && sm1_valid_bounds && (mem_[0x0808 + 5] & 0x08U) != 0U) {
        const uint64_t read_end = static_cast<uint64_t>(ado) + out.size();
        const uint64_t sm1_end = static_cast<uint64_t>(sm1.start_addr) + sm1.length;
        bool completed_read = (ado <= sm1_end - 1U && read_end >= sm1_end);
        if (!completed_read && ado == sm1.start_addr && out.size() >= 6U) {
            const uint16_t mbx_len = proto::read_u16_le(&mem_[sm1.start_addr]);
            if (out.size() >= static_cast<std::size_t>(6U + mbx_len)) {
                completed_read = true;
            }
        }
        if (completed_read) {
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

    // Copy bytes into memory, protecting strictly read-only hardware info & status registers
    bool any_written = false;
    for (std::size_t i = 0; i < in.size(); ++i) {
        const uint16_t addr = static_cast<uint16_t>(ado + i);
        if (is_ecat_readonly_reg(addr)) {
            continue;
        }
        // ET1100: writing 0x0442/0x0443 clears watchdog counter
        if (addr == 0x0442U) {
            pd_wdog_counter_ = 0U;
            mem_[addr] = 0U;
            any_written = true;
            continue;
        }
        if (addr == 0x0443U) {
            mem_[addr] = 0U;
            any_written = true;
            continue;
        }
        mem_[addr] = in[i];
        any_written = true;
    }

    if (!any_written) {
        return false;
    }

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
        dc_.sync0_start_time_ns = proto::read_u64_le(&mem_[0x0990]);
        dc_.next_sync0_time_ns = dc_.sync0_start_time_ns;
        dc_.sync0_armed = true;
    }
    if (ranges_overlap(ado, wlen, 0x09A0U, 4U)) {
        dc_.sync0_cycle_time_ns = proto::read_u32_le(&mem_[0x09A0]);
    }
    if (ranges_overlap(ado, wlen, 0x09A4U, 4U)) {
        dc_.sync1_cycle_time_ns = proto::read_u32_le(&mem_[0x09A4]);
    }
    if (ranges_overlap(ado, wlen, 0x0981U, 1U)) {
        dc_.activation_reg = mem_[0x0981];
        if (!dc_.sync0_active()) {
            dc_.sync0_armed = false;
        } else if (!dc_.sync0_armed) {
            dc_.next_sync0_time_ns = dc_.system_time_ns() + dc_.sync0_cycle_time_ns;
            dc_.sync0_armed = true;
        }
        update_dc_system_time_regs();
    }

    // Side-effect: SM0 Mailbox Out write (with strict kMemorySize bounds check)
    const auto sm0 = read_sm(0);
    if (sm0.enabled() && sm0.is_mailbox() &&
        static_cast<std::size_t>(sm0.start_addr) + sm0.length <= kMemorySize &&
        ranges_overlap(ado, wlen, sm0.start_addr, sm0.length)) {
        const uint64_t write_end = static_cast<uint64_t>(ado) + wlen;
        const uint64_t sm0_end = static_cast<uint64_t>(sm0.start_addr) + sm0.length;
        bool complete_write = (ado <= sm0_end - 1U && write_end >= sm0_end);
        if (!complete_write && ado == sm0.start_addr && wlen >= 6U) {
            const uint16_t mbx_len = proto::read_u16_le(&mem_[sm0.start_addr]);
            if (wlen == static_cast<uint64_t>(6U + mbx_len)) {
                complete_write = true;
            }
        }
        if (complete_write) {
            mem_[0x0800 + 5] = static_cast<uint8_t>(mem_[0x0800 + 5] | 0x08U);
            if (on_mailbox_rx_) {
                on_mailbox_rx_(std::span<const uint8_t>(&mem_[sm0.start_addr], sm0.length));
            }
            // PDI consumed SM0 mailbox -> clear Mailbox Full bit so master can send next request
            mem_[0x0800 + 5] = static_cast<uint8_t>(mem_[0x0800 + 5] & ~0x08U);
        }
    }

    // Side-effect: SM2 Process Data Outputs write
    const auto sm2 = read_sm(2);
    if (sm2.enabled() && !sm2.is_mailbox() &&
        static_cast<std::size_t>(sm2.start_addr) + sm2.length <= kMemorySize &&
        ranges_overlap(ado, wlen, sm2.start_addr, sm2.length)) {
        if (sm2.watchdog_enabled()) {
            reset_pd_watchdog(bus_time_ns);
        }
        if (on_pd_rx_) {
            on_pd_rx_(sm2_rx_pdo());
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

    bool any_read = false;
    bool any_write = false;
    bool touched_sm2 = false;

    const auto sm2 = read_sm(2);
    const bool sm2_valid = sm2.enabled() &&
                           (static_cast<std::size_t>(sm2.start_addr) + sm2.length <= kMemorySize);

    for (std::size_t fi = 0; fi < kMaxFmmu; ++fi) {
        const auto f = read_fmmu(fi);
        if ((f.activate & 0x01U) == 0U || f.length == 0U) continue;
        const uint64_t f_log_start = f.logical_start_addr;
        const uint64_t f_len = f.length;
        if (f_log_start + f_len > 0x100000000ULL) continue;

        const bool f_read = allow_read && ((f.type & 0x01U) != 0U);
        const bool f_write = allow_write && ((f.type & 0x02U) != 0U);
        if (!f_read && !f_write) continue;

        if (!ranges_overlap(dg_addr, dg_len, f_log_start, f_len)) {
            continue;
        }

        // Refresh DC registers if FMMU read overlaps 0x0900..0x09FF
        if (f_read && ranges_overlap(f.physical_start_addr, f_len + 1U, 0x0900U, 0x0100U)) {
            update_dc_system_time_regs();
        }

        // Fast byte-aligned path (covers standard PDOs with zero overhead)
        if (f.logical_start_bit == 0U && f.logical_stop_bit == 7U && f.physical_start_bit == 0U) {
            const uint64_t ov_start = std::max(dg_addr, f_log_start);
            const uint64_t ov_end = std::min(dg_addr + dg_len, f_log_start + f_len);
            if (ov_end <= ov_start) continue;
            const uint64_t ov_len = ov_end - ov_start;
            const std::size_t dg_off = static_cast<std::size_t>(ov_start - dg_addr);
            const uint64_t phys_off = static_cast<uint64_t>(f.physical_start_addr) + (ov_start - f_log_start);
            if (phys_off + ov_len > kMemorySize) continue;

            if (f_read && f_write) {
                for (uint64_t i = 0; i < ov_len; ++i) {
                    const uint16_t pa = static_cast<uint16_t>(phys_off + i);
                    const uint8_t old_phys = mem_[pa];
                    if (!is_ecat_readonly_reg(pa)) {
                        mem_[pa] = dg_data[dg_off + static_cast<std::size_t>(i)];
                        any_write = true;
                    }
                    dg_data[dg_off + static_cast<std::size_t>(i)] = old_phys;
                    any_read = true;
                }
            } else if (f_read) {
                std::memcpy(dg_data.data() + dg_off, &mem_[phys_off], static_cast<std::size_t>(ov_len));
                any_read = true;
            } else if (f_write) {
                if (phys_off >= 0x1000U) {
                    std::memcpy(&mem_[phys_off], dg_data.data() + dg_off, static_cast<std::size_t>(ov_len));
                    any_write = true;
                } else {
                    for (uint64_t i = 0; i < ov_len; ++i) {
                        const uint16_t pa = static_cast<uint16_t>(phys_off + i);
                        if (!is_ecat_readonly_reg(pa)) {
                            mem_[pa] = dg_data[dg_off + static_cast<std::size_t>(i)];
                            any_write = true;
                        }
                    }
                }
            }

            if (f_write && sm2_valid && ranges_overlap(phys_off, ov_len, sm2.start_addr, sm2.length)) {
                touched_sm2 = true;
            }
            continue;
        }

        // Exact ET1100 bit-level mapping path using 64-bit bit indices (safe for logical_addr >= 0x20000000!)
        const uint64_t log_bit_begin = f_log_start * 8ULL + f.logical_start_bit;
        const uint64_t log_bit_end = (f_log_start + f_len - 1ULL) * 8ULL + f.logical_stop_bit;
        if (log_bit_end < log_bit_begin) continue;
        const uint64_t total_bits = log_bit_end - log_bit_begin + 1ULL;
        const uint64_t phys_bit_begin = static_cast<uint64_t>(f.physical_start_addr) * 8ULL + f.physical_start_bit;

        for (uint64_t k = 0; k < total_bits; ++k) {
            const uint64_t lbit = log_bit_begin + k;
            const uint64_t lbyte = lbit >> 3U;
            const uint8_t lshift = static_cast<uint8_t>(lbit & 7U);
            if (lbyte < dg_addr || lbyte >= dg_addr + dg_len) continue;

            const uint64_t pbit = phys_bit_begin + k;
            const uint64_t pbyte = pbit >> 3U;
            const uint8_t pshift = static_cast<uint8_t>(pbit & 7U);
            if (pbyte >= kMemorySize) continue;

            const std::size_t dg_idx = static_cast<std::size_t>(lbyte - dg_addr);
            const uint16_t paddr = static_cast<uint16_t>(pbyte);
            const uint8_t old_phys_bit = static_cast<uint8_t>((mem_[paddr] >> pshift) & 1U);
            const uint8_t in_dg_bit = static_cast<uint8_t>((dg_data[dg_idx] >> lshift) & 1U);

            if (f_write && !is_ecat_readonly_reg(paddr)) {
                if (in_dg_bit != 0U) {
                    mem_[paddr] = static_cast<uint8_t>(mem_[paddr] | (1U << pshift));
                } else {
                    mem_[paddr] = static_cast<uint8_t>(mem_[paddr] & ~(1U << pshift));
                }
                any_write = true;
                if (sm2_valid && paddr >= sm2.start_addr &&
                    paddr < static_cast<uint32_t>(sm2.start_addr) + sm2.length) {
                    touched_sm2 = true;
                }
            }
            if (f_read) {
                if (old_phys_bit != 0U) {
                    dg_data[dg_idx] = static_cast<uint8_t>(dg_data[dg_idx] | (1U << lshift));
                } else {
                    dg_data[dg_idx] = static_cast<uint8_t>(dg_data[dg_idx] & ~(1U << lshift));
                }
                any_read = true;
            }
        }
    }

    if (touched_sm2) {
        if (sm2.watchdog_enabled()) {
            reset_pd_watchdog(bus_time_ns);
        }
        if (on_pd_rx_) {
            on_pd_rx_(sm2_rx_pdo());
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
                }
            } else {
                // Downstream slaves write from datagram (+1)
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
            if (addr_match) {
                // Reference slave reads into datagram (+1)
                if (read_physical(ado, data, false)) {
                    dg.add_wkc(1U);
                }
            } else {
                // Downstream slaves write from datagram (+1)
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
            // Note: BWR to 0x0900 is handled specially for DC port timestamp latching by TopologyGraph
            if (ado == 0x0900U && !data.empty()) {
                dg.add_wkc(1U);
            } else if (write_physical(ado, data, bus_time_ns)) {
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

    // 1. Check Process Data Watchdog while in OP
    if (al_state_ == AlState::Op && pd_rx_seen_) {
        const auto sm2 = read_sm(2);
        const uint64_t timeout_ns = pd_watchdog_timeout_ns();
        if (sm2.enabled() && sm2.watchdog_enabled() && timeout_ns > 0ULL &&
            bus_time_ns > last_pd_rx_ns_ && (bus_time_ns - last_pd_rx_ns_) >= timeout_ns) {
            pd_wdog_expired_ = true;
            ++pd_wdog_counter_;
            proto::write_u16_le(&mem_[0x0440], 0x0000U);  // Watchdog expired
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
                mem_[0x098E] = static_cast<uint8_t>(dc_.sync0_count & 0x01U);
                const uint64_t fire_time = dc_.next_sync0_time_ns;
                dc_.next_sync0_time_ns += cyc;
                if (on_sync0_) {
                    on_sync0_(dt_sec, fire_time);
                }
            }
        }
    }

    update_dc_system_time_regs();
}

}  // namespace simucat::sim
