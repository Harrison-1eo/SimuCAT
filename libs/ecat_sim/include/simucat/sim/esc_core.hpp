#pragma once

#include <array>
#include <cmath>
#include <cstdint>
#include <deque>
#include <functional>
#include <span>
#include <vector>

#include "simucat/proto/ecat_frame.hpp"

namespace simucat::sim {

// Standard ETG.1000.6 EtherCAT State Machine (ESM) states
enum class AlState : uint8_t {
    Init   = 0x01,
    PreOp  = 0x02,
    Boot   = 0x03,
    SafeOp = 0x04,
    Op     = 0x08,
};

inline constexpr uint8_t kAlStateMask = 0x0FU;
inline constexpr uint8_t kAlErrorFlag = 0x10U;

// Standard ETG.1000.6 AL Status Codes
namespace al_status {
inline constexpr uint16_t kNoError                = 0x0000U;
inline constexpr uint16_t kUnspecifiedError       = 0x0001U;
inline constexpr uint16_t kInvalidStateChange     = 0x0011U;
inline constexpr uint16_t kUnknownRequestedState  = 0x0012U;
inline constexpr uint16_t kBootstrapNotSupported  = 0x0013U;
// ETG.1000.6 AL Status Code table.  0x0015 and 0x0016 are both described as
// "Invalid mailbox configuration"; SyncManager 0/1 failures use 0x0016.
inline constexpr uint16_t kInvalidMailboxConfig   = 0x0016U;
inline constexpr uint16_t kInvalidSmConfig        = 0x0017U;  // range/overlap
inline constexpr uint16_t kInvalidInputsAvailable = 0x0018U;
inline constexpr uint16_t kInvalidOutputs         = 0x0019U;
inline constexpr uint16_t kSyncError              = 0x001AU;
inline constexpr uint16_t kSmWatchdog             = 0x001BU;
inline constexpr uint16_t kInvalidSmTypes         = 0x001CU;
inline constexpr uint16_t kInvalidOutputConfig    = 0x001DU;
inline constexpr uint16_t kInvalidInputConfig     = 0x001EU;
inline constexpr uint16_t kInvalidWdogConfig      = 0x001FU;
inline constexpr uint16_t kPllError               = 0x0032U;
inline constexpr uint16_t kDcInvalidSyncCycleTime = 0x0035U;
// BRU5135401_04 p.135: a SYNC0 start time that is already past when DC
// is enabled is reported in AL Status Code 0x0134 as 0x002D.
inline constexpr uint16_t kSync0StartTimeError     = 0x002DU;
}  // namespace al_status

struct FmmuEntry {
    uint32_t logical_start_addr = 0;
    uint16_t length = 0;
    uint8_t logical_start_bit = 0;
    uint8_t logical_stop_bit = 0;
    uint16_t physical_start_addr = 0;
    uint8_t physical_start_bit = 0;
    uint8_t type = 0;      // bit 0 = Read, bit 1 = Write
    uint8_t activate = 0;  // bit 0 = Active
};

struct SyncManagerConfig {
    uint16_t start_addr = 0;
    uint16_t length = 0;
    uint8_t control = 0;
    uint8_t status = 0;
    uint8_t activate = 0;
    uint8_t pdi_control = 0;

    // Length == 1 has a special watchdog-only meaning in ET1100 and is not a
    // usable mailbox/process-data buffer.  Treat it as disabled for data
    // transfers, consistent with the validation rules.
    [[nodiscard]] bool enabled() const noexcept { return (activate & 0x01U) != 0U && length > 1U; }
    [[nodiscard]] bool is_mailbox() const noexcept { return (control & 0x03U) == 0x02U; }
    [[nodiscard]] bool is_ecat_write() const noexcept { return (control & 0x0CU) == 0x04U; }
    [[nodiscard]] bool watchdog_enabled() const noexcept { return (control & 0x40U) != 0U; }
};

struct DcState {
    std::array<uint32_t, 4> rx_time_port{};
    uint64_t rx_time_epu = 0;
    uint64_t local_time_ns = 0;
    int64_t system_time_offset_ns = 0;
    int64_t pll_drift_correction_ns = 0;
    uint32_t system_time_delay_ns = 0;
    int32_t last_system_time_diff_ns = 0;

    uint8_t activation_reg = 0;  // 0x0981: bit 0 SyncOut, bit 1 SYNC0, bit 2 SYNC1
    uint64_t sync0_start_time_ns = 0;
    uint32_t sync0_cycle_time_ns = 0;
    uint64_t next_sync0_time_ns = 0;
    uint64_t sync0_count = 0;
    bool sync0_armed = false;
    bool sync0_start_programmed = false;
    bool sync0_first_pulse_pending = false;

    // ET1100: 0x09A4 is the SYNC1 delay relative to a SYNC0 pulse, not an
    // independent period.  0x0998..0x099F is the read-only 64-bit Next SYNC1
    // Pulse register derived from this delay and the SYNC0 schedule.
    uint32_t sync1_delay_ns = 0;
    uint64_t sync1_count = 0;
    bool sync1_first_pulse_pending = false;

    [[nodiscard]] uint64_t system_time_ns() const noexcept {
        // ET1100 64-bit SystemTime uses unsigned modulo-2^64 arithmetic (no signed-overflow UB)
        return local_time_ns +
               static_cast<uint64_t>(system_time_offset_ns) +
               static_cast<uint64_t>(pll_drift_correction_ns);
    }

    [[nodiscard]] bool sync0_active() const noexcept {
        return (activation_reg & 0x03U) == 0x03U && sync0_cycle_time_ns > 0;
    }
    [[nodiscard]] bool sync1_active() const noexcept {
        // SYNC1 pulses are derived from SYNC0 events, so the SYNC0 timebase
        // must be active as well as the SYNC1 enable bit.
        return sync0_active() && (activation_reg & 0x04U) != 0U;
    }
};

// Software ET1100 EtherCAT Slave Controller (64KB Register + DPRAM, FMMU, SM, SII, AL, Watchdog, DC).
class EscCore {
public:
    static constexpr std::size_t kMemorySize = 65536U;
    static constexpr std::size_t kMaxFmmu = 8U;
    static constexpr std::size_t kMaxSm = 8U;

    using MailboxRxCallback = std::function<void(std::span<const uint8_t>)>;
    using AlTransitionValidator = std::function<uint16_t(AlState old_state, AlState new_state)>;
    using AlStateChangeCallback = std::function<void(AlState old_state, AlState new_state)>;
    using Sync0Callback = std::function<void(double dt_sec, uint64_t system_time_ns)>;
    using Sync1Callback = Sync0Callback;
    using ProcessDataRxCallback = std::function<void(std::span<const uint8_t>)>;

    EscCore();

    // Loads an SII EEPROM image and applies its station alias / default SM
    // layout.  Returns true only when the image is structurally valid and the
    // complete candidate configuration was accepted.  On failure the image is
    // still retained for inspection but the live SM layout is left unchanged;
    // sii_apply_ok() reports the last result (also after an SII Reload).
    bool load_sii_image(std::vector<uint8_t> image);
    [[nodiscard]] bool sii_apply_ok() const noexcept { return sii_apply_ok_; }
    [[nodiscard]] const std::vector<uint8_t>& sii_image() const noexcept { return sii_image_; }

    // Configures port physical link state (updates DL Status 0x0110).
    void set_port_link(uint8_t port, bool link_up) noexcept;
    [[nodiscard]] bool port_link(uint8_t port) const noexcept;

    // Configures whether DC SYNC0 is required for SAFEOP -> OP (true for Lexium 18ME CSP mode).
    void set_require_dc_sync0_for_op(bool required) noexcept { require_dc_sync0_for_op_ = required; }
    [[nodiscard]] bool require_dc_sync0_for_op() const noexcept { return require_dc_sync0_for_op_; }

    // Applies a configured DC SYNC0 cycle (nanoseconds) through the same path
    // as a 0x09A0 register write.  Used to keep the CiA 402 1C32h/1C33h
    // cycle-time view and the actual DC scheduler coherent.
    bool set_dc_sync0_cycle_time_ns(uint32_t cycle_time_ns);
    // Consumed by TopologyGraph after a frame: true only for an addressed,
    // accepted write that latched this slave's DC port timestamps.
    [[nodiscard]] bool consume_dc_latch_request() noexcept {
        const bool requested = dc_latch_requested_;
        dc_latch_requested_ = false;
        return requested;
    }

    // Optional simulated local clock drift in ppm (e.g. +20 ppm to test FRMW
    // drift compensation).  Changing drift at runtime re-anchors the clock so
    // already-accumulated local time is not recomputed with the new rate.
    // Not noexcept: appending a bounded clock-mapping segment may allocate.
    bool set_clock_drift_ppm(double ppm);
    [[nodiscard]] double clock_drift_ppm() const noexcept { return clock_drift_ppm_; }
    // Bounded number of active drift/rate mapping segments (<= 16).
    [[nodiscard]] std::size_t clock_segment_count() const noexcept {
        return clock_segments_.size();
    }

    // Callbacks connecting EscCore to MailboxRouter and IDeviceBehavior
    void set_mailbox_rx_callback(MailboxRxCallback cb) { on_mailbox_rx_ = std::move(cb); }
    void set_al_validator(AlTransitionValidator cb) { al_validator_ = std::move(cb); }
    void set_al_state_change_callback(AlStateChangeCallback cb) { on_al_state_change_ = std::move(cb); }
    void set_sync0_callback(Sync0Callback cb) { on_sync0_ = std::move(cb); }
    void set_sync1_callback(Sync1Callback cb) { on_sync1_ = std::move(cb); }
    void set_process_data_rx_callback(ProcessDataRxCallback cb) { on_pd_rx_ = std::move(cb); }

    // Frame transaction boundary used by TopologyGraph.  Process-data RX
    // events are coalesced to one callback per slave after all datagrams in a
    // frame have been processed.  Callers that drive process_datagram directly
    // (without begin_frame) retain the old immediate callback behavior.
    void begin_frame();
    void end_frame();
    // True for the callback being delivered when the SM2 write that scheduled
    // it happened while SYNC0 was inactive (FreeRun/SM-synchronous path).
    // A later DC activation in the same frame must not suppress that event.
    [[nodiscard]] bool pd_rx_event_was_freerun() const noexcept {
        return pd_rx_event_was_freerun_;
    }

    // PDI watchdog.  A PDI heartbeat/kick is local-application activity and is
    // independent of EtherCAT frames.  TopologyGraph kicks it whenever a
    // device cycle runs; integrators can also call kick_pdi_watchdog().
    // A zero 0x0410 timeout disables the watchdog.  Expiry is reported by
    // pdi_watchdog_expired() and increments the write-to-clear 0x0443 counter.
    // PDI watchdog OK/expired is reflected in DL Status 0x0110 bit 1.
    // 0x0440..0x0441 is the read-only 16-bit PD watchdog status (only bit 0
    // is defined: PD watchdog OK); PD and PDI counters are 0x0442 and 0x0443.
    void kick_pdi_watchdog(uint64_t bus_time_ns) noexcept;
    [[nodiscard]] bool pdi_watchdog_expired() const noexcept { return pdi_wdog_expired_; }
    [[nodiscard]] uint64_t pdi_watchdog_timeout_ns() const noexcept;
    [[nodiscard]] uint8_t pdi_watchdog_counter() const noexcept { return pdi_wdog_counter_; }
    [[nodiscard]] bool pd_rx_event_pending() const noexcept { return pd_rx_pending_; }

    // Queues an outgoing mailbox frame into SM1 (sets SM1 Status Mailbox Full bit 0x08).
    // The queue is bounded so an unresponsive master cannot exhaust memory.
    bool push_mailbox_tx(std::span<const uint8_t> frame);
    static constexpr std::size_t kMaxMailboxTxQueue = 64U;
    static constexpr std::size_t kMaxMailboxTxQueueBytes = 64U * 1024U;
    [[nodiscard]] std::size_t mailbox_tx_queue_size() const noexcept { return mbx_tx_queue_.size(); }
    [[nodiscard]] std::size_t mailbox_tx_queue_bytes() const noexcept { return mbx_tx_queued_bytes_; }
    [[nodiscard]] bool mailbox_tx_queue_full() const noexcept {
        return mbx_tx_queue_.size() >= kMaxMailboxTxQueue ||
               mbx_tx_queued_bytes_ >= kMaxMailboxTxQueueBytes;
    }

    // Direct access to process data buffers (SM2 = Outputs RxPDO, SM3 = Inputs TxPDO).
    [[nodiscard]] std::span<const uint8_t> sm2_rx_pdo() const noexcept;
    [[nodiscard]] std::span<uint8_t> sm3_tx_pdo() noexcept;

    // Station addressing & AL state queries
    [[nodiscard]] uint16_t station_address() const noexcept;
    [[nodiscard]] uint16_t station_alias() const noexcept;
    [[nodiscard]] bool alias_enabled() const noexcept;
    [[nodiscard]] AlState al_state() const noexcept { return al_state_; }
    [[nodiscard]] bool al_error() const noexcept { return al_error_; }
    [[nodiscard]] uint16_t al_status_code() const noexcept { return al_status_code_; }
    [[nodiscard]] const DcState& dc_state() const noexcept { return dc_; }
    [[nodiscard]] bool pd_watchdog_expired() const noexcept { return pd_wdog_expired_; }

    // Reads FMMU / SM config structs from live register space
    [[nodiscard]] FmmuEntry read_fmmu(std::size_t idx) const noexcept;
    [[nodiscard]] SyncManagerConfig read_sm(std::size_t idx) const noexcept;

    // Raw register/RAM access (for tests and inspection)
    [[nodiscard]] uint8_t read_u8(uint16_t addr) const noexcept { return mem_[addr]; }
    [[nodiscard]] uint16_t read_u16(uint16_t addr) const noexcept;
    [[nodiscard]] uint32_t read_u32(uint16_t addr) const noexcept;
    [[nodiscard]] uint64_t read_u64(uint16_t addr) const noexcept;

    // Latches DC port receive timestamp (called by TopologyGraph on BWR 0x0900 port ingress/return).
    void latch_dc_port_time(uint8_t port, uint64_t bus_time_ns) noexcept;

    // Processes a single EtherCAT datagram in place (zero-allocation, exact ETG.1000.4 WKC rules).
    void process_datagram(proto::DatagramView& dg, uint64_t bus_time_ns);
    // TopologyGraph overload: frmw_reference_seen carries per-datagram state in
    // forwarding order so configured FRMW only writes/counts slaves after the
    // reference slave that actually performed the read.
    void process_datagram(proto::DatagramView& dg, uint64_t bus_time_ns,
                          bool& frmw_reference_seen);

    // Advances local DC clock, checks Process Data and PDI watchdogs, and
    // fires DC SYNC0 / SYNC1 callbacks at their programmed schedule.
    void step_time(uint64_t bus_time_ns);

    // Force an AL error transition from the application/device layer (e.g. Watchdog or Sync error).
    void raise_al_error(AlState fallback_state, uint16_t status_code);

private:
    bool read_physical(uint16_t ado, std::span<uint8_t> out, bool bitwise_or);
    bool write_physical(uint16_t ado, std::span<const uint8_t> in, uint64_t bus_time_ns);
    void process_logical(proto::DatagramView& dg, uint64_t bus_time_ns);
    void process_datagram_impl(proto::DatagramView& dg, uint64_t bus_time_ns,
                               bool& frmw_reference_seen);

    void update_dl_status_reg() noexcept;
    void update_al_status_regs() noexcept;
    void update_dc_system_time_regs() noexcept;
    void handle_al_control_write(uint16_t req);
    void handle_sii_command();
    void handle_dc_frmw_write(std::span<const uint8_t> ref_time_bytes);
    void try_load_next_tx_mailbox();
    void reset_pd_watchdog(uint64_t bus_time_ns) noexcept;
    bool apply_sii_configuration();

    void advance_local_clock(uint64_t bus_time_ns);
    [[nodiscard]] uint64_t local_time_at(uint64_t bus_time_ns) const noexcept;
    [[nodiscard]] uint64_t pd_watchdog_timeout_ns() const noexcept;
    void restart_dc_sync0_schedule() noexcept;
    [[nodiscard]] uint64_t next_sync1_pulse_ns() const noexcept;

    std::array<uint8_t, kMemorySize> mem_{};
    std::vector<uint8_t> sii_image_;
    std::array<bool, 4> port_links_{false, false, false, false};

    AlState al_state_ = AlState::Init;
    bool al_error_ = false;
    uint16_t al_status_code_ = al_status::kNoError;
    bool require_dc_sync0_for_op_ = false;

    // Watchdog tracking
    uint64_t last_pd_rx_ns_ = 0;
    bool pd_rx_seen_ = false;
    bool pd_wdog_expired_ = false;
    uint8_t pd_wdog_counter_ = 0;

    // PDI watchdog: local application heartbeat, normally armed when the
    // slave leaves INIT (a direct 0x0410 write or kick may also arm it).
    // pdi_wdog_expired_ latches until a kick or timeout reconfiguration.
    bool pdi_wdog_armed_ = false;
    bool pdi_wdog_expired_ = false;
    uint8_t pdi_wdog_counter_ = 0;
    uint64_t last_pdi_activity_ns_ = 0;

    // Per-frame process-data RX coalescing.
    bool in_frame_ = false;
    bool pd_rx_pending_ = false;
    bool pd_rx_pending_freerun_ = false;
    bool pd_rx_event_was_freerun_ = false;
    // Per-frame bit coverage of SM2 writes.  A watchdog trigger / PD RX event
    // is raised only after the complete output image was written (possibly by
    // several datagrams in the same frame).
    std::vector<uint8_t> sm2_frame_coverage_;

    // SII load/apply result (false for malformed images or rejected SM layout).
    bool sii_apply_ok_ = false;

    // Mailbox TX queue for SM1
    std::deque<std::vector<uint8_t>> mbx_tx_queue_;
    std::size_t mbx_tx_queued_bytes_ = 0U;

    // DC state
    static constexpr std::size_t kMaxClockSegments = 16U;
    struct ClockSegment {
        uint64_t bus_begin_ns = 0;
        uint64_t local_begin_ns = 0;
        double ppm = 0.0;
    };
    DcState dc_;
    bool dc_latch_requested_ = false;
    std::deque<uint64_t> pending_sync1_pulses_;
    std::vector<ClockSegment> clock_segments_;
    double clock_drift_ppm_ = 0.0;
    double drift_accum_ns_ = 0.0;
    uint64_t last_bus_time_ns_ = 0;
    bool has_clock_anchor_ = false;
    uint64_t clock_anchor_bus_ns_ = 0;
    uint64_t clock_anchor_local_ns_ = 0;

    // Callbacks
    MailboxRxCallback on_mailbox_rx_;
    AlTransitionValidator al_validator_;
    AlStateChangeCallback on_al_state_change_;
    Sync0Callback on_sync0_;
    Sync0Callback on_sync1_;
    ProcessDataRxCallback on_pd_rx_;
};

}  // namespace simucat::sim
