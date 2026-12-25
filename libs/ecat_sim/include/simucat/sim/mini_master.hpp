#pragma once

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "simucat/proto/ecat_frame.hpp"
#include "simucat/sim/esc_core.hpp"
#include "simucat/sim/transport.hpp"

namespace simucat::sim {

struct SiiIdentity {
    uint32_t vendor_id = 0;
    uint32_t product_code = 0;
    uint32_t revision_no = 0;
    uint32_t serial_no = 0;
    uint16_t rx_mbox_offset = 0;
    uint16_t rx_mbox_size = 0;
    uint16_t tx_mbox_offset = 0;
    uint16_t tx_mbox_size = 0;
    uint16_t mbox_protocols = 0;
};

struct SdoResult {
    bool ok = false;
    uint32_t abort_code = 0;
    std::vector<uint8_t> data;
};

struct SdoObjectDesc {
    bool ok = false;
    uint32_t abort_code = 0;  // non-zero when the slave sent an SDO Info Error
    uint16_t index = 0;
    uint16_t data_type = 0;
    uint8_t max_sub = 0;
    uint8_t object_code = 0;
    std::string name;
};

struct SdoEntryDesc {
    bool ok = false;
    uint32_t abort_code = 0;
    uint16_t index = 0;
    uint8_t sub_index = 0;
    uint8_t value_info = 0;
    uint16_t data_type = 0;
    uint16_t bit_length = 0;
    uint16_t obj_access = 0;
    std::string name;
};

// Result of the CoE SDO Information Get OD List service.  For ListType 0 the
// reply is not an index array: ok is true, indices stays empty and counts[] is
// filled with the five object counts (all, RxPDO-mappable, TxPDO-mappable,
// stored for replacement, startup parameters).
struct SdoOdListResult {
    bool ok = false;
    uint32_t abort_code = 0;
    std::vector<uint16_t> indices;
    std::array<uint16_t, 5> counts{};
    [[nodiscard]] std::size_t size() const noexcept { return indices.size(); }
    [[nodiscard]] bool empty() const noexcept { return indices.empty(); }
    auto begin() noexcept { return indices.begin(); }
    auto end() noexcept { return indices.end(); }
    auto begin() const noexcept { return indices.begin(); }
    auto end() const noexcept { return indices.end(); }
    [[nodiscard]] const std::vector<uint16_t>& data() const noexcept { return indices; }
};
using SdoInfoOdListResult = SdoOdListResult;

// Lightweight C++ EtherCAT Master for deterministic L1/L2 testing over any ITransport.
class MiniMaster {
public:
    explicit MiniMaster(ITransport& transport, int recv_timeout_ms = 500);

    // Low-level single-datagram transactions (return WKC or nullopt on transport/parse failure)
    std::optional<uint16_t> brd(uint16_t ado, std::span<uint8_t> data);
    std::optional<uint16_t> bwr(uint16_t ado, std::span<const uint8_t> data);
    std::optional<uint16_t> aprd(uint16_t adp, uint16_t ado, std::span<uint8_t> data);
    std::optional<uint16_t> apwr(uint16_t adp, uint16_t ado, std::span<const uint8_t> data);
    std::optional<uint16_t> fprd(uint16_t station_addr, uint16_t ado, std::span<uint8_t> data);
    std::optional<uint16_t> fpwr(uint16_t station_addr, uint16_t ado, std::span<const uint8_t> data);
    std::optional<uint16_t> frmw(uint16_t ref_station_addr, uint16_t ado, std::span<uint8_t> data);
    std::optional<uint16_t> lrd(uint32_t logical_addr, std::span<uint8_t> data);
    std::optional<uint16_t> lwr(uint32_t logical_addr, std::span<const uint8_t> data);
    std::optional<uint16_t> lrw(uint32_t logical_addr, std::span<uint8_t> data);

    // Multi-datagram transaction helper
    std::optional<std::vector<uint8_t>> transact_frame(const proto::FrameBuilder& builder);

    // High-level EtherCAT master discovery & configuration operations
    uint16_t scan_bus();
    bool assign_station_addresses(uint16_t count, uint16_t base_addr = 0x1001U);

    // SII EEPROM operations via ESC registers 0x0502..0x050F
    std::optional<uint32_t> read_sii_u32(uint16_t station_addr, uint16_t word_addr);
    std::optional<SiiIdentity> read_sii_identity(uint16_t station_addr);

    // AL State Machine
    bool request_al_state(uint16_t station_addr, AlState target, bool ack_error = false);
    std::optional<uint16_t> read_al_status(uint16_t station_addr);
    std::optional<uint16_t> read_al_status_code(uint16_t station_addr);

    // FMMU configuration (writes 16-byte FMMU descriptor to 0x0600 + fmmu_idx * 16)
    bool configure_fmmu(uint16_t station_addr, uint8_t fmmu_idx, const FmmuEntry& entry);

    // CoE SDO over Mailbox (SM0/SM1)
    SdoResult sdo_download(uint16_t station_addr,
                           uint16_t index,
                           uint8_t sub_index,
                           std::span<const uint8_t> data,
                           bool complete_access = false,
                           uint16_t sm0_addr = 0U,
                           uint16_t sm0_size = 0U,
                           uint16_t sm1_addr = 0U,
                           uint16_t sm1_size = 0U);

    SdoResult sdo_upload(uint16_t station_addr,
                         uint16_t index,
                         uint8_t sub_index,
                         bool complete_access = false,
                         uint16_t sm0_addr = 0U,
                         uint16_t sm0_size = 0U,
                         uint16_t sm1_addr = 0U,
                         uint16_t sm1_size = 0U);

    // Clear the per-station expected mailbox counter after a deliberate peer
    // restart/replacement (normal replies must otherwise increment 1..7).
    void reset_mailbox_counters() noexcept { last_rx_counter_.clear(); }

    // CoE SDO Information Service
    SdoOdListResult sdo_info_od_list(uint16_t station_addr,
                                     uint16_t list_type = 1U,
                                     uint16_t sm0_addr = 0U,
                                     uint16_t sm0_size = 0U,
                                     uint16_t sm1_addr = 0U,
                                     uint16_t sm1_size = 0U);

    // Convenience wrapper for the ListType 0 object-quantity response.
    SdoOdListResult sdo_info_object_counts(uint16_t station_addr,
                                           uint16_t sm0_addr = 0U,
                                           uint16_t sm0_size = 0U,
                                           uint16_t sm1_addr = 0U,
                                           uint16_t sm1_size = 0U);

    SdoObjectDesc sdo_info_obj_desc(uint16_t station_addr,
                                    uint16_t index,
                                    uint16_t sm0_addr = 0U,
                                    uint16_t sm0_size = 0U,
                                    uint16_t sm1_addr = 0U,
                                    uint16_t sm1_size = 0U);

    SdoEntryDesc sdo_info_entry_desc(uint16_t station_addr,
                                     uint16_t index,
                                     uint8_t sub_index,
                                     uint16_t sm0_addr = 0U,
                                     uint16_t sm0_size = 0U,
                                     uint16_t sm1_addr = 0U,
                                     uint16_t sm1_size = 0U);

    // Distributed Clocks full setup: BWR 0x0900 -> propagation delays -> offset alignment -> SYNC0
    bool configure_dc_chain(const std::vector<uint16_t>& station_addrs,
                            uint32_t sync0_cycle_ns,
                            uint64_t start_lead_ns = 2'000'000ULL);

    // Cyclic multi-datagram frame: FRMW 0x0910 (DC drift) + LRW (Process Image)
    std::optional<std::pair<uint16_t, uint16_t>> cyclic_dc_lrw(uint16_t ref_station_addr,
                                                               uint32_t logical_addr,
                                                               std::span<uint8_t> process_image);

private:
    bool send_mailbox_req(uint16_t station_addr,
                          uint16_t sm0_addr,
                          uint16_t sm0_size,
                          uint8_t mbx_type,
                          std::span<const uint8_t> payload);

    std::optional<std::vector<uint8_t>> recv_mailbox_resp(uint16_t station_addr,
                                                          uint16_t sm1_addr,
                                                          uint16_t sm1_size);

    uint8_t next_idx() noexcept { return ++dg_idx_; }
    uint8_t next_mbx_cnt() noexcept {
        mbx_cnt_ = static_cast<uint8_t>((mbx_cnt_ % 7U) + 1U);
        return mbx_cnt_;
    }

    using Clock = std::chrono::steady_clock;
    [[nodiscard]] Clock::time_point effective_deadline() const noexcept {
        const auto by_recv = Clock::now() +
                             std::chrono::milliseconds(std::max(0, recv_timeout_ms_));
        return (operation_deadline_ && *operation_deadline_ < by_recv)
                   ? *operation_deadline_
                   : by_recv;
    }

    ITransport& transport_;
    int recv_timeout_ms_ = 500;
    std::optional<Clock::time_point> operation_deadline_;
    uint8_t dg_idx_ = 0;
    uint8_t mbx_cnt_ = 0;
    // Last accepted SM1 mailbox counter per station (used to reject replayed
    // or zero-counter mailbox responses).
    std::map<uint16_t, uint8_t> last_rx_counter_;
};

}  // namespace simucat::sim
