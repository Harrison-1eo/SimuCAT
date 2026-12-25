#include "simucat/sim/mini_master.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>

#include "simucat/proto/endian.hpp"
#include "simucat/sim/mailbox_router.hpp"

namespace simucat::sim {

namespace {
bool resolve_mailbox_layout(MiniMaster& master, uint16_t station_addr,
                            uint16_t& sm0_addr, uint16_t& sm0_size,
                            uint16_t& sm1_addr, uint16_t& sm1_size) {
    if (sm0_addr != 0U && sm0_size != 0U && sm1_addr != 0U && sm1_size != 0U) {
        return true;
    }
    const auto id = master.read_sii_identity(station_addr);
    if (!id.has_value()) return false;
    if (sm0_addr == 0U) sm0_addr = id->rx_mbox_offset;
    if (sm0_size == 0U) sm0_size = id->rx_mbox_size;
    if (sm1_addr == 0U) sm1_addr = id->tx_mbox_offset;
    if (sm1_size == 0U) sm1_size = id->tx_mbox_size;
    return sm0_addr != 0U && sm0_size != 0U && sm1_addr != 0U && sm1_size != 0U;
}

bool sdo_response_has_target(std::span<const uint8_t> body, uint16_t index,
                             uint8_t sub_index) noexcept {
    // CoE header(2) + SDO command(1) + Index(2) + SubIndex(1).
    return body.size() >= 6U && proto::read_u16_le(body.data() + 3U) == index &&
           body[5] == sub_index;
}
// RAII one-operation deadline.  Nested high-level calls (for example SDO
// layout discovery inside sdo_upload) inherit the outer budget instead of
// restarting it and multiplying recv_timeout_ms.
class OperationDeadlineScope {
public:
    OperationDeadlineScope(std::optional<std::chrono::steady_clock::time_point>& slot,
                           int timeout_ms)
        : slot_(slot), installed_(!slot_.has_value()) {
        if (installed_) {
            slot_ = std::chrono::steady_clock::now() +
                    std::chrono::milliseconds(std::max(0, timeout_ms));
        }
    }
    ~OperationDeadlineScope() {
        if (installed_) slot_.reset();
    }
    OperationDeadlineScope(const OperationDeadlineScope&) = delete;
    OperationDeadlineScope& operator=(const OperationDeadlineScope&) = delete;

private:
    std::optional<std::chrono::steady_clock::time_point>& slot_;
    bool installed_;
};
}  // namespace

MiniMaster::MiniMaster(ITransport& transport, int recv_timeout_ms)
    : transport_(transport), recv_timeout_ms_(recv_timeout_ms) {}

std::optional<std::vector<uint8_t>> MiniMaster::transact_frame(const proto::FrameBuilder& builder) {
    auto tx = builder.build();
    auto tx_view = proto::FrameView::parse(tx);
    if (!tx_view) return std::nullopt;
    if (!transport_.send_frame(tx)) {
        return std::nullopt;
    }
    const auto deadline = effective_deadline();
    const bool bounded = recv_timeout_ms_ > 0;
    std::vector<uint8_t> rx(proto::kMaxEthFrameSize + 64U, 0U);
    for (;;) {
        rx.resize(proto::kMaxEthFrameSize + 64U);
        int wait_ms = recv_timeout_ms_;
        if (bounded) {
            const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - std::chrono::steady_clock::now()).count();
            if (remaining <= 0) return std::nullopt;
            wait_ms = static_cast<int>(std::min<int64_t>(remaining, recv_timeout_ms_));
            if (wait_ms <= 0) wait_ms = 1;
        }
        auto n = transport_.recv_frame(rx, wait_ms);
        if (!n.has_value()) return std::nullopt;
        rx.resize(*n);
        auto rx_view = proto::FrameView::parse(rx);
        bool matches = rx_view && rx_view->datagram_count() == tx_view->datagram_count();
        // Correlate every reply datagram with the request: stale, reordered or
        // unrelated EtherCAT frames must never be consumed as this transaction's
        // register/PDO data.  APxx auto-increment legitimately changes ADP, so
        // only ADP is exempt for those commands.
        for (std::size_t i = 0; matches && i < tx_view->datagram_count(); ++i) {
            auto a = tx_view->datagram_at(i);
            auto b = rx_view->datagram_at(i);
            if (!a || !b) { matches = false; break; }
            if (a->raw_cmd() != b->raw_cmd() || a->idx() != b->idx() ||
                a->ado() != b->ado() || a->data().size() != b->data().size()) {
                matches = false;
                break;
            }
            if (!proto::is_auto_increment_cmd(a->cmd()) &&
                !proto::is_broadcast_cmd(a->cmd()) && a->adp() != b->adp()) {
                matches = false;
                break;
            }
            if (proto::is_logical_cmd(a->cmd()) &&
                a->logical_addr() != b->logical_addr()) {
                matches = false;
                break;
            }
        }
        if (matches) return rx;
        // A wrong/duplicate reply is discarded and we keep waiting for the
        // actual reply within the SAME transaction deadline.  Returning early
        // used to leave the correct reply queued and desynchronise the stream.
        if (!bounded) return std::nullopt;
    }
}

std::optional<uint16_t> MiniMaster::brd(uint16_t ado, std::span<uint8_t> data) {
    proto::FrameBuilder fb;
    fb.add_datagram(proto::Command::BRD, next_idx(), 0U, ado, data);
    auto rx = transact_frame(fb);
    if (!rx) return std::nullopt;
    auto view = proto::FrameView::parse(*rx);
    if (!view) return std::nullopt;
    auto dg = view->datagram_at(0);
    if (!dg || dg->data().size() != data.size()) return std::nullopt;
    std::memcpy(data.data(), dg->data().data(), data.size());
    return dg->wkc();
}

std::optional<uint16_t> MiniMaster::bwr(uint16_t ado, std::span<const uint8_t> data) {
    proto::FrameBuilder fb;
    fb.add_datagram(proto::Command::BWR, next_idx(), 0U, ado, data);
    auto rx = transact_frame(fb);
    if (!rx) return std::nullopt;
    auto view = proto::FrameView::parse(*rx);
    if (!view) return std::nullopt;
    auto dg = view->datagram_at(0);
    return dg ? std::optional<uint16_t>(dg->wkc()) : std::nullopt;
}

std::optional<uint16_t> MiniMaster::aprd(uint16_t adp, uint16_t ado, std::span<uint8_t> data) {
    proto::FrameBuilder fb;
    fb.add_datagram(proto::Command::APRD, next_idx(), adp, ado, data);
    auto rx = transact_frame(fb);
    if (!rx) return std::nullopt;
    auto view = proto::FrameView::parse(*rx);
    if (!view) return std::nullopt;
    auto dg = view->datagram_at(0);
    if (!dg || dg->data().size() != data.size()) return std::nullopt;
    std::memcpy(data.data(), dg->data().data(), data.size());
    return dg->wkc();
}

std::optional<uint16_t> MiniMaster::apwr(uint16_t adp, uint16_t ado, std::span<const uint8_t> data) {
    proto::FrameBuilder fb;
    fb.add_datagram(proto::Command::APWR, next_idx(), adp, ado, data);
    auto rx = transact_frame(fb);
    if (!rx) return std::nullopt;
    auto view = proto::FrameView::parse(*rx);
    if (!view) return std::nullopt;
    auto dg = view->datagram_at(0);
    return dg ? std::optional<uint16_t>(dg->wkc()) : std::nullopt;
}

std::optional<uint16_t> MiniMaster::fprd(uint16_t station_addr, uint16_t ado, std::span<uint8_t> data) {
    proto::FrameBuilder fb;
    fb.add_datagram(proto::Command::FPRD, next_idx(), station_addr, ado, data);
    auto rx = transact_frame(fb);
    if (!rx) return std::nullopt;
    auto view = proto::FrameView::parse(*rx);
    if (!view) return std::nullopt;
    auto dg = view->datagram_at(0);
    if (!dg || dg->data().size() != data.size()) return std::nullopt;
    std::memcpy(data.data(), dg->data().data(), data.size());
    return dg->wkc();
}

std::optional<uint16_t> MiniMaster::fpwr(uint16_t station_addr, uint16_t ado, std::span<const uint8_t> data) {
    proto::FrameBuilder fb;
    fb.add_datagram(proto::Command::FPWR, next_idx(), station_addr, ado, data);
    auto rx = transact_frame(fb);
    if (!rx) return std::nullopt;
    auto view = proto::FrameView::parse(*rx);
    if (!view) return std::nullopt;
    auto dg = view->datagram_at(0);
    return dg ? std::optional<uint16_t>(dg->wkc()) : std::nullopt;
}

std::optional<uint16_t> MiniMaster::frmw(uint16_t ref_station_addr, uint16_t ado, std::span<uint8_t> data) {
    proto::FrameBuilder fb;
    fb.add_datagram(proto::Command::FRMW, next_idx(), ref_station_addr, ado, data);
    auto rx = transact_frame(fb);
    if (!rx) return std::nullopt;
    auto view = proto::FrameView::parse(*rx);
    if (!view) return std::nullopt;
    auto dg = view->datagram_at(0);
    if (!dg || dg->data().size() != data.size()) return std::nullopt;
    std::memcpy(data.data(), dg->data().data(), data.size());
    return dg->wkc();
}

std::optional<uint16_t> MiniMaster::lrd(uint32_t logical_addr, std::span<uint8_t> data) {
    proto::FrameBuilder fb;
    fb.add_logical_datagram(proto::Command::LRD, next_idx(), logical_addr, data);
    auto rx = transact_frame(fb);
    if (!rx) return std::nullopt;
    auto view = proto::FrameView::parse(*rx);
    if (!view) return std::nullopt;
    auto dg = view->datagram_at(0);
    if (!dg || dg->data().size() != data.size()) return std::nullopt;
    std::memcpy(data.data(), dg->data().data(), data.size());
    return dg->wkc();
}

std::optional<uint16_t> MiniMaster::lwr(uint32_t logical_addr, std::span<const uint8_t> data) {
    proto::FrameBuilder fb;
    fb.add_logical_datagram(proto::Command::LWR, next_idx(), logical_addr, data);
    auto rx = transact_frame(fb);
    if (!rx) return std::nullopt;
    auto view = proto::FrameView::parse(*rx);
    if (!view) return std::nullopt;
    auto dg = view->datagram_at(0);
    return dg ? std::optional<uint16_t>(dg->wkc()) : std::nullopt;
}

std::optional<uint16_t> MiniMaster::lrw(uint32_t logical_addr, std::span<uint8_t> data) {
    proto::FrameBuilder fb;
    fb.add_logical_datagram(proto::Command::LRW, next_idx(), logical_addr, data);
    auto rx = transact_frame(fb);
    if (!rx) return std::nullopt;
    auto view = proto::FrameView::parse(*rx);
    if (!view) return std::nullopt;
    auto dg = view->datagram_at(0);
    if (!dg || dg->data().size() != data.size()) return std::nullopt;
    std::memcpy(data.data(), dg->data().data(), data.size());
    return dg->wkc();
}

uint16_t MiniMaster::scan_bus() {
    std::array<uint8_t, 2> buf{};
    auto wkc = brd(0x0000U, buf);
    return wkc.value_or(0U);
}

bool MiniMaster::assign_station_addresses(uint16_t count, uint16_t base_addr) {
    for (uint16_t i = 0; i < count; ++i) {
        const uint16_t adp = static_cast<uint16_t>(0U - i);  // 0, 0xFFFF, 0xFFFE...
        std::array<uint8_t, 2> addr_bytes{};
        proto::write_u16_le(addr_bytes.data(), static_cast<uint16_t>(base_addr + i));
        auto wkc = apwr(adp, 0x0010U, addr_bytes);
        if (!wkc || *wkc != 1U) return false;
    }
    return true;
}

std::optional<uint32_t> MiniMaster::read_sii_u32(uint16_t station_addr, uint16_t word_addr) {
    // Write SII Control/Status (0x0100 = Read) + Word Address (0x0504..0x0507) in one FPWR
    std::array<uint8_t, 6> cmd{};
    proto::write_u16_le(cmd.data() + 0, 0x0100U);
    proto::write_u32_le(cmd.data() + 2, word_addr);
    auto wkc = fpwr(station_addr, 0x0502U, cmd);
    if (!wkc || *wkc != 1U) return std::nullopt;

    // Poll until not busy (bit 15 == 0), bounded by one caller-level timeout
    // rather than multiplying recv_timeout_ms by 20 per SII word.
    const auto deadline = effective_deadline();
    bool ready = false;
    for (int tries = 0; tries < 20; ++tries) {
        if (recv_timeout_ms_ > 0 && std::chrono::steady_clock::now() >= deadline) break;
        std::array<uint8_t, 2> st{};
        auto rwkc = fprd(station_addr, 0x0502U, st);
        if (!rwkc || *rwkc != 1U) return std::nullopt;
        const uint16_t ctrl = proto::read_u16_le(st.data());
        if ((ctrl & 0x8000U) == 0U) {
            if ((ctrl & 0x2000U) != 0U) return std::nullopt;
            ready = true;
            break;
        }
    }
    if (!ready) return std::nullopt;

    std::array<uint8_t, 4> data{};
    auto dwkc = fprd(station_addr, 0x0508U, data);
    if (!dwkc || *dwkc != 1U) return std::nullopt;
    return proto::read_u32_le(data.data());
}

std::optional<SiiIdentity> MiniMaster::read_sii_identity(uint16_t station_addr) {
    OperationDeadlineScope operation_scope(operation_deadline_, recv_timeout_ms_);
    auto v = read_sii_u32(station_addr, 0x0008U);
    auto p = read_sii_u32(station_addr, 0x000AU);
    auto r = read_sii_u32(station_addr, 0x000CU);
    auto s = read_sii_u32(station_addr, 0x000EU);
    auto rxm = read_sii_u32(station_addr, 0x0018U);
    auto txm = read_sii_u32(station_addr, 0x001AU);
    auto proto = read_sii_u32(station_addr, 0x001CU);
    if (!v || !p || !r || !s || !rxm || !txm || !proto) return std::nullopt;

    SiiIdentity id;
    id.vendor_id = *v;
    id.product_code = *p;
    id.revision_no = *r;
    id.serial_no = *s;
    id.rx_mbox_offset = static_cast<uint16_t>(*rxm & 0xFFFFU);
    id.rx_mbox_size = static_cast<uint16_t>((*rxm >> 16U) & 0xFFFFU);
    id.tx_mbox_offset = static_cast<uint16_t>(*txm & 0xFFFFU);
    id.tx_mbox_size = static_cast<uint16_t>((*txm >> 16U) & 0xFFFFU);
    id.mbox_protocols = static_cast<uint16_t>(*proto & 0xFFFFU);
    return id;
}

bool MiniMaster::request_al_state(uint16_t station_addr, AlState target, bool ack_error) {
    std::array<uint8_t, 2> ctrl{};
    uint16_t req = static_cast<uint16_t>(target);
    if (ack_error) req = static_cast<uint16_t>(req | kAlErrorFlag);
    proto::write_u16_le(ctrl.data(), req);
    auto wkc = fpwr(station_addr, 0x0120U, ctrl);
    if (!wkc || *wkc != 1U) return false;

    auto st = read_al_status(station_addr);
    if (!st) return false;
    return ((*st & kAlStateMask) == static_cast<uint16_t>(target)) && ((*st & kAlErrorFlag) == 0U);
}

std::optional<uint16_t> MiniMaster::read_al_status(uint16_t station_addr) {
    std::array<uint8_t, 2> buf{};
    auto wkc = fprd(station_addr, 0x0130U, buf);
    if (!wkc || *wkc != 1U) return std::nullopt;
    return proto::read_u16_le(buf.data());
}

std::optional<uint16_t> MiniMaster::read_al_status_code(uint16_t station_addr) {
    std::array<uint8_t, 2> buf{};
    auto wkc = fprd(station_addr, 0x0134U, buf);
    if (!wkc || *wkc != 1U) return std::nullopt;
    return proto::read_u16_le(buf.data());
}

bool MiniMaster::configure_fmmu(uint16_t station_addr, uint8_t fmmu_idx, const FmmuEntry& e) {
    if (fmmu_idx >= EscCore::kMaxFmmu) return false;
    std::array<uint8_t, 16> raw{};
    proto::write_u32_le(raw.data() + 0, e.logical_start_addr);
    proto::write_u16_le(raw.data() + 4, e.length);
    raw[6] = e.logical_start_bit;
    raw[7] = e.logical_stop_bit;
    proto::write_u16_le(raw.data() + 8, e.physical_start_addr);
    raw[10] = e.physical_start_bit;
    raw[11] = e.type;
    raw[12] = e.activate;
    auto wkc = fpwr(station_addr, static_cast<uint16_t>(0x0600U + fmmu_idx * 16U), raw);
    return wkc.has_value() && *wkc == 1U;
}

bool MiniMaster::send_mailbox_req(uint16_t station_addr,
                                  uint16_t sm0_addr,
                                  uint16_t sm0_size,
                                  uint8_t mbx_type,
                                  std::span<const uint8_t> payload) {
    if (kMailboxHeaderSize + payload.size() > sm0_size) return false;
    std::vector<uint8_t> buf(sm0_size, 0U);
    MailboxHeader hdr;
    hdr.length = static_cast<uint16_t>(payload.size());
    hdr.address = station_addr;
    hdr.type = static_cast<MailboxType>(mbx_type);
    hdr.counter = next_mbx_cnt();
    hdr.encode(buf);
    std::memcpy(buf.data() + kMailboxHeaderSize, payload.data(), payload.size());
    auto wkc = fpwr(station_addr, sm0_addr, buf);
    return wkc.has_value() && *wkc == 1U;
}

std::optional<std::vector<uint8_t>> MiniMaster::recv_mailbox_resp(uint16_t station_addr,
                                                                  uint16_t sm1_addr,
                                                                  uint16_t sm1_size) {
    // Poll SM1 Status register (0x080D) bit 3 (0x08 = Mailbox Full), bounded
    // by one overall timeout instead of 32 times the per-transaction timeout.
    const auto deadline = effective_deadline();
    bool ready = false;
    for (int i = 0; i < 32; ++i) {
        if (recv_timeout_ms_ > 0 && std::chrono::steady_clock::now() >= deadline) break;
        std::array<uint8_t, 1> st{};
        auto wkc = fprd(station_addr, 0x080DU, st);
        if (wkc && *wkc == 1U && (st[0] & 0x08U) != 0U) {
            ready = true;
            break;
        }
    }
    if (!ready) return std::nullopt;

    std::vector<uint8_t> buf(sm1_size, 0U);
    auto wkc = fprd(station_addr, sm1_addr, buf);
    if (!wkc || *wkc != 1U) return std::nullopt;

    MailboxHeader hdr;
    if (!MailboxHeader::decode(buf, hdr)) return std::nullopt;
    // A response we did not ask for must not be interpreted as a CoE answer.
    // Check protocol type, destination station address and the (1..7) mailbox
    // counter; reject zero/replayed counters and malformed lengths.
    if (hdr.type != MailboxType::CoE) return std::nullopt;
    if (hdr.address != station_addr) return std::nullopt;
    if (hdr.counter == 0U) return std::nullopt;
    if (hdr.length == 0U || kMailboxHeaderSize + hdr.length > buf.size()) return std::nullopt;
    const auto last = last_rx_counter_.find(station_addr);
    if (last != last_rx_counter_.end()) {
        // Each sender increments the 3-bit mailbox counter 1..7 on every
        // mailbox reply.  Require the exact successor: this rejects both a
        // duplicate and a replay of any older response, not only the last one.
        // After a peer restart the caller can call reset_mailbox_counters().
        const uint8_t expected = static_cast<uint8_t>((last->second % 7U) + 1U);
        if (hdr.counter != expected) {
            // The mailbox datagram was already consumed by the FPRD above.
            // Record the peer's real counter so a single lost/extra response
            // cannot permanently desynchronise every subsequent SDO forever.
            // This response is still rejected for the caller as unexpected.
            last_rx_counter_[station_addr] = hdr.counter;
            return std::nullopt;
        }
    }
    last_rx_counter_[station_addr] = hdr.counter;
    return std::vector<uint8_t>(buf.begin() + static_cast<std::ptrdiff_t>(kMailboxHeaderSize),
                                buf.begin() + static_cast<std::ptrdiff_t>(kMailboxHeaderSize + hdr.length));
}

SdoResult MiniMaster::sdo_download(uint16_t station_addr,
                                   uint16_t index,
                                   uint8_t sub_index,
                                   std::span<const uint8_t> data,
                                   bool complete_access,
                                   uint16_t sm0_addr,
                                   uint16_t sm0_size,
                                   uint16_t sm1_addr,
                                   uint16_t sm1_size) {
    OperationDeadlineScope operation_scope(operation_deadline_, recv_timeout_ms_);
    SdoResult res;
    if (!resolve_mailbox_layout(*this, station_addr, sm0_addr, sm0_size, sm1_addr, sm1_size)) {
        return res;
    }
    // n is a two-bit field (0..3 unused bytes).  A zero-length value cannot
    // be represented as 4-n (n=4 would carry into the complete-access bit,
    // turning 0x23 into 0x33); it must use normal transfer with size 0.
    const bool use_expedited = (!complete_access && !data.empty() && data.size() <= 4U);

    if (use_expedited) {
        std::vector<uint8_t> coe(10U, 0U);
        proto::write_u16_le(coe.data(), 0x2000U);  // CoE Service = SDO Request (2)
        const uint8_t n = static_cast<uint8_t>(4U - data.size());
        coe[2] = static_cast<uint8_t>(0x23U | (static_cast<unsigned>(n) << 2U));  // CCS=1, e=1, s=1
        proto::write_u16_le(coe.data() + 3, index);
        coe[5] = sub_index;
        std::memcpy(coe.data() + 6, data.data(), data.size());

        if (!send_mailbox_req(station_addr, sm0_addr, sm0_size, static_cast<uint8_t>(MailboxType::CoE), coe)) {
            return res;
        }
        auto resp = recv_mailbox_resp(station_addr, sm1_addr, sm1_size);
        if (!resp || resp->size() < 10U) return res;
        if (!sdo_response_has_target(*resp, index, sub_index)) return res;
        if ((*resp)[2] == 0x80U) {
            res.abort_code = proto::read_u32_le(resp->data() + 6);
            return res;
        }
        res.ok = (((*resp)[2] >> 5U) == 3U);
        return res;
    }

    // Normal or Segmented Download
    const std::size_t max_first = (sm0_size > 16U) ? static_cast<std::size_t>(sm0_size - 16U) : 0U;
    const std::size_t first_chunk = std::min(data.size(), max_first);

    std::vector<uint8_t> coe(10U + first_chunk, 0U);
    proto::write_u16_le(coe.data(), 0x2000U);
    coe[2] = static_cast<uint8_t>(0x21U | (complete_access ? 0x10U : 0x00U));  // CCS=1, e=0, s=1
    proto::write_u16_le(coe.data() + 3, index);
    coe[5] = sub_index;
    proto::write_u32_le(coe.data() + 6, static_cast<uint32_t>(data.size()));
    if (first_chunk > 0U) {
        std::memcpy(coe.data() + 10, data.data(), first_chunk);
    }

    if (!send_mailbox_req(station_addr, sm0_addr, sm0_size, static_cast<uint8_t>(MailboxType::CoE), coe)) {
        return res;
    }
    auto resp = recv_mailbox_resp(station_addr, sm1_addr, sm1_size);
    if (!resp || resp->size() < 10U) return res;
    if (!sdo_response_has_target(*resp, index, sub_index)) return res;
    if ((*resp)[2] == 0x80U) {
        res.abort_code = proto::read_u32_le(resp->data() + 6);
        return res;
    }
    if (((*resp)[2] >> 5U) != 3U) return res;

    // Send remaining segments if data exceeded first frame.  In CoE the
    // mailbox frame length carries the segment payload; use the full space
    // available in a 9-byte mailbox+CoE+SDO-segment envelope rather than the
    // historical seven CANopen bytes.
    std::size_t offset = first_chunk;
    uint8_t toggle = 0U;
    const std::size_t max_seg = sm0_size > 9U ? static_cast<std::size_t>(sm0_size - 9U) : 1U;
    while (offset < data.size()) {
        const std::size_t chunk = std::min(data.size() - offset, max_seg);
        const bool is_last = (offset + chunk >= data.size());
        const std::size_t wire_len = std::max<std::size_t>(chunk, 7U);
        const uint8_t n = (chunk < 7U) ? static_cast<uint8_t>(7U - chunk) : 0U;

        std::vector<uint8_t> seg(3U + wire_len, 0U);
        proto::write_u16_le(seg.data(), 0x2000U);
        seg[2] = static_cast<uint8_t>(
            (static_cast<unsigned>(toggle) << 4U) |
            (static_cast<unsigned>(n) << 1U) |
            (is_last ? 0x01U : 0x00U));
        std::memcpy(seg.data() + 3, data.data() + offset, chunk);

        if (!send_mailbox_req(station_addr, sm0_addr, sm0_size, static_cast<uint8_t>(MailboxType::CoE), seg)) {
            return res;
        }
        auto sresp = recv_mailbox_resp(station_addr, sm1_addr, sm1_size);
        if (!sresp || sresp->size() < 3U) return res;
        if ((*sresp)[2] == 0x80U) {
            if (sresp->size() < 10U || !sdo_response_has_target(*sresp, index, sub_index)) return res;
            res.abort_code = proto::read_u32_le(sresp->data() + 6);
            return res;
        }
        if (((*sresp)[2] >> 5U) != 1U) return res;
        if ((((*sresp)[2] >> 4U) & 0x01U) != toggle) return res;

        offset += chunk;
        toggle ^= 1U;
    }

    res.ok = true;
    return res;
}

SdoResult MiniMaster::sdo_upload(uint16_t station_addr,
                                 uint16_t index,
                                 uint8_t sub_index,
                                 bool complete_access,
                                 uint16_t sm0_addr,
                                 uint16_t sm0_size,
                                 uint16_t sm1_addr,
                                 uint16_t sm1_size) {
    OperationDeadlineScope operation_scope(operation_deadline_, recv_timeout_ms_);
    SdoResult res;
    if (!resolve_mailbox_layout(*this, station_addr, sm0_addr, sm0_size, sm1_addr, sm1_size)) {
        return res;
    }
    std::vector<uint8_t> coe(10U, 0U);
    proto::write_u16_le(coe.data(), 0x2000U);  // SDO Request
    coe[2] = static_cast<uint8_t>(0x40U | (complete_access ? 0x10U : 0x00U));  // CCS=2
    proto::write_u16_le(coe.data() + 3, index);
    coe[5] = sub_index;

    if (!send_mailbox_req(station_addr, sm0_addr, sm0_size, static_cast<uint8_t>(MailboxType::CoE), coe)) {
        return res;
    }
    auto resp = recv_mailbox_resp(station_addr, sm1_addr, sm1_size);
    if (!resp || resp->size() < 10U) return res;
    if (!sdo_response_has_target(*resp, index, sub_index)) return res;

    const uint8_t cmd = (*resp)[2];
    if (cmd == 0x80U) {
        res.abort_code = proto::read_u32_le(resp->data() + 6);
        return res;
    }
    if ((cmd >> 5U) != 2U) return res;

    const bool expedited = (cmd & 0x02U) != 0U;
    const bool size_ind = (cmd & 0x01U) != 0U;
    if (expedited) {
        const uint8_t n = static_cast<uint8_t>((cmd >> 2U) & 0x03U);
        const std::size_t len = size_ind ? static_cast<std::size_t>(4U - n) : 4U;
        res.data.assign(resp->begin() + 6, resp->begin() + 6 + static_cast<std::ptrdiff_t>(len));
        res.ok = true;
        return res;
    }

    // Normal / Segmented Upload
    const uint32_t total_size = proto::read_u32_le(resp->data() + 6);
    if (total_size > 65536U) {
        res.abort_code = 0x06070012U;  // SDO abort: data type too high
        return res;
    }
    if (resp->size() > 10U) {
        const std::size_t avail = std::min<std::size_t>(total_size, resp->size() - 10U);
        res.data.insert(res.data.end(), resp->begin() + 10, resp->begin() + 10 + static_cast<std::ptrdiff_t>(avail));
    }

    uint8_t toggle = 0U;
    std::size_t iterations = 0U;
    while (res.data.size() < total_size && iterations++ < 16384U) {
        std::vector<uint8_t> req(10U, 0U);
        proto::write_u16_le(req.data(), 0x2000U);
        req[2] = static_cast<uint8_t>(0x60U | (static_cast<unsigned>(toggle) << 4U));  // CCS=3
        if (!send_mailbox_req(station_addr, sm0_addr, sm0_size, static_cast<uint8_t>(MailboxType::CoE), req)) {
            return res;
        }
        auto sresp = recv_mailbox_resp(station_addr, sm1_addr, sm1_size);
        if (!sresp || sresp->size() < 4U) return res;
        const uint8_t scmd = (*sresp)[2];
        if (scmd == 0x80U) {
            if (sresp->size() < 10U || !sdo_response_has_target(*sresp, index, sub_index)) return res;
            res.abort_code = proto::read_u32_le(sresp->data() + 6);
            return res;
        }
        if ((scmd >> 5U) != 0U) return res;
        if (((scmd >> 4U) & 0x01U) != toggle) return res;

        const std::size_t raw_bytes = sresp->size() - 3U;
        const uint8_t n = static_cast<uint8_t>((scmd >> 1U) & 0x07U);
        const bool is_last = (scmd & 0x01U) != 0U;
        std::size_t valid = raw_bytes;
        if (raw_bytes == 7U) {
            valid = 7U - std::min<std::size_t>(n, 7U);
        } else if (raw_bytes > 7U) {
            if (n != 0U) return res;
        } else if (!is_last) {
            return res;
        }
        if (!is_last && (valid == 0U || (raw_bytes == 7U && n != 0U))) return res;
        if (res.data.size() + valid > total_size) return res;
        if (valid == 0U && !is_last) return res;  // no progress: never spin forever on a broken peer
        res.data.insert(res.data.end(), sresp->begin() + 3, sresp->begin() + 3 + static_cast<std::ptrdiff_t>(valid));

        toggle ^= 1U;
        if (is_last) break;
    }

    res.ok = (res.data.size() == total_size);
    return res;
}

SdoOdListResult MiniMaster::sdo_info_od_list(uint16_t station_addr,
                                             uint16_t list_type,
                                             uint16_t sm0_addr,
                                             uint16_t sm0_size,
                                             uint16_t sm1_addr,
                                             uint16_t sm1_size) {
    OperationDeadlineScope operation_scope(operation_deadline_, recv_timeout_ms_);
    SdoOdListResult out;
    if (!resolve_mailbox_layout(*this, station_addr, sm0_addr, sm0_size, sm1_addr, sm1_size)) {
        return out;
    }
    std::vector<uint8_t> req(8U, 0U);
    proto::write_u16_le(req.data(), 0x8000U);  // CoE Service = SDO Info (8)
    req[2] = 0x01U;  // Get OD List Req
    proto::write_u16_le(req.data() + 6, list_type);

    if (!send_mailbox_req(station_addr, sm0_addr, sm0_size, static_cast<uint8_t>(MailboxType::CoE), req)) {
        return out;
    }

    bool first = true;
    uint16_t expected_frags = 0U;
    std::size_t total_bytes = 0U;
    for (std::size_t fragments = 0; fragments < 1024U; ++fragments) {
        auto resp = recv_mailbox_resp(station_addr, sm1_addr, sm1_size);
        if (!resp || resp->size() < 6U) return out;
        total_bytes += resp->size();
        if (total_bytes > 1024U * 1024U) return out;

        const uint8_t opbyte = (*resp)[2];
        const uint8_t op = static_cast<uint8_t>(opbyte & 0x7FU);
        if (op == 0x07U) {  // SDO Info Error
            if (resp->size() >= 10U) out.abort_code = proto::read_u32_le(resp->data() + 6);
            out.ok = false;
            out.indices.clear();
            out.counts.fill(0U);
            return out;
        }
        if (op != 0x02U) return out;
        if (resp->size() < 6U) return out;
        const uint16_t frags_left = proto::read_u16_le(resp->data() + 4);
        const bool incomplete = (opbyte & 0x80U) != 0U;
        if (incomplete != (frags_left != 0U)) return out;

        if (first) {
            if (list_type == 0U) {
                // ListType 0 is a different payload: echoed ListType then five
                // u16 object counts.  It is never an index array.
                if (frags_left != 0U || resp->size() < 18U) return out;
                if (proto::read_u16_le(resp->data() + 6) != 0U) return out;
                for (std::size_t i = 0; i < out.counts.size(); ++i) {
                    out.counts[i] = proto::read_u16_le(resp->data() + 8U + i * 2U);
                }
                out.ok = true;
                return out;
            }
            if (frags_left > 1023U) return out;
            expected_frags = frags_left;
            if (resp->size() < 8U) return out;
            if (proto::read_u16_le(resp->data() + 6) != list_type) return out;
        } else {
            if (expected_frags == 0U || frags_left != expected_frags - 1U) return out;
            expected_frags = frags_left;
        }

        const std::size_t before = out.indices.size();
        std::size_t pos = first ? 8U : 6U;
        if (resp->size() < pos || ((resp->size() - pos) % 2U) != 0U) return out;
        first = false;
        while (pos + 2U <= resp->size()) {
            if (out.indices.size() >= 65536U) return out;
            out.indices.push_back(proto::read_u16_le(resp->data() + pos));
            pos += 2U;
        }
        if (frags_left == 0U) {
            out.ok = true;
            return out;
        }
        if (out.indices.size() == before) return out;  // no progress but more claimed
    }
    out.ok = false;
    out.indices.clear();
    return out;
}

SdoOdListResult MiniMaster::sdo_info_object_counts(uint16_t station_addr,
                                                   uint16_t sm0_addr,
                                                   uint16_t sm0_size,
                                                   uint16_t sm1_addr,
                                                   uint16_t sm1_size) {
    return sdo_info_od_list(station_addr, 0U, sm0_addr, sm0_size, sm1_addr, sm1_size);
}

SdoObjectDesc MiniMaster::sdo_info_obj_desc(uint16_t station_addr,
                                            uint16_t index,
                                            uint16_t sm0_addr,
                                            uint16_t sm0_size,
                                            uint16_t sm1_addr,
                                            uint16_t sm1_size) {
    OperationDeadlineScope operation_scope(operation_deadline_, recv_timeout_ms_);
    SdoObjectDesc out;
    if (!resolve_mailbox_layout(*this, station_addr, sm0_addr, sm0_size, sm1_addr, sm1_size)) {
        return out;
    }
    std::vector<uint8_t> req(8U, 0U);
    proto::write_u16_le(req.data(), 0x8000U);
    req[2] = 0x03U;  // Get Object Description Req
    proto::write_u16_le(req.data() + 6, index);

    if (!send_mailbox_req(station_addr, sm0_addr, sm0_size, static_cast<uint8_t>(MailboxType::CoE), req)) {
        return out;
    }

    bool first = true;
    uint16_t expected_frags = 0U;
    std::string name;
    for (std::size_t fragments = 0; fragments < 4096U; ++fragments) {
        auto resp = recv_mailbox_resp(station_addr, sm1_addr, sm1_size);
        if (!resp || resp->size() < 6U) return out;
        const uint8_t opbyte = (*resp)[2];
        const uint8_t op = static_cast<uint8_t>(opbyte & 0x7FU);
        if (op == 0x07U) {
            if (resp->size() >= 10U) out.abort_code = proto::read_u32_le(resp->data() + 6);
            out.ok = false;
            out.name.clear();
            return out;
        }
        if (op != 0x04U || resp->size() < 12U) return out;
        const uint16_t frags_left = proto::read_u16_le(resp->data() + 4);
        const bool incomplete = (opbyte & 0x80U) != 0U;
        if (incomplete != (frags_left != 0U)) return out;
        if (proto::read_u16_le(resp->data() + 6) != index) return out;

        if (first) {
            if (frags_left > 4095U) return out;
            out.index = proto::read_u16_le(resp->data() + 6);
            out.data_type = proto::read_u16_le(resp->data() + 8);
            out.max_sub = (*resp)[10];
            out.object_code = (*resp)[11];
            expected_frags = frags_left;
            first = false;
        } else {
            if (expected_frags == 0U || frags_left != expected_frags - 1U) return out;
            if (proto::read_u16_le(resp->data() + 8) != out.data_type ||
                (*resp)[10] != out.max_sub || (*resp)[11] != out.object_code) {
                return out;
            }
            expected_frags = frags_left;
        }

        // Each fragment repeats the fixed 6-byte description and carries the
        // next slice of the name.
        name.append(reinterpret_cast<const char*>(resp->data() + 12), resp->size() - 12U);
        if (name.size() > 65535U) return out;
        if (frags_left == 0U) {
            out.name = std::move(name);
            out.ok = true;
            return out;
        }
    }
    out.ok = false;
    return out;
}

SdoEntryDesc MiniMaster::sdo_info_entry_desc(uint16_t station_addr,
                                             uint16_t index,
                                             uint8_t sub_index,
                                             uint16_t sm0_addr,
                                             uint16_t sm0_size,
                                             uint16_t sm1_addr,
                                             uint16_t sm1_size) {
    OperationDeadlineScope operation_scope(operation_deadline_, recv_timeout_ms_);
    SdoEntryDesc out;
    if (!resolve_mailbox_layout(*this, station_addr, sm0_addr, sm0_size, sm1_addr, sm1_size)) {
        return out;
    }
    std::vector<uint8_t> req(10U, 0U);
    proto::write_u16_le(req.data(), 0x8000U);
    req[2] = 0x05U;  // Get Entry Description Req
    proto::write_u16_le(req.data() + 6, index);
    req[8] = sub_index;
    req[9] = 0x00U;

    if (!send_mailbox_req(station_addr, sm0_addr, sm0_size, static_cast<uint8_t>(MailboxType::CoE), req)) {
        return out;
    }

    bool first = true;
    uint16_t expected_frags = 0U;
    std::string name;
    for (std::size_t fragments = 0; fragments < 4096U; ++fragments) {
        auto resp = recv_mailbox_resp(station_addr, sm1_addr, sm1_size);
        if (!resp || resp->size() < 6U) return out;
        const uint8_t opbyte = (*resp)[2];
        const uint8_t op = static_cast<uint8_t>(opbyte & 0x7FU);
        if (op == 0x07U) {
            if (resp->size() >= 10U) out.abort_code = proto::read_u32_le(resp->data() + 6);
            out.ok = false;
            out.name.clear();
            return out;
        }
        if (op != 0x06U || resp->size() < 16U) return out;
        if (proto::read_u16_le(resp->data() + 6) != index || (*resp)[8] != sub_index) return out;
        const uint16_t frags_left = proto::read_u16_le(resp->data() + 4);
        const bool incomplete = (opbyte & 0x80U) != 0U;
        if (incomplete != (frags_left != 0U)) return out;

        if (first) {
            if (frags_left > 4095U) return out;
            out.index = proto::read_u16_le(resp->data() + 6);
            out.sub_index = (*resp)[8];
            out.value_info = (*resp)[9];
            out.data_type = proto::read_u16_le(resp->data() + 10);
            out.bit_length = proto::read_u16_le(resp->data() + 12);
            out.obj_access = proto::read_u16_le(resp->data() + 14);
            expected_frags = frags_left;
            first = false;
        } else {
            if (expected_frags == 0U || frags_left != expected_frags - 1U) return out;
            if ((*resp)[9] != out.value_info ||
                proto::read_u16_le(resp->data() + 10) != out.data_type ||
                proto::read_u16_le(resp->data() + 12) != out.bit_length ||
                proto::read_u16_le(resp->data() + 14) != out.obj_access) {
                return out;
            }
            expected_frags = frags_left;
        }

        // Each fragment repeats the fixed 10-byte entry description and
        // carries the next slice of the name.
        name.append(reinterpret_cast<const char*>(resp->data() + 16), resp->size() - 16U);
        if (name.size() > 65535U) return out;
        if (frags_left == 0U) {
            out.name = std::move(name);
            out.ok = true;
            return out;
        }
    }
    out.ok = false;
    return out;
}

bool MiniMaster::configure_dc_chain(const std::vector<uint16_t>& station_addrs,
                                    uint32_t sync0_cycle_ns,
                                    uint64_t start_lead_ns) {
    if (station_addrs.empty() || sync0_cycle_ns == 0U) return false;

    // 1. Broadcast write to 0x0900 to latch port receive timestamps across entire topology
    std::array<uint8_t, 4> zero4{};
    auto bwkc = bwr(0x0900U, zero4);
    if (!bwkc || *bwkc < station_addrs.size()) return false;

    // 2. Read 0x0900..0x090F (4 ports) from every slave and compute propagation delays
    std::vector<uint32_t> loop_diffs(station_addrs.size(), 0U);
    for (std::size_t i = 0; i < station_addrs.size(); ++i) {
        std::array<uint8_t, 16> rx_times{};
        auto wkc = fprd(station_addrs[i], 0x0900U, rx_times);
        if (!wkc || *wkc != 1U) return false;
        const uint32_t t0 = proto::read_u32_le(rx_times.data() + 0);
        const uint32_t t1 = proto::read_u32_le(rx_times.data() + 4);
        // Last slave in daisy chain has no downstream link on Port 1 (t1 == 0)
        loop_diffs[i] = (i + 1 < station_addrs.size()) ? (t1 - t0) : 0U;
    }

    uint32_t cumulative_delay = 0U;
    for (std::size_t i = 0; i < station_addrs.size(); ++i) {
        if (i > 0U && loop_diffs[i - 1] > loop_diffs[i]) {
            const uint32_t hop = (loop_diffs[i - 1] - loop_diffs[i]) / 2U;
            cumulative_delay += hop;
        }
        std::array<uint8_t, 4> dbytes{};
        proto::write_u32_le(dbytes.data(), cumulative_delay);
        auto wkc = fpwr(station_addrs[i], 0x0928U, dbytes);
        if (!wkc || *wkc != 1U) return false;
    }

    // 3. Read Reference Slave (Slave 0) 64-bit System Time (0x0910) and align all slaves' 0x0920 offsets
    std::array<uint8_t, 8> ref_buf{};
    if (auto w = fprd(station_addrs[0], 0x0910U, ref_buf); !w || *w != 1U) return false;
    const uint64_t ref_time = proto::read_u64_le(ref_buf.data());

    for (std::size_t i = 0; i < station_addrs.size(); ++i) {
        std::array<uint8_t, 8> local_buf{};
        if (auto w = fprd(station_addrs[i], 0x0910U, local_buf); !w || *w != 1U) return false;
        const uint64_t local_sys = proto::read_u64_le(local_buf.data());
        std::array<uint8_t, 8> cur_off_buf{};
        if (auto w = fprd(station_addrs[i], 0x0920U, cur_off_buf); !w || *w != 1U) return false;
        const int64_t cur_off = proto::read_i64_le(cur_off_buf.data());

        const int64_t new_off = cur_off + static_cast<int64_t>(ref_time - local_sys);
        std::array<uint8_t, 8> off_bytes{};
        proto::write_i64_le(off_bytes.data(), new_off);
        auto wkc = fpwr(station_addrs[i], 0x0920U, off_bytes);
        if (!wkc || *wkc != 1U) return false;
    }

    // 4. Configure SYNC0 Cycle Time (0x09A0), Start Time (0x0990, rounded UP to cycle boundary), and Activate (0x0981 = 0x03)
    const uint64_t aligned_start =
        ((ref_time + start_lead_ns + sync0_cycle_ns - 1ULL) / sync0_cycle_ns) * sync0_cycle_ns;
    std::array<uint8_t, 4> cyc_bytes{};
    proto::write_u32_le(cyc_bytes.data(), sync0_cycle_ns);
    std::array<uint8_t, 8> start_bytes{};
    proto::write_u64_le(start_bytes.data(), aligned_start);
    std::array<uint8_t, 1> act_byte = {0x03U};  // SyncOut + SYNC0

    for (uint16_t addr : station_addrs) {
        if (auto w = fpwr(addr, 0x09A0U, cyc_bytes); !w || *w != 1U) return false;
        if (auto w = fpwr(addr, 0x0990U, start_bytes); !w || *w != 1U) return false;
        if (auto w = fpwr(addr, 0x0981U, act_byte); !w || *w != 1U) return false;
    }

    return true;
}

std::optional<std::pair<uint16_t, uint16_t>> MiniMaster::cyclic_dc_lrw(uint16_t ref_station_addr,
                                                                       uint32_t logical_addr,
                                                                       std::span<uint8_t> process_image) {
    proto::FrameBuilder fb;
    std::array<uint8_t, 8> dc_buf{};
    fb.add_datagram(proto::Command::FRMW, next_idx(), ref_station_addr, 0x0910U, dc_buf);
    fb.add_logical_datagram(proto::Command::LRW, next_idx(), logical_addr, process_image);

    auto rx = transact_frame(fb);
    if (!rx) return std::nullopt;
    auto view = proto::FrameView::parse(*rx);
    if (!view || view->datagram_count() != 2U) return std::nullopt;

    auto dg0 = view->datagram_at(0);
    auto dg1 = view->datagram_at(1);
    if (!dg0 || !dg1 || dg1->data().size() != process_image.size()) return std::nullopt;

    std::memcpy(process_image.data(), dg1->data().data(), process_image.size());
    return std::make_pair(dg0->wkc(), dg1->wkc());
}

}  // namespace simucat::sim
