#include "simucat/sim/topology_graph.hpp"

#include <algorithm>
#include <array>
#include <cstring>

#include "simucat/proto/ecat_frame.hpp"
#include "simucat/sii/sii_compiler.hpp"

namespace simucat::sim {

SlaveNode::SlaveNode(uint16_t idx, std::string node_name)
    : index(idx),
      name(std::move(node_name)),
      mailbox(esc),
      coe(od, 128U) {}

void SlaveNode::wire_internal_callbacks(ISimClock& clock) {
    // Wire SM0 -> MailboxRouter -> CoE Engine (querying live SM1 length dynamically!)
    mailbox.register_handler(MailboxType::CoE, &coe);
    coe.set_is_preop_provider([this]() { return esc.al_state() == AlState::PreOp; });
    coe.set_mailbox_size_provider([this]() { return esc.read_sm(1).length; });

    const auto sm1 = esc.read_sm(1);
    if (sm1.length > 0U) {
        coe.set_max_mailbox_bytes(sm1.length);
    }

    esc.set_mailbox_rx_callback([this](std::span<const uint8_t> sm0_raw) {
        mailbox.on_sm0_receive(sm0_raw);
    });

    esc.set_al_validator([this](AlState old_st, AlState new_st) -> uint16_t {
        if (behavior) {
            return behavior->validate_al_transition(old_st, new_st);
        }
        return al_status::kNoError;
    });

    esc.set_al_state_change_callback([this](AlState old_st, AlState new_st) {
        if (behavior) {
            behavior->on_al_state_change(old_st, new_st);
        }
    });

    // DC SYNC0 triggers deterministic device physical step!
    esc.set_sync0_callback([this](double dt_sec, uint64_t /*sys_time*/) {
        run_device_cycle(dt_sec);
    });

    // FreeRun / SM-Synchronous fallback: drive device on SM2 Process Data arrival when SYNC0 is inactive!
    esc.set_process_data_rx_callback([this, &clock](std::span<const uint8_t> /*rx_pdo*/) {
        if (esc.dc_state().sync0_active()) return;
        const uint64_t now = clock.now_ns();
        double dt_sec = 0.001;
        if (has_freerun_ts_ && now > last_freerun_ns_) {
            dt_sec = std::clamp(static_cast<double>(now - last_freerun_ns_) * 1e-9, 1e-6, 0.1);
        }
        last_freerun_ns_ = now;
        has_freerun_ts_ = true;
        run_device_cycle(dt_sec);
    });

    // Initialize behavior with live OD & ESC context
    if (behavior) {
        DeviceContext ctx;
        ctx.slave_index = index;
        ctx.esi = esi ? &(*esi) : nullptr;
        ctx.od = &od;
        ctx.esc = &esc;
        ctx.rx_pdo = esc.sm2_rx_pdo();
        ctx.tx_pdo = esc.sm3_tx_pdo();
        behavior->on_init(ctx);
    }
}

void SlaveNode::run_device_cycle(double dt_sec) {
    if (!behavior) return;
    DeviceContext ctx;
    ctx.slave_index = index;
    ctx.esi = esi ? &(*esi) : nullptr;
    ctx.od = &od;
    ctx.esc = &esc;
    ctx.rx_pdo = esc.sm2_rx_pdo();
    ctx.tx_pdo = esc.sm3_tx_pdo();
    behavior->on_cycle_step(dt_sec, ctx);
}

TopologyGraph::TopologyGraph(ISimClock& clock) : clock_(clock) {}

SlaveNode& TopologyGraph::add_slave(std::string name,
                                    std::unique_ptr<IDeviceBehavior> behavior,
                                    std::optional<esi::EsiDevice> esi,
                                    std::vector<uint8_t> sii_image) {
    const uint16_t idx = static_cast<uint16_t>(slaves_.size());
    auto node = std::make_unique<SlaveNode>(idx, std::move(name));
    node->esi = std::move(esi);
    node->behavior = std::move(behavior);

    if (sii_image.empty() && node->esi.has_value()) {
        sii_image = sii::SiiCompiler::compile(*node->esi);
    }
    if (!sii_image.empty()) {
        node->esc.load_sii_image(std::move(sii_image));
    }

    // Root slave (index 0) Port 0 connects to Master
    if (idx == 0U) {
        node->esc.set_port_link(0U, true);
    }

    node->wire_internal_callbacks(clock_);
    slaves_.push_back(std::move(node));
    return *slaves_.back();
}

bool TopologyGraph::connect(std::size_t from_slave,
                            uint8_t from_port,
                            std::size_t to_slave,
                            uint8_t to_port,
                            uint32_t wire_delay_ns) {
    if (from_slave >= slaves_.size() || to_slave >= slaves_.size() ||
        from_port >= 4U || to_port >= 4U || from_slave == to_slave) {
        return false;
    }

    auto detach_port = [this](std::size_t s_idx, uint8_t p) {
        auto& link = slaves_[s_idx]->ports[p];
        if (link.target_slave >= 0 && static_cast<std::size_t>(link.target_slave) < slaves_.size()) {
            auto& peer = *slaves_[static_cast<std::size_t>(link.target_slave)];
            if (link.target_port < 4U) {
                peer.ports[link.target_port] = PortConnection{};
                peer.esc.set_port_link(link.target_port, false);
            }
        }
        link = PortConnection{};
        slaves_[s_idx]->esc.set_port_link(p, false);
    };

    detach_port(from_slave, from_port);
    detach_port(to_slave, to_port);

    auto& a = *slaves_[from_slave];
    auto& b = *slaves_[to_slave];

    a.ports[from_port] = PortConnection{static_cast<int>(to_slave), to_port, true, wire_delay_ns};
    b.ports[to_port] = PortConnection{static_cast<int>(from_slave), from_port, true, wire_delay_ns};
    a.esc.set_port_link(from_port, true);
    b.esc.set_port_link(to_port, true);
    return true;
}

void TopologyGraph::connect_daisy_chain(uint32_t wire_delay_ns) {
    if (!slaves_.empty()) {
        slaves_[0]->esc.set_port_link(0U, true);
    }
    for (std::size_t i = 0; i + 1 < slaves_.size(); ++i) {
        connect(i, 1U, i + 1, 0U, wire_delay_ns);
    }
}

void TopologyGraph::forward_frame(std::size_t slave_idx,
                                  uint8_t in_port,
                                  proto::FrameView& view,
                                  bool has_bwr_0900,
                                  uint64_t& time_cursor_ns,
                                  std::vector<uint8_t>& visited_port_mask,
                                  std::size_t hops_remaining) {
    if (hops_remaining == 0U || slave_idx >= slaves_.size() || in_port >= 4U) {
        return;
    }
    const uint8_t port_bit = static_cast<uint8_t>(1U << in_port);
    if ((visited_port_mask[slave_idx] & port_bit) != 0U) {
        return;  // Cycle guard: prevent infinite recursion on ring/looped topologies
    }
    visited_port_mask[slave_idx] = static_cast<uint8_t>(visited_port_mask[slave_idx] | port_bit);

    auto& node = *slaves_[slave_idx];

    // Latch ingress receive timestamp on BWR 0x0900
    if (has_bwr_0900) {
        node.esc.latch_dc_port_time(in_port, time_cursor_ns);
    }

    // ET1100 fixed hardware ring: Port 0 -> Processing Unit -> Port 3 -> Port 1 -> Port 2 -> Port 0.
    // Starting immediately after `in_port`, traverse around the ring until returning to `in_port`.
    static constexpr std::array<uint8_t, 4> kPortRing = {0U, 3U, 1U, 2U};
    std::size_t start_idx = 0;
    for (std::size_t i = 0; i < 4U; ++i) {
        if (kPortRing[i] == in_port) {
            start_idx = i;
            break;
        }
    }

    auto run_processing_unit = [&]() {
        // Guard PU execution with bit 4 of visited_port_mask so each slave processes a frame once
        if ((visited_port_mask[slave_idx] & 0x10U) != 0U) return;
        visited_port_mask[slave_idx] = static_cast<uint8_t>(visited_port_mask[slave_idx] | 0x10U);
        view.for_each_datagram([&](proto::DatagramView& dg) {
            node.esc.process_datagram(dg, time_cursor_ns);
        });
    };

    if (in_port == 0U) {
        run_processing_unit();
    }

    for (std::size_t step = 1; step < 4U; ++step) {
        const uint8_t p = kPortRing[(start_idx + step) % 4U];
        const auto& link = node.ports[p];
        if (link.link_up && link.target_slave >= 0) {
            time_cursor_ns += link.wire_delay_ns;
            forward_frame(static_cast<std::size_t>(link.target_slave),
                          link.target_port,
                          view,
                          has_bwr_0900,
                          time_cursor_ns,
                          visited_port_mask,
                          hops_remaining - 1U);
            time_cursor_ns += link.wire_delay_ns;

            if (has_bwr_0900) {
                node.esc.latch_dc_port_time(p, time_cursor_ns);
            }
        }
        // After traversing Port 0 (if ingress was NOT Port 0), frame passes through Processing Unit
        if (p == 0U && in_port != 0U) {
            run_processing_unit();
        }
    }
}

bool TopologyGraph::process_frame(std::span<uint8_t> eth_frame) {
    auto view = proto::FrameView::parse(eth_frame);
    if (!view.has_value()) {
        return false;
    }

    const uint64_t t_start = clock_.now_ns();
    if (pcap_ && pcap_->is_open()) {
        pcap_->write_packet(t_start, eth_frame);
    }

    bool has_bwr_0900 = false;
    view->for_each_datagram([&](proto::DatagramView& dg) {
        if (dg.cmd() == proto::Command::BWR && dg.ado() == 0x0900U) {
            has_bwr_0900 = true;
        }
    });

    uint64_t time_cursor = t_start + master_wire_delay_ns_;
    if (!slaves_.empty()) {
        std::vector<uint8_t> visited(slaves_.size(), 0U);
        const std::size_t max_hops = slaves_.size() * 4U + 4U;
        forward_frame(0U, 0U, *view, has_bwr_0900, time_cursor, visited, max_hops);
        time_cursor += master_wire_delay_ns_;
    }

    // Mark EtherCAT return frame source MAC local bit (bit 1 of byte 0 of src MAC) per ETG.1000.4
    if (eth_frame.size() >= proto::kEthHeaderSize) {
        eth_frame[6] = static_cast<uint8_t>(eth_frame[6] | 0x02U);
    }

    frames_processed_.fetch_add(1U, std::memory_order_relaxed);
    if (pcap_ && pcap_->is_open()) {
        pcap_->write_packet(time_cursor, eth_frame);
    }
    return true;
}

void TopologyGraph::step_to(uint64_t now_ns) {
    for (auto& s : slaves_) {
        s->esc.step_time(now_ns);
    }
}

void TopologyGraph::serve_transport(ITransport& transport, std::atomic<bool>& stop_flag, int poll_timeout_ms) {
    std::array<uint8_t, proto::kMaxEthFrameSize + 64U> rx_buf{};
    while (!stop_flag.load(std::memory_order_relaxed) && transport.is_open()) {
        step_now();
        auto n = transport.recv_frame(rx_buf, poll_timeout_ms);
        if (n.has_value() && *n >= proto::kEthHeaderSize + proto::kEcatHeaderSize) {
            auto frame_span = std::span<uint8_t>(rx_buf.data(), *n);
            if (proto::FrameView::is_ethercat_frame(frame_span)) {
                if (process_frame(frame_span)) {
                    transport.send_frame(frame_span);
                }
            }
        }
    }
}

}  // namespace simucat::sim
