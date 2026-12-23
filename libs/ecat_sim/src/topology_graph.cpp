#include "simucat/sim/topology_graph.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <stdexcept>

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
    coe.set_tx_budget_provider([this]() {
        const std::size_t used_slots = esc.mailbox_tx_queue_size();
        const std::size_t used_bytes = esc.mailbox_tx_queue_bytes();
        const std::size_t free_slots = used_slots >= EscCore::kMaxMailboxTxQueue
                                           ? 0U
                                           : EscCore::kMaxMailboxTxQueue - used_slots;
        const std::size_t free_bytes = used_bytes >= EscCore::kMaxMailboxTxQueueBytes
                                           ? 0U
                                           : EscCore::kMaxMailboxTxQueueBytes - used_bytes;
        return std::make_pair(free_slots, free_bytes);
    });

    // Keep PDO validation aligned with the live SyncManager lengths; refresh
    // again at each frame so master reconfiguration is respected.
    od.set_pdo_limits(esc.read_sm(2).length, esc.read_sm(3).length);

    const auto sm1 = esc.read_sm(1);
    if (sm1.length > 0U) {
        coe.set_max_mailbox_bytes(sm1.length);
    }

    esc.set_mailbox_rx_callback([this](std::span<const uint8_t> sm0_raw) {
        mailbox.on_sm0_receive(sm0_raw);
    });

    esc.set_al_validator([this](AlState old_st, AlState new_st) -> uint16_t {
        if (new_st == AlState::SafeOp || new_st == AlState::Op) {
            // Read the live SM sizes at validation time.  A multi-datagram
            // frame may have changed them earlier in the same frame, so the
            // once-per-frame cache is not a valid basis for this decision.
            od.set_pdo_limits(esc.read_sm(2).length, esc.read_sm(3).length);
            const uint32_t map_error = od.validate_pdo_configuration();
            if (map_error != 0U) return al_status::kInvalidOutputConfig;
        }
        if (behavior) {
            return behavior->validate_al_transition(old_st, new_st);
        }
        return al_status::kNoError;
    });

    esc.set_al_state_change_callback([this](AlState old_st, AlState new_st) {
        if (new_st == AlState::Init) {
            coe.reset_sdo_session();
        }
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

TopologyGraph::TopologyGraph(ISimClock& clock) : clock_(clock) {
    last_step_time_ns_ = clock_.now_ns();
    has_step_time_ = true;
}

SlaveNode& TopologyGraph::add_slave(std::string name,
                                    std::unique_ptr<IDeviceBehavior> behavior,
                                    std::optional<esi::EsiDevice> esi,
                                    std::vector<uint8_t> sii_image) {
    if (slaves_.size() >= kMaxTopologySlaves) {
        throw std::length_error("TopologyGraph supports at most " + std::to_string(kMaxTopologySlaves) +
                                " slave nodes");
    }
    const uint16_t idx = static_cast<uint16_t>(slaves_.size());
    auto node = std::make_unique<SlaveNode>(idx, std::move(name));
    node->esi = std::move(esi);
    node->behavior = std::move(behavior);
    if (node->esi.has_value()) {
        // Reflect the ESI dictionary even when no device behavior is attached;
        // this keeps AL/PDO validation and SDO Info usable for test fixtures.
        node->od.load_esi_device(*node->esi);
    }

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
    // Explicit work stack instead of C++ recursion.  A legal bounded topology
    // may still be 256 nodes deep, which overflows small embedded/worker
    // stacks; frame delivery must not depend on the caller's stack size.
    static constexpr std::array<uint8_t, 4> kPortRing = {0U, 3U, 1U, 2U};
    struct Frame {
        std::size_t slave = 0;
        uint8_t in_port = 0;
        uint8_t start_idx = 0;
        uint8_t next_step = 1;
        std::size_t hops = 0;
        bool has_parent_after = false;
        std::size_t parent_slave = 0;
        uint8_t parent_port = 0;
        uint8_t parent_in_port = 0;
        uint32_t return_delay_ns = 0;
    };

    auto run_processing_unit = [&](std::size_t idx) {
        if ((visited_port_mask[idx] & 0x10U) != 0U) return;
        visited_port_mask[idx] = static_cast<uint8_t>(visited_port_mask[idx] | 0x10U);
        auto& node = *slaves_[idx];
        view.for_each_datagram([&](proto::DatagramView& dg) {
            node.esc.process_datagram(dg, time_cursor_ns);
        });
    };

    std::vector<Frame> stack;
    stack.reserve(std::min<std::size_t>(slaves_.size() * 4U + 4U, 1024U));

    const auto enter_frame = [&](std::size_t idx, uint8_t port, std::size_t hops,
                                 bool has_parent, std::size_t parent_slave,
                                 uint8_t parent_port, uint8_t parent_in_port,
                                 uint32_t return_delay_ns) -> bool {
        if (hops == 0U || idx >= slaves_.size() || port >= 4U) return false;
        const uint8_t port_bit = static_cast<uint8_t>(1U << port);
        if ((visited_port_mask[idx] & port_bit) != 0U) return false;
        visited_port_mask[idx] = static_cast<uint8_t>(visited_port_mask[idx] | port_bit);

        auto& node = *slaves_[idx];
        if (has_bwr_0900) node.esc.latch_dc_port_time(port, time_cursor_ns);

        uint8_t start_idx = 0;
        for (std::size_t i = 0; i < 4U; ++i) {
            if (kPortRing[i] == port) {
                start_idx = static_cast<uint8_t>(i);
                break;
            }
        }
        // Port 0 enters directly into the processing unit.
        if (port == 0U) run_processing_unit(idx);

        Frame frame;
        frame.slave = idx;
        frame.in_port = port;
        frame.start_idx = start_idx;
        frame.hops = hops;
        frame.has_parent_after = has_parent;
        frame.parent_slave = parent_slave;
        frame.parent_port = parent_port;
        frame.parent_in_port = parent_in_port;
        frame.return_delay_ns = return_delay_ns;
        stack.push_back(frame);
        return true;
    };

    if (!enter_frame(slave_idx, in_port, hops_remaining, false, 0, 0, 0, 0)) return;

    while (!stack.empty()) {
        Frame& frame = stack.back();
        if (frame.next_step >= 4U) {
            const Frame done = frame;
            stack.pop_back();
            if (done.has_parent_after) {
                time_cursor_ns += done.return_delay_ns;
                if (has_bwr_0900) {
                    slaves_[done.parent_slave]->esc.latch_dc_port_time(
                        done.parent_port, time_cursor_ns);
                }
                if (done.parent_port == 0U && done.parent_in_port != 0U) {
                    run_processing_unit(done.parent_slave);
                }
            }
            continue;
        }

        const std::size_t current_slave = frame.slave;
        const uint8_t current_port = frame.in_port;
        const uint8_t step = frame.next_step++;
        const uint8_t next_port = kPortRing[
            (static_cast<std::size_t>(frame.start_idx) + step) % 4U];
        const PortConnection link = slaves_[current_slave]->ports[next_port];
        const std::size_t child_hops = frame.hops - 1U;
        const bool linked = link.link_up && link.target_slave >= 0;

        bool descended = false;
        if (linked) {
            time_cursor_ns += link.wire_delay_ns;
            descended = enter_frame(static_cast<std::size_t>(link.target_slave),
                                    link.target_port, child_hops, true,
                                    current_slave, next_port, current_port,
                                    link.wire_delay_ns);
        }
        if (!descended) {
            // The recursion would return immediately from the guard; the
            // caller still performs its return-delay/timestamp work.
            if (linked) {
                time_cursor_ns += link.wire_delay_ns;
                if (has_bwr_0900) {
                    slaves_[current_slave]->esc.latch_dc_port_time(next_port, time_cursor_ns);
                }
            }
            if (next_port == 0U && current_port != 0U) {
                run_processing_unit(current_slave);
            }
        }
    }
}

bool TopologyGraph::process_frame(std::span<uint8_t> eth_frame) {
    auto view = proto::FrameView::parse(eth_frame);
    if (!view.has_value()) {
        return false;
    }
    for (auto& s : slaves_) {
        s->od.set_pdo_limits(s->esc.read_sm(2).length, s->esc.read_sm(3).length);
    }

    const uint64_t t_start = clock_.now_ns();
    if (pcap_ && pcap_->is_open() && !pcap_->write_packet(t_start, eth_frame)) {
        pcap_write_errors_.fetch_add(1U, std::memory_order_relaxed);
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
    if (pcap_ && pcap_->is_open() && !pcap_->write_packet(time_cursor, eth_frame)) {
        pcap_write_errors_.fetch_add(1U, std::memory_order_relaxed);
    }
    return true;
}

void TopologyGraph::step_to(uint64_t now_ns) {
    uint64_t elapsed_ns = 0;
    if (has_step_time_ && now_ns > last_step_time_ns_) {
        elapsed_ns = now_ns - last_step_time_ns_;
    }
    last_step_time_ns_ = now_ns;
    has_step_time_ = true;

    for (auto& s : slaves_) {
        s->esc.step_time(now_ns);
        // A stopped AL state must make progress even without DC SYNC0 or new
        // SM2 traffic (the FreeRun/SM-synchronous fallback path).  With active
        // SYNC0 the callback above already performed this cycle.
        if (s->behavior && s->esc.al_state() != AlState::Op &&
            !s->esc.dc_state().sync0_active() && elapsed_ns > 0U) {
            const double dt_sec = std::clamp(
                static_cast<double>(elapsed_ns) * 1e-9, 1e-6, 0.1);
            s->run_device_cycle(dt_sec);
        }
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
                    (void)transport.send_frame(frame_span);
                }
                if (pcap_write_errors_.load(std::memory_order_relaxed) != 0U) {
                    break;  // fail fast instead of silently continuing without a capture
                }
            }
        }
    }
}

}  // namespace simucat::sim
