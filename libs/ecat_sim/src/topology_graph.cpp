#include "simucat/sim/topology_graph.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <queue>
#include <stdexcept>
#include <utility>

#include "simucat/proto/ecat_frame.hpp"
#include "simucat/sii/sii_compiler.hpp"

namespace simucat::sim {

SlaveNode::SlaveNode(uint16_t idx, std::string node_name)
    : index(idx),
      name(std::move(node_name)),
      mailbox(esc),
      coe(od, 128U) {}

void SlaveNode::wire_internal_callbacks(ISimClock& clock) {
    clock_ = &clock;
    last_freerun_ns_ = clock.now_ns();
    has_freerun_ts_ = true;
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

    // FreeRun / SM-Synchronous fallback: drive the device once per frame,
    // after all datagrams in that frame have completed.  Whether this is a
    // FreeRun event is fixed at SM2-write time: a same-frame DC activation
    // must not swallow the only FreeRun cycle, and a DC-synchronous write must
    // not run a FreeRun cycle if DC is later disabled in that frame.
    // dt is always derived from the virtual clock and the previous event; an
    // identical timestamp yields dt=0 (never an invented 1 ms step).
    esc.set_process_data_rx_callback([this](std::span<const uint8_t> /*rx_pdo*/) {
        if (!esc.pd_rx_event_was_freerun()) return;
        const uint64_t now = clock_ ? clock_->now_ns() : last_freerun_ns_;
        double dt_sec = 0.0;
        if (has_freerun_ts_ && now > last_freerun_ns_) {
            dt_sec = std::clamp(static_cast<double>(now - last_freerun_ns_) * 1e-9, 0.0, 0.1);
        }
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
    if (clock_) {
        const uint64_t now = clock_->now_ns();
        last_freerun_ns_ = now;
        has_freerun_ts_ = true;
        // PDI watchdog is disabled in INIT; do not arm it from device cycles.
        if (esc.al_state() != AlState::Init) esc.kick_pdi_watchdog(now);
    }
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
        // add_slave keeps its established signature; callers that need the
        // apply result can query node->esc.sii_apply_ok() afterwards.
        (void)node->esc.load_sii_image(std::move(sii_image));
    }

    // Root slave (index 0) Port 0 connects to Master
    if (idx == 0U) {
        node->esc.set_port_link(0U, true);
    }

    node->wire_internal_callbacks(clock_);
    slaves_.push_back(std::move(node));
    routing_dirty_ = true;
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
    // Root slave port 0 is the fixed master-facing port.  Letting a slave
    // connection overwrite it makes the whole graph unreachable from the
    // master and loses the master link when detach_port() clears the port.
    if ((from_slave == 0U && from_port == 0U) ||
        (to_slave == 0U && to_port == 0U)) {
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
    routing_dirty_ = true;
    return true;
}

void TopologyGraph::connect_daisy_chain(uint32_t wire_delay_ns) {
    if (!slaves_.empty()) {
        slaves_[0]->esc.set_port_link(0U, true);
    }
    for (std::size_t i = 0; i + 1 < slaves_.size(); ++i) {
        connect(i, 1U, i + 1, 0U, wire_delay_ns);
    }
    routing_dirty_ = true;
}

void TopologyGraph::rebuild_routing_cache() {
    const std::size_t n = slaves_.size();
    const std::size_t state_count = n * 4U;
    state_distance_cache_.assign(state_count, std::numeric_limits<uint64_t>::max());
    processing_distance_cache_.assign(n, std::numeric_limits<uint64_t>::max());

    if (n > 0U) {
        // Dijkstra over directed ingress-port states.  A frame received on
        // port q is forwarded to every other linked port p; wire delay is the
        // edge cost.  This is recomputed only after add_slave()/connect(), not
        // once per EtherCAT frame.
        using QueueNode = std::pair<uint64_t, std::size_t>;
        std::priority_queue<QueueNode, std::vector<QueueNode>, std::greater<QueueNode>> pq;
        state_distance_cache_[0] = 0U;  // root slave, master-facing port 0
        pq.emplace(0U, 0U);
        while (!pq.empty()) {
            const auto [best_dist, state] = pq.top();
            pq.pop();
            if (best_dist != state_distance_cache_[state]) continue;
            const std::size_t u = state / 4U;
            const uint8_t q = static_cast<uint8_t>(state % 4U);
            for (uint8_t p = 0; p < 4U; ++p) {
                if (p == q) continue;  // do not immediately reflect the frame back
                const auto& link = slaves_[u]->ports[p];
                if (!link.link_up || link.target_slave < 0 || link.target_port >= 4U) continue;
                const std::size_t target = static_cast<std::size_t>(link.target_slave);
                if (target >= n) continue;
                const std::size_t next_state = target * 4U + link.target_port;
                const uint64_t candidate = best_dist + link.wire_delay_ns;
                if (candidate < state_distance_cache_[next_state]) {
                    state_distance_cache_[next_state] = candidate;
                    pq.emplace(candidate, next_state);
                }
            }
        }
        // Processing once at the earliest arrival state avoids DFS-order
        // dependence in rings.  In a tree every slave has one reachable state.
        for (std::size_t idx = 0; idx < n; ++idx) {
            for (uint8_t p = 0; p < 4U; ++p) {
                processing_distance_cache_[idx] =
                    std::min(processing_distance_cache_[idx],
                             state_distance_cache_[idx * 4U + p]);
            }
        }
    }
    routing_dirty_ = false;
    ++routing_cache_rebuilds_;
}

uint64_t TopologyGraph::forward_frame(std::size_t slave_idx,
                                      uint8_t in_port,
                                      proto::FrameView& view,
                                      bool has_bwr_0900,
                                      uint64_t root_arrival_ns,
                                      std::size_t hops_remaining) {
    // Explicit work stack instead of C++ recursion.  A legal bounded topology
    // may still be 256 nodes deep, which overflows small embedded/worker
    // stacks; frame delivery must not depend on the caller's stack size.
    //
    // Time is propagated along the physical path, not along DFS order.  The
    // shortest arrival time for every directed (slave, ingress-port) state is
    // computed first.  Branch returns are then derived from the local subtree
    // round-trip, so visiting one subtree can never pollute another branch's
    // DC receive timestamp.
    static constexpr std::array<uint8_t, 4> kPortRing = {0U, 3U, 1U, 2U};
    const std::size_t n = slaves_.size();
    if (n == 0U || slave_idx != 0U || in_port != 0U) return 0U;

    if (routing_dirty_) rebuild_routing_cache();
    const auto& dist = state_distance_cache_;
    const auto& processing_dist = processing_distance_cache_;

    std::vector<uint8_t> visited_port_mask(n, 0U);
    // A ring can present the same port with several traversal events.  Keep
    // the earliest physical arrival for that port in this frame instead of
    // letting a later DFS branch overwrite it.
    const uint64_t kNoLatch = std::numeric_limits<uint64_t>::max();
    std::vector<std::array<uint64_t, 4>> earliest_latch(n);
    for (auto& e : earliest_latch) e.fill(kNoLatch);
    const auto record_latch = [&](std::size_t idx, uint8_t port, uint64_t time_ns) {
        if (port >= 4U) return;
        earliest_latch[idx][port] = std::min(earliest_latch[idx][port], time_ns);
    };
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
        uint64_t enter_time_ns = 0;
        uint64_t roundtrip_ns = 0;
    };

    // Per-datagram FRMW/ARMW reference progress, shared across all slaves
    // visited in forwarding order for this frame.
    std::vector<uint8_t> frmw_reference_seen(view.datagram_count(), 0U);
    auto run_processing_unit = [&](std::size_t idx) {
        if ((visited_port_mask[idx] & 0x10U) != 0U) return;
        visited_port_mask[idx] = static_cast<uint8_t>(visited_port_mask[idx] | 0x10U);
        auto& node = *slaves_[idx];
        const uint64_t offset = processing_dist[idx] == std::numeric_limits<uint64_t>::max()
                                    ? 0U
                                    : processing_dist[idx];
        const uint64_t processing_time = root_arrival_ns + offset;
        std::size_t datagram_index = 0U;
        view.for_each_datagram([&](proto::DatagramView& dg) {
            bool seen = frmw_reference_seen[datagram_index] != 0U;
            node.esc.process_datagram(dg, processing_time, seen);
            frmw_reference_seen[datagram_index] = seen ? 1U : 0U;
            ++datagram_index;
        });
    };

    std::vector<Frame> stack;
    stack.reserve(std::min<std::size_t>(slaves_.size() * 4U + 4U, 1024U));

    const auto enter_frame = [&](std::size_t idx, uint8_t port, std::size_t hops,
                                 bool has_parent, std::size_t parent_slave,
                                 uint8_t parent_port, uint8_t parent_in_port,
                                 uint32_t return_delay_ns,
                                 uint64_t fallback_time_ns) -> bool {
        if (hops == 0U || idx >= slaves_.size() || port >= 4U) return false;
        const uint8_t port_bit = static_cast<uint8_t>(1U << port);
        if ((visited_port_mask[idx] & port_bit) != 0U) return false;
        visited_port_mask[idx] = static_cast<uint8_t>(visited_port_mask[idx] | port_bit);

        uint64_t enter_time = fallback_time_ns;
        const uint64_t d = dist[idx * 4U + port];
        if (d != std::numeric_limits<uint64_t>::max()) {
            enter_time = root_arrival_ns + d;
        }
        record_latch(idx, port, enter_time);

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
        frame.enter_time_ns = enter_time;
        frame.roundtrip_ns = 0U;
        stack.push_back(frame);
        return true;
    };

    if (!enter_frame(slave_idx, in_port, hops_remaining, false, 0, 0, 0, 0,
                     root_arrival_ns)) {
        return 0U;
    }

    while (!stack.empty()) {
        Frame& frame = stack.back();
        if (frame.next_step >= 4U) {
            const Frame done = frame;
            stack.pop_back();
            if (done.has_parent_after) {
                // Frame returns from this branch to its parent-facing port.
                const uint64_t return_time =
                    done.enter_time_ns + done.roundtrip_ns + done.return_delay_ns;
                record_latch(done.parent_slave, done.parent_port, return_time);
                if (!stack.empty()) {
                    Frame& parent = stack.back();
                    const uint64_t physical_contribution =
                        2ULL * done.return_delay_ns + done.roundtrip_ns;
                    const uint64_t elapsed_contribution =
                        return_time > parent.enter_time_ns
                            ? return_time - parent.enter_time_ns
                            : 0U;
                    parent.roundtrip_ns = std::max(parent.roundtrip_ns,
                                                   std::max(physical_contribution,
                                                            elapsed_contribution));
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
        const bool linked = link.link_up && link.target_slave >= 0 &&
                            static_cast<std::size_t>(link.target_slave) < n &&
                            link.target_port < 4U;

        bool descended = false;
        if (linked) {
            const uint64_t fallback_time = frame.enter_time_ns + link.wire_delay_ns;
            descended = enter_frame(static_cast<std::size_t>(link.target_slave),
                                    link.target_port, child_hops, true,
                                    current_slave, next_port, current_port,
                                    link.wire_delay_ns, fallback_time);
        }
        if (descended) continue;

        if (linked) {
            // The recursion would return immediately from the visited-state
            // guard.  Model the direct cable round trip without consuming DFS
            // time cursor from unrelated branches.
            Frame& current = stack.back();
            const uint64_t return_time =
                current.enter_time_ns + 2ULL * link.wire_delay_ns;
            record_latch(current_slave, next_port, return_time);
            current.roundtrip_ns = std::max(current.roundtrip_ns,
                                            static_cast<uint64_t>(2ULL) * link.wire_delay_ns);
        }
        if (next_port == 0U && current_port != 0U) {
            run_processing_unit(current_slave);
        }
    }
    // Response time to the master is the latest earliest return among the
    // root's downstream ports (ports run in parallel).  DFS unwind sums are
    // not physical in a ring and used to inflate the PCAP response timestamp.
    uint64_t physical_roundtrip_ns = 0U;
    for (uint8_t port = 1U; port < 4U; ++port) {
        if (earliest_latch[0][port] != kNoLatch &&
            earliest_latch[0][port] > root_arrival_ns) {
            physical_roundtrip_ns =
                std::max(physical_roundtrip_ns, earliest_latch[0][port] - root_arrival_ns);
        }
    }
    if (has_bwr_0900) {
        for (std::size_t idx = 0; idx < n; ++idx) {
            for (uint8_t port = 0; port < 4U; ++port) {
                if (earliest_latch[idx][port] != kNoLatch) {
                    slaves_[idx]->esc.latch_dc_port_time(port, earliest_latch[idx][port]);
                }
            }
        }
    }
    return physical_roundtrip_ns;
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
        const auto& data = dg.data();
        if (data.empty()) return;
        const auto cmd = dg.cmd();
        const bool is_write = cmd == proto::Command::APWR || cmd == proto::Command::FPWR ||
                              cmd == proto::Command::BWR || cmd == proto::Command::APRW ||
                              cmd == proto::Command::FPRW || cmd == proto::Command::BRW ||
                              cmd == proto::Command::ARMW || cmd == proto::Command::FRMW;
        if (is_write && dg.ado() < 0x0904U &&
            static_cast<uint64_t>(dg.ado()) + data.size() > 0x0900U) {
            has_bwr_0900 = true;
        }
    });

    // PD RX callbacks are delayed until every datagram in the frame completed.
    for (auto& s : slaves_) s->esc.begin_frame();

    const uint64_t root_arrival_ns = t_start + master_wire_delay_ns_;
    uint64_t return_time_ns = root_arrival_ns + master_wire_delay_ns_;
    if (!slaves_.empty()) {
        const std::size_t max_hops = slaves_.size() * 4U + 4U;
        const uint64_t roundtrip_ns = forward_frame(0U, 0U, *view, has_bwr_0900,
                                                   root_arrival_ns, max_hops);
        return_time_ns = root_arrival_ns + roundtrip_ns + master_wire_delay_ns_;
    }

    for (auto& s : slaves_) s->esc.end_frame();

    // Mark EtherCAT return frame source MAC local bit (bit 1 of byte 0 of src MAC) per ETG.1000.4
    if (eth_frame.size() >= proto::kEthHeaderSize) {
        eth_frame[6] = static_cast<uint8_t>(eth_frame[6] | 0x02U);
    }

    frames_processed_.fetch_add(1U, std::memory_order_relaxed);
    if (pcap_ && pcap_->is_open() && !pcap_->write_packet(return_time_ns, eth_frame)) {
        pcap_write_errors_.fetch_add(1U, std::memory_order_relaxed);
    }
    return true;
}

void TopologyGraph::step_to(uint64_t now_ns) {
    uint64_t elapsed_ns = 0;
    if (has_step_time_ && now_ns > last_step_time_ns_) {
        elapsed_ns = now_ns - last_step_time_ns_;
        last_step_time_ns_ = now_ns;
    } else if (!has_step_time_) {
        last_step_time_ns_ = now_ns;
        has_step_time_ = true;
    }
    // A backwards clock sample must not move the elapsed-time anchor backward
    // and later produce a huge dt when time catches up again.

    for (auto& s : slaves_) {
        s->esc.step_time(now_ns);
        // A stopped AL state must make progress even without DC SYNC0 or new
        // SM2 traffic (the FreeRun/SM-synchronous fallback path).  With active
        // SYNC0 the callback above already performed this cycle.
        if (s->behavior && s->esc.al_state() != AlState::Op &&
            !s->esc.dc_state().sync0_active() && elapsed_ns > 0U) {
            const double dt_sec = std::clamp(
                static_cast<double>(elapsed_ns) * 1e-9, 0.0, 0.1);
            s->run_device_cycle(dt_sec);
        }
    }
}

void TopologyGraph::serve_transport(ITransport& transport, std::atomic<bool>& stop_flag, int poll_timeout_ms) {
    last_error_.clear();  // do not expose a stale failure from a previous run
    const uint64_t pcap_errors_baseline =
        pcap_write_errors_.load(std::memory_order_relaxed);
    // UDP transports may deliver a datagram larger than a legal Ethernet
    // frame.  Use a buffer that can hold the largest UDP payload so an
    // oversized packet is consumed and rejected, not left queued forever.
    std::array<uint8_t, 65536U> rx_buf{};
    while (!stop_flag.load(std::memory_order_relaxed) && transport.is_open()) {
        step_now();
        auto n = transport.recv_frame(rx_buf, poll_timeout_ms);
        if (!n.has_value()) {
            const std::string recv_error = transport.last_error();
            if (!recv_error.empty()) {
                const int recv_errno = transport.last_errno();
                if (recv_errno == EMSGSIZE || recv_errno == EINTR || recv_errno == EAGAIN ||
                    recv_errno == EWOULDBLOCK) {
                    // Oversized/dropped datagram or interrupted wait: a normal
                    // transport condition, not a reason to tear down the bus.
                    transport.clear_last_error();
                } else {
                    last_error_ = "transport receive failed: " + recv_error;
                    break;
                }
            }
        } else {
            transport.clear_last_error();
        }
        if (n.has_value() && *n >= proto::kEthHeaderSize + proto::kEcatHeaderSize) {
            auto frame_span = std::span<uint8_t>(rx_buf.data(), *n);
            if (proto::FrameView::is_ethercat_frame(frame_span)) {
                if (process_frame(frame_span)) {
                    if (!transport.send_frame(frame_span)) {
                        send_errors_.fetch_add(1U, std::memory_order_relaxed);
                        const int send_errno = transport.last_errno();
                        if (send_errno == EAGAIN || send_errno == EWOULDBLOCK ||
                            send_errno == EINTR) {
                            // A saturated socket is transient; a master will
                            // retry, and the service must remain alive.
                            transport.clear_last_error();
                        } else {
                            const std::string detail = transport.last_error();
                            last_error_ = detail.empty() ? "send_frame failed"
                                                         : "send_frame failed: " + detail;
                            break;
                        }
                    }
                }
                if (pcap_write_errors_.load(std::memory_order_relaxed) !=
                    pcap_errors_baseline) {
                    last_error_ = "pcap write failed";
                    break;  // fail fast instead of silently continuing without a capture
                }
            }
        }
    }
    if (!stop_flag.load(std::memory_order_relaxed) && !transport.is_open() &&
        last_error_.empty()) {
        last_error_ = "transport closed";
    }
}

}  // namespace simucat::sim
