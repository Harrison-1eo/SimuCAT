#pragma once

#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "simucat/esi/esi_model.hpp"
#include "simucat/proto/pcap_recorder.hpp"
#include "simucat/sim/clock.hpp"
#include "simucat/sim/coe_engine.hpp"
#include "simucat/sim/device_behavior.hpp"
#include "simucat/sim/esc_core.hpp"
#include "simucat/sim/mailbox_router.hpp"
#include "simucat/sim/transport.hpp"

namespace simucat::sim {

struct PortConnection {
    int target_slave = -1;
    uint8_t target_port = 0;
    bool link_up = false;
    uint32_t wire_delay_ns = 300U;
};

struct SlaveNode {
    uint16_t index = 0;
    std::string name;
    std::optional<esi::EsiDevice> esi;

    EscCore esc;
    CoeObjectDict od;
    MailboxRouter mailbox;
    CoeEngine coe;
    std::unique_ptr<IDeviceBehavior> behavior;

    explicit SlaveNode(uint16_t idx, std::string node_name);
    SlaveNode(const SlaveNode&) = delete;
    SlaveNode& operator=(const SlaveNode&) = delete;
    SlaveNode(SlaveNode&&) = delete;
    SlaveNode& operator=(SlaveNode&&) = delete;

    void wire_internal_callbacks(ISimClock& clock);
    void run_device_cycle(double dt_sec);

    // Port connections are read-only from outside TopologyGraph.  Mutating
    // them directly would also bypass the routing-timing cache invalidation;
    // use TopologyGraph::connect() instead.
    [[nodiscard]] const PortConnection& port_connection(uint8_t port) const noexcept {
        return ports[port];
    }
    [[nodiscard]] const std::array<PortConnection, 4>& port_connections() const noexcept {
        return ports;
    }

private:
    friend class TopologyGraph;
    std::array<PortConnection, 4> ports{};
    ISimClock* clock_ = nullptr;
    uint64_t last_freerun_ns_ = 0;
    bool has_freerun_ts_ = false;
};

// 4-Port ET1100 EtherCAT Virtual Bus Topology Graph (Phase 1 Daisy-Chain → Phase 2 Tree/HotConnect/Ring).
class TopologyGraph {
public:
    // Phase-1 bound: keeps recursive forwarding depth bounded (256 is well
    // above the 3-axis Phase-1 target and below Phase-2 stress targets).
    static constexpr std::size_t kMaxTopologySlaves = 256U;

    explicit TopologyGraph(ISimClock& clock);

    void set_pcap_recorder(proto::PcapRecorder* recorder) noexcept { pcap_ = recorder; }
    void set_master_wire_delay_ns(uint32_t delay_ns) noexcept { master_wire_delay_ns_ = delay_ns; }

    // Adds a slave node with optional ESI, compiled SII image, and behavior implementation.
    SlaveNode& add_slave(std::string name,
                         std::unique_ptr<IDeviceBehavior> behavior,
                         std::optional<esi::EsiDevice> esi = std::nullopt,
                         std::vector<uint8_t> sii_image = {});

    // Connects two slaves on specific ET1100 ports (0..3) with physical cable propagation delay.
    bool connect(std::size_t from_slave,
                 uint8_t from_port,
                 std::size_t to_slave,
                 uint8_t to_port,
                 uint32_t wire_delay_ns = 300U);

    // Convenience helper: links slaves 0->1->2->... via Port 1 -> Port 0.
    void connect_daisy_chain(uint32_t wire_delay_ns = 300U);

    [[nodiscard]] std::size_t slave_count() const noexcept { return slaves_.size(); }
    [[nodiscard]] SlaveNode& slave(std::size_t idx) { return *slaves_.at(idx); }
    [[nodiscard]] const SlaveNode& slave(std::size_t idx) const { return *slaves_.at(idx); }

    // Processes an incoming EtherCAT Ethernet II frame in-place (returns true if valid EtherCAT frame).
    bool process_frame(std::span<uint8_t> eth_frame);

    // Advances ESC DC clocks, Watchdogs, and SYNC0 device steps up to `now_ns`.
    void step_to(uint64_t now_ns);

    // Convenience: steps all slaves to current clock_->now_ns().
    void step_now() { step_to(clock_.now_ns()); }

    // Optional per-iteration observer hook for serve_transport (read-only
    // monitors/TUIs).  It runs on the serve thread right after each clock step
    // and before the blocking receive; it must not mutate the graph.  Setting
    // stop_flag from the hook ends the loop on the next iteration.
    using ServeTickHook = std::function<void()>;

    // Runs blocking transport event loop until `stop_flag` becomes true.
    void serve_transport(ITransport& transport, std::atomic<bool>& stop_flag, int poll_timeout_ms = 1,
                         const ServeTickHook& on_tick = {});

    [[nodiscard]] uint64_t frames_processed() const noexcept {
        return frames_processed_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] uint64_t pcap_write_errors() const noexcept {
        return pcap_write_errors_.load(std::memory_order_relaxed);
    }
    // Number of frames that serve_transport could not send back to the
    // transport.  Kept as a counter so event-loop owners can detect a dead
    // link without changing serve_transport's established void signature.
    [[nodiscard]] uint64_t send_errors() const noexcept {
        return send_errors_.load(std::memory_order_relaxed);
    }
    // Copy of the last send/transport failure recorded by serve_transport
    // (empty if none).  TopologyGraph remains single-threaded: read this after
    // joining the serve thread.  serve_transport clears the previous error on
    // entry so callers never observe a stale failure from an earlier session.
    [[nodiscard]] std::string last_error() const { return last_error_; }
    // Diagnostic: number of routing/Dijkstra cache rebuilds.  It changes only
    // on topology mutation, never once per frame.
    [[nodiscard]] uint64_t routing_cache_rebuilds() const noexcept {
        return routing_cache_rebuilds_;
    }

private:
    void rebuild_routing_cache();
    [[nodiscard]] uint64_t forward_frame(std::size_t slave_idx,
                                         uint8_t in_port,
                                         proto::FrameView& view,
                                         uint64_t root_arrival_ns,
                                         std::size_t hops_remaining);

    ISimClock& clock_;
    proto::PcapRecorder* pcap_ = nullptr;
    uint32_t master_wire_delay_ns_ = 300U;
    std::vector<std::unique_ptr<SlaveNode>> slaves_;
    std::atomic<uint64_t> frames_processed_{0};
    std::atomic<uint64_t> pcap_write_errors_{0};
    std::atomic<uint64_t> send_errors_{0};
    std::string last_error_;
    uint64_t last_step_time_ns_ = 0;
    bool has_step_time_ = false;
    // Directed (slave, ingress-port) shortest arrival distances and per-slave
    // earliest processing distances are rebuilt only when the graph changes.
    bool routing_dirty_ = true;
    uint64_t routing_cache_rebuilds_ = 0U;
    std::vector<uint64_t> state_distance_cache_;
    std::vector<uint64_t> processing_distance_cache_;
};

}  // namespace simucat::sim
