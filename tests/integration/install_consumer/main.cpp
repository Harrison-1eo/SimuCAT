#include <cstdint>
#include <memory>

#include "simucat/proto/ecat_frame.hpp"
#include "simucat/sim/clock.hpp"
#include "simucat/sim/topology_graph.hpp"

int main() {
    simucat::sim::VirtualStepClock clock(0);
    simucat::sim::TopologyGraph bus(clock);
    auto& node = bus.add_slave("consumer", nullptr);
    node.esc.set_port_link(0U, true);
    simucat::proto::FrameBuilder builder;
    const std::uint8_t payload[2] = {0U, 0U};
    builder.add_datagram(simucat::proto::Command::BRD, 1U, 0U, 0x0130U, payload);
    auto frame = builder.build();
    return bus.process_frame(frame) && bus.frames_processed() == 1U ? 0 : 1;
}
