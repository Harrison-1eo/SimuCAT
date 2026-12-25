#include "test_framework.hpp"

#include <array>
#include <atomic>
#include <filesystem>
#include <fstream>
#include <span>
#include <thread>
#include <unistd.h>
#include <vector>

#include "simucat/esi/esi_model.hpp"
#include "simucat/esi/xml_dom.hpp"
#include "simucat/proto/ecat_frame.hpp"
#include "simucat/proto/endian.hpp"
#include "simucat/sii/sii_compiler.hpp"
#include "simucat/sim/cia402_servo.hpp"
#include "simucat/sim/clock.hpp"
#include "simucat/sim/mini_master.hpp"
#include "simucat/sim/topology_graph.hpp"
#include "simucat/sim/topology_loader.hpp"
#include "simucat/sim/transport.hpp"

using namespace simucat;

TEST_CASE("Frame validator rejects reserved bits and over-size frames") {
    proto::FrameBuilder fb;
    std::array<uint8_t, 4> payload = {1, 2, 3, 4};
    fb.add_datagram(proto::Command::FPRD, 1, 0x1001U, 0x1300U, payload);
    auto good = fb.build();
    REQUIRE(proto::FrameView::parse(good).has_value());

    auto reserved_header = good;
    reserved_header[15] |= 0x08U;  // EtherCAT header reserved bit 11
    CHECK(!proto::FrameView::parse(reserved_header).has_value());

    auto reserved_datagram = good;
    reserved_datagram[23] |= 0x08U;  // datagram reserved bit 11 (high byte of len_flags)
    CHECK(!proto::FrameView::parse(reserved_datagram).has_value());

    auto oversized = good;
    oversized.resize(1515U, 0U);
    CHECK(!proto::FrameView::parse(oversized).has_value());

    proto::FrameBuilder bad;
    CHECK(!bad.add_datagram(static_cast<proto::Command>(0x0F), 0, 0, 0, payload));
    CHECK(!bad.add_logical_datagram(proto::Command::APRD, 0, 0, payload));
    CHECK(bad.build().empty());

    proto::FrameBuilder too_long;
    std::array<uint8_t, 33> broadcast{};
    CHECK(!too_long.add_datagram(proto::Command::BRD, 0, 0, 0, broadcast));
}

TEST_CASE("XML/ESI strict parsing rejects malformed documents and entities") {
    CHECK(!esi::XmlParser::parse_string("<A x='1' x='2'/>").ok);
    CHECK(!esi::XmlParser::parse_string("<A x='1'y='2'/>").ok);
    CHECK(!esi::XmlParser::parse_string("<1A/>").ok);
    CHECK(!esi::XmlParser::parse_string("<A>x &bogus; y</A>").ok);
    CHECK(!esi::XmlParser::parse_string("<A>&#;</A>").ok);
    CHECK(!esi::XmlParser::parse_string("<A>&#4294967393;</A>").ok);
    CHECK(!esi::XmlParser::parse_string("<A/><B/>").ok);
    CHECK(!esi::XmlParser::parse_string("<A/><!----> trailing").ok);

    auto unicode = esi::XmlParser::parse_string("<A>&#233;</A>");
    REQUIRE(unicode.ok);
    CHECK_EQ(unicode.root.trimmed_text(), "\xC3\xA9");

    CHECK(!esi::parse_hex_bytes_checked("AAxBB0").has_value());
    CHECK(!esi::parse_hex_bytes_checked("0x0").has_value());
    CHECK(!esi::parse_hex_bytes_checked("GG").has_value());

    CHECK(!esi::parse_esi_string("<EtherCATInfo/>").ok);
    CHECK(!esi::parse_esi_string("<EtherCATInfo><Vendor><Id>#x1</Id><Name>x</Name></Vendor></EtherCATInfo>").ok);
}

TEST_CASE("SII validation rejects CRC, structure and size abuse") {
    auto res = esi::parse_esi_file("devices/esi/lexium18me_reference.xml");
    REQUIRE(res.ok);
    REQUIRE(res.file.devices.size() == 1U);
    const auto semi = sii::SiiCompiler::compile(res.file.devices[0]);
    REQUIRE(!semi.empty());
    auto good = sii::SiiCompiler::parse(semi);
    REQUIRE(good.valid);
    CHECK(good.crc_ok);
    CHECK(good.structure_ok);

    auto bad = semi;
    bad[0] ^= 1U;
    auto bad_summary = sii::SiiCompiler::parse(bad);
    CHECK(!bad_summary.crc_ok);
    CHECK(!bad_summary.valid);

    auto huge = res.file.devices[0];
    huge.eeprom_byte_size = 0xFFFFFFFFU;
    auto huge_result = sii::SiiCompiler::compile_checked(huge);
    CHECK(!huge_result.ok);
    CHECK(!huge_result.error.empty());

    auto many = res.file.devices[0];
    REQUIRE(!many.tx_pdos.empty());
    many.tx_pdos[0].entries.clear();
    while (many.tx_pdos[0].entries.size() < 256U) {
        esi::EsiPdoEntry e;
        e.index = 0x6041U;
        e.bit_len = 16U;
        many.tx_pdos[0].entries.push_back(e);
    }
    auto many_result = sii::SiiCompiler::compile_checked(many);
    CHECK(!many_result.ok);
}

TEST_CASE("AL no-state-change write does not raise an error and SII Reload uses 0400h") {
    auto esi_res = esi::parse_esi_file("devices/esi/lexium18me_reference.xml");
    REQUIRE(esi_res.ok);
    auto sii = sii::SiiCompiler::compile(esi_res.file.devices[0]);
    REQUIRE(!sii.empty());

    sim::VirtualStepClock clock(0);
    sim::TopologyGraph bus(clock);
    bus.add_slave("s", std::make_unique<sim::Cia402ServoDevice>(), esi_res.file.devices[0], sii);
    sim::LockstepTransport tr([&](std::span<uint8_t> frame) { bus.process_frame(frame); });
    sim::MiniMaster master(tr);
    CHECK(master.assign_station_addresses(1U, 0x1001U));
    CHECK(master.request_al_state(0x1001U, sim::AlState::PreOp));

    const std::array<uint8_t, 2> no_change = {0U, 0U};
    auto w = master.fpwr(0x1001U, 0x0120U, no_change);
    REQUIRE(w.has_value());
    CHECK_EQ(*w, 1U);
    auto status = master.read_al_status(0x1001U);
    REQUIRE(status.has_value());
    CHECK_EQ(*status, static_cast<uint16_t>(sim::AlState::PreOp));
    auto code = master.read_al_status_code(0x1001U);
    REQUIRE(code.has_value());
    CHECK_EQ(*code, sim::al_status::kNoError);

    // 0x0300 is the reserved command value (ET1100 Table 65), not Reload.  It
    // must be rejected (error bit set) without applying the EEPROM image.
    const std::array<uint8_t, 2> reserved_cmd = {0x00U, 0x03U};
    CHECK_EQ(*master.fpwr(0x1001U, 0x0502U, reserved_cmd), 1U);
    std::array<uint8_t, 2> reserved_ctrl{};
    CHECK_EQ(*master.fprd(0x1001U, 0x0502U, reserved_ctrl), 1U);
    CHECK((proto::read_u16_le(reserved_ctrl.data()) & 0x0800U) != 0U);
    CHECK(bus.slave(0).esc.sii_apply_ok());

    // Modify alias in the EEPROM without updating its CRC, then issue the
    // standard SII Reload command (ET1100 Table 65: 0x0400).  It must report
    // the checksum bit.
    const std::array<uint8_t, 2> alias = {0x34U, 0x12U};
    CHECK_EQ(*master.fpwr(0x1001U, 0x0508U, alias), 1U);
    std::array<uint8_t, 6> write_cmd{};
    proto::write_u16_le(write_cmd.data(), 0x0201U);
    proto::write_u32_le(write_cmd.data() + 2U, 4U);
    CHECK_EQ(*master.fpwr(0x1001U, 0x0502U, write_cmd), 1U);
    const std::array<uint8_t, 2> reload = {0x00U, 0x04U};
    CHECK_EQ(*master.fpwr(0x1001U, 0x0502U, reload), 1U);
    std::array<uint8_t, 2> ctrl{};
    CHECK_EQ(*master.fprd(0x1001U, 0x0502U, ctrl), 1U);
    CHECK((proto::read_u16_le(ctrl.data()) & 0x0800U) != 0U);
}

TEST_CASE("Transport filesystem and socket-binding safeguards") {
    const auto path = std::filesystem::temp_directory_path() /
                      ("simucat_regular_" + std::to_string(static_cast<unsigned long>(::getpid())));
    {
        std::ofstream out(path);
        out << "keep";
    }
    REQUIRE(std::filesystem::exists(path));
    {
        sim::UnixSocketTransport unix_socket;
        CHECK(!unix_socket.open(path.string()));
    }
    CHECK(std::filesystem::exists(path));
    std::error_code ec;
    std::filesystem::remove(path, ec);

    sim::UdpTransport first;
    REQUIRE(first.open("127.0.0.1", 0U));
    sim::UdpTransport second;
    CHECK(!second.open("127.0.0.1", first.bound_port()));
    first.close();
    second.close();

    // Both endpoints closing concurrently used to invert the mutex ordering.
    for (int i = 0; i < 1000; ++i) {
        auto [a, b] = sim::InMemoryTransport::create_pair();
        std::thread ta([&]() { a->close(); });
        std::thread tb([&]() { b->close(); });
        ta.join();
        tb.join();
    }
}

TEST_CASE("Server-driven loopback refuses wrong UDP source after peer pinning") {
    sim::UdpTransport receiver;
    sim::UdpTransport sender;
    sim::UdpTransport attacker;
    REQUIRE(receiver.open("127.0.0.1", 0U, "", 0U, false, true));
    REQUIRE(sender.open("127.0.0.1", 0U, "127.0.0.1", receiver.bound_port(), false));
    REQUIRE(attacker.open("127.0.0.1", 0U, "127.0.0.1", receiver.bound_port(), false));

    std::array<uint8_t, 20> packet{};
    CHECK(sender.send_frame(packet));
    std::array<uint8_t, 100> rx{};
    auto got = receiver.recv_frame(rx, 200);
    REQUIRE(got.has_value());
    CHECK_EQ(*got, packet.size());

    std::array<uint8_t, 20> attack{};
    CHECK(attacker.send_frame(attack));
    CHECK(!receiver.recv_frame(rx, 50).has_value());

    // Oversized datagram must be rejected rather than silently truncated on both UDP and Unix sockets.
    std::array<uint8_t, 120> big{};
    std::array<uint8_t, 64> small_rx{};
    CHECK(sender.send_frame(big));
    CHECK(!receiver.recv_frame(small_rx, 100).has_value());

    const auto pid_str = std::to_string(static_cast<unsigned long>(::getpid()));
    const std::string ux_rx = "/tmp/simucat_ov_rx_" + pid_str + ".sock";
    const std::string ux_tx = "/tmp/simucat_ov_tx_" + pid_str + ".sock";
    sim::UnixSocketTransport u_recv;
    sim::UnixSocketTransport u_send;
    REQUIRE(u_recv.open(ux_rx));
    REQUIRE(u_send.open(ux_tx, ux_rx));
    CHECK(u_send.send_frame(big));
    CHECK(!u_recv.recv_frame(small_rx, 100).has_value());
    CHECK(u_send.send_frame(packet));
    auto u_got = u_recv.recv_frame(small_rx, 100);
    REQUIRE(u_got.has_value());
    CHECK_EQ(*u_got, packet.size());
    u_send.close();
    u_recv.close();
}


TEST_CASE("Topology YAML parser rejects malformed and out-of-range safety settings") {
    CHECK(!sim::TopologyLoader::parse_string("").ok);
    CHECK(!sim::TopologyLoader::parse_string(
        "slaves:\n  - name: a\n    type: cia402_servo\n    typo: 1\n").ok);
    CHECK(!sim::TopologyLoader::parse_string(
        "slaves:\n  - name: a\n    type: cia402_servo\n    station_alias: 70000\n").ok);
    CHECK(!sim::TopologyLoader::parse_string(
        "slaves:\n  - name: a\n    type: cia402_servo\n    clock_drift_ppm: nan\n").ok);
    CHECK(!sim::TopologyLoader::parse_string(
        "slaves:\n  - name: a\n    type: cia402_servo\n    require_dc_sync0: ture\n").ok);
    CHECK(!sim::TopologyLoader::parse_string(
        "bus:\n  cycle_time_us: 0\nslaves:\n  - name: a\n    type: cia402_servo\n").ok);
    CHECK(!sim::TopologyLoader::parse_string("name: missing-slaves\n").ok);

    sim::TopologyConfig empty;
    sim::VirtualStepClock clock;
    sim::TopologyGraph bus(clock);
    std::string error;
    CHECK(!sim::TopologyLoader::build_bus(empty, bus, error));
    CHECK(!error.empty());
}

int main() {
    return simucat::test::run_all_tests("test_hardening");
}
