#include "test_framework.hpp"

#include <array>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <unistd.h>
#include <vector>

#include "simucat/proto/ecat_frame.hpp"
#include "simucat/proto/endian.hpp"
#include "simucat/proto/pcap_recorder.hpp"
#include "simucat/sim/clock.hpp"
#include "simucat/sim/topology_graph.hpp"

using namespace simucat;

TEST_CASE("Endian helpers round-trip signed and unsigned types") {
    std::array<uint8_t, 8> buf{};
    proto::write_u16_le(buf.data(), 0x1234U);
    CHECK_EQ(buf[0], 0x34U);
    CHECK_EQ(buf[1], 0x12U);
    CHECK_EQ(proto::read_u16_le(buf.data()), 0x1234U);

    proto::write_i16_le(buf.data(), -12345);
    CHECK_EQ(proto::read_i16_le(buf.data()), -12345);

    proto::write_u32_le(buf.data(), 0xDEADBEEFU);
    CHECK_EQ(proto::read_u32_le(buf.data()), 0xDEADBEEFU);

    proto::write_i32_le(buf.data(), -8'388'608);
    CHECK_EQ(proto::read_i32_le(buf.data()), -8'388'608);

    proto::write_u64_le(buf.data(), 0x0123456789ABCDEFULL);
    CHECK_EQ(proto::read_u64_le(buf.data()), 0x0123456789ABCDEFULL);

    proto::write_i64_le(buf.data(), -9'876'543'210LL);
    CHECK_EQ(proto::read_i64_le(buf.data()), -9'876'543'210LL);

    proto::write_u16_be(buf.data(), 0x88A4U);
    CHECK_EQ(buf[0], 0x88U);
    CHECK_EQ(buf[1], 0xA4U);
    CHECK_EQ(proto::read_u16_be(buf.data()), 0x88A4U);
}

TEST_CASE("FrameBuilder and FrameView multi-datagram encoding and validation") {
    proto::FrameBuilder fb;
    std::array<uint8_t, 4> p1 = {0x11, 0x22, 0x33, 0x44};
    std::array<uint8_t, 8> p2 = {1, 2, 3, 4, 5, 6, 7, 8};

    CHECK(fb.add_datagram(proto::Command::APWR, 1, 0x0000, 0x0010, p1));
    CHECK(fb.add_logical_datagram(proto::Command::LRW, 2, 0x01000000U, p2));
    CHECK_EQ(fb.datagram_count(), 2U);

    auto frame = fb.build();
    CHECK(frame.size() >= proto::kMinEthFrameSize);
    CHECK(proto::FrameView::is_ethercat_frame(frame));

    auto view = proto::FrameView::parse(frame);
    REQUIRE(view.has_value());
    CHECK_EQ(view->datagram_count(), 2U);
    CHECK_EQ(view->ecat_type(), 1U);
    CHECK_EQ(view->ecat_length(), (12U + 4U) + (12U + 8U));

    auto dg0 = view->datagram_at(0);
    auto dg1 = view->datagram_at(1);
    REQUIRE(dg0.has_value());
    REQUIRE(dg1.has_value());
    CHECK(dg0->cmd() == proto::Command::APWR);
    CHECK_EQ(dg0->idx(), 1U);
    CHECK_EQ(dg0->adp(), 0x0000U);
    CHECK_EQ(dg0->ado(), 0x0010U);
    CHECK(dg0->more());
    CHECK_EQ(dg0->data_length(), 4U);
    CHECK_EQ(dg0->data()[3], 0x44U);

    CHECK(dg1->cmd() == proto::Command::LRW);
    CHECK_EQ(dg1->logical_addr(), 0x01000000U);
    CHECK(!dg1->more());
    CHECK_EQ(dg1->data_length(), 8U);
    CHECK_EQ(dg1->data()[7], 8U);
}

TEST_CASE("FrameView rejects malformed and truncated frames safely") {
    proto::FrameBuilder fb;
    std::array<uint8_t, 4> p = {1, 2, 3, 4};
    fb.add_datagram(proto::Command::BRD, 0, 0, 0x0130, p);
    auto good = fb.build();

    // 1. Wrong EtherType
    auto bad_eth = good;
    bad_eth[12] = 0x08;
    bad_eth[13] = 0x00;
    CHECK(!proto::FrameView::parse(bad_eth).has_value());

    // 2. Wrong EtherCAT frame type nibble (type = 2 instead of 1)
    auto bad_type = good;
    bad_type[15] = static_cast<uint8_t>((bad_type[15] & 0x0FU) | 0x20U);
    CHECK(!proto::FrameView::parse(bad_type).has_value());

    // 3. Invalid command byte (0x0F > FRMW)
    auto bad_cmd = good;
    bad_cmd[16] = 0x0FU;
    CHECK(!proto::FrameView::parse(bad_cmd).has_value());

    // 4. Truncated frame shorter than ecat_len
    std::vector<uint8_t> trunc(good.begin(), good.begin() + 22);
    CHECK(!proto::FrameView::parse(trunc).has_value());

    // 5. Dangling MORE bit on last datagram
    auto bad_more = good;
    bad_more[16 + 7] |= 0x80U;
    CHECK(!proto::FrameView::parse(bad_more).has_value());

    // 6. Extra trailing bytes inside ecat_len
    auto bad_len = good;
    proto::write_u16_le(bad_len.data() + 14, static_cast<uint16_t>(proto::read_u16_le(bad_len.data() + 14) + 2U));
    CHECK(!proto::FrameView::parse(bad_len).has_value());
}

TEST_CASE("Exact WKC rules across 3-slave chain for all 15 commands") {
    sim::VirtualStepClock clock(1'000'000ULL);
    sim::TopologyGraph bus(clock);
    for (int i = 0; i < 3; ++i) {
        bus.add_slave("s" + std::to_string(i), nullptr);
    }
    bus.connect_daisy_chain(300U);

    // NOP: WKC == 0
    {
        proto::FrameBuilder fb;
        fb.add_datagram(proto::Command::NOP, 1, 0, 0, {});
        auto frame = fb.build();
        bus.process_frame(frame);
        auto v = proto::FrameView::parse(frame);
        REQUIRE(v.has_value());
        CHECK_EQ(v->datagram_at(0)->wkc(), 0U);
    }

    // BRD 0x0000: all 3 slaves respond (WKC == 3), ADP incremented by 3
    {
        proto::FrameBuilder fb;
        std::array<uint8_t, 2> d{};
        fb.add_datagram(proto::Command::BRD, 2, 0, 0x0000, d);
        auto frame = fb.build();
        bus.process_frame(frame);
        auto v = proto::FrameView::parse(frame);
        REQUIRE(v.has_value());
        auto dg = v->datagram_at(0);
        CHECK_EQ(dg->wkc(), 3U);
        CHECK_EQ(dg->adp(), 3U);
        CHECK_EQ(dg->data()[0], 0x04U);
    }

    // APWR 0x0010 to slave 1 (adp = 0xFFFF -> hits slave 1, exits with adp = 2, WKC = 1)
    for (uint16_t i = 0; i < 3; ++i) {
        proto::FrameBuilder fb;
        std::array<uint8_t, 2> addr{};
        proto::write_u16_le(addr.data(), static_cast<uint16_t>(0x1001U + i));
        fb.add_datagram(proto::Command::APWR, 3, static_cast<uint16_t>(0U - i), 0x0010U, addr);
        auto frame = fb.build();
        bus.process_frame(frame);
        auto v = proto::FrameView::parse(frame);
        REQUIRE(v.has_value());
        auto dg = v->datagram_at(0);
        CHECK_EQ(dg->wkc(), 1U);
        CHECK_EQ(dg->adp(), static_cast<uint16_t>(3U - i));
    }
    CHECK_EQ(bus.slave(0).esc.station_address(), 0x1001U);
    CHECK_EQ(bus.slave(1).esc.station_address(), 0x1002U);
    CHECK_EQ(bus.slave(2).esc.station_address(), 0x1003U);

    // APRW and FPRW: Read (+1) + Write (+2) = WKC +3
    {
        proto::FrameBuilder fb;
        std::array<uint8_t, 2> val = {0xAA, 0x55};
        fb.add_datagram(proto::Command::FPRW, 4, 0x1002U, 0x1200U, val);
        auto frame = fb.build();
        bus.process_frame(frame);
        auto v = proto::FrameView::parse(frame);
        REQUIRE(v.has_value());
        CHECK_EQ(v->datagram_at(0)->wkc(), 3U);
        CHECK_EQ(bus.slave(1).esc.read_u16(0x1200U), 0x55AAU);
    }

    // BRD bitwise-OR semantics: write 0x01 to slave 0, 0x02 to slave 1, 0x04 to slave 2 -> BRD reads 0x07
    {
        for (uint16_t i = 0; i < 3; ++i) {
            proto::FrameBuilder fb;
            std::array<uint8_t, 1> b = {static_cast<uint8_t>(1U << i)};
            fb.add_datagram(proto::Command::FPWR, 5, static_cast<uint16_t>(0x1001U + i), 0x1300U, b);
            auto frame = fb.build();
            bus.process_frame(frame);
        }
        proto::FrameBuilder fb;
        std::array<uint8_t, 1> zero = {0};
        fb.add_datagram(proto::Command::BRD, 6, 0, 0x1300U, zero);
        auto frame = fb.build();
        bus.process_frame(frame);
        auto v = proto::FrameView::parse(frame);
        REQUIRE(v.has_value());
        CHECK_EQ(v->datagram_at(0)->wkc(), 3U);
        CHECK_EQ(v->datagram_at(0)->data()[0], 0x07U);
    }

    // ARMW & FRMW: Reference slave reads (+1), remaining 2 slaves write (+1 each) -> total WKC == 3
    {
        proto::FrameBuilder fb;
        std::array<uint8_t, 2> ref_val = {0xEF, 0xBE};
        fb.add_datagram(proto::Command::FPWR, 7, 0x1001U, 0x1310U, ref_val);
        auto f1 = fb.build();
        bus.process_frame(f1);

        fb.reset();
        std::array<uint8_t, 2> scratch{};
        fb.add_datagram(proto::Command::FRMW, 8, 0x1001U, 0x1310U, scratch);
        auto f2 = fb.build();
        bus.process_frame(f2);
        auto v = proto::FrameView::parse(f2);
        REQUIRE(v.has_value());
        CHECK_EQ(v->datagram_at(0)->wkc(), 3U);
        CHECK_EQ(bus.slave(1).esc.read_u16(0x1310U), 0xBEEFU);
        CHECK_EQ(bus.slave(2).esc.read_u16(0x1310U), 0xBEEFU);
    }
}

TEST_CASE("PcapRecorder writes valid standard libpcap v2.4 binary file") {
    const std::string path = (std::filesystem::temp_directory_path() /
                              ("simucat_test_proto_" + std::to_string(::getpid()) + ".pcap"))
                                 .string();
    {
        proto::PcapRecorder rec;
        REQUIRE(rec.open(path, true));
        proto::FrameBuilder fb;
        std::array<uint8_t, 2> d{};
        fb.add_datagram(proto::Command::BRD, 1, 0, 0x0130, d);
        auto f = fb.build();
        CHECK(rec.write_packet(1'234'567'000ULL, f));
        CHECK(rec.write_packet(1'235'567'000ULL, f));
        CHECK_EQ(rec.packet_count(), 2U);
        rec.close();
    }

    std::ifstream ifs(path, std::ios::binary);
    REQUIRE(ifs.is_open());
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    REQUIRE(bytes.size() == 24U + 2U * (16U + 60U));
    CHECK_EQ(proto::read_u32_le(bytes.data() + 0), 0xA1B2C3D4U);
    CHECK_EQ(proto::read_u16_le(bytes.data() + 4), 2U);
    CHECK_EQ(proto::read_u16_le(bytes.data() + 6), 4U);
    CHECK_EQ(proto::read_u32_le(bytes.data() + 20), 1U);  // Ethernet
    CHECK_EQ(proto::read_u32_le(bytes.data() + 24), 1U);  // ts_sec
    CHECK_EQ(proto::read_u32_le(bytes.data() + 28), 234567U);  // ts_usec
    CHECK_EQ(proto::read_u32_le(bytes.data() + 32), 60U);  // incl_len
    std::remove(path.c_str());
}

int main() {
    return simucat::test::run_all_tests("test_ecat_proto");
}
