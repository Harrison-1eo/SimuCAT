#include "test_framework.hpp"

#include <algorithm>
#include <array>
#include <string>
#include <vector>

#include "simucat/esi/esi_model.hpp"
#include "simucat/proto/endian.hpp"
#include "simucat/sii/sii_compiler.hpp"
#include "simucat/sim/cia402_servo.hpp"
#include "simucat/sim/clock.hpp"
#include "simucat/sim/mini_master.hpp"
#include "simucat/sim/topology_graph.hpp"

using namespace simucat;

namespace {

struct TestRig {
    sim::VirtualStepClock clock{0};
    sim::TopologyGraph bus{clock};
    std::unique_ptr<sim::LockstepTransport> tr;
    std::unique_ptr<sim::MiniMaster> master;

    TestRig() {
        auto esi_res = esi::parse_esi_file("devices/esi/lexium18me_reference.xml");
        auto sii_bin = sii::SiiCompiler::compile(esi_res.file.devices[0]);
        bus.add_slave("axis_0", std::make_unique<sim::Cia402ServoDevice>(), esi_res.file.devices[0], sii_bin);
        tr = std::make_unique<sim::LockstepTransport>([this](std::span<uint8_t> f) { bus.process_frame(f); });
        master = std::make_unique<sim::MiniMaster>(*tr);
        master->assign_station_addresses(1, 0x1001U);
        master->request_al_state(0x1001U, sim::AlState::PreOp);
    }
};

bool set_sm_length(sim::MiniMaster& master, uint16_t station, uint16_t base,
                   uint16_t length) {
    // ET1100: Start/Length/Control are writable only while the SM is disabled.
    std::array<uint8_t, 1> off{0U};
    auto w = master.fpwr(station, static_cast<uint16_t>(base + 6U), off);
    if (!w || *w != 1U) return false;
    std::array<uint8_t, 2> len{};
    proto::write_u16_le(len.data(), length);
    w = master.fpwr(station, static_cast<uint16_t>(base + 2U), len);
    if (!w || *w != 1U) return false;
    std::array<uint8_t, 1> on{1U};
    w = master.fpwr(station, static_cast<uint16_t>(base + 6U), on);
    return w && *w == 1U;
}

}  // namespace

TEST_CASE("CoE SDO Expedited Upload, Download, and Standard Abort Codes") {
    TestRig rig;

    // Upload 0x1000 Device Type (0x00020192)
    auto dt = rig.master->sdo_upload(0x1001U, 0x1000U, 0U);
    REQUIRE(dt.ok);
    REQUIRE(dt.data.size() == 4U);
    CHECK_EQ(proto::read_u32_le(dt.data.data()), 0x00020192U);

    // Download & Upload 0x6065 Following Error Window
    std::array<uint8_t, 4> new_win{};
    proto::write_u32_le(new_win.data(), 500000U);
    CHECK(rig.master->sdo_download(0x1001U, 0x6065U, 0U, new_win).ok);

    auto rb = rig.master->sdo_upload(0x1001U, 0x6065U, 0U);
    REQUIRE(rb.ok);
    CHECK_EQ(proto::read_u32_le(rb.data.data()), 500000U);

    // Abort: non-existent object (0x06020000)
    auto ab1 = rig.master->sdo_upload(0x1001U, 0x9999U, 0U);
    CHECK(!ab1.ok);
    CHECK_EQ(ab1.abort_code, sim::sdo_abort::kObjectNotExist);

    // Abort: non-existent subindex (0x06090011)
    auto ab2 = rig.master->sdo_upload(0x1001U, 0x1018U, 99U);
    CHECK(!ab2.ok);
    CHECK_EQ(ab2.abort_code, sim::sdo_abort::kSubIndexNotExist);

    // Abort: write to read-only object (0x06010002)
    auto ab3 = rig.master->sdo_download(0x1001U, 0x1000U, 0U, new_win);
    CHECK(!ab3.ok);
    CHECK_EQ(ab3.abort_code, sim::sdo_abort::kReadOnlyObject);

    // Abort: data length mismatch (0x06070013 too low)
    std::array<uint8_t, 2> short_val = {1, 2};
    auto ab4 = rig.master->sdo_download(0x1001U, 0x6065U, 0U, short_val);
    CHECK(!ab4.ok);
    CHECK_EQ(ab4.abort_code, sim::sdo_abort::kDataTypeTooLow);
}

TEST_CASE("CoE SDO Segmented Upload and Download across small mailbox with toggle check") {
    TestRig rig;

    // Register a 40-byte RW string object and reconfigure SM0/SM1 to 24-byte mailboxes to force multi-segment transfer!
    const std::string long_str = "SimuCAT-Lexium18ME-Segmented-SDO-Payload";
    rig.bus.slave(0).od.add_string(0x2000U, 0U, "Long Test String", long_str, sim::OdAccess::RW);
    // Dynamic SM1 resize via FPWR 0x080A automatically updates CoeEngine live mailbox capacity (no manual setter needed!)
    std::array<uint8_t, 2> sz24{};
    proto::write_u16_le(sz24.data(), 24U);
    CHECK(set_sm_length(*rig.master, 0x1001U, 0x0800U, 24U));  // SM0 length = 24
    CHECK(set_sm_length(*rig.master, 0x1001U, 0x0808U, 24U));  // SM1 length = 24

    // Segmented Upload (40 bytes across >2 segments)
    auto up = rig.master->sdo_upload(0x1001U, 0x2000U, 0U, false, 0x1000U, 24U, 0x1400U, 24U);
    REQUIRE(up.ok);
    std::string got(up.data.begin(), up.data.end());
    CHECK_EQ(got, long_str);

    // Segmented Download (40 bytes across >2 segments)
    const std::string updated = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcd";
    std::span<const uint8_t> upd_span(reinterpret_cast<const uint8_t*>(updated.data()), updated.size());
    auto dl = rig.master->sdo_download(0x1001U, 0x2000U, 0U, upd_span, false, 0x1000U, 24U, 0x1400U, 24U);
    REQUIRE(dl.ok);

    auto up2 = rig.master->sdo_upload(0x1001U, 0x2000U, 0U, false, 0x1000U, 24U, 0x1400U, 24U);
    REQUIRE(up2.ok);
    CHECK_EQ(std::string(up2.data.begin(), up2.data.end()), updated);

    // Verify toggle bit error aborts with 0x05030000
    // Manually initiate upload, then send Upload Segment with wrong toggle=1 instead of 0
    std::vector<uint8_t> init_req(10, 0);
    proto::write_u16_le(init_req.data(), 0x2000U);
    init_req[2] = 0x40U;
    proto::write_u16_le(init_req.data() + 3, 0x2000U);
    init_req[5] = 0U;

    std::vector<uint8_t> mbx(24, 0);
    sim::MailboxHeader hdr{static_cast<uint16_t>(init_req.size()), 0x1001U, 0, 0, sim::MailboxType::CoE, 1};
    hdr.encode(mbx);
    std::copy(init_req.begin(), init_req.end(), mbx.begin() + 6);
    rig.master->fpwr(0x1001U, 0x1000U, mbx);
    std::vector<uint8_t> rbuf(24, 0);
    rig.master->fprd(0x1001U, 0x1400U, rbuf);  // consume initiate response

    std::vector<uint8_t> bad_seg(10, 0);
    proto::write_u16_le(bad_seg.data(), 0x2000U);
    bad_seg[2] = 0x70U;  // CCS=3, toggle=1 (WRONG! expected 0)
    hdr.counter = 2;
    hdr.encode(mbx);
    std::copy(bad_seg.begin(), bad_seg.end(), mbx.begin() + 6);
    rig.master->fpwr(0x1001U, 0x1000U, mbx);
    rig.master->fprd(0x1001U, 0x1400U, rbuf);
    CHECK_EQ(rbuf[8], 0x80U);  // SDO Abort
    CHECK_EQ(proto::read_u32_le(rbuf.data() + 12), sim::sdo_abort::kToggleBitNotAlternated);
}

TEST_CASE("CoE SDO Complete Access dynamically remaps RxPDO/TxPDO") {
    TestRig rig;

    // Upload 0x1C12 Complete Access: factory assignment is 1701h.
    auto ca_up = rig.master->sdo_upload(0x1001U, 0x1C12U, 0U, true);
    REQUIRE(ca_up.ok);
    REQUIRE(ca_up.data.size() == 4U);
    CHECK_EQ(ca_up.data[0], 1U);
    CHECK_EQ(ca_up.data[1], 0U);
    CHECK_EQ(proto::read_u16_le(ca_up.data.data() + 2), 0x1701U);

    // Select the variable mappings 1600h/1A00h through Complete Access.
    std::vector<uint8_t> ca_rx_assign = {1U, 0U, 0x00U, 0x16U};
    std::vector<uint8_t> ca_tx_assign = {1U, 0U, 0x00U, 0x1AU};
    CHECK(rig.master->sdo_download(0x1001U, 0x1C12U, 0U, ca_rx_assign, true).ok);
    CHECK(rig.master->sdo_download(0x1001U, 0x1C13U, 0U, ca_tx_assign, true).ok);

    // Download 0x1600 Complete Access with compact 6-byte mapping: Controlword(16) + TargetPos(32)
    std::vector<uint8_t> ca_1600(2 + 2 * 4, 0);
    ca_1600[0] = 2U;  // 2 entries
    ca_1600[1] = 0U;  // 16-bit padding
    proto::write_u32_le(ca_1600.data() + 2, 0x60400010U);
    proto::write_u32_le(ca_1600.data() + 6, 0x607A0020U);
    CHECK(rig.master->sdo_download(0x1001U, 0x1600U, 0U, ca_1600, true).ok);

    // Verify OD PDO map automatically rebuilt to 6 bytes!
    CHECK_EQ(rig.bus.slave(0).od.rx_pdo_map().size(), 2U);
    CHECK_EQ(rig.bus.slave(0).od.rx_pdo_byte_size(), 6U);

    // Verify writing Complete Access to 0x1600 in OP fails with InvalidStateForAccess (0x08000022)
    rig.bus.slave(0).esc.set_require_dc_sync0_for_op(false);
    CHECK(rig.master->request_al_state(0x1001U, sim::AlState::SafeOp));
    CHECK(rig.master->request_al_state(0x1001U, sim::AlState::Op));
    auto ab = rig.master->sdo_download(0x1001U, 0x1600U, 0U, ca_1600, true);
    CHECK(!ab.ok);
    CHECK_EQ(ab.abort_code, sim::sdo_abort::kInvalidStateForAccess);

    // Non-CA dynamic PDO subindex creation in OP must also be rejected (PreOp-only guard)
    std::array<uint8_t, 4> extra_map{};
    proto::write_u32_le(extra_map.data(), 0x60600008U);
    auto ab_new = rig.master->sdo_download(0x1001U, 0x1600U, 5U, extra_map, false);
    CHECK(!ab_new.ok);
    CHECK_EQ(ab_new.abort_code, sim::sdo_abort::kInvalidStateForAccess);

    // Regression C2: writing count=255 (0xFF) to 0x1C12:0 in PREOP must abort cleanly (no uint8_t infinite loop!)
    CHECK(rig.master->request_al_state(0x1001U, sim::AlState::SafeOp));
    CHECK(rig.master->request_al_state(0x1001U, sim::AlState::PreOp));
    std::array<uint8_t, 1> bad_cnt = {0xFFU};
    auto ab_255 = rig.master->sdo_download(0x1001U, 0x1C12U, 0U, bad_cnt, false);
    CHECK(!ab_255.ok);
    CHECK_EQ(ab_255.abort_code, sim::sdo_abort::kValueRangeExceeded);
}

TEST_CASE("CoE SDO Information Service: OD List (multi-fragment), Object Desc, Entry Desc") {
    TestRig rig;

    // Force multi-fragment OD List by dynamically resizing SM1 (0x080A) to 32 bytes!
    std::array<uint8_t, 2> sz32{};
    proto::write_u16_le(sz32.data(), 32U);
    CHECK(set_sm_length(*rig.master, 0x1001U, 0x0808U, 32U));
    auto all_objs = rig.master->sdo_info_od_list(0x1001U, 1U, 0x1000U, 256U, 0x1400U, 32U);
    CHECK(all_objs.size() >= 20U);
    CHECK(std::find(all_objs.begin(), all_objs.end(), 0x6040U) != all_objs.end());
    CHECK(std::find(all_objs.begin(), all_objs.end(), 0x6064U) != all_objs.end());

    // Restore 128-byte SM1 & query Object / Entry descriptions
    std::array<uint8_t, 2> sz128{};
    proto::write_u16_le(sz128.data(), 128U);
    CHECK(set_sm_length(*rig.master, 0x1001U, 0x0808U, 128U));
    auto odesc = rig.master->sdo_info_obj_desc(0x1001U, 0x1018U);
    REQUIRE(odesc.ok);
    CHECK_EQ(odesc.index, 0x1018U);
    CHECK_EQ(odesc.max_sub, 4U);
    CHECK_EQ(odesc.name, "Identity Object");

    auto edesc = rig.master->sdo_info_entry_desc(0x1001U, 0x6064U, 0U);
    REQUIRE(edesc.ok);
    CHECK_EQ(edesc.index, 0x6064U);
    CHECK_EQ(edesc.bit_length, 32U);
    CHECK_EQ(edesc.data_type, sim::coe_type::kInt32);
    CHECK((edesc.obj_access & 0x0080U) != 0U);  // TxPDO mappable flag
}


TEST_CASE("CoE rejects invalid PDO mappings and Write-Only Complete Access leaks") {
    TestRig rig;

    // Activate the variable RxPDO mapping 1600h.
    std::vector<uint8_t> ca_assign = {1U, 0U, 0x00U, 0x16U};
    CHECK(rig.master->sdo_download(0x1001U, 0x1C12U, 0U, ca_assign, true).ok);

    // 0x1018:1 is a read-only Vendor ID and is not RxPDO-mappable.
    std::array<uint8_t, 4> bad_map{};
    proto::write_u32_le(bad_map.data(), 0x10180120U);
    auto rejected = rig.master->sdo_download(0x1001U, 0x1600U, 1U, bad_map);
    CHECK(!rejected.ok);
    CHECK_EQ(rejected.abort_code, sim::sdo_abort::kCannotMapToPdo);
    CHECK_EQ(rig.bus.slave(0).od.get_u32(0x1600U, 1U), 0x60400010U);

    // A record with a Write-Only subindex must not leak that value via CA.
    rig.bus.slave(0).od.add_u8(0x2200U, 0U, "Count", 2U, sim::OdAccess::RW);
    rig.bus.slave(0).od.add_u16(0x2200U, 1U, "Visible", 0x1111U, sim::OdAccess::RW);
    rig.bus.slave(0).od.add_u16(0x2200U, 2U, "Secret", 0xCAFEU, sim::OdAccess::WO);
    auto single = rig.master->sdo_upload(0x1001U, 0x2200U, 2U);
    CHECK(!single.ok);
    CHECK_EQ(single.abort_code, sim::sdo_abort::kWriteOnlyObject);
    auto ca = rig.master->sdo_upload(0x1001U, 0x2200U, 0U, true);
    CHECK(!ca.ok);
    CHECK_EQ(ca.abort_code, sim::sdo_abort::kWriteOnlyObject);
}

int main() {
    return simucat::test::run_all_tests("test_coe_sdo");
}
