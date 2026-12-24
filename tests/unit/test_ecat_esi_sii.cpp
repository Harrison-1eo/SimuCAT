#include "test_framework.hpp"

#include "simucat/esi/esi_model.hpp"
#include "simucat/esi/xml_dom.hpp"
#include "simucat/sii/sii_compiler.hpp"

using namespace simucat;

TEST_CASE("ETG.2000 numeric and XML DOM parsing edge cases") {
    CHECK_EQ(*esi::parse_esi_uint("#x1A00"), 0x1A00ULL);
    CHECK_EQ(*esi::parse_esi_uint("0x00000BC6"), 0x00000BC6ULL);
    CHECK_EQ(*esi::parse_esi_uint("1000000"), 1000000ULL);
    CHECK_EQ(*esi::parse_esi_int("-3"), -3LL);
    CHECK_EQ(*esi::parse_esi_int("-9223372036854775808"), INT64_MIN);
    CHECK(!esi::parse_esi_int("9223372036854775808").has_value());
    CHECK(!esi::parse_esi_uint("#xZZZ").has_value());

    // Verify <Sm Enable="true"> boolean attribute parsing in ETG.2000 ESI
    const char* bool_sm_esi = R"(<?xml version="1.0"?>
        <EtherCATInfo>
          <Vendor><Id>#x1</Id><Name>V</Name></Vendor>
          <Descriptions><Devices><Device Physics="YY">
            <Type ProductCode="#x1" RevisionNo="#x1">D</Type>
            <Sm StartAddress="#x1000" DefaultSize="64" ControlByte="#x26" Enable="true">MBoxOut</Sm>
            <Sm StartAddress="#x1040" DefaultSize="64" ControlByte="#x22" Enable="false">MBoxIn</Sm>
            <Profile><Dictionary><Objects>
              <Object>
                <Index>#x1000</Index><Name>Device type</Name><Type>UDINT</Type>
                <BitSize>32</BitSize><Flags><Access>ro</Access></Flags>
              </Object>
            </Objects></Dictionary></Profile>
          </Device></Devices></Descriptions>
        </EtherCATInfo>)";
    auto bres = esi::parse_esi_string(bool_sm_esi);
    REQUIRE(bres.ok);
    REQUIRE(bres.file.devices.size() == 1U);
    REQUIRE(bres.file.devices[0].sync_managers.size() == 2U);
    CHECK_EQ(bres.file.devices[0].sync_managers[0].enable, 1U);
    CHECK_EQ(bres.file.devices[0].sync_managers[1].enable, 0U);

    const char* xml = R"(<?xml version="1.0"?>
        <!-- comment -->
        <Root a="1" b='x&amp;y'>
            <Child><![CDATA[raw <tag> & data]]></Child>
            <Empty flag="true"/>
        </Root>)";
    auto res = esi::XmlParser::parse_string(xml);
    REQUIRE(res.ok);
    CHECK_EQ(res.root.name, "Root");
    CHECK_EQ(*res.root.attr("a"), "1");
    CHECK_EQ(*res.root.attr("b"), "x&y");
    REQUIRE(res.root.child("Child") != nullptr);
    CHECK_EQ(res.root.child("Child")->trimmed_text(), "raw <tag> & data");
    REQUIRE(res.root.child("Empty") != nullptr);

    // Mismatched tag fails cleanly
    CHECK(!esi::XmlParser::parse_string("<A><B></A>").ok);
}

TEST_CASE("Parse Lexium 18ME reference ESI XML completely") {
    auto res = esi::parse_esi_file("devices/esi/lexium18me_reference.xml");
    REQUIRE(res.ok);
    CHECK_EQ(res.file.vendor.id, 0x00000BC6U);
    CHECK_EQ(res.file.vendor.name, "Schneider Electric");
    REQUIRE(res.file.devices.size() == 1U);

    const auto& dev = res.file.devices[0];
    CHECK_EQ(dev.product_code, 0x00096041U);
    CHECK_EQ(dev.revision_no, 0x00000001U);
    CHECK_EQ(dev.physics, "YY");
    CHECK_EQ(dev.profile_no, 402U);
    CHECK_EQ(dev.fmmus.size(), 3U);
    CHECK_EQ(dev.sync_managers.size(), 4U);
    CHECK_EQ(dev.sync_managers[0].start_address, 0x1000U);
    CHECK_EQ(dev.sync_managers[0].default_size, 256U);
    CHECK_EQ(dev.sync_managers[1].start_address, 0x1400U);
    CHECK_EQ(dev.sync_managers[2].start_address, 0x1800U);
    CHECK_EQ(dev.sync_managers[2].default_size, 12U);
    CHECK_EQ(dev.sync_managers[3].start_address, 0x1C00U);
    CHECK_EQ(dev.sync_managers[3].default_size, 28U);

    REQUIRE(dev.rx_pdos.size() == 6U);
    CHECK_EQ(dev.rx_pdos[0].index, 0x1600U);
    CHECK_EQ(dev.rx_pdos[0].sm, -1);
    CHECK_EQ(dev.rx_pdos[0].entries.size(), 3U);
    CHECK_EQ(dev.rx_pdos[1].index, 0x1701U);
    CHECK_EQ(dev.rx_pdos[1].sm, 2);
    CHECK_EQ(dev.rx_pdos[1].entries.size(), 4U);
    CHECK_EQ(dev.rx_pdos[2].index, 0x1702U);
    CHECK_EQ(dev.rx_pdos[2].sm, -1);
    CHECK_EQ(dev.rx_pdos[2].entries.size(), 7U);
    CHECK_EQ(dev.rx_pdos[4].index, 0x1704U);
    CHECK_EQ(dev.rx_pdos[4].entries.size(), 9U);
    REQUIRE(dev.tx_pdos.size() == 5U);
    CHECK_EQ(dev.tx_pdos[0].index, 0x1A00U);
    CHECK_EQ(dev.tx_pdos[0].sm, -1);
    CHECK_EQ(dev.tx_pdos[0].entries.size(), 7U);
    CHECK_EQ(dev.tx_pdos[1].index, 0x1B01U);
    CHECK_EQ(dev.tx_pdos[1].sm, 3);
    CHECK_EQ(dev.tx_pdos[1].entries.size(), 9U);
    CHECK_EQ(dev.tx_pdos[3].index, 0x1B03U);
    CHECK_EQ(dev.tx_pdos[3].sm, -1);
    CHECK_EQ(dev.tx_pdos[3].entries.size(), 10U);
    CHECK(esi::phase1_device_error(dev).empty());

    CHECK(dev.mailbox.coe.enabled);
    CHECK(!dev.mailbox.coe.sdo_info);
    CHECK(!dev.mailbox.coe.complete_access);
    CHECK(dev.mailbox.coe.pdo_assign);
    CHECK(dev.mailbox.coe.pdo_config);
    CHECK(dev.mailbox.foe);

    REQUIRE(dev.dc_op_modes.size() == 1U);
    CHECK_EQ(dev.dc_op_modes[0].assign_activate, 0x0300U);
    CHECK_EQ(dev.dc_op_modes[0].cycle_time_sync0, 0U);
    CHECK_EQ(dev.dc_op_modes[0].cycle_time_sync0_factor, 1U);
    CHECK_EQ(dev.objects.size(), 40U);
    CHECK_EQ(dev.data_types.size(), 1U);

    const auto* gear = [&]() -> const esi::EsiObject* {
        for (const auto& o : dev.objects) if (o.index == 0x6091U) return &o;
        return nullptr;
    }();
    REQUIRE(gear != nullptr);
    CHECK_EQ(gear->sub_items.size(), 3U);
    CHECK_EQ(gear->sub_items[1].type, "UDINT");
    CHECK_EQ(gear->sub_items[1].bit_size, 32U);
    CHECK_EQ(gear->sub_items[1].access, "ro");
    CHECK_EQ(gear->sub_items[1].default_data, "#x1");
}

TEST_CASE("SiiCompiler compiles ESI to valid SII EEPROM with CRC-8 and TLV categories") {
    auto res = esi::parse_esi_file("devices/esi/lexium18me_reference.xml");
    REQUIRE(res.ok);
    const auto& dev = res.file.devices[0];

    sii::SiiCompileOptions opts;
    opts.station_alias = 101;
    opts.serial_number = 180001;
    auto img = sii::SiiCompiler::compile(dev, opts);
    CHECK_EQ(img.size(), 2048U);

    auto summary = sii::SiiCompiler::parse(img);
    CHECK(summary.valid);
    CHECK(summary.crc_ok);
    CHECK_EQ(summary.station_alias, 101U);
    CHECK_EQ(summary.vendor_id, 0x00000BC6U);
    CHECK_EQ(summary.product_code, 0x00096041U);
    CHECK_EQ(summary.revision_no, 0x00000001U);
    CHECK_EQ(summary.serial_no, 180001U);
    CHECK_EQ(summary.rx_mbox_offset, 0x1000U);
    CHECK_EQ(summary.rx_mbox_size, 256U);
    CHECK_EQ(summary.tx_mbox_offset, 0x1400U);
    CHECK_EQ(summary.tx_mbox_size, 256U);
    CHECK_EQ(summary.mbox_protocols, 0x000CU);  // CoE + FoE
    CHECK_EQ(summary.eeprom_size_kbit, 16U);
    CHECK_EQ(summary.device_name, "LXM18ME_EtherCAT");
    CHECK_EQ(summary.coe_details, 0x0DU);  // SDO, PDO Assign, PDO Config
    CHECK_EQ(summary.fmmus.size(), 3U);
    CHECK_EQ(summary.sync_managers.size(), 4U);
    CHECK_EQ(summary.rx_pdos.size(), 6U);
    CHECK_EQ(summary.tx_pdos.size(), 5U);
    CHECK_EQ(summary.rx_pdos[0].sync_manager, 0xFFU);
    CHECK_EQ(summary.rx_pdos[0].entries.size(), 3U);
    CHECK_EQ(summary.rx_pdos[1].sync_manager, 2U);
    CHECK_EQ(summary.rx_pdos[1].entries.size(), 4U);
    CHECK_EQ(summary.tx_pdos[0].sync_manager, 0xFFU);
    CHECK_EQ(summary.tx_pdos[0].entries.size(), 7U);
    CHECK_EQ(summary.tx_pdos[1].sync_manager, 3U);
    CHECK_EQ(summary.tx_pdos[1].entries.size(), 9U);

    // Assigned PDO exceeding SM capacity must still be rejected by phase1_device_error().
    auto oversized_assigned = dev;
    oversized_assigned.rx_pdos[4].sm = 2;  // 1704h is 23 bytes > SM2 DefaultSize 12
    CHECK(!esi::phase1_device_error(oversized_assigned).empty());

    // Verify ETG.1000.6 Table 20 Category 30 (GENERAL) Physical Port is at payload offset 16..17 (0x0011 for "YY")
    bool found_gen = false;
    std::size_t pos = 128U;
    while (pos + 4U <= img.size()) {
        const uint16_t ct = static_cast<uint16_t>(img[pos] | (img[pos + 1] << 8U));
        if (ct == 0xFFFFU) break;
        const uint16_t ws = static_cast<uint16_t>(img[pos + 2] | (img[pos + 3] << 8U));
        if ((ct & 0x7FFFU) == sii::kCatGeneral) {
            found_gen = true;
            const std::size_t p = pos + 4U;
            CHECK_EQ(img[p + 11] & 0x05U, 0x04U);  // EnableSafeOp=0 + MboxDataLinkLayer
            const uint16_t phys_ports = static_cast<uint16_t>(img[p + 16] | (img[p + 17] << 8U));
            CHECK_EQ(phys_ports, 0x0011U);  // Port 0 = MII (1), Port 1 = MII (1)
            CHECK_EQ(img[p + 24], 0x00U);   // Reserved bytes stay 0
        }
        pos += 4U + static_cast<std::size_t>(ws) * 2U;
    }
    CHECK(found_gen);

    // Flipping a bit in header bytes 0..13 must break CRC-8 validation
    img[0] ^= 0x01U;
    auto corrupted = sii::SiiCompiler::parse(img);
    CHECK(!corrupted.crc_ok);
}

int main() {
    return simucat::test::run_all_tests("test_ecat_esi_sii");
}
