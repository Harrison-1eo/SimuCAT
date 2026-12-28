#include "test_framework.hpp"

#include <array>
#include <cstdlib>
#include <filesystem>
#include <span>
#include <string>
#include <vector>

#include "simucat/esi/esi_model.hpp"
#include "simucat/esi/xml_dom.hpp"
#include "simucat/sii/sii_compiler.hpp"

using namespace simucat;

namespace {

std::string dictionary_esi(const std::string& dictionary) {
    return std::string("<?xml version=\"1.0\"?><EtherCATInfo>"
                       "<Vendor><Id>#x1</Id><Name>V</Name></Vendor>"
                       "<Descriptions><Devices><Device Physics=\"YY\">"
                       "<Type ProductCode=\"#x1\" RevisionNo=\"#x1\">D</Type>"
                       "<Name>D</Name>"
                       "<Sm StartAddress=\"#x1000\" DefaultSize=\"64\" "
                       "ControlByte=\"#x26\" Enable=\"1\">MBoxOut</Sm>"
                       "<Profile><Dictionary>") +
           dictionary +
           "</Dictionary></Profile></Device></Devices></Descriptions></EtherCATInfo>";
}

std::string minimal_device(const std::string& name, const std::string& type_name,
                           uint32_t product_code) {
    return "<Device Physics=\"YY\"><Type ProductCode=\"" + std::to_string(product_code) +
           "\" RevisionNo=\"1\">" + type_name + "</Type><Name>" + name + "</Name>"
           "<Sm StartAddress=\"#x1000\" DefaultSize=\"64\" ControlByte=\"#x26\" "
           "Enable=\"1\">MBoxOut</Sm>"
           "<Profile><Dictionary><Objects><Object><Index>#x1000</Index><Name>X</Name>"
           "<Type>UDINT</Type><BitSize>32</BitSize></Object></Objects></Dictionary>"
           "</Profile></Device>";
}

std::size_t category_payload(std::span<const uint8_t> image, uint16_t category) {
    std::size_t pos = 128U;
    while (pos + 4U <= image.size()) {
        const uint16_t type = static_cast<uint16_t>(image[pos] | (image[pos + 1U] << 8U));
        if (type == sii::kCatEnd) return std::string::npos;
        const uint16_t words = static_cast<uint16_t>(image[pos + 2U] | (image[pos + 3U] << 8U));
        if (type == category) return pos + 4U;
        pos += 4U + static_cast<std::size_t>(words) * 2U;
    }
    return std::string::npos;
}

const esi::EsiObjectSubItem* find_subitem(const esi::EsiObject& object, uint8_t sub_idx) {
    for (const auto& sub : object.sub_items) {
        if (sub.sub_idx == sub_idx) return &sub;
    }
    return nullptr;
}

const esi::EsiObject* find_object(const esi::EsiDevice& device, uint16_t index) {
    for (const auto& object : device.objects) {
        if (object.index == index) return &object;
    }
    return nullptr;
}

const esi::EsiDataType* find_datatype(const esi::EsiDevice& device, const std::string& name) {
    for (const auto& type : device.data_types) {
        if (type.name == name) return &type;
    }
    return nullptr;
}

}  // namespace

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

TEST_CASE("DataType arrays, aliases and SubIdx-keyed Info merging resolve sparse dictionaries") {
    const std::string xml = dictionary_esi(R"XML(
      <DataTypes>
        <DataType><Name>USINT</Name><BitSize>8</BitSize></DataType>
        <DataType><Name>UINT</Name><BitSize>16</BitSize></DataType>
        <DataType><Name>UDINT</Name><BitSize>32</BitSize></DataType>
        <DataType><Name>ALIAS32</Name><BaseType>UDINT</BaseType></DataType>
        <DataType><Name>ARR4</Name><BaseType>USINT</BaseType><BitSize>32</BitSize>
          <ArrayInfo><LBound>1</LBound><Elements>4</Elements></ArrayInfo>
        </DataType>
        <DataType><Name>SPARSE</Name><BitSize>48</BitSize>
          <SubItem><SubIdx>0</SubIdx><Name>Count</Name><Type>USINT</Type><BitSize>8</BitSize></SubItem>
          <SubItem><SubIdx>2</SubIdx><Name>Second</Name><Type>UDINT</Type><BitSize>32</BitSize><BitOffs>16</BitOffs></SubItem>
          <SubItem><SubIdx>6</SubIdx><Name>Sixth</Name><Type>UINT</Type><BitSize>16</BitSize><BitOffs>32</BitOffs></SubItem>
        </DataType>
        <DataType><Name>ALIAS_SPARSE</Name><BaseType>SPARSE</BaseType></DataType>
        <DataType><Name>ARR_SPARSE</Name><BitSize>48</BitSize>
          <SubItem><SubIdx>0</SubIdx><Name>Count</Name><Type>USINT</Type><BitSize>8</BitSize></SubItem>
          <SubItem><Name>Elements</Name><Type>ARR4</Type><BitSize>32</BitSize><BitOffs>16</BitOffs>
            <Flags><Access>ro</Access></Flags>
          </SubItem>
        </DataType>
      </DataTypes>
      <Objects>
        <Object><Index>#x2000</Index><Name>AliasObj</Name><Type>ALIAS_SPARSE</Type><BitSize>48</BitSize></Object>
        <Object><Index>#x2001</Index><Name>ArrObj</Name><Type>ARR_SPARSE</Type><BitSize>48</BitSize>
          <Info>
            <SubItem><SubIdx>2</SubIdx><Info><DefaultValue>#x12345678</DefaultValue></Info></SubItem>
            <SubItem><SubIdx>7</SubIdx><Name>Extra</Name><Type>UDINT</Type><BitSize>32</BitSize>
              <Info><DefaultValue>#xCAFEBABE</DefaultValue></Info></SubItem>
          </Info>
        </Object>
        <Object><Index>#x2002</Index><Name>SparseObj</Name><Type>SPARSE</Type><BitSize>48</BitSize>
          <Info>
            <SubItem><Name>Second</Name><Info><DefaultValue>#x22222222</DefaultValue></Info></SubItem>
            <SubItem><Name>Sixth</Name><Info><DefaultValue>#x6666</DefaultValue></Info></SubItem>
          </Info>
        </Object>
        <Object><Index>#x2003</Index><Name>ScalarAlias</Name><Type>ALIAS32</Type><BitSize>32</BitSize></Object>
      </Objects>
    )XML");
    auto parsed = esi::parse_esi_string(xml);
    REQUIRE(parsed.ok);
    const auto& dev = parsed.file.devices.front();
    REQUIRE(dev.objects.size() == 4U);

    const auto* alias32 = find_datatype(dev, "ALIAS32");
    REQUIRE(alias32 != nullptr);
    CHECK_EQ(alias32->bit_size, 32U);
    const auto* arr4 = find_datatype(dev, "ARR4");
    REQUIRE(arr4 != nullptr);
    CHECK_EQ(arr4->bit_size, 32U);
    CHECK_EQ(arr4->sub_items.size(), 4U);
    if (arr4->sub_items.size() == 4U) {
        CHECK_EQ(arr4->sub_items[0].sub_idx, 1U);
        CHECK_EQ(arr4->sub_items[0].name, "SubIndex 001");
        CHECK_EQ(arr4->sub_items[3].sub_idx, 4U);
        CHECK_EQ(arr4->sub_items[3].bit_size, 8U);
        CHECK_EQ(arr4->sub_items[3].type, "USINT");
    }
    const auto* alias_sparse = find_datatype(dev, "ALIAS_SPARSE");
    REQUIRE(alias_sparse != nullptr);
    CHECK_EQ(alias_sparse->sub_items.size(), 3U);

    const auto* alias_obj = find_object(dev, 0x2000U);
    REQUIRE(alias_obj != nullptr);
    CHECK_EQ(alias_obj->sub_items.size(), 3U);
    CHECK(find_subitem(*alias_obj, 1U) == nullptr);
    CHECK(find_subitem(*alias_obj, 2U) != nullptr);
    CHECK(find_subitem(*alias_obj, 6U) != nullptr);

    const auto* arr_obj = find_object(dev, 0x2001U);
    REQUIRE(arr_obj != nullptr);
    CHECK_EQ(arr_obj->sub_items.size(), 6U);
    const auto* arr1 = find_subitem(*arr_obj, 1U);
    const auto* arr4_sub = find_subitem(*arr_obj, 4U);
    REQUIRE(arr1 != nullptr);
    REQUIRE(arr4_sub != nullptr);
    CHECK_EQ(arr1->name, "SubIndex 001");
    CHECK_EQ(arr1->type, "USINT");
    CHECK_EQ(arr1->bit_size, 8U);
    CHECK_EQ(arr1->bit_offset, 16U);
    CHECK_EQ(arr1->access, "ro");
    CHECK_EQ(arr4_sub->bit_offset, 40U);
    const auto* arr2 = find_subitem(*arr_obj, 2U);
    REQUIRE(arr2 != nullptr);
    CHECK_EQ(arr2->name, "SubIndex 002");
    CHECK_EQ(arr2->default_data, "#x12345678");
    const auto* extra = find_subitem(*arr_obj, 7U);
    REQUIRE(extra != nullptr);
    CHECK_EQ(extra->name, "Extra");
    CHECK_EQ(extra->type, "UDINT");
    CHECK_EQ(extra->bit_size, 32U);
    CHECK_EQ(extra->default_data, "#xCAFEBABE");

    const auto* sparse_obj = find_object(dev, 0x2002U);
    REQUIRE(sparse_obj != nullptr);
    CHECK_EQ(sparse_obj->sub_items.size(), 3U);
    CHECK(find_subitem(*sparse_obj, 1U) == nullptr);
    const auto* sparse2 = find_subitem(*sparse_obj, 2U);
    const auto* sparse6 = find_subitem(*sparse_obj, 6U);
    REQUIRE(sparse2 != nullptr);
    REQUIRE(sparse6 != nullptr);
    CHECK_EQ(sparse2->name, "Second");
    CHECK_EQ(sparse2->type, "UDINT");
    CHECK_EQ(sparse2->bit_size, 32U);
    CHECK_EQ(sparse2->default_data, "#x22222222");
    CHECK_EQ(sparse6->name, "Sixth");
    CHECK_EQ(sparse6->bit_size, 16U);
    CHECK_EQ(sparse6->default_data, "#x6666");

    const auto* scalar_obj = find_object(dev, 0x2003U);
    REQUIRE(scalar_obj != nullptr);
    CHECK(scalar_obj->sub_items.empty());
}

TEST_CASE("DataType cycles, deep aliases, oversized arrays and huge BitSize fail closed") {
    auto cyclic = esi::parse_esi_string(dictionary_esi(R"XML(
      <DataTypes>
        <DataType><Name>A</Name><BaseType>B</BaseType></DataType>
        <DataType><Name>B</Name><BaseType>A</BaseType></DataType>
      </DataTypes>
      <Objects><Object><Index>#x2000</Index><Name>O</Name><Type>A</Type><BitSize>8</BitSize></Object></Objects>
    )XML"));
    CHECK(!cyclic.ok);
    CHECK(cyclic.error.find("Cyclic") != std::string::npos);

    std::string deep_types;
    for (int i = 0; i < 40; ++i) {
        deep_types += "<DataType><Name>D" + std::to_string(i) + "</Name><BaseType>D" +
                      std::to_string(i + 1) + "</BaseType></DataType>";
    }
    auto deep = esi::parse_esi_string(dictionary_esi(
        "<DataTypes>" + deep_types +
        "<DataType><Name>D40</Name><BitSize>32</BitSize></DataType></DataTypes>"
        "<Objects><Object><Index>#x2000</Index><Name>O</Name><Type>D0</Type>"
        "<BitSize>32</BitSize></Object></Objects>"));
    CHECK(!deep.ok);
    CHECK(deep.error.find("depth") != std::string::npos);

    auto too_many = esi::parse_esi_string(dictionary_esi(R"XML(
      <DataTypes>
        <DataType><Name>USINT</Name><BitSize>8</BitSize></DataType>
        <DataType><Name>HUGE</Name><BaseType>USINT</BaseType><BitSize>8000000</BitSize>
          <ArrayInfo><LBound>1</LBound><Elements>1000000</Elements></ArrayInfo></DataType>
      </DataTypes>
      <Objects><Object><Index>#x2000</Index><Name>O</Name><Type>HUGE</Type></Object></Objects>
    )XML"));
    CHECK(!too_many.ok);

    auto index_range = esi::parse_esi_string(dictionary_esi(R"XML(
      <DataTypes>
        <DataType><Name>USINT</Name><BitSize>8</BitSize></DataType>
        <DataType><Name>ARR</Name><BaseType>USINT</BaseType><BitSize>2048</BitSize>
          <ArrayInfo><LBound>1</LBound><Elements>256</Elements></ArrayInfo></DataType>
      </DataTypes>
      <Objects><Object><Index>#x2000</Index><Name>O</Name><Type>ARR</Type></Object></Objects>
    )XML"));
    CHECK(!index_range.ok);
    CHECK(index_range.error.find("SubIdx") != std::string::npos);

    auto huge_object = esi::parse_esi_string(dictionary_esi(
        "<Objects><Object><Index>#x2000</Index><Name>O</Name><Type>UDINT</Type>"
        "<BitSize>1000000000</BitSize></Object></Objects>"));
    CHECK(!huge_object.ok);
    CHECK(huge_object.error.find("65535") != std::string::npos);

    auto huge_subitem = esi::parse_esi_string(dictionary_esi(R"XML(
      <DataTypes><DataType><Name>D</Name><BitSize>32</BitSize>
        <SubItem><SubIdx>0</SubIdx><Name>S</Name><Type>UDINT</Type><BitSize>4294967295</BitSize></SubItem>
      </DataType></DataTypes>
      <Objects><Object><Index>#x2000</Index><Name>O</Name><Type>D</Type></Object></Objects>
    )XML"));
    CHECK(!huge_subitem.ok);
    CHECK(huge_subitem.error.find("65535") != std::string::npos);

    auto max_bits = esi::parse_esi_string(dictionary_esi(
        "<Objects><Object><Index>#x2000</Index><Name>O</Name><Type>UDINT</Type>"
        "<BitSize>65535</BitSize></Object></Objects>"));
    CHECK(max_bits.ok);

    std::string many_objects = "<Objects>";
    for (int i = 0; i < 5000; ++i) {
        many_objects += "<Object><Index>" + std::to_string(0x3000 + i) +
                        "</Index><Name>O</Name><Type>UDINT</Type>"
                        "<BitSize>65535</BitSize></Object>";
    }
    many_objects += "</Objects>";
    auto budget = esi::parse_esi_string(dictionary_esi(many_objects));
    CHECK(!budget.ok);
    CHECK(budget.error.find("default data allocation") != std::string::npos);

    // Unreferenced arrays still consume memory once resolved, so they must be
    // charged to the same global 65536-entry budget (389 KiB XML bomb shape).
    std::string array_bomb =
        "<DataTypes><DataType><Name>USINT</Name><BitSize>8</BitSize></DataType>";
    for (int i = 0; i < 3000; ++i) {
        array_bomb += "<DataType><Name>A" + std::to_string(i) +
                      "</Name><BaseType>USINT</BaseType><BitSize>2048</BitSize>"
                      "<ArrayInfo><LBound>0</LBound><Elements>256</Elements></ArrayInfo>"
                      "</DataType>";
    }
    array_bomb += "</DataTypes><Objects><Object><Index>#x2000</Index><Name>O</Name>"
                  "<Type>UDINT</Type><BitSize>32</BitSize></Object></Objects>";
    auto array_budget = esi::parse_esi_string(dictionary_esi(array_bomb));
    CHECK(!array_budget.ok);
    CHECK(array_budget.error.find("65536") != std::string::npos);

    // A long DataType sub-item Name is deep-copied into every referencing
    // object. Its bytes must be charged to the same global safety budget, so
    // 1 MiB * 500 references fails closed instead of allocating ~500 MiB.
    const std::string huge_name(1024U * 1024U, 'x');
    std::string long_name_esi =
        "<DataTypes><DataType><Name>BIG</Name><BitSize>32</BitSize>"
        "<SubItem><SubIdx>0</SubIdx><Name>" + huge_name +
        "</Name><Type>UDINT</Type><BitSize>32</BitSize></SubItem></DataType></DataTypes>"
        "<Objects>";
    for (int i = 0; i < 500; ++i) {
        long_name_esi += "<Object><Index>" + std::to_string(0x4000 + i) +
                         "</Index><Name>O</Name><Type>BIG</Type>"
                         "<BitSize>32</BitSize></Object>";
    }
    long_name_esi += "</Objects>";
    auto long_name_budget = esi::parse_esi_string(dictionary_esi(long_name_esi));
    CHECK(!long_name_budget.ok);
    CHECK(long_name_budget.error.find("string-byte") != std::string::npos);
}

TEST_CASE("phase1 capability gate validates live SyncManager semantics and DC alternatives") {
    auto ref = esi::parse_esi_file("devices/esi/lexium18me_reference.xml");
    REQUIRE(ref.ok);
    REQUIRE(ref.file.devices.size() == 1U);
    const auto valid = ref.file.devices.front();
    CHECK(esi::phase1_device_error(valid).empty());

    {
        auto bad = valid;
        bad.sync_managers[0].enable = 0U;
        CHECK(!esi::phase1_device_error(bad).empty());
    }
    {
        auto bad = valid;
        bad.sync_managers[0].control_byte = 0x22U;  // wrong mailbox direction
        CHECK(!esi::phase1_device_error(bad).empty());
    }
    {
        auto bad = valid;
        bad.sync_managers[2].control_byte = 0x20U;  // Outputs with input direction
        CHECK(!esi::phase1_device_error(bad).empty());
    }
    {
        auto bad = valid;
        bad.sync_managers[0].default_size = 23U;
        bad.sync_managers[0].min_size = 0U;
        CHECK(!esi::phase1_device_error(bad).empty());
    }
    {
        auto bad = valid;
        bad.sync_managers[1].start_address = bad.sync_managers[0].start_address;
        CHECK(!esi::phase1_device_error(bad).empty());
    }
    {
        auto bad = valid;
        bad.sync_managers[0].start_address = 0x0800U;
        CHECK(!esi::phase1_device_error(bad).empty());
    }
    {
        auto bad = valid;
        while (bad.sync_managers.size() < 9U) {
            bad.sync_managers.push_back(valid.sync_managers[0]);
        }
        CHECK(!esi::phase1_device_error(bad).empty());
    }
    {
        auto bad = valid;
        bad.dc_op_modes[0].assign_activate = 0U;
        CHECK(!esi::phase1_device_error(bad).empty());
    }
    {
        auto bad = valid;
        bad.dc_op_modes[0].cycle_time_sync0 = 0U;
        bad.dc_op_modes[0].cycle_time_sync0_factor = 0U;
        CHECK(!esi::phase1_device_error(bad).empty());
    }
    {
        auto bad = valid;
        REQUIRE(!bad.objects.empty());
        bad.objects[0].bit_size = 1000000000U;
        CHECK(!esi::phase1_device_error(bad).empty());
        CHECK(!sii::SiiCompiler::compile_checked(bad).ok);
    }

    // Two alternative RxPDOs may target SM2. They are not active at the same
    // time, so each must be checked individually instead of summing both.
    {
        auto alternatives = valid;
        auto alternative = alternatives.rx_pdos.at(1U);
        alternative.index = 0x1601U;
        alternatives.rx_pdos.push_back(alternative);
        CHECK(esi::phase1_device_error(alternatives).empty());
        CHECK(sii::SiiCompiler::compile_checked(alternatives).ok);
    }
    {
        auto duplicate = valid;
        duplicate.rx_pdos[1].index = duplicate.rx_pdos[0].index;
        CHECK(!esi::phase1_device_error(duplicate).empty());
    }
    {
        auto out_of_range = valid;
        out_of_range.tx_pdos[0].index = 0x1600U;
        CHECK(!esi::phase1_device_error(out_of_range).empty());
    }
}

TEST_CASE("SII parser and compiler enforce header, references, ranges and PdoDefault") {
    auto ref = esi::parse_esi_file("devices/esi/lexium18me_reference.xml");
    REQUIRE(ref.ok);
    const auto& dev = ref.file.devices.front();
    auto image = sii::SiiCompiler::compile(dev);
    REQUIRE(!image.empty());
    auto summary = sii::SiiCompiler::parse(image);
    REQUIRE(summary.valid);
    REQUIRE(summary.structure_ok);

    for (const auto& pdo : summary.rx_pdos) {
        CHECK_EQ(pdo.pdo_default, pdo.sync_manager != 0xFFU);
    }
    for (const auto& pdo : summary.tx_pdos) {
        CHECK_EQ(pdo.pdo_default, pdo.sync_manager != 0xFFU);
    }
    REQUIRE(summary.rx_pdos.size() == 6U);
    REQUIRE(summary.tx_pdos.size() == 5U);
    CHECK(summary.rx_pdos[0].pdo_default == false);
    CHECK(summary.rx_pdos[1].pdo_default == true);
    CHECK(summary.tx_pdos[0].pdo_default == false);
    CHECK(summary.tx_pdos[1].pdo_default == true);
    const std::size_t rx_payload = category_payload(image, sii::kCatRxPdo);
    REQUIRE(rx_payload != std::string::npos);
    CHECK_EQ(static_cast<unsigned>(image[rx_payload + 6U] & 0x02U), 0U);
    const std::size_t second_rx = rx_payload + 8U + summary.rx_pdos[0].entries.size() * 8U;
    CHECK((image[second_rx + 6U] & 0x02U) != 0U);

    {
        auto bad = image;
        bad[0x7CU] = static_cast<uint8_t>(bad[0x7CU] + 1U);
        auto parsed = sii::SiiCompiler::parse(bad);
        CHECK(!parsed.structure_ok);
        CHECK(!parsed.valid);
    }
    {
        auto bad = image;
        bad.pop_back();
        auto parsed = sii::SiiCompiler::parse(bad);
        CHECK(!parsed.valid);
    }
    {
        auto bad = image;
        auto gp = category_payload(image, sii::kCatGeneral);
        REQUIRE(gp != std::string::npos);
        bad[gp] = static_cast<uint8_t>(summary.strings.size() + 1U);
        CHECK(!sii::SiiCompiler::parse(bad).structure_ok);
    }
    {
        auto bad = image;
        auto fp = category_payload(image, sii::kCatFmmu);
        REQUIRE(fp != std::string::npos);
        bad[fp] = 0x7FU;
        CHECK(!sii::SiiCompiler::parse(bad).structure_ok);
    }
    {
        auto bad = image;
        auto dp = category_payload(image, sii::kCatDc);
        REQUIRE(dp != std::string::npos);
        bad[dp + 18U] = static_cast<uint8_t>(summary.strings.size() + 1U);
        CHECK(!sii::SiiCompiler::parse(bad).structure_ok);
    }
    {
        auto bad = image;
        auto sp = category_payload(image, sii::kCatSyncM);
        REQUIRE(sp != std::string::npos);
        bad[sp + 8U] = bad[sp];
        bad[sp + 9U] = bad[sp + 1U];
        CHECK(!sii::SiiCompiler::parse(bad).structure_ok);
    }
    {
        auto bad = image;
        auto rp = category_payload(image, sii::kCatRxPdo);
        REQUIRE(rp != std::string::npos);
        const std::size_t second = rp + 8U + summary.rx_pdos[0].entries.size() * 8U;
        bad[second] = bad[rp];
        bad[second + 1U] = bad[rp + 1U];
        CHECK(!sii::SiiCompiler::parse(bad).structure_ok);
    }

    {
        auto duplicate = dev;
        duplicate.rx_pdos[1].index = duplicate.rx_pdos[0].index;
        auto result = sii::SiiCompiler::compile_checked(duplicate);
        CHECK(!result.ok);
        CHECK(result.image.empty());
    }
    {
        auto out_of_range = dev;
        out_of_range.tx_pdos[0].index = 0x1000U;
        auto result = sii::SiiCompiler::compile_checked(out_of_range);
        CHECK(!result.ok);
    }
}

TEST_CASE("XML parser rejects malformed UTF-8, comments, doctype and namespace abuse") {
    auto ok = [](std::string_view xml) { return esi::XmlParser::parse_string(xml).ok; };
    CHECK(ok("<A/>"));
    CHECK(ok(std::string("\xEF\xBB\xBF<A/>")));
    CHECK(ok("<A>\xC3\xA9</A>"));
    CHECK(!ok(std::string("<A>\xC0\xAF</A>")));          // overlong '/'
    CHECK(!ok(std::string("<A>\xE0\x80\xAF</A>")));      // overlong three-byte form
    CHECK(!ok(std::string("<A>\xED\xA0\x80</A>")));      // UTF-8 encoded surrogate
    CHECK(!ok(std::string("<A>\xE2\x82</A>")));          // truncated sequence
    CHECK(!ok(std::string("<A>\x80</A>")));              // stray continuation byte

    CHECK(!ok("<A><!-- a -- b --></A>"));
    CHECK(!ok("<A><!--x---></A>"));
    CHECK(!ok("<A>]]></A>"));
    CHECK(ok("<!DOCTYPE A><A/>"));
    CHECK(!ok("<!DOCTYPE A><!DOCTYPE A><A/>"));
    CHECK(!ok("<!DOCTYPE><A/>"));
    CHECK(!ok("<!DOCTYPE ><A/>"));
    CHECK(!ok("<A/><!DOCTYPE A>"));
    CHECK(ok("<?xml version=\"1.0\"?><A/>"));
    CHECK(ok("<?xml version=\"1.0\"?>\n<A/>"));
    CHECK(!ok(" <?xml version=\"1.0\"?><A/>"));
    CHECK(!ok("<A><?xml version=\"1.0\"?></A>"));
    CHECK(!ok("<A/><?xml version=\"1.0\"?>"));

    CHECK(!ok("<p:A/>"));
    CHECK(!ok("<A p:x=\"1\"/>"));
    CHECK(ok("<p:A xmlns:p=\"urn:x\"/>"));
    CHECK(ok("<A xmlns:p=\"urn:x\"><p:B p:v=\"1\"/></A>"));
    CHECK(ok("<A xml:lang=\"en\"/>"));
    CHECK(!ok("<p:A xmlns:q=\"urn:x\"/>"));
}

TEST_CASE("EsiFile rejects duplicate-name and duplicate-type device selectors") {
    std::string xml =
        "<?xml version=\"1.0\"?><EtherCATInfo><Vendor><Id>#x1</Id><Name>V</Name></Vendor>"
        "<Descriptions><Devices>";
    xml += minimal_device("One", "TypeX", 1U);
    xml += minimal_device("Two", "TypeX", 2U);
    xml += minimal_device("Three", "TypeY", 3U);
    xml += minimal_device("Dup", "TypeZ", 4U);
    xml += minimal_device("Dup", "TypeW", 5U);
    xml += "</Devices></Descriptions></EtherCATInfo>";
    auto parsed = esi::parse_esi_string(xml);
    REQUIRE(parsed.ok);
    REQUIRE(parsed.file.devices.size() == 5U);

    CHECK(parsed.file.find_device_by_name("One") != nullptr);
    CHECK(parsed.file.find_device_by_name("TypeX") == nullptr);
    CHECK(parsed.file.find_device_by_name("Dup") == nullptr);
    std::string error;
    CHECK(parsed.file.find_device_unique("TypeX", &error) == nullptr);
    CHECK(error.find("ambiguous") != std::string::npos);
    error.clear();
    CHECK(parsed.file.find_device_unique("Dup", &error) == nullptr);
    CHECK(error.find("ambiguous") != std::string::npos);
    CHECK(parsed.file.find_device_unique("name:One", &error) != nullptr);
    CHECK(parsed.file.find_device_unique("type:TypeY", &error) != nullptr);
}

TEST_CASE("Official LXM18ME ESI expands 105 objects [opt-in SIMUCAT_VENDOR_ESI]") {
    namespace fs = std::filesystem;
    const char* configured = std::getenv("SIMUCAT_VENDOR_ESI");
    if (configured == nullptr || configured[0] == '\0') {
        std::cout << "  [SKIP] Set SIMUCAT_VENDOR_ESI=/path/to/LXM18ME_V001.xml to run the vendor-ESI test.\n";
        return;
    }
    const std::string path = configured;
    REQUIRE(fs::exists(path));
    auto parsed = esi::parse_esi_file(path);
    REQUIRE(parsed.ok);
    REQUIRE(parsed.file.devices.size() == 1U);
    const auto& dev = parsed.file.devices.front();
    CHECK_EQ(dev.objects.size(), 105U);
    CHECK_EQ(dev.data_types.size(), 53U);
    CHECK(esi::phase1_device_error(dev).empty());

    std::size_t total_subitems = 0U;
    for (const auto& object : dev.objects) {
        std::array<bool, 256> seen{};
        for (const auto& sub : object.sub_items) {
            CHECK(!sub.name.empty());
            CHECK(sub.bit_size > 0U);
            CHECK(!seen[sub.sub_idx]);
            seen[sub.sub_idx] = true;
            ++total_subitems;
        }
    }
    CHECK_EQ(total_subitems, 599U);

    const auto* dt_arr = find_datatype(dev, "DT1C00ARR");
    REQUIRE(dt_arr != nullptr);
    CHECK_EQ(dt_arr->bit_size, 32U);
    CHECK_EQ(dt_arr->sub_items.size(), 4U);

    const auto* obj_1c00 = find_object(dev, 0x1C00U);
    REQUIRE(obj_1c00 != nullptr);
    REQUIRE(obj_1c00->sub_items.size() == 5U);
    for (uint8_t i = 0U; i < 5U; ++i) {
        const auto* sub = find_subitem(*obj_1c00, i);
        REQUIRE(sub != nullptr);
        CHECK_EQ(sub->type, "USINT");
        CHECK_EQ(sub->bit_size, 8U);
        CHECK(sub->name == "SubIndex 00" + std::to_string(i));
    }

    const auto* obj_1c12 = find_object(dev, 0x1C12U);
    REQUIRE(obj_1c12 != nullptr);
    REQUIRE(obj_1c12->sub_items.size() == 2U);
    const auto* assign1 = find_subitem(*obj_1c12, 1U);
    REQUIRE(assign1 != nullptr);
    CHECK_EQ(assign1->name, "SubIndex 001");
    CHECK_EQ(assign1->type, "UINT");
    CHECK_EQ(assign1->bit_size, 16U);
    CHECK_EQ(assign1->default_data, "0000");

    const auto* obj_1c32 = find_object(dev, 0x1C32U);
    REQUIRE(obj_1c32 != nullptr);
    REQUIRE(obj_1c32->sub_items.size() == 12U);
    const std::array<unsigned, 12> expected_indices = {
        0U, 1U, 2U, 4U, 5U, 6U, 8U, 9U, 10U, 11U, 12U, 19U};
    for (std::size_t i = 0; i < expected_indices.size(); ++i) {
        CHECK_EQ(static_cast<unsigned>(obj_1c32->sub_items[i].sub_idx),
                 expected_indices[i]);
    }
    const auto* sync_mode = find_subitem(*obj_1c32, 1U);
    const auto* modes_supported = find_subitem(*obj_1c32, 4U);
    const auto* sync_error = find_subitem(*obj_1c32, 19U);
    REQUIRE(sync_mode != nullptr);
    REQUIRE(modes_supported != nullptr);
    REQUIRE(sync_error != nullptr);
    CHECK_EQ(sync_mode->name, "Sync mode");
    CHECK_EQ(sync_mode->type, "UINT");
    CHECK_EQ(sync_mode->bit_size, 16U);
    CHECK_EQ(sync_mode->default_data, "0200");
    CHECK_EQ(modes_supported->name, "Sync modes supported");
    CHECK_EQ(modes_supported->default_data, "0004");
    CHECK_EQ(sync_error->name, "Sync Error");
    CHECK_EQ(sync_error->type, "BOOL");
    CHECK_EQ(sync_error->bit_size, 1U);
    CHECK_EQ(sync_error->bit_offset, 480U);
}

int main() {
    return simucat::test::run_all_tests("test_ecat_esi_sii");
}
