#include "test_framework.hpp"

#include <cerrno>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <tuple>
#include <unistd.h>
#include <vector>

#include "simucat/esi/esi_model.hpp"
#include "simucat/sii/sii_compiler.hpp"
#include "simucat/sim/cia402_servo.hpp"
#include "simucat/sim/clock.hpp"
#include "simucat/sim/esc_core.hpp"
#include "simucat/sim/topology_graph.hpp"
#include "simucat/sim/topology_loader.hpp"

using namespace simucat;
using namespace simucat::sim;

namespace {

std::string minimal_phase1_device(const std::string& name, const std::string& type_name,
                                  uint32_t product_code, uint32_t revision_no) {
    return "<Device Physics=\"YY\">"
           "<Type ProductCode=\"" + std::to_string(product_code) + "\" RevisionNo=\"" +
           std::to_string(revision_no) + "\">" + type_name + "</Type>"
           "<Name>" + name + "</Name>"
           "<Sm StartAddress=\"#x1000\" DefaultSize=\"64\" ControlByte=\"#x26\" Enable=\"1\">MBoxOut</Sm>"
           "<Sm StartAddress=\"#x1040\" DefaultSize=\"64\" ControlByte=\"#x22\" Enable=\"1\">MBoxIn</Sm>"
           "<Sm StartAddress=\"#x1100\" DefaultSize=\"16\" ControlByte=\"#x64\" Enable=\"1\">Outputs</Sm>"
           "<Sm StartAddress=\"#x1200\" DefaultSize=\"16\" ControlByte=\"#x20\" Enable=\"1\">Inputs</Sm>"
           "<Fmmu>Outputs</Fmmu><Fmmu>Inputs</Fmmu>"
           "<RxPdo Sm=\"2\"><Index>#x1600</Index><Name>Rx</Name>"
           "<Entry><Index>#x6040</Index><SubIndex>0</SubIndex><BitLen>16</BitLen>"
           "<Name>Control</Name><DataType>UINT</DataType></Entry></RxPdo>"
           "<TxPdo Sm=\"3\"><Index>#x1A00</Index><Name>Tx</Name>"
           "<Entry><Index>#x6041</Index><SubIndex>0</SubIndex><BitLen>16</BitLen>"
           "<Name>Status</Name><DataType>UINT</DataType></Entry></TxPdo>"
           "<Mailbox><CoE SdoInfo=\"0\" PdoAssign=\"0\" PdoConfig=\"0\"/></Mailbox>"
           "<Dc><OpMode><Name>DC</Name><Desc>DC-Synchron</Desc>"
           "<AssignActivate>#x300</AssignActivate>"
           "<CycleTimeSync0 Factor=\"1\">0</CycleTimeSync0><ShiftTimeSync0>0</ShiftTimeSync0>"
           "</OpMode></Dc>"
           "<Profile><ChannelInfo><ProfileNo>402</ProfileNo></ChannelInfo><Dictionary><Objects>"
           "<Object><Index>#x1000</Index><Name>Device type</Name><Type>UDINT</Type>"
           "<BitSize>32</BitSize><Flags><Access>ro</Access></Flags></Object>"
           "</Objects></Dictionary></Profile></Device>";
}

std::string multi_device_esi() {
    std::string xml =
        "<?xml version=\"1.0\"?><EtherCATInfo><Vendor><Id>#x1</Id><Name>V</Name></Vendor>"
        "<Descriptions><Devices>";
    xml += minimal_phase1_device("One", "TypeX", 1U, 1U);
    xml += minimal_phase1_device("Two", "TypeX", 2U, 1U);
    xml += minimal_phase1_device("Three", "TypeY", 3U, 1U);
    xml += minimal_phase1_device("Dup", "TypeZ", 4U, 1U);
    xml += minimal_phase1_device("Dup", "TypeW", 5U, 1U);
    xml += "</Devices></Descriptions></EtherCATInfo>";
    return xml;
}

std::string mixed_esi_with_huge_unselected() {
    std::string xml =
        "<?xml version=\"1.0\"?><EtherCATInfo><Vendor><Id>#x1</Id><Name>V</Name></Vendor>"
        "<Descriptions><Devices>";
    xml += minimal_phase1_device("Tiny", "TinyType", 1U, 1U);
    const std::string huge_name(8000U, 'h');
    xml += "<Device Physics=\"YY\"><Type ProductCode=\"99\" RevisionNo=\"1\">HugeType</Type>"
           "<Name>Huge</Name>"
           "<Sm StartAddress=\"#x1000\" DefaultSize=\"64\" ControlByte=\"#x26\" "
           "Enable=\"1\">MBoxOut</Sm>"
           "<Profile><Dictionary><DataTypes><DataType><Name>BIG</Name>"
           "<BitSize>32</BitSize><SubItem><SubIdx>0</SubIdx><Name>" +
           huge_name + "</Name><Type>UDINT</Type><BitSize>32</BitSize></SubItem>"
           "</DataType></DataTypes><Objects>";
    for (int i = 0; i < 2000; ++i) {
        xml += "<Object><Index>" + std::to_string(0x4000 + i) +
               "</Index><Name>O</Name><Type>BIG</Type><BitSize>32</BitSize></Object>";
    }
    xml += "</Objects></Dictionary></Profile></Device></Devices></Descriptions></EtherCATInfo>";
    return xml;
}

std::string write_temp_esi(const std::string& suffix, const std::string& content) {
    // mkstemp creates the file atomically with O_EXCL|O_NOFOLLOW and mode 0600
    // in a shared temp directory, so a pre-created symlink or another user's
    // file can never be followed or overwritten by this test helper.
    std::string path = (std::filesystem::temp_directory_path() /
                        ("simucat_config_" + suffix + "_XXXXXX")).string();
    const int fd = ::mkstemp(path.data());
    if (fd < 0) return {};
    const char* cursor = content.data();
    std::size_t remaining = content.size();
    bool ok = true;
    while (remaining > 0U) {
        const ssize_t written = ::write(fd, cursor, remaining);
        if (written < 0) {
            if (errno == EINTR) continue;
            ok = false;
            break;
        }
        cursor += written;
        remaining -= static_cast<std::size_t>(written);
    }
    if (::close(fd) != 0) ok = false;
    if (!ok) {
        std::error_code ec;
        std::filesystem::remove(path, ec);
        return {};
    }
    return path;
}

TopologySlaveSpec servo_spec(const std::string& name, const std::string& esi_path) {
    TopologySlaveSpec spec;
    spec.name = name;
    spec.type = "cia402_servo";
    spec.esi_path = esi_path;
    return spec;
}

}  // namespace

TEST_CASE("Topology YAML rejects ambiguous scalar syntax and decodes explicit escapes") {
    auto parse = [](const std::string& text) { return TopologyLoader::parse_string(text); };

    auto bom = parse(std::string("\xEF\xBB\xBF") +
                     "name: t\nslaves:\n  - name: a\n    type: cia402_servo\n");
    REQUIRE(bom.ok);
    CHECK_EQ(bom.config.name, "t");
    CHECK_EQ(bom.config.slaves[0].name, "a");

    auto hash = parse("slaves:\n  - name: a#b\n    type: cia402_servo # trailing comment\n");
    REQUIRE(hash.ok);
    CHECK_EQ(hash.config.slaves[0].name, "a#b");

    // An apostrophe inside a plain scalar must not open a single-quoted string.
    auto apostrophe = parse(
        "slaves:\n  - name: axis's # trailing comment\n    type: cia402_servo\n");
    REQUIRE(apostrophe.ok);
    CHECK_EQ(apostrophe.config.slaves[0].name, "axis's");
    auto quoted_hash = parse(
        "slaves:\n  - name: \"axis's # kept\"\n    type: cia402_servo\n");
    REQUIRE(quoted_hash.ok);
    CHECK_EQ(quoted_hash.config.slaves[0].name, "axis's # kept");
    auto rock = parse(
        "slaves:\n  - name: rock 'n roll # trailing comment\n    type: cia402_servo\n");
    REQUIRE(rock.ok);
    CHECK_EQ(rock.config.slaves[0].name, "rock 'n roll");

    auto octal = parse("slaves:\n  - name: a\n    type: cia402_servo\n"
                       "    station_alias: 010\n");
    CHECK(!octal.ok);
    CHECK(octal.error.find("leading-zero") != std::string::npos);
    auto hex = parse("slaves:\n  - name: a\n    type: cia402_servo\n"
                     "    station_alias: 0x10\n");
    REQUIRE(hex.ok);
    CHECK_EQ(hex.config.slaves[0].station_alias, 16U);

    CHECK(!parse("slaves:\n  - name: a\n    type: cia402_servo\n"
                 "    clock_drift_ppm: 0x1p0\n")
               .ok);
    auto decimal_float = parse("slaves:\n  - name: a\n    type: cia402_servo\n"
                               "    clock_drift_ppm: 1.5e3\n");
    REQUIRE(decimal_float.ok);
    CHECK_NEAR(decimal_float.config.slaves[0].clock_drift_ppm, 1500.0, 1e-9);
    CHECK(!parse("slaves:\n  - name: a\n    type: cia402_servo\n"
                 "    clock_drift_ppm: 1.5ppm\n")
               .ok);
    CHECK(!parse("slaves:\n  - name: a\n    type: cia402_servo\n"
                 "    clock_drift_ppm: 1e9999\n")
               .ok);

    auto double_quoted = parse(
        "slaves:\n  - name: \"a\\\"b\"\n    type: cia402_servo\n");
    REQUIRE(double_quoted.ok);
    CHECK_EQ(double_quoted.config.slaves[0].name, "a\"b");
    auto single_quoted = parse("slaves:\n  - name: 'a''b'\n    type: cia402_servo\n");
    REQUIRE(single_quoted.ok);
    CHECK_EQ(single_quoted.config.slaves[0].name, "a'b");
    auto unicode = parse("slaves:\n  - name: \"\\u00e9\"\n    type: cia402_servo\n");
    REQUIRE(unicode.ok);
    CHECK_EQ(unicode.config.slaves[0].name, std::string("\xC3\xA9"));
    CHECK(!parse("slaves:\n  - name: \"a\" trailing\n    type: cia402_servo\n").ok);
    CHECK(!parse("slaves:\n  - name: \"\\q\"\n    type: cia402_servo\n").ok);

    CHECK(!parse("slaves:\n  - name:a\n    type: cia402_servo\n").ok);
    CHECK(!parse("slaves:\n  - name: [a]\n    type: cia402_servo\n").ok);
}

TEST_CASE("Topology loader rejects limit-inconsistent positions and derives distinct serials") {
    auto parse = [](const std::string& text) { return TopologyLoader::parse_string(text); };

    auto outside = parse("slaves:\n  - name: a\n    type: cia402_servo\n"
                         "    initial_position: 200\n"
                         "    soft_limit_min: -100\n    soft_limit_max: 100\n");
    CHECK(!outside.ok);
    CHECK(outside.error.find("initial_position") != std::string::npos);
    auto boundary = parse("slaves:\n  - name: a\n    type: cia402_servo\n"
                          "    initial_position: 100\n"
                          "    soft_limit_min: -100\n    soft_limit_max: 100\n");
    CHECK(!boundary.ok);
    auto inside = parse("slaves:\n  - name: a\n    type: cia402_servo\n"
                        "    initial_position: 50\n"
                        "    soft_limit_min: -100\n    soft_limit_max: 100\n");
    CHECK(inside.ok);
    auto hw_outside = parse("slaves:\n  - name: a\n    type: cia402_servo\n"
                            "    enable_soft_limits: false\n"
                            "    hw_limit_neg: -100\n    hw_limit_pos: 100\n"
                            "    initial_position: 100\n");
    CHECK(!hw_outside.ok);

    // Omitted serials are derived from the absolute bus index and skip any
    // value already used by an explicit serial.
    auto serial_conflict = parse(
        "slaves:\n"
        "  - name: a\n    type: cia402_servo\n"
        "  - name: b\n    type: cia402_servo\n    serial_number: 1001\n");
    REQUIRE(serial_conflict.ok);

    const std::string multi_path = write_temp_esi("multi", multi_device_esi());
    REQUIRE(!multi_path.empty());
    auto cleanup = [&multi_path] {
        std::error_code ec;
        std::filesystem::remove(multi_path, ec);
    };

    VirtualStepClock clock(0);
    TopologyGraph bus(clock);
    TopologyConfig cfg;
    cfg.slaves.push_back(servo_spec("a", multi_path));
    cfg.slaves[0].esi_device = "name:One";
    cfg.slaves.push_back(servo_spec("b", multi_path));
    cfg.slaves[1].esi_device = "name:Two";
    cfg.slaves[1].serial_number = 1001U;
    std::string error;
    REQUIRE(TopologyLoader::build_bus(cfg, bus, error));
    CHECK(error.empty());
    CHECK_EQ(bus.slave_count(), 2U);
    const auto first_sii = sii::SiiCompiler::parse(bus.slave(0U).esc.sii_image());
    const auto second_sii = sii::SiiCompiler::parse(bus.slave(1U).esc.sii_image());
    REQUIRE(first_sii.valid);
    REQUIRE(second_sii.valid);
    CHECK_EQ(first_sii.serial_no, 1002U);
    CHECK_EQ(second_sii.serial_no, 1001U);

    VirtualStepClock clock2(0);
    TopologyGraph bus2(clock2);
    cfg.slaves[0].servo_cfg.soft_limit_min = -100;
    cfg.slaves[0].servo_cfg.soft_limit_max = 100;
    cfg.slaves[0].servo_cfg.initial_position = 200;
    error.clear();
    CHECK(!TopologyLoader::build_bus(cfg, bus2, error));
    CHECK_EQ(bus2.slave_count(), 0U);
    CHECK(error.find("initial_position") != std::string::npos);

    cleanup();
}

TEST_CASE("Multi-device ESI selection rejects ambiguity and supports name/type selectors") {
    const std::string path = write_temp_esi("selector", multi_device_esi());
    REQUIRE(!path.empty());
    auto cleanup = [&path] {
        std::error_code ec;
        std::filesystem::remove(path, ec);
    };

    auto attempt = [&](const std::string& selector) {
        VirtualStepClock clock(0);
        TopologyGraph bus(clock);
        TopologyConfig cfg;
        cfg.slaves.push_back(servo_spec("a", path));
        cfg.slaves[0].esi_device = selector;
        std::string error;
        const bool built = TopologyLoader::build_bus(cfg, bus, error);
        return std::tuple{built, bus.slave_count(), error};
    };

    auto [type_ambiguous, type_count, type_error] = attempt("TypeX");
    CHECK(!type_ambiguous);
    CHECK_EQ(type_count, 0U);
    CHECK(type_error.find("ambiguous") != std::string::npos);

    auto [name_ambiguous, name_count, name_error] = attempt("Dup");
    CHECK(!name_ambiguous);
    CHECK_EQ(name_count, 0U);
    CHECK(name_error.find("ambiguous") != std::string::npos);

    auto [no_selector, no_count, no_error] = attempt("");
    CHECK(!no_selector);
    CHECK_EQ(no_count, 0U);
    CHECK(no_error.find("multiple devices") != std::string::npos);

    auto [by_name, name_ok_count, name_ok_error] = attempt("name:One");
    CHECK(by_name);
    CHECK_EQ(name_ok_count, 1U);
    CHECK(name_ok_error.empty());
    auto [by_type, type_ok_count, type_ok_error] = attempt("type:TypeY");
    CHECK(by_type);
    CHECK_EQ(type_ok_count, 1U);
    CHECK(type_ok_error.empty());

    cleanup();
}

TEST_CASE("build_bus is transactional at capacity and verifies SII was applied") {
    const std::string path = write_temp_esi("transaction", multi_device_esi());
    REQUIRE(!path.empty());
    auto cleanup = [&path] {
        std::error_code ec;
        std::filesystem::remove(path, ec);
    };

    TopologySlaveSpec first = servo_spec("a", path);
    first.esi_device = "name:One";
    TopologySlaveSpec second = servo_spec("b", path);
    second.esi_device = "name:Two";
    TopologyConfig two;
    two.slaves = {first, second};
    TopologyConfig one;
    one.slaves = {first};

    VirtualStepClock clock(0);
    TopologyGraph bus(clock);
    for (std::size_t i = 0; i < TopologyGraph::kMaxTopologySlaves - 1U; ++i) {
        bus.add_slave("dummy" + std::to_string(i), nullptr);
    }
    REQUIRE(bus.slave_count() == 255U);
    std::string error;
    CHECK(!TopologyLoader::build_bus(two, bus, error));
    CHECK_EQ(bus.slave_count(), 255U);
    CHECK(error.find("maximum") != std::string::npos);

    error.clear();
    REQUIRE(TopologyLoader::build_bus(one, bus, error));
    CHECK(error.empty());
    CHECK_EQ(bus.slave_count(), 256U);
    auto& node = bus.slave(255U);
    CHECK(node.esc.sii_apply_ok());
    CHECK_EQ(node.esc.sii_image().size(), 2048U);
    CHECK_EQ(node.esc.station_alias(), 0U);
    const auto sm0 = node.esc.read_sm(0U);
    const auto sm2 = node.esc.read_sm(2U);
    CHECK_EQ(sm0.start_addr, 0x1000U);
    CHECK_EQ(sm0.length, 64U);
    CHECK_EQ(sm0.control, 0x26U);
    CHECK_EQ(sm0.activate, 1U);
    CHECK_EQ(sm2.start_addr, 0x1100U);
    CHECK_EQ(sm2.length, 16U);
    CHECK_EQ(sm2.control, 0x64U);
    CHECK_EQ(node.esc.read_sm(3U).length, 16U);

    VirtualStepClock clock2(0);
    TopologyGraph bus2(clock2);
    bus2.add_slave("existing", nullptr);
    TopologyConfig invalid_second;
    invalid_second.slaves = {first, servo_spec("broken", path + ".missing")};
    error.clear();
    CHECK(!TopologyLoader::build_bus(invalid_second, bus2, error));
    CHECK_EQ(bus2.slave_count(), 1U);
    CHECK(error.find("ESI") != std::string::npos);

    VirtualStepClock clock3(0);
    TopologyGraph bus3(clock3);
    TopologyConfig out_of_range;
    TopologySlaveSpec too_fast = first;
    too_fast.servo_cfg.max_acceleration_cps2 = 4294967296.0;
    out_of_range.slaves.push_back(too_fast);
    error.clear();
    CHECK(!TopologyLoader::build_bus(out_of_range, bus3, error));
    CHECK_EQ(bus3.slave_count(), 0U);
    CHECK(error.find("max_acceleration_cps2") != std::string::npos);

    cleanup();
}

TEST_CASE("Servo UDINT motion parameters are bounded at the loader boundary") {
    auto parse = [](const std::string& value, const char* key) {
        return TopologyLoader::parse_string(
            "slaves:\n  - name: a\n    type: cia402_servo\n    servo:\n      " +
            std::string(key) + ": " + value + "\n");
    };

    auto too_much_acceleration = parse("5000000000", "max_acceleration_cps2");
    CHECK(!too_much_acceleration.ok);
    CHECK(too_much_acceleration.error.find("max_acceleration_cps2") != std::string::npos);
    auto too_much_velocity = parse("4294967296", "max_velocity_cps");
    CHECK(!too_much_velocity.ok);
    CHECK(too_much_velocity.error.find("max_velocity_cps") != std::string::npos);
    auto too_much_quick_stop = parse("4294967296", "quick_stop_decel_cps2");
    CHECK(!too_much_quick_stop.ok);
    CHECK(too_much_quick_stop.error.find("quick_stop_decel_cps2") != std::string::npos);

    auto boundary = TopologyLoader::parse_string(
        "slaves:\n  - name: a\n    type: cia402_servo\n    servo:\n"
        "      max_velocity_cps: 4294967295\n"
        "      max_acceleration_cps2: 4294967295\n"
        "      quick_stop_decel_cps2: 4294967295\n");
    REQUIRE(boundary.ok);
    CHECK_NEAR(boundary.config.slaves[0].servo_cfg.max_velocity_cps,
               4294967295.0, 1e-6);
    CHECK_NEAR(boundary.config.slaves[0].servo_cfg.max_acceleration_cps2,
               4294967295.0, 1e-6);
    CHECK_NEAR(boundary.config.slaves[0].servo_cfg.quick_stop_decel_cps2,
               4294967295.0, 1e-6);
}

TEST_CASE("Appending to an existing bus rejects reused names, aliases and serials") {
    const std::string path = write_temp_esi("append", multi_device_esi());
    REQUIRE(!path.empty());
    auto cleanup = [&path] {
        std::error_code ec;
        std::filesystem::remove(path, ec);
    };

    VirtualStepClock clock(0);
    TopologyGraph bus(clock);
    std::string error;
    auto build_one = [&](const std::string& name, const std::string& device,
                         uint16_t alias, uint32_t serial) {
        TopologyConfig cfg;
        TopologySlaveSpec spec = servo_spec(name, path);
        spec.esi_device = device;
        spec.station_alias = alias;
        spec.serial_number = serial;
        cfg.slaves.push_back(spec);
        error.clear();
        return TopologyLoader::build_bus(cfg, bus, error);
    };

    REQUIRE(build_one("one", "name:One", 55U, 0U));
    REQUIRE(build_one("two", "name:Two", 0U, 0U));
    CHECK_EQ(bus.slave_count(), 2U);
    auto s0 = sii::SiiCompiler::parse(bus.slave(0U).esc.sii_image());
    auto s1 = sii::SiiCompiler::parse(bus.slave(1U).esc.sii_image());
    REQUIRE(s0.valid && s1.valid);
    CHECK_EQ(s0.serial_no, 1001U);
    CHECK_EQ(s1.serial_no, 1002U);
    CHECK_EQ(bus.slave(0U).esc.station_alias(), 55U);

    // Absolute-index derivation: put an explicit serial on the next slot so
    // the following default must skip the value already in use.
    REQUIRE(build_one("three", "name:Three", 0U, 1004U));
    REQUIRE(build_one("four", "name:One", 0U, 0U));
    CHECK_EQ(bus.slave_count(), 4U);
    auto s3 = sii::SiiCompiler::parse(bus.slave(3U).esc.sii_image());
    REQUIRE(s3.valid);
    CHECK_EQ(s3.serial_no, 1005U);

    CHECK(!build_one("one", "name:Two", 0U, 0U));
    CHECK(error.find("duplicate slave name") != std::string::npos);
    CHECK(!build_one("five", "name:Two", 55U, 0U));
    CHECK(error.find("duplicate station_alias") != std::string::npos);
    CHECK(!build_one("five", "name:Two", 0U, 1001U));
    CHECK(error.find("duplicate serial_number") != std::string::npos);
    CHECK_EQ(bus.slave_count(), 4U);

    cleanup();
}

TEST_CASE("build_bus budgets EsiDevice copies before adding nodes") {
    const std::string huge_name(1024U * 1024U, 'd');
    std::string device = minimal_phase1_device("Dev", "TypeX", 1U, 1U);
    // Put the 1 MiB string in a field copied by EsiDevice but not interned by
    // the SII string table (which intentionally rejects >255-byte names).
    const std::string object_name = "<Name>Device type</Name>";
    const std::size_t object_name_pos = device.find(object_name);
    REQUIRE(object_name_pos != std::string::npos);
    device.replace(object_name_pos, object_name.size(),
                   "<Name>" + huge_name + "</Name>");
    const std::string xml =
        "<?xml version=\"1.0\"?><EtherCATInfo><Vendor><Id>#x1</Id><Name>V</Name></Vendor>"
        "<Descriptions><Devices>" + device +
        "</Devices></Descriptions></EtherCATInfo>";
    const std::string path = write_temp_esi("copy_budget", xml);
    REQUIRE(!path.empty());
    auto cleanup = [&path] {
        std::error_code ec;
        std::filesystem::remove(path, ec);
    };

    TopologyConfig cfg;
    for (int i = 0; i < 256; ++i) {
        cfg.slaves.push_back(servo_spec("s" + std::to_string(i), path));
    }
    VirtualStepClock clock(0);
    TopologyGraph bus(clock);
    std::string error;
    CHECK(!TopologyLoader::build_bus(cfg, bus, error));
    CHECK_EQ(bus.slave_count(), 0U);
    if (error.find("EsiDevice copies") == std::string::npos) {
        std::cerr << "unexpected copy-budget error: " << error << "\n";
    }
    CHECK(error.find("EsiDevice copies") != std::string::npos);
    CHECK(error.find("64 MiB") != std::string::npos);

    cleanup();
}

TEST_CASE("build_bus budgets per-slave OD default-data materialization") {
    std::string device = minimal_phase1_device("Dev", "TypeX", 1U, 1U);
    const std::string objects_open = "<Objects>";
    const std::string objects_close = "</Objects>";
    const std::size_t begin = device.find(objects_open);
    const std::size_t end = device.find(objects_close);
    REQUIRE(begin != std::string::npos);
    REQUIRE(end != std::string::npos);
    REQUIRE(end > begin);
    std::string objects = "<Objects>";
    for (int i = 0; i < 128; ++i) {
        objects += "<Object><Index>" + std::to_string(0x2000 + i) +
                   "</Index><Name>O</Name><Type>UDINT</Type>"
                   "<BitSize>65535</BitSize></Object>";
    }
    objects += "</Objects>";
    device.replace(begin, end + objects_close.size() - begin, objects);

    const std::string xml =
        "<?xml version=\"1.0\"?><EtherCATInfo><Vendor><Id>#x1</Id><Name>V</Name></Vendor>"
        "<Descriptions><Devices>" + device +
        "</Devices></Descriptions></EtherCATInfo>";
    const std::string path = write_temp_esi("od_budget", xml);
    REQUIRE(!path.empty());
    auto cleanup = [&path] {
        std::error_code ec;
        std::filesystem::remove(path, ec);
    };

    TopologyConfig cfg;
    for (int i = 0; i < 256; ++i) {
        cfg.slaves.push_back(servo_spec("od_s" + std::to_string(i), path));
    }
    VirtualStepClock clock(0);
    TopologyGraph bus(clock);
    std::string error;
    CHECK(!TopologyLoader::build_bus(cfg, bus, error));
    CHECK_EQ(bus.slave_count(), 0U);
    CHECK(error.find("OD default-data") != std::string::npos);
    CHECK(error.find("64 MiB") != std::string::npos);

    cleanup();
}

TEST_CASE("build memory budget accepts the reference and opted-in vendor ESI") {
    auto build_one = [](const std::string& esi_path) {
        VirtualStepClock clock(0);
        TopologyGraph bus(clock);
        TopologyConfig cfg;
        cfg.slaves.push_back(servo_spec("budget_ok", esi_path));
        std::string error;
        const bool ok = TopologyLoader::build_bus(cfg, bus, error);
        return ok && bus.slave_count() == 1U;
    };
    CHECK(build_one("devices/esi/lexium18me_reference.xml"));

    const char* configured = std::getenv("SIMUCAT_VENDOR_ESI");
    if (configured != nullptr && configured[0] != '\0') {
        CHECK(build_one(configured));
    }
}

TEST_CASE("build_bus charges all cached ESI files including unselected devices") {
    const std::string content = mixed_esi_with_huge_unselected();
    std::vector<std::string> paths;
    for (int i = 0; i < 6; ++i) {
        const std::string path =
            write_temp_esi("mixed_" + std::to_string(i), content);
        REQUIRE(!path.empty());
        paths.push_back(path);
    }
    auto cleanup = [&paths] {
        for (const auto& path : paths) {
            std::error_code ec;
            std::filesystem::remove(path, ec);
        }
    };

    // One mixed file is valid (tiny selected device), proving the huge
    // unselected device is what must be charged to the aggregate budget.
    {
        VirtualStepClock clock(0);
        TopologyGraph bus(clock);
        TopologyConfig single;
        TopologySlaveSpec spec = servo_spec("single", paths[0]);
        spec.esi_device = "Tiny";
        single.slaves.push_back(spec);
        std::string error;
        CHECK(TopologyLoader::build_bus(single, bus, error));
        CHECK_EQ(bus.slave_count(), 1U);
    }

    TopologyConfig cfg;
    for (std::size_t i = 0; i < paths.size(); ++i) {
        TopologySlaveSpec spec = servo_spec("mixed" + std::to_string(i), paths[i]);
        spec.esi_device = "Tiny";
        cfg.slaves.push_back(spec);
    }
    VirtualStepClock clock(0);
    TopologyGraph bus(clock);
    std::string error;
    CHECK(!TopologyLoader::build_bus(cfg, bus, error));
    CHECK_EQ(bus.slave_count(), 0U);
    CHECK(error.find("Parsed ESI cache") != std::string::npos);
    CHECK(error.find("32 MiB") != std::string::npos);

    cleanup();
}

int main() {
    return simucat::test::run_all_tests("test_config_hardening");
}
