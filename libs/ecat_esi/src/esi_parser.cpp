#include "simucat/esi/esi_model.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <fstream>
#include <sstream>

#include "simucat/esi/xml_dom.hpp"

namespace simucat::esi {

namespace {

std::string_view trim_view(std::string_view sv) noexcept {
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front()))) sv.remove_prefix(1);
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back()))) sv.remove_suffix(1);
    return sv;
}

bool iequals_ascii(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) !=
            std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

bool parse_bool_attr(const XmlNode& node, std::string_view key, bool default_val) noexcept {
    auto a = node.attr(key);
    if (!a.has_value()) return default_val;
    const auto v = trim_view(*a);
    if (iequals_ascii(v, "true") || v == "1" || iequals_ascii(v, "yes")) return true;
    if (iequals_ascii(v, "false") || v == "0" || iequals_ascii(v, "no")) return false;
    return default_val;
}

SyncManagerType parse_sm_type(std::string_view txt) noexcept {
    const auto t = trim_view(txt);
    if (t == "MBoxOut") return SyncManagerType::MBoxOut;
    if (t == "MBoxIn") return SyncManagerType::MBoxIn;
    if (t == "Outputs") return SyncManagerType::Outputs;
    if (t == "Inputs") return SyncManagerType::Inputs;
    return SyncManagerType::Unused;
}

FmmuType parse_fmmu_type(std::string_view txt) noexcept {
    const auto t = trim_view(txt);
    if (t == "Outputs") return FmmuType::Outputs;
    if (t == "Inputs") return FmmuType::Inputs;
    if (t == "MBoxState") return FmmuType::MBoxState;
    return FmmuType::Unused;
}

EsiPdo parse_pdo_node(const XmlNode& node) {
    EsiPdo pdo;
    pdo.fixed = parse_bool_attr(node, "Fixed", false);
    pdo.mandatory = parse_bool_attr(node, "Mandatory", false);
    if (auto sm_attr = node.attr("Sm")) {
        if (auto v = parse_esi_int(*sm_attr)) {
            pdo.sm = static_cast<int8_t>(*v);
        }
    }
    if (const auto* idx_node = node.child("Index")) {
        if (auto v = parse_esi_uint(idx_node->trimmed_text())) {
            pdo.index = static_cast<uint16_t>(*v);
        }
    }
    if (const auto* name_node = node.child("Name")) {
        pdo.name = name_node->trimmed_text();
    }
    for (const auto* ex : node.children_named("Exclude")) {
        if (auto v = parse_esi_uint(ex->trimmed_text())) {
            pdo.excludes.push_back(static_cast<uint16_t>(*v));
        }
    }
    for (const auto* ent : node.children_named("Entry")) {
        EsiPdoEntry e;
        if (const auto* n = ent->child("Index")) {
            if (auto v = parse_esi_uint(n->trimmed_text())) e.index = static_cast<uint16_t>(*v);
        }
        if (const auto* n = ent->child("SubIndex")) {
            if (auto v = parse_esi_uint(n->trimmed_text())) e.sub_index = static_cast<uint8_t>(*v);
        }
        if (const auto* n = ent->child("BitLen")) {
            if (auto v = parse_esi_uint(n->trimmed_text())) e.bit_len = static_cast<uint8_t>(*v);
        }
        if (const auto* n = ent->child("Name")) {
            e.name = n->trimmed_text();
        }
        if (const auto* n = ent->child("DataType")) {
            e.data_type = n->trimmed_text();
        }
        pdo.entries.push_back(std::move(e));
    }
    return pdo;
}

EsiDevice parse_device_node(const XmlNode& dev_node, const EsiVendor& vendor) {
    EsiDevice dev;
    dev.vendor_id = vendor.id;
    dev.vendor_name = vendor.name;

    if (auto phys = dev_node.attr("Physics")) {
        dev.physics = std::string(*phys);
    }

    if (const auto* type_node = dev_node.child("Type")) {
        dev.type_name = type_node->trimmed_text();
        if (auto pc = type_node->attr("ProductCode")) {
            if (auto v = parse_esi_uint(*pc)) dev.product_code = static_cast<uint32_t>(*v);
        }
        if (auto rv = type_node->attr("RevisionNo")) {
            if (auto v = parse_esi_uint(*rv)) dev.revision_no = static_cast<uint32_t>(*v);
        }
        if (auto sn = type_node->attr("SerialNo")) {
            if (auto v = parse_esi_uint(*sn)) dev.serial_no = static_cast<uint32_t>(*v);
        }
    }

    // Prefer LcId="1033" (English) if multiple <Name> elements exist
    for (const auto* name_node : dev_node.children_named("Name")) {
        if (dev.name.empty() || name_node->attr("LcId").value_or("") == "1033") {
            dev.name = name_node->trimmed_text();
        }
    }
    if (dev.name.empty()) {
        dev.name = dev.type_name;
    }

    if (const auto* grp = dev_node.child("GroupType")) {
        dev.group_type = grp->trimmed_text();
    }

    for (const auto* fmmu_node : dev_node.children_named("Fmmu")) {
        EsiFmmu f;
        f.type = parse_fmmu_type(fmmu_node->trimmed_text());
        dev.fmmus.push_back(f);
    }

    for (const auto* sm_node : dev_node.children_named("Sm")) {
        EsiSyncManager sm;
        sm.type = parse_sm_type(sm_node->trimmed_text());
        if (auto a = sm_node->attr("StartAddress")) {
            if (auto v = parse_esi_uint(*a)) sm.start_address = static_cast<uint16_t>(*v);
        }
        if (auto a = sm_node->attr("DefaultSize")) {
            if (auto v = parse_esi_uint(*a)) sm.default_size = static_cast<uint16_t>(*v);
        }
        if (auto a = sm_node->attr("MinSize")) {
            if (auto v = parse_esi_uint(*a)) sm.min_size = static_cast<uint16_t>(*v);
        }
        if (auto a = sm_node->attr("MaxSize")) {
            if (auto v = parse_esi_uint(*a)) sm.max_size = static_cast<uint16_t>(*v);
        }
        if (auto a = sm_node->attr("ControlByte")) {
            if (auto v = parse_esi_uint(*a)) sm.control_byte = static_cast<uint8_t>(*v);
        }
        if (auto a = sm_node->attr("Enable")) {
            if (auto v = parse_esi_uint(*a)) {
                sm.enable = static_cast<uint8_t>(*v);
            } else {
                sm.enable = parse_bool_attr(*sm_node, "Enable", false) ? 1U : 0U;
            }
        } else {
            sm.enable = 1U;
        }
        dev.sync_managers.push_back(sm);
    }

    for (const auto* rx : dev_node.children_named("RxPdo")) {
        dev.rx_pdos.push_back(parse_pdo_node(*rx));
    }
    for (const auto* tx : dev_node.children_named("TxPdo")) {
        dev.tx_pdos.push_back(parse_pdo_node(*tx));
    }

    if (const auto* mbx = dev_node.child("Mailbox")) {
        dev.mailbox.data_link_layer = parse_bool_attr(*mbx, "DataLinkLayer", true);
        if (const auto* coe = mbx->child("CoE")) {
            dev.mailbox.coe.enabled = true;
            dev.mailbox.coe.sdo_info = parse_bool_attr(*coe, "SdoInfo", false);
            dev.mailbox.coe.pdo_assign = parse_bool_attr(*coe, "PdoAssign", false);
            dev.mailbox.coe.pdo_config = parse_bool_attr(*coe, "PdoConfig", false);
            dev.mailbox.coe.pdo_upload = parse_bool_attr(*coe, "PdoUpload", false);
            dev.mailbox.coe.complete_access = parse_bool_attr(*coe, "CompleteAccess", false);
            dev.mailbox.coe.segmented_sdo = parse_bool_attr(*coe, "SegmentedSdo", true);
        }
        dev.mailbox.foe = (mbx->child("FoE") != nullptr);
        dev.mailbox.eoe = (mbx->child("EoE") != nullptr);
        dev.mailbox.soe = (mbx->child("SoE") != nullptr);
    }

    if (const auto* dc = dev_node.child("Dc")) {
        for (const auto* op : dc->children_named("OpMode")) {
            EsiDcOpMode mode;
            if (const auto* n = op->child("Name")) mode.name = n->trimmed_text();
            if (const auto* n = op->child("Desc")) mode.desc = n->trimmed_text();
            if (const auto* n = op->child("AssignActivate")) {
                if (auto v = parse_esi_uint(n->trimmed_text())) mode.assign_activate = static_cast<uint16_t>(*v);
            }
            if (const auto* n = op->child("CycleTimeSync0")) {
                if (auto v = parse_esi_uint(n->trimmed_text())) mode.cycle_time_sync0 = static_cast<uint32_t>(*v);
            }
            if (const auto* n = op->child("ShiftTimeSync0")) {
                if (auto v = parse_esi_int(n->trimmed_text())) mode.shift_time_sync0 = static_cast<int32_t>(*v);
            }
            if (const auto* n = op->child("CycleTimeSync1")) {
                if (auto v = parse_esi_uint(n->trimmed_text())) mode.cycle_time_sync1 = static_cast<uint32_t>(*v);
            }
            if (const auto* n = op->child("ShiftTimeSync1")) {
                if (auto v = parse_esi_int(n->trimmed_text())) mode.shift_time_sync1 = static_cast<int32_t>(*v);
            }
            dev.dc_op_modes.push_back(std::move(mode));
        }
    }

    if (const auto* prof = dev_node.child("Profile")) {
        if (const auto* pn = prof->child("ProfileNo")) {
            if (auto v = parse_esi_uint(pn->trimmed_text())) dev.profile_no = static_cast<uint32_t>(*v);
        }
        if (const auto* dict = prof->child("Dictionary")) {
            if (const auto* objs = dict->child("Objects")) {
                for (const auto* o : objs->children_named("Object")) {
                    EsiObject obj;
                    if (const auto* n = o->child("Index")) {
                        if (auto v = parse_esi_uint(n->trimmed_text())) obj.index = static_cast<uint16_t>(*v);
                    }
                    if (const auto* n = o->child("Name")) obj.name = n->trimmed_text();
                    if (const auto* n = o->child("Type")) obj.type = n->trimmed_text();
                    if (const auto* n = o->child("BitSize")) {
                        if (auto v = parse_esi_uint(n->trimmed_text())) obj.bit_size = static_cast<uint32_t>(*v);
                    }
                    if (const auto* info = o->child("Info")) {
                        if (const auto* def = info->child("DefaultData")) obj.default_data = def->trimmed_text();
                        if (const auto* defv = info->child("DefaultValue")) {
                            if (obj.default_data.empty()) obj.default_data = defv->trimmed_text();
                        }
                        for (const auto* si : info->children_named("SubItem")) {
                            EsiObjectSubItem sub;
                            if (const auto* sn = si->child("Name")) sub.name = sn->trimmed_text();
                            if (const auto* sinfo = si->child("Info")) {
                                if (const auto* sd = sinfo->child("DefaultData")) sub.default_data = sd->trimmed_text();
                                if (const auto* sv = sinfo->child("DefaultValue")) {
                                    if (sub.default_data.empty()) sub.default_data = sv->trimmed_text();
                                }
                            }
                            sub.sub_idx = static_cast<uint8_t>(obj.sub_items.size());
                            obj.sub_items.push_back(std::move(sub));
                        }
                    }
                    if (const auto* fl = o->child("Flags")) {
                        if (const auto* ac = fl->child("Access")) obj.access = ac->trimmed_text();
                        if (const auto* pm = fl->child("PdoMapping")) obj.pdo_mapping = pm->trimmed_text();
                    }
                    dev.objects.push_back(std::move(obj));
                }
            }
        }
    }

    if (const auto* eeprom = dev_node.child("Eeprom")) {
        if (const auto* bs = eeprom->child("ByteSize")) {
            if (auto v = parse_esi_uint(bs->trimmed_text())) {
                dev.eeprom_byte_size = static_cast<uint32_t>(*v);
            }
        }
        if (const auto* cd = eeprom->child("ConfigData")) {
            dev.eeprom_config_data = parse_hex_bytes(cd->trimmed_text());
        }
    }

    return dev;
}

}  // namespace

std::optional<uint64_t> parse_esi_uint(std::string_view text) noexcept {
    text = trim_view(text);
    if (text.empty()) return std::nullopt;
    int base = 10;
    if (text.size() >= 2 && (text[0] == '#' || text[0] == '0') && (text[1] == 'x' || text[1] == 'X')) {
        base = 16;
        text.remove_prefix(2);
    }
    if (text.empty()) return std::nullopt;
    uint64_t val = 0;
    const auto [ptr, ec] = std::from_chars(text.data(), text.data() + text.size(), val, base);
    if (ec != std::errc{} || ptr != text.data() + text.size()) {
        return std::nullopt;
    }
    return val;
}

std::optional<int64_t> parse_esi_int(std::string_view text) noexcept {
    text = trim_view(text);
    if (text.empty()) return std::nullopt;
    bool neg = false;
    if (text.front() == '-') {
        neg = true;
        text.remove_prefix(1);
    } else if (text.front() == '+') {
        text.remove_prefix(1);
    }
    auto u = parse_esi_uint(text);
    if (!u.has_value()) return std::nullopt;
    constexpr uint64_t kMaxPos = static_cast<uint64_t>(INT64_MAX);
    constexpr uint64_t kMaxNegMag = kMaxPos + 1ULL;  // |INT64_MIN|
    if (neg) {
        if (*u > kMaxNegMag) return std::nullopt;
        if (*u == kMaxNegMag) return INT64_MIN;
        return -static_cast<int64_t>(*u);
    }
    if (*u > kMaxPos) return std::nullopt;
    return static_cast<int64_t>(*u);
}

std::vector<uint8_t> parse_hex_bytes(std::string_view hex) {
    std::string clean;
    clean.reserve(hex.size());
    for (char c : hex) {
        if (std::isxdigit(static_cast<unsigned char>(c))) {
            clean.push_back(c);
        }
    }
    std::vector<uint8_t> out;
    out.reserve(clean.size() / 2);
    auto hex_nibble = [](char c) -> uint8_t {
        if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
        return static_cast<uint8_t>(c - 'A' + 10);
    };
    for (std::size_t i = 0; i + 1 < clean.size(); i += 2) {
        out.push_back(static_cast<uint8_t>((hex_nibble(clean[i]) << 4U) | hex_nibble(clean[i + 1])));
    }
    return out;
}

const EsiDevice* EsiFile::find_device(uint32_t product_code, uint32_t revision_no) const noexcept {
    for (const auto& d : devices) {
        if (d.product_code == product_code && d.revision_no == revision_no) {
            return &d;
        }
    }
    return nullptr;
}

const EsiDevice* EsiFile::find_device_by_name(std::string_view name) const noexcept {
    for (const auto& d : devices) {
        if (d.name == name || d.type_name == name) {
            return &d;
        }
    }
    return nullptr;
}

EsiParseResult parse_esi_string(std::string_view xml) {
    EsiParseResult res;
    auto xres = XmlParser::parse_string(xml);
    if (!xres.ok) {
        res.error = "XML parse error: " + xres.error;
        return res;
    }
    if (xres.root.name != "EtherCATInfo") {
        res.error = "Expected <EtherCATInfo> root element, got <" + xres.root.name + ">";
        return res;
    }

    if (const auto* v = xres.root.child("Vendor")) {
        if (const auto* id = v->child("Id")) {
            if (auto val = parse_esi_uint(id->trimmed_text())) {
                res.file.vendor.id = static_cast<uint32_t>(*val);
            }
        }
        if (const auto* name = v->child("Name")) {
            res.file.vendor.name = name->trimmed_text();
        }
    }

    if (const auto* desc = xres.root.child("Descriptions")) {
        if (const auto* devs = desc->child("Devices")) {
            for (const auto* d : devs->children_named("Device")) {
                res.file.devices.push_back(parse_device_node(*d, res.file.vendor));
            }
        }
    }

    res.ok = true;
    return res;
}

EsiParseResult parse_esi_file(const std::string& filepath) {
    std::ifstream ifs(filepath);
    if (!ifs.is_open()) {
        EsiParseResult res;
        res.error = "Failed to open ESI file: " + filepath;
        return res;
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return parse_esi_string(oss.str());
}

}  // namespace simucat::esi
