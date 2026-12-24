#include "simucat/esi/esi_model.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <filesystem>
#include <fstream>
#include <limits>
#include <sstream>
#include <stdexcept>

#include "simucat/esi/xml_dom.hpp"

namespace simucat::esi {

namespace {

struct EsiError : std::runtime_error {
    using std::runtime_error::runtime_error;
};

[[noreturn]] void fail(std::string message) {
    throw EsiError(std::move(message));
}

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

bool parse_bool_attr(const XmlNode& node, std::string_view key, bool default_val) {
    auto a = node.attr(key);
    if (!a.has_value()) return default_val;
    const auto v = trim_view(*a);
    if (iequals_ascii(v, "true") || v == "1" || iequals_ascii(v, "yes")) return true;
    if (iequals_ascii(v, "false") || v == "0" || iequals_ascii(v, "no")) return false;
    fail("Invalid boolean attribute '" + std::string(key) + "' in <" + node.name + ">");
}

uint64_t parse_uint_node(const XmlNode* node, std::string_view what) {
    if (!node) fail("Missing required <" + std::string(what) + "> element");
    auto v = parse_esi_uint(node->trimmed_text());
    if (!v.has_value()) {
        fail("Invalid unsigned value for <" + std::string(what) + ">");
    }
    return *v;
}

uint32_t parse_u32_node(const XmlNode* node, std::string_view what,
                        uint32_t maximum = std::numeric_limits<uint32_t>::max()) {
    const uint64_t v = parse_uint_node(node, what);
    if (v > maximum) {
        fail("Value for <" + std::string(what) + "> exceeds the field range");
    }
    return static_cast<uint32_t>(v);
}

uint16_t parse_u16_node(const XmlNode* node, std::string_view what) {
    return static_cast<uint16_t>(parse_u32_node(node, what, 0xFFFFU));
}

uint8_t parse_u8_node(const XmlNode* node, std::string_view what) {
    return static_cast<uint8_t>(parse_u32_node(node, what, 0xFFU));
}

int64_t parse_int_node(const XmlNode* node, std::string_view what) {
    if (!node) fail("Missing required <" + std::string(what) + "> element");
    auto v = parse_esi_int(node->trimmed_text());
    if (!v.has_value()) {
        fail("Invalid signed value for <" + std::string(what) + ">");
    }
    return *v;
}

int32_t parse_i32_node(const XmlNode* node, std::string_view what) {
    const int64_t v = parse_int_node(node, what);
    if (v < std::numeric_limits<int32_t>::min() || v > std::numeric_limits<int32_t>::max()) {
        fail("Value for <" + std::string(what) + "> exceeds the int32 range");
    }
    return static_cast<int32_t>(v);
}

uint32_t parse_u32_attr(const XmlNode& node, std::string_view key, bool required,
                        uint32_t maximum = std::numeric_limits<uint32_t>::max()) {
    auto a = node.attr(key);
    if (!a.has_value()) {
        if (required) fail("Missing attribute '" + std::string(key) + "' on <" + node.name + ">");
        return 0U;
    }
    auto v = parse_esi_uint(*a);
    if (!v.has_value() || *v > maximum) {
        fail("Invalid numeric attribute '" + std::string(key) + "' on <" + node.name + ">");
    }
    return static_cast<uint32_t>(*v);
}

uint16_t parse_u16_attr(const XmlNode& node, std::string_view key) {
    return static_cast<uint16_t>(parse_u32_attr(node, key, false, 0xFFFFU));
}

uint8_t parse_u8_attr(const XmlNode& node, std::string_view key) {
    return static_cast<uint8_t>(parse_u32_attr(node, key, false, 0xFFU));
}

std::string select_name(const XmlNode& node, std::string_view tag, bool required = false) {
    const XmlNode* fallback = nullptr;
    for (const auto* child : node.children_named(tag)) {
        if (fallback == nullptr) fallback = child;
        const auto lc = child->attr("LcId");
        if (lc.has_value() && trim_view(*lc) == "1033") {
            return child->trimmed_text();
        }
    }
    if (fallback != nullptr) return fallback->trimmed_text();
    if (required) fail("Missing required <" + std::string(tag) + "> element");
    return {};
}

const XmlNode* find_descendant(const XmlNode& node, std::string_view tag) {
    if (const auto* direct = node.child(tag)) return direct;
    for (const auto& child : node.children) {
        if (const auto* found = find_descendant(child, tag)) return found;
    }
    return nullptr;
}

void parse_access_flags(const XmlNode& flags_node, std::string& access, std::string& mapping,
                        std::string* restriction = nullptr) {
    if (const auto* a = flags_node.child("Access")) {
        access = a->trimmed_text();
        if (restriction != nullptr) {
            if (auto r = a->attr("WriteRestrictions")) *restriction = std::string(trim_view(*r));
        }
    }
    if (const auto* m = flags_node.child("PdoMapping")) mapping = m->trimmed_text();
}

SyncManagerType parse_sm_type(std::string_view raw) {
    const auto t = trim_view(raw);
    if (t == "MBoxOut") return SyncManagerType::MBoxOut;
    if (t == "MBoxIn") return SyncManagerType::MBoxIn;
    if (t == "Outputs") return SyncManagerType::Outputs;
    if (t == "Inputs") return SyncManagerType::Inputs;
    if (t == "Unused") return SyncManagerType::Unused;
    fail("Unknown SyncManager type '" + std::string(t) + "'");
}

FmmuType parse_fmmu_type(std::string_view raw) {
    const auto t = trim_view(raw);
    if (t == "Outputs") return FmmuType::Outputs;
    if (t == "Inputs") return FmmuType::Inputs;
    if (t == "MBoxState") return FmmuType::MBoxState;
    if (t == "Unused") return FmmuType::Unused;
    fail("Unknown FMMU type '" + std::string(t) + "'");
}

std::string default_text_from_info(const XmlNode& info) {
    if (const auto* n = info.child("DefaultData")) return n->trimmed_text();
    if (const auto* n = info.child("DefaultValue")) return n->trimmed_text();
    if (const auto* n = info.child("DefaultString")) return n->trimmed_text();
    return {};
}

EsiObjectSubItem parse_subitem_node(const XmlNode& node) {
    EsiObjectSubItem item;
    if (const auto* idx = node.child("SubIdx")) {
        item.sub_idx = parse_u8_node(idx, "SubIdx");
    } else if (const auto* sub_index_node = node.child("SubIndex")) {
        item.sub_idx = parse_u8_node(sub_index_node, "SubIndex");
    }
    item.name = select_name(node, "Name");
    if (const auto* n = node.child("Type")) item.type = n->trimmed_text();
    if (const auto* n = node.child("BitSize")) item.bit_size = parse_u32_node(n, "BitSize");
    if (const auto* n = node.child("BitOffs")) item.bit_offset = parse_u32_node(n, "BitOffs");
    if (const auto* info = node.child("Info")) {
        item.default_data = default_text_from_info(*info);
        item.default_string = item.default_data;
    }
    if (const auto* flags = node.child("Flags")) {
        parse_access_flags(*flags, item.access, item.pdo_mapping, &item.access_restriction);
    }
    return item;
}

EsiPdo parse_pdo_node(const XmlNode& node, int8_t default_sm) {
    EsiPdo pdo;
    pdo.fixed = parse_bool_attr(node, "Fixed", false);
    pdo.mandatory = parse_bool_attr(node, "Mandatory", false);
    pdo.sm = default_sm;
    if (auto sm_attr = node.attr("Sm")) {
        auto v = parse_esi_int(*sm_attr);
        if (!v.has_value() || *v < -1 || *v > 7) {
            fail("Invalid PDO Sm attribute");
        }
        pdo.sm = static_cast<int8_t>(*v);
    }
    if (const auto* idx_node = node.child("Index")) {
        pdo.index = parse_u16_node(idx_node, "Index");
    } else {
        fail("PDO is missing <Index>");
    }
    pdo.name = select_name(node, "Name");
    for (const auto* ex : node.children_named("Exclude")) {
        pdo.excludes.push_back(parse_u16_node(ex, "Exclude"));
    }
    for (const auto* ent : node.children_named("Entry")) {
        EsiPdoEntry e;
        if (const auto* n = ent->child("Index")) e.index = parse_u16_node(n, "Index");
        else fail("PDO entry is missing <Index>");
        if (const auto* n = ent->child("SubIndex")) e.sub_index = parse_u8_node(n, "SubIndex");
        if (const auto* n = ent->child("BitLen")) {
            const uint32_t bits = parse_u32_node(n, "BitLen", 0x7FFFFFFFU);
            if (bits > 255U) fail("PDO entry <BitLen> exceeds 255 bits");
            e.bit_len = static_cast<uint8_t>(bits);
        } else {
            fail("PDO entry is missing <BitLen>");
        }
        e.name = select_name(*ent, "Name");
        if (const auto* n = ent->child("DataType")) e.data_type = n->trimmed_text();
        pdo.entries.push_back(std::move(e));
    }
    return pdo;
}

std::vector<EsiDataType> parse_data_types(const XmlNode& dict) {
    std::vector<EsiDataType> out;
    const auto* types = dict.child("DataTypes");
    if (!types) return out;
    for (const auto* dt_node : types->children_named("DataType")) {
        EsiDataType dt;
        dt.name = select_name(*dt_node, "Name", true);
        if (const auto* bs = dt_node->child("BitSize")) dt.bit_size = parse_u32_node(bs, "BitSize");
        for (const auto* sub : dt_node->children_named("SubItem")) {
            auto item = parse_subitem_node(*sub);
            if (!sub->child("SubIdx") && !sub->child("SubIndex")) {
                item.sub_idx = static_cast<uint8_t>(dt.sub_items.size());
            }
            dt.sub_items.push_back(std::move(item));
        }
        out.push_back(std::move(dt));
    }
    return out;
}

EsiDevice parse_device_node(const XmlNode& dev_node, const EsiVendor& vendor,
                            std::size_t& expanded_subitems) {
    EsiDevice dev;
    dev.vendor_id = vendor.id;
    dev.vendor_name = vendor.name;

    if (auto phys = dev_node.attr("Physics")) {
        dev.physics = std::string(trim_view(*phys));
    }
    if (dev.physics.empty()) {
        fail("Device is missing the Physics attribute");
    }

    const auto* type_node = dev_node.child("Type");
    if (!type_node) fail("Device is missing <Type>");
    dev.type_name = type_node->trimmed_text();
    dev.product_code = parse_u32_attr(*type_node, "ProductCode", true);
    dev.revision_no = parse_u32_attr(*type_node, "RevisionNo", true);
    if (type_node->attr("SerialNo").has_value()) {
        dev.serial_no = parse_u32_attr(*type_node, "SerialNo", true);
    }
    dev.name = select_name(dev_node, "Name");
    if (dev.name.empty()) dev.name = dev.type_name;
    if (const auto* grp = dev_node.child("GroupType")) dev.group_type = grp->trimmed_text();

    for (const auto* fmmu_node : dev_node.children_named("Fmmu")) {
        EsiFmmu f;
        f.type = parse_fmmu_type(fmmu_node->trimmed_text());
        dev.fmmus.push_back(f);
    }

    for (const auto* sm_node : dev_node.children_named("Sm")) {
        EsiSyncManager sm;
        sm.type = parse_sm_type(sm_node->trimmed_text());
        if (auto a = sm_node->attr("StartAddress")) {
            auto v = parse_esi_uint(*a);
            if (!v.has_value() || *v > 0xFFFFU) fail("Invalid Sm StartAddress");
            sm.start_address = static_cast<uint16_t>(*v);
        } else {
            fail("SyncManager is missing StartAddress");
        }
        if (auto a = sm_node->attr("DefaultSize")) sm.default_size = parse_u16_attr(*sm_node, "DefaultSize");
        if (auto a = sm_node->attr("MinSize")) sm.min_size = parse_u16_attr(*sm_node, "MinSize");
        if (auto a = sm_node->attr("MaxSize")) sm.max_size = parse_u16_attr(*sm_node, "MaxSize");
        if (auto a = sm_node->attr("ControlByte")) sm.control_byte = parse_u8_attr(*sm_node, "ControlByte");
        if (auto a = sm_node->attr("Enable")) {
            auto v = parse_esi_uint(*a);
            if (!v.has_value() || *v > 0xFFU) {
                sm.enable = parse_bool_attr(*sm_node, "Enable", false) ? 1U : 0U;
            } else {
                sm.enable = static_cast<uint8_t>(*v);
            }
        } else {
            sm.enable = 1U;
        }
        dev.sync_managers.push_back(sm);
    }

    for (const auto* rx : dev_node.children_named("RxPdo")) {
        dev.rx_pdos.push_back(parse_pdo_node(*rx, -1));
    }
    for (const auto* tx : dev_node.children_named("TxPdo")) {
        dev.tx_pdos.push_back(parse_pdo_node(*tx, -1));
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
            mode.name = select_name(*op, "Name");
            mode.desc = select_name(*op, "Desc");
            if (const auto* n = op->child("AssignActivate")) {
                mode.assign_activate = parse_u16_node(n, "AssignActivate");
            }
            if (const auto* n = op->child("CycleTimeSync0")) {
                mode.cycle_time_sync0 = parse_u32_node(n, "CycleTimeSync0");
                mode.cycle_time_sync0_factor = parse_u32_attr(*n, "Factor", false);
            }
            if (const auto* n = op->child("ShiftTimeSync0")) {
                mode.shift_time_sync0 = parse_i32_node(n, "ShiftTimeSync0");
            }
            if (const auto* n = op->child("CycleTimeSync1")) {
                mode.cycle_time_sync1 = parse_u32_node(n, "CycleTimeSync1");
                mode.cycle_time_sync1_factor = parse_u32_attr(*n, "Factor", false);
            }
            if (const auto* n = op->child("ShiftTimeSync1")) {
                mode.shift_time_sync1 = parse_i32_node(n, "ShiftTimeSync1");
            }
            dev.dc_op_modes.push_back(std::move(mode));
        }
    }

    const XmlNode* dict = nullptr;
    if (const auto* prof = dev_node.child("Profile")) {
        if (const auto* pn = find_descendant(*prof, "ProfileNo")) {
            dev.profile_no = parse_u32_node(pn, "ProfileNo");
        }
        dict = prof->child("Dictionary");
    }
    if (dict) {
        dev.data_types = parse_data_types(*dict);
        const auto* objects = dict->child("Objects");
        if (objects) {
            for (const auto* o : objects->children_named("Object")) {
                EsiObject obj;
                if (const auto* n = o->child("Index")) obj.index = parse_u16_node(n, "Index");
                else fail("Object is missing <Index>");
                obj.name = select_name(*o, "Name");
                if (const auto* n = o->child("Type")) obj.type = n->trimmed_text();
                if (const auto* n = o->child("BitSize")) obj.bit_size = parse_u32_node(n, "BitSize");
                if (const auto* info = o->child("Info")) {
                    obj.default_data = default_text_from_info(*info);
                    if (const auto* s = info->child("DefaultString")) obj.default_string = s->trimmed_text();
                }
                if (const auto* flags = o->child("Flags")) {
                    parse_access_flags(*flags, obj.access, obj.pdo_mapping);
                }

                const EsiDataType* dt = nullptr;
                for (const auto& candidate : dev.data_types) {
                    if (candidate.name == obj.type) { dt = &candidate; break; }
                }
                const auto info_node = o->child("Info");
                const auto info_subs = info_node ? info_node->children_named("SubItem")
                                                 : std::vector<const XmlNode*>{};
                const std::size_t count = std::max(dt ? dt->sub_items.size() : 0U, info_subs.size());
                // Shared DataTypes are expanded into each referencing object.
                // Bound the total number of copied sub-items so a small XML
                // file cannot cause quadratic memory amplification.
                constexpr std::size_t kMaxExpandedSubitems = 65536U;
                if (count > kMaxExpandedSubitems - expanded_subitems) {
                    fail("Object sub-item expansion exceeds the 65536-entry safety budget");
                }
                expanded_subitems += count;
                for (std::size_t i = 0; i < count; ++i) {
                    EsiObjectSubItem sub;
                    bool explicit_sub_idx = false;
                    if (dt && i < dt->sub_items.size()) {
                        sub = dt->sub_items[i];
                        explicit_sub_idx = true;
                    }
                    if (i < info_subs.size()) {
                        const auto& src = *info_subs[i];
                        const std::string nm = select_name(src, "Name");
                        if (!nm.empty()) sub.name = nm;
                        if (const auto* idx = src.child("SubIdx")) {
                            sub.sub_idx = parse_u8_node(idx, "SubIdx");
                            explicit_sub_idx = true;
                        } else if (const auto* sub_index_node = src.child("SubIndex")) {
                            sub.sub_idx = parse_u8_node(sub_index_node, "SubIndex");
                            explicit_sub_idx = true;
                        }
                        if (const auto* t = src.child("Type")) sub.type = t->trimmed_text();
                        if (const auto* bits = src.child("BitSize")) sub.bit_size = parse_u32_node(bits, "BitSize");
                        if (const auto* offs = src.child("BitOffs")) sub.bit_offset = parse_u32_node(offs, "BitOffs");
                        if (const auto* flags = src.child("Flags")) {
                            parse_access_flags(*flags, sub.access, sub.pdo_mapping, &sub.access_restriction);
                        }
                        if (const auto* info = src.child("Info")) {
                            const auto d = default_text_from_info(*info);
                            if (!d.empty()) sub.default_data = d;
                        }
                    }
                    if (!explicit_sub_idx) sub.sub_idx = static_cast<uint8_t>(i);
                    obj.sub_items.push_back(std::move(sub));
                }
                dev.objects.push_back(std::move(obj));
            }
        }
    }

    if (dev.sync_managers.empty()) {
        fail("Device must define at least one SyncManager");
    }
    if (dev.objects.empty()) {
        fail("Device must define at least one dictionary Object");
    }

    if (const auto* eeprom = dev_node.child("Eeprom")) {
        if (const auto* bs = eeprom->child("ByteSize")) {
            dev.eeprom_byte_size = parse_u32_node(bs, "ByteSize");
            if (dev.eeprom_byte_size < 128U || dev.eeprom_byte_size > 65536U) {
                fail("Eeprom.ByteSize must be between 128 and 65536 bytes");
            }
        }
        if (const auto* cd = eeprom->child("ConfigData")) {
            auto bytes = parse_hex_bytes_checked(cd->trimmed_text());
            if (!bytes.has_value()) fail("Invalid Eeprom.ConfigData hex string");
            dev.eeprom_config_data = std::move(*bytes);
        }
    }

    return dev;
}

}  // namespace

std::optional<uint64_t> parse_esi_uint(std::string_view text) noexcept {
    text = trim_view(text);
    if (text.empty()) return std::nullopt;
    if (text.front() == '+') {
        text.remove_prefix(1);
        if (text.empty()) return std::nullopt;
    }
    if (text.front() == '-') return std::nullopt;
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

std::optional<std::vector<uint8_t>> parse_hex_bytes_checked(std::string_view hex) {
    hex = trim_view(hex);
    if (hex.size() >= 2U && ((hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X')) ||
                             (hex[0] == '#' && (hex[1] == 'x' || hex[1] == 'X')))) {
        hex.remove_prefix(2U);
    }
    std::string clean;
    clean.reserve(hex.size());
    for (char c : hex) {
        if (std::isspace(static_cast<unsigned char>(c))) continue;
        if (!std::isxdigit(static_cast<unsigned char>(c))) return std::nullopt;
        clean.push_back(c);
    }
    if ((clean.size() % 2U) != 0U) return std::nullopt;
    std::vector<uint8_t> out;
    out.reserve(clean.size() / 2U);
    auto nibble = [](char c) -> uint8_t {
        if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
        return static_cast<uint8_t>(c - 'A' + 10);
    };
    for (std::size_t i = 0; i + 1 < clean.size(); i += 2U) {
        out.push_back(static_cast<uint8_t>((nibble(clean[i]) << 4U) | nibble(clean[i + 1U])));
    }
    return out;
}

std::vector<uint8_t> parse_hex_bytes(std::string_view hex) {
    auto v = parse_hex_bytes_checked(hex);
    return v.has_value() ? std::move(*v) : std::vector<uint8_t>{};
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

std::string phase1_device_error(const EsiDevice& device) {
    if (device.sync_managers.size() < 4U) {
        return "Phase 1 device requires at least four SyncManagers (mailbox + process data)";
    }
    bool have_mbox_out = false;
    bool have_mbox_in = false;
    bool have_outputs = false;
    bool have_inputs = false;
    for (const auto& sm : device.sync_managers) {
        have_mbox_out = have_mbox_out || sm.type == SyncManagerType::MBoxOut;
        have_mbox_in = have_mbox_in || sm.type == SyncManagerType::MBoxIn;
        have_outputs = have_outputs || sm.type == SyncManagerType::Outputs;
        have_inputs = have_inputs || sm.type == SyncManagerType::Inputs;
    }
    if (!have_mbox_out || !have_mbox_in || !have_outputs || !have_inputs) {
        return "Phase 1 device requires MBoxOut, MBoxIn, Outputs and Inputs SyncManagers";
    }
    if (device.fmmus.empty()) return "device must define at least one FMMU";
    if (device.rx_pdos.empty() || device.tx_pdos.empty()) {
        return "device must define both RxPDO and TxPDO mappings";
    }
    if (device.objects.empty()) return "device must define at least one dictionary object";
    if (!device.mailbox.coe.enabled) return "Phase 1 device requires a CoE mailbox";
    if (device.dc_op_modes.empty()) return "Phase 1 device requires at least one DC operation mode";

    const auto validate_pdos = [&device](const std::vector<EsiPdo>& pdos,
                                         bool rx) -> std::string {
        const auto expected_sm_type = rx ? SyncManagerType::Outputs : SyncManagerType::Inputs;
        std::size_t max_sm_cap_bits = 0U;
        for (const auto& sm : device.sync_managers) {
            if (sm.type == expected_sm_type && sm.max_size > 0U) {
                max_sm_cap_bits = std::max<std::size_t>(
                    max_sm_cap_bits, static_cast<std::size_t>(sm.max_size) * 8U);
            }
        }
        bool has_nonempty = false;
        bool has_assigned = false;
        std::vector<std::size_t> assigned_bits_per_sm(device.sync_managers.size(), 0U);
        for (const auto& pdo : pdos) {
            if (pdo.entries.size() > 255U) return "PDO has more than 255 entries";
            std::size_t total_bits = 0;
            for (const auto& entry : pdo.entries) {
                if (entry.bit_len == 0U) return "PDO mapping entry has zero bit length";
                total_bits += entry.bit_len;
            }
            if (!pdo.entries.empty()) has_nonempty = true;
            if (pdo.sm == -1) {
                // Unassigned optional PDO (SII Sm = 0xFF): validate against
                // explicit SM MaxSize when declared, otherwise EtherCAT frame MTU.
                const std::size_t opt_limit =
                    (max_sm_cap_bits > 0U) ? max_sm_cap_bits : (1486U * 8U);
                if (total_bits > opt_limit) {
                    return std::string(rx ? "RxPDO" : "TxPDO") +
                           " mapping exceeds its SyncManager capacity";
                }
                continue;
            }
            if (pdo.sm < 0 || static_cast<std::size_t>(pdo.sm) >= device.sync_managers.size()) {
                return std::string(rx ? "RxPDO" : "TxPDO") + " refers to an unknown SyncManager";
            }
            const auto sm_idx = static_cast<std::size_t>(pdo.sm);
            const auto& sm = device.sync_managers[sm_idx];
            if (sm.type != expected_sm_type) {
                return std::string(rx ? "RxPDO" : "TxPDO") +
                       " refers to a SyncManager with incompatible direction";
            }
            has_assigned = true;
            assigned_bits_per_sm[sm_idx] += total_bits;
            const std::size_t capacity_bits =
                static_cast<std::size_t>(sm.default_size > 0U ? sm.default_size : sm.max_size) * 8U;
            if (total_bits > capacity_bits || assigned_bits_per_sm[sm_idx] > capacity_bits) {
                return std::string(rx ? "RxPDO" : "TxPDO") +
                       " mapping exceeds its SyncManager capacity";
            }
        }
        if (!has_nonempty) {
            return std::string(rx ? "RxPDO" : "TxPDO") + " list has no non-empty mapping";
        }
        if (!has_assigned) {
            return std::string(rx ? "RxPDO" : "TxPDO") +
                   " list has no SyncManager-assigned default mapping";
        }
        return {};
    };
    std::string err = validate_pdos(device.rx_pdos, true);
    if (!err.empty()) return err;
    err = validate_pdos(device.tx_pdos, false);
    if (!err.empty()) return err;
    return {};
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

    try {
        const auto* vendor_node = xres.root.child("Vendor");
        if (!vendor_node) fail("Missing <Vendor>");
        const auto* id = vendor_node->child("Id");
        if (!id) fail("Missing <Vendor><Id>");
        auto id_val = parse_esi_uint(id->trimmed_text());
        if (!id_val.has_value() || *id_val > 0xFFFFFFFFULL) fail("Invalid Vendor Id");
        res.file.vendor.id = static_cast<uint32_t>(*id_val);
        res.file.vendor.name = select_name(*vendor_node, "Name", true);

        const auto* desc = xres.root.child("Descriptions");
        if (!desc) fail("Missing <Descriptions>");
        const auto* devs = desc->child("Devices");
        if (!devs) fail("Missing <Descriptions><Devices>");
        std::size_t expanded_subitems = 0U;
        for (const auto* d : devs->children_named("Device")) {
            res.file.devices.push_back(
                parse_device_node(*d, res.file.vendor, expanded_subitems));
        }
        if (res.file.devices.empty()) fail("No <Device> definitions found");
    } catch (const std::exception& ex) {
        EsiParseResult bad;
        bad.error = "ESI parse error: " + std::string(ex.what());
        return bad;
    }

    res.ok = true;
    return res;
}

EsiParseResult parse_esi_file(const std::string& filepath) {
    std::error_code regular_error;
    if (!std::filesystem::is_regular_file(filepath, regular_error)) {
        EsiParseResult res;
        res.error = "ESI path is not a regular file: " + filepath;
        return res;
    }
    std::ifstream ifs(filepath);
    if (!ifs.is_open()) {
        EsiParseResult res;
        res.error = "Failed to open ESI file: " + filepath;
        return res;
    }
    ifs.seekg(0, std::ios::end);
    const std::streamoff input_size = ifs.tellg();
    if (input_size < 0 || input_size > static_cast<std::streamoff>(8U * 1024U * 1024U)) {
        EsiParseResult res;
        res.error = "ESI file exceeds the 8 MiB limit or cannot be sized";
        return res;
    }
    ifs.seekg(0, std::ios::beg);
    std::ostringstream oss;
    oss << ifs.rdbuf();
    if (ifs.bad()) {
        EsiParseResult res;
        res.error = "Failed while reading the ESI file";
        return res;
    }
    return parse_esi_string(oss.str());
}

}  // namespace simucat::esi
