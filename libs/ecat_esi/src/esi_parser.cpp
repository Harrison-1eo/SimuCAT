#include "simucat/esi/esi_model.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

#include "simucat/esi/xml_dom.hpp"

namespace simucat::esi {

namespace {

// ETG.2000 object/sub-item sizes are exported through a 16-bit CoE field.
// Keeping the parser limit below that boundary prevents both absurd default
// data allocations and uint32_t overflow in (bits + 7) / 8 calculations.
constexpr uint32_t kMaxEsiBitSize = 65535U;
constexpr unsigned kMaxEsiTypeDepth = 32U;
constexpr uint32_t kMaxEsiArrayElements = 256U;
constexpr std::size_t kMaxExpandedSubitems = 65536U;
// Even with the per-item 65535-bit cap, 65536 exported sub-items could ask
// the object dictionary for ~512 MiB of zero-initialized default data. Bound
// that amplification as well (legitimate ESIs are orders of magnitude below).
constexpr std::uint64_t kMaxExpandedDefaultBytes = 32ULL * 1024ULL * 1024ULL;
// Sub-item names/types/defaults are deep-copied for every object reference
// too, so a single 1 MiB Name referenced by hundreds of objects can otherwise
// multiply into hundreds of MiB without changing the sub-item count.
constexpr std::uint64_t kMaxExpandedStringBytes = 16ULL * 1024ULL * 1024ULL;

std::uint64_t subitem_string_bytes(const EsiObjectSubItem& item) noexcept {
    return static_cast<std::uint64_t>(item.name.size()) + item.type.size() +
           item.default_data.size() + item.default_string.size() + item.access.size() +
           item.access_restriction.size() + item.pdo_mapping.size();
}

std::uint64_t subitem_string_bytes(const std::vector<EsiObjectSubItem>& items) noexcept {
    std::uint64_t total = 0U;
    for (const auto& item : items) total += subitem_string_bytes(item);
    return total;
}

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

uint32_t parse_bit_size_node(const XmlNode* node, std::string_view what) {
    if (!node) return 0U;
    const uint64_t v = parse_uint_node(node, what);
    if (v > kMaxEsiBitSize) {
        fail("Value for <" + std::string(what) + "> exceeds the 65535-bit safety limit");
    }
    return static_cast<uint32_t>(v);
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
        item.sub_idx_explicit = true;
    } else if (const auto* sub_index_node = node.child("SubIndex")) {
        item.sub_idx = parse_u8_node(sub_index_node, "SubIndex");
        item.sub_idx_explicit = true;
    }
    item.name = select_name(node, "Name");
    if (const auto* n = node.child("Type")) item.type = n->trimmed_text();
    if (const auto* n = node.child("BitSize")) item.bit_size = parse_bit_size_node(n, "BitSize");
    if (const auto* n = node.child("BitOffs")) item.bit_offset = parse_u32_node(n, "BitOffs");
    if (item.bit_size != 0U &&
        item.bit_offset > std::numeric_limits<uint32_t>::max() - item.bit_size) {
        fail("SubItem BitOffs + BitSize overflows");
    }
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
        if (const auto* base = dt_node->child("BaseType")) {
            dt.base_type = base->trimmed_text();
        }
        if (const auto* bs = dt_node->child("BitSize")) {
            dt.bit_size = parse_bit_size_node(bs, "BitSize");
        }
        if (const auto* array = dt_node->child("ArrayInfo")) {
            dt.has_array_info = true;
            if (const auto* lower = array->child("LBound")) {
                dt.array_lbound = parse_i32_node(lower, "LBound");
            }
            const auto* elements = array->child("Elements");
            if (!elements) fail("ArrayInfo is missing <Elements>");
            const uint64_t count = parse_uint_node(elements, "Elements");
            if (count == 0U || count > kMaxEsiArrayElements) {
                fail("ArrayInfo <Elements> is outside the supported 1..256 range");
            }
            dt.array_elements = static_cast<uint32_t>(count);
        }
        for (const auto* sub : dt_node->children_named("SubItem")) {
            dt.sub_items.push_back(parse_subitem_node(*sub));
        }
        out.push_back(std::move(dt));
    }
    return out;
}

std::string default_subindex_name(unsigned idx) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "SubIndex %03u", idx);
    return std::string(buf);
}

uint32_t builtin_type_bit_size(std::string_view name) noexcept {
    if (name == "BOOL" || name == "BOOLEAN") return 1U;
    if (name == "SINT" || name == "INT8") return 8U;
    if (name == "INT" || name == "INT16") return 16U;
    if (name == "DINT" || name == "INT32") return 32U;
    if (name == "LINT" || name == "INT64") return 64U;
    if (name == "USINT" || name == "UINT8" || name == "BYTE") return 8U;
    if (name == "UINT" || name == "UINT16" || name == "WORD") return 16U;
    if (name == "UDINT" || name == "UINT32" || name == "DWORD") return 32U;
    if (name == "ULINT" || name == "UINT64") return 64U;
    if (name == "REAL") return 32U;
    if (name == "LREAL") return 64U;
    if (name.size() == 4U && name.starts_with("BIT")) {
        const char digit = name[3];
        if (digit >= '1' && digit <= '8') return static_cast<uint32_t>(digit - '0');
    }
    return 0U;
}

struct ResolvedEsiType {
    uint32_t bit_size = 0;
    std::string canonical_type;
    std::vector<EsiObjectSubItem> sub_items;
    bool is_array = false;
    int32_t array_lbound = 0;
    uint32_t array_elements = 0;
    uint32_t array_element_bits = 0;
};

// Resolves ETG.2000 DataTypes (BaseType aliases plus ArrayInfo arrays) into
// real sub-index layouts.  Recursion is bounded and cycles are rejected.
class EsiTypeResolver {
public:
    EsiTypeResolver(const std::vector<EsiDataType>& types, std::size_t& expanded_subitems,
                    std::uint64_t& expanded_string_bytes)
        : types_(types),
          expanded_subitems_(expanded_subitems),
          expanded_string_bytes_(expanded_string_bytes) {
        for (std::size_t i = 0; i < types.size(); ++i) {
            if (!index_.emplace(types[i].name, i).second) {
                fail("Duplicate DataType name '" + types[i].name + "'");
            }
        }
    }

    const ResolvedEsiType& resolve(std::string_view name) {
        return resolve_impl(name, 0U);
    }

    // Transfers ownership of an already-resolved layout to the exported
    // EsiDataType instead of making another full copy.
    ResolvedEsiType take(std::string_view name) {
        auto it = cache_.find(std::string(name));
        if (it == cache_.end()) {
            fail("DataType '" + std::string(name) + "' was not resolved");
        }
        return std::move(it->second);
    }

private:
    void account(std::size_t count, const std::string& what) {
        if (count > kMaxExpandedSubitems - expanded_subitems_) {
            fail(what + " exceeds the 65536-entry safety budget");
        }
        expanded_subitems_ += count;
    }

    void account_strings(std::uint64_t bytes, const std::string& what) {
        if (bytes > kMaxExpandedStringBytes - expanded_string_bytes_) {
            fail(what + " exceeds the 16 MiB string-byte safety budget");
        }
        expanded_string_bytes_ += bytes;
    }

    const ResolvedEsiType& resolve_impl(std::string_view type_name, unsigned depth) {
        if (depth > kMaxEsiTypeDepth) {
            fail("DataType nesting depth exceeds the 32-level safety limit");
        }
        const std::string name(type_name);
        if (const auto cached = cache_.find(name); cached != cache_.end()) {
            return cached->second;
        }
        if (in_progress_.find(name) != in_progress_.end()) {
            fail("Cyclic DataType reference involving '" + name + "'");
        }
        const auto found = index_.find(name);
        if (found == index_.end()) {
            ResolvedEsiType leaf;
            leaf.bit_size = builtin_type_bit_size(name);
            leaf.canonical_type = name;
            return cache_.emplace(name, std::move(leaf)).first->second;
        }
        in_progress_.insert(name);
        try {
            ResolvedEsiType result = build(types_[found->second], depth);
            auto inserted = cache_.emplace(name, std::move(result));
            in_progress_.erase(name);
            return inserted.first->second;
        } catch (...) {
            in_progress_.erase(name);
            throw;
        }
    }

    ResolvedEsiType build(const EsiDataType& dt, unsigned depth) {
        if (dt.bit_size > kMaxEsiBitSize) {
            fail("DataType '" + dt.name + "' exceeds the 65535-bit safety limit");
        }
        if (dt.has_array_info) {
            if (dt.base_type.empty()) {
                fail("Array DataType '" + dt.name + "' is missing BaseType");
            }
            if (dt.array_elements == 0U || dt.array_elements > kMaxEsiArrayElements) {
                fail("Array DataType '" + dt.name + "' has an unsupported element count");
            }
            if (dt.array_lbound < 0) {
                fail("Array DataType '" + dt.name + "' has a negative LBound");
            }
            const uint64_t last_index = static_cast<uint64_t>(dt.array_lbound) +
                                        dt.array_elements - 1U;
            if (last_index > 255U) {
                fail("Array DataType '" + dt.name + "' exceeds the 8-bit SubIdx range");
            }
            if (!dt.sub_items.empty()) {
                fail("Array DataType '" + dt.name + "' combines ArrayInfo with SubItem elements");
            }
            const auto& base = resolve_impl(dt.base_type, depth + 1U);
            if (base.bit_size == 0U) {
                fail("Array DataType '" + dt.name + "' has a base type with no bit size");
            }
            const uint64_t computed_bits =
                static_cast<uint64_t>(base.bit_size) * dt.array_elements;
            if (computed_bits > kMaxEsiBitSize) {
                fail("Array DataType '" + dt.name + "' exceeds the 65535-bit safety limit");
            }
            if (dt.bit_size != 0U && dt.bit_size != computed_bits) {
                fail("Array DataType '" + dt.name + "' BitSize does not match Elements * base BitSize");
            }
            ResolvedEsiType result;
            result.bit_size = static_cast<uint32_t>(computed_bits);
            result.canonical_type = base.canonical_type.empty() ? dt.base_type : base.canonical_type;
            result.is_array = true;
            result.array_lbound = dt.array_lbound;
            result.array_elements = dt.array_elements;
            result.array_element_bits = base.bit_size;
            account(dt.array_elements,
                    "DataType '" + dt.name + "' array expansion");
            const std::uint64_t element_string_bytes =
                default_subindex_name(static_cast<unsigned>(dt.array_lbound)).size() +
                result.canonical_type.size();
            account_strings(element_string_bytes * dt.array_elements,
                            "DataType '" + dt.name + "' array string expansion");
            result.sub_items.reserve(dt.array_elements);
            for (uint32_t i = 0U; i < dt.array_elements; ++i) {
                const unsigned idx = static_cast<unsigned>(dt.array_lbound) + i;
                EsiObjectSubItem element;
                element.sub_idx = static_cast<uint8_t>(idx);
                element.sub_idx_explicit = true;
                element.name = default_subindex_name(idx);
                element.type = result.canonical_type;
                element.bit_size = base.bit_size;
                element.bit_offset = static_cast<uint32_t>(
                    static_cast<uint64_t>(i) * base.bit_size);
                result.sub_items.push_back(std::move(element));
            }
            return result;
        }

        ResolvedEsiType result;
        result.canonical_type = dt.name;
        if (dt.sub_items.empty()) {
            if (!dt.base_type.empty()) {
                const auto& base = resolve_impl(dt.base_type, depth + 1U);
                account(base.sub_items.size(),
                        "DataType '" + dt.name + "' alias expansion");
                account_strings(subitem_string_bytes(base.sub_items),
                                "DataType '" + dt.name + "' alias string expansion");
                result = base;
                if (dt.bit_size != 0U) result.bit_size = dt.bit_size;
                return result;
            }
            result.bit_size = dt.bit_size;
            return result;
        }

        uint32_t next_idx = 0U;
        uint64_t derived_bits = 0U;
        std::vector<EsiObjectSubItem> expanded;
        expanded.reserve(dt.sub_items.size());
        for (const auto& raw : dt.sub_items) {
            const ResolvedEsiType* referenced = nullptr;
            if (!raw.type.empty()) {
                referenced = &resolve_impl(raw.type, depth + 1U);
            }
            if (referenced != nullptr && referenced->is_array) {
                if (raw.bit_size != 0U && raw.bit_size != referenced->bit_size) {
                    fail("SubItem '" + raw.name + "' BitSize does not match its array DataType");
                }
                account(referenced->array_elements,
                        "DataType '" + dt.name + "' nested array expansion");
                const std::uint64_t element_string_bytes =
                    default_subindex_name(static_cast<unsigned>(referenced->array_lbound)).size() +
                    referenced->canonical_type.size() + raw.access.size() +
                    raw.access_restriction.size() + raw.pdo_mapping.size();
                account_strings(element_string_bytes * referenced->array_elements,
                                "DataType '" + dt.name + "' nested array string expansion");
                for (uint32_t i = 0U; i < referenced->array_elements; ++i) {
                    const unsigned idx =
                        static_cast<unsigned>(referenced->array_lbound) + i;
                    const uint64_t offset = static_cast<uint64_t>(raw.bit_offset) +
                                            static_cast<uint64_t>(i) *
                                                referenced->array_element_bits;
                    if (offset > std::numeric_limits<uint32_t>::max()) {
                        fail("Array expansion BitOffs overflows");
                    }
                    EsiObjectSubItem element;
                    element.sub_idx = static_cast<uint8_t>(idx);
                    element.sub_idx_explicit = true;
                    element.name = default_subindex_name(idx);
                    element.type = referenced->canonical_type;
                    element.bit_size = referenced->array_element_bits;
                    element.bit_offset = static_cast<uint32_t>(offset);
                    element.access = raw.access;
                    element.access_restriction = raw.access_restriction;
                    element.pdo_mapping = raw.pdo_mapping;
                    expanded.push_back(std::move(element));
                }
                continue;
            }

            account_strings(subitem_string_bytes(raw),
                            "DataType '" + dt.name + "' sub-item string expansion");
            EsiObjectSubItem item = raw;
            if (item.bit_size == 0U && referenced != nullptr) {
                item.bit_size = referenced->bit_size;
            }
            if (!item.sub_idx_explicit) {
                if (next_idx > 255U) {
                    fail("DataType '" + dt.name + "' has too many implicit SubIdx values");
                }
                item.sub_idx = static_cast<uint8_t>(next_idx);
                item.sub_idx_explicit = true;
            }
            if (static_cast<unsigned>(item.sub_idx) >= next_idx) {
                next_idx = static_cast<unsigned>(item.sub_idx) + 1U;
            }
            if (item.bit_size != 0U &&
                item.bit_offset > std::numeric_limits<uint32_t>::max() - item.bit_size) {
                fail("DataType '" + dt.name + "' has a SubItem BitOffs + BitSize overflow");
            }
            derived_bits = std::max<uint64_t>(
                derived_bits,
                static_cast<uint64_t>(item.bit_offset) + static_cast<uint64_t>(item.bit_size));
            if (derived_bits > kMaxEsiBitSize) {
                fail("DataType '" + dt.name + "' exceeds the 65535-bit safety limit");
            }
            account(1U, "DataType '" + dt.name + "' sub-item expansion");
            expanded.push_back(std::move(item));
        }
        std::sort(expanded.begin(), expanded.end(),
                  [](const EsiObjectSubItem& a, const EsiObjectSubItem& b) {
                      return a.sub_idx < b.sub_idx;
                  });
        for (std::size_t i = 1U; i < expanded.size(); ++i) {
            if (expanded[i - 1U].sub_idx == expanded[i].sub_idx) {
                fail("DataType '" + dt.name + "' contains duplicate SubIdx " +
                     std::to_string(static_cast<unsigned>(expanded[i].sub_idx)));
            }
        }
        result.sub_items = std::move(expanded);
        result.bit_size = dt.bit_size != 0U ? dt.bit_size
                                            : static_cast<uint32_t>(derived_bits);
        return result;
    }

    const std::vector<EsiDataType>& types_;
    std::size_t& expanded_subitems_;
    std::uint64_t& expanded_string_bytes_;
    std::map<std::string, std::size_t> index_;
    std::map<std::string, ResolvedEsiType> cache_;
    std::set<std::string> in_progress_;
};

EsiDevice parse_device_node(const XmlNode& dev_node, const EsiVendor& vendor,
                            std::size_t& expanded_subitems,
                            std::uint64_t& expanded_default_bytes,
                            std::uint64_t& expanded_string_bytes) {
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
                mode.cycle_time_sync0_factor = 1U;
                if (n->attr("Factor").has_value()) {
                    mode.cycle_time_sync0_factor = parse_u32_attr(*n, "Factor", true);
                }
            }
            if (const auto* n = op->child("ShiftTimeSync0")) {
                mode.shift_time_sync0 = parse_i32_node(n, "ShiftTimeSync0");
            }
            if (const auto* n = op->child("CycleTimeSync1")) {
                mode.cycle_time_sync1 = parse_u32_node(n, "CycleTimeSync1");
                mode.cycle_time_sync1_factor = 1U;
                if (n->attr("Factor").has_value()) {
                    mode.cycle_time_sync1_factor = parse_u32_attr(*n, "Factor", true);
                }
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
        EsiTypeResolver resolver(dev.data_types, expanded_subitems, expanded_string_bytes);
        const auto* objects = dict->child("Objects");
        if (objects) {
            std::set<uint16_t> object_indices;
            for (const auto* o : objects->children_named("Object")) {
                EsiObject obj;
                if (const auto* n = o->child("Index")) obj.index = parse_u16_node(n, "Index");
                else fail("Object is missing <Index>");
                if (!object_indices.insert(obj.index).second) {
                    fail("Duplicate Object index " + std::to_string(obj.index) +
                         " in one Device definition");
                }
                obj.name = select_name(*o, "Name");
                if (const auto* n = o->child("Type")) obj.type = n->trimmed_text();
                if (const auto* n = o->child("BitSize")) obj.bit_size = parse_bit_size_node(n, "BitSize");
                if (const auto* info = o->child("Info")) {
                    obj.default_data = default_text_from_info(*info);
                    if (const auto* s = info->child("DefaultString")) obj.default_string = s->trimmed_text();
                }
                if (const auto* flags = o->child("Flags")) {
                    parse_access_flags(*flags, obj.access, obj.pdo_mapping,
                                       &obj.access_restriction);
                }

                // DataTypes are expanded once (arrays included), then shared
                // into each referencing Object.  Object Info overrides are
                // keyed by SubIdx when present; a name match is the fallback
                // for the common vendor ESI form that omits SubIdx.
                const auto& resolved_type = resolver.resolve(obj.type);
                if (resolved_type.sub_items.size() >
                    kMaxExpandedSubitems - expanded_subitems) {
                    fail("Object sub-item expansion exceeds the 65536-entry safety budget");
                }
                const std::uint64_t base_string_bytes =
                    subitem_string_bytes(resolved_type.sub_items);
                if (base_string_bytes > kMaxExpandedStringBytes - expanded_string_bytes) {
                    fail("Object sub-item Name/Type/DefaultData expansion exceeds the "
                         "16 MiB string-byte safety budget");
                }
                obj.sub_items = resolved_type.sub_items;
                expanded_string_bytes += base_string_bytes;
                expanded_subitems += resolved_type.sub_items.size();
                const std::size_t base_subitem_count = obj.sub_items.size();
                const auto info_node = o->child("Info");
                if (info_node) {
                    unsigned info_ordinal = 0U;
                    for (const auto* src : info_node->children_named("SubItem")) {
                        EsiObjectSubItem parsed = parse_subitem_node(*src);
                        const std::string nm = select_name(*src, "Name");
                        bool matched = false;
                        if (parsed.sub_idx_explicit) {
                            for (auto& existing : obj.sub_items) {
                                if (existing.sub_idx == parsed.sub_idx) {
                                    const auto* bits = src->child("BitSize");
                                    const auto* offs = src->child("BitOffs");
                                    if (!nm.empty()) existing.name = nm;
                                    if (const auto* t = src->child("Type")) existing.type = t->trimmed_text();
                                    if (bits) existing.bit_size = parse_bit_size_node(bits, "BitSize");
                                    if (offs) existing.bit_offset = parse_u32_node(offs, "BitOffs");
                                    if (!parsed.default_data.empty()) existing.default_data = parsed.default_data;
                                    if (!parsed.default_string.empty()) existing.default_string = parsed.default_string;
                                    if (const auto* flags = src->child("Flags")) {
                                        parse_access_flags(*flags, existing.access, existing.pdo_mapping,
                                                           &existing.access_restriction);
                                    }
                                    if (existing.bit_size != 0U &&
                                        existing.bit_offset >
                                            std::numeric_limits<uint32_t>::max() - existing.bit_size) {
                                        fail("Object SubItem BitOffs + BitSize overflows");
                                    }
                                    matched = true;
                                    break;
                                }
                            }
                        } else if (!nm.empty()) {
                            std::size_t name_match_count = 0U;
                            for (const auto& existing : obj.sub_items) {
                                if (existing.name == nm) ++name_match_count;
                            }
                            if (name_match_count == 1U) {
                                for (auto& existing : obj.sub_items) {
                                    if (existing.name == nm) {
                                        if (const auto* t = src->child("Type")) existing.type = t->trimmed_text();
                                        if (const auto* bits = src->child("BitSize")) {
                                            existing.bit_size = parse_bit_size_node(bits, "BitSize");
                                        }
                                        if (const auto* offs = src->child("BitOffs")) {
                                            existing.bit_offset = parse_u32_node(offs, "BitOffs");
                                        }
                                        if (!parsed.default_data.empty()) existing.default_data = parsed.default_data;
                                        if (!parsed.default_string.empty()) existing.default_string = parsed.default_string;
                                        if (const auto* flags = src->child("Flags")) {
                                            parse_access_flags(*flags, existing.access, existing.pdo_mapping,
                                                               &existing.access_restriction);
                                        }
                                        if (existing.bit_size != 0U &&
                                            existing.bit_offset >
                                                std::numeric_limits<uint32_t>::max() - existing.bit_size) {
                                            fail("Object SubItem BitOffs + BitSize overflows");
                                        }
                                        matched = true;
                                        break;
                                    }
                                }
                            }
                        } else if (info_ordinal < obj.sub_items.size()) {
                            auto& existing = obj.sub_items[info_ordinal];
                            if (const auto* t = src->child("Type")) existing.type = t->trimmed_text();
                            if (const auto* bits = src->child("BitSize")) {
                                existing.bit_size = parse_bit_size_node(bits, "BitSize");
                            }
                            if (const auto* offs = src->child("BitOffs")) {
                                existing.bit_offset = parse_u32_node(offs, "BitOffs");
                            }
                            if (!parsed.default_data.empty()) existing.default_data = parsed.default_data;
                            if (!parsed.default_string.empty()) existing.default_string = parsed.default_string;
                            if (const auto* flags = src->child("Flags")) {
                                parse_access_flags(*flags, existing.access, existing.pdo_mapping,
                                                   &existing.access_restriction);
                            }
                            matched = true;
                        }
                        ++info_ordinal;
                        if (matched) continue;

                        // Extra Info entries are real dictionary entries too.
                        // Keep them, with a unique SubIdx, instead of dropping
                        // them or merging over an unrelated positional entry.
                        if (!parsed.sub_idx_explicit) {
                            bool used[256] = {};
                            for (const auto& existing : obj.sub_items) used[existing.sub_idx] = true;
                            unsigned next = 0U;
                            for (const auto& existing : obj.sub_items) {
                                next = std::max(next, static_cast<unsigned>(existing.sub_idx) + 1U);
                            }
                            if (next > 255U) {
                                next = 0U;
                                while (next <= 255U && used[next]) ++next;
                            }
                            if (next > 255U) {
                                fail("Object '" + obj.name + "' has no free SubIdx for Info/SubItem");
                            }
                            parsed.sub_idx = static_cast<uint8_t>(next);
                            parsed.sub_idx_explicit = true;
                        }
                        obj.sub_items.push_back(std::move(parsed));
                    }
                }
                std::sort(obj.sub_items.begin(), obj.sub_items.end(),
                          [](const EsiObjectSubItem& a, const EsiObjectSubItem& b) {
                              return a.sub_idx < b.sub_idx;
                          });
                for (std::size_t i = 1U; i < obj.sub_items.size(); ++i) {
                    if (obj.sub_items[i - 1U].sub_idx == obj.sub_items[i].sub_idx) {
                        fail("Object '" + obj.name + "' contains duplicate SubIdx " +
                             std::to_string(static_cast<unsigned>(obj.sub_items[i].sub_idx)));
                    }
                }
                const std::uint64_t final_string_bytes =
                    subitem_string_bytes(obj.sub_items);
                if (final_string_bytes >= base_string_bytes) {
                    const std::uint64_t extra_bytes = final_string_bytes - base_string_bytes;
                    if (extra_bytes > kMaxExpandedStringBytes - expanded_string_bytes) {
                        fail("Object Info/SubItem Name/Type/DefaultData expansion exceeds the "
                             "16 MiB string-byte safety budget");
                    }
                    expanded_string_bytes += extra_bytes;
                } else {
                    expanded_string_bytes -= base_string_bytes - final_string_bytes;
                }
                // Extra Info/SubItem entries are copied into the object too;
                // the shared DataType entries were charged before the copy.
                const std::size_t extra_subitems =
                    obj.sub_items.size() - base_subitem_count;
                if (extra_subitems > kMaxExpandedSubitems - expanded_subitems) {
                    fail("Object sub-item expansion exceeds the 65536-entry safety budget");
                }
                expanded_subitems += extra_subitems;
                std::uint64_t default_bytes = 0U;
                if (obj.sub_items.empty()) {
                    default_bytes = (static_cast<std::uint64_t>(obj.bit_size) + 7ULL) / 8ULL;
                } else {
                    for (const auto& sub : obj.sub_items) {
                        default_bytes +=
                            (static_cast<std::uint64_t>(sub.bit_size) + 7ULL) / 8ULL;
                    }
                }
                if (default_bytes > kMaxExpandedDefaultBytes - expanded_default_bytes) {
                    fail("Object default data allocation exceeds the 32 MiB safety budget");
                }
                expanded_default_bytes += default_bytes;
                dev.objects.push_back(std::move(obj));
            }
        }
        // Resolve every DataType (including unreferenced arrays and aliases)
        // under the same global budget, then move the cached layout into the
        // exported record instead of making two additional full copies.
        for (const auto& dt : dev.data_types) (void)resolver.resolve(dt.name);
        for (auto& dt : dev.data_types) {
            ResolvedEsiType resolved = resolver.take(dt.name);
            dt.bit_size = resolved.bit_size;
            dt.sub_items = std::move(resolved.sub_items);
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

const EsiDevice* EsiFile::find_device_unique(std::string_view selector,
                                             std::string* error_out) const {
    selector = trim_view(selector);
    bool name_only = false;
    bool type_only = false;
    if (selector.starts_with("name:")) {
        name_only = true;
        selector.remove_prefix(5U);
        selector = trim_view(selector);
    } else if (selector.starts_with("type:")) {
        type_only = true;
        selector.remove_prefix(5U);
        selector = trim_view(selector);
    }
    const EsiDevice* match = nullptr;
    std::size_t matches = 0U;
    for (const auto& d : devices) {
        const bool hit = name_only
                             ? d.name == selector
                             : type_only ? d.type_name == selector
                                         : (d.name == selector || d.type_name == selector);
        if (hit) {
            match = &d;
            ++matches;
        }
    }
    if (matches == 1U) return match;
    if (error_out != nullptr) {
        if (matches > 1U) {
            *error_out = "ambiguous ESI device selector '" + std::string(selector) +
                         "' matches " + std::to_string(matches) + " devices";
        } else {
            *error_out = "ESI device selector '" + std::string(selector) + "' not found";
        }
    }
    return nullptr;
}

const EsiDevice* EsiFile::find_device_by_name(std::string_view name) const noexcept {
    // Fail closed on duplicate names/types and cross-field ambiguity; the
    // caller must disambiguate with name:/type: (or select another ESI).
    std::size_t matches = 0U;
    const EsiDevice* match = nullptr;
    for (const auto& d : devices) {
        if (d.name == name || d.type_name == name) {
            match = &d;
            ++matches;
            if (matches > 1U) return nullptr;
        }
    }
    return match;
}

std::string phase1_device_error(const EsiDevice& device) {
    if (device.sync_managers.size() > 8U) {
        return "Phase 1 device defines more than eight SyncManagers";
    }
    if (device.sync_managers.size() < 4U) {
        return "Phase 1 device requires at least four SyncManagers (mailbox + process data)";
    }

    const auto enabled = [](const EsiSyncManager& sm) noexcept {
        return (sm.enable & 0x01U) != 0U && sm.default_size > 0U;
    };
    const auto is_mailbox = [](const EsiSyncManager& sm) noexcept {
        return (sm.control_byte & 0x03U) == 0x02U;
    };
    const auto ecat_writes = [](const EsiSyncManager& sm) noexcept {
        return (sm.control_byte & 0x0CU) == 0x04U;
    };
    const auto range_valid = [](const EsiSyncManager& sm) noexcept {
        const uint64_t start = sm.start_address;
        const uint64_t end = start + sm.default_size;
        return start >= 0x1000ULL && end <= 0x5000ULL && end >= start;
    };

    static constexpr SyncManagerType kRequiredTypes[4] = {
        SyncManagerType::MBoxOut, SyncManagerType::MBoxIn,
        SyncManagerType::Outputs, SyncManagerType::Inputs};
    static constexpr const char* kRequiredNames[4] = {
        "MBoxOut", "MBoxIn", "Outputs", "Inputs"};
    for (std::size_t i = 0U; i < 4U; ++i) {
        const auto& sm = device.sync_managers[i];
        if (sm.type != kRequiredTypes[i]) {
            return "SyncManager " + std::to_string(i) + " must be " + kRequiredNames[i];
        }
        if (sm.min_size != 0U && sm.default_size < sm.min_size) {
            return "SyncManager " + std::to_string(i) +
                   " DefaultSize is below MinSize";
        }
        if (sm.max_size != 0U &&
            (sm.default_size > sm.max_size ||
             (sm.min_size != 0U && sm.min_size > sm.max_size))) {
            return "SyncManager " + std::to_string(i) +
                   " DefaultSize/MinSize exceeds MaxSize";
        }
        if (!enabled(sm)) {
            return "SyncManager " + std::to_string(i) +
                   " must be enabled with a non-zero DefaultSize";
        }
        if (!range_valid(sm)) {
            return "SyncManager " + std::to_string(i) +
                   " lies outside the 0x1000..0x4FFF process data RAM";
        }
        if (i < 2U) {
            if (!is_mailbox(sm)) {
                return "SyncManager " + std::to_string(i) +
                       " must use mailbox mode in its ControlByte";
            }
            if (ecat_writes(sm) != (i == 0U)) {
                return "SyncManager " + std::to_string(i) +
                       " has the wrong mailbox control direction";
            }
            if (sm.default_size < 24U) {
                return "SyncManager " + std::to_string(i) +
                       " mailbox DefaultSize must be at least 24 bytes";
            }
        } else {
            if (is_mailbox(sm)) {
                return "SyncManager " + std::to_string(i) +
                       " process data SM must not use mailbox mode";
            }
            if (ecat_writes(sm) != (i == 2U)) {
                return "SyncManager " + std::to_string(i) +
                       " has the wrong process data control direction";
            }
        }
    }

    for (std::size_t i = 4U; i < device.sync_managers.size(); ++i) {
        const auto& sm = device.sync_managers[i];
        if (!enabled(sm)) continue;
        if (!range_valid(sm)) {
            return "SyncManager " + std::to_string(i) +
                   " lies outside the 0x1000..0x4FFF process data RAM";
        }
        switch (sm.type) {
            case SyncManagerType::MBoxOut:
            case SyncManagerType::MBoxIn: {
                if (!is_mailbox(sm)) {
                    return "SyncManager " + std::to_string(i) +
                           " mailbox type requires mailbox mode";
                }
                const bool outgoing = sm.type == SyncManagerType::MBoxOut;
                if (ecat_writes(sm) != outgoing || sm.default_size < 24U) {
                    return "SyncManager " + std::to_string(i) +
                           " has an invalid mailbox direction or size";
                }
                break;
            }
            case SyncManagerType::Outputs:
            case SyncManagerType::Inputs: {
                const bool output = sm.type == SyncManagerType::Outputs;
                if (is_mailbox(sm) || ecat_writes(sm) != output) {
                    return "SyncManager " + std::to_string(i) +
                           " has an invalid process data mode or direction";
                }
                break;
            }
            case SyncManagerType::Unused:
                return "SyncManager " + std::to_string(i) +
                       " is enabled but declared Unused";
        }
    }

    for (std::size_t i = 0U; i < device.sync_managers.size(); ++i) {
        const auto& a = device.sync_managers[i];
        if (!enabled(a)) continue;
        const uint64_t a_end = static_cast<uint64_t>(a.start_address) + a.default_size;
        for (std::size_t j = 0U; j < i; ++j) {
            const auto& b = device.sync_managers[j];
            if (!enabled(b)) continue;
            const uint64_t b_end = static_cast<uint64_t>(b.start_address) + b.default_size;
            if (a.start_address < b_end && b.start_address < a_end) {
                return "SyncManager " + std::to_string(i) + " overlaps SyncManager " +
                       std::to_string(j) + " in the process data RAM";
            }
        }
    }

    std::uint64_t default_bytes = 0U;
    for (const auto& object : device.objects) {
        if (object.bit_size > kMaxEsiBitSize) {
            return "Object BitSize exceeds the 65535-bit safety limit";
        }
        if (object.sub_items.empty()) {
            default_bytes += (static_cast<std::uint64_t>(object.bit_size) + 7ULL) / 8ULL;
            continue;
        }
        for (const auto& sub : object.sub_items) {
            if (sub.bit_size > kMaxEsiBitSize) {
                return "Object SubItem BitSize exceeds the 65535-bit safety limit";
            }
            default_bytes += (static_cast<std::uint64_t>(sub.bit_size) + 7ULL) / 8ULL;
        }
    }
    if (default_bytes > kMaxExpandedDefaultBytes) {
        return "device default data allocation exceeds the 32 MiB safety budget";
    }
    if (device.fmmus.empty()) return "device must define at least one FMMU";
    if (device.rx_pdos.empty() || device.tx_pdos.empty()) {
        return "device must define both RxPDO and TxPDO mappings";
    }
    if (device.objects.empty()) return "device must define at least one dictionary object";
    if (!device.mailbox.coe.enabled) return "Phase 1 device requires a CoE mailbox";
    if (device.dc_op_modes.empty()) return "Phase 1 device requires at least one DC operation mode";
    bool have_usable_dc = false;
    for (const auto& op : device.dc_op_modes) {
        if (op.assign_activate == 0U) continue;
        if (op.cycle_time_sync0_factor > 0xFFFFU ||
            op.cycle_time_sync1_factor > 0xFFFFU) {
            continue;
        }
        if (op.cycle_time_sync0 == 0U && op.cycle_time_sync0_factor == 0U) continue;
        have_usable_dc = true;
        break;
    }
    if (!have_usable_dc) {
        return "Phase 1 device requires a DC operation mode with non-zero AssignActivate "
               "and a usable Sync0 cycle";
    }

    std::set<uint16_t> pdo_indices;
    const auto validate_pdos = [&device, &pdo_indices](const std::vector<EsiPdo>& pdos,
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
        for (const auto& pdo : pdos) {
            const bool index_in_range =
                rx ? (pdo.index >= 0x1600U && pdo.index <= 0x17FFU)
                   : (pdo.index >= 0x1A00U && pdo.index <= 0x1BFFU);
            if (!index_in_range) {
                return std::string(rx ? "RxPDO" : "TxPDO") +
                       " index is outside its standard PDO mapping range";
            }
            if (!pdo_indices.insert(pdo.index).second) {
                return "duplicate PDO index " + std::to_string(pdo.index);
            }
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
            if ((sm.enable & 0x01U) == 0U) {
                return std::string(rx ? "RxPDO" : "TxPDO") +
                       " refers to a disabled SyncManager";
            }
            if (sm.type != expected_sm_type) {
                return std::string(rx ? "RxPDO" : "TxPDO") +
                       " refers to a SyncManager with incompatible direction";
            }
            has_assigned = true;
            // Alternative PDOs may all reference the same SM; they are
            // alternatives, not a simultaneously active union. Validate each
            // candidate against the SM capacity individually.
            const std::size_t capacity_bits =
                static_cast<std::size_t>(sm.default_size > 0U ? sm.default_size : sm.max_size) * 8U;
            if (total_bits > capacity_bits) {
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
        std::uint64_t expanded_default_bytes = 0U;
        std::uint64_t expanded_string_bytes = 0U;
        for (const auto* d : devs->children_named("Device")) {
            res.file.devices.push_back(
                parse_device_node(*d, res.file.vendor, expanded_subitems,
                                  expanded_default_bytes, expanded_string_bytes));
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
    EsiParseResult res;
    // Open the file once and validate that inode (not the pathname) so the
    // is_regular_file -> ifstream shape cannot be raced with a FIFO or a file
    // that grows past the reader's 8 MiB budget.
    const int fd = ::open(filepath.c_str(), O_RDONLY | O_NONBLOCK);
    if (fd < 0) {
        res.error = "Failed to open ESI file: " + filepath;
        return res;
    }
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        ::close(fd);
        res.error = "ESI path is not a regular file: " + filepath;
        return res;
    }
    if (st.st_size < 0 || static_cast<uint64_t>(st.st_size) > 8ULL * 1024ULL * 1024ULL) {
        ::close(fd);
        res.error = "ESI file exceeds the 8 MiB limit";
        return res;
    }
    std::string content;
    std::array<char, 65536U> buf{};
    for (;;) {
        const ssize_t n = ::read(fd, buf.data(), buf.size());
        if (n < 0) {
            if (errno == EINTR) continue;
            ::close(fd);
            res.error = "Failed while reading the ESI file";
            return res;
        }
        if (n == 0) break;
        if (content.size() + static_cast<std::size_t>(n) > 8ULL * 1024ULL * 1024ULL) {
            ::close(fd);
            res.error = "ESI file exceeds the 8 MiB limit";
            return res;
        }
        content.append(buf.data(), static_cast<std::size_t>(n));
    }
    ::close(fd);
    return parse_esi_string(content);
}

}  // namespace simucat::esi
