#include "simucat/sim/coe_engine.hpp"

#include <algorithm>
#include <cstring>
#include <set>
#include <stdexcept>
#include <utility>

#include "simucat/proto/endian.hpp"
#include "simucat/sim/esc_core.hpp"

namespace simucat::sim {

namespace {

inline constexpr uint8_t kCoeServiceSdoReq  = 0x02U;
inline constexpr uint8_t kCoeServiceSdoResp = 0x03U;
inline constexpr uint8_t kCoeServiceSdoInfo = 0x08U;

// SDO Info OpCodes
inline constexpr uint8_t kSdoInfoGetOdListReq    = 0x01U;
inline constexpr uint8_t kSdoInfoGetOdListResp   = 0x02U;
inline constexpr uint8_t kSdoInfoGetObjDescReq   = 0x03U;
inline constexpr uint8_t kSdoInfoGetObjDescResp  = 0x04U;
inline constexpr uint8_t kSdoInfoGetEntDescReq   = 0x05U;
inline constexpr uint8_t kSdoInfoGetEntDescResp  = 0x06U;
inline constexpr uint8_t kSdoInfoErrorResp       = 0x07U;

bool is_pdo_mapping(uint16_t index) noexcept {
    return (index >= 0x1600U && index <= 0x17FFU) ||
           (index >= 0x1A00U && index <= 0x1BFFU);
}

bool is_pdo_assign_or_map(uint16_t index) noexcept {
    return index == 0x1C12U || index == 0x1C13U || is_pdo_mapping(index);
}

// Complete Access is only byte-exact for dense, byte-sized records in this
// model.  A VAR carries its value in subindex 0 without the 16-bit alignment
// pad and is handled separately by read/write_od_value().  Sparse ETG.1020
// records (1C32h/1C33h) and 2013h have holes and bit-packed fields (sub19 is
// one bit) whose wire layout we do not synthesize; they must fail explicitly
// instead of returning a plausible but wrong-length blob.
bool complete_access_layout_supported(const OdObject& obj) noexcept {
    if (obj.object_code == 7U) return true;
    uint16_t expected = 1U;
    for (const auto& [sub, ent] : obj.subs) {
        if (sub == 0U) continue;
        if (sub != expected) return false;
        if ((ent.bit_length % 8U) != 0U) return false;
        ++expected;
    }
    return true;
}

void write_coe_header(std::vector<uint8_t>& buf, uint8_t service) {
    const uint16_t hdr = static_cast<uint16_t>(static_cast<uint16_t>(service & 0x0FU) << 12U);
    buf.push_back(static_cast<uint8_t>(hdr & 0xFFU));
    buf.push_back(static_cast<uint8_t>((hdr >> 8U) & 0xFFU));
}

}  // namespace


namespace {

uint16_t esi_type_to_coe(std::string_view name, uint32_t bit_size) {
    if (name.starts_with("STRING")) return coe_type::kVisibleString;
    if (name == "BOOL" || name == "BOOLEAN") return coe_type::kBool;
    if (name == "SINT" || name == "INT8") return coe_type::kInt8;
    if (name == "INT" || name == "INT16") return coe_type::kInt16;
    if (name == "DINT" || name == "INT32") return coe_type::kInt32;
    if (name == "USINT" || name == "UINT8" || name == "BYTE") return coe_type::kUint8;
    if (name == "UINT" || name == "UINT16" || name == "WORD") return coe_type::kUint16;
    if (name == "UDINT" || name == "UINT32" || name == "DWORD") return coe_type::kUint32;
    if (name == "REAL") return coe_type::kReal32;
    if (name == "LINT" || name == "INT64") return coe_type::kInt64;
    if (name == "ULINT" || name == "UINT64") return coe_type::kUint64;
    if (bit_size == 1U) return coe_type::kBool;
    if (bit_size == 8U) return coe_type::kUint8;
    if (bit_size == 16U) return coe_type::kUint16;
    if (bit_size == 32U) return coe_type::kUint32;
    if (bit_size == 64U) return coe_type::kUint64;
    return coe_type::kUint8;
}

std::vector<uint8_t> esi_default_bytes(uint32_t bits, uint16_t type, std::string_view text) {
    const std::size_t bytes = static_cast<std::size_t>((bits + 7U) / 8U);
    std::vector<uint8_t> out(bytes, 0U);
    if (bytes == 0U || text.empty()) return out;
    if (type == coe_type::kVisibleString) {
        const std::size_t n = std::min(bytes, text.size());
        std::memcpy(out.data(), text.data(), n);
        return out;
    }
    std::optional<uint64_t> value = esi::parse_esi_uint(text);
    if (!value.has_value()) {
        auto signed_value = esi::parse_esi_int(text);
        if (signed_value.has_value()) value = static_cast<uint64_t>(*signed_value);
    }
    if (!value.has_value() && (text == "true" || text == "TRUE")) value = 1U;
    if (!value.has_value() && (text == "false" || text == "FALSE")) value = 0U;
    if (!value.has_value()) return out;
    for (std::size_t i = 0; i < bytes && i < 8U; ++i) {
        out[i] = static_cast<uint8_t>((*value >> (8U * i)) & 0xFFU);
    }
    return out;
}

OdAccess esi_access_to_od(std::string_view access, std::string_view restriction) {
    if (access == "wo") return OdAccess::WO;
    if (access == "rw") {
        if (restriction == "PreOP" || restriction == "PREOP" || restriction == "preop") {
            return OdAccess::RW_PreOp;
        }
        return OdAccess::RW;
    }
    return OdAccess::RO;
}

bool contains_mapping(std::string_view flags, char direction) {
    return flags.find(direction) != std::string_view::npos;
}

}  // namespace

void CoeObjectDict::load_esi_device(const esi::EsiDevice& device) {
    const auto pdo_access = [](uint16_t index, OdAccess access) {
        // PDO assignments/mappings are configuration objects: even when an ESI
        // declares generic "rw", changing them during SAFEOP/OP is invalid.
        if (is_pdo_assign_or_map(index) && access != OdAccess::RO) {
            return OdAccess::RW_PreOp;
        }
        return access;
    };
    for (const auto& obj : device.objects) {
        const bool has_children = !obj.sub_items.empty();
        const uint8_t object_code = has_children ? 9U : 7U;
        const uint16_t object_type = esi_type_to_coe(obj.type, obj.bit_size);
        ensure_object(obj.index, obj.name, object_code, object_type);

        if (!has_children) {
            const auto bytes = esi_default_bytes(obj.bit_size, object_type,
                                                 obj.default_data.empty() ? obj.default_string : obj.default_data);
            add_entry(obj.index, 0U, obj.name, object_type,
                      static_cast<uint16_t>(std::min<uint32_t>(obj.bit_size, 0xFFFFU)),
                      pdo_access(obj.index, esi_access_to_od(obj.access, obj.access_restriction)), bytes,
                      contains_mapping(obj.pdo_mapping, 'R'),
                      contains_mapping(obj.pdo_mapping, 'T'));
            continue;
        }

        for (const auto& sub : obj.sub_items) {
            const uint16_t type = esi_type_to_coe(sub.type, sub.bit_size);
            const auto bytes = esi_default_bytes(sub.bit_size, type, sub.default_data);
            const std::string& access_text = sub.access.empty() ? obj.access : sub.access;
            const std::string& restriction_text =
                sub.access_restriction.empty() ? obj.access_restriction : sub.access_restriction;
            add_entry(obj.index, sub.sub_idx, sub.name, type,
                      static_cast<uint16_t>(std::min<uint32_t>(sub.bit_size, 0xFFFFU)),
                      pdo_access(obj.index,
                                 esi_access_to_od(access_text, restriction_text)),
                      bytes,
                      contains_mapping(sub.pdo_mapping.empty() ? obj.pdo_mapping : sub.pdo_mapping, 'R'),
                      contains_mapping(sub.pdo_mapping.empty() ? obj.pdo_mapping : sub.pdo_mapping, 'T'));
        }
    }
    rebuild_pdo_maps();
}

// ------------------------- CoeObjectDict -------------------------

OdObject& CoeObjectDict::ensure_object(uint16_t index, std::string name, uint8_t obj_code, uint16_t data_type) {
    auto it = objects_.find(index);
    if (it != objects_.end()) {
        // The ESI loader creates a generic record for structured types before
        // the device model adds concrete entries.  Metadata such as 6091h
        // (ARRAY/UINT32) or 607Dh (RECORD/INT32) must still be corrected, so
        // ensure_object is authoritative for an existing object as well.
        it->second.name = std::move(name);
        it->second.object_code = obj_code;
        it->second.data_type = data_type;
        return it->second;
    }
    OdObject obj;
    obj.index = index;
    obj.name = std::move(name);
    obj.object_code = obj_code;
    obj.data_type = data_type;
    auto [ins, ok] = objects_.emplace(index, std::move(obj));
    return ins->second;
}

OdSubEntry& CoeObjectDict::add_entry(uint16_t index,
                                     uint8_t sub_index,
                                     std::string name,
                                     uint16_t data_type,
                                     uint16_t bit_length,
                                     OdAccess access,
                                     std::span<const uint8_t> initial_value,
                                     bool rx_mappable,
                                     bool tx_mappable) {
    // add_entry must not rewrite object-level metadata (the subentry data
    // type is not the record data type).  It only creates a missing object or
    // upgrades a plain VAR to a RECORD when a subindex is added.
    auto it = objects_.find(index);
    if (it == objects_.end()) {
        OdObject obj;
        obj.index = index;
        obj.name = name;
        obj.object_code = (sub_index == 0U) ? 7U : 9U;
        obj.data_type = (sub_index == 0U) ? data_type : coe_type::kUint32;
        it = objects_.emplace(index, std::move(obj)).first;
    }
    auto& obj = it->second;
    if (sub_index > 0 && obj.object_code == 7U) {
        obj.object_code = 9U;  // RECORD/ARRAY
    }
    OdSubEntry ent;
    ent.sub_index = sub_index;
    ent.name = std::move(name);
    ent.data_type = data_type;
    ent.bit_length = bit_length;
    ent.access = access;
    ent.rx_pdo_mappable = rx_mappable;
    ent.tx_pdo_mappable = tx_mappable;
    ent.data.assign(initial_value.begin(), initial_value.end());
    auto [sub_it, inserted] = obj.subs.insert_or_assign(sub_index, std::move(ent));
    (void)inserted;
    return sub_it->second;
}

OdSubEntry& CoeObjectDict::add_u8(uint16_t idx, uint8_t sub, std::string name, uint8_t val, OdAccess acc, bool rx, bool tx) {
    return add_entry(idx, sub, std::move(name), coe_type::kUint8, 8, acc, {&val, 1}, rx, tx);
}

OdSubEntry& CoeObjectDict::add_i8(uint16_t idx, uint8_t sub, std::string name, int8_t val, OdAccess acc, bool rx, bool tx) {
    const uint8_t b = static_cast<uint8_t>(val);
    return add_entry(idx, sub, std::move(name), coe_type::kInt8, 8, acc, {&b, 1}, rx, tx);
}

OdSubEntry& CoeObjectDict::add_u16(uint16_t idx, uint8_t sub, std::string name, uint16_t val, OdAccess acc, bool rx, bool tx) {
    std::array<uint8_t, 2> b{};
    proto::write_u16_le(b.data(), val);
    return add_entry(idx, sub, std::move(name), coe_type::kUint16, 16, acc, b, rx, tx);
}

OdSubEntry& CoeObjectDict::add_i16(uint16_t idx, uint8_t sub, std::string name, int16_t val, OdAccess acc, bool rx, bool tx) {
    std::array<uint8_t, 2> b{};
    proto::write_i16_le(b.data(), val);
    return add_entry(idx, sub, std::move(name), coe_type::kInt16, 16, acc, b, rx, tx);
}

OdSubEntry& CoeObjectDict::add_u32(uint16_t idx, uint8_t sub, std::string name, uint32_t val, OdAccess acc, bool rx, bool tx) {
    std::array<uint8_t, 4> b{};
    proto::write_u32_le(b.data(), val);
    return add_entry(idx, sub, std::move(name), coe_type::kUint32, 32, acc, b, rx, tx);
}

OdSubEntry& CoeObjectDict::add_i32(uint16_t idx, uint8_t sub, std::string name, int32_t val, OdAccess acc, bool rx, bool tx) {
    std::array<uint8_t, 4> b{};
    proto::write_i32_le(b.data(), val);
    return add_entry(idx, sub, std::move(name), coe_type::kInt32, 32, acc, b, rx, tx);
}

OdSubEntry& CoeObjectDict::add_string(uint16_t idx, uint8_t sub, std::string name, const std::string& val, OdAccess acc) {
    if (val.size() > 8191U) {
        throw std::length_error("CoE visible string exceeds the 16-bit bit-length field");
    }
    std::span<const uint8_t> sp(reinterpret_cast<const uint8_t*>(val.data()), val.size());
    return add_entry(idx, sub, std::move(name), coe_type::kVisibleString, static_cast<uint16_t>(val.size() * 8U), acc, sp, false, false);
}

OdObject* CoeObjectDict::find_object(uint16_t index) noexcept {
    auto it = objects_.find(index);
    return (it != objects_.end()) ? &it->second : nullptr;
}

const OdObject* CoeObjectDict::find_object(uint16_t index) const noexcept {
    auto it = objects_.find(index);
    return (it != objects_.end()) ? &it->second : nullptr;
}

OdSubEntry* CoeObjectDict::find_entry(uint16_t index, uint8_t sub_index) noexcept {
    auto* obj = find_object(index);
    if (!obj) return nullptr;
    auto it = obj->subs.find(sub_index);
    return (it != obj->subs.end()) ? &it->second : nullptr;
}

const OdSubEntry* CoeObjectDict::find_entry(uint16_t index, uint8_t sub_index) const noexcept {
    const auto* obj = find_object(index);
    if (!obj) return nullptr;
    auto it = obj->subs.find(sub_index);
    return (it != obj->subs.end()) ? &it->second : nullptr;
}

uint8_t CoeObjectDict::get_u8(uint16_t idx, uint8_t sub) const noexcept {
    const auto* e = find_entry(idx, sub);
    return (e && !e->data.empty()) ? e->data[0] : 0U;
}

int8_t CoeObjectDict::get_i8(uint16_t idx, uint8_t sub) const noexcept {
    return static_cast<int8_t>(get_u8(idx, sub));
}

uint16_t CoeObjectDict::get_u16(uint16_t idx, uint8_t sub) const noexcept {
    const auto* e = find_entry(idx, sub);
    return (e && e->data.size() >= 2U) ? proto::read_u16_le(e->data.data()) : 0U;
}

int16_t CoeObjectDict::get_i16(uint16_t idx, uint8_t sub) const noexcept {
    return static_cast<int16_t>(get_u16(idx, sub));
}

uint32_t CoeObjectDict::get_u32(uint16_t idx, uint8_t sub) const noexcept {
    const auto* e = find_entry(idx, sub);
    return (e && e->data.size() >= 4U) ? proto::read_u32_le(e->data.data()) : 0U;
}

int32_t CoeObjectDict::get_i32(uint16_t idx, uint8_t sub) const noexcept {
    return static_cast<int32_t>(get_u32(idx, sub));
}

void CoeObjectDict::set_u8(uint16_t idx, uint8_t sub, uint8_t val) {
    if (auto* e = find_entry(idx, sub); e && !e->data.empty()) {
        e->data[0] = val;
        if (e->on_direct_write) e->on_direct_write(e->data);
    }
}

void CoeObjectDict::set_i8(uint16_t idx, uint8_t sub, int8_t val) {
    set_u8(idx, sub, static_cast<uint8_t>(val));
}

void CoeObjectDict::set_u16(uint16_t idx, uint8_t sub, uint16_t val) {
    if (auto* e = find_entry(idx, sub); e && e->data.size() >= 2U) {
        proto::write_u16_le(e->data.data(), val);
        if (e->on_direct_write) e->on_direct_write(e->data);
    }
}

void CoeObjectDict::set_i16(uint16_t idx, uint8_t sub, int16_t val) {
    set_u16(idx, sub, static_cast<uint16_t>(val));
}

void CoeObjectDict::set_u32(uint16_t idx, uint8_t sub, uint32_t val) {
    if (auto* e = find_entry(idx, sub); e && e->data.size() >= 4U) {
        proto::write_u32_le(e->data.data(), val);
        if (e->on_direct_write) e->on_direct_write(e->data);
    }
}

void CoeObjectDict::set_i32(uint16_t idx, uint8_t sub, int32_t val) {
    set_u32(idx, sub, static_cast<uint32_t>(val));
}

inline constexpr std::size_t kMaxSegmentedSdoBytes = 65536U;
inline constexpr uint16_t kMaxPdoEntries = 64U;

void CoeObjectDict::rebuild_pdo_maps() {
    auto build_for = [&](uint16_t assign_idx, std::vector<MappedPdoEntry>& out_map, std::size_t& out_bytes) {
        out_map.clear();
        std::size_t total_bits = 0;
        const uint16_t pdo_count = std::min<uint16_t>(get_u8(assign_idx, 0), kMaxPdoEntries);
        for (uint16_t i = 1; i <= pdo_count; ++i) {
            const uint16_t pdo_idx = get_u16(assign_idx, static_cast<uint8_t>(i));
            const uint16_t entry_count = std::min<uint16_t>(get_u8(pdo_idx, 0), kMaxPdoEntries);
            for (uint16_t e = 1; e <= entry_count; ++e) {
                const uint32_t mapping = get_u32(pdo_idx, static_cast<uint8_t>(e));
                MappedPdoEntry m;
                m.index = static_cast<uint16_t>((mapping >> 16U) & 0xFFFFU);
                m.sub_index = static_cast<uint8_t>((mapping >> 8U) & 0xFFU);
                m.bit_len = static_cast<uint8_t>(mapping & 0xFFU);
                out_map.push_back(m);
                total_bits += m.bit_len;
            }
        }
        out_bytes = (total_bits + 7U) / 8U;
    };

    build_for(0x1C12U, rx_pdo_map_, rx_pdo_bytes_);
    build_for(0x1C13U, tx_pdo_map_, tx_pdo_bytes_);
}

uint32_t CoeObjectDict::validate_pdo_configuration(bool check_sm_limits) const {
    const auto validate_assignment = [this](uint16_t assign_index) -> uint32_t {
        const auto* assign = find_object(assign_index);
        if (!assign) return sdo_abort::kObjectNotExist;
        const uint16_t pdo_begin = (assign_index == 0x1C12U) ? 0x1600U : 0x1A00U;
        const uint16_t pdo_end = static_cast<uint16_t>(pdo_begin + 0x01FFU);
        std::set<std::pair<uint16_t, uint8_t>> seen;
        const uint8_t assigned_pdos = get_u8(assign_index, 0U);
        for (uint16_t i = 1U; i <= assigned_pdos; ++i) {
            const auto* slot = find_entry(assign_index, static_cast<uint8_t>(i));
            if (!slot || slot->data.size() < 2U) return sdo_abort::kValueRangeExceeded;
            const uint16_t pdo_index = proto::read_u16_le(slot->data.data());
            // 0x1C12 can only select an RxPDO (0x1600..0x17FF); 0x1C13 can
            // only select a TxPDO (0x1A00..0x1BFF).
            if (pdo_index < pdo_begin || pdo_index > pdo_end) {
                return sdo_abort::kGeneralParamIncompat;
            }
            const auto* pdo = find_object(pdo_index);
            if (!pdo) return sdo_abort::kGeneralParamIncompat;
            const auto* count_entry = find_entry(pdo_index, 0U);
            if (!count_entry || count_entry->data.empty()) return sdo_abort::kGeneralParamIncompat;
            const uint8_t entries = count_entry->data[0];
            for (uint16_t e = 1U; e <= entries; ++e) {
                const auto* entry = find_entry(pdo_index, static_cast<uint8_t>(e));
                if (!entry || entry->data.size() < 4U) return sdo_abort::kValueRangeExceeded;
                const uint32_t mapping = proto::read_u32_le(entry->data.data());
                const uint16_t index = static_cast<uint16_t>((mapping >> 16U) & 0xFFFFU);
                const uint8_t sub = static_cast<uint8_t>((mapping >> 8U) & 0xFFU);
                if (index != 0U && !seen.insert({index, sub}).second) {
                    return sdo_abort::kGeneralParamIncompat;
                }
            }
        }
        return 0U;
    };

    const uint32_t rx_assign_error = validate_assignment(0x1C12U);
    if (rx_assign_error != 0U) return rx_assign_error;
    const uint32_t tx_assign_error = validate_assignment(0x1C13U);
    if (tx_assign_error != 0U) return tx_assign_error;

    const auto validate = [this, check_sm_limits](const std::vector<MappedPdoEntry>& map,
                                                  std::size_t bytes,
                                                  std::size_t limit, bool rx) -> uint32_t {
        if (bytes > 1486U) return sdo_abort::kGeneralParamIncompat;
        if (check_sm_limits && pdo_limits_set_ && bytes > limit) {
            return sdo_abort::kGeneralParamIncompat;
        }
        for (const auto& m : map) {
            // index 0 is a legal zero/padding mapping entry (nonzero length allowed).
            if (m.index == 0U) continue;
            if (m.bit_len == 0U) return sdo_abort::kCannotMapToPdo;
            const auto* e = find_entry(m.index, m.sub_index);
            if (e == nullptr) return sdo_abort::kObjectNotExist;
            if (rx ? !e->rx_pdo_mappable : !e->tx_pdo_mappable) return sdo_abort::kCannotMapToPdo;
            if (e->bit_length != m.bit_len) return sdo_abort::kGeneralParamIncompat;
            if (rx && (e->access == OdAccess::RO || e->access == OdAccess::RW_PreOp)) {
                return sdo_abort::kReadOnlyObject;
            }
            // A TxPDO is continuously readable process data.  Never map a
            // write-only secret into it (pack_tx_pdo would disclose it).
            if (!rx && e->access == OdAccess::WO) return sdo_abort::kCannotMapToPdo;
        }
        return 0U;
    };
    const uint32_t rx_error = validate(rx_pdo_map_, rx_pdo_bytes_, rx_pdo_limit_bytes_, true);
    if (rx_error != 0U) return rx_error;
    return validate(tx_pdo_map_, tx_pdo_bytes_, tx_pdo_limit_bytes_, false);
}

uint32_t CoeObjectDict::validate_pdo_mapping_object(uint16_t pdo_index) const {
    const bool rx = pdo_index >= 0x1600U && pdo_index <= 0x17FFU;
    const bool tx = pdo_index >= 0x1A00U && pdo_index <= 0x1BFFU;
    if (!rx && !tx) return sdo_abort::kGeneralParamIncompat;
    const auto* pdo = find_object(pdo_index);
    if (pdo == nullptr) return sdo_abort::kObjectNotExist;
    const auto* count = find_entry(pdo_index, 0U);
    if (count == nullptr || count->data.empty()) return sdo_abort::kGeneralParamIncompat;
    const uint8_t entries = count->data[0];
    std::set<std::pair<uint16_t, uint8_t>> seen;
    for (uint16_t e = 1U; e <= entries; ++e) {
        const auto* entry = find_entry(pdo_index, static_cast<uint8_t>(e));
        if (entry == nullptr || entry->data.size() < 4U) return sdo_abort::kValueRangeExceeded;
        const uint32_t mapping = proto::read_u32_le(entry->data.data());
        const uint16_t index = static_cast<uint16_t>((mapping >> 16U) & 0xFFFFU);
        const uint8_t sub = static_cast<uint8_t>((mapping >> 8U) & 0xFFU);
        const uint8_t bits = static_cast<uint8_t>(mapping & 0xFFU);
        if (index == 0U) continue;  // padding mapping
        if (bits == 0U) return sdo_abort::kCannotMapToPdo;
        const auto* se = find_entry(index, sub);
        if (se == nullptr) return sdo_abort::kObjectNotExist;
        if (rx ? !se->rx_pdo_mappable : !se->tx_pdo_mappable) {
            return sdo_abort::kCannotMapToPdo;
        }
        if (se->bit_length != bits) return sdo_abort::kGeneralParamIncompat;
        if (rx && (se->access == OdAccess::RO || se->access == OdAccess::RW_PreOp)) {
            return sdo_abort::kReadOnlyObject;
        }
        if (!rx && se->access == OdAccess::WO) return sdo_abort::kCannotMapToPdo;
        if (!seen.insert({index, sub}).second) return sdo_abort::kGeneralParamIncompat;
    }
    return 0U;
}

void CoeObjectDict::unpack_rx_pdo(std::span<const uint8_t> sm2_buf) {
    // Objects with an object-level validation hook (e.g. 607Dh min/max) are
    // staged and validated as a whole before any of their mapped subindices
    // are committed.  In particular a cyclic PDO write of 607D:1/2 must use
    // the same 06090030 semantics as SDO and roll back atomically.
    std::map<uint16_t, OdObject> pending_validated;
    std::map<uint16_t, uint8_t> pending_touched_sub;
    std::set<uint16_t> pending_invalid;

    auto latch_failure = [this](uint16_t index, uint8_t sub, uint32_t error) {
        PdoWriteFailure failure;
        failure.index = index;
        failure.sub_index = sub;
        failure.abort_code = error;
        pdo_write_failure_ = failure;
        ++pdo_write_failure_count_;
    };

    std::size_t bit_off = 0;
    for (const auto& m : rx_pdo_map_) {
        if (m.index != 0U && m.bit_len > 0U) {
            if (auto* ent = find_entry(m.index, m.sub_index)) {
                // Never overwrite read-only or PreOP-only objects through PDO;
                // validate_pdo_configuration rejects such mappings, and this
                // second guard keeps direct/unvalidated maps safe too.
                if (ent->access == OdAccess::RO || ent->access == OdAccess::RW_PreOp) {
                    bit_off += m.bit_len;
                    continue;
                }
                const std::size_t max_bits = std::min<std::size_t>(m.bit_len, ent->data.size() * 8U);
                const bool complete = m.bit_len <= ent->data.size() * 8U &&
                                      bit_off + m.bit_len <= sm2_buf.size() * 8U;
                if (complete) {
                    std::vector<uint8_t> candidate(ent->data.size(), 0U);
                    if ((bit_off % 8U) == 0U && (m.bit_len % 8U) == 0U) {
                        std::memcpy(candidate.data(), sm2_buf.data() + bit_off / 8U, max_bits / 8U);
                    } else {
                        for (std::size_t b = 0; b < max_bits; ++b) {
                            const std::size_t sb = bit_off + b;
                            if (((static_cast<unsigned>(sm2_buf[sb / 8U]) >> (sb & 7U)) & 1U) != 0U) {
                                candidate[b / 8U] = static_cast<uint8_t>(
                                    candidate[b / 8U] | (1U << (b & 7U)));
                            }
                        }
                    }

                    OdObject* obj = find_object(m.index);
                    if (obj != nullptr && static_cast<bool>(obj->validate)) {
                        auto [it, inserted] = pending_validated.try_emplace(m.index, *obj);
                        (void)inserted;
                        auto sub_it = it->second.subs.find(m.sub_index);
                        if (sub_it == it->second.subs.end()) {
                            bit_off += m.bit_len;
                            continue;
                        }
                        uint32_t error = 0U;
                        if (sub_it->second.on_write) error = sub_it->second.on_write(candidate);
                        if (error != 0U) {
                            pending_invalid.insert(m.index);
                            latch_failure(m.index, m.sub_index, error);
                        } else {
                            sub_it->second.data = std::move(candidate);
                        }
                        pending_touched_sub[m.index] = m.sub_index;
                    } else {
                        // The manual specifies that an unsupported mode written
                        // to 6060h via PDO is ignored ("change invalid"), not a
                        // fault.  SDO writes still abort; a direct OD mutation
                        // remains fail-closed in on_cycle_step().
                        if (m.index == 0x6060U) {
                            uint32_t error = 0U;
                            if (ent->on_write) error = ent->on_write(candidate);
                            if (error == 0U) {
                                ent->data = std::move(candidate);
                                queue_commit_action(m.index, m.sub_index, ent->data);
                            }
                        } else {
                            // Cyclic writes have no SDO abort channel.  Validate
                            // the candidate exactly like SDO writes; a rejected
                            // value is NOT applied and the failure is latched
                            // for the device to turn into a visible fault.
                            uint32_t error = 0U;
                            if (ent->on_write) error = ent->on_write(candidate);
                            if (error == 0U) {
                                ent->data = std::move(candidate);
                                queue_commit_action(m.index, m.sub_index, ent->data);
                            } else {
                                latch_failure(m.index, m.sub_index, error);
                            }
                        }
                    }
                }
            }
        }
        bit_off += m.bit_len;
    }

    for (auto& [index, candidate_obj] : pending_validated) {
        if (pending_invalid.count(index) != 0U) continue;  // keep original object
        auto* current = find_object(index);
        if (current == nullptr) continue;
        uint32_t error = current->validate ? current->validate(candidate_obj) : 0U;
        if (error != 0U) {
            const auto hint = pending_touched_sub.find(index);
            const uint8_t sub = hint != pending_touched_sub.end() ? hint->second : 0U;
            latch_failure(index, sub, error);
        } else {
            *current = std::move(candidate_obj);
            for (const auto& m : rx_pdo_map_) {
                if (m.index != index) continue;
                if (const auto* committed = find_entry(m.index, m.sub_index)) {
                    queue_commit_action(m.index, m.sub_index, committed->data);
                }
            }
        }
    }
    // Cyclic PDO has no later ACK step; flush side effects only after every
    // candidate/whole-object validation succeeded and data was committed.
    flush_commit_actions();
}

std::optional<CoeObjectDict::PdoWriteFailure> CoeObjectDict::take_pdo_write_failure() noexcept {
    auto out = pdo_write_failure_;
    pdo_write_failure_.reset();
    return out;
}

void CoeObjectDict::clear_pdo_write_failure() noexcept {
    pdo_write_failure_.reset();
    pdo_write_failure_count_ = 0;
}

void CoeObjectDict::queue_commit_action(uint16_t index, uint8_t sub_index,
                                        std::span<const uint8_t> data) {
    auto* ent = find_entry(index, sub_index);
    if (ent == nullptr || !ent->on_commit) return;
    std::vector<uint8_t> copy(data.begin(), data.end());
    pending_commit_actions_.push_back(
        [this, index, sub_index, copy = std::move(copy)]() mutable {
            auto* current = find_entry(index, sub_index);
            if (current != nullptr && current->on_commit) current->on_commit(copy);
        });
}

void CoeObjectDict::flush_commit_actions() {
    auto actions = std::move(pending_commit_actions_);
    pending_commit_actions_.clear();
    for (auto& action : actions) action();
}

void CoeObjectDict::pack_tx_pdo(std::span<uint8_t> sm3_buf) const {
    // Padding and unmapped process-data bits must be deterministic.  A TxPDO
    // buffer is reused every cycle; leaving old bytes in gaps would make an
    // unmapped bit look like live data.
    std::fill(sm3_buf.begin(), sm3_buf.end(), 0U);
    std::size_t bit_off = 0;
    for (const auto& m : tx_pdo_map_) {
        if (m.index != 0U && m.bit_len > 0U) {
            if (const auto* ent = find_entry(m.index, m.sub_index)) {
                if ((bit_off % 8U) == 0U && (m.bit_len % 8U) == 0U) {
                    const std::size_t byte_off = bit_off / 8U;
                    const std::size_t nbytes = m.bit_len / 8U;
                    if (byte_off + nbytes <= sm3_buf.size()) {
                        const std::size_t cp = std::min(nbytes, ent->data.size());
                        std::memcpy(sm3_buf.data() + byte_off, ent->data.data(), cp);
                    }
                } else {
                    const std::size_t max_bits = std::min<std::size_t>(m.bit_len, ent->data.size() * 8U);
                    for (std::size_t b = 0; b < max_bits; ++b) {
                        const std::size_t db = bit_off + b;
                        if ((db / 8U) >= sm3_buf.size()) break;
                        const uint8_t bit = static_cast<uint8_t>(
                            (static_cast<unsigned>(ent->data[b / 8U]) >> (b & 7U)) & 1U);
                        if (bit != 0U) {
                            sm3_buf[db / 8U] = static_cast<uint8_t>(sm3_buf[db / 8U] | (1U << (db & 7U)));
                        } else {
                            sm3_buf[db / 8U] = static_cast<uint8_t>(sm3_buf[db / 8U] & ~(1U << (db & 7U)));
                        }
                    }
                }
            }
        }
        bit_off += m.bit_len;
    }
}

// ------------------------- CoeEngine -------------------------

CoeEngine::CoeEngine(CoeObjectDict& od, uint16_t max_mailbox_bytes)
    : od_(od), max_mailbox_bytes_(max_mailbox_bytes) {}

uint16_t CoeEngine::effective_mailbox_bytes() const noexcept {
    if (mailbox_size_provider_) {
        const uint16_t live = mailbox_size_provider_();
        if (live > 0U) return live;
    }
    return max_mailbox_bytes_;
}

void CoeEngine::on_mailbox_message(const MailboxHeader& /*hdr*/,
                                   std::span<const uint8_t> payload,
                                   const SendReplyFn& send_reply) {
    if (payload.size() < 2U) {
        // Malformed new mailbox payload: do not leave an old segmented SDO
        // session alive behind the abort.
        seg_ = SegmentedState{};
        send_sdo_abort(0U, 0U, sdo_abort::kDataTypeTooLow, send_reply);
        return;
    }
    const uint16_t coe_hdr = proto::read_u16_le(payload.data());
    const uint8_t service = static_cast<uint8_t>((coe_hdr >> 12U) & 0x0FU);
    const auto body = payload.subspan(2U);

    if (service == kCoeServiceSdoReq) {
        handle_sdo_request(body, send_reply);
    } else if (service == kCoeServiceSdoInfo) {
        seg_ = SegmentedState{};  // a new Info service interrupts any old SDO segment
        handle_sdo_info(body, send_reply);
    } else {
        // Do not leave an unknown CoE service silent; the master would only
        // time out.  Return a standard SDO Abort command-specifier error and
        // discard any interrupted segmented SDO.
        seg_ = SegmentedState{};
        send_sdo_abort(0U, 0U, sdo_abort::kCommandSpecifierInvalid, send_reply);
    }
}

void CoeEngine::reset_sdo_session() noexcept {
    seg_ = SegmentedState{};
}

bool CoeEngine::in_preop() const noexcept {
    // An unset provider cannot prove that writing PreOP-only configuration is
    // safe, so fail closed instead of silently allowing it in OPERATIONAL.
    return is_preop_ && is_preop_();
}

bool CoeEngine::send_sdo_abort(uint16_t index, uint8_t sub_index, uint32_t abort_code, const SendReplyFn& send_reply) {
    std::vector<uint8_t> resp;
    resp.reserve(10);
    write_coe_header(resp, kCoeServiceSdoResp);
    resp.push_back(0x80U);  // SCS = 4 (Abort)
    resp.push_back(static_cast<uint8_t>(index & 0xFFU));
    resp.push_back(static_cast<uint8_t>((index >> 8U) & 0xFFU));
    resp.push_back(sub_index);
    const std::size_t off = resp.size();
    resp.resize(off + 4U);
    proto::write_u32_le(resp.data() + off, abort_code);
    return send_reply(MailboxType::CoE, resp);
}

uint32_t CoeEngine::read_od_value(uint16_t index, uint8_t sub_index, bool complete_access, std::vector<uint8_t>& out) {
    out.clear();
    const auto* obj = od_.find_object(index);
    if (!obj) return sdo_abort::kObjectNotExist;

    if (!complete_access) {
        const auto* ent = od_.find_entry(index, sub_index);
        if (!ent) return sdo_abort::kSubIndexNotExist;
        if (ent->access == OdAccess::WO) return sdo_abort::kWriteOnlyObject;
        out = ent->data;
        return 0U;
    }

    // Complete Access Upload (ETG.1000.6 Section 5.6.2.3.1):
    // sub_index == 0: sub0 is 16-bit padded (2 bytes), followed by subindices 1..N
    // sub_index == 1: subindices 1..N directly
    if (sub_index > 1U) {
        return sdo_abort::kSubIndexNotExist;
    }

    // A VAR has its single value in subindex 0 (there is no 16-bit record
    // alignment pad).  CA upload on a VAR is exactly a normal sub0 upload.
    if (obj->object_code == 7U) {
        const auto* ent = od_.find_entry(index, 0U);
        if (ent == nullptr) return sdo_abort::kSubIndexNotExist;
        if (ent->access == OdAccess::WO) return sdo_abort::kWriteOnlyObject;
        out = ent->data;
        return 0U;
    }
    if (!complete_access_layout_supported(*obj)) {
        return sdo_abort::kGeneralParamIncompat;
    }

    if (sub_index == 0U) {
        auto it0 = obj->subs.find(0U);
        if (it0 != obj->subs.end()) {
            if (it0->second.access == OdAccess::WO) return sdo_abort::kWriteOnlyObject;
            if (it0->second.data.size() == 1U) {
                out.push_back(it0->second.data[0]);
                out.push_back(0x00U);  // 16-bit alignment padding for subindex 0
            } else {
                out.insert(out.end(), it0->second.data.begin(), it0->second.data.end());
            }
        }
    }

    std::optional<uint8_t> active_limit;
    if (is_pdo_assign_or_map(index)) {
        auto it0 = obj->subs.find(0U);
        if (it0 != obj->subs.end() && !it0->second.data.empty()) {
            active_limit = it0->second.data[0];
        }
    }

    for (const auto& [sub, ent] : obj->subs) {
        if (sub == 0U) continue;
        if (active_limit.has_value() && sub > *active_limit) break;
        if (ent.access == OdAccess::WO) return sdo_abort::kWriteOnlyObject;
        out.insert(out.end(), ent.data.begin(), ent.data.end());
    }
    return 0U;
}

uint32_t CoeEngine::write_od_value(uint16_t index, uint8_t sub_index, bool complete_access, std::span<const uint8_t> data) {
    auto* obj = od_.find_object(index);
    if (!obj) return sdo_abort::kObjectNotExist;
    const bool pdo_write = is_pdo_assign_or_map(index);
    std::optional<CoeObjectDict> pdo_snapshot;
    if (pdo_write) pdo_snapshot = od_;
    auto finalize = [&]() -> uint32_t {
        od_.rebuild_pdo_maps();
        if (!pdo_write) return 0U;
        uint32_t error = od_.validate_pdo_configuration(false);
        if (error == 0U && is_pdo_mapping(index)) {
            error = od_.validate_pdo_mapping_object(index);
        }
        if (error != 0U) {
            od_ = *pdo_snapshot;
            od_.rebuild_pdo_maps();
            return error;
        }
        return 0U;
    };

    if (!complete_access) {
        auto* ent = od_.find_entry(index, sub_index);
        if (!ent) {
            // Allow creating dynamic PDO Assign / PDO Map subindices ONLY in
            // PreOp, and never in an object whose existing entries are fixed
            // read-only mappings (1701h..1705h / 1B01h..1B04h).
            if (is_pdo_assign_or_map(index) && sub_index > 0U && sub_index <= kMaxPdoEntries) {
                if (!in_preop()) {
                    return sdo_abort::kInvalidStateForAccess;
                }
                for (const auto& [sub, existing] : obj->subs) {
                    (void)sub;
                    if (existing.access == OdAccess::RO) return sdo_abort::kReadOnlyObject;
                    if (existing.access == OdAccess::WO) return sdo_abort::kUnsupportedAccess;
                }
                if (index == 0x1C12U || index == 0x1C13U) {
                    if (data.size() != 2U) return sdo_abort::kDataTypeLengthMismatch;
                    od_.add_u16(index, sub_index, "PDO Assign", proto::read_u16_le(data.data()), OdAccess::RW_PreOp);
                    return finalize();
                }
                if (data.size() != 4U) return sdo_abort::kDataTypeLengthMismatch;
                od_.add_u32(index, sub_index, "PDO Entry", proto::read_u32_le(data.data()), OdAccess::RW_PreOp);
                return finalize();
            }
            return sdo_abort::kSubIndexNotExist;
        }
        if (ent->access == OdAccess::RO) return sdo_abort::kReadOnlyObject;
        if (ent->access == OdAccess::RW_PreOp && !in_preop()) {
            return sdo_abort::kInvalidStateForAccess;
        }
        if (data.size() != ent->data.size()) {
            return (data.size() > ent->data.size()) ? sdo_abort::kDataTypeTooHigh : sdo_abort::kDataTypeTooLow;
        }
        if (is_pdo_assign_or_map(index) && sub_index == 0U && !data.empty() && data[0] > kMaxPdoEntries) {
            return sdo_abort::kValueRangeExceeded;
        }
        if (ent->on_write) {
            const uint32_t err = ent->on_write(data);
            if (err != 0U) return err;
        }
        const std::vector<uint8_t> previous = ent->data;
        if (!data.empty()) {
            std::memcpy(ent->data.data(), data.data(), data.size());
        }
        if (!pdo_write && obj->validate) {
            const uint32_t err = obj->validate(*obj);
            if (err != 0U) {
                ent->data = previous;
                return err;
            }
        }
        if (pdo_write) {
            const uint32_t err = finalize();
            if (err != 0U) return err;
        }
        // Deferred side effect: only a caller that receives a successful ACK
        // (or a completed cyclic PDO commit) flushes this queue.
        od_.queue_commit_action(index, sub_index, ent->data);
        return 0U;
    }

    // Complete Access Download (e.g. SOEM writing 0x1C12 / 0x1C13 / 0x1600 / 0x1A00)
    if (sub_index > 1U) return sdo_abort::kSubIndexNotExist;

    // CA on a VAR is a single-subindex access to sub0 (no record pad).  It
    // must pass the same RO/WO/state checks as a normal download.
    if (obj->object_code == 7U) {
        return write_od_value(index, 0U, false, data);
    }
    if (!complete_access_layout_supported(*obj)) {
        return sdo_abort::kGeneralParamIncompat;
    }

    if (is_pdo_assign_or_map(index)) {
        if (!in_preop()) {
            return sdo_abort::kInvalidStateForAccess;
        }
        // Complete Access must not turn a fixed read-only PDO assignment or
        // mapping into a writable one.  Check every existing subindex before
        // any mutation; pdo_snapshot additionally makes validation atomic.
        for (const auto& [sub, existing] : obj->subs) {
            (void)sub;
            if (existing.access == OdAccess::RO) return sdo_abort::kReadOnlyObject;
            if (existing.access != OdAccess::RW_PreOp && existing.access != OdAccess::RW) {
                return sdo_abort::kUnsupportedAccess;
            }
        }
        if (obj->object_code != 8U && obj->object_code != 9U) {
            return sdo_abort::kGeneralParamIncompat;
        }
        const bool is_assign = (index == 0x1C12U || index == 0x1C13U);
        const std::size_t elem_sz = is_assign ? 2U : 4U;

        std::size_t pos = 0;
        uint16_t count = 0;
        if (sub_index == 0U) {
            if (data.size() < 2U) return sdo_abort::kDataTypeTooLow;
            // Subindex 0 is 16-bit aligned in Complete Access!
            count = data[0];
            pos = 2U;
        } else {
            if ((data.size() % elem_sz) != 0U) return sdo_abort::kDataTypeLengthMismatch;
            const std::size_t raw_cnt = data.size() / elem_sz;
            if (raw_cnt > kMaxPdoEntries) return sdo_abort::kValueRangeExceeded;
            count = static_cast<uint16_t>(raw_cnt);
        }

        if (count > kMaxPdoEntries) return sdo_abort::kValueRangeExceeded;
        if (pos + static_cast<std::size_t>(count) * elem_sz != data.size()) {
            return sdo_abort::kDataTypeLengthMismatch;
        }

        // Preserve the dynamic object's established access (never promote a
        // fixed RO mapping; those were rejected above).
        std::map<uint8_t, OdAccess> old_access;
        for (const auto& [sub, existing] : obj->subs) old_access[sub] = existing.access;

        // Remove old subindices > 0 and write new ones (uint16_t loop prevents uint8_t wraparound!)
        for (auto it = obj->subs.begin(); it != obj->subs.end();) {
            if (it->first > 0U) it = obj->subs.erase(it);
            else ++it;
        }
        if (auto* sub0 = od_.find_entry(index, 0U)) {
            sub0->data.assign(1U, static_cast<uint8_t>(count));
        } else {
            const OdAccess acc = old_access.count(0U) ? old_access[0] : OdAccess::RW_PreOp;
            od_.add_u8(index, 0U, "Number of Entries", static_cast<uint8_t>(count), acc);
        }
        for (uint16_t i = 1; i <= count; ++i) {
            const auto it_acc = old_access.find(static_cast<uint8_t>(i));
            const OdAccess acc = (it_acc != old_access.end()) ? it_acc->second : OdAccess::RW_PreOp;
            if (is_assign) {
                const uint16_t v = proto::read_u16_le(data.data() + pos);
                od_.add_u16(index, static_cast<uint8_t>(i), "PDO Assign", v, acc);
            } else {
                const uint32_t v = proto::read_u32_le(data.data() + pos);
                od_.add_u32(index, static_cast<uint8_t>(i), "PDO Entry", v, acc);
            }
            pos += elem_sz;
        }
        return finalize();
    }

    // Generic Complete Access Download: two-pass atomic validation before mutating any subindex!
    std::size_t pos = 0;
    if (sub_index == 0U) {
        auto it0 = obj->subs.find(0U);
        if (it0 != obj->subs.end()) {
            const std::size_t wire_sz = (it0->second.data.size() == 1U) ? 2U : it0->second.data.size();
            if (pos + wire_sz > data.size()) return sdo_abort::kDataTypeTooLow;
            if (it0->second.access == OdAccess::RW_PreOp && !in_preop()) {
                return sdo_abort::kInvalidStateForAccess;
            }
            // A writable sub0 (e.g. a generic record's counter/control
            // subindex) must use the same validator as a single write.
            if (it0->second.access != OdAccess::RO && it0->second.on_write) {
                const uint32_t err =
                    it0->second.on_write(data.subspan(pos, it0->second.data.size()));
                if (err != 0U) return err;
            }
            pos += wire_sz;
        }
    }
    for (const auto& [sub, ent] : obj->subs) {
        if (sub == 0U) continue;
        if (pos + ent.data.size() > data.size()) return sdo_abort::kDataTypeTooLow;
        if (ent.access == OdAccess::RO) return sdo_abort::kReadOnlyObject;
        if (ent.access == OdAccess::RW_PreOp && !in_preop()) {
            return sdo_abort::kInvalidStateForAccess;
        }
        if (ent.on_write) {
            const uint32_t err = ent.on_write(data.subspan(pos, ent.data.size()));
            if (err != 0U) return err;
        }
        pos += ent.data.size();
    }
    if (pos != data.size()) return sdo_abort::kDataTypeLengthMismatch;

    std::optional<OdObject> object_backup;
    if (obj->validate) object_backup = *obj;

    // Commit validated values
    pos = 0;
    if (sub_index == 0U) {
        auto it0 = obj->subs.find(0U);
        if (it0 != obj->subs.end()) {
            const std::size_t wire_sz = (it0->second.data.size() == 1U) ? 2U : it0->second.data.size();
            if (it0->second.access != OdAccess::RO) {
                std::memcpy(it0->second.data.data(), data.data() + pos, it0->second.data.size());
            }
            pos += wire_sz;
        }
    }
    for (auto& [sub, ent] : obj->subs) {
        if (sub == 0U) continue;
        std::memcpy(ent.data.data(), data.data() + pos, ent.data.size());
        pos += ent.data.size();
    }
    if (obj->validate) {
        const uint32_t err = obj->validate(*obj);
        if (err != 0U) {
            *obj = std::move(*object_backup);
            return err;
        }
    }
    if (sub_index == 0U) {
        auto it0 = obj->subs.find(0U);
        if (it0 != obj->subs.end() && it0->second.access != OdAccess::RO) {
            od_.queue_commit_action(index, 0U, it0->second.data);
        }
    }
    for (auto& [sub, ent] : obj->subs) {
        if (sub == 0U) continue;
        od_.queue_commit_action(index, sub, ent.data);
    }
    return 0U;
}

void CoeEngine::handle_sdo_request(std::span<const uint8_t> sdo, const SendReplyFn& send_reply) {
    if (sdo.empty()) {
        seg_ = SegmentedState{};
        send_sdo_abort(0U, 0U, sdo_abort::kCommandSpecifierInvalid, send_reply);
        return;
    }
    const uint8_t cmd_byte = sdo[0];
    const uint8_t ccs = static_cast<uint8_t>((cmd_byte >> 5U) & 0x07U);

    // A new initiate/abort/unknown request starts a new transaction.  Discard
    // any old segmented session even when this new request turns out to be
    // malformed (too short, bad index...), otherwise a later stray segment
    // could commit a previously abandoned transfer.
    if (ccs != 0U && ccs != 3U) {
        seg_ = SegmentedState{};
    }

    // 1. Download Initiate Request (CCS = 1)
    if (ccs == 1U) {
        if (sdo.size() < 4U) {
            send_sdo_abort(0U, 0U, sdo_abort::kDataTypeTooLow, send_reply);
            return;
        }
        const uint16_t index = proto::read_u16_le(sdo.data() + 1);
        const uint8_t sub = sdo[3];
        const bool complete_access = (cmd_byte & 0x10U) != 0U;
        const bool expedited = (cmd_byte & 0x02U) != 0U;
        const bool size_ind = (cmd_byte & 0x01U) != 0U;
        const uint8_t n = static_cast<uint8_t>((cmd_byte >> 2U) & 0x03U);

        seg_.active = false;

        if (expedited) {
            if (sdo.size() != 8U) {
                send_sdo_abort(index, sub, sdo_abort::kDataTypeLengthMismatch, send_reply);
                return;
            }
            std::size_t payload_len = 4U;
            if (size_ind) {
                payload_len = static_cast<std::size_t>(4U - n);
            } else if (!complete_access) {
                if (const auto* ent = od_.find_entry(index, sub); ent && ent->data.size() <= 4U) {
                    payload_len = ent->data.size();
                }
            }
            std::optional<CoeObjectDict> ack_snapshot = od_;
            const uint32_t err = write_od_value(index, sub, complete_access, sdo.subspan(4U, payload_len));
            if (err != 0U) {
                send_sdo_abort(index, sub, err, send_reply);
                return;
            }
            std::vector<uint8_t> resp;
            resp.reserve(10);
            write_coe_header(resp, kCoeServiceSdoResp);
            resp.push_back(static_cast<uint8_t>(0x60U | (complete_access ? 0x10U : 0x00U)));  // SCS=3
            resp.push_back(static_cast<uint8_t>(index & 0xFFU));
            resp.push_back(static_cast<uint8_t>((index >> 8U) & 0xFFU));
            resp.push_back(sub);
            resp.insert(resp.end(), 4U, 0U);
            if (!send_reply(MailboxType::CoE, resp)) {
                od_ = std::move(*ack_snapshot);  // roll back data + deferred side effects
                return;
            }
            od_.flush_commit_actions();
            return;
        }

        // Normal (may be single-frame normal download OR segmented download)
        if (sdo.size() < 8U) {
            send_sdo_abort(index, sub, sdo_abort::kDataTypeTooLow, send_reply);
            return;
        }
        if (!od_.find_object(index)) {
            send_sdo_abort(index, sub, sdo_abort::kObjectNotExist, send_reply);
            return;
        }
        const uint32_t total_size = size_ind ? proto::read_u32_le(sdo.data() + 4) : 0U;
        if (size_ind && total_size > kMaxSegmentedSdoBytes) {
            send_sdo_abort(index, sub, sdo_abort::kDataTypeTooHigh, send_reply);
            return;
        }
        const auto inline_data = sdo.subspan(8U);
        if (size_ind && inline_data.size() > total_size) {
            send_sdo_abort(index, sub, sdo_abort::kDataTypeLengthMismatch, send_reply);
            return;
        }

        std::optional<SegmentedState> pending_seg;
        std::optional<CoeObjectDict> ack_snapshot;
        if (size_ind && inline_data.size() == total_size) {
            // Complete in initiate frame (ETG.1000.6 Normal Transfer when mailbox is large enough!)
            ack_snapshot = od_;
            const uint32_t err = write_od_value(index, sub, complete_access, inline_data);
            if (err != 0U) {
                send_sdo_abort(index, sub, err, send_reply);
                return;
            }
        } else {
            // Start Segmented Download.  Only install the session after the
            // initiate acknowledgement was actually queued.
            SegmentedState next;
            next.active = true;
            next.is_upload = false;
            next.complete_access = complete_access;
            next.has_size = size_ind;
            next.index = index;
            next.sub_index = sub;
            next.expected_toggle = 0U;
            next.total_size = total_size;
            next.buffer.assign(inline_data.begin(), inline_data.end());
            next.offset = next.buffer.size();
            pending_seg = std::move(next);
        }

        std::vector<uint8_t> resp;
        resp.reserve(10);
        write_coe_header(resp, kCoeServiceSdoResp);
        resp.push_back(static_cast<uint8_t>(0x60U | (complete_access ? 0x10U : 0x00U)));  // SCS=3
        resp.push_back(static_cast<uint8_t>(index & 0xFFU));
        resp.push_back(static_cast<uint8_t>((index >> 8U) & 0xFFU));
        resp.push_back(sub);
        resp.insert(resp.end(), 4U, 0U);
        if (!send_reply(MailboxType::CoE, resp)) {
            if (ack_snapshot) od_ = std::move(*ack_snapshot);
            return;
        }
        if (pending_seg) seg_ = std::move(*pending_seg);
        if (ack_snapshot) od_.flush_commit_actions();
        return;
    }

    // 2. Download Segment Request (CCS = 0)
    if (ccs == 0U) {
        if (!seg_.active || seg_.is_upload) {
            const uint16_t old_index = seg_.index;
            const uint8_t old_sub = seg_.sub_index;
            seg_ = SegmentedState{};  // wrong-direction/malformed segment kills the session
            send_sdo_abort(old_index, old_sub, sdo_abort::kCommandSpecifierInvalid, send_reply);
            return;
        }
        const uint8_t toggle = static_cast<uint8_t>((cmd_byte >> 4U) & 0x01U);
        const uint8_t n = static_cast<uint8_t>((cmd_byte >> 1U) & 0x07U);
        const bool is_last = (cmd_byte & 0x01U) != 0U;

        if (sdo.size() < 2U) {
            seg_.active = false;
            send_sdo_abort(seg_.index, seg_.sub_index,
                           sdo_abort::kDataTypeLengthMismatch, send_reply);
            return;
        }

        if (toggle != seg_.expected_toggle) {
            seg_.active = false;
            send_sdo_abort(seg_.index, seg_.sub_index, sdo_abort::kToggleBitNotAlternated, send_reply);
            return;
        }

        // CoE SDO segments are not limited to the seven CANopen data bytes:
        // the mailbox frame length determines how many bytes this segment
        // carries.  `n` is the unused-byte count in the minimum 7-byte data
        // field (a padded 8-byte SDO body) and is not meaningful for a larger
        // CoE segment.  Standard masters such as SOEM use this larger framing
        // (maxdata = mbx_l - 0x10 initially, then +7 per segment).
        const std::size_t wire_bytes = sdo.size() - 1U;
        std::size_t valid_bytes = wire_bytes;
        if (wire_bytes == 7U) {
            valid_bytes = 7U - std::min<std::size_t>(n, 7U);
        } else if (wire_bytes > 7U) {
            if (n != 0U) {
                seg_.active = false;
                send_sdo_abort(seg_.index, seg_.sub_index,
                               sdo_abort::kCommandSpecifierInvalid, send_reply);
                return;
            }
        } else if (!is_last) {
            // A non-final short segment has no place to advertise its length;
            // only a final short segment may omit the CANopen padding.
            seg_.active = false;
            send_sdo_abort(seg_.index, seg_.sub_index,
                           sdo_abort::kCommandSpecifierInvalid, send_reply);
            return;
        }
        if (!is_last && (valid_bytes == 0U || (wire_bytes == 7U && n != 0U))) {
            seg_.active = false;
            send_sdo_abort(seg_.index, seg_.sub_index,
                           sdo_abort::kCommandSpecifierInvalid, send_reply);
            return;
        }
        if (seg_.buffer.size() + valid_bytes > kMaxSegmentedSdoBytes) {
            seg_.active = false;
            send_sdo_abort(seg_.index, seg_.sub_index, sdo_abort::kDataTypeTooHigh, send_reply);
            return;
        }
        if (seg_.has_size && seg_.buffer.size() + valid_bytes > seg_.total_size) {
            seg_.active = false;
            send_sdo_abort(seg_.index, seg_.sub_index, sdo_abort::kDataTypeLengthMismatch, send_reply);
            return;
        }
        std::vector<uint8_t> candidate = seg_.buffer;
        candidate.insert(candidate.end(), sdo.begin() + 1,
                         sdo.begin() + 1 + static_cast<std::ptrdiff_t>(valid_bytes));

        std::optional<CoeObjectDict> od_snapshot;
        if (is_last) {
            if (seg_.has_size && candidate.size() != seg_.total_size) {
                seg_.active = false;
                send_sdo_abort(seg_.index, seg_.sub_index, sdo_abort::kDataTypeLengthMismatch, send_reply);
                return;
            }
            // The last segment commits the value before the acknowledgement
            // is queued (so a validation failure can still return an abort).
            // Snapshot the OD so a failed reply rolls back that commit and the
            // retried segment has no duplicate side effects.
            od_snapshot = od_;
            const uint32_t err = write_od_value(seg_.index, seg_.sub_index, seg_.complete_access, candidate);
            if (err != 0U) {
                seg_.active = false;
                send_sdo_abort(seg_.index, seg_.sub_index, err, send_reply);
                return;
            }
        }

        std::vector<uint8_t> resp;
        resp.reserve(10);
        write_coe_header(resp, kCoeServiceSdoResp);
        resp.push_back(static_cast<uint8_t>(0x20U | (static_cast<unsigned>(toggle) << 4U)));  // SCS=1, echo toggle
        resp.insert(resp.end(), 7U, 0U);
        // If the reply could not be queued, leave the session (and its toggle
        // expectation) untouched so the master can retry the same segment.
        if (!send_reply(MailboxType::CoE, resp)) {
            if (od_snapshot) od_ = std::move(*od_snapshot);
            return;
        }
        seg_.buffer = std::move(candidate);
        seg_.expected_toggle ^= 1U;
        if (is_last) seg_.active = false;
        if (od_snapshot) od_.flush_commit_actions();
        return;
    }

    // 3. Upload Initiate Request (CCS = 2)
    if (ccs == 2U) {
        if (sdo.size() < 4U) {
            send_sdo_abort(0U, 0U, sdo_abort::kDataTypeTooLow, send_reply);
            return;
        }
        const uint16_t index = proto::read_u16_le(sdo.data() + 1);
        const uint8_t sub = sdo[3];
        const bool complete_access = (cmd_byte & 0x10U) != 0U;

        seg_.active = false;
        std::vector<uint8_t> val;
        const uint32_t err = read_od_value(index, sub, complete_access, val);
        if (err != 0U) {
            send_sdo_abort(index, sub, err, send_reply);
            return;
        }

        // Expedited upload for 1..4 bytes.  A zero-length value cannot be
        // encoded with the 2-bit n field (n=4 would spill into the complete
        // access bit); it must use a normal upload with total size 0.
        if (val.size() >= 1U && val.size() <= 4U && !complete_access) {
            const uint8_t n = static_cast<uint8_t>(4U - val.size());
            std::vector<uint8_t> resp;
            resp.reserve(10);
            write_coe_header(resp, kCoeServiceSdoResp);
            // SCS=2 (0x40), n (bits 2..3), e=1 (0x02), s=1 (0x01)
            resp.push_back(static_cast<uint8_t>(0x43U | (static_cast<unsigned>(n) << 2U)));
            resp.push_back(static_cast<uint8_t>(index & 0xFFU));
            resp.push_back(static_cast<uint8_t>((index >> 8U) & 0xFFU));
            resp.push_back(sub);
            resp.insert(resp.end(), val.begin(), val.end());
            resp.insert(resp.end(), 4U - val.size(), 0U);
            send_reply(MailboxType::CoE, resp);
            return;
        }

        // Normal or Segmented Upload (SCS=2, e=0, s=1, 4-byte total size + first chunk up to live mailbox capacity)
        const uint16_t mbx_cap = effective_mailbox_bytes();
        if (mbx_cap < 16U) {
            send_sdo_abort(index, sub, sdo_abort::kGeneralError, send_reply);
            return;
        }
        const std::size_t max_first = static_cast<std::size_t>(mbx_cap - 16U);
        const std::size_t first_chunk = std::min(val.size(), max_first);

        std::vector<uint8_t> resp;
        resp.reserve(10U + first_chunk);
        write_coe_header(resp, kCoeServiceSdoResp);
        resp.push_back(static_cast<uint8_t>(0x41U | (complete_access ? 0x10U : 0x00U)));  // SCS=2, e=0, s=1
        resp.push_back(static_cast<uint8_t>(index & 0xFFU));
        resp.push_back(static_cast<uint8_t>((index >> 8U) & 0xFFU));
        resp.push_back(sub);
        const std::size_t sz_off = resp.size();
        resp.resize(sz_off + 4U);
        proto::write_u32_le(resp.data() + sz_off, static_cast<uint32_t>(val.size()));
        resp.insert(resp.end(), val.begin(), val.begin() + static_cast<std::ptrdiff_t>(first_chunk));

        if (!send_reply(MailboxType::CoE, resp)) return;
        if (first_chunk < val.size()) {
            // Install the upload session only after the normal response with
            // its first chunk was queued; a failed reply must not consume the
            // data before the master has seen it.
            seg_.active = true;
            seg_.is_upload = true;
            seg_.complete_access = complete_access;
            seg_.index = index;
            seg_.sub_index = sub;
            seg_.expected_toggle = 0U;
            seg_.total_size = static_cast<uint32_t>(val.size());
            seg_.offset = first_chunk;
            seg_.buffer = std::move(val);
        }
        return;
    }

    // 4. Upload Segment Request (CCS = 3)
    if (ccs == 3U) {
        if (!seg_.active || !seg_.is_upload) {
            const uint16_t old_index = seg_.index;
            const uint8_t old_sub = seg_.sub_index;
            seg_ = SegmentedState{};  // wrong-direction/malformed segment kills the session
            send_sdo_abort(old_index, old_sub, sdo_abort::kCommandSpecifierInvalid, send_reply);
            return;
        }
        const uint8_t toggle = static_cast<uint8_t>((cmd_byte >> 4U) & 0x01U);
        if (toggle != seg_.expected_toggle) {
            seg_.active = false;
            send_sdo_abort(seg_.index, seg_.sub_index, sdo_abort::kToggleBitNotAlternated, send_reply);
            return;
        }

        // CoE fits more than the seven classic CANopen bytes in a mailbox
        // frame.  The mailbox length determines the segment payload; `n` and
        // the 7-byte padding are only used for a short final segment.  SOEM
        // computes the received segment size from the mailbox length, so this
        // uses the same (larger) framing that standard masters expect.
        const uint16_t mbx_cap = effective_mailbox_bytes();
        if (mbx_cap < 16U) {
            seg_.active = false;
            send_sdo_abort(seg_.index, seg_.sub_index, sdo_abort::kGeneralError, send_reply);
            return;
        }
        const std::size_t max_seg = static_cast<std::size_t>(mbx_cap) - 9U;
        const std::size_t remaining = seg_.buffer.size() - seg_.offset;
        const std::size_t chunk = std::min(remaining, max_seg);
        const bool is_last = (seg_.offset + chunk >= seg_.buffer.size());
        const uint8_t n = (chunk < 7U) ? static_cast<uint8_t>(7U - chunk) : 0U;
        const std::size_t wire_data_len = std::max<std::size_t>(chunk, 7U);

        std::vector<uint8_t> resp;
        resp.reserve(3U + wire_data_len);
        write_coe_header(resp, kCoeServiceSdoResp);
        // SCS=0 (0x00), toggle (bit 4), n (bits 1..3), c (bit 0)
        const uint8_t seg_hdr = static_cast<uint8_t>(
            (static_cast<unsigned>(toggle) << 4U) |
            (static_cast<unsigned>(n) << 1U) |
            (is_last ? 0x01U : 0x00U));
        resp.push_back(seg_hdr);
        resp.insert(resp.end(),
                    seg_.buffer.begin() + static_cast<std::ptrdiff_t>(seg_.offset),
                    seg_.buffer.begin() + static_cast<std::ptrdiff_t>(seg_.offset + chunk));
        if (chunk < 7U) {
            resp.insert(resp.end(), 7U - chunk, 0U);
        }

        // Same rule as downloads: only consume the segment (offset/toggle/
        // completion) after the reply has actually been queued.
        if (!send_reply(MailboxType::CoE, resp)) return;
        seg_.offset += chunk;
        seg_.expected_toggle ^= 1U;
        if (is_last) {
            seg_.active = false;
        }
        return;
    }

    // 5. Client Abort (CCS = 4)
    if (ccs == 4U) {
        seg_.active = false;
        return;
    }

    seg_.active = false;
    send_sdo_abort(0U, 0U, sdo_abort::kCommandSpecifierInvalid, send_reply);
}

void CoeEngine::handle_sdo_info(std::span<const uint8_t> info, const SendReplyFn& send_reply) {
    auto send_info_error = [&](uint32_t abort_code) -> bool {
        std::vector<uint8_t> resp;
        resp.reserve(10U);
        write_coe_header(resp, kCoeServiceSdoInfo);
        resp.push_back(kSdoInfoErrorResp);
        resp.push_back(0U);
        resp.push_back(0U);
        resp.push_back(0U);
        const std::size_t off = resp.size();
        resp.resize(off + 4U);
        proto::write_u32_le(resp.data() + off, abort_code);
        return send_reply(MailboxType::CoE, resp);
    };

    auto tx_budget = [&]() -> std::pair<std::size_t, std::size_t> {
        if (tx_budget_provider_) return tx_budget_provider_();
        return {EscCore::kMaxMailboxTxQueue, EscCore::kMaxMailboxTxQueueBytes};
    };

    // SDO Info header: OpCode (1B), Incomplete/Reserved (1B), FragmentsLeft (2B)
    if (info.size() < 4U) {
        send_info_error(sdo_abort::kCommandSpecifierInvalid);
        return;
    }
    const uint8_t opcode = static_cast<uint8_t>(info[0] & 0x7FU);

    if (opcode == kSdoInfoGetOdListReq) {
        if (info.size() < 6U) {
            send_info_error(sdo_abort::kCommandSpecifierInvalid);
            return;
        }
        const uint16_t list_type = proto::read_u16_le(info.data() + 4);
        if (list_type > 3U) {
            // Types 4..5 (stored for replacement / startup parameters) are
            // not modeled by Phase 1.  Returning an empty success list would
            // falsely tell a master the device has no such objects.
            send_info_error(sdo_abort::kValueRangeExceeded);
            return;
        }
        if (list_type == 0U) {
            // ListType 0 is NOT an index list: it is an echoed ListType word
            // followed by five 16-bit object counts (List 1..5).
            if (effective_mailbox_bytes() < 24U) {
                send_info_error(sdo_abort::kDataTypeTooHigh);
                return;
            }
            uint16_t rx_cnt = 0;
            uint16_t tx_cnt = 0;
            for (const auto& [idx, obj] : od_.objects()) {
                (void)idx;
                bool rx_m = false;
                bool tx_m = false;
                for (const auto& [s, e] : obj.subs) {
                    (void)s;
                    if (e.rx_pdo_mappable) rx_m = true;
                    if (e.tx_pdo_mappable) tx_m = true;
                }
                if (rx_m) ++rx_cnt;
                if (tx_m) ++tx_cnt;
            }
            const std::size_t total = od_.objects().size();
            std::vector<uint8_t> resp;
            write_coe_header(resp, kCoeServiceSdoInfo);
            resp.push_back(kSdoInfoGetOdListResp);
            resp.push_back(0U);
            resp.push_back(0U);
            resp.push_back(0U);
            const std::size_t off = resp.size();
            resp.resize(off + 12U, 0U);
            proto::write_u16_le(resp.data() + off + 0, 0U);
            proto::write_u16_le(resp.data() + off + 2, static_cast<uint16_t>(std::min<std::size_t>(total, 0xFFFFU)));
            proto::write_u16_le(resp.data() + off + 4, rx_cnt);
            proto::write_u16_le(resp.data() + off + 6, tx_cnt);
            send_reply(MailboxType::CoE, resp);
            return;
        }

        std::vector<uint16_t> indices;
        for (const auto& [idx, obj] : od_.objects()) {
            bool include = (list_type == 1U);
            if (list_type == 2U) {
                for (const auto& [s, e] : obj.subs) {
                    (void)s;
                    if (e.rx_pdo_mappable) include = true;
                }
            } else if (list_type == 3U) {
                for (const auto& [s, e] : obj.subs) {
                    (void)s;
                    if (e.tx_pdo_mappable) include = true;
                }
            }
            if (include) indices.push_back(idx);
        }

        // Fragment across mailbox messages using live SM1 size (6 mbx + 2 coe
        // + 4 info + 2 listType = 14B).  Continuation fragments do not carry
        // the list type; using the first-fragment capacity uniformly keeps the
        // calculation simple and always fits.
        const uint16_t mbx_cap = effective_mailbox_bytes();
        if (mbx_cap < 16U) {
            send_info_error(sdo_abort::kDataTypeTooHigh);
            return;
        }
        const std::size_t max_body = static_cast<std::size_t>(mbx_cap - 14U);
        const std::size_t max_per_frag = std::max<std::size_t>(1U, max_body / 2U);
        const std::size_t total_frags = std::max<std::size_t>(
            1U, (indices.size() + max_per_frag - 1U) / max_per_frag);

        std::size_t total_wire_bytes = 0U;
        for (std::size_t f = 0; f < total_frags; ++f) {
            const std::size_t start = f * max_per_frag;
            const std::size_t end = std::min(indices.size(), start + max_per_frag);
            total_wire_bytes += kMailboxHeaderSize + 6U + (f == 0U ? 2U : 0U) +
                                (end - start) * 2U;
        }
        const auto [free_slots, free_bytes] = tx_budget();
        if (total_frags > free_slots || total_wire_bytes > free_bytes) {
            send_info_error(sdo_abort::kDataTypeTooHigh);
            return;
        }

        for (std::size_t f = 0; f < total_frags; ++f) {
            const std::size_t start = f * max_per_frag;
            const std::size_t end = std::min(indices.size(), start + max_per_frag);
            const uint16_t frags_left = static_cast<uint16_t>(total_frags - 1U - f);

            std::vector<uint8_t> resp;
            write_coe_header(resp, kCoeServiceSdoInfo);
            resp.push_back(static_cast<uint8_t>(kSdoInfoGetOdListResp | (frags_left > 0 ? 0x80U : 0x00U)));
            resp.push_back(0U);
            resp.push_back(static_cast<uint8_t>(frags_left & 0xFFU));
            resp.push_back(static_cast<uint8_t>((frags_left >> 8U) & 0xFFU));
            if (f == 0U) {
                resp.push_back(static_cast<uint8_t>(list_type & 0xFFU));
                resp.push_back(static_cast<uint8_t>((list_type >> 8U) & 0xFFU));
            }
            for (std::size_t i = start; i < end; ++i) {
                resp.push_back(static_cast<uint8_t>(indices[i] & 0xFFU));
                resp.push_back(static_cast<uint8_t>((indices[i] >> 8U) & 0xFFU));
            }
            if (!send_reply(MailboxType::CoE, resp)) return;
        }
        return;
    }

    if (opcode == kSdoInfoGetObjDescReq) {
        if (info.size() < 6U) {
            send_info_error(sdo_abort::kCommandSpecifierInvalid);
            return;
        }
        const uint16_t index = proto::read_u16_le(info.data() + 4);
        const auto* obj = od_.find_object(index);
        if (!obj) {
            send_info_error(sdo_abort::kObjectNotExist);
            return;
        }
        uint8_t max_sub = 0;
        if (!obj->subs.empty()) max_sub = obj->subs.rbegin()->first;

        // Fixed part: Index(2) DataType(2) MaxSub(1) ObjectCode(1).
        std::vector<uint8_t> fixed;
        fixed.reserve(6U);
        fixed.push_back(static_cast<uint8_t>(obj->index & 0xFFU));
        fixed.push_back(static_cast<uint8_t>((obj->index >> 8U) & 0xFFU));
        fixed.push_back(static_cast<uint8_t>(obj->data_type & 0xFFU));
        fixed.push_back(static_cast<uint8_t>((obj->data_type >> 8U) & 0xFFU));
        fixed.push_back(max_sub);
        fixed.push_back(obj->object_code);

        const uint16_t mbx_cap = effective_mailbox_bytes();
        if (mbx_cap < kMailboxHeaderSize + 2U + 4U + 6U) {
            send_info_error(sdo_abort::kDataTypeTooHigh);
            return;
        }
        const std::size_t per_frag = static_cast<std::size_t>(mbx_cap) -
                                     kMailboxHeaderSize - 2U - 4U - 6U;
        if (!obj->name.empty() && per_frag == 0U) {
            send_info_error(sdo_abort::kDataTypeTooHigh);
            return;
        }
        const std::size_t total_frags = obj->name.empty()
                                            ? 1U
                                            : (obj->name.size() + per_frag - 1U) / per_frag;
        std::size_t total_wire_bytes = 0U;
        for (std::size_t f = 0; f < total_frags; ++f) {
            const std::size_t start = f * per_frag;
            const std::size_t end = std::min(obj->name.size(), start + per_frag);
            total_wire_bytes += kMailboxHeaderSize + 2U + 4U + 6U + (end - start);
        }
        const auto [free_slots, free_bytes] = tx_budget();
        if (total_frags > free_slots || total_wire_bytes > free_bytes) {
            send_info_error(sdo_abort::kDataTypeTooHigh);
            return;
        }
        for (std::size_t f = 0; f < total_frags; ++f) {
            const std::size_t start = f * per_frag;
            const std::size_t end = obj->name.empty()
                                        ? 0U
                                        : std::min(obj->name.size(), start + per_frag);
            const uint16_t frags_left = static_cast<uint16_t>(total_frags - 1U - f);
            std::vector<uint8_t> resp;
            write_coe_header(resp, kCoeServiceSdoInfo);
            resp.push_back(static_cast<uint8_t>(kSdoInfoGetObjDescResp | (frags_left > 0 ? 0x80U : 0x00U)));
            resp.push_back(0U);
            resp.push_back(static_cast<uint8_t>(frags_left & 0xFFU));
            resp.push_back(static_cast<uint8_t>((frags_left >> 8U) & 0xFFU));
            // Every fragment repeats the fixed object description header and
            // carries the next Name slice.  This is what the SDO Info
            // fragmentation format expects (fragments_left orders them).
            resp.insert(resp.end(), fixed.begin(), fixed.end());
            resp.insert(resp.end(), obj->name.begin() + static_cast<std::ptrdiff_t>(start),
                        obj->name.begin() + static_cast<std::ptrdiff_t>(end));
            if (!send_reply(MailboxType::CoE, resp)) return;
        }
        return;
    }

    if (opcode == kSdoInfoGetEntDescReq) {
        if (info.size() < 8U) {
            send_info_error(sdo_abort::kCommandSpecifierInvalid);
            return;
        }
        const uint16_t index = proto::read_u16_le(info.data() + 4);
        const uint8_t sub = info[6];
        const auto* ent = od_.find_entry(index, sub);
        if (!ent) {
            send_info_error(sdo_abort::kSubIndexNotExist);
            return;
        }
        uint16_t obj_access = static_cast<uint16_t>(ent->access);
        if (ent->rx_pdo_mappable) obj_access = static_cast<uint16_t>(obj_access | 0x0040U);
        if (ent->tx_pdo_mappable) obj_access = static_cast<uint16_t>(obj_access | 0x0080U);

        // Fixed part: Index(2) Sub(1) ValueInfo(1) DataType(2) BitLen(2) Access(2).
        std::vector<uint8_t> fixed;
        fixed.reserve(10U);
        fixed.push_back(static_cast<uint8_t>(index & 0xFFU));
        fixed.push_back(static_cast<uint8_t>((index >> 8U) & 0xFFU));
        fixed.push_back(sub);
        fixed.push_back(0U);  // ValueInfo
        fixed.push_back(static_cast<uint8_t>(ent->data_type & 0xFFU));
        fixed.push_back(static_cast<uint8_t>((ent->data_type >> 8U) & 0xFFU));
        fixed.push_back(static_cast<uint8_t>(ent->bit_length & 0xFFU));
        fixed.push_back(static_cast<uint8_t>((ent->bit_length >> 8U) & 0xFFU));
        fixed.push_back(static_cast<uint8_t>(obj_access & 0xFFU));
        fixed.push_back(static_cast<uint8_t>((obj_access >> 8U) & 0xFFU));

        const uint16_t mbx_cap = effective_mailbox_bytes();
        if (mbx_cap < kMailboxHeaderSize + 2U + 4U + 10U) {
            send_info_error(sdo_abort::kDataTypeTooHigh);
            return;
        }
        const std::size_t per_frag = static_cast<std::size_t>(mbx_cap) -
                                     kMailboxHeaderSize - 2U - 4U - 10U;
        if (!ent->name.empty() && per_frag == 0U) {
            send_info_error(sdo_abort::kDataTypeTooHigh);
            return;
        }
        const std::size_t total_frags = ent->name.empty()
                                            ? 1U
                                            : (ent->name.size() + per_frag - 1U) / per_frag;
        std::size_t total_wire_bytes = 0U;
        for (std::size_t f = 0; f < total_frags; ++f) {
            const std::size_t start = f * per_frag;
            const std::size_t end = std::min(ent->name.size(), start + per_frag);
            total_wire_bytes += kMailboxHeaderSize + 2U + 4U + 10U + (end - start);
        }
        const auto [free_slots, free_bytes] = tx_budget();
        if (total_frags > free_slots || total_wire_bytes > free_bytes) {
            send_info_error(sdo_abort::kDataTypeTooHigh);
            return;
        }
        for (std::size_t f = 0; f < total_frags; ++f) {
            const std::size_t start = f * per_frag;
            const std::size_t end = ent->name.empty()
                                        ? 0U
                                        : std::min(ent->name.size(), start + per_frag);
            const uint16_t frags_left = static_cast<uint16_t>(total_frags - 1U - f);
            std::vector<uint8_t> resp;
            write_coe_header(resp, kCoeServiceSdoInfo);
            resp.push_back(static_cast<uint8_t>(kSdoInfoGetEntDescResp | (frags_left > 0 ? 0x80U : 0x00U)));
            resp.push_back(0U);
            resp.push_back(static_cast<uint8_t>(frags_left & 0xFFU));
            resp.push_back(static_cast<uint8_t>((frags_left >> 8U) & 0xFFU));
            resp.insert(resp.end(), fixed.begin(), fixed.end());
            resp.insert(resp.end(), ent->name.begin() + static_cast<std::ptrdiff_t>(start),
                        ent->name.begin() + static_cast<std::ptrdiff_t>(end));
            if (!send_reply(MailboxType::CoE, resp)) return;
        }
        return;
    }

    send_info_error(sdo_abort::kCommandSpecifierInvalid);
}

}  // namespace simucat::sim
