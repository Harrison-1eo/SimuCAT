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

bool is_pdo_assign_or_map(uint16_t index) noexcept {
    return index == 0x1C12U || index == 0x1C13U ||
           (index >= 0x1600U && index <= 0x17FFU) ||
           (index >= 0x1A00U && index <= 0x1BFFU);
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
                      pdo_access(obj.index, esi_access_to_od(obj.access, {})), bytes,
                      contains_mapping(obj.pdo_mapping, 'R'),
                      contains_mapping(obj.pdo_mapping, 'T'));
            continue;
        }

        for (const auto& sub : obj.sub_items) {
            const uint16_t type = esi_type_to_coe(sub.type, sub.bit_size);
            const auto bytes = esi_default_bytes(sub.bit_size, type, sub.default_data);
            add_entry(obj.index, sub.sub_idx, sub.name, type,
                      static_cast<uint16_t>(std::min<uint32_t>(sub.bit_size, 0xFFFFU)),
                      pdo_access(obj.index,
                                 esi_access_to_od(sub.access.empty() ? obj.access : sub.access,
                                                  sub.access_restriction)),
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
    auto& obj = ensure_object(index, name, (sub_index == 0) ? 7U : 9U, data_type);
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
    auto [it, inserted] = obj.subs.insert_or_assign(sub_index, std::move(ent));
    return it->second;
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
    if (auto* e = find_entry(idx, sub); e && !e->data.empty()) e->data[0] = val;
}

void CoeObjectDict::set_i8(uint16_t idx, uint8_t sub, int8_t val) {
    set_u8(idx, sub, static_cast<uint8_t>(val));
}

void CoeObjectDict::set_u16(uint16_t idx, uint8_t sub, uint16_t val) {
    if (auto* e = find_entry(idx, sub); e && e->data.size() >= 2U) proto::write_u16_le(e->data.data(), val);
}

void CoeObjectDict::set_i16(uint16_t idx, uint8_t sub, int16_t val) {
    set_u16(idx, sub, static_cast<uint16_t>(val));
}

void CoeObjectDict::set_u32(uint16_t idx, uint8_t sub, uint32_t val) {
    if (auto* e = find_entry(idx, sub); e && e->data.size() >= 4U) proto::write_u32_le(e->data.data(), val);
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

void CoeObjectDict::unpack_rx_pdo(std::span<const uint8_t> sm2_buf) {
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
                    // 6060h is intentionally allowed to reach the device cycle
                    // so an unsupported PDO mode request can produce a visible
                    // fault (the manual says PDO mode changes may be ignored;
                    // our fail-closed policy is stronger).  All other write
                    // validators run for byte- and bit-level mappings alike.
                    const bool accepted = (m.index == 0x6060U) || !ent->on_write ||
                                          ent->on_write(candidate) == 0U;
                    if (accepted) ent->data = std::move(candidate);
                }
            }
        }
        bit_off += m.bit_len;
    }
}

void CoeObjectDict::pack_tx_pdo(std::span<uint8_t> sm3_buf) const {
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
        send_sdo_abort(0U, 0U, sdo_abort::kDataTypeTooLow, send_reply);
        return;
    }
    const uint16_t coe_hdr = proto::read_u16_le(payload.data());
    const uint8_t service = static_cast<uint8_t>((coe_hdr >> 12U) & 0x0FU);
    const auto body = payload.subspan(2U);

    if (service == kCoeServiceSdoReq) {
        handle_sdo_request(body, send_reply);
    } else if (service == kCoeServiceSdoInfo) {
        handle_sdo_info(body, send_reply);
    } else {
        // Do not leave an unknown CoE service silent; the master would only
        // time out.  Return a standard SDO Abort command-specifier error.
        send_sdo_abort(0U, 0U, sdo_abort::kCommandSpecifierInvalid, send_reply);
    }
}

void CoeEngine::reset_sdo_session() noexcept {
    seg_ = SegmentedState{};
}

void CoeEngine::send_sdo_abort(uint16_t index, uint8_t sub_index, uint32_t abort_code, const SendReplyFn& send_reply) {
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
    send_reply(MailboxType::CoE, resp);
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
        const uint32_t error = od_.validate_pdo_configuration(false);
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
            // Allow creating dynamic PDO Assign / PDO Map subindices ONLY in PreOp
            if (is_pdo_assign_or_map(index) && sub_index > 0U && sub_index <= kMaxPdoEntries) {
                if (is_preop_ && !is_preop_()) {
                    return sdo_abort::kInvalidStateForAccess;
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
        if (ent->access == OdAccess::RW_PreOp && is_preop_ && !is_preop_()) {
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
        std::memcpy(ent->data.data(), data.data(), data.size());
        if (pdo_write) {
            return finalize();
        }
        return 0U;
    }

    // Complete Access Download (e.g. SOEM writing 0x1C12 / 0x1C13 / 0x1600 / 0x1A00)
    if (sub_index > 1U) return sdo_abort::kSubIndexNotExist;

    if (is_pdo_assign_or_map(index)) {
        if (is_preop_ && !is_preop_()) {
            return sdo_abort::kInvalidStateForAccess;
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

        // Remove old subindices > 0 and write new ones (uint16_t loop prevents uint8_t wraparound!)
        for (auto it = obj->subs.begin(); it != obj->subs.end();) {
            if (it->first > 0U) it = obj->subs.erase(it);
            else ++it;
        }
        if (auto* sub0 = od_.find_entry(index, 0U)) {
            sub0->data.assign(1U, static_cast<uint8_t>(count));
        } else {
            od_.add_u8(index, 0U, "Number of Entries", static_cast<uint8_t>(count), OdAccess::RW_PreOp);
        }
        for (uint16_t i = 1; i <= count; ++i) {
            if (is_assign) {
                const uint16_t v = proto::read_u16_le(data.data() + pos);
                od_.add_u16(index, static_cast<uint8_t>(i), "PDO Assign", v, OdAccess::RW_PreOp);
            } else {
                const uint32_t v = proto::read_u32_le(data.data() + pos);
                od_.add_u32(index, static_cast<uint8_t>(i), "PDO Entry", v, OdAccess::RW_PreOp);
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
            if (it0->second.access == OdAccess::RW_PreOp && is_preop_ && !is_preop_()) {
                return sdo_abort::kInvalidStateForAccess;
            }
            pos += wire_sz;
        }
    }
    for (const auto& [sub, ent] : obj->subs) {
        if (sub == 0U) continue;
        if (pos + ent.data.size() > data.size()) return sdo_abort::kDataTypeTooLow;
        if (ent.access == OdAccess::RO) return sdo_abort::kReadOnlyObject;
        if (ent.access == OdAccess::RW_PreOp && is_preop_ && !is_preop_()) {
            return sdo_abort::kInvalidStateForAccess;
        }
        if (ent.on_write) {
            const uint32_t err = ent.on_write(data.subspan(pos, ent.data.size()));
            if (err != 0U) return err;
        }
        pos += ent.data.size();
    }
    if (pos != data.size()) return sdo_abort::kDataTypeLengthMismatch;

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
    return 0U;
}

void CoeEngine::handle_sdo_request(std::span<const uint8_t> sdo, const SendReplyFn& send_reply) {
    if (sdo.empty()) {
        send_sdo_abort(0U, 0U, sdo_abort::kCommandSpecifierInvalid, send_reply);
        return;
    }
    const uint8_t cmd_byte = sdo[0];
    const uint8_t ccs = static_cast<uint8_t>((cmd_byte >> 5U) & 0x07U);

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
            send_reply(MailboxType::CoE, resp);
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

        if (size_ind && inline_data.size() == total_size) {
            // Complete in initiate frame (ETG.1000.6 Normal Transfer when mailbox is large enough!)
            const uint32_t err = write_od_value(index, sub, complete_access, inline_data);
            if (err != 0U) {
                send_sdo_abort(index, sub, err, send_reply);
                return;
            }
        } else {
            // Start Segmented Download
            seg_.active = true;
            seg_.is_upload = false;
            seg_.complete_access = complete_access;
            seg_.has_size = size_ind;
            seg_.index = index;
            seg_.sub_index = sub;
            seg_.expected_toggle = 0U;
            seg_.total_size = total_size;
            seg_.buffer.assign(inline_data.begin(), inline_data.end());
            seg_.offset = seg_.buffer.size();
        }

        std::vector<uint8_t> resp;
        resp.reserve(10);
        write_coe_header(resp, kCoeServiceSdoResp);
        resp.push_back(static_cast<uint8_t>(0x60U | (complete_access ? 0x10U : 0x00U)));  // SCS=3
        resp.push_back(static_cast<uint8_t>(index & 0xFFU));
        resp.push_back(static_cast<uint8_t>((index >> 8U) & 0xFFU));
        resp.push_back(sub);
        resp.insert(resp.end(), 4U, 0U);
        send_reply(MailboxType::CoE, resp);
        return;
    }

    // 2. Download Segment Request (CCS = 0)
    if (ccs == 0U) {
        if (!seg_.active || seg_.is_upload) {
            send_sdo_abort(seg_.index, seg_.sub_index, sdo_abort::kCommandSpecifierInvalid, send_reply);
            return;
        }
        const uint8_t toggle = static_cast<uint8_t>((cmd_byte >> 4U) & 0x01U);
        const uint8_t n = static_cast<uint8_t>((cmd_byte >> 1U) & 0x07U);
        const bool is_last = (cmd_byte & 0x01U) != 0U;

        if (sdo.size() != 8U) {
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

        // n indicates unused bytes in the fixed 7-byte SDO segment data field.
        const std::size_t valid_bytes = 7U - n;
        if (!is_last && valid_bytes != 7U) {
            seg_.active = false;
            send_sdo_abort(seg_.index, seg_.sub_index, sdo_abort::kCommandSpecifierInvalid, send_reply);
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
        seg_.buffer.insert(seg_.buffer.end(), sdo.begin() + 1, sdo.begin() + 1 + static_cast<std::ptrdiff_t>(valid_bytes));
        seg_.expected_toggle ^= 1U;

        if (is_last) {
            seg_.active = false;
            if (seg_.has_size && seg_.buffer.size() != seg_.total_size) {
                send_sdo_abort(seg_.index, seg_.sub_index, sdo_abort::kDataTypeLengthMismatch, send_reply);
                return;
            }
            const uint32_t err = write_od_value(seg_.index, seg_.sub_index, seg_.complete_access, seg_.buffer);
            if (err != 0U) {
                send_sdo_abort(seg_.index, seg_.sub_index, err, send_reply);
                return;
            }
        }

        std::vector<uint8_t> resp;
        resp.reserve(10);
        write_coe_header(resp, kCoeServiceSdoResp);
        resp.push_back(static_cast<uint8_t>(0x20U | (static_cast<unsigned>(toggle) << 4U)));  // SCS=1, echo toggle
        resp.insert(resp.end(), 7U, 0U);
        send_reply(MailboxType::CoE, resp);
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

        // Expedited upload for <= 4 bytes (unless Complete Access forces normal when > 4)
        if (val.size() <= 4U && !complete_access) {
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

        if (first_chunk < val.size()) {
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

        send_reply(MailboxType::CoE, resp);
        return;
    }

    // 4. Upload Segment Request (CCS = 3)
    if (ccs == 3U) {
        if (!seg_.active || !seg_.is_upload) {
            send_sdo_abort(seg_.index, seg_.sub_index, sdo_abort::kCommandSpecifierInvalid, send_reply);
            return;
        }
        const uint8_t toggle = static_cast<uint8_t>((cmd_byte >> 4U) & 0x01U);
        if (toggle != seg_.expected_toggle) {
            seg_.active = false;
            send_sdo_abort(seg_.index, seg_.sub_index, sdo_abort::kToggleBitNotAlternated, send_reply);
            return;
        }

        // CiA 301 / ETG.1000.6 SDO segment data field is always exactly seven
        // bytes; n is the number (0..7) of unused bytes in the final segment.
        // A mailbox larger than 16 bytes must not enlarge the SDO segment.
        const std::size_t max_seg = 7U;
        if (effective_mailbox_bytes() < 16U) {
            seg_.active = false;
            send_sdo_abort(seg_.index, seg_.sub_index, sdo_abort::kGeneralError, send_reply);
            return;
        }
        const std::size_t remaining = seg_.buffer.size() - seg_.offset;
        const std::size_t chunk = std::min(remaining, max_seg);
        const bool is_last = (seg_.offset + chunk >= seg_.buffer.size());

        const std::size_t wire_data_len = 7U;
        const uint8_t n = (chunk < 7U) ? static_cast<uint8_t>(7U - chunk) : 0U;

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

        seg_.offset += chunk;
        seg_.expected_toggle ^= 1U;
        if (is_last) {
            seg_.active = false;
        }

        send_reply(MailboxType::CoE, resp);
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
    // SDO Info header: OpCode (1B), Incomplete/Reserved (1B), FragmentsLeft (2B)
    if (info.size() < 4U) {
        std::vector<uint8_t> resp;
        write_coe_header(resp, kCoeServiceSdoInfo);
        resp.push_back(kSdoInfoErrorResp);
        resp.push_back(0U);
        resp.push_back(0U);
        resp.push_back(0U);
        const std::size_t off = resp.size();
        resp.resize(off + 4U);
        proto::write_u32_le(resp.data() + off, sdo_abort::kCommandSpecifierInvalid);
        send_reply(MailboxType::CoE, resp);
        return;
    }
    const uint8_t opcode = static_cast<uint8_t>(info[0] & 0x7FU);

    auto send_info_error = [&](uint32_t abort_code) {
        std::vector<uint8_t> resp;
        write_coe_header(resp, kCoeServiceSdoInfo);
        resp.push_back(kSdoInfoErrorResp);
        resp.push_back(0U);
        resp.push_back(0U);
        resp.push_back(0U);
        const std::size_t off = resp.size();
        resp.resize(off + 4U);
        proto::write_u32_le(resp.data() + off, abort_code);
        send_reply(MailboxType::CoE, resp);
    };

    if (opcode == kSdoInfoGetOdListReq && info.size() >= 6U) {
        const uint16_t list_type = proto::read_u16_le(info.data() + 4);
        if (list_type > 3U) {
            // Types 4..7 require semantics (storage/manufacturer/profile
            // filters) not modeled by Phase 1.  Returning an empty success
            // list would falsely tell a master the device has no objects.
            send_info_error(sdo_abort::kValueRangeExceeded);
            return;
        }
        std::vector<uint16_t> indices;
        if (list_type == 0U) {
            // ETG.1000.6: the first 16-bit word after FragmentsLeft is the
            // echoed ListType (Wireshark: "Info List Type: 0x0000"), followed
            // by the five uint16 lengths (List 1..5).  SOEM's OD-list reader
            // likewise skips one 16-bit word (offset=1 in ethercatcoe.c).
            // The complete reply is 24 bytes including the 6-byte mailbox
            // header; a smaller SM1 must get a diagnosable Info Error rather
            // than a silently dropped response.
            if (effective_mailbox_bytes() < 24U) {
                send_info_error(sdo_abort::kDataTypeTooHigh);
                return;
            }
            uint16_t rx_cnt = 0;
            uint16_t tx_cnt = 0;
            for (const auto& [idx, obj] : od_.objects()) {
                bool rx_m = false;
                bool tx_m = false;
                for (const auto& [s, e] : obj.subs) {
                    if (e.rx_pdo_mappable) rx_m = true;
                    if (e.tx_pdo_mappable) tx_m = true;
                }
                if (rx_m) ++rx_cnt;
                if (tx_m) ++tx_cnt;
            }
            std::vector<uint8_t> resp;
            write_coe_header(resp, kCoeServiceSdoInfo);
            resp.push_back(kSdoInfoGetOdListResp);
            resp.push_back(0U);
            resp.push_back(0U);
            resp.push_back(0U);
            const std::size_t off = resp.size();
            resp.resize(off + 12U, 0U);
            proto::write_u16_le(resp.data() + off + 0, 0U);
            proto::write_u16_le(resp.data() + off + 2, static_cast<uint16_t>(od_.objects().size()));
            proto::write_u16_le(resp.data() + off + 4, rx_cnt);
            proto::write_u16_le(resp.data() + off + 6, tx_cnt);
            send_reply(MailboxType::CoE, resp);
            return;
        }
        for (const auto& [idx, obj] : od_.objects()) {
            bool include = (list_type == 1U);
            if (list_type == 2U) {
                for (const auto& [s, e] : obj.subs) if (e.rx_pdo_mappable) include = true;
            } else if (list_type == 3U) {
                for (const auto& [s, e] : obj.subs) if (e.tx_pdo_mappable) include = true;
            }
            if (include) indices.push_back(idx);
        }

        // Fragment across mailbox messages using live SM1 size (6 mbx + 2 coe + 4 info + 2 listType = 14B)
        const uint16_t mbx_cap = effective_mailbox_bytes();
        if (mbx_cap < 16U) {
            send_info_error(sdo_abort::kDataTypeTooHigh);
            return;
        }
        const std::size_t max_body = static_cast<std::size_t>(mbx_cap - 14U);
        const std::size_t max_per_frag = std::max<std::size_t>(1U, max_body / 2U);
        const std::size_t total_frags = std::max<std::size_t>(1U, (indices.size() + max_per_frag - 1U) / max_per_frag);

        // Do not start an ODList response unless every fragment fits in the
        // bounded mailbox TX queue.  Partially queued lists followed by a
        // dropped fragment leave the master with a silently truncated list.
        std::size_t total_wire_bytes = 0U;
        for (std::size_t f = 0; f < total_frags; ++f) {
            const std::size_t count = std::min(indices.size(), (f + 1U) * max_per_frag) -
                                      f * max_per_frag;
            total_wire_bytes += 6U + 6U + (f == 0U ? 2U : 0U) + count * 2U;
        }
        std::size_t free_slots = EscCore::kMaxMailboxTxQueue;
        std::size_t free_bytes = EscCore::kMaxMailboxTxQueueBytes;
        if (tx_budget_provider_) {
            const auto budget = tx_budget_provider_();
            free_slots = budget.first;
            free_bytes = budget.second;
        }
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
            send_reply(MailboxType::CoE, resp);
        }
        return;
    }

    if (opcode == kSdoInfoGetObjDescReq && info.size() >= 6U) {
        const uint16_t index = proto::read_u16_le(info.data() + 4);
        const auto* obj = od_.find_object(index);
        if (!obj) {
            send_info_error(sdo_abort::kObjectNotExist);
            return;
        }
        uint8_t max_sub = 0;
        if (!obj->subs.empty()) max_sub = obj->subs.rbegin()->first;

        std::vector<uint8_t> resp;
        write_coe_header(resp, kCoeServiceSdoInfo);
        resp.push_back(kSdoInfoGetObjDescResp);
        resp.push_back(0U);
        resp.push_back(0U);
        resp.push_back(0U);
        const std::size_t off = resp.size();
        resp.resize(off + 6U, 0U);
        proto::write_u16_le(resp.data() + off + 0, obj->index);
        proto::write_u16_le(resp.data() + off + 2, obj->data_type);
        resp[off + 4] = max_sub;
        resp[off + 5] = obj->object_code;
        const uint16_t mbx_cap = effective_mailbox_bytes();
        const std::size_t max_name = (mbx_cap > kMailboxHeaderSize + resp.size())
                                         ? (mbx_cap - kMailboxHeaderSize - resp.size())
                                         : 0U;
        if (obj->name.size() > max_name) {
            send_info_error(sdo_abort::kDataTypeTooHigh);
            return;
        }
        const std::size_t name_len = obj->name.size();
        resp.insert(resp.end(), obj->name.begin(), obj->name.begin() + static_cast<std::ptrdiff_t>(name_len));
        send_reply(MailboxType::CoE, resp);
        return;
    }

    if (opcode == kSdoInfoGetEntDescReq && info.size() >= 8U) {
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

        std::vector<uint8_t> resp;
        write_coe_header(resp, kCoeServiceSdoInfo);
        resp.push_back(kSdoInfoGetEntDescResp);
        resp.push_back(0U);
        resp.push_back(0U);
        resp.push_back(0U);
        const std::size_t off = resp.size();
        resp.resize(off + 10U, 0U);
        proto::write_u16_le(resp.data() + off + 0, index);
        resp[off + 2] = sub;
        resp[off + 3] = 0U;  // ValueInfo
        proto::write_u16_le(resp.data() + off + 4, ent->data_type);
        proto::write_u16_le(resp.data() + off + 6, ent->bit_length);
        proto::write_u16_le(resp.data() + off + 8, obj_access);
        const uint16_t mbx_cap = effective_mailbox_bytes();
        const std::size_t max_name = (mbx_cap > kMailboxHeaderSize + resp.size())
                                         ? (mbx_cap - kMailboxHeaderSize - resp.size())
                                         : 0U;
        if (ent->name.size() > max_name) {
            send_info_error(sdo_abort::kDataTypeTooHigh);
            return;
        }
        const std::size_t name_len = ent->name.size();
        resp.insert(resp.end(), ent->name.begin(), ent->name.begin() + static_cast<std::ptrdiff_t>(name_len));
        send_reply(MailboxType::CoE, resp);
        return;
    }

    send_info_error(sdo_abort::kCommandSpecifierInvalid);
}

}  // namespace simucat::sim
