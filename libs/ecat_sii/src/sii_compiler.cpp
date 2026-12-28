#include "simucat/sii/sii_compiler.hpp"

#include <algorithm>
#include <cstring>
#include <set>

#include "simucat/proto/endian.hpp"

namespace simucat::sii {

namespace {

class StringTable {
public:
    // Returns 1-based SII string index (0 means empty/no string).
    uint8_t intern(const std::string& s) {
        if (s.empty()) return 0;
        for (std::size_t i = 0; i < strings_.size(); ++i) {
            if (strings_[i] == s) {
                return static_cast<uint8_t>(i + 1);
            }
        }
        if (s.size() > 255U || strings_.size() >= 255U) {
            overflow_ = true;
            return 0;
        }
        strings_.push_back(s);
        return static_cast<uint8_t>(strings_.size());
    }

    [[nodiscard]] const std::vector<std::string>& all() const noexcept { return strings_; }
    [[nodiscard]] bool overflowed() const noexcept { return overflow_; }

private:
    std::vector<std::string> strings_;
    bool overflow_ = false;
};

uint8_t map_datatype_code(const std::string& dt) {
    if (dt == "BOOL") return 0x01;
    if (dt == "SINT" || dt == "INT8") return 0x02;
    if (dt == "INT" || dt == "INT16") return 0x03;
    if (dt == "DINT" || dt == "INT32") return 0x04;
    if (dt == "USINT" || dt == "UINT8" || dt == "BYTE") return 0x05;
    if (dt == "UINT" || dt == "UINT16" || dt == "WORD") return 0x06;
    if (dt == "UDINT" || dt == "UINT32" || dt == "DWORD") return 0x07;
    if (dt == "REAL") return 0x08;
    if (dt == "STRING") return 0x09;
    if (dt == "LREAL") return 0x11;
    if (dt == "LINT" || dt == "INT64") return 0x15;
    if (dt == "ULINT" || dt == "UINT64") return 0x1B;
    if (dt == "BIT1") return 0x30;
    if (dt == "BIT2") return 0x31;
    if (dt == "BIT3") return 0x32;
    if (dt == "BIT4") return 0x33;
    if (dt == "BIT5") return 0x34;
    if (dt == "BIT6") return 0x35;
    if (dt == "BIT7") return 0x36;
    if (dt == "BIT8") return 0x37;
    return 0x00;
}

uint16_t encode_physical_ports(const std::string& physics) noexcept {
    auto port_code = [](char c) -> uint16_t {
        switch (c) {
            case 'Y':
            case 'H':
                return 0x01U;  // MII
            case 'K':
                return 0x03U;  // EBUS
            default:
                return 0x00U;  // Not used
        }
    };
    uint16_t val = 0;
    for (std::size_t i = 0; i < 4 && i < physics.size(); ++i) {
        val = static_cast<uint16_t>(val | (port_code(physics[i]) << (i * 4U)));
    }
    return val;
}

bool append_category(std::vector<uint8_t>& buf, uint16_t type, const std::vector<uint8_t>& payload) {
    if (payload.empty()) return true;
    const std::size_t padded_bytes = (payload.size() + 1U) & ~std::size_t{1U};
    if ((padded_bytes / 2U) > 0xFFFFU) return false;
    const uint16_t word_size = static_cast<uint16_t>(padded_bytes / 2U);

    const std::size_t start = buf.size();
    buf.resize(start + 4U + padded_bytes, 0xFFU);
    proto::write_u16_le(buf.data() + start, type);
    proto::write_u16_le(buf.data() + start + 2, word_size);
    std::memcpy(buf.data() + start + 4, payload.data(), payload.size());
    return true;
}

std::vector<uint8_t> build_pdo_category_payload(const std::vector<esi::EsiPdo>& pdos,
                                                StringTable& str_tab) {
    std::vector<uint8_t> out;
    for (const auto& pdo : pdos) {
        const uint8_t name_idx = str_tab.intern(pdo.name);
        uint16_t flags = 0;
        if (pdo.mandatory) flags = static_cast<uint16_t>(flags | 0x0001U);
        // ETG.1000.6 PDO flags bit 1 ("PDO is Default"). Any PDO explicitly
        // assigned to a SyncManager is the default mapping for that SM.
        if (pdo.sm >= 0) flags = static_cast<uint16_t>(flags | 0x0002U);
        if (pdo.fixed) flags = static_cast<uint16_t>(flags | 0x0010U);

        const std::size_t hdr_off = out.size();
        out.resize(hdr_off + 8U, 0U);
        proto::write_u16_le(out.data() + hdr_off + 0, pdo.index);
        out[hdr_off + 2] = static_cast<uint8_t>(pdo.entries.size());
        out[hdr_off + 3] = (pdo.sm >= 0) ? static_cast<uint8_t>(pdo.sm) : 0xFFU;
        out[hdr_off + 4] = 0U;  // DC Sync
        out[hdr_off + 5] = name_idx;
        proto::write_u16_le(out.data() + hdr_off + 6, flags);

        for (const auto& ent : pdo.entries) {
            const uint8_t ename_idx = str_tab.intern(ent.name);
            const std::size_t eoff = out.size();
            out.resize(eoff + 8U, 0U);
            proto::write_u16_le(out.data() + eoff + 0, ent.index);
            out[eoff + 2] = ent.sub_index;
            out[eoff + 3] = ename_idx;
            out[eoff + 4] = map_datatype_code(ent.data_type);
            out[eoff + 5] = ent.bit_len;
            proto::write_u16_le(out.data() + eoff + 6, 0U);
        }
    }
    return out;
}

}  // namespace

uint8_t compute_sii_crc8(std::span<const uint8_t> data) noexcept {
    // ET1100 Hardware Data Sheet / ETG.1000.6: CRC-8 poly 0x07, init 0xFF, MSB-first
    uint8_t crc = 0xFFU;
    for (uint8_t byte : data) {
        crc ^= byte;
        for (int bit = 0; bit < 8; ++bit) {
            if ((crc & 0x80U) != 0U) {
                crc = static_cast<uint8_t>((static_cast<unsigned>(crc) << 1U) ^ 0x07U);
            } else {
                crc = static_cast<uint8_t>(static_cast<unsigned>(crc) << 1U);
            }
        }
    }
    return crc;
}

std::vector<uint8_t> SiiCompiler::compile(const esi::EsiDevice& device,
                                          const SiiCompileOptions& opts) {
    return compile_checked(device, opts).image;
}

SiiCompileResult SiiCompiler::compile_checked(const esi::EsiDevice& device,
                                              const SiiCompileOptions& opts) {
    SiiCompileResult result;
    auto fail = [&result](std::string message) {
        result.ok = false;
        result.error = std::move(message);
        result.image.clear();
        return result;
    };
    constexpr uint32_t kMaxEepromBytes = 65536U;
    if (opts.min_eeprom_bytes > kMaxEepromBytes) {
        return fail("min_eeprom_bytes exceeds 64 KiB SII limit");
    }
    if (device.eeprom_byte_size > kMaxEepromBytes) {
        return fail("Eeprom.ByteSize exceeds 64 KiB SII limit");
    }
    if (device.eeprom_config_data.size() > 14U) {
        return fail("Eeprom.ConfigData exceeds the 14-byte header area");
    }
    if (const std::string capability = esi::phase1_device_error(device); !capability.empty()) {
        return fail(capability);
    }
    auto validate_pdos = [&fail](const std::vector<esi::EsiPdo>& pdos, bool rx,
                                 std::set<uint16_t>& seen) -> bool {
        for (const auto& pdo : pdos) {
            const bool index_in_range =
                rx ? (pdo.index >= 0x1600U && pdo.index <= 0x17FFU)
                   : (pdo.index >= 0x1A00U && pdo.index <= 0x1BFFU);
            if (!index_in_range) {
                fail(std::string(rx ? "RxPDO" : "TxPDO") +
                     " index is outside its standard PDO mapping range");
                return false;
            }
            if (!seen.insert(pdo.index).second) {
                fail("duplicate PDO index " + std::to_string(pdo.index));
                return false;
            }
            if (pdo.entries.size() > 255U) {
                fail("PDO has more than 255 entries");
                return false;
            }
        }
        return true;
    };
    std::set<uint16_t> compiled_pdo_indices;
    if (!validate_pdos(device.tx_pdos, false, compiled_pdo_indices) ||
        !validate_pdos(device.rx_pdos, true, compiled_pdo_indices)) {
        return result;
    }

    // 1. Pre-populate string table in deterministic order
    StringTable str_tab;
    const uint8_t group_idx = str_tab.intern(device.group_type.empty() ? "Servo" : device.group_type);
    const uint8_t img_idx = 0;
    const uint8_t order_idx = str_tab.intern(device.type_name.empty() ? device.name : device.type_name);
    const uint8_t name_idx = str_tab.intern(device.name);

    // Pre-build PDO and DC payloads so all strings are interned before serializing STRINGS category
    const auto txpdo_payload = build_pdo_category_payload(device.tx_pdos, str_tab);
    const auto rxpdo_payload = build_pdo_category_payload(device.rx_pdos, str_tab);
    std::vector<uint8_t> dc_payload;
    if (!device.dc_op_modes.empty()) {
        for (const auto& op : device.dc_op_modes) {
            const uint8_t dc_name_idx = str_tab.intern(op.name);
            const uint8_t dc_desc_idx = str_tab.intern(op.desc);
            const std::size_t off = dc_payload.size();
            dc_payload.resize(off + 24U, 0U);
            proto::write_u32_le(dc_payload.data() + off + 0, op.cycle_time_sync0);
            proto::write_i32_le(dc_payload.data() + off + 4, op.shift_time_sync0);
            proto::write_i32_le(dc_payload.data() + off + 8, op.shift_time_sync1);
            const uint32_t sync1_factor = op.cycle_time_sync1 > 0U
                                                ? op.cycle_time_sync1_factor
                                                : 0U;
            if (op.cycle_time_sync0_factor > 0xFFFFU || sync1_factor > 0xFFFFU) {
                return fail("DC Sync cycle factor exceeds 16-bit SII range");
            }
            proto::write_u16_le(dc_payload.data() + off + 12,
                                static_cast<uint16_t>(sync1_factor));
            proto::write_u16_le(dc_payload.data() + off + 14, op.assign_activate);
            proto::write_u16_le(dc_payload.data() + off + 16,
                                static_cast<uint16_t>(op.cycle_time_sync0_factor));
            dc_payload[off + 18] = dc_name_idx;
            dc_payload[off + 19] = dc_desc_idx;
        }
    }
    if (str_tab.overflowed()) {
        return fail("SII string table exceeds 255 entries or a name exceeds 255 bytes");
    }
    const auto fits_category = [](std::size_t bytes) {
        return bytes == 0U || (((bytes + 1U) / 2U) <= 0xFFFFU);
    };
    if (!fits_category(txpdo_payload.size()) || !fits_category(rxpdo_payload.size()) ||
        !fits_category(dc_payload.size())) {
        return fail("an SII category exceeds its 16-bit word-size field");
    }

    // 2. Build 128-byte (64-word) Fixed SII Header
    std::vector<uint8_t> img(128U, 0U);

    // Words 0..6 (bytes 0..13): PDI config + station alias
    if (!device.eeprom_config_data.empty()) {
        const std::size_t n = std::min<std::size_t>(14U, device.eeprom_config_data.size());
        std::memcpy(img.data(), device.eeprom_config_data.data(), n);
    } else {
        // Default ET1100 PDI Control (0x0005), PDI Config (0x0000), Sync Impulse (0x0000)
        proto::write_u16_le(img.data() + 0, 0x0005U);
    }
    if (opts.station_alias != 0) {
        proto::write_u16_le(img.data() + 8, opts.station_alias);  // Word 0x0004
    }

    // Word 0x0007 (bytes 14..15): CRC-8 over bytes 0..13
    const uint8_t crc = compute_sii_crc8(std::span<const uint8_t>(img.data(), 14U));
    proto::write_u16_le(img.data() + 14, static_cast<uint16_t>(crc));

    // Words 0x0008..0x000F: Identity
    proto::write_u32_le(img.data() + 16, device.vendor_id);
    proto::write_u32_le(img.data() + 20, device.product_code);
    proto::write_u32_le(img.data() + 24, device.revision_no);
    const uint32_t serial = (opts.serial_number != 0) ? opts.serial_number : device.serial_no;
    proto::write_u32_le(img.data() + 28, serial);

    // Words 0x0018..0x001B: Standard Mailbox Offsets/Sizes (from SM0 MBoxOut, SM1 MBoxIn)
    uint16_t rx_mbx_off = 0;
    uint16_t rx_mbx_sz = 0;
    uint16_t tx_mbx_off = 0;
    uint16_t tx_mbx_sz = 0;
    for (const auto& sm : device.sync_managers) {
        if (sm.type == esi::SyncManagerType::MBoxOut && rx_mbx_sz == 0) {
            rx_mbx_off = sm.start_address;
            rx_mbx_sz = sm.default_size;
        } else if (sm.type == esi::SyncManagerType::MBoxIn && tx_mbx_sz == 0) {
            tx_mbx_off = sm.start_address;
            tx_mbx_sz = sm.default_size;
        }
    }
    proto::write_u16_le(img.data() + 0x30, rx_mbx_off);  // Word 0x0018
    proto::write_u16_le(img.data() + 0x32, rx_mbx_sz);   // Word 0x0019
    proto::write_u16_le(img.data() + 0x34, tx_mbx_off);  // Word 0x001A
    proto::write_u16_le(img.data() + 0x36, tx_mbx_sz);   // Word 0x001B

    // Word 0x001C: Supported Mailbox Protocols
    uint16_t mbx_proto = 0;
    if (device.mailbox.eoe) mbx_proto = static_cast<uint16_t>(mbx_proto | 0x0002U);
    if (device.mailbox.coe.enabled) mbx_proto = static_cast<uint16_t>(mbx_proto | 0x0004U);
    if (device.mailbox.foe) mbx_proto = static_cast<uint16_t>(mbx_proto | 0x0008U);
    if (device.mailbox.soe) mbx_proto = static_cast<uint16_t>(mbx_proto | 0x0010U);
    proto::write_u16_le(img.data() + 0x38, mbx_proto);

    // Word 0x003F: Version = 1
    proto::write_u16_le(img.data() + 0x7E, 0x0001U);

    // 3. Append TLV Categories starting at Word 0x0040 (byte 128)

    // Category 10: STRINGS
    {
        std::vector<uint8_t> spayload;
        spayload.push_back(static_cast<uint8_t>(str_tab.all().size()));
        for (const auto& s : str_tab.all()) {
            const std::size_t len = std::min<std::size_t>(s.size(), 255U);
            spayload.push_back(static_cast<uint8_t>(len));
            spayload.insert(spayload.end(), s.begin(), s.begin() + static_cast<std::ptrdiff_t>(len));
        }
        if (!fits_category(spayload.size())) {
            return fail("STRINGS category exceeds its 16-bit word-size field");
        }
        if (!append_category(img, kCatStrings, spayload)) return fail("STRINGS category exceeds SII limits");
    }

    // Category 30: GENERAL (32 bytes)
    {
        std::vector<uint8_t> gen(32U, 0U);
        gen[0] = group_idx;
        gen[1] = img_idx;
        gen[2] = order_idx;
        gen[3] = name_idx;
        // Byte 4: reserved; Byte 5: CoE Details
        uint8_t coe_det = 0;
        if (device.mailbox.coe.enabled)         coe_det |= 0x01U;  // Enable SDO
        if (device.mailbox.coe.sdo_info)        coe_det |= 0x02U;  // Enable SDO Info
        if (device.mailbox.coe.pdo_assign)      coe_det |= 0x04U;  // Enable PDO Assign
        if (device.mailbox.coe.pdo_config)      coe_det |= 0x08U;  // Enable PDO Config
        if (device.mailbox.coe.pdo_upload)      coe_det |= 0x10U;  // Enable Upload at startup
        if (device.mailbox.coe.complete_access) coe_det |= 0x20U;  // Enable SDO Complete Access
        gen[5] = coe_det;
        gen[6] = device.mailbox.foe ? 0x01U : 0x00U;  // FoE details
        gen[7] = device.mailbox.eoe ? 0x01U : 0x00U;  // EoE details
        // Byte 11 flags: bit 1 = notLRW, bit 2 = MboxDataLinkLayer.  The
        // official LXM18ME SII has EnableSafeOp=0, so do not claim SafeOp here.
        gen[11] = static_cast<uint8_t>(device.mailbox.data_link_layer ? 0x04U : 0x00U);
        // Bytes 16..17 (ETG.1000.6 Table 20): Physical Layer Port types
        proto::write_u16_le(gen.data() + 16, encode_physical_ports(device.physics));
        if (!append_category(img, kCatGeneral, gen)) return fail("GENERAL category exceeds SII limits");
    }

    // Category 40: FMMU
    if (!device.fmmus.empty()) {
        std::vector<uint8_t> fp;
        for (const auto& f : device.fmmus) {
            fp.push_back(static_cast<uint8_t>(f.type));
        }
        if (!append_category(img, kCatFmmu, fp)) return fail("FMMU category exceeds SII limits");
    }

    // Category 41: SyncM (8 bytes each)
    if (!device.sync_managers.empty()) {
        std::vector<uint8_t> smp;
        smp.reserve(device.sync_managers.size() * 8U);
        for (const auto& sm : device.sync_managers) {
            const std::size_t off = smp.size();
            smp.resize(off + 8U, 0U);
            proto::write_u16_le(smp.data() + off + 0, sm.start_address);
            proto::write_u16_le(smp.data() + off + 2, sm.default_size);
            smp[off + 4] = sm.control_byte;
            smp[off + 5] = 0U;  // Status register initial
            smp[off + 6] = sm.enable;
            smp[off + 7] = static_cast<uint8_t>(sm.type);
        }
        if (!append_category(img, kCatSyncM, smp)) return fail("SyncM category exceeds SII limits");
    }

    // Category 50: TXPDO & Category 51: RXPDO
    if (!append_category(img, kCatTxPdo, txpdo_payload)) return fail("TXPDO category exceeds SII limits");
    if (!append_category(img, kCatRxPdo, rxpdo_payload)) return fail("RXPDO category exceeds SII limits");

    // Category 60: DC (24 bytes per OpMode)
    if (!append_category(img, kCatDc, dc_payload)) return fail("DC category exceeds SII limits");

    // End of categories marker (0xFFFF)
    img.push_back(0xFFU);
    img.push_back(0xFFU);

    // 4. Pad EEPROM image to required byte size (multiple of 128 bytes / 1 Kbit)
    const uint64_t max_requested = std::max({static_cast<uint64_t>(opts.min_eeprom_bytes),
                                             static_cast<uint64_t>(device.eeprom_byte_size),
                                             static_cast<uint64_t>(img.size())});
    const uint64_t target64 = ((max_requested + 127ULL) / 128ULL) * 128ULL;
    if (target64 > kMaxEepromBytes) {
        return fail("compiled SII image exceeds 64 KiB SII limit");
    }
    const uint32_t target_bytes = static_cast<uint32_t>(target64);
    img.resize(target_bytes, 0xFFU);

    // Word 0x003E: Size of EEPROM in Kbit - 1 (128-byte blocks)
    const uint32_t size_kbit = target_bytes / 128U;
    proto::write_u16_le(img.data() + 0x7C,
                        static_cast<uint16_t>(size_kbit > 0U ? size_kbit - 1U : 0U));

    // Never hand out an image that our own parser would reject (for example
    // duplicate PDO indices or malformed string references). This also makes
    // the compiler/parser contract explicit for future category additions.
    const auto self = SiiCompiler::parse(std::span<const uint8_t>(img.data(), img.size()));
    if (!self.valid || !self.structure_ok || !self.crc_ok) {
        return fail("compiled SII failed self-validation: " + self.error);
    }

    result.ok = true;
    result.error.clear();
    result.image = std::move(img);
    return result;
}

SiiSummary SiiCompiler::parse(std::span<const uint8_t> image) {
    SiiSummary out;
    if (image.size() < 128U) {
        out.error = "SII image is shorter than the 128-byte fixed header";
        return out;
    }
    if (image.size() > 65536U) {
        out.error = "SII image exceeds the 64 KiB EEPROM limit";
        return out;
    }
    if ((image.size() % 128U) != 0U) {
        out.error = "SII image size is not a multiple of the 128-byte EEPROM block";
        return out;
    }

    out.station_alias = proto::read_u16_le(image.data() + 8);
    out.stored_crc = image[14];
    out.computed_crc = compute_sii_crc8(image.subspan(0, 14));
    out.crc_ok = (out.stored_crc == out.computed_crc) && (image[15] == 0U);

    out.vendor_id = proto::read_u32_le(image.data() + 16);
    out.product_code = proto::read_u32_le(image.data() + 20);
    out.revision_no = proto::read_u32_le(image.data() + 24);
    out.serial_no = proto::read_u32_le(image.data() + 28);

    out.rx_mbox_offset = proto::read_u16_le(image.data() + 0x30);
    out.rx_mbox_size = proto::read_u16_le(image.data() + 0x32);
    out.tx_mbox_offset = proto::read_u16_le(image.data() + 0x34);
    out.tx_mbox_size = proto::read_u16_le(image.data() + 0x36);
    out.mbox_protocols = proto::read_u16_le(image.data() + 0x38);
    out.eeprom_size_kbit = static_cast<uint32_t>(proto::read_u16_le(image.data() + 0x7C)) + 1U;
    if (out.eeprom_size_kbit == 0U || out.eeprom_size_kbit > 512U) {
        out.error = "SII header declares an EEPROM size outside the 1..512 Kbit range";
        return out;
    }
    if (static_cast<uint64_t>(out.eeprom_size_kbit) * 128ULL != image.size()) {
        out.error = "SII header declares " +
                    std::to_string(static_cast<uint64_t>(out.eeprom_size_kbit) * 128ULL) +
                    " bytes but the image has " + std::to_string(image.size()) + " bytes";
        return out;
    }

    struct Category {
        uint16_t type;
        std::span<const uint8_t> payload;
    };
    std::vector<Category> categories;
    auto malformed = [&out](std::string message) {
        out.error = std::move(message);
        out.structure_ok = false;
        out.valid = false;
        return out;
    };

    std::size_t pos = 128U;
    bool found_end = false;
    while (pos < image.size()) {
        if (pos + 2U > image.size()) {
            return malformed("truncated SII category header");
        }
        const uint16_t raw_type = proto::read_u16_le(image.data() + pos);
        if (raw_type == kCatEnd) {
            found_end = true;
            pos += 2U;
            break;
        }
        if (pos + 4U > image.size()) {
            return malformed("truncated SII category length");
        }
        const uint16_t word_size = proto::read_u16_le(image.data() + pos + 2U);
        const std::size_t byte_size = static_cast<std::size_t>(word_size) * 2U;
        if (pos + 4U + byte_size > image.size()) {
            return malformed("SII category extends past the supplied image");
        }
        categories.push_back(Category{
            static_cast<uint16_t>(raw_type & 0x7FFFU),
            image.subspan(pos + 4U, byte_size)
        });
        pos += 4U + byte_size;
    }
    if (!found_end) {
        return malformed("missing 0xFFFF end-of-categories marker");
    }
    for (std::size_t i = pos; i < image.size(); ++i) {
        if (image[i] != 0xFFU) {
            return malformed("non-0xFF data after the SII end marker");
        }
    }

    bool have_strings = false;
    bool have_general = false;
    for (const auto& cat : categories) {
        if (cat.type == kCatStrings) {
            if (have_strings) return malformed("duplicate STRINGS category");
            have_strings = true;
        }
        if (cat.type == kCatGeneral) {
            if (have_general) return malformed("duplicate GENERAL category");
            have_general = true;
        }
    }
    if (!have_strings || !have_general) {
        return malformed("SII image is missing required STRINGS or GENERAL category");
    }

    // First pass: strings must be available before names in the other categories resolve.
    for (const auto& cat : categories) {
        if (cat.type != kCatStrings) continue;
        if (cat.payload.empty()) {
            return malformed("STRINGS category has no string-count byte");
        }
        const uint8_t count = cat.payload[0];
        std::size_t sp = 1U;
        for (std::size_t i = 0; i < count; ++i) {
            if (sp >= cat.payload.size()) {
                return malformed("STRINGS category ends before its declared string count");
            }
            const uint8_t len = cat.payload[sp++];
            if (sp + len > cat.payload.size()) {
                return malformed("STRINGS category contains a truncated string");
            }
            out.strings.emplace_back(
                reinterpret_cast<const char*>(cat.payload.data() + sp), len);
            sp += len;
        }
        for (; sp < cat.payload.size(); ++sp) {
            if (cat.payload[sp] != 0xFFU) {
                return malformed("unexpected bytes after the STRINGS payload");
            }
        }
    }

    auto get_str = [&out](uint8_t idx) -> std::string {
        if (idx == 0U || idx > out.strings.size()) return {};
        return out.strings[idx - 1U];
    };

    uint8_t pending_name_idx = 0;
    for (const auto& cat : categories) {
        if (cat.type == kCatGeneral) {
            if (cat.payload.size() != 32U) {
                return malformed("GENERAL category must be exactly 32 bytes");
            }
            for (std::size_t i = 0U; i < 4U; ++i) {
                if (cat.payload[i] > out.strings.size()) {
                    return malformed("GENERAL category string index is out of range");
                }
            }
            pending_name_idx = cat.payload[3];
            out.coe_details = cat.payload[5];
        } else if (cat.type == kCatFmmu) {
            for (std::size_t i = 0U; i < cat.payload.size(); ++i) {
                const uint8_t b = cat.payload[i];
                if (b <= 3U) {
                    if (b != 0U) out.fmmus.push_back(b);
                    continue;
                }
                if (b == 0xFFU && i + 1U == cat.payload.size()) {
                    // Word padding of an odd number of FMMU type bytes (at
                    // most one byte, since category payloads are 16-bit aligned).
                    break;
                }
                return malformed("FMMU category contains an invalid FMMU type");
            }
        } else if (cat.type == kCatSyncM) {
            if ((cat.payload.size() % 8U) != 0U) {
                return malformed("SyncM category size is not a multiple of 8 bytes");
            }
            for (std::size_t off = 0; off < cat.payload.size(); off += 8U) {
                esi::EsiSyncManager sm;
                sm.start_address = proto::read_u16_le(cat.payload.data() + off + 0U);
                sm.default_size = proto::read_u16_le(cat.payload.data() + off + 2U);
                sm.control_byte = cat.payload[off + 4U];
                sm.enable = cat.payload[off + 6U];
                sm.type = static_cast<esi::SyncManagerType>(cat.payload[off + 7U]);
                if (cat.payload[off + 7U] > 4U) {
                    return malformed("SyncM category contains an invalid SyncManager type");
                }
                out.sync_managers.push_back(sm);
            }
            if (out.sync_managers.size() > 8U) {
                return malformed("SII defines more than 8 SyncManagers");
            }
        } else if (cat.type == kCatTxPdo || cat.type == kCatRxPdo) {
            auto& target = (cat.type == kCatTxPdo) ? out.tx_pdos : out.rx_pdos;
            std::size_t off = 0;
            while (off < cat.payload.size()) {
                if (off + 8U > cat.payload.size()) {
                    return malformed("truncated PDO mapping header");
                }
                SiiParsedPdo pdo;
                pdo.index = proto::read_u16_le(cat.payload.data() + off + 0U);
                const bool index_in_range =
                    (cat.type == kCatRxPdo)
                        ? (pdo.index >= 0x1600U && pdo.index <= 0x17FFU)
                        : (pdo.index >= 0x1A00U && pdo.index <= 0x1BFFU);
                if (!index_in_range) {
                    return malformed("PDO index is outside its standard mapping range");
                }
                const uint8_t nentries = cat.payload[off + 2U];
                pdo.sync_manager = cat.payload[off + 3U];
                pdo.flags = proto::read_u16_le(cat.payload.data() + off + 6U);
                pdo.pdo_default = (pdo.flags & 0x0002U) != 0U;
                const uint8_t pdo_name_idx = cat.payload[off + 5U];
                if (pdo_name_idx != 0U && pdo_name_idx > out.strings.size()) {
                    return malformed("PDO name string index is out of range");
                }
                pdo.name = get_str(pdo_name_idx);
                off += 8U;
                for (std::size_t e = 0; e < nentries; ++e) {
                    if (off + 8U > cat.payload.size()) {
                        return malformed("PDO mapping entry count exceeds category payload");
                    }
                    SiiParsedPdo::Entry ent;
                    ent.index = proto::read_u16_le(cat.payload.data() + off + 0U);
                    ent.sub_index = cat.payload[off + 2U];
                    const uint8_t entry_name_idx = cat.payload[off + 3U];
                    if (entry_name_idx != 0U && entry_name_idx > out.strings.size()) {
                        return malformed("PDO entry name string index is out of range");
                    }
                    ent.name = get_str(entry_name_idx);
                    ent.data_type = cat.payload[off + 4U];
                    ent.bit_len = cat.payload[off + 5U];
                    if (ent.bit_len == 0U) return malformed("PDO mapping entry has zero bit length");
                    pdo.entries.push_back(std::move(ent));
                    off += 8U;
                }
                target.push_back(std::move(pdo));
            }
        } else if (cat.type == kCatDc) {
            if ((cat.payload.size() % 24U) != 0U) {
                return malformed("DC category size is not a multiple of 24 bytes");
            }
            for (std::size_t off = 0U; off < cat.payload.size(); off += 24U) {
                const uint8_t dc_name_idx = cat.payload[off + 18U];
                const uint8_t dc_desc_idx = cat.payload[off + 19U];
                if (dc_name_idx != 0U && dc_name_idx > out.strings.size()) {
                    return malformed("DC operation mode name string index is out of range");
                }
                if (dc_desc_idx != 0U && dc_desc_idx > out.strings.size()) {
                    return malformed("DC operation mode description string index is out of range");
                }
            }
        }
    }

    for (std::size_t i = 0U; i < out.sync_managers.size(); ++i) {
        const auto& sm = out.sync_managers[i];
        const bool enabled = (sm.enable & 0x01U) != 0U && sm.default_size > 0U;
        if (!enabled) continue;
        const uint64_t begin = sm.start_address;
        const uint64_t end = begin + sm.default_size;
        if (begin < 0x1000ULL || end > 0x5000ULL || end < begin) {
            return malformed("SyncManager lies outside the process data RAM");
        }
        const bool mailbox = (sm.control_byte & 0x03U) == 0x02U;
        const bool ecat_writes = (sm.control_byte & 0x0CU) == 0x04U;
        switch (sm.type) {
            case esi::SyncManagerType::MBoxOut:
                if (!mailbox || !ecat_writes || sm.default_size < 24U) {
                    return malformed("MBoxOut SyncManager has an invalid mode, direction or size");
                }
                break;
            case esi::SyncManagerType::MBoxIn:
                if (!mailbox || ecat_writes || sm.default_size < 24U) {
                    return malformed("MBoxIn SyncManager has an invalid mode, direction or size");
                }
                break;
            case esi::SyncManagerType::Outputs:
                if (mailbox || !ecat_writes) {
                    return malformed("Outputs SyncManager has an invalid mode or direction");
                }
                break;
            case esi::SyncManagerType::Inputs:
                if (mailbox || ecat_writes) {
                    return malformed("Inputs SyncManager has an invalid mode or direction");
                }
                break;
            case esi::SyncManagerType::Unused:
                break;
        }
        for (std::size_t j = 0U; j < i; ++j) {
            const auto& other = out.sync_managers[j];
            if ((other.enable & 0x01U) == 0U || other.default_size == 0U) continue;
            const uint64_t other_begin = other.start_address;
            const uint64_t other_end = other_begin + other.default_size;
            if (begin < other_end && other_begin < end) {
                return malformed("SyncManagers overlap in the process data RAM");
            }
        }
    }

    std::set<uint16_t> seen_indices;
    const auto validate_pdo_summary = [&out, &malformed, &seen_indices](
                                          const std::vector<SiiParsedPdo>& pdos,
                                          bool rx) -> SiiSummary {
        for (const auto& pdo : pdos) {
            if (!seen_indices.insert(pdo.index).second) {
                return malformed("duplicate PDO index in SII categories");
            }
            if (pdo.sync_manager != 0xFFU) {
                if (pdo.sync_manager >= out.sync_managers.size()) {
                    return malformed("PDO references a non-existent SyncManager");
                }
                const auto& sm = out.sync_managers[pdo.sync_manager];
                if ((sm.enable & 0x01U) == 0U) {
                    return malformed("PDO references a disabled SyncManager");
                }
                if (rx && sm.type != esi::SyncManagerType::Outputs) {
                    return malformed("RxPDO references a non-Output SyncManager");
                }
                if (!rx && sm.type != esi::SyncManagerType::Inputs) {
                    return malformed("TxPDO references a non-Input SyncManager");
                }
                std::size_t bits = 0U;
                for (const auto& ent : pdo.entries) bits += ent.bit_len;
                if (bits > static_cast<std::size_t>(sm.default_size) * 8U) {
                    return malformed("PDO mapping exceeds its SyncManager capacity");
                }
            }
        }
        return out;
    };
    out.structure_ok = true;
    SiiSummary checked = validate_pdo_summary(out.rx_pdos, true);
    if (!checked.structure_ok) return checked;
    checked = validate_pdo_summary(out.tx_pdos, false);
    if (!checked.structure_ok) return checked;

    out.device_name = get_str(pending_name_idx);
    out.valid = out.crc_ok;
    if (!out.crc_ok) {
        out.error = "SII CRC-8 mismatch or non-zero checksum high byte";
    }
    return out;
}

}  // namespace simucat::sii
