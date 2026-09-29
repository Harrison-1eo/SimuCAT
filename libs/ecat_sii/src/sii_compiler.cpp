#include "simucat/sii/sii_compiler.hpp"

#include <algorithm>
#include <cstring>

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
        if (strings_.size() >= 254) {
            return 0;
        }
        strings_.push_back(s);
        return static_cast<uint8_t>(strings_.size());
    }

    [[nodiscard]] const std::vector<std::string>& all() const noexcept { return strings_; }

private:
    std::vector<std::string> strings_;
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

void append_category(std::vector<uint8_t>& buf, uint16_t type, const std::vector<uint8_t>& payload) {
    if (payload.empty()) return;
    const std::size_t padded_bytes = (payload.size() + 1U) & ~std::size_t{1U};
    const uint16_t word_size = static_cast<uint16_t>(padded_bytes / 2U);

    const std::size_t start = buf.size();
    buf.resize(start + 4U + padded_bytes, 0U);
    proto::write_u16_le(buf.data() + start, type);
    proto::write_u16_le(buf.data() + start + 2, word_size);
    std::memcpy(buf.data() + start + 4, payload.data(), payload.size());
}

std::vector<uint8_t> build_pdo_category_payload(const std::vector<esi::EsiPdo>& pdos,
                                                StringTable& str_tab) {
    std::vector<uint8_t> out;
    for (const auto& pdo : pdos) {
        const uint8_t name_idx = str_tab.intern(pdo.name);
        uint16_t flags = 0;
        if (pdo.mandatory) flags = static_cast<uint16_t>(flags | 0x0001U);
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
            const int16_t sync1_factor =
                (op.cycle_time_sync0 > 0U && op.cycle_time_sync1 > 0U)
                    ? static_cast<int16_t>(op.cycle_time_sync1 / op.cycle_time_sync0)
                    : 0;
            proto::write_i16_le(dc_payload.data() + off + 12, sync1_factor);
            proto::write_u16_le(dc_payload.data() + off + 14, op.assign_activate);
            proto::write_i16_le(dc_payload.data() + off + 16, 0);  // Sync0 cycle factor
            dc_payload[off + 18] = dc_name_idx;
            dc_payload[off + 19] = dc_desc_idx;
        }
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
        append_category(img, kCatStrings, spayload);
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
        // Byte 11: Flags (bit 0 = SafeOp, bit 1 = notLRW=0, bit 2 = MboxDataLinkLayer)
        gen[11] = static_cast<uint8_t>(0x01U | (device.mailbox.data_link_layer ? 0x04U : 0x00U));
        // Bytes 16..17 (ETG.1000.6 Table 20): Physical Layer Port types
        proto::write_u16_le(gen.data() + 16, encode_physical_ports(device.physics));
        append_category(img, kCatGeneral, gen);
    }

    // Category 40: FMMU
    if (!device.fmmus.empty()) {
        std::vector<uint8_t> fp;
        for (const auto& f : device.fmmus) {
            fp.push_back(static_cast<uint8_t>(f.type));
        }
        append_category(img, kCatFmmu, fp);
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
        append_category(img, kCatSyncM, smp);
    }

    // Category 50: TXPDO & Category 51: RXPDO
    append_category(img, kCatTxPdo, txpdo_payload);
    append_category(img, kCatRxPdo, rxpdo_payload);

    // Category 60: DC (24 bytes per OpMode)
    append_category(img, kCatDc, dc_payload);

    // End of categories marker (0xFFFF)
    img.push_back(0xFFU);
    img.push_back(0xFFU);

    // 4. Pad EEPROM image to required byte size (multiple of 128 bytes / 1 Kbit)
    uint32_t target_bytes = std::max<uint32_t>({opts.min_eeprom_bytes, device.eeprom_byte_size, static_cast<uint32_t>(img.size())});
    target_bytes = ((target_bytes + 127U) / 128U) * 128U;
    img.resize(target_bytes, 0xFFU);

    // Word 0x003E: Size of EEPROM in Kbit - 1
    const uint16_t size_kbit = static_cast<uint16_t>((target_bytes * 8U) / 1024U);
    proto::write_u16_le(img.data() + 0x7C, (size_kbit > 0) ? static_cast<uint16_t>(size_kbit - 1U) : 0U);

    return img;
}

SiiSummary SiiCompiler::parse(std::span<const uint8_t> image) {
    SiiSummary out;
    if (image.size() < 128U) {
        return out;
    }

    out.station_alias = proto::read_u16_le(image.data() + 8);
    out.stored_crc = image[14];
    out.computed_crc = compute_sii_crc8(image.subspan(0, 14));
    out.crc_ok = (out.stored_crc == out.computed_crc);

    out.vendor_id = proto::read_u32_le(image.data() + 16);
    out.product_code = proto::read_u32_le(image.data() + 20);
    out.revision_no = proto::read_u32_le(image.data() + 24);
    out.serial_no = proto::read_u32_le(image.data() + 28);

    out.rx_mbox_offset = proto::read_u16_le(image.data() + 0x30);
    out.rx_mbox_size = proto::read_u16_le(image.data() + 0x32);
    out.tx_mbox_offset = proto::read_u16_le(image.data() + 0x34);
    out.tx_mbox_size = proto::read_u16_le(image.data() + 0x36);
    out.mbox_protocols = proto::read_u16_le(image.data() + 0x38);
    out.eeprom_size_kbit = static_cast<uint16_t>(proto::read_u16_le(image.data() + 0x7C) + 1U);

    auto get_str = [&](uint8_t idx) -> std::string {
        if (idx == 0 || idx > out.strings.size()) return {};
        return out.strings[idx - 1];
    };

    uint8_t pending_name_idx = 0;

    // First pass: collect STRINGS category so names resolve regardless of order
    std::size_t pos = 128U;
    while (pos + 2U <= image.size()) {
        const uint16_t raw_cat_type = proto::read_u16_le(image.data() + pos);
        if (raw_cat_type == kCatEnd) break;
        const uint16_t cat_type = static_cast<uint16_t>(raw_cat_type & 0x7FFFU);
        if (pos + 4U > image.size()) break;
        const uint16_t word_size = proto::read_u16_le(image.data() + pos + 2);
        const std::size_t byte_size = static_cast<std::size_t>(word_size) * 2U;
        if (pos + 4U + byte_size > image.size()) break;
        const auto payload = image.subspan(pos + 4U, byte_size);

        if (cat_type == kCatStrings && !payload.empty()) {
            const uint8_t count = payload[0];
            std::size_t sp = 1;
            for (uint8_t i = 0; i < count && sp < payload.size(); ++i) {
                const uint8_t slen = payload[sp++];
                if (sp + slen > payload.size()) break;
                out.strings.emplace_back(reinterpret_cast<const char*>(payload.data() + sp), slen);
                sp += slen;
            }
        }
        pos += 4U + byte_size;
    }

    // Second pass: parse remaining categories
    pos = 128U;
    while (pos + 2U <= image.size()) {
        const uint16_t raw_cat_type = proto::read_u16_le(image.data() + pos);
        if (raw_cat_type == kCatEnd) {
            out.valid = true;
            break;
        }
        const uint16_t cat_type = static_cast<uint16_t>(raw_cat_type & 0x7FFFU);
        if (pos + 4U > image.size()) break;
        const uint16_t word_size = proto::read_u16_le(image.data() + pos + 2);
        const std::size_t byte_size = static_cast<std::size_t>(word_size) * 2U;
        if (pos + 4U + byte_size > image.size()) break;
        const auto payload = image.subspan(pos + 4U, byte_size);

        if (cat_type == kCatGeneral && payload.size() >= 6U) {
            pending_name_idx = payload[3];
            out.coe_details = payload[5];
        } else if (cat_type == kCatFmmu) {
            for (uint8_t b : payload) {
                if (b != 0) out.fmmus.push_back(b);
            }
        } else if (cat_type == kCatSyncM) {
            for (std::size_t off = 0; off + 8U <= payload.size(); off += 8U) {
                esi::EsiSyncManager sm;
                sm.start_address = proto::read_u16_le(payload.data() + off + 0);
                sm.default_size = proto::read_u16_le(payload.data() + off + 2);
                sm.control_byte = payload[off + 4];
                sm.enable = payload[off + 6];
                sm.type = static_cast<esi::SyncManagerType>(payload[off + 7]);
                out.sync_managers.push_back(sm);
            }
        } else if (cat_type == kCatTxPdo || cat_type == kCatRxPdo) {
            auto& target = (cat_type == kCatTxPdo) ? out.tx_pdos : out.rx_pdos;
            std::size_t off = 0;
            while (off + 8U <= payload.size()) {
                SiiParsedPdo pdo;
                pdo.index = proto::read_u16_le(payload.data() + off + 0);
                const uint8_t nentries = payload[off + 2];
                pdo.sync_manager = payload[off + 3];
                pdo.name = get_str(payload[off + 5]);
                off += 8U;
                for (uint8_t e = 0; e < nentries && off + 8U <= payload.size(); ++e) {
                    SiiParsedPdo::Entry ent;
                    ent.index = proto::read_u16_le(payload.data() + off + 0);
                    ent.sub_index = payload[off + 2];
                    ent.name = get_str(payload[off + 3]);
                    ent.data_type = payload[off + 4];
                    ent.bit_len = payload[off + 5];
                    pdo.entries.push_back(std::move(ent));
                    off += 8U;
                }
                target.push_back(std::move(pdo));
            }
        }

        pos += 4U + byte_size;
    }

    out.device_name = get_str(pending_name_idx);
    return out;
}

}  // namespace simucat::sii
