#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "simucat/esi/esi_model.hpp"

namespace simucat::sii {

// ETG.1000.6 / ET1100 SII Category Type IDs
inline constexpr uint16_t kCatStrings = 10U;
inline constexpr uint16_t kCatGeneral = 30U;
inline constexpr uint16_t kCatFmmu    = 40U;
inline constexpr uint16_t kCatSyncM   = 41U;
inline constexpr uint16_t kCatTxPdo   = 50U;
inline constexpr uint16_t kCatRxPdo   = 51U;
inline constexpr uint16_t kCatDc      = 60U;
inline constexpr uint16_t kCatEnd     = 0xFFFFU;

// ET1100 / ETG.1000.6 SII CRC-8 (poly 0x07, init 0xFF, MSB-first) over bytes 0..13.
[[nodiscard]] uint8_t compute_sii_crc8(std::span<const uint8_t> data) noexcept;

struct SiiCompileOptions {
    uint16_t station_alias = 0;
    uint32_t serial_number = 0;
    uint32_t min_eeprom_bytes = 2048;  // 16 Kbit default
};

struct SiiCompileResult {
    bool ok = false;
    std::string error;
    std::vector<uint8_t> image;
};

struct SiiParsedPdo {
    uint16_t index = 0;
    uint8_t sync_manager = 0;
    uint16_t flags = 0;  // bit0 Mandatory, bit1 Default, bit4 Fixed
    bool pdo_default = false;
    std::string name;
    struct Entry {
        uint16_t index = 0;
        uint8_t sub_index = 0;
        uint8_t data_type = 0;
        uint8_t bit_len = 0;
        std::string name;
    };
    std::vector<Entry> entries;
};

struct SiiSummary {
    bool valid = false;
    bool crc_ok = false;
    bool structure_ok = false;
    uint8_t stored_crc = 0;
    uint8_t computed_crc = 0;
    std::string error;
    uint16_t station_alias = 0;
    uint32_t vendor_id = 0;
    uint32_t product_code = 0;
    uint32_t revision_no = 0;
    uint32_t serial_no = 0;
    uint16_t rx_mbox_offset = 0;
    uint16_t rx_mbox_size = 0;
    uint16_t tx_mbox_offset = 0;
    uint16_t tx_mbox_size = 0;
    uint16_t mbox_protocols = 0;
    uint32_t eeprom_size_kbit = 0;
    std::string device_name;
    std::vector<std::string> strings;
    uint8_t coe_details = 0;
    std::vector<uint8_t> fmmus;
    std::vector<esi::EsiSyncManager> sync_managers;
    std::vector<SiiParsedPdo> tx_pdos;
    std::vector<SiiParsedPdo> rx_pdos;
};

class SiiCompiler {
public:
    // Compiles an EsiDevice into a standards-compliant SII EEPROM binary image.
    // Returns an empty vector when the input cannot be represented safely;
    // use compile_checked() when a diagnostic message is required.
    [[nodiscard]] static std::vector<uint8_t> compile(const esi::EsiDevice& device,
                                                      const SiiCompileOptions& opts = {});

    [[nodiscard]] static SiiCompileResult compile_checked(const esi::EsiDevice& device,
                                                          const SiiCompileOptions& opts = {});

    // Parses and validates an SII EEPROM binary image (including CRC-8 and all TLV categories).
    [[nodiscard]] static SiiSummary parse(std::span<const uint8_t> image);
};

}  // namespace simucat::sii
