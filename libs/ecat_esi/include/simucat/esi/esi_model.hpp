#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace simucat::esi {

enum class SyncManagerType : uint8_t {
    Unused  = 0,
    MBoxOut = 1,
    MBoxIn  = 2,
    Outputs = 3,
    Inputs  = 4,
};

enum class FmmuType : uint8_t {
    Unused    = 0,
    Outputs   = 1,
    Inputs    = 2,
    MBoxState = 3,
};

struct EsiVendor {
    uint32_t id = 0;
    std::string name;
};

struct EsiSyncManager {
    uint16_t start_address = 0;
    uint16_t default_size = 0;
    uint16_t min_size = 0;
    uint16_t max_size = 0;
    uint8_t control_byte = 0;
    uint8_t enable = 0;
    SyncManagerType type = SyncManagerType::Unused;
};

struct EsiFmmu {
    FmmuType type = FmmuType::Unused;
};

struct EsiPdoEntry {
    uint16_t index = 0;
    uint8_t sub_index = 0;
    uint8_t bit_len = 0;
    std::string name;
    std::string data_type;
};

struct EsiPdo {
    uint16_t index = 0;
    std::string name;
    int8_t sm = -1;  // -1 if unassigned
    bool fixed = false;
    bool mandatory = false;
    std::vector<uint16_t> excludes;
    std::vector<EsiPdoEntry> entries;
};

struct EsiCoeFlags {
    bool enabled = false;
    bool sdo_info = false;
    bool pdo_assign = false;
    bool pdo_config = false;
    bool pdo_upload = false;
    bool complete_access = false;
    bool segmented_sdo = true;
};

struct EsiMailbox {
    bool data_link_layer = true;
    EsiCoeFlags coe;
    bool foe = false;
    bool eoe = false;
    bool soe = false;
};

struct EsiDcOpMode {
    std::string name;
    std::string desc;
    uint16_t assign_activate = 0;
    uint32_t cycle_time_sync0 = 0;
    uint32_t cycle_time_sync0_factor = 0;
    int32_t shift_time_sync0 = 0;
    uint32_t cycle_time_sync1 = 0;
    uint32_t cycle_time_sync1_factor = 0;
    int32_t shift_time_sync1 = 0;
};

struct EsiObjectSubItem {
    uint8_t sub_idx = 0;
    // True when SubIdx/SubIndex was explicitly present in the ESI. Object
    // Info overrides must be merged by SubIdx, never by their position in the
    // (possibly sparse) DataType SubItem list.
    bool sub_idx_explicit = false;
    std::string name;
    std::string type;
    uint32_t bit_size = 0;
    uint32_t bit_offset = 0;
    std::string default_data;
    std::string default_string;
    std::string access;       // "ro", "rw", "wo"
    std::string access_restriction;  // e.g. "PreOP"
    std::string pdo_mapping;  // "R", "T", "RT", ""
};

struct EsiDataType {
    std::string name;
    // ETG.2000 DataType derivation. BaseType without ArrayInfo is an alias;
    // BaseType together with ArrayInfo describes a homogeneous array.
    std::string base_type;
    bool has_array_info = false;
    int32_t array_lbound = 0;
    uint32_t array_elements = 0;
    uint32_t bit_size = 0;
    std::vector<EsiObjectSubItem> sub_items;
};

struct EsiObject {
    uint16_t index = 0;
    std::string name;
    std::string type;
    uint32_t bit_size = 0;
    std::string default_data;
    std::string default_string;
    std::string access;
    std::string access_restriction;  // object-level e.g. "PreOP" on <Access>
    std::string pdo_mapping;
    std::vector<EsiObjectSubItem> sub_items;
};

struct EsiDevice {
    uint32_t vendor_id = 0;
    std::string vendor_name;
    uint32_t product_code = 0;
    uint32_t revision_no = 0;
    uint32_t serial_no = 0;
    std::string group_type;
    std::string name;
    std::string type_name;
    std::string physics = "YY";
    uint32_t profile_no = 0;
    uint32_t eeprom_byte_size = 2048;
    std::vector<uint8_t> eeprom_config_data;

    std::vector<EsiFmmu> fmmus;
    std::vector<EsiSyncManager> sync_managers;
    std::vector<EsiPdo> rx_pdos;
    std::vector<EsiPdo> tx_pdos;
    EsiMailbox mailbox;
    std::vector<EsiDcOpMode> dc_op_modes;
    std::vector<EsiDataType> data_types;
    std::vector<EsiObject> objects;
};

struct EsiFile {
    EsiVendor vendor;
    std::vector<EsiDevice> devices;

    [[nodiscard]] const EsiDevice* find_device(uint32_t product_code, uint32_t revision_no) const noexcept;
    // Returns a unique name/type match. If more than one device matches
    // (including a name of one device and the type of another), returns
    // nullptr instead of silently selecting the first entry.
    [[nodiscard]] const EsiDevice* find_device_by_name(std::string_view name) const noexcept;
    // Same lookup with a diagnostic for "not found" versus "ambiguous".
    // Supports optional "name:" and "type:" selector prefixes.
    [[nodiscard]] const EsiDevice* find_device_unique(std::string_view selector,
                                                      std::string* error_out = nullptr) const;
};

struct EsiParseResult {
    bool ok = false;
    EsiFile file;
    std::string error;
};

// ETG.2000 numeric helpers (support "#x1A00", "0x1A00", decimal)
[[nodiscard]] std::optional<uint64_t> parse_esi_uint(std::string_view text) noexcept;
[[nodiscard]] std::optional<int64_t> parse_esi_int(std::string_view text) noexcept;
[[nodiscard]] std::optional<std::vector<uint8_t>> parse_hex_bytes_checked(std::string_view hex);
[[nodiscard]] std::vector<uint8_t> parse_hex_bytes(std::string_view hex);

[[nodiscard]] EsiParseResult parse_esi_string(std::string_view xml);
[[nodiscard]] EsiParseResult parse_esi_file(const std::string& filepath);

// Returns an empty string when `device` has the minimum capability set needed
// by the Phase 1 Lexium CSP target (SM0..3, FMMUs, Rx/Tx PDOs, dictionary,
// CoE mailbox and DC modes).  Used to fail closed in the CLI and loader rather
// than reporting CRC-success for a structurally unusable device.
[[nodiscard]] std::string phase1_device_error(const EsiDevice& device);

}  // namespace simucat::esi
