#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "simucat/esi/esi_model.hpp"
#include "simucat/sim/mailbox_router.hpp"

namespace simucat::sim {

// Standard CANopen / CoE Data Type Codes (ETG.1000.6 Table 61)
namespace coe_type {
inline constexpr uint16_t kBool          = 0x0001U;
inline constexpr uint16_t kInt8          = 0x0002U;
inline constexpr uint16_t kInt16         = 0x0003U;
inline constexpr uint16_t kInt32         = 0x0004U;
inline constexpr uint16_t kUint8         = 0x0005U;
inline constexpr uint16_t kUint16        = 0x0006U;
inline constexpr uint16_t kUint32        = 0x0007U;
inline constexpr uint16_t kReal32        = 0x0008U;
inline constexpr uint16_t kVisibleString = 0x0009U;
inline constexpr uint16_t kInt64         = 0x0015U;
inline constexpr uint16_t kUint64        = 0x001BU;
}  // namespace coe_type

// Standard CANopen / CoE SDO Abort Codes (ETG.1000.6 Table 41)
namespace sdo_abort {
inline constexpr uint32_t kToggleBitNotAlternated = 0x05030000U;
inline constexpr uint32_t kCommandSpecifierInvalid = 0x05040001U;
inline constexpr uint32_t kUnsupportedAccess      = 0x06010000U;
inline constexpr uint32_t kWriteOnlyObject        = 0x06010001U;
inline constexpr uint32_t kReadOnlyObject         = 0x06010002U;
inline constexpr uint32_t kSubIndexCannotBeWritten = 0x06010003U;
inline constexpr uint32_t kObjectNotExist         = 0x06020000U;
inline constexpr uint32_t kCannotMapToPdo         = 0x06040041U;
inline constexpr uint32_t kGeneralParamIncompat   = 0x06040043U;
inline constexpr uint32_t kDataTypeLengthMismatch = 0x06070010U;
inline constexpr uint32_t kDataTypeTooHigh        = 0x06070012U;
inline constexpr uint32_t kDataTypeTooLow         = 0x06070013U;
inline constexpr uint32_t kSubIndexNotExist       = 0x06090011U;
inline constexpr uint32_t kValueRangeExceeded     = 0x06090030U;
inline constexpr uint32_t kGeneralError           = 0x08000000U;
inline constexpr uint32_t kInvalidStateForAccess  = 0x08000022U;
}  // namespace sdo_abort

enum class OdAccess : uint16_t {
    RO       = 0x0007U,  // Read in PreOp/SafeOp/Op
    RW       = 0x003FU,  // Read+Write in PreOp/SafeOp/Op
    RW_PreOp = 0x000FU,  // Read in all, Write only in PreOp
    WO       = 0x0038U,  // Write only
};

struct OdSubEntry {
    uint8_t sub_index = 0;
    std::string name;
    uint16_t data_type = coe_type::kUint32;
    uint16_t bit_length = 32;
    OdAccess access = OdAccess::RW;
    bool rx_pdo_mappable = false;
    bool tx_pdo_mappable = false;
    std::vector<uint8_t> data;

    // Optional write validation hook returning 0 on OK or SDO Abort Code on failure
    std::function<uint32_t(std::span<const uint8_t>)> on_write;

    // Notification for programmatic typed setters (set_u8/16/32...).  Unlike
    // on_write this is not a validation hook: direct OD mutation may
    // deliberately inject invalid state; devices can use it to observe raw
    // writes without a read-back comparison heuristic (e.g. 60FE:1 command).
    std::function<void(std::span<const uint8_t>)> on_direct_write;

    // Side-effect hook that must only run once a write is finally committed
    // (after the SDO acknowledge was queued, or after a cyclic PDO commit).
    // Validation failures/aborted ACKs never invoke it.
    std::function<void(std::span<const uint8_t>)> on_commit;
};

struct OdObject {
    uint16_t index = 0;
    std::string name;
    uint8_t object_code = 7;  // 7=VAR, 8=ARRAY, 9=RECORD
    uint16_t data_type = coe_type::kUint32;
    std::map<uint8_t, OdSubEntry> subs;

    // Optional object-level consistency check.  It runs after a complete
    // (atomic) SDO write has populated all subindices, which is necessary for
    // cross-subindex constraints such as 607Dh min <= max.
    std::function<uint32_t(const OdObject&)> validate;
};

struct MappedPdoEntry {
    uint16_t index = 0;
    uint8_t sub_index = 0;
    uint8_t bit_len = 0;
};

// CoE Object Dictionary with dynamic RxPDO/TxPDO mapping support (0x1C12/0x1C13/0x1600/0x1A00).
class CoeObjectDict {
public:
    // Adds/overrides all object dictionary entries described by an ESI device,
    // including default values, access flags and PDO mapping metadata.
    void load_esi_device(const esi::EsiDevice& device);

    OdObject& ensure_object(uint16_t index, std::string name, uint8_t obj_code, uint16_t data_type);

    OdSubEntry& add_entry(uint16_t index,
                          uint8_t sub_index,
                          std::string name,
                          uint16_t data_type,
                          uint16_t bit_length,
                          OdAccess access,
                          std::span<const uint8_t> initial_value,
                          bool rx_mappable = false,
                          bool tx_mappable = false);

    OdSubEntry& add_u8(uint16_t idx, uint8_t sub, std::string name, uint8_t val, OdAccess acc = OdAccess::RW, bool rx = false, bool tx = false);
    OdSubEntry& add_i8(uint16_t idx, uint8_t sub, std::string name, int8_t val, OdAccess acc = OdAccess::RW, bool rx = false, bool tx = false);
    OdSubEntry& add_u16(uint16_t idx, uint8_t sub, std::string name, uint16_t val, OdAccess acc = OdAccess::RW, bool rx = false, bool tx = false);
    OdSubEntry& add_i16(uint16_t idx, uint8_t sub, std::string name, int16_t val, OdAccess acc = OdAccess::RW, bool rx = false, bool tx = false);
    OdSubEntry& add_u32(uint16_t idx, uint8_t sub, std::string name, uint32_t val, OdAccess acc = OdAccess::RW, bool rx = false, bool tx = false);
    OdSubEntry& add_i32(uint16_t idx, uint8_t sub, std::string name, int32_t val, OdAccess acc = OdAccess::RW, bool rx = false, bool tx = false);
    OdSubEntry& add_string(uint16_t idx, uint8_t sub, std::string name, const std::string& val, OdAccess acc = OdAccess::RO);

    [[nodiscard]] OdObject* find_object(uint16_t index) noexcept;
    [[nodiscard]] const OdObject* find_object(uint16_t index) const noexcept;
    [[nodiscard]] OdSubEntry* find_entry(uint16_t index, uint8_t sub_index) noexcept;
    [[nodiscard]] const OdSubEntry* find_entry(uint16_t index, uint8_t sub_index) const noexcept;
    [[nodiscard]] const std::map<uint16_t, OdObject>& objects() const noexcept { return objects_; }

    // Typed convenience accessors
    [[nodiscard]] uint8_t get_u8(uint16_t idx, uint8_t sub = 0) const noexcept;
    [[nodiscard]] int8_t get_i8(uint16_t idx, uint8_t sub = 0) const noexcept;
    [[nodiscard]] uint16_t get_u16(uint16_t idx, uint8_t sub = 0) const noexcept;
    [[nodiscard]] int16_t get_i16(uint16_t idx, uint8_t sub = 0) const noexcept;
    [[nodiscard]] uint32_t get_u32(uint16_t idx, uint8_t sub = 0) const noexcept;
    [[nodiscard]] int32_t get_i32(uint16_t idx, uint8_t sub = 0) const noexcept;

    void set_u8(uint16_t idx, uint8_t sub, uint8_t val);
    void set_i8(uint16_t idx, uint8_t sub, int8_t val);
    void set_u16(uint16_t idx, uint8_t sub, uint16_t val);
    void set_i16(uint16_t idx, uint8_t sub, int16_t val);
    void set_u32(uint16_t idx, uint8_t sub, uint32_t val);
    void set_i32(uint16_t idx, uint8_t sub, int32_t val);

    // Rebuilds cached RxPDO / TxPDO active mappings from 0x1C12/0x1C13 and 0x1600../0x1A00..
    void rebuild_pdo_maps();

    // Optional process-data capacities from the live SM2/SM3 configuration.
    void set_pdo_limits(std::size_t rx_bytes, std::size_t tx_bytes) noexcept {
        rx_pdo_limit_bytes_ = rx_bytes;
        tx_pdo_limit_bytes_ = tx_bytes;
        pdo_limits_set_ = true;
    }

    // Returns 0 or a standard SDO Abort Code if an active mapping is invalid.
    // When check_sm_limits is true (used on PREOP->SAFEOP / SAFEOP->OP),
    // enforces the live SM2/SM3 register lengths; PREOP SDO writes pass false
    // so masters can assign a larger PDO (e.g. 1702h) before resizing SM2.
    [[nodiscard]] uint32_t validate_pdo_configuration(bool check_sm_limits = true) const;

    // Validates one PDO mapping object (0x1600..0x17FF / 0x1A00..0x1BFF),
    // irrespective of whether it is currently assigned by 0x1C12/0x1C13.
    [[nodiscard]] uint32_t validate_pdo_mapping_object(uint16_t pdo_index) const;

    [[nodiscard]] const std::vector<MappedPdoEntry>& rx_pdo_map() const noexcept { return rx_pdo_map_; }
    [[nodiscard]] const std::vector<MappedPdoEntry>& tx_pdo_map() const noexcept { return tx_pdo_map_; }
    [[nodiscard]] std::size_t rx_pdo_byte_size() const noexcept { return rx_pdo_bytes_; }
    [[nodiscard]] std::size_t tx_pdo_byte_size() const noexcept { return tx_pdo_bytes_; }

    // Unpacks SM2 buffer into mapped OD entries; packs mapped OD entries into SM3 buffer.
    void unpack_rx_pdo(std::span<const uint8_t> sm2_buf);
    void pack_tx_pdo(std::span<uint8_t> sm3_buf) const;

    // A cyclic PDO write has no SDO abort channel.  Validation failures are
    // therefore latched here so a device can turn them into a visible fault
    // instead of silently keeping the previous value.  The last failure stays
    // available for diagnostics until taken/cleared.
    struct PdoWriteFailure {
        uint16_t index = 0;
        uint8_t sub_index = 0;
        uint32_t abort_code = 0;
    };
    [[nodiscard]] const std::optional<PdoWriteFailure>& pdo_write_failure() const noexcept {
        return pdo_write_failure_;
    }
    [[nodiscard]] uint64_t pdo_write_failure_count() const noexcept {
        return pdo_write_failure_count_;
    }
    [[nodiscard]] std::optional<PdoWriteFailure> take_pdo_write_failure() noexcept;
    void clear_pdo_write_failure() noexcept;

    // Deferred post-commit side effects.  A successful low-level write queues
    // the on_commit callback with the committed bytes; SDO handling flushes
    // only after the reply was queued and otherwise restores its snapshot.
    // Cyclic PDO commits flush at the end of unpack_rx_pdo().
    void queue_commit_action(uint16_t index, uint8_t sub_index, std::span<const uint8_t> data);
    void flush_commit_actions();
    void discard_commit_actions() noexcept { pending_commit_actions_.clear(); }

private:
    std::map<uint16_t, OdObject> objects_;
    std::vector<MappedPdoEntry> rx_pdo_map_;
    std::vector<MappedPdoEntry> tx_pdo_map_;
    std::size_t rx_pdo_bytes_ = 0;
    std::size_t tx_pdo_bytes_ = 0;
    std::size_t rx_pdo_limit_bytes_ = 0;
    std::size_t tx_pdo_limit_bytes_ = 0;
    bool pdo_limits_set_ = false;
    std::optional<PdoWriteFailure> pdo_write_failure_;
    uint64_t pdo_write_failure_count_ = 0;
    std::vector<std::function<void()>> pending_commit_actions_;
};

// Full CoE Server implementing SDO Expedited, Segmented, Complete Access, and SDO Info.
class CoeEngine final : public IMailboxProtocolHandler {
public:
    explicit CoeEngine(CoeObjectDict& od, uint16_t max_mailbox_bytes = 128);

    void set_max_mailbox_bytes(uint16_t bytes) noexcept { max_mailbox_bytes_ = bytes; }
    void set_mailbox_size_provider(std::function<uint16_t()> fn) { mailbox_size_provider_ = std::move(fn); }
    void set_is_preop_provider(std::function<bool()> fn) { is_preop_ = std::move(fn); }
    // Returns {free mailbox TX queue slots, free queued bytes}; used to fail an
    // ODList as a whole rather than silently losing trailing fragments.
    void set_tx_budget_provider(
        std::function<std::pair<std::size_t, std::size_t>()> fn) {
        tx_budget_provider_ = std::move(fn);
    }
    // AL INIT aborts any in-flight segmented SDO transaction on this slave.
    void reset_sdo_session() noexcept;

    void on_mailbox_message(const MailboxHeader& hdr,
                            std::span<const uint8_t> payload,
                            const SendReplyFn& send_reply) override;

private:
    [[nodiscard]] uint16_t effective_mailbox_bytes() const noexcept;
    void handle_sdo_request(std::span<const uint8_t> sdo, const SendReplyFn& send_reply);
    void handle_sdo_info(std::span<const uint8_t> info, const SendReplyFn& send_reply);

    bool send_sdo_abort(uint16_t index, uint8_t sub_index, uint32_t abort_code, const SendReplyFn& send_reply);
    [[nodiscard]] bool in_preop() const noexcept;

    uint32_t read_od_value(uint16_t index, uint8_t sub_index, bool complete_access, std::vector<uint8_t>& out);
    uint32_t write_od_value(uint16_t index, uint8_t sub_index, bool complete_access, std::span<const uint8_t> data);

    // Active segmented transfer state
    struct SegmentedState {
        bool active = false;
        bool is_upload = false;
        bool complete_access = false;
        bool has_size = false;
        uint16_t index = 0;
        uint8_t sub_index = 0;
        uint8_t expected_toggle = 0;
        uint32_t total_size = 0;
        std::size_t offset = 0;
        std::vector<uint8_t> buffer;
    };

    CoeObjectDict& od_;
    uint16_t max_mailbox_bytes_ = 128;
    std::function<uint16_t()> mailbox_size_provider_;
    std::function<bool()> is_preop_;
    std::function<std::pair<std::size_t, std::size_t>()> tx_budget_provider_;
    SegmentedState seg_;
};

}  // namespace simucat::sim
