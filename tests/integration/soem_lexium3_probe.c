/*
 * SimuCAT hardware probe for three real Lexium 18ME drives.
 *
 * Safety contract:
 * - No-enable discovery is the default.  SOEM may request PREOP and configure
 *   mailbox/address registers for SDO reads, but no axis is enabled and no
 *   process data is written unless the operator supplies --hold or --step
 *   together with --confirm-enable.
 * - Enabling requires exactly three slaves with the verified identity, the
 *   expected 12-byte RxPDO / 28-byte TxPDO layout and CSP support.
 * - Step mode checks the configured software position limits before moving.
 * - SIGINT/SIGTERM/SIGHUP request a controlled quick stop in the main loop.
 * - The initial C13.05 and synchronization-mode values are restored on exit.
 *
 * This is a bench tool, not a safety circuit.  It does not replace STO or
 * the machine's safety-rated controller.
 */
#include <errno.h>
#include <ethercat.h>
#include <inttypes.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#pragma pack(push, 1)
typedef struct {
    uint16_t controlword;
    int32_t target_position;
    uint16_t touch_probe_function;
    uint32_t physical_outputs;
} lexium_rxpdo_t;

typedef struct {
    uint16_t error_code;
    uint16_t statusword;
    int32_t position_actual;
    int16_t torque_actual;
    int32_t following_error_actual;
    uint16_t touch_probe_status;
    int32_t touch_probe_pos1;
    int32_t touch_probe_pos2;
    uint32_t digital_inputs;
} lexium_txpdo_t;
#pragma pack(pop)

static uint8_t io_map[4096];
static volatile sig_atomic_t g_stop_requested = 0;

static const uint32_t kLexiumVendor = 0x00000BC6U;
static const uint32_t kLexiumProduct = 0x00096041U;
static const uint32_t kLexiumRevision = 0x00000001U;

static void handle_signal(int signo) {
    (void)signo;
    g_stop_requested = 1;
}

static void sleep_us(int us) {
    struct timespec ts;
    ts.tv_sec = us / 1000000;
    ts.tv_nsec = (long)(us % 1000000) * 1000L;
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {
        if (g_stop_requested) break;
    }
}

static int sdo_read_u8(uint16_t slave, uint16_t index, uint8_t sub, uint8_t* out) {
    int size = (int)sizeof(*out);
    *out = 0;
    if (ec_SDOread(slave, index, sub, FALSE, &size, out, EC_TIMEOUTRXM) <= 0) return 0;
    return size == (int)sizeof(*out);
}

static int sdo_read_u16(uint16_t slave, uint16_t index, uint8_t sub, uint16_t* out) {
    int size = (int)sizeof(*out);
    *out = 0;
    if (ec_SDOread(slave, index, sub, FALSE, &size, out, EC_TIMEOUTRXM) <= 0) return 0;
    return size == (int)sizeof(*out);
}

static int sdo_read_i32(uint16_t slave, uint16_t index, uint8_t sub, int32_t* out) {
    int size = (int)sizeof(*out);
    *out = 0;
    if (ec_SDOread(slave, index, sub, FALSE, &size, out, EC_TIMEOUTRXM) <= 0) return 0;
    return size == (int)sizeof(*out);
}

static int sdo_read_i8(uint16_t slave, uint16_t index, uint8_t sub, int8_t* out) {
    int size = (int)sizeof(*out);
    *out = 0;
    if (ec_SDOread(slave, index, sub, FALSE, &size, out, EC_TIMEOUTRXM) <= 0) return 0;
    return size == (int)sizeof(*out);
}

static int sdo_read_u32(uint16_t slave, uint16_t index, uint8_t sub, uint32_t* out) {
    int size = (int)sizeof(*out);
    *out = 0;
    if (ec_SDOread(slave, index, sub, FALSE, &size, out, EC_TIMEOUTRXM) <= 0) return 0;
    return size == (int)sizeof(*out);
}

static int sdo_write_u16(uint16_t slave, uint16_t index, uint8_t sub, uint16_t value) {
    return ec_SDOwrite(slave, index, sub, FALSE, sizeof(value), &value, EC_TIMEOUTRXM) > 0;
}

static int restore_u16_verified(uint16_t slave, uint16_t index, uint8_t sub, uint16_t original) {
    uint16_t current = 0U;
    if (!sdo_read_u16(slave, index, sub, &current)) return 0;
    if (current == original) return 1;
    if (!sdo_write_u16(slave, index, sub, original)) return 0;
    return sdo_read_u16(slave, index, sub, &current) && current == original;
}

static int validate_factory_pdo_mapping(uint16_t slave) {
    static const uint32_t expected_rx[] = {
        0x60400010U, 0x607A0020U, 0x60B80010U, 0x60FE0120U};
    static const uint32_t expected_tx[] = {
        0x603F0010U, 0x60410010U, 0x60640020U, 0x60770010U, 0x60F40020U,
        0x60B90010U, 0x60BA0020U, 0x60BC0020U, 0x60FD0020U};
    uint8_t count = 0U;
    uint16_t assigned = 0U;

    if (!sdo_read_u8(slave, 0x1C12U, 0U, &count) || count != 1U ||
        !sdo_read_u16(slave, 0x1C12U, 1U, &assigned) || assigned != 0x1701U ||
        !sdo_read_u8(slave, 0x1701U, 0U, &count) || count != 4U) {
        return 0;
    }
    for (uint8_t i = 0U; i < 4U; ++i) {
        uint32_t mapping = 0U;
        if (!sdo_read_u32(slave, 0x1701U, (uint8_t)(i + 1U), &mapping) ||
            mapping != expected_rx[i]) return 0;
    }

    if (!sdo_read_u8(slave, 0x1C13U, 0U, &count) || count != 1U ||
        !sdo_read_u16(slave, 0x1C13U, 1U, &assigned) || assigned != 0x1B01U ||
        !sdo_read_u8(slave, 0x1B01U, 0U, &count) || count != 9U) {
        return 0;
    }
    for (uint8_t i = 0U; i < 9U; ++i) {
        uint32_t mapping = 0U;
        if (!sdo_read_u32(slave, 0x1B01U, (uint8_t)(i + 1U), &mapping) ||
            mapping != expected_tx[i]) return 0;
    }
    return 1;
}

static void send_quick_stop(int cycles) {
    struct timespec next_tick;
    clock_gettime(CLOCK_MONOTONIC, &next_tick);
    for (int cyc = 0; cyc < cycles; ++cyc) {
        for (int i = 1; i <= 3; ++i) {
            lexium_rxpdo_t* rx = (lexium_rxpdo_t*)ec_slave[i].outputs;
            if (rx == NULL) continue;
            rx->controlword = 0x0002U;
            rx->touch_probe_function = 0;
            rx->physical_outputs = 0;
        }
        ec_send_processdata();
        (void)ec_receive_processdata(EC_TIMEOUTRET);
        /* Keep DC phase across the stop ramp.  Cleanup must issue the full
         * stop even after a signal, so this loop is intentionally not
         * interruptible by g_stop_requested. */
        next_tick.tv_nsec += 1000000L;
        if (next_tick.tv_nsec >= 1000000000L) {
            ++next_tick.tv_sec;
            next_tick.tv_nsec -= 1000000000L;
        }
        while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next_tick, NULL) == EINTR) {}
    }
}

static void print_usage(const char* argv0) {
    fprintf(stderr,
            "Usage: %s <ifname> [--hold | --step <counts>] [--confirm-enable]\n"
            "       %s <ifname>                  # discovery only (no axis enable)\n"
            "Options:\n"
            "  --hold             enable all three axes and hold current position\n"
            "  --step N           enable, command N counts (-10000..10000), then command\n"
            "                     the starting position again (actual tracking is logged)\n"
            "  --confirm-enable   explicitly acknowledge that enabling moves real axes\n"
            "  --allow-mode-quirk accept a drive whose 6502h omits the CSP bit when mode\n"
            "                     display confirms CSP (requires explicit operator choice)\n"
            "  --help             show this message\n",
            argv0, argv0);
}

int main(int argc, char** argv) {
    if (argc < 2) {
        print_usage(argv[0]);
        return 2;
    }
    if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        print_usage(argv[0]);
        return 0;
    }
    setvbuf(stdout, NULL, _IOLBF, 0);
    const char* ifname = argv[1];
    int32_t step = 0;
    int action_count = 0;
    int wake = 0;
    int allow_mode_quirk = 0;
    for (int i = 2; i < argc; ++i) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage(argv[0]);
            return 0;
        }
        if (strcmp(argv[i], "--confirm-enable") == 0) {
            wake = 1;
        } else if (strcmp(argv[i], "--allow-mode-quirk") == 0) {
            allow_mode_quirk = 1;
        } else if (strcmp(argv[i], "--hold") == 0) {
            ++action_count;
            step = 0;
        } else if (strcmp(argv[i], "--step") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Missing value for --step\n");
                return 2;
            }
            const char* arg = argv[++i];
            // Real-axis commands are strict signed decimal counts: no leading
            // whitespace, plus sign, hex/octal prefix or trailing characters.
            const char* digit = arg;
            if (*digit == '-') ++digit;
            if (*digit == '\0') {
                fprintf(stderr, "Refusing --step outside [-10000, 10000] counts\n");
                return 2;
            }
            for (const char* q = digit; *q != '\0'; ++q) {
                if (*q < '0' || *q > '9') {
                    fprintf(stderr, "Refusing --step outside [-10000, 10000] counts\n");
                    return 2;
                }
            }
            char* end = NULL;
            errno = 0;
            long parsed = strtol(arg, &end, 10);
            if (errno != 0 || end == arg || *end != '\0' || parsed < -10000 || parsed > 10000) {
                fprintf(stderr, "Refusing --step outside [-10000, 10000] counts\n");
                return 2;
            }
            step = (int32_t)parsed;
            ++action_count;
        } else {
            fprintf(stderr, "Unknown argument: %s\n", argv[i]);
            print_usage(argv[0]);
            return 2;
        }
    }
    if (action_count > 1) {
        fprintf(stderr, "Choose exactly one of --hold and --step\n");
        return 2;
    }
    const int enable_requested = (action_count == 1);
    if (enable_requested && !wake) {
        fprintf(stderr,
                "Refusing to enable real axes without --confirm-enable. "
                "Use no-enable discovery or pass the explicit confirmation.\n");
        return 2;
    }
    if (wake && !enable_requested) {
        fprintf(stderr, "--confirm-enable requires either --hold or --step\n");
        return 2;
    }

    (void)signal(SIGINT, handle_signal);
    (void)signal(SIGTERM, handle_signal);
    (void)signal(SIGHUP, handle_signal);
    (void)signal(SIGQUIT, handle_signal);

    if (!ec_init(ifname)) {
        fprintf(stderr, "ec_init(%s) failed\n", ifname);
        return 1;
    }
    /* SOEM's ec_config_init() configures station addresses/mailboxes and
     * requests PREOP, which is required to read SDOs such as 6502h.  Discovery
     * is therefore no-enable, not a claim of zero register writes; it never
     * enables an axis or sends process data. */
    int rc = 1;
    int reached_op = 0;
    int stopped_cleanly = 0;
    int configured = 0;
    int healthy = 0;
    uint16_t orig_c13[3] = {0, 0, 0};
    uint16_t orig_sync32[3] = {0, 0, 0};
    uint16_t orig_sync33[3] = {0, 0, 0};
    int saved_c13 = 0;
    int saved_sync32 = 0;
    int saved_sync33 = 0;
    int32_t step_min_limit[3] = {0, 0, 0};
    int32_t step_max_limit[3] = {0, 0, 0};
    int32_t observed_min[3] = {0, 0, 0};
    int32_t observed_max[3] = {0, 0, 0};
    int32_t step_baseline[3] = {0, 0, 0};
    int step_tracking_started = 0;

    if (ec_config_init(FALSE) <= 0) {
        fprintf(stderr, "No slaves found\n");
        goto cleanup;
    }
    printf("[probe] %d slaves\n", ec_slavecount);
    if (ec_slavecount != 3) {
        fprintf(stderr, "This probe requires exactly three slaves\n");
        goto cleanup;
    }

    bool identity_ok = true;
    bool layout_ok = true;
    for (int i = 1; i <= 3; ++i) {
        uint32_t modes = 0;
        if (!sdo_read_u32((uint16_t)i, 0x6502U, 0U, &modes)) {
            fprintf(stderr, "cannot read 6502 on slave %d\n", i);
            goto cleanup;
        }
        printf("[probe] slave %d vendor=0x%08X product=0x%08X rev=0x%08X "
               "supported_modes=0x%08X (CSP bit7=%s)\n",
               i - 1, (unsigned)ec_slave[i].eep_man, (unsigned)ec_slave[i].eep_id,
               (unsigned)ec_slave[i].eep_rev, (unsigned)modes,
               (modes & 0x80U) ? "yes" : "no");
        if (ec_slave[i].eep_man != kLexiumVendor || ec_slave[i].eep_id != kLexiumProduct ||
            ec_slave[i].eep_rev != kLexiumRevision) {
            identity_ok = false;
        }
        if ((modes & 0x80U) == 0U) {
            if (allow_mode_quirk) {
                fprintf(stderr,
                        "[probe] WARNING: slave %d reports 6502h=0x%08X without CSP bit; "
                        "continuing only because --allow-mode-quirk was explicitly given\n",
                        i - 1, (unsigned)modes);
            } else {
                identity_ok = false;
            }
        }
        /* Process-data sizes and pointers are only reliable after
         * ec_config_map(); the exact 12/28-byte check runs below.  Check the
         * actual 1C12/1C13 assignments and 1701/1B01 mapping contents now, so
         * an equal-size but semantically different layout cannot pass the
         * post-map byte-count check and be coerced into these structs. */
        if (!validate_factory_pdo_mapping((uint16_t)i)) {
            fprintf(stderr, "slave %d does not expose the expected 1701h/1B01h factory mapping\n",
                    i - 1);
            layout_ok = false;
        }
    }
    if (!identity_ok || !layout_ok) {
        fprintf(stderr, "Refusing to enable: identity/PDO layout is not the expected LXM18ME CSP layout\n");
        goto cleanup;
    }

    for (int i = 1; i <= 3; ++i) {
        uint16_t v = 0;
        if (sdo_read_u16((uint16_t)i, 0x1C32U, 1U, &v)) printf("[probe] slave %d 1C32:1 sync_mode=%u\n", i - 1, v);
        if (sdo_read_u16((uint16_t)i, 0x1C33U, 1U, &v)) printf("[probe] slave %d 1C33:1 sync_mode=%u\n", i - 1, v);
        if (sdo_read_u16((uint16_t)i, 0x2013U, 6U, &v)) printf("[probe] slave %d C13.05 sync_setting=%u\n", i - 1, v);
    }

    if (!enable_requested) {
        printf("[probe] discovery complete; no axis enable or process-data writes; PREOP setup only\n");
        rc = 0;
        goto cleanup;
    }

    /* Save all configuration values we will temporarily change. */
    for (int i = 1; i <= 3; ++i) {
        if (!sdo_read_u16((uint16_t)i, 0x2013U, 6U, &orig_c13[i - 1]) ||
            orig_c13[i - 1] > 2U ||
            !sdo_read_u16((uint16_t)i, 0x1C32U, 1U, &orig_sync32[i - 1]) ||
            !sdo_read_u16((uint16_t)i, 0x1C33U, 1U, &orig_sync33[i - 1])) {
            fprintf(stderr, "cannot save valid sync configuration on slave %d\n", i - 1);
            goto cleanup;
        }
    }
    saved_c13 = 1;
    saved_sync32 = 1;
    saved_sync33 = 1;

    /* From this point on at least one drive may have been modified, even if
     * an error occurs part-way through the loop. */
    configured = 1;
    for (int i = 1; i <= 3; ++i) {
        if (!sdo_write_u16((uint16_t)i, 0x1C32U, 1U, 2U) ||
            !sdo_write_u16((uint16_t)i, 0x1C33U, 1U, 2U) ||
            !sdo_write_u16((uint16_t)i, 0x2013U, 6U, 2U)) {
            fprintf(stderr, "could not select DC sync mode / C13.05 on slave %d\n", i - 1);
            goto cleanup;
        }
        int8_t mode = 8;
        int8_t displayed_mode = 0;
        if (ec_SDOwrite((uint16_t)i, 0x6060U, 0U, FALSE, sizeof(mode), &mode, EC_TIMEOUTRXM) <= 0) {
            fprintf(stderr, "could not select CSP on slave %d\n", i - 1);
            goto cleanup;
        }
        if (!sdo_read_i8((uint16_t)i, 0x6061U, 0U, &displayed_mode) || displayed_mode != 8) {
            fprintf(stderr, "CSP mode was not accepted on slave %d (6061h=%d); refusing to enable\n",
                    i - 1, (int)displayed_mode);
            goto cleanup;
        }
    }

    /* Check soft limits before a step request. */
    int32_t initial[3] = {0, 0, 0};
    if (step != 0) {
        for (int i = 1; i <= 3; ++i) {
            if (!sdo_read_i32((uint16_t)i, 0x6064U, 0U, &initial[i - 1]) ||
                !sdo_read_i32((uint16_t)i, 0x607DU, 1U, &step_min_limit[i - 1]) ||
                !sdo_read_i32((uint16_t)i, 0x607DU, 2U, &step_max_limit[i - 1])) {
                fprintf(stderr, "cannot read 6064/607D on slave %d; refusing step\n", i - 1);
                goto cleanup;
            }
            const int64_t requested = (int64_t)initial[i - 1] + (int64_t)step;
            if (step_min_limit[i - 1] > step_max_limit[i - 1] ||
                requested < step_min_limit[i - 1] || requested > step_max_limit[i - 1]) {
                fprintf(stderr, "step on slave %d would leave software limits [%d, %d]\n",
                        i - 1, step_min_limit[i - 1], step_max_limit[i - 1]);
                goto cleanup;
            }
        }
    }

    /* Configure DC while still in PREOP.  ec_config_map() immediately requests
     * SAFEOP, and a drive with 1C32:1=2 rejects that without an active DC. */
    ec_configdc();
    const uint32_t cycle_ns = 1000000U;
    for (int i = 1; i <= 3; ++i) {
        ec_dcsync0((uint16_t)i, TRUE, cycle_ns, 0);
    }
    ec_config_map(&io_map);
    for (int i = 1; i <= 3; ++i) {
        if (ec_slave[i].Obytes != sizeof(lexium_rxpdo_t) ||
            ec_slave[i].Ibytes != sizeof(lexium_txpdo_t) ||
            ec_slave[i].outputs == NULL || ec_slave[i].inputs == NULL) {
            fprintf(stderr, "unexpected mapped PDO size on slave %d (%u/%u)\n",
                    i - 1, (unsigned)ec_slave[i].Obytes, (unsigned)ec_slave[i].Ibytes);
            goto cleanup;
        }
    }
    ec_statecheck(0, EC_STATE_SAFE_OP, EC_TIMEOUTSTATE * 4);
    ec_configdc();
    {
        uint8_t off = 0;
        for (int i = 1; i <= 3; ++i) {
            (void)ec_FPWR(ec_slave[i].configadr, 0x0981, 1, &off, EC_TIMEOUTRET3);
        }
        uint64_t common_start = 0;
        (void)ec_FPRD(ec_slave[1].configadr, 0x0910, 8, &common_start, EC_TIMEOUTRET3);
        common_start = ((common_start + cycle_ns * 10ULL + cycle_ns - 1ULL) / cycle_ns) * cycle_ns;
        for (int i = 1; i <= 3; ++i) {
            uint16_t addr = ec_slave[i].configadr;
            uint32_t cyc = cycle_ns;
            uint8_t on = 3;
            int w1 = ec_FPWR(addr, 0x09A0, 4, &cyc, EC_TIMEOUTRET3);
            int w2 = ec_FPWR(addr, 0x0990, 8, &common_start, EC_TIMEOUTRET3);
            int w3 = ec_FPWR(addr, 0x0981, 1, &on, EC_TIMEOUTRET3);
            if (w1 <= 0 || w2 <= 0 || w3 <= 0) {
                fprintf(stderr, "failed writing DC registers on slave %d: %d/%d/%d\n", i - 1, w1, w2, w3);
                goto cleanup;
            }
        }
        printf("[probe] common DC start time=%llu\n", (unsigned long long)common_start);
    }
    ec_readstate();
    printf("[probe] after config_map:");
    for (int i = 1; i <= 3; ++i) {
        printf(" %d:0x%02X(c=%04X)", i - 1, ec_slave[i].state, ec_slave[i].ALstatuscode);
    }
    printf("\n");

    sleep_us(150000);
    ec_slave[0].state = EC_STATE_OPERATIONAL;
    ec_send_processdata();
    ec_receive_processdata(EC_TIMEOUTRET);
    ec_writestate(0);
    for (int i = 0; i < 3000; ++i) {
        ec_send_processdata();
        ec_receive_processdata(EC_TIMEOUTRET);
        ec_statecheck(0, EC_STATE_OPERATIONAL, 2000);
        if ((ec_slave[0].state & EC_STATE_OPERATIONAL) == EC_STATE_OPERATIONAL) {
            reached_op = 1;
            break;
        }
        if (g_stop_requested) break;
        sleep_us(1000);
    }
    if (!reached_op) {
        ec_readstate();
        fprintf(stderr, "Failed to reach OP; states:");
        for (int i = 1; i <= 3; ++i) {
            fprintf(stderr, " %d:0x%02X(c=%04X)", i - 1, ec_slave[i].state, ec_slave[i].ALstatuscode);
        }
        fprintf(stderr, "\n");
        goto cleanup;
    }
    ec_readstate();
    printf("[probe] slave states after OP request:");
    for (int i = 1; i <= 3; ++i) {
        printf(" %d:0x%02X(c=%04X)", i - 1, ec_slave[i].state, ec_slave[i].ALstatuscode);
    }
    printf("\n");

    for (int i = 1; i <= 3; ++i) {
        initial[i - 1] = ((const lexium_txpdo_t*)ec_slave[i].inputs)->position_actual;
        observed_min[i - 1] = initial[i - 1];
        observed_max[i - 1] = initial[i - 1];
    }
    if (step != 0) {
        /* Re-check against the position observed after OP: the pre-enable
         * SDO sample must not allow a target outside the live 607D limits. */
        for (int i = 1; i <= 3; ++i) {
            const int64_t requested = (int64_t)initial[i - 1] + (int64_t)step;
            if (step_min_limit[i - 1] > step_max_limit[i - 1] ||
                requested < step_min_limit[i - 1] || requested > step_max_limit[i - 1]) {
                fprintf(stderr, "post-OP step on slave %d would leave software limits [%d, %d]\n",
                        i - 1, step_min_limit[i - 1], step_max_limit[i - 1]);
                goto cleanup;
            }
        }
    }
    printf("[probe] initial positions: %" PRId32 " %" PRId32 " %" PRId32 "\n",
           initial[0], initial[1], initial[2]);

    const int warmup = 200;
    const int total_cycles = 700;
    int completed_cycles = 0;
    int quickstop_requested = 0;
    uint16_t cw[3] = {0U, 0U, 0U};
    lexium_txpdo_t final_snapshot[3] = {{0}};
    int have_final = 0;
    struct timespec next_tick;
    clock_gettime(CLOCK_MONOTONIC, &next_tick);
    for (int cyc = 0; cyc < total_cycles; ++cyc) {
        if (g_stop_requested) {
            quickstop_requested = 1;
            break;
        }
        if (cyc < 20) {
            for (int i = 1; i <= 3; ++i) cw[i - 1] = 0x0080U;
        } else if (cyc < 40 || cyc < warmup) {
            for (int i = 1; i <= 3; ++i) cw[i - 1] = 0U;
        } else {
            for (int i = 1; i <= 3; ++i) {
                const lexium_txpdo_t* tx = (const lexium_txpdo_t*)ec_slave[i].inputs;
                const uint16_t st = (uint16_t)(tx->statusword & 0x006FU);
                if (st == 0x0040U || st == 0x0000U) cw[i - 1] = 0x0006U;
                else if (st == 0x0021U) cw[i - 1] = 0x0007U;
                else if (st == 0x0023U || st == 0x0027U) cw[i - 1] = 0x000FU;
            }
        }
        if (step != 0 && !step_tracking_started && cyc >= warmup + 150) {
            // Capture the baseline immediately before sending the first step
            // command.  Anchor here, not after the reply: the first cycle can
            // already move the axis and must count toward the acceptance.
            step_tracking_started = 1;
            for (int i = 1; i <= 3; ++i) {
                step_baseline[i - 1] =
                    ((const lexium_txpdo_t*)ec_slave[i].inputs)->position_actual;
                observed_min[i - 1] = step_baseline[i - 1];
                observed_max[i - 1] = step_baseline[i - 1];
            }
        }
        for (int i = 1; i <= 3; ++i) {
            lexium_rxpdo_t* rx = (lexium_rxpdo_t*)ec_slave[i].outputs;
            rx->controlword = cw[i - 1];
            rx->touch_probe_function = 0;
            rx->physical_outputs = 0;
            rx->target_position = initial[i - 1];
            if (step != 0 && cyc >= warmup + 150 && cyc < warmup + 300) {
                rx->target_position += step;
            }
        }
        ec_send_processdata();
        int wkc = ec_receive_processdata(EC_TIMEOUTRET);
        // Never perform stdio inside the real-time cyclic path: a slow
        // terminal write here can miss the next SYNC0.  Diagnostics are taken
        // from the final snapshot and printed after the quick stop.
        if (wkc != 9) {
            ec_readstate();
            fprintf(stderr, "WKC mismatch at cycle %d: %d states:", cyc, wkc);
            for (int k = 1; k <= 3; ++k) {
                fprintf(stderr, " %d:0x%02X(c=%04X)", k - 1, ec_slave[k].state, ec_slave[k].ALstatuscode);
            }
            fprintf(stderr, "\n");
            quickstop_requested = 1;
            break;
        }
        for (int i = 1; i <= 3; ++i) {
            if (step != 0 && !step_tracking_started) continue;
            const int32_t pos = ((const lexium_txpdo_t*)ec_slave[i].inputs)->position_actual;
            if (pos < observed_min[i - 1]) observed_min[i - 1] = pos;
            if (pos > observed_max[i - 1]) observed_max[i - 1] = pos;
        }
        if (cyc == total_cycles - 1) {
            // Snapshot only; do not print or perform SDO reads inside the
            // cyclic path.  A blocking print would miss the next SYNC0 and
            // can produce a real 0x8700 sync error before the quick stop.
            healthy = 1;
            for (int i = 1; i <= 3; ++i) {
                const lexium_txpdo_t* tx = (const lexium_txpdo_t*)ec_slave[i].inputs;
                final_snapshot[i - 1] = *tx;
                if ((tx->statusword & 0x006FU) != 0x0027U || tx->error_code != 0U) healthy = 0;
            }
            have_final = 1;
        }
        completed_cycles = cyc + 1;
        next_tick.tv_nsec += (long)cycle_ns;
        if (next_tick.tv_nsec >= 1000000000L) {
            next_tick.tv_sec += next_tick.tv_nsec / 1000000000L;
            next_tick.tv_nsec %= 1000000000L;
        }
        while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next_tick, NULL) == EINTR) {
            if (g_stop_requested) break;
        }
    }

    /* Always issue a quick stop before disabling, including on signal/error. */
    if (reached_op) {
        send_quick_stop(120);
        quickstop_requested = 1;
        int post_ok = 1;
        for (int i = 1; i <= 3; ++i) {
            const lexium_txpdo_t* tx = (const lexium_txpdo_t*)ec_slave[i].inputs;
            printf("[probe] after quick-stop axis%d sw=0x%04X pos=%" PRId32 " err=0x%04X\n",
                   i - 1, tx->statusword, tx->position_actual, tx->error_code);
            if ((tx->statusword & 0x004FU) != 0x0040U || tx->error_code != 0U) post_ok = 0;
        }
        stopped_cleanly = post_ok;
    }

    if (have_final) {
        printf("[probe] final:");
        for (int i = 1; i <= 3; ++i) {
            const lexium_txpdo_t* tx = &final_snapshot[i - 1];
            printf(" axis%d[sw=0x%04X pos=%" PRId32 " err=0x%04X]", i - 1,
                   tx->statusword, tx->position_actual, tx->error_code);
        }
        printf("\n[probe] observed positions (step baseline for --step) -> min .. max -> final:");
        const int32_t abs_step = step < 0 ? -step : step;
        const int32_t required_excursion = abs_step / 10 > 1 ? abs_step / 10 : 1;
        for (int i = 1; i <= 3; ++i) {
            const int32_t baseline = step != 0 ? step_baseline[i - 1] : initial[i - 1];
            printf(" axis%d[%" PRId32 " -> %" PRId32 " .. %" PRId32 " -> %" PRId32 "]",
                   i - 1, baseline, observed_min[i - 1], observed_max[i - 1],
                   final_snapshot[i - 1].position_actual);
            if (step > 0 && observed_max[i - 1] - baseline < required_excursion) healthy = 0;
            if (step < 0 && baseline - observed_min[i - 1] < required_excursion) healthy = 0;
        }
        printf("\n");
    }

    if (healthy && completed_cycles == total_cycles && stopped_cleanly && quickstop_requested) rc = 0;

cleanup:
    if (reached_op && !stopped_cleanly && ec_slave[1].outputs != NULL) {
        send_quick_stop(120);
    }
    if (configured) {
        int restore_ok = 1;
        for (int i = 1; i <= 3; ++i) {
            if (saved_c13 && orig_c13[i - 1] <= 2U &&
                !restore_u16_verified((uint16_t)i, 0x2013U, 6U, orig_c13[i - 1])) {
                fprintf(stderr, "C13.05 restore/verification failed on slave %d\n", i - 1);
                restore_ok = 0;
            }
            if (saved_sync32 &&
                !restore_u16_verified((uint16_t)i, 0x1C32U, 1U, orig_sync32[i - 1])) {
                fprintf(stderr, "1C32:1 restore/verification failed on slave %d\n", i - 1);
                restore_ok = 0;
            }
            if (saved_sync33 &&
                !restore_u16_verified((uint16_t)i, 0x1C33U, 1U, orig_sync33[i - 1])) {
                fprintf(stderr, "1C33:1 restore/verification failed on slave %d\n", i - 1);
                restore_ok = 0;
            }
        }
        if (restore_ok) {
            printf("[probe] verified restored C13.05 and sync mode settings on all axes\n");
        } else {
            rc = 1;
        }
    }
    /* Discovery is no-enable, not zero-register-write: SOEM requests PREOP so
     * SDO reads work.  Only an enable/configuration attempt leaves the drive
     * in INIT to guarantee a known disabled state. */
    if (enable_requested && (configured || reached_op)) {
        ec_slave[0].state = EC_STATE_INIT;
        (void)ec_writestate(0);
    }
    ec_close();
    return rc;
}
