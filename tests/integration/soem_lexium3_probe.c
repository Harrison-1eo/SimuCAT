/*
 * Safe SOEM hardware probe for three real Lexium 18ME drives.
 *
 * - Reads identity / drive capability through CoE.
 * - Enters OP with factory PDO mapping and DC SYNC0.
 * - Enables the PDS state machine and holds each axis at its current
 *   measured position (no commanded displacement by default).
 * - Optional --step N commands a tiny N-count movement after enable and
 *   returns to the initial position; default is 0 (pure hold).
 *
 * This is intended for a test bench only.  It never disables a drive's
 * hardware safety circuit and relies on the SM2 communication watchdog when
 * the process exits unexpectedly.
 */
#include <ethercat.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <unistd.h>

#pragma pack(push, 1)
typedef struct {
    uint16_t controlword;
    int32_t  target_position;
    uint16_t touch_probe_function;
    uint32_t physical_outputs;
} lexium_rxpdo_t;

typedef struct {
    uint16_t error_code;
    uint16_t statusword;
    int32_t  position_actual;
    int16_t  torque_actual;
    int32_t  following_error_actual;
    uint16_t touch_probe_status;
    int32_t  touch_probe_pos1;
    int32_t  touch_probe_pos2;
    uint32_t digital_inputs;
} lexium_txpdo_t;
#pragma pack(pop)

static uint8_t io_map[4096];

static void sleep_us(int us) {
    struct timespec ts;
    ts.tv_sec = us / 1000000;
    ts.tv_nsec = (us % 1000000) * 1000L;
    nanosleep(&ts, NULL);
}

static int sdo_read_u16(uint16_t slave, uint16_t index, uint8_t sub, uint16_t* out) {
    int size = (int)sizeof(*out);
    *out = 0;
    if (ec_SDOread(slave, index, sub, FALSE, (&size), out, EC_TIMEOUTRXM) <= 0) return 0;
    return size == (int)sizeof(*out);
}

static int sdo_read_i32(uint16_t slave, uint16_t index, uint8_t sub, int32_t* out) {
    int size = (int)sizeof(*out);
    *out = 0;
    if (ec_SDOread(slave, index, sub, FALSE, &size, out, EC_TIMEOUTRXM) <= 0) return 0;
    return size == (int)sizeof(*out);
}

int main(int argc, char** argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <ifname> [--step <counts>]\n", argv[0]);
        return 2;
    }
    const char* ifname = argv[1];
    int32_t step = 0;
    if (argc >= 4 && strcmp(argv[2], "--step") == 0) step = (int32_t)strtol(argv[3], NULL, 0);
    if (step < -10000 || step > 10000) {
        fprintf(stderr, "Refusing step outside [-10000, 10000] counts for the hardware probe\n");
        return 2;
    }

    if (!ec_init(ifname)) {
        fprintf(stderr, "ec_init(%s) failed\n", ifname);
        return 1;
    }
    int rc = 1;
    int reached_op = 0;
    int healthy = 1;
    if (ec_config_init(FALSE) <= 0) {
        fprintf(stderr, "No slaves found\n");
        goto cleanup;
    }
    printf("[probe] %d slaves\n", ec_slavecount);
    if (ec_slavecount < 3) {
        fprintf(stderr, "This probe expects 3 slaves\n");
        goto cleanup;
    }
    for (int i = 1; i <= 3; ++i) {
        int32_t modes = 0;
        if (!sdo_read_i32((uint16_t)i, 0x6502, 0, &modes)) {
            fprintf(stderr, "cannot read 6502 on slave %d\n", i);
            goto cleanup;
        }
        printf("[probe] slave %d vendor=0x%08X product=0x%08X rev=0x%08X "
               "supported_modes=0x%08X (CSP bit7=%s)\n",
               i - 1, (unsigned)ec_slave[i].eep_man, (unsigned)ec_slave[i].eep_id,
               (unsigned)ec_slave[i].eep_rev, (unsigned)modes,
               (modes & 0x80U) ? "yes" : "no");
        /* IEC 61800-7-201 / CiA 402-2 6502h uses bit (mode - 1), so CSP (mode 8)
         * is bit 7 (0x80). Real LXM18ME drives report 0x3AD (bits 0,2,3,5,7,8,9). */
    }

    for (int i = 1; i <= 3; ++i) {
        uint16_t v = 0, supported = 0;
        if (sdo_read_u16((uint16_t)i, 0x1C32, 1, &v)) printf("[probe] slave %d 1C32:1 sync_mode=%u\n", i - 1, v);
        if (sdo_read_u16((uint16_t)i, 0x1C33, 1, &v)) printf("[probe] slave %d 1C33:1 sync_mode=%u\n", i - 1, v);
        if (sdo_read_u16((uint16_t)i, 0x1C32, 4, &supported)) printf("[probe] slave %d 1C32:4 supported=0x%X\n", i - 1, supported);
        if (sdo_read_u16((uint16_t)i, 0x1C33, 4, &supported)) printf("[probe] slave %d 1C33:4 supported=0x%X\n", i - 1, supported);
        if (sdo_read_u16((uint16_t)i, 0x2013, 6, &v)) printf("[probe] slave %d C13.05 sync_setting=%u\n", i - 1, v);
    }

    for (int i = 1; i <= 3; ++i) {
        uint16_t sync = 2;
        if (ec_SDOwrite((uint16_t)i, 0x1C32, 1, FALSE, sizeof(sync), &sync, EC_TIMEOUTRXM) <= 0 ||
            ec_SDOwrite((uint16_t)i, 0x1C33, 1, FALSE, sizeof(sync), &sync, EC_TIMEOUTRXM) <= 0) {
            fprintf(stderr, "could not select DC sync mode on slave %d\n", i);
            goto cleanup;
        }
        int8_t mode = 8;
        if (ec_SDOwrite((uint16_t)i, 0x6060, 0, FALSE, sizeof(mode), &mode, EC_TIMEOUTRXM) <= 0) {
            fprintf(stderr, "could not select CSP on slave %d\n", i);
            goto cleanup;
        }
        /* C13.05: 1 = strict sync1 (<1 us host jitter), 2 = sync2 (>1 us).
         * The non-RT Linux test host must use sync2 or the drive can raise
         * Er74.1/0x8700 when process-data timing jitters. */
        uint16_t sync_setting = 2;
        if (ec_SDOwrite((uint16_t)i, 0x2013, 6, FALSE, sizeof(sync_setting), &sync_setting,
                        EC_TIMEOUTRXM) <= 0) {
            fprintf(stderr, "could not set C13.05 sync2 on slave %d\n", i);
            goto cleanup;
        }
    }
    /* Configure DC while still in PREOP.  ec_config_map() immediately requests
     * SAFEOP, and a drive with 1C32:1=2 rejects that without an active DC. */
    ec_configdc();
    const uint32_t cycle_ns = 1000000U;
    for (int i = 1; i <= 3; ++i) ec_dcsync0((uint16_t)i, TRUE, cycle_ns, 0);
    for (int i = 1; i <= 3; ++i) {
        uint8_t act = 0;
        uint32_t cyc = 0;
        uint16_t addr = ec_slave[i].configadr;
        (void)ec_FPRD(addr, 0x0981, 1, &act, EC_TIMEOUTRET3);
        (void)ec_FPRD(addr, 0x09A0, 4, &cyc, EC_TIMEOUTRET3);
        printf("[probe] slave %d DC after dcsync: act=0x%02X cycle=%u\n", i - 1, act,
               (unsigned)cyc);
    }
    ec_config_map(&io_map);
    ec_statecheck(0, EC_STATE_SAFE_OP, EC_TIMEOUTSTATE * 4);
    /* ec_config_map() rewrites the SM/FMMU state. Re-apply the normal SOEM DC
     * alignment and start-time calculation once all slaves are in SAFEOP;
     * the pre-map DC activation only existed to get past SAFEOP safely. */
    ec_configdc();
    /* SOEM reads the slaves' clocks sequentially; rounding each to a cycle
     * boundary can yield starts one millisecond apart, which real Lexium
     * drives reject.  Disable the comparators, write one common start to
     * all three, then re-enable. */
    {
        uint8_t off = 0;
        for (int i = 1; i <= 3; ++i) (void)ec_FPWR(ec_slave[i].configadr, 0x0981, 1, &off, EC_TIMEOUTRET3);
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
    for (int i = 1; i <= 3; ++i) printf(" %d:0x%02X(c=%04X)", i - 1, ec_slave[i].state, ec_slave[i].ALstatuscode);
    printf("\n");
    uint64_t nows[3] = {0, 0, 0};
    for (int i = 1; i <= 3; ++i) (void)ec_FPRD(ec_slave[i].configadr, 0x0910, 8, &nows[i - 1], EC_TIMEOUTRET3);
    for (int i = 1; i <= 3; ++i) {
        uint8_t act = 0;
        uint64_t start = 0;
        uint16_t addr = ec_slave[i].configadr;
        uint16_t sync = 0;
        (void)ec_FPRD(addr, 0x0981, 1, &act, EC_TIMEOUTRET3);
        (void)ec_FPRD(addr, 0x0990, 8, &start, EC_TIMEOUTRET3);
        (void)sdo_read_u16((uint16_t)i, 0x1C32, 1, &sync);
        printf("[probe] after map slave %d act=0x%02X sync=%u now=%llu start=%llu delta=%lld\n",
               i - 1, act, sync, (unsigned long long)nows[i - 1], (unsigned long long)start,
               (long long)(nows[i - 1] - start));
    }
    /* Let the re-programmed SYNC0 start time pass; an OP request before the
     * first DC pulse can make the LXM report "no sync signal" (0x8700). */
    sleep_us(150000);
    ec_slave[0].state = EC_STATE_OPERATIONAL;
    ec_send_processdata();
    ec_receive_processdata(EC_TIMEOUTRET);
    ec_writestate(0);
    for (int i = 0; i < 3000; ++i) {
        ec_send_processdata();
        ec_receive_processdata(EC_TIMEOUTRET);
        ec_statecheck(0, EC_STATE_OPERATIONAL, 2000);
        if (ec_slave[0].state == EC_STATE_OPERATIONAL) { reached_op = 1; break; }
        sleep_us(1000);
    }
    if (!reached_op) {
        ec_readstate();
        fprintf(stderr, "Failed to reach OP; states:");
        for (int i = 1; i <= 3; ++i) fprintf(stderr, " %d:0x%02X(c=%04X)", i - 1,
            ec_slave[i].state, ec_slave[i].ALstatuscode);
        fprintf(stderr, "\n");
        for (int i = 1; i <= 3; ++i) {
            uint16_t v = 0;
            if (sdo_read_u16((uint16_t)i, 0x1C32, 1, &v)) fprintf(stderr, " %d 1C32:1=%u", i - 1, v);
            if (sdo_read_u16((uint16_t)i, 0x1C33, 1, &v)) fprintf(stderr, " 1C33:1=%u", v);
        }
        fprintf(stderr, "\n");
        goto cleanup;
    }
    ec_readstate();
    printf("[probe] slave states after OP request:");
    for (int i = 1; i <= 3; ++i) printf(" %d:0x%02X(c=%04X)", i - 1, ec_slave[i].state, ec_slave[i].ALstatuscode);
    printf("\n");

    int32_t initial[3] = {0, 0, 0};
    for (int i = 1; i <= 3; ++i) initial[i - 1] = ((const lexium_txpdo_t*)ec_slave[i].inputs)->position_actual;
    printf("[probe] initial positions: %" PRId32 " %" PRId32 " %" PRId32 "\n",
           initial[0], initial[1], initial[2]);

    const int warmup = 200;
    uint16_t cw[3] = {0U, 0U, 0U};
    uint16_t last_err[3] = {0, 0, 0};
    struct timespec next_tick;
    clock_gettime(CLOCK_MONOTONIC, &next_tick);
    for (int cyc = 0; cyc < 700; ++cyc) {
        int i;
        if (cyc < 20) {
            for (i = 1; i <= 3; ++i) cw[i - 1] = 0x0080U;  // clear fault from a previous run
        } else if (cyc < 40 || cyc < warmup) {
            for (i = 1; i <= 3; ++i) cw[i - 1] = 0U;  // allow SYNC0 to become active
        } else {
            for (i = 1; i <= 3; ++i) {
                const lexium_txpdo_t* tx = (const lexium_txpdo_t*)ec_slave[i].inputs;
                const uint16_t st = (uint16_t)(tx->statusword & 0x006FU);
                if (st == 0x0040U || st == 0x0000U) cw[i - 1] = 0x0006U;
                else if (st == 0x0021U) cw[i - 1] = 0x0007U;
                else if (st == 0x0023U) cw[i - 1] = 0x000FU;
                else if (st == 0x0027U) cw[i - 1] = 0x000FU;
            }
        }
        for (i = 1; i <= 3; ++i) {
            lexium_rxpdo_t* rx = (lexium_rxpdo_t*)ec_slave[i].outputs;
            rx->controlword = cw[i - 1];
            rx->touch_probe_function = 0;
            rx->physical_outputs = 0;
            rx->target_position = initial[i - 1];
            if (step != 0 && cyc >= warmup + 150 && cyc < warmup + 300) rx->target_position += step;
        }
        ec_send_processdata();
        int wkc = ec_receive_processdata(EC_TIMEOUTRET);
        for (i = 1; i <= 3; ++i) {
            const lexium_txpdo_t* tx = (const lexium_txpdo_t*)ec_slave[i].inputs;
            if (tx->error_code != last_err[i - 1]) {
                printf("[probe] slave %d error 0x%04X at cycle %d (status 0x%04X)\n",
                       i - 1, tx->error_code, cyc, tx->statusword);
                last_err[i - 1] = tx->error_code;
            }
        }
        if (wkc != 9) {
            ec_readstate();
            fprintf(stderr, "WKC mismatch at cycle %d: %d states:", cyc, wkc);
            for (int k = 1; k <= 3; ++k) fprintf(stderr, " %d:0x%02X(c=%04X)", k - 1,
                ec_slave[k].state, ec_slave[k].ALstatuscode);
            fprintf(stderr, "\n");
            goto cleanup;
        }
        next_tick.tv_nsec += (long)cycle_ns;
        if (next_tick.tv_nsec >= 1000000000L) {
            next_tick.tv_sec += next_tick.tv_nsec / 1000000000L;
            next_tick.tv_nsec %= 1000000000L;
        }
        while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next_tick, NULL) == EINTR) {}
        if (cyc == 699) {
            printf("[probe] final:");
            for (i = 1; i <= 3; ++i) {
                const lexium_txpdo_t* tx = (const lexium_txpdo_t*)ec_slave[i].inputs;
                printf(" axis%d[sw=0x%04X pos=%" PRId32 " err=0x%04X]", i - 1,
                       tx->statusword, tx->position_actual, tx->error_code);
                if ((tx->statusword & 0x006FU) != 0x0027U || tx->error_code != 0U) healthy = 0;
                uint16_t detail16 = 0;
                int32_t detail32 = 0;
                if (sdo_read_u16((uint16_t)i, 0x203F, 0, &detail16)) {
                    printf(" vendor203F=0x%04X", (unsigned)detail16);
                } else if (sdo_read_i32((uint16_t)i, 0x203F, 0, &detail32)) {
                    printf(" vendor203F=0x%08X", (unsigned)detail32);
                }
            }
            printf("\n");
        }
    }

    /* Remove pulse before stopping. */
    for (int i = 1; i <= 3; ++i) ((lexium_rxpdo_t*)ec_slave[i].outputs)->controlword = 0x0002U;
    for (int i = 0; i < 120; ++i) {
        ec_send_processdata();
        ec_receive_processdata(EC_TIMEOUTRET);
        sleep_us(1000);
    }
    if (reached_op) {
        printf("[probe] quick-stop requested; leaving reads recorded above\n");
        if (healthy) rc = 0;
    }

cleanup:
    /* Leave the vendor sync setting at its documented factory value. The
     * SyncManager DC-mode bytes are runtime parameters normally set by the
     * active EtherCAT master. */
    for (int i = 1; i <= ec_slavecount && i <= 3; ++i) {
        uint16_t factory_sync = 1;
        (void)ec_SDOwrite((uint16_t)i, 0x2013, 6, FALSE, sizeof(factory_sync), &factory_sync,
                          EC_TIMEOUTRXM);
    }
    ec_slave[0].state = EC_STATE_INIT;
    ec_writestate(0);
    ec_close();
    return rc;
}
