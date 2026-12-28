/*
 * SimuCAT Phase 1 L3 Integration Master (Unmodified SOEM + 3-Axis Lexium 18ME CSP + 1ms DC SYNC0)
 *
 * Build inside Docker / WSL2 Ubuntu with SOEM installed:
 *   gcc -O2 tests/integration/soem_lexium3_csp.c -lsoem -lpthread -lrt -lm -o build/soem_lexium3_csp
 *
 * Run against SimuCAT over a Linux veth pair:
 *   ./build/soem_lexium3_csp veth-master
 */

#include <ethercat.h>
#include <inttypes.h>
#include <math.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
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

int main(int argc, char* argv[]) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <ifname>\n", argv[0]);
        return 1;
    }
    const char* ifname = argv[1];
    printf("[SOEM-Lexium3] Initializing SOEM on interface '%s'...\n", ifname);

    if (!ec_init(ifname)) {
        fprintf(stderr, "[SOEM-Lexium3] ec_init(%s) failed (need root / CAP_NET_RAW)\n", ifname);
        return 1;
    }

    if (ec_config_init(FALSE) <= 0) {
        fprintf(stderr, "[SOEM-Lexium3] No slaves found!\n");
        ec_close();
        return 1;
    }

    printf("[SOEM-Lexium3] Discovered %d slaves:\n", ec_slavecount);
    for (int i = 1; i <= ec_slavecount; ++i) {
        printf("  Slave %d: %s (Vendor=0x%08X Product=0x%08X Rev=0x%08X)\n",
               i, ec_slave[i].name, ec_slave[i].eep_man, ec_slave[i].eep_id, ec_slave[i].eep_rev);
    }
    if (ec_slavecount != 3) {
        fprintf(stderr, "[SOEM-Lexium3] Refusing acceptance: expected exactly 3 Lexium 18ME axes, found %d\n",
                ec_slavecount);
        ec_close();
        return 1;
    }
    for (int i = 1; i <= 3; ++i) {
        if (ec_slave[i].eep_man != 0x00000BC6U ||
            ec_slave[i].eep_id != 0x00096041U ||
            ec_slave[i].eep_rev != 0x00000001U) {
            fprintf(stderr,
                    "[SOEM-Lexium3] Refusing acceptance: unexpected identity on slave %d "
                    "(vendor=0x%08X product=0x%08X rev=0x%08X)\n",
                    i, ec_slave[i].eep_man, ec_slave[i].eep_id, ec_slave[i].eep_rev);
            ec_close();
            return 1;
        }
    }

    ec_config_map(&io_map);
    for (int i = 1; i <= 3; ++i) {
        if (ec_slave[i].Obytes != 12U || ec_slave[i].Ibytes != 28U) {
            fprintf(stderr,
                    "[SOEM-Lexium3] Refusing acceptance: unexpected PDO size on slave %d "
                    "(O=%u I=%u)\n", i, (unsigned)ec_slave[i].Obytes,
                    (unsigned)ec_slave[i].Ibytes);
            ec_close();
            return 1;
        }
    }
    ec_configdc();

    /* Configure 1 ms DC SYNC0 on all slaves */
    const uint32_t cycle_ns = 1000000U;
    for (int i = 1; i <= ec_slavecount; ++i) {
        ec_dcsync0((uint16_t)i, TRUE, cycle_ns, 0);
    }

    /* The factory PDO has no mode byte; select CSP via SDO. */
    for (int i = 1; i <= ec_slavecount && i <= 3; ++i) {
        int8_t mode = 8;
        if (ec_SDOwrite((uint16_t)i, 0x6060, 0, FALSE, sizeof(mode), &mode, EC_TIMEOUTRXM) <= 0) {
            fprintf(stderr, "[SOEM-Lexium3] Could not select CSP mode on axis %d\n", i - 1);
            ec_close();
            return 1;
        }
    }

    /* SOEM schedules the first SYNC0 around 100 ms after ec_dcsync0().
     * Wait for the DC clock to be active before driving the CiA 402 enable
     * sequence; otherwise the whole sequence is consumed before the drive
     * executes its first synchronous cycle. */
    sleep_us(150000);
    ec_statecheck(0, EC_STATE_SAFE_OP, EC_TIMEOUTSTATE * 4);
    ec_slave[0].state = EC_STATE_OPERATIONAL;
    ec_send_processdata();
    ec_receive_processdata(EC_TIMEOUTRET);
    ec_writestate(0);

    int chk = 200;
    do {
        ec_send_processdata();
        ec_receive_processdata(EC_TIMEOUTRET);
        ec_statecheck(0, EC_STATE_OPERATIONAL, 50000);
        sleep_us(1000);
    } while (chk-- && (ec_slave[0].state != EC_STATE_OPERATIONAL));

    if (ec_slave[0].state != EC_STATE_OPERATIONAL) {
        fprintf(stderr, "[SOEM-Lexium3] Failed to reach OPERATIONAL state!\n");
        ec_close();
        return 1;
    }

    printf("[SOEM-Lexium3] All %d Lexium 18ME axes reached OP with 1ms DC SYNC0!\n", ec_slavecount);
    const int expected_wkc = (ec_group[0].outputsWKC * 2) + ec_group[0].inputsWKC;

    int failed = 0;
    int32_t target[3] = {0, 0, 0};
    int enabled_cycles = 0;
    for (int cyc = 0; cyc < 260; ++cyc) {
        uint16_t cw[3] = {0x000FU, 0x000FU, 0x000FU};
        bool all_enabled = true;
        for (int s = 1; s <= ec_slavecount && s <= 3; ++s) {
            const uint16_t sw = ((const lexium_txpdo_t*)ec_slave[s].inputs)->statusword;
            const uint16_t state = (uint16_t)(sw & 0x006FU);
            uint16_t command = 0x000FU;
            if (state == 0x0040U || state == 0x0000U) command = 0x0006U;       /* Shutdown */
            else if (state == 0x0021U) command = 0x0007U;                      /* Switch on */
            else if (state == 0x0023U) command = 0x000FU;                      /* Enable operation */
            cw[s - 1] = command;
            if ((command & 0x000FU) != 0x000FU) all_enabled = false;
        }
        if (all_enabled) ++enabled_cycles;
        /* Wait until the 50 ms Z-axis brake release window has elapsed. */
        if (enabled_cycles > 80) {
            target[0] += 83886;
            target[1] += 41943;
            target[2] -= 20971;
        }
        for (int s = 1; s <= ec_slavecount && s <= 3; ++s) {
            lexium_rxpdo_t* rx = (lexium_rxpdo_t*)ec_slave[s].outputs;
            rx->controlword = cw[s - 1];
            rx->target_position = target[s - 1];
            rx->touch_probe_function = 0;
            rx->physical_outputs = 0;
        }

        ec_send_processdata();
        int wkc = ec_receive_processdata(EC_TIMEOUTRET);
        if (wkc != expected_wkc) {
            fprintf(stderr, "[SOEM-Lexium3] Cycle %d WKC mismatch: got %d expected %d\n", cyc, wkc, expected_wkc);
            failed = 1;
        }
        if (cyc == 259 || (cyc % 50) == 0) {
            printf("  Cycle %3d | WKC=%d/%d", cyc, wkc, expected_wkc);
            for (int s = 1; s <= ec_slavecount && s <= 3; ++s) {
                const lexium_txpdo_t* tx = (const lexium_txpdo_t*)ec_slave[s].inputs;
                printf(" | Axis%d(SW=0x%04X Pos=%d Err=0x%04X)", s - 1, tx->statusword, tx->position_actual, tx->error_code);
                if (cyc == 259) {
                    if ((tx->statusword & 0x006FU) != 0x0027U || tx->error_code != 0U) {
                        fprintf(stderr, "\n[SOEM-Lexium3] Axis %d not in OperationEnabled (SW=0x%04X Err=0x%04X)\n",
                                s - 1, tx->statusword, tx->error_code);
                        failed = 1;
                    }
                    int64_t diff = (int64_t)tx->position_actual - (int64_t)target[s - 1];
                    if (diff < 0) diff = -diff;
                    printf(" Target=%d Diff=%lld", target[s - 1], (long long)diff);
                    // 100,000 counts is under 1.5 of the 83,886-count per-cycle
                    // increments; the observed steady-state lag is ~12k.  Do
                    // not allow a near-3% early-stop to pass as acceptance.
                    if (diff > 100000) {
                        fprintf(stderr, "\n[SOEM-Lexium3] Axis %d tracking error too large: pos=%d target=%d diff=%lld\n",
                                s - 1, tx->position_actual, target[s - 1], (long long)diff);
                        failed = 1;
                    }
                }
            }
            printf("\n");
        }
        sleep_us(1000);
    }

    /* Quick Stop on all axes and wait for the ramp to reach standstill. */
    for (int cyc = 0; cyc < 120; ++cyc) {
        for (int s = 1; s <= ec_slavecount && s <= 3; ++s) {
            lexium_rxpdo_t* rx = (lexium_rxpdo_t*)ec_slave[s].outputs;
            rx->controlword = 0x0002;
            rx->target_position = target[s - 1];
        }
        ec_send_processdata();
        ec_receive_processdata(EC_TIMEOUTRET);
        sleep_us(1000);
    }
    for (int s = 1; s <= ec_slavecount && s <= 3; ++s) {
        const lexium_txpdo_t* tx = (const lexium_txpdo_t*)ec_slave[s].inputs;
        if ((tx->statusword & 0x004FU) != 0x0040U || tx->error_code != 0U) {
            fprintf(stderr, "[SOEM-Lexium3] Axis %d did not stop cleanly (SW=0x%04X Err=0x%04X)\n",
                    s - 1, tx->statusword, tx->error_code);
            failed = 1;
        }
    }

    ec_slave[0].state = EC_STATE_INIT;
    ec_writestate(0);
    ec_close();
    printf("[SOEM-Lexium3] Integration test %s.\n", failed ? "FAILED" : "PASSED");
    return failed;
}
