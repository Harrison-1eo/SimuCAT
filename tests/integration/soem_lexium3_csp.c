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
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#pragma pack(push, 1)
typedef struct {
    uint16_t controlword;
    int32_t  target_position;
    int8_t   modes_of_operation;
    uint8_t  padding;
} lexium_rxpdo_t;

typedef struct {
    uint16_t statusword;
    int32_t  position_actual;
    int32_t  velocity_actual;
    int8_t   modes_of_operation_display;
    uint8_t  padding;
    uint16_t error_code;
    uint32_t digital_inputs;
    int32_t  following_error_actual;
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

    ec_config_map(&io_map);
    ec_configdc();

    /* Configure 1 ms DC SYNC0 on all slaves */
    const uint32_t cycle_ns = 1000000U;
    for (int i = 1; i <= ec_slavecount; ++i) {
        ec_dcsync0((uint16_t)i, TRUE, cycle_ns, 0);
    }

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
    for (int cyc = 0; cyc < 200; ++cyc) {
        uint16_t cw = (cyc < 5) ? 0x0006 : (cyc < 10) ? 0x0007 : 0x000F;
        if (cyc >= 70) {
            target[0] += 83886;
            target[1] += 41943;
            target[2] -= 20971;
        }
        for (int s = 1; s <= ec_slavecount && s <= 3; ++s) {
            lexium_rxpdo_t* rx = (lexium_rxpdo_t*)ec_slave[s].outputs;
            rx->controlword = cw;
            rx->target_position = target[s - 1];
            rx->modes_of_operation = 8;
            rx->padding = 0;
        }

        ec_send_processdata();
        int wkc = ec_receive_processdata(EC_TIMEOUTRET);
        if (wkc != expected_wkc) {
            fprintf(stderr, "[SOEM-Lexium3] Cycle %d WKC mismatch: got %d expected %d\n", cyc, wkc, expected_wkc);
            failed = 1;
        }
        if (cyc == 199 || (cyc % 50) == 0) {
            printf("  Cycle %3d | WKC=%d/%d", cyc, wkc, expected_wkc);
            for (int s = 1; s <= ec_slavecount && s <= 3; ++s) {
                const lexium_txpdo_t* tx = (const lexium_txpdo_t*)ec_slave[s].inputs;
                printf(" | Axis%d(SW=0x%04X Pos=%d Err=0x%04X)", s - 1, tx->statusword, tx->position_actual, tx->error_code);
                if (cyc == 199) {
                    if ((tx->statusword & 0x006FU) != 0x0027U || tx->error_code != 0U) {
                        fprintf(stderr, "\n[SOEM-Lexium3] Axis %d not in OperationEnabled (SW=0x%04X Err=0x%04X)\n",
                                s - 1, tx->statusword, tx->error_code);
                        failed = 1;
                    }
                    int64_t diff = (int64_t)tx->position_actual - (int64_t)target[s - 1];
                    if (diff < 0) diff = -diff;
                    if (diff > 500000) {
                        fprintf(stderr, "\n[SOEM-Lexium3] Axis %d tracking error too large: pos=%d target=%d\n",
                                s - 1, tx->position_actual, target[s - 1]);
                        failed = 1;
                    }
                }
            }
            printf("\n");
        }
        sleep_us(1000);
    }

    /* Quick Stop & clean shutdown */
    for (int s = 1; s <= ec_slavecount && s <= 3; ++s) {
        lexium_rxpdo_t* rx = (lexium_rxpdo_t*)ec_slave[s].outputs;
        rx->controlword = 0x0002;
    }
    ec_send_processdata();
    ec_receive_processdata(EC_TIMEOUTRET);

    ec_slave[0].state = EC_STATE_INIT;
    ec_writestate(0);
    ec_close();
    printf("[SOEM-Lexium3] Integration test %s.\n", failed ? "FAILED" : "PASSED");
    return failed;
}
