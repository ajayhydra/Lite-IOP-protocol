// example_sdk_usage.c
//
// This is ALL a device developer needs to write.
// They include one header. They see zero crypto, zero CBOR, zero frames.
// Exactly like using Paho MQTT C.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifndef _WIN32
#include <unistd.h>
#endif
#include "liteiop.h"

// ── Callback: server sent a command to this device ───────────
void on_command(uint8_t cmd_type, const uint8_t *payload,
                size_t len, void *userdata) {
    switch (cmd_type) {
        case 0x01: printf("[device] Command: REBOOT\n");      break;
        case 0x02: printf("[device] Command: SET_PARAM\n");   break;
        case 0x04: printf("[device] Command: GET_STATUS\n");  break;
        default:   printf("[device] Command: 0x%02X\n", cmd_type);
    }
}

// ── Callback: connect / disconnect events ────────────────────
void on_event(int status, void *userdata) {
    if (status == LITEIOP_OK)
        printf("[device] Connected to server\n");
    else
        printf("[device] Disconnected: %s\n", liteiop_strerror(status));
}

// ── Simulated sensor reads — replace with real hardware calls ─
static float read_temperature(void) { return 25.0f + (rand() % 150) / 10.0f; }
static float read_humidity(void)    { return 40.0f + (rand() % 400) / 10.0f; }
static int   read_co2_ppm(void)     { return 400  + rand() % 600; }
static float read_power_watts(void) { return 100.0f + (rand() % 2000) / 10.0f; }
static int   read_motion(void)      { return rand() % 2; }

// ─────────────────────────────────────────────────────────────
// main — what a device firmware developer actually writes
// ─────────────────────────────────────────────────────────────
int main(void) {
    srand((unsigned)time(NULL));

    // 1. Configure — only thing developer needs to know
    liteiop_config_t cfg = {
        .server_host        = "127.0.0.1",
        .server_port        = 12000,
        .device_id          = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x08, 0x09},
        .device_name        = "room-sensor-01",
        .auto_reconnect     = 1,
        .connect_timeout_ms = 10000,
        .keepalive_ms       = 30000,
    };

    // Derive PSK from passphrase (development).
    // Production: load from secure flash / hardware secure element.
    liteiop_psk_from_passphrase("lite-iop-default-test-key-2026", cfg.psk);

    // 2. Create client
    liteiop_client_t *client = liteiop_client_create(&cfg);
    if (!client) { fprintf(stderr, "Failed to create client\n"); return 1; }

    // 3. Register callbacks
    liteiop_set_command_callback(client, on_command, NULL);
    liteiop_set_event_callback(client,   on_event,   NULL);

    // 4. Connect (handles handshake + PSK auth internally)
    int rc = liteiop_connect(client);
    if (rc != LITEIOP_OK) {
        fprintf(stderr, "Connect failed: %s\n", liteiop_strerror(rc));
        liteiop_client_destroy(client);
        return 1;
    }

    // ── Main device loop ──────────────────────────────────────
    while (1) {

        // Option A — publish one sensor at a time (simple)
        liteiop_publish_float(client, "temperature", read_temperature(), "Cel");
        liteiop_publish_float(client, "humidity",    read_humidity(),    "%RH");

        // Option B — batch multiple sensors into ONE packet (efficient)
        liteiop_msg_t *msg = liteiop_msg_new();
        liteiop_msg_add_float(msg, "temperature", read_temperature(), "Cel");
        liteiop_msg_add_float(msg, "humidity",    read_humidity(),    "%RH");
        liteiop_msg_add_int  (msg, "co2",         read_co2_ppm(),     "ppm");
        liteiop_msg_add_float(msg, "power",       read_power_watts(), "W");
        liteiop_msg_add_bool (msg, "motion",      read_motion());

        rc = liteiop_publish(client, msg);
        liteiop_msg_free(msg);

        if (rc != LITEIOP_OK)
            printf("[device] Publish failed: %s\n", liteiop_strerror(rc));

        // Drive network — receive commands, send ACKs, handle retransmits
        liteiop_loop(client, 1000);

        // Send telemetry every 5 seconds
#ifdef _WIN32
        Sleep(5000);
#else
        sleep(5);
#endif
    }

    liteiop_disconnect(client);
    liteiop_client_destroy(client);
    return 0;
}
