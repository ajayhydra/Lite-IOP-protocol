// example_server_sdk.c
//
// Server side of the LITE-IOP SDK.
// Mirror of example_sdk_usage.c — together they show the TCP-like symmetry:
//   client creates liteiop_client_t, server creates liteiop_server_t.
// This is ALL a server application developer needs to write.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <unistd.h>
#endif
#include "liteiop.h"

// ── Helper: print a device_id as hex ─────────────────────────────
static void print_device_id(const uint8_t id[8]) {
    for (int i = 0; i < 8; i++) printf("%02X", id[i]);
}

// ── Callback: telemetry arrived from a device ────────────────────
// readings[] contains ALL sensor types — temperature, CO2, power, anything.
// The server never needs to know what kind of device sent the data.
void on_telemetry(const uint8_t device_id[8], const char *device_name,
                  const liteiop_reading_t *readings, int count,
                  void *userdata) {
    printf("[server] Telemetry from %s (", device_name[0] ? device_name : "?");
    print_device_id(device_id);
    printf(")  —  %d readings\n", count);

    for (int i = 0; i < count; i++) {
        printf("  %-20s = %10.4f %s\n",
               readings[i].name,
               readings[i].value,
               readings[i].unit[0] ? readings[i].unit : "");
    }

    // Example: send a command back when we see high CO2
    liteiop_server_t *srv = (liteiop_server_t *)userdata;
    for (int i = 0; i < count; i++) {
        if (strcmp(readings[i].name, "co2") == 0 && readings[i].value > 900.0) {
            printf("[server]  ! CO2 above threshold — sending VENTILATE command\n");
            uint8_t payload[] = { 0x01 };  // 1 = activate ventilation
            liteiop_server_send_command(srv, device_id, 0x10, payload, sizeof(payload));
        }
    }
}

// ── Callback: a device just completed the handshake ──────────────
void on_device_connect(const uint8_t device_id[8], const char *device_name,
                       void *userdata) {
    printf("[server] Device CONNECTED: %s (", device_name[0] ? device_name : "unknown");
    print_device_id(device_id);
    printf(")\n");
    printf("[server] Total devices online: %d\n",
           liteiop_server_device_count((liteiop_server_t *)userdata));
}

// ── Callback: a device session expired or dropped ────────────────
void on_device_disconnect(const uint8_t device_id[8], void *userdata) {
    printf("[server] Device DISCONNECTED: ");
    print_device_id(device_id);
    printf("\n");
}

// ─────────────────────────────────────────────────────────────────
// main — what a server application developer actually writes
// ─────────────────────────────────────────────────────────────────
int main(void) {

    // 1. Configure
    liteiop_server_config_t cfg = {
        .port         = 12000,
        .devices_conf = "devices.conf",
        .max_clients  = 1024,
    };

    // 2. Create server
    liteiop_server_t *srv = liteiop_server_create(&cfg);
    if (!srv) { fprintf(stderr, "Failed to create server\n"); return 1; }

    // 3. Register callbacks — pass srv as userdata so callbacks can call back into it
    liteiop_server_set_telemetry_callback  (srv, on_telemetry,        srv);
    liteiop_server_set_connect_callback    (srv, on_device_connect,   srv);
    liteiop_server_set_disconnect_callback (srv, on_device_disconnect, srv);

    // 4. Bind socket and load device registry
    int rc = liteiop_server_start(srv);
    if (rc != LITEIOP_OK) {
        fprintf(stderr, "Server start failed: %s\n", liteiop_strerror(rc));
        liteiop_server_destroy(srv);
        return 1;
    }

    printf("[server] LITE-IOP server listening on UDP port %d\n", cfg.port);
    printf("[server] Waiting for devices...\n\n");

    // ── Main server loop ──────────────────────────────────────────
    // Exactly like liteiop_loop on the client — just call it in a loop.
    while (1) {
        liteiop_server_loop(srv, 1000);  // block up to 1 s waiting for packets
    }

    liteiop_server_stop(srv);
    liteiop_server_destroy(srv);
    return 0;
}
