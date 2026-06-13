#ifndef LITEIOP_H
#define LITEIOP_H

// LITE-IOP SDK — Public API  (client + server)
//
// One header. Two roles. Same model as TCP sockets.
//
// ── DEVICE (client) side ────────────────────────────────────
//   liteiop_config_t cfg = { .server_host="192.168.1.1", .server_port=12000, ... };
//   liteiop_psk_from_passphrase("my-secret", cfg.psk);
//   liteiop_client_t *c = liteiop_client_create(&cfg);
//   liteiop_set_command_callback(c, on_command, NULL);
//   liteiop_connect(c);
//   while (1) {
//       liteiop_publish_float(c, "temperature", read_temp(), "Cel");
//       liteiop_loop(c, 1000);
//   }
//   liteiop_disconnect(c);
//   liteiop_client_destroy(c);
//
// ── SERVER side ──────────────────────────────────────────────
//   liteiop_server_t *s = liteiop_server_create(&srv_cfg);
//   liteiop_server_set_telemetry_callback(s, on_telemetry, NULL);
//   liteiop_server_set_connect_callback(s, on_device_connect, NULL);
//   liteiop_server_start(s);
//   while (1) liteiop_server_loop(s, 1000);
//   liteiop_server_destroy(s);

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

// ─────────────────────────────────────────────────────────────
// Return codes
// ─────────────────────────────────────────────────────────────
#define LITEIOP_OK              0
#define LITEIOP_ERR_PARAM      -1   // bad argument
#define LITEIOP_ERR_NETWORK    -2   // socket / send / recv failure
#define LITEIOP_ERR_AUTH       -3   // server rejected PSK
#define LITEIOP_ERR_TIMEOUT    -4   // handshake or send timed out
#define LITEIOP_ERR_FULL       -5   // send window / message full
#define LITEIOP_ERR_ENCODE     -6   // SenML / CBOR encode failure
#define LITEIOP_ERR_NOTCONN    -7   // not connected

// ─────────────────────────────────────────────────────────────
// Configuration — pass to liteiop_client_create()
// ─────────────────────────────────────────────────────────────
typedef struct {
    const char *server_host;        // IP or hostname of LITE-IOP server
    uint16_t    server_port;        // default 12000
    uint8_t     device_id[8];       // unique 8-byte device identifier
    uint8_t     psk[32];            // pre-shared key (from devices.conf)
    const char *device_name;        // human-readable, for logs only
    int         auto_reconnect;     // 1 = reconnect silently on drop
    uint32_t    connect_timeout_ms; // 0 = use default (10 000 ms)
    uint32_t    keepalive_ms;       // heartbeat interval, 0 = default (30 000 ms)
} liteiop_config_t;

// ─────────────────────────────────────────────────────────────
// Opaque client handle — internals hidden from the application
// ─────────────────────────────────────────────────────────────
typedef struct liteiop_client liteiop_client_t;

// ─────────────────────────────────────────────────────────────
// Batch message — group multiple sensor readings into one packet
// (more efficient than publishing one at a time)
// ─────────────────────────────────────────────────────────────
typedef struct liteiop_msg liteiop_msg_t;

// ─────────────────────────────────────────────────────────────
// Callback types
// ─────────────────────────────────────────────────────────────

// Called when server sends a command to this device
// cmd_type: one of the CMD_* constants (reboot, set_param, get_status …)
// payload / len: raw CBOR payload (use cbor_helper.h to decode if needed)
typedef void (*liteiop_command_cb)(uint8_t cmd_type,
                                   const uint8_t *payload, size_t len,
                                   void *userdata);

// Called on connect and disconnect events
// status: LITEIOP_OK on connect, error code on disconnect
typedef void (*liteiop_event_cb)(int status, void *userdata);

// ─────────────────────────────────────────────────────────────
// Client lifecycle
// ─────────────────────────────────────────────────────────────

// Create a client. Returns NULL on allocation failure.
liteiop_client_t *liteiop_client_create(const liteiop_config_t *config);

// Destroy and free all resources. Disconnects first if needed.
void liteiop_client_destroy(liteiop_client_t *client);

// Connect to the server — performs the full 4-way handshake with PSK auth.
// Blocking until connected or timeout. Returns LITEIOP_OK on success.
int liteiop_connect(liteiop_client_t *client);

// Disconnect cleanly.
void liteiop_disconnect(liteiop_client_t *client);

// Drive the network — receive incoming packets (commands, SACKs, OTA),
// fire callbacks, handle retransmissions.
// Call this regularly from your main loop.
// timeout_ms: how long to block waiting for data (0 = non-blocking)
// Returns LITEIOP_OK, LITEIOP_ERR_NOTCONN, or LITEIOP_ERR_NETWORK.
int liteiop_loop(liteiop_client_t *client, int timeout_ms);

// Returns 1 if currently connected and handshake is complete.
int liteiop_is_connected(liteiop_client_t *client);

// ─────────────────────────────────────────────────────────────
// Callbacks — set before calling liteiop_connect()
// ─────────────────────────────────────────────────────────────

void liteiop_set_command_callback(liteiop_client_t *client,
                                   liteiop_command_cb cb, void *userdata);

void liteiop_set_event_callback(liteiop_client_t *client,
                                 liteiop_event_cb cb, void *userdata);

// ─────────────────────────────────────────────────────────────
// Publishing — single value (convenient one-liners)
// ─────────────────────────────────────────────────────────────

// Publish one float reading.  unit can be NULL.
// Examples:
//   liteiop_publish_float(c, "temperature", 36.5f, "Cel");
//   liteiop_publish_float(c, "voltage",     230.1f, "V");
int liteiop_publish_float(liteiop_client_t *client,
                           const char *name, float value, const char *unit);

// Publish one integer reading.
//   liteiop_publish_int(c, "co2", 820, "ppm");
int liteiop_publish_int(liteiop_client_t *client,
                         const char *name, int64_t value, const char *unit);

// Publish one boolean reading.
//   liteiop_publish_bool(c, "motion", 1);
int liteiop_publish_bool(liteiop_client_t *client,
                          const char *name, int value);

// ─────────────────────────────────────────────────────────────
// Publishing — batch message (multiple sensors, one packet)
// More efficient than calling publish_* once per sensor.
// ─────────────────────────────────────────────────────────────

// Create a new empty batch message.
liteiop_msg_t *liteiop_msg_new(void);

// Add readings to the batch.
int liteiop_msg_add_float(liteiop_msg_t *msg,
                           const char *name, float value, const char *unit);
int liteiop_msg_add_int(liteiop_msg_t *msg,
                         const char *name, int64_t value, const char *unit);
int liteiop_msg_add_bool(liteiop_msg_t *msg,
                          const char *name, int value);

// Send the batch as one encrypted packet. Frees nothing — call liteiop_msg_free after.
int liteiop_publish(liteiop_client_t *client, liteiop_msg_t *msg);

// Free the batch message.
void liteiop_msg_free(liteiop_msg_t *msg);

// ─────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────

// Derive PSK from a passphrase string (for development / testing).
// Production devices should use a hardware-generated PSK stored in secure flash.
void liteiop_psk_from_passphrase(const char *passphrase, uint8_t psk_out[32]);

// Human-readable error string.
const char *liteiop_strerror(int code);

// ═════════════════════════════════════════════════════════════
//  SERVER-SIDE API
//  Mirror of the client API — same library, two roles (like TCP)
// ═════════════════════════════════════════════════════════════

// ─────────────────────────────────────────────────────────────
// One sensor reading as seen by the server application
// ─────────────────────────────────────────────────────────────
typedef struct {
    char     name[32];       // "temperature", "co2", "power", …
    char     unit[16];       // "Cel", "ppm", "W", ""
    double   value;
    uint64_t timestamp;      // Unix epoch seconds (0 if device did not send)
} liteiop_reading_t;

// ─────────────────────────────────────────────────────────────
// Server configuration
// ─────────────────────────────────────────────────────────────
typedef struct {
    uint16_t    port;           // UDP port to listen on, default 12000
    const char *devices_conf;   // path to device registry file, default "devices.conf"
    int         max_clients;    // max simultaneous devices, default 1024
} liteiop_server_config_t;

// ─────────────────────────────────────────────────────────────
// Opaque server handle
// ─────────────────────────────────────────────────────────────
typedef struct liteiop_server liteiop_server_t;

// ─────────────────────────────────────────────────────────────
// Server callbacks
// ─────────────────────────────────────────────────────────────

// Telemetry arrived from a device.
// device_id[8]: which device sent it.
// readings / count: the decoded sensor values — works for ANY sensor type.
typedef void (*liteiop_telemetry_cb)(const uint8_t  device_id[8],
                                     const char    *device_name,
                                     const liteiop_reading_t *readings,
                                     int count, void *userdata);

// Device completed the handshake and is now connected.
typedef void (*liteiop_device_connect_cb)(const uint8_t device_id[8],
                                          const char   *device_name,
                                          void *userdata);

// Device session expired or was dropped.
typedef void (*liteiop_device_disconnect_cb)(const uint8_t device_id[8],
                                              void *userdata);

// ─────────────────────────────────────────────────────────────
// Server lifecycle
// ─────────────────────────────────────────────────────────────

// Create server — allocates internal state. Returns NULL on failure.
liteiop_server_t *liteiop_server_create(const liteiop_server_config_t *cfg);

// Bind the UDP socket and load device registry. Call before server_loop.
int liteiop_server_start(liteiop_server_t *srv);

// Drive the server — receive packets, authenticate devices, fire callbacks.
// Call in a loop. timeout_ms: how long to wait for a packet (0 = non-blocking).
int liteiop_server_loop(liteiop_server_t *srv, int timeout_ms);

// Stop listening and close the socket.
void liteiop_server_stop(liteiop_server_t *srv);

// Free all resources.
void liteiop_server_destroy(liteiop_server_t *srv);

// ─────────────────────────────────────────────────────────────
// Register callbacks — call before liteiop_server_start()
// ─────────────────────────────────────────────────────────────

void liteiop_server_set_telemetry_callback(liteiop_server_t *srv,
                                            liteiop_telemetry_cb cb,
                                            void *userdata);

void liteiop_server_set_connect_callback(liteiop_server_t *srv,
                                          liteiop_device_connect_cb cb,
                                          void *userdata);

void liteiop_server_set_disconnect_callback(liteiop_server_t *srv,
                                             liteiop_device_disconnect_cb cb,
                                             void *userdata);

// ─────────────────────────────────────────────────────────────
// Sending from server to device
// ─────────────────────────────────────────────────────────────

// Send a command to a specific device (by device_id).
// payload / len: CBOR-encoded command body (can be NULL/0).
int liteiop_server_send_command(liteiop_server_t *srv,
                                 const uint8_t device_id[8],
                                 uint8_t cmd_type,
                                 const uint8_t *payload, size_t len);

// How many devices are currently connected.
int liteiop_server_device_count(liteiop_server_t *srv);

#ifdef __cplusplus
}
#endif

#endif // LITEIOP_H
