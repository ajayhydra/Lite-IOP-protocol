#ifndef OTA_H
#define OTA_H

#include <stdint.h>
#include <stddef.h>

#define OTA_MAX_CHUNK_SIZE 4096
#define OTA_MAX_FIRMWARE_SIZE (10 * 1024 * 1024)  // 10MB max

// OTA state machine
typedef enum {
    OTA_STATE_IDLE = 0,
    OTA_STATE_RECEIVING,
    OTA_STATE_COMPLETE,
    OTA_STATE_ERROR
} ota_state_t;

// OTA START packet (sent by server to initiate update)
typedef struct {
    uint32_t firmware_size;     // total firmware size in bytes
    uint32_t total_chunks;      // number of chunks
    uint16_t chunk_size;        // size of each chunk (last may be smaller)
    uint8_t firmware_version[16]; // version string
    uint8_t sha256_hash[32];    // SHA256 of complete firmware (integrity)
    uint8_t signature[64];      // Ed25519 signature of firmware (authenticity)
} __attribute__((packed)) ota_start_t;

// OTA CHUNK packet
typedef struct {
    uint32_t chunk_index;       // 0-based chunk index
    uint16_t chunk_data_len;    // actual data length in this chunk
    uint8_t data[];             // chunk data
} __attribute__((packed)) ota_chunk_t;

// OTA END packet (sent after all chunks)
typedef struct {
    uint8_t sha256_hash[32];    // SHA256 for verification
} __attribute__((packed)) ota_end_t;

// OTA ACK packet (device responds with this)
typedef struct {
    uint8_t ack_type;           // 0=START_ACK, 1=CHUNK_ACK, 2=END_ACK
    uint8_t status;             // 0=success, non-zero=error
    uint32_t chunk_index;       // for CHUNK_ACK
    uint32_t received_chunks;   // bitmap summary (optional)
} __attribute__((packed)) ota_ack_t;

// OTA status codes
#define OTA_STATUS_OK               0x00
#define OTA_STATUS_ERROR            0x01
#define OTA_STATUS_INVALID_SIZE     0x02
#define OTA_STATUS_HASH_MISMATCH    0x03
#define OTA_STATUS_OUT_OF_ORDER     0x04
#define OTA_STATUS_STORAGE_ERROR    0x05

// OTA ACK types
#define OTA_ACK_START   0x00
#define OTA_ACK_CHUNK   0x01
#define OTA_ACK_END     0x02

// OTA session state (device side)
typedef struct {
    ota_state_t state;
    uint32_t firmware_size;
    uint32_t total_chunks;
    uint32_t received_chunks;
    uint16_t chunk_size;
    uint8_t firmware_version[16];
    uint8_t expected_hash[32];
    uint8_t expected_signature[64];
    uint8_t *firmware_buffer;   // buffer for receiving firmware
    uint8_t *chunk_bitmap;      // tracks received chunks
    uint64_t last_activity_ms;
} ota_session_t;

// Initialize OTA session
void ota_init(ota_session_t *session);

// Process OTA START packet
int ota_process_start(ota_session_t *session, const ota_start_t *start_pkt,
                      uint8_t *ack_buf, size_t ack_capacity, size_t *ack_len);

// Process OTA CHUNK packet
int ota_process_chunk(ota_session_t *session, const ota_chunk_t *chunk_pkt,
                      size_t chunk_pkt_len,
                      uint8_t *ack_buf, size_t ack_capacity, size_t *ack_len);

// Process OTA END packet
int ota_process_end(ota_session_t *session, const ota_end_t *end_pkt,
                    uint8_t *ack_buf, size_t ack_capacity, size_t *ack_len);

// Verify firmware integrity (SHA256 hash)
int ota_verify_firmware(ota_session_t *session);

// Apply firmware update (device-specific implementation)
typedef int (*ota_apply_fn)(const uint8_t *firmware, size_t size, const uint8_t version[16]);

// Complete OTA and apply firmware
int ota_complete(ota_session_t *session, ota_apply_fn apply_func);

// Cleanup OTA session
void ota_cleanup(ota_session_t *session);

// Configure the Ed25519 public key used to verify firmware signatures.
// MUST be called before ota_verify_firmware() — until then, all firmware
// is rejected. The pubkey is the 32-byte Ed25519 verification key produced
// by sign_firmware --gen-keys.
void ota_set_verify_pubkey(const uint8_t pubkey[32]);

// Load a 64-byte detached signature from a file (produced by sign_firmware).
// Returns 0 on success, -1 on any I/O or size mismatch.
int ota_load_signature_file(const char *sig_path, uint8_t sig_out[64]);

#endif // OTA_H
