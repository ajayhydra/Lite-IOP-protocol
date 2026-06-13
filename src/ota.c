#include "ota.h"
#include "main.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <sodium.h>
#include <time.h>

static uint64_t now_ms(void) {
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec*1000ULL + ts.tv_nsec/1000000ULL;
#endif
}

// CVE-006: Ed25519 firmware signing key. Until the application calls
// ota_set_verify_pubkey(), verification rejects everything — secure default.
static uint8_t g_ota_verify_pubkey[32];
static int     g_ota_pubkey_set = 0;

void ota_set_verify_pubkey(const uint8_t pubkey[32]) {
    memcpy(g_ota_verify_pubkey, pubkey, 32);
    g_ota_pubkey_set = 1;
}

int ota_load_signature_file(const char *sig_path, uint8_t sig_out[64]) {
    FILE *f = fopen(sig_path, "rb");
    if (!f) return -1;
    size_t n = fread(sig_out, 1, 64, f);
    int extra = fgetc(f);
    fclose(f);
    if (n != 64 || extra != EOF) return -1;
    return 0;
}

void ota_init(ota_session_t *session) {
    memset(session, 0, sizeof(*session));
    session->state = OTA_STATE_IDLE;
}

int ota_process_start(ota_session_t *session, const ota_start_t *start_pkt,
                      uint8_t *ack_buf, size_t ack_capacity, size_t *ack_len) {
    if (session->state != OTA_STATE_IDLE) {
        ota_cleanup(session);
    }
    
    // Validate firmware size
    if (start_pkt->firmware_size == 0 || 
        start_pkt->firmware_size > OTA_MAX_FIRMWARE_SIZE) {
        ota_ack_t ack = {
            .ack_type = OTA_ACK_START,
            .status = OTA_STATUS_INVALID_SIZE,
            .chunk_index = 0,
            .received_chunks = 0
        };
        memcpy(ack_buf, &ack, sizeof(ack));
        *ack_len = sizeof(ack);
        return -1;
    }
    
    // Allocate firmware buffer
    session->firmware_buffer = malloc(start_pkt->firmware_size);
    if (!session->firmware_buffer) {
        ota_ack_t ack = {
            .ack_type = OTA_ACK_START,
            .status = OTA_STATUS_STORAGE_ERROR,
            .chunk_index = 0,
            .received_chunks = 0
        };
        memcpy(ack_buf, &ack, sizeof(ack));
        *ack_len = sizeof(ack);
        return -1;
    }
    
    // Allocate chunk bitmap
    size_t bitmap_size = (start_pkt->total_chunks + 7) / 8;
    session->chunk_bitmap = calloc(1, bitmap_size);
    if (!session->chunk_bitmap) {
        free(session->firmware_buffer);
        session->firmware_buffer = NULL;
        ota_ack_t ack = {
            .ack_type = OTA_ACK_START,
            .status = OTA_STATUS_STORAGE_ERROR,
            .chunk_index = 0,
            .received_chunks = 0
        };
        memcpy(ack_buf, &ack, sizeof(ack));
        *ack_len = sizeof(ack);
        return -1;
    }
    
    // Initialize session
    session->state = OTA_STATE_RECEIVING;
    session->firmware_size = start_pkt->firmware_size;
    session->total_chunks = start_pkt->total_chunks;
    session->received_chunks = 0;
    session->chunk_size = start_pkt->chunk_size;
    memcpy(session->firmware_version, start_pkt->firmware_version, 16);
    memcpy(session->expected_hash, start_pkt->sha256_hash, 32);
    memcpy(session->expected_signature, start_pkt->signature, 64);
    session->last_activity_ms = now_ms();
    
    // Send ACK
    ota_ack_t ack = {
        .ack_type = OTA_ACK_START,
        .status = OTA_STATUS_OK,
        .chunk_index = 0,
        .received_chunks = 0
    };
    memcpy(ack_buf, &ack, sizeof(ack));
    *ack_len = sizeof(ack);
    
    printf("[OTA] Started: size=%u bytes, %u chunks, version=%.16s\n",
           session->firmware_size, session->total_chunks, session->firmware_version);
    
    return 0;
}

int ota_process_chunk(ota_session_t *session, const ota_chunk_t *chunk_pkt,
                      size_t chunk_pkt_len,
                      uint8_t *ack_buf, size_t ack_capacity, size_t *ack_len) {
    if (session->state != OTA_STATE_RECEIVING) {
        ota_ack_t ack = {
            .ack_type = OTA_ACK_CHUNK,
            .status = OTA_STATUS_ERROR,
            .chunk_index = chunk_pkt->chunk_index,
            .received_chunks = session->received_chunks
        };
        memcpy(ack_buf, &ack, sizeof(ack));
        *ack_len = sizeof(ack);
        return -1;
    }
    
    // Validate chunk index
    if (chunk_pkt->chunk_index >= session->total_chunks) {
        ota_ack_t ack = {
            .ack_type = OTA_ACK_CHUNK,
            .status = OTA_STATUS_OUT_OF_ORDER,
            .chunk_index = chunk_pkt->chunk_index,
            .received_chunks = session->received_chunks
        };
        memcpy(ack_buf, &ack, sizeof(ack));
        *ack_len = sizeof(ack);
        return -1;
    }
    
    // Check if already received
    uint32_t byte_idx = chunk_pkt->chunk_index / 8;
    uint32_t bit_idx = chunk_pkt->chunk_index % 8;
    
    if (session->chunk_bitmap[byte_idx] & (1 << bit_idx)) {
        // Duplicate, but ACK anyway
        ota_ack_t ack = {
            .ack_type = OTA_ACK_CHUNK,
            .status = OTA_STATUS_OK,
            .chunk_index = chunk_pkt->chunk_index,
            .received_chunks = session->received_chunks
        };
        memcpy(ack_buf, &ack, sizeof(ack));
        *ack_len = sizeof(ack);
        return 0;
    }
    
    // Write chunk to buffer
    size_t offset = chunk_pkt->chunk_index * session->chunk_size;
    if (offset + chunk_pkt->chunk_data_len > session->firmware_size) {
        ota_ack_t ack = {
            .ack_type = OTA_ACK_CHUNK,
            .status = OTA_STATUS_INVALID_SIZE,
            .chunk_index = chunk_pkt->chunk_index,
            .received_chunks = session->received_chunks
        };
        memcpy(ack_buf, &ack, sizeof(ack));
        *ack_len = sizeof(ack);
        return -1;
    }
    
    memcpy(session->firmware_buffer + offset, chunk_pkt->data, chunk_pkt->chunk_data_len);
    
    // Mark chunk as received
    session->chunk_bitmap[byte_idx] |= (1 << bit_idx);
    session->received_chunks++;
    session->last_activity_ms = now_ms();
    
    printf("[OTA] Chunk %u/%u received (%u bytes)\n",
           chunk_pkt->chunk_index + 1, session->total_chunks, chunk_pkt->chunk_data_len);
    
    // Send ACK
    ota_ack_t ack = {
        .ack_type = OTA_ACK_CHUNK,
        .status = OTA_STATUS_OK,
        .chunk_index = chunk_pkt->chunk_index,
        .received_chunks = session->received_chunks
    };
    memcpy(ack_buf, &ack, sizeof(ack));
    *ack_len = sizeof(ack);
    
    return 0;
}

int ota_verify_firmware(ota_session_t *session) {
    if (session->state != OTA_STATE_RECEIVING) return -1;
    if (session->received_chunks != session->total_chunks) return -1;

    uint8_t computed_hash[32];
    crypto_hash_sha256(computed_hash, session->firmware_buffer, session->firmware_size);

    if (sodium_memcmp(computed_hash, session->expected_hash, 32) != 0) {
        printf("[OTA] SECURITY: SHA256 integrity check FAILED\n");
        return -1;
    }

    // CVE-006: SHA256 alone proves integrity, not authenticity. An attacker
    // who reaches this code path can match any hash they choose. Ed25519
    // signature verification proves the firmware was signed by the private
    // key holder (kept offline, never on the server).
    if (!g_ota_pubkey_set) {
        printf("[OTA] SECURITY: no signing pubkey configured — firmware rejected. "
               "Call ota_set_verify_pubkey() at device init.\n");
        return -1;
    }

    if (crypto_sign_verify_detached(session->expected_signature,
                                    session->firmware_buffer,
                                    session->firmware_size,
                                    g_ota_verify_pubkey) != 0) {
        printf("[OTA] SECURITY: Ed25519 signature verification FAILED — "
               "firmware not signed by trusted key\n");
        return -1;
    }

    printf("[OTA] Firmware verified (SHA256 + Ed25519 signature)\n");
    return 0;
}

int ota_process_end(ota_session_t *session, const ota_end_t *end_pkt,
                    uint8_t *ack_buf, size_t ack_capacity, size_t *ack_len) {
    if (session->state != OTA_STATE_RECEIVING) {
        ota_ack_t ack = {
            .ack_type = OTA_ACK_END,
            .status = OTA_STATUS_ERROR,
            .chunk_index = 0,
            .received_chunks = session->received_chunks
        };
        memcpy(ack_buf, &ack, sizeof(ack));
        *ack_len = sizeof(ack);
        return -1;
    }
    
    // Verify all chunks received
    if (session->received_chunks != session->total_chunks) {
        ota_ack_t ack = {
            .ack_type = OTA_ACK_END,
            .status = OTA_STATUS_ERROR,
            .chunk_index = 0,
            .received_chunks = session->received_chunks
        };
        memcpy(ack_buf, &ack, sizeof(ack));
        *ack_len = sizeof(ack);
        return -1;
    }
    
    // Verify firmware
    if (ota_verify_firmware(session) != 0) {
        session->state = OTA_STATE_ERROR;
        ota_ack_t ack = {
            .ack_type = OTA_ACK_END,
            .status = OTA_STATUS_HASH_MISMATCH,
            .chunk_index = 0,
            .received_chunks = session->received_chunks
        };
        memcpy(ack_buf, &ack, sizeof(ack));
        *ack_len = sizeof(ack);
        return -1;
    }
    
    session->state = OTA_STATE_COMPLETE;
    
    // Send ACK
    ota_ack_t ack = {
        .ack_type = OTA_ACK_END,
        .status = OTA_STATUS_OK,
        .chunk_index = 0,
        .received_chunks = session->received_chunks
    };
    memcpy(ack_buf, &ack, sizeof(ack));
    *ack_len = sizeof(ack);
    
    printf("[OTA] Transfer complete and verified!\n");
    
    return 0;
}

int ota_complete(ota_session_t *session, ota_apply_fn apply_func) {
    if (session->state != OTA_STATE_COMPLETE) return -1;
    
    if (apply_func) {
        printf("[OTA] Applying firmware update...\n");
        int result = apply_func(session->firmware_buffer, session->firmware_size,
                               session->firmware_version);
        if (result == 0) {
            printf("[OTA] Firmware applied successfully\n");
        } else {
            printf("[OTA] Failed to apply firmware\n");
        }
        return result;
    }
    
    return 0;
}

void ota_cleanup(ota_session_t *session) {
    if (session->firmware_buffer) {
        free(session->firmware_buffer);
        session->firmware_buffer = NULL;
    }
    if (session->chunk_bitmap) {
        free(session->chunk_bitmap);
        session->chunk_bitmap = NULL;
    }
    memset(session, 0, sizeof(*session));
    session->state = OTA_STATE_IDLE;
}
