// ota_sender.c - Server-side OTA firmware sender
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sodium.h>
#include "main.h"
#include "ota.h"
#include "frame.h"
#include "send_window.h"

static uint64_t now_ms(void) {
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec*1000ULL + ts.tv_nsec/1000000ULL;
#endif
}

// Read firmware file from disk
int ota_read_firmware_file(const char *filepath, uint8_t **firmware_out, size_t *size_out) {
    FILE *fp = fopen(filepath, "rb");
    if (!fp) {
        fprintf(stderr, "[OTA] Failed to open firmware file: %s\n", filepath);
        return -1;
    }
    
    // Get file size
    fseek(fp, 0, SEEK_END);
    long file_size = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    
    if (file_size <= 0 || file_size > OTA_MAX_FIRMWARE_SIZE) {
        fprintf(stderr, "[OTA] Invalid firmware size: %ld bytes\n", file_size);
        fclose(fp);
        return -1;
    }
    
    // Allocate and read
    uint8_t *firmware = malloc(file_size);
    if (!firmware) {
        fprintf(stderr, "[OTA] Failed to allocate firmware buffer\n");
        fclose(fp);
        return -1;
    }
    
    size_t read_bytes = fread(firmware, 1, file_size, fp);
    fclose(fp);
    
    if (read_bytes != (size_t)file_size) {
        fprintf(stderr, "[OTA] Failed to read complete firmware file\n");
        free(firmware);
        return -1;
    }
    
    *firmware_out = firmware;
    *size_out = (size_t)file_size;
    
    printf("[OTA] Loaded firmware: %s (%zu bytes)\n", filepath, *size_out);
    return 0;
}

// Send OTA_START packet to client
int ota_send_start(int sock, struct sockaddr_in *client_addr, socklen_t addr_len,
                   uint8_t device_id[8], uint32_t *seq_counter,
                   const uint8_t *nonce_base, const uint8_t *key_tx,
                   size_t firmware_size, uint32_t total_chunks, uint16_t chunk_size,
                   const char *version, const uint8_t sha256_hash[32],
                   const uint8_t signature[64]) {

    ota_start_t start_pkt;
    memset(&start_pkt, 0, sizeof(start_pkt));
    start_pkt.firmware_size = firmware_size;
    start_pkt.total_chunks = total_chunks;
    start_pkt.chunk_size = chunk_size;
    strncpy((char*)start_pkt.firmware_version, version, 15);
    memcpy(start_pkt.sha256_hash, sha256_hash, 32);
    memcpy(start_pkt.signature, signature, 64);
    
    printf("[OTA] Sending START: size=%u, chunks=%u, version=%s\n",
           start_pkt.firmware_size, start_pkt.total_chunks, start_pkt.firmware_version);
    
    // Encrypt OTA_START packet
    uint32_t seq = (*seq_counter)++;
    uint32_t seq_be = htonl(seq);
    
    uint8_t iv[12];
    derive_iv(nonce_base, seq_be, iv);
    
    // Build frame header
    frame_hdr_t hdr;
    memcpy(hdr.magic, "LITE", 4);
    hdr.version = 0x02;
    hdr.type = TYPE_OTA_START;
    hdr.flags = 0;
    hdr.length = htons(12 + sizeof(start_pkt) + 16);  // IV + payload + MAC
    memcpy(hdr.device_id, device_id, 8);
    hdr.seq = seq_be;
    
    // AAD (header without magic)
    uint8_t aad[sizeof(frame_hdr_t) - 4];
    memcpy(aad, ((uint8_t*)&hdr) + 4, sizeof(aad));
    
    // Encrypt
    uint8_t ct[256];
    unsigned long long ct_len;
    if (crypto_aead_chacha20poly1305_ietf_encrypt(
            ct, &ct_len,
            (uint8_t*)&start_pkt, sizeof(start_pkt),
            aad, sizeof(aad),
            NULL, iv, key_tx) != 0) {
        fprintf(stderr, "[OTA] Encryption failed\n");
        return -1;
    }
    
    // Build complete frame
    uint8_t frame[512];
    int frame_len = build_frame(frame, sizeof(frame),
                                hdr.version, hdr.type, hdr.flags,
                                device_id, seq, iv, ct, (uint16_t)ct_len);
    
    // Send
    int sent = sendto(sock, frame, frame_len, 0, 
                     (struct sockaddr*)client_addr, addr_len);
    
    if (sent > 0) {
        printf("[OTA] START sent (%d bytes)\n", sent);
        return 0;
    }
    
    return -1;
}

// Send single OTA_CHUNK packet
int ota_send_chunk(int sock, struct sockaddr_in *client_addr, socklen_t addr_len,
                   uint8_t device_id[8], uint32_t *seq_counter,
                   const uint8_t *nonce_base, const uint8_t *key_tx,
                   uint32_t chunk_index, const uint8_t *chunk_data, 
                   uint16_t chunk_data_len) {
    
    // Build OTA_CHUNK packet
    size_t chunk_pkt_size = sizeof(ota_chunk_t) + chunk_data_len;
    uint8_t *chunk_pkt = malloc(chunk_pkt_size);
    if (!chunk_pkt) return -1;
    
    ota_chunk_t *chunk = (ota_chunk_t*)chunk_pkt;
    chunk->chunk_index = chunk_index;
    chunk->chunk_data_len = chunk_data_len;
    memcpy(chunk->data, chunk_data, chunk_data_len);
    
    // Encrypt
    uint32_t seq = (*seq_counter)++;
    uint32_t seq_be = htonl(seq);
    
    uint8_t iv[12];
    derive_iv(nonce_base, seq_be, iv);
    
    frame_hdr_t hdr;
    memcpy(hdr.magic, "LITE", 4);
    hdr.version = 0x02;
    hdr.type = TYPE_OTA_CHUNK;
    hdr.flags = 0;
    hdr.length = htons(12 + chunk_pkt_size + 16);
    memcpy(hdr.device_id, device_id, 8);
    hdr.seq = seq_be;
    
    uint8_t aad[sizeof(frame_hdr_t) - 4];
    memcpy(aad, ((uint8_t*)&hdr) + 4, sizeof(aad));
    
    uint8_t ct[OTA_MAX_CHUNK_SIZE + 256];
    unsigned long long ct_len;
    if (crypto_aead_chacha20poly1305_ietf_encrypt(
            ct, &ct_len,
            chunk_pkt, chunk_pkt_size,
            aad, sizeof(aad),
            NULL, iv, key_tx) != 0) {
        free(chunk_pkt);
        return -1;
    }
    
    // Build frame
    uint8_t frame[OTA_MAX_CHUNK_SIZE + 512];
    int frame_len = build_frame(frame, sizeof(frame),
                                hdr.version, hdr.type, hdr.flags,
                                device_id, seq, iv, ct, (uint16_t)ct_len);
    
    // Send
    int sent = sendto(sock, frame, frame_len, 0,
                     (struct sockaddr*)client_addr, addr_len);
    
    free(chunk_pkt);
    
    if (sent > 0) {
        if ((chunk_index + 1) % 10 == 0) {  // Print every 10th chunk
            printf("[OTA] Chunk %u sent\n", chunk_index);
        }
        return 0;
    }
    
    return -1;
}

// Send OTA_END packet
int ota_send_end(int sock, struct sockaddr_in *client_addr, socklen_t addr_len,
                 uint8_t device_id[8], uint32_t *seq_counter,
                 const uint8_t *nonce_base, const uint8_t *key_tx,
                 const uint8_t sha256_hash[32]) {
    
    ota_end_t end_pkt;
    memcpy(end_pkt.sha256_hash, sha256_hash, 32);
    
    printf("[OTA] Sending END packet\n");
    
    uint32_t seq = (*seq_counter)++;
    uint32_t seq_be = htonl(seq);
    
    uint8_t iv[12];
    derive_iv(nonce_base, seq_be, iv);
    
    frame_hdr_t hdr;
    memcpy(hdr.magic, "LITE", 4);
    hdr.version = 0x02;
    hdr.type = TYPE_OTA_END;
    hdr.flags = 0;
    hdr.length = htons(12 + sizeof(end_pkt) + 16);
    memcpy(hdr.device_id, device_id, 8);
    hdr.seq = seq_be;
    
    uint8_t aad[sizeof(frame_hdr_t) - 4];
    memcpy(aad, ((uint8_t*)&hdr) + 4, sizeof(aad));
    
    uint8_t ct[256];
    unsigned long long ct_len;
    if (crypto_aead_chacha20poly1305_ietf_encrypt(
            ct, &ct_len,
            (uint8_t*)&end_pkt, sizeof(end_pkt),
            aad, sizeof(aad),
            NULL, iv, key_tx) != 0) {
        return -1;
    }
    
    uint8_t frame[512];
    int frame_len = build_frame(frame, sizeof(frame),
                                hdr.version, hdr.type, hdr.flags,
                                device_id, seq, iv, ct, (uint16_t)ct_len);
    
    int sent = sendto(sock, frame, frame_len, 0,
                     (struct sockaddr*)client_addr, addr_len);
    
    if (sent > 0) {
        printf("[OTA] END sent\n");
        return 0;
    }
    
    return -1;
}

// Complete OTA update process
int ota_send_firmware_update(int sock, struct sockaddr_in *client_addr, 
                              socklen_t addr_len,
                              uint8_t device_id[8], uint32_t *seq_counter,
                              const uint8_t *nonce_base, const uint8_t *key_tx,
                              const char *firmware_file, const char *version) {
    
    printf("\n========== OTA FIRMWARE UPDATE ==========\n");
    printf("Target device: ");
    for (int i = 0; i < 8; i++) printf("%02X", device_id[i]);
    printf("\nFirmware file: %s\n", firmware_file);
    printf("Version: %s\n", version);
    printf("=========================================\n\n");
    
    // Step 1: Read firmware file
    uint8_t *firmware = NULL;
    size_t firmware_size = 0;
    
    if (ota_read_firmware_file(firmware_file, &firmware, &firmware_size) != 0) {
        fprintf(stderr, "[OTA] Failed to read firmware file\n");
        return -1;
    }
    
    // Step 2: Compute SHA256 hash
    uint8_t sha256_hash[32];
    crypto_hash_sha256(sha256_hash, firmware, firmware_size);

    printf("[OTA] SHA256: ");
    for (int i = 0; i < 32; i++) printf("%02X", sha256_hash[i]);
    printf("\n");

    // CVE-006: load Ed25519 signature from <firmware>.sig — refuse to push
    // unsigned firmware. Use the sign_firmware tool to produce the .sig file
    // at release time with an offline private key.
    uint8_t signature[64];
    char sig_path[1024];
    snprintf(sig_path, sizeof(sig_path), "%s.sig", firmware_file);
    if (ota_load_signature_file(sig_path, signature) != 0) {
        fprintf(stderr, "[OTA] SECURITY: signature file missing or malformed: %s\n", sig_path);
        fprintf(stderr, "[OTA] Run: sign_firmware %s <signing_key.sk>\n", firmware_file);
        free(firmware);
        return -1;
    }

    // Step 3: Calculate chunks
    uint16_t chunk_size = OTA_MAX_CHUNK_SIZE;  // 4096 bytes
    uint32_t total_chunks = (firmware_size + chunk_size - 1) / chunk_size;

    printf("[OTA] Total chunks: %u (chunk_size=%u)\n", total_chunks, chunk_size);

    // Step 4: Send OTA_START
    if (ota_send_start(sock, client_addr, addr_len, device_id, seq_counter,
                       nonce_base, key_tx, firmware_size, total_chunks,
                       chunk_size, version, sha256_hash, signature) != 0) {
        fprintf(stderr, "[OTA] Failed to send START\n");
        free(firmware);
        return -1;
    }
    
    // Wait for START ACK (in real implementation, wait for response)
#ifdef _WIN32
    Sleep(100);  // 100ms delay
#else
    usleep(100000);
#endif
    
    // Step 5: Send all chunks
    printf("[OTA] Sending %u chunks...\n", total_chunks);
    
    for (uint32_t i = 0; i < total_chunks; i++) {
        size_t offset = i * chunk_size;
        uint16_t this_chunk_size = (offset + chunk_size <= firmware_size) ?
                                   chunk_size : (firmware_size - offset);
        
        if (ota_send_chunk(sock, client_addr, addr_len, device_id, seq_counter,
                          nonce_base, key_tx, i, firmware + offset, 
                          this_chunk_size) != 0) {
            fprintf(stderr, "[OTA] Failed to send chunk %u\n", i);
            free(firmware);
            return -1;
        }
        
        // Small delay between chunks to avoid overwhelming the device
        if (i % 10 == 0) {
#ifdef _WIN32
            Sleep(50);
#else
            usleep(50000);
#endif
        }
    }
    
    printf("[OTA] All %u chunks sent\n", total_chunks);
    
    // Step 6: Send OTA_END
#ifdef _WIN32
    Sleep(200);
#else
    usleep(200000);
#endif
    
    if (ota_send_end(sock, client_addr, addr_len, device_id, seq_counter,
                     nonce_base, key_tx, sha256_hash) != 0) {
        fprintf(stderr, "[OTA] Failed to send END\n");
        free(firmware);
        return -1;
    }
    
    printf("[OTA] Firmware update transmission complete!\n");
    printf("[OTA] Waiting for device to verify and apply...\n\n");
    
    free(firmware);
    return 0;
}
