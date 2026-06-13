#ifndef OTA_SENDER_H
#define OTA_SENDER_H

#include <stdint.h>
#include <stddef.h>
#include "main.h"

// Read firmware file from disk
int ota_read_firmware_file(const char *filepath, uint8_t **firmware_out, size_t *size_out);

// Send OTA_START packet to client
int ota_send_start(int sock, struct sockaddr_in *client_addr, socklen_t addr_len,
                   uint8_t device_id[8], uint32_t *seq_counter,
                   const uint8_t *nonce_base, const uint8_t *key_tx,
                   size_t firmware_size, uint32_t total_chunks, uint16_t chunk_size,
                   const char *version, const uint8_t sha256_hash[32],
                   const uint8_t signature[64]);

// Send single OTA_CHUNK packet
int ota_send_chunk(int sock, struct sockaddr_in *client_addr, socklen_t addr_len,
                   uint8_t device_id[8], uint32_t *seq_counter,
                   const uint8_t *nonce_base, const uint8_t *key_tx,
                   uint32_t chunk_index, const uint8_t *chunk_data, 
                   uint16_t chunk_data_len);

// Send OTA_END packet
int ota_send_end(int sock, struct sockaddr_in *client_addr, socklen_t addr_len,
                 uint8_t device_id[8], uint32_t *seq_counter,
                 const uint8_t *nonce_base, const uint8_t *key_tx,
                 const uint8_t sha256_hash[32]);

// Complete OTA update process - reads file, chunks, sends all packets
int ota_send_firmware_update(int sock, struct sockaddr_in *client_addr, 
                              socklen_t addr_len,
                              uint8_t device_id[8], uint32_t *seq_counter,
                              const uint8_t *nonce_base, const uint8_t *key_tx,
                              const char *firmware_file, const char *version);

#endif // OTA_SENDER_H
