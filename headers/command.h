#ifndef COMMAND_H
#define COMMAND_H

#include <stdint.h>
#include <stddef.h>
#include "main.h"

// Command packet structure (after decryption)
typedef struct {
    uint8_t cmd_type;       // CMD_REBOOT, CMD_SET_PARAM, etc.
    uint8_t cmd_id;         // unique command ID for tracking responses
    uint16_t payload_len;   // length of CBOR payload
    uint8_t payload[];      // CBOR-encoded parameters
} __attribute__((packed)) command_pkt_t;

// Response packet structure
typedef struct {
    uint8_t cmd_type;       // original command type
    uint8_t cmd_id;         // matches request cmd_id
    uint8_t status;         // 0=success, non-zero=error
    uint16_t payload_len;   // length of CBOR response payload
    uint8_t payload[];      // CBOR-encoded response
} __attribute__((packed)) command_resp_t;

// Command status codes
#define CMD_STATUS_OK           0x00
#define CMD_STATUS_ERROR        0x01
#define CMD_STATUS_INVALID      0x02
#define CMD_STATUS_UNAUTHORIZED 0x03
#define CMD_STATUS_TIMEOUT      0x04

// Build a command packet (returns total size or -1 on error)
int command_build(uint8_t *out_buf, size_t out_len,
                  uint8_t cmd_type, uint8_t cmd_id,
                  const uint8_t *cbor_payload, size_t payload_len);

// Build a command response packet
int command_build_response(uint8_t *out_buf, size_t out_len,
                           uint8_t cmd_type, uint8_t cmd_id,
                           uint8_t status,
                           const uint8_t *cbor_payload, size_t payload_len);

// Parse an incoming command (returns 0 on success)
int command_parse(const uint8_t *buf, size_t len,
                  uint8_t *cmd_type_out, uint8_t *cmd_id_out,
                  const uint8_t **payload_out, size_t *payload_len_out);

// Parse a command response
int command_parse_response(const uint8_t *buf, size_t len,
                          uint8_t *cmd_type_out, uint8_t *cmd_id_out,
                          uint8_t *status_out,
                          const uint8_t **payload_out, size_t *payload_len_out);

// Command handlers (device-side implementations)
typedef int (*command_handler_fn)(const uint8_t *payload, size_t payload_len,
                                  uint8_t *response_buf, size_t response_capacity,
                                  size_t *response_len_out);

// Register command handlers
typedef struct {
    uint8_t cmd_type;
    command_handler_fn handler;
} command_handler_t;

// Process incoming command and generate response
int command_process(const uint8_t *cmd_buf, size_t cmd_len,
                   command_handler_t *handlers, int num_handlers,
                   uint8_t *response_buf, size_t response_capacity,
                   size_t *response_len_out);

#endif // COMMAND_H
