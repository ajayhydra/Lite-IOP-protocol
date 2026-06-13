#include "command.h"
#include <string.h>
#include <stdio.h>

int command_build(uint8_t *out_buf, size_t out_len,
                  uint8_t cmd_type, uint8_t cmd_id,
                  const uint8_t *cbor_payload, size_t payload_len) {
    size_t total_size = 4 + payload_len;  // header (4 bytes) + payload
    
    if (out_len < total_size) return -1;
    
    out_buf[0] = cmd_type;
    out_buf[1] = cmd_id;
    out_buf[2] = (payload_len >> 8) & 0xFF;
    out_buf[3] = payload_len & 0xFF;
    
    if (cbor_payload && payload_len > 0) {
        memcpy(out_buf + 4, cbor_payload, payload_len);
    }
    
    return total_size;
}

int command_build_response(uint8_t *out_buf, size_t out_len,
                           uint8_t cmd_type, uint8_t cmd_id,
                           uint8_t status,
                           const uint8_t *cbor_payload, size_t payload_len) {
    size_t total_size = 5 + payload_len;  // header (5 bytes) + payload
    
    if (out_len < total_size) return -1;
    
    out_buf[0] = cmd_type;
    out_buf[1] = cmd_id;
    out_buf[2] = status;
    out_buf[3] = (payload_len >> 8) & 0xFF;
    out_buf[4] = payload_len & 0xFF;
    
    if (cbor_payload && payload_len > 0) {
        memcpy(out_buf + 5, cbor_payload, payload_len);
    }
    
    return total_size;
}

int command_parse(const uint8_t *buf, size_t len,
                  uint8_t *cmd_type_out, uint8_t *cmd_id_out,
                  const uint8_t **payload_out, size_t *payload_len_out) {
    if (len < 4) return -1;
    
    *cmd_type_out = buf[0];
    *cmd_id_out = buf[1];
    size_t payload_len = (buf[2] << 8) | buf[3];
    
    if (len < 4 + payload_len) return -1;
    
    *payload_out = buf + 4;
    *payload_len_out = payload_len;
    
    return 0;
}

int command_parse_response(const uint8_t *buf, size_t len,
                          uint8_t *cmd_type_out, uint8_t *cmd_id_out,
                          uint8_t *status_out,
                          const uint8_t **payload_out, size_t *payload_len_out) {
    if (len < 5) return -1;
    
    *cmd_type_out = buf[0];
    *cmd_id_out = buf[1];
    *status_out = buf[2];
    size_t payload_len = (buf[3] << 8) | buf[4];
    
    if (len < 5 + payload_len) return -1;
    
    *payload_out = buf + 5;
    *payload_len_out = payload_len;
    
    return 0;
}

int command_process(const uint8_t *cmd_buf, size_t cmd_len,
                   command_handler_t *handlers, int num_handlers,
                   uint8_t *response_buf, size_t response_capacity,
                   size_t *response_len_out) {
    uint8_t cmd_type, cmd_id;
    const uint8_t *payload;
    size_t payload_len;
    
    if (command_parse(cmd_buf, cmd_len, &cmd_type, &cmd_id,
                     &payload, &payload_len) != 0) {
        return -1;
    }
    
    // Find handler
    command_handler_fn handler = NULL;
    for (int i = 0; i < num_handlers; i++) {
        if (handlers[i].cmd_type == cmd_type) {
            handler = handlers[i].handler;
            break;
        }
    }
    
    if (!handler) {
        // No handler found - return error response
        uint8_t status = CMD_STATUS_INVALID;
        int resp_size = command_build_response(response_buf, response_capacity,
                                               cmd_type, cmd_id, status, NULL, 0);
        if (resp_size > 0) {
            *response_len_out = resp_size;
            return 0;
        }
        return -1;
    }
    
    // Execute handler
    uint8_t handler_response[512];
    size_t handler_resp_len = 0;
    
    int status = handler(payload, payload_len,
                        handler_response, sizeof(handler_response),
                        &handler_resp_len);
    
    uint8_t status_code = (status == 0) ? CMD_STATUS_OK : CMD_STATUS_ERROR;
    
    int resp_size = command_build_response(response_buf, response_capacity,
                                           cmd_type, cmd_id, status_code,
                                           handler_response, handler_resp_len);
    if (resp_size > 0) {
        *response_len_out = resp_size;
        return 0;
    }
    
    return -1;
}
