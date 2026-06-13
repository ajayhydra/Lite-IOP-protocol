#ifndef FRAME_H
#define FRAME_H

#include <stdint.h>
#include <stddef.h>
#include "main.h"

int build_frame(
        uint8_t *out, size_t out_len,
        uint8_t ver, uint8_t type, uint8_t flags,
        const uint8_t dev_id[8], uint32_t seq,
        const uint8_t iv[12], const uint8_t *ct, uint16_t ct_len);

int parse_frame(const uint8_t *buf, int len, frame_hdr_t *hdr_out,
                       const uint8_t **iv_out, const uint8_t **ct_out, int *ct_len_out);

void derive_iv(const uint8_t nonce_base[12], uint32_t seq_be, uint8_t iv_out[12]);

#endif // FRAME_H