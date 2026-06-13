#include <stdio.h>
#include "main.h"
#include <arpa/inet.h>
#include <pthread.h>
#include <sys/select.h>
#include <sodium.h>
#include "replay_window.h"


void derive_iv(const uint8_t nonce_base[12], uint32_t seq_be, uint8_t iv_out[12]) {
    memcpy(iv_out, nonce_base, 12);
    iv_out[8]  ^= (seq_be >> 24) & 0xFF;
    iv_out[9]  ^= (seq_be >> 16) & 0xFF;
    iv_out[10] ^= (seq_be >> 8)  & 0xFF;
    iv_out[11] ^= (seq_be & 0xFF);
}

int build_frame(
        uint8_t *out, size_t out_len,
        uint8_t ver, uint8_t type, uint8_t flags,
        const uint8_t dev_id[8], uint32_t seq,
        const uint8_t iv[12], const uint8_t *ct, uint16_t ct_len)
{
    size_t tot = sizeof(frame_hdr_t) + 12 + ct_len;
    if (out_len < tot) return -1;
    frame_hdr_t hdr;
    memcpy(hdr.magic, "LITE", 4);
    hdr.version = ver;
    hdr.type = type;
    hdr.flags = flags;
    hdr.length = htons(12 + ct_len);
    memcpy(hdr.device_id, dev_id, 8);
    hdr.seq = htonl(seq);

    memcpy(out, &hdr, sizeof(hdr));
    memcpy(out + sizeof(hdr), iv, 12);
    memcpy(out + sizeof(hdr) + 12, ct, ct_len);

    return tot;
}

int parse_frame(const uint8_t *buf, int len, frame_hdr_t *hdr_out,
                       const uint8_t **iv_out, const uint8_t **ct_out, int *ct_len_out)
{
    if (len < (int)sizeof(frame_hdr_t)) return -1;
    frame_hdr_t hdr;
    memcpy(&hdr, buf, sizeof(hdr));

    if (memcmp(hdr.magic, "LITE", 4) != 0) return -2;
    uint16_t plen = ntohs(hdr.length);
    if (len < (int)(sizeof(hdr) + plen)) return -3;

    *hdr_out = hdr;
    *iv_out = buf + sizeof(hdr);
    *ct_out = *iv_out + 12;
    *ct_len_out = plen - 12;

    return 0;
}