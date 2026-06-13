#include "main.h"
#include <arpa/inet.h>
#include <pthread.h>
#include <sys/select.h>
#include <sodium.h>
#include "replay_window.h"

// -------------------- HKDF-SHA256 (extract & expand) --------------------
// Uses libsodium HMAC-SHA256 under the hood

void hkdf_extract(
        const uint8_t *salt, size_t salt_len,
        const uint8_t *ikm, size_t ikm_len,
        uint8_t prk_out[32])
{
    crypto_auth_hmacsha256_state st;

    if (salt == NULL || salt_len == 0) {
        uint8_t zeros[32] = {0};
        crypto_auth_hmacsha256_init(&st, zeros, sizeof(zeros));
    } else {
        crypto_auth_hmacsha256_init(&st, salt, salt_len);
    }

    crypto_auth_hmacsha256_update(&st, ikm, ikm_len);
    crypto_auth_hmacsha256_final(&st, prk_out);
}

void hkdf_expand(
        const uint8_t prk[32],
        const uint8_t *info, size_t info_len,
        uint8_t *okm, size_t okm_len)
{
    uint8_t t[32];
    uint8_t prev[32];
    size_t produced = 0;
    uint8_t counter = 1;

    size_t n = (okm_len + 31) / 32;

    memset(prev, 0, sizeof(prev));

    for (size_t i = 0; i < n; i++) {
        crypto_auth_hmacsha256_state st;
        crypto_auth_hmacsha256_init(&st, prk, 32);

        if (i != 0) {
            crypto_auth_hmacsha256_update(&st, prev, 32);
        }
        if (info != NULL && info_len > 0) {
            crypto_auth_hmacsha256_update(&st, info, info_len);
        }

        crypto_auth_hmacsha256_update(&st, &counter, 1);
        crypto_auth_hmacsha256_final(&st, t);

        size_t take = (okm_len - produced < 32) ? (okm_len - produced) : 32;
        memcpy(okm + produced, t, take);

        memcpy(prev, t, 32);
        counter++;
        produced += take;
    }

    sodium_memzero(t, sizeof(t));
    sodium_memzero(prev, sizeof(prev));
}

void hkdf_sha256(
        const uint8_t *ikm, size_t ikm_len,
        const uint8_t *salt, size_t salt_len,
        const uint8_t *info, size_t info_len,
        uint8_t *okm, size_t okm_len)
{
    uint8_t prk[32];
    hkdf_extract(salt, salt_len, ikm, ikm_len, prk);
    hkdf_expand(prk, info, info_len, okm, okm_len);
    sodium_memzero(prk, sizeof(prk));
}
