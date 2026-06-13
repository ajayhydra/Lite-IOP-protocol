// sign_firmware — offline Ed25519 keygen + firmware signing tool (CVE-006)
//
// Two modes:
//
//   1) Generate a signing keypair (run ONCE, store .sk offline / in HSM):
//        sign_firmware --gen-keys <prefix>
//      → writes <prefix>.pk (32B, ship with device firmware)
//      → writes <prefix>.sk (64B, KEEP OFFLINE — never on the OTA server)
//
//   2) Sign a firmware binary at release time:
//        sign_firmware <firmware.bin> <signing_key.sk>
//      → writes <firmware.bin>.sig (64B detached Ed25519 signature)
//
// The OTA server reads the .sig alongside the firmware. The device verifies
// it with the compiled-in public key configured via ota_set_verify_pubkey().

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sodium.h>

static int write_file(const char *path, const uint8_t *buf, size_t len) {
    FILE *f = fopen(path, "wb");
    if (!f) { perror(path); return -1; }
    size_t n = fwrite(buf, 1, len, f);
    fclose(f);
    if (n != len) { fprintf(stderr, "short write to %s\n", path); return -1; }
    return 0;
}

static int read_all(const char *path, uint8_t **buf_out, size_t *len_out) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); return -1; }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return -1; }
    long sz = ftell(f);
    if (sz < 0) { fclose(f); return -1; }
    rewind(f);
    uint8_t *buf = malloc((size_t)sz);
    if (!buf) { fclose(f); return -1; }
    if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        free(buf); fclose(f); return -1;
    }
    fclose(f);
    *buf_out = buf;
    *len_out = (size_t)sz;
    return 0;
}

static int read_exact(const char *path, uint8_t *buf, size_t len) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); return -1; }
    size_t n = fread(buf, 1, len, f);
    int extra = fgetc(f);
    fclose(f);
    if (n != len || extra != EOF) {
        fprintf(stderr, "%s: unexpected size (want %zu bytes)\n", path, len);
        return -1;
    }
    return 0;
}

static int do_keygen(const char *prefix) {
    uint8_t pk[crypto_sign_PUBLICKEYBYTES]; // 32
    uint8_t sk[crypto_sign_SECRETKEYBYTES]; // 64
    crypto_sign_keypair(pk, sk);

    char pk_path[1024], sk_path[1024];
    snprintf(pk_path, sizeof(pk_path), "%s.pk", prefix);
    snprintf(sk_path, sizeof(sk_path), "%s.sk", prefix);

    if (write_file(pk_path, pk, sizeof(pk)) != 0) return 1;
    if (write_file(sk_path, sk, sizeof(sk)) != 0) return 1;

    printf("Wrote %s (32B public verification key)\n", pk_path);
    printf("Wrote %s (64B secret signing key) — KEEP OFFLINE\n", sk_path);
    printf("\nNext: in your device init, embed the bytes from %s and call\n", pk_path);
    printf("  ota_set_verify_pubkey(<pubkey_bytes>);\n");
    return 0;
}

static int do_sign(const char *firmware_path, const char *sk_path) {
    uint8_t sk[crypto_sign_SECRETKEYBYTES];
    if (read_exact(sk_path, sk, sizeof(sk)) != 0) return 1;

    uint8_t *fw = NULL;
    size_t   fw_len = 0;
    if (read_all(firmware_path, &fw, &fw_len) != 0) return 1;

    uint8_t sig[crypto_sign_BYTES]; // 64
    if (crypto_sign_detached(sig, NULL, fw, fw_len, sk) != 0) {
        fprintf(stderr, "Ed25519 signing failed\n");
        free(fw);
        return 1;
    }
    free(fw);
    sodium_memzero(sk, sizeof(sk));

    char sig_path[1024];
    snprintf(sig_path, sizeof(sig_path), "%s.sig", firmware_path);
    if (write_file(sig_path, sig, sizeof(sig)) != 0) return 1;

    printf("Signed %s (%zu bytes) → %s\n", firmware_path, fw_len, sig_path);
    return 0;
}

static void usage(const char *prog) {
    fprintf(stderr,
        "Usage:\n"
        "  %s --gen-keys <prefix>          generate Ed25519 keypair\n"
        "  %s <firmware.bin> <key.sk>      sign firmware (writes firmware.bin.sig)\n",
        prog, prog);
}

int main(int argc, char **argv) {
    if (sodium_init() < 0) {
        fprintf(stderr, "libsodium init failed\n");
        return 1;
    }

    if (argc == 3 && strcmp(argv[1], "--gen-keys") == 0) {
        return do_keygen(argv[2]);
    }
    if (argc == 3) {
        return do_sign(argv[1], argv[2]);
    }
    usage(argv[0]);
    return 1;
}
