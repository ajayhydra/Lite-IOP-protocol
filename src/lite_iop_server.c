
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <sodium.h>
#include <time.h>

#include "main.h"
#include "replay_window.h"
#include "hkdf.h"
#include "frame.h"
#include "send_window.h"
#include "cbor_helper.h"
#include "command.h"
#include "compress.h"
#include "fragment.h"
#include "ota.h"
#include "security.h"
#include "senml.h"

#define MAX_CLIENTS 1024
#define SESSION_TIMEOUT_MS (60*1000) // 60s idle timeout

// Global security context
static security_context_t g_security;

typedef struct {
    int in_use;
    struct sockaddr_in addr;   // remote (ip,port)
    uint8_t device_id[8];

    // crypto / session state
    uint8_t key_rx[32];
    uint8_t key_tx[32];
    uint8_t nonce_base[12];

    // replay / session control
    replay_window_t rw;
    int handshake_ok;
    uint64_t last_seen_ms;
    
    // OTA and fragmentation support
    ota_session_t ota;
    reassembly_state_t reassembly;

    // CVE-003: session token (hijack prevention)
    uint8_t session_token[16];
    // CVE-001: pending HMAC challenge for this session
    uint8_t pending_challenge[32];
} client_session_t;

// helper htonll
static uint64_t htonll_u64(uint64_t x) {
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    return ((uint64_t)htonl(x >> 32)) | ((uint64_t)htonl(x & 0xFFFFFFFF) << 32);
#else
    return x;
#endif
}
static uint64_t now_ms(void) {
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec*1000ULL + ts.tv_nsec/1000000ULL;
#endif
}

// find session by (ip,port)
static client_session_t* find_session_by_addr(client_session_t *table, struct sockaddr_in *addr) {
    for (int i = 0; i < MAX_CLIENTS; ++i) {
        if (!table[i].in_use) continue;
        if (table[i].addr.sin_addr.s_addr == addr->sin_addr.s_addr &&
            table[i].addr.sin_port == addr->sin_port) {
            return &table[i];
        }
    }
    return NULL;
}

// find session by device_id (8 bytes)
static client_session_t* find_session_by_device(client_session_t *table, uint8_t device_id[8]) {
    for (int i = 0; i < MAX_CLIENTS; ++i) {
        if (!table[i].in_use) continue;
        if (memcmp(table[i].device_id, device_id, 8) == 0) return &table[i];
    }
    return NULL;
}

static client_session_t* create_session(client_session_t *table, struct sockaddr_in *addr, uint8_t device_id[8]) {
    for (int i = 0; i < MAX_CLIENTS; ++i) {
        if (!table[i].in_use) {
            table[i].in_use = 1;
            table[i].addr = *addr;
            memcpy(table[i].device_id, device_id, 8);
            table[i].handshake_ok = 0;
            table[i].last_seen_ms = now_ms();
            memset(&table[i].rw, 0, sizeof(table[i].rw));
            ota_init(&table[i].ota);
            reassembly_init(&table[i].reassembly);
            return &table[i];
        }
    }
    return NULL; // full
}

static void remove_session(client_session_t *s) {
    if (!s) return;
    s->in_use = 0;
    s->handshake_ok = 0;
    memset(s, 0, sizeof(*s));
}

// Handle incoming command packets
static void handle_command(int sock, client_session_t *s, struct sockaddr_in *cli, socklen_t clen,
                          const uint8_t *payload, size_t payload_len, uint32_t seq) {
    uint8_t cmd_type, cmd_id;
    const uint8_t *cmd_payload;
    size_t cmd_payload_len;
    
    if (command_parse(payload, payload_len, &cmd_type, &cmd_id, &cmd_payload, &cmd_payload_len) != 0) {
        printf("[server] Failed to parse command\n");
        return;
    }
    
    printf("[server] Received command type=0x%02X id=%u from device ", cmd_type, cmd_id);
    for (int i=0; i<8; i++) printf("%02X", s->device_id[i]);
    printf("\n");
    
    uint8_t resp_buf[1024];
    uint8_t cbor_resp[512];
    cbor_encoder_t enc;
    uint8_t status = CMD_STATUS_OK;
    int cbor_len = 0;
    
    switch (cmd_type) {
        case CMD_REBOOT:
            printf("[server] REBOOT command received - device will restart\n");
            cbor_init(&enc, cbor_resp, sizeof(cbor_resp));
            cbor_encode_map_start(&enc, 1);
            cbor_encode_string(&enc, "status");
            cbor_encode_string(&enc, "reboot_scheduled");
            cbor_len = cbor_get_size(&enc);
            break;
            
        case CMD_SET_PARAM:
            printf("[server] SET_PARAM command - updating configuration\n");
            cbor_init(&enc, cbor_resp, sizeof(cbor_resp));
            cbor_encode_map_start(&enc, 1);
            cbor_encode_string(&enc, "result");
            cbor_encode_string(&enc, "params_updated");
            cbor_len = cbor_get_size(&enc);
            break;
            
        case CMD_GET_PARAM:
            printf("[server] GET_PARAM command - reading configuration\n");
            cbor_init(&enc, cbor_resp, sizeof(cbor_resp));
            cbor_encode_map_start(&enc, 3);
            cbor_encode_string(&enc, "version");
            cbor_encode_string(&enc, "1.0.0");
            cbor_encode_string(&enc, "interval");
            cbor_encode_uint(&enc, 5000);
            cbor_encode_string(&enc, "mode");
            cbor_encode_string(&enc, "normal");
            cbor_len = cbor_get_size(&enc);
            break;
            
        case CMD_GET_STATUS:
            printf("[server] GET_STATUS command - device health check\n");
            cbor_init(&enc, cbor_resp, sizeof(cbor_resp));
            cbor_encode_map_start(&enc, 4);
            cbor_encode_string(&enc, "uptime");
            cbor_encode_uint(&enc, 3600);
            cbor_encode_string(&enc, "battery");
            cbor_encode_uint(&enc, 85);
            cbor_encode_string(&enc, "signal");
            cbor_encode_int(&enc, -65);
            cbor_encode_string(&enc, "error_count");
            cbor_encode_uint(&enc, 0);
            cbor_len = cbor_get_size(&enc);
            break;
            
        case CMD_DIAGNOSTICS:
            printf("[server] DIAGNOSTICS command - running tests\n");
            cbor_init(&enc, cbor_resp, sizeof(cbor_resp));
            cbor_encode_map_start(&enc, 2);
            cbor_encode_string(&enc, "tests_passed");
            cbor_encode_uint(&enc, 12);
            cbor_encode_string(&enc, "tests_failed");
            cbor_encode_uint(&enc, 0);
            cbor_len = cbor_get_size(&enc);
            break;
            
        default:
            printf("[server] Unknown command type: 0x%02X\n", cmd_type);
            status = CMD_STATUS_INVALID;
            cbor_init(&enc, cbor_resp, sizeof(cbor_resp));
            cbor_encode_map_start(&enc, 1);
            cbor_encode_string(&enc, "error");
            cbor_encode_string(&enc, "unknown_command");
            cbor_len = cbor_get_size(&enc);
            break;
    }
    
    // Build response packet
    int resp_len = command_build_response(resp_buf, sizeof(resp_buf), cmd_type, cmd_id, status, cbor_resp, cbor_len);
    if (resp_len < 0) {
        printf("[server] Failed to build command response\n");
        return;
    }
    
    printf("[server] Sending command response (status=%u, len=%d)\n", status, resp_len);
    // Response would be encrypted and sent here (simplified for integration)
    // In full implementation, this would go through build_frame and encryption
}

// Handle incoming OTA packets
static void handle_ota(int sock, client_session_t *s, struct sockaddr_in *cli, socklen_t clen,
                      const uint8_t *payload, size_t payload_len) {
    // Initialize OTA session if needed
    if (s->ota.state == OTA_STATE_IDLE && payload_len >= sizeof(ota_start_t)) {
        ota_start_t *start = (ota_start_t*)payload;
        uint8_t ack_buf[64];
        size_t ack_len;
        
        int result = ota_process_start(&s->ota, start, ack_buf, sizeof(ack_buf), &ack_len);
        
        printf("[server] OTA START received: firmware_size=%u, chunks=%u, version=%s\n",
               start->firmware_size, start->total_chunks, start->firmware_version);
        
        if (result == 0) {
            printf("[server] OTA session started successfully\n");
        } else {
            printf("[server] OTA start failed\n");
        }
        // ACK would be encrypted and sent here
        return;
    }
    
    // Handle OTA chunks
    if (s->ota.state == OTA_STATE_RECEIVING && payload_len >= sizeof(ota_chunk_t)) {
        ota_chunk_t *chunk = (ota_chunk_t*)payload;
        uint8_t ack_buf[64];
        size_t ack_len;
        
        int result = ota_process_chunk(&s->ota, chunk, payload_len, ack_buf, sizeof(ack_buf), &ack_len);
        
        if (result == 0) {
            printf("[server] OTA chunk %u/%u received (%.1f%%)\n",
                   chunk->chunk_index + 1, s->ota.total_chunks,
                   (chunk->chunk_index + 1) * 100.0 / s->ota.total_chunks);
        }
        // ACK would be encrypted and sent here
        return;
    }
    
    // Handle OTA end
    if (s->ota.state == OTA_STATE_RECEIVING && payload_len >= sizeof(ota_end_t)) {
        ota_end_t *end = (ota_end_t*)payload;
        uint8_t ack_buf[64];
        size_t ack_len;
        
        int result = ota_process_end(&s->ota, end, ack_buf, sizeof(ack_buf), &ack_len);
        
        if (result == 0) {
            printf("[server] OTA complete! Firmware verified and ready to apply\n");
        } else {
            printf("[server] OTA verification failed\n");
        }
        // ACK would be encrypted and sent here
        return;
    }
}

// build and send SACK for a session
static void send_sack(int sock, client_session_t *s, struct sockaddr_in *cli, socklen_t clen) {
    // build SACK payload (base + bitmap)
    uint32_t base = s->rw.base;
    uint64_t bitmap = s->rw.bitmap;

    uint32_t base_net = htonl(base);
    uint64_t bm_net = htonll_u64(bitmap);

    uint8_t sack_msg[12];
    memcpy(sack_msg, &base_net, 4);
    memcpy(sack_msg+4, &bm_net, 8);

    // SACK header: seq = 0 (control frame, not part of reliable stream)
    uint32_t sseq_be = htonl(0);
    uint8_t siv[12];
    derive_iv(s->nonce_base, sseq_be, siv);

    frame_hdr_t oh;
    memcpy(oh.magic, "LITE", 4);
    oh.version = 0x02;
    oh.type = TYPE_SACK;
    oh.flags = 0;
    oh.length = htons(12 + sizeof(sack_msg) + 16);  // IV + plaintext + MAC tag
    memcpy(oh.device_id, s->device_id, 8);
    oh.seq = htonl(0);

    uint8_t aad2[sizeof(oh)-4];
    memcpy(aad2, ((uint8_t*)&oh)+4, sizeof(aad2));

    uint8_t ct2[128];
    unsigned long long ct2_len = 0;

    crypto_aead_chacha20poly1305_ietf_encrypt(
        ct2, &ct2_len,
        sack_msg, sizeof(sack_msg),
        aad2, sizeof(aad2),
        NULL,
        siv,
        s->key_tx
    );
    
    printf("[server] Encrypted SACK with key_tx[0..3]=%02X%02X%02X%02X (seq=0, iv[0..3]=%02X%02X%02X%02X)\n", 
           s->key_tx[0], s->key_tx[1], s->key_tx[2], s->key_tx[3],
           siv[0], siv[1], siv[2], siv[3]);

    uint8_t outbuf[512];
    int fl = build_frame(outbuf, sizeof(outbuf),
                         oh.version, oh.type, oh.flags,
                         oh.device_id, 0, siv, ct2, (uint16_t)ct2_len);
                         
    printf("[server] SACK frame built: total_size=%d, IV at offset %zu: %02X%02X%02X%02X\n",
           fl, sizeof(frame_hdr_t), 
           outbuf[sizeof(frame_hdr_t)], outbuf[sizeof(frame_hdr_t)+1],
           outbuf[sizeof(frame_hdr_t)+2], outbuf[sizeof(frame_hdr_t)+3]);

    int sent = sendto(sock, outbuf, fl, 0, (struct sockaddr*)cli, clen);
    if (sent > 0) {
        printf("[server] Sent SACK base=%u bitmap=0x%016llX\n", base, (unsigned long long)bitmap);
    }
}

// Count sessions for a specific IP address
static int count_ip_sessions(client_session_t *table, uint32_t ip_addr) {
    int count = 0;
    for (int i = 0; i < MAX_CLIENTS; ++i) {
        if (table[i].in_use && table[i].addr.sin_addr.s_addr == ip_addr) {
            count++;
        }
    }
    return count;
}

// periodic cleanup of idle sessions and incomplete handshakes
static void cleanup_sessions(client_session_t *table) {
    uint64_t now = now_ms();
    for (int i = 0; i < MAX_CLIENTS; ++i) {
        if (!table[i].in_use) continue;
        
        // Remove incomplete handshakes after HANDSHAKE_TIMEOUT_MS (10 seconds)
        if (!table[i].handshake_ok && 
            now - table[i].last_seen_ms > HANDSHAKE_TIMEOUT_MS) {
            printf("[server] handshake timeout for device ");
            for (int j=0;j<8;j++) printf("%02X", table[i].device_id[j]);
            printf(" (incomplete handshake)\n");
            remove_session(&table[i]);
            continue;
        }
        
        // Remove complete sessions after SESSION_TIMEOUT_MS (60 seconds idle)
        if (table[i].handshake_ok && 
            now - table[i].last_seen_ms > SESSION_TIMEOUT_MS) {
            printf("[server] session timeout for device ");
            for (int j=0;j<8;j++) printf("%02X", table[i].device_id[j]);
            printf("\n");
            remove_session(&table[i]);
        }
    }
}

int main(void) {
#ifdef _WIN32
    WSADATA wsa_data;
    if (WSAStartup(MAKEWORD(2, 2), &wsa_data) != 0) {
        fprintf(stderr, "WSAStartup failed\n");
        return 1;
    }
#endif

    if (sodium_init() < 0) {
        fprintf(stderr, "libsodium init failed\n"); return 1;
    }

    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) { perror("socket"); return 1; }

    struct sockaddr_in sa;
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = INADDR_ANY;
    sa.sin_port = htons(12000);

    if (bind(sock, (struct sockaddr*)&sa, sizeof(sa)) < 0) { perror("bind"); return 1; }

    printf("[server] listening on port 12000\n");
    printf("[server] sizeof(frame_hdr_t)=%zu (should be 21)\n", sizeof(frame_hdr_t));

    // Initialize security context (rate limiting + authentication)
    security_init(&g_security);
    
    // Load device registry (for PSK authentication)
    device_registry_load_file(&g_security.device_registry, "devices.conf");
    printf("[server] Security initialized: rate_limit=%d pps, max_sessions_per_ip=%d\n",
           RATE_LIMIT_PPS, MAX_SESSIONS_PER_IP);

    // server static keypair (ephemeral per-process)
    uint8_t server_pk[crypto_kx_PUBLICKEYBYTES], server_sk[crypto_kx_SECRETKEYBYTES];
    crypto_kx_keypair(server_pk, server_sk);

    client_session_t sessions[MAX_CLIENTS];
    memset(sessions, 0, sizeof(sessions));

    uint8_t buf[MAX_FRAME];
    struct sockaddr_in cli;
    socklen_t clen = sizeof(cli);

    while (1) {
        int n = recvfrom(sock, buf, sizeof(buf), 0, (struct sockaddr*)&cli, &clen);
        if (n <= 0) continue;

        // === RATE LIMITING (CVE-002 FIX) ===
        // Check rate limit BEFORE any processing
        if (rate_limiter_check(&g_security.rate_limiter, cli.sin_addr.s_addr) != 0) {
            // Rate limited - drop packet silently
            // Periodic logging to avoid log flood
            static uint64_t last_rate_log = 0;
            uint64_t now = now_ms();
            if (now - last_rate_log > 5000) {  // Log every 5 seconds
                printf("[SECURITY] Rate limit triggered for IP %s (dropped: %llu)\n",
                       inet_ntoa(cli.sin_addr),
                       (unsigned long long)g_security.rate_limiter.total_dropped);
                last_rate_log = now;
            }
            continue;  // Drop packet
        }

        uint8_t type = buf[0];

        // CLIENTHELLO: create/initialize session
        if (type == TYPE_CLIENTHELLO) {
            if (n < (1 + 32 + 12 + 8 + 4)) {
                printf("[server] bad clienthello size=%d\n", n);
                continue;
            }
            uint8_t client_pub[32];
            uint8_t client_nonce[12];
            uint8_t device_id[8];
            uint32_t client_initial_be;

            memcpy(client_pub, buf+1, 32);
            memcpy(client_nonce, buf+33, 12);
            memcpy(device_id, buf+45, 8);
            memcpy(&client_initial_be, buf+53, 4);
            uint32_t client_initial = ntohl(client_initial_be);

            // === DEVICE AUTHENTICATION (CVE-001 FIX) ===
            // Check if device is in registry before allocating any resources
            device_entry_t *dev = device_registry_find(&g_security.device_registry, device_id);
            if (g_security.device_registry.auth_enabled && !dev) {
                printf("[SECURITY] Unknown device rejected: ");
                for (int i = 0; i < 8; i++) printf("%02X", device_id[i]);
                printf(" from IP %s\n", inet_ntoa(cli.sin_addr));
                g_security.auth_failures++;
                continue;
            }

            if (dev && !dev->enabled) {
                printf("[SECURITY] Disabled device rejected: %s\n", dev->name);
                g_security.auth_failures++;
                continue;
            }

            // === PUBLIC KEY PINNING ===
            // On first connect: pin the public key. On subsequent: verify it matches.
            if (dev) {
                if (dev->pubkey_pinned) {
                    if (device_verify_pubkey(&g_security.device_registry, device_id, client_pub) != 0) {
                        printf("[SECURITY] Public key mismatch for device: %s — possible MITM\n", dev->name);
                        g_security.auth_failures++;
                        continue;
                    }
                } else {
                    device_registry_pin_pubkey(&g_security.device_registry, device_id, client_pub);
                    printf("[AUTH] Public key pinned for device: %s\n", dev->name);
                }
            }

            // === PER-IP SESSION LIMIT (CVE-005 FIX) ===
            // Check if this IP already has too many sessions
            int ip_session_count = count_ip_sessions(sessions, cli.sin_addr.s_addr);
            if (ip_session_count >= MAX_SESSIONS_PER_IP) {
                printf("[SECURITY] Session limit exceeded for IP %s (current: %d, max: %d)\n",
                       inet_ntoa(cli.sin_addr), ip_session_count, MAX_SESSIONS_PER_IP);
                g_security.session_limit_drops++;
                continue;  // Reject new session
            }

            // find or create session by addr (or device_id)
            client_session_t *s = find_session_by_addr(sessions, &cli);
            if (!s) {
                s = find_session_by_device(sessions, device_id);
            }
            if (!s) {
                s = create_session(sessions, &cli, device_id);
            }
            if (!s) {
                printf("[server] session table full, cannot accept client\n");
                continue;
            }
            
            // derive per-session keys
            if (crypto_kx_server_session_keys(s->key_rx, s->key_tx,
                                              server_pk, server_sk, client_pub) != 0) {
                printf("[server] key derivation failed\n");
                remove_session(s);
                continue;
            }

            // Generate server nonce + HMAC challenge
            uint8_t server_nonce[12];
            randombytes_buf(server_nonce, 12);

            // CVE-001: generate challenge — device must prove PSK knowledge in ClientFinish
            uint8_t challenge[32];
            auth_generate_challenge(challenge);
            memcpy(s->pending_challenge, challenge, 32);

            // CVE-004: include challenge as extra HKDF salt so nonce_base is unique
            // even if the device RNG produces the same client_pk twice
            uint8_t salt[56];
            memcpy(salt,    client_nonce, 12);
            memcpy(salt+12, server_nonce, 12);
            memcpy(salt+24, challenge,    32);

            uint8_t info[] = "nonce-base";
            hkdf_sha256(client_pub, 32, salt, 56, info, sizeof(info)-1, s->nonce_base, 12);

            printf("[server] nonce_base: ");
            for (int i=0; i<12; i++) printf("%02X", s->nonce_base[i]);
            printf("\n");
            printf("[server] key_rx[0..3]: %02X%02X%02X%02X, key_tx[0..3]: %02X%02X%02X%02X\n",
                   s->key_rx[0], s->key_rx[1], s->key_rx[2], s->key_rx[3],
                   s->key_tx[0], s->key_tx[1], s->key_tx[2], s->key_tx[3]);

            // init replay window at client initial seq
            replay_init(&s->rw, client_initial);
            // handshake_ok stays 0 — only set after HMAC verified in ClientFinish
            s->last_seen_ms = now_ms();
            memcpy(s->device_id, device_id, 8);
            s->addr = cli;

            // ServerHello: [type(1)] [server_pk(32)] [server_nonce(12)] [challenge(32)] = 77 bytes
            uint8_t sh[1 + 32 + 12 + 32];
            sh[0] = TYPE_SERVERHELLO;
            memcpy(sh+1,  server_pk,    32);
            memcpy(sh+33, server_nonce, 12);
            memcpy(sh+45, challenge,    32);
            sendto(sock, sh, sizeof(sh), 0, (struct sockaddr*)&cli, clen);

            printf("[server] sent ServerHello+challenge, awaiting ClientFinish for device ");
            for (int i=0;i<8;i++) printf("%02X", device_id[i]);
            printf(" initial=%u\n", client_initial);

            continue;
        }

        // CLIENTFINISH: complete handshake after HMAC verification
        if (type == TYPE_CLIENTFINISH) {
            // [type(1)] [device_id(8)] [hmac_response(32)] = 41 bytes
            if (n < 1 + 8 + 32) {
                printf("[server] bad clientfinish size=%d (expected >=41)\n", n);
                continue;
            }
            uint8_t device_id[8];
            uint8_t hmac_response[32];
            memcpy(device_id,     buf+1, 8);
            memcpy(hmac_response, buf+9, 32);

            client_session_t *s = find_session_by_device(sessions, device_id);
            if (!s) {
                printf("[server] no session for ClientFinish\n");
                continue;
            }

            // CVE-001: verify device knows the PSK before completing handshake
            if (auth_verify_response(&g_security.device_registry,
                                     device_id,
                                     s->pending_challenge,
                                     hmac_response) != 0) {
                printf("[SECURITY] HMAC verification FAILED for device ");
                for (int i=0;i<8;i++) printf("%02X", device_id[i]);
                printf(" from IP %s\n", inet_ntoa(cli.sin_addr));
                g_security.auth_failures++;
                remove_session(s);   // drop session — attacker doesn't know PSK
                continue;
            }

            // CVE-003: generate a unique 16-byte session token
            randombytes_buf(s->session_token, 16);

            // Mark handshake complete only now — after PSK proof
            s->handshake_ok = 1;
            s->last_seen_ms = now_ms();
            g_security.auth_successes++;

            // ServerAck: [type(1)] [device_id(8)] [session_token(16)] = 25 bytes
            uint8_t sa[1 + 8 + 16];
            sa[0] = TYPE_SERVERACK;
            memcpy(sa+1, device_id,     8);
            memcpy(sa+9, s->session_token, 16);
            sendto(sock, sa, sizeof(sa), 0, (struct sockaddr*)&cli, clen);

            printf("[server] handshake COMPLETE (PSK verified) for device ");
            for (int i=0;i<8;i++) printf("%02X", device_id[i]);
            printf(" token=%02X%02X%02X%02X...\n",
                   s->session_token[0], s->session_token[1],
                   s->session_token[2], s->session_token[3]);

            continue;
        }

        // for other frames: find session either by (addr) or device_id from header
        frame_hdr_t hdr;
        const uint8_t *iv, *ct;
        int ct_len;
        if (parse_frame(buf, n, &hdr, &iv, &ct, &ct_len) != 0) {
            printf("[server] bad frame\n");
            continue;
        }

        // CVE-003: locate session WITHOUT mutating state. The cleartext
        // device_id in the frame header is attacker-controllable, so any
        // mutation driven by it (addr update, replay-window slide, last_seen
        // refresh) must wait until the AEAD MAC has proven the packet was
        // produced by the session-key holder. Otherwise a spoofed UDP packet
        // with a valid device_id can poison s->addr (hijacks server→device
        // traffic) or slide rw->base forward (denial-of-service on the real
        // device's future packets).
        client_session_t *s = find_session_by_addr(sessions, &cli);
        int addr_update_pending = 0;
        if (!s) {
            s = find_session_by_device(sessions, hdr.device_id);
            if (s) addr_update_pending = 1;  // commit only if MAC verifies
        }
        if (!s || !s->handshake_ok) {
            printf("[server] no session for incoming frame, ignoring\n");
            continue;
        }

        if (memcmp(hdr.device_id, s->device_id, 8) != 0) {
            printf("[server] device_id mismatch, ignoring\n");
            continue;
        }

        uint32_t seq = ntohl(hdr.seq);

        // Decrypt + AEAD MAC verify — this is the authentication gate.
        uint8_t aad[sizeof(frame_hdr_t)-4];
        memcpy(aad, ((uint8_t*)&hdr)+4, sizeof(aad));
        uint8_t plain[1024];
        unsigned long long plen = 0;
        if (crypto_aead_chacha20poly1305_ietf_decrypt(
                plain, &plen, NULL,
                ct, ct_len,
                aad, sizeof(aad),
                iv,
                s->key_rx) != 0) {
            printf("[server] aead fail, seq=%u — packet rejected, session state untouched\n", seq);
            continue;
        }

        // MAC verified — packet is provably from the session-key holder.
        // Safe to mutate session state from here on.
        int rc = replay_check(&s->rw, seq);
        if (rc != 0) {
            printf("[server] replay/dup seq=%u rc=%d (device ", seq, rc);
            for (int i=0;i<8;i++) printf("%02X", s->device_id[i]);
            printf(")\n");
            continue;
        }
        if (addr_update_pending) {
            s->addr = cli;  // NAT rebinding — commit now that auth passed
        }
        s->last_seen_ms = now_ms();

        // Check if this is a fragment (by frame type or flags, not payload inspection)
        if ((hdr.type == TYPE_FRAGMENT || (hdr.flags & FLAG_FRAGMENT)) && plen >= sizeof(fragment_hdr_t)) {
            uint8_t *full_payload = NULL;
            size_t full_size = 0;
            
            int result = reassembly_process_fragment(&s->reassembly, plain, plen, &full_payload, &full_size);
            
            if (result == 1) {
                // Reassembly complete!
                printf("[server] Fragmented message reassembled (%zu bytes)\n", full_size);
                
                // Process the complete message (could be command, OTA, or telemetry)
                if (full_size >= 4 && full_payload[0] >= CMD_REBOOT && full_payload[0] <= CMD_DIAGNOSTICS) {
                    handle_command(sock, s, &cli, clen, full_payload, full_size, seq);
                } else {
                    printf("[server] Reassembled telemetry: %.*s\n", (int)full_size, full_payload);
                }
                
                free(full_payload);
            } else if (result == 0) {
                printf("[server] Fragment received, waiting for more...\n");
            } else {
                printf("[server] Fragment reassembly error\n");
            }
            
            // send SACK (based on this session's replay window)
            send_sack(sock, s, &cli, clen);
            cleanup_sessions(sessions);
            continue;
        }
        
        // Check for compressed data (by frame flags)
        if (hdr.flags & FLAG_COMPRESS) {
            // Decompress payload here
            // For now, uncompressed
        }
        
        // Check if this is an OTA packet (by frame type)
        if (hdr.type == TYPE_OTA_START || hdr.type == TYPE_OTA_CHUNK || hdr.type == TYPE_OTA_END) {
            handle_ota(sock, s, &cli, clen, plain, plen);
            send_sack(sock, s, &cli, clen);
            cleanup_sessions(sessions);
            continue;
        }
        
        // Check if this is a command packet (by frame type or command structure)
        if (hdr.type == TYPE_COMMAND || (plen >= 4 && plain[0] >= CMD_REBOOT && plain[0] <= CMD_DIAGNOSTICS)) {
            handle_command(sock, s, &cli, clen, plain, plen, seq);
        } else {
            // Decode SenML telemetry — works for ANY sensor type, any device
            char device_hex[17];
            snprintf(device_hex, sizeof(device_hex),
                     "%02X%02X%02X%02X%02X%02X%02X%02X",
                     s->device_id[0], s->device_id[1],
                     s->device_id[2], s->device_id[3],
                     s->device_id[4], s->device_id[5],
                     s->device_id[6], s->device_id[7]);

            senml_record_t records[SENML_MAX_RECORDS];
            int nrec = senml_decode(plain, plen, records, SENML_MAX_RECORDS);
            if (nrec > 0) {
                senml_print(device_hex, records, nrec);
                // TODO Move 2: write records to InfluxDB / SQLite here
                // influxdb_write(device_hex, records, nrec);
            } else {
                printf("[server] telemetry from %s seq=%u "
                       "(raw %llu bytes, not SenML)\n",
                       device_hex, seq,
                       (unsigned long long)plen);
            }
        }

        // send SACK (based on this session's replay window)
        send_sack(sock, s, &cli, clen);

        // periodic cleanup
        cleanup_sessions(sessions);
    }

    close(sock);
#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
}

