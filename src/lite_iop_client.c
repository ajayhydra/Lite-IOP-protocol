// lite_iop_client.c (patched)
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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
#include "senml.h"

static uint64_t ntohll_u64(uint64_t x)
{
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    return ((uint64_t)ntohl(x >> 32)) |
           ((uint64_t)ntohl(x & 0xFFFFFFFF) << 32);
#else
    return x;
#endif
}
static uint64_t now_ms(void)
{
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + ts.tv_nsec / 1000000ULL;
#endif
}

int main()
{
#ifdef _WIN32
    WSADATA wsa_data;
    if (WSAStartup(MAKEWORD(2, 2), &wsa_data) != 0) {
        fprintf(stderr, "WSAStartup failed\n");
        return 1;
    }
#endif

    if (sodium_init() < 0)
    {
        printf("libsodium init failed\n");
        return 1;
    }

    uint16_t port = 12000;
    int sock = socket(AF_INET, SOCK_DGRAM, 0);

    struct sockaddr_in srv;
    srv.sin_family = AF_INET;
    srv.sin_addr.s_addr = inet_addr("127.0.0.1");  // localhost
    srv.sin_port = htons(port);

    /* ---- Client ephemeral keys ---- */
    uint8_t client_pk[32], client_sk[32];
    crypto_kx_keypair(client_pk, client_sk);

    uint8_t client_nonce[12];
    randombytes_buf(client_nonce, 12);

    uint8_t device_id[8] = {0, 1, 2, 3, 4, 5, 8, 9};

    /* Derive PSK — must match server's device registry entry for this device_id.
       In production this would be loaded from secure flash storage. */
    uint8_t client_psk[32];
    const char *psk_phrase = "lite-iop-default-test-key-2026";
    crypto_generichash(client_psk, 32,
                       (const uint8_t*)psk_phrase, strlen(psk_phrase),
                       NULL, 0);

    /* generate random initial sequences for both sides (client sends its start) */
    uint32_t c_initial;
    randombytes_buf(&c_initial, 4);

    uint32_t c_initial_be = htonl(c_initial);

    /* -------- Send ClientHello (extended with client_initial seq) -------- */
    uint8_t ch[1 + 32 + 12 + 8 + 4];
    ch[0] = TYPE_CLIENTHELLO;
    memcpy(ch + 1, client_pk, 32);
    memcpy(ch + 33, client_nonce, 12);
    memcpy(ch + 45, device_id, 8);
    memcpy(ch + 53, &c_initial_be, 4);

    sendto(sock, ch, sizeof(ch), 0, (struct sockaddr *)&srv, sizeof(srv));
    printf("[client] Sent ClientHello (initial_seq=%u)\n", c_initial);

    /* -------- Receive ServerHello -------- */
    /* Format: [type(1)] [server_pk(32)] [server_nonce(12)] [challenge(32)] = 77 bytes */
    uint8_t buf[MAX_FRAME];
    socklen_t sl = sizeof(srv);
    int n = recvfrom(sock, buf, sizeof(buf), 0, (struct sockaddr *)&srv, &sl);
    if (n < 77)
    {
        printf("[client] Bad ServerHello size=%d (expected 77)\n", n);
        return 1;
    }
    if (buf[0] != TYPE_SERVERHELLO)
    {
        printf("[client] Unexpected type 0x%02X\n", buf[0]);
        return 1;
    }

    uint8_t server_pk[32];
    uint8_t server_nonce[12];
    uint8_t challenge[32];
    memcpy(server_pk,    buf + 1,  32);
    memcpy(server_nonce, buf + 33, 12);
    memcpy(challenge,    buf + 45, 32);

    printf("[client] Got ServerHello with challenge %02X%02X%02X%02X...\n",
           challenge[0], challenge[1], challenge[2], challenge[3]);
    printf("[client] sizeof(frame_hdr_t)=%zu (should be 21)\n", sizeof(frame_hdr_t));

    /* Session keys (client side) */
    uint8_t key_tx[32], key_rx[32];
    if (crypto_kx_client_session_keys(key_rx, key_tx,
                                      client_pk, client_sk,
                                      server_pk) != 0)
    {
        printf("[client] crypto_kx_client_session_keys fail\n");
        return 1;
    }

    /* Derive nonce_base via HKDF — salt includes challenge for CVE-004 uniqueness */
    uint8_t nonce_base[12];
    uint8_t salt[56];
    memcpy(salt,    client_nonce, 12);
    memcpy(salt+12, server_nonce, 12);
    memcpy(salt+24, challenge,    32);
    uint8_t info[] = "nonce-base";
    hkdf_sha256(client_pk, 32, salt, 56, info, sizeof(info) - 1, nonce_base, 12);
    
    printf("[client] nonce_base: ");
    for (int i=0; i<12; i++) printf("%02X", nonce_base[i]);
    printf("\n");
    printf("[client] key_rx[0..3]: %02X%02X%02X%02X, key_tx[0..3]: %02X%02X%02X%02X\n",
           key_rx[0], key_rx[1], key_rx[2], key_rx[3],
           key_tx[0], key_tx[1], key_tx[2], key_tx[3]);

    printf("[client] Keys derived, computing HMAC proof\n");

    /* CVE-001: prove PSK knowledge — response = HMAC-SHA256(psk, challenge || device_id) */
    uint8_t hmac_msg[32 + 8];
    memcpy(hmac_msg,    challenge,  32);
    memcpy(hmac_msg+32, device_id,  8);
    uint8_t hmac_response[32];
    crypto_auth_hmacsha256(hmac_response, hmac_msg, sizeof(hmac_msg), client_psk);

    /* -------- Send ClientFinish [type(1)] [device_id(8)] [hmac_response(32)] = 41 bytes -------- */
    uint8_t cf[1 + 8 + 32];
    cf[0] = TYPE_CLIENTFINISH;
    memcpy(cf + 1, device_id,     8);
    memcpy(cf + 9, hmac_response, 32);
    sendto(sock, cf, sizeof(cf), 0, (struct sockaddr *)&srv, sizeof(srv));

    printf("[client] Sent ClientFinish with HMAC proof\n");

    /* -------- Receive ServerAck [type(1)] [device_id(8)] [session_token(16)] = 25 bytes -------- */
    n = recvfrom(sock, buf, sizeof(buf), 0, (struct sockaddr *)&srv, &sl);
    if (n < 25 || buf[0] != TYPE_SERVERACK) {
        printf("[client] Did not receive valid ServerAck (n=%d type=0x%02X)\n",
               n, n > 0 ? buf[0] : 0);
        return 1;
    }

    uint8_t session_token[16];
    memcpy(session_token, buf + 9, 16);

    printf("[client] Handshake COMPLETE — session token: %02X%02X%02X%02X...\n",
           session_token[0], session_token[1], session_token[2], session_token[3]);

    // absolute sequence counters
    uint32_t c_send_next = c_initial;

    replay_window_t client_rx_window;
    replay_init(&client_rx_window, 0);  // server sends from seq 0 (SACK control frames)

    send_window_t swin;
    send_window_init(&swin);
    srandom((unsigned)time(NULL));
    
    // OTA and fragmentation support
    ota_session_t ota;
    ota_init(&ota);
    reassembly_state_t reassembly;
    reassembly_init(&reassembly);
    
    int message_count = 0;  // Track messages for demo purposes

    while (1)
    {
        if (!send_window_is_full(&swin))
        {
            message_count++;
            uint8_t payload[512];
            int payload_len = 0;
            uint8_t msg_type = TYPE_TELEMETRY;
            
            // Every 5th message, send a command instead of telemetry
            if (message_count % 5 == 0) {
                printf("[client] Sending GET_STATUS command\n");
                uint8_t cbor_buf[256];
                cbor_encoder_t enc;
                cbor_init(&enc, cbor_buf, sizeof(cbor_buf));
                cbor_encode_map_start(&enc, 1);
                cbor_encode_string(&enc, "request");
                cbor_encode_string(&enc, "full_status");
                int cbor_len = cbor_get_size(&enc);
                payload_len = command_build(payload, sizeof(payload),
                                            CMD_GET_STATUS, message_count % 256,
                                            cbor_buf, cbor_len);
                msg_type = TYPE_COMMAND;
            } else {
                // ---- SenML telemetry (RFC 8428) ----
                // Protocol is completely blind to sensor types.
                // Add/remove records here for any sensor — server needs no changes.
                senml_record_t records[4];
                int nrec = 0;
                uint64_t ts = (uint64_t)time(NULL);

                // Simulated readings — replace each with a real sensor call
                // e.g., records[nrec++] = (senml_record_t){"temperature","Cel", dht22_read_temp(), ts, 1, 1};
                records[nrec++] = (senml_record_t){"temperature", "Cel",
                                    25.0 + (rand() % 200) / 10.0, ts, 1, 1};
                records[nrec++] = (senml_record_t){"humidity",    "%RH",
                                    40.0 + (rand() % 400) / 10.0, ts, 1, 1};
                records[nrec++] = (senml_record_t){"co2",         "ppm",
                                    400.0 + rand() % 600,          ts, 1, 1};

                payload_len = senml_encode(payload, sizeof(payload), records, nrec);
                if (payload_len < 0) {
                    fprintf(stderr, "[client] senml_encode failed\n");
                    continue;
                }
                printf("[client] SenML telemetry: %d records, %d bytes\n",
                       nrec, payload_len);
            }

            uint32_t seq = c_send_next++;
            uint32_t seq_be = htonl(seq);

            uint8_t iv[12];
            derive_iv(nonce_base, seq_be, iv);

            frame_hdr_t ad_hdr;
            memcpy(ad_hdr.magic, "LITE", 4);
            ad_hdr.version = 0x02;
            ad_hdr.type = msg_type;
            ad_hdr.flags = 0;
            ad_hdr.length = htons(12 + payload_len + TAG_LEN);
            memcpy(ad_hdr.device_id, device_id, 8);
            ad_hdr.seq = htonl(seq);

            uint8_t aad[sizeof(frame_hdr_t) - 4];
            memcpy(aad, ((uint8_t *)&ad_hdr) + 4, sizeof(aad));

            uint8_t ct[512];
            size_t ct_len = 0;

            if (aead_encrypt(key_tx, iv, aad, sizeof(aad), payload, payload_len, ct, &ct_len) != 0)
            {
                fprintf(stderr, "[client] encrypt failed\n");
            }
            else
            {
                uint8_t outbuf[1024];
                int flen = build_frame(outbuf, sizeof(outbuf),
                                       ad_hdr.version, msg_type, ad_hdr.flags,
                                       device_id, seq, iv, ct, (uint16_t)ct_len);
                if (flen > 0)
                {
                    if (send_window_enqueue(&swin, outbuf, flen, seq) == 0)
                    {
                        printf("[client] queued message seq=%u\n", seq);
                    }
                    else
                    {
                        printf("[client] window enqueue failed (shouldn't happen)\n");
                    }
                }
            }
        }

        // 2) Determine next timeout
        uint64_t next_retry = send_window_next_timeout(&swin);
        uint64_t now = now_ms();
        int wait_ms = 1000;
        if (next_retry != UINT64_MAX)
        {
            if (next_retry <= now)
                wait_ms = 0;
            else
            {
                uint64_t diff = next_retry - now;
                if (diff < (uint64_t)wait_ms)
                    wait_ms = (int)diff;
            }
        }

        // 3) Wait for incoming packets or timeout
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(sock, &rfds);
        struct timeval tv;
        tv.tv_sec = wait_ms / 1000;
        tv.tv_usec = (wait_ms % 1000) * 1000;
        int sel = select(sock + 1, &rfds, NULL, NULL, &tv);
        if (sel > 0 && FD_ISSET(sock, &rfds))
        {
            uint8_t inbuf[MAX_FRAME];
            int rn = recvfrom(sock, inbuf, sizeof(inbuf), 0, NULL, NULL);
            if (rn > 0)
            {
                frame_hdr_t sh;
                const uint8_t *siv;
                const uint8_t *sct;
                int sct_len;
                if (parse_frame(inbuf, rn, &sh, &siv, &sct, &sct_len) == 0)
                {
                    printf("[client] Frame parsed: rn=%d, sizeof(frame_hdr_t)=%zu, IV at offset %zu: %02X%02X%02X%02X (siv ptr: %02X%02X%02X%02X)\n",
                           rn, sizeof(frame_hdr_t), sizeof(frame_hdr_t),
                           inbuf[sizeof(frame_hdr_t)], inbuf[sizeof(frame_hdr_t)+1],
                           inbuf[sizeof(frame_hdr_t)+2], inbuf[sizeof(frame_hdr_t)+3],
                           siv[0], siv[1], siv[2], siv[3]);
                    
                    uint32_t incoming_seq = ntohl(sh.seq);

                    /* ----------------- HANDLE SACK (NO REPLAY CHECK) ----------------- */
                    if (sh.type == TYPE_SACK)
                    {
                        printf("[client] Received SACK frame (seq=%u, iv[0..3]=%02X%02X%02X%02X)\n",
                               incoming_seq, siv[0], siv[1], siv[2], siv[3]);

                        uint8_t aad2[sizeof(frame_hdr_t) - 4];
                        memcpy(aad2, ((uint8_t *)&sh) + 4, sizeof(aad2));

                        uint8_t plain[256];
                        size_t plen = 0;
                        
                        printf("[client] Attempting SACK decrypt with key_rx[0..3]=%02X%02X%02X%02X (iv[0..3]=%02X%02X%02X%02X)\n",
                               key_rx[0], key_rx[1], key_rx[2], key_rx[3],
                               siv[0], siv[1], siv[2], siv[3]);

                        if (aead_decrypt(key_rx, siv, aad2, sizeof(aad2),
                                         sct, sct_len,
                                         plain, &plen) == 0)
                        {
                            if (plen >= 12)
                            {
                                uint32_t base_net;
                                uint64_t bm_net;

                                memcpy(&base_net, plain, 4);
                                memcpy(&bm_net, plain + 4, 8);

                                uint32_t base = ntohl(base_net);
                                uint64_t bitmap = ntohll_u64(bm_net);

                                printf("[client] SACK base=%u bitmap=0x%016llX\n",
                                       base, (unsigned long long)bitmap);

                                send_window_mark_acked_bitmap(&swin, base, bitmap);
                            }
                        }
                        else
                        {
                            printf("[client] SACK decryption failed\n");
                        }
                        continue; // <<< IMPORTANT: SKIP replay_check ENTIRELY
                    }

                    /* ----------------- REPLAY CHECK FOR OTHER TYPES ------------------- */
                    int rc = replay_check(&client_rx_window, incoming_seq);
                    if (rc != 0)
                    {
                        printf("[client] dropped incoming DATA seq=%u (replay_check=%d)\n",
                               incoming_seq, rc);
                        continue;
                    }
                }
            }
        }

        // 4) Handle retransmits if any pending and it's time
        send_window_handle_retransmit(&swin, sock, &srv, sl);

        // keep sending at a modest rate
#ifdef _WIN32
        Sleep(5000);  // Windows Sleep takes milliseconds
#else
        sleep(5);
#endif
    }

    send_window_free_all(&swin);
    close(sock);
#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
}
