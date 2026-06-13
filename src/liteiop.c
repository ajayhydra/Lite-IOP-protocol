// liteiop.c — LITE-IOP Client SDK Implementation
//
// Everything in here is hidden from the application developer.
// They only see liteiop.h.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sodium.h>

#include "liteiop.h"
#include "main.h"
#include "frame.h"
#include "hkdf.h"
#include "replay_window.h"
#include "send_window.h"
#include "senml.h"
#include "cbor_helper.h"
#include "command.h"
#include "compress.h"
#include "fragment.h"

// ─────────────────────────────────────────────────────────────
// Internal state — completely hidden from application code
// ─────────────────────────────────────────────────────────────

struct liteiop_msg {
    senml_record_t records[SENML_MAX_RECORDS];
    int            count;
};

struct liteiop_client {
    liteiop_config_t  cfg;
    char              server_host[256];

    // network
    int               sock;
    struct sockaddr_in srv_addr;

    // session crypto
    int               connected;
    uint8_t           key_tx[32];
    uint8_t           key_rx[32];
    uint8_t           nonce_base[12];
    uint8_t           session_token[16];
    uint32_t          send_seq;

    // reliability
    replay_window_t   rx_window;
    send_window_t     send_win;

    // callbacks
    liteiop_command_cb command_cb;
    void              *command_ud;
    liteiop_event_cb   event_cb;
    void              *event_ud;

    // timing
    uint64_t          last_keepalive_ms;
};

// ─────────────────────────────────────────────────────────────
// Internal helpers
// ─────────────────────────────────────────────────────────────

static uint64_t sdk_now_ms(void) {
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + ts.tv_nsec / 1000000ULL;
#endif
}

// Encrypt payload and send as a LITE-IOP frame
static int sdk_send_frame(liteiop_client_t *c,
                           uint8_t type, uint8_t flags,
                           const uint8_t *payload, size_t payload_len) {
    uint32_t seq    = c->send_seq++;
    uint32_t seq_be = htonl(seq);

    uint8_t iv[12];
    derive_iv(c->nonce_base, seq_be, iv);

    frame_hdr_t hdr;
    memcpy(hdr.magic, "LITE", 4);
    hdr.version = 0x02;
    hdr.type    = type;
    hdr.flags   = flags;
    hdr.length  = htons(12 + (uint16_t)payload_len + TAG_LEN);
    memcpy(hdr.device_id, c->cfg.device_id, 8);
    hdr.seq     = htonl(seq);

    uint8_t aad[sizeof(frame_hdr_t) - 4];
    memcpy(aad, ((uint8_t *)&hdr) + 4, sizeof(aad));

    uint8_t ct[MAX_FRAME];
    size_t  ct_len = 0;
    if (aead_encrypt(c->key_tx, iv, aad, sizeof(aad),
                     payload, payload_len, ct, &ct_len) != 0)
        return LITEIOP_ERR_ENCODE;

    uint8_t frame[MAX_FRAME];
    int flen = build_frame(frame, sizeof(frame),
                           hdr.version, type, flags,
                           c->cfg.device_id, seq, iv,
                           ct, (uint16_t)ct_len);
    if (flen <= 0) return LITEIOP_ERR_ENCODE;

    if (send_window_enqueue(&c->send_win, frame, flen, seq) != 0)
        return LITEIOP_ERR_FULL;

    return LITEIOP_OK;
}

// Encode a liteiop_msg as SenML CBOR and send
static int sdk_send_senml(liteiop_client_t *c, const liteiop_msg_t *msg) {
    uint8_t cbor_buf[MAX_FRAME - 64];
    int len = senml_encode(cbor_buf, sizeof(cbor_buf), msg->records, msg->count);
    if (len < 0) return LITEIOP_ERR_ENCODE;
    return sdk_send_frame(c, TYPE_TELEMETRY, 0, cbor_buf, len);
}

// Process one incoming decrypted frame (command, OTA, SACK already handled)
static void sdk_handle_payload(liteiop_client_t *c,
                                uint8_t type,
                                const uint8_t *plain, size_t plen) {
    if (type == TYPE_COMMAND && c->command_cb) {
        uint8_t cmd_type, cmd_id;
        const uint8_t *cmd_payload;
        size_t cmd_len;
        if (command_parse(plain, plen,
                          &cmd_type, &cmd_id,
                          &cmd_payload, &cmd_len) == 0) {
            c->command_cb(cmd_type, cmd_payload, cmd_len, c->command_ud);
        }
    }
}

// ─────────────────────────────────────────────────────────────
// Public API — lifecycle
// ─────────────────────────────────────────────────────────────

liteiop_client_t *liteiop_client_create(const liteiop_config_t *config) {
    if (!config || !config->server_host) return NULL;

    if (sodium_init() < 0) return NULL;

    liteiop_client_t *c = calloc(1, sizeof(*c));
    if (!c) return NULL;

    c->cfg = *config;
    strncpy(c->server_host, config->server_host, sizeof(c->server_host) - 1);
    c->cfg.server_host = c->server_host;

    if (c->cfg.server_port       == 0) c->cfg.server_port       = 12000;
    if (c->cfg.connect_timeout_ms == 0) c->cfg.connect_timeout_ms = 10000;
    if (c->cfg.keepalive_ms       == 0) c->cfg.keepalive_ms       = 30000;

    c->sock = -1;
    return c;
}

void liteiop_client_destroy(liteiop_client_t *c) {
    if (!c) return;
    liteiop_disconnect(c);
    free(c);
}

int liteiop_connect(liteiop_client_t *c) {
    if (!c) return LITEIOP_ERR_PARAM;

#ifdef _WIN32
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
#endif

    c->sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (c->sock < 0) return LITEIOP_ERR_NETWORK;

    memset(&c->srv_addr, 0, sizeof(c->srv_addr));
    c->srv_addr.sin_family      = AF_INET;
    c->srv_addr.sin_port        = htons(c->cfg.server_port);

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(c->cfg.server_host, NULL, &hints, &res) != 0 || !res) {
        close(c->sock);
        return LITEIOP_ERR_NETWORK;
    }
    c->srv_addr.sin_addr = ((struct sockaddr_in *)res->ai_addr)->sin_addr;
    freeaddrinfo(res);

    // Set socket receive timeout for blocking handshake calls
    uint32_t to_ms = c->cfg.connect_timeout_ms;
#ifdef _WIN32
    DWORD tv_win = (DWORD)to_ms;
    setsockopt(c->sock, SOL_SOCKET, SO_RCVTIMEO,
               (const char *)&tv_win, sizeof(tv_win));
#else
    struct timeval tv = { .tv_sec  = (time_t)(to_ms / 1000),
                          .tv_usec = (suseconds_t)((to_ms % 1000) * 1000) };
    setsockopt(c->sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
#endif

    // ── Step 1: ClientHello ──────────────────────────────────
    uint8_t client_pk[32], client_sk[32];
    crypto_kx_keypair(client_pk, client_sk);

    uint8_t client_nonce[12];
    randombytes_buf(client_nonce, 12);

    uint32_t c_initial;
    randombytes_buf(&c_initial, 4);
    uint32_t c_initial_be = htonl(c_initial);

    uint8_t hello[1 + 32 + 12 + 8 + 4];
    hello[0] = TYPE_CLIENTHELLO;
    memcpy(hello + 1,  client_pk,      32);
    memcpy(hello + 33, client_nonce,   12);
    memcpy(hello + 45, c->cfg.device_id, 8);
    memcpy(hello + 53, &c_initial_be,   4);
    sendto(c->sock, hello, sizeof(hello), 0,
           (struct sockaddr *)&c->srv_addr, sizeof(c->srv_addr));

    // ── Step 2: ServerHello (with challenge) ─────────────────
    uint8_t buf[MAX_FRAME];
    socklen_t sl = sizeof(c->srv_addr);
    int n = recvfrom(c->sock, buf, sizeof(buf), 0,
                     (struct sockaddr *)&c->srv_addr, &sl);
    if (n < 77 || buf[0] != TYPE_SERVERHELLO) {
        close(c->sock); c->sock = -1;
        return LITEIOP_ERR_TIMEOUT;
    }

    uint8_t server_pk[32], server_nonce[12], challenge[32];
    memcpy(server_pk,    buf + 1,  32);
    memcpy(server_nonce, buf + 33, 12);
    memcpy(challenge,    buf + 45, 32);

    // Derive session keys
    uint8_t key_rx[32], key_tx[32];
    if (crypto_kx_client_session_keys(key_rx, key_tx,
                                      client_pk, client_sk,
                                      server_pk) != 0) {
        close(c->sock); c->sock = -1;
        return LITEIOP_ERR_AUTH;
    }
    memcpy(c->key_rx, key_rx, 32);
    memcpy(c->key_tx, key_tx, 32);

    // Derive nonce_base — challenge included as extra salt (CVE-004)
    uint8_t salt[56];
    memcpy(salt,    client_nonce, 12);
    memcpy(salt+12, server_nonce, 12);
    memcpy(salt+24, challenge,    32);
    uint8_t info[] = "nonce-base";
    hkdf_sha256(client_pk, 32, salt, 56, info, sizeof(info)-1,
                c->nonce_base, 12);

    // ── Step 3: ClientFinish (with HMAC proof) ───────────────
    uint8_t hmac_msg[32 + 8];
    memcpy(hmac_msg,    challenge,        32);
    memcpy(hmac_msg+32, c->cfg.device_id, 8);
    uint8_t hmac_response[32];
    crypto_auth_hmacsha256(hmac_response, hmac_msg, sizeof(hmac_msg),
                           c->cfg.psk);

    uint8_t cf[1 + 8 + 32];
    cf[0] = TYPE_CLIENTFINISH;
    memcpy(cf + 1, c->cfg.device_id, 8);
    memcpy(cf + 9, hmac_response,    32);
    sendto(c->sock, cf, sizeof(cf), 0,
           (struct sockaddr *)&c->srv_addr, sizeof(c->srv_addr));

    // ── Step 4: ServerAck (with session token) ───────────────
    n = recvfrom(c->sock, buf, sizeof(buf), 0,
                 (struct sockaddr *)&c->srv_addr, &sl);
    if (n < 25 || buf[0] != TYPE_SERVERACK) {
        close(c->sock); c->sock = -1;
        return LITEIOP_ERR_AUTH;   // server rejected the HMAC
    }
    memcpy(c->session_token, buf + 9, 16);

    // Session established
    c->connected = 1;
    c->send_seq  = c_initial;
    replay_init(&c->rx_window, 0);
    send_window_init(&c->send_win);
    c->last_keepalive_ms = sdk_now_ms();

    // Remove receive timeout — loop() uses select() with its own timeout
#ifdef _WIN32
    DWORD no_to = 0;
    setsockopt(c->sock, SOL_SOCKET, SO_RCVTIMEO,
               (const char *)&no_to, sizeof(no_to));
#else
    struct timeval no_tv = {0, 0};
    setsockopt(c->sock, SOL_SOCKET, SO_RCVTIMEO, &no_tv, sizeof(no_tv));
#endif

    if (c->event_cb) c->event_cb(LITEIOP_OK, c->event_ud);
    return LITEIOP_OK;
}

void liteiop_disconnect(liteiop_client_t *c) {
    if (!c || !c->connected) return;
    c->connected = 0;
    if (c->sock >= 0) {
        close(c->sock);
        c->sock = -1;
    }
    send_window_free_all(&c->send_win);
#ifdef _WIN32
    WSACleanup();
#endif
    if (c->event_cb)
        c->event_cb(LITEIOP_ERR_NETWORK, c->event_ud);
}

int liteiop_is_connected(liteiop_client_t *c) {
    return c && c->connected;
}

// ─────────────────────────────────────────────────────────────
// liteiop_loop — call from application main loop
// ─────────────────────────────────────────────────────────────

int liteiop_loop(liteiop_client_t *c, int timeout_ms) {
    if (!c || !c->connected) return LITEIOP_ERR_NOTCONN;

    // Check for incoming packets
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(c->sock, &rfds);
    struct timeval tv = { .tv_sec  = timeout_ms / 1000,
                          .tv_usec = (timeout_ms % 1000) * 1000 };
    int sel = select(c->sock + 1, &rfds, NULL, NULL, &tv);

    if (sel > 0 && FD_ISSET(c->sock, &rfds)) {
        uint8_t inbuf[MAX_FRAME];
        int rn = recvfrom(c->sock, inbuf, sizeof(inbuf), 0, NULL, NULL);
        if (rn <= 0) return LITEIOP_ERR_NETWORK;

        // Handle SACK — no frame parsing needed, just update send window
        if (rn > 0 && inbuf[0] == 0) {
            // raw SACK: will be caught by parse_frame below
        }

        frame_hdr_t hdr;
        const uint8_t *iv, *ct;
        int ct_len;
        if (parse_frame(inbuf, rn, &hdr, &iv, &ct, &ct_len) != 0)
            return LITEIOP_OK;

        if (hdr.type == TYPE_SACK) {
            uint8_t aad[sizeof(frame_hdr_t) - 4];
            memcpy(aad, ((uint8_t *)&hdr) + 4, sizeof(aad));
            uint8_t plain[64];
            size_t  plen = 0;
            if (aead_decrypt(c->key_rx, iv, aad, sizeof(aad),
                             ct, ct_len, plain, &plen) == 0 && plen >= 12) {
                uint32_t base;
                uint64_t bitmap;
                memcpy(&base,   plain,   4); base   = ntohl(base);
                memcpy(&bitmap, plain+4, 8);
                send_window_mark_acked_bitmap(&c->send_win, base, bitmap);
            }
            goto handle_retransmit;
        }

        uint32_t seq = ntohl(hdr.seq);
        if (replay_check(&c->rx_window, seq) != 0) goto handle_retransmit;

        uint8_t aad[sizeof(frame_hdr_t) - 4];
        memcpy(aad, ((uint8_t *)&hdr) + 4, sizeof(aad));
        uint8_t plain[MAX_FRAME];
        size_t  plen = 0;
        if (aead_decrypt(c->key_rx, iv, aad, sizeof(aad),
                         ct, ct_len, plain, &plen) != 0)
            goto handle_retransmit;

        sdk_handle_payload(c, hdr.type, plain, plen);
    }

handle_retransmit:
    send_window_handle_retransmit(&c->send_win, c->sock, &c->srv_addr,
                                  sizeof(c->srv_addr));
    return LITEIOP_OK;
}

// ─────────────────────────────────────────────────────────────
// Callbacks
// ─────────────────────────────────────────────────────────────

void liteiop_set_command_callback(liteiop_client_t *c,
                                   liteiop_command_cb cb, void *ud) {
    if (c) { c->command_cb = cb; c->command_ud = ud; }
}

void liteiop_set_event_callback(liteiop_client_t *c,
                                 liteiop_event_cb cb, void *ud) {
    if (c) { c->event_cb = cb; c->event_ud = ud; }
}

// ─────────────────────────────────────────────────────────────
// Publishing — batch message
// ─────────────────────────────────────────────────────────────

liteiop_msg_t *liteiop_msg_new(void) {
    return calloc(1, sizeof(liteiop_msg_t));
}

void liteiop_msg_free(liteiop_msg_t *msg) { free(msg); }

int liteiop_msg_add_float(liteiop_msg_t *msg,
                           const char *name, float value, const char *unit) {
    if (!msg || !name || msg->count >= SENML_MAX_RECORDS)
        return LITEIOP_ERR_FULL;
    senml_record_t *r = &msg->records[msg->count++];
    strncpy(r->name, name, SENML_MAX_NAME_LEN - 1);
    if (unit) { strncpy(r->unit, unit, SENML_MAX_UNIT_LEN - 1); r->has_unit = 1; }
    r->value         = value;
    r->timestamp     = (uint64_t)time(NULL);
    r->has_timestamp = 1;
    return LITEIOP_OK;
}

int liteiop_msg_add_int(liteiop_msg_t *msg,
                         const char *name, int64_t value, const char *unit) {
    return liteiop_msg_add_float(msg, name, (float)value, unit);
}

int liteiop_msg_add_bool(liteiop_msg_t *msg,
                          const char *name, int value) {
    return liteiop_msg_add_float(msg, name, (float)(value ? 1 : 0), NULL);
}

int liteiop_publish(liteiop_client_t *c, liteiop_msg_t *msg) {
    if (!c || !msg)                 return LITEIOP_ERR_PARAM;
    if (!c->connected)              return LITEIOP_ERR_NOTCONN;
    if (msg->count == 0)            return LITEIOP_ERR_PARAM;
    return sdk_send_senml(c, msg);
}

// ─────────────────────────────────────────────────────────────
// Publishing — single value convenience wrappers
// ─────────────────────────────────────────────────────────────

int liteiop_publish_float(liteiop_client_t *c,
                           const char *name, float value, const char *unit) {
    liteiop_msg_t msg;
    memset(&msg, 0, sizeof(msg));
    liteiop_msg_add_float(&msg, name, value, unit);
    return sdk_send_senml(c, &msg);
}

int liteiop_publish_int(liteiop_client_t *c,
                         const char *name, int64_t value, const char *unit) {
    return liteiop_publish_float(c, name, (float)value, unit);
}

int liteiop_publish_bool(liteiop_client_t *c,
                          const char *name, int value) {
    return liteiop_publish_float(c, name, value ? 1.0f : 0.0f, NULL);
}

// ─────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────

void liteiop_psk_from_passphrase(const char *passphrase, uint8_t psk_out[32]) {
    crypto_generichash(psk_out, 32,
                       (const uint8_t *)passphrase, strlen(passphrase),
                       NULL, 0);
}

const char *liteiop_strerror(int code) {
    switch (code) {
        case LITEIOP_OK:          return "OK";
        case LITEIOP_ERR_PARAM:   return "Invalid parameter";
        case LITEIOP_ERR_NETWORK: return "Network error";
        case LITEIOP_ERR_AUTH:    return "Authentication failed (wrong PSK?)";
        case LITEIOP_ERR_TIMEOUT: return "Connection timed out";
        case LITEIOP_ERR_FULL:    return "Send window / message full";
        case LITEIOP_ERR_ENCODE:  return "Encode error";
        case LITEIOP_ERR_NOTCONN: return "Not connected";
        default:                  return "Unknown error";
    }
}

// ═════════════════════════════════════════════════════════════
//  SERVER-SIDE SDK IMPLEMENTATION
// ═════════════════════════════════════════════════════════════

#include "security.h"

#define SRV_MAX_CLIENTS 1024
#define SRV_SESSION_TIMEOUT_MS (60 * 1000)

// Internal per-device session (hidden from application)
typedef struct {
    int               in_use;
    struct sockaddr_in addr;
    uint8_t           device_id[8];
    char              device_name[32];
    uint8_t           key_rx[32];
    uint8_t           key_tx[32];
    uint8_t           nonce_base[12];
    uint8_t           session_token[16];
    uint8_t           pending_challenge[32];
    replay_window_t   rw;
    send_window_t     send_win;
    int               handshake_ok;
    uint64_t          last_seen_ms;
} srv_session_t;

struct liteiop_server {
    liteiop_server_config_t cfg;
    int                     sock;
    int                     running;
    uint8_t                 server_pk[32];
    uint8_t                 server_sk[32];
    security_context_t      security;
    srv_session_t           sessions[SRV_MAX_CLIENTS];

    liteiop_telemetry_cb         telemetry_cb;   void *telemetry_ud;
    liteiop_device_connect_cb    connect_cb;      void *connect_ud;
    liteiop_device_disconnect_cb disconnect_cb;   void *disconnect_ud;
};

// ── Internal helpers ──────────────────────────────────────────

static srv_session_t *srv_find_by_addr(liteiop_server_t *s,
                                        struct sockaddr_in *a) {
    for (int i = 0; i < SRV_MAX_CLIENTS; i++) {
        if (!s->sessions[i].in_use) continue;
        if (s->sessions[i].addr.sin_addr.s_addr == a->sin_addr.s_addr &&
            s->sessions[i].addr.sin_port == a->sin_port)
            return &s->sessions[i];
    }
    return NULL;
}

static srv_session_t *srv_find_by_device(liteiop_server_t *s,
                                          const uint8_t id[8]) {
    for (int i = 0; i < SRV_MAX_CLIENTS; i++) {
        if (s->sessions[i].in_use &&
            memcmp(s->sessions[i].device_id, id, 8) == 0)
            return &s->sessions[i];
    }
    return NULL;
}

static srv_session_t *srv_create(liteiop_server_t *s,
                                  struct sockaddr_in *a,
                                  const uint8_t id[8]) {
    for (int i = 0; i < SRV_MAX_CLIENTS; i++) {
        if (!s->sessions[i].in_use) {
            srv_session_t *ss = &s->sessions[i];
            memset(ss, 0, sizeof(*ss));
            ss->in_use = 1;
            ss->addr   = *a;
            memcpy(ss->device_id, id, 8);
            ss->last_seen_ms = sdk_now_ms();
            send_window_init(&ss->send_win);
            return ss;
        }
    }
    return NULL;
}

static void srv_remove(liteiop_server_t *s, srv_session_t *ss) {
    if (!ss) return;
    send_window_free_all(&ss->send_win);
    memset(ss, 0, sizeof(*ss));
}

static int srv_count_ip_sessions(liteiop_server_t *s, uint32_t ip) {
    int n = 0;
    for (int i = 0; i < SRV_MAX_CLIENTS; i++)
        if (s->sessions[i].in_use &&
            s->sessions[i].addr.sin_addr.s_addr == ip) n++;
    return n;
}

static void srv_cleanup(liteiop_server_t *s) {
    uint64_t now = sdk_now_ms();
    for (int i = 0; i < SRV_MAX_CLIENTS; i++) {
        srv_session_t *ss = &s->sessions[i];
        if (!ss->in_use) continue;
        int timeout = ss->handshake_ok ? SRV_SESSION_TIMEOUT_MS
                                        : HANDSHAKE_TIMEOUT_MS;
        if (now - ss->last_seen_ms > (uint64_t)timeout) {
            if (s->disconnect_cb && ss->handshake_ok)
                s->disconnect_cb(ss->device_id, s->disconnect_ud);
            srv_remove(s, ss);
        }
    }
}

static void srv_send_sack(liteiop_server_t *s, srv_session_t *ss,
                           struct sockaddr_in *cli, socklen_t clen) {
    uint32_t base_net = htonl(ss->rw.base);
    uint64_t bm_net   = ss->rw.bitmap;
    uint8_t  sack[12];
    memcpy(sack,   &base_net, 4);
    memcpy(sack+4, &bm_net,   8);

    uint32_t seq_be = htonl(0);
    uint8_t  siv[12];
    derive_iv(ss->nonce_base, seq_be, siv);

    frame_hdr_t oh;
    memcpy(oh.magic, "LITE", 4);
    oh.version = 0x02; oh.type = TYPE_SACK; oh.flags = 0;
    oh.length  = htons(12 + sizeof(sack) + TAG_LEN);
    memcpy(oh.device_id, ss->device_id, 8);
    oh.seq = htonl(0);

    uint8_t aad[sizeof(oh)-4];
    memcpy(aad, ((uint8_t*)&oh)+4, sizeof(aad));
    uint8_t ct[128]; unsigned long long ctlen = 0;
    crypto_aead_chacha20poly1305_ietf_encrypt(ct, &ctlen,
        sack, sizeof(sack), aad, sizeof(aad), NULL, siv, ss->key_tx);

    uint8_t out[512];
    int fl = build_frame(out, sizeof(out), 0x02, TYPE_SACK, 0,
                         ss->device_id, 0, siv, ct, (uint16_t)ctlen);
    if (fl > 0)
        sendto(s->sock, out, fl, 0, (struct sockaddr*)cli, clen);
}

// ── Public server API ─────────────────────────────────────────

liteiop_server_t *liteiop_server_create(const liteiop_server_config_t *cfg) {
    if (sodium_init() < 0) return NULL;
    liteiop_server_t *s = calloc(1, sizeof(*s));
    if (!s) return NULL;
    if (cfg) s->cfg = *cfg;
    if (s->cfg.port        == 0) s->cfg.port        = 12000;
    if (s->cfg.max_clients == 0) s->cfg.max_clients  = SRV_MAX_CLIENTS;
    if (!s->cfg.devices_conf)    s->cfg.devices_conf = "devices.conf";
    s->sock = -1;
    return s;
}

int liteiop_server_start(liteiop_server_t *s) {
    if (!s) return LITEIOP_ERR_PARAM;
#ifdef _WIN32
    WSADATA wsa; WSAStartup(MAKEWORD(2,2), &wsa);
#endif
    s->sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (s->sock < 0) return LITEIOP_ERR_NETWORK;

    struct sockaddr_in sa = {0};
    sa.sin_family      = AF_INET;
    sa.sin_addr.s_addr = INADDR_ANY;
    sa.sin_port        = htons(s->cfg.port);
    if (bind(s->sock, (struct sockaddr*)&sa, sizeof(sa)) < 0) {
        close(s->sock); return LITEIOP_ERR_NETWORK;
    }

    security_init(&s->security);
    device_registry_load_file(&s->security.device_registry,
                               s->cfg.devices_conf);
    crypto_kx_keypair(s->server_pk, s->server_sk);
    s->running = 1;
    return LITEIOP_OK;
}

void liteiop_server_stop(liteiop_server_t *s) {
    if (!s || !s->running) return;
    s->running = 0;
    if (s->sock >= 0) { close(s->sock); s->sock = -1; }
#ifdef _WIN32
    WSACleanup();
#endif
}

void liteiop_server_destroy(liteiop_server_t *s) {
    if (!s) return;
    liteiop_server_stop(s);
    free(s);
}

void liteiop_server_set_telemetry_callback(liteiop_server_t *s,
                                            liteiop_telemetry_cb cb, void *ud) {
    if (s) { s->telemetry_cb = cb; s->telemetry_ud = ud; }
}
void liteiop_server_set_connect_callback(liteiop_server_t *s,
                                          liteiop_device_connect_cb cb, void *ud) {
    if (s) { s->connect_cb = cb; s->connect_ud = ud; }
}
void liteiop_server_set_disconnect_callback(liteiop_server_t *s,
                                             liteiop_device_disconnect_cb cb, void *ud) {
    if (s) { s->disconnect_cb = cb; s->disconnect_ud = ud; }
}

int liteiop_server_device_count(liteiop_server_t *s) {
    if (!s) return 0;
    int n = 0;
    for (int i = 0; i < SRV_MAX_CLIENTS; i++)
        if (s->sessions[i].in_use && s->sessions[i].handshake_ok) n++;
    return n;
}

int liteiop_server_loop(liteiop_server_t *s, int timeout_ms) {
    if (!s || !s->running) return LITEIOP_ERR_NOTCONN;

    fd_set rfds; FD_ZERO(&rfds); FD_SET(s->sock, &rfds);
    struct timeval tv = { timeout_ms/1000, (timeout_ms%1000)*1000 };
    if (select(s->sock+1, &rfds, NULL, NULL, &tv) <= 0) {
        srv_cleanup(s); return LITEIOP_OK;
    }

    uint8_t buf[MAX_FRAME];
    struct sockaddr_in cli; socklen_t clen = sizeof(cli);
    int n = recvfrom(s->sock, buf, sizeof(buf), 0,
                     (struct sockaddr*)&cli, &clen);
    if (n <= 0) return LITEIOP_OK;

    // Rate limit — before any processing
    if (rate_limiter_check(&s->security.rate_limiter,
                            cli.sin_addr.s_addr) != 0) {
        srv_cleanup(s); return LITEIOP_OK;
    }

    uint8_t type = buf[0];

    // ── ClientHello ──────────────────────────────────────────
    if (type == TYPE_CLIENTHELLO) {
        if (n < 1+32+12+8+4) { srv_cleanup(s); return LITEIOP_OK; }
        uint8_t client_pub[32], client_nonce[12], device_id[8];
        uint32_t c_initial_be;
        memcpy(client_pub,    buf+1,  32);
        memcpy(client_nonce,  buf+33, 12);
        memcpy(device_id,     buf+45, 8);
        memcpy(&c_initial_be, buf+53, 4);

        device_entry_t *dev = device_registry_find(
            &s->security.device_registry, device_id);
        if (s->security.device_registry.auth_enabled && !dev) {
            s->security.auth_failures++;
            srv_cleanup(s); return LITEIOP_OK;
        }
        if (dev && !dev->enabled) {
            s->security.auth_failures++;
            srv_cleanup(s); return LITEIOP_OK;
        }
        if (dev) {
            if (dev->pubkey_pinned) {
                if (device_verify_pubkey(&s->security.device_registry,
                                         device_id, client_pub) != 0) {
                    s->security.auth_failures++;
                    srv_cleanup(s); return LITEIOP_OK;
                }
            } else {
                device_registry_pin_pubkey(&s->security.device_registry,
                                            device_id, client_pub);
            }
        }
        if (srv_count_ip_sessions(s, cli.sin_addr.s_addr)
            >= MAX_SESSIONS_PER_IP) {
            s->security.session_limit_drops++;
            srv_cleanup(s); return LITEIOP_OK;
        }

        srv_session_t *ss = srv_find_by_addr(s, &cli);
        if (!ss) ss = srv_find_by_device(s, device_id);
        if (!ss) ss = srv_create(s, &cli, device_id);
        if (!ss) { srv_cleanup(s); return LITEIOP_OK; }

        if (dev) strncpy(ss->device_name, dev->name,
                          sizeof(ss->device_name)-1);

        crypto_kx_server_session_keys(ss->key_rx, ss->key_tx,
                                       s->server_pk, s->server_sk,
                                       client_pub);

        uint8_t server_nonce[12]; randombytes_buf(server_nonce, 12);
        uint8_t challenge[32];    auth_generate_challenge(challenge);
        memcpy(ss->pending_challenge, challenge, 32);

        uint8_t salt[56];
        memcpy(salt,    client_nonce, 12);
        memcpy(salt+12, server_nonce, 12);
        memcpy(salt+24, challenge,    32);
        uint8_t info[] = "nonce-base";
        hkdf_sha256(client_pub, 32, salt, 56, info, sizeof(info)-1,
                    ss->nonce_base, 12);

        replay_init(&ss->rw, ntohl(c_initial_be));
        ss->last_seen_ms = sdk_now_ms();
        memcpy(ss->device_id, device_id, 8);
        ss->addr = cli;

        uint8_t sh[1+32+12+32];
        sh[0] = TYPE_SERVERHELLO;
        memcpy(sh+1,  s->server_pk, 32);
        memcpy(sh+33, server_nonce, 12);
        memcpy(sh+45, challenge,    32);
        sendto(s->sock, sh, sizeof(sh), 0,
               (struct sockaddr*)&cli, clen);
        srv_cleanup(s); return LITEIOP_OK;
    }

    // ── ClientFinish ─────────────────────────────────────────
    if (type == TYPE_CLIENTFINISH) {
        if (n < 1+8+32) { srv_cleanup(s); return LITEIOP_OK; }
        uint8_t device_id[8], hmac_resp[32];
        memcpy(device_id,  buf+1, 8);
        memcpy(hmac_resp,  buf+9, 32);

        srv_session_t *ss = srv_find_by_device(s, device_id);
        if (!ss) { srv_cleanup(s); return LITEIOP_OK; }

        if (auth_verify_response(&s->security.device_registry,
                                  device_id, ss->pending_challenge,
                                  hmac_resp) != 0) {
            s->security.auth_failures++;
            srv_remove(s, ss);
            srv_cleanup(s); return LITEIOP_OK;
        }

        randombytes_buf(ss->session_token, 16);
        ss->handshake_ok   = 1;
        ss->last_seen_ms   = sdk_now_ms();
        s->security.auth_successes++;

        uint8_t sa[1+8+16];
        sa[0] = TYPE_SERVERACK;
        memcpy(sa+1, device_id,       8);
        memcpy(sa+9, ss->session_token, 16);
        sendto(s->sock, sa, sizeof(sa), 0,
               (struct sockaddr*)&cli, clen);

        if (s->connect_cb)
            s->connect_cb(device_id, ss->device_name, s->connect_ud);
        srv_cleanup(s); return LITEIOP_OK;
    }

    // ── Encrypted data frames ────────────────────────────────
    frame_hdr_t hdr; const uint8_t *iv, *ct; int ct_len;
    if (parse_frame(buf, n, &hdr, &iv, &ct, &ct_len) != 0) {
        srv_cleanup(s); return LITEIOP_OK;
    }

    srv_session_t *ss = srv_find_by_addr(s, &cli);
    if (!ss) ss = srv_find_by_device(s, hdr.device_id);
    if (!ss || !ss->handshake_ok) { srv_cleanup(s); return LITEIOP_OK; }

    ss->last_seen_ms = sdk_now_ms();
    uint32_t seq = ntohl(hdr.seq);
    if (replay_check(&ss->rw, seq) != 0) { srv_cleanup(s); return LITEIOP_OK; }

    uint8_t aad[sizeof(frame_hdr_t)-4];
    memcpy(aad, ((uint8_t*)&hdr)+4, sizeof(aad));
    uint8_t plain[MAX_FRAME]; unsigned long long plen = 0;
    if (crypto_aead_chacha20poly1305_ietf_decrypt(
            plain, &plen, NULL, ct, ct_len, aad, sizeof(aad),
            iv, ss->key_rx) != 0) {
        srv_cleanup(s); return LITEIOP_OK;
    }

    // Telemetry — decode SenML and fire callback
    if (hdr.type == TYPE_TELEMETRY && s->telemetry_cb) {
        senml_record_t recs[SENML_MAX_RECORDS];
        int nrec = senml_decode(plain, plen, recs, SENML_MAX_RECORDS);
        if (nrec > 0) {
            // Convert internal senml_record_t to public liteiop_reading_t
            liteiop_reading_t readings[SENML_MAX_RECORDS];
            for (int i = 0; i < nrec; i++) {
                memcpy(readings[i].name,  recs[i].name, sizeof(readings[i].name));
                memcpy(readings[i].unit,  recs[i].unit, sizeof(readings[i].unit));
                readings[i].value     = recs[i].value;
                readings[i].timestamp = recs[i].timestamp;
            }
            s->telemetry_cb(ss->device_id, ss->device_name,
                             readings, nrec, s->telemetry_ud);
        }
    }

    srv_send_sack(s, ss, &cli, clen);
    srv_cleanup(s);
    return LITEIOP_OK;
}

int liteiop_server_send_command(liteiop_server_t *s,
                                 const uint8_t device_id[8],
                                 uint8_t cmd_type,
                                 const uint8_t *payload, size_t len) {
    if (!s) return LITEIOP_ERR_PARAM;
    srv_session_t *ss = srv_find_by_device(s, device_id);
    if (!ss || !ss->handshake_ok) return LITEIOP_ERR_NOTCONN;

    uint8_t cmd_buf[512];
    int cmd_len = command_build(cmd_buf, sizeof(cmd_buf),
                                 cmd_type, (uint8_t)(sdk_now_ms() & 0xFF),
                                 payload, len);
    if (cmd_len < 0) return LITEIOP_ERR_ENCODE;

    uint32_t seq    = (uint32_t)sdk_now_ms();
    uint32_t seq_be = htonl(seq);
    uint8_t  iv[12]; derive_iv(ss->nonce_base, seq_be, iv);

    frame_hdr_t hdr;
    memcpy(hdr.magic, "LITE", 4);
    hdr.version = 0x02; hdr.type = TYPE_COMMAND; hdr.flags = 0;
    hdr.length  = htons(12 + (uint16_t)cmd_len + TAG_LEN);
    memcpy(hdr.device_id, device_id, 8);
    hdr.seq = htonl(seq);

    uint8_t aad[sizeof(hdr)-4];
    memcpy(aad, ((uint8_t*)&hdr)+4, sizeof(aad));
    uint8_t ct[512]; size_t ct_len = 0;
    if (aead_encrypt(ss->key_tx, iv, aad, sizeof(aad),
                     cmd_buf, cmd_len, ct, &ct_len) != 0)
        return LITEIOP_ERR_ENCODE;

    uint8_t frame[MAX_FRAME];
    int flen = build_frame(frame, sizeof(frame), 0x02, TYPE_COMMAND, 0,
                            device_id, seq, iv, ct, (uint16_t)ct_len);
    if (flen <= 0) return LITEIOP_ERR_ENCODE;

    sendto(s->sock, frame, flen, 0,
           (struct sockaddr*)&ss->addr, sizeof(ss->addr));
    return LITEIOP_OK;
}

