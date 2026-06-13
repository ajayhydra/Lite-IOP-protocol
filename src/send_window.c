#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <time.h>
#include "main.h"
#include "send_window.h"
static uint64_t now_ms(void) {
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec*1000ULL + ts.tv_nsec/1000000ULL;
#endif
}

void send_window_init(send_window_t *w) {
    memset(w, 0, sizeof(*w));
    w->cwnd = 1;              // start with 1 packet
    w->ssthresh = 32;         // initial slow start threshold
    w->in_flight = 0;
    w->slow_start = 1;
}

int send_window_is_full(send_window_t *w) {
    return (w->count >= SEND_WINDOW_MAX) || (w->in_flight >= w->cwnd);
}

int send_window_can_send(send_window_t *w) {
    return (w->in_flight < w->cwnd) && (w->count < SEND_WINDOW_MAX);
}

int send_window_enqueue(send_window_t *w, const uint8_t *buf, int len, uint32_t seq) {
    if (w->count >= SEND_WINDOW_MAX) return -1;

    send_pkt_t *p = &w->slots[w->tail];

    p->frame = malloc(len);
    if (!p->frame) return -1;
    memcpy(p->frame, buf, len);

    p->len = len;
    p->seq = seq;
    p->acked = 0;
    p->attempts = 0;
    p->next_retry_ms = now_ms();   // ready immediately

    w->tail = (w->tail + 1) % SEND_WINDOW_MAX;
    w->count++;
    w->in_flight++;  // track in-flight packets
    return 0;
}

int send_window_mark_acked(send_window_t *w, uint32_t seq) {
    for (int i = 0; i < SEND_WINDOW_MAX; i++) {
        send_pkt_t *p = &w->slots[i];
        if (p->frame && p->seq == seq && !p->acked) {
            p->acked = 1;
            if (w->in_flight > 0) w->in_flight--;
            send_window_on_ack(w);  // congestion control
            return 0;
        }
    }
    return -1;
}

void send_window_mark_acked_bitmap(send_window_t *w, uint32_t base, uint64_t bitmap) {
    for (int i = 0; i < 64; i++) {
        if (bitmap & (1ULL << i)) {
            send_window_mark_acked(w, base + i);
        }
    }
    send_window_slide(w);
}

void send_window_slide(send_window_t *w)
{
    while (w->count > 0) {
        send_pkt_t *p = &w->slots[w->head];

        if (!p->acked)
            break;

        free(p->frame);
        memset(p, 0, sizeof(*p));

        w->head = (w->head + 1) % SEND_WINDOW_MAX;
        w->count--;
    }
}

// returns min next_retry timestamp or UINT64_MAX
uint64_t send_window_next_timeout(send_window_t *w) {
    uint64_t t = UINT64_MAX;
    for (int i = 0; i < SEND_WINDOW_MAX; i++) {
        send_pkt_t *p = &w->slots[i];
        if (p->frame && !p->acked) {
            if (p->next_retry_ms < t)
                t = p->next_retry_ms;
        }
    }
    return t;
}

int send_window_handle_retransmit(send_window_t *w,
                                  int sock,
                                  struct sockaddr_in *addr,
                                  socklen_t addrlen)
{
    int sent = 0;
    uint64_t now = now_ms();

    for (int i = 0; i < SEND_WINDOW_MAX; i++) {
        send_pkt_t *p = &w->slots[i];

        if (p->frame && !p->acked && p->next_retry_ms <= now) {

            if (p->attempts >= SEND_MAX_RETRIES) {
                p->acked = 1;  // drop after max retries
                if (w->in_flight > 0) w->in_flight--;
                send_window_on_loss(w);  // congestion control on loss
                continue;
            }

            sendto(sock, p->frame, p->len, 0,
                   (struct sockaddr*)addr, addrlen);

            p->attempts++;

            // exponential backoff
            uint64_t backoff = 100 * (1ULL << (p->attempts - 1));
            if (backoff > 2000) backoff = 2000; // cap

            p->next_retry_ms = now + backoff;
            sent++;
        }
    }

    return sent;
}

void send_window_free_all(send_window_t *w)
{
    for (int i = 0; i < SEND_WINDOW_MAX; i++) {
        if (w->slots[i].frame)
            free(w->slots[i].frame);
    }
    memset(w, 0, sizeof(*w));
}

// Congestion control: AIMD (Additive Increase Multiplicative Decrease)
void send_window_on_ack(send_window_t *w) {
    if (w->slow_start) {
        // Slow start: exponential growth
        w->cwnd++;
        if (w->cwnd >= w->ssthresh) {
            w->slow_start = 0;  // enter congestion avoidance
        }
    } else {
        // Congestion avoidance: linear growth (1 packet per RTT)
        // Approximation: increase by 1/cwnd per ACK
        static uint32_t ack_count = 0;
        ack_count++;
        if (ack_count >= w->cwnd) {
            w->cwnd++;
            ack_count = 0;
        }
    }
    
    // Cap cwnd at window max
    if (w->cwnd > SEND_WINDOW_MAX) {
        w->cwnd = SEND_WINDOW_MAX;
    }
}

void send_window_on_loss(send_window_t *w) {
    // Multiplicative decrease on loss
    w->ssthresh = w->cwnd / 2;
    if (w->ssthresh < 2) w->ssthresh = 2;
    w->cwnd = w->ssthresh;
    w->slow_start = 0;  // exit slow start
}
int aead_encrypt(const uint8_t key[32], const uint8_t iv[12],
                        const uint8_t *ad, size_t ad_len,
                        const uint8_t *pt, size_t pt_len,
                        uint8_t *ct_out, size_t *ct_out_len)
{
    unsigned long long clen = 0;
    if (crypto_aead_chacha20poly1305_ietf_encrypt(ct_out, &clen, pt, pt_len, ad, ad_len, NULL, iv, key) != 0) return -1;
    *ct_out_len = (size_t)clen;
    return 0;
}
int aead_decrypt(const uint8_t key[32], const uint8_t iv[12],
                        const uint8_t *ad, size_t ad_len,
                        const uint8_t *ct, size_t ct_len,
                        uint8_t *pt_out, size_t *pt_out_len)
{
    unsigned long long plen = 0;
    if (crypto_aead_chacha20poly1305_ietf_decrypt(pt_out, &plen, NULL, ct, ct_len, ad, ad_len, iv, key) != 0) return -1;
    *pt_out_len = (size_t)plen;
    return 0;
}