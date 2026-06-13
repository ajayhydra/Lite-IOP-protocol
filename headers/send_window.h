// send_window.h
#pragma once
#include <stdint.h>
#include <stddef.h>

#define SEND_WINDOW_MAX 64
#define SEND_MAX_RETRIES 5

typedef struct {
    uint32_t seq;
    uint8_t *frame;
    int len;
    int acked;
    int attempts;
    uint64_t next_retry_ms;
} send_pkt_t;

typedef struct {
    send_pkt_t slots[SEND_WINDOW_MAX];
    int head;
    int tail;
    int count;
    
    // Congestion control (AIMD)
    uint32_t cwnd;          // congestion window (in packets)
    uint32_t ssthresh;      // slow start threshold
    uint32_t in_flight;     // number of unacked packets
    int slow_start;         // 1 if in slow start, 0 if in congestion avoidance
} send_window_t;

void send_window_init(send_window_t *w);

// enqueue new outgoing packet
int send_window_enqueue(send_window_t *w, const uint8_t *buf, int len, uint32_t seq);

// mark a specific seq as ACKed
int send_window_mark_acked(send_window_t *w, uint32_t seq);

// mark ACKs via bitmap (from SACK)
void send_window_mark_acked_bitmap(send_window_t *w, uint32_t base, uint64_t bitmap);

// slide window (remove ACKed packets at head)
void send_window_slide(send_window_t *w);

// next timeout timestamp (or UINT64_MAX if none)
uint64_t send_window_next_timeout(send_window_t *w);

// retransmission handler
int send_window_handle_retransmit(send_window_t *w,
                                  int sock,
                                  struct sockaddr_in *addr,
                                  socklen_t addrlen);

// free all frame buffers
void send_window_free_all(send_window_t *w);

// congestion control
int send_window_can_send(send_window_t *w);
void send_window_on_ack(send_window_t *w);
void send_window_on_loss(send_window_t *w);

int aead_encrypt(const uint8_t key[32], const uint8_t iv[12],
                        const uint8_t *ad, size_t ad_len,
                        const uint8_t *pt, size_t pt_len,
                        uint8_t *ct_out, size_t *ct_out_len);

int aead_decrypt(const uint8_t key[32], const uint8_t iv[12],
                        const uint8_t *ad, size_t ad_len,
                        const uint8_t *ct, size_t ct_len,
                        uint8_t *pt_out, size_t *pt_out_len);

