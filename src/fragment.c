#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "fragment.h"
#include "main.h"

static uint64_t now_ms(void) {
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec*1000ULL + ts.tv_nsec/1000000ULL;
#endif
}

void reassembly_init(reassembly_state_t *rs) {
    memset(rs, 0, sizeof(*rs));
}

int fragment_payload(const uint8_t *payload, size_t payload_len,
                     uint32_t msg_id,
                     uint8_t ***fragments_out,
                     size_t **fragment_sizes_out) {
    if (!payload || payload_len == 0 || payload_len > MAX_REASSEMBLY_BUFFER) {
        return -1;
    }
    
    size_t data_per_frag = MAX_FRAGMENT_SIZE - sizeof(fragment_hdr_t);
    int total_frags = (payload_len + data_per_frag - 1) / data_per_frag;
    
    uint8_t **fragments = malloc(total_frags * sizeof(uint8_t*));
    size_t *frag_sizes = malloc(total_frags * sizeof(size_t));
    
    if (!fragments || !frag_sizes) {
        free(fragments);
        free(frag_sizes);
        return -1;
    }
    
    for (int i = 0; i < total_frags; i++) {
        size_t offset = i * data_per_frag;
        size_t chunk_size = (offset + data_per_frag <= payload_len) ? 
                           data_per_frag : (payload_len - offset);
        
        size_t frag_size = sizeof(fragment_hdr_t) + chunk_size;
        fragments[i] = malloc(frag_size);
        
        if (!fragments[i]) {
            for (int j = 0; j < i; j++) free(fragments[j]);
            free(fragments);
            free(frag_sizes);
            return -1;
        }
        
        fragment_hdr_t hdr;
        hdr.msg_id = msg_id;
        hdr.frag_index = i;
        hdr.total_frags = total_frags;
        hdr.frag_size = chunk_size;
        
        memcpy(fragments[i], &hdr, sizeof(hdr));
        memcpy(fragments[i] + sizeof(hdr), payload + offset, chunk_size);
        
        frag_sizes[i] = frag_size;
    }
    
    *fragments_out = fragments;
    *fragment_sizes_out = frag_sizes;
    return total_frags;
}

void fragment_free(uint8_t **fragments, int count) {
    if (!fragments) return;
    for (int i = 0; i < count; i++) {
        free(fragments[i]);
    }
    free(fragments);
}

static reassembly_session_t* find_or_create_session(reassembly_state_t *rs, 
                                                     uint32_t msg_id,
                                                     uint16_t total_frags) {
    // First try to find existing session
    for (int i = 0; i < MAX_REASSEMBLY_SESSIONS; i++) {
        if (rs->sessions[i].in_use && rs->sessions[i].msg_id == msg_id) {
            return &rs->sessions[i];
        }
    }
    
    // Create new session
    for (int i = 0; i < MAX_REASSEMBLY_SESSIONS; i++) {
        if (!rs->sessions[i].in_use) {
            reassembly_session_t *s = &rs->sessions[i];
            memset(s, 0, sizeof(*s));
            
            s->msg_id = msg_id;
            s->total_frags = total_frags;
            s->received_count = 0;
            
            size_t bitmap_size = (total_frags + 7) / 8;
            s->bitmap = calloc(1, bitmap_size);
            s->buffer = malloc(MAX_REASSEMBLY_BUFFER);
            
            if (!s->bitmap || !s->buffer) {
                free(s->bitmap);
                free(s->buffer);
                return NULL;
            }
            
            s->total_size = 0;
            s->last_activity_ms = now_ms();
            s->in_use = 1;
            return s;
        }
    }
    
    return NULL;  // No free slots
}

static void free_session(reassembly_session_t *s) {
    if (!s) return;
    free(s->bitmap);
    free(s->buffer);
    memset(s, 0, sizeof(*s));
}

int reassembly_process_fragment(reassembly_state_t *rs,
                                 const uint8_t *fragment_data,
                                 size_t fragment_len,
                                 uint8_t **full_payload_out,
                                 size_t *full_size_out) {
    if (fragment_len < sizeof(fragment_hdr_t)) return -1;
    
    fragment_hdr_t hdr;
    memcpy(&hdr, fragment_data, sizeof(hdr));
    
    if (hdr.frag_index >= hdr.total_frags) return -1;
    if (hdr.frag_size != fragment_len - sizeof(fragment_hdr_t)) return -1;
    
    reassembly_session_t *s = find_or_create_session(rs, hdr.msg_id, hdr.total_frags);
    if (!s) return -1;
    
    s->last_activity_ms = now_ms();
    
    // Check if fragment already received
    int byte_idx = hdr.frag_index / 8;
    int bit_idx = hdr.frag_index % 8;
    
    if (s->bitmap[byte_idx] & (1 << bit_idx)) {
        return 0;  // Duplicate, ignore
    }
    
    // Calculate offset and copy data
    size_t data_per_frag = MAX_FRAGMENT_SIZE - sizeof(fragment_hdr_t);
    size_t offset = hdr.frag_index * data_per_frag;
    
    if (offset + hdr.frag_size > MAX_REASSEMBLY_BUFFER) {
        free_session(s);
        return -1;
    }
    
    memcpy(s->buffer + offset, fragment_data + sizeof(fragment_hdr_t), hdr.frag_size);
    
    // Mark fragment received
    s->bitmap[byte_idx] |= (1 << bit_idx);
    s->received_count++;
    
    if (s->received_count == s->total_frags) {
        // Reassembly complete!
        size_t total_size = 0;
        for (int i = 0; i < s->total_frags; i++) {
            if (i == s->total_frags - 1) {
                // Last fragment
                total_size += hdr.frag_size;
            } else {
                total_size += data_per_frag;
            }
        }
        
        *full_payload_out = malloc(total_size);
        if (!*full_payload_out) {
            free_session(s);
            return -1;
        }
        
        memcpy(*full_payload_out, s->buffer, total_size);
        *full_size_out = total_size;
        
        free_session(s);
        return 1;  // Complete
    }
    
    return 0;  // Incomplete
}

void reassembly_cleanup(reassembly_state_t *rs, uint64_t now_ms, uint64_t timeout_ms) {
    for (int i = 0; i < MAX_REASSEMBLY_SESSIONS; i++) {
        reassembly_session_t *s = &rs->sessions[i];
        if (s->in_use && (now_ms - s->last_activity_ms > timeout_ms)) {
            printf("[fragment] reassembly timeout for msg_id=%u\n", s->msg_id);
            free_session(s);
        }
    }
}
