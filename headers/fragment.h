#ifndef FRAGMENT_H
#define FRAGMENT_H

#include <stdint.h>
#include <stddef.h>

#define MAX_FRAGMENT_SIZE 1024
#define MAX_REASSEMBLY_BUFFER 65536
#define MAX_REASSEMBLY_SESSIONS 16

// Fragment header (after encryption)
typedef struct {
    uint32_t msg_id;        // unique message ID
    uint16_t frag_index;    // fragment index (0-based)
    uint16_t total_frags;   // total number of fragments
    uint16_t frag_size;     // size of this fragment's data
} fragment_hdr_t;

// Reassembly session
typedef struct {
    uint32_t msg_id;
    uint16_t total_frags;
    uint16_t received_count;
    uint8_t *bitmap;        // tracks received fragments
    uint8_t *buffer;        // reassembly buffer
    size_t total_size;
    uint64_t last_activity_ms;
    int in_use;
} reassembly_session_t;

typedef struct {
    reassembly_session_t sessions[MAX_REASSEMBLY_SESSIONS];
} reassembly_state_t;

// Initialize reassembly state
void reassembly_init(reassembly_state_t *rs);

// Fragment a large payload into multiple frames
// Returns number of fragments, or -1 on error
// Caller must free output fragments with fragment_free()
int fragment_payload(const uint8_t *payload, size_t payload_len,
                     uint32_t msg_id,
                     uint8_t ***fragments_out,
                     size_t **fragment_sizes_out);

// Free fragmented payload
void fragment_free(uint8_t **fragments, int count);

// Process an incoming fragment
// Returns:
//   0 = fragment accepted, reassembly incomplete
//   1 = reassembly complete, full_payload_out and full_size_out set
//  -1 = error
int reassembly_process_fragment(reassembly_state_t *rs,
                                 const uint8_t *fragment_data,
                                 size_t fragment_len,
                                 uint8_t **full_payload_out,
                                 size_t *full_size_out);

// Cleanup stale reassembly sessions (call periodically)
void reassembly_cleanup(reassembly_state_t *rs, uint64_t now_ms, uint64_t timeout_ms);

#endif // FRAGMENT_H
