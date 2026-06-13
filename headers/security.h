// security.h - Rate limiting, authentication, and DoS prevention
#ifndef SECURITY_H
#define SECURITY_H

#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <sodium.h>

#ifdef _WIN32
    #include <winsock2.h>
    #include <windows.h>
#else
    #include <arpa/inet.h>
    #include <sys/time.h>
#endif

// ============================================================================
// CONFIGURATION CONSTANTS
// ============================================================================

#define MAX_RATE_LIMITERS      4096    // Track up to 4096 unique IPs
#define RATE_LIMIT_PPS         100     // 100 packets per second per IP
#define RATE_LIMIT_BURST       50      // Allow burst of 50 packets
#define RATE_LIMIT_REFILL_MS   10      // Refill tokens every 10ms

#define MAX_SESSIONS_PER_IP    10      // Maximum sessions from single IP
#define HANDSHAKE_TIMEOUT_MS   (10*1000)  // 10 seconds for handshake completion

#define MAX_REGISTERED_DEVICES 1024    // Maximum devices in whitelist
#define PSK_LENGTH             32      // Pre-shared key length (256-bit)
#define AUTH_CHALLENGE_LENGTH  32      // Challenge length
#define AUTH_RESPONSE_LENGTH   32      // HMAC-SHA256 response length

// ============================================================================
// RATE LIMITER (Token Bucket Algorithm)
// ============================================================================

typedef struct {
    uint32_t ip_addr;           // IP address (network byte order)
    uint64_t tokens;            // Available tokens (scaled by 1000 for precision)
    uint64_t last_refill_ms;    // Last time tokens were refilled
    uint32_t packet_count;      // Total packets from this IP (for stats)
    uint32_t dropped_count;     // Packets dropped due to rate limit
    uint64_t first_seen_ms;     // When this IP was first seen
} rate_limiter_entry_t;

typedef struct {
    rate_limiter_entry_t entries[MAX_RATE_LIMITERS];
    int count;                  // Number of active entries
    uint64_t total_dropped;     // Global dropped packet count
    uint64_t total_received;    // Global received packet count
} rate_limiter_t;

// Initialize rate limiter
static inline void rate_limiter_init(rate_limiter_t *rl) {
    memset(rl, 0, sizeof(*rl));
}

// Get current time in milliseconds
static inline uint64_t security_now_ms(void) {
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + ts.tv_nsec / 1000000ULL;
#endif
}

// Find or create rate limiter entry for IP
static inline rate_limiter_entry_t* rate_limiter_get_entry(rate_limiter_t *rl, uint32_t ip_addr) {
    // Search for existing entry
    for (int i = 0; i < rl->count; i++) {
        if (rl->entries[i].ip_addr == ip_addr) {
            return &rl->entries[i];
        }
    }
    
    // Create new entry if space available
    if (rl->count < MAX_RATE_LIMITERS) {
        rate_limiter_entry_t *e = &rl->entries[rl->count++];
        e->ip_addr = ip_addr;
        e->tokens = RATE_LIMIT_BURST * 1000;  // Start with full burst
        e->last_refill_ms = security_now_ms();
        e->packet_count = 0;
        e->dropped_count = 0;
        e->first_seen_ms = security_now_ms();
        return e;
    }
    
    // Table full - find oldest entry to reuse (LRU eviction)
    uint64_t oldest_time = UINT64_MAX;
    int oldest_idx = 0;
    uint64_t now = security_now_ms();
    
    for (int i = 0; i < rl->count; i++) {
        // Prioritize entries that haven't been seen in >60 seconds
        if (now - rl->entries[i].last_refill_ms > 60000) {
            oldest_idx = i;
            break;
        }
        if (rl->entries[i].last_refill_ms < oldest_time) {
            oldest_time = rl->entries[i].last_refill_ms;
            oldest_idx = i;
        }
    }
    
    // Reuse oldest entry
    rate_limiter_entry_t *e = &rl->entries[oldest_idx];
    e->ip_addr = ip_addr;
    e->tokens = RATE_LIMIT_BURST * 1000;
    e->last_refill_ms = now;
    e->packet_count = 0;
    e->dropped_count = 0;
    e->first_seen_ms = now;
    return e;
}

// Check if packet should be allowed (returns 0 if allowed, -1 if rate limited)
static inline int rate_limiter_check(rate_limiter_t *rl, uint32_t ip_addr) {
    rl->total_received++;
    
    rate_limiter_entry_t *e = rate_limiter_get_entry(rl, ip_addr);
    if (!e) {
        // Shouldn't happen, but fail open
        return 0;
    }
    
    uint64_t now = security_now_ms();
    
    // Refill tokens based on elapsed time
    uint64_t elapsed = now - e->last_refill_ms;
    if (elapsed > 0) {
        // Add tokens: (elapsed_ms * RATE_LIMIT_PPS * 1000) / 1000
        // = elapsed_ms * RATE_LIMIT_PPS tokens (scaled)
        uint64_t new_tokens = elapsed * RATE_LIMIT_PPS;
        e->tokens += new_tokens;
        
        // Cap at burst size
        uint64_t max_tokens = (uint64_t)RATE_LIMIT_BURST * 1000;
        if (e->tokens > max_tokens) {
            e->tokens = max_tokens;
        }
        
        e->last_refill_ms = now;
    }
    
    e->packet_count++;
    
    // Check if we have tokens available (need 1000 scaled tokens = 1 packet)
    if (e->tokens >= 1000) {
        e->tokens -= 1000;
        return 0;  // Allowed
    }
    
    // Rate limited
    e->dropped_count++;
    rl->total_dropped++;
    return -1;
}

// Get rate limiter statistics for an IP
static inline void rate_limiter_get_stats(rate_limiter_t *rl, uint32_t ip_addr,
                                          uint32_t *packet_count, uint32_t *dropped_count) {
    for (int i = 0; i < rl->count; i++) {
        if (rl->entries[i].ip_addr == ip_addr) {
            *packet_count = rl->entries[i].packet_count;
            *dropped_count = rl->entries[i].dropped_count;
            return;
        }
    }
    *packet_count = 0;
    *dropped_count = 0;
}

// Print rate limiter statistics
static inline void rate_limiter_print_stats(rate_limiter_t *rl) {
    printf("\n=== Rate Limiter Statistics ===\n");
    printf("Total received: %llu\n", (unsigned long long)rl->total_received);
    printf("Total dropped:  %llu (%.2f%%)\n", 
           (unsigned long long)rl->total_dropped,
           rl->total_received > 0 ? (rl->total_dropped * 100.0 / rl->total_received) : 0.0);
    printf("Active IPs tracked: %d\n", rl->count);
    printf("================================\n\n");
}

// ============================================================================
// DEVICE REGISTRY (PSK Authentication)
// ============================================================================

typedef struct {
    uint8_t device_id[8];       // Unique device identifier
    uint8_t psk[PSK_LENGTH];    // Pre-shared key for this device
    uint8_t pubkey_pin[32];     // Optional: pinned public key
    int pubkey_pinned;          // 1 if pubkey is pinned
    uint64_t last_auth_ms;      // Last successful authentication
    uint32_t failed_attempts;   // Failed authentication attempts
    uint32_t success_count;     // Successful authentications
    int enabled;                // 1 if device is enabled
    char name[32];              // Human-readable device name
} device_entry_t;

typedef struct {
    device_entry_t devices[MAX_REGISTERED_DEVICES];
    int count;
    int auth_enabled;           // Global authentication enable flag
} device_registry_t;

// Initialize device registry
static inline void device_registry_init(device_registry_t *reg) {
    memset(reg, 0, sizeof(*reg));
    reg->auth_enabled = 1;  // Enable auth by default
}

// Add device to registry (returns 0 on success, -1 on failure)
static inline int device_registry_add(device_registry_t *reg,
                                      const uint8_t device_id[8],
                                      const uint8_t psk[PSK_LENGTH],
                                      const char *name) {
    if (reg->count >= MAX_REGISTERED_DEVICES) {
        return -1;
    }
    
    // Check if device already exists
    for (int i = 0; i < reg->count; i++) {
        if (memcmp(reg->devices[i].device_id, device_id, 8) == 0) {
            // Update existing device
            memcpy(reg->devices[i].psk, psk, PSK_LENGTH);
            if (name) {
                strncpy(reg->devices[i].name, name, sizeof(reg->devices[i].name) - 1);
            }
            return 0;
        }
    }
    
    // Add new device
    device_entry_t *dev = &reg->devices[reg->count++];
    memcpy(dev->device_id, device_id, 8);
    memcpy(dev->psk, psk, PSK_LENGTH);
    dev->pubkey_pinned = 0;
    dev->last_auth_ms = 0;
    dev->failed_attempts = 0;
    dev->success_count = 0;
    dev->enabled = 1;
    
    if (name) {
        strncpy(dev->name, name, sizeof(dev->name) - 1);
    } else {
        snprintf(dev->name, sizeof(dev->name), "device-%02X%02X%02X%02X",
                 device_id[0], device_id[1], device_id[2], device_id[3]);
    }
    
    return 0;
}

// Find device by ID
static inline device_entry_t* device_registry_find(device_registry_t *reg,
                                                    const uint8_t device_id[8]) {
    for (int i = 0; i < reg->count; i++) {
        if (memcmp(reg->devices[i].device_id, device_id, 8) == 0) {
            return &reg->devices[i];
        }
    }
    return NULL;
}

// Generate authentication challenge
static inline void auth_generate_challenge(uint8_t challenge[AUTH_CHALLENGE_LENGTH]) {
    randombytes_buf(challenge, AUTH_CHALLENGE_LENGTH);
}

// Compute expected authentication response (HMAC-SHA256)
static inline void auth_compute_response(const uint8_t psk[PSK_LENGTH],
                                         const uint8_t challenge[AUTH_CHALLENGE_LENGTH],
                                         const uint8_t device_id[8],
                                         uint8_t response[AUTH_RESPONSE_LENGTH]) {
    // response = HMAC-SHA256(psk, challenge || device_id)
    uint8_t message[AUTH_CHALLENGE_LENGTH + 8];
    memcpy(message, challenge, AUTH_CHALLENGE_LENGTH);
    memcpy(message + AUTH_CHALLENGE_LENGTH, device_id, 8);
    
    crypto_auth_hmacsha256(response, message, sizeof(message), psk);
}

// Verify authentication response (returns 0 if valid, -1 if invalid)
static inline int auth_verify_response(device_registry_t *reg,
                                       const uint8_t device_id[8],
                                       const uint8_t challenge[AUTH_CHALLENGE_LENGTH],
                                       const uint8_t response[AUTH_RESPONSE_LENGTH]) {
    if (!reg->auth_enabled) {
        return 0;  // Auth disabled, allow all
    }
    
    device_entry_t *dev = device_registry_find(reg, device_id);
    if (!dev) {
        printf("[AUTH] Unknown device: ");
        for (int i = 0; i < 8; i++) printf("%02X", device_id[i]);
        printf("\n");
        return -1;
    }
    
    if (!dev->enabled) {
        printf("[AUTH] Device disabled: %s\n", dev->name);
        return -1;
    }
    
    // Compute expected response
    uint8_t expected[AUTH_RESPONSE_LENGTH];
    auth_compute_response(dev->psk, challenge, device_id, expected);
    
    // Constant-time comparison to prevent timing attacks
    if (sodium_memcmp(response, expected, AUTH_RESPONSE_LENGTH) != 0) {
        dev->failed_attempts++;
        printf("[AUTH] Invalid response from device: %s (failures: %u)\n",
               dev->name, dev->failed_attempts);
        return -1;
    }
    
    // Success
    dev->last_auth_ms = security_now_ms();
    dev->success_count++;
    dev->failed_attempts = 0;  // Reset on success
    
    printf("[AUTH] Device authenticated: %s\n", dev->name);
    return 0;
}

// Pin public key for device
static inline void device_registry_pin_pubkey(device_registry_t *reg,
                                               const uint8_t device_id[8],
                                               const uint8_t pubkey[32]) {
    device_entry_t *dev = device_registry_find(reg, device_id);
    if (dev) {
        memcpy(dev->pubkey_pin, pubkey, 32);
        dev->pubkey_pinned = 1;
    }
}

// Verify public key (if pinned)
static inline int device_verify_pubkey(device_registry_t *reg,
                                        const uint8_t device_id[8],
                                        const uint8_t pubkey[32]) {
    device_entry_t *dev = device_registry_find(reg, device_id);
    if (!dev) {
        return -1;  // Unknown device
    }
    
    if (!dev->pubkey_pinned) {
        return 0;  // Not pinned, allow any
    }
    
    // Constant-time comparison
    if (sodium_memcmp(pubkey, dev->pubkey_pin, 32) != 0) {
        printf("[AUTH] Public key mismatch for device: %s\n", dev->name);
        return -1;
    }
    
    return 0;
}

// ============================================================================
// PER-IP SESSION LIMITING
// ============================================================================

typedef struct {
    uint32_t ip_addr;
    int session_count;
} ip_session_count_t;

// Count sessions for a given IP (generic function using callback)
typedef int (*session_ip_matcher_t)(void *session, uint32_t ip_addr);

static inline int count_sessions_for_ip(void *sessions, int session_count,
                                        int session_size, int in_use_offset,
                                        int addr_offset, uint32_t ip_addr) {
    int count = 0;
    uint8_t *ptr = (uint8_t*)sessions;
    
    for (int i = 0; i < session_count; i++) {
        int *in_use = (int*)(ptr + in_use_offset);
        struct sockaddr_in *addr = (struct sockaddr_in*)(ptr + addr_offset);
        
        if (*in_use && addr->sin_addr.s_addr == ip_addr) {
            count++;
        }
        
        ptr += session_size;
    }
    
    return count;
}

// ============================================================================
// SECURITY CONTEXT (Combines all security features)
// ============================================================================

typedef struct {
    rate_limiter_t rate_limiter;
    device_registry_t device_registry;
    
    // Pending challenges (for challenge-response auth)
    struct {
        uint32_t ip_addr;
        uint8_t device_id[8];
        uint8_t challenge[AUTH_CHALLENGE_LENGTH];
        uint64_t created_ms;
        int in_use;
    } pending_challenges[256];
    int challenge_count;
    
    // Statistics
    uint64_t auth_successes;
    uint64_t auth_failures;
    uint64_t rate_limit_drops;
    uint64_t session_limit_drops;
} security_context_t;

// Initialize security context
static inline void security_init(security_context_t *ctx) {
    memset(ctx, 0, sizeof(*ctx));
    rate_limiter_init(&ctx->rate_limiter);
    device_registry_init(&ctx->device_registry);
}

// Store pending challenge for device
static inline int security_store_challenge(security_context_t *ctx,
                                           uint32_t ip_addr,
                                           const uint8_t device_id[8],
                                           const uint8_t challenge[AUTH_CHALLENGE_LENGTH]) {
    // Find existing or free slot
    int free_slot = -1;
    uint64_t now = security_now_ms();
    
    for (int i = 0; i < 256; i++) {
        if (!ctx->pending_challenges[i].in_use) {
            if (free_slot < 0) free_slot = i;
            continue;
        }
        
        // Check if this is same device (update challenge)
        if (memcmp(ctx->pending_challenges[i].device_id, device_id, 8) == 0) {
            memcpy(ctx->pending_challenges[i].challenge, challenge, AUTH_CHALLENGE_LENGTH);
            ctx->pending_challenges[i].ip_addr = ip_addr;
            ctx->pending_challenges[i].created_ms = now;
            return i;
        }
        
        // Expire old challenges (>30 seconds)
        if (now - ctx->pending_challenges[i].created_ms > 30000) {
            ctx->pending_challenges[i].in_use = 0;
            if (free_slot < 0) free_slot = i;
        }
    }
    
    if (free_slot >= 0) {
        memcpy(ctx->pending_challenges[free_slot].device_id, device_id, 8);
        memcpy(ctx->pending_challenges[free_slot].challenge, challenge, AUTH_CHALLENGE_LENGTH);
        ctx->pending_challenges[free_slot].ip_addr = ip_addr;
        ctx->pending_challenges[free_slot].created_ms = now;
        ctx->pending_challenges[free_slot].in_use = 1;
        return free_slot;
    }
    
    return -1;  // No space
}

// Get pending challenge for device
static inline int security_get_challenge(security_context_t *ctx,
                                         const uint8_t device_id[8],
                                         uint8_t challenge_out[AUTH_CHALLENGE_LENGTH]) {
    uint64_t now = security_now_ms();
    
    for (int i = 0; i < 256; i++) {
        if (!ctx->pending_challenges[i].in_use) continue;
        
        if (memcmp(ctx->pending_challenges[i].device_id, device_id, 8) == 0) {
            // Check if not expired
            if (now - ctx->pending_challenges[i].created_ms > 30000) {
                ctx->pending_challenges[i].in_use = 0;
                return -1;
            }
            
            memcpy(challenge_out, ctx->pending_challenges[i].challenge, AUTH_CHALLENGE_LENGTH);
            return 0;
        }
    }
    
    return -1;
}

// Clear challenge after successful auth
static inline void security_clear_challenge(security_context_t *ctx,
                                            const uint8_t device_id[8]) {
    for (int i = 0; i < 256; i++) {
        if (ctx->pending_challenges[i].in_use &&
            memcmp(ctx->pending_challenges[i].device_id, device_id, 8) == 0) {
            ctx->pending_challenges[i].in_use = 0;
            return;
        }
    }
}

// Print security statistics
static inline void security_print_stats(security_context_t *ctx) {
    printf("\n========== Security Statistics ==========\n");
    printf("Authentication:\n");
    printf("  Successes:     %llu\n", (unsigned long long)ctx->auth_successes);
    printf("  Failures:      %llu\n", (unsigned long long)ctx->auth_failures);
    printf("  Registered:    %d devices\n", ctx->device_registry.count);
    printf("\nRate Limiting:\n");
    printf("  Total recv:    %llu\n", (unsigned long long)ctx->rate_limiter.total_received);
    printf("  Total dropped: %llu\n", (unsigned long long)ctx->rate_limiter.total_dropped);
    printf("  Active IPs:    %d\n", ctx->rate_limiter.count);
    printf("\nSession Limiting:\n");
    printf("  Dropped:       %llu\n", (unsigned long long)ctx->session_limit_drops);
    printf("==========================================\n\n");
}

// ============================================================================
// HELPER: Load device registry from file
// ============================================================================

static inline int device_registry_load_file(device_registry_t *reg, const char *filename) {
    FILE *f = fopen(filename, "r");
    if (!f) {
        printf("[AUTH] Device registry file not found: %s\n", filename);
        printf("[AUTH] Creating default device for testing...\n");
        
        // Add default test device
        uint8_t default_device_id[8] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x08, 0x09};
        uint8_t default_psk[32];
        
        // Derive PSK from a default phrase (in production, use secure key generation)
        const char *default_phrase = "lite-iop-default-test-key-2026";
        crypto_generichash(default_psk, 32, 
                          (const uint8_t*)default_phrase, strlen(default_phrase),
                          NULL, 0);
        
        device_registry_add(reg, default_device_id, default_psk, "test-device-1");
        
        printf("[AUTH] Default device added: 0001020304050809\n");
        printf("[AUTH] PSK derived from: '%s'\n", default_phrase);
        
        return 0;
    }
    
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        // Skip comments and empty lines
        if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') continue;
        
        // Format: device_id_hex psk_hex name
        // Example: 0001020304050809 AABBCCDD...32bytes... my-sensor
        
        char device_id_hex[17];
        char psk_hex[65];
        char name[32] = {0};
        
        int fields = sscanf(line, "%16s %64s %31s", device_id_hex, psk_hex, name);
        if (fields < 2) continue;
        
        // Parse device_id
        uint8_t device_id[8];
        for (int i = 0; i < 8; i++) {
            unsigned int byte;
            sscanf(&device_id_hex[i*2], "%2X", &byte);
            device_id[i] = (uint8_t)byte;
        }
        
        // Parse PSK
        uint8_t psk[32];
        for (int i = 0; i < 32; i++) {
            unsigned int byte;
            sscanf(&psk_hex[i*2], "%2X", &byte);
            psk[i] = (uint8_t)byte;
        }
        
        device_registry_add(reg, device_id, psk, fields >= 3 ? name : NULL);
        
        printf("[AUTH] Loaded device: ");
        for (int i = 0; i < 8; i++) printf("%02X", device_id[i]);
        printf(" (%s)\n", name[0] ? name : "unnamed");
    }
    
    fclose(f);
    printf("[AUTH] Loaded %d devices from %s\n", reg->count, filename);
    return 0;
}

#endif // SECURITY_H
