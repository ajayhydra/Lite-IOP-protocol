#ifndef CONFIG_H
#define CONFIG_H

#include <stdint.h>

// ============================================================================
// Configuration Structure
// All protocol parameters that were previously hardcoded
// ============================================================================

typedef struct {
    // ---- Network Settings ----
    char     server_ip[64];          // Server IP address (e.g., "127.0.0.1", "192.168.1.100")
    uint16_t server_port;            // Server listening port (default: 12000)
    char     client_bind_ip[64];     // Client bind IP (default: "0.0.0.0")
    uint16_t client_bind_port;       // Client bind port (0 = random)
    
    // ---- Session Settings ----
    uint32_t max_clients;            // Maximum concurrent clients (server only)
    uint32_t session_timeout_ms;     // Idle session timeout in milliseconds
    uint32_t handshake_timeout_ms;   // Handshake timeout
    
    // ---- Sliding Window (Reliability) ----
    uint32_t send_window_size;       // Max packets in flight (default: 64)
    uint32_t send_max_retries;       // Max retransmission attempts (default: 5)
    uint32_t rto_initial_ms;         // Initial retransmission timeout (default: 1000ms)
    uint32_t rto_min_ms;             // Minimum RTO (default: 200ms)
    uint32_t rto_max_ms;             // Maximum RTO (default: 10000ms)
    
    // ---- Congestion Control (AIMD) ----
    uint32_t cwnd_initial;           // Initial congestion window (default: 4)
    uint32_t ssthresh_initial;       // Initial slow-start threshold (default: 32)
    float    cwnd_growth_factor;     // Additive increase factor (default: 1.0)
    float    cwnd_decrease_factor;   // Multiplicative decrease (default: 0.5)
    
    // ---- Fragmentation ----
    uint32_t max_fragment_size;      // Max fragment size in bytes (default: 1200)
    uint32_t max_payload_size;       // Max unfragmented payload (default: 65535)
    uint32_t fragment_timeout_ms;    // Fragment reassembly timeout (default: 30000)
    
    // ---- Compression ----
    uint32_t compress_threshold;     // Min size to compress (default: 128 bytes)
    int      compress_level;         // Zlib compression level 1-9 (default: 6)
    int      enable_compression;     // 1=enabled, 0=disabled (default: 1)
    
    // ---- OTA (Over-The-Air Updates) ----
    uint32_t ota_chunk_size;         // OTA transfer chunk size (default: 4096)
    uint32_t ota_max_firmware_size;  // Max firmware size (default: 10MB)
    uint32_t ota_timeout_ms;         // OTA transfer timeout (default: 300000 = 5min)
    char     ota_storage_path[256];  // Where to store firmware (default: "./firmware/")
    
    // ---- Telemetry ----
    uint32_t telemetry_interval_ms;  // How often client sends data (default: 5000)
    uint32_t telemetry_queue_size;   // Max queued telemetry messages (default: 100)
    
    // ---- CBOR Encoding ----
    uint32_t cbor_max_map_size;      // Max CBOR map entries (default: 64)
    uint32_t cbor_max_array_size;    // Max CBOR array entries (default: 256)
    
    // ---- Security ----
    uint32_t replay_window_size;     // Replay attack window (default: 64)
    int      enforce_device_id;      // Require device ID authentication (default: 1)
    char     psk_file[256];          // Pre-shared key file (optional)
    
    // ---- Device Identity (Client) ----
    uint8_t  device_id[8];           // 8-byte device identifier
    char     device_name[64];        // Human-readable device name
    
    // ---- Logging & Debug ----
    int      log_level;              // 0=ERROR, 1=WARN, 2=INFO, 3=DEBUG (default: 2)
    char     log_file[256];          // Log file path (empty = stdout)
    int      log_traffic;            // Log all packets (default: 0)
    
} protocol_config_t;

// ============================================================================
// Configuration Functions
// ============================================================================

// Initialize config with default values
void config_init_defaults(protocol_config_t *cfg);

// Load configuration from file (INI format)
// Returns 0 on success, -1 on error
int config_load_from_file(protocol_config_t *cfg, const char *filename);

// Override config with command-line arguments
// Returns 0 on success, -1 on error, 1 if --help was shown
int config_parse_args(protocol_config_t *cfg, int argc, char **argv);

// Override config with environment variables
void config_load_from_env(protocol_config_t *cfg);

// Print current configuration (for debugging)
void config_print(const protocol_config_t *cfg);

// Validate configuration (check for invalid values)
// Returns 0 if valid, -1 if invalid
int config_validate(const protocol_config_t *cfg);

#endif // CONFIG_H
