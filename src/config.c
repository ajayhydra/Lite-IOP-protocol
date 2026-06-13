#include "config.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

// ============================================================================
// Default Configuration Values
// ============================================================================

void config_init_defaults(protocol_config_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    
    // Network
    snprintf(cfg->server_ip, sizeof(cfg->server_ip), "127.0.0.1");
    cfg->server_port = 12000;
    snprintf(cfg->client_bind_ip, sizeof(cfg->client_bind_ip), "0.0.0.0");
    cfg->client_bind_port = 0;  // random
    
    // Session
    cfg->max_clients = 1024;
    cfg->session_timeout_ms = 60000;      // 60 seconds
    cfg->handshake_timeout_ms = 10000;    // 10 seconds
    
    // Sliding Window
    cfg->send_window_size = 64;
    cfg->send_max_retries = 5;
    cfg->rto_initial_ms = 1000;
    cfg->rto_min_ms = 200;
    cfg->rto_max_ms = 10000;
    
    // Congestion Control
    cfg->cwnd_initial = 4;
    cfg->ssthresh_initial = 32;
    cfg->cwnd_growth_factor = 1.0f;
    cfg->cwnd_decrease_factor = 0.5f;
    
    // Fragmentation
    cfg->max_fragment_size = 1200;        // Safe for most networks (MTU - headers)
    cfg->max_payload_size = 65535;        // 64KB max
    cfg->fragment_timeout_ms = 30000;     // 30 seconds
    
    // Compression
    cfg->compress_threshold = 128;
    cfg->compress_level = 6;              // Default zlib level
    cfg->enable_compression = 1;
    
    // OTA
    cfg->ota_chunk_size = 4096;           // 4KB chunks
    cfg->ota_max_firmware_size = 10485760; // 10MB
    cfg->ota_timeout_ms = 300000;         // 5 minutes
    snprintf(cfg->ota_storage_path, sizeof(cfg->ota_storage_path), "./firmware/");
    
    // Telemetry
    cfg->telemetry_interval_ms = 5000;    // 5 seconds
    cfg->telemetry_queue_size = 100;
    
    // CBOR
    cfg->cbor_max_map_size = 64;
    cfg->cbor_max_array_size = 256;
    
    // Security
    cfg->replay_window_size = 64;
    cfg->enforce_device_id = 1;
    cfg->psk_file[0] = '\0';              // Not used by default
    
    // Device Identity (random by default, should be set)
    for (int i = 0; i < 8; i++) {
        cfg->device_id[i] = i;
    }
    snprintf(cfg->device_name, sizeof(cfg->device_name), "unknown-device");
    
    // Logging
    cfg->log_level = 2;                   // INFO
    cfg->log_file[0] = '\0';              // stdout
    cfg->log_traffic = 0;
}

// ============================================================================
// Load from INI File
// ============================================================================

static char* trim_whitespace(char *str) {
    while (*str == ' ' || *str == '\t') str++;
    char *end = str + strlen(str) - 1;
    while (end > str && (*end == ' ' || *end == '\t' || *end == '\r' || *end == '\n'))
        *end-- = '\0';
    return str;
}

int config_load_from_file(protocol_config_t *cfg, const char *filename) {
    FILE *f = fopen(filename, "r");
    if (!f) {
        fprintf(stderr, "[config] Could not open config file: %s\n", filename);
        return -1;
    }
    
    char line[512];
    int line_num = 0;
    
    while (fgets(line, sizeof(line), f)) {
        line_num++;
        char *trimmed = trim_whitespace(line);
        
        // Skip empty lines and comments
        if (trimmed[0] == '\0' || trimmed[0] == '#' || trimmed[0] == ';' || trimmed[0] == '[')
            continue;
        
        // Parse key=value
        char *eq = strchr(trimmed, '=');
        if (!eq) continue;
        
        *eq = '\0';
        char *key = trim_whitespace(trimmed);
        char *value = trim_whitespace(eq + 1);
        
        // Parse each configuration option
        if (strcmp(key, "server_ip") == 0) {
            strncpy(cfg->server_ip, value, sizeof(cfg->server_ip) - 1);
        }
        else if (strcmp(key, "server_port") == 0) {
            cfg->server_port = (uint16_t)atoi(value);
        }
        else if (strcmp(key, "client_bind_ip") == 0) {
            strncpy(cfg->client_bind_ip, value, sizeof(cfg->client_bind_ip) - 1);
        }
        else if (strcmp(key, "client_bind_port") == 0) {
            cfg->client_bind_port = (uint16_t)atoi(value);
        }
        else if (strcmp(key, "max_clients") == 0) {
            cfg->max_clients = (uint32_t)atoi(value);
        }
        else if (strcmp(key, "session_timeout_ms") == 0) {
            cfg->session_timeout_ms = (uint32_t)atoi(value);
        }
        else if (strcmp(key, "send_window_size") == 0) {
            cfg->send_window_size = (uint32_t)atoi(value);
        }
        else if (strcmp(key, "send_max_retries") == 0) {
            cfg->send_max_retries = (uint32_t)atoi(value);
        }
        else if (strcmp(key, "cwnd_initial") == 0) {
            cfg->cwnd_initial = (uint32_t)atoi(value);
        }
        else if (strcmp(key, "ssthresh_initial") == 0) {
            cfg->ssthresh_initial = (uint32_t)atoi(value);
        }
        else if (strcmp(key, "compress_threshold") == 0) {
            cfg->compress_threshold = (uint32_t)atoi(value);
        }
        else if (strcmp(key, "enable_compression") == 0) {
            cfg->enable_compression = atoi(value);
        }
        else if (strcmp(key, "telemetry_interval_ms") == 0) {
            cfg->telemetry_interval_ms = (uint32_t)atoi(value);
        }
        else if (strcmp(key, "device_name") == 0) {
            strncpy(cfg->device_name, value, sizeof(cfg->device_name) - 1);
        }
        else if (strcmp(key, "log_level") == 0) {
            cfg->log_level = atoi(value);
        }
        else if (strcmp(key, "log_file") == 0) {
            strncpy(cfg->log_file, value, sizeof(cfg->log_file) - 1);
        }
    }
    
    fclose(f);
    printf("[config] Loaded configuration from %s\n", filename);
    return 0;
}

// ============================================================================
// Parse Command-Line Arguments
// ============================================================================

int config_parse_args(protocol_config_t *cfg, int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("LITE-IOP Protocol Configuration\n\n");
            printf("Usage: %s [OPTIONS]\n\n", argv[0]);
            printf("Options:\n");
            printf("  --config <file>              Load config from file\n");
            printf("  --server-ip <ip>             Server IP address (default: 127.0.0.1)\n");
            printf("  --server-port <port>         Server port (default: 12000)\n");
            printf("  --device-name <name>         Device name (client only)\n");
            printf("  --telemetry-interval <ms>    Telemetry send interval (default: 5000)\n");
            printf("  --log-level <0-3>            Log level (0=ERROR, 3=DEBUG, default: 2)\n");
            printf("  --max-clients <n>            Max concurrent clients (server, default: 1024)\n");
            printf("  --window-size <n>            Send window size (default: 64)\n");
            printf("  --no-compression             Disable compression\n");
            printf("  --help, -h                   Show this help\n");
            return 1; // Signal help was shown
        }
        else if (strcmp(argv[i], "--config") == 0 && i + 1 < argc) {
            config_load_from_file(cfg, argv[++i]);
        }
        else if (strcmp(argv[i], "--server-ip") == 0 && i + 1 < argc) {
            strncpy(cfg->server_ip, argv[++i], sizeof(cfg->server_ip) - 1);
        }
        else if (strcmp(argv[i], "--server-port") == 0 && i + 1 < argc) {
            cfg->server_port = (uint16_t)atoi(argv[++i]);
        }
        else if (strcmp(argv[i], "--device-name") == 0 && i + 1 < argc) {
            strncpy(cfg->device_name, argv[++i], sizeof(cfg->device_name) - 1);
        }
        else if (strcmp(argv[i], "--telemetry-interval") == 0 && i + 1 < argc) {
            cfg->telemetry_interval_ms = (uint32_t)atoi(argv[++i]);
        }
        else if (strcmp(argv[i], "--log-level") == 0 && i + 1 < argc) {
            cfg->log_level = atoi(argv[++i]);
        }
        else if (strcmp(argv[i], "--max-clients") == 0 && i + 1 < argc) {
            cfg->max_clients = (uint32_t)atoi(argv[++i]);
        }
        else if (strcmp(argv[i], "--window-size") == 0 && i + 1 < argc) {
            cfg->send_window_size = (uint32_t)atoi(argv[++i]);
        }
        else if (strcmp(argv[i], "--no-compression") == 0) {
            cfg->enable_compression = 0;
        }
    }
    return 0;
}

// ============================================================================
// Load from Environment Variables
// ============================================================================

void config_load_from_env(protocol_config_t *cfg) {
    char *env;
    
    if ((env = getenv("LITEIOP_SERVER_IP"))) {
        strncpy(cfg->server_ip, env, sizeof(cfg->server_ip) - 1);
    }
    if ((env = getenv("LITEIOP_SERVER_PORT"))) {
        cfg->server_port = (uint16_t)atoi(env);
    }
    if ((env = getenv("LITEIOP_DEVICE_NAME"))) {
        strncpy(cfg->device_name, env, sizeof(cfg->device_name) - 1);
    }
    if ((env = getenv("LITEIOP_LOG_LEVEL"))) {
        cfg->log_level = atoi(env);
    }
    if ((env = getenv("LITEIOP_TELEMETRY_INTERVAL"))) {
        cfg->telemetry_interval_ms = (uint32_t)atoi(env);
    }
}

// ============================================================================
// Print Configuration
// ============================================================================

void config_print(const protocol_config_t *cfg) {
    printf("\n========== LITE-IOP Configuration ==========\n");
    printf("[Network]\n");
    printf("  Server IP:           %s\n", cfg->server_ip);
    printf("  Server Port:         %u\n", cfg->server_port);
    printf("  Max Clients:         %u\n", cfg->max_clients);
    printf("\n[Reliability]\n");
    printf("  Window Size:         %u\n", cfg->send_window_size);
    printf("  Max Retries:         %u\n", cfg->send_max_retries);
    printf("  RTO Initial:         %u ms\n", cfg->rto_initial_ms);
    printf("\n[Congestion Control]\n");
    printf("  Initial CWND:        %u\n", cfg->cwnd_initial);
    printf("  Initial SSThresh:    %u\n", cfg->ssthresh_initial);
    printf("  Growth Factor:       %.2f\n", cfg->cwnd_growth_factor);
    printf("  Decrease Factor:     %.2f\n", cfg->cwnd_decrease_factor);
    printf("\n[Data Transfer]\n");
    printf("  Compression:         %s\n", cfg->enable_compression ? "Enabled" : "Disabled");
    printf("  Compress Threshold:  %u bytes\n", cfg->compress_threshold);
    printf("  Max Fragment:        %u bytes\n", cfg->max_fragment_size);
    printf("  Telemetry Interval:  %u ms\n", cfg->telemetry_interval_ms);
    printf("\n[Device]\n");
    printf("  Device Name:         %s\n", cfg->device_name);
    printf("  Device ID:           %02x%02x%02x%02x%02x%02x%02x%02x\n",
           cfg->device_id[0], cfg->device_id[1], cfg->device_id[2], cfg->device_id[3],
           cfg->device_id[4], cfg->device_id[5], cfg->device_id[6], cfg->device_id[7]);
    printf("\n[Logging]\n");
    printf("  Log Level:           %d\n", cfg->log_level);
    printf("  Log File:            %s\n", cfg->log_file[0] ? cfg->log_file : "stdout");
    printf("============================================\n\n");
}

// ============================================================================
// Validate Configuration
// ============================================================================

int config_validate(const protocol_config_t *cfg) {
    if (cfg->server_port == 0 || cfg->server_port > 65535) {
        fprintf(stderr, "[config] Invalid server_port: %u\n", cfg->server_port);
        return -1;
    }
    if (cfg->send_window_size == 0 || cfg->send_window_size > 1024) {
        fprintf(stderr, "[config] Invalid send_window_size: %u (must be 1-1024)\n", cfg->send_window_size);
        return -1;
    }
    if (cfg->max_clients == 0) {
        fprintf(stderr, "[config] Invalid max_clients: %u\n", cfg->max_clients);
        return -1;
    }
    if (cfg->cwnd_initial == 0) {
        fprintf(stderr, "[config] Invalid cwnd_initial: %u\n", cfg->cwnd_initial);
        return -1;
    }
    if (cfg->log_level < 0 || cfg->log_level > 3) {
        fprintf(stderr, "[config] Invalid log_level: %d (must be 0-3)\n", cfg->log_level);
        return -1;
    }
    return 0;
}
