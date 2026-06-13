// example_client_with_config.c
// This shows how to use the configuration system in your client

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sodium.h>
#include "main.h"
#include "config.h"
#include "send_window.h"

int main(int argc, char **argv)
{
    // =====================================================
    // STEP 1: Initialize Configuration
    // =====================================================
    protocol_config_t config;
    
    // Load defaults first
    config_init_defaults(&config);
    
    // Load from config file (if specified)
    // Priority: command-line > environment > config file > defaults
    if (argc > 1 && strcmp(argv[1], "--config") == 0 && argc > 2) {
        if (config_load_from_file(&config, argv[2]) != 0) {
            fprintf(stderr, "Warning: Could not load config file, using defaults\n");
        }
    }
    
    // Override with environment variables
    config_load_from_env(&config);
    
    // Override with command-line arguments (highest priority)
    int parse_result = config_parse_args(&config, argc, argv);
    if (parse_result == 1) {
        return 0; // --help was shown
    }
    
    // Validate configuration
    if (config_validate(&config) != 0) {
        fprintf(stderr, "Invalid configuration, exiting\n");
        return 1;
    }
    
    // Print configuration (helpful for debugging)
    if (config.log_level >= 2) { // INFO level
        config_print(&config);
    }
    
    // =====================================================
    // STEP 2: Use Configuration Values
    // =====================================================
    
    // Initialize libraries
#ifdef _WIN32
    WSADATA wsa_data;
    if (WSAStartup(MAKEWORD(2, 2), &wsa_data) != 0) {
        fprintf(stderr, "WSAStartup failed\n");
        return 1;
    }
#endif

    if (sodium_init() < 0) {
        fprintf(stderr, "libsodium init failed\n");
        return 1;
    }
    
    // Create socket using config
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) {
        perror("socket");
        return 1;
    }
    
    // Connect to server using configured IP and port
    struct sockaddr_in srv;
    srv.sin_family = AF_INET;
    srv.sin_addr.s_addr = inet_addr(config.server_ip);  // FROM CONFIG!
    srv.sin_port = htons(config.server_port);            // FROM CONFIG!
    
    printf("[client] Connecting to %s:%u\n", config.server_ip, config.server_port);
    printf("[client] Device: %s\n", config.device_name);
    
    // Use device_id from config
    uint8_t *device_id = config.device_id;  // FROM CONFIG!
    
    // Generate client keys
    uint8_t client_pk[32], client_sk[32];
    crypto_kx_keypair(client_pk, client_sk);
    
    uint8_t client_nonce[12];
    randombytes_buf(client_nonce, 12);
    
    uint32_t c_initial;
    randombytes_buf(&c_initial, 4);
    uint32_t c_initial_be = htonl(c_initial);
    
    // =====================================================
    // STEP 3: Send ClientHello with timeout from config
    // =====================================================
    
    uint8_t ch[1 + 32 + 12 + 8 + 4];
    ch[0] = TYPE_CLIENTHELLO;
    memcpy(ch + 1, client_pk, 32);
    memcpy(ch + 33, client_nonce, 12);
    memcpy(ch + 45, device_id, 8);
    memcpy(ch + 53, &c_initial_be, 4);
    
    sendto(sock, ch, sizeof(ch), 0, (struct sockaddr *)&srv, sizeof(srv));
    
    if (config.log_level >= 2) { // INFO
        printf("[client] Sent ClientHello (initial_seq=%u)\n", c_initial);
    }
    
    // Set socket timeout using config value
#ifdef _WIN32
    DWORD timeout = config.handshake_timeout_ms;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeout, sizeof(timeout));
#else
    struct timeval tv;
    tv.tv_sec = config.handshake_timeout_ms / 1000;
    tv.tv_usec = (config.handshake_timeout_ms % 1000) * 1000;
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
#endif
    
    // =====================================================
    // STEP 4: Main Loop Using Config Parameters
    // =====================================================
    
    uint8_t buf[MAX_FRAME];
    socklen_t sl = sizeof(srv);
    int n = recvfrom(sock, buf, sizeof(buf), 0, (struct sockaddr *)&srv, &sl);
    
    if (n < 45) {
        fprintf(stderr, "[client] Handshake timeout after %u ms\n", config.handshake_timeout_ms);
        return 1;
    }
    
    if (buf[0] != TYPE_SERVERHELLO) {
        fprintf(stderr, "[client] Expected ServerHello\n");
        return 1;
    }
    
    if (config.log_level >= 2) {
        printf("[client] Received ServerHello\n");
    }
    
    // Extract server keys...
    uint8_t server_pk[32];
    uint8_t server_nonce[12];
    uint32_t s_initial_be;
    memcpy(server_pk, buf + 1, 32);
    memcpy(server_nonce, buf + 33, 12);
    memcpy(&s_initial_be, buf + 45, 4);
    uint32_t s_initial = ntohl(s_initial_be);
    
    if (config.log_level >= 3) { // DEBUG
        printf("[client] Server initial_seq=%u\n", s_initial);
    }
    
    // Derive keys using crypto...
    uint8_t shared_rx[32], shared_tx[32];
    crypto_kx_client_session_keys(shared_rx, shared_tx, client_pk, client_sk, server_pk);
    
    // Send ClientFinish
    uint8_t cf[1];
    cf[0] = TYPE_CLIENTFINISH;
    sendto(sock, cf, sizeof(cf), 0, (struct sockaddr *)&srv, sizeof(srv));
    
    // Receive ServerAck
    n = recvfrom(sock, buf, sizeof(buf), 0, (struct sockaddr *)&srv, &sl);
    if (n >= 1 && buf[0] == TYPE_SERVERACK) {
        if (config.log_level >= 2) {
            printf("[client] Handshake COMPLETE\n");
        }
    }
    
    // =====================================================
    // STEP 5: Send Telemetry Using Config Interval
    // =====================================================
    
    printf("\n[client] Starting telemetry (interval=%u ms)\n", config.telemetry_interval_ms);
    
    for (int i = 0; i < 5; i++) {  // Send 5 messages as demo
        // Build telemetry payload
        char payload[256];
        snprintf(payload, sizeof(payload),
                 "{\"device\":\"%s\",\"seq\":%d,\"temp\":%.1f,\"ts\":%u}",
                 config.device_name,
                 i,
                 20.0 + (float)i * 0.5,
                 (uint32_t)time(NULL));
        
        // Here you would:
        // 1. Optionally compress (if config.enable_compression && len > config.compress_threshold)
        // 2. Encrypt using shared_tx key
        // 3. Build frame
        // 4. Send via UDP
        
        printf("[client] Telemetry %d: %s\n", i, payload);
        
        // Sleep for configured interval
#ifdef _WIN32
        Sleep(config.telemetry_interval_ms);
#else
        usleep(config.telemetry_interval_ms * 1000);
#endif
    }
    
    printf("[client] Demo complete!\n");
    
    close(sock);
    
#ifdef _WIN32
    WSACleanup();
#endif
    
    return 0;
}
