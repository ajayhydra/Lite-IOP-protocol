// Example: OTA Trigger Integration for lite_iop_server.c
// This shows how to add OTA update triggering to the server

#include "ota_sender.h"

// Add this function to lite_iop_server.c
static uint32_t s_send_seq = 0;  // Global server send sequence counter

// Check for OTA trigger file (simple file-based trigger)
void check_ota_trigger_file(int sock, client_session_t *sessions) {
    FILE *fp = fopen("ota_trigger.txt", "r");
    if (!fp) return;  // No trigger file
    
    char line[512];
    while (fgets(line, sizeof(line), fp)) {
        // Parse: device_id firmware_file version
        // Example: 0001020304050809 /firmware/sensor_v2.bin v2.1.0
        
        char device_id_hex[17];
        char firmware_file[256];
        char version[32];
        
        if (sscanf(line, "%16s %255s %31s", device_id_hex, firmware_file, version) == 3) {
            // Parse device_id from hex string
            uint8_t device_id[8];
            for (int i = 0; i < 8; i++) {
                unsigned int byte;
                sscanf(&device_id_hex[i*2], "%2X", &byte);
                device_id[i] = (uint8_t)byte;
            }
            
            // Find device session
            client_session_t *target = find_session_by_device(sessions, device_id);
            
            if (target && target->handshake_ok) {
                printf("\n[SERVER] ========== TRIGGERING OTA UPDATE ==========\n");
                printf("[SERVER] Target device: ");
                for (int i = 0; i < 8; i++) printf("%02X", device_id[i]);
                printf("\n[SERVER] Firmware: %s\n", firmware_file);
                printf("[SERVER] Version: %s\n", version);
                printf("[SERVER] ===============================================\n\n");
                
                // Initiate OTA update
                ota_send_firmware_update(sock, &target->addr, sizeof(target->addr),
                                        target->device_id, &s_send_seq,
                                        target->nonce_base, target->key_tx,
                                        firmware_file, version);
            } else {
                printf("[SERVER] Device not found or not connected: ");
                for (int i = 0; i < 8; i++) printf("%02X", device_id[i]);
                printf("\n");
            }
        }
    }
    
    fclose(fp);
    
    // Delete trigger file after processing
    remove("ota_trigger.txt");
}

// Modified main loop - add this after packet processing
/*

int main(void) {
    // ... existing initialization ...
    
    uint64_t last_ota_check = now_ms();
    
    while (1) {
        // Set socket to non-blocking for periodic checks
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(sock, &rfds);
        
        struct timeval tv;
        tv.tv_sec = 1;   // Check every second
        tv.tv_usec = 0;
        
        int sel = select(sock + 1, &rfds, NULL, NULL, &tv);
        
        if (sel > 0 && FD_ISSET(sock, &rfds)) {
            // Handle incoming packets (existing code)
            int n = recvfrom(sock, buf, sizeof(buf), 0, (struct sockaddr*)&cli, &clen);
            if (n > 0) {
                // ... existing packet handling ...
            }
        }
        
        // Periodic checks
        uint64_t now = now_ms();
        if (now - last_ota_check > 5000) {  // Every 5 seconds
            last_ota_check = now;
            
            // Check for OTA triggers
            check_ota_trigger_file(sock, sessions);
            
            // Cleanup idle sessions
            cleanup_sessions(sessions);
        }
    }
    
    return 0;
}

*/

// ============================================================================
// HOW TO USE:
// ============================================================================

/*

STEP 1: Create firmware binary file
----------------------------------------
$ dd if=/dev/urandom of=/tmp/test_firmware.bin bs=1024 count=512
512+0 records in
512+0 records out
524288 bytes (524 kB) copied
(Creates a 512KB test firmware file)


STEP 2: Start the server
----------------------------------------
$ ./bin/server
[server] listening on port 12000
[server] sizeof(frame_hdr_t)=21 (should be 21)


STEP 3: Client connects
----------------------------------------
$ ./bin/client
[client] Sent ClientHello
[client] Got ServerHello
[client] Handshake COMPLETE


STEP 4: Trigger OTA update
----------------------------------------
Method A: Create trigger file manually
$ echo "0001020304050809 /tmp/test_firmware.bin v2.1.0" > ota_trigger.txt

Method B: Via command
$ cat > ota_trigger.txt << EOF
0001020304050809 /tmp/test_firmware.bin v2.1.0
EOF

Method C: Via script
$ ./trigger_ota.sh 0001020304050809 /tmp/test_firmware.bin v2.1.0


STEP 5: Server detects and processes
----------------------------------------
[SERVER] ========== TRIGGERING OTA UPDATE ==========
[SERVER] Target device: 0001020304050809
[SERVER] Firmware: /tmp/test_firmware.bin
[SERVER] Version: v2.1.0
[SERVER] ===============================================

[OTA] Loaded firmware: /tmp/test_firmware.bin (524288 bytes)
[OTA] SHA256: 7F3A8B2C9D4E1F6A5B3C7D8E9F2A4B6C1D7E8F3A9B5C2D6E4F1A7B8C3D9E5F2A
[OTA] Total chunks: 128 (chunk_size=4096)
[OTA] Sending START packet...
[OTA] START sent (107 bytes)
[OTA] Sending 128 chunks...
[OTA] Progress: 10/128 chunks (7.8%)
[OTA] Progress: 20/128 chunks (15.6%)
[OTA] Progress: 30/128 chunks (23.4%)
...
[OTA] All 128 chunks sent
[OTA] Sending END packet...
[OTA] END sent
[OTA] Firmware update transmission complete!


STEP 6: Client receives and processes
----------------------------------------
[client] Received OTA_START
[OTA] Started: size=524288 bytes, 128 chunks, version=v2.1.0
[client] Received OTA_CHUNK 0
[client] Received OTA_CHUNK 1
...
[client] Received OTA_END
[OTA] Firmware verification passed ✅
[OTA] Applying firmware update...
[Device reboots]

*/

// ============================================================================
// ADVANCED TRIGGERS:
// ============================================================================

/*

TRIGGER FILE FORMATS:
----------------------------------------

1. Single device update:
0001020304050809 /firmware/sensor_v2.1.0.bin v2.1.0

2. Multiple devices (one per line):
0001020304050809 /firmware/sensor_v2.1.0.bin v2.1.0
AA01020304050809 /firmware/sensor_v2.1.0.bin v2.1.0
BB01020304050809 /firmware/sensor_v2.1.0.bin v2.1.0

3. Different firmware per device:
0001020304050809 /firmware/sensor_temp_v2.bin v2.1.0
AA01020304050809 /firmware/sensor_humid_v3.bin v3.0.0


AUTOMATION EXAMPLES:
----------------------------------------

1. Cron job (update at 2 AM daily):
0 2 * * * echo "0001020304050809 /firmware/latest.bin v2.1.0" > /opt/server/ota_trigger.txt

2. REST API endpoint:
POST /api/ota/trigger
{
  "device_id": "0001020304050809",
  "firmware": "/firmware/v2.1.0.bin",
  "version": "v2.1.0"
}
→ Creates ota_trigger.txt

3. Database-driven:
SELECT device_id, firmware_path, target_version 
FROM devices 
WHERE current_version < target_version
→ Write to ota_trigger.txt

4. Message queue (MQTT/RabbitMQ):
Subscribe to topic: "ota/trigger"
Message: {"device_id": "...", "firmware": "...", "version": "..."}
→ Write to ota_trigger.txt

*/

// ============================================================================
// SHELL SCRIPT HELPER: trigger_ota.sh
// ============================================================================

/*
#!/bin/bash
# trigger_ota.sh - Helper script to trigger OTA updates

if [ $# -ne 3 ]; then
    echo "Usage: $0 <device_id> <firmware_file> <version>"
    echo "Example: $0 0001020304050809 /firmware/sensor_v2.bin v2.1.0"
    exit 1
fi

DEVICE_ID=$1
FIRMWARE=$2
VERSION=$3

# Validate device_id format (16 hex chars)
if ! [[ $DEVICE_ID =~ ^[0-9A-Fa-f]{16}$ ]]; then
    echo "Error: device_id must be 16 hex characters"
    exit 1
fi

# Validate firmware file exists
if [ ! -f "$FIRMWARE" ]; then
    echo "Error: Firmware file not found: $FIRMWARE"
    exit 1
fi

# Create trigger file
echo "$DEVICE_ID $FIRMWARE $VERSION" > ota_trigger.txt

echo "OTA update triggered:"
echo "  Device: $DEVICE_ID"
echo "  Firmware: $FIRMWARE"
echo "  Version: $VERSION"
echo ""
echo "Server will process this on next check cycle (within 5 seconds)"

*/
