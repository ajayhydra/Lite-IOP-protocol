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
