# LITE-IOP Protocol

A lightweight, encrypted, session-oriented protocol that implements OSI layers 4–7 from scratch over UDP. LITE-IOP provides secure device-to-server communication with built-in support for OTA firmware updates, congestion control, and device authentication.

## Features

- **Encrypted Communication**: ChaCha20-Poly1305 AEAD encryption with session-based key derivation
- **Session Management**: Full session lifecycle with handshake and stateful tracking
- **Congestion Control**: AIMD (Additive Increase, Multiplicative Decrease) with slow start
- **Fragmentation & Reassembly**: Support for messages larger than UDP MTU
- **OTA Firmware Updates**: Signed firmware delivery with Ed25519 verification
- **Device Authentication**: PSK-based challenge-response handshake
- **Rate Limiting**: Token bucket per IP with burst protection
- **Replay Protection**: Sequence number validation with sliding window
- **CBOR Encoding**: Compact binary serialization for efficiency
- **Compression**: Optional zlib compression for payload reduction

## Quick Start

### Prerequisites

**Linux/macOS:**
```bash
sudo apt-get install libsodium-dev zlib1g-dev build-essential
```

**Windows**: Requires MSVC-compatible build environment (libsodium and zlib libraries)

### Build

```bash
cd src
make
# Outputs: ../bin/client and ../bin/server
```

### Run

**Terminal 1 - Start Server:**
```bash
./bin/server
```

**Terminal 2 - Start Client:**
```bash
./bin/client
```

### OTA Firmware Update

```bash
# Trigger an update for a device
./trigger_ota.sh <device_id_hex> <firmware.bin> <version>
```

## Architecture

LITE-IOP is organized into layers following the OSI model:

| Layer | Component | Files |
|-------|-----------|-------|
| L7 Application | Commands, OTA | `lite_iop_client.c`, `lite_iop_server.c`, `command.c`, `ota.c` |
| L6 Presentation | Encoding, Compression | `cbor_helper.c`, `compress.c` |
| L5 Session | Sessions, Handshake, Replay | `frame.c`, `hkdf.c`, `replay_window.c` |
| L4 Transport | Fragmentation, Congestion | `send_window.c`, `fragment.c` |

### Frame Format

```
Header (21 bytes, plaintext + AAD):
  [magic: 4B][version: 1B][type: 1B][flags: 1B][length: 2B][device_id: 8B][seq: 4B]

Payload (encrypted):
  [IV: 12B][ciphertext + MAC: variable]
```

### Session Handshake

```
Client                              Server
  │                                  │
  ├─── ClientHello ─────────────────>│
  │     (device_id, client_pk,       │
  │      nonce, seq_init)            │
  │                                  │
  │<───── ServerHello ───────────────┤
  │       (server_pk, nonce)         │
  │                                  │
  ├─── ClientFinish ────────────────>│
  │     (PSK verification)           │
  │                                  │
  │<───── ServerAck ────────────────┤
  │       (session established)      │
  │                                  │
```

After handshake, both sides derive the same session nonce via:
```
nonce_base = HKDF-SHA256(shared_secret, client_nonce || server_nonce)
```

Every packet's IV is `nonce_base XOR seq_be` where `seq_be` is the sequence number in big-endian.

## Configuration

Configuration is loaded in priority order (highest to lowest):

1. **CLI Flags**: `--server-ip`, `--port`, `--log-level`, etc.
2. **Environment Variables**: `LITEIOP_*` prefixed
3. **INI Files**: `server.conf` / `client.conf`
4. **Compiled Defaults**: Hard-coded defaults in code

### Device Registry Format (`devices.conf`)

```
<engine_id_hex_32chars> <master_psk_hex_64chars> <device_name>
```

Example:
```
a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20 device_001
```

Generate a PSK:
```bash
openssl rand -hex 32
```

## Security

### Implemented Protections

| ID | Issue | Status | Details |
|---|---|---|---|
| CVE-001 | Device Authentication | ✓ Fixed | PSK verification via HMAC challenge-response |
| CVE-002 | Rate Limiting | ✓ Fixed | Token bucket (100 pps, burst 50) per source IP |
| CVE-003 | Session State Injection | ✓ Fixed | Deferred state mutations until after MAC verification |
| CVE-004 | Nonce Collision | ✓ Fixed | Challenge mixed into HKDF salt |
| CVE-005 | Resource Exhaustion | ✓ Fixed | Per-IP session cap (10 sessions max) |
| CVE-006 | Firmware Verification | ✓ Fixed | Ed25519 signature verification for OTA updates |
| HIGH-002 | Buffer Overflow | ✓ Fixed | Replaced `strcpy` with bounded `snprintf` |
| HIGH-007 | Reassembly Bounds | ✓ Fixed | Bounds check on fragmentation offset |

### OTA Firmware Signing

For secure firmware delivery:

1. **Generate keys (offline, once):**
   ```bash
   ./bin/sign_firmware --gen-keys release
   # Creates: release.pk (embed in device), release.sk (keep offline)
   ```

2. **Embed public key in device initialization:**
   ```c
   ota_set_verify_pubkey(pubkey_32bytes);
   ```

3. **Sign firmware at release time:**
   ```bash
   ./bin/sign_firmware app.bin release.sk
   # Produces: app.bin.sig
   ```

4. **Place both files where OTA server reads them**

## Project Structure

```
├── bin/                    # Compiled binaries
│   ├── client             # Client executable
│   ├── server             # Server executable
│   └── example            # Example programs
├── src/                   # Source code
│   ├── lite_iop_client.c  # Client implementation
│   ├── lite_iop_server.c  # Server implementation
│   ├── frame.c            # L5 session framing
│   ├── send_window.c      # L4 congestion control
│   ├── fragment.c         # L4 fragmentation
│   ├── hkdf.c             # Key derivation
│   ├── ota.c              # OTA firmware updates
│   ├── command.c          # Application commands
│   ├── cbor_helper.c      # CBOR encoding/decoding
│   ├── compress.c         # zlib compression
│   ├── config.c           # Configuration loading
│   └── Makefile           # Build rules
├── headers/               # Header files (.h)
├── client.conf            # Client configuration
├── server.conf            # Server configuration
├── devices.conf           # Device registry
└── CLAUDE.md              # Technical documentation
```

## Usage Examples

### Basic Client Connection

```c
#include "headers/liteiop.h"

int main() {
    lite_iop_client_init("127.0.0.1", 5555);
    // Send commands to server
    lite_iop_client_send_command(...);
    lite_iop_client_close();
    return 0;
}
```

### Server Handling

The server automatically:
- Listens for client connections
- Validates device PSK
- Establishes encrypted sessions
- Routes incoming commands
- Handles OTA update requests

### Sending Data

Data is encoded in CBOR format with optional compression:
```c
// Prepare command
// Server/client automatically handles fragmentation if needed
```

## Building from Source

### Linux/macOS

```bash
# Install dependencies
sudo apt-get install libsodium-dev zlib1g-dev build-essential

# Build
cd src
make

# Clean
make clean
```

### Windows

The Makefile includes automatic linking of `ws2_32` for Windows socket support. Ensure `libsodium` and `zlib` development libraries are available.

## Documentation

- **CLAUDE.md** - Detailed technical documentation, architecture deep-dive, and security analysis
- **PROJECT.md** - Project information and requirements
- **[Security Status](#security)** - Security fixes and vulnerability tracking
- **src/Makefile** - Build configuration and dependencies

## Key Parameters

- **Max Sessions**: 1024 per server
- **Max Sessions per IP**: 10
- **Rate Limit**: 100 packets/sec per IP, burst 50
- **Max Firmware Size**: 10 MB
- **Firmware Chunk Size**: 4 KB
- **Replay Window**: 1024 sequence numbers

## License

[Specify your project license here]

## Support

For issues, questions, or contributions, please refer to the project documentation or contact the development team.

---

**Last Updated**: June 2026
