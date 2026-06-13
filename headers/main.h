#ifndef MAIN_H
#define MAIN_H

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <sodium.h>

// Platform detection
#ifdef _WIN32
    #include <winsock2.h>
    #include <ws2tcpip.h>
    #include <windows.h>
    #pragma comment(lib, "ws2_32.lib")
    #define close closesocket
    typedef int socklen_t;
#else
    #include <unistd.h>
    #include <sys/time.h>
    #include <arpa/inet.h>
    #include <pthread.h>
    #include <sys/select.h>
    #include <sys/socket.h>
    #include <netinet/in.h>
    #include <netdb.h>
#endif

#pragma pack(push,1)
typedef struct {
    uint8_t magic[4];
    uint8_t version;
    uint8_t type;
    uint8_t flags;
    uint16_t length;
    uint8_t device_id[8];
    uint32_t seq;
} frame_hdr_t;
#pragma pack(pop)

#define IV_LEN 12
#define TAG_LEN 16
#define MAX_FRAME 2048

enum {
    TYPE_CLIENTHELLO   = 0x10,
    TYPE_SERVERHELLO   = 0x11,
    TYPE_CLIENTFINISH  = 0x12,
    TYPE_SERVERACK     = 0x13,
    TYPE_TELEMETRY     = 0x20,
    TYPE_COMMAND       = 0x30,
    TYPE_COMMAND_RESP  = 0x31,
    TYPE_OTA_START     = 0x50,
    TYPE_OTA_CHUNK     = 0x51,
    TYPE_OTA_END       = 0x52,
    TYPE_OTA_ACK       = 0x53,
    TYPE_FRAGMENT      = 0x60,
    TYPE_SACK          = 0x40
};

// Command types
enum {
    CMD_REBOOT         = 0x01,
    CMD_SET_PARAM      = 0x02,
    CMD_GET_PARAM      = 0x03,
    CMD_GET_STATUS     = 0x04,
    CMD_DIAGNOSTICS    = 0x05
};

// Flags
#define FLAG_COMPRESS      0x01
#define FLAG_FRAGMENT      0x02
#define FLAG_PRIORITY_HIGH 0x04

#endif // MAIN_H