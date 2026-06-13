#ifndef SENML_H
#define SENML_H

// SenML (RFC 8428) CBOR encoder/decoder
// Protocol layer is completely blind to sensor types.
// Any device encodes its readings as SenML records.
// Any server decodes them without knowing the device type.

#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include "cbor_helper.h"

#define SENML_MAX_RECORDS  32
#define SENML_MAX_NAME_LEN 32
#define SENML_MAX_UNIT_LEN 16

// One measurement — device-agnostic
typedef struct {
    char     name[SENML_MAX_NAME_LEN];   // "temperature", "co2", "power", anything
    char     unit[SENML_MAX_UNIT_LEN];   // "Cel", "%RH", "ppm", "W", "lux", ""
    double   value;
    uint64_t timestamp;
    int      has_unit;
    int      has_timestamp;
} senml_record_t;

// Encode N records into a CBOR buffer.
// Returns bytes written, -1 on error.
// Format: CBOR array of maps, each map has string keys "n","u","v","t"
static inline int senml_encode(uint8_t *buf, size_t buf_size,
                                const senml_record_t *records, int count) {
    cbor_encoder_t enc;
    cbor_init(&enc, buf, buf_size);

    // outer array
    cbor_encode_array_start(&enc, count);

    for (int i = 0; i < count; i++) {
        int fields = 2;  // n + v always present
        if (records[i].has_unit)      fields++;
        if (records[i].has_timestamp) fields++;

        cbor_encode_map_start(&enc, fields);

        cbor_encode_string(&enc, "n");
        cbor_encode_string(&enc, records[i].name);

        if (records[i].has_unit) {
            cbor_encode_string(&enc, "u");
            cbor_encode_string(&enc, records[i].unit);
        }

        cbor_encode_string(&enc, "v");
        cbor_encode_float(&enc, (float)records[i].value);

        if (records[i].has_timestamp) {
            cbor_encode_string(&enc, "t");
            cbor_encode_uint(&enc, records[i].timestamp);
        }
    }

    int size = cbor_get_size(&enc);
    return (size > 0) ? size : -1;
}

// Decode CBOR SenML bytes into records array.
// Returns number of records decoded, -1 on error.
static inline int senml_decode(const uint8_t *buf, size_t len,
                                senml_record_t *records, int max_records) {
    cbor_decoder_t dec;
    cbor_decoder_init(&dec, buf, len);
    cbor_item_t item;

    // expect outer array
    if (cbor_decode_next(&dec, &item) != 0) return -1;
    if (item.type != CBOR_TYPE_ARRAY)       return -1;
    int array_len = (int)item.value.count;
    if (array_len > max_records) array_len = max_records;

    int count = 0;
    for (int i = 0; i < array_len; i++) {
        // expect map
        if (cbor_decode_next(&dec, &item) != 0) break;
        if (item.type != CBOR_TYPE_MAP) break;
        int map_len = (int)item.value.count;

        senml_record_t *r = &records[count];
        memset(r, 0, sizeof(*r));

        for (int j = 0; j < map_len; j++) {
            cbor_item_t key, val;
            if (cbor_decode_next(&dec, &key) != 0) break;
            if (cbor_decode_next(&dec, &val) != 0) break;

            if (key.type != CBOR_TYPE_STRING) continue;

            char k[8] = {0};
            int klen = (int)key.value.string.len < 7 ? (int)key.value.string.len : 7;
            memcpy(k, key.value.string.str, klen);

            if (strcmp(k, "n") == 0 && val.type == CBOR_TYPE_STRING) {
                int nlen = (int)val.value.string.len < SENML_MAX_NAME_LEN - 1
                         ? (int)val.value.string.len : SENML_MAX_NAME_LEN - 1;
                memcpy(r->name, val.value.string.str, nlen);
                r->name[nlen] = '\0';

            } else if (strcmp(k, "u") == 0 && val.type == CBOR_TYPE_STRING) {
                int ulen = (int)val.value.string.len < SENML_MAX_UNIT_LEN - 1
                         ? (int)val.value.string.len : SENML_MAX_UNIT_LEN - 1;
                memcpy(r->unit, val.value.string.str, ulen);
                r->unit[ulen] = '\0';
                r->has_unit = 1;

            } else if (strcmp(k, "v") == 0) {
                if      (val.type == CBOR_TYPE_FLOAT) r->value = (double)val.value.f32;
                else if (val.type == CBOR_TYPE_UINT)  r->value = (double)val.value.u64;
                else if (val.type == CBOR_TYPE_INT)   r->value = (double)val.value.i64;

            } else if (strcmp(k, "t") == 0) {
                if (val.type == CBOR_TYPE_UINT) {
                    r->timestamp     = val.value.u64;
                    r->has_timestamp = 1;
                }
            }
        }

        if (r->name[0] != '\0') count++;
    }

    return count;
}

// Print decoded records (for server-side logging)
static inline void senml_print(const char *device_hex,
                                const senml_record_t *records, int count) {
    printf("[telemetry] device=%s records=%d\n", device_hex, count);
    for (int i = 0; i < count; i++) {
        printf("  %-20s = %10.4f %s\n",
               records[i].name,
               records[i].value,
               records[i].has_unit ? records[i].unit : "");
    }
}

#endif // SENML_H
