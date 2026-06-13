#ifndef CBOR_HELPER_H
#define CBOR_HELPER_H

#include <stdint.h>
#include <stddef.h>

// Simple CBOR encoder for IoT telemetry and commands
// Supports: integers, floats, strings, maps, arrays

typedef struct {
    uint8_t *buf;
    size_t capacity;
    size_t pos;
} cbor_encoder_t;

// Initialize encoder with buffer
void cbor_init(cbor_encoder_t *enc, uint8_t *buf, size_t capacity);

// Start/end map (call start, encode N key-value pairs, then end is automatic)
int cbor_encode_map_start(cbor_encoder_t *enc, size_t num_pairs);

// Start/end array
int cbor_encode_array_start(cbor_encoder_t *enc, size_t num_items);

// Encode values
int cbor_encode_int(cbor_encoder_t *enc, int64_t value);
int cbor_encode_uint(cbor_encoder_t *enc, uint64_t value);
int cbor_encode_float(cbor_encoder_t *enc, float value);
int cbor_encode_double(cbor_encoder_t *enc, double value);
int cbor_encode_string(cbor_encoder_t *enc, const char *str);
int cbor_encode_bytes(cbor_encoder_t *enc, const uint8_t *data, size_t len);
int cbor_encode_bool(cbor_encoder_t *enc, int value);
int cbor_encode_null(cbor_encoder_t *enc);

// Get encoded size
size_t cbor_get_size(cbor_encoder_t *enc);

// Simple decoder
typedef struct {
    const uint8_t *buf;
    size_t len;
    size_t pos;
} cbor_decoder_t;

typedef enum {
    CBOR_TYPE_UINT = 0,
    CBOR_TYPE_INT,
    CBOR_TYPE_BYTES,
    CBOR_TYPE_STRING,
    CBOR_TYPE_ARRAY,
    CBOR_TYPE_MAP,
    CBOR_TYPE_FLOAT,
    CBOR_TYPE_BOOL,
    CBOR_TYPE_NULL,
    CBOR_TYPE_ERROR
} cbor_type_t;

typedef struct {
    cbor_type_t type;
    union {
        uint64_t u64;
        int64_t i64;
        float f32;
        double f64;
        struct {
            const uint8_t *data;
            size_t len;
        } bytes;
        struct {
            const char *str;
            size_t len;
        } string;
        size_t count;  // for map/array
        int boolean;
    } value;
} cbor_item_t;

void cbor_decoder_init(cbor_decoder_t *dec, const uint8_t *buf, size_t len);
int cbor_decode_next(cbor_decoder_t *dec, cbor_item_t *item);

#endif // CBOR_HELPER_H
