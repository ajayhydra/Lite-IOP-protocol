#include "cbor_helper.h"
#include "main.h"
#include <string.h>

// CBOR major types
#define CBOR_UINT   0
#define CBOR_INT    1
#define CBOR_BYTES  2
#define CBOR_STRING 3
#define CBOR_ARRAY  4
#define CBOR_MAP    5
#define CBOR_TAG    6
#define CBOR_SIMPLE 7

void cbor_init(cbor_encoder_t *enc, uint8_t *buf, size_t capacity) {
    enc->buf = buf;
    enc->capacity = capacity;
    enc->pos = 0;
}

static int cbor_write_byte(cbor_encoder_t *enc, uint8_t byte) {
    if (enc->pos >= enc->capacity) return -1;
    enc->buf[enc->pos++] = byte;
    return 0;
}

static int cbor_write_bytes(cbor_encoder_t *enc, const uint8_t *data, size_t len) {
    if (enc->pos + len > enc->capacity) return -1;
    memcpy(enc->buf + enc->pos, data, len);
    enc->pos += len;
    return 0;
}

static int cbor_encode_type_value(cbor_encoder_t *enc, uint8_t major, uint64_t value) {
    if (value < 24) {
        return cbor_write_byte(enc, (major << 5) | value);
    } else if (value < 256) {
        if (cbor_write_byte(enc, (major << 5) | 24) < 0) return -1;
        return cbor_write_byte(enc, value);
    } else if (value < 65536) {
        if (cbor_write_byte(enc, (major << 5) | 25) < 0) return -1;
        uint16_t v16 = htons(value);
        return cbor_write_bytes(enc, (uint8_t*)&v16, 2);
    } else if (value < 4294967296ULL) {
        if (cbor_write_byte(enc, (major << 5) | 26) < 0) return -1;
        uint32_t v32 = htonl(value);
        return cbor_write_bytes(enc, (uint8_t*)&v32, 4);
    } else {
        if (cbor_write_byte(enc, (major << 5) | 27) < 0) return -1;
        uint64_t v64 = ((uint64_t)htonl(value >> 32) << 32) | htonl(value & 0xFFFFFFFF);
        return cbor_write_bytes(enc, (uint8_t*)&v64, 8);
    }
}

int cbor_encode_map_start(cbor_encoder_t *enc, size_t num_pairs) {
    return cbor_encode_type_value(enc, CBOR_MAP, num_pairs);
}

int cbor_encode_array_start(cbor_encoder_t *enc, size_t num_items) {
    return cbor_encode_type_value(enc, CBOR_ARRAY, num_items);
}

int cbor_encode_uint(cbor_encoder_t *enc, uint64_t value) {
    return cbor_encode_type_value(enc, CBOR_UINT, value);
}

int cbor_encode_int(cbor_encoder_t *enc, int64_t value) {
    if (value >= 0) {
        return cbor_encode_uint(enc, value);
    } else {
        return cbor_encode_type_value(enc, CBOR_INT, -1 - value);
    }
}

int cbor_encode_string(cbor_encoder_t *enc, const char *str) {
    size_t len = strlen(str);
    if (cbor_encode_type_value(enc, CBOR_STRING, len) < 0) return -1;
    return cbor_write_bytes(enc, (const uint8_t*)str, len);
}

int cbor_encode_bytes(cbor_encoder_t *enc, const uint8_t *data, size_t len) {
    if (cbor_encode_type_value(enc, CBOR_BYTES, len) < 0) return -1;
    return cbor_write_bytes(enc, data, len);
}

int cbor_encode_float(cbor_encoder_t *enc, float value) {
    if (cbor_write_byte(enc, (CBOR_SIMPLE << 5) | 26) < 0) return -1;
    uint32_t v;
    memcpy(&v, &value, 4);
    v = htonl(v);
    return cbor_write_bytes(enc, (uint8_t*)&v, 4);
}

int cbor_encode_double(cbor_encoder_t *enc, double value) {
    if (cbor_write_byte(enc, (CBOR_SIMPLE << 5) | 27) < 0) return -1;
    uint64_t v;
    memcpy(&v, &value, 8);
    v = ((uint64_t)htonl(v >> 32) << 32) | htonl(v & 0xFFFFFFFF);
    return cbor_write_bytes(enc, (uint8_t*)&v, 8);
}

int cbor_encode_bool(cbor_encoder_t *enc, int value) {
    return cbor_write_byte(enc, (CBOR_SIMPLE << 5) | (value ? 21 : 20));
}

int cbor_encode_null(cbor_encoder_t *enc) {
    return cbor_write_byte(enc, (CBOR_SIMPLE << 5) | 22);
}

size_t cbor_get_size(cbor_encoder_t *enc) {
    return enc->pos;
}

// Decoder functions
void cbor_decoder_init(cbor_decoder_t *dec, const uint8_t *buf, size_t len) {
    dec->buf = buf;
    dec->len = len;
    dec->pos = 0;
}

static int decode_argument(cbor_decoder_t *dec, uint8_t additional, uint64_t *value_out) {
    if (additional < 24) {
        *value_out = additional;
        return 0;
    } else if (additional == 24) {
        if (dec->pos >= dec->len) return -1;
        *value_out = dec->buf[dec->pos++];
        return 0;
    } else if (additional == 25) {
        if (dec->pos + 2 > dec->len) return -1;
        uint16_t v;
        memcpy(&v, dec->buf + dec->pos, 2);
        *value_out = ntohs(v);
        dec->pos += 2;
        return 0;
    } else if (additional == 26) {
        if (dec->pos + 4 > dec->len) return -1;
        uint32_t v;
        memcpy(&v, dec->buf + dec->pos, 4);
        *value_out = ntohl(v);
        dec->pos += 4;
        return 0;
    } else if (additional == 27) {
        if (dec->pos + 8 > dec->len) return -1;
        uint64_t v;
        memcpy(&v, dec->buf + dec->pos, 8);
        *value_out = ((uint64_t)ntohl(v >> 32) << 32) | ntohl(v & 0xFFFFFFFF);
        dec->pos += 8;
        return 0;
    }
    return -1;
}

int cbor_decode_next(cbor_decoder_t *dec, cbor_item_t *item) {
    if (dec->pos >= dec->len) {
        item->type = CBOR_TYPE_ERROR;
        return -1;
    }
    
    uint8_t initial = dec->buf[dec->pos++];
    uint8_t major = initial >> 5;
    uint8_t additional = initial & 0x1F;
    uint64_t value;
    
    if (decode_argument(dec, additional, &value) < 0) {
        item->type = CBOR_TYPE_ERROR;
        return -1;
    }
    
    switch (major) {
        case CBOR_UINT:
            item->type = CBOR_TYPE_UINT;
            item->value.u64 = value;
            break;
            
        case CBOR_INT:
            item->type = CBOR_TYPE_INT;
            item->value.i64 = -1 - (int64_t)value;
            break;
            
        case CBOR_BYTES:
            item->type = CBOR_TYPE_BYTES;
            if (dec->pos + value > dec->len) {
                item->type = CBOR_TYPE_ERROR;
                return -1;
            }
            item->value.bytes.data = dec->buf + dec->pos;
            item->value.bytes.len = value;
            dec->pos += value;
            break;
            
        case CBOR_STRING:
            item->type = CBOR_TYPE_STRING;
            if (dec->pos + value > dec->len) {
                item->type = CBOR_TYPE_ERROR;
                return -1;
            }
            item->value.string.str = (const char*)(dec->buf + dec->pos);
            item->value.string.len = value;
            dec->pos += value;
            break;
            
        case CBOR_ARRAY:
            item->type = CBOR_TYPE_ARRAY;
            item->value.count = value;
            break;
            
        case CBOR_MAP:
            item->type = CBOR_TYPE_MAP;
            item->value.count = value;
            break;
            
        case CBOR_SIMPLE:
            if (additional == 20) {
                item->type = CBOR_TYPE_BOOL;
                item->value.boolean = 0;
            } else if (additional == 21) {
                item->type = CBOR_TYPE_BOOL;
                item->value.boolean = 1;
            } else if (additional == 22) {
                item->type = CBOR_TYPE_NULL;
            } else if (additional == 26) {
                // Float32 — decode_argument already applied ntohl, value holds raw bits
                uint32_t v = (uint32_t)value;
                float f;
                memcpy(&f, &v, 4);
                item->type = CBOR_TYPE_FLOAT;
                item->value.f32 = f;
            } else if (additional == 27) {
                // Float64 — decode_argument already applied ntohll, value holds raw bits
                double d;
                memcpy(&d, &value, 8);
                item->type = CBOR_TYPE_FLOAT;
                item->value.f64 = d;
            } else {
                item->type = CBOR_TYPE_ERROR;
                return -1;
            }
            break;
            
        default:
            item->type = CBOR_TYPE_ERROR;
            return -1;
    }
    
    return 0;
}
