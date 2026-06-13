#include "compress.h"
#include <string.h>
#include <zlib.h>

#define MIN_COMPRESS_SIZE 128  // Don't compress if smaller than this

int compress_data(const uint8_t *in, size_t in_len,
                  uint8_t *out, size_t out_capacity,
                  compress_method_t method) {
    if (method == COMPRESS_NONE) {
        if (out_capacity < in_len) return -1;
        memcpy(out, in, in_len);
        return in_len;
    }
    
    if (method == COMPRESS_ZLIB) {
        uLongf compressed_len = out_capacity;
        int result = compress2(out, &compressed_len, in, in_len, Z_DEFAULT_COMPRESSION);
        if (result != Z_OK) return -1;
        return (int)compressed_len;
    }
    
    // LZ4 would go here if linked
    return -1;
}

int decompress_data(const uint8_t *in, size_t in_len,
                    uint8_t *out, size_t out_capacity,
                    compress_method_t method) {
    if (method == COMPRESS_NONE) {
        if (out_capacity < in_len) return -1;
        memcpy(out, in, in_len);
        return in_len;
    }
    
    if (method == COMPRESS_ZLIB) {
        uLongf decompressed_len = out_capacity;
        int result = uncompress(out, &decompressed_len, in, in_len);
        if (result != Z_OK) return -1;
        return (int)decompressed_len;
    }
    
    return -1;
}

size_t compress_max_size(size_t input_size, compress_method_t method) {
    if (method == COMPRESS_NONE) {
        return input_size;
    }
    
    if (method == COMPRESS_ZLIB) {
        return compressBound(input_size);
    }
    
    // Conservative estimate for unknown methods
    return input_size + (input_size / 10) + 64;
}

int should_compress(size_t data_size, compress_method_t method) {
    if (method == COMPRESS_NONE) return 0;
    
    // Don't compress small data (overhead not worth it)
    if (data_size < MIN_COMPRESS_SIZE) return 0;
    
    // Compress larger payloads
    return 1;
}
