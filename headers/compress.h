#ifndef COMPRESS_H
#define COMPRESS_H

#include <stdint.h>
#include <stddef.h>

// Compression methods
typedef enum {
    COMPRESS_NONE = 0,
    COMPRESS_ZLIB = 1,
    COMPRESS_LZ4 = 2
} compress_method_t;

// Compress data (returns compressed size or -1 on error)
// out_capacity should be at least compress_max_size(in_len)
int compress_data(const uint8_t *in, size_t in_len,
                  uint8_t *out, size_t out_capacity,
                  compress_method_t method);

// Decompress data (returns decompressed size or -1 on error)
int decompress_data(const uint8_t *in, size_t in_len,
                    uint8_t *out, size_t out_capacity,
                    compress_method_t method);

// Get maximum compressed size for allocation
size_t compress_max_size(size_t input_size, compress_method_t method);

// Check if compression would be beneficial
// Returns 1 if should compress, 0 if not worth it
int should_compress(size_t data_size, compress_method_t method);

#endif // COMPRESS_H
