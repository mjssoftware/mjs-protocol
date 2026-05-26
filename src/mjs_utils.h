#ifndef MJS_UTILS_H
#define MJS_UTILS_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

// Timestamp functions
uint64_t mjs_get_timestamp_ms(void);
uint64_t mjs_get_timestamp_us(void);
void mjs_sleep_ms(uint32_t ms);

// Hex conversion
bool mjs_hex_to_bytes(const char *hex_str, uint8_t *bytes, size_t max_len);
void mjs_bytes_to_hex(const uint8_t *bytes, size_t len, char *hex_str, size_t max_len);

// Memory utilities
void* mjs_memcpy_safe(void *dest, size_t dest_size, const void *src, size_t src_size);
void mjs_xor_buffers(uint8_t *dest, const uint8_t *src, size_t len);

// Debug
void mjs_hex_dump(const uint8_t *data, size_t len, const char *title);

#ifdef __cplusplus
}
#endif

#endif // MJS_UTILS_H