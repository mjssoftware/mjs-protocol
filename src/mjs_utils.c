/**
 * MJS Protocol - Utility Functions
 * Common helper functions for the protocol
 */

#include "mjs_utils.h"
#include <stdio.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <sys/time.h>
#endif

/**
 * Get current timestamp in milliseconds
 */
uint64_t mjs_get_timestamp_ms(void) {
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000 + (uint64_t)tv.tv_usec / 1000;
#endif
}

/**
 * Get current timestamp in microseconds (for high precision)
 */
uint64_t mjs_get_timestamp_us(void) {
#ifdef _WIN32
    LARGE_INTEGER frequency, counter;
    QueryPerformanceFrequency(&frequency);
    QueryPerformanceCounter(&counter);
    return (counter.QuadPart * 1000000) / frequency.QuadPart;
#else
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000000 + (uint64_t)tv.tv_usec;
#endif
}

/**
 * Sleep for specified milliseconds
 */
void mjs_sleep_ms(uint32_t ms) {
#ifdef _WIN32
    Sleep(ms);
#else
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000;
    nanosleep(&ts, NULL);
#endif
}

/**
 * Convert hex string to bytes
 */
bool mjs_hex_to_bytes(const char *hex_str, uint8_t *bytes, size_t max_len) {
    size_t hex_len = strlen(hex_str);
    size_t i;
    
    if (hex_len % 2 != 0) return false;
    if (hex_len / 2 > max_len) return false;
    
    for (i = 0; i < hex_len; i += 2) {
        char hex_byte[3] = {hex_str[i], hex_str[i+1], 0};
        bytes[i/2] = (uint8_t)strtol(hex_byte, NULL, 16);
    }
    
    return true;
}

/**
 * Convert bytes to hex string
 */
void mjs_bytes_to_hex(const uint8_t *bytes, size_t len, char *hex_str, size_t max_len) {
    size_t i;
    char *ptr = hex_str;
    
    if (max_len < (len * 2 + 1)) {
        len = (max_len - 1) / 2;
    }
    
    for (i = 0; i < len; i++) {
        ptr += sprintf(ptr, "%02X", bytes[i]);
    }
    *ptr = '\0';
}

/**
 * Safe memory copy with bounds checking
 */
void* mjs_memcpy_safe(void *dest, size_t dest_size, const void *src, size_t src_size) {
    size_t copy_size = (src_size < dest_size) ? src_size : dest_size;
    return memcpy(dest, src, copy_size);
}

/**
 * XOR two buffers
 */
void mjs_xor_buffers(uint8_t *dest, const uint8_t *src, size_t len) {
    size_t i;
    for (i = 0; i < len; i++) {
        dest[i] ^= src[i];
    }
}

/**
 * Print memory dump for debugging
 */
void mjs_hex_dump(const uint8_t *data, size_t len, const char *title) {
    size_t i;
    
    if (title) {
        printf("\n=== %s ===\n", title);
    }
    
    for (i = 0; i < len; i++) {
        if (i % 16 == 0) {
            if (i > 0) printf("\n");
            printf("%04zx: ", i);
        }
        printf("%02X ", data[i]);
    }
    printf("\n\n");
}