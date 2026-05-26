#ifndef MJS_CHECKSUM_H
#define MJS_CHECKSUM_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Calculate CRC-16-CCITT checksum
 * @param data Pointer to data buffer
 * @param len Length of data in bytes
 * @return 16-bit CRC value
 */
uint16_t mjs_crc16(const uint8_t *data, size_t len);

/**
 * Calculate CRC-16 using bitwise method (smaller code size)
 */
uint16_t mjs_crc16_bitwise(const uint8_t *data, size_t len);

/**
 * Verify CRC-16 checksum
 * @return true if checksum matches, false otherwise
 */
bool mjs_crc16_verify(const uint8_t *data, size_t len, uint16_t expected_crc);

/**
 * Update CRC with additional data (for streaming calculations)
 */
uint16_t mjs_crc16_update(uint16_t crc, const uint8_t *data, size_t len);

#ifdef __cplusplus
}
#endif

#endif // MJS_CHECKSUM_H