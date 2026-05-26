#ifndef MJS_CRYPTO_H
#define MJS_CRYPTO_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "mjs_protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * MJS Protocol - Cryptographic Module
 * Provides AES-128 and XOR encryption for satellite communications
 */

// Crypto context structure (defined in mjs_protocol.h)
// typedef struct {
//     uint8_t aes_key[16];
//     uint8_t xor_key;
//     bool    use_aes;
// } MjsCryptoContext;

/**
 * Initialize crypto module with keys
 */
void mjs_crypto_init(MjsCryptoContext *ctx);

/**
 * Set AES-128 key (16 bytes)
 */
void mjs_crypto_set_aes_key(MjsCryptoContext *ctx, const uint8_t *key);

/**
 * Set XOR key (1 byte, fallback encryption)
 */
void mjs_crypto_set_xor_key(MjsCryptoContext *ctx, uint8_t key);

/**
 * Encrypt payload using configured encryption method
 * @param data Payload data (encrypted in place)
 * @param len Length of payload (max 256 bytes)
 * @param ctx Crypto context with keys
 * @return MJS_OK on success
 */
MjsError mjs_crypto_encrypt(uint8_t *data, uint8_t len, MjsCryptoContext *ctx);

/**
 * Decrypt payload using configured encryption method
 * @param data Encrypted payload (decrypted in place)
 * @param len Length of payload
 * @param ctx Crypto context with keys
 * @return MJS_OK on success
 */
MjsError mjs_crypto_decrypt(uint8_t *data, uint8_t len, MjsCryptoContext *ctx);

/**
 * Generate a random AES-128 key
 * @param key Buffer to store generated key (must be at least 16 bytes)
 * @param key_len Length of key buffer (should be 16)
 */
void mjs_crypto_generate_key(uint8_t *key, size_t key_len);

#ifdef __cplusplus
}
#endif

#endif // MJS_CRYPTO_H