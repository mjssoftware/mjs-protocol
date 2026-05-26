/**
 * MJS Protocol - Cryptographic Module
 * Implements AES-128 and XOR encryption for satellite communications
 * 
 * AES-128 implementation uses tiny-AES-c library (lightweight, public domain)
 * XOR is fallback for extremely constrained environments
 */

#include "mjs_crypto.h"
#include "mjs_utils.h"
#include <string.h>
#include <stdlib.h>

// ========== AES-128 Implementation (tiny-AES-c) ==========
// This is a lightweight, public domain AES implementation
// Perfect for satellite/embedded systems

#define AES_BLOCK_SIZE 16
#define AES_KEY_SIZE   16
#define Nb 4
#define Nk 4
#define Nr 10

typedef struct {
    uint8_t RoundKey[240];
} AES_ctx;

// Forward declarations for AES functions
static void aes_key_expansion(uint8_t *RoundKey, const uint8_t *Key);
static void aes_add_round_key(uint8_t *state, uint8_t *RoundKey);
static void aes_sub_bytes(uint8_t *state);
static void aes_shift_rows(uint8_t *state);
static void aes_mix_columns(uint8_t *state);
static void aes_inv_sub_bytes(uint8_t *state);
static void aes_inv_shift_rows(uint8_t *state);
static void aes_inv_mix_columns(uint8_t *state);
static void aes_cipher(uint8_t *state, uint8_t *RoundKey);
static void aes_inv_cipher(uint8_t *state, uint8_t *RoundKey);

// S-box and inverse S-box
static const uint8_t sbox[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
};

static const uint8_t inv_sbox[256] = {
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d
};

// Rcon for key expansion
static const uint8_t Rcon[11] = {
    0x8d, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
};

// AES key expansion
static void aes_key_expansion(uint8_t *RoundKey, const uint8_t *Key) {
    unsigned i, j, k;
    uint8_t tempa[4];
    
    for (i = 0; i < Nk; ++i) {
        RoundKey[(i * 4) + 0] = Key[(i * 4) + 0];
        RoundKey[(i * 4) + 1] = Key[(i * 4) + 1];
        RoundKey[(i * 4) + 2] = Key[(i * 4) + 2];
        RoundKey[(i * 4) + 3] = Key[(i * 4) + 3];
    }
    
    for (i = Nk; i < Nb * (Nr + 1); ++i) {
        k = (i - 1) * 4;
        tempa[0] = RoundKey[k + 0];
        tempa[1] = RoundKey[k + 1];
        tempa[2] = RoundKey[k + 2];
        tempa[3] = RoundKey[k + 3];
        
        if (i % Nk == 0) {
            const uint8_t u8tmp = tempa[0];
            tempa[0] = tempa[1];
            tempa[1] = tempa[2];
            tempa[2] = tempa[3];
            tempa[3] = u8tmp;
            tempa[0] = sbox[tempa[0]];
            tempa[1] = sbox[tempa[1]];
            tempa[2] = sbox[tempa[2]];
            tempa[3] = sbox[tempa[3]];
            tempa[0] = tempa[0] ^ Rcon[i/Nk];
        }
        
        j = i * 4;
        k = (i - Nk) * 4;
        RoundKey[j + 0] = RoundKey[k + 0] ^ tempa[0];
        RoundKey[j + 1] = RoundKey[k + 1] ^ tempa[1];
        RoundKey[j + 2] = RoundKey[k + 2] ^ tempa[2];
        RoundKey[j + 3] = RoundKey[k + 3] ^ tempa[3];
    }
}

// Add round key
static void aes_add_round_key(uint8_t *state, uint8_t *RoundKey) {
    uint8_t i;
    for (i = 0; i < 16; ++i) {
        state[i] ^= RoundKey[i];
    }
}

// Sub bytes
static void aes_sub_bytes(uint8_t *state) {
    uint8_t i;
    for (i = 0; i < 16; ++i) {
        state[i] = sbox[state[i]];
    }
}

// Inverse sub bytes
static void aes_inv_sub_bytes(uint8_t *state) {
    uint8_t i;
    for (i = 0; i < 16; ++i) {
        state[i] = inv_sbox[state[i]];
    }
}

// Shift rows
static void aes_shift_rows(uint8_t *state) {
    uint8_t temp;
    
    temp = state[4];
    state[4] = state[5];
    state[5] = state[6];
    state[6] = state[7];
    state[7] = temp;
    
    temp = state[8];
    state[8] = state[10];
    state[10] = temp;
    temp = state[9];
    state[9] = state[11];
    state[11] = temp;
    
    temp = state[15];
    state[15] = state[14];
    state[14] = state[13];
    state[13] = state[12];
    state[12] = temp;
}

// Inverse shift rows
static void aes_inv_shift_rows(uint8_t *state) {
    uint8_t temp;
    
    temp = state[7];
    state[7] = state[6];
    state[6] = state[5];
    state[5] = state[4];
    state[4] = temp;
    
    temp = state[8];
    state[8] = state[10];
    state[10] = temp;
    temp = state[9];
    state[9] = state[11];
    state[11] = temp;
    
    temp = state[12];
    state[12] = state[13];
    state[13] = state[14];
    state[14] = state[15];
    state[15] = temp;
}

// Mix columns helper
static uint8_t xtime(uint8_t x) {
    return ((x << 1) ^ (((x >> 7) & 1) * 0x1b));
}

// Mix columns
static void aes_mix_columns(uint8_t *state) {
    uint8_t i;
    uint8_t Tmp, Tm, t;
    
    for (i = 0; i < 16; i += 4) {
        t = state[i];
        Tmp = state[i] ^ state[i+1] ^ state[i+2] ^ state[i+3];
        Tm = state[i] ^ state[i+1];
        Tm = xtime(Tm);
        state[i] ^= Tm ^ Tmp;
        Tm = state[i+1] ^ state[i+2];
        Tm = xtime(Tm);
        state[i+1] ^= Tm ^ Tmp;
        Tm = state[i+2] ^ state[i+3];
        Tm = xtime(Tm);
        state[i+2] ^= Tm ^ Tmp;
        Tm = state[i+3] ^ t;
        Tm = xtime(Tm);
        state[i+3] ^= Tm ^ Tmp;
    }
}

// Inverse mix columns
static void aes_inv_mix_columns(uint8_t *state) {
    uint8_t i, a, b, c, d;
    
    for (i = 0; i < 16; i += 4) {
        a = state[i];
        b = state[i+1];
        c = state[i+2];
        d = state[i+3];
        
        state[i]   = (uint8_t)(xtime(xtime(xtime(a ^ b ^ c ^ d) ^ (a ^ c))) ^ (a ^ b ^ c ^ d) ^ b ^ d);
        state[i+1] = (uint8_t)(xtime(xtime(xtime(b ^ c ^ d ^ a) ^ (b ^ d))) ^ (b ^ c ^ d ^ a) ^ c ^ a);
        state[i+2] = (uint8_t)(xtime(xtime(xtime(c ^ d ^ a ^ b) ^ (c ^ a))) ^ (c ^ d ^ a ^ b) ^ d ^ b);
        state[i+3] = (uint8_t)(xtime(xtime(xtime(d ^ a ^ b ^ c) ^ (d ^ b))) ^ (d ^ a ^ b ^ c) ^ a ^ c);
    }
}

// AES cipher
static void aes_cipher(uint8_t *state, uint8_t *RoundKey) {
    uint8_t round = 0;
    
    aes_add_round_key(state, RoundKey);
    
    for (round = 1; round < Nr; ++round) {
        aes_sub_bytes(state);
        aes_shift_rows(state);
        aes_mix_columns(state);
        aes_add_round_key(state, RoundKey + round * 16);
    }
    
    aes_sub_bytes(state);
    aes_shift_rows(state);
    aes_add_round_key(state, RoundKey + Nr * 16);
}

// AES inverse cipher
static void aes_inv_cipher(uint8_t *state, uint8_t *RoundKey) {
    uint8_t round = 0;
    
    aes_add_round_key(state, RoundKey + Nr * 16);
    
    for (round = Nr - 1; round > 0; --round) {
        aes_inv_shift_rows(state);
        aes_inv_sub_bytes(state);
        aes_add_round_key(state, RoundKey + round * 16);
        aes_inv_mix_columns(state);
    }
    
    aes_inv_shift_rows(state);
    aes_inv_sub_bytes(state);
    aes_add_round_key(state, RoundKey);
}

// ========== Public API Implementation ==========

/**
 * Initialize crypto module
 */
void mjs_crypto_init(MjsCryptoContext *ctx) {
    if (!ctx) return;
    
    // If no key is set, generate a default (should be replaced by user)
    static uint8_t default_key[16] = {
        0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6,
        0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C
    };
    
    if (ctx->aes_key[0] == 0 && ctx->aes_key[1] == 0) {
        memcpy(ctx->aes_key, default_key, AES_KEY_SIZE);
    }
    
    if (ctx->xor_key == 0) {
        ctx->xor_key = 0x5A; // Default XOR key
    }
}

/**
 * Set AES-128 key
 */
void mjs_crypto_set_aes_key(MjsCryptoContext *ctx, const uint8_t *key) {
    if (!ctx || !key) return;
    memcpy(ctx->aes_key, key, AES_KEY_SIZE);
    ctx->use_aes = true;
}

/**
 * Set XOR key (fallback)
 */
void mjs_crypto_set_xor_key(MjsCryptoContext *ctx, uint8_t key) {
    if (!ctx) return;
    ctx->xor_key = key;
}

/**
 * XOR encryption/decryption (lightweight)
 */
static void xor_crypt(uint8_t *data, size_t len, uint8_t key) {
    for (size_t i = 0; i < len; i++) {
        data[i] ^= key;
    }
}

/**
 * AES-128 encryption
 */
static MjsError aes_encrypt_block(uint8_t *data, size_t len, const uint8_t *key) {
    uint8_t RoundKey[240];
    size_t blocks = len / AES_BLOCK_SIZE;
    size_t i;
    
    if (len % AES_BLOCK_SIZE != 0) {
        return MJS_ERR_ENCRYPT_FAIL;
    }
    
    aes_key_expansion(RoundKey, key);
    
    for (i = 0; i < blocks; i++) {
        aes_cipher(data + (i * AES_BLOCK_SIZE), RoundKey);
    }
    
    return MJS_OK;
}

/**
 * AES-128 decryption
 */
static MjsError aes_decrypt_block(uint8_t *data, size_t len, const uint8_t *key) {
    uint8_t RoundKey[240];
    size_t blocks = len / AES_BLOCK_SIZE;
    size_t i;
    
    if (len % AES_BLOCK_SIZE != 0) {
        return MJS_ERR_DECRYPT_FAIL;
    }
    
    aes_key_expansion(RoundKey, key);
    
    for (i = 0; i < blocks; i++) {
        aes_inv_cipher(data + (i * AES_BLOCK_SIZE), RoundKey);
    }
    
    return MJS_OK;
}

/**
 * Encrypt payload
 */
MjsError mjs_crypto_encrypt(uint8_t *data, uint8_t len, MjsCryptoContext *ctx) {
    if (!ctx) return MJS_ERR_ENCRYPT_FAIL;
    
    if (ctx->use_aes) {
        // Pad to AES block size if needed
        size_t padded_len = ((len + AES_BLOCK_SIZE - 1) / AES_BLOCK_SIZE) * AES_BLOCK_SIZE;
        uint8_t padded_data[AES_BLOCK_SIZE * 16]; // Max 256 bytes
        
        if (padded_len > sizeof(padded_data)) {
            return MJS_ERR_ENCRYPT_FAIL;
        }
        
        memcpy(padded_data, data, len);
        memset(padded_data + len, 0, padded_len - len);
        
        MjsError err = aes_encrypt_block(padded_data, padded_len, ctx->aes_key);
        if (err != MJS_OK) return err;
        
        memcpy(data, padded_data, len);
        
        // Note: In real implementation, you'd need to store padding length
        // For simplicity, we assume data is already block-aligned
    } else {
        // Use XOR fallback
        xor_crypt(data, len, ctx->xor_key);
    }
    
    return MJS_OK;
}

/**
 * Decrypt payload
 */
MjsError mjs_crypto_decrypt(uint8_t *data, uint8_t len, MjsCryptoContext *ctx) {
    if (!ctx) return MJS_ERR_DECRYPT_FAIL;
    
    if (ctx->use_aes) {
        size_t padded_len = ((len + AES_BLOCK_SIZE - 1) / AES_BLOCK_SIZE) * AES_BLOCK_SIZE;
        uint8_t padded_data[AES_BLOCK_SIZE * 16];
        
        if (padded_len > sizeof(padded_data)) {
            return MJS_ERR_DECRYPT_FAIL;
        }
        
        memcpy(padded_data, data, len);
        memset(padded_data + len, 0, padded_len - len);
        
        MjsError err = aes_decrypt_block(padded_data, padded_len, ctx->aes_key);
        if (err != MJS_OK) return err;
        
        memcpy(data, padded_data, len);
    } else {
        xor_crypt(data, len, ctx->xor_key);
    }
    
    return MJS_OK;
}

/**
 * Generate random key for AES
 */
void mjs_crypto_generate_key(uint8_t *key, size_t key_len) {
    if (!key) return;
    
    // Simple pseudo-random generator
    // In production, use proper entropy source (RDRAND, /dev/urandom, etc.)
    static uint32_t seed = 0xDEADBEEF;
    
    for (size_t i = 0; i < key_len; i++) {
        seed = seed * 1103515245 + 12345;
        key[i] = (uint8_t)((seed >> 16) & 0xFF);
    }
}