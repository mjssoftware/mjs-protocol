/**
 * MJS Protocol - Unit Tests with Crypto
 */

#include "mjs_protocol.h"
#include "mjs_crypto.h"
#include "mjs_utils.h"
#include <stdio.h>
#include <string.h>

static int tests_passed = 0;
static int tests_failed = 0;

#define TEST_ASSERT(condition, message) \
    do { \
        if (condition) { \
            printf("  ✓ %s\n", message); \
            tests_passed++; \
        } else { \
            printf("  ✗ %s\n", message); \
            tests_failed++; \
        } \
    } while(0)

void test_xor_encryption(void) {
    printf("\n--- Testing XOR Encryption ---\n");
    
    MjsCryptoContext crypto;
    uint8_t plaintext[] = "Secret Satellite Data";
    uint8_t encrypted[64];
    uint8_t decrypted[64];
    size_t len = strlen((char*)plaintext);
    
    // Initialize crypto
    memset(&crypto, 0, sizeof(crypto));
    crypto.xor_key = 0x5A;
    crypto.use_aes = false;
    mjs_crypto_init(&crypto);
    
    // Copy and encrypt
    memcpy(encrypted, plaintext, len);
    MjsError err = mjs_crypto_encrypt(encrypted, len, &crypto);
    TEST_ASSERT(err == MJS_OK, "XOR encryption succeeded");
    TEST_ASSERT(memcmp(encrypted, plaintext, len) != 0, "Encrypted data differs from plaintext");
    
    // Decrypt
    memcpy(decrypted, encrypted, len);
    err = mjs_crypto_decrypt(decrypted, len, &crypto);
    TEST_ASSERT(err == MJS_OK, "XOR decryption succeeded");
    TEST_ASSERT(memcmp(decrypted, plaintext, len) == 0, "Decrypted data matches plaintext");
    
    printf("  Original: '%s'\n", plaintext);
    printf("  Encrypted: ");
    for (int i = 0; i < len && i < 16; i++) printf("%02X ", encrypted[i]);
    printf("\n");
    printf("  Decrypted: '%s'\n", decrypted);
}

void test_aes_encryption(void) {
    printf("\n--- Testing AES-128 Encryption ---\n");
    
    MjsCryptoContext crypto;
    uint8_t plaintext[] = "Top Secret Satellite Telemetry Data!";
    uint8_t encrypted[64];
    uint8_t decrypted[64];
    size_t len = strlen((char*)plaintext);
    
    // Pad to 16-byte boundary for AES
    size_t padded_len = ((len + 15) / 16) * 16;
    
    // Initialize crypto with AES
    memset(&crypto, 0, sizeof(crypto));
    crypto.use_aes = true;
    mjs_crypto_init(&crypto);
    
    // Set a specific key for testing
    uint8_t test_key[16] = {
        0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6,
        0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C
    };
    mjs_crypto_set_aes_key(&crypto, test_key);
    
    // Copy and encrypt
    memcpy(encrypted, plaintext, len);
    memset(encrypted + len, 0, padded_len - len);
    MjsError err = mjs_crypto_encrypt(encrypted, padded_len, &crypto);
    TEST_ASSERT(err == MJS_OK, "AES encryption succeeded");
    
    // Decrypt
    memcpy(decrypted, encrypted, padded_len);
    err = mjs_crypto_decrypt(decrypted, padded_len, &crypto);
    TEST_ASSERT(err == MJS_OK, "AES decryption succeeded");
    TEST_ASSERT(memcmp(decrypted, plaintext, len) == 0, "Decrypted data matches plaintext");
    
    printf("  Original: '%s'\n", plaintext);
    printf("  Encrypted (first 32 bytes): ");
    for (int i = 0; i < 32 && i < padded_len; i++) printf("%02X ", encrypted[i]);
    printf("\n");
    printf("  Decrypted: '%s'\n", decrypted);
}

void test_key_generation(void) {
    printf("\n--- Testing Key Generation ---\n");
    
    uint8_t key1[16];
    uint8_t key2[16];
    
    mjs_crypto_generate_key(key1, sizeof(key1));
    mjs_crypto_generate_key(key2, sizeof(key2));
    
    TEST_ASSERT(memcmp(key1, key2, sizeof(key1)) != 0, "Generated keys are different");
    
    printf("  Key 1: ");
    for (int i = 0; i < 16; i++) printf("%02X", key1[i]);
    printf("\n");
    printf("  Key 2: ");
    for (int i = 0; i < 16; i++) printf("%02X", key2[i]);
    printf("\n");
}

void test_encrypted_packet(void) {
    printf("\n--- Testing Encrypted Packet Flow ---\n");
    
    MjsProtocol proto;
    MjsCryptoContext crypto;
    MjsPacket packet;
    
    // Initialize crypto with XOR
    memset(&crypto, 0, sizeof(crypto));
    crypto.xor_key = 0x5A;
    crypto.use_aes = false;
    mjs_crypto_init(&crypto);
    
    // Initialize protocol
    mjs_init(&proto, &crypto);
    
    uint8_t payload[] = "SATELLITE_TELEMETRY: TEMP=25.3C, VOLT=12.8V, STATUS=OK";
    uint8_t payload_len = strlen((char*)payload);
    
    // Create encrypted packet
    MjsError err = mjs_packet_create(&packet, 0x1001, payload, payload_len,
                                     MJS_FLAG_ENCRYPTED, &crypto);
    TEST_ASSERT(err == MJS_OK, "Encrypted packet created");
    
    printf("\n  Before validation (encrypted payload):\n");
    printf("  First 32 bytes of payload: ");
    for (int i = 0; i < 32 && i < payload_len; i++) {
        printf("%02X ", packet.payload[i]);
    }
    printf("\n");
    
    // Validate and decrypt
    err = mjs_packet_validate(&packet, &crypto);
    TEST_ASSERT(err == MJS_OK, "Encrypted packet validated and decrypted");
    
    printf("  After validation (decrypted payload): %s\n", packet.payload);
    TEST_ASSERT(memcmp(packet.payload, payload, payload_len) == 0, 
                "Decrypted payload matches original");
}

int main(void) {
    printf("╔══════════════════════════════════════════════════╗\n");
    printf("║     MJS Protocol - Crypto Test Suite            ║\n");
    printf("╚══════════════════════════════════════════════════╝\n");
    
    test_xor_encryption();
    test_aes_encryption();
    test_key_generation();
    test_encrypted_packet();
    
    printf("\n╔══════════════════════════════════════════════════╗\n");
    printf("║ Test Results: %d passed, %d failed                ║\n", 
           tests_passed, tests_failed);
    printf("╚══════════════════════════════════════════════════╝\n");
    
    return tests_failed > 0 ? 1 : 0;
}