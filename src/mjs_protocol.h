#ifndef MJS_PROTOCOL_H
#define MJS_PROTOCOL_H

#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * MJS Protocol - Satellite Communication Protocol
 * Version: 1.0
 * 
 * Designed for low-earth orbit satellite communication with:
 * - Lightweight header (8 bytes)
 * - Connectionless transmission
 * - Built-in encryption (AES-128 / XOR)
 * - Forward Error Correction support
 * - CRC-16 error detection
 */

// Protocol constants
#define MJS_SYNC_WORD         0xAA
#define MJS_VERSION           0x01
#define MJS_MAX_PAYLOAD       256
#define MJS_STD_PAYLOAD       188
#define MJS_HEADER_SIZE       8

// Flag bits
#define MJS_FLAG_ENCRYPTED    (1 << 0)
#define MJS_FLAG_PRIORITY     (1 << 1)
#define MJS_FLAG_FEC          (1 << 2)
#define MJS_FLAG_RETRANSMIT   (1 << 3)
#define MJS_FLAG_ACK_REQUEST  (1 << 4)

// Error codes
typedef enum {
    MJS_OK = 0,
    MJS_ERR_INVALID_SYNC,
    MJS_ERR_VERSION_MISMATCH,
    MJS_ERR_CHECKSUM_FAIL,
    MJS_ERR_PAYLOAD_TOO_LARGE,
    MJS_ERR_ENCRYPT_FAIL,
    MJS_ERR_DECRYPT_FAIL,
    MJS_ERR_FEC_FAIL,
    MJS_ERR_TRANSPORT_FAIL
} MjsError;

// Protocol header (packed)
#pragma pack(push, 1)
typedef struct {
    uint8_t  sync_word;      // 0xAA
    uint8_t  version;        // Protocol version
    uint16_t packet_id;      // Sequence number
    uint8_t  flags;          // Control flags
    uint8_t  payload_len;    // Payload length
    uint16_t checksum;       // CRC-16
} MjsHeader;
#pragma pack(pop)

// Complete packet
typedef struct {
    MjsHeader header;
    uint8_t   payload[MJS_MAX_PAYLOAD];
} MjsPacket;

// Crypto context
typedef struct {
    uint8_t aes_key[16];     // AES-128 key
    uint8_t xor_key;         // XOR key (fallback)
    bool    use_aes;         // Use AES if available
} MjsCryptoContext;

// Callback for packet events
typedef void (*mjs_packet_callback_t)(MjsPacket *packet, void *user_data);

// Protocol instance
typedef struct {
    MjsCryptoContext crypto;
    uint16_t next_packet_id;
    mjs_packet_callback_t callback;
    void *callback_data;
} MjsProtocol;

// ========== Core Protocol Functions ==========

/**
 * Initialize protocol instance
 */
void mjs_init(MjsProtocol *proto, MjsCryptoContext *crypto);

/**
 * Create and send a packet
 */
MjsError mjs_send(MjsProtocol *proto, 
                  const uint8_t *payload, 
                  uint8_t payload_len,
                  uint8_t flags);

/**
 * Receive and validate a packet
 */
MjsError mjs_receive(MjsProtocol *proto, 
                     MjsPacket *packet,
                     MjsCryptoContext *crypto);

/**
 * Set callback for received packets
 */
void mjs_set_callback(MjsProtocol *proto, 
                      mjs_packet_callback_t callback, 
                      void *user_data);

// ========== Packet Manipulation ==========

/**
 * Create packet from data
 */
MjsError mjs_packet_create(MjsPacket *packet,
                           uint16_t packet_id,
                           const uint8_t *payload,
                           uint8_t payload_len,
                           uint8_t flags,
                           MjsCryptoContext *crypto);

/**
 * Validate and decrypt packet
 */
MjsError mjs_packet_validate(MjsPacket *packet,
                             MjsCryptoContext *crypto);

/**
 * Calculate CRC-16 checksum
 */
uint16_t mjs_crc16(const uint8_t *data, size_t len);

/**
 * Print packet debug info
 */
void mjs_packet_print(MjsPacket *packet);

#ifdef __cplusplus
}
#endif

#endif // MJS_PROTOCOL_H