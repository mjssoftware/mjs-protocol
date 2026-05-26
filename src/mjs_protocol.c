/**
 * MJS Protocol - Core Implementation
 * Satellite Communication Protocol
 * 
 * This file implements the core packet handling, validation,
 * and protocol state management for the MJS Protocol.
 */

#include "mjs_protocol.h"
#include "mjs_crypto.h"
#include "mjs_fec.h"
#include "mjs_checksum.h"
#include "mjs_utils.h"
#include <string.h>
#include <stdio.h>

// ========== Static Helper Functions ==========

/**
 * Generate next packet ID with wraparound
 */
static uint16_t next_packet_id(MjsProtocol *proto) {
    uint16_t id = proto->next_packet_id;
    proto->next_packet_id++;
    return id;
}

/**
 * Internal packet validation (without decryption)
 */
static MjsError validate_header_only(MjsPacket *packet) {
    // Check sync word
    if (packet->header.sync_word != MJS_SYNC_WORD) {
        return MJS_ERR_INVALID_SYNC;
    }
    
    // Check version
    if (packet->header.version != MJS_VERSION) {
        return MJS_ERR_VERSION_MISMATCH;
    }
    
    // Validate payload length
    if (packet->header.payload_len > MJS_MAX_PAYLOAD) {
        return MJS_ERR_PAYLOAD_TOO_LARGE;
    }
    
    return MJS_OK;
}

/**
 * Calculate and verify checksum
 */
static MjsError verify_checksum(MjsPacket *packet) {
    uint8_t buffer[MJS_HEADER_SIZE + packet->header.payload_len];
    uint16_t stored_crc;
    uint16_t computed_crc;
    
    // Build buffer for checksum calculation
    memcpy(buffer, &packet->header, MJS_HEADER_SIZE);
    memcpy(buffer + MJS_HEADER_SIZE, packet->payload, packet->header.payload_len);
    
    stored_crc = packet->header.checksum;
    computed_crc = mjs_crc16(buffer, MJS_HEADER_SIZE + packet->header.payload_len);
    
    if (stored_crc != computed_crc) {
        return MJS_ERR_CHECKSUM_FAIL;
    }
    
    return MJS_OK;
}

/**
 * Process FEC if available
 */
static MjsError process_fec(MjsPacket *packet) {
    if (packet->header.flags & MJS_FLAG_FEC) {
        if (!mjs_fec_repair(packet)) {
            return MJS_ERR_FEC_FAIL;
        }
        // Clear FEC flag after repair since parity data is removed
        packet->header.flags &= ~MJS_FLAG_FEC;
    }
    return MJS_OK;
}

/**
 * Process encryption/decryption
 */
static MjsError process_crypto(MjsPacket *packet, MjsCryptoContext *crypto, bool decrypt) {
    if (packet->header.flags & MJS_FLAG_ENCRYPTED) {
        if (decrypt) {
            return mjs_crypto_decrypt(packet->payload, packet->header.payload_len, crypto);
        } else {
            return mjs_crypto_encrypt(packet->payload, packet->header.payload_len, crypto);
        }
    }
    return MJS_OK;
}

// ========== Public API Functions ==========

/**
 * Initialize protocol instance
 */
void mjs_init(MjsProtocol *proto, MjsCryptoContext *crypto) {
    if (!proto) return;
    
    // Clear the protocol structure
    memset(proto, 0, sizeof(MjsProtocol));
    
    // Initialize crypto context if provided
    if (crypto) {
        memcpy(&proto->crypto, crypto, sizeof(MjsCryptoContext));
    } else {
        // Default crypto context (XOR only, no encryption)
        memset(&proto->crypto, 0, sizeof(MjsCryptoContext));
        proto->crypto.xor_key = 0x00;
        proto->crypto.use_aes = false;
    }
    
    // Start packet IDs from a random-ish value
    proto->next_packet_id = (uint16_t)(mjs_get_timestamp_ms() & 0xFFFF);
    
    // Initialize FEC module
    mjs_fec_init();
    
    // Initialize crypto module
    mjs_crypto_init(&proto->crypto);
}

/**
 * Create a packet from data
 */
MjsError mjs_packet_create(MjsPacket *packet,
                           uint16_t packet_id,
                           const uint8_t *payload,
                           uint8_t payload_len,
                           uint8_t flags,
                           MjsCryptoContext *crypto) {
    
    if (!packet || !payload) {
        return MJS_ERR_PAYLOAD_TOO_LARGE;
    }
    
    if (payload_len > MJS_MAX_PAYLOAD) {
        return MJS_ERR_PAYLOAD_TOO_LARGE;
    }
    
    // Clear packet
    memset(packet, 0, sizeof(MjsPacket));
    
    // Build header
    packet->header.sync_word = MJS_SYNC_WORD;
    packet->header.version = MJS_VERSION;
    packet->header.packet_id = packet_id;
    packet->header.flags = flags;
    packet->header.payload_len = payload_len;
    
    // Copy payload
    memcpy(packet->payload, payload, payload_len);
    
    // Apply encryption if requested (before checksum)
    if (flags & MJS_FLAG_ENCRYPTED) {
        MjsError err = mjs_crypto_encrypt(packet->payload, payload_len, crypto);
        if (err != MJS_OK) {
            return err;
        }
    }
    
    // Apply FEC if requested (adds parity data after payload)
    if (flags & MJS_FLAG_FEC) {
        // FEC will modify payload_len and add parity bytes
        mjs_fec_encode(packet);
    }
    
    // Calculate checksum (after encryption and FEC)
    uint8_t buffer[MJS_HEADER_SIZE + packet->header.payload_len];
    memcpy(buffer, &packet->header, MJS_HEADER_SIZE);
    memcpy(buffer + MJS_HEADER_SIZE, packet->payload, packet->header.payload_len);
    packet->header.checksum = mjs_crc16(buffer, MJS_HEADER_SIZE + packet->header.payload_len);
    
    return MJS_OK;
}

/**
 * Validate and decrypt packet
 */
MjsError mjs_packet_validate(MjsPacket *packet, MjsCryptoContext *crypto) {
    MjsError err;
    
    if (!packet) {
        return MJS_ERR_INVALID_SYNC;
    }
    
    // Step 1: Basic header validation
    err = validate_header_only(packet);
    if (err != MJS_OK) {
        return err;
    }
    
    // Step 2: Verify checksum
    err = verify_checksum(packet);
    if (err != MJS_OK) {
        // Try FEC repair if checksum fails
        err = process_fec(packet);
        if (err != MJS_OK) {
            return MJS_ERR_CHECKSUM_FAIL;
        }
        // Re-verify checksum after repair
        err = verify_checksum(packet);
        if (err != MJS_OK) {
            return MJS_ERR_CHECKSUM_FAIL;
        }
    }
    
    // Step 3: Decrypt if needed
    err = process_crypto(packet, crypto, true);
    if (err != MJS_OK) {
        return err;
    }
    
    return MJS_OK;
}

/**
 * Send a packet through the protocol
 */
MjsError mjs_send(MjsProtocol *proto, 
                  const uint8_t *payload, 
                  uint8_t payload_len,
                  uint8_t flags) {
    
    MjsPacket packet;
    MjsError err;
    uint16_t packet_id;
    
    if (!proto || !payload) {
        return MJS_ERR_PAYLOAD_TOO_LARGE;
    }
    
    // Generate next packet ID
    packet_id = next_packet_id(proto);
    
    // Create packet
    err = mjs_packet_create(&packet, packet_id, payload, payload_len, 
                           flags, &proto->crypto);
    if (err != MJS_OK) {
        return err;
    }
    
    // Debug output
    if (MJS_DEBUG_ENABLED) {
        printf("[MJS] Sending packet ID: %u, Size: %u bytes\n", 
               packet_id, MJS_HEADER_SIZE + packet.header.payload_len);
    }
    
    // Here we would transmit over the actual transport
    // For now, we'll just call the callback if set
    if (proto->callback) {
        proto->callback(&packet, proto->callback_data);
    }
    
    return MJS_OK;
}

/**
 * Receive and validate a packet
 */
MjsError mjs_receive(MjsProtocol *proto, 
                     MjsPacket *packet,
                     MjsCryptoContext *crypto) {
    
    MjsError err;
    
    if (!proto || !packet) {
        return MJS_ERR_INVALID_SYNC;
    }
    
    // Use provided crypto or protocol's crypto
    MjsCryptoContext *ctx = crypto ? crypto : &proto->crypto;
    
    // Validate the packet
    err = mjs_packet_validate(packet, ctx);
    if (err != MJS_OK) {
        if (MJS_DEBUG_ENABLED) {
            printf("[MJS] Packet validation failed: %d\n", err);
        }
        return err;
    }
    
    // Debug output
    if (MJS_DEBUG_ENABLED) {
        printf("[MJS] Received packet ID: %u, Size: %u bytes\n",
               packet->header.packet_id, 
               MJS_HEADER_SIZE + packet->header.payload_len);
    }
    
    // Call callback if set
    if (proto->callback) {
        proto->callback(packet, proto->callback_data);
    }
    
    return MJS_OK;
}

/**
 * Set callback for received packets
 */
void mjs_set_callback(MjsProtocol *proto, 
                      mjs_packet_callback_t callback, 
                      void *user_data) {
    if (proto) {
        proto->callback = callback;
        proto->callback_data = user_data;
    }
}

/**
 * Print packet debug info
 */
void mjs_packet_print(MjsPacket *packet) {
    if (!packet) return;
    
    printf("\n╔══════════════════════════════════════════════════╗\n");
    printf("║           MJS Protocol Packet Dump               ║\n");
    printf("╠══════════════════════════════════════════════════╣\n");
    printf("║ Sync Word:    0x%02X                            ║\n", packet->header.sync_word);
    printf("║ Version:      0x%02X                            ║\n", packet->header.version);
    printf("║ Packet ID:    %u                               ║\n", packet->header.packet_id);
    printf("║ Flags:        0x%02X [", packet->header.flags);
    
    if (packet->header.flags & MJS_FLAG_ENCRYPTED) printf(" ENC");
    if (packet->header.flags & MJS_FLAG_PRIORITY) printf(" PRI");
    if (packet->header.flags & MJS_FLAG_FEC) printf(" FEC");
    if (packet->header.flags & MJS_FLAG_RETRANSMIT) printf(" RETX");
    if (packet->header.flags & MJS_FLAG_ACK_REQUEST) printf(" ACK");
    printf(" ]\n");
    
    printf("║ Payload Len:  %u bytes                        ║\n", packet->header.payload_len);
    printf("║ Checksum:     0x%04X                         ║\n", packet->header.checksum);
    printf("╠══════════════════════════════════════════════════╣\n");
    printf("║ Payload Data (first 32 bytes):                   ║\n");
    printf("║ ");
    
    int i;
    for (i = 0; i < packet->header.payload_len && i < 32; i++) {
        printf("%02X ", packet->payload[i]);
        if ((i + 1) % 16 == 0 && i < 31) {
            printf("\n║ ");
        }
    }
    
    if (packet->header.payload_len > 32) {
        printf("...");
    }
    
    printf("\n╚══════════════════════════════════════════════════╝\n");
}