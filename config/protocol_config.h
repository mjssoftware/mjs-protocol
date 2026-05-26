#ifndef MJS_PROTOCOL_CONFIG_H
#define MJS_PROTOCOL_CONFIG_H

/**
 * MJS Protocol Configuration
 * Adjust these values based on your satellite system requirements
 */

// Protocol version
#define MJS_PROTOCOL_VERSION     0x01

// Packet size configuration
#define MJS_PAYLOAD_SIZE         188   // DVB standard
#define MJS_MAX_PACKET_SIZE      (MJS_HEADER_SIZE + MJS_PAYLOAD_SIZE)

// Timing parameters (milliseconds)
#define MJS_TIMEOUT_MS           5000
#define MJS_RETRANSMIT_MS        1000
#define MJS_MAX_RETRIES          3

// Buffer sizes
#define MJS_RX_QUEUE_SIZE        100
#define MJS_TX_QUEUE_SIZE        100

// FEC parameters
#define MJS_FEC_ENABLED          1
#define MJS_FEC_PARITY_BYTES     16    // For Reed-Solomon

// Crypto configuration
#define MJS_CRYPTO_ENABLED       1
#define MJS_XOR_FALLBACK         1     // Use XOR if AES unavailable

// Debug
#define MJS_DEBUG_ENABLED        1

// Performance tuning
#define MJS_ZERO_COPY            1     // Use zero-copy where possible
#define MJS_INLINE_CRC           1     // Inline CRC for speed

#endif // MJS_PROTOCOL_CONFIG_H