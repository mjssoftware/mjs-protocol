# MJS Protocol Specification v1.0

## Overview
MJS is a lightweight, connectionless protocol designed for satellite communication. It prioritizes low latency, error resilience, and security.

## Packet Structure

| Field        | Size  | Description                          |
|--------------|-------|--------------------------------------|
| sync_word    | 1     | 0xAA - packet synchronization        |
| version      | 1     | Protocol version (0x01)              |
| packet_id    | 2     | Sequence number (wraps at 65535)     |
| flags        | 1     | Control flags (see below)            |
| payload_len  | 1     | Payload length (max 256 bytes)       |
| checksum     | 2     | CRC-16 of header + payload           |
| payload      | var   | Encrypted data (max 256 bytes)       |

### Flags Field
- Bit 0: Encrypted
- Bit 1: Priority
- Bit 2: FEC included
- Bit 3: Retransmit
- Bit 4: ACK requested

## Transmission Characteristics
- **Connectionless**: No handshake required
- **Latency**: 500-800ms (Earth to LEO)
- **Payload**: 188 bytes (DVB compatible)
- **Error Correction**: Reed-Solomon + CRC-16

## Encryption
- Primary: AES-128
- Fallback: XOR (lightweight)
- Encryption flag indicates if payload is encrypted

## Usage Example

```c
// Initialize
MjsProtocol proto;
MjsCryptoContext crypto = { .xor_key = 0x5A };
mjs_init(&proto, &crypto);

// Send telemetry
uint8_t data[] = "TEMP:25C";
mjs_send(&proto, data, 7, MJS_FLAG_ENCRYPTED);