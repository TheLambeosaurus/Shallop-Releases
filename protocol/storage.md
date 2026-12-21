# Identity storage, backup and device transfer

[Shallop cryptographic protocol v1](../PROTOCOL.md) · iOS 1.0.0 (1)

## Local protection

The identity file begins with the ASCII bytes `MCID` and byte `01`. Call these five bytes H. Append a wrapping version byte `01`, then the AES-256-GCM combined representation (12-byte nonce, ciphertext and 16-byte tag). The app generates a random device-only 256-bit key in the iOS Keychain, accessible after first unlock. Associated data is `"meshchat/identity/v1" ‖ H`. The encrypted bytes are the 32-byte Ed25519 signing seed, 32-byte X25519 private key and cached 64-byte contact card signature, in order.

The device derives two local keys from X25519 of its identity private key with its own public key. Use HKDF-SHA256 with empty salt, length 32 and these separate info strings.

| Info | Use |
| --- | --- |
| `meshchat/v1/local-prekey` | Wrap a private prekey with ChaCha20-Poly1305 and its 116-byte public signed record as associated data. For a stored short-message receipt secret, use `"meshchat/v1/local-shortdm" ‖ packetId` as associated data. Prepend a fresh random 12-byte nonce to each sealed record. |
| `meshchat/v1/local-dedup` | Retain the first 16 bytes of HMAC-SHA256 over the sender’s Ed25519 key followed by the message deduplication value `SHA-256(i64be(sentAtMs) ‖ u8(contentType) ‖ body)[0,16)` to recognize renewals. |

The voice inbox and stored place-board state use separate local 256-bit Keychain keys and AES-GCM combined representations. Voice associated data is the UTF-8 encoding of the lowercase hexadecimal SHA-256 digest of the owner string, a slash and the note’s UUID string. Place state uses empty associated data and encrypts the UTF-8 state. These protections apply to the indicated records only.

## MCBK version 1

The clear archive header H is exactly 50 bytes. The authenticated chunk sequence follows it.

| Offset | Bytes | Field |
| --- | --- | --- |
| 0 | 4 | ASCII `MCBK` |
| 4 | 1 | Version 1 |
| 5 | 1 | Mode 0 for a live transfer, 1 for a recovery code, 2 for a passphrase |
| 6 | 2 | Flags, bit 0 selects full archive, remaining bits zero |
| 8 | 4 | PBKDF2 iteration count, zero in mode 0 |
| 12 | 32 | Salt S, random for a file, transcript hash for mode 0 |
| 44 | 2 | Reserved, zero |
| 46 | 4 | Maximum plaintext chunk length, normally 65,536, permitted range 4,096 to 1,048,576 |

### Recovery secrets

For mode 1 draw 19 random bytes and mask the last with `0x3F`. These 19 bytes are the KDF password. Encode the first 18 bytes, the remaining six bits and the high ten bits of `SHA-256("meshchat/v1/backup-kdf" ‖ password)` as a single 160-bit stream, most significant bit first. Split it into 32 five-bit digits using `0123456789ABCDEFGHJKMNPQRSTVWXYZ`. Ignore separators and case, map O to 0 and I or L to 1, then verify the checksum before deriving keys. For mode 2 use the UTF-8 bytes of the NFKD-normalized passphrase.

For file modes derive master M using PBKDF2-HMAC-SHA256 with password, salt S, the header’s iteration count and output length 32. The count must be at least 100,000 for a recovery code or 600,000 for a passphrase and at most 10,000,000. Mode 0 uses the transfer master directly.

### Chunk encryption

For every mode apply HKDF-SHA256 to M with salt S twice.

| Output | Info | Length |
| --- | --- | --- |
| Chunk key | `"meshchat/v1/backup-kdf" ‖ H` | 32 |
| Base nonce | `"meshchat/v1/backup-seal" ‖ H` | 12 |

Serialize the archive as typed, length-delimited records with an end digest over preceding records. Append `80` hex and zero bytes to reach the greater of 32,768 and the [Padmé](messages.md) rounded length including the delimiter. Split into chunks in order. For chunk index i starting at zero, set F to one byte, 1 for the last chunk and 0 otherwise.

- Nonce is the base nonce XOR `(eight zero bytes ‖ u32be(i))`.
- Associated data is `"meshchat/v1/backup-seal" ‖ H ‖ u32be(i) ‖ F`.
- Write `u32be(sealed length) ‖ F ‖ sealed`, where sealed includes the ChaCha20-Poly1305 authentication tag. Require 17 through chunk capacity plus 16 bytes.
- Require a final chunk, exact end of input, valid tags, canonical padding and a valid archive digest. Validate recovered identity material before accepting the import.

## Live device transfer

1. The receiving device generates an ephemeral X25519 key pair with public key N, a random nonzero eight-byte session ID I and a 16-byte secret P. Its QR code is `meshchat-mig:1:` followed by unpadded base64url of `01 ‖ I ‖ N ‖ P ‖ capabilities`. Capabilities are one byte with BLE at bit 0 and optional Wi-Fi Aware at bit 1.
2. The sending device scans the QR code and generates an independent ephemeral X25519 key pair with public key O. It sends `01 ‖ I ‖ O`. Reject a different session or invalid key agreement.
3. Let X be the ephemeral X25519 shared secret, C the ASCII string `meshchat/v1/migrate-link`, and T = `I ‖ N ‖ O`. Apply HKDF-SHA256 with input X and salt P. For info `C ‖ "sas" ‖ T` read four output bytes as an unsigned big-endian integer modulo 1,000,000. Display six digits including leading zeros on each screen and compare before transferring.
4. For info `C ‖ "keys" ‖ T` split 76 output bytes into `kOut[32] ‖ kIn[32] ‖ nonceBase[12]`. The transcript hash is `SHA-256(C ‖ "transcript" ‖ 01 ‖ T ‖ capabilities)`. In this iOS profile use kOut as M and the transcript hash as S in mode 0. The archive derives the chunk key and nonce from H as above. The last 12 bytes of the handshake expansion do not replace the archive nonce derivation.
5. The receiver checks the header against this session, authenticates and imports the archive, then returns `HMAC-SHA256(kIn, "meshchat/v1/migrate-ack" ‖ transcriptHash ‖ identityEd25519Pub)`. The sender verifies the acknowledgment before treating the transfer as committed.
