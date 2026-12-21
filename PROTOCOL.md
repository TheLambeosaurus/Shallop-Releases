# Shallop cryptographic protocol v1

**iOS 1.0.0, build 1 · Public specification · 21 December 2026**

Shallop lets nearby phones carry encrypted messages for one another. A direct message has two layers of protection. The sender seals a message for its recipient, then each hop encrypts the link to the next device. A relay can store and forward the sealed message after the original sender leaves.

This document and the linked chapters describe the cryptographic design, including the conventions specific to Shallop. Anyone may read, copy and redistribute this specification. Its scope is the iOS application, including optional features. Companion firmware, operating system internals and the source code of the application are outside its scope.

## Reading guide

| Question | Protocol chapter |
| --- | --- |
| How do two people establish contact and verify keys? | [Contact cards, safety numbers, signed prekeys and routing tags](protocol/identity.md) |
| How does a phone seal, authenticate and acknowledge a message? | [Packets, direct messages, worked example and receipts](protocol/messages.md) |
| What happens at each hop? | [Bluetooth LE, L2CAP, local Wi-Fi and sound link](protocol/links.md) |
| How do groups, public posts and place boards differ? | [Group authentication, signed posts and place sessions](protocol/boards.md) |
| What goes over a radio? | [Short messages, acknowledgments and radio owner control](protocol/radio.md) |
| What can an internet relay see? | [Oblivious HTTP, the mailbox and signed pages](protocol/mailbox.md) |
| How are audio and large files protected? | [Live voice, routed voice, clips and attachments](protocol/media.md) |
| What happens to keys at rest or when a phone is replaced? | [Identity storage, backup and device transfer](protocol/storage.md) |

Section numbers refer to wire protocol families across chapters. This edition covers cryptography. Cross-references to routing (§5), general compatibility (§11), reserved features and physical radio transport (§25) give context for packet handling. They do not introduce additional encryption algorithms.

## Conventions

- Integers are unsigned and big-endian unless specified. Times in signed milliseconds use two’s complement. Byte ranges `[a,b)` include byte `a` and exclude `b`. The symbol `‖` joins byte strings in order without separators.
- Quoted domain strings use their exact ASCII bytes without a length or trailing zero. The historical prefix `meshchat/v1/` is part of the wire format. Hexadecimal bytes in layouts are literal bytes. Array lengths count bytes.
- Key agreement uses [X25519](https://www.rfc-editor.org/rfc/rfc7748) and signatures use [Ed25519](https://www.rfc-editor.org/rfc/rfc8032). Public keys use the raw 32-byte encodings. Reject invalid keys and all-zero shared secrets. Generate secrets and salts with a cryptographically secure random source.
- [HKDF](https://www.rfc-editor.org/rfc/rfc5869) uses SHA-256. Empty salt means 32 zero bytes. HMAC uses SHA-256. Compare authenticators in constant time.
- [ChaCha20-Poly1305](https://www.rfc-editor.org/rfc/rfc8439) uses a 32-byte key, 12-byte nonce and 16-byte authentication tag appended to ciphertext. Reject a failed authentication before acting on plaintext. Use distinct nonces under each key.
- [HPKE](https://www.rfc-editor.org/rfc/rfc9180) uses base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and ChaCha20-Poly1305. The sender makes a fresh encapsulation per envelope. The recipient also checks the application-level sender authenticator where specified. Shallop uses CryptoKit and a shared implementation of the published HPKE construction, including on iOS 16.
- [Noise NN](https://noiseprotocol.org/noise.html) establishes hop keys. [Oblivious HTTP](https://www.rfc-editor.org/rfc/rfc9458) encapsulates optional mailbox requests. The tables and formulas in these chapters define Shallop’s own framing, key derivation inputs, authentication transcripts and state transitions.

## 5. Forwarding and replay

A relay checks the packet identifier before storing or forwarding. It can decrement the forwarding budget. The encrypted payload and authenticated header fields remain fixed. A sender retries by resending the original packet. A renewal is a separate packet with fresh encryption and receipt material. The renewal deduplication value is `SHA-256(i64be(sentAtMs) ‖ u8(contentType) ‖ body)[0,16)` per authenticated sender. A receipt retires the matching copy after the commitment check. Its presence alone cannot establish that a person read the message.

## 7. Security boundaries

- Compare the safety number with the intended contact over a trusted channel. A card signature binds two keys. Names, possession of a QR code and a nearby radio signal cannot establish a real-world identity.
- Noise NN does not authenticate the physical neighbor. Each hop can observe forwarding metadata, including packet identifiers, timestamps, sizes and routing hints. Traffic patterns can link activity across sessions.
- A recipient can also compute the shared message authentication tag. Third parties therefore cannot rely on that tag as a signature from the purported author.
- A static recipient key can expose earlier messages if compromised. Protection from prekey erasure depends on destruction of all copies, including backups. Short radio messages use static recipient keys.
- Public board keys are public by design. Public pages, public posts and opt-in public chat can reveal their contents. A shared radio channel key gives every holder access to the channel. Local backup protection depends on keeping the recovery secret separate from the archive.
- A mailbox sees the inner request and any sealed packets it handles. A relay sees the client’s network address. Separation depends on those services remaining independent. Direct delivery, timing and push subscriptions change this exposure.

## 11. Compatibility rules

1. Carry an unknown mesh packet as opaque data after the usual header, expiry, size and content ID checks. Apply a 30-day lifetime ceiling to unknown mesh types.
2. For all types with retirement commitments, require the corresponding preimage before purging on a receipt.
3. Mark an authenticated message of unknown content type as unsupported. Acknowledge it without interpreting its body.
4. Preserve unknown signed post variants without displaying them. Reject malformed known variants.
5. Ignore unsupported link-local operations after accounting for their size and rate.
6. Ignore unrecognized HELLO bits.
7. This edition describes the current card and message formats only.
8. Preserve unknown header flags on forwarding. Clear unallocated bits when originating a packet.
