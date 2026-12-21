# Packets, direct messages and receipts

[Shallop cryptographic protocol v1](../PROTOCOL.md) · iOS 1.0.0 (1)

## 1. Packet

```
offset size  field
0      1     version        = 1
1      1     type           see §2
2      1     flags          senders set 0 except bits allocated in §2; receivers ignore unknown bits (§11.8)
3      1     ttl            remaining transmissions (0..255), see §5
4      16    packetId       content id (see below); global dedup key
20     8     createdAtMs    sender clock, unix ms (signed 64-bit)
28     4     lifetimeSec    0..31_536_000 (365 days); expires at createdAtMs + lifetimeSec*1000, saturating (below)
32     4     recipientHint  MESSAGE: an hourly tag of its recipient, the one-way pair tag or the intro tag (§16);
                            DELIVERY_ACK: the acked MESSAGE's hint (§3); 0 for every other type
36     4     payloadLen     must equal the number of bytes that follow; <= 65536
40     N     payload        type-specific (§3)
```

- Header size is 40 bytes.
- **Expiry saturates.** A packet expires at `expiresAt = createdAtMs + lifetimeSec·1000`, computed in signed 64-bit arithmetic that **saturates at 2^63 − 1** instead of wrapping. `createdAtMs` is the sender's untrusted clock, so the plain sum overflows for any `createdAtMs` within 365 days of the limit, and a wrapped expiry would make a far-future packet look long expired (and put it first in any expiry order). The packet is expired at time `now` iff `now ≥ expiresAt`, so a saturated packet expires only at `now = 2^63 − 1`. The lifetime is never negative, so the sum cannot underflow: `createdAtMs = −2^63` expires at `−2^63 + lifetimeSec·1000`. Every expiry derived from a packet uses this value: the store and the dedup memory (§5), an ACK's remaining lifetime (§3), pull-backs and re-offers. Every comparison of a time with a clock plus an allowance saturates the same way (the clock-skew check `createdAtMs > now + 1 h`, §5). Decoding never looks at either field: these are §5 receive checks, not codec errors.
- The **associated header** is bytes `[0,36)` with the `ttl` byte (offset 3) **and the 16 `packetId` bytes (offsets 4..19)** set to 0.
- **Content-addressed ids.** A mesh packet's (any type `0x10–0x7F`, known or not: MESSAGE, DELIVERY_ACK, POST, ...) `packetId` is
  `SHA-256("meshchat/v1/id" ‖ associatedHeader ‖ payload)[0,16)`.
  - It is computed last, after the payload exists. Nothing inside the payload depends on it (§3 binds the associated header, which has the id zeroed).
  - Every byte of the packet except `ttl` is bound to the id. A relay can check that binding without any keys, so nobody can publish a *different* packet under an id that already exists (e.g. to squat a genuine message's id with a corrupted copy).
  - Receivers recompute it for every mesh packet and drop a mismatch as malformed **before** dedup, so a bad copy never marks the id as seen.
  - Relays may change `ttl` and nothing else.
  - Link-local packets (HELLO, SYNC_*) are exempt: their ids carry no meaning (§5).
- Decoders must reject any of the following with a protocol error. Never crash.
  - The packet is shorter than 40 bytes.
  - `payloadLen` doesn't match the actual byte count, or exceeds the limit.
  - Unknown `version`, or a `type` outside `0x01–0x7F` (`0x00` and `0x80–0xFF` are malformed). A `type` in that range that the decoder does not know is **not** an error: it is decoded and handled by §11 (an unknown mesh type is relayed, an unknown link-local type ignored).
  - `lifetimeSec` over 365 days (31 536 000 s).

## 2. Selected assignments

Header flag bit 6 (`0x40`, MESH_ONLY) excludes a message from mailbox storage and limits its padded payload to 18 KiB. Other unallocated flag bits are zero on send.

Use link-local types `0x01–0x0F` with TTL, lifetime and recipient hint zero. Mesh types are `0x10–0x7F`. Types `0x10`, `0x12` and `0x13–0x1F` start with a 16-byte retirement commitment.

| Type | Purpose |
| --- | --- |
| 0x01 | HELLO with a fresh link identifier |
| 0x07, 0x08 | Mailbox proxy and page exchange |
| 0x0A, 0x0B, 0x0D | Voice, place sessions and direct files |
| 0x10, 0x11, 0x12 | MESSAGE, DELIVERY_ACK and public POST |
| 0x20, 0x30, 0x31 | Radio frame, page and public radio page |

A MESSAGE may contain text (1), contact introduction or keys (2, 3), group invitation or bundle (4, 8), packed text (9), page request or answer (10, 11), read receipt (12), file (14), voice clip (15) or contact board post (16). Use a fresh 16-byte random HELLO ID on each link. The stable node ID is the first 16 bytes of SHA-256 over the raw Ed25519 public key.

## 3. Message protection

### MESSAGE
Outer payload: `16B ackCommitment ‖ sealed`.

- `ackSecret` is 16 random bytes chosen by the sender. `ackCommitment` = SHA-256(`"meshchat/v1/ack"` ‖ ackSecret)[0,16).
- `sealed` must be at least 48 bytes; decoders reject shorter ones.
- `sealed` = HPKE (RFC 9180, base mode) to the recipient's X25519 key:
  - Suite: KEM DHKEM(X25519, HKDF-SHA256) `0x0020`, KDF HKDF-SHA256 `0x0001`, AEAD ChaCha20-Poly1305 `0x0003`.
  - `info` = `"meshchat/v1/message"` ‖ associatedHeader (36 bytes, ttl and packetId zeroed) ‖ ackCommitment.
  - `aad` = empty.
  - Output = `enc (32) ‖ ciphertext`, so the sealed size is plaintext + 48.
- `recipientHint` = the one-way pair tag of mail to the recipient for the packet's hour once the sender has proof that the recipient holds its card, else the recipient's intro tag for that hour, from the intro secret on its card (§16). Senders never send 0 (receivers still accept it, §16 *Hint 0*). It is part of the associated header, so it is bound to the HPKE info and the tag.
- Inner plaintext (the same layout for every `contentType`):

```
  32  senderEd25519Pub
  32  senderX25519Pub
  64  cardSig          the sender's card signature (DM authentication below; the same bytes as on its card, §8)
  8   sentAtMs         signed, sender clock (informational; not checked against createdAtMs)
  1   contentType      §2 registry; 0x01 = UTF-8 text
  16  ackSecret
  4   bodyLen
  N   body
  32  tag              DM authentication below
  P   padding          zero bytes
```

- **Padding.** The whole MESSAGE payload (`16 + 48 + inner`) must be exactly `Padmé(max(288, U))` bytes, where `U = 253 + N` is its length without padding (N the body length) and Padmé(L) rounds L up to a multiple of `2^(E − S)` with `E = floor(log2 L)` and `S = floor(log2 E) + 1`. So `P` is fixed by the body length, a payload leaks only its size class (at most 6.25 % overhead above 288 bytes, and every message with a body of up to 35 bytes is 288), and nobody can make a second valid padding of one message. 288 is a Padmé size class (a multiple of 16, the step between 256 and 511). Examples: U = 253 (empty body) → 288; 288 → 288; 289 → 304; 300 → 304; 1 000 → 1 024; 4 097 → 4 352; 65 536 → 65 536. The largest body is 65 283 bytes. The floor of 288 is a MESSAGE rule; later payload kinds set their own.
- **DM authentication** (deniable). No MESSAGE carries a signature over its content: a signature would be transferable proof of authorship that anyone holding the message (a seized phone, an informant) could show to a third party. Instead, every MESSAGE carries the sender's public `cardSig` and a 32-byte directional HMAC `tag`, computed in one of two modes depending on which X25519 key of the recipient the outer HPKE seal targets:
  1. **Static-key mode** (first contact via an intro card or `hint == 0`, or fallback when no verified prekey of the recipient outlives the packet's `expiresAt`, §16 *Prekey selection and static fallback*):

```
     cardSig    = Ed25519(sender's signing key, "meshchat/v1/card-sig" ‖ senderEd25519Pub ‖ senderX25519Pub)        64 bytes
     dmKey(S→R) = HKDF-SHA256(ikm  = X25519(S's X25519 private key, R's X25519 public key)
                                    = X25519(R's private key, S's public key),
                              salt = empty (HashLen zero bytes),
                              info = "meshchat/v1/dm-auth" ‖ S.x25519Pub ‖ R.x25519Pub,
                              L    = 32)
     transcript = "meshchat/v1/dm-tag" ‖ associatedHeader (36) ‖ ackCommitment (16, the outer one)
                  ‖ recipientEd25519Pub (32) ‖ recipientX25519Pub (32, the static card key it is sealed to)
                  ‖ every inner byte before the tag (sender keys, cardSig, sentAtMs, contentType, ackSecret, bodyLen, body)
     tag        = HMAC-SHA256(dmKey(sender→recipient), transcript)                                                    32 bytes
```

  2. **X3DH-style prekey mode** (§16: pair-tagged MESSAGE sealed with HPKE to a verified signed prekey `P_R` = `(prekeyId, prekeyX25519Pub)` of the recipient whose destruction deadline `notAfterMs + 7 d + 1 h` strictly outlives `expiresAt`):

```
     DH1                   = X25519(S's static X25519 private key, R's static X25519 public key)
                           = X25519(R's static X25519 private key, S's static X25519 public key)
     DH2                   = X25519(S's static X25519 private key, P_R.x25519Pub)
                           = X25519(P_R's private key, S's static X25519 public key)
     prekeyDmKey(S→R, P_R) = HKDF-SHA256(ikm  = DH1 ‖ DH2 (64 bytes),
                                         salt = empty (HashLen zero bytes),
                                         info = "meshchat/v1/prekey-dm" ‖ 0x01 ‖ S.x25519Pub (32)
                                                ‖ R.staticX25519Pub (32) ‖ u32be(prekeyId) (4) ‖ P_R.x25519Pub (32),
                                         L    = 32)
     prekeyTranscript      = "meshchat/v1/prekey-dm" ‖ 0x02 ‖ associatedHeader (36) ‖ ackCommitment (16)
                             ‖ enc (32, outer.sealed[0, 32), the HPKE ephemeral sender public key)
                             ‖ recipientEd25519Pub (32) ‖ recipientStaticX25519Pub (32)
                             ‖ u32be(prekeyId) (4) ‖ P_R.x25519Pub (32)
                             ‖ every inner byte before the tag (sender keys, cardSig, sentAtMs, contentType, ackSecret, bodyLen, body)
     tag                   = HMAC-SHA256(prekeyDmKey(sender→recipient, P_R), prekeyTranscript)                        32 bytes
```

  - **The card signature** is a public statement that the Ed25519 identity uses this X25519 key. It covers neither `introSecret` nor the name, so a new card (§8 *Share a new card*) or a rename keeps it. Each identity makes it **once** and carries the same bytes on its card (§8) and in every MESSAGE. The iOS client persists this signature with the identity. Receivers verify it strictly (*Signature verification* below) and may cache verified `(ed, x, cardSig)` triples; they never require that two messages carry the same bytes.
  - **The DM key** (`dmKey` or `prekeyDmKey`) is **directional**: the sender's static X25519 key comes first, so `A→B ≠ B→A`, and both ends can compute both while the key is live. Combining `DH1` (static-static) and `DH2` (static-prekey) ensures that leaking a single prekey's private half without `R`'s static private key still cannot forge a tag from `S` to `R`, while HPKE encapsulation (`enc`) to `P_R` gives message confidentiality forward secrecy once `P_R`'s private half is erased at `notAfterMs + 7 d + 1 h` (§16). Nobody outside `{S, R}` can compute either key. DM keys are key material: kept in memory only, never logged or persisted.
  - **The tag** is the full 32-byte HMAC, compared in constant time. In static-key mode its transcript binds the associated header, the ACK commitment, both of the recipient's static keys and every inner field (the HPKE `enc` is omitted there for compatibility with static envelopes). In prekey mode `prekeyTranscript` additionally binds `u32be(prekeyId)`, `P_R.x25519Pub`, and the 32-byte HPKE `enc` (HPKE sender setup yields `enc` before AEAD sealing, so the inner plaintext includes `tag` over `enc` inside standard RFC 9180 Base-mode `enc ‖ ciphertext`). Outer packet headers (40 bytes), `recipientHint`, and Padmé payload lengths are identical in both modes, so relays and mailboxes cannot distinguish prekey DMs from static-key DMs.
  - Only the sender and the recipient can compute the tag in either mode, so it convinces the recipient, and anyone holding the recipient's keys could have made it: the recipient can build an identical-looking prekey or static message "from" any contact using only its own private keys and that contact's public card (zero Ed25519 signature on any DM). What this does and does not protect is in §7 of the [overview](../PROTOCOL.md).
  - The sender writes the inner bytes before the tag (its own keys, its cached `cardSig`, `sentAtMs`, `contentType`, `ackSecret`, `bodyLen`, body), appends the tag and the zero padding, seals with HPKE as above (`info` unchanged), and computes the content id last. It needs both of the recipient's keys, which it has from the recipient's card or from the recipient's earlier MESSAGE.

  - **LoRa.** A SHORT_DM (§22) uses the same `dmKey(S→R)`, unchanged, over its own transcript (prefix `meshchat/v1/lora-tag`), with the HMAC cut to 16 bytes. It carries no signature and no card signature: it goes only to a proven pair, so the recipient already holds the sender's verified card (§16).

### Reproducible authentication example

Use the public test identities in [§9](identity.md). A uses RFC 8032 §7.1 test 1 and RFC 7748 §6.1 Alice. B uses test 2 and Bob. The following values are for this example only. Each range written with an ellipsis here includes both ends.

| | Value |
|---|---|
| X25519(A, B) | `4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742` |
| cardSig(A) | `37b7c12e36338b163d379f0753cf57a5a54cd3b31daa41be0c74c1f6107580f7a64c79177af912a7a9a20f46e5777dd050c099f98a6ee0e4f9fa7dd724e1dd06` |
| cardSig(B) | `75d0a9638abaeea4161a4a31a6194a67591ab61e2ea448e59c329dd422be924552b32d192923d701ca6ba87a7b1cb26ec27e75c85d011981504137f662241c0f` |
| dmKey(A→B) | `73330c4cfef5110e045b4aaa543b97d75fe30cbc3d35cb35028a4198d6cf694b` |
| dmKey(B→A) | `2c2c1969e81398402a47710543177e199dd7781639234fc127144b80b07b09e8` |
| associatedHeader | `01100000 ‖ 00×16 ‖ 0102030405060708 ‖ 0002a300 ‖ deadbeef` (MESSAGE, lifetime 172 800 s, hint `deadbeef`) |
| ackSecret / ackCommitment | `000102…0f` / `ed7bcb0da2167ed7ce312063126f1b5d` |
| inner before the tag | edA ‖ xA ‖ cardSig(A) ‖ i64 1 765 000 000 000 ‖ `01` ‖ ackSecret ‖ `00000005` ‖ `hello` |
| transcript | 296 bytes, A to B (B's keys as the recipient's) |
| tag(A→B) | `9b8b67591a0c30ad8e9074d070df104dc99808ac5ba00d1d3820c89df01b9ba4` |

### Opening a message

- **Receiver rules.** The receiver accepts the message only if all of these hold (the order matters only for cost):
  1. its packetId is its content id (§1);
  2. HPKE opens within the §16 trial-open budget:
     - when `recipientHint` is `0` or matched one of the receiver's own intro tags (§16 *Intro tags*, *Hint 0*), try the receiver's **static** X25519 key **only** (`1` HPKE open);
     - when `recipientHint` matched a pair peer's `tagTo(self)` (§16 *Pair tags*), try at most **3** candidate non-erased prekeys ranked for `(packet.createdAtMs, packet.expiresAt)` (§16 *Prekey selection and trial-open*), then the receiver's **static** X25519 key (`≤ 4` HPKE opens in total);
  3. the inner plaintext parses exactly: the declared body and the 32-byte tag, then only zero bytes, and the payload length is exactly the Padmé length above;
  4. `ackCommitment(ackSecret)` equals the outer `ackCommitment`. Otherwise the ACK it would send is rejected as forged by every relay holding the message, so the sender would never learn of delivery;
  5. `senderEd25519Pub` and `senderX25519Pub` pass the per-message key checks below, and **neither equals the receiver's own static key** (nor, on a prekey open, that prekey's X25519 public key; a MESSAGE "from myself" is never valid: it could only be the receiver's own mail reflected back);
  6. when opened by prekey `P_self`, the tag equals `HMAC-SHA256(prekeyDmKey(sender→self, P_self), prekeyTranscript)` with `enc = outer.sealed[0, 32)` and `P_self`'s `(prekeyId, x25519Pub)` (`encryptionTier = PREKEY`, never accepting a static tag); when opened by the static key, the tag equals `HMAC-SHA256(dmKey(sender→self), transcript)` (`encryptionTier = STATIC_FALLBACK`, never accepting a prekey tag), compared in constant time;
  7. `cardSig` verifies strictly against `senderEd25519Pub` over `"meshchat/v1/card-sig" ‖ senderEd25519Pub ‖ senderX25519Pub` (*Signature verification* below).

  An unknown `contentType` is **not** a reason to reject: the message is delivered as unsupported content and ACKed (§11.3). Cost per opened message: one X25519 (two on a prekey open), one HKDF and one HMAC, plus one strict Ed25519 verification (cacheable); junk that HPKE does not open costs at most the 1-open (intro/hint-0) or 4-open (pair-tag) trial budget.
- **Sender identity.** The sender *is* `senderEd25519Pub` (its nodeId is derived from it). The card signature binds `senderX25519Pub` to it, and the tag shows that the message was made by the holder of `senderX25519Pub`'s private key, or by the receiver itself.
  - Apps look conversations up by the Ed25519 key (or nodeId), never by the X25519 key or `recipientHint`.
  - Before replying or showing the message as from a contact, an app must check that **both** keys equal the pinned contact's keys, and flag or reject the message otherwise. A mismatch now means that the Ed25519 key signed a second X25519 key, which only that identity's own key can do (a stolen or misused identity key); a stranger can no longer pair someone's Ed25519 key with its own X25519 key.
  - **Replay, reflection and redirection.** A replayed packet is stopped by the content id and the delivered record (§5), a renewal twin by the dedup key (§5 renewal). A message from A to B cannot be presented to A as from B (the key is directional, the transcript names both ends in order, and rule 5 rejects a message claiming A that arrives at A), nor redirected by B to C (C's tag would need `dmKey(A→C)` over a transcript naming C). A card that pairs someone else's Ed25519 key with B's X25519 key cannot make B take mail addressed to that card as mail to B: the transcript names the recipient's Ed25519 key.
- **Key validation.** Keys are raw 32-byte encodings (RFC 8032 / RFC 7748).
  - *Contact keys* (when a contact is added, e.g. from a QR code) must pass the strict checks. Ed25519: canonical encoding (y < p; x = 0 never with the sign bit set), on the curve, and in the prime-order subgroup ([L]A = identity, A ≠ identity). X25519: canonical (u < p, top bit clear) and not of low order ([8]u ≠ point at infinity).
  - *Per message*, the receiver applies the cheaper checks to the sender's keys. Ed25519: canonical, on the curve, and not of small order ([8]A ≠ identity). X25519: the same check as for contact keys. So a mixed-order key A + T (T of small order) is accepted per message, and the holder of A's private key can make a cofactorless-valid card signature for it (for about one choice of nonce in 8), so one key can show as up to 8 stranger nodeIds. That impersonates nobody (a card signature binds its exact key bytes) and gives nothing that free identities do not; such a key never passes as a contact (contact keys must be of prime order), and Shallop never makes one.

- **Signature verification** (of card signatures now, and of every later public object: prekey bundles, public posts and broadcasts (Nearby, channels), LoRa SOS) is strict, and the same on every platform, so a signature one phone accepts is never rejected by another (objects several phones verify must give every phone the same state). In common code, before any library call, in this order:
  1. S < L (S is `signature[32,64)`, little-endian; L = 2^252 + 27742317777372353535851937790883648493): a 32-byte compare;
  2. R (`signature[0,32)`) is canonical (y < p, and never x = 0 with the sign bit set), on the curve, and not of small order. For a canonical encoding, "not of small order" means it is none of these eight: `0100…00`, `ecff…ff7f`, `0000…00`, `0000…0080`, `c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a`, `c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa`, `26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05`, `26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85` (`…` is all zero bytes in the first, third and fourth, all `ff` in the second);
  3. A passes the per-message key checks below (canonical, on the curve, not of small order);
  4. then the library's RFC 8032 §5.1.7 *cofactorless* equation: the encoding of [S]B − [k]A equals R byte for byte.

- **Never re-seal.** A sender seals each packet once, persists the encoded bytes and resends exactly those bytes, also after a crash (§11). HPKE is randomised, so sealing the same content again makes a different packet with a different id; the tag is deterministic but sits inside the seal. A *renewal* (§5 renewal) is not a re-seal: it is a new message with a fresh `ackSecret`, tagged and sealed once. The card signature is made once per identity and reused byte for byte (CryptoKit's Ed25519 is randomised; receivers do not depend on it).

#### READ_RECEIPT (`MESSAGE` `contentType` `0x0C`)
Body: `count × 16B packetId`, where `1 ≤ count ≤ 32` (`16..512` bytes, `bodyLen mod 16 == 0`).
- **Encrypted and deniable.** Unlike a `DELIVERY_ACK` (which relays read in the clear to purge carried packets), a read receipt reveals when a person viewed their screen and therefore travels inside an ordinary sealed `MESSAGE` (`DmAuth` + HPKE + Padmé padding, minimum 288-byte payload for 1–2 packet IDs). Relays and mailboxes cannot distinguish it from a short text DM, and it carries no Ed25519 signature over receipt content.
- **Validation.** Packet validity depends only on its bytes (`16 ≤ bodyLen ≤ 512` and `bodyLen mod 16 == 0`); a malformed `READ_RECEIPT` body is ignored without creating a conversation row or notification, while the router still ACKs the outer `MESSAGE` so relays purge it. Older builds that do not implement `0x0C` follow §11.3.
- **Local policy.** Sent only when the user enables *Send read receipts* (off by default), only to saved contacts (`isContact`, no key mismatch) so opening a stranger's message request never hands a card proof or read timing to a stranger, and only for incoming `TEXT` DMs transitioning from unread to read (batched up to 32 packet IDs per `MESSAGE`). On receipt, an app transitions an outgoing DM to `READ` only when its recorded recipient equals the `READ_RECEIPT`'s authenticated `sender` (preventing third-party forgery) and never creates a chat bubble or alert for the receipt itself.

### DELIVERY_ACK (32 bytes)
`16B ackedPacketId ‖ 16B ackSecret`

- Sent by the recipient (or by the sender, as a *twin retire*, below). Fields: packetId = its content id (§1), `createdAtMs` = the recipient's clock when the ACK is built, `recipientHint` = **the acked MESSAGE's `recipientHint`**, also on a re-issued ACK (§5). That lets the sender, which computes its own outbound tags, recognise (and request first in mesh sync) the receipts of its own messages. A sender never fetches receipts from a mailbox by this hint: the mailbox would see the same tag fetched by both ends and join them (§23; receipts come back through deposits). It links nothing new: the ACK names `ackedPacketId` in the clear anyway. Receivers never use an ACK's hint for validity or delivery, and an ACK carries no tag of its own (one toward the sender would let a mailbox join the phone that fetched a message to the phone that fetched its receipt).
- `lifetimeSec` is the message's remaining lifetime by the recipient's clock: `(message.createdAtMs + message.lifetimeSec·1000) − ack.createdAtMs` ms, rounded **up** to whole seconds and clamped to `[1, 31_536_000]`. The addition saturates instead of overflowing (§1 *Expiry saturates*). There is no further cap (§5 *Retention*).
- Any node holding the acked packet checks that `ackCommitment(ackSecret)` equals its commitment, comparing in constant time. This holds for every **ackable** type (§2: MESSAGE, POST, `0x13–0x1F`), whose payload starts with the commitment, so relays need no update to honour a future ackable type (§11.2). For a MESSAGE the ACK is the recipient's proof of delivery; for a POST it is its author's *retire*.
  - **Match:** the node purges the packet.
  - **Mismatch:** the node drops the ACK as forged and keeps the packet.

- If a node holds an ACK but not the packet it acks, it keeps the ACK. If the packet arrives later, the node verifies the pair:
  - match: discard the packet (and mark it seen);
  - mismatch: discard the ACK.
- **Twin retire.** One message can travel as several copies, each with its own `ackSecret` chosen by the sender: its v1 MESSAGE, its SHORT_DM or the parts of its SHORT_DM series (§22), and the renewals of each (§5 renewal). Once the sender has verified a receipt that shows the message delivered (a DELIVERY_ACK for one of its MESSAGE copies, or LF ACKs for a SHORT_DM or for every part of one series, §22 *Series*, each checked against the full 16-byte `ackSecret` it recorded, §22 *ACK*), it may send the ACK of every other copy it made, so that relays purge them and guest radios stop retrying them:
  - for a MESSAGE copy, a DELIVERY_ACK built as above, with the sender's own clock as `createdAtMs` (a new packet, like a re-issued ACK);
  - for a SHORT_DM or a series part, the LF ACK of §22, which is a pure function of the frame and its `ackSecret`: the same bytes, and the same content id, as the recipient's.
