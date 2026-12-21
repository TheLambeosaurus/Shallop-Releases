# Identity, verification and key schedules

[Shallop cryptographic protocol v1](../PROTOCOL.md) · iOS 1.0.0 (1)

## 8. Contact cards
A contact card is what a QR code (or a pasted or shared code) carries to add a contact: the owner's two public keys, the secret of their intro tags, the owner's card signature and the name they chose. It is plain ASCII text, and the QR code holds exactly that text with nothing around it.

```
text = "meshchat:1:" ‖ base64url(bytes)        RFC 4648 §5 alphabet (A–Z a–z 0–9 - _), no padding

bytes:
offset size  field
0      1     version     = 3
1      32    ed25519Pub  raw (RFC 8032)
33     32    x25519Pub   raw (RFC 7748)
65     16    introSecret 16 random bytes (§16 *Intro tags*); any value decodes
81     64    cardSig     Ed25519 over "meshchat/v1/card-sig" ‖ ed25519Pub ‖ x25519Pub (§3 *DM authentication*)
145    1     nameLen     0..64
146    N     name        UTF-8, exactly nameLen bytes
```

- A card is 146 to 210 bytes, so the text is 206 to 291 characters, at most 280 after the prefix (16 bytes of secret, the least that keeps it unguessable, add 22 characters to the QR code; the 64-byte signature adds 86).
- **cardSig.** The owner's card signature (§3 *DM authentication*): made once per identity, the same bytes on every card and in every MESSAGE the owner sends. It binds the two keys to each other, so a card that pairs one person's Ed25519 key with another's X25519 key is not a card. It covers neither `introSecret` nor the name: *Share a new card* and a rename keep it. It is printed on the card, so that a MESSAGE carries nothing a card does not (a signature found only in messages would show that its owner had written to someone).
- **introSecret.** The owner draws it at random and keeps it with its identity. *Share a new card* draws a new one: the old one is still matched on incoming mail for 30 days, then only people who have heard from the owner (and so use the pair tag) can reach it. It replaces nothing else: keys, contacts and conversations stay. A new identity (a reset) always gets a new secret, so its card cannot be linked to the old identity's. It is not a key and needs no protection beyond the card's own. It is not covered by the safety number (§9), and an altered secret can stop first contact (§7).
- The name is a hint chosen by the card's owner; the user can rename the contact. It may be empty.
- **Making a card.** Apps pass the user's display name through the sanitizer (`ContactCard.sanitizeName`) so the card always decodes:
  1. Drop the forbidden characters listed below, and unpaired UTF-16 surrogates.
  2. Trim surrounding whitespace.
  3. Cut to at most 64 UTF-8 bytes at a code-point boundary (never half a character or half a surrogate pair).
  4. Trim trailing whitespace again (the cut may leave some).
- **Decoding is strict.** Any of the following means "not a card". A decoder never crashes on any input.
  - Surrounding whitespace is ignored. Nothing else is: whitespace or line breaks inside the code are an error.
  - The text must start with exactly `meshchat:1:` (case-sensitive).
  - The rest must be canonical unpadded base64url:
    - only the 64 URL-safe characters: no `=` padding, no `+` or `/` (standard base64), no whitespace;
    - its length is not 4k + 1;
    - the unused low bits of the last character are zero, so every card has exactly one text form.
  - Decoders bound the input length (at most 280 characters after the prefix) before decoding anything.
  - `version` must be 3. Version 2 (December 2026, before deniable DMs: `version ‖ ed25519Pub ‖ x25519Pub ‖ introSecret ‖ nameLen ‖ name`) and version 1 (before `introSecret`: `version ‖ ed25519Pub ‖ x25519Pub ‖ nameLen ‖ name`) are not cards.
  - `nameLen` ≤ 64, and the card is exactly `146 + nameLen` bytes (no trailing bytes).
  - `name` must be valid UTF-8 (RFC 3629): no overlong forms, no encoded surrogates (U+D800–U+DFFF), nothing above U+10FFFF, no truncated sequences.
  - `name` must not contain a forbidden character. These are control characters, or could make a displayed name spoof another:
    - Unicode category Cc (U+0000–U+001F, U+007F–U+009F);
    - U+2028 LINE SEPARATOR and U+2029 PARAGRAPH SEPARATOR;
    - the bidi embeddings and overrides U+202A–U+202E and the bidi isolates U+2066–U+2069.
  - Both keys must pass the strict *contact key* checks (§3 *Key validation*): Ed25519 in the prime-order subgroup, X25519 canonical and not of low order.
  - `cardSig` must verify strictly (§3 *Signature verification*) under `ed25519Pub` over `"meshchat/v1/card-sig" ‖ ed25519Pub ‖ x25519Pub`. A verify-only library call suffices; no private key is involved.

## 9. Safety numbers
Two people compare a safety number in person to detect a swapped QR code or key (§7 *A contact card proves nothing about who handed it over*). Both phones compute the same 60 digits from the two identities.

- For each identity:
  - `F = SHA-256("meshchat/v1/safety" ‖ ed25519Pub ‖ x25519Pub)` (32-byte raw keys).
  - Split `F[0,30)` into 6 chunks of 5 bytes. Read each chunk as an unsigned big-endian 40-bit integer, take it mod 100000, and write it as 5 decimal digits with leading zeros.
  - The 6 groups give 30 digits for that identity.
- The safety number is the two 30-digit strings sorted in ascending order (as strings) and concatenated: 60 digits. Sorting makes it symmetric: both sides get the same number.
- Display: 12 groups of 5 digits separated by single spaces.
- Each identity's half carries about 99.7 bits (6 × log₂ 10⁵). The mod-100000 bias is below 10⁻⁷ per group.
- Test vector. Alice: the RFC 8032 §7.1 test 1 key and the RFC 7748 §6.1 Alice key. Bob: the RFC 8032 §7.1 test 2 key (`3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c`) and the RFC 7748 §6.1 Bob key (`de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f`).

| | Value |
|---|---|
| F(Alice) | `f48bd354806ac32e4ed0db31e0d8b31293619cd294e544d358c7e79007d0d940` |
| Alice's 30 digits | `029762532856947592185282467984` |
| F(Bob) | `d98bab02b33eb51fdb6156ef853b947b482c4a8625a63372ee5468120b35f466` |
| Bob's 30 digits | `436033622573620396227956665845` |
| Safety number | `02976 25328 56947 59218 52824 67984 43603 36225 73620 39622 79566 65845` |

## 16. Contact keys, sender proofs, prekeys, pair tags

```
hour    = floor(createdAtMs / 3 600 000)          the packet's own header createdAtMs; floor also for negative times
u32h    = u32(hour mod 2^32), big-endian
```

### Signed prekeys and future-prekey schedule
One signed prekey is **116 bytes**:

```
offset size  field
0      4     prekeyId      u32 big-endian, non-zero (0 is reserved for "none / static key")
4      32    x25519Pub     raw RFC 7748 X25519 public key
36     8     notBeforeMs   signed 64-bit big-endian unix ms (>= 0)
44     8     notAfterMs    signed 64-bit big-endian unix ms (notAfterMs > notBeforeMs, span <= 14 days)
52     64    sig           Ed25519(ownerSigningKey, "meshchat/v1/prekey-sig" ‖ ownerEd25519Pub (32)
                             ‖ u32be(prekeyId) (4) ‖ x25519Pub (32) ‖ i64be(notBeforeMs) (8) ‖ i64be(notAfterMs) (8))
```

- **Packet-only validity** (§11): a `SignedPrekey` is valid from its own bytes and its owner's `ownerEd25519Pub` iff `prekeyId ≠ 0`, `notBeforeMs ≥ 0`, `0 < notAfterMs − notBeforeMs ≤ 1 209 600 000` ms (`14` days), `x25519Pub` passes the X25519 validity checks (canonical `u < p`, top bit clear, `[8]u ≠ ∞`), and `sig` passes strict Ed25519 verification (§3 *Signature verification*). Validity never depends on the receiver's clock. One-time prekeys are not used (store-and-forward loses and reuses packets, and per-contact signed batches would sign non-public state).
- **Weekly grid and future-prekey schedule.** Each node maintains non-overlapping 7-day UTC windows `[w, w + 7 d)` (`w = floor(t / 604 800 000) · 604 800 000` ms): the current week plus scheduled future weekly windows (Shallop default: `8` future weeks = `9` active/future windows covering `30`-day+ DTN message lifetimes across multi-week offline gaps; protocol bundle cap: `32` prekeys, covering `26`+ weeks). Each window's key pair and Ed25519 signature are generated **once**, persisted, and re-advertised byte for byte (`PrekeySchedule.replenish`).
- **Private-key erasure.** A prekey's destruction deadline is `destroyAtMs = notAfterMs + 7 d + 1 h` (`notAfterMs + 608 400 000` ms, saturating at `2^63 − 1`). The holder erases (zeroes in memory and rewrites keyring storage) the private half once `min(sysEff, mesh) ≥ destroyAtMs` (local time policy: unauthenticated fast `mesh` hints can never trigger early key erasure). Windows in their post-`notAfterMs` retention tail (`notAfterMs ≤ mesh < destroyAtMs`) stay in the local keyring to open delayed mail in flight, and are omitted from newly published bundles.
- **Prekey id allocation.** A holder allocates each new window's `prekeyId` as `max(previous + 1, floor(t / 60 000))` (unsigned `u32`, wrapping `0xFFFFFFFF → 1`, skipping ids it still holds), where `t = min(sysEff, mesh)` when the key is made (a fast `mesh` hint cannot raise it). Ids are local labels (any non-zero `u32` is valid), but this rule makes a phone's later keys outrank its earlier ones in the selection tie-break below.
- **Prekeys across a restore.** A backup or device move carries the holder's unerased private prekeys (`MCBK` KEYRING kind `1`): each entry is the 116-byte `SignedPrekey` followed by the 60-byte wrap (`nonce (12) ‖ ChaCha20-Poly1305(key, nonce, aad = SignedPrekey, x25519Priv) (48)`, `key = HKDF-SHA256(X25519(x25519Scalar, x25519Pub), salt = "", info = "meshchat/v1/local-prekey", 32)`), which the restored identity unwraps unchanged. The exporter carries every row it still holds, with no clock filter of its own (rows leave only by the erasure rule above, at `min(sysEff, mesh)`, so a fast mesh hint never drops a held key from a backup; the restored phone applies the same rule when it loads them). Because the file also holds the identity key that unwraps them, anyone with the file and its code can open mail sealed to the carried prekeys until they are erased: a backup trades their forward secrecy for delivery across a restore. The restorer puts them back among its own prekeys (never into a long-lived keyring file, so erasure at `destroyAtMs` still holds), keeps own prekeys it already holds for the same identity, drops malformed entries, and loads only those that verify and unwrap. Mail sealed to the old phone's keys therefore opens on the new one. For windows the old phone made after the backup, the restored phone signs new keys whose ids (by the allocation rule, made later) are higher, so a contact holding both keys for one window seals to the new one as soon as it merges the restored phone's bundle; mail already sealed to a key the backup did not hold stays unopenable.
- **Prekey selection and symmetric trial-open (`selectRecipientKey` / `candidatesForPacket`).** Both the sender (at `createdAtMs = nowMs`, `expiresAtMs = createdAtMs + lifetimeSec · 1 000` saturating) and the receiver (reading `packet.createdAtMs` and `packet.expiresAt` from the 40-byte header before any HPKE call) rank prekeys over the exact same `(createdAtMs, expiresAtMs)` inputs with `skew = 1 h` (`3 600 000` ms):
  1. **Pair-tag requirement.** Only pair-tagged MESSAGEs may seal to a prekey. If the sender has not yet proven the recipient holds its card (`pairTag == false`, so the packet carries an intro tag or `hint == 0`), the sender uses the recipient's static card X25519 key (`usedStaticFallback = true`), matching the receiver rule that `hint == 0` and intro-tagged packets try the static key **only** (`1` HPKE open).
  2. **Eligible windows.** Keep verified prekeys with `expiresAtMs < destroyAtMs` (the prekey strictly outlives the message's expiry: if an incoming packet is unexpired at receipt, `min(sysEff, mesh) < expiresAtMs < destroyAtMs`, so an honest recipient has not erased it yet) and `expiresAtMs ≥ notBeforeMs − 1 h` (the window begins before the message expires).
  3. **Priority buckets.** Partition eligible prekeys relative to `createdAtMs`:
     - *Active at send* (`notBeforeMs − 1 h ≤ createdAtMs < notAfterMs`): ordered by highest `notBeforeMs` first (newest active weekly prekey; tie-break smallest `destroyAtMs`, then highest unsigned `prekeyId`). Every normal DM with `lifetime ≤ 7 d` lands here and uses the current week's key.
     - *Scheduled future at send* (`createdAtMs < notBeforeMs − 1 h`): ordered by **smallest `destroyAtMs`** first (the earliest future window that still strictly outlives `expiresAtMs`, minimising how long forward secrecy is deferred for 7-to-30-day+ DMs; tie-break smallest `notBeforeMs`, then highest unsigned `prekeyId`).
     - *Retention grace at send* (`createdAtMs ≥ notAfterMs`, stale bundle): ordered by highest `notAfterMs` first (tie-break highest unsigned `prekeyId`).
  4. **Sender choice and static fallback.** The sender seals to rank `#1` (`encryptionTier = PREKEY`, `usedStaticFallback = false`). If no eligible prekey exists (no bundle yet, or `expiresAtMs` exceeds every known future prekey's `destroyAtMs`), the sender falls back to the recipient's static card X25519 key under §3 static-key mode (`encryptionTier = STATIC_FALLBACK`, `usedStaticFallback = true`, shown with a *"less private"* label on long-lived messages).
  5. **Receiver trial-open budget.** On a pair-tag match, the receiver takes the top **3** non-erased slots from the same ranking (rank `#1` matches a synchronized sender on the first open; ranks `#2–#3` cover a sender holding an older or newer bundle) and tries them with §3 prekey mode, followed by at most **1** static-key open (`≤ 4` HPKE opens in total; outer header stays 40 bytes with no clear `prekeyId`).

### `CONTACT_HELLO` (`0x02`) and `CONTACT_KEYS` (`0x03`)
Contacts exchange and refresh their prekey schedules and weekly contacts-scope key `Kc` inside normal encrypted, deniable MESSAGEs:

```
CONTACT_HELLO (contentType 0x02):
  1     version          = 1 (unknown versions > 1 are delivered as unsupported and ACKed, §11.3)
  1     cardLen          u8 (146..210)
  N     card             the sender's §8 binary card bytes (version 3, strictly verified; card.identity must equal the DM's authenticated sender)
  4     kcValidFromDay   u32 big-endian UTC day (0 when no contacts-scope key Kc is published)
  32    kc               contacts-scope weekly key Kc (32 zero bytes iff kcValidFromDay == 0; non-zero when kcValidFromDay > 0)
  1     prekeyCount      u8 (0..32)
  116×  prekeys          prekeyCount × SignedPrekey (distinct non-zero prekeyIds, each strictly verified under card.identity.signingKey)

CONTACT_KEYS (contentType 0x03):
  1     version          = 1 (unknown versions > 1 follow §11.3)
  4     kcValidFromDay   u32 big-endian UTC day (0 when no Kc is published; newest kcValidFromDay wins)
  32    kc               contacts-scope weekly key Kc (32 zero bytes iff kcValidFromDay == 0)
  1     prekeyCount      u8 (0..32)
  116×  prekeys          prekeyCount × SignedPrekey (distinct non-zero prekeyIds, each strictly verified under the DM sender's Ed25519 key)
```

- **Strict decoding.** Any truncated or trailing byte, `prekeyCount > 32`, duplicate `prekeyId`, invalid `(kcValidFromDay, kc)` pair, invalid prekey window/key/signature, or `CONTACT_HELLO` card whose keys differ from the enclosing MESSAGE's authenticated `sender` is rejected as malformed.
- **Convergent merge.** Receivers merge verified prekeys per contact by `prekeyId`, pruning entries with `min(sysEff, mesh) ≥ destroyAtMs` and keeping up to `32` earliest active/future windows (`PrekeySchedule.mergePeerPrekeys`), and adopt the `Kc` with the highest `kcValidFromDay` (unsigned byte tie-break on ties), so out-of-order DTN arrivals converge to the same state (`PeerContactKeysState`).

### Pair tags (one-way)

```
pairKey = HKDF-SHA256(ikm  = X25519(own private key, peer's X25519 public key),
                      salt = empty (HashLen zero bytes),
                      info = "meshchat/v1/pair-tag" ‖ min(edA, edB) ‖ max(edA, edB),
                      L    = 32)
tagTo(R) = HMAC-SHA256(pairKey, "meshchat/v1/pair-to" ‖ R's Ed25519 public key ‖ u32h)[0,4)
```

- `edA` and `edB` are the two Ed25519 public keys (32 bytes), ordered as unsigned byte strings, so both ends derive the same key. X25519 with a low-order key fails: such a peer has no pair key.
- **One-way.** Mail to R carries `tagTo(R)`; mail from R carries `tagTo(the other end)`. Both ends can compute both, and the two directions of one pair are unrelated values. A phone that fetches the tags of its own mail (from a mailbox, §23) therefore shows the mailbox nothing that pairs it with the phone it writes to: with one tag per pair, both ends would fetch the same tag every hour and the mailbox could rebuild the contact graph.
- **Sender.** A sender puts `tagTo(recipient)` on a MESSAGE only once it holds a proof that the recipient holds the sender's card, so it can compute the same tags: either an authenticated MESSAGE from that recipient, or the **group proof** (groups lite): the recipient is an active member, by this sender's own roster, of a group in which the sender is itself an active member (§14 *Membership statements*, *Attribution*: the recipient's row reached this phone in deniable DMs, from the recipient itself, vouched by its voucher (stored, and counted once that voucher is placed, whenever it arrived), or on the word of the inviter whose invite this phone accepted; and its row is ENTRY). The group proof is itself deniable: it is what members told this phone, never a signature. So group fan-out uses pair tags from the first bundle, never intro tags and never hint 0. Before either proof it uses the recipient's intro tag (below). It also computes the tags of its own outbound mail to recognise the receipts of its messages, which copy their message's hint (§3 DELIVERY_ACK). A tag that happens to be 0 is sent as it is (and is then trial-opened as hint 0).
- **Receiver.** A node keeps a set of *pair peers*: every peer it has keys for (its contacts, whoever wrote to it or whom it wrote to, and the co-members of its groups, below). For a MESSAGE whose hint is nonzero, it computes `tagTo(itself)` with each pair peer for the packet's own hour (cached per hour; a store-and-forwarded message from 40 hours ago still matches) and tries to open the message only on a match. It never matches the tags of mail it sends. A tag that fails to open 3 times in one hour (a real pair's never does: someone replays it on junk) is then opened only within the hint-0 budget below, for that hour.
- **Receiver obligation.** A node that has sent a MESSAGE to a peer keeps that peer a pair peer (keeps its keys) for as long as it keeps its own identity: the peer may hold the proof and tag everything it sends, and an unrecognised tag is never opened. Deleting the conversation does not end it. A stranger the node never wrote to may be forgotten: it never received a MESSAGE from the node, so it cannot have the proof. Shallop keeps such peers in `written_peers` (app.db 3) and never evicts them as strangers.
- **Receiver obligation in groups.** While a node is an active member of a group, every member it tracks there (§14 *Size*: active, so attributed, not muted by this node, at most 48 per group, shared fairly down the tree) is one of its pair peers (with the keys and intro secret of the card in that member's row), because such a member may hold the group proof and tag everything it sends with the pair tag. A member the node does not track (muted, not yet attributed here, or past the work bound while an insider floods the roster) may hold the proof too: its bundles are relayed unopened, which is what muting means. Holding the proof does not mean the recipient already counts the sender; §14 *Pair tags in groups* has the sender's re-send rule that covers that gap. When either leaves, this obligation ends and the two obligations above apply: an ex-member is an ordinary correspondent (kept as a pair peer if the node wrote to it or heard from it; its later DMs are message requests, and by display policy its group lines written after its LEAVE are not shown in the group (§14 *Line core*); blocking works).
- **Sender obligation.** Once a sender has received an authenticated MESSAGE from a peer (the peer is *proven*), it keeps using `tagTo(peer)` for as long as it keeps that peer's keys and its own identity. Deleting the conversation does not undo the proof: going back to the peer's intro tag would fail silently once the peer has shared a new card and the old secret's 30 days have run out, while the peer still matches the pair tag (receiver obligation). Shallop keeps proven peers in `heard_peers` (app.db 3).

### Intro tags

```
introKey = HMAC-SHA256(introSecret, "meshchat/v1/intro-tag")      introSecret: the 16 bytes on the recipient's card (§8)
introTag = HMAC-SHA256(introKey, u32h)[0,4)
```

- **Sender.** Every MESSAGE sent before the pair tag may be used (a first message to a new contact, a CONTACT_HELLO) carries the recipient's intro tag for its hour, from the card the sender scanned. The sole hint 0 exception is a mesh-only FILE (§30), so even legacy gateways refuse storage. The secret is not authenticated by the card or the safety number (§7). (Shallop: a contact saved before cards carried the secret has none, so messages to it carry hint 0 until it writes back or its card is scanned again.)
- **Receiver.** A node computes the intro tags of its own current secret and of the secrets a new card replaced less than 30 days ago (local policy; checked on the node's clock for every MESSAGE, so a retired secret stops matching at its deadline even if the node runs for weeks) for each packet's hour, and trial-opens a MESSAGE carrying one **within the hint-0 budget and deferral below**, exactly like hint 0: anyone who saw the card can compute its intro tags, so they cost no less than hint 0.
- Only holders of the card can compute them, so unlike hint 0 an intro-tagged message can be fetched from a mailbox by its recipient (§23), and a node is not asked to trial-open every first contact on the mesh, only its own. Rotating the secret (*share a new card*, §8) is how a person stops strangers who only ever saw an old card, without an identity reset.

### Reply tags

```
replyKey = SHA-256("meshchat/v1/reply-tag" ‖ replyX25519)        replyX25519: the reply key an item carries
replyTag = HMAC-SHA256(replyKey, u32h)[0,4)
```

- Reserved for a future mesh-only reply addressed to a holder of the reply key. Receivers do not match this hint in v1.

### Hint 0
A node trial-opens hint-0 MESSAGEs, and those carrying one of its own intro tags, within a node-wide budget of 600 a minute (a token bucket on monotonic time, burst 600, refilled at 10 a second). Hint 0 stays accepted for compatibility, though senders no longer emit it. A MESSAGE over budget, or behind earlier deferred ones from the same link, is stored and relayed like any relayed packet but **not marked seen**, and tried later, round robin over the links the deferred ones came from, each link's oldest first. If it opens, it is removed from the store and delivered; otherwise it is marked seen. One the store evicted before its turn still takes its turn: its token is spent, it is requested again from the link it came from at the next maintenance pass, and tried when the copy arrives (if that link is gone, or its peer no longer has it, a later offer or copy brings it back, since it was never marked seen). One that a peer offers while it is held and unseen (for example after a restart lost the queue) is queued again. The queues remember up to the seen set's size in ids node-wide; beyond that the longest queue forgets its oldest id (still unseen, so a later offer brings it back). Nothing is marked seen without a trial, so nothing is lost to the budget; a flood longer than the queues can hold delays first messages on the flooded link until a later offer.

### LoRa pair tags

```
loraTagTo(R) = HMAC-SHA256(pairKey, "meshchat/v1/lora-to" ‖ R's Ed25519 public key ‖ u32h)[0,4)
```

- The hint of a LoRa SHORT_DM (§22). Same `pairKey` and `u32h` as `tagTo`, under its own context string, so the LoRa tag of a pair and hour never equals its `tagTo`: a SHORT_DM, heard on public radio channels and uploaded to public maps, shares no tag with its v1 twin on BLE or in a mailbox. A mailbox files a SHORT_DM under its `loraTagTo`, and a recipient never sends its LoRa tags to the mailbox: it downloads the mailbox's LoRa digest, matches it locally and gets the matching ids in requests of their own, never with pair tags or intro tags (§23 *LoRa copies*).
- One-way, like `tagTo`. The sender and receiver rules above (proof before use, the receiver and sender obligations, never matching the tags of one's own mail, the rule on tags that fail 3 times an hour) apply unchanged. A node computes `loraTagTo(itself)` for the same pair peers for which it computes `tagTo(itself)`.
