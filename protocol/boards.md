# Posts, group membership and place sessions

[Shallop cryptographic protocol v1](../PROTOCOL.md) · iOS 1.0.0 (1)

## 12. Walking boards

An OPEN post uses publicly derivable keys. Anyone can read it. Private board threads use the direct message channel.

The board master seed is 32 bytes. With d the UTC day since the Unix epoch, let w be the greater of 1 and `7 × floor(d/7)`. Derive `Kc = HKDF-SHA256(boardMasterSeed, empty, "meshchat/v1/contacts-key" ‖ u32be(w), 32)` for contact proofs. Send w as the validity start day in §16.

### Public walking-board POST (`0x12`, `postFormat = 1`, `scope = 1 OPEN`)
- **Header:** `type = POST (0x12)`, `flags = 0`, `recipientHint = 0`, `ttl = 4` (relays clamp `OPEN` walking-board posts to `4` hops), `createdAtMs` rounded down to a whole second (`createdAtMs % 1000 == 0`), `lifetimeSec` in `{3 600, 10 800, 21 600, 43 200, 86 400}` (24 h cap for `OPEN` walking threads).
- **OPEN scope keys** (`scope = 1`, `scopeId = 16 zero bytes`, `keyDay = 0`):
  - `S = SHA-256("meshchat/v1/open-scope")` (§2).
  - `suffix = u8(1) ‖ 16 zero bytes ‖ u32be(0)`.
  - `encKey = HKDF-SHA256(S, empty, "meshchat/v1/post-key" ‖ suffix, 32)`.
  - `nonceKey = HKDF-SHA256(S, empty, "meshchat/v1/post-nonce" ‖ suffix, 32)`.
  - `tagKey = HKDF-SHA256(S, empty, "meshchat/v1/post-tag" ‖ suffix, 32)`.
- **Outer payload** (big-endian integers):

```
  16  retireCommit = SHA-256("meshchat/v1/ack" ‖ retireSecret)[0,16)
  1   postFormat   = 0x01
  1   outerFlags   = 0x00 (nonzero bits rejected in this subset)
  8   scopeTag     = HMAC-SHA256(tagKey, u32be(hour))[0,8), hour = floor(createdAtMs / 3 600 000)
  12  nonce        = HMAC-SHA256(nonceKey, innerUnpadded)[0,12)  (deterministic SIV-style)
  N   sealed       = ChaCha20-Poly1305(encKey, nonce,
                       aad = "meshchat/v1/post-aad" ‖ associatedHeader(36) ‖ outer[0,26),
                       plaintext = innerUnpadded ‖ zeroPadding)
```

- **Exact padding:** whole payload length equals `Padmé(max(256, 38 + innerUnpadded.size + 16))` (AEAD tag = 16 bytes). Decoders reject any other length or any nonzero padding byte, and verify `nonce == HMAC-SHA256(nonceKey, innerUnpadded)[0,12)` after opening.
- **Inner unpadded layout:**

```
  1   scope         = 1 (OPEN)
  16  scopeId       = 16 zero bytes
  4   keyDay        = 0
  1   kind          = 0x01 (TEXT)
  4   seq           u32be, signer's counter for this daily pseudonym (>= 1)
  8   expiresAtMs   i64be (> createdAtMs, <= createdAtMs + lifetimeSec * 1000, <= createdAtMs + 86 400 000)
  1   signerMode    = 1 (daily pseudonym)
  32  signerEd25519 daily rotating pseudonym Ed25519 public key
  1   proofLen      0 or 48
  [48 senderProof]  when proofLen == 48 (non-transferable contacts-only proof, below)
  16  ref           16 zero bytes for a new thread root, or 16-byte threadRootPostId for a reply or edit
  2   bodyLen       <= 600
  B   body          TEXT body:
                      1 textFlags (bit0 hasReplyTo, bit1 hasTitle, bit3 edit, bits 4..6 color, bit7 resolved, bit2 zero)
                      [16 replyToPostId]                 if bit0
                      [1 titleLen (1..60) ‖ UTF-8 title] if bit1 (single-line sanitized place/topic)
                      2 textLen (1..500) ‖ UTF-8 text    (nonblank, strict UTF-8, no trailing bytes)
  64  sig           Ed25519(pseudonym) over:
                      "meshchat/v1/post-sig" ‖ i64be(createdAtMs) ‖ u32be(lifetimeSec)
                      ‖ retireCommit(16) ‖ outerFlags(1) ‖ innerUnpadded[0, sigOffset)
```

- **Post ID:** `postId = SHA-256("meshchat/v1/post-id" ‖ signerEd25519 ‖ sig)[0,16)`. For a root (`ref == 0`), `threadId = postId`; for a reply, `threadId = ref`.
- **Signature & validity:** Verified strictly through strict Ed25519 verification (§3). Validity depends only on packet bytes (§11); local pins, mutes and contact proofs are display-only. Sign and persist once (§5).
- **Daily pseudonym & non-transferable contacts-only sender proof:** A phone derives its daily pseudonym seed as `HKDF-SHA256(boardMasterSeed, empty, "meshchat/v1/pseudonym" ‖ u8(1) ‖ 16 zero bytes ‖ u32be(utcDay), 32)`, where `utcDay = floor(createdAtMs / 86 400 000)`. The displayed handle follows the daily signing key. Timing and post contents may still link posts. When the author holds a weekly contacts key `Kc`, an optional 48-byte `senderProof` is `nonce16 ‖ HMAC-SHA256(proofKey, "meshchat/v1/sender-bind" ‖ signerEd25519 ‖ u32be(utcDay))`, with `proofKey = HKDF-SHA256(Kc, nonce16, "meshchat/v1/sender-proof", 32)`. Because `nonce16` is fresh random per post, strangers see random bytes; any saved contact holding `Kc` verifies the HMAC locally and displays the saved contact name, while holding no transferable proof.
- **Radio-only & opt-in sync:** `POST` packets never enter §23 Harbor uploads. When `public_board_sync_enabled` is false, a node neither accepts, stores, offers nor forwards decoded `OPEN` walking-board posts (unknown opaque `POST`s with other scope tags continue to follow §11.1).

### Walking Board edits and colors (both audiences)

An edit carries a new authenticated packet with its own post ID, the original nonzero thread ID, the edit bit, a title, and the complete replacement text. A quote is invalid on an edit. Roots and edits require a title. Replies carry neither title nor color. Color codes are 0 automatic, 1 blue, 2 mint, 3 gold, 4 coral, 5 rose and 6 violet. Code 7 is invalid. Default-color roots and ordinary replies retain their existing encoding. Earlier readers reject frames using the new bits, so colored threads and edits need upgraded peers.

A thread starts open. Bit 7 is valid only on an edit. Each edit carries the complete status (1 resolved, 0 open). Resolving or reopening reuses the latest title, text and color. Editing content preserves the current status. A later reply leaves the status unchanged. Peers without support for bit 7 reject resolved revisions, so they can still show an earlier open version. Templates only prefill the draft and have no wire fields.

The receiver checks the original scope and exact authenticated author key. Public edits use the original root’s UTC-day pseudonym and sequence counter, including after midnight. The proof still uses the packet day. This ties the revision to its root without disclosing the new day’s public pseudonym. Contacts edits use the original DM sender key. The highest strictly increasing sequence wins. The engine can hold up to 32 early edits in memory while awaiting roots. A revision without its original root never creates a thread. The UI keeps the original message ID, quote targets, replies and local pin. Old copies may remain on other devices.

### Private walking-board messages (`MESSAGE` `contentType = 0x10`, `CONTACTS_BOARD`)
Private walking-board threads are sent to saved contacts as standard §3 deniable `MESSAGE` packets (`contentType = 0x10`, unsigned inside the authenticated seal, reusing DM prekeys, pair tags, renewal and optional Harbor delivery). Incoming `0x10` messages from non-contacts are ACKed and ignored without creating message requests or chat rows.

```
1   version       = 1
16  threadId      16-byte thread root id (for a root, equals postId below)
8   seq           u64be, author's monotonic counter (>= 1)
1   flags         bit0 hasReplyTo, bit1 hasTitle, bit2 hasSenderKc, bit3 edit, bits 4..6 color, bit7 resolved
[16 replyToPostId]                 if bit0
[1 titleLen (1..60) ‖ UTF-8 title] if bit1 (single-line sanitized topic)
[4 kcDay ‖ 32 kc]                  if bit2 (non-zero kcDay and non-zero 32-byte Kc for public sender proofs)
2   textLen (1..4 000) ‖ UTF-8 text (nonblank, strict UTF-8, no trailing bytes)
```

`postId = SHA-256("meshchat/v1/post-id" ‖ u8(0x10) ‖ senderEd25519 ‖ body)[0,16)`. For a new private thread root, `threadId` in the frame is 16 zero bytes and the receiver derives `threadId = postId`; replies set `threadId` to the root's `postId`. Because `seq` is monotonic per author, every recipient computes the exact same `postId` and `threadId` even though each DM copy carries its own send timestamp.

## 14. Group authentication

Each group message travels separately to each recipient inside an authenticated §3 envelope. The group has no common encryption key.

- **groupId** = `SHA-256("meshchat/v1/group-id" ‖ founderEd25519 ‖ founderNonce)[0,16)`, with 16 random bytes `founderNonce` drawn by the founder. It looks random and only travels inside seals. It names the key the vouch tree starts from: a FOUNDER entry is well formed only for the key and nonce the group id derives from (*Roster entry*). It is a hash, not a signature: anyone can compute such an id for any public key, so holding one proves nothing about the founder. That is all it gives the founder: no power over anyone, and nothing is lost with the founder's phone.
- **Counter**: each member keeps one persisted u64 counter per group, shared by its line cores and its roster entries. It starts at 1 and grows by 1 for every object the member writes in that group, and is persisted before the object is sent. So one member's lines and joins/leaves have a single order, with no clocks.
- **Write once.** Cores and entries are persisted as bytes when written and carried unchanged (§5): a rebuilt core (another `sentAtMs`) would get another postId.

### Membership statements
Every line core and roster entry reaches a phone inside a GROUP_INVITE or GROUP_BUNDLE MESSAGE, and the DM tag tells the phone who sent that MESSAGE. The phone reads each item as a statement **by that sender, to itself**, and uses it only in these cases:
- **A line core** counts only when its `authorEd25519` is the sender: lines come from their author (live, and in the author's digests). A core in someone else's bundle is skipped.
- **The member's own statement**: an entry whose card carries the sender's own two keys (Ed25519 and X25519). This is the only way a member's row changes once the phone holds one (joins, LEAVE, rejoin).
- **A vouch**: an INVITE entry whose `voucherEd` is the sender ("this member is in; I brought it in"), and a FOUNDER entry from the founder itself. A vouch from a sender this phone does not place yet is stored, and counts as soon as the sender is placed, whenever it arrived.
- **The inviter's word (hearsay)**: in the one GROUP_INVITE this phone accepted into a group it did not hold, what the inviter can state itself counts as above (its own entry, its vouches), and every other entry fills a separate **hearsay** slot of the voucher it names (a FOUNDER entry the founder's). Hearsay stands in only while the phone has no first-hand vouch in that slot: a first-hand vouch from that voucher replaces it **whatever its `seq`**. An invitee has no other way in, so it takes the rows it was shown on its inviter's word: the one exception to first-hand. The inviter cannot speak for the invitee: entries about the invitee, or naming it as voucher, are ignored. An invite into a group the phone already holds is never taken on the inviter's word (*Re-invite*).
- Anything else, an entry of member M sent by someone who is neither M nor M's voucher, is **ignored: a forwarded chain is never proof.** A receiver can skip it before decoding its card (*Bundle*, receiver work).

A phone that founds a group or accepts an invite holds its own entry as its own statement; accepting an invite from V also counts as V's first-hand vouch for the invitee (the invite is that vouch). A phone vouches only for the members it sent a GROUP_INVITE to (its own records), with the newcomer's own ENTRY naming it once that arrives: an entry naming the phone as voucher from anyone else is never vouched for.

### Attribution
Attribution says who counts. A phone builds the group's **vouch tree** from the slots it holds, breadth first:
- **Root**: the founder, a member of whom the phone holds a well-formed FOUNDER entry (from the founder, or on the inviter's word: the entry proves its own key, since the group id derives from it). Its row is its newest FOUNDER entry; any other own statement of the founder's key is ignored, so the founder can leave and rejoin but can neither dissolve the group nor move the root.
- **Children** of an attributed member V: every member M not yet placed that V vouched for (a first-hand or hearsay slot of M from V) and whose own newest statement, if the phone holds one, names V, or names a voucher that has not vouched for M (an unknown `via` names none). So a member's own statement picks among the vouchers that vouched for it, but a member cannot detach itself, or the members it brought in, by naming nobody. Each level is taken in order of Ed25519 key as unsigned bytes; a member is placed at its first place in that order. Vouch cycles end.
- A member is **attributed** iff it is placed, and **active** iff attributed and its row is ENTRY. Statements about members that are not placed (vouched only by a key the tree does not reach, a vouch ring, a self-statement with nobody's vouch) are stored and merged, and never counted, shown, fanned out to or made pair peers.
- A member **rests on the inviter's word** if a hearsay slot places it or any member on its path from the root. For mutes, every such member hangs under the inviter (*Size*).
- A LEAVE is about the member itself: a member that left keeps its place, its earlier invitees keep theirs, and its later vouches still place newcomers (under it, where one mute hides them).
- **Heard from**: the phone holds the member's own statement. A member counted on a vouch alone has not yet written to this phone; apps show that (a vouch needs only the voucher's word, §7).
- Attribution is a function of the statements a phone received, so phones that received the same statements agree. It is not a §11 validity rule (which packets are valid still depends only on their bytes): membership is what members told this phone, and it never depends on contacts, mutes or clocks.
- Anyone can mint identities, but a made-up member counts only under a member that vouched for it to this phone (or under one of its own made-up members, which hangs under that member): one *mute with everyone they brought in* hides them all (*Size*). Nobody can hang a made-up member under someone else in another member's view: that needs the named voucher's own DM. An inviter can do it in its own invitee's view, on its word, where the made-up member rests on the inviter's word and hangs under the inviter for mutes, until the named voucher's own statements replace the hearsay.
- Tree order (used for invite rows and member lists; the work bound in *Size* shares fairly down the same tree): breadth first from the root, each level by Ed25519 key as unsigned bytes.

### Pair tags in groups
§16 *Pair tags* has the rules: a member may tag mail to a co-member with the pair tag from the first bundle (the **group proof**: by the sender's own roster, the recipient and the sender are both active members of one group), and every member keeps the co-members it tracks as pair peers while it is in the group (the receiver obligation). Fan-out never uses intro tags or hint 0.

The group proof shows that the recipient is in a group the sender is in, not that the recipient already counts the sender. A member M that has not yet got the vouch for a newcomer N cannot match the pair tag of N's first bundles: they are relayed unopened, and M marks them seen. N therefore treats every member as **unconfirmed** until it holds proof that the member holds N's card (an authenticated MESSAGE from it, or an ACK from it of any of N's MESSAGEs), and:
- each digest to an unconfirmed member carries N's roster entries again (its own ENTRY, small), on the digest schedule (1 h, 6 h, then daily) whether or not an earlier copy is still carried;
- once a member is confirmed, every item last sent to it before that moment and still unacknowledged is sent once more, at once.

M counts N once the inviter's vouch reaches it (*Fan-out and digests*); the next of N's digests then opens at M, its ACK confirms M, and N's lines follow. The bound is therefore one digest period after the vouch reaches M, not the first MESSAGE's lifetime.

## 28. Place boards

Pilot, separate from §14. HELLO bit 12 opts into link-local type 0x0B on BLE only, disabled when revealing a stable ID in HELLO. A frame is 1–10240 UTF-8 bytes. These frames have no mesh forwarding, packet-store entry, Harbor delivery or link-usefulness credit. The optional encrypted feed below carries only signed events. Each link has 24 receive credits, replenishing at four per second. A frame costs 1 + floor(bytes / 2048). The asynchronous handler has a bounded inbox.

All keys, signatures, nonces, hashes and encoded strings use canonical unpadded base64url. Keys are 32 bytes, signatures 64 bytes. In the forms below, dot separates fields, names use the §8 name policy, and a final signature is Ed25519 over ASCII `meshchat/v1/place/` followed by all preceding fields with their separators, excluding the last dot. Check signatures using StrictEd25519. Public place records are transferable. No personal identity key is used.

- `SPH1.host` is the venue key pinned by the visitor through a separate channel. `SPP1.board` is the publisher key pinned separately with a local display name. A board is identified by a fresh creator public key, independent of its title.
- `SPG1.board.host.encodedName.sig` is the creator’s authorization for a specific host. The target checks the signature and its own key and must approve locally. Only a hosting device offers these grants.
- `Q.client` offers a fresh ephemeral X25519 key. The host replies with `L.client.host.server.encodedOffers.sig` using a fresh ephemeral server key and the pinned host’s signature. Offers are one to eight comma-separated `grant:voteCount` entries. Match the outstanding challenge within 15 seconds, verify each grant for this host, and consume the challenge. Refresh every 30 seconds. Remove listings on disconnect, untrust, replacement, or after 65 seconds without refresh. A Bluetooth relay or a relocated host can extend presence beyond a venue.
- For each exchange, derive 64 bytes via HKDF-SHA256 over X25519 shared secret, salt raw client key followed by raw server key, info `meshchat/v1/place/session`. Reject invalid agreement. First 32 bytes protect uplink and last 32 protect downlink. `U.counter.ciphertext` or `D.counter.ciphertext` uses ChaCha20-Poly1305, AAD `meshchat/v1/place/frame`, with the positive decimal counter as a 12-byte big-endian nonce. Counters start at one per direction, with gaps permitted. Reject repeated or decreasing counters. Ciphertext includes the tag.
- Uplink `J.board.member.server.sig` proves possession of the visitor’s board key over the current challenge. A hosting device returns `P.board.member.sig` signed by the host. The visitor saves membership after an explicit Join and a validated reply. Reconnecting members prove the same key. Listing and admission sessions end with the direct link.
- After admission, exchange `I.board.ids` with comma-separated first 12 characters of each base64url SHA-256 event ID. The host returns its inventory and each side sends up to four missing events per exchange as `A.board.record`. Inventories are hints. A record is `signedEvent~grant~passSignature` with a creator record using `-~-` for the last two fields. Match board identifiers and verify creator grant, host pass and author signature. Hash the full UTF-8 record for its ID.
- `E.board.author.seq.ms.parent.encodedText.sig` posts up to 768 UTF-8 bytes. Parent is a root record ID or `-` for a new thread. `V.board.author.seq.ms.target.vote.sig` is an absolute vote of -1, 0 or 1 on a post or comment, or 0 or 1 on the board (`-`). Per author and target retain the greatest sequence, breaking ties by lexicographically greatest record ID. Sequence and epoch milliseconds are positive decimal integers. A zero vote stays as a tombstone. No claim of one vote per person. Each board retains a rolling local window of 512 slots including votes. Vote replacements retain their slot. A newer event can replace the oldest unqueued slot by (time, ID). If all slots are queued, wait for an upload before accepting another new slot. This window is a pilot bound. Votes, including zero tombstones, can age out. The sealed snapshot keeps up to 512 additional discarded vote positions as (hashed slot, highest sequence, ID) to reject older replays. Older histories can diverge beyond this bound.

### Optional remote Place feed, pilot v2

Discovery, host trust, admission and publisher checks remain local. Internet Relay consent and the per-board switch are both required. A new encrypted local snapshot stores the board capability, enabled state, pending signed event IDs, gateway generation and weekly cursors alongside the board identity. Read old snapshots as disabled. The creator issues a fresh approval for **each** upgraded host. An existing member keeps their pass and proves their board key again on a trusted local link. Receiving a feed response never creates a book, lists a host or verifies a publisher.

Use the same encoding and signature context as above. In the following derivations `ctx(x)` means UTF-8 `meshchat/v1/place/` followed by x. All HKDFs are SHA-256 with 32 output bytes.

1. The venue presents `SPH2.host.box.sig` with a separate X25519 public box key signed by its pinned signing key. Legacy SPH1 codes support local-only grants. The creator generates a random 32-byte secret per board, signs `C2.board.secret.sig` and uses that same capability for each approved venue. The normal public SPG1 grant, pass and event format remain unchanged.
2. `SPA2.encodedGrant.ephemeral.ciphertext` wraps the capability for one venue. With a fresh X25519 ephemeral key, derive the wrapping key using the shared secret, salt raw ephemeral public key followed by raw box public key, and info `ctx(wrap2)`. ChaCha20-Poly1305 uses a zero 12-byte nonce with this single-use key and `ctx(grant)` as AAD. Verify the grant, target and creator signature on the capability. The host sends `K.board.capability` only down the encrypted local session after issuing P for J. Accept K for a known local session and saved book after validating the creator signature and board. Never place the capability in listings, events or a public code.
3. For week `w = floor(unixMs / 604800000)` derive a root from the secret, salt raw board key and info `ctx(feed2/w)` with decimal w. Use HMAC-SHA256 under the root for route `ctx(route)`, token `ctx(event) || body` and cell key `ctx(cell) || token`. Body is a signed event record right-padded with zeros to 2400 bytes. A cell is the 32-byte token followed by ChaCha20-Poly1305 ciphertext and tag, using route as AAD and a zero 12-byte nonce with the per-body key. Retries reproduce the same cell within that week. Verify the token and the full signed event locally. A valid envelope alone confers no posting authority.
4. Use a separate padded OHTTP POST to `/v1/place`. Request is `route[32] || u32 generation || u64 after || u8 count || count × cell[2448]`, at most 8 uploads. Response is `u32 generation || u64 next || u8 flags || u8 count || count × cell[2448]`, at most 32 cells. Integers are big endian, cursors nonnegative signed-range. Flags bit 0 confirms the whole upload batch including duplicates, bit 1 signals more results. Other bits are zero. On generation mismatch start at cursor zero. Return increasing sequences through the last returned record. Read the current and previous weeks independently. No per-reader ACK or deletion exists.
5. Refused batches leave existing entries readable and uploads pending. Duplicate retries never extend retention. Gateway rows expire after seven days. New clients back off if the optional endpoint is absent or busy. Publish only local authorship. Commit validated merges, queue changes and cursors in the same sealed local snapshot.

A gateway can link activity under one opaque weekly route and observe volume, approximate timing and repeated ciphertexts. Possession of the secret enables decryption and sharing. Removing a local copy cannot revoke a shared secret. Review capability handling, rotation, traffic analysis, denial of service and window eviction before wider rollout.
