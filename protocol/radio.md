# Short radio messages and acknowledgments

[Shallop cryptographic protocol v1](../PROTOCOL.md) · iOS 1.0.0 (1)

## 22. LoRa (partial: LF prefix, `0x20` wrapper, SHORT_DM and its ACK)

All integers are big-endian. The outer mesh packet type is `0x20`.

### LF frames and the common prefix
An **LF frame** is what crosses the LoRa air. A carrier (a Meshtastic Data payload on portnum 300, a MeshCore group datagram, our own boards' node link, which carries the whole `0x20` packet in DATA frames, §25) carries its bytes unchanged. On BLE, Wi-Fi Aware and inside the router the same bytes travel as the payload of a `0x20 LORA_FRAME` packet (below).

Every LF frame starts with 6 bytes whose layout is **frozen for every lfVersion and every class**:

```
off size field
0   1    LF fmt        = lfVersion << 5 | class       lfVersion 1: 0x21 CHANNEL, 0x22 retired, 0x23 ACK, 0x24 reserved, 0x25 SHORT_DM
1   1    meta          = lifeCode << 4 | flags        flags 0 in lfVersion 1
2   4    createdAtSec  u32, unix seconds, sender clock
```

- The first byte is called "LF fmt", never "type": its values look like PacketTypes but are a separate space (§2).
- **lifeCode** gives the lifetime in seconds: 0 = 300, 1 = 900, 2 = 1 800, 3 = 3 600, 4 = 7 200, 5 = 21 600, 6 = 43 200, 7 = 86 400, 8 = 172 800, 9 = 604 800, 10 = 2 592 000, 11 = 7 776 000, 12 = 31 536 000. Codes 13–15 are malformed in every lfVersion. Each class caps it further (SHORT_DM and its ACK: ≤ 10).
- **Header agreement, frozen too.** A frame's `0x20` header is a pure function of its bytes in every lfVersion and class: `createdAtMs = createdAtSec · 1000`, `lifetimeSec` = the lifeCode's lifetime, and `recipientHint` = frame bytes `[6,10)` (0 for a frame shorter than 10 bytes). So every node that hears one frame on the air builds the same packet, whether or not it knows the frame's class. (A SHORT_DM's `[6,10)` is its `loraTagTo`; an LF ACK's is the first 4 bytes of `ackedRef`.)
- **Checks, in this order** (every node that knows §22):
  1. *Prefix.* The frame is at least 6 bytes, its lifeCode is 0–12, and its `0x20` header agrees with it as above. Otherwise the packet is **malformed** (dropped, §1).
  2. *Opaque.* A frame with an unknown lfVersion, a class this build does not implement (unknown, reserved or retired, `0x22` included, and CHANNEL when unsupported) or nonzero `flags` is **Opaque**. Nothing else is checked: its length, layout and lifetime cap belong to a version this build does not know. It is stored and relayed like any mesh packet, never delivered, so a later lfVersion or class crosses this build's relays. Local policy, as §11.1: a node stores an Opaque frame only if it lives at most 30 days and is at most 255 bytes (the LoRa PHY's payload limit, which no carrier exceeds); a longer-lived or larger one is marked seen until its own expiry and not stored.
  3. *Known class.* The class's own rules (*SHORT_DM* *Validity*, *ACK* *Malformed*). A frame that breaks them is **malformed**: *malformed* is kept for a known value that breaks its own layout.
- **Opaque frames on LoRa.** A carrier may inject an Opaque frame that fits it, so that a later class also crosses older guest radios: at most once per frame per node, last in its queue and only from leftover budget, never retried (no ACK this build knows can end it). A node that hears an Opaque frame on LoRa puts it into the mesh at ttl 8.

### The `0x20 LORA_FRAME` packet
| Header field | Value |
|---|---|
| version | 1 |
| type | `0x20` (mesh, **not** ackable, §2) |
| flags | 0 (§11.8) |
| ttl | DIRECT class: relays clamp to 32 (§5). A SHORT_DM or LF ACK starts at 32, also when a node wraps one it heard on LoRa or fetched from a mailbox; an Opaque frame heard on LoRa starts at 8; other classes use their own limits |
| packetId | content id (§1) |
| createdAtMs | `createdAtSec · 1000` |
| lifetimeSec | the lifeCode's lifetime |
| recipientHint | frame bytes `[6,10)`, in every class (*Header agreement* above): a SHORT_DM's `loraTagTo`, an LF ACK's `ackedRef[0,4)`; 0 for a frame shorter than 10 bytes |
| payloadLen | the frame length |
| payload | the frame |

- The content id is a pure function of the frame. Every node that hears one LF frame on the air builds the same packet, so the router deduplicates the copies. The id is never sent on the air.
- A node that implements §22 checks a `0x20` packet as *Checks* above says.
- Builds that do not know §22 relay `0x20` as an unknown mesh type (§11.1), with the 30-day cap and the DIRECT ttl clamp that `0x20` has on every build from 2026-12-11 (§2, §5, §11). A 30-day frame therefore crosses them; a build from before that date dropped it at the first hop, and none relays `0x20` outside the owner's test phones.

### SHORT_DM (LF fmt `0x25`)
A direct message over LoRa: one fixed 160-byte frame with up to 57 bytes of body, or a *series* of 2–4 such frames with up to 224 bytes (*Series* below), to a **proven pair** only (§16). One frame lives 30 days; renewals at later steps carry the message on while its v1 twin is renewed, up to 451 days after sending (*Renewal*). It is a second copy of a v1 MESSAGE, never a replacement: the sender sends the v1 MESSAGE as usual. It carries **no signature** of any kind (no Ed25519, no card signature). Only its recipient can tell who wrote it, by a tag only the two ends can compute (§3 *DM authentication*), so nobody holds transferable proof of who wrote it. It replaces the signed DM `0x22`, which is retired.

```
off size field                 seen by relays
0   1    LF fmt = 0x25          yes
1   1    meta                   yes   lifeCode ≤ 10 (at most 30 days); flags 0
2   4    createdAtSec           yes   m + k · 2 419 200 + 60 · stepOffset(k), m = floor(sentAtMs / 60 000) · 60: a whole minute (Renewal below)
6   4    recipientHint          yes   loraTagTo(R) for the frame's hour (§16 LoRa pair tags)
10  8    ackCommit              yes   SHA-256("meshchat/v1/ack" ‖ ackSecret)[0,8)
18  32   enc                    yes   HPKE encapsulated key
50  110  ct                     no    the sealed 94-byte inner, plus its 16-byte AEAD tag
                                      total: exactly 160 bytes

inner (94 bytes, sealed):
    16  ackSecret     fresh, random; never the v1 twin's
    2   sentMsRem     u16, sentAtMs − m · 1000, 0–59 999 (m the sending minute; equal to createdAtSec on a first frame)
    1   contentType   §2 registry; 0x01 = UTF-8 text
    1   dmFlags       bit 0 urgent; bit 1 series part; bits 2–5 renewal step k (0–15); bits 6–7 sent as 0
    1   bodyLen       N ≤ 57
    N   body          bit 1 clear: the whole body. Bit 1 set: 1 part byte ‖ N − 1 bytes of the body (Series below)
    p   padding       p = 57 − N zero bytes
    16  tag           HMAC-SHA256(dmKey(S→R), transcript)[0,16)

transcript = "meshchat/v1/lora-tag" ‖ frame[0,50) ‖ R.ed25519 ‖ R.x25519 ‖ S.ed25519 ‖ S.x25519 ‖ inner[0,78)      276 bytes
```

- **Seal.** HPKE base mode with the §3 suite (`0x0020`, `0x0001`, `0x0003`) to the recipient's X25519 public key. `info` = `"meshchat/v1/lora-seal"` ‖ frame[0,18); `aad` = empty; plaintext = the inner (94 bytes); `enc ‖ ct` = frame[18,160). A fresh ephemeral key per frame, as for a MESSAGE.
  - **Not forward secret.** The seal goes to the recipient's long-term X25519 key, and a SHORT_DM is public on the air and in internet logs (§7 *Long-range copies are public*) for as long as anyone keeps them, while its renewals carry the message for up to 451 days. Whoever later gets the recipient's private key (a seized or copied phone) opens every SHORT_DM ever sent to it that someone logged, and can check (and forge) their tags. The fresh ephemeral key does not help against that. The same holds for every v1 MESSAGE until prekeys (§16); the difference is that a SHORT_DM is far more likely to have been logged.

- **Hour.** `hour = floor(createdAtSec / 3 600)`, the hour of the `0x20` header's `createdAtMs`, as §16 uses.
- **Tag.** `dmKey(S→R)` is §3's, unchanged (HKDF info `meshchat/v1/dm-auth`). S is the sender, R the recipient; the transcript names both ends' keys in that order, so a frame cannot be reflected to its sender or redirected to a third party (the §3 arguments carry over). It covers `enc`, so the inner cannot be moved to another seal. 16 bytes (128 bits) is ample for a frame that lives at most 30 days.
- **Time.** `sentAtMs = (createdAtSec − k · 2 419 200 − 60 · stepOffset(k)) · 1000 + sentMsRem`, with `k` = `(dmFlags >> 2) & 0x0F`, the renewal step, and `stepOffset` from *Renewal* (both 0 on a first frame). Only the minute is in the clear, so the frame's clear time does not match its v1 twin's to the second. A sender whose `sentAtMs` is negative, or at or past 2^32 seconds, cannot send a SHORT_DM.
- **One-shot Outpost copy (2026-12-13).** A proven-pair text of at most 57 bytes after supported packing can have one extra copy, with no renewal. Its lifeCode is the largest existing code within the original lifetime. This limits retention and can reveal a lifetime bucket. The router keeps at most 128 pending sealed copies in memory. It waits for the normal release hold, the one-hour age threshold and a ready OUTPOST link. A restart before release retains ordinary MESSAGE delivery. A released copy is stored before forwarding. On a new Outpost connection during this process the compact copy gets the first offer. The original remains requestable and gets a fallback offer after two minutes if still outstanding. A valid LF ACK must match the expected complete receipt id saved with the original and the held compact copy before reporting delivery. The receiver uses ordinary content dedup across both copies and emits its LF ACK only after successful local delivery or a prior delivery of that content. Series transmission and scheduled renewals are outside this profile.
- **Lifetime.** lifeCode 0–10 (5 minutes to 30 days) is valid. The renewable sender profile uses **lifeCode 10 (30 days)** on every frame, every series part and every renewal, whatever its v1 twin's lifetime (2026-12-11; before, it followed the v1 twin). Why: renewal steps are 28 days apart and each step starts 1–3 days before the previous step's frames expire (*Renewal*), which holds only if every frame lives 30 days; a frame tied to today's 48-hour v1 twin would cover 2 of every 28 days and leave the long-range copy dead for the rest. The long-range copy is the one that rides mules and strangers' meshes, where days decide whether it arrives, and it costs a relay 160 bytes (its ACK purges it, and twin retire, §3, clears it once another copy arrived). One lifeCode for every SHORT_DM also keeps the clear lifeCode from telling messages, or senders, apart. Lower codes stay valid (every node stores and relays them) and are left to a later sender rule, such as disappearing messages. Its ACK copies the lifeCode (*ACK* below).
- **Renewal.** A SHORT_DM renewal (§5 renewal) is a new frame with the same `sentAtMs`, `contentType` and body (for a series, the same part, and only parts not yet ACKed) and a fresh `ackSecret`, tagged and sealed once (§5). It names a **renewal step** `k` (`dmFlags` bits 2–5, 0–15) and has `createdAtSec = m + k · 2 419 200 + 60 · stepOffset(k)`, where `m = floor(sentAtMs / 60 000) · 60` is the sending minute: step `k` starts about `k` · 28 days after it. A first frame (and every part of a first series) has `k = 0`.
  - **Step offset** (2026-12-11). `stepOffset(0) = 0`; for `k ≥ 1`

```
    stepOffset(k) = u32(HMAC-SHA256(dmKey(S→R), "meshchat/v1/lora-step" ‖ u8 k ‖ u16 sentMsRem ‖ u8 contentType)[0,4)) mod 1 440      minutes, 0–1 439
```

    with §3's `dmKey(S→R)` (S the sender, R the recipient) and the frame's own `sentMsRem` and `contentType`. Only the two ends can compute it, so nobody else can find a message's sending minute from a renewal's minute (*What relays see*). It uses only fields that every part of a series shares, so the parts renewed at one step keep one `createdAtSec`, hour and `loraTagTo`, and renewals within one step (copies lost or evicted early) get the same minute. The receiver computes it after HPKE opens, for each candidate sender P (*Receiver* step 2), with `dmKey(P→self)`: one more HMAC per opened frame. It is keyed rather than carried because the 94-byte inner has no spare bits: carrying the age would have cost 3 bytes of body in every frame.
  - **Which step.** The sender uses the latest step that has started by its own clock: the largest `k ≤ 15` with `m + k · 2 419 200 + 60 · stepOffset(k) ≤ now` (seconds), so a frame never claims a time ahead of the sender's clock (§5 *Clock skew*). A step whose `createdAtSec` would reach 2^32 is not used.
  - **When.** The sender renews at each step start. Step `k` starts `2 419 200 + 60 · (stepOffset(k) − stepOffset(k − 1))` s after step `k − 1`, so between 1 and 3 days before step `k − 1`'s frames, which live 30 days (*Lifetime*), expire, as a v1 renewal comes before its copy's expiry. At each step start the sender renews every frame of the message that still lacks an ACK, and only while the message is undelivered (*Sender* in *Series*, §3 DELIVERY_ACK *Twin retire*). A sender that was off for a while renews at the current step on its next run (a frame made late in its step expires 30 days after the step's start, sooner than 30 days after that run).
  - **Horizon.** The sender renews a SHORT_DM only while it renews the v1 twin (§5 renewal). It stops when the v1 renewals stop (delivery, the user's cancel, the renewal horizon; a user who restarts renewal restarts both) and after step 15, so the long-range copy follows the message for up to 451 days after its sending minute (step 15 starts by `m + 36 288 000 + 86 340` s and lives 30 days: it expires by `m + 38 966 340` s). Past that, the v1 renewals carry the message alone.

  - **Dedup.** A receiver takes the step and its offset off (*Time*), so every renewal, at any step, has the same `sentAtMs` and so the v1 twin's dedup key, and the message shows once (*Receiver* step 5). The tag covers `createdAtSec` (frame[0,50)) and `dmFlags` (inner), so only the sender can make a frame whose step and minute agree; nobody can move a frame to another step or time.
  - **Validity.** A renewed frame's clear bytes follow the same rules as any SHORT_DM (*Validity* below): its `createdAtSec` is a whole minute (`2 419 200` and the offset are whole minutes), and its sender gives it lifeCode 10 (*Lifetime*; any lifeCode 0–10 is valid). Relays of every version store, relay and expire it as a frame with a later minute; they never see `k` or the offset.

**Sender.**
1. Only to a proven pair: a SHORT_DM goes to R only when §16 lets the sender put `tagTo(R)` on a MESSAGE (an authenticated MESSAGE from R, or the group proof). The frame has no room for the sender's keys, so the recipient must already hold them, and §16's receiver obligation keeps them.
2. Only when the whole body of the v1 twin fits: same `sentAtMs`, `contentType` and body, in one frame (N ≤ 57 bytes) or as one series (58–224 bytes, *Series* below). Never a shortened body: it would have another dedup key and show twice.
3. Seal once (§5): persist the 160 bytes and resend exactly those, also after a crash. A retry changes only the carrier's wrapper, never the frame: a new Meshtastic packet id drawn from a CSPRNG (never derived from the radio's node number or from earlier ids), or a new MeshCore attempt byte drawn at random.

**Validity, from the frame's own bytes.** A `0x20` packet with LF fmt `0x25` is **malformed** (dropped, as §1) when the frame is not exactly 160 bytes, its lifeCode is above 10, `createdAtSec mod 60 ≠ 0`, or its header disagrees with it (`createdAtMs`, `lifetimeSec`, or `recipientHint` ≠ frame[6,10)). Nonzero `flags` make it Opaque (above). Every other SHORT_DM is **valid**, and every node judges it only that way: it is stored, relayed, deduplicated by content id and evicted at its expiry or on a matching ACK, like any mesh packet. Whether a node can open it, and the node's contacts, blocks and mutes, never change that.

**Receiver.**
1. **Match.** For each pair peer P (§16), the node computes `loraTagTo(itself)` under `pairKey(self, P)` for the frame's hour (cached per hour). It never matches the tags of mail it sends. No match: the frame is not for this node, and it is relayed. §16's rule for tags that fail 3 times an hour applies.
2. **Open.** HPKE opens with the node's own X25519 private key (once: it does not depend on P). The node then accepts the frame from P only if all of these hold:
   - `bodyLen ≤ 57` and the padding is all zero;
   - `sentMsRem ≤ 59 999`;
   - `createdAtSec ≥ k · 2 419 200 + 60 · stepOffset(k)`, the offset computed with `dmKey(P→self)` (*Time*, *Step offset*), so the sending minute is not negative;
   - if `dmFlags` bit 1 is set and bits 6–7 are clear, the part byte is well formed (*Series* below): `bodyLen ≥ 2`, a count of 2–16 (low nibble not 0), index < count, and, for a count of 2–4, `bodyLen = 57` on every part but the last;
   - `SHA-256("meshchat/v1/ack" ‖ ackSecret)[0,8)` equals `ackCommit` (constant-time compare);
   - the tag equals `HMAC-SHA256(dmKey(P→self), transcript)[0,16)` with the node's own keys as R and P's as S (constant-time compare).

   If several pair peers match the 4-byte hint in that hour, it checks the tag for each, at most 4. The sender is the P whose tag verifies.
3. **Not opened.** A frame that matched but fails step 2 is treated as not for this node: relayed, never delivered, never ACKed (the hint may collide with another pair's, or be copied onto junk).
4. **Undeliverable is not invalid.** A SHORT_DM does not carry its sender's keys, so a node that no longer holds the sender as a pair peer cannot open it. It stays valid and is relayed until it expires; the v1 twin delivers alone. §16's obligations keep this case rare.
5. **Delivery.** The receiver delivers at most once per (sender Ed25519 key, dedup key), exactly as §5 renewal, with the dedup key built from `sentAtMs` (*Time*: the renewal step and its offset taken off), `contentType` and body. A SHORT_DM, its renewals at every step and its v1 twin therefore show once, in whichever order they arrive. It keeps a delivered record for the SHORT_DM as for a MESSAGE (§5) and ACKs **every** copy: the SHORT_DM with an LF ACK (below), the v1 twin with its DELIVERY_ACK. An unknown `contentType` is delivered as unsupported and ACKed (§11.3). `dmFlags` bit 0 (urgent) is a display hint. A frame with bit 1 set is a series part and is never shown on its own (*Series* below).
6. **Unknown `dmFlags` bits.** Bits 6–7 are reserved and sent as 0 (bits 2–5 are the renewal step, which every SHORT_DM receiver reads, *Renewal*). A frame that opens and authenticates with any of them set, or a series part whose count is 5–16, is delivered as *unsupported* ("Update Shallop to see this"), never as text, and ACKed, like an unknown `contentType` (§11.3). An app shows at most one such entry per (sender, `sentAtMs`) and drops it once it shows a readable message from that sender with that `sentAtMs`. So a later bit, whatever it changes (a longer series, another body layout), can never make this build show parts or raw bytes as messages. A sender sets a later bit only toward phones known to understand it (as §11.7 does for contentTypes).
7. Mutes and blocks are display filters applied after acceptance.

### Series (`dmFlags` bit 1)
A body of 58–224 bytes goes as a **series** of `count` = ⌈L / 56⌉ SHORT_DMs (2–4), so that a text of up to four frames reaches its recipient over LoRa as one message, deniably, and is shown once with its v1 twin.

**Layout.** Each part is a complete SHORT_DM as above, with `dmFlags` bit 1 set and its body split as:

```
1        partByte   index << 4 | (count − 1)       index 0 … count − 1
N − 1    piece      body[56 · index, min(56 · (index + 1), L))
```

- Every part but the last has `bodyLen = 57` (a full 56-byte piece); the last has `bodyLen = 1 + (L − 56 · (count − 1))`, 2–57. The split is therefore fixed by the body: there is exactly one series for a given body.
- Every part of one series carries the same `sentAtMs`, `contentType` and `dmFlags` bits 0–1. Parts sent at one renewal step also share `k` and so `stepOffset(k)`, hence the same `createdAtSec`, hour and `loraTagTo`; a part renewed at a later step has that step's (*Renewal*). Each part has its own fresh `ackSecret`, its own HPKE seal and its own tag. Each part is sealed once and its 160 bytes persisted (§5).
- The layout leaves room for a count of up to 16; this version uses 2–4 (224 bytes). Counts 5–16 are reserved: receivers deliver them as unsupported (*Receiver* rule 6).
- A sender never gives two different bodies with the same `contentType` the same `sentAtMs` toward one recipient (it moves the later one by a millisecond), so a series is named by its sender and those fields alone.
- **Released together.** The sender releases every part of one series (or of one renewal step) to the mesh at the same moment. A guest node treats SHORT_DMs that share (`createdAtSec`, `recipientHint`) and reach it within 60 s of each other as one group: it admits the group to its budget all or none and injects the frames back to back at its normal spacing, all within 3 spacings plus 60 s of the first. A cap or a back-off never splits a group: a group that does not fit waits whole, for at most one hour, then goes as single frames (local policy for every guest node). Frames of one group look alike to the guest node whether they are one series or not, and it needs to know no more.

**Binding and authentication.** There is no series id and no signature. Each part is authenticated on its own by its 16-byte tag under `dmKey(S→R)` (*Tag* above), which covers the part byte, `sentAtMs`, `contentType` and the piece. Parts join only if they authenticate from the same sender and carry the same (`sentAtMs`, `contentType`, count), with `sentAtMs` taken from *Time* (step and offset off), so parts of different renewal steps join. So only the sender (or the recipient itself, as for any DM) can make a part that joins a series, and nobody else can add, change, reorder or move a part to another series; a relay can only withhold one, as it can withhold any packet. The tags are deniable exactly as a single SHORT_DM's are: nobody can prove to a third party who wrote any part or the whole.

**Receiver.** After a part passes *Receiver* steps 1–2 (sender P):
1. **Hold.** The series key is (P's Ed25519 key, `sentAtMs`, `contentType`, count). The node stores the first piece it accepts for each index durably before it ACKs the part. A later copy of an index it already holds (a renewal, or a re-sent part) is ACKed but its piece is not stored again; if that piece differs, which only the sender could cause, the first one stays.
2. **ACK per part.** Every accepted part copy is ACKed at once with its own LF ACK, and gets a delivered record (its `ackSecret` and expiry, §5) so the ACK can be re-issued. Relays and guest radios then purge and stop retrying each part as it arrives, and a renewal only has to resend the parts not yet ACKed.
3. **Join.** When every index 0 … count − 1 is held, the node joins the pieces in index order into the body and delivers it as *Receiver* step 5 does, by (P, `SHA-256(i64 sentAtMs ‖ u8 contentType ‖ body)[0,16)`). That is the v1 twin's dedup key, so the message shows once whichever copy is first, and not again if the twin was already shown. Then it drops the pieces. The series is urgent if any held part has bit 0 set. An unknown `contentType` is delivered as unsupported once the series is complete (§11.3).
4. **Missing parts.** Nothing of a series is shown before it is complete: never a piece, a partial text or a placeholder. Held pieces are kept until `m + 38 966 400` s (`m` the sending minute, *Renewal*: 451 days, step 15's latest start, 420 days plus 1 439 minutes, plus its 30-day life, rounded up to a whole day), the latest any part or renewal of that series can live, and then dropped without showing anything; the v1 twin (or its renewals) still delivers the message. A node may drop them sooner once it has shown the message from P with that `sentAtMs` and `contentType` through another copy. Pieces only come from authenticated pair peers; a node may bound how many incomplete series it holds per sender, dropping the oldest first.

**Sender.** The sender counts the message delivered when it verifies the DELIVERY_ACK of any v1 copy, or LF ACKs that together cover every index of the series (from any copies), each checked against the full `ackSecret` it recorded for that copy (*ACK*, *Sender's check*). ACKs for some parts only mean "partly through": it renews only the parts that lack one (*Renewal* above). Once the message is delivered, it may retire every copy still out (§3 DELIVERY_ACK *Twin retire*).

### ACK (LF fmt `0x23`, 30 bytes, clear)

```
off size field
0   6    prefix       0x23, then meta and createdAtSec copied from the SHORT_DM (frame[1,6))
6   8    ackedRef     the SHORT_DM's 0x20 packet id[0,8)
14  16   ackSecret
```

- **Canonical.** An ACK is a pure function of (SHORT_DM, ackSecret): every copy has one content id, and it expires with the SHORT_DM. Its `0x20` header's `recipientHint` is `ackedRef[0,4)`, its frame bytes `[6,10)` (*Header agreement*), so a sender can also tell the receipts of its own frames in sync. A recipient asked again sends the same bytes again, never a variant.
- **No signature.** The preimage is the proof, as in v1 (§3 DELIVERY_ACK).
- **Any node holding the SHORT_DM** checks an ACK whose `ackedRef` names it: its prefix bytes `[1,6)` equal the SHORT_DM's, and `SHA-256("meshchat/v1/ack" ‖ ackSecret)[0,8)` equals its `ackCommit` (constant-time compare). Match: it purges the SHORT_DM. Mismatch: it drops the ACK as forged and keeps the SHORT_DM. A node that holds the ACK but not the SHORT_DM keeps the ACK until it expires, and checks the pair if the SHORT_DM arrives, as §3 DELIVERY_ACK does.
- **Sender's check.** The 8-byte `ackCommit` is what a relay can check, and it is enough there: a forger needs a second preimage (about 2^64 work) per frame and gains only the purge of that one frame. The sender checks more: it counts an LF ACK as a receipt for its own SHORT_DM only when the ACK's 16-byte `ackSecret` equals the one it recorded for that copy (§5 *Own-message records*, *Copies*), compared in constant time. So a forged ACK can never make it show *Delivered*, stop renewing, or retire its other copies (§3 *Twin retire*) and so give away their real secrets.
- **Malformed** (LF fmt `0x23` with `flags` 0; nonzero `flags` make it Opaque, *Checks*): a frame that is not exactly 30 bytes, a lifeCode above 10, `createdAtSec mod 60 ≠ 0`, or a `0x20` header that disagrees with it (`createdAtMs`, `lifetimeSec`, or `recipientHint` ≠ frame[6,10)). These mirror the SHORT_DM's rules, whose prefix an ACK copies, so every build judges an ACK alike from its own bytes. A well-formed ACK whose SHORT_DM a node does not hold is valid and kept (above); one whose prefix or secret does not match the SHORT_DM it names is dropped as forged by a node that holds that SHORT_DM.
- `0x20` is not ackable (§2), so a DELIVERY_ACK never purges a SHORT_DM. Builds that do not know §22 do not purge on an LF ACK either: they keep the SHORT_DM until its own expiry (at most 30 days, the §11.1 cap for `0x20`).
- **Re-issue.** A recipient that gets another copy of a SHORT_DM it already delivered, while it holds no LF ACK for it and the frame has not expired, sends that frame's LF ACK again (the same bytes), only on the link the copy came on (never flooded), at most once per frame per 12 hours, within §5's per-link and node-wide re-issue limits (§5 *Local delivery*); on a guest lane the *On LoRa* rules below still apply (at most one injection per SHORT_DM per node). The first ACK does not count toward that limit. So a lost first ACK is answered at the sender's next retry, while anyone who logged a frame and transmits it again in another area learns at most twice a day per frame whether its recipient is within reach there (§7 *Long-range copies are public*).

- **Per part.** Each part of a series is its own SHORT_DM with its own `ackSecret`, so it has its own ACK (*Series* above).
- **Twin retire.** The SHORT_DM's sender may send this ACK itself, byte for byte the recipient's, once another copy of the message was delivered (§3 DELIVERY_ACK *Twin retire*). Relays purge on it as on the recipient's.

## Radio owner control over BLE

The phone’s optional Meshtastic interface talks to a paired Shallop V4 board. This exchange protects the local control link. The board handles the separate over-the-air channel. It uses an independent owner seed, never a Shallop messaging identity or a channel key.

1. Provision a random 32-byte Ed25519 owner seed O separately from the app’s contact keys. The phone reads a fresh 16-byte challenge C from the board and starts a per-session sequence number at zero. Let Q be the four-byte **little-endian** encoding of the sequence number. Stop before the value 0xffffffff.
2. Compute `T = HMAC-SHA256(O, "Shallop-V4-owner-transport")`. For every request choose an independent random 16-byte salt S. Derive `K = HMAC-SHA256(T, "Shallop-V4-owner-ota-v2" ‖ C ‖ S)`.
3. Let B be the operation byte and its arguments. Operation 1 requests status. Operation 2 carries a UTF-8 channel command (join, say or leave). Operation 3 reads the inbox at a one-byte offset. Join carries the name and the lowercase hexadecimal channel key separated by spaces. The channel key is 16 or 32 bytes and remains separate from O.
4. Sign `C ‖ Q ‖ B` with the owner Ed25519 key. Send `S ‖ ChaCha20-Poly1305(K, Q ‖ zero[8], empty, B ‖ signature[64])`. Verify the seal and owner signature before processing. Only one request may be outstanding.
5. The board seals `statusByte ‖ replyData` with the same K, nonce `Q ‖ 01 ‖ zero[7]` and empty associated data. The response carries only the ciphertext and tag. Status zero denotes success. Verify the reply, discard the per-request key and advance the sequence even for an authenticated error. Discard the session on failed authentication.

## Public chat interoperability

The optional public Bluetooth room uses a new session identity. Posts are visible in plaintext. The eight-byte sender ID is the start of SHA-256 of the session X25519 public key. The announcement contains one-byte tag and length fields for the nickname (1), X25519 key (2), Ed25519 key (3) and a zero-valued capability (5). A post contains UTF-8 text.

The wire form is `01 ‖ type ‖ hops ‖ u64be(timestampMs) ‖ flags ‖ u16be(length) ‖ senderId ‖ data ‖ Ed25519 signature`. The sender uses type 1 for an announcement, 2 for a post, hops 7 and flags 2. For signing, omit the signature and set bytes 2 and 11 to zero, indexing from zero. Choose the smallest of 256, 512, 1024 and 2048 at least 16 bytes larger than the signing input. Append the number of missing bytes repeated that many times when the count fits in one byte. Otherwise leave the input unchanged. Padding applies only to signing. Verify against the announced signing key, accepting the unpadded transcript for compatibility. Check that the sender ID matches the announced X25519 key and reject a signing-key change for a known session ID.
