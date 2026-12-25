# Reticulum Specifications

Byte-level interoperability specifications for the [Reticulum Network Stack](https://reticulum.network/) and [LXMF](https://github.com/markqvist/LXMF) — the parts that aren't in the upstream manuals but are needed to build a working client from scratch.

Upstream Reticulum has excellent operator-facing documentation (config, deployment, design philosophy). What's missing — and what every alternative implementation has had to reverse-engineer from the Python source — is an authoritative wire-level spec: header bit layouts, msgpack field types, signature input formats, the exact behavior of `Transport.outbound`, and the long list of "would never guess from reading the manual" gotchas that cost hours of debugging each.

This repo collects those findings in one place. The hope is that future client authors (Kotlin, Swift, Rust, Go, embedded C — pick your stack) can read this instead of re-deriving everything from `RNS/Transport.py`.

## Status

**Early days, contributions welcome.** Current content was bootstrapped from the working notes of two reverse-engineering efforts:

- The web-based Reticulum client at [`reticulum-lora-webclient`](https://github.com/thatSFguy/reticulum-lora-webclient)
- The native Android client at [`reticulum-mobile-app`](https://github.com/thatSFguy/reticulum-mobile-app)

Each finding is grounded in upstream source citations (file + line) so it can be re-verified as RNS evolves. Now that the spec exists, **upstream is the only source of truth** — see the [`agent.md`](agent.md) §0 prime directive.

Tagged releases (CalVer — see [releases](../../releases), e.g. `v2026.06.19`) record the exact `RNS` / `LXMF` versions the whole document was last verified against. A GitHub Actions `verify` workflow re-runs every `tools/verify_*.py` on each PR, and Dependabot opens a bump PR whenever upstream publishes a new release — so wire-format drift surfaces immediately.

## What's here

- [`SPEC.md`](SPEC.md) — the single combined spec document, organized by protocol layer
- [`playbook.md`](playbook.md) — how to troubleshoot interop bugs, design tests that don't lie to you, and navigate the protocol's code-as-spec parts. **Read this if you're starting any Reticulum implementation work, not just contributing to this repo.** Includes an incident registry of past wire-format bugs and their fixes.
- [`agent.md`](agent.md) — rules for adding to this repo: the **§0 prime directive** (the spec is authoritative and follows upstream only — third-party app behavior is not admissible evidence), plus verification markers, `tools/` verifiers, and test-vectors
- [`templates/`](templates/) — drop-in `AGENTS.md` for new Reticulum implementation projects in any language. Copy into your project root, edit the marked sections, and the next agent or contributor lands on the right docs automatically.
- [`flows/`](flows/) — chronological end-to-end narratives (e.g. "send a message"), cross-referencing SPEC.md sections
- [`tools/`](tools/) — self-contained Python verifier scripts that test SPEC.md claims against upstream RNS / LXMF. Pinned via [`tools/requirements.txt`](tools/requirements.txt) to the upstream versions the scripts were last re-verified against
- [`test-vectors/`](test-vectors/) — known-good byte sequences each implementation should be able to round-trip (intent: grow into a compliance suite)

As content grows, `SPEC.md` will be split into per-layer files (packet header, identity, announce, token-crypto, LXMF, link, resource, transport).

## Spec corrections

Errata that may invalidate code built against an earlier revision of `SPEC.md`. Newest first. Feature additions and ordinary edits live in `git log` — this section is reserved for cases where the spec said one thing, that turned out to be wrong, and an implementer who pulled the bad version needs to fix their code.

- **2026-12-25 — §7.3.5: a ratchet-less LXMF receiver can lose more than forward secrecy.**
  The section said that an implementation without ratchets "will interop fine" and gives up forward secrecy only. That holds for RNS, but not for an LXMF receiver that also doesn't accept links. LXMF's default delivery method is `DIRECT`, and `RNS.Identity.current_ratchet_id` lets a sending app reserve single-packet delivery for peers that announced a ratchet. Such a receiver then gets no messages from those apps, however short. If you don't accept inbound links yet, announce a ratchet. New verifier: `tools/verify_delivery_method_default.py`.
- **2026-12-25 — `flows/send-resource.md`, §10: Resource timers were wrong or missing, which breaks transfers on slow links.**
  The flow gave the receiver's part timeout as `4 (then 2) × link RTT` and its HMU wait as `3.5 × link RTT`. Upstream derives both from the measured data rate, so on a slow link the real timeout is many times longer; code built on the old text re-requests parts that are still on the air. The sender's idle timeout, `rtt × 96 + 78` s since the last activity, was not given at all, and `SENDER_GRACE_TIME` was described only as an end-of-transfer grace. Neither side limits total transfer time. The flow also said the advertisement and every part get their own link-level PROOF. They get none. All timers are now in §10.10.1, covered by `tools/verify_resource_timing.py`. Surfaced by [issue #85](../../issues/85).
- **2026-12-25 — `flows/receive-resource.md`, §10.4, §10.9, §11.5: advertisement and response handling.**
  The receive flow said `ACCEPT_NONE` answers with `RESOURCE_RCL`; upstream sends nothing. Newly documented: a repeated advertisement must be ignored rather than restart the transfer, an advertisement that does not unpack makes the receiver close the whole link, and the request timeout stops once a response Resource is accepted (the `RECEIVING` state). Covered by `tools/verify_resource_timing.py`. Surfaced by [issue #84](../../issues/84).
- **2026-12-25 — §6.6.3: the responder's Transport does clamp the link MTU.**
  The section said the responder applies no clamp. Its Transport clamps a LINKREQUEST for a local destination to the receiving interface's `HW_MTU`, or to 500 if the interface has no MTU autoconfiguration, before the link sees it. Covered by `tools/verify_transport_paths.py`. Surfaced by [issue #84](../../issues/84).
- **2026-12-25 — §10.1: the DIRECT Resource threshold is on the plaintext, not the encrypted size.**
  A DIRECT LXMF message becomes a Resource when its plaintext container exceeds 431 bytes, the class constant `Link.MDU`. The section said "encrypted-form", and the §10 introduction put `LINK_PACKET_MAX_CONTENT` at about 360 bytes; it is 319. Covered by `tools/verify_resource_timing.py`. Surfaced by [issue #84](../../issues/84).
- **2026-12-25 — §7.5, §9.7, §12.3.4 (new), `flows/send-announce.md`: the recommended announce cadence was too fast.**
  §9.7 recommended 5–10 min on LoRa and said the upstream manual recommends 30–60 min; the manual says about every 6 h and at most hourly. The flow said LXMF re-announces every 5–15 min by default; it has no such timer. By default, transport nodes rebroadcast about one announce per destination per hour, now documented in §12.3.4. The guidance is now to announce when connectivity changes, and every 1–6 h otherwise. §9.7 also gains the slow-interface path lifetimes and an airtime formula. Surfaced by [issue #85](../../issues/85).
- **2026-12-03 — §7.1 and `flows/lxmf-outbound-retry.md`: the LXMF retry schedule was LXMF 1.1's.**
  The spec and the flow gave a fixed 10 s between attempts, 5 attempts, and a budget of about 50 s. Since LXMF 1.2 each wait is `max(10, round_trip)` to the destination plus jitter of up to one MTU's airtime. The attempt cap drops to `max(3, round(50 / round_trip))` when the round trip exceeds 10 s. LXMF spaces its own path requests at least 60 s apart while an interface slower than 2000 bit/s is online. On slow paths only one message is in flight at a time, across all destinations, and held messages don't use up attempts. The rewritten flow gives measured timelines: an opportunistic message on a fast path is sent five times with one path rediscovery and fails at about +64 s. A DIRECT message builds four links and fails at about +60 s. An implementation built on the old text retries LoRa paths too often, gives up too soon on slow links, and floods `path?` requests. New verifier: `tools/verify_lxmf_outbound_retry.py`.
- **2026-12-03 — §11.4: `ALLOW_ALL` and `ALLOW_LIST` had their values swapped.**
  The table gave `ALLOW_LIST = 0x01` and `ALLOW_ALL = 0x02`. Upstream has `ALLOW_ALL = 0x01` and `ALLOW_LIST = 0x02` (`RNS/Destination.py:76-78`). The values never go on the wire, so this matters only to code that mirrors upstream's API, where the swap would open a private handler to everyone or close a public one. The table also described `ALLOW_NONE` as a testing stub; it is the **default** when `register_request_handler` is called without `allow=`, so such a handler never answers. Now covered by `tools/verify_link_request_response.py`.

- **2026-12-03 — §8.6.4: the AutoInterface discovery packet is a 32-byte token, not a msgpack blob.**
  §8.6.4 said the discovery body was "a small msgpack blob" with the group hash, MTU and an IFAC seal. Upstream sends exactly `SHA-256(group_id ‖ link_local_address)`, 32 bytes, and the receiver accepts a peer only if that equals the hash recomputed from the datagram's **source** address (`RNS/Interfaces/AutoInterface.py:504-507`, `:368-372`). An implementation built from the old text never peers with upstream. Also corrected: the unicast discovery port (29717) carries this same token as **reverse peering** every 5.2 s, not "per-interface probes"; discovery involves no IFAC (§8.6.6). Now covered by `tools/verify_auto_interface.py`.

- **2026-12-03 — §5.8.2: propagation `transient_id`s are 32 bytes, not 16.**
  §5.8.2 defined `transient_id` as `SHA256(lxmf_data)[:16]`, and `flows/receive-propagated-lxmf.md` repeated the 16-byte size. Upstream uses the full hash (`LXMF/LXMRouter.py:2837` → `transient_id = RNS.Identity.full_hash(lxmf_data)`), which §5.8.3 already said. Truncated ids never match, so `/offer` asks for everything and a `have_ids` purge deletes nothing.

- **2026-12-03 — §5.8.4: the peering key is over receiver ‖ offerer identity hashes.**
  The spec showed `peering_id = self.identity.hash + remote_identity.hash` and said "each compute". That line is the **receiver's** check. An offerer reading it from its own side builds offerer ‖ receiver, which is rejected with `ERROR_INVALID_KEY` (`0xf3`). The offerer must use receiver ‖ offerer (`LXMF/LXMPeer.py:260`). Both are 16-byte identity hashes, not destination hashes. Also: `0xf4` is returned only for a non-list payload; a list shorter than 2 gets no response. Now covered by `tools/verify_propagation_offer.py`.

- **2026-12-03 — §6.7.6: LINKIDENTIFY's public key is X25519 first, then Ed25519.**
  §6.7.6 described the 64-byte public key as "Ed25519 ‖ X25519". It is `get_public_key()`, which is X25519 ‖ Ed25519 (`RNS/Identity.py:1114`), as §1.1 says. With the halves swapped, signature checks fail and every `ALLOW_LIST` request is refused.

- **2026-12-03 — §6.7.2: a stale link gets a 5 s grace before teardown.**
  §6.7.2 said `STALE → CLOSED` runs on the next watchdog pass "without consulting" the grace period. Upstream sleeps `RTT × 4 + 5` s capped at `WATCHDOG_MAX_SLEEP = 5`, so 5 s, and any inbound link packet in that window puts the link back to `ACTIVE` (`RNS/Link.py:866-868`, `:888`, `:1060`). §6.7.1's keepalive trigger was also incomplete: it uses the latest of last inbound, last proof and activation time, and also fires on outbound idleness.

- **2026-12-03 — §6.8.4: Channel receivers never request retransmits.**
  §6.8.4 said the receiver uses sequence numbers to "request retransmits". There is no such message. The sender resends on proof timeout, with a backoff of `1.5^(tries−1)`, and **tears the link down** after 5 transmissions (`RNS/Channel.py:455-476`). The link proves every CHANNEL packet before the channel checks its sequence, so an envelope dropped as out-of-window still counts as delivered.

- **2026-12-03 — §7.5: path tables do not expire entries "after a few minutes".**
  A used path lasts `PATH_TIMEOUT` = one week (§12.4.1). What does expire quickly, since RNS 1.6, is a path nobody has used: 12 min on a leaf, 1.75 h on a transport node (§12.4.2).

- **2026-12-03 — §2.1 / new §2.6: IFAC was under-specified, and the field offset was off by one.**
  §2.1 placed the IFAC field "immediately after byte 2". It starts **at** offset 2. §2.1 also never said that on an IFAC interface the flags bits 6–0, the hops byte and the whole body are XOR-masked on the wire, so a parser reading `header_type` from wire byte 0 got garbage. The key derivation, the choice of signature bytes and the mask were not documented at all, so the spec alone could not produce a working IFAC implementation. The new §2.6 defines them, and `tools/verify_ifac.py` checks them byte for byte.

- **2026-12-03 — §4.5 step 6.3: equal-or-fewer hops do not always replace a path.**
  The spec said an announce with equal or fewer hops always wins. Upstream replaces only if the announce's random blob is new **and** its emission time is strictly newer; otherwise only the same emission on a higher-gravity interface wins. The more-hops and unresponsive-path rules are now spelled out, including that `announce_prefilter` drops an older announce even for an expired path. Now covered by `tools/verify_transport_paths.py`.

- **2026-12-03 — §6.6.3 / §12.2.4: how relays clamp the link MTU.**
  The pseudocode clamped on the *receiving* interface's `HW_MTU` and fell back to `Reticulum.MTU`, and the text said the responder takes the min with its own view. Upstream relays compare the request's value with both the **outbound** and the receiving interface and set `min(next hop, previous hop)`. If the outbound interface has no `HW_MTU`, or does not autoconfigure or fix its MTU, they **strip** the signalling bytes instead. The responder echoes what arrives, with no clamp of its own.

- **2026-12-03 — §6.7.1 / §6.7.5: keepalive replies are conditional.**
  The spec said a responder MUST answer every `0xFF` ping. Upstream answers only when it has sent nothing for one keepalive interval (`RNS/Link.py:1254`). It also said any inbound packet refreshes `last_inbound`; an initiator drops an inbound `0xFF` before that (`:1051`). §6.7.5's summary is rewritten to match.

- **2026-12-03 — §10: Resource details.**
  - An RCL arriving at the initiator sets status `REJECTED` (0x09), not `FAILED`. A receiver that gets an ICL answers with an RCL.
  - Resource parts (context 0x01) are **not** encrypted by the packet layer: each is a raw slice of the resource's single link Token. §10.3 said all resource packets use the link key, contradicting §10.6.
  - Part slicing uses the per-link `sdu`, not the `SDU` fallback constant.
  - For a split resource, the advertisement's `d` is the total size of all segments.
  
  Now covered by `tools/verify_resource_wire.py`.

- **2026-12-03 — §12.4 / §16.2 / §4.5: path-table field and announce queue values.**
  - Path-table field [6] is the announce's 32-byte `packet_hash`, not the packet.
  - `MAX_HELD_ANNOUNCES` is 64, not 256.
  - `MAX_QUEUED_ANNOUNCES` is 4096, not "~64".
  - `IC_BURST_FREQ_NEW` / `IC_BURST_FREQ` are 3 / 10 Hz, not 6 / 35.
  - The §9.7 and troubleshooting claims that paths expire "within minutes" are corrected as in §7.5.

- **2026-11-24 — §6.6.6: disabling link MTU discovery does not remove the signalling bytes.**
  §6.6.6 said `link_mtu_discovery = No` makes the initiator "skip signalling", so its LINKREQUESTs would be the 64-byte form. Upstream's `else` branch still appends signalling bytes, encoding `Reticulum.MTU` (`RNS/Link.py::Link.__initiate` → `else: signalling_bytes = Link.signalling_bytes(RNS.Reticulum.MTU, self.mode)`; identical in `Link.__init__` at RNS 1.5.7). So an upstream originator always sends 67 bytes, and the `mode` bits always ride along. The 64-byte form appears only when a **relay** strips the signalling because its outbound interface has no `HW_MTU` or no MTU autoconfiguration (`RNS/Transport.py:2446-2454` → `if outbound_interface.HW_MTU == None:`, present at both pins). A receiver that took the old text to mean "67 bytes only from discovery-enabled peers" and keyed the link mode off packet length got the mode wrong. Both lengths remain mandatory to accept (§6.6.4).

- **2026-11-24 — announce forwarding, transport timers and queue sizes: several values were wrong before the RNS 1.6.1 bump.**
  Found while re-anchoring against RNS 1.6.1. Each item was checked against RNS 1.5.7 as well, and was already wrong there:
  - **`flows/forward-announce.md`** said relays rebroadcast announces unchanged as `HEADER_1`. A relay builds a **new** `HEADER_2` packet carrying its own `transport_id` (§12.3).
  - **The retransmit delay** is a random `0..PATHFINDER_RW = 0.5` s, not a fixed 0.4 s.
  - **`PATHFINDER_R`** is 1, not 4.
  - **The receiving interface** is not excluded from the rebroadcast.
  - **§12.4 / §16 `REVERSE_TIMEOUT`** was given as 30 s. It was 480 s at RNS 1.5.7, and is 180 s at 1.6.1.
  - **The §12.4 path-TTL table** gave 1 hour / 4 hours / 30 days. Upstream has 1 day (access point) / 6 hours (roaming) / 1 week.
  - **§13.1.1's inbound queue depths** were given as 4096/256/256/128. They are 1024/128/128/8 at both pins.
  - **`flows/receive-opportunistic-lxmf.md` step 5**, "hop fix-up for shared-instance and local-client interfaces", described code that does not exist at either pin. It is replaced by what `Transport.inbound` actually does.

  A relay that copied the forwarding description, and re-sent announces as `HEADER_1`, gave downstream nodes no `transport_id` to record as the next hop. They then treat the destination as directly reachable (§12.4) and address their traffic to nobody who will forward it. A relay that aged its reverse table at 30 s drops the proof for any round trip slower than that.

- **2026-11-24 — §5.8.5 / §5.8.2: propagation-node `stamp_cost` gates message *submission*, not `/get`; the announce has *at least* 7 elements, not exactly 7; and the throttle window was never 30 minutes.**
  §5.8.5 described element `[5][0]` as the "PoW cost … for client `/get` retrieval stamps". `/get` carries no stamp. The cost is the target for the **propagation stamp** a client appends to each message it submits (`LXMF/LXMessage.py::get_propagation_stamp`). The node validates it at ingest against `max(0, stamp_cost − stamp_cost_flexibility)` (`LXMF/LXMRouter.py::propagation_resource_concluded` → `min_accepted_cost`). An implementer who stamped `/get` requests and left submissions unstamped had every submission refused by a node that enforces stamps. The same section said `pn_announce_data_is_valid` "insists on exactly 7 elements". It has only ever required `len(data) >= 7`, and since LXMF 1.3 upstream emits 8 (element [7] carries fractional costs). A parser that demands exactly 7 rejects every LXMF 1.3 propagation node. §5.8.2 gave `ERROR_THROTTLED`'s back-off as "`PN_STAMP_THROTTLE` (default 30 minutes)". It was 180 s at the previous pin (LXMF 1.2.1), and it is 300 s in LXMF 1.3 (`LXMF/LXMRouter.py:76`).

- **2026-11-03 — §5.9.5: `PN_META_*` keys live in propagation-node announce element [6], not `fields[0x02]` / element [2]; and LXMF 1.2 always emits `0xFE` and `0x00` as str.**
  §5.9.5 said the `PN_META_*` keys index "the `fields[0x02]` element of a propagation-node announce (§5.8.5 element [2])". Element [2] of that array is the `node_state` bool; the metadata dict is element [6] (`LXMF/LXMRouter.py::get_propagation_node_app_data`), which is also the only element `pn_announce_data_is_valid` type-checks as a dict. An implementation that looked for the node name in element [2] never found one. Separately, from LXMF 1.2 every PN announce carries `PN_META_IMPL_NAME = 0xFE` → `"lxmd"` and `PN_META_VERSION = 0x00` → the LXMF version, both msgpack **str**, while `PN_META_NAME = 0x01` stays **bytes**. A parser that assumed one value type for the whole map — reasonable when the map held only `0x01` — now mishandles the other keys. §5.9.5 documents the emitted keys and types, and `tools/verify_lxmf_fields.py` asserts them.

- **2026-08-28 — §5.6.1: canonical msgpack encoding is a MUST for stamped messages, not a SHOULD.**
  §5.6.1 said senders "SHOULD produce signing-input bytes that match `umsgpack`'s output … so receivers' path-1 (raw) verification succeeds and the path-2 (decode + re-encode) fallback stays defensive rather than load-bearing." For any message carrying a §5.7 stamp that framing is structurally wrong: path-1 cannot succeed. The signature covers the **4-element** payload (`LXMF/LXMessage.py:367`) and the stamp is appended afterwards (`:373`), so the **5-element** array is what reaches the wire (`:381`) — the signed bytes are never the wire bytes. The receiver rebuilds them by re-encoding the first four elements (`:758`, inside the `len(unpacked_payload) > 4` gate at `:755`), which makes the sender's encoding an equality between two independently produced byte strings rather than a nicety. Upstream Python satisfies it trivially, same encoder on both sides, which is why it is invisible from the Python side. An implementer who read the old SHOULD and shipped a non-canonical encoder — one wide integer envelope is enough — sees `signature_validated = False` with `unverified_reason = SIGNATURE_INVALID` on every stamped message, and a diverging `message_id` (`:763`) that fails stamp validation alongside it, presenting as two bugs. §5.6 now also records that upstream does not try both variants but selects one on stamp presence, so a sender has no raw-bytes fallback. Unstamped messages keep the SHOULD, and that carve-out is verified rather than assumed. Now covered by `tools/verify_canonical_msgpack.py`. Surfaced by [issue #43](../../issues/43), reported against a clean-room Go implementation; the issue's closing comment records one correction to the report — the re-encode at `:758` is gated by `len(unpacked_payload) > 4` at `:755`, which is what makes the unstamped SHOULD correct rather than an oversight.

- **2026-08-28 — §5.8.3: the `/get` message-delivery response is a flat list of bodies, not `[timestamp, [bodies]]` — and the propagation stamp is stripped before serving.**
  §5.8.3 described the retrieval response as a Resource carrying `msgpack.packb([time.time(), [lxmf_data_1, ...]])`. That is the **upload** envelope (§5.8.2). Upstream's `message_get_request` builds `response_messages = []` (`LXMF/LXMRouter.py:1523`) and returns it directly (`:1555-1556`); the client iterates it as bodies with nothing to unwrap (`:1624-1627`). An implementer who built from the old text decodes body #1 as a timestamp and body #2 as the message list, so the first non-empty mailbox either drops every message or mangles the first two. Two further details were missing entirely: the node serves `lxmf_data[:-LXStamper.STAMP_SIZE]` (`:1549`), so a retrieved body is the **pre-stamp** propagated form and must not have 32 bytes sliced off it again; and the `transient_id` used in the `have_ids` purge round is `full_hash` of the body *as received*, because the node derived that id before appending the stamp (`:2494`, `:2512`). `flows/receive-propagated-lxmf.md` carried the same wrong shape and is corrected in the same revision. Now covered by `tools/verify_propagation_get.py`. Surfaced by [issue #38](../../issues/38).

- **2026-08-28 — §5.7.3: a ticket stamp is 16 bytes (`truncated_hash`), not 32 — the `[:32]` was wrong.**
  §5.7.3 gave the ticket-stamp formula as `SHA256(ticket || message_id)[:32]  # truncated to STAMP_SIZE`. Upstream uses `RNS.Identity.truncated_hash` (`LXMF/LXMessage.py:300`, compared at `:277`), which truncates to `TRUNCATED_HASHLENGTH = 128` bits — **16** bytes, half a proof-of-work stamp. The two lengths do not interoperate in either direction: a sender emitting 32 bytes misses upstream's ticket branch, falls through to the PoW branch, fails that too, and is dropped by any receiver enforcing stamps; a receiver expecting 32 bytes rejects every genuine ticket stamp. Nothing logs a length error — the message simply reads as unstamped. It also breaks an otherwise reasonable `len(stamp) == STAMP_SIZE` guard before splicing payload element [4], which is **not** fixed-width. §5.7.1 now says so, and §5.7.3 states `COST_TICKET = 0x100` = 256 explicitly, since implementations surface it on the same `stamp_value` field a PoW stamp reports leading-zero counts on. Now covered by `tools/verify_stamps.py`. Surfaced by [issue #39](../../issues/39).

- **2026-08-27 — §12.6 tunnel-table entry shape was wrong: index 0 is `tunnel_id` and index 1 is the interface, not a timestamp and an expiry.**
  §12.6 showed the `tunnels[tunnel_id]` entry as `[now, expires, paths_dict, ...]` with an `IDX_TT_TIMESTAMP` label at index 0. There is no `IDX_TT_TIMESTAMP` constant in upstream. The real shape is `[tunnel_id, interface, paths, expires]` (`RNS/Transport.py:2762-2764`) with indices `IDX_TT_TUNNEL_ID = 0`, `IDX_TT_IF = 1`, `IDX_TT_PATHS = 2`, `IDX_TT_EXPIRES = 3` (`:4083-4086`). Only index 2 was right. An implementer who built tunnel handling from the old table reads the interface handle where it expects an expiry timestamp and vice versa — tunnels either never expire or expire immediately, and `void_tunnel_interface` writes to the wrong slot. This affects transport-node implementations only; leaf clients don't maintain tunnels. Found during the full source-citation audit; no runtime verifier covers tunnels (see `todo.md`).

- **2026-08-27 — §9.10 / §4.1: the microReticulum `random_hash` deviation has been fixed upstream; the spec described it as live.**
  §9.10 was a full section, and §4.1 carried an UNVERIFIED callout, both stating that `attermann/microReticulum` emits 10 fully-random bytes for the announce `random_hash` instead of `5 random || big-endian uint40 unix_seconds`, causing mixed-vendor path-table stickiness. Upstream has since landed the timestamp half: `src/microReticulum/Destination.cpp:272-280` builds `Cryptography::random(5) + time_bytes(5)` (the source path also moved from `src/Destination.cpp`). Verified against microReticulum master `40fa628` (2026-07-20) **and** `5fbdbf37` (2026-06-19), the commit `thatSFguy/reticulum-lora-repeater` pins — both carry the fix, so the repeater and Faketec are conformant. An implementer who read the old §9.10 would carry receiver-side workarounds, and possibly a "reject far-future timestamps" rule, for a bug that no longer exists. §9.10 is rewritten as a historical entry that keeps only the clock-hygiene advice, which stands on its own. *(2026-12-03: §9.10 and the §4.1 callout were removed. The spec does not cite third-party implementations, and the clock advice now lives in §15.3.)*

- **2026-08-27 — §12.3.2 / §16.1 `Transport.MAX_RANDOM_BLOBS` is `64`, not `32`; §7.2.2 `Transport.max_pr_tags` is `16000` as of RNS 1.5.0.**
  §12.3.2 stated that the per-destination `random_blobs` list "is capped at `Transport.MAX_RANDOM_BLOBS` (default 32) entries", contradicting §4.5 step 6.3 and §16.1 in the same document, both of which said `64`. Upstream has been `MAX_RANDOM_BLOBS = 64` throughout (`RNS/Transport.py:159`), so §12.3.2 was wrong from introduction rather than drifting. An implementer who sized the blob ring at 32 evicts announce blobs twice as fast as upstream and re-forwards announces the reference relay would have suppressed as already-seen — a mild rebroadcast amplification on a busy destination, not a hard interop break. Separately, §7.2.2 gave the path-request dedup table's bound as `max_pr_tags = 32000`; that was correct through RNS 1.4.2 but upstream halved it to `16000` in 1.5.0, and the same revision changed `discovery_pr_tags` from a list to a two-generation set (see the §7.2.2 callout). Both values corrected against the `rns==1.5.0` pin; no runtime verifier covers either constant (see `todo.md`).

- **2026-08-19 — §5.8.2 propagation-node error-response values: `ERROR_THROTTLED` is `0xf6` (not `0xf2`) and `ERROR_NOT_FOUND` is `0xfd` (not `0xf5`).**
  The §5.8.2 error table listed `ERROR_THROTTLED = 0xf2` and `ERROR_NOT_FOUND = 0xf5`. Upstream `LXMF/LXMPeer.py:24-31` defines neither of those values at those points: the constants are `ERROR_NO_IDENTITY = 0xf0`, `ERROR_NO_ACCESS = 0xf1`, `ERROR_INVALID_KEY = 0xf3`, `ERROR_INVALID_DATA = 0xf4`, `ERROR_INVALID_STAMP = 0xf5`, `ERROR_THROTTLED = 0xf6`, `ERROR_NOT_FOUND = 0xfd`, `ERROR_TIMEOUT = 0xfe` — with no constant allocated at `0xf2`. These values are unchanged as far back as LXMF 0.9.7, so the spec was wrong from the section's introduction rather than drifting from a later upstream change. An implementer who built against the old table treats a genuine `ERROR_THROTTLED (0xf6)` as an unknown error and retries immediately instead of backing off for `PN_STAMP_THROTTLE`, and mis-reads `0xf5` (`ERROR_INVALID_STAMP`) as `ERROR_NOT_FOUND`. §5.8.2 now lists all eight constants with the upstream values, notes the `0xf2` gap explicitly, and warns that the values are not contiguous. Found while re-resolving source citations against the `rns==1.4.2` / `lxmf==1.1.1` pin bump; no runtime verifier covered these constants (see `todo.md`).

- **2026-06-19 — §5.9.8 tap-back reactions now have an official upstream allocation at `FIELD_REACTION = 0x40`, which differs from the `fields[0x10]` app-extension the spec previously documented.**
  Before this revision §5.9.8 documented reactions only as a non-upstream app-extension at `fields[0x10]` (= `16`) with a *string-keyed* dict (`{"reaction_to", "emoji", "sender"}`) — there was then no `FIELD_REACTION` constant in upstream. LXMF 1.0.0 (2026-05-28) added one: `FIELD_REACTION = 0x40` (`LXMF/LXMF.py:25`), carrying an *integer-keyed* dict `{REACTION_TO(0x00): raw-bytes message_id, REACTION_CONTENT(0x01): UTF-8 reaction}` with **no in-dict sender** (attribution is the carrying message's own source identity). The two shapes differ in field key (`0x10` vs `0x40`), inner-key type (string vs int), hash encoding (hex string vs raw bytes), and sender handling. An implementer who built against the old §5.9.8 emits `0x10` reactions that upstream LXMF 1.0.x will not recognise as reactions, and ignores inbound `0x40` reactions. **§5.9.8 now documents only the upstream `0x40` form; the non-upstream `0x10` form has been removed entirely** — per the [`agent.md`](agent.md) §0 prime directive, the spec follows upstream (`markqvist/Reticulum`, `markqvist/LXMF`, and the author's `markqvist/Sideband` reference client) and no longer documents or accommodates third-party app behavior. Pins moved to `rns==1.3.5` / `lxmf==1.0.1` in the same revision; the related §5.9.9 reply-to keys (`0x30`/`0x31`) were also blessed upstream and §5.9.10/§5.9.11 added for the new `FIELD_COMMENT` (`0x41`) and `FIELD_CONTINUATION` (`0x42`).

- **2026-05-17 — §10.2 Resource integrity hash: the 4-byte prefix is NOT `r`, and is NOT in the hash input.**
  Bad text introduced in [`95823ad`](../../commit/95823ad); on master from 2026-05-03 to 2026-05-17. §10.2 step 3 wrongly equated the random-hash *prefix* prepended to the Resource body with the advertisement's `r` field, and step 5 wrongly fed that prefix into `hash`/`expected_proof` (claiming `hash = SHA256(random_hash || body || random_hash)`). Upstream `RNS/Resource.py` (1.2.4) uses *two distinct* `get_random_hash()[:4]` values: a throwaway prefix the receiver strips and discards (`:405`/`412`, `:682`), and `self.random_hash` — the advertisement's `r` field (`:440`, `:1285`). The integrity hash is `SHA256(uncompressed_plaintext || r)` over the prefix-stripped, decompressed body (`:441`, `:694`) — exactly as §10.8 already stated. An implementer who trusted §10.2 step 5 computes a hash no spec-compliant peer accepts; every Resource is rejected as `CORRUPT`. §10.2 corrected to agree with §10.8; §10.12's wire-layering block fixed to match. Surfaced by [issue #9](../../issues/9).

- **2026-05-06 — §2.1 flag byte: bit 7 is the IFAC flag, not part of `header_type`.**
  Bad text introduced in [`8c4d550`](../../commit/8c4d550), corrected in [`0c2021e`](../../commit/0c2021e); on master from 2026-05-04 to 2026-05-06. The corrected layout is `ifac_flag(bit 7) | header_type(bit 6) | context_flag(5) | transport_type(4) | destination_type(3-2) | packet_type(1-0)`, matching the official manual §4.6.3 and upstream `RNS/Packet.py:246` (parse mask `0b01000000 >> 6`) / `RNS/Transport.py:1003` (IFAC setter `raw[0] | 0x80`). Implementers who consumed the bad version will mis-parse every IFAC-protected packet as `header_type ∈ {2, 3}` and drop it. Surfaced by [issue #4](../../issues/4) item #1.

## Scope

**In scope:**
- Wire formats: byte layouts, field encodings, framing
- Signing inputs and what's hashed where
- Cross-cutting behaviors required for interop (path requests, ratchet rotation, retransmit semantics)
- "Gotchas" — things upstream code does that aren't obvious from the manual or RFC-style sketches
- Test vectors that any implementation must be able to round-trip

**Out of scope:**
- Operator/user documentation — see [the official manual](https://markqvist.github.io/Reticulum/manual/)
- API design choices for any specific implementation
- Networking layer config (interfaces, transport modes) — already well documented
- Third-party client-app behaviors and conventions — the spec follows upstream (`markqvist/Reticulum`, `markqvist/LXMF`, and the author's `markqvist/Sideband` for app-layer shapes LXMF itself doesn't pin). Apps conform to the spec, not the reverse — see [`agent.md`](agent.md) §0.

## Source citations

Where a finding cites upstream Python code, the path is relative to a standard `pip install rns lxmf` installation, e.g. `RNS/Transport.py`, `LXMF/LXMF.py`. Where the bundled `umsgpack` is referenced, the path is `RNS/vendor/umsgpack.py`.

Citations come in three forms, in descending order of durability:

| form | example | drifts when upstream moves? |
|---|---|---|
| symbol | `RNS/Packet.py::prove` | no — carries no line number |
| anchored | `RNS/Transport.py:162` → `MAX_RANDOM_BLOBS = 64` | yes, but repaired mechanically |
| line-only | `RNS/Transport.py:162` | yes, and **silently** — legacy form |

The rule is that **a line number is generated output, never input.** An anchored citation carries the upstream text it points at, so [`tools/check_citations.py`](tools/check_citations.py) can find where that text actually lives and repair the line number. A line-only citation cannot be checked that way: when upstream moves, it keeps resolving — to whatever code now occupies that line. Use [`tools/anchor_citations.py`](tools/anchor_citations.py) to migrate one to the anchored form.

That distinction is what lets a pin bump separate the two cases a bare line number collapses into one:

- upstream **moved** the code → `--fix` re-anchors it, and [`.github/workflows/resync-citations.yml`](.github/workflows/resync-citations.yml) commits that back to the bump PR before anyone reads it
- upstream **changed** the code → hard error, `--fix` refuses to touch it, and a person looks

Neither check can see a citation that has drifted onto *different* code — a line-only citation is only bounds-checked, and an anchored range is satisfied by its anchor appearing anywhere inside it. [`tools/check_citation_drift.py`](tools/check_citation_drift.py) closes that gap at bump time by diffing each cited upstream file between the previous pin and the new one and requiring every cited line to have moved exactly as the diff moves it; a cited line that upstream changed is reported for a person. It runs in the same workflow, before anything is committed.

So a citation that merely drifted is usually repaired before you ever see it. What survives to review is the spec asserting something upstream no longer says — that is worth an issue or PR. The goal is to track the de-facto wire spec as it actually behaves, not as it was at any single snapshot.

## Contributing

If you've debugged a Reticulum interop problem and the answer wasn't in the upstream docs, please add it. Format:

```markdown
### N.M Short description of the finding

**Symptom:** what you observed that prompted the investigation.

**What's happening:** the actual mechanism, with an admissible upstream source citation (file + line) — see [`agent.md`](agent.md) §0 for what counts (RNS / LXMF / Sideband; third-party app behavior does not).

**Implication / fix:** what an implementation must do to interop.

**Source:** upstream file paths and approximate line numbers.
```

Add a worked test vector to `test-vectors/` if the finding is byte-level.

## License

[CC BY 4.0](LICENSE) — use freely, attribution appreciated.
