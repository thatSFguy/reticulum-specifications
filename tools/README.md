# Verifier scripts

Self-contained Python scripts that test claims in [`../SPEC.md`](../SPEC.md) against the upstream RNS / LXMF Python stack.

## Conventions

- Each script verifies one claim or one related cluster of claims.
- Exit code 0 on PASS, non-zero on FAIL.
- Print a one-line PASS/FAIL summary plus a unified diff or hex dump on mismatch.
- Reference the SPEC.md section the script verifies in a docstring at the top.

## Required environment

```
pip install -r requirements.txt
```

`requirements-docs.txt` is a separate, **docs-only** pin (currently NomadNet)
used to re-anchor the informational §11.6 citations. CI installs it only so
`check_citations.py` can resolve those citations; no verifier imports it — see the comments in that file for why it is kept out of
this environment.

The scripts read `RNS.__version__` at startup and print it in their output so a future reader can tell which RNS version a verification ran against.

## Citation checking — `check_citations.py`

`check_citations.py` is not a verifier and is deliberately outside the
`verify_*.py` glob; CI runs it as a separate, earlier gate. It resolves every
source citation in `SPEC.md` and `flows/` against the pinned install.

The rule it enforces: **a line number is generated output, never input.** A
citation may carry a verbatim upstream snippet as its anchor, and the checker
finds where that snippet actually lives:

| Form | Example | Checked |
|---|---|---|
| **anchored** | `` `LXMF/LXMessage.py:277` → `self.stamp == RNS.Identity.truncated_hash(ticket+self.message_id)` `` | snippet must exist in the file; cited line must agree |
| **anchored (continuation)** | `` `:1549` → `lxmf_data[:-LXStamper.STAMP_SIZE]` `` | same, bound to the file cited to its left |
| **anchored (symbol)** | `` `RNS/Resource.py::assemble` → `open(self.storagepath, "ab")` `` | snippet must exist inside that symbol's body |
| **symbol** | `` `RNS/Packet.py::prove` `` | symbol must exist |
| **line** | `` `RNS/Resource.py:167-246` `` | legacy; bounds-checked only |

Pick the shortest snippet that is distinctive — `truncated_hash(ticket+self.message_id)`,
not the whole line. Anchor the citations that carry a normative claim; a bare
`file:line` is fine for a "see also" pointer. Whitespace is normalised on both
sides, so indentation and wrapping don't matter.

An anchor snippet must be upstream source text, never another citation —
`` `A.py:1-2` → `B.py:3-4` `` is a call-flow arrow and is left alone.

```
python tools/check_citations.py            # check SPEC.md and flows/
python tools/check_citations.py --fix      # rewrite drifted line numbers
python tools/check_citations.py --selftest # prove the checker still catches each failure mode
python tools/check_citations.py --strict   # warnings become errors
```

**On a version bump this replaces the manual re-read.** Bump
`requirements.txt`, run `--fix`, review the diff. Anything `--fix` refuses to
touch is a citation whose snippet is nowhere in the new upstream — i.e. a
behaviour that actually changed, which is exactly what needs a human.

**Pin claims are checked too, not just headers.** Besides the `Pinned against
**…**` / `**Last verified against:**` headers, every inline claim about the pinned
version must name the current pin: `… in RNS 1.5.7`, `(LXMF 1.2.1)`, `verified
against RNS 1.5.7`, `upstream LXMF 1.2.1 …`. `--fix` rewrites them along with the
headers. To describe an **older** version on purpose, write it as history —
`since`, `through`, `as of`, `≥`, `Changed in`, `New in` — which the check does
not match.

`tools/citations-exempt.txt` grandfathers documents whose pin declaration is
known-stale. It is a countdown: an entry that is no longer needed is itself an
error, so the list can't rot.

## Status

Populated against RNS 1.6.2 / LXMF 1.3.2 (all 39 scripts re-run green at this pin). Every script prints a `PASS` line per check, then ends with `ALL PASS` and exit code 0. A failure prints `FAIL:` and exits non-zero. Scripts that call `RNS.Reticulum.exit_handler()` restore `sys.stdout` and `sys.stderr` afterwards, because RNS points both at `/dev/null` on shutdown:

| Script | Verifies SPEC.md section | Status |
|---|---|---|
| `verify_destination_hash.py` | §1.1, §1.2, §1.3 — identity composition, `dest_hash = SHA256(name_hash \|\| identity_hash)[:16]`, on-disk private-key round-trip via `to_file`/`from_file` | ✅ |
| `verify_packet_header.py` | §2.1, §2.2, §2.3 — flag byte layout, HEADER_1/HEADER_2 form, originator HEADER_1→HEADER_2 conversion via upstream `Transport.outbound` | ✅ |
| `verify_ifac.py` | §2.1, §2.6, §8.6.6 — Interface Access Codes: config parsing (`ifac_size` in bits, netname/passphrase aliases, per-class default size), `ifac_key` HKDF derivation and IFAC identity, egress IFAC = last n signature bytes plus the HKDF mask over everything but the IFAC (recomputed independently at sizes 1/8/16/64), ingress accept and strip, and every IFAC drop case | ✅ |
| `verify_token_crypto.py` | §3 — Token encrypt/decrypt, HKDF salt = identity_hash, HMAC-then-AES order, PKCS#7 padding | ✅ |
| `verify_announce_app_data.py` | §4.3 — LXMF announce app_data as emitted by the real producer: the 4-element form, 1/256 cost quantization, the cap, and parsing of 2- to 5-element arrays | ✅ |
| `verify_announce_stamp.py` | §4.7 — the 18-byte announce-stamp trailer: layout, `lr_cost` byte order, unexpanded stamp material, signature coverage, strip-vs-keep on receive, enforcement on by default (and not disabled by `enforce_stamps = no`) since RNS 1.6.2 | ✅ |
| `verify_app_data_dispatch.py` | §4.6 — app_data is opaque to RNS; LXMF's first-byte dispatch on non-LXMF payloads (returns `None` since LXMF 1.3); LXMF still parses app_data with the §4.7 trailer attached | ✅ |
| `verify_announce_roundtrip.py` | §4.1, §4.2, §4.5 — announce body layout, signature, dest_hash recompute, tamper rejection; the `random_hash` timestamp falls inside the build window (it predates the stamp wait) | ✅ |
| `verify_announce_timebase.py` | §4.1 — at most one announce per destination per second (RNS 1.6.2): a second call in the same second is deferred about 2.5 s with a later timebase, a third is dropped; path responses and `send=False` are exempt, but a `send=False` build still records the timebase | ✅ |
| `verify_interface_discovery.py` | §4.8 — interface discovery announces through upstream's real producer and consumer: `name_hash`, `flags \|\| msgpack(info) \|\| stamp(32)` layout and key types, the unexpanded discovery stamp (zero bits counted independently; 20 rounds through RNS 1.6.1), receive-side rejections (no path, low stamp, tampering, bad type, integer latitude, an attached §4.7 trailer), the legacy 20-round stamp, and the encrypted form | ✅ |
| `verify_lxmf_outbound_retry.py` | §7.1, `flows/lxmf-outbound-retry.md` — LXMF's retry loop on a fake clock: opportunistic timelines with and without a path (sends, rediscovery, path requests, failure time), DIRECT link attempts and failure, `schedule_attempt` waits, jitter, attempt limits and receipt timeouts, the path-request debounce, the one-in-flight hold on slow paths, and PROPAGATED with no node | ✅ |
| `verify_lxmf_opportunistic.py` | §5.1, §5.2, §5.5, §5.6 — full identity → encrypt → decrypt → parse round-trip | ✅ |
| `verify_blackhole_list.py` | §12.7 — blackhole lists: the `rnstransport.info.blackhole` destination (transport identity, link cost 5.25, `/list` open to all), the entry format and its msgpack body, that `/list` republishes learned entries, local-only persistence, subscriber merge and reload rules, the `source`-spoofing hazard, and announce refusal | ✅ |
| `verify_canonical_msgpack.py` | §5.6, §5.6.1 — canonical msgpack is a MUST for stamped messages and a SHOULD otherwise; round-trips a non-canonical integer envelope through upstream both ways and reads its verdict, including the unstamped control case | ✅ |
| `verify_lxmf_fields.py` | §5.9 — every `FIELD_*` / `AM_*` / `RENDERER_*` / `PN_META_*` / `SF_*` / reaction-comment-continuation dict-index constant matches upstream, plus an audit that fails if upstream adds an un-enumerated constant | ✅ |
| `verify_lxmf_peer_constants.py` | §5.8.1, §5.8.2 — propagation-node request-path strings across both destinations and the eight `LXMPeer.ERROR_*` response bytes (incl. the unallocated `0xf2`), plus an audit that fails if upstream adds an un-enumerated `ERROR_*` or `*_PATH` constant | ✅ |
| `verify_propagation_offer.py` | §5.8.2, §5.8.4 — `/offer`: 32-byte `transient_id`s, True / False / subset responses, error codes 0xf0/0xf1/0xf3/0xf4/0xf6, peering key over receiver ‖ offerer identity hashes (swapped order rejected), non-expanded workblock | ✅ |
| `verify_proof_packet.py` | §6.5 — implicit (64B) and explicit (96B) proof body forms, validator length-dispatch | ✅ |
| `verify_link_handshake.py` | §6.1, §6.2, §6.3, §6.6 — LINKREQUEST/LRPROOF body order, link_id derivation, signalling | ✅ |
| `verify_link_request_stamp.py` | §6.1.1 — link-request stamps: defaults (always stamp, enforce, since RNS 1.6.2), the stamped X25519 key on the initiator, the `LR_COST` fallback and enforcement on the responder | ✅ |
| `verify_link_packet_callback.py` | §13.3 — `Link.set_packet_callback` delivery (RNS 1.6.2): one callback thread per link, callbacks one at a time in arrival order, `PACKET_MAX_PENDING` 2048, overflow drops the oldest and counts `inbound_dropped`, every packet proved under `PROVE_ALL` | ✅ |
| `verify_link_lifecycle.py` | §6.4.1, §6.7.1–§6.7.4, §6.7.6, §6.8 — live in-process link pairs: X25519/HKDF session key recomputed from the vectors and a real handshake; LINKIDENTIFY layout (X25519 ‖ Ed25519 ‖ signature over `link_id ‖ public_key`) and responder handling; keepalive clamp, ping/pong rules, watchdog triggers, the 5 s STALE grace and recovery; LINKCLOSE authentication and teardown reasons; Channel `>HHH` envelope, sequence wrap, out-of-order buffering, sender-side retransmit and teardown after 5 tries | ✅ |
| `verify_link_lrrtt.py` | §6.4.2, §6.4.3 — LRRTT wire form, HEADER_1 header, dest_type=LINK, ctx=0xfe, link-form Token body, msgpack float64 plaintext | ✅ |
| `verify_link_request_response.py` | §11.1, §11.2, §11.4 — real initiator/responder link pair: REQUEST envelope `[ts, path_hash, data]` packed once (decrypted with an independently derived link key); `request_id` = packet hash (one packet) vs `SHA-256(packed_request)[:16]` (Resource); RESPONSE `[request_id, response]` as one packet, a Resource or a file Resource; `ALLOW_NONE`/`ALLOW_ALL`/`ALLOW_LIST` = 0x00/0x01/0x02, and `ALLOW_LIST` needing LINKIDENTIFY | ✅ |
| `verify_path_request.py` | §1.2 well-known hashes; §7.1–§7.2.1 path-request bytes captured at runtime (48 unstamped, 64 stamped, `transport_id` on every node), stamp zero bits counted independently, and the 32/48/64-byte ingress rule with enforcement off and on (on by default since RNS 1.6.2) | ✅ |
| `verify_transport_paths.py` | §4.5 step 6.3, §12.2, §12.3.4, §12.4, §16.1 — transport node with stub interfaces: path-table replacement (hops, emission timebase, duplicate blobs, prefilter, gravity, unresponsive paths), HEADER_2 forwarding and HEADER_1 strip bytes, reverse and link table entries, LINKREQUEST MTU clamp and strip (forwarded and local, §6.6.3), per-destination announce rate control, path-expiry constants and the never-used-path cull | ✅ |
| `verify_rnode_split.py` | §8.3 — RNode air-frame split-packet TX/RX state machines | ✅ |
| `verify_auto_interface.py` | §8.6 — AutoInterface with fake sockets: ports and intervals, multicast address from `SHA256(group_id)`, the 32-byte discovery token `SHA256(group_id ‖ link-local address)` on multicast and reverse unicast, receiver authentication against the source address, raw-datagram data path | ✅ |
| `verify_msgpack_quirk.py` | §9.3 — encoding name as bytes vs str affects upstream parsing | ✅ |
| `verify_lxmf_stamp_costs.py` | §5.7.2–§5.7.4, §5.8 — fractional (1/256) costs: integer targets match the old formula, `floor(stamp_value)` matches the old value, both workblock forms accepted and the unexpanded one generated (since LXMF 1.3.2), the 8-element propagation announce and its required `PN_META_*` keys, the default propagation / peering costs, link costs, the 300 s throttle and the app-flag gate | ✅ |
| `verify_stamps.py` | §5.7 — unexpanded default workblock and legacy 3000-round determinism, PoW stamp search/validate, ticket shortcut, and the ticket-stamp length: `truncated_hash(ticket \|\| message_id)` is 16 bytes (half `STAMP_SIZE`), emitted by `get_stamp` with `stamp_value = COST_TICKET = 0x100` | ✅ |
| `verify_propagation_get.py` | §5.8.3 — the `/get` retrieval response is a flat list of bodies (not the `[timestamp, [bodies]]` upload envelope), each stripped of its propagation stamp, and `full_hash(body_as_received)` reproduces the node's `transient_id` so the `have_ids` purge round closes | ✅ |
| `verify_resource_sizing.py` | §10.2 step 6, §10.4, §5.7.4 — which Resource quantities follow the negotiated link MTU vs. which are fixed class constants; that upstream still imposes no receive-time part-size check; the `stamp_cost` range `1 ≤ c < 100` (int or float) with `< 1 → None` and `>= 100` refused; the Resource app flag, the empty-hashmap advertisement and `HASHMAP_IS_EMPTY` | ✅ |
| `verify_resource_wire.py` | §10.2, §10.4–§10.9, §10.11, §10.12 — real Resource transfers over a stubbed link pair, every hash and Token checked independently: ADV msgpack key order and encoding; `h = SHA256(uncompressed plaintext incl. metadata ‖ r)`; `t`/`d`/`n`; parts are bare slices of one link Token with `m[i] = SHA256(slice ‖ r)[:4]`; REQ, exhausted-REQ and HMU bodies (n > 74); unencrypted PRF `h ‖ SHA256(plaintext ‖ h)`; ICL/RCL bodies = `h`; split-resource ADV `d` = total size | ✅ |
| `verify_delivery_method_default.py` | §7.3.5 — LXMF packs a message with no `desired_method` as DIRECT whatever its size; `current_ratchet_id` is `None` after a ratchet-less announce; LXMRouter delivery destinations announce a ratchet | ✅ |
| `verify_resource_timing.py` | §10.1, §10.4–§10.6, §10.9, §10.10, §11.5 — real Resource watchdog on a fake clock (advertisement retries, sender idle timeout, proof wait, the receiver's rate-based re-request timeout and window shrink) and live link pairs (the DIRECT size threshold, `link.mdu`, repeated / refused / malformed advertisements, no per-part PROOFs, `RequestReceipt` states and when the request timeout runs) | ✅ |
| `verify_ratchet_dedup.py` | §7.3 / §4.5 step 6.3 — confirms replay defence is keyed on `random_blob`, NOT on `(dest_hash, ratchet_pub)` | ✅ |
| `verify_ingress_bounds.py` | §2.2, §4.5 — `Packet.unpack` rejects a zero-length data field (HEADER_1 and HEADER_2); `Transport.inbound` refuses an ANNOUNCE over the 500-byte `Reticulum.MTU` before `validate_announce` runs; since RNS 1.6 a `HEADER_1` announce must be ≤ 484 bytes (send and receive) and announce data ≥ 84 bytes, while a 500-byte `HEADER_2` announce is accepted | ✅ |
| `verify_resource_segment_store.py` | §10.11.1 — receiver-side multi-segment store: `storagepath` keyed on the advertised `o` alone (per-node, shared across links), segments concatenated in **arrival** order rather than by `i`, and the 24 h idle `RESOURCE_CACHE` / 15 min sweep / 64-char filename filter | ✅ |
| `regen_identities.py` | regenerates `test-vectors/identities.json` | ✅ |
| `regen_announces.py` | regenerates `test-vectors/announces.json` (deterministic announce wire bytes, with and without ratchet) | ✅ |
| `regen_lxmf.py` | regenerates `test-vectors/lxmf.json` (deterministic opportunistic-LXMF plaintext + Token ciphertext) | ✅ |
| `regen_links.py` | regenerates `test-vectors/links.json` (deterministic LINKREQUEST + LRPROOF + derived session key) | ✅ |

See [`../agent.md`](../agent.md) §5 and [`../todo.md`](../todo.md) for the remaining priority order.
