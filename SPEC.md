# Reticulum Wire Specifications

A byte-level reference for implementing Reticulum-compatible clients. This document focuses on what implementations need to interop with the canonical Python implementation ([`markqvist/Reticulum`](https://github.com/markqvist/Reticulum) and [`markqvist/LXMF`](https://github.com/markqvist/LXMF)) plus the existing client ecosystem (Sideband, Nomadnet, MeshChat, the various firmware projects).

**Last verified against:** `RNS 1.6.2` / `LXMF 1.3.2` (pinned in [`tools/requirements.txt`](tools/requirements.txt), the verifier environment) and `NomadNet 1.5.2` (pinned separately in [`tools/requirements-docs.txt`](tools/requirements-docs.txt) — §11.6 is informational, and no verifier runs against it), plus this non-pip source, checked at the commit named: `markqvist/RNode_Firmware@d39339f` (2026-04-24). Each section's source citations were re-checked against these versions; runtime verifiers in [`tools/`](tools/) lock the wire-format claims in against actually-running upstream code. When you upgrade past these, re-run every `tools/verify_*.py` and look for `FAIL`s.

Source citations refer to the standard `pip install rns lxmf` install layout (`RNS/`, `LXMF/`).

**Version markers.** The RNS 1.6 / LXMF 1.3 material was produced by comparing those pins with the ones they replaced (through RNS 1.5.7 / LXMF 1.2.1), and the intermediate releases were never installed. Changes marked "since RNS 1.6.2" or "LXMF 1.3.2" are exact: they come from a direct diff of 1.6.1 → 1.6.2 and 1.3.1 → 1.3.2. So "since RNS 1.6", "RNS ≥ 1.6" or "LXMF 1.3" means *present at the current pin and absent at the previous one*. Whether a given change first shipped in the `.0` release of that minor version or in a later point release is not established. The exception is a version that upstream's own source names, which is quoted where it is used (e.g. §7.1, "From version 1.6.0, path requests always carry transport ID"). Interop decisions should key off what a peer *emits* (announce element counts, payload lengths, the `0xC1` marker), not off an assumed version boundary.

<details>
<summary><b>Contents</b> — click to expand the per-section table of contents (regenerate with <code>python tools/_gen_toc.py</code>)</summary>

<!-- TOC: regenerate via `python tools/_gen_toc.py` -->
<!-- TOC: regenerate via `python tools/_gen_toc.py` -->
## Contents

- [Contents](#contents)
- [1. Identity and destination hashes](#1-identity-and-destination-hashes)
  - [1.1 Identity composition](#11-identity-composition)
  - [1.2 Destination hash](#12-destination-hash)
  - [1.3 Private key on-disk format](#13-private-key-on-disk-format)
  - [1.4 GROUP destinations (symmetric-key alternative to SINGLE)](#14-group-destinations-symmetric-key-alternative-to-single)
- [2. Packet header](#2-packet-header)
  - [2.1 Flag byte layout](#21-flag-byte-layout)
  - [2.2 Two header forms](#22-two-header-forms)
  - [2.3 Originator HEADER_1 → HEADER_2 conversion](#23-originator-header_1-header_2-conversion)
  - [2.4 Hop count](#24-hop-count)
  - [2.5 Context byte](#25-context-byte)
  - [2.6 Interface Access Codes (IFAC)](#26-interface-access-codes-ifac)
  - [2.7 Source](#27-source)
- [3. Token cryptography (modified Fernet)](#3-token-cryptography-modified-fernet)
  - [3.1 Wire format](#31-wire-format)
  - [3.2 Encrypt steps (opportunistic)](#32-encrypt-steps-opportunistic)
  - [3.3 Decrypt steps](#33-decrypt-steps)
  - [3.4 Source](#34-source)
- [4. Announce wire format](#4-announce-wire-format)
  - [4.1 Packet body](#41-packet-body)
  - [4.2 Signed data](#42-signed-data)
  - [4.3 `app_data` format for LXMF delivery destinations](#43-app_data-format-for-lxmf-delivery-destinations)
  - [4.4 Announce filtering by `name_hash`](#44-announce-filtering-by-name_hash)
  - [4.5 Announce validation rules (receive side)](#45-announce-validation-rules-receive-side)
  - [4.6 `app_data` is not always msgpack](#46-app_data-is-not-always-msgpack)
  - [4.7 Announce stamps (RNS ≥ 1.6)](#47-announce-stamps-rns-16)
  - [4.8 Interface discovery announces (`rnstransport.discovery.interface`)](#48-interface-discovery-announces-rnstransportdiscoveryinterface)
- [5. LXMF wire format](#5-lxmf-wire-format)
  - [5.1 Opportunistic delivery (single Reticulum DATA packet)](#51-opportunistic-delivery-single-reticulum-data-packet)
  - [5.2 Direct delivery (over an established Reticulum Link)](#52-direct-delivery-over-an-established-reticulum-link)
  - [5.3 `msgpack_payload`](#53-msgpack_payload)
  - [5.4 Source/destination semantics](#54-sourcedestination-semantics)
  - [5.5 Signed data](#55-signed-data)
  - [5.6 Signature verification — msgpack variant tolerance](#56-signature-verification-msgpack-variant-tolerance)
  - [5.7 LXMF stamps and tickets (anti-spam)](#57-lxmf-stamps-and-tickets-anti-spam)
  - [5.8 Propagation node protocol (offline message store-and-forward)](#58-propagation-node-protocol-offline-message-store-and-forward)
  - [5.9 LXMF field constants and helper specifiers](#59-lxmf-field-constants-and-helper-specifiers)
  - [5.10 Source](#510-source)
- [6. Reticulum Link protocol](#6-reticulum-link-protocol)
  - [6.1 LINKREQUEST (initiator → responder)](#61-linkrequest-initiator-responder)
  - [6.2 LRPROOF (responder → initiator)](#62-lrproof-responder-initiator)
  - [6.3 link_id derivation](#63-link_id-derivation)
  - [6.4 Session keys and link activation](#64-session-keys-and-link-activation)
  - [6.5 Packet receipts (regular `PROOF` packets)](#65-packet-receipts-regular-proof-packets)
  - [6.6 MTU and mode signalling (3-byte trailer on LINKREQUEST and LRPROOF)](#66-mtu-and-mode-signalling-3-byte-trailer-on-linkrequest-and-lrproof)
  - [6.7 KEEPALIVE and link teardown](#67-keepalive-and-link-teardown)
  - [6.8 Channel mode (`CHANNEL = 0x0E`)](#68-channel-mode-channel-0x0e)
  - [6.9 Source](#69-source)
- [7. Transport behavior — the parts that bite](#7-transport-behavior-the-parts-that-bite)
  - [7.1 Path requests: peers send `path?` before opportunistic LXMF when no path is known](#71-path-requests-peers-send-path-before-opportunistic-lxmf-when-no-path-is-known)
  - [7.2 Responding to path requests](#72-responding-to-path-requests)
  - [7.3 Ratchet rotation (forward-secrecy hygiene, not dedup)](#73-ratchet-rotation-forward-secrecy-hygiene-not-dedup)
  - [7.4 Ratchet ring (inbound decrypt tolerance)](#74-ratchet-ring-inbound-decrypt-tolerance)
  - [7.5 Periodic re-announce](#75-periodic-re-announce)
  - [7.6 `TCPServerInterface.OUT` is True by default in practice](#76-tcpserverinterfaceout-is-true-by-default-in-practice)
  - [7.7 Source](#77-source)
- [8. Transport framing](#8-transport-framing)
  - [8.1 KISS (BLE / serial / RNode link)](#81-kiss-ble-serial-rnode-link)
  - [8.2 HDLC (TCP / `rnsd TCPServerInterface`)](#82-hdlc-tcp-rnsd-tcpserverinterface)
  - [8.3 RNode air-frame header and split-packet protocol](#83-rnode-air-frame-header-and-split-packet-protocol)
  - [8.4 RNode KISS configuration handshake](#84-rnode-kiss-configuration-handshake)
  - [8.5 RNode CSMA / airtime accounting](#85-rnode-csma-airtime-accounting)
  - [8.6 AutoInterface multicast discovery (LAN auto-detect)](#86-autointerface-multicast-discovery-lan-auto-detect)
- [9. Implementation gotchas](#9-implementation-gotchas)
  - [9.1 LXMF `source_hash` is the destination hash, not the identity hash](#91-lxmf-source_hash-is-the-destination-hash-not-the-identity-hash)
  - [9.2 Web Crypto and JCA AES-CBC auto-pad PKCS#7 — do not pad manually](#92-web-crypto-and-jca-aes-cbc-auto-pad-pkcs7-do-not-pad-manually)
  - [9.3 RNS bundles `umsgpack` — encode display names as `bytes`, not `str`](#93-rns-bundles-umsgpack-encode-display-names-as-bytes-not-str)
  - [9.4 Display name preservation across re-announces](#94-display-name-preservation-across-re-announces)
  - [9.5 Self-announce echo](#95-self-announce-echo)
  - [9.6 Clockless sender timestamps](#96-clockless-sender-timestamps)
  - [9.7 Periodic re-announce is non-optional](#97-periodic-re-announce-is-non-optional)
  - [9.8 The destination hash uses the bare app-name string](#98-the-destination-hash-uses-the-bare-app-name-string)
  - [9.9 Diagnostic: rx-log every inbound packet at the engine entry](#99-diagnostic-rx-log-every-inbound-packet-at-the-engine-entry)
- [10. Resource fragmentation protocol](#10-resource-fragmentation-protocol)
  - [10.1 When Resource runs](#101-when-resource-runs)
  - [10.2 Initiator-side preparation](#102-initiator-side-preparation)
  - [10.3 Wire packet contexts used during a Resource transfer](#103-wire-packet-contexts-used-during-a-resource-transfer)
  - [10.4 RESOURCE_ADV — the advertisement](#104-resource_adv-the-advertisement)
  - [10.5 RESOURCE_REQ — receiver requests parts](#105-resource_req-receiver-requests-parts)
  - [10.6 RESOURCE part packets](#106-resource-part-packets)
  - [10.7 RESOURCE_HMU — hashmap update](#107-resource_hmu-hashmap-update)
  - [10.8 RESOURCE_PRF — final proof](#108-resource_prf-final-proof)
  - [10.9 RESOURCE_ICL / RESOURCE_RCL — cancellation](#109-resource_icl-resource_rcl-cancellation)
  - [10.10 Sliding window and rate adaptation](#1010-sliding-window-and-rate-adaptation)
  - [10.11 Multi-segment resources](#1011-multi-segment-resources)
  - [10.12 Compression and encryption layering](#1012-compression-and-encryption-layering)
  - [10.13 Source map for §10](#1013-source-map-for-10)
- [11. REQUEST/RESPONSE protocol (NomadNet pages, propagation `/get`, custom RPC)](#11-requestresponse-protocol-nomadnet-pages-propagation-get-custom-rpc)
  - [11.1 Wire form — REQUEST (initiator → server)](#111-wire-form-request-initiator-server)
  - [11.2 Wire form — RESPONSE (server → initiator)](#112-wire-form-response-server-initiator)
  - [11.3 Path hash collision avoidance](#113-path-hash-collision-avoidance)
  - [11.4 Authorization (`allow` modes)](#114-authorization-allow-modes)
  - [11.5 RequestReceipt — initiator-side state machine](#115-requestreceipt-initiator-side-state-machine)
  - [11.6 NomadNet specifics (informational, not normative)](#116-nomadnet-specifics-informational-not-normative)
  - [11.7 Source map](#117-source-map)
- [12. Transport-relay behaviour](#12-transport-relay-behaviour)
  - [12.1 The `transport_enabled` toggle](#121-the-transport_enabled-toggle)
  - [12.2 DATA forwarding rules](#122-data-forwarding-rules)
  - [12.3 ANNOUNCE rebroadcasting](#123-announce-rebroadcasting)
  - [12.4 Path table management](#124-path-table-management)
  - [12.5 Reverse-table link transport](#125-reverse-table-link-transport)
  - [12.6 Tunnels and shared-instance protocol](#126-tunnels-and-shared-instance-protocol)
  - [12.7 Blackhole lists (`rnstransport.info.blackhole`)](#127-blackhole-lists-rnstransportinfoblackhole)
  - [12.8 Source map for §12](#128-source-map-for-12)
- [13. Threading and concurrency model](#13-threading-and-concurrency-model)
  - [13.1 Long-running threads](#131-long-running-threads)
  - [13.2 Lock inventory](#132-lock-inventory)
  - [13.3 Callback-thread guarantees (and lack thereof)](#133-callback-thread-guarantees-and-lack-thereof)
  - [13.4 Implementation-private constants](#134-implementation-private-constants)
  - [13.5 Source map](#135-source-map)
- [14. Failure modes — symptom → root cause](#14-failure-modes-symptom-root-cause)
  - [Identity / announce](#identity-announce)
  - [Token crypto / opportunistic LXMF](#token-crypto-opportunistic-lxmf)
  - [Link establishment / proof receipts](#link-establishment-proof-receipts)
  - [Resource transfers (large bodies)](#resource-transfers-large-bodies)
  - [Path discovery](#path-discovery)
  - [Transport / framing](#transport-framing)
  - [LXMF specifics](#lxmf-specifics)
  - [Concurrency](#concurrency)
  - [When all else fails](#when-all-else-fails)
- [15. Time and clock requirements](#15-time-and-clock-requirements)
  - [15.1 Three clock kinds](#151-three-clock-kinds)
  - [15.2 Required: monotonic seconds (every implementation)](#152-required-monotonic-seconds-every-implementation)
  - [15.3 Recommended: monotonic-with-no-skew across announces (timestamp encoding)](#153-recommended-monotonic-with-no-skew-across-announces-timestamp-encoding)
  - [15.4 Recommended: wall time (LXMF-level)](#154-recommended-wall-time-lxmf-level)
  - [15.5 Optional: high-resolution monotonic for diagnostics](#155-optional-high-resolution-monotonic-for-diagnostics)
  - [15.6 What fails on a no-RTC, no-NTP-sync device](#156-what-fails-on-a-no-rtc-no-ntp-sync-device)
  - [15.7 Source map](#157-source-map)
- [16. Bounded-state inventory (memory limits at a glance)](#16-bounded-state-inventory-memory-limits-at-a-glance)
  - [16.1 Per-node state caps](#161-per-node-state-caps)
  - [16.2 Per-interface state caps](#162-per-interface-state-caps)
  - [16.3 Per-destination state caps](#163-per-destination-state-caps)
  - [16.4 Per-Link state caps](#164-per-link-state-caps)
  - [16.5 Per-Resource state caps](#165-per-resource-state-caps)
  - [16.6 Identity/cryptography caches](#166-identitycryptography-caches)
  - [16.7 LXMF-level caps](#167-lxmf-level-caps)
  - [16.8 Channel state caps](#168-channel-state-caps)
  - [16.9 What this means for embedded targets](#169-what-this-means-for-embedded-targets)
- [17. Implementation taxonomy: who needs which sections](#17-implementation-taxonomy-who-needs-which-sections)
  - [17.1 The three categories](#171-the-three-categories)
  - [17.2 Section relevance by category](#172-section-relevance-by-category)
  - [17.3 Worked example: §2.3 originator HEADER_1→HEADER_2 conversion](#173-worked-example-23-originator-header_1header_2-conversion)
  - [17.4 Pragmatic implication](#174-pragmatic-implication)
  - [17.5 Application protocols layered over Reticulum](#175-application-protocols-layered-over-reticulum)
- [18. Test vectors](#18-test-vectors)
- [19. Source map](#19-source-map)
<!-- /TOC -->
<!-- /TOC -->
<!-- /TOC -->

</details>

---

## 1. Identity and destination hashes

### 1.1 Identity composition

A Reticulum identity is two keypairs concatenated:

```
public_key  = X25519_pub(32) || Ed25519_pub(32)        // 64 bytes
private_key = X25519_priv(32) || Ed25519_priv(32)      // 64 bytes
```

X25519 for ECDH (encryption / shared-secret derivation), Ed25519 for signatures.

**Stamped identities (RNS ≥ 1.6, informational).** `RNS.Identity(value=n)` draws X25519 keypairs until `SHA-256(Ed25519_pub || X25519_pub)` meets cost `n` on the §5.7.2 scale (`RNS/Identity.py:1079` → `stamped_key, v = generate_stamped_key(material=self.sig_pub_bytes, stamp_cost=value)`). `Identity.get_value()` reads the value back. The layout above is unchanged, and anyone holding the public key can compute the value. Upstream RNS 1.6.1 and LXMF 1.3.1 never require one, so an implementation need not generate them. This is the same stamped-key construction as the link-request stamp of §6.1.1.

```
identity_hash = SHA256(public_key)[:16]                // 16 bytes truncated
```

The 16-byte truncation is consistent across all hashes Reticulum stores on the wire (destinations, link IDs, packet hashes, etc.). The full SHA-256 is used internally for signing inputs but never appears in headers.

### 1.2 Destination hash

The 16-byte destination hash that appears in packet headers and announces is:

```
name_hash = SHA256(full_app_name_string)[:10]
dest_hash = SHA256(name_hash || identity_hash)[:16]
```

Where `full_app_name_string` is e.g. `"lxmf.delivery"`, `"nomadnetwork.node"`, `"rnstransport.path.request"`. **The hex-encoded identity hash is NOT part of the input** — only the plain ASCII app-name string. This is the `identity=None` branch of upstream's `expand_name()` function (`RNS/Destination.py`). The identity hex appears only in the human-readable `Destination.name` debug string.

Common pre-computed `name_hash` values:

| 10-byte hex | App name |
|---|---|
| `6ec60bc318e2c0f0d908` | `lxmf.delivery` |
| `e03a09b77ac21b22258e` | `lxmf.propagation` |
| `213e6311bcec54ab4fde` | `nomadnetwork.node` |
| `0ad8bff9ff75737c058e` | `nomadnetwork.gossip` |
| `9efb9c771eeb5ae90ea6` | `rnstransport.broadcasts` |
| `4848a053c16415bed6c8` | `rnstransport.remote.management` |
| `7926bbe7dd7f9aba88b0` | `rnstransport.path.request` (resulting `dest_hash` with `identity=None`: `6b9f66014d9853faab220fba47d02761`) |
| `55aa39e85c3e045e9cb1` | `rnstransport.discovery.interface` (SINGLE; interface discovery announces, §4.8) |
| `9e059549ef49a8c64d18` | `rnstransport.info.blackhole` (SINGLE; blackhole list publishing, §12.7) |

### 1.3 Private key on-disk format

`RNS.Identity.to_file(path)` writes the raw 64-byte private-key blob with **no header, no version byte, no checksum, no encryption**. The byte order is the **same** as the public_key concatenation in §1.1 — verified by `tools/verify_destination_hash.py`'s existing `Identity.from_bytes` round-trip:

```
prv_bytes_blob  =  X25519_priv(32) || Ed25519_priv(32)         // 64 bytes total
```

`Identity.get_private_key()` at `RNS/Identity.py:1103-1108` → `def get_private_key(self):` returns this exact concatenation:

```python
def get_private_key(self):
    return self.prv_bytes + self.sig_prv_bytes
    #      ^^^^^^^^^^^^^   X25519 priv (set at line 708 from X25519PrivateKey.generate())
    #                       ^^^^^^^^^^^^^^^   Ed25519 priv (set at line 711)
```

`Identity.load_private_key(prv_bytes)` at line 738-751 slices it back the same way:

```python
self.prv_bytes     = prv_bytes[:32]   # X25519
self.sig_prv_bytes = prv_bytes[32:]   # Ed25519
```

`to_file` is a thin wrapper that writes `get_private_key()` to the path; `from_file` reads back with no extra parsing.

#### File-system facts

- **Size:** exactly 64 bytes. No magic, no length prefix.
- **Encryption:** none. Anyone with read access can fully impersonate the identity.
- **Permissions:** upstream doesn't `chmod` the file; clients are expected to put it in a directory protected by OS permissions (`~/.reticulum/storage` on Linux/macOS, `%APPDATA%/Reticulum/storage` on Windows by default).
- **Filename:** caller-controlled. RNS itself uses `transport_identity` for the transport node and lets app-level callers choose for delivery destinations (LXMF puts these in `LXMF.LXMRouter.storagepath`).

#### Constructing from raw bytes — `from_bytes` HAZARD

`Identity.from_bytes(prv_bytes)` at line 624-637 takes the same 64-byte concat and reconstitutes an `Identity`. The upstream docstring explicitly warns:

> **HAZARD!** Never use this to generate a new key by feeding random data in prv_bytes.

The reason: `X25519PrivateKey.from_private_bytes` and `Ed25519PrivateKey.from_private_bytes` both accept arbitrary 32-byte values without scalar clamping or rejection — a clean-room implementation that feeds raw random data into `from_bytes` skips the keypair-generation invariants enforced by the upstream `cryptography` library's `.generate()` methods (e.g. X25519 scalar clamping per RFC 7748 §5). Always generate fresh keys via the `cryptography` (or equivalent) library's keypair generator, then concatenate; never invent your own bytes.

#### Cross-implementation portability

The format is portable across implementations because there's nothing in it but the raw bytes. A 64-byte file written by Python RNS is byte-identical to one written by any clean-room implementation that follows this section, and both produce the same `identity_hash` and `lxmf.delivery` `destination_hash` when fed back through §1.1 and §1.2 — test vectors at [`test-vectors/identities.json`](test-vectors/identities.json) demonstrate the round-trip, checked at the pinned RNS by `tools/verify_destination_hash.py`.

> ⚠️ **Spec correction:** Earlier revisions of this section described the on-disk order as Ed25519 first, X25519 second ("opposite of the public_key concatenation"). That was wrong — verified by re-running `Identity.to_file` and reading back the bytes against the test vector at `test-vectors/identities.json`, the actual order is X25519 first, Ed25519 second, identical to the public_key order. Implementations following the prior spec wording would have corrupted identity files when interoperating with upstream Python RNS.

### 1.4 GROUP destinations (symmetric-key alternative to SINGLE)

Most Reticulum traffic — including all LXMF — uses `SINGLE` destinations with the X25519 ECDH + Ed25519 signing scheme described above. There is also a **`GROUP`** destination type (`RNS.Destination.GROUP = 0x01`, in the `dest_type` field of the packet header per §2.1) that uses a **pre-shared symmetric key** instead, intended for closed channels where every participant should be able to decrypt every message without per-recipient ECDH.

#### 1.4.1 Key generation

`Destination.create_keys()` for `GROUP` calls `Token.generate_key()` (`RNS/Cryptography/Token.py:53-56` → `def generate_key(mode=AES_256_CBC):`):

```python
@staticmethod
def generate_key(mode=AES_256_CBC):
    if   mode == AES_128_CBC: return os.urandom(32)    # 16B signing + 16B encryption
    elif mode == AES_256_CBC: return os.urandom(64)    # 32B signing + 32B encryption
```

The default is AES-256-CBC, so the symmetric key is **64 random bytes**, split into:

```
signing_key     = key[ 0..32]      // HMAC-SHA256 input
encryption_key  = key[32..64]      // AES-256-CBC key
```

A clean-room implementation that needs to interop with a GROUP destination must use AES-256-CBC by default and derive the same split. AES-128-CBC mode (32-byte key, 16/16 split) is supported by the `Token` class but no upstream caller currently selects it for GROUPs.

#### 1.4.2 Wire format

GROUP destinations encrypt and decrypt via `Token.encrypt` / `Token.decrypt` — **the same Token format used by Link-derived encryption** (§3.1, the no-ephemeral-pub form):

```
wire_body  =  iv(16) || aes_ciphertext || hmac_sha256(32)
```

There is **no ephemeral_pub prefix** because there is no ECDH — every participant already shares the same `(signing_key, encryption_key)` pair. The format is identical to a Link DATA payload after the link is established (§6.4). Reticulum's `Token` class is shared across both code paths; see `RNS/Destination.py::encrypt` → `if self.type == Destination.GROUP:` and `RNS/Destination.py::decrypt` → `if self.type == Destination.GROUP:` for GROUP encrypt/decrypt, and `RNS/Cryptography/Token.py:87-114` → `def encrypt(self,` for the underlying primitive.

#### 1.4.3 Destination hash for GROUP

GROUP destinations use the same `dest_hash` recipe as SINGLE (§1.2) — `SHA256(name_hash || identity_hash)[:16]` — with two wrinkles:

- The constructor accepts an `identity` argument optionally. If provided, `identity_hash = SHA256(identity.public_key)[:16]` per §1.1; the resulting `dest_hash` is keyed to that identity's public key as well as the group name. Different identities → different group destinations even with the same name.
- If `identity` is not provided (`None`), `dest_hash = SHA256(name_hash)[:16]` (same recipe as PLAIN destinations — see the `path-request` example in §1.2).

The identity (if any) does NOT participate in encryption — it's purely a way to disambiguate group destinations sharing a name across owners. The actual encryption uses the symmetric key from §1.4.1.

#### 1.4.4 On-disk format

`Destination.get_private_key()` for GROUP returns `self.prv_bytes` — the 64 (or 32) raw key bytes. `Destination.load_private_key(key)` accepts the same. There is no canonical file path or filename — the application chooses where to store the symmetric key, and is responsible for distributing it to every group member out of band.

Like the SINGLE identity file (§1.3), the GROUP key file has **no header, no encryption-at-rest, no checksum**. Anyone with read access can fully impersonate the group.

#### 1.4.5 Why most clients don't bother

GROUP destinations are rarely seen in the wild because:

- LXMF doesn't use them (every chat is one-to-one between SINGLE destinations, even in multi-party rooms — those are application-layer constructs).
- NomadNet pages use SINGLE destinations.
- The forward-secrecy properties of SINGLE (per-message ephemeral X25519 + ratchet rotation per §7.3) are absent for GROUP — once the symmetric key is leaked, every past and future message decryptable by that key is compromised.
- Group key distribution is an unsolved problem at the protocol level — Reticulum doesn't help with this.

A clean-room client that targets LXMF interop only can ignore GROUP destinations entirely. Implementations of `Destination.encrypt`/`decrypt` should still recognize the `GROUP (0x01)` type byte in the packet header to gracefully reject (rather than crash on) inbound packets to a GROUP whose key the receiver doesn't hold.

---

## 2. Packet header

### 2.1 Flag byte layout

Every Reticulum packet starts with a 1-byte flag field:

```
bit 7   : ifac_flag        (0 = open / no IFAC, 1 = IFAC field present)
bit 6   : header_type      (0 = HEADER_1, 1 = HEADER_2)
bit 5   : context_flag     (1 = announce includes a ratchet pubkey)
bit 4   : transport_type   (0 = BROADCAST, 1 = TRANSPORT)        — the official manual calls this "propagation_type"
bit 3-2 : destination_type (0 = SINGLE, 1 = GROUP, 2 = PLAIN, 3 = LINK)
bit 1-0 : packet_type      (0 = DATA, 1 = ANNOUNCE, 2 = LINKREQUEST, 3 = PROOF)
```

Each subfield is **1 bit** (or 2 for `destination_type` / `packet_type`). Upstream's parser extracts them with these masks (`RNS/Packet.py:260-264` → `self.header_type = (self.flags` in RNS 1.6.2):

```python
self.header_type      = (self.flags & 0b01000000) >> 6     # bit 6 only
self.context_flag     = (self.flags & 0b00100000) >> 5
self.transport_type   = (self.flags & 0b00010000) >> 4
self.destination_type = (self.flags & 0b00001100) >> 2
self.packet_type      = (self.flags & 0b00000011)
```

Bit 7 (`ifac_flag`) is set immediately before transmission when the egress interface has an IFAC identity attached. In RNS 1.6.2 `Transport.transmit` (`RNS/Transport.py:1627-1633` → `def transmit(interface,`) delegates this to `Transport.handle_outgoing_ifac` (`RNS/Transport.py:1575-1593` → `def handle_outgoing_ifac(interface,`); through RNS 1.5.0 the same code was inline in `transmit` itself. The full transform, including the masking that hides bits 6–0 of this byte on the wire, is in §2.6. The setter:

```python
# RNS/Transport.py:1585, 1592
# Set IFAC flag and assemble new payload with IFAC
new_raw = bytes([raw[0] | 0x80, raw[1]]) + ifac + raw[2:]   # 0x80 = bit 7; IFAC sits between header and addresses
...
x |= 1 << (8 * n - 1)                                       # bit 7 re-asserted after masking
```

`Transport.handle_outgoing_ifac_legacy` (`RNS/Transport.py:1596-1624` → `def handle_outgoing_ifac_legacy(interface,`) retains the
pre-1.5.2 byte-at-a-time form of the same transform. The two produce identical
bytes on the wire; only the masking arithmetic differs.

When `ifac_flag = 1`, an `ifac_size`-byte IFAC field sits at wire offset 2, between the `hops` byte and the start of `ADDRESSES`. On the wire **every byte except the IFAC field is masked**, including bits 6–0 of the flags byte and the whole `hops` byte. A receiver cannot read any header field of an IFAC packet until it has removed the IFAC (§2.6.4). `ifac_size` is set per interface. Its minimum is `IFAC_MIN_SIZE = 1` byte (`RNS/Reticulum.py:153` → `IFAC_MIN_SIZE    = 1`). The largest working value is 64 bytes, a full Ed25519 signature; upstream does not enforce that limit (§2.6.1). The receiver removes the IFAC after verifying it and processes the rebuilt packet without IFAC: `Transport.handle_ifac` (`RNS/Transport.py:1998-2025` → `def handle_ifac(raw,`), with the pre-1.5.2 form kept as `Transport.handle_ifac_legacy` (`RNS/Transport.py:2028-2059` → `def handle_ifac_legacy(raw,`).

> ⚠️ **Spec correction (RNS 1.6.2 review).** This paragraph previously placed the IFAC field "immediately after byte 2" (it starts *at* offset 2) and did not say that the flags and hops bytes are masked. Read literally, it let an implementation parse `header_type` and the other fields from wire byte 0 of an IFAC packet, where bits 6–0 are masked.

> ⚠️ **Spec correction.** Earlier revisions of this section (through commit [`8c4d550`](https://github.com/thatSFguy/reticulum-specifications/commit/8c4d550)) treated `header_type` as a 2-bit field occupying bits 7-6, with bit 7 reserved. That was wrong: bit 7 has always been the IFAC flag (`Transport.handle_outgoing_ifac` line 1282 as of RNS 1.5.2; `Transport.transmit` line 1255 as of RNS 1.5.0), and `header_type` is 1 bit at position 6. The official manual §4.6.3 documents the correct layout. Implementations that followed the prior wording will mis-parse IFAC-protected packets as `header_type = 2 or 3` and reject them. Surfaced by the reporter on [issue #4](https://github.com/thatSFguy/reticulum-specifications/issues/4) item #1.

### 2.2 Two header forms

```
HEADER_1: flags(1) hops(1) dest_hash(16) context(1) data(...)        // min 19 bytes
HEADER_2: flags(1) hops(1) transport_id(16) dest_hash(16) context(1) data(...)   // min 35 bytes
```

`HEADER_2` carries a `transport_id` (the next-hop transport node's identity hash) before the final destination hash. A relay converts a HEADER_1 packet to HEADER_2 by setting bit 6 of flags, inserting its own identity at offset 2, and re-transmitting.

Since RNS 1.5.0 the parser **length-checks the address fields** rather than accepting a short slice: `Packet.unpack` raises if the `destination_hash` slice is not exactly 16 bytes, and for `HEADER_2` if the `transport_id` slice is not exactly 16 bytes either (`RNS/Packet.py:273-274` → `if len(self.transport_id)`, `:279-280` → `self.data = self.raw[DST_LEN+3:]`). Before 1.5.0 a truncated frame produced a short `destination_hash` that silently failed to match any local destination; now it is rejected as malformed at unpack time and (when the packet arrived on an interface) counted as a protocol violation against that interface. Implementations SHOULD reject frames shorter than the minimums above rather than routing on a truncated address.

Since RNS 1.5.2 the parser also **rejects an empty data field**: `Packet.unpack` raises when the data slice is zero-length (`RNS/Packet.py:282` → `raise ValueError("Zero-length data field")`). The minimums above are therefore strict — the shortest conformant frame is 20 bytes (HEADER_1) or 36 (HEADER_2). Through RNS 1.5.0 a zero-data frame parsed successfully and was dispatched on its context byte.

This is only partly redundant with interface framing. `TCPInterface` has long refused frames of `frame_len <= HEADER_MINSIZE` (`RNS/Interfaces/TCPInterface.py:352` → `if   frame_len <= RNS.Reticulum.HEADER_MINSIZE:        return False`), but `HEADER_MINSIZE` is 19, so that bound never caught a zero-data **HEADER_2** frame — at 35 bytes it clears the check comfortably. The unpack-time rule closes that case and applies on every interface, including the ones that frame without a length floor at all (KISS, RNode, serial). Implementations SHOULD reject a zero-length data field on receive; verified by `tools/verify_ingress_bounds.py`.

### 2.3 Originator HEADER_1 → HEADER_2 conversion

This is non-obvious and matters: when an **originator** (not a relay) sends a packet to a destination known to be more than 1 hop away, the originator MUST also do the HEADER_2 conversion. From `RNS/Transport.py::_outbound` (`RNS/Transport.py:1699-1705` → `if path_entry[IDX_PT_HOPS] > 1:`; `Transport.outbound` dispatches to it; verified by `tools/verify_packet_header.py`):

```python
if path_entry[IDX_PT_HOPS] > 1:
    if packet.header_type == RNS.Packet.HEADER_1:
        new_flags = (RNS.Packet.HEADER_2) << 6 | (Transport.TRANSPORT) << 4 | (packet.flags & 0b00001111)
        new_raw  = struct.pack("!B", new_flags)
        new_raw += packet.raw[1:2]                       # hops byte unchanged
        new_raw += path_entry[IDX_PT_NEXT_HOP]           # 16B transport_id at offset 2
        new_raw += packet.raw[2:]                        # original dest_hash + context + payload
```

Since RNS 1.3.7 the "hops byte unchanged" line carries a conditional: when the node has the `local_hops_delta` privacy option enabled, the emitted hops byte is the node's random delta instead of the packet's own value (`RNS/Transport.py:1699-1704` → `if path_entry[IDX_PT_HOPS] > 1:`) — see §2.4.

For destinations 0 or 1 hops away, the originator may stay HEADER_1 — the receiving rnsd auto-fills the transport_id when the destination matches a local client (`for_local_client` branch at `RNS/Transport.py:2346` → `for_local_client = (packet.packet_type` in RNS 1.6.2). Implementations that always emit HEADER_1 will silently fail to deliver to multi-hop destinations even with a known path.

### 2.4 Hop count

Byte 1 is `hops`, an 8-bit counter that each transit relay increments by 1. `0` for a packet still on the originator (but see the hops-delta callout below). Valid wire values are `0`–`127`: since RNS 1.3.8, `Packet.unpack` raises on `hops >= Transport.PATHFINDER_M` (= 128, the maximum path length — `RNS/Transport.py:162` → `PATHFINDER_M = 128` in RNS 1.6.2), so a packet arriving with `hops ≥ 128` is dropped as malformed (`RNS/Packet.py::unpack` → `if self.hops`; verified by `tools/verify_packet_header.py`). Implementations SHOULD enforce the same bound on receive.

Since RNS 1.5.0 the same bound is also enforced on **emit**: `Packet.send()` returns `False` without packing when `hops >= PATHFINDER_M` (`RNS/Packet.py:299` → `if self.hops >= RNS.Transport.PATHFINDER_M: return`), and `Transport._outbound` rejects any packet with `hops > PATHFINDER_M-1` before interface selection (`RNS/Transport.py:1658` → `if packet.hops > Transport.PATHFINDER_M-1:`). A relay that has already bumped a packet to 128 hops therefore drops it instead of transmitting it. Implementations SHOULD enforce the bound on both send and receive.

> **Hops on the wire are not a trustworthy origin/distance signal —
> the `local_hops_delta` originator-privacy option (RNS ≥ 1.3.7).**
> When a node enables the `[reticulum]` config option
> `local_hops_delta` (default off — `RNS/Reticulum.py:284` → `Reticulum.__local_hops_delta = False`, `:632-634` → `if option == "local_hops_delta":`
> in RNS 1.6.2), it picks a random delta in `[2, 7]` once at startup
> (`(random_byte % 6) + 2`, `RNS/Transport.py:449` → `if RNS.Reticulum.local_hops_delta():`) and emits packets
> it originates with the hops byte set to that delta instead of `0`.
> The delta applies when `packet.hops == 0`, the destination type is
> not PLAIN or GROUP, and the outbound interface is not a
> shared-instance / local-client interface (`should_apply_delta`,
> `RNS/Transport.py:1900-1903` → `def should_apply_delta(packet,`; apply sites `:1699-1704` → `if path_entry[IDX_PT_HOPS] > 1:`, `:1718-1723` → `elif path_entry[IDX_PT_HOPS] == 1 and`,
> `:1735-1736` → `if not Transport.should_apply_delta(packet, outbound_interface):`, `:1886-1889` → `if not Transport.should_apply_delta(packet, interface):`, plus the shared-instance local-client
> emission sites `:2490` → `if Transport.local_hops_delta`, `:2534-2541` → `if outbound_interface != None:`, `:3057-3059` → `RNS.log("Link request proof validated for transport via`, `:3141` → `proof_for_local_client or`). A HEADER_1
> ANNOUNCE is additionally rewritten to HEADER_2 with the transport
> bit set and the node's own transport identity hash inserted as
> `transport_id` (`mangle_hops(…, transport_insert=True)`,
> `RNS/Transport.py:1906-1908` → `def mangle_hops(raw,`), making a mangled announce
> indistinguishable from one relayed on behalf of a remote originator.
> Receivers MUST NOT infer "sender is the originator" from
> `hops == 0`/`1`, and MUST NOT treat announce hop counts as exact
> path length — a peer with this option enabled inflates them by a
> constant 2–7. (Link-ID and proof hashing are unaffected: §6.3/§7.2
> already strip the hops byte before hashing.)

### 2.5 Context byte

Single byte after the destination hash (offset 18 for HEADER_1, offset 34 for HEADER_2). Common values:

Full context inventory from `RNS/Packet.py:72-92` → `NONE = 0x00 # Generic` (RNS 1.6.2):

| Hex | Name | Used for |
|---|---|---|
| `0x00` | NONE | Generic / opportunistic DATA packet |
| `0x01` | RESOURCE | One part (chunk) of a Resource transfer (§10) |
| `0x02` | RESOURCE_ADV | Resource advertisement |
| `0x03` | RESOURCE_REQ | Resource part request (from receiver to sender) |
| `0x04` | RESOURCE_HMU | Resource hashmap update (next-segment hashmap) |
| `0x05` | RESOURCE_PRF | Resource proof (a PROOF-type packet using this context) |
| `0x06` | RESOURCE_ICL | Resource cancel from the initiator |
| `0x07` | RESOURCE_RCL | Resource cancel from the receiver / reject of an advertisement |
| `0x08` | CACHE_REQUEST | Cache lookup over a Link |
| `0x09` | REQUEST | Link REQUEST (NomadNet page fetch, propagation `/get`) |
| `0x0A` | RESPONSE | Link RESPONSE matching a REQUEST |
| `0x0B` | PATH_RESPONSE | An ANNOUNCE emitted in response to a `path?` request — distinguishes it from a periodic re-announce. Receivers handle the two paths differently (see §7.2 and §4.5) |
| `0x0C` | COMMAND | Channel-style remote-execution command |
| `0x0D` | COMMAND_STATUS | Status reply for a COMMAND |
| `0x0E` | CHANNEL | Link channel multiplexed payload |
| `0xFA` | KEEPALIVE | Link keepalive (sent periodically while a Link is idle) |
| `0xFB` | LINKIDENTIFY | Backchannel-identify proof on an established Link (§5 backchannel) |
| `0xFC` | LINKCLOSE | Link teardown notification |
| `0xFD` | LINKPROOF | Defined but **not actually emitted** by upstream RNS 1.6.2. Both `Identity.prove` and `Link.prove_packet` build their proof packets with `context = NONE (0x00)` — the proof-ness is conveyed by `packet_type = PROOF (3)`, not by this context byte. Reserved for a future revision; see §6.5 |
| `0xFE` | LRRTT | Link round-trip-time reply — initiator's link-activation packet (§6.4.2) |
| `0xFF` | LRPROOF | Link request proof (§6.2) |

### 2.6 Interface Access Codes (IFAC)

IFAC is a per-interface authentication and masking layer keyed by a pre-shared secret. When an interface has IFAC enabled, every packet sent on it carries an access code, and the node drops any frame received on it without a valid one. All nodes on the segment share the same credentials, so IFAC authenticates **membership of the segment**, not the individual sender. It sits below everything else in this document: a node removes the IFAC from an inbound frame before any other processing (packet parse, hop limit, dedup, announce validation), and adds it to an outbound frame as the last step before the interface. Packet hashes, link IDs and signatures are always computed over the packet *without* IFAC.

#### 2.6.1 Configuration

Upstream enables IFAC on an interface when either `network_name` (alias `networkname`) or `passphrase` (alias `pass_phrase`) is set (`RNS/Reticulum.py:1093` → `ifac_netname = None`, `:1101` → `ifac_netkey = None`). Both may be set. The literal string `None` and the empty string are ignored. `ifac_size` is configured in **bits** and floored to whole bytes; a value below `IFAC_MIN_SIZE*8 = 8` bits is ignored (`RNS/Reticulum.py:1091` → `if c.as_int("ifac_size") >= Reticulum.IFAC_MIN_SIZE*8: ifac_size = c.as_int("ifac_size")//8`). Without a usable value the interface class's `DEFAULT_IFAC_SIZE` applies (`RNS/Reticulum.py:1253-1254` → `if ifac_size != None: interface.ifac_size = ifac_size`):

| Interface classes | `DEFAULT_IFAC_SIZE` |
|---|---|
| base `Interface`, `AutoInterface`, `UDPInterface`, `TCPClientInterface`, `TCPServerInterface`, `BackboneInterface`, `BackboneClientInterface`, `I2PInterface`, `WeaveInterface` | 16 bytes (`RNS/Interfaces/Interface.py:95` → `DEFAULT_IFAC_SIZE = 16`) |
| `RNodeInterface`, `RNodeMultiInterface`, `SerialInterface`, `KISSInterface`, `AX25KISSInterface`, `PipeInterface` | 8 bytes (`RNS/Interfaces/RNodeInterface.py:110` → `DEFAULT_IFAC_SIZE = 8`) |

Both ends MUST use the same `ifac_size`. Nothing on the wire carries it; the receiver takes it from its own configuration. Upstream does not clamp large values. Above 512 bits (64 bytes), `sign()[-ifac_size:]` still yields only 64 bytes, the mask no longer lines up with the frame, `handle_outgoing_ifac` raises, and `Transport.transmit` logs the error and sends nothing. A working configuration therefore uses 1–64 bytes.

A spawned per-peer interface (TCP server clients, Backbone, I2P, Auto and Weave peers) copies the parent's `ifac_size`, `ifac_netname` and `ifac_netkey` and repeats the derivation below (e.g. `RNS/Interfaces/AutoInterface.py:567` → `spawned_interface.ifac_size = self.ifac_size`, `RNS/Interfaces/TCPInterface.py:643` → `spawned_interface.ifac_key = RNS.Cryptography.hkdf(`).

#### 2.6.2 Key derivation

`RNS/Reticulum.py:1298-1312` → `if interface.ifac_netname != None or interface.ifac_netkey != None:` (repeated in `Reticulum._add_interface`, `:1467` → `if interface.ifac_netname != None or interface.ifac_netkey != None:`):

```
origin   = (netname    set ? SHA-256(UTF-8(netname))    : "")
        || (passphrase set ? SHA-256(UTF-8(passphrase)) : "")     // this order; 32 or 64 bytes
ifac_key = HKDF-SHA256(IKM  = SHA-256(origin),
                       salt = IFAC_SALT,
                       info = "",
                       L    = 64)
IFAC_SALT = adf54d882c9a9b80771eb4995d702d4a3e733391b2a0f53f416d9f907e55cff8
```

(`RNS/Reticulum.py:154` → `IFAC_SALT        = bytes.fromhex("adf54d882c9a9b80771eb4995d702d4a3e733391b2a0f53f416d9f907e55cff8")`, `:1308` → `interface.ifac_key = RNS.Cryptography.hkdf(length=64, derive_from=ifac_origin_hash,`.) `RNS.Cryptography.hkdf` is RFC 5869 HKDF-SHA256; with `context=None` the info string is empty (`RNS/Cryptography/HKDF.py:51` → `if context == None: context = b""`).

The **IFAC identity** is `RNS.Identity.from_bytes(ifac_key)` (`RNS/Reticulum.py:1311` → `interface.ifac_identity = RNS.Identity.from_bytes(interface.ifac_key)`). `ifac_key[0:32]` becomes an X25519 private key, which IFAC never uses; `ifac_key[32:64]` is the Ed25519 private seed (`RNS/Identity.py:1124-1127` → `self.prv_bytes     = prv_bytes[:Identity.KEYSIZE//8//2]`). Only the Ed25519 half takes part in IFAC. `ifac_signature = Ed25519-sign(SHA-256(ifac_key))` (`RNS/Reticulum.py:1312` → `interface.ifac_signature = interface.ifac_identity.sign(RNS.Identity.full_hash(interface.ifac_key))`) is used only for local status display (`rnstatus`) and never appears on the wire.

Netname only, passphrase only, and both set produce three different keys. `ifac_size` does not affect the key.

#### 2.6.3 Egress

`Transport.transmit` passes every frame sent on an interface with an `ifac_identity` through `Transport.handle_outgoing_ifac` (`RNS/Transport.py:1629` → `if interface.ifac_identity != None: interface.process_outgoing(Transport.handle_outgoing_ifac(interface, raw))`, `RNS/Transport.py:1575-1593` → `def handle_outgoing_ifac(interface,`). With `raw` the complete packet without IFAC (§2.2) and `n = ifac_size`:

```
sig   = Ed25519-sign(ifac_ed25519_key, raw)          // 64 bytes, deterministic (RFC 8032)
ifac  = sig[64-n : 64]                               // the LAST n bytes of the signature
mask  = HKDF-SHA256(IKM = ifac, salt = ifac_key, info = "", L = len(raw) + n)

plain = (raw[0] | 0x80) || raw[1] || ifac || raw[2:] // flag set, IFAC inserted at offset 2
wire[0]           = (plain[0] ^ mask[0]) | 0x80      // bits 6-0 masked; bit 7 forced to 1
wire[1]           =  plain[1] ^ mask[1]              // hops byte masked
wire[2 .. 2+n)    =  ifac                            // NOT masked
wire[k], k ≥ 2+n  =  plain[k] ^ mask[k]              // addresses, context, data: masked
```

The mask is indexed by **wire** offset: payload byte `raw[j]` (j ≥ 2) is XORed with `mask[j + n]`, and `mask[2 .. 2+n)` is generated but unused. The IFAC is a deterministic function of `(ifac_key, raw)`, and the mask of the IFAC, so two identical packets produce identical wire bytes. The wire frame is `len(raw) + n` bytes. `Reticulum.MDU` reserves only `IFAC_MIN_SIZE = 1` byte for it (`RNS/Reticulum.py:156` → `MDU              = MTU - HEADER_MAXSIZE - IFAC_MIN_SIZE`), so a full-size packet on an IFAC interface goes out as up to `500 + n − 1` bytes.

`Transport.handle_outgoing_ifac_legacy` (`RNS/Transport.py:1596-1624` → `def handle_outgoing_ifac_legacy(interface,`) is the pre-1.5.2 byte-loop form and produces identical bytes. `I2PInterface` also calls `handle_outgoing_ifac` directly for frames it sends itself (`RNS/Interfaces/I2PInterface.py:485` → `if self.ifac_identity: raw = RNS.Transport.handle_outgoing_ifac(self, packet.raw);`). A transport node forwarding a packet applies IFAC with the **egress** interface's credentials: IFAC is per hop, not end to end.

#### 2.6.4 Ingress

`Transport.preprocess_inbound` (`RNS/Transport.py:2075-2098` → `# If interface access codes are enabled,`) checks every frame in this order before parsing it:

1. `len(raw) <= 2` → drop (protocol violation), whether or not IFAC is enabled.
2. Interface **has** IFAC:
   - Bit 7 of `raw[0]` clear → drop (`"Missing IFAC flag on packet for IFAC-enabled interface"`).
   - `len(raw) <= 2 + ifac_size` → drop.
   - Otherwise `Transport.handle_ifac` (`RNS/Transport.py:1998-2025` → `def handle_ifac(raw,`):
     ```
     ifac     = raw[2 : 2+n]
     mask     = HKDF-SHA256(IKM = ifac, salt = ifac_key, info = "", L = len(raw))
     unmasked = raw XOR mask, except bytes [2, 2+n) left as-is
     new_raw  = (unmasked[0] & 0x7F) || unmasked[1] || unmasked[2+n:]
     accept iff Ed25519-sign(ifac_ed25519_key, new_raw)[-n:] == ifac
     ```
     The receiver *re-signs* `new_raw` and compares. A truncated signature cannot be verified with the public key, so the receiver must hold the private key; every member of the segment derives it from the shared credentials. On a match, `new_raw` replaces `raw` for all further processing. On a mismatch, the frame is dropped.
3. Interface **has no** IFAC and bit 7 of `raw[0]` is set → drop (`"IFAC flag set on packet for interface without IFAC enabled"`). Bit 7 MUST therefore be 0 on every frame sent on an interface without IFAC.

Each IFAC drop increments `interface.ifac_violations` through `Interface.ifac_violation` (`RNS/Interfaces/Interface.py:383` → `def ifac_violation(self, description=None):`). Nothing is sent back. Frames that upstream re-injects internally (held announces) pass `ifac_handled=True` and are not checked again (`RNS/Interfaces/Interface.py:341` → `RNS.Transport.inbound(selected_announce_packet.raw, selected_announce_packet.receiving_interface, tc=RNS.Transport.TC_INGRESS_LIMITED, ifac_handled=True)`). The MTU check that follows applies to the stripped packet, with an `ifac_size` allowance (`RNS/Transport.py:2103` → `if interface and len(raw) > interface.HW_MTU + (interface.ifac_size or 0):`).

#### 2.6.5 Interop notes

- A size mismatch fails exactly like a key mismatch: the receiver slices `ifac_size` bytes from its own configuration.
- Discovery announces (§4.8) publish a discoverable interface's netname and passphrase in the `info` map when `publish_ifac` is set. The map is encrypted only when discovery encryption is on (`RNS/Discovery.py:235-237` → `if interface.discovery_publish_ifac == True:`).
- Shared-instance local client interfaces (§12.6) never have IFAC: `LocalInterface` sets `ifac_size` but never an `ifac_identity`.

Verified by `tools/verify_ifac.py`. It configures interfaces through upstream's own config parser and checks the key derivation, identity, IFAC value, mask and wire layout byte for byte against an independent HKDF/Ed25519 recomputation at sizes 1, 8, 16 and 64; that valid frames are accepted and yield the original packet; that each drop case above is rejected; the size and alias config rules; the per-class defaults; and the oversize failure.

### 2.7 Source

`RNS/Packet.py` for the constants and `_pack` / `_unpack` methods. `RNS/Transport.py` for the routing-side HEADER_1↔HEADER_2 transitions.

---

## 3. Token cryptography (modified Fernet)

Reticulum's "Token" construction is a modified Fernet used for opportunistic destination encryption (single packet), as well as for derived-key channels on established Links.

### 3.1 Wire format

```
ephemeral_pub(32) || iv(16) || aes_ciphertext(...) || hmac_sha256(32)
```

For Link-derived-key encryption (after the Link handshake has produced a session key), the `ephemeral_pub` prefix is omitted and the wire form is just `iv || ciphertext || hmac`.

### 3.2 Encrypt steps (opportunistic)

1. Generate ephemeral X25519 keypair `(eph_priv, eph_pub)`.
2. ECDH: `shared = X25519(eph_priv, recipient_X25519_pub)`. The recipient's X25519 pub is either their long-term `encPub` (first 32 bytes of public_key) or their currently-announced `ratchet_pub` if present.
3. HKDF-SHA256: `derived = HKDF(shared, salt = recipient_identity_hash, info = "", L = 64)`. **The salt is the recipient's 16-byte identity hash** — not their destination hash, not the ratchet hash.
4. Split: `signing_key = derived[0..32]`, `encryption_key = derived[32..64]`.
5. Random 16-byte IV.
6. AES-256-CBC encrypt plaintext with `encryption_key` and `iv`. **Do NOT manually pad** — the platform AES-CBC API (`AES/CBC/PKCS5Padding` on JCA, Web Crypto's default) auto-pads PKCS#7. Manual padding on top causes 16 garbage bytes of double-padding.
7. `hmac = HMAC-SHA256(signing_key, iv || ciphertext)`.
8. Concatenate as the wire format above.

### 3.3 Decrypt steps

Reverse of encrypt. Critically:

- **Verify HMAC BEFORE attempting decryption** (encrypt-then-MAC; prevents AES padding-oracle attacks).
- A receiver that has multiple candidate X25519 private keys (typically the current ratchet privkey + the long-term identity privkey) should try each in order until one produces a matching HMAC. Senders that haven't seen the receiver's latest ratchet announce will encrypt to the long-term key as a fallback.

### 3.4 Source

`RNS/Cryptography/Token.py` (and the equivalents in vendor crypto modules).

---

## 4. Announce wire format

### 4.1 Packet body

The Reticulum packet header (HEADER_1, packet_type=ANNOUNCE, dest_type=SINGLE, transport_type=BROADCAST) is followed by an announce body:

```
public_key(64) || name_hash(10) || random_hash(10) || [ratchet_pub(32) if context_flag] || signature(64) || app_data(...)
```

The 64-byte `public_key` is the X25519 || Ed25519 concat described in section 1.1.

`random_hash` is **NOT** 10 random bytes — only the first 5 bytes are random; the trailing 5 bytes carry the emission timestamp as a big-endian unsigned 40-bit Unix-seconds integer (`RNS/Destination.py::_announce` → `random_hash =`; since RNS 1.6 the public `announce` only queues a stamped announce or forwards to `_announce`, see §4.7):

```python
random_hash = RNS.Identity.get_random_hash()[0:5] + int(time.time()).to_bytes(5, "big")
```

**At most one announce per destination per second (RNS ≥ 1.6.2).** `Destination.announce` remembers the timestamp of the last announce it built. A new announce whose `int(time.time())` is not later than that is **deferred by 2.5 s**. If one is already deferred, the new one is **dropped**, with a warning log (`RNS/Destination.py:299-311` → `if not path_response and send and int(time.time()) <= self.announce_timebase:`). Path responses (§7.2.4) and `send=False` builds are exempt from the check. A `send=False` build still records its timebase, though, so a send in the same second after it is deferred. The reason: relays order announces by this timestamp (§4.5 step 6.3), and a second announce stamped with the same second loses to the first unless it arrives on a higher-gravity interface. An emitter that announces twice in one second, for example after an app-data change, should space the announces at least a second apart. Verified by `tools/verify_announce_timebase.py`.

Transit relays read the timestamp portion via `Transport.timebase_from_random_blob(random_blob) = int.from_bytes(random_blob[5:10], "big")` (`RNS/Transport.py:4443-4444` → `def timebase_from_random_blob(random_blob):`) to make ordering decisions when an inbound announce carries a higher hop count than the cached path: only newer-emitted announces can refresh the path table (see §4.5). 5 bytes of seconds covers ~34,000 years, so wraparound is not a near-term concern. Implementations MUST emit this exact format, including a clock value that's monotonically non-decreasing across announces from the same destination — clockless sender devices (per §9.6) may end up locked out of long-range path table updates.

The optional 32-byte `ratchet_pub` (an X25519 public key) is present iff the packet header's `context_flag` bit is 1. Indexing through this layout accordingly is mandatory; see `RNS/Identity.py::validate_announce` for the canonical parser.

Since RNS 1.6, an announce emitted by upstream also ends its `app_data` with an 18-byte **stamp trailer** (`0xC1`, flags, 14-byte stamp, link-request cost). The trailer lies inside `app_data` as far as the layout above and the signature (§4.2) are concerned; a receiver strips it only after validating the stamp. See §4.7.

### 4.2 Signed data

```
signed_data = dest_hash(16) || public_key(64) || name_hash(10) || random_hash(10) || [ratchet_pub(32)] || app_data
signature   = Ed25519_sign(signed_data, identity.Ed25519_priv)
```

Note that `dest_hash` is INCLUDED in the signed data even though it's not in the wire-format announce body (the receiver gets it from the packet header). The signing key is the Ed25519 half (last 32 bytes) of the identity's `private_key`.

### 4.3 `app_data` format for LXMF delivery destinations

Upstream `LXMF/LXMRouter.py::get_announce_app_data` produces a **4-element** msgpack array as of LXMF 1.3 (verified against LXMF 1.3.2 by `tools/verify_announce_app_data.py`, which calls the producer itself):

```python
# LXMF/LXMRouter.py::get_announce_app_data in LXMF 1.3.2
stamp_cost = quantize_cost(delivery_destination.stamp_cost)         # float, 1/256 steps; None unless 0 < N < 100 (§5.7.4)
supported_functionality = [SF_COMPRESSION]                          # LXMF/LXMF.py:143
peer_data = [display_name, ceil(stamp_cost) if stamp_cost else None, supported_functionality, stamp_cost]
return msgpack.packb(peer_data)
```

(`LXMF/LXMRouter.py:1183` → `peer_data = [display_name, ceil(stamp_cost) if stamp_cost else None, supported_functionality, stamp_cost]`.)

| Element | Type | Meaning |
|---|---|---|
| `[0]` | `bin` or `nil` | Display name, UTF-8 bytes |
| `[1]` | `int` or `nil` | Stamp cost **rounded up** to a whole number, for LXMF ≤ 1.2 receivers |
| `[2]` | `list` | Supported-functionality flags |
| `[3]` | `float64` or `nil` | The actual stamp cost, fractional, quantized to 1/256 (`RNS/Stamps.py::quantize_cost` → `return cost_from_fp(cost_to_fp(cost))`) |

Element [3] is new in LXMF 1.3, along with fractional stamp costs (§5.7.4). Upstream marks it transitional: the source comment says it goes away "after 1.6.2", when element [1] is expected to carry the fractional value directly (`LXMF/LXMRouter.py:1182` → `# TODO: Transitional mechanism, remove after 1.6.2`). LXMF 1.3.2, released with RNS 1.6.2, still emits it unchanged, so the removal is in a later release. Rounding [1] up is what keeps older senders correct: a stamp that clears `ceil(c)` also clears `c`. The array has 4 elements even when no stamp is required; [1] and [3] are then both `nil`.

Wire bytes for `display_name = "Reticulum5"`, no stamp cost:

```
94         # fixarray, 4 elements
c4 0a      # bin8, length 10
52 65 74 69 63 75 6c 75 6d 35    # "Reticulum5"
c0         # nil (element [1], integer stamp cost)
91         # fixarray, 1 element (supported_functionality)
00         # SF_COMPRESSION
c0         # nil (element [3], fractional stamp cost)
```

With `stamp_cost = 8.5`, element [1] becomes `09` (`ceil(8.5)`) and element [3] becomes `cb 40 21 00 00 00 00 00 00` (float64 `8.5`).

On RNS ≥ 1.6 the array is not the whole announced `app_data`: RNS appends its announce-stamp trailer after it (§4.7). A receiver whose RNS validates the stamp cuts the trailer off before LXMF sees `app_data`. Otherwise the array is followed by those trailing bytes, so a parser MUST NOT require the msgpack value to end the buffer (§4.6).

Encoding the display name as msgpack `bin` (`0xc4 NN`) is required for upstream interop — see section 9.3 below. The integer stamp_cost field can be `int 0` (`0x00`) or `nil` (`0xc0`); upstream's `stamp_cost_from_app_data` doesn't strict-type-check.

**Reading the cost.** `stamp_cost_from_app_data` (`LXMF/LXMF.py:183-199` → `def stamp_cost_from_app_data(app_data=None):`) returns element [3] when the array has more than 3 elements and [3] is a `float` or `int` (`:192-194` → `if cost_type == float or cost_type == int: return peer_data[3]`). Otherwise it returns element [1]. A receiver on LXMF ≥ 1.3 therefore sees `8.5`, not `9`, and generates a stamp against the fractional target (§5.7.2). A receiver that only reads [1] still interoperates, but always does up to one extra bit of work.

> **Read [1] as int *or* float, and treat [3] as optional.** Upstream's stated
> plan is to drop [3] and carry the fractional cost in [1] itself (the
> commented-out `# peer_data = [display_name, stamp_cost, supported_functionality]`
> beside the producer). Upstream's own reader is already ready for that: when
> [3] is absent it returns [1] without a type check, so a float there passes
> straight through. A receiver should do the same: prefer a numeric [3] when
> present, else accept [1] as either msgpack `int` or `float`. A reader that
> requires [1] to be an integer, or requires [3] to exist, will misread or
> reject announces once that change ships. It is not shipped at the current
> pin, so a sender MUST still emit the 4-element form above.

**The third element `[capability_flags]`** (a list; the only flag currently defined is `SF_COMPRESSION = 0x00` at `LXMF/LXMF.py:143` → `SF_COMPRESSION =`) **is emitted by the LXMF 1.0.x+ producer** — `LXMRouter.py:1180-1181` → `supported_functionality =` (LXMF 1.3.2) computes `supported_functionality = [SF_COMPRESSION]` and appends it to `peer_data`. Note this changed: the LXMF 0.9.7 producer computed the list but never appended it, so announces from `≤ 0.9.x` carry only 2 elements. The parser reads the element via `compression_support_from_app_data` (`LXMF/LXMF.py:201-213` → `def compression_support_from_app_data(app_data=None):`): a missing third element, or a non-list third element, is treated as "compression supported"; otherwise support is `SF_COMPRESSION in peer_data[2]`. Receivers MUST therefore accept the 2-element form (`≤ 0.9.x`), the 3-element form (LXMF 1.0–1.2) and the 4-element form (LXMF 1.3+) interchangeably, and MUST NOT reject an array because it has more elements than they expect.

The parser also tolerates a 1-element msgpack array (just the name) and a raw UTF-8 string ("original announce format" branch at `LXMF/LXMF.py:152-154` → `def display_name_from_app_data(app_data=None):`) — see `LXMF/LXMF.py::display_name_from_app_data` for all four accepted shapes.

### 4.4 Announce filtering by `name_hash`

When ingesting an announce, clients should distinguish by `name_hash`:

- `lxmf.delivery` (`6ec60bc318e2c0f0d908`) — messagable peers, surface in contacts UI
- `lxmf.propagation` (`e03a09b77ac21b22258e`) — propagation node, surface separately
- `nomadnetwork.node` (`213e6311bcec54ab4fde`) — page-serving NomadNet host
- `rnstransport.broadcasts` / `rnstransport.remote.management` — transport-internal, ignore for user UI
- Any other `name_hash` — non-LXMF custom destination (telemetry beacons, application-specific)

Treating every announce as a contact (the naive default) populates the UI with hundreds of irrelevant rows.

### 4.5 Announce validation rules (receive side)

These are the MUST rules a receiver applies to every inbound announce before considering the announced destination "known". The canonical implementation is `RNS/Identity.py::validate_announce`; the dispatch site that calls it is `RNS/Transport.py::_inbound` line 2171-2178 (`::inbound` through RNS 1.4.2 — see §13.1).

**Ingress bound (RNS ≥ 1.5.2).** Before any of the steps below runs, an inbound announce is size-checked against the protocol MTU: `Transport.preprocess_inbound` drops an `ANNOUNCE` whose raw frame exceeds `Reticulum.MTU` (500) and counts a protocol violation against the receiving interface (`RNS/Transport.py:2118` → `Excessive announce packet frame size`).

That is not redundant with the general per-interface frame bound a few lines earlier (`RNS/Transport.py:2104` → `Frame size exceeded MTU of`), which is measured against `interface.HW_MTU` — a bitrate-derived value reaching 524288 on a 1 Gbps link (`RNS/Interfaces/Interface.py:280` → `self.HW_MTU = 524288`). Through RNS 1.5.0, then, an announce of up to half a megabyte arriving on a fast interface was carried all the way into signature validation before anything discarded it; since 1.5.2 anything over 500 bytes is refused first, and step 2 below never runs on it.

The bound has always held on the **emit** side: `Packet.pack` raises when the packed frame exceeds the packet's MTU (`RNS/Packet.py:246` → `raise IOError(f"Packet size of {len(self.raw)} exceeds MTU`), which for any non-LINK destination is `Reticulum.MTU` (`:158` → `self.MTU     = RNS.Reticulum.MTU`). A conformant sender cannot produce an oversized announce, so the receive-side rule exists for the senders that aren't conformant. Implementations SHOULD enforce both halves; verified by `tools/verify_ingress_bounds.py`.

> **Changed in RNS 1.6 — a `HEADER_1` announce must leave room for a `transport_id`.**
> An announce that leaves its originator as `HEADER_1` is rebroadcast by
> transport nodes as `HEADER_2`, which inserts a 16-byte `transport_id`
> (§2.2). Through RNS 1.5.7 a 500-byte `HEADER_1` announce was legal to emit
> and would then have grown to 516 bytes at the first relay. Both halves now
> account for that:
>
> - **Emit.** `Packet.pack` raises for a `HEADER_1` announce whose frame plus
>   16 bytes would exceed the MTU (`RNS/Packet.py:240-243` → `Transport-inserted announce packet size of`),
>   before the general size check. The largest emittable `HEADER_1` announce
>   is therefore **484 bytes**; a `HEADER_2` announce may still be 500.
> - **Receive.** `Transport.preprocess_inbound` refuses a `HEADER_1` announce
>   leaving fewer than 16 bytes of headroom under the MTU, as a protocol
>   violation against the receiving interface (`RNS/Transport.py:2119` → `Excessive announce payload of`).
>   It also refuses an announce whose data field is shorter than
>   `public_key(64) || name_hash(10) || random_hash(10)` = 84 bytes
>   (`:2120` → `Insufficient announce payload of`). Both checks run before
>   `validate_announce`.
>
> Senders MUST keep `HEADER_1` announces at or under 484 bytes, or every
> RNS ≥ 1.6 neighbour drops them; verified by `tools/verify_ingress_bounds.py`.
> The same headroom rule does not exist for non-announce traffic.

#### 1. Body parse — branch on `context_flag`

The `context_flag` bit (bit 5 of the packet's 1-byte flag field, §2.1) selects between two body layouts. Slice offsets, with `keysize = 64`, `name_hash_len = 10`, `random_hash_len = 10`, `ratchet_size = 32`, `sig_len = 64`:

```
context_flag == 1 (ratchet present):
   public_key   = data[ 0                                     :  64]
   name_hash    = data[ 64                                    :  74]
   random_hash  = data[ 74                                    :  84]
   ratchet_pub  = data[ 84                                    : 116]
   signature    = data[116                                    : 180]
   app_data     = data[180                                    :    ]   # may be empty

context_flag == 0 (no ratchet):
   public_key   = data[ 0                                     :  64]
   name_hash    = data[ 64                                    :  74]
   random_hash  = data[ 74                                    :  84]
   signature    = data[ 84                                    : 148]
   app_data     = data[148                                    :    ]   # may be empty
```

A client that uses a fixed offset for `signature` regardless of the flag silently rejects every ratchet-bearing announce as having a bad signature.

#### 2. Signature verification

Reconstruct the signed_data exactly per §4.2:

```
signed_data = destination_hash || public_key || name_hash || random_hash || ratchet || app_data
```

Where `ratchet` is `b""` (empty, **not** absent) when `context_flag == 0`, and `app_data` is `b""` when not present in the packet. `destination_hash` comes from the **outer packet header**, NOT from the announce body — re-using the body bytes as the dest_hash would let a sender forge announces for arbitrary destinations.

Verify the 64-byte signature with the announced public_key's Ed25519 half (last 32 bytes). Reject on failure.

#### 3. `destination_hash` recomputation

Recompute the dest_hash from the announced inputs:

```
identity_hash    = SHA256(public_key)[:16]
expected_hash    = SHA256(name_hash || identity_hash)[:16]
```

Reject the announce iff `expected_hash != packet.destination_hash` (the value from the outer header). This catches both random hash collisions and active spoofing attempts that pair a valid signature with an unrelated dest_hash. (`RNS/Identity.py:914-917` → `hash_material = name_hash+announced_identity.hash`).

#### 4. Public-key collision rejection

If the receiver already has a different public_key cached for this `destination_hash` (from a prior announce), the new announce MUST be rejected with a critical-severity log even if the signature is otherwise valid. Per the upstream comment: "In reality, this should never occur, but in the odd case that someone manages a hash collision, we reject the announce" (`RNS/Identity.py::validate_announce` → `if destination_hash in`).

This rule means: **first-announcer-wins for any given destination_hash** within a receiver's lifetime. A peer who loses their identity material and regenerates with the same display name + app_name will produce a different identity_hash → different destination_hash → no collision. A peer who tries to *replace* their announced public key under the same destination_hash, however, gets rejected — the real defense against this class of attack.

#### 5. Blackhole list check

Before signature verification, check `RNS.Transport.blackholed_identities`. (Since RNS 1.6 the only check that runs earlier is the stamp check of §4.7. Since 1.6.2 it is enforced by default, so an unstamped or under-cost announce is refused before the blackhole list is consulted.) An identity_hash on the blackhole list is dropped silently regardless of signature validity (`RNS/Identity.py:902-906` → `if len(RNS.Transport.blackholed_identities)`). This is operator-controlled state, not a wire feature, although the table can be filled from lists other nodes publish (§12.7).

Since RNS 1.5.0 `Identity.validate_announce` takes a third parameter,
`signal_blackholed=False` (`RNS/Identity.py:757` → `def validate_announce(packet, only_validate_signature=False, signal_blackholed=False,`). With it set, a blackholed
announce returns the string `"blackholed"` instead of `False`, letting a
caller distinguish an operator drop from a genuine validation failure. The
default is unchanged and the wire behaviour is identical either way — the
announce is still dropped. Note the return type is no longer strictly
boolean: a caller that tests `if validate_announce(...) == False` still
works, but `if not validate_announce(...)` does **not** catch the
blackholed case, because a non-empty string is truthy.

RNS 1.6 adds two more keyword parameters, `signal_stamp=False` and
`required_value=None`. With `signal_stamp` set, an announce refused by
the §4.7 stamp check returns `"no_stamp"` or `"invalid_stamp"`, again a
truthy string. 1.6 also caches validation results keyed on the packet hash,
so a re-received announce is not checked a second time
(`RNS/Identity.py::validate_announce` → `cached_invalidation = Identity.announce_invalid_cache.get(packet.packet_hash, None)`).
Each cache holds at most 384 entries. Both are local optimisations with no
effect on the wire.

#### 6. Caching the announce contents

On a fully validated announce, the receiver MUST update its caches in this order:

1. **`known_destinations[destination_hash]`** ← `[recv_time, packet_hash, public_key, app_data, last_used, stamp, stamp_value, lr_cost]` — populates the table that `RNS.Identity.recall(dest_hash)` reads when constructing outbound destinations (`RNS/Identity.py::remember` → `Identity.known_destinations[destination_hash] = [time.time(), packet_hash, public_key, app_data, 0, stamp, stamp_value, lr_cost]`). The last three elements are new in RNS 1.6 (§4.7). Through 1.5.7 the entry had five elements, and 1.6 pads older entries to eight when it loads them. `app_data` here has the stamp trailer removed only if the stamp validated. Without this, every subsequent outbound message to this peer fails because no public key is available for Token encryption.
2. **`known_ratchets[destination_hash]`** ← `ratchet_pub` (only if `context_flag == 1` and `ratchet_pub != b""`) — `Identity._remember_ratchet` (`RNS/Identity.py::_remember_ratchet` → `if Identity.known_ratchets.get(destination_hash) == ratchet: return`). The ratchet is also persisted for use across restarts. Since RNS 1.6 it goes into the `known_destinations.db` store when one is open (`RNS/Identity.py::_remember_ratchet` → `store.remember_ratchet(destination_hash, ratchet, time.time())`), and otherwise to the legacy per-file `{storagepath}/ratchets/{hexhash}`. Storage layout is implementation-private.
3. **`path_table`** entry update or insertion. Only for an announce with `hops < PATHFINDER_M+1` whose destination is not local. With no existing entry, the announce is inserted. With an existing entry, `timebase(blob)` is the 5-byte emission timestamp `random_blob[5:10]`, and the decision depends on the hop count (`RNS/Transport.py:2595-2696` → `should_add = False`):
   - **Equal or fewer hops** than the cached entry (`:2629` → `if packet.hops <= existing_path_entry[IDX_PT_HOPS]:`). Replace if `random_blob` is not in the cached `random_blobs` **and** the announce's timebase is newer than the newest cached timebase (`:2631` → `if not random_blob in random_blobs and announce_emitted > path_timebase:`). Otherwise replace only if the timebase **equals** the newest cached timebase and the receiving interface has higher `gravity` than the cached entry's interface (`:2641` → `if announce_gravity <= current_gravity: should_add = False`). An equal-hop announce that is older, or a re-heard copy on an interface of equal or lower gravity, does **not** replace the entry.
   - **More hops.** Replace if the cached path has expired and `random_blob` is new (`:2660` → `if (now >= path_expires):`). If the path has not expired, replace if the announce's timebase is newer than every cached timebase and `random_blob` is new (`:2674` → `if (announce_emitted > path_announce_emitted):`), or if the timebase equals the newest cached one and the path is marked unresponsive (`:2686` → `if Transport.path_is_unresponsive(packet.destination_hash):`). The unresponsive case updates the path table only; the announce is not rebroadcast.

   An older announce usually never reaches this step. For a known destination, `Transport.inbound` first runs `announce_prefilter`, which drops an announce whose timebase is older than the cached path's, or equal to it without higher gravity or an unresponsive path (`RNS/Transport.py:2142` → `if prefilter_conditions and not Transport.announce_prefilter(packet, path_entry):`, `:4463` → `def announce_prefilter(announce_packet, path_entry):`). The prefilter ignores path expiry, so an *older* announce for an expired path is dropped as well. The prefilter is skipped when the announce is a PATH_RESPONSE, or the destination has a pending path request, a pending discovery path request, or an entry in the rebroadcast `announce_table`.

   Verified by `tools/verify_transport_paths.py`.

> ⚠️ **Spec correction (RNS 1.6.2 review).** This step previously said that equal-or-fewer hops "always win". They win only with a new `random_blob` and a newer emission timebase, or on the same timebase via a higher-gravity interface. An implementation that always accepted fewer hops could be steered onto a stale or replayed path.

#### 7. `PATH_RESPONSE` distinction

An announce whose outer packet `context == PATH_RESPONSE (0x0B)` is the responder's reply to a recent `path?` request, not a periodic re-announce. Validation is identical (rules 1-6 above), but listener dispatch differs:

- The default behavior of `Transport.announce_handlers` registered via `RNS.Transport.register_announce_handler` is to **skip** path-response announces unless the handler sets `receive_path_responses = True` on itself (`RNS/Transport.py:2903-2906` → `# handler wants to`).
- The path table population path is the same either way — both regular and path-response announces refresh the path entry — so a leaf client that ignores PATH_RESPONSE entirely at the application layer still benefits from the path-table side effect.

#### 8. Implementation-private behavior (SHOULD)

These are not wire-spec MUST rules but most working clients implement them; without them the implementation will misbehave in busy meshes:

- **Per-interface ingress rate limiting.** Ingress control applies only to announces for destinations **not** in `path_table`, and not while a path request or discovery path request for the destination is pending (`RNS/Transport.py:2160` → `if packet.destination_hash in Transport.path_requests or packet.destination_hash in Transport.discovery_path_requests:`). A burst starts when the interface's inbound announce rate exceeds `IC_BURST_FREQ_NEW = 3` Hz (interfaces younger than `IC_NEW_TIME` = 2 h) or `IC_BURST_FREQ = 10` Hz (older) (`RNS/Interfaces/Interface.py:76` → `IC_BURST_FREQ_NEW        = 3`, `:77` → `IC_BURST_FREQ            = 10`). The burst stays active at least `IC_BURST_HOLD = 15` s and until the rate drops back below the threshold. During a burst, announces are held in the interface's `held_announces` dict, one per destination, at most `MAX_HELD_ANNOUNCES = 64` (`RNS/Interfaces/Interface.py:71` → `MAX_HELD_ANNOUNCES  = 64`). Announces with `hops >= PATHFINDER_M-1`, and new destinations once the dict is full, are dropped. Release starts `IC_BURST_PENALTY = 15` s after the burst began and proceeds one announce per `IC_HELD_RELEASE_INTERVAL = 5` s while the rate is below the threshold, lowest hop count first. Held announces that `announce_prefilter` would now reject are culled instead (`RNS/Interfaces/Interface.py:308` → `def process_held_announces(self):`). Path requests have a separate limiter with `IC_PR_BURST_FREQ_NEW = 3` Hz and `IC_PR_BURST_FREQ = 8` Hz. All of these defaults can be overridden in the `[reticulum]` config (e.g. `ic_burst_freq`, `ic_max_held_announces`). Without this, a flood of unknown-destination announces can drown out everything else.
- **`random_blob` history cap.** The cached `random_blobs` list per destination is bounded by `Transport.MAX_RANDOM_BLOBS` (= 64 in RNS 1.6.2 at `RNS/Transport.py:243` → `MAX_RANDOM_BLOBS =`) to keep the path table from growing without bound under a long-lived destination's announce stream (`RNS/Transport.py:2720` → `random_blobs = random_blobs[-Transport.MAX_RANDOM_BLOBS:]`).
- **Self-announce filter.** §9.5 — drop announces where `destination_hash` matches one of the receiver's own destinations to avoid populating its own contact list with itself.

#### 9. Source map for §4.5

| File | What it pins down |
|---|---|
| `RNS/Identity.py::validate_announce` → `def validate_announce(packet,` | `validate_announce` — body parse, stamp check (§4.7), signed_data, sig verify, dest_hash recompute, collision check |
| `RNS/Identity.py::remember` → `def remember(packet_hash,` | `Identity.remember` — `known_destinations` update |
| `RNS/Identity.py:543-583` → `def _remember_ratchet(destination_hash,` | `_remember_ratchet` — ratchet persistence |
| `RNS/Transport.py::_inbound` → `if packet.packet_type == RNS.Packet.ANNOUNCE:` | inbound dispatch for `packet_type == ANNOUNCE`: quick sig check, ingress limiting, path table population, handler dispatch |
| `RNS/Transport.py:4443-4460` → `def timebase_from_random_blob(random_blob):` | `timebase_from_random_blob`, `announce_emitted` |
| `RNS/Transport.py:2104` → `Frame size exceeded MTU of` | general per-interface frame bound, measured against `interface.HW_MTU` |
| `RNS/Transport.py:2118` → `Excessive announce packet frame size` | announce-specific ingress bound against `Reticulum.MTU` (RNS ≥ 1.5.2) |
| `RNS/Transport.py:2119` → `Excessive announce payload of` | `HEADER_1` announce headroom bound for an inserted `transport_id` (RNS ≥ 1.6) |
| `RNS/Packet.py:246` → `raise IOError(f"Packet size of {len(self.raw)} exceeds MTU` | emit-side MTU bound in `Packet.pack` |
| `RNS/Packet.py:240-243` → `Transport-inserted announce packet size of` | emit-side `HEADER_1` announce headroom bound (RNS ≥ 1.6) |
| `RNS/Interfaces/Interface.py:59-273` → `IA_FREQ_SAMPLES =` | ingress-limit constants, `should_ingress_limit`, `hold_announce`, `process_held_announces` |
| `RNS/Packet.py:83` → `PATH_RESPONSE = 0x0B` | `PATH_RESPONSE = 0x0B` context constant |

### 4.6 `app_data` is not always msgpack

§4.3's `[name, stamp_cost, [flags]]` array is **LXMF's** convention for
its own delivery destinations, not an RNS rule. To RNS, `app_data` is
opaque bytes: `Destination.announce` appends whatever it is handed
without examining it (`RNS/Destination.py:383` → `if app_data != None: announce_data += app_data`),
and `validate_announce` slices it back out to the end of the packet and
stores it unparsed (`RNS/Identity.py:828` → `app_data = packet.data[keysize+name_hash_len+10+sig_len+ratchetsize:]`,
recalled as bytes at `RNS/Identity.py:184-185` → `return app_data`).
Application protocols layered over Reticulum (§17.5) announce on their
own aspects and encode `app_data` however their own specs say — those
encodings are documented there, not here.

A client that listens promiscuously therefore receives announces whose
`app_data` is not msgpack at all. **Key the parser on `name_hash`
(§4.4), never on the shape of the bytes.** The reason to be strict
about that is the next box: the shape does not tell you, and asking it
does not fail loudly.

> ⚠️ **LXMF's parser dispatches on the first byte, and a non-LXMF
> payload never raises.** `display_name_from_app_data`
> (`LXMF/LXMF.py:152-154` → `def display_name_from_app_data(app_data=None):`)
> takes its msgpack branch for a leading `0x90`–`0x9f` or `0xdc`, and
> otherwise assumes the whole payload is a raw UTF-8 name. Fed something
> else it does one of three things. Since LXMF 1.3 none of them raises, and
> two of them look like success
> (all three verified by `tools/verify_app_data_dispatch.py`):
>
> | Leading byte | Result |
> |---|---|
> | not UTF-8-decodable — e.g. `0xa3`, a CBOR 3-entry map | returns `None`, as though the announce carried no name |
> | UTF-8-decodable — e.g. `0x67`, a CBOR 7-character text string | returns the name **with the header byte glued on as a character**: `67 "hubname"` parses as `"ghubname"` |
> | inside `0x90`–`0x9f` — e.g. `0x90`, a CBOR array of 16 items | msgpack branch is taken and returns `None`, as though the announce carried no name |
>
> Through LXMF 1.2.x the first row raised `UnicodeDecodeError`, and so did
> malformed msgpack behind a `0x9_`/`0xdc` byte. LXMF 1.3 wraps both
> decodes and returns `None` instead (`LXMF/LXMF.py:158` →
> `try: peer_data = msgpack.unpackb(app_data)`, `:178-181` →
> `try: return app_data.decode("utf-8")`). An exception therefore no
> longer marks a payload as foreign, and a `None` name does not mean the
> announce came from LXMF.

> ⚠️ **Probing with a decoder does not identify the encoding either.** A
> decoder that stops after the first item and ignores trailing bytes
> returns a plausible truncation rather than an error, so "it decoded,
> therefore it was that format" is unsound. In CBOR the 11 bytes
> `example hub` begin `0x65`, a text string of length 5, and decode to
> the 5-character string `"xampl"` with 5 bytes left over. Any such
> probe MUST reject leftover bytes before believing its own answer.
> This applies to *identifying* an unknown encoding. It does not apply to
> decoding the LXMF array on an `lxmf.delivery` announce. Since RNS 1.6
> that array can be followed by the 18-byte stamp trailer of §4.7, which
> upstream passes through to applications whenever the stamp does not
> validate.

### 4.7 Announce stamps (RNS ≥ 1.6)

Through RNS 1.5.7 an announce carried no proof-of-work. Since RNS 1.6, `Destination._announce` appends an 18-byte **extension payload** to the end of `app_data` by default (`RNS/Transport.py:194` → `STAMP_DESTINATIONS = True`). It holds a stamp over the destination's identity, and the cost that this destination requires on inbound link requests (§6.1). The trailer goes on before signing, so the §4.2 signature covers it (`RNS/Destination.py:372-375` → `ext_payload = bytes([RNS.Identity.EXTPAYLOADMARKER, self.get_ext_flags()])+self.stamp+bytes([cost_bytes[1], cost_bytes[0]])`):

```
app_data on the wire = [application app_data] || 0xC1 || ext_flags(1) || stamp(14) || lr_cost_frac(1) || lr_cost_int(1)
```

| Field | Value |
|---|---|
| marker | `EXTPAYLOADMARKER = 0xC1`, the one byte msgpack never emits (`RNS/Identity.py:90` → `EXTPAYLOADMARKER = 0xC1`) |
| `ext_flags` | `0x00`. The receiver reads it but defines no bits ("Reserved for future extensions") |
| `stamp` | `STAMPLENGTH = 14` bytes (`RNS/Identity.py:86` → `STAMPLENGTH = 14`) |
| `lr_cost` | 16-bit fixed point, 8 fractional bits (§5.7.2), written **fraction byte first**. Bit 7 of the final byte is reserved |

The `lr_cost` byte order is the opposite of `cost_to_bytes`, which returns `(integer, fraction)`. The default `LR_COST = 12.5` (`RNS/Transport.py:204` → `LR_COST = 12.5`) therefore ends the announce `80 0c`. 3.25 encodes as `40 03`.

**The stamp.** `stamp` is a 14-byte value that makes `SHA-256(material || stamp)` meet the §5.7.2 target. `material` is `dest_hash || public_key(64) || name_hash(10)` (`RNS/Destination.py:399-400` → `return self.hash+self.identity.get_public_key()+self.name_hash`). The workblock is **not** expanded: it is the 90-byte material itself, not an HKDF inflation (`:275` → `expand_rounds=0, size=RNS.Identity.STAMPLENGTH`). Upstream generates to `DESTINATION_VALUE = 25.0` (`RNS/Transport.py:201` → `DESTINATION_VALUE = 25.0`). The material is fixed for the destination, so the stamp is computed once and persisted under `{storagepath}/stamps/` (`RNS/Stamps.py:961` → `DESTINATION_STAMP_EXTENSION = ".dstamp"`). Every later announce reuses it, so the work is per destination, not per announce. If `announce()` is called before the stamp exists, the announce is queued until generation finishes (`RNS/Transport.py:1529` → `def enqueue_stamped_announce(`).

**Receive side.** With `STAMPS_ENABLED` (default `True`), `validate_announce` checks the last 18 bytes of any `app_data` that long (`RNS/Identity.py:857-877` → `ext_extended = (ext_anchor & 0x80) != 0`):

1. If the first trailer byte is not `0xC1`, or bit 7 of the last byte is set, or the decoded `lr_cost` exceeds `STAMP_COST_CAP = 100`, the announce is treated as **unstamped**.
2. Otherwise the stamp is validated against `required_value`. That is the receiving interface's `destination_cost`, which falls back to `Transport.DESTINATION_COST = 23.5` (`RNS/Transport.py:200` → `DESTINATION_COST = 23.5`; `RNS/Interfaces/Interface.py::destination_cost` → `else: return RNS.Transport.DESTINATION_COST`).
3. **If the stamp is valid**, the trailer is cut off `app_data` (an empty remainder becomes `None`), and `stamp`, `stamp_value` and `lr_cost` are stored in `known_destinations` (§4.5 rule 6). `Identity.recall_link_cost` reads the `lr_cost`.
4. **If it is not valid, or there is none**, the announce is **rejected** (`"no_stamp"` / `"invalid_stamp"`, §4.5 rule 5). Since RNS 1.6.2 enforcement is the default (`RNS/Transport.py:192` → `STAMPS_ENFORCED             = True`). Transport drops the announce silently, counted as filtered and not as a protocol violation (`RNS/Transport.py:2148-2150` → `elif announce_signature_valid == "no_stamp":      return packet.receiving_interface.filtered_announce()`). The check runs before the blackhole check and before signature verification. Through RNS 1.6.1 the default was `STAMPS_ENFORCED = False`. In that mode the announce is accepted with `app_data` stored **verbatim, trailer included**, and `lr_cost` is `None`.

**Enforcement cannot be turned off from the config.** `[stamps] enforce_stamps` and the `enforce_stamps` constructor argument can only *set* enforcement. `enforce_stamps = no` leaves it on (`RNS/Reticulum.py:535-539` → `if value == True:`). Only code that assigns `RNS.Transport.STAMPS_ENFORCED = False` gets the 1.6.1 behaviour back. The same option also controls link-request enforcement (§6.1.1).

Consequences for other implementations, all verified by `tools/verify_announce_stamp.py`:

- **Every RNS 1.6 announce is 18 bytes longer**, including announces with no application `app_data`, which now carry exactly the trailer. A receiver that does not implement stamps sees these 18 bytes as the end of `app_data`. LXMF's own readers still work, because umsgpack ignores bytes after the first object (`tools/verify_app_data_dispatch.py`). A decoder that rejects trailing bytes, as the §4.6 probe advice recommends, rejects them. To strip the trailer, a receiver needs the marker check *and* stamp validation. Upstream strips it only when the stamp validates.
- **The trailer is not self-delimiting.** It is recognised only by position and the `0xC1` marker. With enforcement off, upstream leaves the trailer in place when a stamp is insufficient, so its applications see it. Under the 1.6.2 default such an announce is dropped instead.
- **Unstamped announces are dropped by default since RNS 1.6.2.** A sender must stamp every announce, at a value of at least the receiver's `destination_cost` (default 23.5). Otherwise an RNS 1.6.2 node neither accepts the announce nor forwards it, and the sender learns nothing. This applies on every hop: an RNS 1.6.2 transport node between a non-stamping sender and an older receiver drops the announce too. Through RNS 1.6.1 unstamped announces were accepted unless the receiver set `enforce_stamps = yes`.
- Stamp **costs and values are fractional** (`23.5`, `25.0`, `12.5`), so integer leading-zero arithmetic is not enough. See §5.7.2 for the fixed-point target.

### 4.8 Interface discovery announces (`rnstransport.discovery.interface`)

An instance can advertise its own interfaces so that other nodes can find them and, optionally, connect to them automatically. The advertisement is an ordinary announce (§4.1–§4.2) of a **SINGLE** destination named `rnstransport.discovery.interface` (`RNS/Discovery.py:94-95` → `self.discovery_destination = RNS.Destination(identity, RNS.Destination.IN, RNS.Destination.SINGLE,`). Its `name_hash` is `55aa39e85c3e045e9cb1` (§1.2). The interface description travels in `app_data`. This mechanism predates RNS 1.6. What changed at 1.6 is noted inline. Verified by `tools/verify_interface_discovery.py`, which drives upstream's real producer and consumer.

**Which identity announces.** The destination is created under the instance's **network identity** when one is configured, otherwise under the transport identity (`RNS/Discovery.py:91-92` → `if self.owner.has_network_identity(): identity = self.owner.network_identity`). Several transport nodes run by one operator can therefore share a network identity, and all their advertisements come from one `network_id`. The advertisement names the transport identity (`TRANSPORT_ID` below), so it must be stable. Since RNS 1.6.2, `discoverable = yes` on a non-transport instance **is ignored, with a warning**, unless `[reticulum] static_transport_identity = yes` is also set (`RNS/Reticulum.py:1195-1203` → `discoverable = False`). Through 1.6.1 the same setting silently turned on a static transport identity instead.

**Cadence.** A background job wakes every 60 s and announces **at most one** due interface per wake-up, the one that has waited longest (`RNS/Discovery.py:109-120` → `due_interfaces = [i for i in self.owner.interfaces if i.supports_discovery`). Each interface is due every `announce_interval` minutes from its config section, default **6 hours**, minimum 5 minutes (`RNS/Reticulum.py:1209-1211` → `if discovery_announce_interval < 5*60: discovery_announce_interval = 5*60`).

#### 4.8.1 `app_data` layout

```
app_data = flags(1) || msgpack(info) || stamp(32)                          # flags = 0x00
app_data = flags(1) || network_identity.encrypt(msgpack(info) || stamp(32))  # flags = 0x02
```

(`RNS/Discovery.py:247-257` → `return bytes([flags])+payload`.)

| `flags` bit | Name | Meaning |
|---|---|---|
| `0x01` | `FLAG_SIGNED` | Defined (`RNS/Discovery.py:260` → `FLAG_SIGNED       = 0b00000001`) but never set or checked. The announce signature (§4.2) already covers `app_data`. |
| `0x02` | `FLAG_ENCRYPTED` | The rest is encrypted to the network identity with the ordinary §3 single-destination token (`RNS/Discovery.py:253` → `else: payload = self.owner.network_identity.encrypt(packed+stamp)`). Only holders of that identity's private key can read it. The announce itself stays public. |

On RNS ≥ 1.6 the announce also carries the §4.7 stamp trailer **after** this `app_data`, like every other announce. The discovery handler takes its own stamp from the **last 32 bytes** it is given. So the §4.7 trailer must have been stripped before then, which upstream does only when the announce stamp validates. If the receiving interface's `destination_cost` is above what the sender stamped, the trailer stays attached, and the discovery announce is silently rejected as an invalid stamp. `tools/verify_interface_discovery.py` asserts this.

#### 4.8.2 The `info` map

A msgpack map keyed by **small integers**, not strings (`RNS/Discovery.py:50-71` → `NAME            = 0xFF`). The producer always emits the first block of keys (`RNS/Discovery.py:167-177` → `info  = {INTERFACE_TYPE: interface_type,`). The rest depend on the interface type.

| Key | Name | Type | Notes |
|---|---|---|---|
| `0x00` | `INTERFACE_TYPE` | str | One of `BackboneInterface`, `TCPServerInterface`, `TCPClientInterface`, `RNodeInterface`, `WeaveInterface`, `I2PInterface`, `KISSInterface` (`RNS/Discovery.py:81-82` → `DISCOVERABLE_INTERFACE_TYPES = [`). A KISS-framed `TCPClientInterface` is advertised as `KISSInterface`. A plain one is refused (`RNS/Discovery.py:181` → `if interface_type == "TCPClientInterface" and not interface.kiss_framing:`). |
| `0x01` | `TRANSPORT` | bool | Whether the advertising instance has transport enabled |
| `0xFE` | `TRANSPORT_ID` | bin(16) | The instance's transport identity hash |
| `0xFD` | `TRANSPORT_IMPL` | str | `"RNS"` from upstream (`IMPLEMENTATION_NAME`) |
| `0xFC` | `TRANSPORT_VERS` | str | Implementation version, e.g. `"1.6.1"` |
| `0xFB` | `DST_COST` | float | The interface's required announce-stamp cost (§4.7), quantized to 1/256. **RNS ≥ 1.6.** |
| `0xFA` | `PR_COST` | float | The interface's required path-request stamp cost (§7.1), quantized. **RNS ≥ 1.6.** |
| `0xFF` | `NAME` | str or nil | Operator-chosen name |
| `0x03` / `0x04` / `0x05` | `LATITUDE` / `LONGITUDE` / `HEIGHT` | **float** or nil | Must be msgpack *float*. The receiver rejects an integer here (`RNS/Discovery.py:360-362` → `if type(unpacked[LATITUDE])  not in [type(None), float]`), so `52` must be sent as `52.0`. |
| `0xF0` | `OP_ADDR` | bin(16) | Optional operator LXMF address (`RNS/Discovery.py:179` → `if interface.discovery_lxmf_address: info[OP_ADDR] = interface.discovery_lxmf_address`) |
| `0x02` | `REACHABLE_ON` | str | `BackboneInterface` / `TCPServerInterface`: an IP address or hostname, checked on both sides. `I2PInterface`: the `.b32` address without the `.b32.i2p` suffix. |
| `0x06` | `PORT` | int | `BackboneInterface` / `TCPServerInterface` only |
| `0x09` / `0x0A` | `FREQUENCY` / `BANDWIDTH` | int | `RNodeInterface`, `WeaveInterface`, `KISSInterface` |
| `0x0B` / `0x0C` | `SPREADINGFACTOR` / `CODINGRATE` | int | `RNodeInterface` |
| `0x0D` / `0x0E` | `MODULATION` / `CHANNEL` | str / int | `WeaveInterface` (both), `KISSInterface` (`MODULATION`) |
| `0x07` / `0x08` | `IFAC_NETNAME` / `IFAC_NETKEY` | str | Only when the operator sets `publish_ifac`. This publishes the interface's access credentials, so in practice it belongs with `FLAG_ENCRYPTED`. |

#### 4.8.3 Discovery stamp

Distinct from the §4.7 announce stamp. The stamp is 32 bytes (`STAMP_SIZE`) over `infohash = SHA-256(packed)`, where `packed` is the msgpack bytes before encryption. Since RNS 1.6.2 the workblock is **not expanded**: it is `infohash` itself (`RNS/Discovery.py:78` → `WORKBLOCK_EXPAND_ROUNDS = 0`). Through 1.6.1 it was expanded with **20** HKDF rounds (§5.7.2), now kept as `WORKBLOCK_EXPAND_ROUNDS_LEGACY = 20` for validation only. The default cost is **16** both to emit and to accept (`RNS/Discovery.py:77` → `DEFAULT_STAMP_VALUE = 16`). Per interface, `discovery_stamp_value` raises the emitted cost, and `[reticulum] required_discovery_value` raises the accepted one. Since RNS 1.6 the stamp code is `RNS.Stamps`. Through RNS 1.5.7 it came from LXMF, so an RNS without LXMF installed could not do discovery at all. The receiver checks the non-expanded form first and falls back to the 20-round one (`RNS/Discovery.py:329-336` → `expand_rounds=InterfaceAnnouncer.WORKBLOCK_EXPAND_ROUNDS_LEGACY`), so it accepts both, like LXMF (§5.7.2 callout). Acceptance of the non-expanded form arrived in RNS 1.6. RNS 1.5.7 and older accept only the 20-round form, so they reject what 1.6.2 emits. The fallback is commented "Transitory mechanism", so expect the 20-round form to stop being accepted at some point. Senders should emit the non-expanded form.

#### 4.8.4 Receive-side checks

`InterfaceAnnounceHandler.received_announce` (`RNS/Discovery.py:282-475` → `def received_announce(self, destination_hash, announced_identity, app_data):`) drops the advertisement, silently, unless all of these hold, in this order:

1. If `interface_discovery_sources` is configured, the announcing identity is in it (`RNS/Discovery.py:284-287` → `discovery_sources = RNS.Reticulum.interface_discovery_sources()`). This is the trust boundary: by default, discovery is accepted from **anyone**.
2. `app_data` is longer than 33 bytes (`RNS/Discovery.py:289` → `if app_data and len(app_data) > self.stamper.STAMP_SIZE+1:`).
3. A path to the discovery destination is known, within `PATHFINDER_M − 1` hops (`RNS/Discovery.py:297` → `if hops > RNS.Transport.PATHFINDER_M-1:`). `hops_to` returns `PATHFINDER_M` for an unknown destination. **RNS ≥ 1.6.**
4. If `FLAG_ENCRYPTED` is set, the receiver holds the network identity and decryption succeeds (`RNS/Discovery.py:314-317` → `app_data = RNS.Transport.network_identity.decrypt(app_data)`).
5. No other discovery stamp is being validated at that moment. A second one arriving meanwhile is **dropped, not queued** (`RNS/Discovery.py:319-321` → `if self.validation_lock.locked():`). Results are cached on `SHA-256(app_data)`, 2048 entries each for valid and invalid.
6. The stamp meets the required value (§4.8.3).
7. The map has `INTERFACE_TYPE`, `NAME`, `TRANSPORT`, `TRANSPORT_ID` and the three location keys, with the types in §4.8.2. `TRANSPORT_ID` is exactly 16 bytes, the type is in the discoverable list, and `REACHABLE_ON` (if present) is a valid address or hostname (`RNS/Discovery.py:359-369` → `if type(unpacked[TRANSPORT]) != bool:`). A missing required key raises, and the advertisement is dropped. Type-specific keys (`PORT`, `FREQUENCY`, …) are read without a presence check, so they are required for their type.

The accepted record is identified by `discovery_hash = SHA-256(hex(transport_id) || name)` (`RNS/Discovery.py:468-469` → `discovery_hash_material = info["transport_id"]+info["name"]`), with `transport_id` as lowercase hex text. A node that changes its name therefore appears as a new interface. The record's `network_id` is the announcing identity. Stored records become *unknown* after 1 day and *stale* after 3, and are removed after 7 (`RNS/Discovery.py:482-484` → `THRESHOLD_UNKNOWN  = 24*60*60`). They are removed early if either `network_id` or `transport_id` is blackholed.

Because the advertisement is an announce, it also passes the generic §4.5 checks first. A node that restricts announces by destination type (§4.4) still receives discovery announces, because enabling discovery registers the type as wanted (`RNS/Discovery.py:524` → `wants_destination_type("rnstransport.discovery.interface")`).

#### 4.8.5 Auto-connect eligibility

With auto-connect enabled, upstream connects automatically only to a discovered **`BackboneInterface`** (`RNS/Discovery.py:493` → `AUTOCONNECT_TYPES  = ["BackboneInterface"]`), and only if the advertisement has `TRANSPORT = True` and `TRANSPORT_IMPL = "RNS"` with `TRANSPORT_VERS ≥ 1.6.1` (`RNS/Discovery.py:793-802` → `def autoconnect_qualified(self, info):`, `:497` → `AUTOCONNECT_MIN_V  = "1.6.1"`). Through RNS 1.6.1 the minimum was 1.5.7. Since 1.6.2, a node advertising 1.6.0 or older is discovered but not auto-connected. This is upstream *client policy*, not a wire rule, but it matters to other implementations. A conforming non-RNS transport node that advertises its own `TRANSPORT_IMPL` is discovered and listed, but **not auto-connected**, unless the receiving operator sets `autoconnect_unverified_implementations`. An implementation must not claim `"RNS"` in `TRANSPORT_IMPL` to get past this. The field identifies the software.

## 5. LXMF wire format

LXMF has two delivery methods with **different** plaintext layouts.

### 5.1 Opportunistic delivery (single Reticulum DATA packet)

Plaintext (after Token decryption):

```
source_hash(16) || signature(64) || msgpack_payload(...)
```

The recipient's destination_hash is **stripped** (the outer Reticulum packet's `dest_hash` already conveys it; including it would waste bytes).

### 5.2 Direct delivery (over an established Reticulum Link)

```
destination_hash(16) || source_hash(16) || signature(64) || msgpack_payload(...)
```

Full layout. The Link's session key encrypts the whole blob.

### 5.3 `msgpack_payload`

A msgpack array of 4 elements (5th optional):

```python
[timestamp_seconds_double, title_bytes, content_bytes, fields_dict]
# optional 5th element: stamp (varies)
```

Times are seconds-since-Unix-epoch as a double-precision float. Title and content are msgpack `bin` (Python `bytes`). Fields is a msgpack map; usually `{}` for plain text, but used for attachments, stickers, etc.

### 5.4 Source/destination semantics

`source_hash` is the SENDER's **destination hash** (`SHA256(name_hash || identity_hash)[:16]`), NOT the raw identity hash. A common implementation bug is to write the identity_hash here; the recipient then can't look the sender up in their contacts (which are keyed by destination_hash).

### 5.5 Signed data

```
hashed_part  = destination_hash(16) || source_hash(16) || msgpack_payload
message_hash = SHA256(hashed_part)
signed_data  = hashed_part || message_hash
signature    = Ed25519_sign(signed_data, sender_identity.Ed25519_priv)
```

For opportunistic delivery, `destination_hash` is the recipient's destination hash (from the outer packet header, not from the LXMF body).

The `msgpack_payload` MUST be the exact bytes received on the wire — not a decode-then-re-encode — when computing `message_hash`. The same value is reused as the LXMF `message_id` (workblock input for stamps in §5.7, target identifier for reactions in §5.9.8 and replies in §5.9.9). A receiver that re-encodes will compute a divergent identifier for any message whose `fields` map does not round-trip byte-identically — most commonly reply messages — which breaks both the §5.6 path-1 raw-signature check and any relay rewrite-cache keyed on the value. For a stamped message (§5.7.1) the raw payload on the wire is a 5-element array; the hash is over the first 4 elements, which requires a byte-canonical re-pack per §5.6.1.

### 5.6 Signature verification — msgpack variant tolerance

Different msgpack encoders produce subtly different byte sequences for the same logical value (e.g. integer encoding choice, string vs bin selection). The signer signed over THEIR encoder's output. A receiver should try verifying against:

1. The **raw** msgpack bytes from the wire as-received (`msgpack_payload` exactly).
2. A **stripped** re-encoded version (decode then re-encode the first 4 elements, omitting the optional stamp field).

If either matches, the signature is valid. Strict raw-only verification fails interop with anything that's been through a msgpack re-encode somewhere in the chain.

> ⚠️ **Upstream does not try both — it selects one, on stamp presence.**
> `unpack_from_bytes` re-encodes only inside the `len(unpacked_payload) > 4`
> branch (`LXMF/LXMessage.py:785` → `if len(unpacked_payload) > 4:`, with the
> re-encode at `:788` → `packed_payload = msgpack.packb(unpacked_payload)`).
> A **stamped** message is therefore verified against variant 2 *only*. An
> **unstamped** one is verified against variant 1 *only*, because
> `packed_payload` keeps the raw wire bytes read at `:781` → `lxmf_bytes[2*LXMessage.DESTINATION_LENGTH+LXMessage.SIGNATURE_LENGTH:]`.
>
> Trying both, as described above, is strictly more tolerant than upstream and
> remains the right thing for a receiver to do. But a **sender** must not
> infer from it that variant 1 is available as a safety net: for a stamped
> message there is no raw-bytes path to fall back to. See §5.6.1.

#### 5.6.1 Canonical encoder for senders

RNS bundles `umsgpack` (`RNS/vendor/umsgpack.py`) and uses it for every signing input on the upstream Python side.

> ⚠️ **MUST when the message carries a stamp; SHOULD otherwise.**
> A sender **MUST** produce signing-input bytes byte-identical to
> `umsgpack`'s output whenever the message carries a §5.7 stamp. Without a
> stamp the requirement is a **SHOULD** — worth meeting, but a non-canonical
> encoder still interoperates. (verified by `tools/verify_canonical_msgpack.py`,
> which round-trips both forms through upstream and reads its verdict.)
>
> The asymmetry is structural, not a matter of emphasis. The signature covers
> the **4-element** payload (`LXMF/LXMessage.py:382` → `hashed_part += msgpack.packb(self.payload)` →
> `hashed_part += msgpack.packb(self.payload)`); the stamp is appended
> *afterwards* (`:388` → `if self.stamp != None: self.payload.append(self.stamp)`),
> so the **5-element** array is what reaches the wire (`:396` →
> `packed_payload = msgpack.packb(self.payload)`). For a stamped message the
> signed bytes are therefore *never* the wire bytes, and the receiver has to
> rebuild them.
>
> That rebuild is an equality between two independently produced encodings —
> the sender's `:382` → `hashed_part += msgpack.packb(self.payload)` output and the receiver's `:788` → `packed_payload = msgpack.packb(unpacked_payload)` output. Upstream Python
> satisfies it trivially because the same encoder runs on both sides, which is
> precisely why the requirement is invisible from the Python side and has to
> be stated normatively here. Any divergence — an integer one envelope wider,
> a `str` where `bin` belongs, a `float32` — yields
> `signature_validated = False` with
> `unverified_reason = SIGNATURE_INVALID (0x02)` (`:839-843` →
> `message.unverified_reason = LXMessage.SIGNATURE_INVALID`), and the message
> is dropped by any receiver that enforces signatures.
>
> **`message_id` fails with it.** It derives from the same rebuilt bytes
> (`:793` → `message_hash = RNS.Identity.full_hash(hashed_part)`), so a
> non-canonical sender also produces a `message_id` the receiver does not
> agree with. Stamp validation (§5.7.2) is keyed on `message_id`, so it fails
> alongside the signature — one root cause presenting as two independent
> bugs.

> **Why this is unusually hard to diagnose.** Four properties each point
> away from the encoder:
>
> - **Unstamped messages work at every size.** The bug tracks stamp presence,
>   not payload size, but stamps correlate with the senders that set a
>   `stamp_cost` — so it presents as a peer-specific or size-specific fault.
> - **Python ↔ Python is unaffected**, because upstream's re-encode reproduces
>   its own bytes. The reference implementation cannot reproduce the failure.
> - **It fails after the Resource transfer completes and is proved** (§10.8),
>   so it reads as a large-payload or transport problem rather than a parse
>   one.
> - **A self-round-trip passes**, because both ends agree on the same
>   non-canonical bytes. Only a round-trip against upstream exposes it.

Senders producing canonical output must match `umsgpack`'s choices for the LXMF payload types:

| Logical type | umsgpack canonical form |
|---|---|
| Python `str` / UTF-8 text | `str` family — `fixstr` / `str8` / `str16` / `str32`, smallest that fits |
| Python `bytes` | `bin` family — `bin8` / `bin16` / `bin32`, smallest that fits |
| Integer | smallest signed integer envelope that fits — positive fixint, `uint8`/`16`/`32`/`64`, negative fixint, `int8`/`16`/`32`/`64` (per umsgpack's `_pack_integer`) |
| Float | `float64` always (9 bytes including the type byte) — never `float32`, even for integer-valued doubles |
| Map | sorted-by-insertion-order — umsgpack preserves input order, does NOT lex-sort keys |

Mismatches most often originate from integer width (a timestamp encoded as `uint32` by one library and `float64` by another round-trips the same logical value but produces different bytes) and from JS encoders that prefer `str` for byte strings or `float32` for non-integer numbers. Implementing `umsgpack`'s "minimum width that fits" rule for ints and "always float64" rule for floats is sufficient for byte-identical signature inputs against upstream Python LXMF.

The **integer row is the one that bites in practice.** A decoder that selects an envelope from a value's static type rather than its magnitude will re-emit a small `fields` key such as `6` as `0xd0 0x06` (`int8`) instead of `0x06` (positive fixint). It is valid msgpack, decodes to the same integer, and is one byte longer than `_pack_integer` emits (`RNS/vendor/umsgpack.py:283` → `def _pack_integer(obj, fp, options)`) — which is enough to void the signature on every stamped message while leaving unstamped ones working.

### 5.7 LXMF stamps and tickets (anti-spam)

`LXMF.LXMessage.payload[4]` (the optional 5th element of the msgpack body — see §5.3) is a **stamp**: a proof-of-work value that lets a recipient gate inbound messages against unsolicited senders. Modern Sideband installs (≥ 1.x) treat unstamped messages as low-trust and may drop them at the application layer.

#### 5.7.1 Stamp wire format

`LXMessage.STAMP_SIZE = HASHLENGTH//8 = 32 bytes` (`LXMF/LXStamper.py:22` → `STAMP_SIZE = RNS.Identity.HASHLENGTH//8`). The stamp is appended to the payload msgpack array as the 5th element only if the receiver requires one or the sender has an outbound ticket. Wire form is just 32 raw bytes inside a `bin8/bin16` msgpack envelope — **for a proof-of-work stamp**. A *ticket* stamp (§5.7.3) is **16** bytes, so element [4] is not fixed-width and a `len(stamp) == STAMP_SIZE` guard on the parse side rejects every legitimate ticket stamp.

When stripping the stamp during signature verification (§5.6), the receiver removes element [4] from the unpacked array and re-encodes the first 4 elements as `packed_payload` for hash computation. This is what lets a sender add or remove a stamp without invalidating the Ed25519 signature.

#### 5.7.2 Stamp generation (proof-of-work)

Since LXMF 1.3 the proof-of-work primitives live in RNS, not LXMF. RNS 1.6 uses the same code for its own destination and link-request stamps. `LXMF/LXStamper.py` re-exports them (`LXMF/LXStamper.py:10-13` → `from RNS.Stamps import stamp_workblock`) and keeps only the LXMF parameters plus a `generate_stamp` wrapper that forces `size=STAMP_SIZE` (`:26-27` → `def generate_stamp(message_id, stamp_cost, expand_rounds=WORKBLOCK_EXPAND_ROUNDS, no_expand=False):`). The algorithm:

1. **Workblock construction** — optional HKDF-driven memory inflation (`RNS/Stamps.py:91` → `def stamp_workblock(material, expand_rounds=WORKBLOCK_EXPAND_ROUNDS, no_expand=False):`). **Since RNS 1.6.2 / LXMF 1.3.2 the default is no expansion**: the workblock is `material` itself (`RNS/Stamps.py:46` → `WORKBLOCK_EXPAND_ROUNDS     = 0`). The expanded form below is still accepted (see the callout):
   ```python
   def _stamp_workblock(material, expand_rounds=0, no_expand=False):   # 3000 through LXMF 1.3.1
       if no_expand or not expand_rounds: return material   # see "non-expanded" below
       workblock = bytearray()
       for n in range(expand_rounds):
           workblock += RNS.Cryptography.hkdf(
               length=256,                                  # WORKBLOCK_EXPAND_CHUNK
               derive_from=material,
               salt=RNS.Identity.full_hash(material + msgpack.packb(n)),
               context=None)
       return bytes(workblock)                              # 768,000 bytes at 3000 rounds
   ```
   `material` is the 32-byte `message_id` (= `SHA256(dest_hash || src_hash || msgpack_payload)`). The legacy 3000 rounds of 256-byte HKDF produce a 768,000-byte workblock, meant to be cache-unfriendly enough to limit GPU/ASIC speedup. That expansion is byte-identical to LXMF ≤ 1.2.

2. **Stamp search** — find a 32-byte value such that `SHA256(workblock || stamp)`, read as a big-endian integer, is at most the target (`RNS/Stamps.py:268-273` → `def stamp_valid(stamp, target_cost, workblock):`):
   ```python
   def stamp_valid(stamp, target_cost, workblock):
       target = target_from_fp(cost_to_fp(target_cost))
       return int.from_bytes(SHA256(workblock + stamp), "big") <= target
   ```
   **Costs are fractional since LXMF 1.3 / RNS 1.6.** `cost_to_fp` rounds the cost to a fixed-point value in 1/256 steps and clamps it to `0..STAMP_COST_CAP` (100) (`RNS/Stamps.py:915-917` → `def cost_to_fp(cost):`). `target_from_fp` turns that into ≈ `2^(256 − cost)`, reading the fractional part from a 256-entry mantissa table that upstream ships as literal constants and checks against a digest at import (`RNS/Stamps.py:937` → `def target_from_fp(fp):`). For a whole-number cost `c` the target is exactly `1 << (256 − c)`, the LXMF ≤ 1.2 target, so integer-cost stamps are bit-compatible in both directions (verified by `tools/verify_lxmf_stamp_costs.py`). A fractional cost needs that table. Do not approximate it with floating-point `2**x`: a target off by one unit accepts or rejects stamps that upstream treats the other way.

3. **Stamp value** — for a received valid stamp, `stamp_value(workblock, stamp)` (`RNS/Stamps.py:181` → `def stamp_value(workblock, stamp):`) returns the work actually done. It can exceed the recipient's required cost, and the application can use the excess for prioritization. Since RNS 1.6 the value is a **float** floored to the 1/256 grid, not the integer leading-zero count. That integer survives as `stamp_value_legacy` (`:176` → `def stamp_value_legacy(workblock, stamp):`), and `floor(stamp_value)` equals it.

Since LXMF 1.3.2 all three LXMF expansion settings are **0**: message stamps, propagation-node stamps and peering keys are generated over the bare material (`LXMF/LXStamper.py:16-21` → `WORKBLOCK_EXPAND_ROUNDS_LEGACY         = 3000`). The previous values remain as `*_LEGACY` constants, used only for validation: `WORKBLOCK_EXPAND_ROUNDS_LEGACY = 3000` for regular stamps, `_PN_LEGACY = 1000` for propagation-node stamps, and `_PEERING_LEGACY = 25` for peering keys. To keep the work roughly comparable, LXMF 1.3.2 raised the default propagation and peering costs (§5.8.5).

> ⚠️ **Two workblock forms are in use: LXMF 1.3.2 emits the non-expanded one, and LXMF ≤ 1.2 accepts only the expanded one.**
> Since LXMF 1.3, `LXMessage.validate_stamp` first checks the stamp
> against a *non-expanded* workblock, which is `material` itself, the 32-byte
> `message_id` with no HKDF expansion
> (`LXMF/LXMessage.py:296` → `workblock_ne = LXStamper.stamp_workblock(self.message_id, no_expand=True)`).
> Only then does it try the expanded one, now at the legacy 3000 rounds (`:303` →
> `workblock = LXStamper.stamp_workblock(self.message_id, expand_rounds=LXStamper.WORKBLOCK_EXPAND_ROUNDS_LEGACY)`).
> Propagation stamps (`LXMF/LXStamper.py::validate_pn_stamp` →
> `workblock_ne = stamp_workblock(transient_id, no_expand=True)`) and
> peering keys (`LXMF/LXStamper.py::validate_peering_key` →
> `workblock_ne = stamp_workblock(peering_id, no_expand=True)`) get the
> same two checks. Upstream labels the non-expanded check a "Transitory mechanism".
> The generator side changed in LXMF 1.3.2: `generate_stamp` defaults to the
> non-expanded form (`LXMF/LXMessage.py:335` →
> `generated_stamp, value = LXStamper.generate_stamp(self.message_id, self.stamp_cost)`).
> LXMF 1.3.1 generated the expanded form. LXMF ≤ 1.2 validates only the expanded form.
> So a stamp from LXMF 1.3.2 is valid for LXMF ≥ 1.3 recipients, but an
> LXMF ≤ 1.2 recipient reads it as invalid. That recipient then drops the message if it
> enforces stamps, and otherwise only flags it (§5.7.4).
> - **Sender:** emit the non-expanded form to match upstream. Emit the expanded form
>   only if LXMF ≤ 1.2 recipients matter more than current upstream behaviour.
>   LXMF 1.3.x accepts both.
> - **Receiver:** try both, non-expanded first, as upstream does.
> - A random 16- or 32-byte value has two chances to clear a low cost.
>   Tests that pin a "wrong" stamp must make it miss both workblocks.
> - At equal cost a non-expanded stamp is cheaper by the whole expansion step,
>   and does not show that the sender paid the memory cost.
>
> Verified by `tools/verify_lxmf_stamp_costs.py` and `tools/verify_stamps.py`.

#### 5.7.3 Tickets — pre-shared shortcut around proof-of-work

A **ticket** is a 16-byte (`TICKET_LENGTH = TRUNCATED_HASHLENGTH//8`) shared secret a recipient hands to a known sender, letting them skip the PoW step. With a ticket, the "stamp" becomes:

```python
# LXMF/LXMessage.py::get_stamp
stamp = RNS.Identity.truncated_hash(ticket || message_id)    # = SHA-256(...)[:16]
```

> ⚠️ **A ticket stamp is 16 bytes — not `STAMP_SIZE`.**
> `RNS.Identity.truncated_hash` truncates to
> `TRUNCATED_HASHLENGTH = 128` bits (`RNS/Identity.py:495-502` → `def truncated_hash(data):` →
> `full_hash(data)[:(Identity.TRUNCATED_HASHLENGTH//8)]`), **half**
> the 32-byte proof-of-work stamp of §5.7.2. Payload element [4] is
> therefore not fixed-width: 32 bytes in the PoW form, 16 in the ticket
> form. Both failure modes are silent.
>
> - A sender that emits a 32-byte ticket stamp is compared against
>   upstream's 16-byte derivation (`LXMF/LXMessage.py:284` → `if self.stamp == RNS.Identity.truncated_hash(ticket+self.message_id):` →
>   `self.stamp == RNS.Identity.truncated_hash(ticket+self.message_id)`),
>   misses the
>   ticket branch, falls through to the PoW branch, fails that too, and
>   is dropped by any receiver with `_enforce_stamps` set. In the other
>   direction, a receiver that expects 32 bytes rejects every genuine
>   ticket stamp upstream sends. Nothing logs a length error — the
>   message just reads as unstamped.
> - A guard of `len(stamp) == STAMP_SIZE` before splicing element [4]
>   refuses to emit the ticket form at all. Dispatch on `16` vs `32`,
>   or don't length-check.
>
> Verified by `tools/verify_stamps.py`.

The recipient validates by trying every ticket they've issued the sender against the inbound stamp:

```python
# LXMF/LXMessage.py::validate_stamp (tried before either PoW check, §5.7.2)
for ticket in tickets:
    if self.stamp == RNS.Identity.truncated_hash(ticket + self.message_id):
        self.stamp_value = LXMessage.COST_TICKET
        return True
```

`COST_TICKET = 0x100` = **256** (`LXMF/LXMessage.py:53` → `COST_TICKET = 0x100`) is a sentinel, not a real cost — it only marks "valid by ticket". It is reported to the application on `message.stamp_value`, the same field a PoW stamp reports its value on (§5.7.2), so an implementation that surfaces `stamp_value` must special-case it rather than rendering "256 bits of work". The value is unambiguous: a real announced cost is below 100 (§5.7.4), and a PoW `stamp_value` in the hundreds is not reachable in practice.

Tickets are exchanged via the **`FIELD_TICKET = 0x0C`** key in the `fields` dict of an inbound message:

```python
# LXMF/LXMRouter.py::lxmf_delivery
if message.signature_validated and FIELD_TICKET in message.fields:
    ticket_entry = message.fields[FIELD_TICKET]   # [expires_unix_seconds, ticket_bytes]
    if type(ticket_entry) == list and len(ticket_entry) > 1:
        if time.time() < ticket_entry[0]:
            self.remember_ticket(message.source_hash, ticket_entry)
```

Format: `fields[FIELD_TICKET] = [expires_unix_seconds(int), ticket(bytes, 16)]`. Stored under the sender's `source_hash` in the receiver's persistent ticket cache. Subsequent outbound messages from the receiver to the same sender automatically use this ticket via `LXMessage.outbound_ticket`. Tickets expire at `expires_unix_seconds`; expired tickets are evicted and the next outbound message falls back to PoW.

#### 5.7.4 The full stamp-cost field inventory

LXMF announces (§4.3) carry the stamp cost twice: element [1] holds the cost rounded up to an integer, and since LXMF 1.3 element [3] holds the exact fractional cost. A receiver tells potential senders "you must do this much PoW to message me" by setting their delivery destination's `stamp_cost` and re-announcing. Senders who get this announce read the cost with `stamp_cost_from_app_data` (§4.3), which prefers element [3]. They cache it per destination (`LXMRouter.update_stamp_cost`, `LXMF/LXMRouter.py::update_stamp_cost` → `self.store.update_stamp_cost(destination_hash, stamp_cost)`; an SQLite store since LXMF 1.3, the `outbound_stamp_costs` file before) and apply it to outbound messages.

##### Valid range, and what an out-of-range value means

`stamp_cost` is **`None`, or a number `c` with `1 ≤ c < 100`**. An `int` or a `float` is accepted, and the announced value is quantized to 1/256 (§4.3). There is no other valid value. The range is not derivable from the algorithm: a stamp cost is a target over a SHA-256 digest, so *arithmetically* anything in `0..256` is satisfiable. It comes from the only path by which a conformant peer arrives at the value it announces, `LXMRouter.set_inbound_stamp_cost` (`LXMF/LXMRouter.py:445-463` → `def set_inbound_stamp_cost(self,`), bounded by `cap = RNS.Transport.STAMP_COST_CAP` (`:448` → `cap = RNS.Transport.STAMP_COST_CAP`), which is 100 (`RNS/Transport.py:198` → `STAMP_COST_CAP              = 100`):

```python
if stamp_cost == None:
    delivery_destination.stamp_cost = None
    return True
elif type(stamp_cost) == int:              # the float branch is identical
    if stamp_cost < 1:     delivery_destination.stamp_cost = None   # not an error
    elif stamp_cost < cap: delivery_destination.stamp_cost = stamp_cost
    else:                  return False                             # refused
    return True
```

Three rules follow, and the first two are easy to get wrong:

| Announced value | Meaning |
|---|---|
| `None`, or absent elements [1] and [3] | No stamp required |
| `< 1` (including `0` and negatives) | **No stamp required.** `< 1` is stored as `None`. It is an ordinary "off", **not** a malformed announce — do not reject the announce over it |
| `1 ≤ c < 100` | Required cost. A whole number `c` means exactly `c` leading zero bits; a fraction lies between, per §5.7.2 |
| `>= 100` | **Refused by the setter**, which returns `False` and leaves the destination's previous cost in place. A conformant peer therefore never *announces* `>= 100` |

> ⚠️ **As of LXMF 1.3 the upper bound is 100, not 255.** Through LXMF 1.2
> the setter accepted integers `1..254` only. A cost of `100..254` that an
> LXMF 1.2 node could set and announce is now refused on the setter side,
> and RNS 1.6 refuses to generate a stamp above the cap
> (`RNS/Stamps.py:332` → `if stamp_cost < 0 or stamp_cost > RNS.Transport.STAMP_COST_CAP: raise ValueError("Invalid stamp cost, cannot generate")`).
> An upstream sender facing an old peer that announces such a cost raises
> instead of sending, so the message stalls. Upstream comments that the cap
> exists "to ensure search-space viability".

> ⚠️ **The reading side does not re-validate.**
> `stamp_cost_from_app_data` (`LXMF/LXMF.py:183-199` → `def stamp_cost_from_app_data(app_data=None):`) returns element [3] if it is a number, and otherwise element [1], verbatim: no range check, and no type check on [1]. A peer that ignores the setter, or a hostile one, can put any msgpack value there, including `255`, a huge integer, or a string. A receiver that wants the bounds above
> **MUST enforce them itself** on the parse side. Clamp or treat as `None`;
> do not feed an unvalidated value into a PoW loop, where a large cost
> becomes an unbounded work request against your own CPU.

See §4.3 for where the field sits in the announce `app_data` array.

When a receiver gets a message:

- If `delivery_destination.stamp_cost == None`: no stamp required; messages without one are accepted.
- If `delivery_destination.stamp_cost != None` AND the inbound message has no valid stamp AND `_enforce_stamps == True`: the message is **dropped** (`LXMRouter.py:2204-2205` → `if not message.stamp_valid:`).
- If `_enforce_stamps == False` (default): the message is accepted regardless, and the application is told via `message.stamp_valid` whether the stamp checked out.

A clean-room implementation that doesn't implement stamps at all will:
- Successfully send to peers with `stamp_cost = None`.
- Be silently rejected by peers with `stamp_cost != None` AND `_enforce_stamps`.
- Be flagged as "untrusted" / "spam" in receiver UIs that promote stamp validation to a UX signal even without enforcement.

For interop coverage today, "implement PoW for outbound; tolerate-but-don't-validate inbound" is the minimum. Full ticket support is a Tier-3 nice-to-have.

#### 5.7.5 Source map

| File | What |
|---|---|
| `RNS/Stamps.py:91` → `def stamp_workblock(material, expand_rounds=WORKBLOCK_EXPAND_ROUNDS, no_expand=False):` | `stamp_workblock` (since RNS 1.6; LXMF ≤ 1.2 had it in `LXStamper.py`) |
| `RNS/Stamps.py:181` → `def stamp_value(workblock, stamp):`, `:268` → `def stamp_valid(stamp, target_cost, workblock):` | fractional `stamp_value`, fixed-point `stamp_valid` |
| `RNS/Stamps.py:915-951` → `def cost_to_fp(cost):` | cost ↔ fixed-point ↔ target conversion, `quantize_cost` |
| `LXMF/LXStamper.py:10-13` → `from RNS.Stamps import stamp_workblock` | LXMF re-exports of the RNS primitives |
| `LXMF/LXStamper.py:16-21` → `WORKBLOCK_EXPAND_ROUNDS_LEGACY         = 3000` | expansion rounds: message / propagation / peering (0 to emit since LXMF 1.3.2; `*_LEGACY` 3000 / 1000 / 25 still accepted) |
| `LXMF/LXStamper.py:22` → `STAMP_SIZE = RNS.Identity.HASHLENGTH//8` | `STAMP_SIZE = 32` (PoW stamp length) |
| `LXMF/LXMessage.py:42` → `TICKET_LENGTH = RNS.Identity.TRUNCATED_HASHLENGTH//8` | `TICKET_LENGTH = 16` |
| `LXMF/LXMessage.py:53` → `COST_TICKET = 0x100` | `COST_TICKET = 0x100` (256) — sentinel `stamp_value` for ticket-validated stamps |
| `LXMF/LXMessage.py:280-309` → `def validate_stamp(self,` | `validate_stamp` (ticket-then-PoW dispatch); `:284` → `if self.stamp == RNS.Identity.truncated_hash(ticket+self.message_id):` is the 16-byte ticket comparison |
| `LXMF/LXMessage.py:311-343` → `def get_stamp(self,` | `get_stamp` (ticket-or-PoW emission); `:315` → `truncated_hash(self.outbound_ticket+self.message_id)` derives the 16-byte ticket stamp |
| `RNS/Identity.py:495-502` → `def truncated_hash(data):` | `truncated_hash` — `full_hash(x)[:TRUNCATED_HASHLENGTH//8]` = 16 bytes |
| `LXMF/LXMRouter.py:2169-2264` → `def lxmf_delivery(self,` | inbound dispatch (whole function) — ticket cache + stamp validation + drop logic + store-backed dedup |
| `LXMF/LXMF.py:19` → `FIELD_TICKET = 0x0C` | `FIELD_TICKET = 0x0C` constant |

### 5.8 Propagation node protocol (offline message store-and-forward)

A **propagation node** is an LXMF node configured to accept and store messages on behalf of recipients who are temporarily offline, then deliver them when the recipient comes back online and asks. Without propagation nodes, every message requires both peers online simultaneously — a fatal assumption for mobile / mesh-edge deployments. Propagation nodes form a peer mesh that syncs messages between themselves so a recipient can retrieve mail from any one of them.

The `PROPAGATED` LXMF method (`LXMessage.py:441-456` → `elif self.desired_method == LXMessage.PROPAGATED:`, mentioned in `flows/send-link-lxmf.md` step 3) submits a message to a propagation node rather than directly to the recipient. The propagation node stores it and offers it to peers via §5.8.2 sync, and to the recipient via §5.8.3 retrieval.

#### 5.8.1 The `lxmf.propagation` destination

Every propagation node registers a SINGLE destination of name `lxmf.propagation` (`LXMF/LXMRouter.py:632-637` → `def enable_propagation(self):`):

```python
self.propagation_destination = RNS.Destination(
    self.identity, IN, SINGLE, APP_NAME, "propagation",
)
self.propagation_destination.set_link_cost(self.PROPAGATION_LINK_COST)   # 3.25
```

Since LXMF 1.3 the destination exists only after `enable_propagation()`. Before that the attribute is `None` (`LXMF/LXMRouter.py:222` → `self.propagation_destination = None`). An LXMF router that is not a propagation node no longer registers `lxmf.propagation` at all, so it cannot receive `/offer` or `/get` requests or link requests on that hash.

**Link cost.** LXMF 1.3 sets a link-request stamp cost of **3.25** on both of its inbound destinations: `lxmf.propagation` (`PROPAGATION_LINK_COST`) and `lxmf.delivery` (`LXMF/LXMRouter.py:423` → `delivery_destination.set_link_cost(self.DELIVERY_LINK_COST)`; both constants at `:53-54` → `DELIVERY_LINK_COST    = 3.25`). RNS 1.6 announces the cost in the announce-stamp trailer (§4.7), and a peer opening a Link to either one is expected to stamp its link request to match. The mechanism is RNS's (§4.7, §6). This section records only the value LXMF picks.

Per §1.2, the well-known `name_hash` is `e03a09b77ac21b22258e` (`SHA256("lxmf.propagation")[:10]`). The propagation node's identity is its own — different propagation nodes have different identity hashes and therefore different destination hashes. Receivers of `lxmf.propagation` announces filter by name_hash to surface "propagation node available" UI separately from "messageable peer available" UI per §4.4.

A propagation node registers request handlers across **two** destinations, not one (`LXMRouter.py:766-773` → `self.offer_request,`; verified by `tools/verify_lxmf_peer_constants.py`):

| Path | Constant | Destination | Allow | Purpose |
|---|---|---|---|---|
| `/offer` | `LXMPeer.OFFER_REQUEST_PATH` | `lxmf.propagation` | `ALLOW_ALL` | Peer-to-peer message-set offer (§5.8.2) |
| `/get` | `LXMPeer.MESSAGE_GET_PATH` | `lxmf.propagation` | `ALLOW_ALL` | Client message retrieval (§5.8.3) |
| `/pn/get/stats` | `LXMRouter.STATS_GET_PATH` | `lxmf.propagation.control` | `ALLOW_LIST` | Operator stats query |
| `/pn/peer/sync` | `LXMRouter.SYNC_REQUEST_PATH` | `lxmf.propagation.control` | `ALLOW_LIST` | Operator-triggered sync push |
| `/pn/peer/unpeer` | `LXMRouter.UNPEER_REQUEST_PATH` | `lxmf.propagation.control` | `ALLOW_LIST` | Operator-triggered peer removal |

The two public paths (`/offer`, `/get`) are the interop surface and are the only ones an ordinary client or peer uses. The three `/pn/…` control paths are registered on a **separate** destination — `RNS.Destination(identity, IN, SINGLE, "lxmf", "propagation", "control")`, name_hash `4576672b3f55049c2e46` — whose `allowed_list` is `[self.identity.hash]`, i.e. the node's own operator identity and nobody else. A client MUST NOT expect to reach them on the `lxmf.propagation` destination hash, and an implementation that omits them entirely is still spec-compliant for interop; they exist so an operator can drive their own node remotely.

All five are reached over an active Reticulum Link via the §11 REQUEST/RESPONSE protocol. The link must be `identify()`-d first in every case: `/offer` and `/get` use the identity to decide *whose* mail is being offered or fetched, and the control paths reject an unidentified link with `ERROR_NO_IDENTITY` before any allow-list check (`LXMRouter.py:942-943` → `def peer_sync_request(self,`, `:954-955` → `def peer_unpeer_request(self,`).

Both control-path handlers that take an argument (`/pn/peer/sync`, `/pn/peer/unpeer`) expect `data` to be a bare 16-byte peer destination hash — not a msgpack wrapper — and return `ERROR_INVALID_DATA` for any other type or length, `ERROR_NOT_FOUND` if that hash isn't a current peer, and `True` on success (`LXMRouter.py:942-965` → `def peer_sync_request(self,`).

#### 5.8.2 Peer-to-peer sync via `/offer`

Two propagation nodes that have peered with each other periodically sync. The initiator sends an `/offer` REQUEST whose `data` is:

```python
data = [peering_key(32), [transient_id_1, transient_id_2, ...]]
```

Where:

- `peering_key` is a 32-byte proof-of-work key per §5.8.4.
- `transient_id_N` is the **32-byte** full SHA-256 of an LXM's propagated body (`= RNS.Identity.full_hash(lxmf_data)`, not truncated; `LXMF/LXMRouter.py:2837` → `transient_id = RNS.Identity.full_hash(lxmf_data)`), naming a message that the offering node has and thinks the receiving node might want. A 16-byte id never matches a `propagation_entries` key, so the receiver would ask for everything and a `have_ids` purge (§5.8.3) would delete nothing.

The receiving node validates the peering_key, then for each `transient_id`:

- If it already has the message in `propagation_entries`: skip.
- Otherwise: add to `wanted_ids`.

Then returns one of three response shapes (`LXMRouter.py:2657-2665` → `if len(wanted_ids) == 0:`):

| Response | Meaning |
|---|---|
| `False` (boolean) | Peer already has every offered message; no transfer needed. |
| `True` (boolean) | Peer wants every offered message. |
| `[wanted_id_1, ...]` (list) | Peer wants the listed subset only. |

If the response indicates the peer wants any messages, the offering node packs them into a Resource (§10) and sends:

```python
resource_data = msgpack.packb([time.time(), [lxmf_data_1, lxmf_data_2, ...]])
RNS.Resource(resource_data, link, callback=...)
```

The Resource contains the **full encrypted LXMF bodies** — the bytes that were signed and encrypted by the original sender; the propagation nodes never decrypt them. The receiving node writes each one to its propagation store under its `transient_id` key.

Error responses (`LXMPeer.py:24-31` → `ERROR_NO_IDENTITY =`):

| Constant | Hex | Meaning |
|---|---|---|
| `ERROR_NO_IDENTITY` | `0xf0` | Link wasn't `identify()`-d before the offer arrived. Initiator should retry with `link.identify()`. |
| `ERROR_NO_ACCESS` | `0xf1` | Peer rejected (e.g. `from_static_only=True` on the receiver). |
| `ERROR_INVALID_KEY` | `0xf3` | Peering key failed proof-of-work validation. |
| `ERROR_INVALID_DATA` | `0xf4` | Offer payload is not a list (and shorter than 2). The check is `if type(data) != list and len(data) < 2` (`LXMF/LXMRouter.py:2635` → `if type(data) != list and len(data) < 2: return LXMPeer.ERROR_INVALID_DATA`), so a *list* shorter than 2, such as `[key]`, does not get `0xf4`: it raises inside the handler, which then returns `None`. |
| `ERROR_INVALID_STAMP` | `0xf5` | Inbound stamp failed validation. |
| `ERROR_THROTTLED` | `0xf6` | Peer is rate-limiting; postpone for `PN_STAMP_THROTTLE` (300 s, see below). |
| `ERROR_NOT_FOUND` | `0xfd` | Control paths only: the 16-byte hash passed to `/pn/peer/sync` or `/pn/peer/unpeer` is not a current peer. |
| `ERROR_TIMEOUT` | `0xfe` | Request timed out. |

> ⚠️ There is a gap at `0xf2` — upstream defines no constant for it. Values are **not** contiguous;
> implementations MUST use the literal values above rather than deriving them from an enumeration order.

**Throttling.** A receiving node returns `ERROR_THROTTLED` in three cases (`LXMF/LXMRouter.py::offer_request` → `return LXMPeer.ERROR_THROTTLED`): it is already validating another peer's stamp batch, it is already receiving `max_inbound_syncs` sync resources, or the offering peer is still inside a throttle window. That window opens when a sync resource from the peer contained any message whose propagation stamp failed validation. The node tears the link down and refuses the peer's offers for `pn_stamp_throttle` seconds (`LXMF/LXMRouter.py:2794` → `throttle_time = self.pn_stamp_throttle`). That defaults to `PN_STAMP_THROTTLE = 300` (`:76` → `PN_STAMP_THROTTLE     = 300`; 180 through LXMF 1.2), and since LXMF 1.3 it is configurable in `lxmd` as `propagation_stamp_throttle`, in minutes, with 300 s as the floor. The offering side always backs off by its own `PN_STAMP_THROTTLE`, whatever the remote's window (`LXMF/LXMPeer.py:426-427` → `throttle_time = self.router.PN_STAMP_THROTTLE`).

**Client submissions carry the Resource app flag.** Since LXMF 1.3 a client that submits a message to a propagation node (`PROPAGATED` method) sends the `[timestamp, [lxmf_data]]` upload Resource with `app_flag=True` (`LXMF/LXMessage.py:686` → `app_flag=True`), while a peer sync Resource from `LXMPeer` leaves it clear. The flag is a bit in the Resource advertisement flags; see §10 for its position. A node running with `from_static_only` checks it (`LXMF/LXMRouter.py:2546` → `if self.from_static_only and not resource.app_flag_set():`). A Resource with the flag set skips the static-peer check, so clients can still submit. One without it must come from an identified static peer. Through LXMF 1.2 that check applied to every Resource, so a `from_static_only` node refused all client submissions. A client that leaves the flag clear still works against nodes without `from_static_only`, but is refused by nodes that have it set.

#### 5.8.3 Client retrieval via `/get`

A regular LXMF client (Sideband, NomadNet client, custom) retrieves stored messages with an `/get` REQUEST whose `data` is:

```python
data = [wanted_ids, have_ids, optional_transfer_limit_kb]
```

Where:

- **`wanted_ids = None`** AND **`have_ids = None`** triggers a **listing query**: the propagation node returns `[transient_id_1, transient_id_2, ...]` of every message it holds for the requesting identity, sorted by size ascending.
- **`wanted_ids`** is a list of transient_ids the client wants delivered. The propagation node responds with a **flat list of message bodies** — `[lxmf_data_1, lxmf_data_2, ...]` — carried as a §11 RESPONSE (one Link DATA packet, or a Resource if it exceeds the MDU). See the two callouts below: this is *not* the `[timestamp, [bodies]]` envelope of the upload direction, and the bodies have been stripped of their propagation stamp.
- **`have_ids`** is a list of transient_ids the client confirms it has stored locally. Propagation node deletes those from its store. (Equivalent to "ack and purge".)
- **`optional_transfer_limit_kb`** lets the client cap the transfer size — propagation node skips messages that would exceed the cap.

Common usage: client first sends `/get` with `[None, None]` to get the list, picks which ones it wants based on size, then sends `/get` with `[wanted_subset, prior_subset_to_purge]` to fetch the new ones and acknowledge previously-fetched ones.

The propagation node only returns messages whose `propagation_entries[tid][0] == requester's destination_hash` (`LXMRouter.py:1730-1732` → `if data[1] != None and len(data[1]) > 0:`, `:1755-1757` → `cumulative_size = 24`) — each message is keyed to its intended recipient and the propagation node is structurally unable to deliver it to the wrong address. The LXMF body is still encrypted to the recipient's public key as a defence-in-depth.

> ⚠️ **The `/get` response is a flat list of bodies, not the upload envelope.**
> `message_get_request` builds `response_messages = []`
> (`LXMF/LXMRouter.py:1745` → `response_messages = []`), appends one body
> per served message (`:1771` → `lxmf_data[:-LXStamper.STAMP_SIZE]`), and
> returns that list directly (`:1777-1778` → `return response_messages`). The client
> iterates `request_receipt.response` as bodies with nothing to unwrap
> (`:1846-1849` → `haves.append(RNS.Identity.full_hash(lxmf_data))`). The `msgpack.packb([time.time(), [lxmf_data, ...]])`
> envelope in §5.8.2 is the **upload** direction only — what a sender or a
> peering node submits to a node.
>
> An implementer who reuses the upload shape for retrieval decodes body #1
> as a timestamp and body #2 as the message list. It fails on the first
> non-empty mailbox — the first time the code runs for real — and the
> symptom is either "every message dropped" or "the first two messages are
> mangled", not a decode error you can chase.
>
> The §11 RESPONSE framing (`[request_id, response]`, `RNS/Link.py:961` → `packed_response = umsgpack.packb([request_id,`,
> `:1021-1024` → `packed_response = resource.data.read()`) is still there and is still stripped by the Link layer before
> the callback fires; `response` is the flat list. See §11.2.
>
> Verified by `tools/verify_propagation_get.py`.

> **Retrieved bodies have had the propagation stamp stripped.**
> The node stores `lxmf_data || stamp` — the §5.7 propagation stamp is
> `STAMP_SIZE = 32` bytes and is appended at ingest
> (`LXMRouter.py:2879` → `stamped_data = lxmf_data+stamp_data`) — but it serves
> `lxmf_data[:-LXStamper.STAMP_SIZE]` (`:1771` → `response_messages.append(lxmf_data[:-LXStamper.STAMP_SIZE])`). A body delivered over
> `/get` is therefore the **pre-stamp** propagated form,
> `dest_hash(16) || ciphertext`, and decrypts exactly like an
> opportunistic body (§5.5). Do not slice 32 bytes off it a second time:
> the stamp is already gone, the cut lands in the ciphertext tail, and
> decryption fails with nothing to indicate why.
>
> This is also what makes the acknowledge-and-purge round of §5.8.3 close.
> The node keys its store on
> `transient_id = RNS.Identity.full_hash(lxmf_data)` computed **before**
> the stamp is appended (`:2837` →
> `transient_id = RNS.Identity.full_hash(lxmf_data)`, then `:2879` →
> `stamped_data = lxmf_data+stamp_data`), so the client's
> `full_hash(body_as_received)` (`:1849` → `haves.append(RNS.Identity.full_hash(lxmf_data))`) reproduces exactly that id and
> can be handed straight back in the `have_ids` slot. It is not obvious
> that hashing what you received yields the id the node filed it under —
> it holds only because the two strips are the same 32 bytes.
>
> Verified by `tools/verify_propagation_get.py`.

#### 5.8.4 Peering keys (PoW for peer-to-peer auth)

A propagation node that offers messages to a peer must first compute a peering key for that peer (`LXStamper.py::validate_peering_key`, and `LXMPeer` generating with `WORKBLOCK_EXPAND_ROUNDS_PEERING`, which is 0 since LXMF 1.3.2). The key is directional: each side of a two-way peering computes its own. The material is the **receiver's** identity hash, then the **offerer's**. Both are 16-byte *identity* hashes, not destination hashes. The offerer builds it in `LXMF/LXMPeer.py:260` → `key_material        = self.identity.hash+self.router.identity.hash`, where `self.identity` is the peer it offers to. The receiver checks it in `LXMF/LXMRouter.py:2637` → `peering_id         = self.identity.hash+remote_identity.hash`. A key computed over the swapped order (offerer ‖ receiver) is rejected with `ERROR_INVALID_KEY` (`0xf3`).

```python
peering_id = receiver_identity_hash + offerer_identity_hash   # 32 bytes (16 + 16)
workblock  = peering_id                                   # LXMF >= 1.3.2; through 1.3.1: stamp_workblock(peering_id, expand_rounds=25)
peering_key = (find any 32B value such that
               SHA256(workblock || peering_key)
               has at least target_cost leading zero bits)
```

`target_cost` is the receiving node's `peering_cost` (announced in element [7][2] of the propagation announce app_data since LXMF 1.3, and rounded up in [5][2]; see §5.8.5). It can be fractional (§5.7.2). Like message stamps, LXMF 1.3 accepts a peering key valid against either the non-expanded `peering_id` or the legacy 25-round expansion (§5.7.2 callout). LXMF 1.3.2 generates the non-expanded form. LXMF ≤ 1.2 validates only the 25-round one, so it rejects a 1.3.2 node's peering key. The default `peering_cost` rose from 18.0 to 23.2 in LXMF 1.3.2 (§5.8.5). Peering keys are amortized: computed once between two propagation nodes and reused for every subsequent `/offer` for the lifetime of the peering. The key order, the 32-byte `transient_id`s (§5.8.2), the three `/offer` response shapes and the error codes are verified by `tools/verify_propagation_offer.py`.

#### 5.8.5 Propagation node announce app_data

Distinct from §4.3 (which is for `lxmf.delivery`). For `lxmf.propagation` announces, `LXMRouter.get_propagation_node_app_data` (`LXMF/LXMRouter.py:387-401` → `def get_propagation_node_app_data(self):`) emits an **8-element** msgpack array as of LXMF 1.3 (7 elements through LXMF 1.2):

```python
announce_data = [
    False,                                  # [0] legacy-LXMF-PN-support flag (always False now)
    int(time.time()),                       # [1] node timebase (unix seconds, big-int)
    node_state,                             # [2] bool — accepting messages right now?
    propagation_per_transfer_limit,         # [3] int — per-transfer cap in KB
    propagation_per_sync_limit,             # [4] int — per-sync incoming cap in KB
    [ceil(stamp_cost), ceil(stamp_cost_flexibility),
     ceil(peering_cost)],                   # [5] list of three ints, rounded up
    metadata,                               # [6] dict — PN_META_* keys, §5.9.5
    [stamp_cost, stamp_cost_flexibility,
     peering_cost],                         # [7] list of three floats — LXMF 1.3+, transitional
]
return msgpack.packb(announce_data)
```

The two cost lists mirror §4.3's [1]/[3] split. Element [7] carries the real, possibly fractional costs, and element [5] carries the same three rounded up, so LXMF ≤ 1.2 nodes, which only read [5], keep working (`LXMF/LXMRouter.py:391` → `ceil_costs    = [ceil(self.propagation_stamp_cost), ceil(self.propagation_stamp_cost_flexibility), ceil(self.peering_cost)]`). Upstream's comment on [7] reads "Transitional fractional-value stamp cost, will disappear after 1.6.2, where they will be in 5 directly". LXMF 1.3.2, released with RNS 1.6.2, still emits both, so expect [5] to become fractional and [7] to disappear in a later release. Since LXMF 1.3.2 the defaults are `PROPAGATION_COST = 22.5`, `PROPAGATION_COST_FLEX = 3.0` and `PEERING_COST = 23.2`, and a node peers only with nodes whose peering cost is at most `MAX_PEERING_COST = 31.5` (`LXMF/LXMRouter.py:63-67` → `PEERING_COST          = 23.2`). Through 1.3.1 they were 16.0, 3.0, 18.0 and 26.0. The rise offsets the dropped workblock expansion (§5.7.2). A configured propagation cost is raised to at least `PROPAGATION_COST_MIN = 13.0`.

Cost sub-fields, read from [7] when present and from [5] otherwise:

| Index | Name | Meaning |
|---|---|---|
| `[7][0]` / `[5][0]` | `stamp_cost` | Target cost of the **propagation stamp** a client appends to a message it submits to this node (§5.8.3 callout; non-expanded since LXMF 1.3.2, legacy 1000 rounds still accepted, per §5.7.2) |
| `[7][1]` / `[5][1]` | `stamp_cost_flexibility` | Tolerance. The node accepts stamps worth at least `max(0, stamp_cost − stamp_cost_flexibility)` (`LXMF/LXMRouter.py:2581` → `min_accepted_cost  = max(0, self.propagation_stamp_cost-self.propagation_stamp_cost_flexibility)`) |
| `[7][2]` / `[5][2]` | `peering_cost` | PoW cost for peering keys per §5.8.4 |

Receivers parse this via `pn_announce_data_is_valid` (`LXMF/LXMF.py:239-277` → `def pn_announce_data_is_valid(data):`). It requires **at least** 7 elements (`len(data) < 7` is rejected) with type-correct positions. Since LXMF 1.3 it accepts float costs in [5], and when there is an eighth element it requires that to be a 3-element list of numbers (`LXMF/LXMF.py:263-264` → `# TODO: Transitional mechanism, remove after 1.6.2`). **Since LXMF 1.3.2 it also requires the metadata dict in [6] to contain `PN_META_IMPL_NAME` (`0xFE`) and `PN_META_VERSION` (`0x00`)** (§5.9.5) (`LXMF/LXMF.py:260-261` → `if not PN_META_IMPL_NAME in data[6]:`). Without them, an LXMF 1.3.2 client or peer does not recognise the node as a propagation node: the announce handler and the peering and outbound-cost paths all gate on this check. Upstream has emitted both keys since LXMF 1.2, so this only affects other implementations and LXMF ≤ 1.1 nodes. Every upstream reader then prefers [7]: `pn_stamp_cost_from_app_data` (`LXMF/LXMF.py:234` → `if len(data) > 7: return data[7][0]`), the PN announce handler (`LXMF/Handlers.py:70-74` → `if len(data) > 7:`), and the client's outbound propagation-cost lookup, which also clamps the result to `0..STAMP_COST_CAP` (`LXMF/LXMRouter.py::get_outbound_propagation_cost` → `target_propagation_cost = max(0, min(target_propagation_cost, RNS.Transport.STAMP_COST_CAP))`). Element [5] is never rounded down, so a reader that ignores [7] over-pays by less than one bit and is never rejected for it. **A client that misparses element [5] as a single integer (rather than a 3-element list) silently fails to compute the right peering / propagation stamp and is rejected** — this is the most common interop break in custom propagation-node implementations. A reader that insists on exactly 7 elements rejects every LXMF 1.3 node.

> **Read [5] as ints *or* floats, and treat [7] as optional.** The same
> forward-compatibility rule as §4.3 applies. Prefer [7] when present, otherwise
> accept each entry of [5] as msgpack `int` or `float`. Upstream's validator
> already accepts floats in [5] (above), so this is upstream's own behaviour,
> not an extension. A reader that integer-casts [5], or requires an eighth
> element, breaks when upstream moves the fractional costs into [5]. Senders
> MUST still emit all 8 elements at the current pin.

Verified by `tools/verify_lxmf_stamp_costs.py`.

#### 5.8.6 Source map

| File | What |
|---|---|
| `LXMF/LXMRouter.py:632-637` → `def enable_propagation(self):` | propagation_destination construction (lazy since LXMF 1.3) and its link cost |
| `LXMF/LXMRouter.py:53-54` → `DELIVERY_LINK_COST    = 3.25` | link-request stamp costs for `lxmf.delivery` / `lxmf.propagation` |
| `LXMF/LXMRouter.py:2545-2558` → `def propagation_resource_advertised(self, resource):` | `from_static_only` gate, bypassed by the Resource app flag |
| `LXMF/LXMRouter.py:76` → `PN_STAMP_THROTTLE     = 300` | default stamp-failure throttle window |
| `LXMF/LXMRouter.py:387-401` → `def get_propagation_node_app_data(self):` | propagation announce app_data shape |
| `LXMF/LXMRouter.py:766-767` → `self.offer_request,` | `/offer` and `/get` handler registration |
| `LXMF/LXMRouter.py:1704-1783` → `def message_get_request(self,` | `message_get_request` handler (client `/get`); `:1745` → `response_messages =`, `:1771` → `response_messages.append(lxmf_data[:-LXStamper.STAMP_SIZE])`, `:1777-1778` → `self.client_propagation_messages_served +=` are the flat-list response and the stamp strip |
| `LXMF/LXMRouter.py:1829-1866` → `def message_get_response(self,` | `message_get_response` — client side; `:1846-1849` → `for lxmf_data in` iterates bodies and rehashes them for the purge round |
| `LXMF/LXMRouter.py:2830-2907` → `def lxmf_propagation(self,` | `lxmf_propagation` — ingest; `LXMF/LXMRouter.py::lxmf_propagation` → `transient_id =` derives `transient_id` pre-stamp, `:2879` → `stamped_data = lxmf_data+stamp_data` appends the stamp for storage |
| `LXMF/LXMRouter.py:2605-2672` → `def offer_request(self,` | `offer_request` handler (peer `/offer`) |
| `LXMF/LXMPeer.py:14-31` → `OFFER_REQUEST_PATH =` | request-path, peer-state and error-response constants |
| `LXMF/LXMPeer.py:269-496` → `def sync(self):` | initiator-side `/offer` flow (`sync` → `offer_response`) |
| `LXMF/LXStamper.py::validate_peering_key` | peering-key PoW validation |
| `LXMF/LXMF.py:239-277` → `def pn_announce_data_is_valid(data):` | `pn_announce_data_is_valid` parser |

### 5.9 LXMF field constants and helper specifiers

The `fields` dict inside an LXMF message (the 4th element of the msgpack array described in §5.3) is keyed by 1-byte integers. Upstream `LXMF/LXMF.py` (verified against LXMF 1.3.2 by `tools/verify_lxmf_fields.py`) defines the following allocations.

#### 5.9.1 Top-level `fields` dict keys

Sender and receiver agree on these keys; each value's structure is field-specific (described below where it matters at byte level).

| Key | Constant | Purpose |
|---|---|---|
| `0x01` | `FIELD_EMBEDDED_LXMS` | A list of further LXMF messages embedded inside this one (used for forwarding / bundling). |
| `0x02` | `FIELD_TELEMETRY` | A single telemetry snapshot (Sideband telemetry — see Sideband for the inner format; LXMF is opaque to the contents). |
| `0x03` | `FIELD_TELEMETRY_STREAM` | A list of telemetry snapshots (history flush). |
| `0x04` | `FIELD_ICON_APPEARANCE` | Sender-supplied avatar / appearance hint. |
| `0x05` | `FIELD_FILE_ATTACHMENTS` | A list of attached files (multiple attachments per message). See §5.9.7 for the wire shape. |
| `0x06` | `FIELD_IMAGE` | Single embedded image — `[extension_string, image_bytes]`. See §5.9.2 for the wire shape. |
| `0x07` | `FIELD_AUDIO` | Single embedded audio clip — `[mode_byte, audio_bytes]`. Mode byte chooses the codec; see §5.9.3. |
| `0x08` | `FIELD_THREAD` | Conversation thread ID (links related messages). |
| `0x09` | `FIELD_COMMANDS` | List of commands the sender is requesting the receiver execute (Sideband node/command protocol). |
| `0x0A` | `FIELD_RESULTS` | List of results for commands previously requested via `FIELD_COMMANDS`. |
| `0x0B` | `FIELD_GROUP` | Group / channel association metadata. |
| `0x0C` | `FIELD_TICKET` | Stamp ticket grant — `[expires_unix_seconds(int), ticket_bytes(16)]`. See §5.7 for the anti-spam protocol. |
| `0x0D` | `FIELD_EVENT` | Event-style payload (alert, state change). |
| `0x0E` | `FIELD_RNR_REFS` | Reticulum Node Registry references. |
| `0x0F` | `FIELD_RENDERER` | Renderer hint for the message `content` body — see §5.9.4 for accepted values. |
| `0x30` | `FIELD_REPLY_TO` | Reply threading — raw 32-byte target `message_id`. See §5.9.9. |
| `0x31` | `FIELD_REPLY_QUOTE` | Optional quoted content (UTF-8) for the reply identified by `FIELD_REPLY_TO`. See §5.9.9. |
| `0x40` | `FIELD_REACTION` | Tap-back reaction — dict `{REACTION_TO, REACTION_CONTENT}`. See §5.9.8. |
| `0x41` | `FIELD_COMMENT` | Marks this message as a comment on another — dict `{COMMENT_FOR}`. See §5.9.10. |
| `0x42` | `FIELD_CONTINUATION` | Marks this message as a continuation of another — dict `{CONTINUATION_OF}`. See §5.9.11. |
| `0xFB` | `FIELD_CUSTOM_TYPE` | App-defined type identifier accompanying `FIELD_CUSTOM_DATA`. |
| `0xFC` | `FIELD_CUSTOM_DATA` | App-defined opaque data — meaning given by `FIELD_CUSTOM_TYPE`. |
| `0xFD` | `FIELD_CUSTOM_META` | App-defined metadata alongside `FIELD_CUSTOM_DATA`. |
| `0xFE` | `FIELD_NON_SPECIFIC` | Development / unstructured payload — not for production. |
| `0xFF` | `FIELD_DEBUG` | Debug payload — not for production. |

> ⚠️ **UNVERIFIED:** the byte-level shape of `FIELD_EMBEDDED_LXMS`, `FIELD_TELEMETRY*`, `FIELD_COMMANDS`, `FIELD_RESULTS`, `FIELD_GROUP`, `FIELD_EVENT`, and `FIELD_RNR_REFS` is not described here because no test vectors have been captured against upstream Sideband emissions for these. The constants are verified (see `tools/verify_lxmf_fields.py`) but the value structures are application-defined and not pinned by LXMF itself. Future PRs should add per-field byte layouts as test vectors arrive. (`FIELD_FILE_ATTACHMENTS` was on this list until 2026-05-18 — its shape is now documented in §5.9.7 from upstream Sideband source.)

#### 5.9.2 `FIELD_IMAGE` (`0x06`) value shape

```
fields[0x06] = [extension_string(bytes-or-str), image_bytes(bytes)]
```

The `extension_string` is the lowercase file extension WITHOUT a leading dot ("jpg", "png", "webp"). The `image_bytes` is the raw image file content. Receivers must tolerate the extension arriving as either msgpack `str` (`0xa0..0xbf` / `0xd9..0xdb`) or msgpack `bin` (`0xc4..0xc6`) — different encoders pick differently. See §9.3 for the `str`-vs-`bin` distinction and §10 for how images larger than a single Reticulum DATA packet are delivered via Resource over a Link.

#### 5.9.3 `FIELD_AUDIO` (`0x07`) value shape

```
fields[0x07] = [mode_byte(int), audio_bytes(bytes)]
```

`mode_byte` is one of the `AM_*` constants defined in `LXMF/LXMF.py` (verified by `tools/verify_lxmf_fields.py`):

| Byte | Constant | Codec | Notes |
|---|---|---|---|
| `0x01` | `AM_CODEC2_450PWB` | Codec2 450 bps pseudo-wideband | |
| `0x02` | `AM_CODEC2_450` | Codec2 450 bps | |
| `0x03` | `AM_CODEC2_700C` | Codec2 700C | |
| `0x04` | `AM_CODEC2_1200` | Codec2 1200 bps | |
| `0x05` | `AM_CODEC2_1300` | Codec2 1300 bps | |
| `0x06` | `AM_CODEC2_1400` | Codec2 1400 bps | |
| `0x07` | `AM_CODEC2_1600` | Codec2 1600 bps | |
| `0x08` | `AM_CODEC2_2400` | Codec2 2400 bps | |
| `0x09` | `AM_CODEC2_3200` | Codec2 3200 bps | |
| `0x10` | `AM_OPUS_OGG` | Opus in OGG container | |
| `0x11` | `AM_OPUS_LBW` | Opus low-bandwidth | |
| `0x12` | `AM_OPUS_MBW` | Opus medium-bandwidth | |
| `0x13` | `AM_OPUS_PTT` | Opus push-to-talk profile | |
| `0x14` | `AM_OPUS_RT_HDX` | Opus realtime half-duplex | |
| `0x15` | `AM_OPUS_RT_FDX` | Opus realtime full-duplex | |
| `0x16` | `AM_OPUS_STANDARD` | Opus standard | |
| `0x17` | `AM_OPUS_HQ` | Opus high-quality | |
| `0x18` | `AM_OPUS_BROADCAST` | Opus broadcast | |
| `0x19` | `AM_OPUS_LOSSLESS` | Opus lossless | |
| `0xFF` | `AM_CUSTOM` | Client-detected — inspect `audio_bytes` to determine the codec |

#### 5.9.4 `FIELD_RENDERER` (`0x0F`) value shape

```
fields[0x0F] = renderer_byte(int)
```

One of the `RENDERER_*` constants:

| Byte | Constant | Rendering |
|---|---|---|
| `0x00` | `RENDERER_PLAIN` | Plain text — no formatting |
| `0x01` | `RENDERER_MICRON` | NomadNet Micron markup (see NomadNet docs) |
| `0x02` | `RENDERER_MARKDOWN` | CommonMark / GitHub-flavored Markdown |
| `0x03` | `RENDERER_BBCODE` | BBCode-style tags |

Implementations should fall back to `RENDERER_PLAIN` for any unknown renderer byte rather than rejecting the message.

#### 5.9.5 Propagation-node metadata keys

Distinct from the top-level `fields` dict, these `PN_META_*` keys index the metadata dict in element [6] of a propagation-node announce (§5.8.5). Receivers store that dict per peer (`LXMF/LXMRouter.py::peer` → `peer.metadata = metadata`). Upstream marked the allocations unstable until the LXMF 1.0.0 release; the table below is checked against the pinned LXMF by `tools/verify_lxmf_fields.py`, but most **value types** remain a soft contract — code defensively.

| Byte | Constant | Purpose |
|---|---|---|
| `0x00` | `PN_META_VERSION` | Implementation version string |
| `0x01` | `PN_META_NAME` | Operator-supplied node name |
| `0x02` | `PN_META_SYNC_STRATUM` | Sync tier in the propagation mesh |
| `0x03` | `PN_META_SYNC_THROTTLE` | Operator-imposed sync throttle |
| `0x04` | `PN_META_AUTH_BAND` | Auth requirement (open / restricted / private) |
| `0x05` | `PN_META_UTIL_PRESSURE` | Utilization back-pressure hint |
| `0xFE` | `PN_META_IMPL_NAME` | Implementation name |
| `0xFF` | `PN_META_CUSTOM` | Operator-defined extensions |

What upstream emits (`LXMF/LXMRouter.py::get_propagation_node_announce_metadata` → `metadata[PN_META_IMPL_NAME] = "lxmd"`):

| Key | Emitted | msgpack type | Value |
|---|---|---|---|
| `0xFE` `PN_META_IMPL_NAME` | always; **required by LXMF ≥ 1.3.2 readers** | **str** | `"lxmd"` |
| `0x00` `PN_META_VERSION` | always; **required by LXMF ≥ 1.3.2 readers** | **str** | the LXMF package version, e.g. `"1.2.1"` |
| `0x01` `PN_META_NAME` | only when the node has a name | **bytes** | UTF-8 node name |

The other keys are allocated but not emitted. Since LXMF 1.3.2, `pn_announce_data_is_valid` rejects an announce whose metadata lacks `0xFE` or `0x00` (§5.8.5), so a non-upstream propagation node must send both. Their values are only displayed (`lxmd` shows them as "Running"), not compared. `0xFE` and `0x00` are new in LXMF 1.2; through LXMF 1.1.1 the dict held at most `0x01`, and an unnamed node announced `{}`. **The value types are mixed within one map**, and readers depend on that: `pn_name_from_app_data` and `LXMPeer.name` call `.decode("utf-8")` on `0x01` (`LXMF/LXMPeer.py::name` → `return self.metadata[PN_META_NAME].decode("utf-8")`). A receiver that decodes every value as bytes, or every value as str, mishandles whichever key it did not expect. Verified by `tools/verify_lxmf_fields.py`.

> ⚠️ **UNVERIFIED:** the value types of the allocated-but-unemitted keys (`0x02`–`0x05`, `0xFF`) are not pinned by any upstream producer. Implementations should preserve unknown keys round-trip rather than dropping them.

#### 5.9.6 Functionality signalling keys

For announce-level capability negotiation:

| Byte | Constant | Meaning |
|---|---|---|
| `0x00` | `SF_COMPRESSION` | Sender supports compressed message bodies (see §10.12) |

#### 5.9.7 `FIELD_FILE_ATTACHMENTS` (`0x05`) value shape

```
fields[0x05] = [ [filename(str-or-bytes), file_bytes(bytes)], ... ]
```

A list of attachments — one LXMF message may carry more than one
file. Each attachment is itself a 2-element list: element `[0]` is the
file name, element `[1]` is the raw file content. As with `FIELD_IMAGE`
(§5.9.2) the file name may arrive as msgpack `str` or `bin` depending
on the encoder — receivers must tolerate both (see §9.3).

The file name is **sender-controlled and untrusted**. Upstream Sideband
strips `../` from it on receive (`sbapp/ui/messages.py`:
`filename = str(attachment[0]).replace("../", "")`); receivers MUST
sanitise it — reject or strip path separators, `..` segments and
control characters — before display or save, and never let it
influence a write path. The extension is likewise untrusted: do not
auto-open or auto-execute an attachment based on its claimed type.

Files larger than a single Reticulum DATA packet are delivered as a
Resource over a Link, identically to large `FIELD_IMAGE` payloads
(§10).

Source: `markqvist/Sideband` `sbapp/sideband/core.py`
(`fields[LXMF.FIELD_FILE_ATTACHMENTS] = [attachment]`, where each
`attachment = [filename, filedata]`) and `sbapp/ui/messages.py`
(receive side indexes `attachment[0]` filename / `attachment[1]`
bytes). Confirmed from upstream source 2026-05-18; a captured wire
test vector would further pin the msgpack `str`-vs-`bin` choice.

#### 5.9.8 `FIELD_REACTION` (`0x40`): tap-back reactions

Official as of LXMF 1.0.0 (2026-05-28): `FIELD_REACTION = 0x40` (`LXMF/LXMF.py:25` → `FIELD_REACTION =`). A reaction is a standalone LXMF message whose `fields[0x40]` is a msgpack dict keyed by 1-byte integers (`LXMF/LXMF.py:109-110` → `REACTION_TO = 0x00`):

```
fields[0x40] = {
  0x00: <raw 32-byte target LXMF message_id>,   # REACTION_TO
  0x01: <reaction content, UTF-8 bytes>,         # REACTION_CONTENT (typically one emoji)
}
```

- `REACTION_TO` (`0x00`) is the canonical LXMF `message_id` (= `message_hash` of §5.5; the same value used as the workblock input for stamps in §5.7) — the **raw 32 bytes** per the §5.5 normative rule, NOT hex-encoded. A decode-re-encode diverges for any non-trivial `fields` map (including reply-carrying messages, §5.9.9) and the reaction misses the relay rewrite-cache for that target.
- `REACTION_CONTENT` (`0x01`) is the reaction content as UTF-8 bytes — typically a single emoji, but not constrained to one; upstream leaves sanitization to the client.
- The reaction carries **no explicit reactor identity** — attribution is the carrying LXMF's own source identity (its `source_hash` / signing identity), not a field inside the dict.
- The carrying LXMF has empty `content` and empty `title`; `fields[0x40]` IS the entire payload.
- Receivers MUST aggregate by (reactor-identity, `REACTION_CONTENT`) with dedup and SHOULD NOT render the reaction-carrying LXMF as a separate bubble.
- **Bytes/str tolerance.** msgpack values may arrive as `str` or `bin` depending on encoder. Receivers MUST accept both — same precedent as §5.6 for the LXMF signature.
- **Inner-map decode tolerance.** The `fields[0x40]` value is a msgpack map. Strongly-typed decoders may surface it as an integer-keyed or `Any`-keyed map (`Map<Long, Any>` / `Map<Any?, Any?>`, `map[any]any`, etc.), depending on the runtime msgpack library and the key types seen on the wire. Receivers MUST tolerate this via a runtime cast that does not depend on the outer map's static key type. A silent type-assertion failure produces a no-log no-error drop indistinguishable on the receive side from "the message never arrived."
- **Relay routing.** If the target message arrived over a Link whose validated §6.7.6 LINKIDENTIFY peer differs from the LXMF body's `source_hash`, the reaction-carrying LXMF MUST egress to the link peer's destination hash, not `source_hash`; otherwise the reaction bypasses the relay's fanout and is delivered direct to the original sender instead of the relay group.

#### 5.9.9 `FIELD_REPLY_TO` (`0x30`) + optional `FIELD_REPLY_QUOTE` (`0x31`): reply-to threading

> ✅ **Official as of LXMF 1.0.0** (2026-05-28): `FIELD_REPLY_TO = 0x30` (`LXMF/LXMF.py:23` → `FIELD_REPLY_TO =`) and `FIELD_REPLY_QUOTE = 0x31` (`:24` → `FIELD_REPLY_QUOTE`).

```
fields[0x30] = <raw 32-byte LXMF message_id (NOT hex-encoded)>
fields[0x31] = <UTF-8 quoted content>     # optional
```

- `fields[0x30]` IS the canonical LXMF `message_id` from §5.7 — the raw 32 bytes on the wire, not a hex-encoded string. The `message_id` MUST be computed over raw wire payload bytes per §5.5; a decode-re-encode diverges for reply messages (their `fields` map is non-trivial) and breaks any relay rewrite-cache keyed on the value.
- `fields[0x31]` (optional) carries the quoted text for offline-receiver fallback so the recipient can render a quote preview even when the original message hasn't arrived locally. Useful on intermittent links; SHOULD be omitted when the sender doesn't want to pay the airtime.
- The raw-bytes branches (`fields[0x30]`, `fields[0x31]`) are not maps, but receivers MUST still tolerate both `bytes` and `str` carriers per §5.6 in case an encoder ships the hash hex-encoded by mistake.
- **Relay routing.** Same as §5.9.8 — if the target message arrived over a Link whose §6.7.6 LINKIDENTIFY peer differs from `source_hash`, the reply-carrying LXMF MUST egress to the link peer's destination hash.

#### 5.9.10 `FIELD_COMMENT` (`0x41`): message-as-comment

Official as of LXMF 1.0.0 (`FIELD_COMMENT = 0x41`, `LXMF/LXMF.py:26` → `FIELD_COMMENT = 0x41`). Marks the carrying message as a comment on another message. The comment text itself is carried as the normal LXM `content`, so a client that doesn't support comments simply renders it as an ordinary message (upstream rationale, `LXMF/LXMF.py:112-117` → `# Clients choose how to handle messages intended`).

```
fields[0x41] = {
  0x00: <raw 32-byte target LXMF message_id>,   # COMMENT_FOR
}
```

- `COMMENT_FOR` (`0x00`, `LXMF/LXMF.py:118` → `COMMENT_FOR = 0x00`) is the canonical LXMF `message_id` of the commented-on message — raw 32 bytes per §5.5, NOT hex-encoded.
- The same inner-map decode tolerance and `bytes`/`str` carrier tolerance described in §5.9.8 apply.

#### 5.9.11 `FIELD_CONTINUATION` (`0x42`): message-as-continuation

Official as of LXMF 1.0.0 (`FIELD_CONTINUATION = 0x42`, `LXMF/LXMF.py:27` → `FIELD_CONTINUATION =`). Marks the carrying message as a continuation of an earlier message. As with comments, the continuation text is carried as the normal LXM `content`, so unsupporting clients render it as an ordinary message (upstream rationale, `LXMF/LXMF.py:120-125` → `# Clients choose how to handle messages that`).

```
fields[0x42] = {
  0x00: <raw 32-byte target LXMF message_id>,   # CONTINUATION_OF
}
```

- `CONTINUATION_OF` (`0x00`, `LXMF/LXMF.py:126` → `CONTINUATION_OF =`) is the canonical LXMF `message_id` of the continued message — raw 32 bytes per §5.5, NOT hex-encoded.
- The same inner-map decode tolerance and `bytes`/`str` carrier tolerance described in §5.9.8 apply.

### 5.10 Source

`LXMF/LXMessage.py` for pack/unpack; `LXMF/LXMF.py` for the app_data extraction helpers and the field/audio/renderer constants enumerated in §5.9; `RNS/Stamps.py` for the stamp primitives (since RNS 1.6) and `LXMF/LXStamper.py` for LXMF's stamp parameters and propagation/peering validation; `LXMF/LXMRouter.py` for receive-side stamp/ticket dispatch and propagation handlers; `LXMF/LXMPeer.py` for the propagation peer-to-peer state machine.

---

## 6. Reticulum Link protocol

A Link is an ephemeral encrypted channel between two destinations, established via a 2-packet handshake (LINKREQUEST → LRPROOF) and used afterward for full-duplex DATA.

### 6.1 LINKREQUEST (initiator → responder)

A regular packet with `packet_type = LINKREQUEST (2)`, `dest_type = SINGLE`, addressed to the responder's destination hash. Body:

```
initiator_X25519_pub(32) || initiator_Ed25519_pub(32) || [signalling(3)]
```

Both initiator-side keys are **fresh ephemeral keys** (not the initiator's long-term identity). The optional 3-byte signalling field encodes a packed 21-bit MTU and 3-bit link mode — see §6.6 for the bit layout and the negotiation rules. Receivers detect its presence by body length: `len(data) == 64` means no signalling, `len(data) == 67` means signalling present.

#### 6.1.1 Link-request stamps (RNS ≥ 1.6)

The layout above does not change, but since RNS 1.6 the initiator's ephemeral X25519 key can itself be a proof-of-work stamp, called a *stamped key*. No extra bytes are sent. The key is chosen so that

```
SHA-256(dest_hash(16) || initiator_Ed25519_pub(32) || initiator_X25519_pub(32))  <=  target(lr_cost)
```

where `target` is the fractional-cost target of §5.7.2. The Ed25519 key is generated first and fixes the material (`RNS/Link.py:367` → `self.stamp_material = self.destination.hash + self.sig_pub_bytes`). X25519 keypairs are then drawn until one meets the cost (`:372` → `stamped_key, v = generate_stamped_key(material=self.stamp_material, stamp_cost=self.stamp_cost)`).

- **Initiator.** It stamps at the cost the destination announced in its §4.7 trailer (`RNS/Link.py:319` → `self.stamp_cost = RNS.Identity.recall_link_cost(self.destination.hash)`). With no announced cost it stamps at `LR_COST = 12.5` when `ALWAYS_STAMP_LRS` is set (`:320` → `if self.stamp_cost == None and RNS.Transport.ALWAYS_STAMP_LRS: self.stamp_cost = RNS.Transport.LR_COST`). That is the default since RNS 1.6.2 (`RNS/Transport.py:197` → `ALWAYS_STAMP_LRS            = True`), so a 1.6.2 initiator stamps every LINKREQUEST. Through 1.6.1 it was off. A stamped LINKREQUEST is built on a background thread and sent once the key is found. Generation is given `LINK_STAMP_TIMEOUT = 15` s. On failure or timeout the link closes locally with `teardown_reason = STAMP_FAILURE` (§6.7.4) and nothing is sent.
- **Responder.** `Link.validate_request` always measures the key's value and records it on `link.stamp_cost`. It refuses the request (no LRPROOF) when `LR_STAMPS_ENFORCED` is set and the key misses the destination's own `get_link_cost()` (`RNS/Link.py:198` → `if RNS.Transport.LR_STAMPS_ENFORCED and not stamp_valid(peer_pub_bytes, owner.get_link_cost(), stamp_material)`). Since RNS 1.6.2 enforcement is on by default (`RNS/Transport.py:193` → `LR_STAMPS_ENFORCED          = True`). As with announces (§4.7), `[stamps] enforce_stamps = no` does not turn it off. Through 1.6.1 it was off unless `enforce_stamps = yes`. The required cost comes from `Destination.set_link_cost`, capped at `LINK_COST_CAP = 40`. A destination that never set one **still requires `LR_COST = 12.5`**, because `get_link_cost()` falls back to it (`RNS/Destination.py:433-434` → `if cost == None: cost = RNS.Transport.LR_COST`).

For a clean-room initiator: **an RNS 1.6.2 responder refuses an unstamped LINKREQUEST**, i.e. any freshly generated X25519 key that happens to miss cost 12.5. The request is silently ignored, and the initiator sees an ordinary establishment timeout. This applies to every destination, including ones that announce no link cost. Stamp at the announced `lr_cost`, or at 12.5 when there is none. Responders through RNS 1.6.1 accept unstamped requests unless configured to enforce. Verified by `tools/verify_link_request_stamp.py`.

### 6.2 LRPROOF (responder → initiator)

A `packet_type = PROOF (3)` with `context = 0xff`, addressed to the link itself — i.e. `dest_hash` in the packet header is the 16-byte `link_id` (`RNS/Packet.py::pack` → `if self.context == Packet.LRPROOF:`: when context is `LRPROOF`, `header += destination.link_id` and the body is appended unencrypted).

Body (`proof_data` at `RNS/Link.py:482` → `proof_data = signature+self.pub_bytes+signalling_bytes`):

```
signature(64) || responder_X25519_pub(32) || [signalling(3)]
```

Only the responder's X25519 is fresh-ephemeral; the responder signs with its **long-term** Ed25519 private key (asymmetric with the initiator). The responder's long-term Ed25519 public key is **not** sent on the wire — both sides already know it from the responder's prior announce, and it is included implicitly in the signature input. Signature input (`RNS/Link.py::prove` → `signed_data =` for the signer, `RNS/Link.py::validate_proof` → `signed_data =` for the validator):

```
signed_data = link_id || responder_X25519_pub || responder_long_term_Ed25519_pub || [signalling]
```

The full wire packet is therefore: `flags(1) || hops(1) || link_id(16) || context=0xff(1) || signature(64) || responder_X25519_pub(32) || [signalling(3)]`.

The signalling slot, when present, carries the responder's `confirmed_mtu` and the link mode in a 24-bit packed integer — see §6.6. Receivers detect its presence by length: body 96 vs 99 bytes. **Critical for interop:** the signalling bytes (when present) MUST be included in `signed_data` exactly where shown above; an implementation that signs without them on a peer that emits them — or vice versa — fails signature validation and the link never establishes. This is the most common cause of link-handshake failures with mixed-version peers.

### 6.3 link_id derivation

```
link_id = SHA256(hashable_part_of_LINKREQUEST_packet)[:16]
```

`hashable_part` is built by `Packet.get_hashable_part` (`RNS/Packet.py:371-376` → `def get_hashable_part(self):`):

```
hashable_part = byte(flags & 0x0F) || raw[N:]
   where N = 2  for HEADER_1   (strip flags + hops)
         N = 18 for HEADER_2   (strip flags + hops + transport_id)
```

The "hashable part" deliberately strips `header_type`, `context_flag`, `transport_type` (top 4 bits of flags — modifiable by transit relays), the `hops` byte (modified by every relay), and (for HEADER_2) the `transport_id` (added by the originator and re-written by each relay). What remains in both cases is the low nibble of flags + dest_hash + context + body, so the resulting `link_id` is the same whether the LINKREQUEST is hashed at the initiator (HEADER_1) or at the responder after one or more transport relays (HEADER_2). Both sides agree on the 16-byte ID.

For LINKREQUEST packets specifically, the trailing signalling bytes (if present, indicated by `len(packet.data) > Link.ECPUBSIZE` in `link_id_from_lr_packet` at `RNS/Link.py:447-453` → `def link_id_from_lr_packet(packet):`) are stripped from the END of `hashable_part` before hashing, so the link_id is invariant under MTU-discovery signalling.

### 6.4 Session keys and link activation

After the LINKREQUEST/LRPROOF exchange completes, both peers must (a) derive matching link session keys, (b) drive the link state machine to `ACTIVE`, and (c) settle on the wire conventions for all subsequent traffic on the link. The three subsections below cover each step. Skipping any of them silently breaks interop in distinct ways: §6.4.1 wrong → no peer can decrypt anything; §6.4.2 omitted → the responder never reaches `ACTIVE` and silently drops all link DATA; §6.4.3 wrong on multi-hop → packets are dropped at the destination's transport filter.

#### 6.4.1 Session key derivation

Both sides compute:

```
shared       = X25519(my_ephemeral_priv, peer_ephemeral_pub)
session_key  = HKDF(shared, salt = link_id, info = "", L = 64)
signing_key  = session_key[0..32]
encrypt_key  = session_key[32..64]
```

Subsequent DATA packets on the link use the Link-derived-key Token format (section 3.1, no ephemeral_pub prefix).

#### 6.4.2 LRRTT — initiator's link-activation packet

After validating the responder's LRPROOF and deriving session keys, the initiator MUST send a Link Round-Trip Time packet to the responder before transmitting any application DATA. The wire form is:

| Field | Value |
|---|---|
| `header_type` | `HEADER_1` |
| `packet_type` | `DATA (0x00)` |
| `destination_type` | `LINK (0x03)` |
| `dest_hash` | `link_id` |
| `context` | `LRRTT (0xFE)` |
| body (plaintext) | `umsgpack.packb(rtt_seconds)` — a single msgpack float64 (9 bytes) carrying the initiator's measured RTT in seconds (LRREQ-send to LRPROOF-receive) |
| body (wire) | the plaintext above, encrypted with the link's session keys per §3.1 (link form Token, no `eph_pub` prefix) |

Source: `RNS/Link.py:547-549` → `rtt_data = umsgpack.packb(self.rtt)` constructs and sends the packet immediately after LRPROOF validation:

```python
rtt_data   = umsgpack.packb(self.rtt)
rtt_packet = RNS.Packet(self, rtt_data, context=RNS.Packet.LRRTT)
rtt_packet.send()
```

The responder uses receipt of LRRTT as the trigger to transition its link state from `HANDSHAKE` to `ACTIVE` (`RNS/Link.py:628-650` → `def rtt_packet(self,`). The initiator transitions independently upon LRPROOF validation (`Link.py::validate_proof` → `self.status = Link.ACTIVE`); the responder MUST NOT transition before LRRTT arrives. The responder routes context `LRRTT` to `Link.rtt_packet()` from its main `receive()` dispatch at `RNS/Link.py:1144-1147` → `elif packet.context == RNS.Packet.LRRTT:`.

`Link.rtt_packet()` is also the only path on the responder side that fires the `link_established` callback (`Link.py:645` → `if self.owner.callbacks.link_established`). Without that callback, application layers cannot install link-state policies that depend on `ACTIVE` — most importantly, LXMF's `LXMRouter.delivery_link_established` (`LXMF/LXMRouter.py:2296-2302` → `def delivery_link_established(self,`) only calls `link.set_resource_strategy(ACCEPT_APP)` from this callback. Until that strategy is installed, the responder's `Link.receive()` hits the silent-drop branch `elif self.resource_strategy == Link.ACCEPT_NONE: pass` (`RNS/Link.py:1187` → `elif self.resource_strategy == Link.ACCEPT_NONE:`) on every inbound `RESOURCE_ADV`, and any oversize LXMF delivered as a Resource is discarded with no log line at default levels. This is silent, end-to-end, default-config message loss for an initiator that completes LRPROOF and immediately sends RESOURCE_ADV without first sending LRRTT.

The exact RTT value reported is non-load-bearing: the responder takes `max(its_own_measurement, initiator_reported)` (`Link.py:634` → `self.rtt = max(measured_rtt,`). Implementations that don't have an accurate RTT measurement at this point may report a coarse estimate or zero — the responder's measurement carries forward when the initiator reports a smaller value. The value is, however, included in the encrypted body and so is integrity-bound to the link session keys; a peer that fails to encrypt this body with the correct link keys will fail decrypt and `rtt_packet` returns without transitioning to `ACTIVE`.

#### 6.4.3 Header type for post-handshake DATA and Resource

All packets sent on an active Link — link DATA (`packet_type=DATA`, `context=NONE`), Resource control packets (`context` ∈ {`RESOURCE_ADV (0x02)`, `RESOURCE_REQ (0x03)`, `RESOURCE_HMU (0x04)`, `RESOURCE_ICL (0x06)`, `RESOURCE_RCL (0x07)`}), Resource part packets (`context=RESOURCE (0x01)`), and link control packets (`KEEPALIVE`, `LRRTT`, `LINKCLOSE`, `LINKIDENTIFY`, `REQUEST`, `RESPONSE`, `CHANNEL`) — MUST be emitted with `header_type=HEADER_1` and no `transport_id`, regardless of whether the responder is reachable directly or through one or more transit relays.

This is asymmetric to the LINKREQUEST that established the link. LINKREQUEST is destination-hash-routed via `path_table` and therefore eligible for `HEADER_2` with `transport_id` set to the next-hop relay; the relay's path_table-forwarding branch strips `transport_id` (HEADER_2 → HEADER_1) at the last hop (`RNS/Transport.py::_inbound` → `if packet.transport_id != None and`):

```python
if remaining_hops > 1:
    # Just increase hop count and transmit (HEADER_2 preserved)
elif remaining_hops == 1:
    # Strip transport headers and transmit
    new_flags = (RNS.Packet.HEADER_1) << 6 | (Transport.BROADCAST) << 4 | (packet.flags & 0b00001111)
    new_raw  = struct.pack("!B", new_flags)
    new_raw += struct.pack("!B", packet.hops)
    new_raw += packet.raw[(RNS.Identity.TRUNCATED_HASHLENGTH//8)+2:]
```

Once the link exists, post-handshake traffic addressed to `link_id` is routed via `link_table`, not `path_table`. The link_table forwarding branch (`RNS/Transport.py:2502-2544` → `if packet.packet_type != RNS.Packet.ANNOUNCE and packet.packet_type`) does NOT touch the header — it bumps `hops` and forwards the bytes verbatim:

```python
new_raw = packet.raw[0:1]
new_raw += struct.pack("!B", packet.hops)
new_raw += packet.raw[2:]
Transport.transmit(outbound_interface, new_raw)
```

A HEADER_2 link DATA packet would therefore arrive at the destination with `transport_id` intact, where the receiver's `Transport.packet_filter` (`RNS/Transport.py::packet_filter` → `if packet.transport_id != None`) drops it as "for another transport instance" because the embedded `transport_id` is the relay's identity, not the receiver's:

```python
if packet.transport_id != None and packet.packet_type != RNS.Packet.ANNOUNCE:
    if packet.transport_id != Transport.identity.hash:
        RNS.log("Ignored packet ... in transport for other transport instance", RNS.LOG_EXTREME)
        return False
```

The drop fires only at `LOG_EXTREME` (level 7) and is invisible at the default `LOG_NOTICE` (level 3); see §9.9.

Upstream RNS does not trip this in practice because its own constructors use `Packet`'s defaults (`HEADER_1`, `transport_id=None`) regardless of multi-hop. The relevant ones, all in `RNS/Resource.py` and `RNS/Link.py`, take the form `RNS.Packet(self.link, body, context=...)` (e.g. `Resource.py::__watchdog_job` → `self.advertisement_packet =` for `RESOURCE_ADV`); see `Packet.__init__` at `RNS/Packet.py:123-125` → `def __init__(self, destination,` for the default values. Upstream-to-upstream interop therefore never exercises this path. A clean-room implementation that copies the LINKREQUEST multi-hop pattern verbatim — setting `transport_id` on every link-bound packet — silently fails on any link with one or more transit relays in the path. The unit tests for that implementation pass (both sides agree on the same wire mistake) but localhost-rnsd interop with a real upstream destination drops every Resource part.

The asymmetry summarized: the same Link is set up via a `HEADER_2`-eligible LINKREQUEST, but uses `HEADER_1` for everything else once established.

### 6.5 Packet receipts (regular `PROOF` packets)

A `PROOF`-type packet (`packet_type = 3`, `context = NONE (0x00)`) is the receipt that closes the loop on every CTX_NONE DATA packet — both opportunistic DATA addressed to a SINGLE destination and DATA flowing on an active Link. Without it, the sender's `PacketReceipt` never resolves, its retransmit queue fires repeatedly, and on a Link the KEEPALIVE budget is exhausted and the link torn down.

This section specifies the regular PROOF body. Two related proof formats are documented elsewhere and are NOT compatible with this format:

- **`LRPROOF (context = 0xFF)`** is the link-establishment proof (§6.2). Different body, different signature input.
- **`RESOURCE_PRF (context = 0x05)`** is the proof for a completed Resource transfer (§10.8). Different body (`resource_hash || full_proof`), no signature.

#### 6.5.1 Two body formats: explicit vs implicit

Regular PROOFs come in two wire forms (`RNS/Packet.py:421-422` → `EXPL_LENGTH = RNS.Identity.HASHLENGTH//8+RNS.Identity.SIGLENGTH//8`):

```
EXPL_LENGTH = HASHLENGTH//8 + SIGLENGTH//8 = 32 + 64 = 96 bytes
IMPL_LENGTH = SIGLENGTH//8                 =      64 = 64 bytes

explicit body  =  packet_hash(32) || signature(64)
implicit body  =                     signature(64)
```

Where:

- `packet_hash = Identity.full_hash(original_packet.get_hashable_part())` — the full SHA-256 (32 bytes, **not** truncated to 16) of the prove-target packet's hashable part. `get_hashable_part` is the same recipe used for `link_id` derivation in §6.3, so the proof binds to the version of the packet that survived any HEADER_1↔HEADER_2 conversion in transit (the high nibble of flags, hops byte, and any HEADER_2 transport_id are stripped before hashing).
- `signature` is the destination's (or link's) Ed25519 signature **over `packet_hash`**, NOT over the proof body itself. The signing key is the destination's long-term Ed25519 private key for an opportunistic DATA proof, or **the link's Ed25519 signing key** (`Link.sig_prv`, `RNS/Link.py:312` → `self.sig_prv = self.owner.identity.sig_prv` / `:325` → `self.sig_prv = Ed25519PrivateKey.generate()` in RNS 1.6.2, or `:364` → `self.sig_prv        = Ed25519PrivateKey.generate()` when the request is stamped, §6.1.1) for a Link DATA proof — the owner identity's long-term key on the responder side, the link's ephemeral Ed25519 keypair on the initiator side. (The HKDF-derived `signing_key` from §6.4.1 is a separate **symmetric HMAC key** for the link Token form §3.1 — it cannot produce an Ed25519 signature and is not used here.)

The two forms are distinguished **purely by length** at the receiver. `PacketReceipt.validate_proof` (`RNS/Packet.py:503-547` → `def validate_proof(self, proof,`) dispatches on `len(proof) == 96` (explicit) vs `len(proof) == 64` (implicit); lengths matching neither are rejected outright. There is no flag bit or context byte that signals which form is being used — wire length is the only signal.

#### 6.5.2 Choosing which form to emit

Sender side, two distinct policies:

**Opportunistic DATA addressed to a SINGLE destination** — `RNS.Identity.prove(packet, destination)` at `RNS/Identity.py:1325-1336` → `def prove(self, packet,`:

```python
def prove(self, packet, destination=None):
    signature = self.sign(packet.packet_hash)
    if RNS.Reticulum.should_use_implicit_proof():
        proof_data = signature                                  # 64 bytes
    else:
        proof_data = packet.packet_hash + signature             # 96 bytes
    proof = RNS.Packet(destination_or_proof_dest, proof_data,
                       RNS.Packet.PROOF, attached_interface=...)
    proof.send()
```

The default upstream value is `Reticulum.__use_implicit_proof = True` (`RNS/Reticulum.py::__init__` → `Reticulum.__use_implicit_proof`), so **upstream emits the 64-byte implicit form by default**. The 96-byte explicit form is only emitted when the operator's `[reticulum]` config sets `use_implicit_proof = No`. A clean-room implementation that hardcodes either single form will fail to interop with peers running the other one — receiver-side validators handle both, but a hardcoded sender writing the wrong length to the wire is not negotiable.

**DATA on an active Link** — `RNS.Link.prove_packet(packet)` at `RNS/Link.py:489-500` → `def prove_packet(self,`:

```python
def prove_packet(self, packet):
    signature = self.sign(packet.packet_hash)
    proof_data = packet.packet_hash + signature                 # 96 bytes — always
    proof = RNS.Packet(self, proof_data, RNS.Packet.PROOF)
    proof.send()
```

with the upstream comment `# TODO: Hardcoded as explicit proof for now`. Link DATA proofs are **always** the 96-byte explicit form in RNS 1.6.2 regardless of the `use_implicit_proof` setting, and the matching `validate_link_proof` at `RNS/Packet.py:457-501` → `def validate_link_proof(self,` has the implicit-form branch commented out with the same note. Today, Link DATA proofs are explicit-only on both ends; an implementation may match this behavior with a single hardcoded length on the link path, but should be ready to revisit if upstream re-enables the implicit branch (no fixed timeline).

#### 6.5.3 Where the proof packet is addressed

The dest_hash position in the proof packet's outer header depends on which side of which transport the proven packet was on:

- **Opportunistic DATA proof:** `dest_hash = packet_hash[:16]` (the 16-byte truncation of the full SHA-256 of the proved packet's hashable part, used as a synthetic `ProofDestination` — `RNS/Packet.py:399-413` → `class ProofDestination:`). The proof rides through `Transport.outbound` (a thin wrapper over `Transport._outbound` since RNS 1.5.0) and follows the reverse path home via the receiver's `reverse_table`.
- **Link DATA proof:** `dest_hash = link.link_id` (the 16-byte link id, just like all other Link traffic; `RNS/Packet.py::pack` → `if self.context == Packet.LRPROOF:` notes this position is filled by `destination.link_id` whenever the destination object is a Link). The proof rides on the link itself.

#### 6.5.4 Wire summary

```
explicit form (96 bytes total body):
[ 1B flags ][ 1B hops ][ 16B dest_hash || link_id ][ 1B context=0x00 ]
[ 32B SHA256(get_hashable_part(original_packet)) ]
[ 64B Ed25519_signature(SHA256(get_hashable_part(original_packet))) ]

implicit form (64 bytes total body):
[ 1B flags ][ 1B hops ][ 16B dest_hash || link_id ][ 1B context=0x00 ]
[ 64B Ed25519_signature(SHA256(get_hashable_part(original_packet))) ]
```

Note `context = 0x00 (NONE)` in both cases — the proof-ness is conveyed by `packet_type = PROOF (3)` in the flag byte, not by a context. This is in contrast to LRPROOF (which uses `context = 0xFF`) and RESOURCE_PRF (which uses `context = 0x05`). The `LINKPROOF (0xFD)` context constant defined at `RNS/Packet.py:90` → `LINKPROOF = 0xFD` is reserved but not actually used by either prove path in RNS 1.6.2.

#### 6.5.5 Receiver tolerance

A new implementation's PROOF validator MUST accept both 64- and 96-byte bodies for opportunistic DATA proofs (per `validate_proof`'s length-dispatch above) so it interops with peers running either policy. Hardcoding only one form at the validator silently fails on traffic from a peer with the opposite setting. Length-dispatch is also the only place the validator ever distinguishes the two — there is no "I want explicit" hint a sender can express.

A receiver that gets a PROOF whose length matches neither form treats it as malformed and returns `False` from `validate_proof`; no NACK is sent to the originator.

#### 6.5.6 Why this matters for Link interop

After processing each `NONE` DATA packet on an active link, the receiver MUST emit the explicit-form PROOF described above. Without it, the sender's retransmit queue fires and the same packet arrives repeatedly, eventually exceeding the link's KEEPALIVE budget and tearing down the link. This is `Packet.prove_packet` upstream — non-optional for any client that wants to receive content over a Link without spamming the sender.

### 6.6 MTU and mode signalling (3-byte trailer on LINKREQUEST and LRPROOF)

The optional 3-byte `signalling` slot referenced in §6.1 and §6.2 carries two negotiated parameters in a single 24-bit big-endian packed integer: the link MTU (21 bits) and the link mode (3 bits, top of the high byte). When present, the signalling bytes are also included in the LRPROOF's signed_data, so the responder's signature commits to the negotiated values and a peer flipping a bit in transit invalidates the proof.

#### 6.6.1 Wire layout

3 bytes total, big-endian. Byte 0 is split: top 3 bits are `mode`, low 5 bits are the most-significant 5 bits of the 21-bit `mtu`. Bytes 1 and 2 are the remaining 16 bits of `mtu`:

```
byte 0 :  M M M m m m m m       — top 3 bits = mode (0..7), low 5 bits = mtu[20..16]
byte 1 :  m m m m m m m m       — mtu[15..8]
byte 2 :  m m m m m m m m       — mtu[7..0]
```

Encoded by `RNS/Link.py:152-155` → `def signalling_bytes(mtu,`:

```python
@staticmethod
def signalling_bytes(mtu, mode):
    if not mode in Link.ENABLED_MODES:
        raise TypeError(f"Requested link mode {Link.MODE_DESCRIPTIONS[mode]} not enabled")
    signalling_value = (mtu & Link.MTU_BYTEMASK) + (((mode << 5) & Link.MODE_BYTEMASK) << 16)
    return struct.pack(">I", signalling_value)[1:]    # big-endian uint32, drop top byte
```

with `MTU_BYTEMASK = 0x1FFFFF` (21 bits) and `MODE_BYTEMASK = 0xE0` (top 3 bits of a byte).

Decoded mode and mtu (from `mode_from_lr_packet` line 171-176, `mtu_from_lr_packet` line 153-157):

```python
mode = (signalling[0] & 0xE0) >> 5
mtu  = ((signalling[0] << 16) + (signalling[1] << 8) + signalling[2]) & 0x1FFFFF
```

The mtu decode trick: the full 24-bit value of all three bytes is masked with the 21-bit `MTU_BYTEMASK`, which strips the top 3 bits (i.e. the mode bits) without any explicit byte 0 masking step. Implementations that use `(signalling[0] & 0x1F) << 16 | …` instead get the same answer.

#### 6.6.2 Mode field

3-bit value (0..7) at the top of byte 0. Defined values, with `RNS/Link.py:127-139` → `MODE_AES128_CBC =`:

| Mode | Name | Status in RNS 1.6.2 | Derived key length |
|---|---|---|---|
| `0x00` | `MODE_AES128_CBC` | Defined, NOT enabled (sender-side will raise `TypeError`) | 32 bytes |
| `0x01` | `MODE_AES256_CBC` | Default; the only enabled mode (`ENABLED_MODES = [0x01]`) | 64 bytes |
| `0x02` | `MODE_AES256_GCM` | Reserved, not enabled | — |
| `0x03` | `MODE_OTP_RESERVED` | Reserved, not enabled | — |
| `0x04`–`0x07` | `MODE_PQ_RESERVED_*` | Reserved for the post-quantum migration; not enabled | — |

The `derived_key_length` at `RNS/Link.py:464-465` → `if self.mode == Link.MODE_AES128_CBC:` is what the HKDF in §6.4 produces, split as `signing_key(32) || encrypt_key(32)` for the AES-256 path or `signing_key(16) || encrypt_key(16)` for the AES-128 path.

A receiver MUST tolerate seeing any 3-bit value in the mode field on inbound traffic — `mode_from_lr_packet` returns the raw integer without validating it against `ENABLED_MODES`. The mode is enforced at handshake time (`Link.handshake` at line 353-368): unknown / disabled modes raise `TypeError` and the link transitions to `CLOSED` rather than `ACTIVE`. Senders MUST NOT emit any mode value not in `ENABLED_MODES` — `signalling_bytes()` raises if you try.

A clean-room implementation today can safely hardcode mode = `0x01` on emit. On receive, it should accept `0x01` and reject the rest as "mode not supported by this implementation" rather than silently treating them as the default — a future RNS version that flips the default to `0x04` (one of the PQ slots) would render a hardcoded-default decoder ambiguous about whether the wire bytes mean "AES_256_CBC" or "the new default".

#### 6.6.3 MTU field

21-bit unsigned integer in the low 21 bits of the 24-bit signalling value. Max representable: `0x1FFFFF = 2,097,151` bytes. Real Reticulum `HW_MTU` values are radically smaller (LoRa: 508; TCP: typical HW MTU ~64 KiB; AutoInterface: matches its bearer). The 21-bit width is forward-looking: it leaves room for future high-bandwidth interfaces without a wire-format change.

When the initiator emits a LINKREQUEST with signalling, the encoded `mtu` is the next-hop interface's `HW_MTU` (`RNS/Link.py::Link.__initiate` → `if RNS.Reticulum.link_mtu_discovery() and nh_hw_mtu:`; through RNS 1.5.7 this was in `Link.__init__`, and since 1.6 it runs on a background thread for a stamped request, §6.1.1):

```python
nh_hw_mtu = RNS.Transport.next_hop_interface_hw_mtu(destination.hash)
if RNS.Reticulum.link_mtu_discovery() and nh_hw_mtu:
    signalling_bytes = Link.signalling_bytes(nh_hw_mtu, self.mode)
else:
    signalling_bytes = Link.signalling_bytes(RNS.Reticulum.MTU, self.mode)
```

When the responder emits an LRPROOF with signalling, the encoded `mtu` is simply the value that arrived in the LINKREQUEST (`link.mtu = Link.mtu_from_lr_packet(packet) or RNS.Reticulum.MTU` in `validate_request`, then `RNS/Link.py:477-482` → `def prove(self):`). `Link` itself applies no clamp, but the value has already been clamped by the time it gets there, in two places. Each transit relay rewrites the LINKREQUEST's signalling bytes before forwarding it (`RNS/Transport.py:2437-2465` → `if packet.packet_type == RNS.Packet.LINKREQUEST:`). For a LINKREQUEST that carries signalling:

```python
path_mtu = Link.mtu_from_lr_packet(packet)              # value in the request
ph_mtu   = packet.receiving_interface.HW_MTU            # previous hop (interface it came in on)
nh_mtu   = outbound_interface.HW_MTU                    # next hop (interface it goes out on)
if outbound_interface.HW_MTU == None:
    strip the 3 signalling bytes                        # forwarded as a 64-byte request
elif not outbound_interface.AUTOCONFIGURE_MTU and not outbound_interface.FIXED_MTU:
    strip the 3 signalling bytes
elif nh_mtu < path_mtu or (ph_mtu and ph_mtu < path_mtu):
    path_mtu = min(nh_mtu, ph_mtu)
    replace the signalling bytes with Link.signalling_bytes(path_mtu, mode)
```

A LINKREQUEST without signalling is forwarded unchanged. If the clamp fires with `ph_mtu` unset (`None`), `min()` raises and upstream drops the request as a protocol violation ("Undecodable path MTU signalling bytes"); a relay whose receiving interface has `HW_MTU` set never hits this. The strip cases are §6.6.6's 64-byte form. Verified by `tools/verify_transport_paths.py`.

The second place is the responder's own Transport. Before it hands a LINKREQUEST to a **local** destination, it clamps the signalling to what the *receiving* interface supports (`RNS/Transport.py:2939-2968` → `# Handling for link requests to local destinations`):

```python
if receiving_interface.AUTOCONFIGURE_MTU or receiving_interface.FIXED_MTU:
    nh_mtu = receiving_interface.HW_MTU
else:
    nh_mtu = Reticulum.MTU                              # 500
if path_mtu and nh_mtu < path_mtu:
    replace the signalling bytes with Link.signalling_bytes(nh_mtu, mode)
```

So even a direct, 0-hop request for a large MTU is answered with 500 when it arrives on an interface without MTU autoconfiguration, whatever that interface's `HW_MTU`. A responder that skips this step confirms an MTU its own interface may not carry. The same code strips the signalling when `HW_MTU` is `None`, but in RNS 1.6.2 no packet gets that far: the frame-size check on ingress cannot compare against `None`, so an interface without `HW_MTU` receives nothing. Verified by `tools/verify_transport_paths.py`.

Because each relay rewrites the bytes it forwards, the responder's eventual LRPROOF carries the clamped value, not the originally-requested one. The clamp also affects link_id derivation: `link_id_from_lr_packet` strips trailing signalling bytes before hashing (per §6.3), so this in-place rewrite doesn't change the link_id even though it does change the wire bytes.

The initiator reads `confirmed_mtu` back via `mtu_from_lp_packet` during LRPROOF validation (`RNS/Link.py:516-519` → `if self.initiator and len(packet.data)`), accepts it as `link.mtu`, and the link's `mdu` (max data unit per packet for §3.1 link-derived Token traffic) is recomputed via `update_mdu()`.

#### 6.6.4 Presence detection — length only

Both directions detect the optional signalling slot **purely by packet body length**:

| Packet | Body length without signalling | Body length with signalling |
|---|---|---|
| LINKREQUEST | `ECPUBSIZE = 64` | `ECPUBSIZE + LINK_MTU_SIZE = 67` |
| LRPROOF     | `SIGLENGTH//8 + ECPUBSIZE//2 = 96` | `... + LINK_MTU_SIZE = 99` |

Where `ECPUBSIZE = 64` is the combined initiator ephemeral X25519 + Ed25519 public key (`Link.py:71` → `ECPUBSIZE = 32+32`), and `SIGLENGTH//8 = 64` is the responder's Ed25519 signature.

Receivers MUST handle both forms. `validate_request` at `RNS/Link.py:190-201` → `def validate_request(owner,` checks `len(data) == ECPUBSIZE` OR `len(data) == ECPUBSIZE+LINK_MTU_SIZE` and rejects anything else. The same length-dispatch is in `validate_proof` for the LRPROOF side at `RNS/Link.py:516-521` → `if self.initiator and len(packet.data)`. There is no flag bit signalling presence — wire length is the only signal.

#### 6.6.5 Inclusion in LRPROOF signed_data

Per §6.2, the LRPROOF's signed_data when signalling is present is:

```
signed_data = link_id || responder_X25519_pub || responder_long_term_Ed25519_pub || signalling
```

A clean-room implementation that omits the signalling bytes when present (or includes them when absent) computes a different signed_data than the responder did, fails signature validation, and the link never establishes. This is the most common interop break in this area; cross-check against `RNS/Link.py::prove` → `signed_data =` (signer) and `RNS/Link.py::validate_proof` → `signed_data =` (validator).

#### 6.6.6 Disabling MTU discovery

The `[reticulum]` config option `link_mtu_discovery = No` makes `Reticulum.link_mtu_discovery()` return False. That does **not** remove the signalling bytes. The initiator still appends them, encoding `Reticulum.MTU` (default 500) instead of the next-hop `HW_MTU` (`RNS/Link.py::Link.__initiate` → `else: signalling_bytes = Link.signalling_bytes(RNS.Reticulum.MTU, self.mode)`). The same fallback applies when the next-hop `HW_MTU` is unknown. So an upstream initiator always sends the 67-byte LINKREQUEST of §6.6.4, and the `mode` bits (§6.6.2) always ride along. Disabling discovery only stops the link from *upgrading* above `Reticulum.MTU`.

The 64-byte form exists on the wire because **relays strip the signalling**. A transit node forwarding a LINKREQUEST removes the trailing `LINK_MTU_SIZE` bytes when the outbound interface has no `HW_MTU`, or when it supports neither `AUTOCONFIGURE_MTU` nor `FIXED_MTU` (`RNS/Transport.py:2446-2454` → `if outbound_interface.HW_MTU == None:`). The responder then sees a 64-byte request and the link runs at `Reticulum.MTU`. So receivers MUST still accept both lengths (§6.6.4), and an implementation that wants to disable MTU discovery may send either the 64-byte form or the 67-byte form with `mtu = Reticulum.MTU`. Upstream itself never emits the 64-byte form as an originator.

### 6.7 KEEPALIVE and link teardown

A Link goes through five states (`RNS/Link.py:111-115` → `PENDING = 0x00`): `PENDING → HANDSHAKE → ACTIVE → STALE → CLOSED`. `KEEPALIVE` and `LINKCLOSE` are the two control-plane packet types that drive transitions out of `ACTIVE`.

#### 6.7.1 KEEPALIVE (`context = 0xFA`)

Cadence (`RNS/Link.py:908-910` → `def __update_keepalive(self):`):

```python
def __update_keepalive(self):
    self.keepalive = max(min(self.rtt * (KEEPALIVE_MAX / KEEPALIVE_MAX_RTT), KEEPALIVE_MAX), KEEPALIVE_MIN)
    self.stale_time = self.keepalive * STALE_FACTOR
```

with constants `KEEPALIVE_MAX = 360s`, `KEEPALIVE_MIN = 5s`, `KEEPALIVE_MAX_RTT = 1.75s`, `STALE_FACTOR = 2`. The interval is `RTT × 205.7` clamped to `[5, 360]` seconds. Before the first RTT is measured (set in `validate_proof`), the link uses `KEEPALIVE = KEEPALIVE_MAX = 360s`.

The watchdog (`RNS/Link.py:825` → `def __watchdog_job(self):`) runs on every link. On an `ACTIVE` link it takes `last_inbound` as the latest of the last inbound packet, the last proof received and the activation time (`:859` → `last_inbound = max(max(self.last_inbound, self.last_proof), activated_at)`). When `now >= last_inbound + keepalive` **or** `now >= last_outbound + keepalive`, and the local node is the **initiator** and has not sent a keepalive within the last `keepalive` seconds, it emits a KEEPALIVE (`:862-864` → `if now >= last_inbound + self.keepalive or now >= self.last_outbound + self.keepalive:`):

```python
def send_keepalive(self):
    keepalive_packet = RNS.Packet(self, bytes([0xFF]), context=RNS.Packet.KEEPALIVE)
    keepalive_packet.send()
```

Body is a single byte `0xFF` — the "ping" sentinel. **KEEPALIVE is NOT Token-encrypted** — `RNS/Packet.py` `pack()` puts `KEEPALIVE` in its not-encrypted branch alongside `RESOURCE`, `RESOURCE_PRF`, link `PROOF`, and `CACHE_REQUEST` (`self.ciphertext = self.data`, `Packet.py:211-214` → `elif self.context == Packet.KEEPALIVE:` in RNS 1.6.2). The wire body is the single sentinel byte in the clear — no IV, no ciphertext expansion, no HMAC.

The **responder** receives this in `Link.receive` at `RNS/Link.py:1252-1256` → `elif packet.context == RNS.Packet.KEEPALIVE:` and answers with the "pong" sentinel `0xFE`, but **only if it has sent nothing on the link for `keepalive` seconds** (`:1254` → `if time.time() >= self.last_outbound + self.keepalive:`):

```python
elif packet.context == RNS.Packet.KEEPALIVE:
    if not self.initiator and packet.data == bytes([0xFF]):
        if time.time() >= self.last_outbound + self.keepalive:
            keepalive_packet = RNS.Packet(self, bytes([0xFE]), context=RNS.Packet.KEEPALIVE)
            keepalive_packet.send()
            self.had_outbound(is_keepalive = True)
```

So:
- **Ping** = initiator → responder, body `0xFF`.
- **Pong** = responder → initiator, body `0xFE`.
- Only the initiator originates KEEPALIVE traffic. The responder never spontaneously pings.

Both sentinel bytes are arbitrary. What matters is that inbound link traffic refreshes `last_inbound`, the watchdog's anchor for staleness. There is one exception: an **initiator** discards an inbound `0xFF` KEEPALIVE before `last_inbound` is updated, so a ping sent *to* an initiator neither refreshes it nor gets a pong (`RNS/Link.py:1051` → `if not self.status == Link.CLOSED and not (self.initiator and packet.context == RNS.Packet.KEEPALIVE and packet.data == bytes([0xFF])):`). KEEPALIVE packets do **not** generate a PROOF receipt — the link-DATA proof path in `RNS/Link.py` `receive()` is gated on `packet.context == RNS.Packet.NONE` (`Link.py:1064` → `if packet.context == RNS.Packet.NONE:` in RNS 1.6.2), and KEEPALIVE takes its own branch (`:1252` → `elif packet.context == RNS.Packet.KEEPALIVE:`). A ping refreshes the responder's `last_inbound`, and a pong, when sent, refreshes the initiator's. No proof is generated for either.

A responder that has been sending other traffic does not pong: that traffic already refreshes the initiator's `last_inbound`. A clean-room responder MUST pong on inbound `0xFF` when it has sent nothing for `keepalive` seconds; without that, an idle link goes stale at the initiator. It MAY skip the pong otherwise, as upstream does. An initiator MUST NOT treat the absence of a pong as a failure while other link traffic is arriving.

> ⚠️ **Spec correction (RNS 1.6.2 review).** This section previously showed the pong as unconditional, said *any* inbound traffic refreshes `last_inbound`, and required a pong on every `0xFF`. Upstream pongs only after `keepalive` seconds of responder silence, and an initiator ignores an inbound `0xFF` entirely.

#### 6.7.2 STALE → CLOSED transition

When `now >= last_inbound + stale_time` (= `2 × keepalive`, with `last_inbound` as in §6.7.1), the watchdog moves the link from `ACTIVE` to `STALE` and schedules its next pass `RTT × KEEPALIVE_TIMEOUT_FACTOR + STALE_GRACE` (= `RTT × 4 + 5` s) later (`RNS/Link.py:866-868` → `if now >= last_inbound + self.stale_time:`). Every watchdog sleep is capped at `WATCHDOG_MAX_SLEEP = 5` s (`:888` → `sleep_time = min(sleep_time, Link.WATCHDOG_MAX_SLEEP)`), and `RTT × 4 + 5` is never below 5, so **the grace window is 5 s**. Any link packet received in that window puts the link back to `ACTIVE` (`:1060` → `if self.status == Link.STALE: self.status = Link.ACTIVE`). Otherwise the next pass emits a teardown packet and moves to `CLOSED` (`:874-879` → `elif self.status == Link.STALE:`):

```python
elif self.status == Link.STALE:
    sleep_time = 0.001
    self.__teardown_packet()                  # see §6.7.3
    self.status = Link.CLOSED
    self.teardown_reason = Link.TIMEOUT
    self.link_closed()
```

`teardown_reason` is set to `Link.TIMEOUT` (constant value `0x01`) so the application's `link_closed_callback` can distinguish "the peer went dark" from "the peer cleanly closed".

A clean-room implementation should give a stale link the same 5 s grace before tearing it down, and should return it to `ACTIVE` on any inbound link packet during that window. An implementation that tears down at once can close links that an upstream peer would have kept.

#### 6.7.3 LINKCLOSE (`context = 0xFC`)

Either side can cleanly tear down a link by calling `Link.teardown()` (`RNS/Link.py:774` → `def teardown(self):`), which sends a single LINKCLOSE packet and transitions the local state to `CLOSED`:

```python
def __teardown_packet(self):
    teardown_packet = RNS.Packet(self, self.link_id, context=RNS.Packet.LINKCLOSE)
    teardown_packet.send()
```

Wire form:
- `packet_type = DATA (0)`, `context = 0xFC`, `dest_hash = link_id`.
- Body is the **16-byte link_id**, Token-encrypted by the link's session key.

The peer's receiver path at `RNS/Link.py:1149-1150` → `elif packet.context == RNS.Packet.LINKCLOSE:` calls `teardown_packet(packet)` (`:787` → `def teardown_packet(self, packet):`):

```python
def teardown_packet(self, packet):
    plaintext = self.decrypt(packet.data)
    if plaintext == self.link_id:                # auth check
        self.status = Link.CLOSED
        if self.initiator:
            self.teardown_reason = Link.DESTINATION_CLOSED
        else:
            self.teardown_reason = Link.INITIATOR_CLOSED
        self.link_closed()
```

The body's plaintext **MUST** equal `link_id` for the close to take effect — this is the on-link auth check. A peer that doesn't share the session key can't decrypt the body, and even if it could, the link_id check rejects bodies with arbitrary content. Combined with the Token HMAC, this gives both "encrypted" and "authenticated" guarantees on the teardown signal.

After `link_closed()` (line 685-710) runs:

- All `incoming_resources` and `outgoing_resources` are cancelled (cancels propagate into the §10 Resource state machine).
- The Link's session keys (`self.shared_key`, `self.derived_key`) are zeroed by reassignment to `None` — the upstream comment at line 690-694 notes this is the forward-secrecy property: "encryption keys are purged. New keys will be used if a new link to the same destination is established."
- The `link_closed_callback` registered via `set_link_closed_callback` fires.
- The Link is removed from its destination's `links` list (responders only — initiators don't have a destination-list entry).

#### 6.7.4 Teardown reason codes

`Link.teardown_reason` is set to one of (`RNS/Link.py:117-119` → `TIMEOUT = 0x01`, plus `:120` → `STAMP_FAILURE = 0x04` since RNS 1.6):

| Constant | Hex | Meaning |
|---|---|---|
| `TIMEOUT` | `0x01` | Watchdog STALE → CLOSED transition. No LINKCLOSE was received. |
| `INITIATOR_CLOSED` | `0x02` | The initiator closed the link. Set on the responder when the initiator's LINKCLOSE arrives, and on the initiator when it calls `teardown()` itself. |
| `DESTINATION_CLOSED` | `0x03` | The responder closed the link. Set on the initiator when the responder's LINKCLOSE arrives, and on the responder when it calls `teardown()` itself. |
| `STAMP_FAILURE` | `0x04` | RNS ≥ 1.6, initiator only. Generating the link-request stamp (§6.1.1) failed, timed out or was cancelled, so no LINKREQUEST was sent (`RNS/Link.py:348` → `self.teardown_reason = Link.STAMP_FAILURE`). |

These are local-state values, not on the wire — the LINKCLOSE packet itself doesn't carry a reason code. Each side derives the reason from its own role: a local `teardown()` sets `INITIATOR_CLOSED` on an initiator and `DESTINATION_CLOSED` on a responder (`RNS/Link.py:782` → `if self.initiator: self.teardown_reason = Link.INITIATOR_CLOSED`), and a received LINKCLOSE sets the opposite. Both ends therefore agree on which side closed.

#### 6.7.5 Receiver responsibilities (minimum)

For a clean-room implementation that wants links to survive idle periods longer than a few seconds:

1. Keep a per-link `last_inbound` timestamp updated on every inbound packet on the link, except that an initiator ignores an inbound `0xFF` KEEPALIVE (§6.7.1).
2. On the **initiator** side, run a watchdog that emits a `0xFF` KEEPALIVE when `keepalive` seconds have passed since either `max(last_inbound, last_proof, activated_at)` or `last_outbound`, and no keepalive has been sent in the last `keepalive` seconds. Default `link.keepalive = 360s` is fine until you measure RTT.
3. On the **responder** side, reply to a `0xFF` KEEPALIVE with a `0xFE` KEEPALIVE when nothing has been sent on the link for `keepalive` seconds. Don't originate.
4. On both sides, move to `STALE` once `max(last_inbound, last_proof, activated_at) + 2*keepalive` passes with no traffic. Return to `ACTIVE` on any inbound link packet. If none arrives within the 5 s grace (§6.7.2), emit a `LINKCLOSE` so the peer doesn't have to wait for its own watchdog, and move to `CLOSED`.
5. On every inbound `LINKCLOSE`, decrypt, verify body equals `link_id`, transition to `CLOSED`.
6. On `CLOSED`, zero the session keys and cancel any in-progress Resources.

§6.7.1–§6.7.4 are verified by `tools/verify_link_lifecycle.py`.

#### 6.7.6 LINKIDENTIFY (`context = 0xFB`)

A separate Link control DATA packet — not part of the keepalive /
teardown cycle, but documented here alongside the other context-dispatched
Link control packets. Used by the initiator to prove which long-term
identity is making the request without re-running the Link handshake;
§11.6 covers the calling context on the NomadNet REQUEST path.

`Link.identify(identity)` (`RNS/Link.py:566-582` → `def identify(self,` in RNS 1.6.2):

```python
def identify(self, identity):
    if self.initiator and self.status == Link.ACTIVE:
        signed_data = self.link_id + identity.get_public_key()
        signature  = identity.sign(signed_data)
        proof_data = identity.get_public_key() + signature
        proof      = RNS.Packet(self, proof_data, RNS.Packet.DATA,
                                context = RNS.Packet.LINKIDENTIFY)
        proof.send()
```

Wire body (128 bytes):

```
public_key(64) || signature(64)
```

- `public_key` is the initiator's **full 64-byte Identity public key**
  — the same `get_public_key()` that announces carry (§1.1, §4.2):
  the **X25519 encryption key (32) first, then the Ed25519
  verification key (32)** (`RNS/Identity.py:1114` → `if self.pub_bytes and self.sig_pub_bytes: return self.pub_bytes+self.sig_pub_bytes`).
  It is *not* the link's ephemeral LINKREQUEST keys.
- `signature` is `identity.sign(link_id(16) || public_key(64))` — the
  signature is over the link_id concatenated with the public_key,
  NOT over `link_id` alone. The responder verifies with `public_key`
  over that same concatenation.

The packet is a `DATA` packet on the active Link, so it IS
link-encrypted per §3.1 link-derived form like ordinary link DATA —
`context = 0xFB` is NOT in `RNS/Packet.py` `pack()`'s not-encrypted
set, unlike KEEPALIVE (§6.7.1) or link `PROOF` (§6.5).

The responder's `receive()` (`RNS/Link.py:1092-1111` → `elif packet.context == RNS.Packet.LINKIDENTIFY:`) decrypts the
body, splits off the 64-byte public_key prefix, reconstructs
`signed_data = link_id || public_key`, verifies the signature, and on
success sets `self.remote_identity` so subsequent REQUEST handlers can
check the caller against per-page allowlists (§11.6).

A clean-room implementation MUST build the payload as
`public_key || signature` (NOT just the signature) and sign the
concatenation `link_id || public_key` (NOT `link_id` alone). Either
mistake makes every `ALLOW_LIST`-protected page return
`DEFAULT_NOTALLOWED`.

### 6.8 Channel mode (`CHANNEL = 0x0E`)

A Channel is a **continuous, bi-directional, message-typed stream** on top of an established Link. Distinct from §11 REQUEST/RESPONSE (single-shot, client-server) and §10 Resources (large unidirectional transfers): Channel messages are short, can flow in either direction at any time, and carry an application-defined type byte the receiver dispatches on. NomadNet uses it for its "channel" API (live chat over a Link), and any application can register custom message types via `RNS.Channel.Channel.register_message_type`.

#### 6.8.1 Wire form

A Channel message rides as a single Link DATA packet with `context = CHANNEL (0x0E)`. The body is **6-byte fixed-prefix header + variable-length payload** (`RNS/Channel.py::Envelope.pack` → `struct.pack(">HHH"`):

```
msgtype(2)  ||  sequence(2)  ||  length(2)  ||  data(length bytes)
```

All three header fields are **big-endian unsigned 16-bit integers** (Python `struct.pack(">HHH", msgtype, sequence, length)`):

| Field | Width | Meaning |
|---|---|---|
| `msgtype` | uint16 BE | Application-defined message type. Distinguishes the payload schema. |
| `sequence` | uint16 BE | Per-direction sequence number, starting at 0 and incrementing each emission. Wraps at 65536. |
| `length` | uint16 BE | Length in bytes of the payload that follows. |

The whole 6-byte header + payload is the Link DATA packet's **plaintext**, which is then Token-encrypted by the link's session key (§3.1 link-derived form, no eph_pub prefix) before transmission.

#### 6.8.2 Reserved system message types

`RNS/Channel.py:45-46` → `class SystemMessageTypes(enum.IntEnum):`:

```python
class SystemMessageTypes(enum.IntEnum):
    SMT_STREAM_DATA = 0xff00
```

`0xff00` is reserved for upstream's stream-over-channel implementation. Application-defined message types should stay in the `0x0000..0xfeff` range to avoid collisions with reserved system types. There's no centralized registry — each Link's `Channel` instance maintains its own `message_factories` dict mapping `msgtype` to a constructor.

The usable payload for a Channel message is `Channel.mdu = link.mdu - 6`
(`RNS/Channel.py:542` → `mdu = self._outlet.mdu`) — the 6 bytes being the §6.8.1 header. A
`SMT_STREAM_DATA` message spends 2 further bytes on its own stream header
(`StreamDataMessage.HEADER_LEN`), leaving `StreamDataMessage.MAX_DATA_LEN =
link.mdu - 8` = **423 bytes** of stream payload per packet at the default
`Reticulum.MTU` of 500 (`RNS/Buffer.py:56-58` → `HEADER_LEN = 2 #`).

> **Changed in RNS 1.5.0 — larger stream chunks.** `RawChannelWriter`
> previously sized each chunk at `channel.mdu - OVERHEAD` (`- 8`), which
> subtracted the 6-byte channel envelope a second time even though
> `Channel.mdu` had already accounted for it. It now uses
> `channel.mdu - HEADER_LEN` (`- 2`, `RNS/Buffer.py:230` → `self._mdu = channel.mdu`), so a full chunk
> carries **423 bytes instead of 417** at default MTU — the writer finally
> fills `MAX_DATA_LEN`. The wire form is unchanged and the two versions
> interoperate in both directions: `length` is explicit in the header, and
> the reader was always bounded by `MAX_DATA_LEN`, not by the writer's
> figure. Implementations MUST size the reader's bound from
> `MAX_DATA_LEN`, not from whatever the peer's writer happens to emit.

#### 6.8.3 MSGTYPE registration

Both endpoints of a Link must register matching message types via `Channel.register_message_type(message_class)` before they can send or receive that type. The constructor must implement:

```python
class MyMessage(MessageBase):
    MSGTYPE = 0x1234           # uint16 in [0x0000, 0xfeff]
    def pack(self) -> bytes: ...
    def unpack(self, raw: bytes): ...
```

A receiver that gets a `msgtype` it didn't register raises `ChannelException(ME_NOT_REGISTERED)` and drops the message. A sender that tries to send a class without `MSGTYPE` defined raises `ChannelException(ME_NO_MSG_TYPE)`.

#### 6.8.4 Reliable delivery

Channel uses the standard §6.5 mandatory PROOF receipt mechanism for each message — every Channel DATA packet generates a PROOF, and the sender's `Channel` retries on timeout up to a per-packet limit. Reliability is the main reason to use Channel over plain Link DATA: the application doesn't need to implement its own retransmit logic.

The receiver-side `Channel` uses a **sliding window** with the same window-growth dynamics as §10 Resources (`Channel.WINDOW = 2` initial, with rate-thresholded growth/shrink). The receiver never requests retransmits; there is no NACK. **Retransmission is entirely sender-side**, driven by the §6.5 proof:

- Each envelope counts its transmissions, starting at 1 on the first send. If no proof arrives before the packet's timeout, the sender resends it and shrinks its window by one (`RNS/Channel.py:459-476` → `def _packet_timeout(self, packet: TPacket):`).
- The timeout is `1.5^(tries−1) × max(RTT × 2.5, 0.025) × (len(tx_ring) + 1.5)` seconds (`:455-456` → `to = pow(1.5, tries - 1) * max(self._outlet.rtt*2.5, 0.025) * (len(self._tx_ring)+1.5)`).
- When an envelope times out after `_max_tries = 5` transmissions, the sender **tears the whole link down** (`:232` → `self._max_tries = 5`, `:469` → `if envelope.tries >= self._max_tries: should_teardown = True`).

On receive, sequence numbers order delivery: an envelope ahead of the next expected sequence, but within `WINDOW_MAX`, is buffered until the gap fills. One further ahead, or behind the next expected sequence (allowing for the 16-bit wrap), is dropped silently (`:357-369` → `if envelope.sequence < self._next_rx_sequence:`). The sender's retransmission fills the gap. The link proves every CHANNEL packet **before** the channel looks at its sequence, whatever the destination's proof strategy (`RNS/Link.py:1269-1277` → `elif packet.context == RNS.Packet.CHANNEL:`), so a sender sees an envelope as delivered even if the receiver then drops it as out of window.

#### 6.8.5 When to use Channel vs the alternatives

| Use case | Best mechanism |
|---|---|
| One-shot small request → one-shot small response | §11 REQUEST/RESPONSE |
| One-shot large transfer (file, page) | §10 Resource |
| Continuous bi-directional small messages (chat, telemetry stream, command/event flow) | §6.8 Channel |
| Continuous bi-directional large transfers | §10 Resources sequenced in time, OR Channel with `SMT_STREAM_DATA` chunks |

A clean-room client that only implements opportunistic LXMF can ignore Channel entirely. NomadNet-aware clients need it for the channel API; custom-RPC applications may prefer it over §11 for its bi-directional nature.

#### 6.8.6 Source map

| File | What |
|---|---|
| `RNS/Channel.py:113-148` → `class Envelope:` | `Envelope` — wire-form pack/unpack |
| `RNS/Channel.py:151-...` | `Channel` — windowed reliable delivery on a Link |
| `RNS/Channel.py:45-46` → `class SystemMessageTypes(enum.IntEnum):` | `SMT_STREAM_DATA = 0xff00` reserved system type |
| `RNS/Channel.py:253-260` → `def register_message_type(self,` | `register_message_type` — per-Link MSGTYPE dispatch table |
| `RNS/Packet.py:86` → `CHANNEL = 0x0E #` | `CHANNEL = 0x0E` context constant |

### 6.9 Source

`RNS/Link.py`, `RNS/Packet.py::prove`, `RNS/Identity.py::prove`, `RNS/PacketReceipt.py::validate_proof`, `RNS/Channel.py`.

---

## 7. Transport behavior — the parts that bite

### 7.1 Path requests: peers send `path?` before opportunistic LXMF when no path is known

The path-request preamble in upstream LXMF is **conditional, not unconditional** (verified by `tools/verify_path_request.py` against LXMF 1.3.2):

```python
# LXMF/LXMRouter.py::handle_outbound in LXMF 1.3.2
if not RNS.Transport.has_path(destination_hash) and lxmessage.method == LXMessage.OPPORTUNISTIC:
    RNS.log(f"Pre-emptively requesting unknown path for opportunistic {lxmessage}", RNS.LOG_DEBUG)
    self.request_path(destination_hash)
    self.schedule_attempt(lxmessage, destination_hash, path_request=True)
    unknown_path_requested = True
```

`self.request_path` is LXMF's debounced wrapper around `RNS.Transport.request_path`, and `schedule_attempt(..., path_request=True)` defers the first attempt by `max(PATH_REQUEST_WAIT, medium_path_timeout)`, or until the path arrives. A message submitted this way is not processed until the next 4-second outbound tick.

In other words: a `path?` is sent before the LXM **only when no entry exists in `Transport.path_table`** for the target — `has_path()` is just a key-presence check via `LXMRouter.handle_outbound`. Existing-but-stale path entries are NOT replaced by this preamble; LXMF instead leans on the periodic `Transport.jobs` cycle to evict expired path entries (the `stale_paths` accumulator, `RNS/Transport.py::jobs` → `stale_paths = []`), after which the next outbound LXM rediscovers the unknown-path branch and triggers the `request_path`. The retry loop issues further path requests (`LXMF/LXMRouter.py::process_outbound` → `if lxmessage.delivery_attempts >= LXMRouter.MAX_PATHLESS_TRIES and not path_known:`): one per attempt while no path is known after the first send, and a rediscovery (`drop_path`, then a fresh request) on the third attempt if the first two were sent on a known path without a proof. So on a flaky path peers can see several `path?` packets with no DATA between them. LXMF spaces its own requests for one destination at least 60 s apart while any online interface is slower than 2000 bit/s, and at least `max(PATH_REQUEST_WAIT, medium_path_timeout)` otherwise.

The timing constants governing the preamble and the retry loop are class-level on `LXMRouter` (`LXMF/LXMRouter.py:37-44` → `MAX_DELIVERY_ATTEMPTS =` in LXMF 1.3.2; verified by `tools/verify_path_request.py`):

| Constant | Value | Role |
|---|---|---|
| `PATH_REQUEST_WAIT` | `7` s | Minimum deferral after a `path?` before the next attempt. The real wait is `max(7, medium_path_timeout)`, cut short when the path arrives. |
| `DELIVERY_RETRY_WAIT` | `10` s | Minimum wait between attempts. Since LXMF 1.2 the real wait is `max(10, round_trip)` to the destination, plus random jitter of up to one MTU's airtime on slow links. No exponential backoff. |
| `MAX_DELIVERY_ATTEMPTS` | `5` | Attempt cap on paths with a round trip of 10 s or less. Above that the cap is `max(3, round(50 / round_trip))`. |
| `MAX_PATHLESS_TRIES` | `1` | Sends without a path before the retry loop requests one. |

The full per-message retry state machine consuming these constants, with measured timelines, is walked in [`flows/lxmf-outbound-retry.md`](flows/lxmf-outbound-retry.md) and verified by `tools/verify_lxmf_outbound_retry.py`.

A `path?` request itself is a regular DATA packet (verified by `tools/verify_path_request.py`):

- `dest_hash = SHA256(SHA256("rnstransport.path.request")[:10])[:16] = 6b9f66014d9853faab220fba47d02761`
- `dest_type = PLAIN`, `transport_type = BROADCAST`, `header_type = HEADER_1`, `context = CTX_NONE`
- payload (`RNS/Transport.py:3919-3922` → `path_request_data = destination_hash+Transport.identity.hash+request_tag`), on **every** node, leaf or transport:
  - **unstamped**: `target_dest_hash(16) || transport_id(16) || random_tag(16)` — 48 bytes
  - **stamped** (the default, `Transport.STAMP_PRS = True`): the 48 bytes above, then `0xC1 0x00 || stamp(14)` — 64 bytes (`:3939` → `path_request_data += bytes([RNS.Identity.EXTPAYLOADMARKER, 0x00])+stamp`)

> **Changed in RNS 1.6.0 — path requests always carry a `transport_id`, and are stamped.**
> Through RNS 1.5.7 a leaf (transport disabled) sent `target_dest_hash || random_tag`
> (32 bytes) and only a transport-enabled node inserted its `transport_id`.
> Now every node does (upstream: `# From version 1.6.0, path requests always carry transport ID`).
> A leaf has no persistent transport identity, so unless
> `static_transport_identity` is configured it uses a fresh
> **ephemeral** identity generated at start-up (`RNS/Transport.py:444-447` → `Initialized ephemeral transport identity`).
> The value is only used to detect "the next hop is the requester"
> (§7.2.3 branch 2), so it carries no authority.
>
> The stamp is a proof-of-work over the request itself:
>
> - **Material:** `target_dest_hash || random_tag` (`RNS/Transport.py:4224-4225` → `return destination_hash+tag`),
>   used directly as the workblock, with no HKDF expansion (`expand_rounds=0`).
> - **Validity:** `SHA256(target_dest_hash || random_tag || stamp)`, read as a
>   big-endian integer, must not exceed the target for the required cost
>   (`RNS/Transport.py:4228-4232` → `def validate_pr_stamp(`). The cost is a fractional number of
>   leading zero bits. Senders aim for `PR_VALUE = 15.8` and receivers require the receiving
>   interface's `pr_cost`, default `PR_COST = 15.8` (`:203` → `PR_VALUE                    = 15.8`).
> - **Generation is asynchronous.** With no cached stamp, `request_path`
>   queues the request on a background stamper and returns without sending
>   (`:3932-3936` → `Transport.enqueue_stamped_pr(`). The packet goes out only once a stamp is found,
>   and the stamp is cached per `dest || tag`. A stamp that cannot be found within
>   `PR_STAMP_TIMEOUT = 15` s cancels the request (`:4254-4258` → `path request emission cancelled`).
>
> Because the stamp is bound to the tag, every relay that forwards a request keeps
> both its tag and its stamp (§7.2.3). A relay forwarding an
> **unstamped** request on behalf of an older node substitutes the placeholder
> `0xC1 0xFF || 0x00×14`, which never validates (`:4151-4152` → `bytes([RNS.Identity.EXTPAYLOADMARKER, 0xFF])+bytes(RNS.Identity.STAMPLENGTH)`).
>
> Since RNS 1.6.2 receivers **enforce** stamps by default (`Transport.STAMPS_ENFORCED = True`):
> unstamped and bad-stamp requests are dropped silently, and only a valid stamped 64-byte
> request is answered or forwarded (§7.2.1). Through 1.6.1 they were validated but still
> processed. Senders SHOULD emit the stamped 64-byte form. Verified by `tools/verify_path_request.py`, which captures the bytes
> `request_path` emits and checks the stamp independently of upstream's stamp code.

### 7.2 Responding to path requests

**Every node — including non-transport leaf clients — that knows the requested target MUST respond by re-announcing.** This is the only way the requester learns a path back. If you implement only the "send a path request" half but not the "respond to incoming requests for our own destination" half, peers can never message you once their cached path is evicted (as soon as 12 minutes after your last announce on a leaf that has not used it, §12.4.2).

#### 7.2.1 Path-request packet parse rules

The path-request handler at `RNS/Transport.py:3964-3984` → `def path_request_handler(data,` parses inbound packets addressed to `path_request_destination` (the dest_hash in §7.1). The handler is registered as the destination's `packet_callback` at `RNS/Transport.py:497` → `Transport.path_request_destination.set_packet_callback(`, so any DATA packet to that dest_hash flows through it.

The path-request destination is a **PLAIN destination** with no identity attached, which is why its `dest_hash` derives only from the name: `dest_hash = SHA256(SHA256("rnstransport.path.request")[:10])[:16]` per the PLAIN/GROUP recipe in §1.4.3 (the `identity == None` branch of `Destination.hash` at `RNS/Destination.py:123-132` → `addr_hash_material =`). The result is a constant — `6b9f66014d9853faab220fba47d02761` — that every node on the mesh resolves identically without needing to discover a per-peer identity first.

Since RNS 1.6.0 the payload is split by `Transport.parse_path_request` (`RNS/Transport.py:4198-4221` → `def parse_path_request(data):`), which both `preprocess_inbound` and the handler call. It returns `(destination_hash, transport_id, tag, ext_payload)` and branches on length:

```python
def parse_path_request(data):
    if len(data) < 16: return None
    destination_hash = data[:16]
    if len(data) == 64:                                   # stamped, 1.6.0+
        return (destination_hash, data[16:32], data[32:48], data[48:])
    elif len(data) > 32:                                  # dest || tid || tag (tag capped to 16B)
        return (destination_hash, data[16:32], data[32:48], None)
    elif len(data) > 16:                                  # legacy dest || tag
        return (destination_hash, None, data[16:], None)
    else:
        return None                                       # tagless
```

Before that parse reaches the handler, `Transport.preprocess_inbound` gates the request on size, at ingress (`RNS/Transport.py:2171-2187` → `# Ingress limit path requests early`). Since RNS 1.6.0 **only three payload lengths are accepted**:

| Length | Form | Status |
|---|---|---|
| 32 | `dest || tag` | legacy (pre-1.6.0 leaf), `# TODO: Remove after transition` |
| 48 | `dest || transport_id || tag` | unstamped, `# TODO: Remove after transition` |
| 64 | `dest || transport_id || tag || 0xC1 flags || stamp(14)` | stamped, current |

Any other length is a **protocol violation** against the receiving interface: `16` is "Tagless path request", `> 64` is "Excessive path request size", and everything else in between is "Invalid path request size" (`:2186-2187` → `pr_length != Transport.PR_STAMPED_LENGTH`). Through RNS 1.5.7 any length of 17 bytes or more was accepted, and a tag longer than 16 bytes was truncated. That truncation is now unreachable, because no accepted length carries a longer tag.

Then, after the dedup check in §7.2.2, the stamp check runs (`RNS/Transport.py:2200-2230` → `if Transport.STAMPS_ENABLED:`). For a 64-byte request whose extension starts with `0xC1`, the stamp is validated against `receiving_interface.pr_cost` as described in §7.1. The second extension byte is a flag: `0x00` means the stamp is the requester's own, and `0xFF` marks a relay's never-valid placeholder for an unstamped request. A failed or missing stamp drops the request silently when `Transport.STAMPS_ENFORCED` is set (`:2229-2230` → `if Transport.STAMPS_ENFORCED: return None`). That is the default since RNS 1.6.2, and the config cannot turn it off (§4.7). Through 1.6.1 it was off by default, so such requests were still processed. The check is in `preprocess_inbound`, so it applies on leaf nodes as well as transport nodes.

Observations that matter for interop:

1. **Tagless requests are refused.** The tag is what makes the request unique enough to dedup. Without it, a relay would loop forever on retransmits of the same packet. Send a 16-byte random tag; it is the only tag length that fits the accepted sizes above.
2. **Send the 64-byte stamped form.** An RNS 1.6.2 node drops the 32- and 48-byte forms, and any 64-byte form whose stamp does not validate. It neither answers nor forwards them, so a requester that does not stamp cannot learn a path through or from a 1.6.2 node. The two unstamped lengths still pass the size check (no protocol violation) and are marked `# TODO: Only allow stamped size after transition`. RNS 1.6.0–1.6.1 accept all three forms.
3. **`transport_id` is used only for loop detection.** It is compared against the path's next hop in §7.2.3 branch 2. A leaf sends an ephemeral value (§7.1), so do not use it to identify the requester.

Verified by `tools/verify_path_request.py`, which feeds each size, and unstamped, bad-stamp and good-stamp requests with enforcement off and on, through upstream `Transport.inbound`.

#### 7.2.2 Tag-based deduplication

The receiver builds `unique_tag = destination_hash || tag_bytes` and consults `Transport.discovery_pr_tags` (`RNS/Transport.py::preprocess_inbound` → `wait_start =`):

```python
unique_tag = destination_hash + tag_bytes

with Transport.discovery_pr_tags_lock:
    if (not unique_tag in Transport.discovery_pr_tags and
        not unique_tag in Transport.discovery_pr_tags_prev):
        Transport.discovery_pr_tags.add(unique_tag)
        tag_valid = True

if not tag_valid:
    return          # ignore duplicate path request
```

> **Changed in RNS 1.5.0.** Two things moved. First, the gate now runs
> in `Transport.preprocess_inbound` — on the ingress path, before the
> packet is queued for processing — rather than in
> `Transport.path_request_handler` after dispatch (§7.2.1); a duplicate
> is now discarded before it can occupy a slot in the inbound path-request
> queue. Second, `discovery_pr_tags` changed from a **list** to a **set**
> with a second generation, `discovery_pr_tags_prev`: a tag counts as
> already-seen if it is in *either* set. When the live set exceeds
> `max_pr_tags`, `Transport.jobs` rotates it wholesale into
> `discovery_pr_tags_prev` and starts a fresh empty set
> (`RNS/Transport.py:1051-1054` → `if len(Transport.discovery_pr_tags)`) instead of ageing entries out individually.
> A tag is therefore remembered for between one and two rotation
> periods. The observable behaviour is unchanged — duplicates are
> suppressed, fresh tags are not — so this is an implementation note,
> not an interop requirement.

`discovery_pr_tags` is bounded at `Transport.max_pr_tags = 16000` entries (`RNS/Transport.py:282` → `max_pr_tags = 16000`; it was `32000` through RNS 1.4.2). **Every node — leaf or transport — that wants to respond to path requests MUST maintain this dedup table** or it will respond to every retransmit, and a transport-enabled node will additionally re-forward to all other interfaces, generating a broadcast storm.

The `unique_tag = dest_hash || tag` format means the same tag bytes against different destination_hashes are distinct — so two different requesters racing for the same target with happenstance-identical random tags don't suppress each other. Senders MUST use a fresh random tag per fresh request (the upstream emitter calls `Identity.get_random_hash()`); reusing tags across requests for the same destination_hash makes the second request appear to be a duplicate.

#### 7.2.3 The five-way dispatch in `Transport.path_request`

`RNS/Transport.py:3986-4185` → `def path_request(destination_hash,`. After the ingress checks of §7.2.1 and §7.2.2, the handler calls into `path_request()` which decides how to respond. Five mutually-exclusive branches in priority order:

1. **`destination_hash` is local** (i.e. it's one of our own registered destinations, `RNS/Transport.py:4020-4023` → `local_destination.announce(path_response=True, tag=tag`):
   ```python
   local_destination.announce(path_response=True, tag=tag,
                              attached_interface=attached_interface)
   ```
   We answer by emitting a path-response announce (§7.2.4 below) on the interface the request arrived on. **This is the only branch a leaf client must implement** — the others are transport-mode behaviours.

2. **Path is known via the path_table AND `(transport_enabled OR is_from_local_client)`** (`RNS/Transport.py:4025-4087` → `elif (RNS.Reticulum.transport_enabled() or is_from_local_client) and (destination_hash in Transport.path_table):`): retrieve the cached announce packet from the path table, set its hops to the cached value, and queue it for retransmit. If the next hop happens to be the requestor itself (`next_hop == requestor_transport_id`, the request's `transport_id` field — §7.2.1), drop instead. This is the transport-mode path-resolver: a relay that already knows where the destination lives answers on its behalf, saving the requester from another hop of broadcast.

3. **Request is from a local-client interface, no path known** (`RNS/Transport.py:4089-4095` → `Forwarding path request from local client for`): forward the request to every OTHER interface so the broader mesh can answer, with the **client's own tag and stamp extension** (`tag=tag, ext_payload=ext_payload`). Through RNS 1.5.7 this branch substituted a fresh random tag; 1.6.0 keeps the tag because the stamp is bound to it (§7.1).

4. **`transport_enabled` AND no path known AND interface allows discovery** (`RNS/Transport.py:4097-4163` → `elif should_search_for_unknown:`): record a `discovery_path_requests` entry (capped at `PATH_REQUEST_TIMEOUT = 15s`) and forward the request to every other interface, **preserving the original tag** to prevent loops, together with its stamp extension. An unstamped request gets the `0xC1 0xFF` placeholder instead (§7.1). The fan-out is skipped altogether when the receiving interface is ingress-limiting path requests. Since RNS 1.4.2 the fan-out additionally skips any interface that is not `online` (`if not interface.online: continue`, `RNS/Transport.py:4156` → `if not interface.online:`), alongside the pre-existing `search_mode_filter` and per-interface egress-limit checks. This is recursive transport-mode discovery — we don't know the destination but we'll go ask the rest of the mesh.

5. **No path known and not transport-enabled** (the final `else`, `RNS/Transport.py:4178-4179` → `no path known`): log "no path known" and drop. Note upstream splits this into two `elif`s — a node that is not transport-enabled but *does* have local-client interfaces attached first forwards the request to those clients (`RNS/Transport.py:4165-4177` → `to local clients`), keeping its tag and stamp extension since RNS 1.6.0, before the drop branch is reached. Leaf clients hit this branch when they receive a path? for someone else's destination.

Branch 1 is the only MUST for any node that wants to be reachable. Branches 2-4 are transport-node behaviours; a leaf client safely ignores them by never being in `transport_enabled` mode.

#### 7.2.4 Path-response announce wire format

When branch 1 fires, `Destination.announce(path_response=True, tag=tag, ...)` runs. The wire bytes are **identical to a regular announce (§4.1)** except the outer Reticulum packet's context byte is set to `PATH_RESPONSE = 0x0B` instead of `NONE = 0x00` (`RNS/Destination.py:387` → `if path_response:`):

```python
if path_response: announce_context = RNS.Packet.PATH_RESPONSE
else:             announce_context = RNS.Packet.NONE
```

The body — public_key || name_hash || random_hash || [ratchet_pub] || signature || app_data — is built identically; the random_hash carries a fresh emission timestamp, the signature is computed over the same signed_data per §4.2. A receiver running the validation flow in §4.5 can't tell from the announce body that this is a response to a query rather than a periodic re-announce; only the context byte distinguishes them.

A `tag` argument hands a previously-built path-response announce body back unchanged when the same tag is requested twice within `Destination.PR_TAG_WINDOW = 30s` (`RNS/Destination.py:326-344` → `stale_responses =`). In current RNS that branch is unreachable: `Transport.preprocess_inbound` drops a repeated `destination_hash || tag` at ingress (§7.2.2) before the request reaches `Destination.announce`, and upstream marks the branch as such (`RNS/Destination.py:336` → `# This code is currently not used, since Transport will block duplicate`). It is kept for future multi-path support, where it would let Transport recognise one emitted announce arriving over several paths.

#### 7.2.5 Timing: `PATH_REQUEST_GRACE` and roaming

When branch 2 fires (transit relay answering on behalf of a remote destination), the rebroadcast is delayed by `PATH_REQUEST_GRACE = 0.4s` (`RNS/Transport.py:179` → `PATH_REQUEST_GRACE          = 0.4`) — extra grace to let directly-reachable peers respond first if they're in earshot. On `MODE_ROAMING` interfaces an additional `PATH_REQUEST_RG = 1.5s` is added on top (`RNS/Transport.py:180` → `PATH_REQUEST_RG =`) so well-connected fixed nodes get a chance to answer before mobile ones.

Branch 1 (local destination answers) fires immediately with no grace, since the leaf is the authoritative source for its own destination — there's no point waiting for someone else to potentially answer faster.

Local-client originators also bypass the grace period (`RNS/Transport.py:4061-4063` → `if Transport.is_local_client_interface(`): a relay answering for a destination that lives on a local-client interface can send back the cached announce instantly because the answer doesn't need to compete with peer-mesh announces.

#### 7.2.6 Minimum responsibility for a leaf

The minimum path-request response logic for a non-transport leaf, in protocol terms:

1. Receive a DATA packet with `dest_hash == 6b9f66014d9853faab220fba47d02761`.
2. Drop unless `len(data)` is 32, 48 or 64 (§7.2.1). Parse `target_dest_hash = data[:16]`, then `tag_bytes = data[16:32]` for 32 bytes or `data[32:48]` for 48 and 64.
3. A leaf MAY skip stamp validation: it only answers requests for its own destinations, so the cost of answering is one announce. Upstream leaves do validate. Since RNS 1.6.2 an upstream leaf ignores unstamped requests (§7.2.1).
4. Drop if `(target_dest_hash, tag_bytes)` already in the dedup table. **A leaf-appropriate cap is 128–256 entries with FIFO eviction**; the upstream `max_pr_tags = 16000` (§7.2.2) is sized for a transit node maintaining dedup across all destinations on the mesh, not a leaf that only sees requests for itself.
5. If `target_dest_hash == our_destination_hash` for any of our registered destinations: emit a path-response announce (§7.2.4) on the receiving interface, with the request's tag passed through.
6. Otherwise: do nothing — leaves can't fulfill path requests for destinations they don't OWN.

Steps 4 and 5 are both required. Skipping the dedup table makes the leaf storm the network with redundant announces; skipping the local-destination check means peers can never message you after the path expires.

**Leaves may skip the §7.2.4 `PR_TAG_WINDOW` body cache** — step 4's dedup table already drops identical-tag retransmits before they reach the destination, which is why upstream's cache branch is never taken today (§7.2.4).

For a chronological walk-through of the full request → response → path-table cycle, see [`flows/path-discovery.md`](flows/path-discovery.md).

### 7.3 Ratchet rotation (forward-secrecy hygiene, not dedup)

The 32-byte `ratchet_pub` field in announces is meant to rotate periodically. The **purpose** is forward secrecy: rotating the ECDH key on a regular cadence limits the plaintext window an adversary can decrypt if a single ratchet privkey leaks. It is **not** what makes your announces visible to the mesh.

The actual replay-and-loop defence in upstream is keyed on **`random_hash`**, not on `ratchet_pub` — see §4.5 step 6.3 (path-table replacement check `not random_blob in random_blobs` at `RNS/Transport.py:2631, 2664, 2675` → `if not random_blob in random_blobs and`). Verified by `tools/verify_ratchet_dedup.py`: two announces sharing a `ratchet_pub` but differing in `random_hash[:5]` are both accepted by upstream's replay machinery.

> ⚠️ **Spec correction:** Earlier revisions of this section claimed transit nodes dedup announces on `(destination_hash, ratchet_pub)` tuples and that a non-rotating client becomes invisible to the mesh after one announce. That was wrong on the mechanism: upstream's `RATCHET_INTERVAL = 30 min` × `ANNOUNCE_INTERVAL = 5–15 min` means most upstream announces share a ratchet across 2–6 emissions, so if relays really dropped on `ratchet_pub` equality, upstream wouldn't function. The actual win observed in the bootstrap test (per `agent.md` §5) was incidental — the fix that rotated ratchets per announce also rotated `random_hash`, and it was the latter that mattered.

#### 7.3.1 Rotation cadence

Upstream `Destination.rotate_ratchets()` (`RNS/Destination.py:252-259` → `def rotate_ratchets(self):`) runs on every announce but is a no-op unless `RATCHET_INTERVAL = 30*60s` has elapsed since the last rotation:

```python
def rotate_ratchets(self):
    if now > self.latest_ratchet_time + self.ratchet_interval:
        new_ratchet = Identity._generate_ratchet()
        self.ratchets.insert(0, new_ratchet)
        ...
```

So a Sideband emitting an announce every 10 minutes generates a new ratchet at most every 30 minutes (3 announces per ratchet). Path-response announces and periodic announces both call `rotate_ratchets()` and both go through this no-op-if-recent gate.

#### 7.3.2 What MUST be unique per announce

For your destination to remain visible across multiple announces, what MUST change between back-to-back emissions is **`random_hash`**, not `ratchet_pub`. Per §4.1, `random_hash` is constructed as:

```python
random_hash = get_random_hash()[:5] + int(time.time()).to_bytes(5, "big")
```

So as long as you regenerate the first 5 random bytes per announce (which any sensible implementation does), upstream's replay defence accepts each announce as fresh regardless of whether the ratchet rotated. A clean-room client that hard-coded `random_hash` to a constant value would be invisible after the first announce; one that uses fresh random bytes per announce is visible regardless of ratchet rotation cadence.

#### 7.3.3 Per-announce ratchet rotation is fine but not required

Implementations MAY rotate the ratchet on every announce — the only cost is more frequent ratchet-ring growth (capped by §7.4 `RATCHET_COUNT = 512`) and slightly more CPU. They MAY also follow upstream's at-most-every-30-minutes pattern. Either is interop-correct.

What MUST be stable across all rotations: the long-term encryption / signing keys and the `identity_hash` / `destination_hash`. Rotating those means contacts have to re-discover you (different `dest_hash`, no path table entry).

#### 7.3.4 Path-response announces SHOULD reuse the current ratchet

When fulfilling a `path?` request via `Destination.announce(path_response=True, tag=tag)` (§7.2.4), implementations SHOULD reuse the current ratchet rather than rotate. Rotation cadence is governed by §7.3.1 (the 30-minute window), not by inbound `path?` arrivals — a leaf burst-rotating on a flood of identical-target path? requests would burn through ratchet-ring slots without any forward-secrecy benefit, since the announces are all going to the same in-flight requester. Upstream's `rotate_ratchets()` no-op-if-recent gate enforces this implicitly; a clean-room implementation should mirror the behaviour explicitly.

#### 7.3.5 Ratchet-less announces are always accepted

Emitting `context_flag = 0` (no `ratchet_pub` field, body layout per §4.5 step 1, second branch) is interop-correct against every RNS 1.x receiver. `validate_announce` parses both layouts unconditionally; there are no upstream peers that strict-reject ratchet-less announces. At the RNS layer the trade-off is **forward secrecy only**: a ratchet-less destination encrypts every opportunistic message to its long-term X25519 key (§3.2 step 2), so a future leak of that long-term privkey decrypts every prior message. Path-table population, signature verification, dest_hash routing, and Link establishment all work unchanged. A new implementation that defers ratchets to v2 should call out the missing forward secrecy in its README. If it receives LXMF, it also needs to accept inbound links (next paragraph). A future RNS major *may* make ratchets mandatory, but that would be a wire-incompatible change announced ahead of time.

**For an LXMF receiver, no ratchet can also mean no opportunistic messages** (verified by `tools/verify_delivery_method_default.py`). The delivery method is the sending app's choice, and LXMF's default is `DIRECT`, however small the message (`LXMF/LXMessage.py:407-408` → `if self.desired_method == None:`). LXMF never turns a `DIRECT` message into an `OPPORTUNISTIC` one. A sending app can see whether a peer announced a ratchet: `RNS.Identity.current_ratchet_id` returns `None` if it did not (`RNS/Identity.py:515` → `def current_ratchet_id(destination_hash):`). An app that requests `OPPORTUNISTIC` only for peers with a ratchet therefore opens a link (§6) to a ratchet-less one, even for a two-byte message. Upstream's own delivery destinations always have ratchets enabled (`LXMF/LXMRouter.py:424` → `delivery_destination.enable_ratchets(`). So:

- A receiver that does not answer LINKREQUESTs SHOULD announce a ratchet. Without one, messages from such apps fail with no trace on the receiver but unanswered LINKREQUESTs.
- A ratchet does not replace link support. Messages too long for one packet, and all messages from apps that leave the default, still arrive over a link.

### 7.4 Ratchet ring (inbound decrypt tolerance)

Senders cache the most recent ratchet they've seen for each destination. If you rotate your ratchet faster than relays propagate the announce, in-flight messages may arrive encrypted to your *previous* ratchet. To decrypt these, keep a ring of recent ratchet privkeys and try each in order during decrypt. The fallback to the long-term identity privkey is the ultimate safety net.

Upstream's default ring size is **`Destination.RATCHET_COUNT = 512`** (`RNS/Destination.py:87` → `RATCHET_COUNT = 512` in RNS 1.6.2), with a minimum rotation interval of `RATCHET_INTERVAL = 30*60` seconds (line 90) and per-ratchet `RATCHET_EXPIRY = 60*60*24*30` seconds (`RNS/Identity.py:72` → `RATCHET_EXPIRY =`). A new ratchet is generated on each `rotate_ratchets()` call and prepended to the in-memory list; `_clean_ratchets` truncates back to `RATCHET_COUNT`. The 512 figure is generous and not a hard interop requirement — it's an in-memory bound on the inbound-decrypt try-list.

A minimal client may keep just the current ratchet privkey, accepting that the brief window between rotation and announce-propagation will lose some messages. Mention the trade-off in your implementation notes.

### 7.5 Periodic re-announce

A path that is in use lasts a long time: `PATH_TIMEOUT` is one week on most interfaces, shorter on access-point and roaming interfaces (§12.4.1). A path nobody has used yet is dropped much sooner, since RNS 1.6: after `UNUSED_PATH_LINGER` = 1.75 h on a transport node and `UNUSED_PATH_LINGER_LEAF` = 12 min on a leaf (§12.4.2). On interfaces slower than 25,000 bit/s, which includes nearly every LoRa setting, both are ten times longer: 17.5 h and 2 h. So a destination that announces once and is then contacted later can find its path already gone, on leaves first. Clients should announce when their connectivity changes and re-announce periodically, normally every 1–6 h; §9.7 has the guidance. Peers that still lack a path fall back to a path request (§7.1).

### 7.6 `TCPServerInterface.OUT` is True by default in practice

`RNS/Interfaces/TCPInterface.py` line 535 sets `self.OUT = False` in the `TCPServerInterface` constructor. This is overridden to `True` by `RNS/Reticulum.py` post-init at line 940-941 for any interface declared in the rnsd config:

```python
if "outgoing" in c and c.as_bool("outgoing") == False: interface.OUT = False
else:                                                  interface.OUT = True
```

Spawned client interfaces (one per connecting TCP client) inherit `OUT` from their parent. So in practice, every TCPServerInterface CAN forward unless the operator explicitly opted out. Do not waste time chasing the constructor's `OUT = False` default; it doesn't hold post-init.

### 7.7 Source

`RNS/Transport.py` `outbound`, `inbound`, `request_path`, `announce`. `RNS/Reticulum.py` `interface_post_init` for the OUT-flag override.

---

## 8. Transport framing

### 8.1 KISS (BLE / serial / RNode link)

```
FEND  = 0xC0    // frame delimiter
FESC  = 0xDB    // escape
TFEND = 0xDC    // escaped FEND  → 0xDB 0xDC
TFESC = 0xDD    // escaped FESC  → 0xDB 0xDD

frame = FEND || cmd_byte || escaped(data) || FEND
```

`cmd_byte` for received/transmitted Reticulum packets is `CMD_DATA = 0x00`. RNode firmware prefixes each received CMD_DATA frame with `CMD_STAT_RSSI = 0x23` (one byte payload, signed value = byte − 157) and `CMD_STAT_SNR = 0x24` (one byte payload, signed Q6.2 → divide by 4 for dB).

Over BLE, KISS frames are split across BLE notifications. A streaming parser MUST accumulate bytes across notifications and emit complete frames only on FEND boundaries.

### 8.2 HDLC (TCP / `rnsd TCPServerInterface`)

```
FLAG = 0x7E
ESC  = 0x7D
ESC_MASK = 0x20

frame = FLAG || escaped(data) || FLAG
escape: 0x7E → 0x7D 0x5E   (FLAG ^ ESC_MASK)
        0x7D → 0x7D 0x5D   (ESC  ^ ESC_MASK)
```

No command byte, no RSSI/SNR sidecar — the HDLC payload IS the raw Reticulum packet. Source: `RNS/Interfaces/TCPInterface.py::HDLC`.

### 8.3 RNode air-frame header and split-packet protocol

The 1-byte header described here lives **between RNodes on the LoRa air-frame**, not on the KISS host channel. The upstream RNode firmware adds it on every TX and strips it on every RX before forwarding the payload to the host as `CMD_DATA`. KISS hosts (RNS, NomadNet, Sideband, etc.) NEVER see this byte. Two RNodes that talk LoRa to each other use it to glue two LoRa frames into one Reticulum packet of up to 508 bytes; an alternative implementation that talks LoRa to an RNode (e.g. clean-room LoRa firmware) MUST construct and parse this header bit-exactly, or its TX will be invisible and its RX will mistake the header byte for the first payload byte.

#### Header byte layout

From `markqvist/RNode_Firmware/Framing.h:105-108`:

```
bit 7..4 : seq         (NIBBLE_SEQ   = 0xF0) — random sequence id, set on each TX
bit 3..1 : reserved    (currently always 0)
bit 0    : FLAG_SPLIT  (NIBBLE_FLAGS = 0x0F, FLAG_SPLIT = 0x01)
SEQ_UNSET = 0xFF                            — sentinel: "no first half buffered"
```

Helpers (`Utilities.h:1218-1224`):

```c
inline bool    isSplitPacket(uint8_t h) { return (h & FLAG_SPLIT); }   // 0x01 mask
inline uint8_t packetSequence(uint8_t h){ return h >> 4; }             // 0..15
```

Constants (`Config.h:59-61`):

```c
#define MTU         508    // max reassembled Reticulum packet payload (2 × 254)
#define SINGLE_MTU  255    // max LoRa frame size (header + up to 254 payload bytes)
#define HEADER_L    1      // header overhead per LoRa frame
```

#### Transmit (`RNode_Firmware.ino:716-742`)

```c
uint8_t header = random(256) & 0xF0;                      // fresh random seq nibble
if (size > SINGLE_MTU - HEADER_L) header |= FLAG_SPLIT;   // split iff payload > 254
LoRa->beginPacket();
LoRa->write(header);
for (i=0; i < size; i++) {
    LoRa->write(tbuf[i]);
    if (written == 255 && isSplitPacket(header)) {        // first frame full
        LoRa->endPacket();
        LoRa->beginPacket();
        LoRa->write(header);                              // SAME header byte on frame 2
        written = 1;
    }
}
LoRa->endPacket();
```

Behavioral facts that matter for interop:

1. **Sequence nibble is randomized on every fresh TX**, not incremented. Two consecutive split packets from the same node will have different (random) seq nibbles. This is the trick a memory-fading reader might recall as "the header rotates between transmissions" — it's per-packet randomization, not a per-retransmit byte rotation. There is no retransmit-driven byte rotation or rechunk; LoRa transmission is fire-and-forget at this layer, and a higher-layer retransmit (e.g. an RNS PROOF timeout firing again) just re-enters this function and gets a fresh random seq nibble.
2. **Both frames of a split share the same header byte byte-for-byte** — same seq nibble, same FLAG_SPLIT bit. The receiver pairs them by exact equality of the seq nibble.
3. **The split point is at exactly 255 bytes total in the LoRa frame** (1 header + 254 payload). The second frame is `header || remainder`, where `remainder` is whatever is left after 254 bytes of payload have been emitted. Maximum reassembled packet payload is `2 × 254 = 508` bytes — Reticulum's `HW_MTU` for the RNode interface is set to match.
4. **Single-frame packets (payload ≤ 254)** still carry the 1-byte header but with `FLAG_SPLIT == 0`. The seq nibble is still random per TX.

#### Receive / reassembly (`RNode_Firmware.ino:359-446`)

State on the receiver: `seq` (default `SEQ_UNSET = 0xFF`) tracks the seq nibble of any buffered first-half. Per inbound LoRa frame:

| Inbound `FLAG_SPLIT` | Buffered `seq` state | Inbound seq | Action |
|---|---|---|---|
| 1 | `SEQ_UNSET` (none) | any | Buffer this frame as the first half. Store its seq. |
| 1 | matches inbound seq | == buffered | Append. **Reassembly complete**. Reset buffer. |
| 1 | doesn't match | != buffered | Discard buffered first-half. Replace with this frame as a new first-half. |
| 0 | `SEQ_UNSET` (none) | n/a | Deliver this single-frame packet directly. |
| 0 | first-half present | n/a | Discard the buffered first-half; deliver this single-frame packet. |

In other words: the receiver holds **at most one** in-progress first-half, keyed by its random seq nibble. Any inbound frame that doesn't match (different seq, or non-split, or simply a long enough silence) replaces or discards it.

#### Reassembly timeout — implementation-defined

Upstream RNode firmware does **not** have an explicit time-based timeout for a buffered first-half — it relies on subsequent traffic (any inbound frame) to clear stale state via the table above. A clean-room receiver may add a defensive timeout that discards a buffered first half if no second half arrives in time. That is implementation-private, and the window must cover the airtime of the longest second half at the slowest radio settings in use: a too-short timeout loses split packets that an upstream RNode receiver, which has no timeout, would reassemble as long as no other LoRa traffic landed in between.

A new alternative implementation should either match upstream's "no explicit timeout" or pick a value tied to the worst-case airtime of two `SINGLE_MTU` frames at the configured SF/BW, not a flat 500 ms.

#### Sequence-collision airtime ceiling

Because the seq nibble is 4 bits of randomness chosen per TX, two unrelated split packets from the same sender that overlap in time at any receiver will collide with probability 1/16 per pair. At sane LoRa duty cycles this is a non-issue, but it bounds the protocol — a sender that emits split packets back-to-back faster than the air can ferry them risks a reassembled packet that mixes halves of two distinct senders' outputs. The receiver has no way to detect this short of validating the resulting Reticulum packet (which a corrupt mix would fail at the HMAC step). Don't burst.

#### Source map

| File | What it pins down |
|---|---|
| `RNode_Firmware/Framing.h:105-108` | `NIBBLE_SEQ`, `NIBBLE_FLAGS`, `FLAG_SPLIT`, `SEQ_UNSET` constants |
| `RNode_Firmware/Config.h:59-61` | `MTU`, `SINGLE_MTU`, `HEADER_L` |
| `RNode_Firmware/Utilities.h:1218-1224` | `isSplitPacket`, `packetSequence` accessors |
| `RNode_Firmware/RNode_Firmware.ino:716-742` | TX-side header construction and split logic |
| `RNode_Firmware/RNode_Firmware.ino:359-446` | RX-side reassembly state machine |

### 8.4 RNode KISS configuration handshake

§8.1 covers the KISS framing between a host and an RNode. This section covers the **commands** a host issues over that framing to bring up an RNode and configure its radio. Before any Reticulum DATA packet can flow, every command listed here must succeed in approximately the order listed.

The canonical reference is `RNS/Interfaces/RNodeInterface.py` (the Python host driver) plus `RNode_Firmware/Framing.h` (the firmware-side command codes).

#### 8.4.1 Command-byte inventory

Each KISS frame is `FEND || cmd_byte || escaped_payload || FEND` (§8.1). The cmd_byte values used during configuration:

| Hex | Name | Direction | Purpose |
|---|---|---|---|
| `0x00` | `CMD_DATA` | both | Reticulum packet payload (the steady-state command after configuration is done) |
| `0x01` | `CMD_FREQUENCY` | host → RNode | Set radio frequency in Hz; payload is 4-byte big-endian uint32 |
| `0x02` | `CMD_BANDWIDTH` | host → RNode | Set radio bandwidth in Hz; payload is 4-byte big-endian uint32 |
| `0x03` | `CMD_TXPOWER` | host → RNode | Set TX power in dBm; payload is 1 byte |
| `0x04` | `CMD_SF` | host → RNode | Set spreading factor; payload is 1 byte (typically 7..12) |
| `0x05` | `CMD_CR` | host → RNode | Set coding rate denominator; payload is 1 byte (typically 5..8 for `4/5`..`4/8`) |
| `0x06` | `CMD_RADIO_STATE` | host → RNode | `0x00 = OFF`, `0x01 = ON` (turn the modem on after config) |
| `0x07` | `CMD_RADIO_LOCK` | host → RNode | Lock the radio against further config changes |
| `0x08` | `CMD_DETECT` | both | Hardware detect ping/pong (see §8.4.3 below) |
| `0x09` | `CMD_IMPLICIT` | host → RNode | Toggle implicit-header LoRa mode (advanced) |
| `0x0A` | `CMD_LEAVE` | host → RNode | Tell the RNode the host is disconnecting; payload `0xFF` |
| `0x0B` | `CMD_ST_ALOCK` | host → RNode | Short-term airtime limit; payload is 2 bytes big-endian uint16 of (limit × 100) |
| `0x0C` | `CMD_LT_ALOCK` | host → RNode | Long-term airtime limit; same encoding as ST_ALOCK |
| `0x0F` | `CMD_READY` | RNode → host | Boot complete signal |
| `0x21` | `CMD_STAT_RX` | RNode → host | RX-counter status |
| `0x22` | `CMD_STAT_TX` | RNode → host | TX-counter status |
| `0x23` | `CMD_STAT_RSSI` | RNode → host | RSSI sidecar for the next CMD_DATA frame; `dBm = byte − 157` |
| `0x24` | `CMD_STAT_SNR` | RNode → host | SNR sidecar; signed Q6.2 → `dB = byte / 4` |
| `0x26` | `CMD_STAT_PHYPRM` | RNode → host | Reports current frequency/bandwidth/SF/CR back; used for verification |
| `0x40` | `CMD_RANDOM` | both | Get random bytes from the RNode's hardware RNG |
| `0x47` | `CMD_BOARD` | RNode → host | Reports board model code |
| `0x48` | `CMD_PLATFORM` | RNode → host | Reports MCU platform code |
| `0x49` | `CMD_MCU` | RNode → host | Reports MCU variant code |
| `0x50` | `CMD_FW_VERSION` | RNode → host | Reports firmware version (2 bytes: major, minor) |
| `0x55` | `CMD_RESET` | host → RNode | Hard-reset the RNode; payload `0xF8` (`CMD_RESET_BYTE`) |

Full inventory in `RNode_Firmware/Framing.h:24-95`. The configuration handshake uses the bolded subset.

#### 8.4.2 Bring-up sequence

Adapted from `RNodeInterface.initRadio` (`RNS/Interfaces/RNodeInterface.py:479-490` → `def initRadio(self):`):

```
1. Open serial port (or BLE GATT, or whatever bearer)
2. Optionally: hard_reset()           — CMD_RESET 0xF8 (2.25s wait afterwards)
3. detect()                            — CMD_DETECT + CMD_FW_VERSION + CMD_PLATFORM + CMD_MCU
4. (RNode replies asynchronously with CMD_DETECT 0x46, CMD_FW_VERSION, CMD_PLATFORM,
    CMD_MCU, CMD_BOARD over multiple frames — host correlates by command byte)
5. setFrequency()                      — CMD_FREQUENCY + 4B big-endian Hz
6. setBandwidth()                      — CMD_BANDWIDTH + 4B big-endian Hz
7. setTXPower()                        — CMD_TXPOWER + 1B dBm
8. setSpreadingFactor()                — CMD_SF + 1B
9. setCodingRate()                     — CMD_CR + 1B
10. setSTALock() / setLTALock()        — optional airtime limits
11. setRadioState(RADIO_STATE_ON)      — CMD_RADIO_STATE + 0x01
12. (RNode now in operational state; CMD_DATA frames flow in both directions)
```

The order matters: most firmwares accept config commands only while the radio is OFF (steps 5-10 must precede step 11). Setting parameters after `RADIO_STATE_ON` either silently fails or requires a `RADIO_STATE_OFF` round-trip first depending on firmware version. A clean-room driver should always set the radio OFF (or be in initial-boot state where it's OFF by default) before reconfiguring.

#### 8.4.3 The `CMD_DETECT` exchange

```
host → RNode :  FEND CMD_DETECT(0x08) DETECT_REQ(0x73) FEND
RNode → host :  FEND CMD_DETECT(0x08) DETECT_RESP(0x46) FEND
```

`DETECT_REQ = 0x73` and `DETECT_RESP = 0x46` are at `RNode_Firmware/Framing.h:99-100`. The two-byte exchange tells a host "yes, this thing on the other end of the serial port is an RNode and it's awake". The host follows up immediately with `CMD_FW_VERSION`, `CMD_PLATFORM`, `CMD_MCU` queries — those queries each have a single `0x00` placeholder byte payload (per `RNodeInterface.detect()` line 487) and the RNode replies asynchronously with the same command code carrying the actual answer.

A host driver should accumulate replies for ~1-2 seconds after sending `detect()` before assuming detection failed. The replies arrive in unpredictable order because the firmware fires them off as it produces each value.

`CMD_FW_VERSION`'s payload format is 2 bytes: `[major, minor]`. RNS rejects RNode firmware older than its `REQUIRED_FW_VER_MAJ` / `REQUIRED_FW_VER_MIN` constants and aborts the bring-up. A clean-room driver should at minimum log the version for diagnostics.

#### 8.4.4 4-byte big-endian numerics

`CMD_FREQUENCY` and `CMD_BANDWIDTH` payloads are unsigned 32-bit integers in big-endian byte order:

```python
c1 = self.frequency >> 24
c2 = self.frequency >> 16 & 0xFF
c3 = self.frequency >> 8  & 0xFF
c4 = self.frequency       & 0xFF
data = KISS.escape(bytes([c1, c2, c3, c4]))
```

The byte values are KISS-escaped before transmission per §8.1 (e.g. a frequency of `0xC0...` would have its leading `0xC0` byte escaped to `0xDB 0xDC`).

`CMD_TXPOWER`, `CMD_SF`, `CMD_CR`, `CMD_RADIO_STATE` payloads are single bytes, also subject to KISS escaping.

#### 8.4.5 Receive sidecar metadata

Every CMD_DATA frame from the RNode is preceded by two short metadata frames in the same byte stream (§8.1 already mentions this; the encoding):

```
FEND CMD_STAT_RSSI(0x23) <rssi_byte>  FEND
FEND CMD_STAT_SNR(0x24)  <snr_byte>   FEND
FEND CMD_DATA(0x00)      <data...>    FEND
```

Decode:

- `RSSI in dBm = rssi_byte - 157` (e.g. `rssi_byte = 50` means `-107 dBm`).
- `SNR in dB = (signed)snr_byte / 4` — `snr_byte` is interpreted as signed two's-complement Q6.2 fixed-point. So `0x10 (16) = 4 dB`, `0xF0 (-16) = -4 dB`, etc.

A host driver must cache the most recent RSSI/SNR pair and apply it to the next CMD_DATA frame. If it processes CMD_DATA before the sidecars arrive (e.g. the byte stream re-ordered them across an unreliable link), RSSI/SNR will be from the *previous* packet. In practice the firmware emits them in a tight sequence within microseconds, so reordering is only a concern over BLE notification boundaries (§8.1 closing paragraph).

### 8.5 RNode CSMA / airtime accounting

Real LoRa networks need carrier-sense and airtime budgets to avoid stepping on each other. The RNode firmware implements both server-side; the host is mostly told what's happening via `CMD_STAT_CHTM` (channel-time-metric, `0x25` in `Framing.h:45`) and chooses whether to inform the application.

#### 8.5.1 Airtime caps (`CMD_ST_ALOCK` / `CMD_LT_ALOCK`)

The host can set per-channel airtime limits via:

- **`CMD_ST_ALOCK`** (`0x0B`): short-term airtime lock. Payload is 2 bytes big-endian uint16 of `(limit_percent × 100)` — so `0x0B B8 = 3000 = 30.00%`. Default in `RNS/Reticulum.py` is `Reticulum.ANNOUNCE_CAP = 2` (= 2% airtime cap on transmissions, encoded as `0x00C8`).
- **`CMD_LT_ALOCK`** (`0x0C`): long-term version, same encoding. Long-term window length is firmware-private (typically 1 hour).

Once the cap is exceeded the firmware simply refuses to transmit and reports `CMD_ERROR ERROR_QUEUE_FULL (0x04)` if the host queues additional packets. A clean-room driver should treat these errors as backpressure and queue at the application layer rather than retry-spinning at the KISS layer.

#### 8.5.2 Pre-TX carrier sense

Before transmitting, RNode firmware listens on the configured frequency for a short window and aborts the TX if it detects an in-progress LoRa preamble — Listen-Before-Talk. The exact CSMA windowing is firmware-private; a clean-room implementation that talks LoRa via RadioLib (rather than via an RNode) needs to implement its own LBT to avoid stepping on RNodes and other peers. The reference implementation in `markqvist/RNode_Firmware/RNode_Firmware.ino:683-712` (the `add_airtime` accumulator and channel-utilisation tracking) is the canonical algorithm.

For host-side use cases — i.e. a Reticulum client driving an RNode — the firmware handles all CSMA invisibly and the host should not attempt its own. Host-side rate limiting at the announce-cap layer (§4.5 SHOULD-rule for ingress, and `Reticulum.ANNOUNCE_CAP` for outbound) is sufficient.

### 8.6 AutoInterface multicast discovery (LAN auto-detect)

`AutoInterface` is the IPv6-multicast-based protocol Reticulum nodes use to discover each other on a LAN with zero configuration. Drop a node on any IPv6-capable network, configure `[[Default Interface]] type = AutoInterface`, and it finds peers automatically — no static IPs, no rendezvous server.

The reference implementation is `RNS/Interfaces/AutoInterface.py` (~700 lines). This section specifies the wire-visible bits a clean-room implementation needs.

#### 8.6.1 IPv6 multicast group derivation

`AutoInterface.py:203-213` → `self.group_hash =`. Each AutoInterface mesh is identified by a `group_id` (default `b"reticulum"`); the actual multicast address is derived from a SHA-256 of the group_id:

```python
group_hash = SHA256(group_id)                     # 32 bytes

# Build the lower 7 hextets from group_hash bytes [2..14]:
gt  = "0"
gt += ":" + f"{(g[3]+(g[2]<<8)):02x}"            # bytes [2:4]
gt += ":" + f"{(g[5]+(g[4]<<8)):02x}"            # bytes [4:6]
gt += ":" + f"{(g[7]+(g[6]<<8)):02x}"            # bytes [6:8]
gt += ":" + f"{(g[9]+(g[8]<<8)):02x}"            # bytes [8:10]
gt += ":" + f"{(g[11]+(g[10]<<8)):02x}"          # bytes [10:12]
gt += ":" + f"{(g[13]+(g[12]<<8)):02x}"          # bytes [12:14]

mcast_discovery_address = "ff" + multicast_address_type + discovery_scope + ":" + gt
```

Where:

| Field | Default | Value bits |
|---|---|---|
| `multicast_address_type` | `"1"` (temporary) — alt `"0"` (permanent) | 4 bits, `RFC 4291` flags |
| `discovery_scope` | `"2"` (link-local) | 4 bits, IPv6 scope: `"2"=link, "4"=admin, "5"=site, "8"=org, "e"=global` |

So with the default `group_id = b"reticulum"`, default `multicast_address_type = "1"`, default `discovery_scope = "2"`, and `SHA256(b"reticulum")[2:14]` filling the lower hextets, every default-config Reticulum node on the same link-local subnet finds the same multicast address.

#### 8.6.2 UDP ports

`AutoInterface.py:47-48` → `DEFAULT_DISCOVERY_PORT =`:

| Port | Default | Use |
|---|---|---|
| `discovery_port` | `29716` (UDP) | Periodic discovery announces from each peer; receivers learn other peers' link-local IPv6 addresses by their incoming source addr. |
| `unicast_discovery_port` | `discovery_port + 1` = `29717` | **Reverse peering.** Every `reverse_peering_interval` each node unicasts its discovery token (§8.6.4) to every known peer on this port (`RNS/Interfaces/AutoInterface.py:404-405` → `if now > last_outbound+self.reverse_peering_interval:`). The receiver authenticates it exactly like a multicast token, so peering still works where multicast reaches only one direction. |
| `data_port` | `42671` (UDP) | Once peers know each other's addresses, actual Reticulum packets flow as plain UDP datagrams between them on this port. |

A clean-room implementation MUST listen on the discovery port for inbound multicast packets and the data port for inbound unicast packets, and emit periodic announces to the multicast address+port.

#### 8.6.3 Discovery cadence

`AutoInterface.py:61-64` → `PEERING_TIMEOUT =`:

| Constant | Value | Meaning |
|---|---|---|
| `ANNOUNCE_INTERVAL` | `1.6s` | Each AutoInterface emits a discovery announce on this cadence. |
| `PEERING_TIMEOUT` | `22.0s` | A peer not heard from within this window is dropped. ×1.25 on Android (`:151-152` → `if RNS.vendor.platformutils.is_android():`). |
| `reverse_peering_interval` | `ANNOUNCE_INTERVAL × 3.25` = `5.2s` | Cadence of the unicast reverse-peering token to each known peer (§8.6.2) (`:147` → `self.reverse_peering_interval = self.announce_interval*3.25`). |
| `PEER_JOB_INTERVAL` | `4.0s` | Cadence of the per-interface peer-management job (eviction, rediscovery). |
| `MCAST_ECHO_TIMEOUT` | `6.5s` | An echo is our own token arriving back from one of our own link-local addresses. If none arrives within this window on a physical interface, that interface is flagged as having lost carrier. |

The 1.6s + 22s pairing means a new node is discovered within ~1.6s of join (as soon as one announce cycle completes from any existing peer); a departing node is forgotten within ~22s of last contact. Both bounds are implementation-private, but a clean-room with radically different values may have visible interop quirks (peer flap if you announce too rarely; bandwidth waste if too often).

#### 8.6.4 Discovery announce body format

The discovery announce is a plain UDP datagram on the multicast address and discovery port. Its body is a **32-byte token**, nothing else: no MTU, no IFAC (`RNS/Interfaces/AutoInterface.py:504-507` → `def peer_announce(self, ifname):`):

```
token = SHA-256(group_id || link_local_address)     # 32 bytes
```

`link_local_address` is the sender's own link-local IPv6 address on that physical interface, as the UTF-8 text upstream uses for it (for example `fe80::1c2b:3cff:fe4d:5e6f`, without a `%ifname` suffix). The reverse-peering unicast (§8.6.2) carries the same token (`:490-493` → `def reverse_announce(self, ifname, peer_addr):`).

The receiver takes the first 32 bytes and compares them with `SHA-256(group_id || source_address)`, computed from the datagram's own source address. It adds the sender as a peer only on a match (`:368-372` → `peering_hash = data[:RNS.Identity.HASHLENGTH//8]`). So the token proves group membership and binds it to the sending address; a node in a different group, or one replaying another node's token from its own address, is ignored. Bytes after the first 32 are ignored. A token from one of the receiver's own addresses counts as a multicast echo (§8.6.3), not a peer. Discovery packets are accepted only after the interface's initial peering wait of `ANNOUNCE_INTERVAL × 1.2` = 1.92 s (`:332` → `peering_wait = self.announce_interval*1.2`).

A clean-room AutoInterface MUST send exactly this token. A different body, such as a msgpack blob, is never accepted by an upstream peer.

#### 8.6.5 Once peers are discovered

After the discovery handshake establishes that two nodes are in the same Reticulum group on the same physical link, all subsequent Reticulum packet traffic flows as **plain UDP datagrams** on the data port (`42671` by default), unicast between the discovered link-local IPv6 addresses. There's no per-packet framing beyond the UDP envelope — each datagram body is one complete Reticulum packet (§2). Out-of-order delivery is handled by Reticulum's normal dedup and (where present) Link sequencing; UDP packet loss is masked by Reticulum's PROOF receipts and Resource sliding-window retransmits.

Effective HW_MTU is `1196` bytes (`AutoInterface.HW_MTU`, line 44) — chosen to fit comfortably within standard Ethernet MTU minus IPv6/UDP overhead.

#### 8.6.6 IFAC integration

If the AutoInterface is configured with `network_name` / `passphrase` (IFAC), every peer interface it spawns inherits the same IFAC settings (`RNS/Interfaces/AutoInterface.py:567-569` → `spawned_interface.ifac_size = self.ifac_size`), so every Reticulum packet on the data port carries an IFAC and is checked with the standard Transport-level mechanism (`RNS/Transport.py:2075-2101` → `# If interface access`). Discovery (§8.6.4) does not involve IFAC at all. So peers with mismatched IFAC settings still discover each other and exchange data datagrams, but each drops the other's packets.

#### 8.6.7 Source map

| File | What |
|---|---|
| `RNS/Interfaces/AutoInterface.py:43-72` → `class AutoInterface(Interface):` | Default ports, group_id, scope/address-type constants, intervals |
| `RNS/Interfaces/AutoInterface.py:203-213` → `self.group_hash =` | Multicast address derivation from `SHA256(group_id)` |
| `RNS/Interfaces/AutoInterface.py:108+` | Per-interface socket setup (multicast join, unicast bind) |
| `RNS/Interfaces/AutoInterface.py::peer_announce`, `::reverse_announce` | Discovery token emission (multicast, and reverse-peering unicast) |
| `RNS/Interfaces/AutoInterface.py::discovery_handler` | Token check against the source address; echo detection |
| `RNS/Interfaces/AutoInterface.py::peer_jobs` | Peer aging, reverse peering, multicast-echo timeout |

Verified by `tools/verify_auto_interface.py` (no real sockets: a fake socket module records what is sent).

---

## 9. Implementation gotchas

The findings here cost the most debugging hours per insight ratio. They're not in the upstream manual.

### 9.1 LXMF `source_hash` is the destination hash, not the identity hash

The 16-byte `source_hash` field in an LXMF body is the sender's destination hash (`SHA256(name_hash || identity_hash)[:16]`), NOT the raw 16-byte identity hash. Sending the identity hash here means the recipient can't look you up in their contacts (which are keyed by destination hash) and the conversation gets orphaned.

### 9.2 Web Crypto and JCA AES-CBC auto-pad PKCS#7 — do not pad manually

Both browser `window.crypto.subtle.encrypt({name:"AES-CBC", iv}, key, plaintext)` and JCA's `Cipher.getInstance("AES/CBC/PKCS5Padding")` apply PKCS#7 padding automatically. Manually padding before calling them produces double-padded ciphertext (16 garbage bytes added) that decrypts to plaintext + a trailing PKCS#7 block which the receiver can't strip cleanly.

### 9.3 RNS bundles `umsgpack` — encode display names as `bytes`, not `str`

`RNS/vendor/umsgpack.py` is locked to behaviors regardless of system msgpack:

- `_pack_string` (Python `str`) → `0xa0|len`/`0xd9`/`0xda`/`0xdb` (fixstr/str8/str16/str32)
- `_pack_binary` (Python `bytes`) → `0xc4`/`0xc5`/`0xc6` (bin8/bin16/bin32)
- `_unpack_string` decodes to Python `str` via `bytes.decode("utf-8")`
- `_unpack_binary` returns raw Python `bytes`

The downstream parser at `LXMF/LXMF.py:170` → `decoded = dn.decode("utf-8").replace("\x00",` does `dn.decode("utf-8")` on the unpacked first element. This works only when `dn` is `bytes`. If a producer wrote a `str`-encoded name (fixstr), umsgpack returns Python `str`, `.decode()` raises `AttributeError`, the parser swallows it and returns `None` → no display name.

**Implementation rule:** encode the display name field as msgpack `bin` (Python `bytes` equivalent), never `str`. Upstream LXMRouter does this correctly via `display_name.encode("utf-8")` before packing.

### 9.4 Display name preservation across re-announces

Inbound announce ingestion code that uses

```
new_name = extracted ?? known_label ?? ""
merged   = (new_name).ifBlank { existing.name ?? "" }
```

clobbers a real cached name with the placeholder `known_label` (e.g. "LXMF delivery") whenever a minimal re-announce arrives without `app_data`. The next full announce restores it. Symptom: contacts blink to placeholder names briefly during/after activity.

Correct priority order: `extracted ?? existing ?? known_label ?? ""`. The known label fallback is for completely unknown destinations only.

### 9.5 Self-announce echo

If the operator runs both an originating client and a transport node on the same machine (or the same RNode loops back its own emissions), a client will receive its own announce and may add itself to the contact list. Filter announces whose `dest_hash == our_dest_hash` before ingestion.

### 9.6 Clockless sender timestamps

LoRa devices without an RTC will populate the LXMF `timestamp` field with seconds-since-boot (small integers like 30, 90720). Treat any timestamp before 2020-01-01 (`1577836800`) as "no clock" and substitute the local receive time. Otherwise messages from clockless devices appear at January 1 1970 in the inbox.

### 9.7 Periodic re-announce is non-optional

A path does not live forever after one announce. Its TTL is long: `PATH_TIMEOUT` (1 week) on a default interface, 1 day in access-point mode, 6 hours in roaming mode (§12.4.1). But since RNS 1.6 a path that no traffic has used is evicted much sooner: after 1.75 h on a transport node and 12 min on a leaf, or 17.5 h and 2 h when the path runs over an interface slower than 25,000 bit/s (§12.4.2). A peer that learned your path but has not yet sent to you will usually have lost it by the time it does. It then needs a path request (§7.1) that you answer (§7.2), or a fresh announce from you. A periodic re-announce keeps paths present across the mesh. (See also §7.5.) Verified by `tools/verify_transport_paths.py`.

Upstream enforces no cadence on the announcing side, but its advice is clear. The Reticulum 1.6.2 manual ([Announce Rate Control](https://github.com/markqvist/Reticulum/blob/1.6.2/docs/source/interfaces.rst#announce-rate-control)) says most applications can announce at start "and then only once every 6 hours or so", and that an application that seems to need more than one announce an hour is "most likely doing something wrong". It allows that very fast networks can support more. The defaults agree: `lxmd`'s example config suggests 6 h for its delivery destination (`LXMF/Utilities/lxmd.py:1163` → `# announce_interval = 360`), interface *discovery* announces default to 6 h (`RNS/Reticulum.py:1211` → `if discovery_announce_interval ==`), and transport-management announces go out every 2 h (`RNS/Transport.py:371` → `mgmt_announce_interval =`).

**Transport nodes hold you to about one announce an hour.** By default a transport node rebroadcasts a destination's announces at most once per 3600 s, after a grace of 5 early ones (§12.3.4). A faster timer therefore reaches few nodes beyond those that hear you directly. It also uses up the grace: when you then move and announce from the new location, that announce may not be relayed.

So announce on events, and use the timer only as a backstop:

| Situation | RECOMMENDED |
|---|---|
| Any node | Announce at start, and when an interface comes up or reconnects |
| Stationary | Every 1–6 h. Hourly is the fast end; go longer on slow settings or busy channels (see below) |
| Moving between relays or gateways | Announce when connectivity changes. If the application cannot detect that, a 10–15 min timer, only while moving |
| Fast interface, peers in direct range | 5–10 min is acceptable while active; suppress while suspended |

The events and ranges in this table are guidance. The 1–6 h range follows the upstream advice above; the moving and direct-range timers are a judgement, not upstream values. Between announces, a peer whose unused path has lapsed recovers it with a path request, so answering those (§7.2) matters more than a short timer.

**On slow interfaces, budget announces by airtime.** An RNode's on-air bitrate is (`RNS/Interfaces/RNodeInterface.py:699-701` → `self.bitrate = self.r_sf * (`):

```
bitrate = SF * (4 / CR) / (2^SF / (BW_Hz / 1000)) * 1000     # CR = 5..8
airtime = announce_bytes * 8 / bitrate                       # per transmission, preamble not included
```

Every relay that rebroadcasts the announce spends that airtime again, on the same channel. For a 250-byte announce every 10 minutes, one transmission costs:

| Radio setting | Bitrate | Airtime | Share of the channel |
|---|---|---|---|
| SF8 / 125 kHz / 4:5 | 3125 bit/s | 0.6 s | 0.11% |
| SF10 / 250 kHz / 4:5 | 1953 bit/s | 1.0 s | 0.17% |
| SF12 / 125 kHz / 4:8 | 183 bit/s | 10.9 s | 1.8% |

Multiply by the number of announcing destinations and by the number of relays in range. At SF12 / 125 kHz / 4:8, ten destinations at that cadence fill 18% of the channel before any relay repeats them. Hourly announces cost a sixth of this.

Announcing more often has no benefit for ratchets either: they rotate at most every 30 min (§7.3.1).

### 9.8 The destination hash uses the bare app-name string

An earlier-vintage bug in several implementations was to include the identity's hex hash in the `name_hash` input. `expand_name` in upstream Python takes an `identity` parameter and conditionally appends the identity hex IF the identity is non-None — but the Destination construction path passes `identity = None`. The `name_hash` MUST be `SHA256(plain_app_name_string)[:10]`, nothing more. (See also §1.2.)

### 9.9 Diagnostic: rx-log every inbound packet at the engine entry

A single line of the form

```
rx <size>B H<1|2> <PT> dest=<hex> ctx=0x<hex> hops=<n>
```

logged before any filtering converts hours of "messages aren't arriving" debugging to seconds. Without it, packets dropped by `if (dest != ours) return` vanish silently and look identical to "the bytes never arrived". Symmetric `tx` logging on outbound is similarly cheap insurance.

---

## 10. Resource fragmentation protocol

A **Resource** transfers a payload that exceeds the per-packet content limit of an established Reticulum Link. It is the only way to carry an LXMF body, NomadNet page, or file too large for one Link packet (§10.1 gives the exact limits) over a Link. Resource is built **on top of** an active Link — it relies on the Link's session key for encryption (§3.1 link-derived form) and on the Link's bidirectional DATA channel for control traffic.

The complete reference is `RNS/Resource.py` (1376 lines in RNS 1.6.2); `RNS/Packet.py:74-79` → `RESOURCE_ADV = 0x02` defines the context constants. This section describes the wire-level invariants a clean-room implementation must respect; many implementation choices (window sizing heuristics, EIFR computation) are private and listed only when their absence would cause an interop break. The transfer timers in §10.10.1 are private too, but getting them wrong kills transfers on slow links, so they are given in full.

The advertisement, hash, part, request, hashmap-update, proof and cancel formats in §10.2–§10.12 are verified by `tools/verify_resource_wire.py`, which drives real upstream transfers and recomputes every hash and ciphertext independently.

### 10.1 When Resource runs

Three triggers in upstream:

1. **`LXMessage.send()` for `DIRECT` method with `representation == RESOURCE`.** Set automatically when `content_size > LINK_PACKET_MAX_CONTENT` (`LXMF/LXMessage.py:432-439` → `if content_size <= single_packet_content_limit:`). `content_size` is `len(packed_payload) - 16` (`LXMF/LXMessage.py:403` → `content_size     = len(packed_payload)-LXMessage.TIMESTAMP_SIZE-LXMessage.STRUCT_OVERHEAD`) and the limit is 319, which works out to a simpler rule: a Resource is used when the **plaintext** §5.2 container, `16 + 16 + 64 + len(packed_payload)`, is larger than 431 bytes. Two readings to avoid: it is not the encrypted size, and 431 is the class constant `Link.MDU`, not the negotiated `link.mdu` (§10.4), so a larger link MTU does not raise it. Verified by `tools/verify_resource_timing.py`.
2. **NomadNet page request fulfillment** — a server returning a page whose body exceeds the link MTU.
3. **Direct file transfers** via `rncp` and similar utilities.

### 10.2 Initiator-side preparation

Given input data and an `RNS.Link` in `ACTIVE` state (`RNS/Resource.py:251-490` → `def __init__(self, data,`):

1. **Optional metadata prefix.** If the caller supplied a `metadata` dict, msgpack-pack it and prepend `length(3 bytes, big-endian uint24) || packed_metadata` to the body. The `has_metadata` (`x`) flag in the advertisement signals this. Receivers strip the prefix during reassembly (line 709-716).
2. **Optional bz2 compression.** If `auto_compress` is true and the data fits within `auto_compress_limit` (default 64 MiB), the body is bz2-compressed and the `compressed` (`c`) flag is set. If compression doesn't shrink the data, the uncompressed form is sent and `c` is cleared.
3. **Random hash prefix.** A 4-byte (`Resource.RANDOM_HASH_SIZE`) random hash is prepended to the (compressed-or-not) body — `Resource.py:413` → `self.data += RNS.Identity.get_random_hash()`/`417`, a fresh `RNS.Identity.get_random_hash()[:4]` call. This prefix is **not** the `r` field, and is **not** part of the `hash` / `expected_proof` input. It is a separate throwaway value that travels inside the encrypted blob; the receiver strips and discards it (§10.8 step 3). The advertisement's `r` field carries a *different* value — `self.random_hash`, generated by its own `get_random_hash()[:4]` call at `Resource.py:448` → `self.random_hash =` — which is the actual integrity-hash and hashmap salt.
4. **Link encryption.** The full `random_hash || (compressed?) data` blob is encrypted using `link.encrypt(...)` — i.e. the link-derived Token form (§3.1), no ephemeral_pub prefix. The `encrypted` (`e`) flag is set.
5. **Hash and proof material** (`Resource.py:448-451` → `self.random_hash =`). All three are computed over the **uncompressed `plaintext`** of this segment: the 3-byte length and packed metadata from step 1 (first segment only), followed by the caller's data (`Resource.py:265-271` → `packed_metadata = umsgpack.packb(metadata)`, `:341` → `if self.has_metadata: data = self.metadata + resource_data`). It is *not* the bz2 body, and *not* the wire blob with the 4-byte prefix from step 3:
   - `random_hash = RNS.Identity.get_random_hash()[:4]` — the value the advertisement's `r` field carries.
   - `hash = SHA256(plaintext || random_hash)` (32 bytes)
   - `truncated_hash = hash[:16]`
   - `expected_proof = SHA256(plaintext || hash)` (32 bytes) — what the receiver will eventually return in the RESOURCE_PRF packet.

   The 4-byte prefix from step 3 is **not** in any of these inputs. The receiver strips the prefix and bz2-decompresses *before* hashing (§10.8 steps 3-5), so the sender must hash the uncompressed, unprefixed `plaintext` for the two sides to agree. A receiver that includes the prefix, or hashes the compressed form, rejects every legitimate Resource as `CORRUPT`.
6. **Part split.** The encrypted body is sliced into parts of size `sdu = link.mtu - HEADER_MAXSIZE - IFAC_MIN_SIZE`. Each part becomes a packed `RNS.Packet(link, part_data, context=RESOURCE)`; the packed wire bytes are stored in `parts[i]` for later sending.

   **`sdu` follows the link's negotiated MTU (§6.6) and therefore differs per link** (`RNS/Resource.py:346-347` → `if self.link.mtu:`). At the base `Reticulum.MTU` of 500 it is 464; on a link whose §6.6 handshake settled 1064 it is 1028. It is **not** the class constant `Resource.SDU` (`RNS/Resource.py:104` → `SDU = RNS.Packet.MDU`), which is fixed at 464 and used only as the fallback when a link reports no MTU at all.

   This is load-bearing in both directions, because **each side computes the part count from its own `sdu`** — the sender as `hashmap_entries = ⌈size / sdu⌉` (`:440` → `hashmap_entries =`) and the receiver as `total_parts = ⌈size / sdu⌉` (`:190` → `resource.total_parts =`). Both derive it from the same negotiated `link.mtu`, so they agree. A receiver that substitutes the fixed 464 disagrees with a 1064-MTU sender about how many parts exist *and* rejects every oversized part it receives. Nothing surfaces as an error — a part that cannot be placed is simply dropped — so the transfer makes no progress and times out looking like an unresponsive peer. See §10.4 for the quantities that behave the opposite way.
7. **Hashmap.** Each part is fingerprinted to `MAPHASH_LEN = 4 bytes`. The full hashmap is `b"".join(map_hashes)`. **Hash collisions within the COLLISION_GUARD_SIZE = 2 × WINDOW_MAX + HASHMAP_MAX_LEN window are detected at construction time** — if two parts hash to the same 4-byte map_hash within that window, the random hash is regenerated and the whole hashmap is recomputed. Without this guard, the receiver can't disambiguate which part it just received from a part-request that named a colliding map_hash.

After preparation: `total_parts = ceil(size / sdu)` (the per-link `sdu` from step 6, `size` the encrypted length); `total_size` includes metadata; `total_segments = ceil(total_size / MAX_EFFICIENT_SIZE)` where `MAX_EFFICIENT_SIZE = 1 MiB - 1 = 1_048_575`.

### 10.3 Wire packet contexts used during a Resource transfer

All of these are sent on the established Link. The packet layer encrypts ADV, REQ, HMU, ICL and RCL bodies with the Link's session key. It does **not** encrypt RESOURCE (0x01) parts: each part is a slice of the resource's own single Token (§10.6), so the packet layer passes it through as-is (`RNS/Packet.py:207` → `elif self.context == Packet.RESOURCE:`). RESOURCE_PRF is an unencrypted PROOF packet (`RNS/Packet.py:201` → `elif self.packet_type == Packet.PROOF and self.context == Packet.RESOURCE_PRF:`).

| Context | Direction | Type | Body |
|---|---|---|---|
| `RESOURCE_ADV (0x02)` | initiator → receiver | DATA | msgpack dict (§10.4) |
| `RESOURCE (0x01)` | initiator → receiver | DATA | one part of the encrypted body, raw |
| `RESOURCE_REQ (0x03)` | receiver → initiator | DATA | request bytes (§10.5) |
| `RESOURCE_HMU (0x04)` | initiator → receiver | DATA | hashmap continuation (§10.7) |
| `RESOURCE_PRF (0x05)` | receiver → initiator | PROOF | `resource_hash(32) || full_proof(32)` |
| `RESOURCE_ICL (0x06)` | initiator → receiver | DATA | resource_hash(32) — initiator cancel |
| `RESOURCE_RCL (0x07)` | receiver → initiator | DATA | resource_hash(32) — receiver reject/cancel |

### 10.4 RESOURCE_ADV — the advertisement

The first packet in the transfer. Body is `umsgpack.packb(dict)` with these keys (`RNS/Resource.py:1370-1398` → `"l": self.l, # Total`):

| Key | Type | Meaning |
|---|---|---|
| `t` | int | **Transfer size** — encrypted byte length on the wire |
| `d` | int | **Data size** — uncompressed byte length of the whole resource, including the metadata prefix. For a split resource this is the total across **all** segments, not this segment's size; every segment's advertisement carries the same value (`RNS/Resource.py:1317` → `self.d = resource.total_size`, `:300` → `self.total_size = data_size + self.metadata_size`) |
| `n` | int | **Number of parts** in this segment |
| `h` | bytes(32) | **Resource hash** — `SHA256(plaintext || random_hash)`, where `plaintext` is this segment's uncompressed data including any metadata prefix (§10.2 step 5) |
| `r` | bytes(4) | **Random hash** prefix |
| `o` | bytes(32) | **Original hash** of the first segment (= `h` if single-segment) |
| `i` | int | **Segment index** (1-based) |
| `l` | int | **Total segments** |
| `q` | bytes(?) or None | **Request id** if this Resource carries the response to a Link REQUEST |
| `f` | int | **Flags byte** (see below) |
| `m` | bytes | **Hashmap fragment** for THIS advertisement segment — up to `HASHMAP_MAX_LEN = ⌊(Link.MDU - 134)/4⌋` = **74** 4-byte map_hashes. Fixed — see the callout below |

The flags byte `f` packs seven booleans (`RNS/Resource.py::ResourceAdvertisement.__init__` → `self.f = 0x00 | self.a << 6 | self.x << 5`; parsed in `::ResourceAdvertisement.unpack` → `adv.a = True if ((adv.f >> 6) & 0x01) == 0x01 else False`):

```
bit 0 : e — encrypted
bit 1 : c — compressed
bit 2 : s — split (multi-segment)
bit 3 : u — is_request (this Resource is the body of a Link REQUEST)
bit 4 : p — is_response (this Resource is the body of a Link RESPONSE)
bit 5 : x — has_metadata
bit 6 : a — application flag (RNS ≥ 1.6)
```

**Bit 6 is new in RNS 1.6.** It is an opaque bit that the creator passes as `Resource(..., app_flag=True)`. RNS carries it into every segment of a split resource and exposes it to the receiver as `resource.app_flag`, but gives it no meaning itself. LXMF 1.3 sets it on resources that carry a `PROPAGATED` message to a propagation node (`LXMF/LXMessage.py::LXMessage.__as_resource` → `app_flag=True`). Earlier RNS ignores the bit, and bit 7 stays unused. Verified by `tools/verify_resource_sizing.py`.

**An advertisement may arrive with an empty `m` (RNS ≥ 1.6).** `ResourceAdvertisement.pack` measures the packed dict against the **link's** `mdu`. If it does not fit, the advertisement is resent with `m = b""`, and `n` and every other key are unchanged (`RNS/Resource.py::ResourceAdvertisement.pack` → `dictionary["m"] = b""`). The receiver then gets segment 0 of the hashmap through the HMU exchange, using the `HASHMAP_IS_EMPTY` request of §10.5. Through RNS 1.5.7 an oversized advertisement raised in `Packet.pack` instead, and a 1.5.7 receiver cancels a transfer whose advertisement carries no map hashes (§10.7), so this fallback only interoperates with RNS ≥ 1.6 receivers.

> ⚠️ **Which Resource quantities follow the negotiated MTU, and which are
> fixed.** §10 uses `link.mtu`, `Link.MDU` and `link.mdu` within a few
> paragraphs of each other. Only the lowercase, instance-level ones move
> with §6.6 negotiation. Getting this backwards fails silently in both
> directions:
>
> | Quantity | Derived from | Per link? | At base MTU |
> |---|---|---|---|
> | `resource.sdu` — part size | `link.mtu` (instance) | **yes** | 464 |
> | `link.mdu` — link payload | `link.mtu` (instance, `Link.update_mdu`) | **yes** | 431 |
> | `Resource.SDU` — fallback only | `RNS.Packet.MDU` (class) | no | 464 |
> | `Link.MDU` | `Reticulum.MTU` (class) | no | 431 |
> | `HASHMAP_MAX_LEN` | `Link.MDU` (class) | no | 74 |
> | `COLLISION_GUARD_SIZE` | `HASHMAP_MAX_LEN` (class) | no | 224 |
>
> `HASHMAP_MAX_LEN` and `COLLISION_GUARD_SIZE` are evaluated once at import
> (`RNS/Resource.py:1279-1281` → `OVERHEAD = 134`) from the **class-level** `RNS.Link.MDU`
> (`RNS/Link.py:74` → `MDU = math.floor((RNS.Reticulum.MTU`; since RNS 1.6 written with `AES256_BLOCKSIZE`, which like `AES128_BLOCKSIZE` is 16, so the value is unchanged), which comes from `Reticulum.MTU` and never from any
> link. They are identical on every link regardless of what was negotiated,
> and implementations **MUST NOT** recompute them from a negotiated MTU.
> §10.7 derives `segment_index = part_index // HASHMAP_MAX_LEN`, so two
> peers using different values disagree about which segment an HMU carries
> and multi-segment transfers stall.
>
> The per-link payload limit is (`RNS/Link.py:624-626` → `def update_mdu(self):`):
>
> ```
> link.mdu = floor((link.mtu - IFAC_MIN_SIZE(1) - HEADER_MINSIZE(19) - TOKEN_OVERHEAD(48)) / 16) * 16 - 1
> ```
>
> That is 431 at MTU 500, 991 at 1064 and 8111 at 8192. The function's first
> line assigns a different value that the second line overwrites. Verified by
> `tools/verify_resource_timing.py`.
>
> The casing is upstream's only signal for this — `Link.MDU` is the class
> constant, `link.mdu` the negotiated instance value. This spec follows the
> same convention.

`HASHMAP_MAX_LEN` matters: the entire hashmap may not fit in one ADV. If `n > HASHMAP_MAX_LEN`, the receiver reconstructs subsequent map segments via RESOURCE_HMU packets after exhausting the first slice (§10.7).

The advertisement is sent once on `Resource.advertise()`. If no part request arrives within `timeout + PROCESSING_GRACE` (1.0 s) of the last copy, it is sent again, up to `MAX_ADV_RETRIES = 4` times (`Resource.py:589-611` → `sleep_time = (self.adv_sent+self.timeout+Resource.PROCESSING_GRACE)-time.time()`). `timeout` is `link.rtt × 6` (`TRAFFIC_TIMEOUT_FACTOR`) unless the creator passed one; `Link.request` passes the request's own timeout to a request Resource (`Link.py:618` → `is_response = False, timeout = timeout)`). After the last copy the sender waits once more, then cancels: `RESOURCE_ICL` and status `FAILED`, so five waits in all.

**A receiver MUST ignore an advertisement for a resource it is already receiving.** Retries mean a receiver can see the same advertisement several times, for example when its first RESOURCE_REQ was lost. Upstream looks up `h` among the link's incoming resources and drops the copy without answering (`Resource.py:226` → `if not resource.link.has_incoming_resource(resource):`); the receiver's own re-request timer (§10.10.1) recovers the lost request. A receiver that restarts the transfer instead throws away its progress on every retry. Both rules verified by `tools/verify_resource_timing.py`.

> **Security: cap `t` and `d` at receive time.** `t` and `d` are the
> sender's claims about how big the resource will be. A misbehaving
> or hostile peer can advertise multi-gigabyte values that a naïve
> receiver will then try to allocate buffers for. Two attack shapes
> matter:
>
> 1. **Direct allocation bomb.** Receiver pre-allocates an output
>    buffer sized from `t` or `d` and OOMs before any chunk arrives.
> 2. **Decompression bomb (when `c = 1`).** A small (~tens of KB)
>    bz2 input legitimately expands to gigabytes. The chunk-count
>    cap from `HASHMAP_MAX_LEN` (§10.4) bounds raw on-wire chunks
>    but does NOT bound the post-decompression buffer.
>
> Implementations SHOULD enforce a per-application cap (a few MiB is
> reasonable for NomadNet pages and propagation `/get` blobs; file
> downloads MAY allow more if the receiver has the budget) and
> reject advertisements with `t` or `d` over the cap before
> responding with the first RESOURCE_REQ. When `c = 1`, the
> decompressor MUST also abort if the running output total exceeds
> the cap (defense in depth — a sender that lies about `d` would
> otherwise bypass the parse-time check). Reference: a receiver
> implementing `delivery_resource_advertised(resource)` returning
> `False` (§5.8.3 / §16.9) is the upstream-blessed way to refuse
> oversized advertisements.
>
> Upstream RNS adopted this cap in 1.1.9 after a CVE-class report:
> `Resource.assemble` uses `bz2.BZ2Decompressor.decompress(data,
> max_length=self.max_decompressed_size)` and rejects the resource
> if `decompressor.eof` is False after the bounded read
> (`RNS/Resource.py:699-704` → `data = data[Resource.RANDOM_HASH_SIZE:]`). The Channel-mode counterpart is
> `Buffer.RawChannelReader` which caps each chunk at
> `RawChannelWriter.MAX_CHUNK_LEN` via the same `max_length` mechanism
> (`RNS/Buffer.py:96-98` → `decompressor = bz2.BZ2Decompressor()`). Clean-room implementations should mirror
> this — a `bz2.BZ2Decompressor.decompress(data, max_length=N)` plus
> `eof` check is the minimum. **Do not use the one-shot
> `bz2.decompress()` API for resource bodies** — it has no output
> bound and will allocate as much memory as the input legitimately
> expands to.
>
> Since RNS 1.3.9 upstream also enforces a hard parse-time bound on
> the advertisement itself: `ResourceAdvertisement.unpack` raises on
> `t > Resource.MAX_EFFICIENT_SIZE * 3` (= 3 × (1 MiB − 1) =
> 3,145,725 bytes; `RNS/Resource.py:1407` → `if adv.t > Resource.MAX_EFFICIENT_SIZE*3:`, `:117` → `MAX_EFFICIENT_SIZE =` in RNS 1.6.2), so
> the ADV is dropped before any allocation. A legitimate per-segment
> `t` never reaches this bound, because senders split anything larger
> than `MAX_EFFICIENT_SIZE` into separately-advertised segments.
>
> **The advertisement caps are only half of it — bound what actually
> arrives, too.** The caps above and §16.9's `n` cap both act at parse
> time, on the sender's *claims*. Nothing in §10 checks the parts
> against those claims afterwards, and upstream imposes no such check:
> `Resource.receive_part` (`RNS/Resource.py:847-945` → `def receive_part(self,`) locates the
> hashmap slot and buffers whatever arrived — no per-part size check,
> no running total. `assemble()` never compares the assembled length
> to `t` either; its only bounds are the bz2 `max_length`
> (`AUTO_COMPRESS_MAX_SIZE`, 64 MiB) and the final integrity-hash
> comparison, both of which run **after** every part is already in
> memory. A peer that advertises a modest `t` and then sends parts
> totalling far more is not caught by anything upstream does.
>
> Two additions, for category-3 implementations that own their
> allocation policy (§17):
>
> 1. **Bound cumulative received bytes against `t`, and abort the
>    transfer on the part that would overrun it.** This is the cheap,
>    airtight one: `t` is already capped at parse time by the callout
>    above, so the bound cannot reject a conformant sender, and it
>    converts "buffer everything, then reject" into "reject on the
>    part that overruns". Prefer this over a per-part bound — it is
>    what actually protects memory.
> 2. **If you additionally bound per-part size, derive the bound from
>    `resource.sdu` — the link's negotiated value — never from the
>    fixed `Resource.SDU`.** This is the trap. The obvious constant is
>    464, which silently breaks every transfer from a peer whose §6.6
>    handshake settled a larger MTU (see the MTU callout in §10.4 and
>    §10.2 step 6). A per-part bound is strictly redundant with (1)
>    for memory purposes; its only value is as a conformance check,
>    and it needs `link.mtu` to be one.

### 10.5 RESOURCE_REQ — receiver requests parts

Sent by the receiver to ask for a window's worth of specific parts (`Resource.py:939-999` → `if self.very_slow_rate_rounds`). Body layout:

```
hashmap_exhausted_flag(1)  || [last_map_hash(4) if exhausted]
|| resource_hash(32)
|| requested_map_hashes(N × 4 bytes)
```

Where:

- `hashmap_exhausted_flag` is `0x00 (HASHMAP_IS_NOT_EXHAUSTED)` if the receiver still has unrequested map_hashes from the most-recently-known hashmap segment, or `0xFF (HASHMAP_IS_EXHAUSTED)` if it has consumed all of them and needs the next hashmap segment. Since RNS 1.6 there is a third value, `0xFE (HASHMAP_IS_EMPTY)`. The receiver sends it when the advertisement carried an empty `m` (§10.4) and it therefore knows no map hash at all. A `0xFE` request has **no** `last_map_hash` field, and it requests no parts (`RNS/Resource.py::request_next` → `hashmap_exhausted = Resource.HASHMAP_IS_EMPTY`). The sender answers with the RESOURCE_HMU for segment 0 and skips the boundary check of §10.7 (`RNS/Resource.py::request` → `if request_data[0] == Resource.HASHMAP_IS_EMPTY:`).
- If `exhausted == 0xFF`, the request continues with the **last** map_hash the receiver knows from the current segment (4 bytes). The sender uses this to determine which segment of the hashmap to send back via RESOURCE_HMU.
- `resource_hash` is the 32-byte `h` from the advertisement.
- The trailing `requested_map_hashes` is a concatenation of `N` × 4-byte map_hashes the receiver wants delivered. `N` is at most `WINDOW` (initial 4, dynamically grown — see §10.10).

Receivers who already have the part for a requested map_hash don't issue requests for it; the request is constructed only from `parts[search_start:search_start+window]` where `parts[i] is None` (`Resource.py:955-968` → `requested_hashes = b""`). Since RNS 1.6 this search is skipped while `hashmap[0]` is still unknown, and the request is sent as `HASHMAP_IS_EMPTY` instead.

### 10.6 RESOURCE part packets

For each map_hash in a RESOURCE_REQ, the sender locates the matching pre-packed part within `parts[receiver_min_consecutive_height : receiver_min_consecutive_height + COLLISION_GUARD_SIZE]` and emits it as a regular Link DATA packet with `context = RESOURCE (0x01)` (`Resource.py:1032-1043` → `requested_hashes = request_data[pad+RNS.Identity.HASHLENGTH//8:]`). The body is just the part's encrypted data — no metadata, no sequence number. The receiver matches the inbound part to its hashmap by recomputing its 4-byte map_hash and inserting it into `parts[i]` at the position where `hashmap[i]` matches (`Resource.py:880-896` → `part_hash = self.get_map_hash(part_data)`).

Three interop traps:

1. **Map_hashes are not guaranteed unique across the whole resource** — only within `COLLISION_GUARD_SIZE` of any sliding-window position. A receiver that searches the entire hashmap for a matching part-hash can mis-place a part if two distant parts collide. The reference receiver searches only `hashmap[consecutive_completed_height+1 : consecutive_completed_height+1+window]` (`Resource.py:882-884` → `search_start = self.consecutive_completed_height+1`).

   > **Changed in RNS 1.5.0.** The search window previously started *at*
   > `consecutive_completed_height` (clamped to `0`), so the already-completed
   > part at that index was re-examined on every inbound part and the window
   > effectively covered one fewer outstanding slot than intended. 1.5.0
   > starts the scan at `consecutive_completed_height + 1` and drops the
   > now-redundant pointer bump inside the match branch. A receiver that
   > implemented the old bounds still interoperates — the window is a
   > receiver-private search hint, not a negotiated value — but will
   > mis-place a part slightly more often under collision.
2. **Parts are not individually proved.** Although they are DATA packets on a link, no packet of a Resource transfer gets a §6.5 PROOF: not the advertisement, the requests, the hashmap updates or the parts. Upstream creates no receipt for contexts `RESOURCE` to `RESOURCE_RCL` (`RNS/Transport.py:1669` → `not (packet.context >= RNS.Packet.RESOURCE and packet.context <= RNS.Packet.RESOURCE_RCL)`). The next RESOURCE_REQ acknowledges a window, and the single RESOURCE_PRF (§10.8) the whole. Verified by `tools/verify_resource_timing.py`.
3. **Parts are link-encrypted but otherwise opaque** — the receiver has no way to validate a part beyond its 4-byte map_hash until the whole resource assembles and the SHA-256 over the reassembled data matches `h`.

> **Implementation gotcha: chunks are NOT individually encrypted —
> they are raw slices of an already-encrypted whole.** Per §10.2 step
> 4, the entire `random_hash || (compressed?) data` blob is link-
> encrypted ONCE, *then* split into MTU-sized parts at step 6. Each
> wire chunk is just `outerToken[i*sdu : (i+1)*sdu]` — a fragment
> with no Token-form header (no IV, no HMAC) of its own. Receivers
> MUST hand inbound chunk bytes directly to the hashmap match
> (`SHA-256(chunk || random_hash)[:4]`) without attempting per-chunk
> Token decrypt. The single decrypt step happens once over the
> concatenated assembly inside `assemble()` (§10.8), not per packet.
>
> A receiver that calls `link.decrypt(chunk)` on each inbound
> RESOURCE part will fail with HMAC verification errors on every
> chunk — each slice is missing the Token header bytes the
> decrypt expects. This is a common implementer mistake and the
> spec text "parts are link-encrypted" reads ambiguously enough
> that several clean-room ports have made it. The hashmap loop, from
> `Resource.py:461` → `for i in range(0,hashmap_entries):` (collision
> guard elided):
>
> ```python
> for i in range(0,hashmap_entries):
>     part_data = self.data[i*self.sdu:(i+1)*self.sdu]   # slice of the ciphertext
>     map_hash = self.get_map_hash(part_data)            # hash the SLICE
>     ...
>         part = RNS.Packet(link, part_data, context=RNS.Packet.RESOURCE)
>         part.pack()
>         part.map_hash = map_hash
>         self.hashmap += part.map_hash
>         self.parts.append(part)
> ```
>
> The body of each RESOURCE packet is `part_data` here — a raw slice of
> the already-encrypted `self.data`. No re-encryption.

### 10.7 RESOURCE_HMU — hashmap update

When the sender receives a RESOURCE_REQ with `exhausted == 0xFF` and a `last_map_hash`, it locates the position of `last_map_hash` in its full hashmap, advances to the **next** `HASHMAP_MAX_LEN` window, and emits the hashmap continuation (`Resource.py:1062-1074` → `if wants_more_hashmap:` in RNS 1.6.2, which also takes this branch for an `exhausted == 0xFE` request, §10.5):

```
body = resource_hash(32) || umsgpack.packb([segment_index(int), hashmap_segment_bytes])
```

The segment_index is `part_index // HASHMAP_MAX_LEN`. The receiver applies this with `Resource.hashmap_update(segment, hashmap)` to extend its known hashmap and continues issuing RESOURCE_REQ for the new range.

If the part_index doesn't land on a `HASHMAP_MAX_LEN` boundary, the sender treats it as a sequencing error and cancels the resource (`Resource.py:1074-1077` → `part_index % ResourceAdvertisement.HASHMAP_MAX_LEN != 0`). Since RNS 1.6 the check is skipped for a `HASHMAP_IS_EMPTY` request (§10.5).

> **HMU hardening (RNS ≥ 1.3.9).** The receiver ignores any
> RESOURCE_HMU that arrives while it is not actually waiting for one
> (`waiting_for_hmu` gate in `hashmap_update_packet`,
> `Resource.py:493` → `if self.waiting_for_hmu:`), and an HMU whose hashmap segment decodes to
> zero map-hashes cancels the transfer (`Resource.py:509-513` → `if hashes < 1 and segment != 0:`). Since RNS 1.6
> the one exception is segment 0 with zero hashes, which is the empty-`m`
> advertisement of §10.4: the receiver then requests the hashmap with
> `HASHMAP_IS_EMPTY` instead of cancelling. The
> sender likewise cancels instead of emitting an empty hashmap
> continuation (`Resource.py:1087-1090` → `if not hashmap:`). Implementations should not
> rely on out-of-turn or empty HMUs being tolerated.

> **An exhausted RESOURCE_REQ MAY still carry parts — a conformant
> sender fulfils them *and* sends the RESOURCE_HMU.** When the
> `hashmap_exhausted_flag` is `0xFF`, the REQ body may still end with a
> non-empty `requested_map_hashes` trailer (§10.5). The sender MUST emit
> the requested part packets **and** the hashmap continuation; the two
> are independent. Serving the HMU is not a substitute for fulfilling
> the bundled part requests.
>
> In the RNS reference (`Resource.py::request_next` → `self.rtt_rxd_bytes_at_part_req`, `request()` — verified
> against RNS 1.6.2, the current pin), the part-fulfilment loop runs
> for every REQ regardless of the flag, and the `if wants_more_hashmap:`
> HMU branch runs afterward, in addition. The reference receiver
> (`request_next`, `Resource.py:939-999` → `if self.very_slow_rate_rounds`) routinely produces this
> packet shape: as its window scan reaches the end of the known
> hashmap, it has already accumulated the still-outstanding part-hashes
> from the known region into `requested_hashes`, then sets the exhausted
> flag and stops — emitting
> `0xFF || last_map_hash(4) || resource_hash(32) || requested_map_hashes`.
>
> A receiver MAY keep part requests and hashmap pulls in separate REQ
> packets — emitting a **part-less** exhausted REQ
> (body `0xFF || last_map_hash(4) || resource_hash(32)`, no trailing
> map_hashes) purely to pull the continuation. This interoperates with
> every conformant sender. But it is a receiver-side simplification
> only: a sender MUST NOT assume peers do this, and MUST NOT skip part
> fulfilment for an exhausted REQ. A sender that does drops every
> bundled part silently — see `playbook.md` §7 (2026-05-19).

### 10.8 RESOURCE_PRF — final proof

When the receiver has assembled the full resource (`received_count == total_parts`), it runs `assemble()` (`Resource.py:689-768` → `def assemble(self):`):

1. Concatenate `parts[0..n]` to a single buffer.
2. `link.decrypt(...)` to plaintext.
3. Strip the 4-byte `random_hash` prefix — **discard, do NOT compare to advertisement.r** (see callout below).
4. If `compressed`: bz2-decompress.
5. Recompute `SHA256(plaintext || random_hash)` — over the prefix-stripped, decompressed body — and compare to `h`.
6. If match: peel off metadata if `x` is set, write `data` to the destination; status = `COMPLETE`.
7. If mismatch: status = `CORRUPT`; cancel.

> **Implementation gotcha: the leading 4 bytes are NOT
> `advertisement.r`.** Step 3 reads "strip the 4-byte random_hash
> prefix" — sender-side `Resource.py:405, 411` → `self.uncompressed_size =` writes those bytes via
> `RNS.Identity.get_random_hash()[:4]`, a fresh random call. They
> are deliberately distinct from `self.random_hash` (the value
> the advertisement's `r` field carries — used only for the
> hashmap formula `SHA256(chunk || r)[:4]` and the integrity
> formula `SHA256(data || r)`). A receiver that does
> `assert prefix == advertisement.r` will reject every legitimate
> Resource as corrupt. Just strip and discard. Integrity is proven
> exclusively by step 5's `SHA256(plaintext || random_hash)`
> against `h` — that's the only check that matters; the prefix
> bytes are scaffolding.

On `COMPLETE`, the receiver emits the proof:

```
proof_data = resource_hash(32) || full_proof(32)
where full_proof = SHA256(plaintext || resource_hash)
```

sent as `RNS.Packet(link, proof_data, packet_type=PROOF, context=RESOURCE_PRF)` (`Resource.py:760-770` → `if hasattr(self.data,`). The `full_proof` is exactly what the initiator pre-computed as `expected_proof` in §10.2 step 5 — it can validate the proof bytewise without re-running the SHA-256.

The initiator's `validate_proof` (`Resource.py:801-846` → `def validate_proof(self,`) checks `proof_data[32:] == self.expected_proof` and transitions status to `COMPLETE`. If the resource is multi-segment (`s == True`), the next segment's advertisement is sent immediately upon proof of the current segment.

### 10.9 RESOURCE_ICL / RESOURCE_RCL — cancellation

Either side can cancel; the body is just `resource_hash(32)`:

- **`RESOURCE_ICL (0x06)`** — initiator cancel. Sent when the initiator decides to abort (e.g. the user kills the upload, the link MTU shrinks below the resource's pre-packed parts, or the watchdog gives up on an unanswered advertisement (§10.4), an idle transfer or a missing proof (§10.10.1)).
- **`RESOURCE_RCL (0x07)`** — receiver reject / cancel. Sent on advertisement reject (`Resource.reject(adv_packet)`, `Resource.py:157-166` → `def reject(advertisement_packet):` in RNS 1.6.2, e.g. resource too large per app callback) and — since RNS 1.3.9 — on any receiver-side abort while the link is still active (`Resource.cancel()` receiver branch, `Resource.py:1136` → `cancel_packet = RNS.Packet(self.link, self.hash, context=RNS.Packet.RESOURCE_RCL)`). Before 1.3.9 only the reject path put RCL on the wire; a mid-transfer receiver abort was silent. Inbound RCL handling has existed on both sides throughout (`Link.py:1243` → `elif packet.context == RNS.Packet.RESOURCE_RCL:`).

The side that cancels sets its own resource to `FAILED (0x07)`. The two inbound cases differ:

- **ICL at the receiver.** The receiver calls `resource.cancel()` on the matching incoming resource (`Link.py:1234` → `elif packet.context == RNS.Packet.RESOURCE_ICL:`). That is the receiver branch of `cancel()`: status `FAILED`, and while the link is active it **answers with an RCL** (`Resource.py:1136` → `cancel_packet = RNS.Packet(self.link, self.hash, context=RNS.Packet.RESOURCE_RCL)`). The initiator has already dropped the resource from its outgoing list, so it ignores that RCL.
- **RCL at the initiator.** The initiator calls `Resource._rejected` on the matching outgoing resource. Status becomes `REJECTED (0x09)`, not `FAILED` (`Resource.py:1151` → `self.status = Resource.REJECTED`). It sends nothing back.

In every case the resource is removed from the link's resource list and the resource's callback runs, so an application can tell a peer rejection (`REJECTED`) from a local or initiator-side abort (`FAILED`).

**Which advertisements get an RCL.** Only a refusal does, and not every refusal (`Link.py:1153-1202` → `elif packet.context == RNS.Packet.RESOURCE_ADV:`):

| Advertisement | Answer |
|---|---|
| Request larger than the destination's `max_request_size`, or response larger than the request's `max_response_size` | RCL |
| `ACCEPT_APP`, and the application callback returns false | RCL |
| `ACCEPT_NONE` (the default), or `ACCEPT_APP` with no callback set | none, dropped silently |
| Request on a destination with no request handlers, or response matching no pending request | none, dropped silently |
| Already being received (§10.4) | none, dropped silently |
| Does not unpack: not msgpack, a key missing, or `t` above `3 × MAX_EFFICIENT_SIZE` | none; **the receiver tears the link down** (LINKCLOSE) |

The last row matters to senders: a malformed advertisement costs the whole link, not just the transfer. The link unpacks the advertisement to classify it before `Resource.accept` runs, so the quiet `except` branch in `accept` does not apply (`Link.py:1200-1202` → `Invalid resource advertisement on`). A sender that gets no answer sees only its advertisement retries run out. The application-callback, `ACCEPT_NONE` and malformed rows are verified by `tools/verify_resource_timing.py`; the rest are from source.

### 10.10 Sliding window and rate adaptation

The receiver controls request-pacing via a sliding window:

```
WINDOW          = 4    # initial outstanding requests
WINDOW_MIN      = 2
WINDOW_MAX_SLOW = 10   # default cap
WINDOW_MAX_FAST = 75   # cap once link is observed to be fast
WINDOW_MAX_VERY_SLOW = 4
WINDOW_FLEXIBILITY = 4
```

After each successful round (every requested part arrived), `window += 1` up to `window_max`; `window_min += 1` once `window - window_min > WINDOW_FLEXIBILITY - 1` (`Resource.py::receive_part` → `self.window_min += 1`). The window cap is promoted to `WINDOW_MAX_FAST` after `FAST_RATE_THRESHOLD` consecutive rounds at observed throughput > `RATE_FAST = 50 kbps / 8`, and demoted to `WINDOW_MAX_VERY_SLOW` after `VERY_SLOW_RATE_THRESHOLD = 2` rounds below `RATE_VERY_SLOW = 2 kbps / 8` (`Resource.py::receive_part` → `self.rtt_rxd_bytes_at_part_req =`). These are receiver-private — they're not negotiated, so two implementations with different rate-detection cutoffs interop fine but may emerge with different effective throughput on the same channel.

The window also shrinks. Each time the receiver times out waiting for parts, and `window` is still above `window_min`, `window` drops by 1 and `window_max` by 1 or 2 (`Resource.py:633-638` → `if self.window > self.window_min:`). From the initial 4 with a cap of 10, two timeouts give 3 with a cap of 8, then 2 with a cap of 6.

#### 10.10.1 Transfer timers

Neither side has a limit on total transfer time. Every timer here measures time since the last activity. **An implementation MUST NOT put a fixed deadline on a whole transfer**, on either side: at LoRa rates a healthy transfer of a few tens of kilobytes takes many minutes.

**Sender, while parts are moving** (`Resource.py:647-654` → `max_wait = self.rtt * self.timeout_factor * self.max_retries + self.sender_grace_time + max_extra_wait`):

```
max_wait = rtt * 6 * 16 + 10 + 68
cancel (RESOURCE_ICL) when now > last_activity + max_wait
```

- `last_activity` is refreshed by every part and every RESOURCE_HMU sent in answer to a RESOURCE_REQ.
- `rtt` is the resource's own measurement, from the last advertisement sent to the first RESOURCE_REQ received (`Resource.py:1011-1013` → `rtt = time.time() - self.adv_sent`). It is not `link.rtt`.
- 6 is `TRAFFIC_TIMEOUT_FACTOR`, 16 is `MAX_RETRIES`, 10 is `SENDER_GRACE_TIME`, and 68 is the sum of the receiver's per-retry delays, 0.5 s to 8 s. At an `rtt` of 7.3 s the wait is 779 s. It leaves room for several receiver retries, but not always all 16: the receiver's timeout follows the data rate and can be longer.

**Sender, after every part has been sent once** (`Resource.py:656-676` → `elif self.status == Resource.AWAITING_PROOF:`): it waits `rtt × 3 + 10` s for the RESOURCE_PRF, four times over (asking the network cache for the proof after each of the first three), then cancels.

**Receiver, waiting for parts** (`Resource.py:612-645` → `expected_tof_remaining = (self.outstanding_parts*self.sdu*8)/self.eifr`):

```
eifr      = expected in-flight rate, bit/s:
              data rate measured over the last complete window, * 8
              else the final eifr of the previous resource on this link
              else link.establishment_cost * 8 / rtt
part_wait = 2 * (outstanding_parts * sdu * 8) / eifr
hmu_wait  = 3.5 * (sdu * 8) / eifr         # only while waiting for an HMU, or with no parts outstanding
timeout   = last_activity + part_wait + hmu_wait + 0.25 + 0.5 * retries_used
```

On timeout the receiver shrinks the window and sends a new RESOURCE_REQ for what is still missing. Any part that arrives resets `retries_used`; after 16 re-requests in a row with no part arriving, the next timeout cancels with RESOURCE_RCL.

The part wait follows the **measured data rate, not the link RTT**. RTT is measured on small packets, and on a slow link a window of full-size parts takes many times longer. At 40 bytes/s, four outstanding parts give a timeout of 93 s. A receiver that waits `2 × link.rtt` there re-requests parts that are still on the air, and every duplicate makes the channel slower.

> **Upstream quirk: the first wait is about 8 times too short.** Until the
> first part answers a request, upstream uses
> `4 * (3 * sdu) / eifr` (`Resource.py:623` → `self.part_timeout_factor*((3*self.sdu)/self.eifr)`),
> without the `* 8` that converts bytes to bits, and without `hmu_wait`. Expect
> an upstream receiver on a slow link to repeat its first RESOURCE_REQ early.
> The repeat is a new packet, so the sender answers it and sends those parts
> again. New implementations SHOULD include the `* 8`.

Verified by `tools/verify_resource_timing.py`, which runs the real watchdog on a simulated clock.

### 10.11 Multi-segment resources

For payloads larger than `MAX_EFFICIENT_SIZE = 1 MiB - 1`, the resource is split into multiple segments at `MAX_EFFICIENT_SIZE` boundaries (`Resource.py:310-325` → `((self.total_size-1)//Resource.MAX_EFFICIENT_SIZE)+1`). Each segment is its own Resource with its own RESOURCE_ADV; the `i` (segment_index) and `l` (total_segments) fields disambiguate. The `o` (original_hash) field carries the first segment's `h` so the receiver can correlate segments belonging to the same logical transfer.

The sender doesn't pre-prepare every segment up front — it builds segment N+1 in `__prepare_next_segment` while segment N is still being delivered, and sends segment N+1's advertisement only after it has received the proof for segment N (`Resource.py::prove` → `if not self.ensure_link():`). This caps memory usage; a 100 MiB transfer doesn't materialize 100 segments simultaneously.

The 3-byte big-endian uint24 metadata length encoding (§10.2 step 1) is what limits per-resource metadata to `METADATA_MAX_SIZE = 16 MiB - 1`.

#### 10.11.1 Receiver-side reassembly, keying, and retention

The rules above specify the **sender** completely. The receiver's half — what it holds between segments, how that store is keyed, in what order segments are concatenated, and how long a partial assembly survives — is not derivable from the wire format, and each part has a concrete answer upstream. Two of them will bite a clean-room implementation that guesses. Claims 1-3 below are verified by `tools/verify_resource_segment_store.py`, which drives upstream's own `Resource.accept` and `Resource.assemble`.

**1. Reassembly is file-backed, and keyed on `o` alone.** `Resource.accept` derives the storage path directly from the advertised original hash:

```python
# RNS/Resource.py:202-203
resource.storagepath      = RNS.Reticulum.resourcepath+"/"+resource.original_hash.hex()
resource.meta_storagepath = resource.storagepath+".meta"
```

The partial transfer lives at `{configdir}/storage/resources/{o.hex()}` (`RNS/Reticulum.py:276` → `Reticulum.resourcepath  = Reticulum.configdir+"/storage/resources"`, `:359` → `if not os.path.isdir(Reticulum.resourcepath):`). The key is the advertised `o` and nothing else — **the correlation domain is the node, not the link the segments arrive on**. Nothing binds `o` to the link, to the peer, or to the first segment's own `h`; `accept` copies it out of the advertisement unchecked (`:181` → `__interface_detach_ran = False`).

Two inbound transfers that present the same `o` on different links therefore share one assembly file, in append mode. Each segment still has to clear its own integrity check before its bytes are written — `assemble` compares `SHA256(plaintext || r)` against `h` and only opens the file on a match (`Resource.py:703-717` → `decompressor = bz2.BZ2Decompressor()`) — so an injector can only contribute bytes it legitimately hashed, but those bytes land in someone else's assembly and the victim's completed body is corrupt. The exposure is bounded in practice because `o` travels inside link encryption and is a 32-byte hash of data the attacker does not have, so it must be learned rather than guessed. An implementation is free to scope the key per-link, which is strictly safer and interoperates identically; **implementations SHOULD do so**, since nothing on the wire depends on the key being global.

**2. Segments are appended, never indexed — in-order arrival is load-bearing.** The assembler opens the file in append mode and writes:

```python
# RNS/Resource.py:725-727
self.file = open(self.storagepath, "ab")
self.file.write(data)
self.file.close()
```

No seek, and no use of `i` for placement. `i` is read at `Resource.py:204` → `resource.segment_index =` and thereafter used **only** to decide whether this is the final segment (`:704` → `self.data = decompressor.decompress(data,` for the metadata prefix, `Resource.py::assemble` → `if self.segment_index` and `Resource.py::validate_proof` → `if self.segment_index` for conclusion) — never to order the data.

Upstream's reassembly is correct only because the sequential-send rule above happens to guarantee ordering. §10.11 states that rule as a sender-side memory measure; the receiver **depends** on it. The failure mode is silent: out-of-order segments each pass their own `h` check, the body assembles in the wrong order, and nothing detects it — the per-segment hash is the only integrity check there is, and there is no hash over the reassembled whole. Indexing by `i` is strictly more tolerant and diverges from upstream in a way that never shows up on a conformant link.

**3. Retention is an idle deadline, not a transfer deadline.** Reclamation is a periodic sweep of the resource directory:

```python
# RNS/Reticulum.py:158, 1549-1555
RESOURCE_CACHE = 24*60*60
...
mtime = os.path.getmtime(filepath)
age   = now - mtime
if age > Reticulum.RESOURCE_CACHE: os.unlink(filepath)
```

The sweep runs every `CLEAN_INTERVAL = 15*60` seconds (`Reticulum.py:160` → `CLEAN_INTERVAL   = 15*60`, `:433-435` → `self.last_cache_clean = time.time()`). Two details a naive reading misses:

- `mtime` is refreshed by every segment append, so the 24 h is time **since the last segment**, not a budget for the whole transfer.
- There is no absolute ceiling at all. A peer dripping one segment per day keeps a partial assembly alive indefinitely.

> **Do not measure the deadline from the first segment.** Upstream imposes
> no wall-clock bound on a single segment: the watchdog is per-round, and a
> segment retries up to `MAX_RETRIES = 16` times with a timeout derived from
> the link RTT and the outstanding window (`Resource.py:127-135` → `PART_TIMEOUT_FACTOR =`,
> `:569-678` → `if self.req_data_rtt_rate !=`). One `MAX_EFFICIENT_SIZE` segment on a slow link can legitimately
> take many minutes. A receiver that sets a single deadline measured from the
> first segment — the obvious design — makes it **unmeetable**: any value
> short enough to bound the transfer expires mid-flight on a legitimate
> segment, and the symptom is a transfer that dies partway with no error on
> either side. If you impose a deadline, it must be idle-based like upstream's,
> and any absolute ceiling must exceed the worst-case **single-segment**
> transfer time, not the whole transfer's.

The `.meta` sidecar written for a metadata-carrying first segment (`Resource.py:717-719` → `metadata_file = open(self.meta_storagepath, "wb")`) is unlinked when the final segment concludes (`:750` → `try: os.unlink(self.meta_storagepath)`), but it is **not** swept: `__clean_caches` only considers filenames of exactly `(HASHLENGTH//8)*2 = 64` characters (`Reticulum.py::__clean_caches` → `for filename in os.listdir(self.resourcepath):`), and `{o.hex()}.meta` is 69. An abandoned multi-segment transfer leaves its metadata file behind permanently.

**4. `l` is unbounded on the wire, and so is the number of concurrent assemblies.** Nothing in `Resource.accept` (`Resource.py:169-248` → `def accept(advertisement_packet,`) bounds `l`, and nothing bounds how many distinct `o` values one link may have open. Upstream is unbothered because it spends **disk**, not RAM, and the 24 h sweep eventually reclaims it.

An implementation that buffers segments in memory inherits none of that. The exposure is `l × MAX_EFFICIENT_SIZE` per transfer, times concurrent transfers, times links, all held for a peer that is **unauthenticated** — a Link is established long before the optional §6.7.6 LINKIDENTIFY. §10.4's allocation-bomb callout caps `t` and `d` for one segment; multiply that by `l` and by the retention window and it is the same attack with a longer fuse. Cap the number of concurrent partial assemblies per link, cap `l`, and cap total retained bytes.

### 10.12 Compression and encryption layering

Encryption layering is **outermost** — the wire bytes look like:

```
wire_blob           = prefix(4) || maybe_compressed       # the body that gets encrypted
prefix              = fresh get_random_hash()[:4]         # NOT `r`; receiver strips & discards
maybe_compressed    = compressed_body iff `c` flag, else uncompressed
parts[i]            = link.encrypt(wire_blob)[i*sdu : (i+1)*sdu]   # encrypt whole, then slice; sdu is per-link (§10.2 step 6)

hash                = SHA256(plaintext || random_hash)            # plaintext = metadata prefix || data, uncompressed; random_hash = adv `r`
```

Critically, **the link encryption is applied to the WHOLE concatenated data first, then sliced into parts** — not to each part individually. This means part boundaries don't align with cipher block boundaries; a missing part can't be decrypted in isolation. The receiver must accumulate all parts before calling `link.decrypt()` (`Resource.py:689-692` → `def assemble(self):`).

This also means swapping in a new link session key mid-transfer would break decryption — the encryption happened with the link's key as it was when the resource was constructed.

### 10.13 Source map for §10

| File | What it pins down |
|---|---|
| `RNS/Resource.py:44-167` → `class Resource:` | Class header, constants, state machine values, `reject` |
| `RNS/Resource.py:169-249` → `def accept(advertisement_packet,` | `accept` — receiver-side advertisement acceptance |
| `RNS/Resource.py:251-489` → `def __init__(self, data,` | `Resource.__init__` — preparation, hashmap construction, collision guard |
| `RNS/Resource.py:521-575` → `def advertise(self):` | `advertise`, `__advertise_job` |
| `RNS/Resource.py:577-687` → `def watchdog_job(self):` | `watchdog_job` / `__watchdog_job` — retry/timeout state machine, advertisement retransmit |
| `RNS/Resource.py:689-767` → `def assemble(self):` | `assemble` — receiver reassembly, decrypt, decompress, hash-match |
| `RNS/Resource.py:769-845` → `def prove(self):` | `prove` and `validate_proof` |
| `RNS/Resource.py:847-945` → `def receive_part(self,` | `receive_part` — receiver-side part insertion + window adjust |
| `RNS/Resource.py:947-1007` → `def request_next(self):` | `request_next` — receiver-side RESOURCE_REQ construction |
| `RNS/Resource.py:1009-1111` → `def request(self,` | `request` — initiator-side fulfillment + RESOURCE_HMU emission |
| `RNS/Resource.py:1113-1146` → `def cancel(self):` | `cancel` — ICL/RCL emission on abort |
| `RNS/Resource.py:1278-1408` → `class ResourceAdvertisement:` | `ResourceAdvertisement` — pack/unpack of the ADV msgpack dict |
| `RNS/Packet.py:72-79` → `NONE = 0x00 # Generic` | RESOURCE_* context constants |
| `RNS/Reticulum.py:158-160` → `RESOURCE_CACHE =` | `RESOURCE_CACHE = 24 h`, `JOB_INTERVAL`, `CLEAN_INTERVAL = 15 min` |
| `RNS/Reticulum.py:276, 359` → `Reticulum.resourcepath =` | `resourcepath = {configdir}/storage/resources` |
| `RNS/Reticulum.py:1544-1560` → `def __clean_caches(self,` | `__clean_caches` — mtime-based sweep of partial resource assemblies |

---

## 11. REQUEST/RESPONSE protocol (NomadNet pages, propagation `/get`, custom RPC)

A generic over-Link RPC mechanism. NomadNet uses it for page fetches; LXMF propagation uses it for offline-message retrieval; any application can register handlers for arbitrary paths. There is no separate "NomadNet wire format" — NomadNet is just one consumer of this protocol.

This section specifies the wire bytes; the application-layer paths (e.g. NomadNet's `/page/index.mu`) are caller-defined.

### 11.1 Wire form — REQUEST (initiator → server)

`RNS/Link.py:585-622` → `def request(self, path, data=None, response_callback=None, failed_callback=None, progress_callback=None,`. After an active Link is established (§6), the initiator builds:

```python
request_path_hash = SHA256(path.encode("utf-8"))[:16]
unpacked_request  = [time.time(), request_path_hash, data]
packed_request    = umsgpack.packb(unpacked_request)
```

Then dispatches based on size:

| `len(packed_request)` | Wire form |
|---|---|
| `≤ link.mdu` | One Link DATA packet, `context = REQUEST (0x09)`, body = `packed_request` |
| `> link.mdu`  | Resource transfer (§10), with `request_id = SHA256(packed_request)[:16]`, `is_response = False` (sets `u = True` in the Resource advertisement flags per §10.4) |

The msgpack array layout:

```
[0]  timestamp            float (seconds since unix epoch, requester's clock)
[1]  request_path_hash    bytes(16) — SHA-256 of the requested path string, truncated
[2]  data                 application-defined value, encoded directly into the
                          outer msgpack list — NOT a pre-msgpacked byte blob
```

> **Implementation gotcha: element [2] is encoded once, not twice.**
> `data` is whatever the application wants to send: `None` (msgpack nil)
> for plain GETs, a `dict` for NomadNet form posts (§11.6), a `list` for
> LXMF propagation `/get` rounds (§11.6), or `bytes` for opaque
> application blobs. **The whole `[time, path_hash, data]` list is
> msgpacked exactly once.** Element [2] is NOT a pre-encoded byte blob
> wrapped as msgpack `bin` — that's a common implementer mistake (see
> below) and it silently corrupts every form submission and every
> propagation poll because server-side handlers do
> `isinstance(data, dict)` / `isinstance(data, list)` and the `bin`
> form is `bytes`, falling through to the no-op branch.
>
> Concrete example for a NomadNet form post `field_message=hello`:
>
> ```python
> data = {"field_message": "hello"}      # native Python dict
> envelope = [time.time(), path_hash, data]
> packed = umsgpack.packb(envelope)      # ONE pack call
> # → on the wire, element [2] decodes back to a {} map, NOT to bytes
> ```
>
> Pre-pack callers (`umsgpack.packb(data)` then passing the bytes as
> element [2]) produce a wire envelope where decode yields `bytes` for
> [2] — looks structurally similar but is semantically a different
> type, and every NomadNet `Node.py::serve_page` / LXMF `LXMRouter.__get_handler`
> drops the request silently with no error response.

For single-packet REQUESTs, `request_id = SHA-256(packet.get_hashable_part())[:16]` — i.e. the 16-byte truncation of the **packet hash**, computed over the on-the-wire bytes (low nibble of flags || `raw[2:]` for HEADER_1 / `raw[18:]` for HEADER_2). NOT a hash of the inner plaintext or of the msgpack-encoded `packed_request` blob. The server side computes it in the REQUEST branch of `Link.__receive` (`RNS/Link.py:1118` → `request_id = packet.getTruncatedHash()`) and passes it to `handle_request`. Both sides MUST hash the same bytes to match. For Resource REQUESTs the request_id is carried explicitly in the advertisement's `q` field (§10.4) and the initiator MUST set it to the truncated `SHA-256(packed_request)[:16]` of the inner plaintext per `RNS/Link.py:616` → `request_id = RNS.Identity.truncated_hash(packed_request)` (Resource path uses the plaintext-hash form because there is no single packet to hash). The receiver uses this id to correlate the inbound RESPONSE with this REQUEST.

### 11.2 Wire form — RESPONSE (server → initiator)

`RNS/Link.py:917-968` → `def handle_request(self, request_id, unpacked_request):`. The server's response generator returns a value, and the dispatcher picks the wire form by size:

```python
packed_response = umsgpack.packb([request_id, response])

if len(packed_response) <= link.mdu:
    RNS.Packet(link, packed_response, DATA, context = RESPONSE).send()
else:
    response_resource = RNS.Resource(packed_response, link,
                                     request_id=request_id, is_response=True,
                                     auto_compress=auto_compress)
```

| Wire form | Trigger |
|---|---|
| Link DATA packet, `context = RESPONSE (0x0A)`, body = `umsgpack([request_id, response])` | response fits in `link.mdu` |
| Resource transfer, `request_id` field set, `is_response = True` (advertisement flag `p`) | response too large |

The `request_id` in element [0] of the response msgpack lets the initiator match the response to the original outbound REQUEST in `Link.pending_requests` even when several requests are in flight on the same Link (`RNS/Link.py:970-996` → `def handle_response(self, request_id, response_data, response_size, response_transfer_size, metadata=None, update_sizes=False, check_size=False):`).

> **Security: initiators MUST verify element [0].** The request_id
> check isn't decorative — without it, a misbehaving or compromised
> transit relay can replay a stale RESPONSE from a prior request and
> the initiator accepts it as the answer to whatever's currently
> pending. An implementation that drives only one in-flight request
> per link at a time is "lucky" today (the wrong-id RESPONSE just
> happens to carry sane bytes for the application to display), but
> as soon as it adds link reuse, partials, or any kind of pipelining
> the bug becomes a silent confused-deputy.
>
> **Compute `expected_id` correctly.** Server-side,
> the REQUEST branch of `Link.__receive` (`RNS/Link.py:1118`) does:
>
> ```python
> request_id = packet.getTruncatedHash()
> ```
>
> i.e. **`SHA-256(packet.get_hashable_part())[:16]`** where
> `get_hashable_part()` (`Packet.py:371-376` → `def get_hashable_part(self):`) is:
>
> ```
> hashable = (raw[0] & 0x0F) || raw[2:]              # HEADER_1
> hashable = (raw[0] & 0x0F) || raw[18:]             # HEADER_2 (skips transport_id slot)
> ```
>
> NOT a hash of the inner plaintext. Compute the same on the
> initiator from your outbound REQUEST packet's wire bytes; on every
> inbound RESPONSE, drop the packet (and log) if `decoded[0]`
> doesn't match. Many clean-room implementations have read this
> section's prior wording (\"16-byte truncated hash of
> `packed_request`\") as \"hash the inner plaintext bytes\" and
> produced a formula that never matches what the server sent —
> every RESPONSE gets dropped, every page-fetch and `/get` round
> times out silently. The hashing is over the on-the-wire packet
> bytes, not the encrypted-then-decrypted payload.

#### File responses

If the server's response generator returns a list or tuple whose first element is exactly an `io.BufferedReader` (a subclass does not count), optionally followed by metadata, the response goes out as a Resource carrying the file's bytes with optional msgpack metadata in the Resource advertisement's `metadata` slot — `RNS/Link.py:948-959` → `file_response = False`:

```python
file_response = False
file_handle   = None
if type(response) == list or type(response) == tuple:
    metadata = None
    if len(response) > 0 and type(response[0]) == io.BufferedReader:
        if len(response) > 1: metadata = response[1]
        file_handle = response[0]
        file_response = True

if response != None:
    if file_response:
        response_resource = RNS.Resource(file_handle, self, metadata=metadata, request_id = request_id, is_response = True, auto_compress=auto_compress)
```

This is how NomadNet ships large pages with attached MIME-type / size hints — the file goes through the §10 Resource pipeline, and the metadata travels inside the resource data as the §10.2 step 1 metadata prefix (3-byte length, then the msgpack-packed metadata), signalled by the `x` flag in the advertisement. It is not in the `m` field, which is the hashmap.

### 11.3 Path hash collision avoidance

`request_path_hash` is the 16-byte truncation of `SHA256(path)` — collision space is 2^128, effectively no collisions in practice. The server's `request_handlers` dict is keyed by this hash:

```python
# RNS/Destination.py::register_request_handler
request_path_hash = SHA256(path.encode("utf-8"))[:16]
self.request_handlers[request_path_hash] = (path, response_generator, allow, allowed_list, auto_compress)
```

A server registers a path string; clients hash the path and look it up. The path string itself is not on the wire — only its hash. This means the server can publish opaque path tokens that resist enumeration: a client must already know the path string to fetch the resource at it. NomadNet uses human-readable paths like `/page/index.mu` because the clients (Sideband, the NomadNet client) need them to be discoverable; a private file-server use case can use random tokens for security-by-obscurity.

### 11.4 Authorization (`allow` modes)

Registered via `Destination.register_request_handler(path, response_generator, allow=...)`:

| Mode | Constant | Effect |
|---|---|---|
| `ALLOW_NONE` | `0x00` | Reject every request. This is the **default** when `register_request_handler` is called without `allow=` (`RNS/Destination.py:498` → `def register_request_handler(self, path, response_generator = None, allow = ALLOW_NONE, allowed_list = None, auto_compress = True):`), so a handler registered without it never answers. |
| `ALLOW_ALL` | `0x01` | Accept any request that arrives on this Link, regardless of caller identity. |
| `ALLOW_LIST` | `0x02` | Accept iff the requester has identified themselves on the link (via `link.identify(identity)`, §6.7.6) AND their identity_hash is in `allowed_list`. |

Values from `RNS/Destination.py:76-78` → `ALLOW_NONE = 0x00`. Earlier revisions of this table had `ALLOW_ALL` and `ALLOW_LIST` swapped.

`Link.identify(identity)` runs `LINKIDENTIFY (context = 0xFB)` packets; this is how the requester proves which long-term identity is making the request without re-running a fresh Link handshake. Most public NomadNet pages use `ALLOW_ALL`; private pages and propagation-node operator commands use `ALLOW_LIST`.

### 11.5 RequestReceipt — initiator-side state machine

`RNS/Link.py:1433-1620` → `class RequestReceipt():`. When `Link.request()` returns a `RequestReceipt`, the initiator can attach:

- `response_callback(receipt)` — fires when the response has fully arrived (single packet OR resource concluded).
- `failed_callback(receipt)` — fires on timeout, when a request Resource fails to send, or when the response is refused for its size.
- `progress_callback(receipt)` — fires each time more bytes arrive (for Resource responses; reports `receipt.progress` 0.0..1.0).

Default timeout is `link.rtt × link.traffic_timeout_factor + Resource.RESPONSE_MAX_GRACE_TIME × 1.125` — typically a few seconds plus a generous response-side grace. Caller can override via the `timeout=` kwarg.

The receipt has five states (`RNS/Link.py:1439-1443` → `RECEIVING = 0x03`):

| State | Value | Meaning | Request timeout applies |
|---|---|---|---|
| `FAILED` | `0x00` | Concluded without a response | — |
| `SENT` | `0x01` | Request sent, or still being sent as a Resource | single-packet requests only |
| `DELIVERED` | `0x02` | The request **Resource** has been fully delivered | yes |
| `RECEIVING` | `0x03` | A response Resource has been accepted | **no** |
| `READY` | `0x04` | Response complete | — |

Two rules decide when the timeout counts:

- **A request sent as a Resource starts its timeout when the transfer concludes, not when it is sent** (`RNS/Link.py:1489-1497` → `self.__resource_response_timeout = time.time()+self.timeout`). Until then `started_at` is unset and only the Resource's own timers (§10.10.1) run.
- **The timeout stops applying once a response Resource is accepted.** The receipt enters `RECEIVING` on the response's advertisement, before any part arrives (`RNS/Link.py:1539-1542` → `self.status = RequestReceipt.RECEIVING`), and from then on the Resource's timers decide. An implementation without this state times out large pages and files that are still arriving.

> **Upstream quirk: a response that fails mid-transfer is never reported.**
> When the response Resource fails, upstream calls `request_timed_out`, which
> only acts in `SENT` or `DELIVERED`
> (`RNS/Link.py:1519-1520` → `self.status in [RequestReceipt.DELIVERED, RequestReceipt.SENT]`).
> The receipt stays in `RECEIVING` and `failed_callback` never fires.
> Implementations SHOULD fail the receipt here, and applications on upstream
> RNS need their own check for a request that stops making progress.

Verified by `tools/verify_resource_timing.py`.

### 11.6 NomadNet specifics (informational, not normative)

<details>
<summary>Click to expand — NomadNet-layer conventions on top of §11 (form data env vars, link target syntax, micron page headers, <code>/file/</code> downloads, ALLOW_LIST, partials). Skip if you're not implementing a NomadNet client; the §11 wire form is the protocol layer.</summary>

NomadNet pages are served over this protocol with these conventions. Line citations in this section are against **NomadNet 1.5.2**, pinned in [`tools/requirements-docs.txt`](tools/requirements-docs.txt). That pin is deliberately kept out of the verifier environment: per [`agent.md`](agent.md) §0 NomadNet is not an admissible source for a normative claim, which is why this section is informational and why no `tools/` verifier asserts anything in it. The pin exists so these line citations have a reproducible baseline to be re-anchored against, nothing more. Source-of-truth for all of these is upstream `markqvist/NomadNet`: `nomadnet/Node.py` (server) and `nomadnet/ui/textui/Browser.py` (client).

#### 11.6.1 Paths and the `nomadnetwork.node` aspect

- Server: hosts a destination at `nomadnetwork`/`node` aspects (`name_hash = 213e6311bcec54ab4fde`). Pages are registered as `register_request_handler(path="/page/<name>.mu", ...)`.
- Client: default path is `/page/index.mu` (`Browser.py:247` → `DEFAULT_PATH = "/page/index.mu"` `DEFAULT_PATH`).
- Path format: `/page/<name>.mu` for micron pages, `/file/<name>` for static file downloads (§11.6.5).
- Path hash on the wire is the §11.1 `SHA-256(path)[:16]` truncation — `/page/index.mu` and `/page/help.mu` are distinct request_handler keys.
- Link cost: since NomadNet 1.5 the node destination announces a link-request stamp cost (`nomadnet/Node.py:24` → `self.destination.set_link_cost(self.app.node_link_cost)`), default **17.8** (`nomadnet/NomadNetworkApp.py:40` → `DEFAULT_LINK_COST          = 17.8`), configurable as `link_cost` in the `[node]` section. That is far above the 3.25 LXMF uses (§5.8.1). A client that opens a Link to a node without producing a stamp of that cost is refused when the node enforces link-request stamps; the cost travels in the §4.7 announce trailer, and the stamp mechanism itself is RNS's (§6).

#### 11.6.2 Form data and env-var convention

When a client tap on a micron link with form fields fires a REQUEST, element [2] of the envelope is a msgpack `dict` (NOT pre-msgpacked bytes — see §11.1). Two key prefixes are conventional and special-cased server-side:

| Prefix | Source | Server treatment |
|---|---|---|
| `field_<name>` | Form-input values typed by the user | Exported as env var `field_<name>=<value>` to the page's executable handler |
| `var_<name>`   | URL-query-style parameters embedded in the link itself | Exported as env var `var_<name>=<value>` |

`Node.py::serve_page` → `if data != None and isinstance(data, dict):`:

```python
if data != None and isinstance(data, dict):
    for e in data:
        if isinstance(e, str) and (e.startswith("field_") or e.startswith("var_")):
            env_map[e] = data[e]
```

The `field_` vs `var_` distinction is purely cosmetic on the wire (both become env vars), but in micron syntax they have separate origins:

- **Form fields** (`field_<name>`) come from `<flags|name`value>` widgets that render as text inputs / checkboxes / radios. The Browser collects current widget state into a dict at submit time.
- **URL parameters** (`var_<name>`) come from `key=value` entries in the third backtick component of a link: `` `[label`/page/foo.mu`username=alice|active=true|message] `` produces `{"var_username": "alice", "var_active": "true", ...}` PLUS `field_message` from a widget named `message` (`Browser.py::handle_link` → `for e in`). Entries with `=` are var-params; entries without are field-widget names whose current values get included — **or the `*` wildcard, below, which is neither.**

##### The `*` wildcard — "every widget on the page"

One entry in that list is neither a `key=value` param nor a widget name. A bare `*` anywhere in it means **submit every form widget the page declares**, not just the ones named:

```python
all_fields = True if "*" in link_data else False
```

(`Browser.py::handle_link` → `all_fields =`.) The widget walk then admits a widget when the wildcard is set OR the widget is named:

```python
if hasattr(w, "field_name") and (all_fields or w.field_name in link_fields):
```

(`Browser.py::handle_link` → `if hasattr(w, "field_name") and (all_fields`.)

`*` composes with `=` params in the same list — the two are read in one pass, so `` `action=submit|* `` submits `var_action` **and** every widget:

```
`[  → Login  `:/page/login.mu`action=submit|*]

→ {"var_action": "submit", "field_username": "…", "field_password": "…"}
```

This is not an edge case a reader can defer: `*` is what a page author writes once and never has to revisit as the form grows fields, so it costs an author strictly less than naming each widget. **A client that implements only the two bullets above, and treats `*` as a widget name that happens not to exist, posts the `var_` params and nothing the user typed** — the request still succeeds, the server still answers, and every form on such a page silently does nothing. The failure has no error at any layer to point at it.

##### Checkbox semantics (Browser.py:255-266)

For checkboxes specifically:

- **Unchecked**: the field key is **omitted from the dict entirely** (NOT sent as empty string).
- **Multi-select** (multiple checkboxes sharing the same field name): values are comma-joined (`{"field_topics": "weather,radio"}`).

Implementations that always send `{"field_<name>": ""}` for unchecked boxes will break server-side handlers that test `if "field_subscribe" in env: ...`.

#### 11.6.3 Link target syntax (parsed by `Browser.py` `expand_shorthands` + `link_request`)

A micron link's `target` string (the second component of `[label`target]` or third of `[label`target`fields]`) is one of:

| Form | Meaning | Browser.py ref |
|---|---|---|
| `/path/to/page.mu` | Same-node nav: load `path` on the currently-selected destination. | implicit |
| `<32hex>` (bare 16-byte truncated identity hash, hex-encoded) | Cross-node nav to `nomadnetwork.node` at that hash, default path `/page/index.mu`. | 292-306 |
| `<32hex>:/page/x.mu` | Cross-node nav with explicit path. | 292-306 |
| `nnn@<32hex>[:/path]` | Same as bare-hash form; `nnn` is a shorthand for `nomadnetwork.node`. | 206-215, 285-287 |
| `lxmf@<32hex>` / `lxmf.delivery@<32hex>` | Open a conversation in the LXMF (messaging) layer, NOT a page fetch. | 206-215, 308-310 |
| `#<name>` / bare `#` | In-document anchor jump. No request is sent. | 271-275 |
| `p:<id>[:<id>…]` | Refresh the named partial placeholders in place (§11.6.7). No navigation. | 288-291 |
| `rrc://<32hex>[:<dest_name>]/<room>` | A room on an RRC hub — handed to the RRC client, not the page fetcher. Also reachable as `rrc@…` / `rrc.hub.session@…`. | 277-280, 312-314, 426-461 |

The last two are **local actions, not destinations**, and both are dispatched *before* the target is parsed as a destination and before any collected form data would be sent (`Browser.py:450-470` → `# In-document anchor`). A client that runs its destination parser first sees `#rules` as a malformed hash and reports a broken link on what is a working page.

`expand_shorthands` (`Browser.py:385-393` → `def expand_shorthands(self,`):

```python
    def expand_shorthands(self, destination_type):
        if destination_type == "nnn":
            return "nomadnetwork.node"
        elif destination_type == "lxmf":
            return "lxmf.delivery"
        elif destination_type == "rrc":
            return "rrc.hub.session"
        else:
            return destination_type
```

##### The `rrc` target grammar

`rrc` does not name a page. Both spellings hand their payload to
`handle_rrc_link` (`Browser.py:592-627` → `def handle_rrc_link(self,`), whose parse and validation is
`Browser.py:596-612` → `rest = link_target.strip()` verbatim:

```python
            rest = link_target.strip()
            if rest.startswith("/"):
                rest = rest[1:]
            hub_part, _, room = rest.partition("/")
            hex_part, _, dest = hub_part.partition(":")
            hex_part = hex_part.strip()
            dest = dest.strip() or None
            try:
                hub_hash = bytes.fromhex(hex_part)
            except Exception:
                raise ValueError("invalid hub hash")
            expected_len = RNS.Reticulum.TRUNCATED_HASHLENGTH // 8
            if len(hub_hash) != expected_len:
                raise ValueError("hub hash must be "+str(expected_len)+" bytes")

            room = room.strip().lstrip("#").strip()
            room_norm = room.lower() if room else None
```

Three things in that are easy to get wrong, and each produces a link
that resolves to the wrong thing rather than failing:

- **The room segment is not decoded, but it is folded.** There is no
  percent-decoding, so a client that encodes the name joins a room whose
  name contains a literal `%20`. Everything after the *first* `/` is the
  name, to the end of the token. It is then stripped, has any leading
  `#` removed, and — the part easily missed, because it is one line
  below where the parse looks finished — is **lower-cased**. It is
  `room_norm`, not `room`, that is handed on (`Browser.py:621` → `channels._select_room(None,`, `:627` → `channels.confirm_new_hub_dialog(hub_hash,`),
  so room names match case-insensitively and a client that compares them
  case-sensitively will miss a room it was linked to.
- **`:<dest_name>` names the hub's destination**, defaulting to `rrc.hub`
  (`nomadnet/RRC.py:98` → `DEFAULT_DEST_NAME =` — `DEFAULT_DEST_NAME = "rrc.hub"`). It is a full
  destination name, not an aspect: `RRC.py:417` → `app_name, aspects` splits it with
  `RNS.Destination.app_and_aspects_from_name(self.dest_name)`, making
  app_name `rrc` and aspect `hub` — the same shape as `nomadnetwork.node`
  and `lxmf.delivery` in the table above. A client that hardcodes it must
  **reject** a link naming a different one rather than dial `rrc.hub`
  regardless, because the link names a different destination. Upstream
  fails closed here: `RRC.py:426` → `if hub_dest.hash` refuses the hub when the name it was
  given does not hash to the hash it was given.
- **`rrc.hub.session` is not a destination name.** `expand_shorthands`
  returns it, and it looks like one, which is the trap. It is only the
  label `handle_link` switches on to pick the handler
  (`Browser.py:491-493` → `elif destination_type == "rrc.hub.session":`); nothing ever dials it. The destination name is
  `dest_name`, default `rrc.hub`.

The strictness note below applies here too, and more strongly than
upstream applies it to itself: `bytes.fromhex` accepts variants a
16-byte length check does not exclude, so a reader should require
exactly 32 hex characters. Being stricter than the grammar costs no
interop — a link a strict reader rejects is one no writer should have
produced.

Only the link syntax NomadNet's browser parses is in scope here. What
happens after a link resolves is RRC's own hub protocol, which is
specified outside this document and out of scope for it (§17.5).

Implementations should normalize hash hex to lower case before keying any cache / repo lookup, and reject inputs with embedded separators (`dead:beef:…`) — the wire form is plain bytes, accepting forgiving variants creates aliases for the same destination and risks cache-poisoning.

#### 11.6.4 Page-level header conventions

A `.mu` page MAY begin with one or more single-line headers prefixed `#!`. These are stripped by `Browser.py` before micron rendering and are NOT part of the page body:

| Header | Effect | Ref |
|---|---|---|
| `#!c=<seconds>` | Cache-TTL hint. `0` = "do not cache." Default cache is 12 h. | Browser.py:1524-1531 |
| `#!bg=<3hex or 6hex>` | Page-wide background color. | Browser.py:1247-1256 |
| `#!fg=<3hex or 6hex>` | Page-wide foreground color (overrides theme default). | Browser.py:1258-1267 |

The `#!c=N` header is widely used; the color headers are rare. A client that doesn't honor any of them still renders pages correctly.

#### 11.6.5 File downloads (`/file/...`)

Pages whose path starts with `/file/` are static downloads, not micron content. The server's response generator returns:

```python
return [open(file_path, "rb"), {"name": file_name.encode("utf-8")}]
```

— a `(file_handle, metadata_dict)` pair. The transport-layer file response shape per §11.2 §"File responses": the file bytes go through the §10 Resource pipeline, AND the metadata is also embedded as a length-prefixed msgpack blob in the Resource advertisement's metadata-prefix slot (§10.2 step 1). Clients receive `[filename_bytes, file_data_bytes]` after Resource assembly (Browser.py:1635-1685).

A client that hasn't implemented file downloads can detect `/file/` paths and either show a "downloads not supported" message or just discard the response.

#### 11.6.6 Authorization: `ALLOW_ALL` vs `ALLOW_LIST`

Pages are registered with one of three allow modes (`Destination.py:76-78` → `ALLOW_NONE = 0x00`):

- `ALLOW_ALL` — anyone with a Link can fetch. Used for public NomadNet pages, the propagation node's `/get`, etc.
- `ALLOW_LIST` — caller's identity hash must appear in the `.allowed` file next to the requested path. Server checks `remote_identity.hash` against the list at request time (`Node.py::request_allowed` → `if hasattr(remote_identity, "hash") and remote_identity.hash in allowed_list:`). The check is a shared helper called by page, `/file/` and media requests alike (`Node.py::serve_file` → `if not self.request_allowed(file_path, remote_identity):`); through NomadNet 1.2.9 only `serve_page` performed it, so a `/file/` download ignored any `.allowed` file. A request whose path itself ends in `.allowed` is always refused (`Node.py::request_allowed` → `if file_path.lower().endswith(".allowed"): return False`), so the list cannot be fetched as a file.
- `ALLOW_NONE` — registered handlers that exist but reject all requests (rare; debug only).

For `ALLOW_LIST` the client MUST call `link.identify(identity)` immediately after the link transitions to ACTIVE and BEFORE issuing the REQUEST. This sends a `LINKIDENTIFY (context = 0xFB)` packet whose 128-byte payload is `public_key(64) || signature(64)`, with the signature computed over `link_id || public_key` — proving the long-term identity hash to the responder. The wire format is specified in §6.7.6. Without it, `remote_identity` is `None` server-side and every `ALLOW_LIST` page returns `DEFAULT_NOTALLOWED`. See `Browser.py:2028-2035` → `def link_established(self,` for the upstream call site:

```python
def link_established(self, link):
    if self.app.directory.should_identify_on_connect(self.destination_hash):
        self.link.identify(self.app.identity)
```

> **Privacy note for client implementers.** Calling `link.identify` on
> *every* link reveals the user's long-term identity hash to any node
> they browse — including pages on hostile public hubs. Implementations
> SHOULD make `identify` opt-in per destination (or per session), only
> firing it when the user has affirmatively decided to authenticate.
> Anonymous browsing of `ALLOW_ALL` pages should not pin identity.

#### 11.6.7 Partial pages (server-side includes)

A micron page may embed `` `{<path>[`<refresh_seconds>[`<fields>]]} `` placeholders. The Browser tracks each placeholder, opens / reuses a Link to the partial's destination, fetches `<path>` as a sub-REQUEST, and substitutes the response bytes into the rendered output. If a `<refresh>` is set, the partial is re-fetched periodically.

Implementation reference: `Browser.py:1282-1410` → `def __load_partial(self,` (`__load_partial`, `start_partial_updater`). Partials are how live "chat tail" / "status" panels work on real NomadNet community pages. A client without partial support sees the literal placeholder text and the page renders as a static snapshot.

**A partial's `<fields>` list obeys §11.6.2 in full, `*` included.** `__get_partial_request_data` is the same collection pass as the form-submit one, on the same widget tree:

```python
    def __get_partial_request_data(self, partial):
        request_data = None
        if partial["fields"] != None:
            link_data = partial["fields"]
```

(`Browser.py:1341-1386` → `link_data = partial["fields"]` — `__get_partial_request_data`; the wildcard test is at `Browser.py::__get_partial_request_data` → `all_fields =`, the widget walk at `Browser.py::__get_partial_request_data` → `if hasattr(w, "field_name") and (all_fields`.)

So a partial is not restricted to static `key=value` params: it can carry the live value of a widget elsewhere on the page, re-read on every refresh. That is how a page scopes a chat-tail panel by a nickname box the reader typed into.

One `key=value` entry is reserved: `pid=<id>` names the placeholder so a `p:<id>` link (§11.6.3) can refresh it without reloading the page (`MicronParser.py:202-207` → `if len(pf) > 0:`).

#### 11.6.8 Source map (NomadNet ↔ wire)

| Concept | Upstream Python file:line |
|---|---|
| Default path | `nomadnet/ui/textui/Browser.py:247` → `DEFAULT_PATH = "/page/index.mu"` |
| Form-field collection | `Browser.py:398-448` → `if link_data != None:` |
| `*` all-fields wildcard | `Browser.py::handle_link` → `all_fields =` (submit), `Browser.py::__get_partial_request_data` → `all_fields =` (partials) |
| In-document anchor jump (`#name`) | `Browser.py:450-454` → `# In-document anchor`, `Browser.py:503-533` → `def _jump_to_anchor(self,` |
| Anchor declarations + heading auto-slugs | `MicronParser.py:83-93` → `_MICRON_STRIP_RE =`, `:580-583` → `slug = slugify_micron(line)`, `:935-946` → `elif c == ":":` |
| Partial refresh links (`p:<id>`) | `Browser.py:467-470` → `elif link_target.startswith("p:"):`; `pid=` at `MicronParser.py:202-207` → `if len(pf) > 0:` |
| `field_` / `var_` env-var mapping | `nomadnet/Node.py::serve_page` → `if data != None and isinstance(data, dict):` |
| Shorthand expansion (`nnn`/`lxmf`/`rrc`) | `Browser.py:385-393` → `def expand_shorthands(self,` |
| RRC link grammar (`rrc://` and `rrc@`) | `Browser.py:456-459` → `# rrc://<hex>[:<dest_name>]/<room>`, `:491-493` → `elif destination_type == "rrc.hub.session":`, `:592-627` → `def handle_rrc_link(self,` |
| RRC room-name folding (`lower()`) | `Browser.py:612` → `room_norm = room.lower()`, used at `:621` → `channels._select_room(None,`, `:627` → `channels.confirm_new_hub_dialog(hub_hash,` |
| RRC default hub destination name | `nomadnet/RRC.py:98` → `DEFAULT_DEST_NAME =`; split at `RRC.py:417` → `app_name, aspects`, enforced at `:426` → `if hub_dest.hash` |
| Cross-node link routing | `Browser.py:450-502` → `# In-document anchor` |
| Identify-on-connect | `Browser.py:2028-2035` → `def link_established(self,` |
| Cache-TTL header `#!c=N` | `Browser.py:2100-2107` → `cache_time = Browser.DEFAULT_CACHE_TIME` |
| Color headers `#!bg=` / `#!fg=` | `Browser.py::load_page` → `bgpos = self.markup.find("#!bg=")` |
| `/file/...` download dispatch | `Browser.py:1577-1645, 2211-2265` → `def download_file(self,` + `Node.py:318-341` → `def serve_file(self,` |
| Partial placeholders | `Browser.py:1282-1410` → `def __load_partial(self,` |
| Allow modes / `ALLOW_LIST` enforcement | `Node.py::request_allowed` → `if hasattr(remote_identity, "hash") and remote_identity.hash in allowed_list:` |

None of these are wire-spec — they're caller conventions layered on top of §11. A Reticulum client that can't render micron markup or doesn't implement the form/cache/partial conventions can still fetch pages and display the raw bytes; the protocol layer doesn't care about content.

</details>

### 11.7 Source map

| File | What |
|---|---|
| `RNS/Link.py:585-623` → `def request(self,` | `Link.request()` — initiator-side packing and dispatch by size |
| `RNS/Link.py:917-969` → `def handle_request(self,` | `Link.handle_request()` — server-side path lookup + auth + response dispatch |
| `RNS/Link.py:970-997` → `def handle_response(self,` | `Link.handle_response()` — initiator-side response correlation |
| `RNS/Link.py:1433-1620` → `class RequestReceipt():` | `RequestReceipt` — callback machinery |
| `RNS/Destination.py::register_request_handler` | Server-side handler registration |
| `RNS/Destination.py:76-78` → `ALLOW_NONE = 0x00` | `ALLOW_NONE/ALLOW_LIST/ALLOW_ALL` constants |
| `RNS/Packet.py:81-82` → `REQUEST = 0x09 #` | `REQUEST = 0x09`, `RESPONSE = 0x0A` context constants |

---

## 12. Transport-relay behaviour

Everything in §1-§11 applies to both leaf clients and transport-mode nodes. This section covers what additionally runs on a node configured with `enable_transport = Yes` in the `[reticulum]` config — i.e. a node whose role is to forward traffic for others. Reticulum's relay is host-routed (no broadcast flooding except for path-discovery), keyed by the `path_table` populated from announces.

A leaf client can ignore §12 entirely. Implementations that target the rnsd-replacement or repeater use case need every sub-section.

### 12.1 The `transport_enabled` toggle

`Reticulum.transport_enabled()` returns the value of the `enable_transport` config option (default `False`). Setting it to `True`:

- Allows the node to populate `path_table`, `announce_table`, `link_table`, `reverse_table`, and `tunnels` for non-local destinations (a leaf only populates path entries it personally needs).
- Enables the §12.2 DATA forwarding branches in `Transport._inbound`.
- Enables the §12.3 ANNOUNCE rebroadcast branch.
- Enables `Transport.identity` — the transport node's own identity, used for `transport_id` insertion in HEADER_2 packets (§2.3) and as the `transport_id` field in path requests (§7.1). Since RNS 1.6.0 a node with transport disabled also has a `Transport.identity`, but an ephemeral one unless `static_transport_identity` is set (§7.1).

A clean-room implementation testing forwarding without operating as a real transport node SHOULD respect the same flag: ignoring the toggle and unconditionally forwarding turns every implementation into a network-flooding hazard.

### 12.2 DATA forwarding rules

For an inbound DATA packet (`packet_type == DATA`, `destination_type` not LINK) where:

- `packet.transport_id == Transport.identity.hash` (the originator picked us as the next hop), AND
- `packet.destination_hash` is in `Transport.path_table`,

the relay rewrites the wire bytes according to `path_table[dest][HOPS]` and re-transmits on `path_table[dest][RVCD_IF]`. From `RNS/Transport.py:2400-2435` → `if path_entry !=`, three cases by `remaining_hops`:

#### 12.2.1 `remaining_hops > 1` — forward as HEADER_2

Increment hops (already done on ingress, `RNS/Transport.py:2114` → `packet.hops += 1`), replace the transport_id with the next-hop transport_id from the path table, keep the rest of the packet:

```
new_raw = packet.raw[0:1]                        # flags byte unchanged
new_raw += struct.pack("!B", packet.hops)        # incremented hops byte
new_raw += next_hop                              # 16B transport_id (new next hop)
new_raw += packet.raw[18:]                       # original dest_hash + ctx + body
```

The flags byte high nibble is unchanged — the packet stays HEADER_2 with the TRANSPORT bit set. Final wire form is `flags(1) || hops+1(1) || new_transport_id(16) || dest_hash(16) || ctx(1) || body`.

#### 12.2.2 `remaining_hops == 1` — strip transport headers, forward as HEADER_1 broadcast

The destination is one hop away on the next-hop interface; no further transport_id is needed. Convert to HEADER_1 with BROADCAST transport type:

```
new_flags = (HEADER_1 << 6) | (BROADCAST << 4) | (packet.flags & 0x0F)
new_raw = struct.pack("!B", new_flags)
new_raw += struct.pack("!B", packet.hops)
new_raw += packet.raw[18:]                       # original dest_hash + ctx + body (transport_id stripped)
```

This is the inverse of the §2.3 originator HEADER_1→HEADER_2 conversion: the relay strips the transport_id when the packet has reached its last hop.

The mask `0x0F` (`0b00001111` upstream) keeps only `destination_type` and `packet_type`. It clears `context_flag` (bit 5, `0x20`) as well as the header and transport bits (`RNS/Transport.py:2412` → `new_flags = (RNS.Packet.HEADER_1) << 6 | (Transport.BROADCAST) << 4 | (packet.flags & 0b00001111)`). §2.3's HEADER_1→HEADER_2 conversion uses the same mask. In RNS 1.6.2 only announces set `context_flag`, and announces never take this path, so nothing upstream sends loses information. A non-announce packet with `context_flag = 1` would arrive with it cleared, so a design MUST NOT carry meaning in `context_flag` on packets that may be forwarded. The packet hash is unaffected: it is computed over `flags & 0x0F` anyway (§6.3).

#### 12.2.3 `remaining_hops == 0` — local destination, just bump hops

The destination is registered on the relay itself (it's both our path-table next-hop AND a local destination). Just increment hops and pass through unchanged for local processing — the standard `Destination.receive` path takes over from there.

#### 12.2.4 LINKREQUEST forwarding extras

When the forwarded packet is a `LINKREQUEST`, the relay also writes a `link_table` entry keyed by the link_id (computed via §6.3's `link_id_from_lr_packet`). Entry contents, ten fields since RNS 1.6 (`RNS/Transport.py:2467-2477` → `link_entry = [ now,`; index names `:5165` → `IDX_LT_NH_TRID   = 1`, `:5169` → `IDX_LT_HOPS      = 5`):

```
[ now,                            # 0  IDX_LT_TIMESTAMP
  next_hop,                       # 1  IDX_LT_NH_TRID — next-hop transport_id
  outbound_interface,             # 2  IDX_LT_NH_IF
  remaining_hops,                 # 3  IDX_LT_REM_HOPS
  packet.receiving_interface,     # 4  IDX_LT_RCVD_IF
  packet.hops,                    # 5  IDX_LT_HOPS — hops taken so far
  packet.destination_hash,        # 6  IDX_LT_DSTHASH
  False,                          # 7  IDX_LT_VALIDATED
  proof_timeout,                  # 8  IDX_LT_PROOF_TMO
  0 ]                             # 9  IDX_LT_TRXB — traffic byte counter (RNS >= 1.6)
```

This entry is what lets the relay forward the eventual LRPROOF back to the initiator on the reverse path (§12.5) and forward subsequent Link DATA in both directions.

The relay also handles §6.6 link MTU signalling at this point, when the LINKREQUEST carries it (`RNS/Transport.py:2447` → `if outbound_interface.HW_MTU == None:`):

- If the next-hop interface has no `HW_MTU`, or supports neither MTU autoconfiguration nor a fixed MTU, the relay **strips** the 3 signalling bytes from `new_raw`, so the link falls back to the base MTU (§6.6.6).
- Otherwise, if the **next-hop or the previous-hop** interface's `HW_MTU` is below the requested MTU, the relay rewrites the signalling bytes with `min(nh_mtu, ph_mtu)`, the smaller of the two interfaces (`:2456` → `if nh_mtu < path_mtu or (ph_mtu and ph_mtu < path_mtu):`). If the rewrite fails, the LINKREQUEST is dropped and counted as a protocol violation on the receiving interface.

§12.2.1–§12.2.5 are verified by `tools/verify_transport_paths.py`.

#### 12.2.5 Non-LINKREQUEST DATA — reverse_table entry

For any other forwarded DATA (the much-more-common opportunistic LXMF case), the relay writes a `reverse_table` entry keyed by `packet.getTruncatedHash()` (`RNS/Transport.py:2393-2396` → `# If the packet is`):

```
[ packet.receiving_interface,    # 0  IDX_RT_RCVD_IF — interface to send PROOF back through
  outbound_interface,            # 1  IDX_RT_OUTB_IF — interface forward was sent on
  time.time() ]                  # 2  IDX_RT_TIMESTAMP
```

The reverse_table is what lets the eventual PROOF receipt (§6.5) trace its way back to the originator without consulting the path_table again — see §12.5.

### 12.3 ANNOUNCE rebroadcasting

When an inbound ANNOUNCE validates (per §4.5) AND the destination is non-local AND `transport_enabled OR is_from_local_client`, the relay queues a rebroadcast. From `RNS/Transport.py:2722-2746` → `# Insert announce into announce table for retransmission`:

```python
if (Reticulum.transport_enabled() or is_from_local_client) and packet.context != PATH_RESPONSE:
    if not rate_blocked:
        Transport.announce_table[packet.destination_hash] = [
            now, retransmit_timeout, retries,
            received_from, announce_hops, packet,
            local_rebroadcasts, block_rebroadcasts, attached_interface,
            set(),                                   # IDX_AT_DEDUP_IFS, RNS >= 1.6
        ]
```

The `announce_table` entry queues a delayed retransmit; the actual emission happens in the periodic `Transport.jobs` cycle which scans the table for entries whose `retransmit_timeout` has elapsed and fires them on each suitable interface. The rebroadcast is a fresh `HEADER_2` packet carrying the relay's own `transport_id`; the body is unchanged (see `flows/forward-announce.md` step 6).

Since RNS 1.6, if the relay hears the identical announce packet again while the entry is waiting, on an interface that is not a shared medium, that interface is recorded in `IDX_AT_DEDUP_IFS` and the rebroadcast skips it (`RNS/Transport.py:2692-2696` → `waiting_announce[IDX_AT_DEDUP_IFS].add(packet.receiving_interface)`; consumed as `Packet(..., blocked_interfaces=...)` at `:985` → `blocked_interfaces = announce_entry[IDX_AT_DEDUP_IFS]`). This is local optimisation and does not change the wire format.

#### 12.3.1 Announce cap (`ANNOUNCE_CAP`)

`Reticulum.ANNOUNCE_CAP = 2` (a percentage: default 2% of airtime, configurable via `[reticulum] announce_cap`; interfaces store it as the fraction `0.02`, see `flows/forward-announce.md` step 5). Each interface tracks its outbound announce airtime and when the rolling-window utilization exceeds the cap, further announces are queued in `interface.announce_queue` rather than transmitted immediately. `process_announce_queue` (`RNS/Interfaces/Interface.py:456-499` → `def process_announce_queue(self):`) drains the queue at a rate the cap permits, picking the lowest-hop-count entry first.

The cap is per-interface, not global — a relay with multiple interfaces budgets each one independently, which lets a fast TCP backbone interface announce freely while the same node throttles announces on a slow LoRa interface. Without per-interface caps, a single high-rate interface would starve every other.

#### 12.3.2 `random_blob` replay defence

§4.5 step 6.3 already documents this from the receiver's perspective; for the rebroadcast logic, the relay only queues an announce if the new `random_blob` (the 10-byte `random_hash` field, treated as an opaque blob for routing purposes) is **not** already in the cached `random_blobs` list for this destination. The list is capped at `Transport.MAX_RANDOM_BLOBS` (default 64) entries, sliding-window. This prevents an announce from looping through a multi-relay topology because each relay only forwards each unique blob once.

#### 12.3.3 Path-response announces don't rebroadcast

`packet.context == PATH_RESPONSE` short-circuits the rebroadcast branch (`RNS/Transport.py:2722` → `if (RNS.Reticulum.transport_enabled() or is_from_local_client) and packet.context != RNS.Packet.PATH_RESPONSE:`). Path-response announces travel back along the reverse path from the responder to the requester (see §7.2 and `flows/path-discovery.md`), and the relay's job is to forward them on a single specific interface (`attached_interface`), not re-broadcast to the whole mesh. Mishandling this would multiply path-response traffic by the relay fanout.

#### 12.3.4 Per-destination announce rate control

A transport node limits how often it rebroadcasts announces for any one destination. When transport is enabled, every interface without explicit settings gets the defaults (`RNS/Reticulum.py:1174` → `if announce_rate_target  == None: announce_rate_target  = self._default_ar_target()`):

| Setting | Default | Meaning |
|---|---|---|
| `announce_rate_target` | 3600 s (`RNS/Interfaces/Interface.py:89` → `DEFAULT_AR_TARGET        = 3600`) | Minimum time between announces |
| `announce_rate_grace` | 5 (`RNS/Interfaces/Interface.py:91` → `DEFAULT_AR_GRACE         = 5`) | Early announces tolerated before blocking |
| `announce_rate_penalty` | 0 s (`RNS/Interfaces/Interface.py:90` → `DEFAULT_AR_PENALTY       = 0`) | Extra blocking time |

The check runs on each accepted announce that is not a path response (`RNS/Storage.py:69-108` → `def check_and_update(self, destination_hash, now, target, grace, penalty):`). An announce that arrives less than `target` after the last unblocked one adds a violation; one that keeps to the target removes one. Once violations exceed the grace, announces are blocked until `target + penalty` after the last unblocked one. The first announce after that passes only because it kept to the target, and the next early one is blocked again.

A blocked announce is not rebroadcast. It still updates the relay's own route (next hop, hops, interface), but not the entry's timestamp or expiry (`RNS/Transport.py:2839-2850` → `# Rate-limited announces do not update liveness`).

Over 24 h with the defaults:

| Announce every | Sent | Rebroadcast |
|---|---|---|
| 10 min | 144 | 25 |
| 30 min | 48 | 20 |
| 60 min | 24 | 24 |

Verified by `tools/verify_transport_paths.py`.

### 12.4 Path table management

`Transport.path_table[destination_hash]` entry shape (`RNS/Transport.py:5137-5143` → `IDX_PT_TIMESTAMP =`; written at `:2851` → `path_table_entry = [now, received_from, announce_hops, expires, random_blobs, packet.receiving_interface, packet.packet_hash, path_used]`). Field 6 holds only the announce's packet hash; the announce itself is fetched from the packet cache by that hash when it must be resent (`:4026` → `packet = Transport.get_cached_packet(Transport.path_table[destination_hash][IDX_PT_PACKET], packet_type="announce")`):

```
[ timestamp,                # 0  IDX_PT_TIMESTAMP — when last refreshed
  next_hop,                 # 1  IDX_PT_NEXT_HOP — 16B transport_id of next hop
  hops,                     # 2  IDX_PT_HOPS — distance to destination
  expires,                  # 3  IDX_PT_EXPIRES — unix-seconds eviction time
  random_blobs,             # 4  IDX_PT_RANDBLOBS — sliding window of recent blobs
  receiving_interface,      # 5  IDX_PT_RVCD_IF — interface to forward on
  packet_hash,              # 6  IDX_PT_PACKET — 32-byte packet_hash of the announce, not the packet
  used ]                    # 7  IDX_PT_USED — last time traffic used this path, 0 = never (RNS >= 1.6)
```

#### 12.4.1 TTLs

Three different expiry constants, chosen by the mode of the interface the announce arrived on (`RNS/Transport.py:3833-3837` → `def path_timeout_from_interface(interface):`):

| Mode | TTL constant | Default | Used for |
|---|---|---|---|
| `MODE_ACCESS_POINT` | `Transport.AP_PATH_TIME` | 1 day | Hub-and-spoke topologies (TCP servers, BLE gateways) |
| `MODE_ROAMING` | `Transport.ROAMING_PATH_TIME` | 6 hours | Mobile devices that disappear and reappear |
| (default) | `Transport.PATH_TIMEOUT` | 1 week | Stable backbone interfaces |

RNS 1.6 replaced `PATHFINDER_E` and `DESTINATION_TIMEOUT` (both one week) with `PATH_TIMEOUT` (`RNS/Transport.py:227` → `PATH_TIMEOUT                = 60*60*24*7`). Earlier revisions of this table gave 1 hour, 4 hours and 30 days, which matched no recent release.

The wide spread of defaults reflects expected churn rates: AP-mode interfaces have many short-lived clients; roaming devices come and go; backbone TCP relays are essentially permanent.

#### 12.4.2 Eviction

`Transport.jobs` runs a `stale_paths` accumulator that walks `path_table` and pops entries whose `expires` timestamp has passed, along with the other eviction cases below (`RNS/Transport.py:1178-1233` → `# Cull the path table`). Eviction is silent — no notification to the application; the next outbound message to the destination just re-discovers it via `request_path` per §7.1.

A relay also evicts path entries whose underlying interface has been removed (`receiving_interface not in Transport.interfaces`). This handles the case where a TCP client disconnects. The rule only works if an interface object stands for one network attachment. An implementation that keeps one interface and points it at a different radio or hub has to drop that interface's paths itself: their next hops do not exist on the new network, and packets sent to them are lost without an error. Reconnecting to the same endpoint is not such a change.

> **Changed in RNS 1.6 — paths that are never used expire early.** Each
> path entry now records when traffic last used it (`IDX_PT_USED`; set when a
> packet is sent along the path, and by link activity). A path with `hops > 0`
> that has **never** been used is evicted once it is older than
> `unused_path_linger`, independently of its TTL
> (`RNS/Transport.py:1212-1215` → `Removing never used path to`):
>
> | Node | `unused_path_linger` |
> |---|---|
> | Transport-enabled | `UNUSED_PATH_LINGER` = 1.75 h |
> | Leaf, or connected to a shared instance | `UNUSED_PATH_LINGER_LEAF` = 12 min |
>
> (`RNS/Transport.py:468-471` → `Transport.unused_path_linger = Transport.UNUSED_PATH_LINGER_LEAF`). On an interface slower than
> `PATH_SLOW_BITRATE = 25000` bps the linger is multiplied by
> `PATH_SLOW_LINGER_FACTOR = 10`, giving 17.5 h and 2 h. Every five minutes, if there are more never-used paths than a
> pool target (`PATH_POOL_UNUSED_MAX = 1536`, shrinking towards
> `PATH_POOL_UNUSED_MIN = 512` once more than `PATH_POOL_USED_TARGET = 2048`
> paths are in use), the surplus is culled, fast-interface and soonest-to-expire entries first.
> A path whose `hops` exceeds `HOP_LIMITER` is also dropped.
>
> The interop consequence is that a peer that announced once and was never
> contacted is forgotten after 12 minutes on a leaf (2 h over a slow
> interface), rather than kept for a week. A sender that relies on an old cached path gets a path miss, and the
> §7.1 path request it triggers is the intended recovery.

The TTLs and eviction rules in §12.4.1–§12.4.2 are verified by `tools/verify_transport_paths.py`.

#### 12.4.3 Persistence

If `[reticulum] persist_paths = Yes`, the path_table is serialized to `{storagepath}/paths` (a pickled dict in upstream RNS) so it survives restarts. The persistence cadence is implementation-private; an implementation on flash storage may skip redundant writes.

### 12.5 Reverse-table link transport

Once a Link's LINKREQUEST has been forwarded by a relay (§12.2.4 wrote the `link_table` entry), every subsequent Link packet — DATA, KEEPALIVE, PROOF, LINKCLOSE — must be forwarded by the same relay in the appropriate direction. `Transport._inbound` uses `link_table` and `reverse_table` for this:

#### 12.5.1 LRPROOF forwarding

When an LRPROOF arrives whose `dest_hash` (= link_id) is in the relay's `link_table` AND the proof arrives on the next-hop interface (`packet.receiving_interface == link_entry[IDX_LT_NH_IF]`), the relay validates the signature against the destination's known long-term public key (recalled via `Identity.recall(link_entry[DSTHASH])`) and forwards on the receive interface (`RNS/Transport.py:2986-2990` → `# In the strange`):

```python
new_raw = packet.raw[0:1] + struct.pack("!B", packet.hops) + packet.raw[2:]
Transport.transmit(link_entry[IDX_LT_RCVD_IF], new_raw)
link_table[packet.destination_hash][IDX_LT_VALIDATED] = True
```

After validation, the link_table entry is marked `validated`, and from now on the relay forwards Link DATA in both directions transparently.

#### 12.5.2 Link DATA forwarding

For a `DATA` packet with `destination_type == LINK` whose `dest_hash` is in `link_table`, the relay forwards on the appropriate direction's interface. The link_table entry remembers both sides via `IDX_LT_NH_IF` (toward initiator end) and `IDX_LT_RCVD_IF` (toward responder end); the relay picks based on which interface the inbound packet arrived on.

> **Changed in RNS 1.5.0 — two forwarding-behaviour changes.**
>
> 1. **Pre-validation link packets are now dropped.** Before forwarding,
>    the relay checks `link_entry[IDX_LT_VALIDATED]`; if the link's LRPROOF
>    has not yet been validated by §12.5.1, the packet is discarded and
>    counted as a protocol violation against the receiving interface
>    (`RNS/Transport.py:2507` → `"Link packet received before link validation"`). Through RNS 1.4.2 the relay forwarded
>    link DATA in both directions from the moment the `link_table` entry
>    was written by §12.2.4, i.e. before the responder had proved the link.
>    An initiator that starts sending link DATA before it receives the
>    LRPROOF will now have those packets dropped at the relay rather than
>    forwarded; this is not a wire-format change, but it does make the
>    §6.2 handshake ordering load-bearing over multi-hop paths.
> 2. **The branch now returns.** After link_table forwarding, `_inbound`
>    returns instead of falling through to the remaining handling
>    (`RNS/Transport.py:2534-2555` → `if outbound_interface != None:`). The `return` was present but commented out
>    through 1.4.2 with the note *"Can we return safely here?"*. A
>    link-addressed packet is therefore no longer additionally considered
>    for the announce, LRPROOF and reverse_table branches below.

Unlike the path_table forwarding in §12.2 — which strips `transport_id` (`HEADER_2` → `HEADER_1`) at the last hop — link_table forwarding does NOT touch the header. The relay bumps `hops` and emits `packet.raw[0:1] + struct.pack("!B", packet.hops) + packet.raw[2:]` (`RNS/Transport.py:2534-2542` → `if outbound_interface != None:`). Whatever header bytes the initiator emitted reach the destination verbatim. This is why the originator's wire conventions for post-handshake link DATA are constrained — see §6.4.3: senders MUST emit `HEADER_1` with no `transport_id` for every link-addressed packet, because a `HEADER_2` link packet would arrive at the destination with `transport_id` intact and be dropped by the destination's `packet_filter` as "for another transport instance".

#### 12.5.3 PROOF receipt forwarding via `reverse_table`

`RNS/Transport.py:3137` → `reverse_entry = Transport.reverse_table.pop(packet.destination_hash)`. When a PROOF arrives whose `dest_hash` is in `reverse_table` (i.e. an opportunistic-DATA proof being routed back to its originator), the relay pops the entry, checks the proof arrived on the correct outbound interface (`receiving_interface == reverse_entry[IDX_RT_OUTB_IF]`), and forwards on the originally-receiving interface:

```python
new_raw = packet.raw[0:1] + struct.pack("!B", packet.hops) + packet.raw[2:]
Transport.transmit(reverse_entry[IDX_RT_RCVD_IF], new_raw)
```

Reverse_table entries are popped on use (one-shot routing) and aged out by `Transport.jobs` after `Transport.REVERSE_TIMEOUT` (`RNS/Transport.py:226` → `REVERSE_TIMEOUT             = 3*60`; 3 minutes since RNS 1.6, 8 minutes through 1.5.7). This bounds the relay's memory regardless of whether the proof ever arrives.

### 12.6 Tunnels and shared-instance protocol

Two related state mechanisms a transport node maintains:

#### 12.6.1 `discovery_path_requests`

When a transport-enabled relay receives a path? for a destination it doesn't know AND doesn't have a local client to forward to, it records a `discovery_path_requests[dest_hash]` entry (`RNS/Transport.py::path_request` → `Transport.discovery_path_requests[destination_hash] = pr_entry`):

```python
discovery_timeout = max(Transport.PATH_REQUEST_TIMEOUT, Transport.medium_path_timeout())
pr_entry = { "destination_hash": destination_hash, "timeout": time.time()+discovery_timeout,
             "requesting_interfaces": [...], "engaged": True }
Transport.discovery_path_requests[destination_hash] = pr_entry
```

The timeout is at least `PATH_REQUEST_TIMEOUT = 15` s, stretched to one MTU round trip on the slowest online interface (`RNS/Transport.py:3756-3759` → `def medium_path_timeout():`). `requesting_interfaces` is a list: a duplicate request for the same destination arriving on another interface while one is in flight is batched into the existing entry rather than re-forwarded (`RNS/Transport.py:2246-2250` → `already in-flight, batching to existing`).

Then forwards the path? to every other **online** interface (offline interfaces are skipped since RNS 1.4.2 — `RNS/Transport.py:4156` → `if not interface.online:`) preserving the original tag and, since RNS 1.6.0, its stamp extension (§7.1). This is recursive transport-mode discovery — the relay is acting as a search proxy. When the response announce eventually arrives back, the relay forwards it on each of the `requesting_interfaces`, and the entry is aged out.

#### 12.6.2 `tunnels`

A tunnel is an interface-level path mechanism for handling temporarily-disconnected interfaces (e.g. a mobile peer that comes and goes). The `tunnels[interface_tunnel_id]` state lets the relay reconstruct paths through the interface when it reconnects, without requiring all paths to be re-discovered from scratch. The shape (`RNS/Transport.py:3313` → `tunnel_entry = [tunnel_id, interface, paths, expires]`, indices at `:5176-5179` → `IDX_TT_TUNNEL_ID = 0`):

```
[ tunnel_id,                                 # 0  IDX_TT_TUNNEL_ID
  interface,                                 # 1  IDX_TT_IF — None while the tunnel is voided
  paths_dict,                                # 2  IDX_TT_PATHS — dest_hash → path-entry
  expires ]                                  # 3  IDX_TT_EXPIRES — now + TUNNEL_TIMEOUT
```

Each path inside the tunnel's `paths_dict` mirrors a `path_table` entry. When the tunnel's interface returns, the relay re-installs every path from the tunnel into the active `path_table`, jump-starting connectivity. Without this, every reconnection would require a full announce flood across the mesh.

`TUNNEL_TIMEOUT` defaults to substantially longer than path TTLs because tunnels persist across interface flap.

**Synthesis packet.** A tunnel is set up by a `DATA` packet, `HEADER_1`/`BROADCAST`, to the PLAIN destination `rnstransport.tunnel.synthesize`, sent on the interface itself (`RNS/Transport.py:3170-3205` → `def synthesize_tunnel(interface, reverse=False):`):

```
public_key(64) || interface_hash(32) || random_hash(16) || signature(64) || ext_payload
tunnel_id = SHA256(public_key || interface_hash)
signature = Ed25519 over public_key || interface_hash || random_hash || ext_payload
```

`public_key` is the sender's transport identity.

> **Changed in RNS 1.6 — the synthesis packet carries a signed extension.**
> `ext_payload` is a msgpack map: `0xFD` → implementation name (`"RNS"`), `0xFC` →
> version string, `0x01` → transport enabled (bool), `0xFB` → the interface's
> required announce stamp cost (float), `0xFA` → its path-request stamp cost (float)
> (`RNS/Discovery.py:52-56` → `TRANSPORT_IMPL  = 0xFD`). It is appended after the signature but covered by it.
> Through RNS 1.5.7 the packet ended at the signature.
>
> The receiver (`RNS/Transport.py:3209` → `def tunnel_synthesize_handler(data, packet):`) still accepts a packet without an
> extension. If an extension is present, though, every key must be there with the right type.
> Otherwise the packet is a protocol violation. A bad signature, or a blackholed sender, tears
> down the interface. Only one synthesis packet is accepted per interface. A node that
> receives one before it has sent its own answers with a reverse synthesis. That lets each
> side learn the other's stamp costs.

#### 12.6.3 Shared-instance protocol

When multiple processes on one host share a single Reticulum stack (via `share_instance = Yes` in the rnsd config), one process owns `Transport` and the others connect to it as **local clients** via a small TCP loopback interface. The shared instance treats local-client traffic specially:

- `from_local_client` and `for_local_client` are computed on every inbound packet (`RNS/Transport.py:2345-2346` → `from_local_client         = (packet.receiving_interface in`).
- Path-table entries with `IDX_PT_HOPS == 0` mean "destination is a local client" — the §2.3 originator-side HEADER_1 conversion applies for hops==1 too, so the shared instance gets a transport_id-tagged packet (`RNS/Transport.py:1718-1728` → `elif path_entry[IDX_PT_HOPS]`).
- Local-client originated path? requests are forwarded to every external interface, fanning out the search across the shared mesh (§7.2 dispatch branch 3).

The wire protocol for shared-instance loopback is just the same Reticulum packets over a TCP loopback interface — no special framing or commands. What's "shared" is the path_table and announce dispatch, not the wire format.

### 12.7 Blackhole lists (`rnstransport.info.blackhole`)

A node keeps a table of **blackholed identities**, `Transport.blackholed_identities`. Announces from them are refused (§4.5 step 5), and so are the paths and tunnels that lead to them. A node can also **publish** that table, and other nodes can **subscribe** to it, so one operator's moderation decisions propagate to nodes that choose to trust them. Publishing is an ordinary §11 REQUEST/RESPONSE service; nothing here is a new packet type. Verified by `tools/verify_blackhole_list.py`.

#### 12.7.1 Entry format

```
blackholed_identities = {
    identity_hash (bin, 16): {
        "source": bin(16),          # transport identity hash of whoever blackholed it
        "until":  float | int | nil, # unix seconds when it expires; nil = never
        "reason": str | nil,
    },
    ...
}
```

A local `Transport.blackhole_identity(identity_hash, until=None, reason=None)` creates an entry with `source` = this node's transport identity (`RNS/Transport.py:4733` → `entry = {"source": Transport.identity.hash, "until": until, "reason": reason}`). The key is an **identity** hash, not a destination hash, so one entry covers every destination that identity announces. Blackholing an identity also drops every path-table entry whose recalled identity matches (`RNS/Transport.py:4811` → `def remove_blackholed_paths():`). `Transport.jobs` removes expired entries every 60 s (`RNS/Transport.py:1445` → `# Check expired blackhole entries`).

What the table blocks:

- **Announces.** These are refused in `validate_announce` (`RNS/Identity.py:903` → `if announced_identity.hash in RNS.Transport.blackholed_identities:`). Since RNS 1.6 the ingress path counts such an announce as *filtered* against the receiving interface (`RNS/Transport.py:2148` → `if   announce_signature_valid == "blackholed":`).
- **Persisted paths at start-up.** Paths to blackholed identities are not restored (`RNS/Transport.py:585` → `if path_identity and path_identity.hash in Transport.blackholed_identities: blackholed = True`). Through RNS 1.5.7 this check compared an `Identity` object against the hash-keyed table, so it never matched, and those paths were restored.
- **Tunnels.** Since RNS 1.6, a tunnel synthesised by a blackholed transport identity is torn down (`RNS/Transport.py:3250` → `if remote_transport_identity.hash in Transport.blackholed_identities:`).
- **Discovered interfaces.** A discovered interface (§4.8) whose `network_id` or `transport_id` is blackholed is forgotten.

#### 12.7.2 Publishing

With `[reticulum] publish_blackhole = yes`, and when the node is not a client of a shared instance, Transport creates a SINGLE destination `rnstransport.info.blackhole` under the **transport identity** (`name_hash` `9e059549ef49a8c64d18`, §1.2), and registers one request handler, `/list`, open to everyone (`ALLOW_ALL`, §11.4) (`RNS/Transport.py:515-520` → `if RNS.Reticulum.publish_blackhole_enabled() and not Transport.owner.is_connected_to_shared_instance:`). Since RNS 1.6 the destination requires a link-request stamp of cost **5.25** (§6.1.1). It is a management destination, so it is announced about 15 s after start and then every `mgmt_announce_interval = 2 h` (`RNS/Transport.py:545` → `Transport.last_mgmt_announce = time.time() - Transport.mgmt_announce_interval + 15`). Transport mode is not required.

A `/list` request carries no data. The response is the node's **whole** `blackholed_identities` table, in the §12.7.1 format (`RNS/Transport.py:4842-4843` → `try: return Transport.blackholed_identities`), framed as any §11.2 response. Large tables therefore arrive as a Resource. The table includes entries the publisher itself learned from *its* subscriptions, with their original `source`, so lists propagate transitively.

#### 12.7.3 Subscribing

`[reticulum] blackhole_sources` lists the **transport identity hashes** to subscribe to, as 32 hex characters each. `blackhole_update_interval` is in minutes, minimum 2; the default is 1 hour (`RNS/Discovery.py:909` → `UPDATE_INTERVAL = 1*60*60`). Starting 20 s after start, then every minute, `BlackholeUpdater` checks each source whose interval has elapsed. For each one it derives `rnstransport.info.blackhole` from the source's identity hash, waits for a path, opens a Link, and requests `/list` (`RNS/Discovery.py:976-982` → `destination_hash = RNS.Destination.hash_from_name_and_identity("rnstransport.info.blackhole", identity_hash)`). Because the destination is derived from the configured hash, the identity that answers *is* the source. That is the whole trust check.

On a dict response (`RNS/Discovery.py:929-956` → `def update_link_established(self, link):`) the subscriber:

1. **adds** each entry whose identity it does not already have, and never overwrites an existing one (`:944` → `if not identity_hash in RNS.Transport.blackholed_identities:`);
2. writes the fetched list **verbatim** to `storage/blackhole/<source hex>` (`:953` → `sourcelistpath = os.path.join(RNS.Reticulum.blackholepath`).

At start-up `reload_blackhole` reads `storage/blackhole/` (`RNS/Transport.py:4770-4808` → `def reload_blackhole():`):

- `local` is the node's own list.
- Any other file is used only if its name is a hash still in `blackhole_sources`, so unsubscribing takes effect on restart.
- Entries already expired are skipped.
- A remote entry never replaces a local one.
- Reloaded remote entries get `source` = the publisher named by the file, not whatever the entry claimed.

Only entries whose `source` is this node's own transport identity are persisted to `local` (`RNS/Transport.py:4851-4856` → `def persist_blackhole():`).

> **Hazard: fetched entries can become permanent "local" entries.**
> Step 1 above stores each fetched entry exactly as received, **including its
> `source` field**. Any fetched entry whose `source` equals the subscriber's
> own transport identity hash is then indistinguishable from one the
> subscriber's operator created. The next time the subscriber persists its
> local list, which happens on any local blackhole or unblackhole,
> `persist_blackhole` writes the entry to `storage/blackhole/local`. From then
> on it survives removing every source from `blackhole_sources`. Upstream keeps
> no other record of which entries the operator actually made, so once
> persisted the entry **cannot be told apart from a genuine local one**, and no
> after-the-fact cleanup rule can remove it safely. Two ways it happens:
>
> - **A hostile publisher.** A publisher, or anyone its list was learned from,
>   sets `source` to the subscriber's transport identity hash. On a transport
>   node that hash is static and visible on the network: it is the
>   `transport_id` in every packet the node relays. A non-transport node uses
>   a fresh ephemeral transport identity on each run, which narrows the
>   window, but a persisted entry stays either way.
> - **A list loop, with no attacker.** Nodes A and B each publish and each
>   subscribe to the other. B holds A's entry for X with `source` = A, and
>   `/list` returns everything B holds. A later **unblackholes** X. A's next
>   routine fetch from B finds X absent locally, so it merges B's copy back,
>   still claiming `source` = A. A's next local change persists it, so the
>   unblackhole is silently reversed for good.
>
> Both were reproduced end to end against RNS 1.6.2. Each test used separate
> transport-node processes connected over TCP, with the unmodified
> `BlackholeUpdater` fetching `/list` over a real Link. In each case the entry
> was still enforced after a restart with no `blackhole_sources` and no
> interfaces, and an announce from the blackholed identity returned
> `"blackholed"`. In the publisher case, the publisher's honestly attributed
> entry was gone after the restart, as it should be. `tools/verify_blackhole_list.py`
> asserts both mechanisms.
>
> **Affected versions: since RNS 1.1.0 (2026-01-04), and through at least the
> current pin.** Blackhole lists first shipped in 1.1.0; 1.0.4 has none. Every
> released wheel from 1.1.0 onward was checked for the three ingredients: the
> verbatim merge in `update_link_established`, the `source` filter in
> `persist_blackhole`, and the rewrite of `source` only in `reload_blackhole`.
> All are present unchanged, including in RNS 1.6.2 (2026-12-02), where the
> verifier still reproduces both mechanisms. The publisher reproduction was also run against
> a clean RNS 1.1.0 install, with the same outcome. Through RNS 1.4.2,
> `validate_announce` has no `signal_blackholed` parameter and simply returns
> `False` (§4.5 step 5).
>
> **Guidance.** The fix belongs at merge time, the only point where an
> entry's origin is still known. An implementation merging a fetched list
> SHOULD NOT accept an entry as its own. It should either set `source` to the
> publisher's identity hash, as `reload_blackhole` already does, or drop any
> fetched entry whose `source` is its own transport identity and log it, since
> that indicates a hostile publisher or a loop. It SHOULD also ignore keys that
> are not 16 bytes. Merged entries are not checked for expiry, nor are their
> `until` / `reason` types checked; `jobs` removes expired ones within 60 s.

### 12.8 Source map for §12

| File | What |
|---|---|
| `RNS/Transport.py::_inbound` → `if packet.transport_id != None and` | DATA forwarding (HEADER_1↔HEADER_2 conversion for relay) |
| `RNS/Transport.py:2467-2477` → `link_entry = [ now,` | `link_table` entry shape (10 fields) |
| `RNS/Transport.py:2484-2486` → `reverse_entry = [` | `reverse_table` entry shape |
| `RNS/Transport.py:2713-2885` → `attached_interface = None` | ANNOUNCE rebroadcast queue and per-interface dispatch |
| `RNS/Transport.py:3008-3068` → `if packet.context == RNS.Packet.LRPROOF:` | LRPROOF forwarding via `link_table` |
| `RNS/Transport.py:3136-3145` → `if (RNS.Reticulum.transport_enabled() or from_local_client` | PROOF receipt forwarding via `reverse_table` |
| `RNS/Transport.py:5137-5143` → `IDX_PT_TIMESTAMP =` | `path_table` entry shape (IDX_PT_*) |
| `RNS/Transport.py:1178-1311` → `# Cull the path table` | stale-path / stale-tunnel eviction |
| `RNS/Transport.py:4117-4144` → `# interface has PR` | `discovery_path_requests` recursive search |
| `RNS/Interfaces/Interface.py:456-495` → `def process_announce_queue(self):` | per-interface `announce_queue` and `ANNOUNCE_CAP` enforcement |
| `RNS/Transport.py:4722-4740` → `def blackhole_identity(identity_hash, until=None, reason=None):` | local blackhole entries (§12.7.1) |
| `RNS/Transport.py:4842-4848` → `def blackhole_list_handler(` | `/list` response: the whole table (§12.7.2) |
| `RNS/Discovery.py:906-991` → `class BlackholeUpdater():` | blackhole-list subscriber (§12.7.3) |

---

## 13. Threading and concurrency model

The wire spec is silent on threading, but a clean-room client built single-threaded mostly works for opportunistic LXMF and starts breaking on Resource transfers and Link keepalives. This is consistently the #1 cause of "my client compiles and almost works but is flaky." Everything below is **implementation-private** — there's no wire requirement to use threads, only to satisfy the timing guarantees that upstream's threading provides. But the upstream Python implementation is highly concurrent; an alternative implementation that wants to interop has to provide the same guarantees, however it achieves them.

### 13.1 Long-running threads

Upstream RNS spawns the following persistent daemon threads at `Transport.start()`:

| Thread | Source | Cadence | Purpose |
|---|---|---|---|
| **`Transport.jobloop`** | `RNS/Transport.py:548, 879-882` → `threading.Thread(target=Transport.jobloop,` | every `job_interval = 0.250s` | Runs `Transport.jobs()` — the catch-all maintenance pass: link state checks, announce-queue drain, stale-path eviction, hashlist cleanup, reverse-table cleanup, tunnels housekeeping. |
| **`Transport.count_traffic_loop`** | `RNS/Transport.py:549, 766-872` → `threading.Thread(target=Transport.count_traffic_loop,` | every 1s | Snapshots per-interface RX/TX byte counters into rolling-window deques for bandwidth/airtime accounting. |
| **`Link.__watchdog_job`** | `RNS/Link.py:825-895` → `def __watchdog_job(self):` | per-link, RTT-driven | One per active Link. Drives keepalive emission (initiator side), STALE→CLOSED transitions, and link-establishment timeouts. Sleeps `min(WATCHDOG_MAX_SLEEP=5s, RTT-derived)` between iterations. |
| **`Resource.__watchdog_job`** | `RNS/Resource.py:577-683` → `def watchdog_job(self):` | per-resource | One per in-progress Resource. Detects retransmit timeouts, advertisement retries, and PRF-wait timeouts. |
| **`AnnounceHandler` callbacks** | `RNS/Transport.py:2908-2936` → `if execute_callback:` | per inbound announce | Each accepted announce fires its registered handler **on a fresh daemon thread** — the dispatcher does not serialize. Two announces from the same destination back-to-back run two handler threads concurrently. Since RNS 1.6 the threads are queued and started by the next `Transport.jobs` pass (up to 0.25 s later), outside the announce-handler lock. |
| **Per-interface RX threads** | `RNS/Interfaces/*Interface.py` | always | Each interface (TCP, KISS, RNode, AutoInterface) has its own blocking-read RX thread that calls `Transport.inbound(raw, self)` on each complete frame. |
| **`Transport.inbound_job`** | `RNS/Transport.py:2277-2290` → `def inbound_job():` | drains continuously | **New in RNS 1.5.0.** Dequeues preprocessed packets from the prioritized ingress queue and runs `Transport._inbound(packet)` — the packet-handling body that lived inline in `Transport.inbound` through 1.4.2. |
| **`process_announce_queue`** | `RNS/Interfaces/Interface.py:493` → `timer = threading.Timer(wait_time,` | one-shot timer per drain | Per-interface `announce_queue` drain uses `threading.Timer` to schedule the next emission at the airtime-cap-derived wait time. Not a long-running thread but a chain of one-shots. |
| **`Resource.__advertise_job`** | `RNS/Resource.py:541-564` → `def __advertise_job(self):` | per-resource | One-shot daemon thread that performs the resource hashmap construction (which can take seconds on a large body) so the calling thread doesn't block. |

A clean-room implementation with cooperative scheduling (e.g. asyncio, embedded RTOS task model) needs to provide equivalent behavior for each row. The key invariants — not the exact thread inventory — are what matter for interop:

- The watchdog must run independently of the calling code, or links go stale silently when the application is busy.
- Announce-handler callbacks must NOT block subsequent inbound packet dispatch. If your handler runs synchronously on the receive thread, a slow handler stalls every other inbound traffic.
- The job loop must run regardless of inbound traffic; otherwise `path_table` doesn't evict stale entries, `discovery_path_requests` doesn't time out, and the announce_table doesn't drain its queued retransmits.

#### 13.1.1 The prioritized ingress queue (RNS ≥ 1.5.0)

Through RNS 1.4.2, `Transport.inbound(raw, interface)` was one function: it
authenticated IFAC, unpacked the packet, ran `packet_filter`, and then handled
or forwarded it — all on the calling interface's RX thread. RNS 1.5.0 splits
that into a three-stage pipeline with a queue in the middle:

| Stage | Function | Runs on | Does |
|---|---|---|---|
| 1 | `Transport.inbound` (`RNS/Transport.py:1987-1995` → `def inbound(raw,`) | interface RX thread | Thin exception-trapping wrapper. Still the public entry point interfaces call. Since RNS 1.6 it also adds the frame to the interface's accepted or filtered byte counters, unless the caller passes `no_accounting=True`. Transport itself does that when it re-injects held or cached packets. |
| 2 | `Transport.preprocess_inbound` (`:2062-2275` → `def preprocess_inbound(raw,`) | interface RX thread | IFAC authentication, frame-size check against `interface.HW_MTU`, `Packet.unpack` (which since RNS 1.5.2 also rejects a zero-length data field — §2.2), hop limit, `packet_filter`, hop increment, the announce-specific bounds (§4.5), the announce signature and stamp check, path-request size, dedup and stamp checks (§7.2.1, §7.2.2), ingress limiting — then assigns a **traffic class** and enqueues. |
| 3 | `Transport._inbound` (`:2292-…` → `def _inbound(packet):`) | `Transport.inbound_job` thread | Everything else: local delivery, path_table / link_table / reverse_table forwarding, announce processing and rebroadcast. |

The queue between stages 2 and 3 is `InboundQueues` (`RNS/Transport.py:50-96` → `class InboundQueues:`)
— four separate FIFOs drained strictly highest-priority-first:

| Traffic class | Value | Queue length | Assigned to |
|---|---|---|---|
| `TC_DATA` | `0x00` | `INBOUND_DA_QUEUE_LENGTH = 1024` | Everything not classified below |
| `TC_ANNOUNCE` | `0x01` | `INBOUND_AN_QUEUE_LENGTH = 128` | `packet_type == ANNOUNCE` |
| `TC_PATH_REQUEST` | `0x02` | `INBOUND_PR_QUEUE_LENGTH = 128` | Packets addressed to the path-request destination (§7.1) |
| `TC_INGRESS_LIMITED` | `0x03` | `INBOUND_IL_QUEUE_LENGTH = 8` | Traffic from an interface currently over its ingress limit |

The defaults are at `RNS/Transport.py:186-189` → `INBOUND_DA_QUEUE_LENGTH     = 1024`, and each can be overridden from the Reticulum configuration (`:457-460` → `default_data_queue_length()`).

When a queue is full, the packet is dropped at enqueue time rather than
blocking the RX thread. `Transport.USE_INBOUND_QUEUE` (default `True`) selects
this path; the symmetric `USE_OUTBOUND_QUEUE` exists but is `False` and
`Transport.outbound_job` raises `NotImplementedError`, so egress is still
synchronous through `Transport._outbound`.

**None of this is on the wire.** A clean-room implementation is free to keep a
single-stage receive path. What it inherits from the split is the same
invariant the announce-handler row above states: slow handling of one packet
class must not stall another. The queue lengths are the upstream answer to
that, and they are also the upstream answer to a flood — a burst of announces
can fill `INBOUND_AN_QUEUE_LENGTH` and be dropped without ever touching the
1024-deep data queue.

### 13.2 Lock inventory

Upstream uses about 30 named locks. The shared-state ones a clean-room implementation must guard equivalently (or substitute single-threaded equivalent):

| Lock | Guards |
|---|---|
| `Transport.path_table_lock` | `Transport.path_table` reads and writes |
| `Transport.announce_table_lock` | `Transport.announce_table` reads and writes |
| `Transport.link_table_lock` | `Transport.link_table` (transit-relay link forwarding state) |
| `Transport.reverse_table_lock` | `Transport.reverse_table` (PROOF reverse-routing state) |
| `Transport.active_links_lock` | `Transport.active_links` list |
| `Transport.pending_links_lock` | `Transport.pending_links` list |
| `Transport.tunnels_lock` | `Transport.tunnels` |
| `Transport.destinations_map_lock` | `Transport.destinations_map` (local destinations registered for receive) |
| `Transport.announce_handler_lock` | `Transport.announce_handlers` list |
| `Transport.path_requests_lock` | `Transport.path_requests` rate-limiting cache |
| `Transport.discovery_pr_tags_lock` | `Transport.discovery_pr_tags` dedup |
| `Transport.jobs_lock` | held for the entire `jobs()` body — long-held, blocking |
| `Identity.known_destinations_lock` | `Identity.known_destinations` dict reads/writes |
| `Identity.ratchet_persist_lock` | ratchet persistence file I/O |
| `Link.watchdog_lock` | per-link gate; the watchdog `wait`s on this when the link is in the middle of a state change |
| `Link.receive_lock` | per-link inbound packet processing |
| `Resource.assembly_lock` | per-resource gate around assemble() |
| `Destination.ratchet_file_lock` | per-destination ratchet file I/O |

`Transport.jobs_lock` is the most aggressive — it's held for the **entire** `jobs()` execution (which can include I/O for path persistence, announce queue draining, etc.). This is what bounds how often `jobs()` can run; you can't pile up parallel jobs() invocations even if `job_interval` elapses while one is running.

### 13.3 Callback-thread guarantees (and lack thereof)

What upstream **guarantees** to application-level callbacks:

- **`Destination.set_packet_callback`** — fires once per inbound DATA, on the receive thread. **Synchronous.** A slow callback stalls subsequent inbound packet dispatch on the same interface.
- **`Link.set_link_established_callback`** — fires once when a link transitions PENDING → ACTIVE. On the receive thread.
- **`Link.set_link_closed_callback`** — fires once when a link transitions to CLOSED, regardless of cause (timeout, peer close, local teardown). On the watchdog thread or the receive thread depending on which path triggered the close.
- **`Link.set_packet_callback`** — fires once per inbound link DATA packet, **off** the receive thread. Through RNS 1.6.1 each packet got a fresh daemon thread, so callbacks could run concurrently and out of order. Since RNS 1.6.2 each link has one callback thread that drains a queue, so callbacks run **one at a time, in arrival order** (`RNS/Link.py:420` → `def __callback_loop(self):`). The queue holds `PACKET_MAX_PENDING = 2048` packets (`:149` → `PACKET_MAX_PENDING  = 2048`). When a slow callback lets it fill, each new packet pushes out the **oldest** queued one, counted in `link.inbound_dropped` (`:1078-1080` → `self.inbound_dropped += 1`). Under `PROVE_ALL` the dropped packet was proved when it was queued, so its sender sees it as delivered. Verified by `tools/verify_link_packet_callback.py`.
- **`PacketReceipt.set_delivery_callback`** — fires once when a PROOF arrives matching this receipt. On the receive thread.
- **`AnnounceHandler.received_announce`** — fires once per accepted announce, **on a fresh daemon thread**. This is the only callback that's NOT on the receive thread (`RNS/Transport.py:2908-2936` → `if execute_callback:`). Since RNS 1.6 the thread is started from `Transport.jobs`, not from the dispatcher (`:1471-1473` → `# Launch deferred callbacks`).
- **`Resource.callback`** — fires once on resource conclude, on the assembly thread.

Implications for a clean-room implementation:

1. **Don't block on the receive thread.** A `set_packet_callback` that does I/O or PoW work blocks every other inbound packet on the same interface until it returns. The standard pattern is: copy the data out, hand it to a worker queue, return immediately.
2. **Announce handlers race.** Two callbacks for the same destination can run concurrently; if your handler mutates shared state (a contacts list, a UI), use a lock or single-thread the writes.
3. **Link-closed can fire from two paths.** Watchdog timeout or peer LINKCLOSE both call `link_closed_callback`. Make the callback idempotent.

### 13.4 Implementation-private constants

These are not on the wire but affect timing-sensitive interop. A client that uses radically different values may diverge from upstream's behavior in subtle ways:

| Constant | Default | Notes |
|---|---|---|
| `Transport.job_interval` | `0.250s` | Quarter-second cadence of `jobs()`. |
| `Transport.links_check_interval` | `1.0s` | Throttles inside `jobs()`; links are scanned at most every 1s. |
| `Transport.tables_cull_interval` | `5.0s` | Throttles path/reverse/link table eviction inside `jobs()`. |
| `Transport.hashlist_maxsize` | `1000000` | Packet-hash dedup filter, kept as two generations. When the live one passes `hashlist_maxsize // 2` entries, `jobs()` makes it the previous generation and starts an empty one; a hash counts as seen if it is in either (`RNS/Transport.py:1033-1035` → `Transport.packet_hashlist.swap()`). Since RNS 1.6 it is the bucketed `RNS.Storage.PacketHashlist`, persisted as `packet_hashlist.raw`. |
| `Link.WATCHDOG_MAX_SLEEP` | `5s` | Cap on link watchdog sleep regardless of RTT. |
| `Resource.WATCHDOG_MAX_SLEEP` | `1s` | Resource watchdog cadence cap. |
| `Resource.PROCESSING_GRACE` | `1.0s` | Added to the timeout before each advertisement retry (§10.4). |
| `Resource.SENDER_GRACE_TIME` | `10.0s` | Added to the sender's idle timeout and to its wait for the final proof (§10.10.1). |

A client running on a constrained device (less RAM, slower CPU) can scale all of these up — at the cost of slower path-table responsiveness and slightly later timeout decisions. Don't scale them down unless you've actually measured your platform; below ~100 ms `job_interval` upstream Python burns measurable CPU just on the bookkeeping passes.

### 13.5 Source map

| File | What |
|---|---|
| `RNS/Transport.py:548-549` → `threading.Thread(target=Transport.jobloop,` | top-level thread spawn at startup |
| `RNS/Transport.py:291-308` → `announce_table_lock =` | the lock inventory (Transport-side) |
| `RNS/Transport.py:335, 337, 348` → `job_interval = 0.250` | `job_interval`, `links_check_interval`, `tables_last_culled` |
| `RNS/Transport.py:879-882` → `def jobloop():` | `jobloop` — the periodic driver |
| `RNS/Transport.py:660+` | `jobs()` body (held under `jobs_lock`) |
| `RNS/Transport.py:2908-2936` → `if execute_callback:` | announce-handler dispatch (fresh thread per callback) |
| `RNS/Link.py:825-894` → `def __watchdog_job(self):` | per-link `__watchdog_job` |
| `RNS/Resource.py:577-683` → `def watchdog_job(self):` | per-resource `__watchdog_job` |
| `RNS/Resource.py:533-554` → `def ensure_link(self):` | one-shot `__advertise_job` |
| `RNS/Interfaces/*Interface.py` | per-interface RX thread |

---

## 14. Failure modes — symptom → root cause

§9 lists gotchas keyed by *cause* ("here's a thing that's true"). This section is the inverse index, keyed by *symptom* — what you're observing, and where to look. Each entry names the symptom, points at the section that explains why, and (where useful) names a `tools/verify_*.py` script that locks in the fix.

### Identity / announce

| Symptom | Likely cause | Fix / verifier |
|---|---|---|
| Generated identity files don't load on upstream `rnsd` | §1.3 — on-disk byte order is `X25519_priv \|\| Ed25519_priv` (NOT the opposite as some old docs claim) | `tools/verify_destination_hash.py` round-trips `to_file`/`from_file` |
| Sideband shows you as "Anonymous" or random hex instead of your display name | §9.3 — display name was msgpack-encoded as `str` instead of `bytes`. Upstream's `dn.decode("utf-8")` raises silently | `tools/verify_msgpack_quirk.py` |
| Announces validate locally but upstream peers reject as "Destination mismatch" | §1.2 — `name_hash` recipe wrong; the `identity=None` branch of `expand_name` does NOT include the identity hex in the hash input | `tools/verify_destination_hash.py` |
| Upstream announces with ratchets get rejected by my validator | §4.5 step 1 — body parser didn't branch on `context_flag` bit; ratchet-bearing announces shift `signature` 32 bytes deeper | §4.5 step 1 |
| First contact with a peer works, but the path table never refreshes from other sources after that peer's announce arrives | §4.1 / §15.3 — the peer emits random bytes (or a far-future clock) in `random_hash[5:10]` instead of a big-endian uint40 of unix seconds. Receivers read it as a far-future timebase and keep that path against fresher announces | §15.3 |
| Periodic re-announce works locally but peers can't reach me after a few minutes | §7.5 / §9.7 — re-announce loop isn't running, or path requests for your destination go unanswered. Since RNS 1.6, paths no traffic has used are evicted after 12 min on a leaf and 1.75 h on a transport node, well before the TTL (§12.4.2) | §9.7 |
| Announces propagate fine but my client populates its contact list with itself | §9.5 / §4.5 step 8 — self-announce echo. Filter `dest_hash == our_dest_hash` before ingesting any inbound announce | §4.5 step 8 |

### Token crypto / opportunistic LXMF

| Symptom | Likely cause | Fix / verifier |
|---|---|---|
| Decrypted plaintext is correct but has 16 garbage bytes appended | §9.2 — manual PKCS#7 padding on top of platform's automatic padding (Web Crypto / JCA `AES/CBC/PKCS5Padding`) | §9.2 |
| HMAC validates but AES decrypt produces gibberish | §3.2 — HKDF salt is wrong. Salt MUST be the recipient's 16-byte `identity_hash`, not the destination hash, not the ratchet pub | `tools/verify_token_crypto.py` |
| Decrypt works for the first message after announce but fails for subsequent ones | §3.3 / §7.4 — recipient rotated their ratchet, you're still using the cached `ratchet_pub`. Re-fetch the latest announce or use the long-term encryption key as fallback | §3.3 |
| Tampered packets are accepted as valid | §3.3 — verifying HMAC AFTER AES decrypt (or not at all). Encrypt-then-MAC: verify HMAC FIRST | `tools/verify_token_crypto.py` |
| LXMF decrypts cleanly but signature validation fails | §5.6 — try both raw `packed_payload` AND a stripped-and-re-encoded form (with the optional 5th `stamp` element removed) | §5.6 |
| `source_hash` lookup returns nothing even though I just received an announce from that peer | §9.1 / §5.4 — `source_hash` is the SENDER's destination hash (`SHA256(name_hash \|\| identity_hash)[:16]`), NOT the raw 16-byte identity hash | §9.1 |

### Link establishment / proof receipts

| Symptom | Likely cause | Fix / verifier |
|---|---|---|
| LINKREQUEST goes out but no LRPROOF arrives | §6.1 — body length wrong. 64 (no signalling) or 67 (with §6.6 signalling); anything else is rejected | `tools/verify_link_handshake.py` |
| LRPROOF arrives but signature validation fails | §6.2 — body order wrong. Actual upstream is `signature \|\| responder_X25519_pub \|\| signalling`; the `link_id` is in the packet header, not the body | `tools/verify_link_handshake.py` |
| Link handshake fails specifically when MTU signalling is present on one side but not the other | §6.6.5 — signalling bytes (when present) are part of the LRPROOF `signed_data`. A mismatch means signed_data differs and signature fails | §6.6.5 |
| Link establishes but tears down within 5 minutes of inactivity | §6.7 — KEEPALIVE not implemented. Initiator sends `0xFF` ping every `keepalive` seconds; responder replies with `0xFE` pong | §6.7.1 |
| Sender sees DATA bursts repeatedly retransmitted, link dies | §6.5 — receiver isn't emitting the mandatory PROOF receipt for each CTX_NONE Link DATA packet | `tools/verify_proof_packet.py` |
| Some peers work, others reject every PROOF I send | §6.5.2 — wrong proof body length. Upstream default emits 64-byte implicit proofs (`signature` only) but your peer expects 96-byte explicit (`packet_hash \|\| signature`). Validator dispatches on length | `tools/verify_proof_packet.py` |
| Initiator and responder complete LRPROOF but every Resource ADV / link DATA the initiator sends is silently dropped at the responder | §6.4.2 — initiator never emitted LRRTT after LRPROOF. Responder stays in `HANDSHAKE`, `link_established` callback never fires, LXMF's `set_resource_strategy(ACCEPT_APP)` never installs, and `Link.receive` hits the silent `ACCEPT_NONE` branch on every RESOURCE_ADV | §6.4.2 |
| Single-hop link works, but the same flow over a multi-hop link silently drops every link DATA / Resource part at the destination | §6.4.3 — link-addressed packets emitted as `HEADER_2` with `transport_id` set to the next-hop relay. link_table forwarding doesn't strip `transport_id`, so the destination's `packet_filter` rejects it as "for another transport instance" (LOG_EXTREME). Use `HEADER_1` and `transport_id=None` regardless of hop count | §6.4.3 |

### Resource transfers (large bodies)

| Symptom | Likely cause | Fix / verifier |
|---|---|---|
| Resource advertisement arrives, but my receiver never asks for parts | §10.5 — RESOURCE_REQ shape: `exhausted_flag(1) [\|\| last_map_hash(4)] \|\| resource_hash(32) \|\| requested_map_hashes(N×4)` | §10.5 |
| Resource transfers but assemble fails with hash mismatch | §10.12 — encryption is applied to the WHOLE concatenated body BEFORE part splitting. Accumulate all parts, then run `link.decrypt()` once | §10.12 |
| Large transfer dies partway on slow links, always after about the same elapsed time | §10.10.1 — the sender or receiver has a fixed deadline for the whole transfer. Time out on inactivity only | `tools/verify_resource_timing.py` |
| Transfer on a slow link sends many parts twice | §10.10.1 — the receiver's re-request timeout is a multiple of link RTT instead of following the measured data rate | `tools/verify_resource_timing.py` |
| Transfer restarts from zero every few seconds | §10.4 — the receiver restarts on a repeated advertisement instead of ignoring it | `tools/verify_resource_timing.py` |
| Large response fails with a request timeout while still arriving | §11.5 — no `RECEIVING` state; the request timeout must stop once the response Resource is accepted | `tools/verify_resource_timing.py` |
| Link closes as soon as a Resource is advertised | §10.9 — the advertisement does not unpack (missing key, bad msgpack, oversize `t`); upstream tears the link down | `tools/verify_resource_timing.py` |
| Resource hash collisions during construction | §10.2 step 9 — collision-guard must regenerate `random_hash` and recompute the hashmap when any 4-byte map_hash collides within `COLLISION_GUARD_SIZE` window | §10.2 step 9 |
| `ADV` for >1MiB body never resolves | §10.11 — multi-segment cutover at `MAX_EFFICIENT_SIZE = 1 MiB - 1`. Each segment is a separate Resource; sender only sends segment N+1's ADV after PRF for segment N | §10.11 |

### Path discovery

| Symptom | Likely cause | Fix / verifier |
|---|---|---|
| Path? requests sent but no announce response | §7.2.1 — since RNS 1.6.0 only 32-, 48- and 64-byte bodies are accepted. Send `target_dest_hash(16) \|\| transport_id(16) \|\| tag(16)`, ideally plus the 16-byte stamp extension (§7.1) | `tools/verify_path_request.py` |
| Path? requests accepted by responder but I get no announce back | §7.2.6 — leaf clients only respond when `target_hash == our_destination_hash`. Don't respond for destinations you don't OWN | §7.2.6 |
| Spurious double-announces in response to one path request | §7.2.2 — `discovery_pr_tags` dedup table missing on responder. Without it, every retransmitted path? produces another announce | §7.2.2 |
| Sending opportunistic LXMF triggers a path? on every send, never converges | §7.1 — path? is gated by `not has_path() AND method == OPPORTUNISTIC`. If your `has_path()` always returns False, you're storming the network | §7.1 |

### Transport / framing

| Symptom | Likely cause | Fix / verifier |
|---|---|---|
| LoRa packets > 254 bytes drop entirely on RNode | §8.3 — RNode air-frame split protocol not implemented. Random seq nibble + FLAG_SPLIT bit; both halves share the same header byte | `tools/verify_rnode_split.py` |
| RNode receives correctly but TX is silent | §8.4.2 — KISS configuration handshake incomplete. CMD_RADIO_STATE = 0x01 must be the LAST step | §8.4.2 |
| Received RSSI/SNR values are garbage | §8.4.5 — wrong sidecar decode. `RSSI = byte - 157`, `SNR = signed Q6.2 / 4`. Sidecar frames precede each `CMD_DATA` frame | §8.4.5 |
| Multi-hop packets arrive but local-destination packets don't | §2.3 — originator HEADER_1→HEADER_2 conversion not applied for hops > 1. Originators must do this conversion themselves when path table reports `hops > 1` | `tools/verify_packet_header.py` |
| Sending to multi-hop peers fails silently after path table populated | §7.6 — `TCPServerInterface.OUT` is True by default in practice (constructor's `False` is overridden at runtime). Don't waste time chasing a stuck OUT flag | §7.6 |

### LXMF specifics

| Symptom | Likely cause | Fix / verifier |
|---|---|---|
| Peers accept my announce and I can message them, but their messages never arrive, however short; I only see LINKREQUESTs | §7.3.5 — the sender chose `DIRECT`, which is LXMF's default, or chose it because you announced no ratchet. Announce a ratchet, and answer inbound links | `tools/verify_delivery_method_default.py` |
| Messages from clockless devices appear at January 1, 1970 | §9.6 — substitute. Treat any timestamp before `1577836800` (2020-01-01) as "no clock"; substitute local receive time | §9.6 |
| Modern Sideband marks my messages as spam / drops them | §5.7 — recipient requires a stamp (announced via `stamp_cost` in app_data) and your client doesn't compute one. PoW is SHA-256 over `message_id` (no expansion since LXMF 1.3.2; the legacy 3000-round HKDF form is still accepted), target_cost leading zero bits | §5.7 |
| Display name disappears after a re-announce | §9.4 — wrong name-priority order. Use `extracted ?? existing ?? known_label ?? ""`, NOT `extracted ?? known_label ?? existing ?? ""` | §9.4 |
| Propagation node accepts messages but my client never retrieves them | §5.8.3 — `/get` request needs the link to be `identify()`-d first; otherwise it returns `ERROR_NO_IDENTITY` | `flows/receive-propagated-lxmf.md` |
| Custom propagation node implementation rejects all client `/offer` requests | §5.8.5 — element [5] of the propagation announce app_data is a 3-element list `[stamp_cost, stamp_cost_flexibility, peering_cost]`, NOT a single integer (and since LXMF 1.3 element [7] carries the fractional values; a parser demanding exactly 7 elements rejects every LXMF 1.3 node) | §5.8.5 |

### Concurrency

| Symptom | Likely cause | Fix |
|---|---|---|
| Links go stale even though my application is actively using them | §13.1 — your watchdog runs on the same thread as your application. Move it to a daemon thread | §13.1 |
| Slow announce handler stalls subsequent inbound packets | §13.3 — packet callback runs synchronously on the receive thread. Queue and return; don't do I/O or PoW on the receive thread | §13.3 |
| `link_closed_callback` fires twice for one link | §13.3 — callback fired from both watchdog timeout AND inbound LINKCLOSE paths. Make idempotent | §13.3 |
| Two announces from the same destination produce duplicate UI rows | §13.3 — handler callbacks race on fresh threads. Lock or single-thread the writes to your contacts list | §13.3 |

### When all else fails

§9.9 — add a single one-line `rx <size>B H<1\|2> <PT> dest=<hex> ctx=0x<hex> hops=<n>` log at the top of your `Transport.inbound` equivalent. The number of debugging hours this saves is hard to overstate. Symmetric `tx` logging on outbound is similarly cheap.

---

## 15. Time and clock requirements

Reticulum has time-sensitive behaviour scattered across many sections. This is the consolidated reference for what kind of clock you need where, what tolerance the protocol gives you, and what fails on a no-RTC device (Faketec, RAK4631 stock, Heltec_T114, generic nRF52 LoRa boards).

### 15.1 Three clock kinds

| Kind | What it tells you | Typical embedded availability |
|---|---|---|
| **Absolute wall time** | Current Unix-seconds (e.g. `1714780800`) | Only with NTP sync, GPS, or hand-set clock |
| **Boot-relative monotonic seconds** | Seconds since the device booted | Always, via `millis()` / `time.monotonic()` |
| **High-resolution monotonic** | Sub-second timing for RTT and watchdog | Always, but precision varies |

Most upstream Python code assumes wall time is available because it runs on hosts with NTP. Embedded clean-room implementations need to be careful about which kind each call site needs.

**Monotonic is not enough on a device that sleeps: the clock must also count the time spent asleep.** Many monotonic clocks stop while the CPU is suspended, including Linux `CLOCK_MONOTONIC`, which is what `time.monotonic()` reads there, and Android's `SystemClock.uptimeMillis()`. Use one that keeps counting, such as `CLOCK_BOOTTIME` or `SystemClock.elapsedRealtime()`. Upstream's link and resource timers compare `time.time()` values (`RNS/Link.py:858-866` → `if now >= last_inbound + self.stale_time:`), so they do count suspended time.

The right clock only gives the right answer when something asks. A timer cannot fire during suspend, so after waking, compare elapsed time before relying on cached state. In particular, check `last_inbound + stale_time` before sending on an existing link instead of trusting a status that the watchdog has not had a chance to update. Slow links are the most exposed: `stale_time` is 720 s at the maximum keepalive (§6.7), and a transfer can run for minutes with the screen off.

### 15.2 Required: monotonic seconds (every implementation)

These break a single-clock implementation if missing. All can be satisfied by **boot-relative seconds** — they only need order, not absolute value.

| Use | Section | What fails without it |
|---|---|---|
| Link RTT measurement | §6.7.1 | `keepalive` interval can't adapt; defaults to `KEEPALIVE_MAX = 360s` worst case |
| Link watchdog (last_inbound, last_outbound, last_keepalive timestamps) | §6.7 | Link can't detect staleness; lingers forever or tears down spuriously |
| Resource transfer watchdog (last_activity, advertisement retry timing) | §10 | Resource transfers stall without retry, and a dead one is never cancelled (§10.10.1). Also happens when the clock or the timer stops during suspend (§15.1) |
| `Transport.path_requests` rate-limit (`PATH_REQUEST_MI = 20s` minimum interval) | §7.1 | Path? storms — repeats faster than rate limit allows |
| `Transport.tables_last_culled` periodic eviction trigger | §13.4 | Path/reverse/link tables grow without bound |
| `Transport.discovery_pr_tags` rotation (`PATH_REQUEST_GATE_TIMEOUT = 45s`) | §7.2.2 | Path-request dedup table never evicts old entries |
| `Interface.ic_burst_freq` rolling deque for ingress rate limiting | §4.5 step 8 | Per-interface ingress limiter can't compute Hz |

### 15.3 Recommended: monotonic-with-no-skew across announces (timestamp encoding)

The §4.1 `random_hash` carries a 5-byte big-endian uint40 timestamp:

```python
random_hash = get_random_hash()[:5] + int(time.time()).to_bytes(5, "big")
```

Transit relays read `random_hash[5:10]` as a unix-seconds value and use it for path-table replay-ordering decisions (§4.5 step 6.3). Two requirements:

1. **Monotonic across announces from the same destination.** A new announce should have a higher timestamp than older ones from the same destination, or relays will reject it as "older than what we have cached" in the equal-or-greater-hop branch.
2. **Comparable to other peers' timestamps.** If all your announces always look like "year 1970" (boot-relative seconds presented as unix), you'll consistently lose path-replay comparisons against peers with real wall time. That's actually fine — your announces just won't replace cached entries from real-time peers — but the inverse case is a real failure: random `random_hash[5:10]` bytes read as a uint40 have a median around the year 19,000, so the announce looks "far future" and freezes the path table against fresher announces until the path expires.

**Do not apply a freshness window on receive.** Since RNS 1.6 upstream takes the timestamp at the start of `Destination._announce`, *before* it waits for the destination stamp (§4.7) (`RNS/Destination.py:349-350` → `random_hash = RNS.Identity.get_random_hash()[0:5]+announce_timebase.to_bytes(5, "big")`, then `:367` → `if not self._await_stamp():`). On a destination's first announce, the proof-of-work to `DESTINATION_VALUE = 25.0` (§4.7) can take minutes, so a perfectly valid announce can arrive carrying a timestamp that old. Upstream uses the value only to *order* announces (§4.5 step 6.3), never to reject stale ones. A receiver that drops announces whose timestamp is more than a few seconds or minutes behind its own clock will drop fresh destinations' first announces. `tools/verify_announce_roundtrip.py` brackets the build time rather than comparing against "now" for this reason.

**No-RTC strategy:** emit boot-relative seconds. You'll always look stale to wall-time peers (their announces win in path-replace decisions, which is correct because their data is fresher), and you'll get monotonic-from-boot ordering between your own announces (correct).

**Wrong strategy:** emit fully-random bytes. Your announce looks "latest" to every relay, which then refuses fresher paths to you.

### 15.4 Recommended: wall time (LXMF-level)

These use absolute Unix-seconds. A device without wall time can substitute, with caveats:

| Use | Section | Substitution if no wall time |
|---|---|---|
| LXMF body `timestamp` (`payload[0]`) | §5.3 | Use boot-relative seconds. Recipients per §9.6 should treat any timestamp before `1577836800` (2020-01-01) as "no clock" and substitute their local receive time. |
| Outgoing message `LXMessage.timestamp` for sender-side ordering | §5.3 | Same as above. |
| Stamp ticket expiry (`fields[FIELD_TICKET][0]`) | §5.7.3 | **You can't substitute here.** Tickets you issue with boot-relative seconds will appear to have already-expired-or-already-distant-future expiries to recipients. If your device has no wall time, don't issue tickets — fall back to PoW stamps (§5.7.2). |
| Propagation node `timebase` field in `/offer` requests | §5.8.5 | Same as random_hash strategy: boot-relative is fine; you'll appear "stale" but your peers' state stays consistent. |

### 15.5 Optional: high-resolution monotonic for diagnostics

These are nice-to-have; missing them just degrades observability:

- Per-packet RX timestamp for RTT decomposition.
- Airtime accounting (sub-second precision improves `ANNOUNCE_CAP` enforcement; integer seconds is fine).
- Resource transfer `establishment_rate` calculation.

Use whatever monotonic source your platform provides; even 1 ms resolution from `millis()` is plenty.

### 15.6 What fails on a no-RTC, no-NTP-sync device

A device that boots with no clock at all (`time.time()` returns a small integer, RTC chip absent or empty) and never syncs:

- ✅ **Sending and receiving opportunistic LXMF** works fine. The §9.6 receiver-side fix-up (substitute local receive time when timestamp < 2020) handles your "year 1970" timestamps cleanly.
- ✅ **Receiving propagated LXMF** works. The propagation node tags messages with its own timestamp; you don't need yours.
- ✅ **Establishing Links** works. RTT is measured locally and only used for relative cadences.
- ⚠️ **Periodic re-announces** work, but your `random_hash[5:10]` will always look stale to wall-time peers. Your announces propagate fine; they just don't win path-table replacement races against fresher peers (which is correct — they ARE fresher).
- ⚠️ **Path-table updates from your own announces** work the first time (no cached entry to compare against), but subsequent re-announces may not replace stale cache entries on transit relays. Practical effect: your destination is reachable but transit relays keep trying older paths longer than ideal.
- ❌ **Issuing LXMF tickets** doesn't work — the expiry timestamp in `FIELD_TICKET` is meaningless without wall time. Don't issue tickets; rely on PoW stamps.
- ❌ **Sending propagated LXMF with ticket-based stamp shortcuts** doesn't work for the same reason.

A single one-time clock sync (BLE config, web flasher, manual button-press at known time, GPS, `rnstatus` peer query) flips most of the ⚠️ items to ✅.

### 15.7 Source map

| Section | What relies on time |
|---|---|
| §4.1 | `random_hash[5:10]` emission timestamp |
| §4.5 step 6.3 | Path-table replacement using `random_blob` timestamps |
| §5.3 | LXMF body timestamp |
| §5.7.3 | LXMF ticket expiry |
| §5.8.5 | Propagation node timebase field |
| §6.7.1 | Link KEEPALIVE / RTT cadence |
| §7.1 | `Transport.path_requests` rate limit |
| §7.2 | `discovery_pr_tags` aging |
| §7.5 | Periodic re-announce cadence |
| §9.6 | Clockless sender LXMF timestamp fix-up |
| §10 | Resource watchdog timeouts |
| §13.4 | All `Transport.jobs` periodic intervals |

---

## 16. Bounded-state inventory (memory limits at a glance)

Embedded clean-room implementations need to know up front which data structures grow with traffic and which are bounded by protocol-level caps. This section is a single-table reference for every bounded structure across §1-§15.

### 16.1 Per-node state caps

| Structure | Cap | Where | Notes |
|---|---|---|---|
| `Transport.path_table` | (unbounded — count grows with mesh size) | §12.4 | Grows with the number of distinct destinations the node has heard about. Bounded by TTL eviction (§12.4.1): `AP_PATH_TIME` (1 day), `ROAMING_PATH_TIME` (6 h), `PATH_TIMEOUT` (1 week). Since RNS 1.6 never-used paths are also evicted after `unused_path_linger` (12 min on a leaf, 1.75 h on a transport node), and culled to a pool target of 512–1536 entries (§12.4.2). On a tiny LoRa mesh this is dozens of entries; on a global Reticulum mesh routed through a TCP backbone it can be thousands. |
| `path_table[dest][IDX_PT_RANDBLOBS]` (per-destination random_blob history) | `Transport.MAX_RANDOM_BLOBS = 64` (RNS 1.6.2) | §4.5 step 6.3, §12.3.2 | Sliding window. Caps memory growth from one destination's announce stream. |
| `Transport.announce_table` | (unbounded — populated only for in-flight announces awaiting rebroadcast) | §12.3 | Drains via `Transport.jobs` retransmit timer: at most `PATHFINDER_R + 1 = 2` emissions each, fewer if neighbours are heard rebroadcasting it. Effective cap: number of announces seen × time. |
| `Transport.discovery_pr_tags` | `Transport.max_pr_tags = 16000` | §7.2.2 | Path-request dedup table, two generations: rotated wholesale by `Transport.jobs` when full. |
| `Transport.pr_stamp_cache` | `Transport.pr_stamp_cache_max = 256` | §7.1 | RNS ≥ 1.6.0. Generated path-request stamps, keyed on `dest_hash \|\| tag`; oldest evicted first. |
| `Transport.path_requests` | (unbounded — one entry per recently-issued path? request) | §7.1 | Aged out at `Transport.PATH_REQUEST_GATE_TIMEOUT = 45s` (`120s` through RNS 1.4.2). |
| `Transport.discovery_path_requests` | (unbounded) | §7.2.3, §12.6.1 | Aged out at `max(PATH_REQUEST_TIMEOUT = 15s, medium_path_timeout())`. |
| `Transport.link_table` (transit-relay link state) | (unbounded) | §12.2.4, §12.5 | One per Link the relay is forwarding for; cleared on link teardown or stale aging. |
| `Transport.reverse_table` | (unbounded) | §12.5.3 | One entry per in-flight DATA→PROOF round-trip; popped on use, aged at `Transport.REVERSE_TIMEOUT = 180s` (`480s` through RNS 1.5.7). |
| `Transport.tunnels` | (unbounded) | §12.6.2 | One per tunnel-able interface; aged at `Transport.TUNNEL_TIMEOUT`. |
| `Transport.packet_hashlist` (dedup ring) | `Transport.hashlist_maxsize = 1,000,000` | §13.4 | Half is purged on next `Transport.jobs` after the cap is hit. |
| `Transport.active_links` | (unbounded — one per active Link the node owns or relays) | §6 | |
| `Transport.pending_links` | (unbounded — one per Link in PENDING/HANDSHAKE state) | §6.7 | Aged out at `Link.ESTABLISHMENT_TIMEOUT_PER_HOP × hops + KEEPALIVE`. |

### 16.2 Per-interface state caps

| Structure | Cap | Where |
|---|---|---|
| `Interface.held_announces` | `Interface.MAX_HELD_ANNOUNCES = 64` (`RNS/Interfaces/Interface.py:71` → `MAX_HELD_ANNOUNCES  = 64`; config `ic_max_held_announces`) | §4.5 step 8 |
| `Interface.announce_queue` | `Reticulum.MAX_QUEUED_ANNOUNCES = 4096` (`RNS/Reticulum.py:112` → `MAX_QUEUED_ANNOUNCES = 4096`) | §12.3.1 |
| `Interface.ia_freq_deque` (incoming announce rate) | `Interface.IA_FREQ_SAMPLES` rolling sliding window | §13.1 |
| `Interface.oa_freq_deque` (outgoing announce rate) | `Interface.OA_FREQ_SAMPLES` rolling sliding window | §13.1 |

### 16.3 Per-destination state caps

| Structure | Cap | Where |
|---|---|---|
| `Destination.ratchets` | `Destination.RATCHET_COUNT = 512` | §7.4 |
| `Destination.path_responses` | (per-tag, aged at `Destination.PR_TAG_WINDOW = 30s`) | §7.2.4 |
| `Destination.links` (responder-side active links) | (unbounded — one per established Link to this destination) | §6 |

### 16.4 Per-Link state caps

| Structure | Cap | Where |
|---|---|---|
| `Link.outgoing_resources` | (unbounded — one per in-flight outgoing Resource on this link) | §10 |
| `Link.incoming_resources` | (unbounded — one per in-flight incoming Resource on this link) | §10 |
| `Link.pending_requests` | (unbounded — one per outstanding REQUEST on this link) | §11.5 |

### 16.5 Per-Resource state caps

| Structure | Cap | Where |
|---|---|---|
| `Resource.window` | runtime: between `WINDOW_MIN = 2` and `window_max` | §10.10 |
| `Resource.window_max` | one of `WINDOW_MAX_VERY_SLOW = 4`, `WINDOW_MAX_SLOW = 10`, `WINDOW_MAX_FAST = 75` | §10.10 |
| `Resource.parts` | `Resource.total_parts = ceil(size / SDU)` | §10.2 step 7 |
| `Resource.hashmap` | 4 × `total_parts` bytes | §10.2 step 8 |
| `Resource.req_hashlist` | (unbounded per resource — one entry per RESOURCE_REQ packet seen) | §10.6 |

### 16.6 Identity/cryptography caches

| Structure | Cap | Where |
|---|---|---|
| `Identity.known_destinations` | (unbounded) | §4.5 step 6 — main growth vector. Persisted across restart; aged out via `Identity.clean_known_destinations` based on `Identity.RATCHET_EXPIRY = 30 days` for unused entries. |
| `Identity.known_ratchets` | (unbounded — one per `known_destinations` entry that has ever announced a ratchet) | §4.5 step 6, §7.4 |
| `Transport.blackholed_identities` | (operator-controlled; empty by default) — grows with every subscribed list (§12.7.3), with no cap | §4.5 step 5, §12.7 |
| `Identity.announce_valid_cache` / `announce_invalid_cache` | 384 entries each, oldest evicted first (RNS ≥ 1.6) | §4.5 step 5. Validation results keyed by packet hash (`RNS/Identity.py::Identity.__cache_valid_announce` → `while len(Identity.announce_valid_cache) > Identity.__valid_cache_max:`) |

### 16.7 LXMF-level caps

| Structure | Cap | Where |
|---|---|---|
| `LXMRouter.locally_delivered_transient_ids` | (operator-bounded) | §4.5 step 6 / §5.7 dedup |
| `LXMRouter.outbound_stamp_costs` | (per peer — grows with peer count) | §5.7.4 |
| `LXMRouter.available_tickets` | (per peer / direction) | §5.7.3 |
| `LXMRouter.propagation_entries` | (operator-bounded — propagation node only) | §5.8 |
| `LXMRouter.peers` | (operator-bounded — propagation node only) | §5.8 |

Since LXMF 1.3 the first three live in an SQLite store, `<storagepath>/lxmf/state.db` (`LXMF/LXMRouter.py:155` → `self.store = LXMFStore(self.storagepath+"/state.db")`), not in in-memory dicts. The legacy files are imported once, and the dicts remain only as a fallback if the store cannot be opened. Expiry is time-based and culled in bounded batches each maintenance tick: delivered and processed transient IDs after `6 × MESSAGE_EXPIRY` (180 days) (`:1131` → `cutoff = now-LXMRouter.MESSAGE_EXPIRY*6.0`), outbound stamp costs after `STAMP_COST_EXPIRY` (45 days), and tickets at their expiry (inbound ones after a grace period). None of this is visible on the wire.

### 16.8 Channel state caps

| Structure | Cap | Where |
|---|---|---|
| `Channel.window` | `Channel.WINDOW = 2` initial, growth like §10.10 | §6.8.4 |
| `Channel.message_factories` | (per-Link, application-defined) | §6.8.3 |
| `Channel.outbound_queue` / inbound | (unbounded — one entry per in-flight message) | §6.8.4 |

### 16.9 What this means for embedded targets

A typical nRF52 / RAK4631 / Heltec_T114 client carrying ~64KB of usable RAM should:

- Not run as a transport node (skips most of §16.1's largest structures: link_table, reverse_table, tunnels, large path_table). Leaf clients only populate `path_table` for destinations they personally need, dramatically smaller.
- Cap `Identity.known_destinations` at a sane size (e.g. 50-200 entries) and drop older ones when full. Upstream's unbounded growth is fine on a desktop; embedded clients need explicit eviction. Loss of an entry just means re-discovering via §7.1 path? on next outbound to that destination.
- Bound `Resource.hashmap` size — a 1 MiB resource has 1024 parts at SDU=1024, so a 4 KiB hashmap. Reject incoming Resources whose advertised `n` would exceed your memory budget; the receiver's `delivery_resource_advertised` callback can return False to reject (§5.8.3 / NomadNet pattern).
- Track cumulative received part bytes and abort the transfer on the part that would push the total past the advertised `t`. The `n` cap above bounds the hashmap; this bounds the part buffer it indexes into. Upstream does neither check at receive time (§10.4), so on an embedded target it is yours to add — and it is the one that keeps a peer from spending your whole heap before `assemble()` gets a chance to reject the result.
- If you also bound individual part size, take the bound from the link's negotiated `sdu`, **not** the fixed `Resource.SDU = 464` — see §10.2 step 6. A 64 KB device is exactly the one likely to be on a link whose peer negotiated a larger MTU, and the fixed constant silently rejects every part from it.
- Stick to `WINDOW_MAX_SLOW = 10` rather than `WINDOW_MAX_FAST = 75` for any Resource transfer to bound part-buffer memory.
- Avoid registering Channel message types with large `pack()` outputs.

For comparison: a desktop `rnsd` typically settles around 50-200 MB of memory in steady state on a moderately-busy mesh, dominated by `path_table` and `known_destinations` growth.

---

## 17. Implementation taxonomy: who needs which sections

Reticulum applications fall into three categories. **Most of this spec only matters if you're in category 3.** Categories 1 and 2 inherit upstream Python RNS's protocol implementation and pick up most of the wire-level correctness for free.

This section exists to save category-1/2 readers from over-engineering, and to flag for category-3 readers exactly which spec sections are theirs to implement vs. theirs to verify against.

### 17.1 The three categories

| Category | Description | Examples |
|---|---|---|
| **1: Upstream-RNS-based** | Python application that does `import RNS` and uses upstream's `Reticulum` / `Transport` / `Identity` / `Destination` / `Packet` / `Link` directly. Inherits all wire-level behavior from upstream. | Sideband (Mark Qvist's flagship), NomadNet, [`liamcottle/reticulum-meshchat`](https://github.com/liamcottle/reticulum-meshchat), `rncp`, `rnsh`, `rnstatus`, anything in `pip show rns` example code |
| **2: Wrappers / language bindings** | Non-Python application whose Reticulum protocol layer is a wrapper around upstream Python RNS — typically via FFI, subprocess, or a network bridge to a co-resident `rnsd`. Inherits wire correctness from the wrapped layer. | Future native iOS / Android / desktop apps that embed CPython, `rnsh` clients in shell scripts, anything that uses `rnsd`'s socket interface |
| **3: Clean-room implementations** | Application that re-implements the Reticulum protocol layer in another language without calling into upstream. Bears full responsibility for wire-level correctness. | reticulum-mobile-app (Kotlin), reticulum-lora-webclient (JavaScript), any from-scratch implementation in Rust / Go / Swift / etc. |

### 17.2 Section relevance by category

Three classes of section in this spec:

| Class | What it tells you | Cat 1 | Cat 2 | Cat 3 |
|---|---|---|---|---|
| **Wire format** (§1-§8, §10, §11) | What bytes appear on the wire and in what order | Reference only — you emit and parse correctly because upstream does | Reference only — your wrapper does the work | **You implement these.** Bug here → can't talk to anyone |
| **Implementation gotchas** (§9) | Things upstream does that surprise you when reading the manual | **Yes** — because the gotchas often manifest as application-layer behaviour you need to explain to users | **Yes** — same reason | **Yes** — and you need to reproduce the gotchas faithfully or peers reject your traffic |
| **Behavioural guidance** (§7, §12, §13, §14, §15, §16) | Threading, timing, transport-relay, memory caps, failure debug | Mostly informational — upstream handles it | Mostly informational | **Critical** — you implement everything here from scratch |
| **Test vectors / verifiers** (§18, `tools/`) | Round-trip-able byte sequences | Reference for understanding | Reference for understanding | **Required** — these are your regression suite |

### 17.3 Worked example: §2.3 originator HEADER_1→HEADER_2 conversion

A reader hitting §2.3 might wonder "do I need this?" Three different answers:

- **Cat 1 (e.g. Sideband):** No — `RNS.Transport._outbound` at lines 1342-1351 does the conversion automatically when you call `Packet.send()` to a destination with `path_table[dest][HOPS] > 1`. Your app just calls `LXMessage.send()` or `Packet.send()` and §2.3 happens invisibly. You can read §2.3 to understand WHY some captures show HEADER_2 with a transport_id, but you have no code to write.
- **Cat 2 (wrappers):** Same as Cat 1 — the wrapped Python RNS does the conversion. Your wrapper is just relaying API calls.
- **Cat 3 (clean-room):** **Yes, you implement §2.3 yourself.** Failure to do so means your packets aren't forwarded by transit relays — they're processed and dropped silently per `RNS/Transport.py::_inbound` → `if packet.transport_id != None and` (only HEADER_2 packets with `transport_id == relay.identity.hash` enter the forwarding branch). The symptom is "messages I send through a relay never arrive, but direct-link messages do." Sideband works in shared-instance and direct-TCP modes both because **upstream** does the conversion; a clean-room app working only via shared-instance is masking the missing §2.3.

### 17.4 Pragmatic implication

If you're a category-1 or category-2 developer reading this spec for **operational understanding** — debugging an interop issue, writing a deployment guide, explaining behaviour to users — read §1-§9 and §13-§16; skip the implementation depth.

If you're a category-3 developer building from scratch, you need everything. Verify each section as you go using `tools/verify_*.py`, and treat §14 (failure modes) as your fault-finding entry point when integration testing reveals a discrepancy.

If you're not sure which category you're in: `grep -r "import RNS" your_codebase` is a quick check. Any hit means cat 1 (or cat 2 if it's behind an FFI wall). No hits means cat 3.

### 17.5 Application protocols layered over Reticulum

Reticulum is a transport substrate; user-facing features are *application protocols* built on top. This spec documents **LXMF** (§5) in depth because its wire format is published nowhere else. Other application protocols carry their own authoritative specs and are **out of scope here** — but a clean-room author building a client for one still needs the RNS-layer sections below.

**Reticulum Relay Chat (RRC)** — a live, IRC-style chat protocol. Authoritative spec: <https://rrc.kc1awv.net/> (its CBOR envelope, message types, and state machines live there, not here). RRC is a category-3-style consumer of RNS: it defines its own wire format but relies entirely on Reticulum for transport. An RRC client built clean-room needs:

| RRC depends on | Sections in this spec |
|---|---|
| Hub destination (`rrc.hub` aspect) + client identity | §1.1, §1.2, §9.8 |
| Announce `app_data` on a non-LXMF aspect | §4.6 — why the LXMF parser must not be pointed at it; RRC's own `app_data` shape is in RRC's spec |
| Identity hash as the canonical sender id (RRC envelope key 4, "opaque, do not re-encode") | §1.1; §9.1 — the identity-hash-vs-destination-hash pitfall RRC's rule guards against |
| All traffic over a single Reticulum Link | §6.1–§6.4, §6.7 |
| Single-packet CBOR frames sized to the link MTU | §2.1–§2.2, §2.4, §6.6 (MTU is *negotiated* — see note below) |
| Ordered/reliable delivery, *if* RRC layers over Channel | §6.5, §6.8 |

RRC does **not** use opportunistic packets, Resource transfer (§10), REQUEST/RESPONSE (§11), or LXMF (§5) — an RRC-only client can skip those entirely.

> Two things RRC's spec leaves implicit that this spec makes explicit: link MTU is **negotiated** (§6.6), not a fixed 500 bytes, so frames sized to the default can overflow a smaller link; and a bare Link does not itself guarantee ordered/reliable delivery — that comes from Channel (§6.8) or packet receipts (§6.5).

---

## 18. Test vectors

See [`test-vectors/`](test-vectors/). Currently populated:

- **`identities.json`** — Alice and Bob private-key inputs plus their derived `public_key`, `identity_hash`, and `lxmf.delivery` `destination_hash`. Verified by `tools/verify_destination_hash.py`; regenerated by `tools/regen_identities.py`. Covers §1.1 and §1.2.
- **`announces.json`** — two signed announces by Alice, without and with a ratchet. Since RNS 1.6 their `app_data` ends with the §4.7 stamp trailer; the stamps are pinned inputs so the bytes are reproducible. Regenerated by `tools/regen_announces.py`. Covers §2.1, §4.1–§4.3, §4.5, §4.7.
- **`lxmf.json`** — two opportunistic LXMF messages Alice → Bob: plaintext and Token ciphertext. Regenerated by `tools/regen_lxmf.py`; the format is verified by `tools/verify_lxmf_opportunistic.py`. Covers §3, §5.
- **`links.json`** — a full Link handshake Alice → Bob (LINKREQUEST, LRPROOF, derived session key) plus an LRRTT packet. Regenerated by `tools/regen_links.py`; verified by `tools/verify_link_handshake.py` and `tools/verify_link_lrrtt.py`. Covers §6.1–§6.4.

Every regenerator pins all randomness, so each file is byte-deterministic for a given upstream version.

An implementation that round-trips every test vector — both directions — should be wire-compatible with upstream Reticulum and LXMF for the covered operations.

---

## 19. Source map

Upstream Python sources, in rough order of frequency-of-reference:

| File | What lives here |
|---|---|
| `RNS/Identity.py` | Key generation, `to_file`/`from_file`, `validate_announce`, `recall` |
| `RNS/Destination.py` | `expand_name`, `name_hash`, destination hash construction |
| `RNS/Packet.py` | Header pack/unpack, packet types, contexts, `prove` |
| `RNS/Transport.py` | `outbound`, `inbound`, `request_path`, path table, HEADER_1↔2 |
| `RNS/Link.py` | Link establishment, LRPROOF, session-key derivation |
| `RNS/Stamps.py` | Proof-of-work stamps for announces, link requests, path requests, LXMF and discovery (RNS ≥ 1.6) |
| `RNS/Discovery.py` | Interface discovery announces: producer, receive checks, auto-connect policy (§4.8); `BlackholeUpdater`, the blackhole-list subscriber (§12.7) |
| `RNS/Cryptography/Token.py` | The Fernet-style Token format |
| `RNS/vendor/umsgpack.py` | The bundled msgpack with locked bin/str semantics |
| `RNS/Interfaces/TCPInterface.py` | TCPClient/TCPServer, including HDLC framing |
| `LXMF/LXMessage.py` | LXMF body pack/unpack, opportunistic vs link methods |
| `LXMF/LXMF.py` | `display_name_from_app_data`, `stamp_cost_from_app_data`, etc. |
| `LXMF/LXMRouter.py` | Delivery destination registration, announce-app-data assembly |

When upstream code changes such that this document drifts, please open a PR.
