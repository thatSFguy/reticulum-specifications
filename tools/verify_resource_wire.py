"""
Verifier for SPEC.md S10 Resource wire format (RNS 1.6.2).

Drives real upstream RNS.Resource transfers across a real upstream Link
pair (initiator Link + responder Link from Link.validate_request, sharing
one HKDF-derived key). RNS.Transport.outbound is stubbed: every outbound
packet is captured, re-parsed from its raw bytes, and fed to the other
side's Link.receive(). Every hash and every ciphertext is then recomputed
or decrypted independently here with hashlib / hmac / cryptography and a
hand-written msgpack reader; nothing is checked only by re-calling an
upstream helper.

  1. S10.4  RESOURCE_ADV body is a msgpack fixmap of exactly 11 str keys
            in the order t d n h r o i l q f m; h/o are bin8(32), r is
            bin8(4), q is nil when not a request/response, m is bin.
            The packet is a link-Token-encrypted DATA packet, context 0x02.
  2. S10.2 step 5 / S10.4  h = SHA256(plaintext || r) where plaintext is
            the UNCOMPRESSED caller data including the 3-byte-length
            metadata prefix -- not the compressed body, not the 4-byte
            wire prefix. o = h for a single-segment resource.
  3. S10.4  t = length of the single link Token over prefix(4)||body;
            d = uncompressed size (incl. metadata); n = ceil(t / sdu),
            sdu = link.mtu - HEADER_MAXSIZE - IFAC_MIN_SIZE = 464;
            flags e/c/x/s bits as specified.
  4. S10.6 / S10.12  each RESOURCE (0x01) packet body is the raw slice
            token[i*sdu:(i+1)*sdu] of ONE Token (not re-encrypted, no
            per-part Token header); the concatenation decrypts to
            prefix(4) || (bz2?)body; m[i] = SHA256(slice || r)[:4].
  5. S10.5  RESOURCE_REQ body = flag || [last_map_hash if 0xFF] || h ||
            requested map hashes; the first REQ asks for hashmap[0:WINDOW].
  6. S10.7  when n > HASHMAP_MAX_LEN (74), the ADV carries only the first
            74 map hashes, the receiver sends an exhausted (0xFF) REQ
            whose last_map_hash is m[73], and the RESOURCE_HMU body is
            h || msgpack([1, map_hashes[74:148]]).
  7. S10.8  RESOURCE_PRF is an UNENCRYPTED PROOF packet, context 0x05,
            body h || SHA256(plaintext || h) (plaintext incl. metadata).
  8. S10.9  RESOURCE_ICL (initiator cancel) and RESOURCE_RCL (reject)
            bodies are exactly h(32), link-encrypted. Also observed: a
            receiver that gets an ICL answers with an RCL.
  9. S10.4 / S10.11  split resource (> MAX_EFFICIENT_SIZE): segment 1's
            ADV has i=1, l=2, s=1, o=h, and d = the TOTAL size of all
            segments, while t/n/h cover segment 1 only.

Exit code 0 on PASS, non-zero on FAIL.
"""

from __future__ import annotations

import bz2
import hashlib
import hmac
import math
import os
import shutil
import sys
import tempfile
import threading
import time

import RNS
from RNS.Link import Link
from RNS.Resource import Resource, ResourceAdvertisement
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding as sym_padding

CTX_RESOURCE, CTX_ADV, CTX_REQ, CTX_HMU, CTX_PRF, CTX_ICL, CTX_RCL = range(1, 8)
LRPROOF, LRRTT = 0xFF, 0xFE
SDU = 500 - (2 + 1 + 16 * 2) - 1   # link.mtu - HEADER_MAXSIZE - IFAC_MIN_SIZE
HASHMAP_MAX_LEN = (431 - 134) // 4  # floor((Link.MDU - OVERHEAD)/MAPHASH_LEN)


def fail(msg: str) -> None:
    print(f"FAIL: {msg}")
    sys.exit(1)


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


# ---------------------------------------------------------------- crypto

def token_decrypt(key: bytes, token: bytes) -> bytes:
    """Independent link-Token decrypt (S3.1): key = signing(32)||enc(32),
    token = iv(16) || AES-256-CBC(PKCS7) || HMAC-SHA256(iv||ct)."""
    sig_key, enc_key = key[:32], key[32:]
    if not hmac.compare_digest(hmac.new(sig_key, token[:-32], hashlib.sha256).digest(), token[-32:]):
        raise ValueError("HMAC mismatch")
    d = Cipher(algorithms.AES(enc_key), modes.CBC(token[:16])).decryptor()
    padded = d.update(token[16:-32]) + d.finalize()
    u = sym_padding.PKCS7(128).unpadder()
    return u.update(padded) + u.finalize()


def token_len(plain_len: int) -> int:
    return 16 + 16 * (plain_len // 16 + 1) + 32


# ---------------------------------------------------------------- msgpack

class MP:
    """Minimal msgpack reader that also records the encoding of each item."""
    def __init__(self, b): self.b, self.i = b, 0

    def byte(self):
        v = self.b[self.i]; self.i += 1; return v

    def take(self, n):
        v = self.b[self.i:self.i + n]; self.i += n; return v

    def read(self):
        t = self.byte()
        if t <= 0x7F: return ("fixint", t)
        if 0x80 <= t <= 0x8F:
            pairs = []
            for _ in range(t & 0x0F):
                pairs.append((self.read(), self.read()))
            return ("fixmap", pairs)
        if 0x90 <= t <= 0x9F: return ("fixarray", [self.read() for _ in range(t & 0x0F)])
        if 0xA0 <= t <= 0xBF: return ("fixstr", self.take(t & 0x1F).decode())
        if t == 0xC0: return ("nil", None)
        if t == 0xC2: return ("bool", False)
        if t == 0xC3: return ("bool", True)
        if t == 0xC4: return ("bin8", self.take(self.byte()))
        if t == 0xC5: return ("bin16", self.take(int.from_bytes(self.take(2), "big")))
        if t == 0xCC: return ("uint8", self.byte())
        if t == 0xCD: return ("uint16", int.from_bytes(self.take(2), "big"))
        if t == 0xCE: return ("uint32", int.from_bytes(self.take(4), "big"))
        raise ValueError(f"unexpected msgpack type 0x{t:02x}")


def mp_parse(b: bytes):
    r = MP(b); v = r.read()
    if r.i != len(b): raise ValueError("trailing bytes after msgpack item")
    return v


# ---------------------------------------------------------------- harness

def init_minimal_rns():
    cfg_dir = tempfile.mkdtemp(prefix="rns-verify-resource-wire-")
    with open(os.path.join(cfg_dir, "config"), "w", encoding="utf-8") as f:
        f.write("[reticulum]\nenable_transport = No\nshare_instance = No\n")
    RNS.Reticulum(configdir=cfg_dir, loglevel=0)
    return cfg_dir


class Wire:
    """Stubbed RNS.Transport.outbound: queue every packet for the pump."""
    def __init__(self):
        self.lock = threading.Lock()
        self.queue = []

    def outbound(self, packet):
        with self.lock:
            self.queue.append(packet)
        return True

    def pop_all(self):
        with self.lock:
            q, self.queue = self.queue, []
        return q


WIRE = Wire()


def reparse(packet):
    p = RNS.Packet(None, packet.raw)
    if not p.unpack(): fail("captured packet does not re-parse")
    return p


_pair_n = 0


def link_pair():
    """A real initiator/responder Link pair, ACTIVE on both sides."""
    global _pair_n
    _pair_n += 1
    T = RNS.Transport
    bob_id = RNS.Identity()
    bob_in = RNS.Destination(bob_id, RNS.Destination.IN, RNS.Destination.SINGLE, "verify_resource_wire", str(_pair_n))
    bob_out = RNS.Destination(bob_id, RNS.Destination.OUT, RNS.Destination.SINGLE, "verify_resource_wire", str(_pair_n))
    WIRE.pop_all()
    saved = (T.ALWAYS_STAMP_LRS, T.LR_STAMPS_ENFORCED)
    T.ALWAYS_STAMP_LRS = False; T.LR_STAMPS_ENFORCED = False
    try:
        init = Link(destination=bob_out)
        deadline = time.time() + 10; lr = None
        while lr is None and time.time() < deadline:
            for p in WIRE.pop_all():
                if p.packet_type == RNS.Packet.LINKREQUEST: lr = p
            time.sleep(0.01)
        if lr is None: fail("S6 setup: no LINKREQUEST emitted")
        inbound = reparse(lr); inbound.destination = bob_in
        resp = Link.validate_request(bob_in, inbound.data, inbound)
        if resp is None: fail("S6 setup: validate_request refused the LINKREQUEST")
    finally:
        T.ALWAYS_STAMP_LRS, T.LR_STAMPS_ENFORCED = saved
    proof = [p for p in WIRE.pop_all() if p.context == LRPROOF]
    if not proof: fail("S6 setup: responder emitted no LRPROOF")
    init.validate_proof(reparse(proof[0]))
    rtt = [p for p in WIRE.pop_all() if p.context == LRRTT]
    if not rtt or init.status != Link.ACTIVE: fail("S6 setup: initiator did not activate")
    resp.receive(reparse(rtt[0]))
    if resp.status != Link.ACTIVE: fail("S6 setup: responder did not activate")
    if init.derived_key != resp.derived_key or len(init.derived_key) != 64:
        fail("S6 setup: link sides do not share a 64-byte derived key")
    if init.mtu != 500 or resp.mtu != 500:
        fail(f"setup: expected base MTU 500 on both sides, got {init.mtu}/{resp.mtu}")
    return init, resp


class Log:
    def __init__(self): self.pkts = []   # (direction, reparsed packet)


def pump(init, resp, done, log, drop=lambda d, p: False, timeout=20.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        batch = WIRE.pop_all()
        for pkt in batch:
            if pkt.destination is init:   d, target = "i>r", resp
            elif pkt.destination is resp: d, target = "r>i", init
            else: continue
            p = reparse(pkt)
            p.link = target          # as Transport.inbound does for link traffic
            log.pkts.append((d, p))
            if not drop(d, p): target.receive(p)
        if done():
            time.sleep(0.05)
            for pkt in WIRE.pop_all():   # trailing packets (e.g. RCL), record only
                d = "i>r" if pkt.destination is init else "r>i"
                log.pkts.append((d, reparse(pkt)))
            return
        if not batch: time.sleep(0.002)
    fail("transfer did not complete within the timeout")


def of(log, d, ctx):
    return [p for dd, p in log.pkts if dd == d and p.context == ctx]


def decode_adv(key, adv_pkt):
    """Return (dict, raw msgpack, key order, per-key encoding)."""
    if adv_pkt.packet_type != RNS.Packet.DATA: fail("S10.3 RESOURCE_ADV is not a DATA packet")
    body = token_decrypt(key, adv_pkt.data)
    kind, pairs = mp_parse(body)
    if kind != "fixmap": fail(f"S10.4 ADV body is {kind}, want a msgpack map")
    order = [k[1] for k, _ in pairs]
    enc = {k[1]: v[0] for k, v in pairs}
    vals = {k[1]: v[1] for k, v in pairs}
    if any(k[0] != "fixstr" for k, _ in pairs): fail("S10.4 ADV keys are not msgpack str")
    return vals, body, order, enc


# ---------------------------------------------------------------- checks

def transfer(payload, metadata, auto_compress):
    init, resp = link_pair()
    key = init.derived_key
    got = {}
    resp.set_resource_strategy(Link.ACCEPT_ALL)
    def concluded(r):   # upstream closes r.data after the callback returns
        got["out"] = r.data.read() if r.status == Resource.COMPLETE else None
        got["meta"] = r.metadata
        got["r"] = r
    resp.set_resource_concluded_callback(concluded)
    sent = {}
    res = Resource(payload, init, metadata=metadata, auto_compress=auto_compress,
                   callback=lambda r: sent.setdefault("r", r))
    log = Log()
    pump(init, resp, lambda: "r" in got and "r" in sent, log)
    if res.status != Resource.COMPLETE: fail(f"sender status {res.status}, want COMPLETE")
    rr = got["r"]
    if rr.status != Resource.COMPLETE: fail(f"receiver status {rr.status}, want COMPLETE")
    if got["out"] != payload: fail("receiver reassembled data differs from the input")
    if metadata is not None and got["meta"] != metadata: fail("receiver metadata differs from the input")
    return key, log




# Hand-encoded msgpack for metadata {"k": b"meta-value"}: fixmap(1),
# fixstr "k", bin8(10). Upstream packs it with its bundled umsgpack.
METADATA = {"k": b"meta-value"}
METADATA_PACKED = b"\x81\xa1k\xc4\x0a" + b"meta-value"
ADV_KEYS = ["t", "d", "n", "h", "r", "o", "i", "l", "q", "f", "m"]


def stream_from_parts(key, log, hashmap, r, t):
    """Place every received RESOURCE slice by its own map hash, rebuild the
    one encrypted stream, and check it against the hashmap."""
    parts = of(log, "i>r", CTX_RESOURCE)
    if not parts: fail("S10.6 no RESOURCE part packets on the wire")
    entries = [hashmap[i:i + 4] for i in range(0, len(hashmap), 4)]
    if len(set(entries)) != len(entries):
        fail("test setup: map hash collision inside one transfer")
    slot = {}
    for p in parts:
        if p.packet_type != RNS.Packet.DATA: fail("S10.3 RESOURCE part is not a DATA packet")
        if p.raw[2 + 16] != CTX_RESOURCE or p.raw[2 + 16 + 1:] != p.data:
            fail("S10.6 part body is not the raw bytes after the 19-byte HEADER_1 + context")
        mh = sha256(p.data + r)[:4]
        if mh not in entries:
            fail("S10.6 a part's SHA256(part || r)[:4] is not in the advertised hashmap")
        slot[entries.index(mh)] = p.data
    if sorted(slot) != list(range(len(entries))):
        fail(f"S10.6 parts received for {len(slot)} of {len(entries)} hashmap slots")
    for i, s in slot.items():
        want = SDU if i < len(entries) - 1 else t - SDU * (len(entries) - 1)
        if len(s) != want: fail(f"S10.2 part {i} is {len(s)} bytes, want {want} (sdu {SDU})")
    stream = b"".join(slot[i] for i in range(len(entries)))
    if len(stream) != t: fail(f"S10.4 concatenated parts are {len(stream)} bytes, t = {t}")
    try:
        token_decrypt(key, slot[0])
        fail("S10.6 a single part decrypted as a Token on its own -- parts should be bare slices")
    except ValueError:
        pass
    try:
        blob = token_decrypt(key, stream)
    except ValueError as e:
        fail(f"S10.12 concatenated parts are not ONE link Token: {e}")
    return blob, len(entries)


def check_transfer(key, log, payload, metadata, want_c, label):
    plaintext = (len(METADATA_PACKED).to_bytes(3, "big") + METADATA_PACKED + payload) if metadata else payload
    advs = of(log, "i>r", CTX_ADV)
    if not advs: fail("S10.4 no RESOURCE_ADV on the wire")
    adv, body, order, enc = decode_adv(key, advs[0])
    if body[0] != 0x8B or order != ADV_KEYS:
        fail(f"S10.4 ADV key order {order}, want {ADV_KEYS} in an 11-entry fixmap")
    for k, want in (("h", 32), ("r", 4), ("o", 32)):
        if enc[k] != "bin8" or len(adv[k]) != want:
            fail(f"S10.4 ADV {k} encoded {enc[k]} len {len(adv[k])}, want bin8 len {want}")
    if enc["q"] != "nil": fail(f"S10.4 ADV q encoded {enc['q']}, want nil")
    if enc["m"] not in ("bin8", "bin16"): fail(f"S10.4 ADV m encoded {enc['m']}, want bin")
    print(f"PASS S10.4 [{label}] ADV: link-encrypted DATA ctx 0x02, msgpack fixmap keys "
          f"{''.join(order)}; h/o bin8(32), r bin8(4), q nil, m {enc['m']}")

    h, r = adv["h"], adv["r"]
    if h != sha256(plaintext + r):
        fail("S10.2 step 5 h != SHA256(uncompressed plaintext incl. metadata prefix || r)")
    if adv["o"] != h: fail("S10.4 single-segment ADV o != h")
    if adv["i"] != 1 or adv["l"] != 1: fail(f"S10.4 single-segment i/l = {adv['i']}/{adv['l']}")
    wire_body = bz2.compress(plaintext) if want_c else plaintext
    if want_c and h == sha256(wire_body + r): fail("test setup: compressed == uncompressed")
    print(f"PASS S10.2 [{label}] h = SHA256(plaintext||r) over UNCOMPRESSED data"
          f"{' incl. 3-byte-length metadata prefix' if metadata else ''}; o = h")

    want_f = 0x01 | (want_c << 1) | ((metadata is not None) << 5)
    if adv["f"] != want_f: fail(f"S10.4 f = 0x{adv['f']:02x}, want 0x{want_f:02x}")
    if adv["d"] != len(plaintext): fail(f"S10.4 d = {adv['d']}, want {len(plaintext)}")
    if adv["t"] != token_len(4 + len(wire_body)):
        fail(f"S10.4 t = {adv['t']}, want Token length of prefix(4)||body = {token_len(4 + len(wire_body))}")
    if adv["n"] != math.ceil(adv["t"] / SDU): fail(f"S10.4 n = {adv['n']}, want ceil(t/{SDU})")
    print(f"PASS S10.4 [{label}] f=0x{want_f:02x}, d={adv['d']} (uncompressed), "
          f"t={adv['t']} (one Token over prefix(4)||{'bz2 ' if want_c else ''}body), n=ceil(t/464)={adv['n']}")

    # Full hashmap = ADV m + HMU segments
    hashmap = adv["m"]
    hmus = of(log, "i>r", CTX_HMU)
    if adv["n"] > HASHMAP_MAX_LEN:
        if len(adv["m"]) != HASHMAP_MAX_LEN * 4:
            fail(f"S10.4 ADV m carries {len(adv['m']) // 4} hashes, want HASHMAP_MAX_LEN {HASHMAP_MAX_LEN}")
        if not hmus: fail("S10.7 n > HASHMAP_MAX_LEN but no RESOURCE_HMU on the wire")
        hb = token_decrypt(key, hmus[0].data)
        if hb[:32] != h: fail("S10.7 HMU body does not start with h")
        kind, items = mp_parse(hb[32:])
        if kind != "fixarray" or len(items) != 2 or items[0] != ("fixint", 1) or items[1][0] not in ("bin8", "bin16"):
            fail(f"S10.7 HMU tail {kind} {items!r:.80}, want msgpack [1, bin]")
        seg1 = items[1][1]
        want_len = (min(2 * HASHMAP_MAX_LEN, adv["n"]) - HASHMAP_MAX_LEN) * 4
        if len(seg1) != want_len: fail(f"S10.7 HMU segment 1 carries {len(seg1)} bytes, want {want_len}")
        hashmap += seg1
        print(f"PASS S10.7 [{label}] ADV m = first {HASHMAP_MAX_LEN} map hashes; HMU body = "
              f"h || msgpack([1, {items[1][0]}({len(seg1)})])")
    elif len(adv["m"]) != adv["n"] * 4:
        fail(f"S10.4 ADV m is {len(adv['m'])} bytes for n={adv['n']}")

    blob, nparts = stream_from_parts(key, log, hashmap, r, adv["t"])
    rest = blob[4:]
    if (bz2.decompress(rest) if want_c else rest) != plaintext:
        fail("S10.12 decrypted stream is not prefix(4) || (bz2?)plaintext")
    print(f"PASS S10.6/S10.12 [{label}] {nparts} parts are bare slices of ONE link Token "
          f"(a lone slice fails HMAC); m[i] = SHA256(slice||r)[:4]; stream = prefix(4)||"
          f"{'bz2(' if want_c else ''}plaintext{')' if want_c else ''}")

    # REQ bodies
    reqs = [token_decrypt(key, p.data) for p in of(log, "r>i", CTX_REQ)]
    if not reqs: fail("S10.5 no RESOURCE_REQ on the wire")
    entries = [hashmap[i:i + 4] for i in range(0, len(hashmap), 4)]
    exhausted = []
    for rb in reqs:
        flag = rb[0]
        if flag == 0x00:   off = 1
        elif flag == 0xFF: off = 5; exhausted.append(rb)
        else: fail(f"S10.5 REQ flag 0x{flag:02x}, want 0x00 or 0xFF")
        if rb[off:off + 32] != h: fail("S10.5 REQ resource_hash field != h")
        tail = rb[off + 32:]
        if len(tail) % 4: fail("S10.5 REQ trailer is not a whole number of 4-byte map hashes")
        if any(tail[i:i + 4] not in entries for i in range(0, len(tail), 4)):
            fail("S10.5 REQ names a map hash not in the hashmap")
    first = reqs[0]
    want_first = b"\x00" + h + b"".join(entries[:min(Resource.WINDOW, adv["n"])])
    if first != want_first:
        fail("S10.5 first REQ != 0x00 || h || hashmap[0:WINDOW]")
    print(f"PASS S10.5 [{label}] {len(reqs)} REQs = flag || [last_map_hash] || h || map_hashes; "
          f"first = 0x00||h||m[0:{Resource.WINDOW}]")
    if adv["n"] > HASHMAP_MAX_LEN:
        if not exhausted: fail("S10.5/S10.7 no 0xFF (exhausted) REQ despite n > HASHMAP_MAX_LEN")
        if exhausted[0][1:5] != entries[HASHMAP_MAX_LEN - 1]:
            fail("S10.5 exhausted REQ last_map_hash != m[HASHMAP_MAX_LEN-1]")
        extra = (len(exhausted[0]) - 37) // 4
        print(f"PASS S10.5 [{label}] exhausted REQ = 0xFF || m[73] || h || {extra} bundled map hash(es)")

    # Proof
    prfs = of(log, "r>i", CTX_PRF)
    if not prfs: fail("S10.8 no RESOURCE_PRF on the wire")
    pp = prfs[0]
    if pp.packet_type != RNS.Packet.PROOF: fail("S10.3 RESOURCE_PRF is not a PROOF packet")
    if pp.data != h + sha256(plaintext + h):
        fail("S10.8 PRF body != h || SHA256(plaintext || h) (sent unencrypted)")
    print(f"PASS S10.8 [{label}] PRF: unencrypted PROOF ctx 0x05, body = h || SHA256(plaintext||h)")


def check_cancel():
    payload = hashlib.shake_256(b"cancel").digest(20000)
    # ICL: initiator cancels after the receiver accepted the ADV.
    init, resp = link_pair(); key = init.derived_key
    resp.set_resource_strategy(Link.ACCEPT_ALL)
    res = Resource(payload, init, auto_compress=False)
    log = Log()
    pump(init, resp, lambda: len(resp.incoming_resources) > 0, log,
         drop=lambda d, p: p.context == CTX_REQ)
    res.cancel()
    pump(init, resp, lambda: bool(of(log, "r>i", CTX_RCL)), log)
    icl = of(log, "i>r", CTX_ICL)
    if not icl: fail("S10.9 initiator cancel put no RESOURCE_ICL on the wire")
    if icl[0].packet_type != RNS.Packet.DATA or token_decrypt(key, icl[0].data) != res.hash:
        fail("S10.9 ICL body != h (link-encrypted DATA)")
    rcl = of(log, "r>i", CTX_RCL)
    if token_decrypt(key, rcl[0].data) != res.hash: fail("S10.9 RCL (after ICL) body != h")
    print("PASS S10.9 ICL: link-encrypted DATA ctx 0x06, body = h(32); "
          "receiver answers an ICL with an RCL (body h)")

    # RCL via reject at advertisement time.
    init, resp = link_pair(); key = init.derived_key
    resp.set_resource_strategy(Link.ACCEPT_APP)
    resp.set_resource_callback(lambda adv: False)
    res = Resource(payload, init, auto_compress=False)
    log = Log()
    pump(init, resp, lambda: res.status == Resource.REJECTED, log)
    rcl = of(log, "r>i", CTX_RCL)
    if not rcl or rcl[0].packet_type != RNS.Packet.DATA or token_decrypt(key, rcl[0].data) != res.hash:
        fail("S10.9 reject RCL body != h (link-encrypted DATA)")
    if of(log, "r>i", CTX_REQ): fail("S10.9 receiver requested parts of a rejected resource")
    print("PASS S10.9 RCL (reject): link-encrypted DATA ctx 0x07, body = h(32); initiator -> REJECTED")


def check_split():
    total = Resource.MAX_EFFICIENT_SIZE + 5000
    payload = hashlib.shake_256(b"split").digest(total)
    init, resp = link_pair(); key = init.derived_key
    res = Resource(payload, init, auto_compress=False)
    log = Log()
    pump(init, resp, lambda: bool(of(log, "i>r", CTX_ADV)), log, drop=lambda d, p: True)
    adv, body, order, enc = decode_adv(key, of(log, "i>r", CTX_ADV)[0])
    res.cancel()
    seg = payload[:Resource.MAX_EFFICIENT_SIZE]
    if (adv["i"], adv["l"]) != (1, 2): fail(f"S10.11 i/l = {adv['i']}/{adv['l']}, want 1/2")
    if adv["f"] != 0x01 | 0x04: fail(f"S10.4 split f = 0x{adv['f']:02x}, want 0x05 (e|s)")
    if adv["h"] != sha256(seg + adv["r"]): fail("S10.11 segment h != SHA256(segment_data || r)")
    if adv["o"] != adv["h"]: fail("S10.11 segment 1 o != its own h")
    if adv["t"] != token_len(4 + len(seg)): fail(f"S10.4 split t = {adv['t']}, want segment Token length")
    if adv["n"] != math.ceil(adv["t"] / SDU): fail("S10.4 split n != ceil(t/sdu)")
    if adv["d"] != total:
        fail(f"S10.4 split d = {adv['d']}: want the TOTAL size {total} across segments "
             f"(segment 1 alone is {len(seg)})")
    print(f"PASS S10.4/S10.11 split segment 1: i=1 l=2 f=0x05 o=h, h/t/n cover the segment, "
          f"but d={adv['d']} is the TOTAL size, not the segment's {len(seg)}")


def main():
    print(f"verify_resource_wire.py against RNS {RNS.__version__}")
    cfg_dir = init_minimal_rns()
    real_outbound = RNS.Transport.outbound
    RNS.Transport.outbound = staticmethod(WIRE.outbound)
    try:
        if Resource.MAPHASH_LEN != 4 or Resource.RANDOM_HASH_SIZE != 4 or \
           ResourceAdvertisement.HASHMAP_MAX_LEN != HASHMAP_MAX_LEN or RNS.Reticulum.MTU != 500:
            fail("constants differ from the S10.4 values this script assumes")
        if (RNS.Packet.RESOURCE, RNS.Packet.RESOURCE_ADV, RNS.Packet.RESOURCE_REQ, RNS.Packet.RESOURCE_HMU,
                RNS.Packet.RESOURCE_PRF, RNS.Packet.RESOURCE_ICL, RNS.Packet.RESOURCE_RCL) != tuple(range(1, 8)):
            fail("S10.3 RESOURCE_* context values are not 0x01..0x07")

        # 1. compressible, with metadata: c=1, x=1, a handful of parts
        text = b"".join(b"line %06d of a compressible resource body\n" % i for i in range(4000))
        key, log = transfer(text, METADATA, True)
        check_transfer(key, log, text, METADATA, True, "bz2+metadata")

        # 2. incompressible, n > HASHMAP_MAX_LEN: forces the HMU exchange
        rand = hashlib.shake_256(b"verify_resource_wire").digest(60000)
        key, log = transfer(rand, None, True)
        check_transfer(key, log, rand, None, False, "60 kB, HMU")

        check_cancel()
        check_split()
    except SystemExit:
        raise
    except Exception:
        import traceback; traceback.print_exc()
        fail("unexpected exception")
    finally:
        RNS.Transport.outbound = real_outbound
        try: RNS.Reticulum.exit_handler()
        except Exception: pass
        sys.stdout, sys.stderr = sys.__stdout__, sys.__stderr__  # exit_handler detaches stdout
        shutil.rmtree(cfg_dir, ignore_errors=True)
    print("ALL PASS")


if __name__ == "__main__":
    main()
