"""
Verifier for the post-handshake life of a Reticulum Link: SPEC.md S6.4.1
(session keys), S6.7.1-S6.7.4 (KEEPALIVE, STALE, LINKCLOSE, teardown
reasons), S6.7.6 (LINKIDENTIFY) and S6.8 (Channel).

Real Link pairs are built in-process: an initiator Link emits a LINKREQUEST
(RNS.Transport.outbound is stubbed to capture packets), the responder is
built with Link.validate_request, and the captured LRPROOF and LRRTT are fed
back, so both ends are ACTIVE on genuinely derived keys. Link watchdogs are
held back during setup and started only where a check needs them.
Ciphertexts are opened with an independent Token implementation
(hmac/hashlib + cryptography AES-CBC), not with upstream's Token.

  S6.4.1  X25519 shared secret and HKDF-SHA256(salt=link_id, info=empty,
          L=64) recomputed from test-vectors/links.json private keys and
          from a live handshake's ephemeral keys; derived_key[:32] is the
          HMAC key and [32:] the AES-256 key.
  S6.7.1  Keepalive constants and the clamp
          max(min(rtt*360/1.75, 360), 5), stale_time = 2*keepalive;
          ping 0xFF / pong 0xFE in the clear with no receipt; the responder
          pongs only if it has sent nothing for `keepalive` seconds; an
          initiator ignores an inbound 0xFF; only the initiator pings. The
          watchdog anchors liveness on max(last_inbound, last_proof,
          activated_at) and also pings when last_outbound is old.
  S6.7.2  On entering STALE the watchdog sleeps
          min(rtt*KEEPALIVE_TIMEOUT_FACTOR + STALE_GRACE, WATCHDOG_MAX_SLEEP)
          (= 5 s), then sends LINKCLOSE and closes with TIMEOUT; inbound
          traffic during that grace puts the link back to ACTIVE.
  S6.7.3  LINKCLOSE body is link_id, link-encrypted; a body that is not
          link_id is ignored; keys purged; closed callback fires.
  S6.7.4  teardown_reason values on both the closing and the closed side.
  S6.7.6  LINKIDENTIFY plaintext = public_key(64) || Ed25519 signature over
          link_id || public_key, where public_key is X25519 || Ed25519
          (Identity.get_public_key order); the responder sets
          remote_identity and fires remote_identified; a bad signature is
          ignored; the first identity sticks.
  S6.8    Channel envelope >HHH (msgtype, sequence, length) + data;
          sequence wraps 0xFFFF -> 0; out-of-order receive is buffered and
          released in order; duplicates / out-of-window dropped; a gap makes
          the receiver send nothing but the packet proof; retransmission is
          sender-side on proof timeout with backoff 1.5^(tries-1), and after
          _max_tries = 5 transmissions the sender tears the link down.

Exit code 0 on PASS, non-zero on FAIL. Runtime ~10 s.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import struct
import sys
import tempfile
import threading
import time
import traceback

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as CEd25519Prv
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey as CEd25519Pub
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey as CX25519Prv
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey as CX25519Pub
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.exceptions import InvalidSignature

import RNS
from RNS.Link import Link
from RNS.Channel import MessageBase

LINK_MOD = sys.modules["RNS.Link"]
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VEC_PATH = os.path.join(REPO_ROOT, "test-vectors", "links.json")

CTX_KEEPALIVE, CTX_LINKIDENTIFY, CTX_LINKCLOSE, CTX_LRRTT, CTX_CHANNEL = 0xFA, 0xFB, 0xFC, 0xFE, 0x0E


def fail(msg: str) -> None:
    print(f"FAIL: {msg}", flush=True)
    sys.exit(1)


def init_minimal_rns():
    cfg_dir = tempfile.mkdtemp(prefix="rns-verify-link-lifecycle-")
    with open(os.path.join(cfg_dir, "config"), "w", encoding="utf-8") as f:
        f.write("[reticulum]\nenable_transport = No\nshare_instance = No\n")
    return RNS.Reticulum(configdir=cfg_dir, loglevel=0)


# ---------------------------------------------------------------- independent crypto

def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869, written out."""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm, t, i = b"", b"", 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:length]


def link_decrypt(key: bytes, token: bytes) -> bytes:
    """Link-form Token: IV(16) || AES-256-CBC(PKCS7) || HMAC-SHA256(32).
    HMAC key = key[:32], AES key = key[32:] (S6.4.1 split)."""
    if len(key) != 64:
        fail(f"S6.4.1 link key is {len(key)} bytes, want 64")
    sig_key, enc_key = key[:32], key[32:]
    signed, tag = token[:-32], token[-32:]
    if not hmac.compare_digest(hmac.new(sig_key, signed, hashlib.sha256).digest(), tag):
        raise ValueError("HMAC mismatch")
    iv, ct = signed[:16], signed[16:]
    d = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).decryptor()
    padded = d.update(ct) + d.finalize()
    n = padded[-1]
    if not 1 <= n <= 16 or padded[-n:] != bytes([n]) * n:
        raise ValueError("bad padding")
    return padded[:-n]


# ---------------------------------------------------------------- packet capture

CAP: list = []
CAP_LOCK = threading.Lock()


def fake_outbound(packet):
    # Mirror Transport._outbound's packet_sent(): mark sent, and create a
    # receipt under the same conditions upstream does (not registered in
    # Transport.receipts, so timeouts fire only when this script asks).
    packet.sent = True
    packet.sent_at = time.time()
    P = RNS.Packet
    if (packet.create_receipt and packet.packet_type == P.DATA
            and packet.destination.type != RNS.Destination.PLAIN
            and not (P.KEEPALIVE <= packet.context <= P.LRPROOF)
            and not (P.RESOURCE <= packet.context <= P.RESOURCE_RCL)):
        packet.receipt = RNS.PacketReceipt(packet)
    with CAP_LOCK:
        CAP.append((packet, packet.raw))
    return True


def sent_by(link, context=None, packet_type=None, since=0):
    with CAP_LOCK:
        items = CAP[since:]
    return [(p, raw) for p, raw in items
            if p.destination is link
            and (context is None or p.context == context)
            and (packet_type is None or p.packet_type == packet_type)]


def mark():
    with CAP_LOCK:
        return len(CAP)


def inbound(raw, link=None):
    p = RNS.Packet(None, raw)
    p.unpack()
    if link is not None:
        p.link = link
    return p


def wait_until(cond, timeout, step=0.01):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if cond():
            return True
        time.sleep(step)
    return cond()


# ---------------------------------------------------------------- watchdog control

WD_DEFER = [True]
WD_LINK = {}          # thread name -> link
SLEEPS = []           # (thread name, seconds, link status at call)
_real_sleep = LINK_MOD.sleep


def recording_sleep(s):
    name = threading.current_thread().name
    if name in WD_LINK:
        SLEEPS.append((name, s, WD_LINK[name].status))
    _real_sleep(s)


def start_watchdog(self):
    if WD_DEFER[0]:
        return
    name = f"wd-{id(self)}"
    WD_LINK[name] = self
    threading.Thread(target=self._Link__watchdog_job, name=name, daemon=True).start()


def run_watchdog(link):
    WD_DEFER[0] = False
    try:
        link.start_watchdog()
    finally:
        WD_DEFER[0] = True
    return f"wd-{id(link)}"


# ---------------------------------------------------------------- link pairs

_pair_n = [0]


def make_pair():
    _pair_n[0] += 1
    bob_id = RNS.Identity()
    bob_in = RNS.Destination(bob_id, RNS.Destination.IN, RNS.Destination.SINGLE,
                             "verify_link_lifecycle", f"p{_pair_n[0]}")
    bob_out = RNS.Destination(bob_id, RNS.Destination.OUT, RNS.Destination.SINGLE,
                              "verify_link_lifecycle", f"p{_pair_n[0]}")
    m = mark()
    init = Link(destination=bob_out)
    pre = (init.keepalive, init.stale_time)
    if not wait_until(lambda: sent_by(bob_out, packet_type=RNS.Packet.LINKREQUEST, since=m), 10):
        fail("setup: no LINKREQUEST emitted")
    (_, lr_raw), = sent_by(bob_out, packet_type=RNS.Packet.LINKREQUEST, since=m)
    lr = inbound(lr_raw)
    lr.destination = bob_in
    T = RNS.Transport
    T.LR_STAMPS_ENFORCED = False
    try:
        resp = Link.validate_request(bob_in, lr.data, lr)
    finally:
        T.LR_STAMPS_ENFORCED = True
    if resp is None:
        fail("setup: validate_request refused the LINKREQUEST")
    (_, proof_raw), = sent_by(resp, context=RNS.Packet.LRPROOF)
    init.validate_proof(inbound(proof_raw))
    (_, rtt_raw), = sent_by(init, context=CTX_LRRTT)
    resp.receive(inbound(rtt_raw, resp))
    if init.status != Link.ACTIVE or resp.status != Link.ACTIVE:
        fail(f"setup: link states {init.status}/{resp.status}, want ACTIVE/ACTIVE")
    return init, resp, pre


def pkt(link, data, context):
    """A packet `link` would send, as the peer receives it."""
    p = RNS.Packet(link, data, context=context)
    p.pack()
    return p.raw


# ================================================================ S6.4.1

def verify_session_keys_vector():
    with open(VEC_PATH, "r", encoding="utf-8") as f:
        vectors = json.load(f)["vectors"]
    for v in vectors:
        inp, exp = v["inputs"], v["expected"]
        i_prv = CX25519Prv.from_private_bytes(bytes.fromhex(inp["initiator_x25519_priv_hex"]))
        r_prv = CX25519Prv.from_private_bytes(bytes.fromhex(inp["responder_x25519_priv_hex"]))
        i_pub, r_pub = i_prv.public_key().public_bytes_raw(), r_prv.public_key().public_bytes_raw()
        if i_pub.hex() != exp["linkrequest_fields"]["initiator_x25519_pub_hex"]:
            fail(f"S6.4.1 {v['label']}: initiator X25519 pub mismatch")
        if r_pub.hex() != exp["lrproof_fields"]["responder_x25519_pub_hex"]:
            fail(f"S6.4.1 {v['label']}: responder X25519 pub mismatch")
        s1 = i_prv.exchange(CX25519Pub.from_public_bytes(r_pub))
        s2 = r_prv.exchange(CX25519Pub.from_public_bytes(i_pub))
        if not (s1 == s2 and s1.hex() == exp["shared_secret_hex"]):
            fail(f"S6.4.1 {v['label']}: X25519 shared secret does not match shared_secret_hex")
        link_id = bytes.fromhex(exp["link_id_hex"])
        key = hkdf_sha256(s1, link_id, b"", 64)
        if key.hex() != exp["derived_key_hex"]:
            fail(f"S6.4.1 {v['label']}: HKDF(shared, salt=link_id, info='', 64) != derived_key_hex")
        pt = link_decrypt(key, bytes.fromhex(exp["lrrtt"]["body_hex"]))
        if pt.hex() != exp["lrrtt"]["plaintext_hex"]:
            fail(f"S6.4.1 {v['label']}: key split [:32]=HMAC/[32:]=AES does not open the LRRTT vector")
        print(f"PASS S6.4.1 {v['label']}: X25519 + HKDF-SHA256(salt=link_id, info=empty, L=64) "
              f"recomputed = derived_key_hex; [:32] HMAC / [32:] AES opens the LRRTT body")


def verify_session_keys_live(init, resp):
    if Link.MODE_DEFAULT != Link.MODE_AES256_CBC or Link.ENABLED_MODES != [Link.MODE_AES256_CBC]:
        fail(f"S6.4.1 MODE_DEFAULT/ENABLED_MODES = {Link.MODE_DEFAULT}/{Link.ENABLED_MODES}, want AES256_CBC only")
    shared = CX25519Prv.from_private_bytes(init.prv.private_bytes()).exchange(CX25519Pub.from_public_bytes(resp.pub_bytes))
    shared_r = CX25519Prv.from_private_bytes(resp.prv.private_bytes()).exchange(CX25519Pub.from_public_bytes(init.pub_bytes))
    if not (shared == shared_r == init.shared_key == resp.shared_key):
        fail("S6.4.1 live: recomputed X25519 shared secret differs from upstream link.shared_key")
    key = hkdf_sha256(shared, init.link_id, b"", 64)
    if not (key == init.derived_key == resp.derived_key):
        fail("S6.4.1 live: recomputed HKDF differs from upstream link.derived_key")
    if init.get_salt() != init.link_id or init.get_context() is not None:
        fail("S6.4.1 live: get_salt()/get_context() are not link_id/None")
    # Upstream encrypts; the independent split decrypts.
    msg = b"S6.4.1 key split"
    if link_decrypt(key, init.encrypt(msg)) != msg:
        fail("S6.4.1 live: upstream link.encrypt output does not open with [:32] HMAC / [32:] AES")
    print("PASS S6.4.1 live handshake: both ends' shared_key and 64-byte derived_key equal the "
          "independent X25519 + HKDF; mode AES-256-CBC is the only enabled mode")


# ================================================================ S6.7.6

def verify_linkidentify(init, resp):
    seen = []
    resp.set_remote_identified_callback(lambda l, ident: seen.append(ident))
    alice = RNS.Identity()
    key = init.derived_key

    m = mark()
    resp.identify(alice)
    if sent_by(resp, since=m):
        fail("S6.7.6 responder.identify() emitted a packet; only the initiator may identify")

    # Bad signature first: must be ignored.
    pub = alice.get_public_key()
    good_sig = alice.sign(init.link_id + pub)
    bad_sig = good_sig[:-1] + bytes([good_sig[-1] ^ 0x01])
    resp.receive(inbound(pkt(init, pub + bad_sig, CTX_LINKIDENTIFY), resp))
    if resp.get_remote_identity() is not None or seen:
        fail("S6.7.6 a LINKIDENTIFY with a bad signature set remote_identity / fired the callback")
    print("PASS S6.7.6 bad signature ignored; responder.identify() sends nothing")

    m = mark()
    init.identify(alice)
    caps = sent_by(init, context=CTX_LINKIDENTIFY, since=m)
    if len(caps) != 1:
        fail(f"S6.7.6 initiator.identify() emitted {len(caps)} LINKIDENTIFY packets")
    p, raw = caps[0]
    if p.packet_type != RNS.Packet.DATA or raw[2:18] != init.link_id or raw[18] != 0xFB:
        fail("S6.7.6 LINKIDENTIFY is not DATA / dest link_id / context 0xFB")
    if p.receipt is not None:
        fail("S6.7.6 LINKIDENTIFY got a receipt")
    body = raw[19:]
    pt = link_decrypt(key, body)
    if len(pt) != 128 or body == pt:
        fail(f"S6.7.6 plaintext {len(pt)} bytes (want 128) / body not encrypted")
    pk, sig = pt[:64], pt[64:]
    x_pub = CX25519Prv.from_private_bytes(alice.prv_bytes).public_key().public_bytes_raw()
    ed_pub = CEd25519Prv.from_private_bytes(alice.sig_prv_bytes).public_key().public_bytes_raw()
    if pk[:32] != x_pub or pk[32:] != ed_pub:
        fail("S6.7.6 public_key is not X25519(32) || Ed25519(32)")
    try:
        CEd25519Pub.from_public_bytes(pk[32:]).verify(sig, init.link_id + pk)
    except InvalidSignature:
        fail("S6.7.6 signature does not verify over link_id || public_key")
    try:
        CEd25519Pub.from_public_bytes(pk[32:]).verify(sig, init.link_id)
        fail("S6.7.6 signature verifies over link_id alone")
    except InvalidSignature:
        pass
    print("PASS S6.7.6 LINKIDENTIFY: DATA ctx 0xFB, link-encrypted, plaintext = X25519_pub(32) || "
          "Ed25519_pub(32) || Ed25519 sig over link_id || public_key")

    resp.receive(inbound(raw, resp))
    ri = resp.get_remote_identity()
    if ri is None or ri.hash != alice.hash or len(seen) != 1 or seen[0].hash != alice.hash:
        fail("S6.7.6 responder did not set remote_identity / fire remote_identified")
    eve = RNS.Identity()
    resp.receive(inbound(pkt(init, eve.get_public_key() + eve.sign(init.link_id + eve.get_public_key()),
                             CTX_LINKIDENTIFY), resp))
    if resp.get_remote_identity().hash != alice.hash or len(seen) != 1:
        fail("S6.7.6 a second valid LINKIDENTIFY replaced the remote identity")
    print("PASS S6.7.6 responder sets remote_identity and fires remote_identified once; "
          "a later identify does not replace it")


# ================================================================ S6.7.1

def verify_keepalive_constants(init, pre):
    L = Link
    got = (L.KEEPALIVE_MAX, L.KEEPALIVE_MIN, L.KEEPALIVE_MAX_RTT, L.STALE_FACTOR, L.KEEPALIVE,
           L.STALE_TIME, L.KEEPALIVE_TIMEOUT_FACTOR, L.STALE_GRACE, L.WATCHDOG_MAX_SLEEP)
    if got != (360, 5, 1.75, 2, 360, 720, 4, 5, 5):
        fail(f"S6.7.1 keepalive constants = {got}")
    if pre != (360, 720):
        fail(f"S6.7.1 pre-RTT keepalive/stale_time = {pre}, want (360, 720)")
    for rtt in (0.001, 0.0243, 0.05, 0.5, 1.0, 1.75, 3.0, init.rtt):
        init.rtt = rtt
        init._Link__update_keepalive()
        k = max(min(rtt * (360 / 1.75), 360), 5)
        if abs(init.keepalive - k) > 1e-9 or abs(init.stale_time - 2 * k) > 1e-9:
            fail(f"S6.7.1 rtt={rtt}: keepalive/stale {init.keepalive}/{init.stale_time}, want {k}/{2*k}")
    print("PASS S6.7.1 constants (360/5/1.75/x2) and keepalive = max(min(rtt*360/1.75, 360), 5), "
          "stale_time = 2*keepalive; 360/720 before RTT")


def verify_keepalive_exchange(init, resp):
    m = mark()
    init.send_keepalive()
    (p, ping), = sent_by(init, context=CTX_KEEPALIVE, since=m)
    if ping[19:] != b"\xff" or p.receipt is not None or ping[2:18] != init.link_id:
        fail(f"S6.7.1 ping body {ping[19:].hex()} (want ff, in clear, no receipt)")

    # Responder that sent something recently: no pong.
    resp.last_outbound = time.time()
    resp.last_inbound = 0
    m = mark()
    resp.receive(inbound(ping, resp))
    if sent_by(resp, since=m):
        fail("S6.7.1 responder answered a ping although it sent within `keepalive`")
    if resp.last_inbound == 0:
        fail("S6.7.1 inbound ping did not refresh responder last_inbound")
    # Responder idle for longer than keepalive: pong 0xFE, no proof.
    resp.last_outbound = time.time() - resp.keepalive - 1
    m = mark()
    resp.receive(inbound(ping, resp))
    out = sent_by(resp, since=m)
    if len(out) != 1 or out[0][0].context != CTX_KEEPALIVE or out[0][1][19:] != b"\xfe":
        fail(f"S6.7.1 idle responder sent {[(q.context, r[19:].hex()) for q, r in out]}, want one pong fe")
    pong = out[0][1]
    print("PASS S6.7.1 ping 0xFF / pong 0xFE in the clear, no receipt, no proof; the responder "
          "pongs only when last_outbound + keepalive has passed")

    init.last_inbound = 0
    m = mark()
    init.receive(inbound(ping, init))
    if init.last_inbound != 0 or sent_by(init, since=m):
        fail("S6.7.1 initiator did not ignore an inbound 0xFF ping")
    init.receive(inbound(pong, init))
    if init.last_inbound == 0:
        fail("S6.7.1 inbound pong did not refresh initiator last_inbound")
    print("PASS S6.7.1 initiator drops an inbound 0xFF entirely (no last_inbound refresh); pong refreshes it")


# ================================================================ S6.7.1 / S6.7.2 watchdog

def arm(link, keepalive, stale, rtt=0.05, inbound_at=None, proof_at=0, activated_at=0, outbound_at=None):
    now = time.time()
    link.rtt = rtt
    link.keepalive, link.stale_time = keepalive, stale
    link.last_inbound = now if inbound_at is None else inbound_at
    link.last_proof = proof_at
    link.activated_at = activated_at
    link.last_outbound = now if outbound_at is None else outbound_at
    link.last_keepalive = 0


def verify_watchdog():
    LINK_MOD.sleep = recording_sleep
    try:
        _verify_watchdog()
    finally:
        LINK_MOD.sleep = _real_sleep


def _verify_watchdog():
    a_i, a_r, _ = make_pair()   # goes STALE, then closes (both ends)
    b_i, b_r, _ = make_pair()   # goes STALE, recovers on inbound traffic
    c_i, _, _ = make_pair()     # anchored on last_proof
    d_i, _, _ = make_pair()     # anchored on activated_at
    e_i, _, _ = make_pair()     # pinged because last_outbound is old
    a_key, a_rkey = a_i.derived_key, a_r.derived_key
    closed = []
    a_i.set_link_closed_callback(lambda l: closed.append("init"))
    a_r.set_link_closed_callback(lambda l: closed.append("resp"))
    pong_b = pkt(b_r, b"\xfe", CTX_KEEPALIVE)

    far = time.time() + 60
    m = mark()
    arm(a_i, 0.3, 0.6)
    arm(a_r, 0.3, 0.6)
    arm(b_i, 0.3, 0.6)
    arm(c_i, 0.2, 0.4, inbound_at=0, proof_at=far, outbound_at=far)
    arm(d_i, 0.2, 0.4, inbound_at=0, activated_at=far, outbound_at=far)
    arm(e_i, 0.2, 0.4, inbound_at=far, outbound_at=0)
    t0 = time.time()
    names = {k: run_watchdog(l) for k, l in
             (("a_i", a_i), ("a_r", a_r), ("b_i", b_i), ("c_i", c_i), ("d_i", d_i), ("e_i", e_i))}

    if not wait_until(lambda: a_i.status == Link.STALE and b_i.status == Link.STALE, 3):
        fail(f"S6.7.2 links did not go STALE (status {a_i.status}/{b_i.status})")
    t_stale = time.time()
    if t_stale - t0 < 0.55:
        fail(f"S6.7.2 went STALE after {t_stale - t0:.2f}s, before stale_time 0.6")
    b_i.keepalive, b_i.stale_time = 360, 720
    b_i.receive(inbound(pong_b, b_i))
    if b_i.status != Link.ACTIVE:
        fail(f"S6.7.2 inbound traffic during STALE left status {b_i.status}, want ACTIVE")

    pings = sent_by(a_i, context=CTX_KEEPALIVE, since=m)
    if not pings or any(r[19:] != b"\xff" for _, r in pings):
        fail("S6.7.1 initiator watchdog sent no 0xFF keepalive before STALE")
    stale_sleeps = [s for n, s, st in SLEEPS if n == names["a_i"] and st == Link.STALE]
    want = min(0.05 * Link.KEEPALIVE_TIMEOUT_FACTOR + Link.STALE_GRACE, Link.WATCHDOG_MAX_SLEEP)
    if not stale_sleeps or abs(stale_sleeps[0] - want) > 1e-9:
        fail(f"S6.7.2 sleep on entering STALE = {stale_sleeps[:1]}, want min(rtt*4+5, 5) = {want}")

    time.sleep(3.0)
    if a_i.status != Link.STALE or a_r.status != Link.STALE:
        fail(f"S6.7.2 3 s after STALE status is {a_i.status}/{a_r.status}; upstream holds STALE for the grace")
    if not wait_until(lambda: a_i.status == Link.CLOSED and a_r.status == Link.CLOSED, 4):
        fail("S6.7.2 STALE link was not torn down after the grace")
    held = time.time() - t_stale
    if held < 4.8:
        fail(f"S6.7.2 STALE -> CLOSED after {held:.2f}s, want ~5 s grace")
    if a_i.teardown_reason != Link.TIMEOUT or a_r.teardown_reason != Link.TIMEOUT:
        fail("S6.7.2/S6.7.4 stale teardown reason is not TIMEOUT")
    if sorted(closed) != ["init", "resp"]:
        fail(f"S6.7.2 closed callbacks fired: {closed}")
    for link, key in ((a_i, a_key), (a_r, a_rkey)):
        lc = sent_by(link, context=CTX_LINKCLOSE, since=m)
        if len(lc) != 1 or link_decrypt(key, lc[0][1][19:]) != link.link_id:
            fail("S6.7.2 stale teardown did not send one LINKCLOSE carrying link_id")
    if sent_by(a_r, context=CTX_KEEPALIVE, since=m):
        fail("S6.7.1 responder watchdog originated a KEEPALIVE")
    print(f"PASS S6.7.2 ACTIVE -> STALE at stale_time; watchdog then sleeps min(rtt*4+STALE_GRACE, "
          f"WATCHDOG_MAX_SLEEP) = {want} s, link held STALE {held:.1f} s, then LINKCLOSE + CLOSED/TIMEOUT "
          "on both ends")
    print("PASS S6.7.1 initiator watchdog pings 0xFF; responder watchdog never pings")

    if b_i.status != Link.ACTIVE:
        fail(f"S6.7.2 link revived during grace was torn down anyway (status {b_i.status})")
    print("PASS S6.7.2 inbound packet during the STALE grace restores ACTIVE; no teardown follows")

    for name, link in (("last_proof", c_i), ("activated_at", d_i)):
        if link.status != Link.ACTIVE or sent_by(link, context=CTX_KEEPALIVE, since=m):
            fail(f"S6.7.1 last_inbound=0 but fresh {name}: link pinged or went stale")
    if e_i.status != Link.ACTIVE or not sent_by(e_i, context=CTX_KEEPALIVE, since=m):
        fail("S6.7.1 fresh last_inbound but old last_outbound: initiator did not ping")
    print("PASS S6.7.1 watchdog liveness anchor is max(last_inbound, last_proof, activated_at); "
          "an old last_outbound alone also triggers a ping")
    for l in (b_i, c_i, d_i, e_i):
        l.teardown()


# ================================================================ S6.7.3 / S6.7.4

def verify_linkclose():
    if (Link.TIMEOUT, Link.INITIATOR_CLOSED, Link.DESTINATION_CLOSED, Link.STAMP_FAILURE) != (1, 2, 3, 4):
        fail("S6.7.4 teardown reason constants are not 1/2/3/4")

    init, resp, _ = make_pair()
    closed = []
    resp.set_link_closed_callback(lambda l: closed.append(l))
    resp.receive(inbound(pkt(init, bytes(16), CTX_LINKCLOSE), resp))
    resp.receive(inbound(pkt(init, init.link_id + b"\x00", CTX_LINKCLOSE), resp))
    if resp.status != Link.ACTIVE or closed:
        fail("S6.7.3 a LINKCLOSE whose plaintext is not link_id closed the link")
    print("PASS S6.7.3 LINKCLOSE with plaintext != link_id is ignored")

    key = init.derived_key
    m = mark()
    init.teardown()
    lc = sent_by(init, context=CTX_LINKCLOSE, since=m)
    if len(lc) != 1:
        fail(f"S6.7.3 teardown emitted {len(lc)} LINKCLOSE packets")
    p, raw = lc[0]
    if p.packet_type != RNS.Packet.DATA or raw[2:18] != init.link_id or raw[18] != 0xFC or p.receipt is not None:
        fail("S6.7.3 LINKCLOSE is not DATA / dest link_id / ctx 0xFC / no receipt")
    if len(raw[19:]) != 80 or link_decrypt(key, raw[19:]) != init.link_id:
        fail("S6.7.3 LINKCLOSE body is not the 80-byte Token of link_id")
    if init.status != Link.CLOSED or init.teardown_reason != Link.INITIATOR_CLOSED or init.derived_key is not None:
        fail("S6.7.4 initiator teardown(): want CLOSED, INITIATOR_CLOSED, keys purged")
    resp.receive(inbound(raw, resp))
    if (resp.status != Link.CLOSED or resp.teardown_reason != Link.INITIATOR_CLOSED
            or resp.derived_key is not None or resp.shared_key is not None or len(closed) != 1):
        fail("S6.7.3 responder on LINKCLOSE: want CLOSED, INITIATOR_CLOSED, keys purged, callback")
    print("PASS S6.7.3 LINKCLOSE = DATA ctx 0xFC, body Token(link_id) (80 B); peer closes, purges "
          "keys, fires link_closed")

    init, resp, _ = make_pair()
    m = mark()
    resp.teardown()
    (_, raw), = sent_by(resp, context=CTX_LINKCLOSE, since=m)
    init.receive(inbound(raw, init))
    if resp.teardown_reason != Link.DESTINATION_CLOSED or init.teardown_reason != Link.DESTINATION_CLOSED:
        fail(f"S6.7.4 responder-initiated close: reasons {resp.teardown_reason}/{init.teardown_reason}, want 3/3")
    print("PASS S6.7.4 reasons: initiator closes -> INITIATOR_CLOSED on both ends; responder closes -> "
          "DESTINATION_CLOSED on both ends; stale -> TIMEOUT")


# ================================================================ S6.8

class Msg(MessageBase):
    MSGTYPE = 0x0101

    def __init__(self, data=b""):
        self.data = data

    def pack(self):
        return self.data

    def unpack(self, raw):
        self.data = raw


def channel_pt(key, raw):
    pt = link_decrypt(key, raw[19:])
    msgtype, seq, length = struct.unpack(">HHH", pt[:6])
    return msgtype, seq, length, pt[6:]


def deliver(init, resp, raw, p):
    """Feed a CHANNEL packet to the responder and its proof back to the sender."""
    m = mark()
    resp.receive(inbound(raw, resp))
    proofs = sent_by(resp, packet_type=RNS.Packet.PROOF, since=m)
    if len(proofs) != 1:
        fail(f"S6.8 receiver sent {len(proofs)} proofs for one CHANNEL packet")
    if not p.receipt.validate_proof_packet(inbound(proofs[0][1], init)):
        fail("S6.8 channel packet proof did not validate")


def verify_channel():
    init, resp, _ = make_pair()
    key = init.derived_key
    ch_i, ch_r = init.get_channel(), resp.get_channel()
    ch_i.register_message_type(Msg)
    ch_r.register_message_type(Msg)
    got = []
    ch_r.add_message_handler(lambda msg: got.append(msg.data) or True)

    if (RNS.Channel.Channel.SEQ_MAX, RNS.Channel.Channel.SEQ_MODULUS, ch_i._max_tries) != (0xFFFF, 0x10000, 5):
        fail("S6.8 SEQ_MAX/SEQ_MODULUS/_max_tries are not 0xFFFF/0x10000/5")

    m = mark()
    ch_i.send(Msg(b"hello"))
    (p, raw), = sent_by(init, context=CTX_CHANNEL, since=m)
    if channel_pt(key, raw) != (0x0101, 0, 5, b"hello") or p.receipt is None:
        fail(f"S6.8 envelope {channel_pt(key, raw)} != (0x0101, 0, 5, b'hello') or no receipt")
    deliver(init, resp, raw, p)
    if got != [b"hello"] or ch_i._tx_ring:
        fail("S6.8 message not delivered / tx_ring not cleared by the proof")
    print("PASS S6.8 envelope = struct >HHH (msgtype, sequence, length) || data, link-encrypted, "
          "proved per packet")

    ch_i._next_sequence = 0xFFFF
    ch_r._next_rx_sequence = 0xFFFF
    seqs = []
    for d in (b"w1", b"w2"):
        m = mark()
        ch_i.send(Msg(d))
        (p, raw), = sent_by(init, context=CTX_CHANNEL, since=m)
        seqs.append(channel_pt(key, raw)[1])
        deliver(init, resp, raw, p)
    if seqs != [0xFFFF, 0] or ch_i._next_sequence != 1 or ch_r._next_rx_sequence != 1 or got[-2:] != [b"w1", b"w2"]:
        fail(f"S6.8 sequence wrap: sent {seqs}, next tx {ch_i._next_sequence}, next rx {ch_r._next_rx_sequence}")
    print("PASS S6.8 sequence wraps 0xFFFF -> 0x0000 on both sender and receiver")

    # Receive side, with envelopes built here (not by upstream Envelope).
    def env(seq, data, msgtype=0x0101):
        return pkt(init, struct.pack(">HHH", msgtype, seq, len(data)) + data, CTX_CHANNEL)
    n = len(got)
    m = mark()
    resp.receive(inbound(env(2, b"s2"), resp))
    out = sent_by(resp, since=m)
    if len(got) != n or len(ch_r._rx_ring) != 1:
        fail("S6.8 out-of-order envelope was delivered or not buffered")
    if len(out) != 1 or out[0][0].packet_type != RNS.Packet.PROOF:
        fail(f"S6.8 receiver sent {len(out)} packets on a sequence gap, want only the packet proof")
    resp.receive(inbound(env(1, b"s1"), resp))
    if got[n:] != [b"s1", b"s2"] or ch_r._rx_ring or ch_r._next_rx_sequence != 3:
        fail(f"S6.8 gap fill delivered {got[n:]}, want [s1, s2] in order")
    resp.receive(inbound(env(1, b"dup"), resp))
    resp.receive(inbound(env(3 + RNS.Channel.Channel.WINDOW_MAX + 1, b"far"), resp))
    resp.receive(inbound(env(3, b"x", msgtype=0x0202), resp))
    if got[n + 2:] or ch_r._rx_ring:
        fail(f"S6.8 duplicate / out-of-window / unregistered envelope delivered or buffered: {got[n+2:]}")
    print("PASS S6.8 receiver buffers out-of-order envelopes and releases them in sequence; a gap "
          "triggers no retransmit request (only the packet proof); duplicate, out-of-window and "
          "unregistered msgtype dropped")
    init.teardown()

    # Sender-side retransmission and teardown after _max_tries.
    init, resp, _ = make_pair()
    key = init.derived_key
    ch_i = init.get_channel()
    ch_i.register_message_type(Msg)
    m = mark()
    ch_i.send(Msg(b"lost"))
    sends, timeouts = [], []
    while init.status != Link.CLOSED and len(sends) < 10:
        caps = sent_by(init, context=CTX_CHANNEL, since=m)
        if len(caps) <= len(sends):
            fail("S6.8 no retransmission after proof timeout")
        sends = caps
        p = caps[-1][0]
        r = p.receipt
        timeouts.append(r.timeout)
        wait_until(r.is_timed_out, 5, 0.005)
        n_before = len(sends)
        r.check_timeout()
        if not wait_until(lambda: init.status == Link.CLOSED
                          or len(sent_by(init, context=CTX_CHANNEL, since=m)) > n_before, 3):
            fail("S6.8 proof timeout produced neither a resend nor a teardown")
    if len(sends) != 5:
        fail(f"S6.8 {len(sends)} transmissions before teardown, want _max_tries = 5")
    pts = [channel_pt(key, raw) for _, raw in sends]
    if any(x != (0x0101, 0, 4, b"lost") for x in pts) or len({raw for _, raw in sends}) != 5:
        fail("S6.8 retransmissions do not carry the same envelope under fresh ciphertext")
    base = max(init.rtt * 2.5, 0.025) * (1 + 1.5)
    want = [pow(1.5, t - 1) * base for t in range(1, 6)]
    if any(abs(a - b) > 1e-9 for a, b in zip(timeouts, want)):
        fail(f"S6.8 proof timeouts {timeouts}, want 1.5^(tries-1) backoff {want}")
    if init.status != Link.CLOSED or not sent_by(init, context=CTX_LINKCLOSE, since=m):
        fail("S6.8 sender did not tear down the link (with LINKCLOSE) after _max_tries")
    print("PASS S6.8 retransmission is sender-side on proof timeout (same envelope, new IV, timeout "
          "x1.5 per try); after 5 transmissions the sender tears the link down")


# ================================================================

def main():
    print(f"verify_link_lifecycle.py against RNS {RNS.__version__}")
    init_minimal_rns()
    T = RNS.Transport
    real_outbound, real_start_wd, real_always = T.outbound, Link.start_watchdog, T.ALWAYS_STAMP_LRS
    T.outbound = staticmethod(fake_outbound)
    Link.start_watchdog = start_watchdog
    T.ALWAYS_STAMP_LRS = False   # no stamp work: these checks are about the established link
    try:
        verify_session_keys_vector()
        init, resp, pre = make_pair()
        verify_session_keys_live(init, resp)
        verify_linkidentify(init, resp)
        verify_keepalive_constants(init, pre)
        verify_keepalive_exchange(init, resp)
        verify_linkclose()
        verify_channel()
        verify_watchdog()
        # Reticulum.exit_handler() detaches stdout (RNS._detach_stdout), so
        # report before the finally block runs.
        print("ALL PASS", flush=True)
    except Exception:
        # RNS installs an excepthook that can swallow tracebacks.
        traceback.print_exc(file=sys.stdout)
        fail("unexpected exception")
    finally:
        T.outbound, Link.start_watchdog, T.ALWAYS_STAMP_LRS = real_outbound, real_start_wd, real_always
        try: RNS.Reticulum.exit_handler()
        except Exception: pass
        sys.stdout, sys.stderr = sys.__stdout__, sys.__stderr__  # exit_handler detaches stdout


if __name__ == "__main__":
    main()
