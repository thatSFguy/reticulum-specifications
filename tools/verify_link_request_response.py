"""
Verifier for SPEC.md S11.1 / S11.2 / S11.4 -- REQUEST and RESPONSE over a Link.

Builds a real initiator/responder Link pair in one process. Transport.outbound
is stubbed: every outbound packet is captured and its raw bytes are re-parsed
and handed to the peer link (LRPROOF via validate_proof, everything else via
Link.receive). No interfaces, no network.

  1. S11.1 single-packet REQUEST: one DATA packet to the link_id, context
     REQUEST (0x09). Its body, decrypted with a link key derived here
     independently (X25519 + HKDF-SHA256 salt=link_id, AES-256-CBC Token
     with HMAC-SHA256), is msgpack [float timestamp, SHA-256(path)[:16],
     data], packed exactly once: a dict `data` decodes as a map, not bin.
  2. S11.1 single-packet request_id = SHA-256((raw[0] & 0x0F) || raw[2:])[:16]
     of the REQUEST packet; the initiator's RequestReceipt and the
     responder's handler both see exactly this id.
  3. S11.2 single-packet RESPONSE: context RESPONSE (0x0A), decrypted body is
     msgpack [request_id, response]; the initiator's response_callback fires
     with that request_id and response.
  4. S11.1 Resource REQUEST (packed_request > link.mdu): no REQUEST packet;
     a RESOURCE_ADV with flag u set, p clear, q = request_id =
     SHA-256(packed_request)[:16] of the plaintext the responder reassembles.
  5. S11.2 Resource RESPONSE (packed_response > link.mdu): a RESOURCE_ADV
     with p set, u clear, q = request_id; the response_callback fires with it.
  6. S11.2 file response: a (BufferedReader, metadata) tuple goes out as a
     Resource with the metadata flag x set; the initiator gets the file data
     and the metadata.
  7. S11.4 allow policies: constants ALLOW_NONE 0x00, ALLOW_ALL 0x01,
     ALLOW_LIST 0x02; ALLOW_NONE never answers; ALLOW_ALL answers an
     unidentified initiator; ALLOW_LIST refuses until the initiator sends
     LINKIDENTIFY (0xFB) with an identity in allowed_list, and refuses an
     identified initiator not in the list.

Exit code 0 on PASS, non-zero on FAIL.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import queue
import sys
import tempfile
import threading
import time

from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import RNS
from RNS.Link import Link
from RNS.vendor import umsgpack

P = RNS.Packet
WAIT = 10.0


def fail(msg: str) -> None:
    print(f"FAIL: {msg}")
    sys.exit(1)


def init_minimal_rns():
    cfg_dir = tempfile.mkdtemp(prefix="rns-verify-req-resp-")
    with open(os.path.join(cfg_dir, "config"), "w", encoding="utf-8") as f:
        f.write("[reticulum]\nenable_transport = No\nshare_instance = No\n")
    return RNS.Reticulum(configdir=cfg_dir, loglevel=0)


def th(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()[:16]


# ---------------------------------------------------------------- loopback

class Loopback:
    """Stub Transport.outbound; record every packet and deliver it to the peer link."""

    def __init__(self):
        self.real = RNS.Transport.outbound
        self.peer = {}            # id(sender link) -> receiving link
        self.sent = []            # (sender link, outbound Packet)
        self.linkrequests = []
        self.q = queue.Queue()
        self.cv = threading.Condition()
        self.stop = False

    def __enter__(self):
        lb = self

        def fake_outbound(packet):
            # Mirror Transport.outbound's receipt rule (Transport.py packet_sent).
            packet.sent = True
            packet.sent_at = time.time()
            if (packet.create_receipt and packet.packet_type == P.DATA
                    and not (P.KEEPALIVE <= packet.context <= P.LRPROOF)
                    and not (P.RESOURCE <= packet.context <= P.RESOURCE_RCL)):
                packet.receipt = RNS.PacketReceipt(packet)
            with lb.cv:
                if packet.packet_type == P.LINKREQUEST:
                    lb.linkrequests.append(packet)
                else:
                    lb.sent.append((packet.destination, packet))
                    lb.q.put((packet.destination, bytes(packet.raw)))
                lb.cv.notify_all()
            return True

        RNS.Transport.outbound = staticmethod(fake_outbound)
        self.pump = threading.Thread(target=self._pump, daemon=True)
        self.pump.start()
        return self

    def __exit__(self, *a):
        self.stop = True
        self.q.put(None)
        RNS.Transport.outbound = self.real

    def _pump(self):
        while True:
            item = self.q.get()
            if item is None or self.stop:
                return
            sender, raw = item
            target = self.peer.get(id(sender))
            if target is None:
                continue
            pkt = RNS.Packet(None, raw)
            pkt.unpack()
            pkt.link = target          # as Transport.inbound does for link traffic
            try:
                if pkt.packet_type == P.PROOF and pkt.context == P.LRPROOF:
                    target.validate_proof(pkt)
                else:
                    target.receive(pkt)
            except Exception as e:
                print(f"pump: delivery error {e!r}")

    def wait_for(self, pred, what, timeout=WAIT):
        deadline = time.time() + timeout
        with self.cv:
            while True:
                r = pred()
                if r:
                    return r
                left = deadline - time.time()
                if left <= 0:
                    fail(f"timed out waiting for {what}")
                self.cv.wait(min(left, 0.05))

    def packets(self, sender, context=None, ptype=None):
        with self.cv:
            return [p for (s, p) in self.sent if s is sender
                    and (context is None or p.context == context)
                    and (ptype is None or p.packet_type == ptype)]


def make_pair(lb, owner_in, owner_out):
    T = RNS.Transport
    saved = (T.ALWAYS_STAMP_LRS, T.LR_STAMPS_ENFORCED)
    T.ALWAYS_STAMP_LRS, T.LR_STAMPS_ENFORCED = False, False   # setup only: skip LR stamping
    try:
        n = len(lb.linkrequests)
        ini = Link(destination=owner_out)
        lb.wait_for(lambda: len(lb.linkrequests) > n, "LINKREQUEST")
        lr = lb.linkrequests[n]
        inbound = RNS.Packet(None, bytes(lr.raw))
        inbound.unpack()
        inbound.destination = owner_in
        # validate_request sends the LRPROOF before the peer map knows the
        # responder; the pump drops it, and it is re-queued below.
        resp = Link.validate_request(owner_in, inbound.data, inbound)
        if resp is None:
            fail("setup: Link.validate_request refused the LINKREQUEST")
        lb.peer[id(ini)] = resp
        lb.peer[id(resp)] = ini
        # Re-deliver the LRPROOF that was emitted before the peer map existed.
        for p in lb.packets(resp, context=P.LRPROOF):
            lb.q.put((resp, bytes(p.raw)))
        lb.wait_for(lambda: ini.status == Link.ACTIVE and resp.status == Link.ACTIVE, "both links ACTIVE")
    finally:
        T.ALWAYS_STAMP_LRS, T.LR_STAMPS_ENFORCED = saved
    return ini, resp


# ----------------------------------------------- independent link crypto

def derive_link_key(ini, resp):
    prv = X25519PrivateKey.from_private_bytes(ini.prv.private_bytes())
    shared = prv.exchange(X25519PublicKey.from_public_bytes(resp.pub_bytes))
    if ini.mode != Link.MODE_AES256_CBC:
        fail(f"setup: link mode {ini.mode}, expected AES256_CBC")
    key = HKDF(algorithm=hashes.SHA256(), length=64, salt=ini.link_id, info=b"").derive(shared)
    if key != ini.derived_key or key != resp.derived_key:
        fail("S6 independently derived link key differs from the links' derived_key")
    return key


def token_decrypt(key, token):
    sig_key, enc_key = key[:32], key[32:]
    if not hmac.compare_digest(hmac.new(sig_key, token[:-32], hashlib.sha256).digest(), token[-32:]):
        fail("S3.1 link Token HMAC does not verify under the independently derived key")
    iv, ct = token[:16], token[16:-32]
    d = Cipher(algorithms.AES(enc_key), modes.CBC(iv)).decryptor()
    padded = d.update(ct) + d.finalize()
    u = padding.PKCS7(128).unpadder()
    return u.update(padded) + u.finalize()


def check_link_header(pkt, link, ctx, what):
    raw = pkt.raw
    flags = raw[0]
    if (flags >> 6) & 1 != 0:
        fail(f"{what}: not HEADER_1")
    if flags & 0b11 != P.DATA:
        fail(f"{what}: packet_type {flags & 0b11}, want DATA")
    if (flags >> 2) & 0b11 != RNS.Destination.LINK:
        fail(f"{what}: destination_type {(flags >> 2) & 0b11}, want LINK (3)")
    if raw[2:18] != link.link_id:
        fail(f"{what}: dest_hash is not the link_id")
    if raw[18] != ctx:
        fail(f"{what}: context 0x{raw[18]:02x}, want 0x{ctx:02x}")
    return raw[19:]


# ------------------------------------------------------- handler plumbing

class Server:
    """Records handler invocations and completion of every handle_request call."""

    def __init__(self):
        self.calls = []
        self.done = []
        self.cv = threading.Condition()
        real = Link.handle_request
        srv = self

        def wrapped(link, request_id, unpacked_request):
            try:
                return real(link, request_id, unpacked_request)
            finally:
                with srv.cv:
                    srv.done.append(request_id)
                    srv.cv.notify_all()

        self.real = real
        Link.handle_request = wrapped

    def restore(self):
        Link.handle_request = self.real

    def generator(self, reply):
        srv = self

        def gen(path, data, request_id, link_id, remote_identity, requested_at):
            with srv.cv:
                srv.calls.append(dict(path=path, data=data, request_id=request_id, link_id=link_id,
                                      remote_identity=remote_identity, requested_at=requested_at))
                srv.cv.notify_all()
            return reply(data)
        return gen

    def wait_done(self, request_id):
        deadline = time.time() + WAIT
        with self.cv:
            while request_id not in self.done:
                left = deadline - time.time()
                if left <= 0:
                    fail(f"timed out waiting for handle_request({request_id.hex()}) to finish")
                self.cv.wait(min(left, 0.05))


def do_request(lb, ini, path, data):
    got = {}
    ev = threading.Event()

    def on_response(receipt):
        got["receipt"] = receipt
        if hasattr(receipt.response, "read"):   # file response: the handle is closed after the callback
            got["body"] = receipt.response.read()
        ev.set()

    def on_failed(receipt):
        got["failed"] = receipt
        ev.set()

    receipt = ini.request(path, data=data, response_callback=on_response, failed_callback=on_failed)
    if not receipt:
        fail(f"S11.1 Link.request({path!r}) returned {receipt!r}")
    return receipt, got, ev


def await_response(got, ev, what):
    if not ev.wait(WAIT):
        fail(f"{what}: response_callback never fired")
    if "failed" in got:
        fail(f"{what}: failed_callback fired instead of response_callback")
    return got["receipt"]


def decode_adv(key, pkt, link, what):
    body = check_link_header(pkt, link, P.RESOURCE_ADV, what)
    adv = umsgpack.unpackb(token_decrypt(key, body))
    f = adv["f"]
    return adv, dict(u=bool(f >> 3 & 1), p=bool(f >> 4 & 1), x=bool(f >> 5 & 1), c=bool(f >> 1 & 1))


# ------------------------------------------------------------------ checks

def verify_single(lb, srv, ini, resp, key, dest):
    path = "/verify/single"
    data = {"field_message": "hello", "n": 7}
    dest.register_request_handler(path, srv.generator(lambda d: {"echo": d["field_message"], "ok": True}),
                                  allow=RNS.Destination.ALLOW_ALL)
    t0 = time.time()
    n_before = len(lb.packets(ini, context=P.REQUEST))
    receipt, got, ev = do_request(lb, ini, path, data)
    reqs = lb.packets(ini, context=P.REQUEST)
    if len(reqs) != n_before + 1:
        fail(f"S11.1 expected exactly one REQUEST packet, saw {len(reqs) - n_before}")
    pkt = reqs[-1]

    body = check_link_header(pkt, ini, P.REQUEST, "S11.1 REQUEST")
    plain = token_decrypt(key, body)
    if plain[0] != 0x93:
        fail(f"S11.1 REQUEST plaintext starts 0x{plain[0]:02x}, want 0x93 (fixarray of 3)")
    env = umsgpack.unpackb(plain)
    if len(env) != 3:
        fail(f"S11.1 envelope has {len(env)} elements, want 3")
    ts, ph, d = env
    if not isinstance(ts, float) or not (t0 - 1 <= ts <= time.time() + 1):
        fail(f"S11.1 envelope[0] = {ts!r}, want a float timestamp of now")
    if ph != th(path.encode("utf-8")):
        fail("S11.1 envelope[1] is not SHA-256(path)[:16]")
    if not isinstance(d, dict) or d != data:
        fail(f"S11.1 envelope[2] decoded as {type(d).__name__}, want the native dict (packed once, not bin)")
    if umsgpack.packb([ts, ph, data]) != plain:
        fail("S11.1 plaintext != packb([ts, path_hash, data]) (single pack)")
    print(f"PASS S11.1 REQUEST: HEADER_1 DATA to link_id, ctx 0x09, link-Token body decrypts to "
          f"msgpack [float ts, SHA-256(path)[:16], data] packed once ({len(plain)} B <= mdu {ini.mdu})")

    rid = hashlib.sha256(bytes([pkt.raw[0] & 0x0F]) + pkt.raw[2:]).digest()[:16]
    if receipt.request_id != rid:
        fail("S11.1 RequestReceipt.request_id != SHA-256((raw[0]&0x0F)||raw[2:])[:16]")
    if rid == th(plain):
        fail("S11.1 single-packet request_id unexpectedly equals hash of plaintext")
    srv.wait_done(rid)
    call = [c for c in srv.calls if c["request_id"] == rid]
    if len(call) != 1:
        fail("S11.1 responder handler was not invoked with the packet-hash request_id")
    call = call[0]
    if call["path"] != path or call["data"] != data or call["requested_at"] != ts or call["link_id"] != resp.link_id:
        fail(f"S11.1 handler arguments wrong: {call!r}")
    print("PASS S11.1 single-packet request_id = SHA-256((raw[0]&0x0F)||raw[2:])[:16] of the REQUEST "
          "packet; receipt and responder handler agree; it is not the hash of the plaintext")

    rec = await_response(got, ev, "S11.2 single-packet")
    rpk = lb.packets(resp, context=P.RESPONSE)
    if len(rpk) != 1:
        fail(f"S11.2 expected one RESPONSE packet, saw {len(rpk)}")
    rbody = check_link_header(rpk[0], resp, P.RESPONSE, "S11.2 RESPONSE")
    rplain = token_decrypt(key, rbody)
    renv = umsgpack.unpackb(rplain)
    want = {"echo": "hello", "ok": True}
    if renv != [rid, want]:
        fail(f"S11.2 RESPONSE body = {renv!r}, want [request_id, response]")
    if umsgpack.packb([rid, want]) != rplain:
        fail("S11.2 RESPONSE plaintext != packb([request_id, response])")
    if rec.request_id != rid or rec.response != want or rec.status != RNS.RequestReceipt.READY:
        fail("S11.2 response_callback receipt has wrong request_id/response/status")
    if lb.packets(resp, context=P.RESOURCE_ADV):
        fail("S11.2 small response also produced a Resource advertisement")
    print("PASS S11.2 RESPONSE: ctx 0x0A, body msgpack [request_id, response] (single packet); "
          "initiator response_callback fires with matching request_id")


def verify_resource(lb, srv, ini, resp, key, dest):
    path = "/verify/big"
    big_req = os.urandom(ini.mdu + 200)
    big_resp = os.urandom(resp.mdu * 3)
    dest.register_request_handler(path, srv.generator(lambda d: big_resp), allow=RNS.Destination.ALLOW_ALL)

    # Capture the reassembled packed_request on the responder side.
    captured = {}
    real_rrc = Link.request_resource_concluded

    def rrc(link, resource):
        if resource.status == RNS.Resource.COMPLETE:
            captured["packed"] = resource.data.read()
            resource.data.seek(0)
        return real_rrc(link, resource)

    Link.request_resource_concluded = rrc
    try:
        n_req = len(lb.packets(ini, context=P.REQUEST))
        n_adv_i = len(lb.packets(ini, context=P.RESOURCE_ADV))
        n_adv_r = len(lb.packets(resp, context=P.RESOURCE_ADV))
        receipt, got, ev = do_request(lb, ini, path, big_req)
        rec = await_response(got, ev, "S11.2 Resource response")
    finally:
        Link.request_resource_concluded = real_rrc

    if len(lb.packets(ini, context=P.REQUEST)) != n_req:
        fail("S11.1 oversized request was also sent as a REQUEST packet")
    advs = lb.packets(ini, context=P.RESOURCE_ADV)[n_adv_i:]
    if len(advs) != 1:
        fail(f"S11.1 expected one request RESOURCE_ADV, saw {len(advs)}")
    adv, fl = decode_adv(key, advs[0], ini, "S11.1 request RESOURCE_ADV")
    packed = captured.get("packed")
    if packed is None:
        fail("S11.1 responder never reassembled the request Resource")
    env = umsgpack.unpackb(packed)
    if len(env) != 3 or env[1] != th(path.encode()) or env[2] != big_req or not isinstance(env[0], float):
        fail("S11.1 Resource request body is not msgpack [ts, path_hash, data]")
    if len(packed) <= ini.mdu:
        fail(f"S11.1 packed_request {len(packed)} B not > mdu {ini.mdu}")
    rid = th(packed)
    if adv["q"] != rid or receipt.request_id != rid:
        fail("S11.1 Resource request_id != SHA-256(packed_request)[:16]")
    if not fl["u"] or fl["p"]:
        fail(f"S11.1 request advertisement flags u={fl['u']} p={fl['p']}, want u=1 p=0")
    srv.wait_done(rid)
    if not any(c["request_id"] == rid and c["data"] == big_req for c in srv.calls):
        fail("S11.1 responder handler did not receive the Resource request with that request_id")
    print(f"PASS S11.1 Resource REQUEST ({len(packed)} B > mdu {ini.mdu}): no REQUEST packet; "
          f"RESOURCE_ADV u=1 p=0 q=request_id=SHA-256(packed_request)[:16]; handler sees that id")

    if len(lb.packets(resp, context=P.RESPONSE)) != 1:
        fail("S11.2 oversized response was sent as a RESPONSE packet")
    radvs = lb.packets(resp, context=P.RESOURCE_ADV)[n_adv_r:]
    if len(radvs) != 1:
        fail(f"S11.2 expected one response RESOURCE_ADV, saw {len(radvs)}")
    radv, rfl = decode_adv(key, radvs[0], resp, "S11.2 response RESOURCE_ADV")
    if radv["q"] != rid or not rfl["p"] or rfl["u"] or rfl["x"]:
        fail(f"S11.2 response advertisement q/flags wrong: q==rid {radv['q'] == rid}, {rfl}")
    if radv["d"] <= resp.mdu:
        fail(f"S11.2 response total size {radv['d']} not > mdu")
    if rec.request_id != rid or rec.response != big_resp:
        fail("S11.2 Resource response_callback receipt has wrong request_id/response")
    print(f"PASS S11.2 Resource RESPONSE: RESOURCE_ADV p=1 u=0 q=request_id; body [request_id, "
          f"response] ({radv['d']} B > mdu); response_callback fires with matching request_id")


def verify_file_response(lb, srv, ini, resp, key, dest, tmpdir):
    path = "/verify/file"
    content = os.urandom(5000)
    fpath = os.path.join(tmpdir, "blob.bin")
    with open(fpath, "wb") as f:
        f.write(content)
    meta = {"name": "blob.bin"}
    dest.register_request_handler(path, srv.generator(lambda d: (open(fpath, "rb"), meta)),
                                  allow=RNS.Destination.ALLOW_ALL)
    n_adv_r = len(lb.packets(resp, context=P.RESOURCE_ADV))
    receipt, got, ev = do_request(lb, ini, path, None)
    rec = await_response(got, ev, "S11.2 file response")
    body = got.get("body")
    radvs = lb.packets(resp, context=P.RESOURCE_ADV)[n_adv_r:]
    if len(radvs) != 1:
        fail(f"S11.2 file response: expected one RESOURCE_ADV, saw {len(radvs)}")
    radv, rfl = decode_adv(key, radvs[0], resp, "S11.2 file RESOURCE_ADV")
    if radv["q"] != receipt.request_id or not rfl["p"] or not rfl["x"]:
        fail(f"S11.2 file response advertisement q/flags wrong: {rfl}")
    if body != content or rec.metadata != meta:
        fail("S11.2 file response: initiator did not get the file bytes and metadata")
    print("PASS S11.2 file response: (BufferedReader, metadata) -> Resource p=1 x=1 q=request_id; "
          "initiator receives file bytes + metadata")


def denied(lb, srv, ini, resp, path, data=None):
    n_resp = len(lb.packets(resp, context=P.RESPONSE))
    n_calls = len(srv.calls)
    receipt, got, ev = do_request(lb, ini, path, data)
    srv.wait_done(receipt.request_id)
    if len(srv.calls) != n_calls:
        return False
    time.sleep(0.05)
    if len(lb.packets(resp, context=P.RESPONSE)) != n_resp or ev.is_set():
        return False
    if receipt in ini.pending_requests:
        ini.pending_requests.remove(receipt)
    return True


def allowed(lb, srv, ini, resp, path, data=None):
    receipt, got, ev = do_request(lb, ini, path, data)
    srv.wait_done(receipt.request_id)
    rec = await_response(got, ev, f"S11.4 {path}")
    return rec.request_id == receipt.request_id and rec.response == "ok"


def verify_allow(lb, srv, dest_in, dest_out):
    D = RNS.Destination
    if (D.ALLOW_NONE, D.ALLOW_ALL, D.ALLOW_LIST) != (0x00, 0x01, 0x02):
        fail(f"S11.4 (ALLOW_NONE, ALLOW_ALL, ALLOW_LIST) = {(D.ALLOW_NONE, D.ALLOW_ALL, D.ALLOW_LIST)}")
    try:
        dest_in.register_request_handler("/x", srv.generator(lambda d: "ok"), allow=0x03)
        fail("S11.4 an unknown allow policy was accepted")
    except ValueError:
        pass
    print("PASS S11.4 constants ALLOW_NONE 0x00, ALLOW_ALL 0x01, ALLOW_LIST 0x02; other values raise ValueError")

    alice = RNS.Identity()
    mallory = RNS.Identity()
    ok = srv.generator(lambda d: "ok")
    dest_in.register_request_handler("/none", ok, allow=D.ALLOW_NONE)
    dest_in.register_request_handler("/all", ok, allow=D.ALLOW_ALL)
    dest_in.register_request_handler("/list", ok, allow=D.ALLOW_LIST, allowed_list=[alice.hash])
    dest_in.register_request_handler("/default", ok)

    ini, resp = make_pair(lb, dest_in, dest_out)
    if not denied(lb, srv, ini, resp, "/none"):
        fail("S11.4 ALLOW_NONE answered a request")
    if not denied(lb, srv, ini, resp, "/default"):
        fail("S11.4 register_request_handler default policy answered a request (want ALLOW_NONE)")
    if not allowed(lb, srv, ini, resp, "/all"):
        fail("S11.4 ALLOW_ALL did not answer an unidentified initiator")
    if not denied(lb, srv, ini, resp, "/list"):
        fail("S11.4 ALLOW_LIST answered an initiator that had not identified")
    print("PASS S11.4 ALLOW_NONE (also the default) never answers; ALLOW_ALL answers an unidentified "
          "initiator; ALLOW_LIST refuses one")

    ini.identify(alice)
    ids = lb.wait_for(lambda: lb.packets(ini, context=P.LINKIDENTIFY), "LINKIDENTIFY packet")
    lb.wait_for(lambda: resp.get_remote_identity() is not None, "responder to record remote identity")
    if resp.get_remote_identity().hash != alice.hash:
        fail("S11.4 responder recorded the wrong remote identity")
    if ids[-1].raw[18] != 0xFB:
        fail("S11.4 identify() packet context is not LINKIDENTIFY 0xFB")
    if not allowed(lb, srv, ini, resp, "/list"):
        fail("S11.4 ALLOW_LIST did not answer an identified initiator in allowed_list")
    print("PASS S11.4 ALLOW_LIST answers after link.identify() (LINKIDENTIFY 0xFB) with an identity in allowed_list")

    ini2, resp2 = make_pair(lb, dest_in, dest_out)
    ini2.identify(mallory)
    lb.wait_for(lambda: resp2.get_remote_identity() is not None, "responder to record remote identity")
    if not denied(lb, srv, ini2, resp2, "/list"):
        fail("S11.4 ALLOW_LIST answered an identified initiator not in allowed_list")
    print("PASS S11.4 ALLOW_LIST refuses an identified initiator not in allowed_list")
    for l in (ini, resp, ini2, resp2):
        try: l.teardown()
        except Exception: pass


def main():
    print(f"verify_link_request_response.py against RNS {RNS.__version__}")
    init_minimal_rns()
    srv = None
    try:
        tmpdir = tempfile.mkdtemp(prefix="rns-verify-req-resp-files-")
        srv = Server()
        with Loopback() as lb:
            bob = RNS.Identity()
            dest_in = RNS.Destination(bob, RNS.Destination.IN, RNS.Destination.SINGLE, "verify_reqresp", "srv")
            dest_out = RNS.Destination(bob, RNS.Destination.OUT, RNS.Destination.SINGLE, "verify_reqresp", "srv")
            ini, resp = make_pair(lb, dest_in, dest_out)
            key = derive_link_key(ini, resp)
            verify_single(lb, srv, ini, resp, key, dest_in)
            verify_resource(lb, srv, ini, resp, key, dest_in)
            verify_file_response(lb, srv, ini, resp, key, dest_in, tmpdir)
            for l in (ini, resp):
                try: l.teardown()
                except Exception: pass
            verify_allow(lb, srv, dest_in, dest_out)
        # Reticulum.exit_handler() detaches stdout (RNS._detach_stdout), so
        # report success before it runs.
        print("ALL PASS", flush=True)
    finally:
        if srv is not None:
            srv.restore()
        try: RNS.Reticulum.exit_handler()
        except Exception: pass
        sys.stdout, sys.stderr = sys.__stdout__, sys.__stderr__  # exit_handler detaches stdout


if __name__ == "__main__":
    main()
