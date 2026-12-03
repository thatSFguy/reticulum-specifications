"""
Verifier for SPEC.md S6.1 link-request stamps (RNS >= 1.6).

Since RNS 1.6 an initiator may make its ephemeral X25519 public key a
*stamped key*: SHA-256(dest_hash || initiator_Ed25519_pub || X25519_pub)
meets the target for the link cost the destination announced in its S4.7
trailer. The LINKREQUEST layout does not change; the stamp is the key.

  1. Defaults (RNS >= 1.6.2): STAMP_LRS on, ALWAYS_STAMP_LRS on,
     LR_STAMPS_ENFORCED on, LR_COST 12.5, LINK_COST_CAP 40;
     Link.STAMP_FAILURE = 0x04. (Through 1.6.1 the middle two were off.)

  2. Initiator, destination announced lr_cost 6: the LINKREQUEST is still
     64 or 67 bytes, and its X25519 key is valid against
     material = dest_hash || initiator_Ed25519_pub at cost 6.

  3. Initiator, no announced cost: stamped at LR_COST 12.5 (ALWAYS_STAMP_LRS,
     the default since 1.6.2). With ALWAYS_STAMP_LRS off it is not stamped.

  4. Responder default: a destination with no link cost set still requires
     LR_COST (get_link_cost falls back to it), so under the 1.6.2 defaults
     an unstamped LINKREQUEST to any destination is refused.

  5. Responder, Link.validate_request: with LR_STAMPS_ENFORCED a request
     below owner.get_link_cost() is refused (returns None) and a stamped
     one is accepted; with enforcement off (the default through 1.6.1)
     both are accepted and the measured value is recorded on
     link.stamp_cost.

Exit code 0 on PASS, non-zero on FAIL. Fails at RNS 1.5.7.
"""

from __future__ import annotations

import hashlib
import os
import sys
import tempfile
import time

import RNS
from RNS.Link import Link


def fail(msg: str) -> None:
    print(f"FAIL: {msg}")
    sys.exit(1)


def init_minimal_rns():
    cfg_dir = tempfile.mkdtemp(prefix="rns-verify-lr-stamp-")
    with open(os.path.join(cfg_dir, "config"), "w", encoding="utf-8") as f:
        f.write("[reticulum]\nenable_transport = No\nshare_instance = No\n")
    return RNS.Reticulum(configdir=cfg_dir, loglevel=0)


class Capture:
    """Swallow outbound packets, keeping the LINKREQUESTs."""
    def __init__(self):
        self.requests = []
        self.real = RNS.Transport.outbound

    def __enter__(self):
        def fake_outbound(packet):
            if packet.packet_type == RNS.Packet.LINKREQUEST:
                self.requests.append(packet)
            return True
        RNS.Transport.outbound = staticmethod(fake_outbound)
        return self

    def __exit__(self, *a):
        RNS.Transport.outbound = self.real


def responder(aspect):
    bob_id = RNS.Identity()
    bob_in = RNS.Destination(bob_id, RNS.Destination.IN, RNS.Destination.SINGLE, "verify_lr_stamp", aspect)
    bob_out = RNS.Destination(bob_id, RNS.Destination.OUT, RNS.Destination.SINGLE, "verify_lr_stamp", aspect)
    return bob_id, bob_in, bob_out


def send_request(bob_id, bob_out, lr_cost):
    RNS.Identity.remember(os.urandom(32), bob_out.hash, bob_id.get_public_key(), None, lr_cost=lr_cost)
    with Capture() as cap:
        link = Link(destination=bob_out)
        deadline = time.time() + 60
        while not cap.requests and time.time() < deadline:
            time.sleep(0.05)
    if not cap.requests:
        fail(f"S6.1 no LINKREQUEST was emitted for lr_cost={lr_cost!r}")
    return link, cap.requests[0]


def verify_defaults():
    T = RNS.Transport
    got = (T.STAMP_LRS, T.ALWAYS_STAMP_LRS, T.LR_STAMPS_ENFORCED, T.LR_COST, T.LINK_COST_CAP, T.LINK_STAMP_TIMEOUT)
    if got != (True, True, True, 12.5, 40, 15):
        fail(f"S6.1 (STAMP_LRS, ALWAYS_STAMP_LRS, LR_STAMPS_ENFORCED, LR_COST, LINK_COST_CAP, LINK_STAMP_TIMEOUT) = {got}")
    if Link.STAMP_FAILURE != 0x04:
        fail(f"S6.7.4 Link.STAMP_FAILURE = {Link.STAMP_FAILURE!r}, want 0x04")
    print("PASS S6.1 defaults: always stamp LRs, enforcement on, LR_COST 12.5, cap 40; STAMP_FAILURE 0x04")


def verify_initiator():
    bob_id, bob_in, bob_out = responder("stamped")
    link, req = send_request(bob_id, bob_out, 6.0)
    body = req.data
    if len(body) not in (64, 67):
        fail(f"S6.1 stamped LINKREQUEST body is {len(body)} bytes, want 64 or 67")
    x_pub, ed_pub = body[:32], body[32:64]
    if x_pub != link.pub_bytes or ed_pub != link.sig_pub_bytes:
        fail("S6.1 LINKREQUEST keys are not the link's ephemeral keys")
    material = bob_out.hash + ed_pub
    if not RNS.Stamps.stamp_valid(x_pub, 6.0, material):
        fail("S6.1 initiator X25519 key does not meet the announced link cost 6")
    lz = 256 - int.from_bytes(hashlib.sha256(material + x_pub).digest(), "big").bit_length()
    print(f"PASS S6.1 stamped LINKREQUEST: {len(body)}-byte body, X25519 key meets cost 6 over "
          f"dest_hash||Ed25519_pub ({lz} leading zero bits)")

    _, bob_in2, bob_out2 = responder("plain")
    bob_id2 = bob_out2.identity
    link2, req2 = send_request(bob_id2, bob_out2, None)
    T = RNS.Transport
    if link2.stamp_cost != T.LR_COST:
        fail(f"S6.1 no announced cost: link.stamp_cost = {link2.stamp_cost!r}, want LR_COST {T.LR_COST}")
    if not RNS.Stamps.stamp_valid(req2.data[:32], T.LR_COST, bob_out2.hash + req2.data[32:64]):
        fail("S6.1 no announced cost: X25519 key does not meet LR_COST")
    print("PASS S6.1 no announced lr_cost: stamped at LR_COST 12.5 (ALWAYS_STAMP_LRS)")

    _, bob_in3, bob_out3 = responder("legacy")
    T.ALWAYS_STAMP_LRS = False
    try:
        link3, _ = send_request(bob_out3.identity, bob_out3, None)
    finally:
        T.ALWAYS_STAMP_LRS = True
    if link3.stamp_cost is not None:
        fail(f"S6.1 ALWAYS_STAMP_LRS off, no announced cost, yet link.stamp_cost = {link3.stamp_cost!r}")
    print("PASS S6.1 with ALWAYS_STAMP_LRS off (the default through 1.6.1) and no announced cost: not stamped")
    return bob_in, req, bob_in2, req2


def validate(owner, req):
    inbound = RNS.Packet(None, req.raw)
    inbound.unpack()
    inbound.destination = owner
    with Capture():
        return Link.validate_request(owner, inbound.data, inbound)


def verify_responder(bob_in, stamped_req, bob_in2, plain_req):
    T = RNS.Transport
    bob_in.set_link_cost(6.0)

    # A request that misses cost 6 against bob_in. Reuse the unstamped
    # request's key material only if it happens to miss; otherwise draw
    # fresh ephemeral keys until one does.
    while True:
        x = RNS.Cryptography.X25519PrivateKey.generate().public_key().public_bytes()
        e = RNS.Cryptography.Ed25519PrivateKey.generate().public_key().public_bytes()
        if not RNS.Stamps.stamp_valid(x, 6.0, bob_in.hash + e):
            break
    weak = RNS.Packet(bob_in, x + e, packet_type=RNS.Packet.LINKREQUEST)
    weak.pack()

    # bob_in2 never had a link cost set: it falls back to LR_COST, and the
    # default enforcement refuses a request below that.
    if bob_in2.get_link_cost() != T.LR_COST:
        fail(f"S6.1 get_link_cost() with none set = {bob_in2.get_link_cost()!r}, want LR_COST")
    while True:
        x2 = RNS.Cryptography.X25519PrivateKey.generate().public_key().public_bytes()
        e2 = RNS.Cryptography.Ed25519PrivateKey.generate().public_key().public_bytes()
        if not RNS.Stamps.stamp_valid(x2, T.LR_COST, bob_in2.hash + e2):
            break
    weak2 = RNS.Packet(bob_in2, x2 + e2, packet_type=RNS.Packet.LINKREQUEST)
    weak2.pack()
    if validate(bob_in2, weak2) is not None:
        fail("S6.1 default: an unstamped LINKREQUEST to a destination with no link cost set was accepted")
    if validate(bob_in2, plain_req) is None:
        fail("S6.1 default: a LINKREQUEST stamped at LR_COST was refused")
    print("PASS S6.1 default: no link cost set -> LR_COST 12.5 required; unstamped request refused")

    if validate(bob_in, weak) is not None:
        fail("S6.1 enforced: a LINKREQUEST below the link cost was accepted")
    link = validate(bob_in, stamped_req)
    if link is None:
        fail("S6.1 enforced: a stamped LINKREQUEST meeting the cost was refused")
    if not link.stamp_cost >= 6.0:
        fail(f"S6.1 accepted link records stamp_cost {link.stamp_cost!r}, want >= 6")
    print("PASS S6.1 LR_STAMPS_ENFORCED: below-cost request refused, stamped request accepted")

    T.LR_STAMPS_ENFORCED = False
    try:
        link = validate(bob_in, weak)
    finally:
        T.LR_STAMPS_ENFORCED = True
    if link is None:
        fail("S6.1 not enforced: a below-cost LINKREQUEST was refused")
    if link.stamp_cost is None or link.stamp_cost >= 6.0:
        fail(f"S6.1 not enforced: recorded stamp_cost {link.stamp_cost!r}, want the measured value below 6")
    print(f"PASS S6.1 not enforced (the default through 1.6.1): below-cost request accepted, value {link.stamp_cost} recorded")


def main():
    print(f"verify_link_request_stamp.py against RNS {RNS.__version__}")
    if not hasattr(RNS.Transport, "LR_STAMPS_ENFORCED"):
        fail("S6.1 this RNS has no link-request stamps (added in RNS 1.6)")
    init_minimal_rns()
    try:
        verify_defaults()
        bob_in, req, bob_in2, req2 = verify_initiator()
        verify_responder(bob_in, req, bob_in2, req2)
    finally:
        try: RNS.Reticulum.exit_handler()
        except Exception: pass
        sys.stdout, sys.stderr = sys.__stdout__, sys.__stderr__  # exit_handler detaches stdout
    print("ALL PASS")


if __name__ == "__main__":
    main()
