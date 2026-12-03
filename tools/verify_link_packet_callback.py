"""
Verifier for SPEC.md S13.3, Link.set_packet_callback delivery (RNS >= 1.6.2).

Since RNS 1.6.2 each link delivers inbound DATA packets to its packet
callback from a single per-link thread that drains a queue:

  1. Link.PACKET_MAX_PENDING = 2048.

  2. Callbacks run off the receive thread, one at a time, in arrival order.

  3. While a callback is blocked, the queue holds PACKET_MAX_PENDING
     packets; each further packet pushes out the OLDEST queued one and
     increments link.inbound_dropped. Once the callback resumes, it sees the
     newest PACKET_MAX_PENDING packets in order.

  4. Under PROVE_ALL every packet, dropped ones included, is proved when it
     is queued.

The link is the responder side, built with Link.validate_request from a
LINKREQUEST with fresh keys (link-request stamps are S6.1.1's verifier's
job, so enforcement is off for that one call). Inbound packets are
encrypted with the link's own key and fed to Link.receive.

Exit code 0 on PASS, non-zero on FAIL. Fails at RNS 1.6.1, which starts a
thread per packet and has no queue.
"""

from __future__ import annotations

import os
import sys
import tempfile
import threading
import time

import RNS
from RNS.Link import Link


def fail(msg: str) -> None:
    print(f"FAIL: {msg}")
    sys.exit(1)


def init_minimal_rns():
    cfg_dir = tempfile.mkdtemp(prefix="rns-verify-link-callback-")
    with open(os.path.join(cfg_dir, "config"), "w", encoding="utf-8") as f:
        f.write("[reticulum]\nenable_transport = No\nshare_instance = No\n")
    return RNS.Reticulum(configdir=cfg_dir, loglevel=0)


def responder_link(aspect, proof_strategy=RNS.Destination.PROVE_NONE):
    dst = RNS.Destination(RNS.Identity(), RNS.Destination.IN, RNS.Destination.SINGLE,
                          "verify_link_callback", aspect)
    dst.set_proof_strategy(proof_strategy)
    x = RNS.Cryptography.X25519PrivateKey.generate().public_key().public_bytes()
    e = RNS.Cryptography.Ed25519PrivateKey.generate().public_key().public_bytes()
    req = RNS.Packet(dst, x + e, packet_type=RNS.Packet.LINKREQUEST)
    req.pack()
    inbound = RNS.Packet(None, req.raw)
    inbound.unpack()
    inbound.destination = dst
    T = RNS.Transport
    T.LR_STAMPS_ENFORCED = False
    try:
        link = Link.validate_request(dst, inbound.data, inbound)
    finally:
        T.LR_STAMPS_ENFORCED = True
    if link is None:
        fail("setup: Link.validate_request refused the test LINKREQUEST")
    return link


def feed(link, payload):
    out = RNS.Packet(link, payload)
    out.pack()
    pkt = RNS.Packet(None, out.raw)
    pkt.unpack()
    pkt.receiving_interface = link.attached_interface
    link.receive(pkt)


def verify_constant():
    if Link.PACKET_MAX_PENDING != 2048:
        fail(f"S13.3 Link.PACKET_MAX_PENDING = {Link.PACKET_MAX_PENDING}, want 2048")
    print("PASS S13.3 Link.PACKET_MAX_PENDING = 2048")


def verify_order():
    link = responder_link("order")
    n = 300
    got, threads = [], set()
    active, peak = [0], [0]
    lock = threading.Lock()
    done = threading.Event()

    def cb(message, packet):
        with lock:
            active[0] += 1
            peak[0] = max(peak[0], active[0])
        threads.add(threading.get_ident())
        time.sleep(0.001)
        got.append(int.from_bytes(message, "big"))
        with lock:
            active[0] -= 1
        if len(got) == n:
            done.set()

    link.set_packet_callback(cb)
    main = threading.get_ident()
    for i in range(n):
        feed(link, i.to_bytes(2, "big"))
    if not done.wait(30):
        fail(f"S13.3 only {len(got)} of {n} callbacks ran")
    link.status = Link.CLOSED

    if got != list(range(n)):
        fail("S13.3 callbacks did not run in arrival order")
    if peak[0] != 1:
        fail(f"S13.3 up to {peak[0]} callbacks ran concurrently, want 1")
    if main in threads:
        fail("S13.3 a callback ran on the receive thread")
    if len(threads) != 1:
        fail(f"S13.3 callbacks ran on {len(threads)} threads, want one per link")
    if link.inbound_dropped != 0:
        fail(f"S13.3 inbound_dropped = {link.inbound_dropped} with no overflow")
    print(f"PASS S13.3 {n} packets: callbacks one at a time, in order, on one thread off the receive thread")


def verify_overflow():
    link = responder_link("overflow", RNS.Destination.PROVE_ALL)
    cap = Link.PACKET_MAX_PENDING
    extra = 10
    got, proved = [], []
    entered, release, done = threading.Event(), threading.Event(), threading.Event()
    total = 1 + cap

    def cb(message, packet):
        seq = int.from_bytes(message, "big")
        if seq == 0:
            entered.set()
            release.wait(60)
        got.append(seq)
        if len(got) == total:
            done.set()

    link.set_packet_callback(cb)
    # Packet uses __slots__, so count proofs by patching the class.
    real_prove = RNS.Packet.prove
    RNS.Packet.prove = lambda self, destination=None: proved.append(self.packet_hash)
    try:
        feed(link, (0).to_bytes(2, "big"))
        if not entered.wait(10):
            fail("S13.3 the first callback never ran")
        # The callback is now blocked on packet 0, which has left the queue.
        for i in range(1, 1 + cap + extra):
            feed(link, i.to_bytes(2, "big"))
    finally:
        RNS.Packet.prove = real_prove
    if link.inbound_dropped != extra:
        fail(f"S13.3 {cap + extra} packets queued behind a blocked callback: "
             f"inbound_dropped = {link.inbound_dropped}, want {extra}")
    release.set()
    if not done.wait(60):
        fail(f"S13.3 only {len(got)} of {total} callbacks ran after release")
    time.sleep(0.3)
    link.status = Link.CLOSED

    want = [0] + list(range(1 + extra, 1 + cap + extra))
    if got != want:
        dropped = sorted(set(range(1 + cap + extra)) - set(got))
        fail(f"S13.3 after overflow the callback saw {len(got)} packets; dropped {dropped[:12]}..., "
             f"want the oldest {extra} (1..{extra}) dropped")
    if len(set(proved)) != 1 + cap + extra:
        fail(f"S13.3 PROVE_ALL: {len(proved)} of {1 + cap + extra} packets proved, want all, dropped ones included")
    print(f"PASS S13.3 overflow: {cap} queued behind a blocked callback, {extra} more pushed out the "
          f"oldest {extra} (inbound_dropped = {extra}); all {1 + cap + extra} proved under PROVE_ALL")


def main():
    print(f"verify_link_packet_callback.py against RNS {RNS.__version__}")
    if not hasattr(Link, "PACKET_MAX_PENDING"):
        fail("S13.3 this RNS has no per-link callback queue (added in RNS 1.6.2)")
    init_minimal_rns()
    real_outbound = RNS.Transport.outbound
    RNS.Transport.outbound = staticmethod(lambda packet: True)
    try:
        verify_constant()
        verify_order()
        verify_overflow()
    finally:
        RNS.Transport.outbound = real_outbound
        try: RNS.Reticulum.exit_handler()
        except Exception: pass
        sys.stdout, sys.stderr = sys.__stdout__, sys.__stderr__  # exit_handler detaches stdout
    print("ALL PASS")


if __name__ == "__main__":
    main()
