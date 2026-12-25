"""
Verifier for SPEC.md S10.1, S10.4, S10.5, S10.6, S10.9, S10.10 and S11.5: Resource
timers, advertisement handling and the RequestReceipt states.

Part 1 runs the real Resource watchdog on a fake clock (no waiting):

  1. S10.4  unanswered advertisement: re-sent every timeout + 1 s, 4 times,
            then RESOURCE_ICL and FAILED after the fifth wait.
  2. S10.10 sender, parts moving: cancelled max_wait = rtt*6*16 + 10 + 68 s
            after the last activity. Each answered RESOURCE_REQ restarts it,
            so the transfer may run far longer than max_wait in total.
  3. S10.10 sender, all parts sent: waits 3*rtt + 10 s for the proof, four times.
  4. S10.10 receiver: re-request timeout computed from the expected in-flight
            rate (EIFR), not from the link RTT; the HMU term; the first-round
            form without the bits conversion; +0.5 s per retry; window and
            window_max shrink; RESOURCE_RCL after 16 retries.

Part 2 uses a real Link pair (loopback from verify_link_request_response.py):

  5. S10.1  a DIRECT LXMF message becomes a Resource exactly when its plaintext
            container exceeds the class constant Link.MDU (431), whatever the
            link negotiated; S10.4 link.mdu formula.
  6. S10.5  a repeated advertisement for a transfer in progress is ignored.
  7. S10.9  ACCEPT_NONE answers nothing; ACCEPT_APP refusing answers RCL; an
            advertisement that does not unpack tears the link down.
  8. S10.6  a transfer has no per-packet PROOFs: only the final RESOURCE_PRF.
  9. S11.5  RECEIVING starts when the response advertisement is accepted and
            is immune to the request timeout; a response Resource that then
            fails does not fire failed_callback; a Resource request starts its
            response timeout when the request transfer concludes.

Exit code 0 on PASS, non-zero on FAIL.
"""

from __future__ import annotations

import os
import sys
import threading
import time as _time
import types

import RNS
import LXMF
from RNS.Link import Link
from RNS.Resource import Resource
from RNS.vendor import umsgpack

from verify_link_request_response import Loopback, init_minimal_rns, make_pair

RM = sys.modules["RNS.Resource"]
P = RNS.Packet
SDU = 464


def fail(msg: str) -> None:
    print(f"FAIL: {msg}")
    sys.exit(1)


def near(a, b, tol=0.01):
    return abs(a - b) <= tol


# ------------------------------------------------- part 1: fake clock

class Clock:
    t = 0.0
    at = []      # [(time, callable)] fired as the clock passes them

    @staticmethod
    def time():
        return Clock.t

    @staticmethod
    def sleep(s):
        Clock.t += max(s, 0) + 1e-6
        if Clock.t > 1e6:
            fail("watchdog still running after 1e6 simulated seconds")
        while Clock.at and Clock.at[0][0] <= Clock.t:
            Clock.at.pop(0)[1]()


sent = []        # (time, context) of every packet the Resource sends


class FakePacket:
    def __init__(self, link, data, context=None, packet_type=None):
        self.context, self.packet_hash = context, b""

    def pack(self): pass

    def send(self): sent.append((Clock.t, self.context))


for _n in ("RESOURCE_ADV", "RESOURCE_ICL", "RESOURCE_RCL", "RESOURCE_REQ", "RESOURCE_PRF", "PROOF"):
    setattr(FakePacket, _n, getattr(P, _n))


class RNSProxy:
    Packet = FakePacket
    Transport = types.SimpleNamespace(cache_request=lambda h, link: sent.append((Clock.t, "cache")))

    def __getattr__(self, name):
        return getattr(RNS, name)


class FakeAdv:
    COLLISION_GUARD_SIZE = RM.ResourceAdvertisement.COLLISION_GUARD_SIZE

    def __init__(self, resource, mdu=None): pass

    def pack(self): return b""


def resource(initiator, link_rtt, status, **kw):
    """A real Resource on a stub link, built by the real constructor."""
    link = types.SimpleNamespace(
        rtt=link_rtt, mtu=500, mdu=431, status=Link.ACTIVE, establishment_cost=300,
        traffic_timeout_factor=Link.TRAFFIC_TIMEOUT_FACTOR, expected_rate=None,
        incoming_resources=[], outgoing_resources=[])
    r = Resource(None, link)
    r.initiator, r.status, r.hash, r.callback = initiator, status, b"\x11" * 32, None
    r.next_segment = None
    r.last_activity = Clock.t
    r.window, r.window_min = Resource.WINDOW, Resource.WINDOW_MIN
    r.window_max, r.window_flexibility = Resource.WINDOW_MAX_SLOW, Resource.WINDOW_FLEXIBILITY
    r.waiting_for_hmu, r.outstanding_parts = False, 0
    for k, v in kw.items():
        setattr(r, k, v)
    if r.sdu != SDU:
        fail(f"setup: sdu {r.sdu}, want {SDU}")
    return r


def run(r):
    sent.clear()
    r._Resource__watchdog_job()
    return list(sent)


def verify_adv_retry():
    rtt = 2.0
    r = resource(True, rtt, Resource.ADVERTISED, adv_sent=Clock.t, retries_left=Resource.MAX_ADV_RETRIES)
    t0, step = Clock.t, rtt * 6 + 1
    got = [(t - t0, c) for t, c in run(r)]
    want = [(step * i, P.RESOURCE_ADV) for i in (1, 2, 3, 4)] + [(step * 5, P.RESOURCE_ICL)]
    if len(got) != 5 or any(c != wc or not near(t, wt) for (t, c), (wt, wc) in zip(got, want)):
        fail(f"S10.4 advertisement retries: got {got}, want {want}")
    if r.status != Resource.FAILED:
        fail(f"S10.4 status after the last retry is {r.status}, want FAILED")
    print(f"PASS S10.4 advertisement re-sent every rtt*6 + 1 s ({step:.0f} s at rtt 2 s), 4 times; "
          f"RESOURCE_ICL and FAILED after the fifth wait")


def verify_sender_idle():
    rtt = 7.3
    max_wait = rtt * 6 * 16 + 10 + 68
    r = resource(True, rtt, Resource.TRANSFERRING, rtt=rtt)
    t0 = Clock.t
    got = run(r)
    if [c for _, c in got] != [P.RESOURCE_ICL] or not near(got[0][0] - t0, max_wait):
        fail(f"S10.10 sender idle: got {[(t - t0, c) for t, c in got]}, want ICL at {max_wait}")

    # Three answered requests, each 700 s after the last activity.
    r = resource(True, rtt, Resource.TRANSFERRING, rtt=rtt, sent_parts=0, adv_sent=Clock.t)
    r._Resource__progress_callback = None
    part = lambda i: types.SimpleNamespace(map_hash=bytes([i]) * 4, sent=False, send=lambda: None, resend=lambda: None)
    r.parts = [part(i) for i in range(40)]
    t0 = Clock.t
    Clock.at = [(t0 + 700 * (i + 1), lambda i=i: r.request(b"\x00" + r.hash + bytes([i]) * 4)) for i in range(3)]
    got = run(r)
    if [c for _, c in got] != [P.RESOURCE_ICL] or not near(got[0][0] - t0, 2100 + max_wait, 1.1):
        fail(f"S10.10 sender with progress: got {[(t - t0, c) for t, c in got]}, want ICL near {2100 + max_wait}")
    print(f"PASS S10.10 sender: ICL {max_wait:.1f} s after the last activity at rtt 7.3 s; answered requests "
          f"restart it (still alive at {2100 + max_wait - 1:.0f} s), so it is idle time, not total time")


def verify_proof_wait():
    rtt = 7.3
    r = resource(True, rtt, Resource.AWAITING_PROOF, rtt=rtt, last_part_sent=Clock.t, retries_left=3,
                 expected_proof=b"")
    t0, step = Clock.t, rtt * 3 + 10
    got = [(round(t - t0, 1), c) for t, c in run(r)]
    want = [(round(step * i, 1), "cache") for i in (1, 2, 3)] + [(round(step * 4, 1), P.RESOURCE_ICL)]
    if got != want:
        fail(f"S10.10 proof wait: got {got}, want {want}")
    print(f"PASS S10.10 sender awaiting proof: rtt*3 + 10 s ({step:.1f} s), four times, then RESOURCE_ICL")


def verify_receiver_timeout():
    def first_timeout(link_rtt=7.3, **kw):
        r = resource(False, link_rtt, Resource.TRANSFERRING, **kw)
        times = []

        def rerequest():
            times.append((Clock.t - t0, r.window, r.window_max))
            r.last_activity = Clock.t
        r.request_next = rerequest
        t0 = Clock.t
        got = run(r)
        return times, got, r

    rate = 40.0      # bytes per second, about what a slow LoRa path delivers
    eifr = rate * 8
    kw = dict(outstanding_parts=4, req_resp_rtt_rate=1, req_data_rtt_rate=rate,
              part_timeout_factor=Resource.PART_TIMEOUT_FACTOR_AFTER_RTT)
    want = 2 * (4 * SDU * 8) / eifr + 0.25
    for link_rtt in (0.5, 7.3):
        times, got, r = first_timeout(link_rtt, **kw)
        if not near(times[0][0], want):
            fail(f"S10.10 receiver timeout {times[0][0]:.2f} s at link rtt {link_rtt}, want {want:.2f} s from EIFR")
    if len(times) != 16 or [c for _, c in got] != [P.RESOURCE_RCL] or r.status != Resource.FAILED:
        fail(f"S10.10 receiver gave up after {len(times)} re-requests with {got}, want 16 then RCL")
    if not near(times[1][0] - times[0][0], want + 0.5):
        fail("S10.10 second receiver timeout is not 0.5 s longer than the first")
    shrink = [(w, m) for _, w, m in times[:3]]
    if shrink != [(3, 8), (2, 6), (2, 6)]:
        fail(f"S10.10 (window, window_max) after timeouts from (4, 10): {shrink}, want (3,8) (2,6) (2,6)")

    times, _, _ = first_timeout(waiting_for_hmu=True, **kw)
    if not near(times[0][0], want + 3.5 * SDU * 8 / eifr):
        fail(f"S10.10 receiver timeout while waiting for an HMU: {times[0][0]:.2f} s")

    # First round: no rate measured yet.
    boot = 300 * 8 / 7.3                      # link.establishment_cost * 8 / rtt
    times, _, _ = first_timeout(outstanding_parts=4)
    if not near(times[0][0], 4 * (3 * SDU) / boot + 0.25):
        fail(f"S10.10 first-round receiver timeout {times[0][0]:.2f} s, want 4*(3*sdu)/eifr + 0.25")
    times, _, _ = first_timeout(outstanding_parts=4, previous_eifr=1000.0)
    if not near(times[0][0], 4 * (3 * SDU) / 1000.0 + 0.25):
        fail("S10.10 first-round timeout does not use the previous resource's EIFR")
    print(f"PASS S10.10 receiver: re-request after 2*(outstanding*sdu*8)/eifr + 0.25 s ({want:.1f} s at 40 B/s, "
          f"same at link rtt 0.5 and 7.3 s), +3.5*sdu*8/eifr for an HMU, +0.5 s per retry; window 4->3->2, "
          f"window_max 10->8->6; RCL after 16; first round uses 4*(3*sdu)/eifr without the *8")


# ------------------------------------------------- part 2: live links

def verify_thresholds():
    for mtu, want in ((500, 431), (1064, 991), (8192, 8111)):
        l = types.SimpleNamespace(mtu=mtu)
        Link.update_mdu(l)
        if l.mdu != want or l.mdu != (mtu - 1 - 19 - 48) // 16 * 16 - 1:
            fail(f"S10.4 link.mdu at mtu {mtu} = {l.mdu}, want {want}")

    src = RNS.Destination(RNS.Identity(), RNS.Destination.IN, RNS.Destination.SINGLE, "lxmf", "delivery")
    dst = RNS.Destination(RNS.Identity(), RNS.Destination.OUT, RNS.Destination.SINGLE, "lxmf", "delivery")
    edge = {}
    for n in range(250, 400):
        m = LXMF.LXMessage(dst, src, "x" * n, desired_method=LXMF.LXMessage.DIRECT)
        m.pack()
        want = LXMF.LXMessage.RESOURCE if len(m.packed) > Link.MDU else LXMF.LXMessage.PACKET
        if m.representation != want:
            fail(f"S10.1 container of {len(m.packed)} B: representation {m.representation}, want {want}")
        edge[m.representation] = edge.get(m.representation, 0) + 1
    if len(edge) != 2 or LXMF.LXMessage.LINK_PACKET_MAX_CONTENT != 319:
        fail(f"S10.1 threshold not crossed, or LINK_PACKET_MAX_CONTENT != 319: {edge}")
    print("PASS S10.1 DIRECT LXMF uses a Resource exactly when the plaintext container is over Link.MDU = 431 B; "
          "S10.4 link.mdu = floor((mtu-1-19-48)/16)*16 - 1 (431, 991, 8111 at mtu 500, 1064, 8192)")


def deliver(link, pkt):
    raw = RNS.Packet(None, bytes(pkt.raw))
    raw.unpack()
    raw.link = link
    link.receive(raw)


def verify_advertisements(lb, dest_in, dest_out):
    ini, resp = make_pair(lb, dest_in, dest_out)
    resp.set_resource_strategy(Link.ACCEPT_ALL)
    lb.peer[id(resp)] = None                       # the sender never hears the requests
    Resource(os.urandom(3000), ini)
    lb.wait_for(lambda: lb.packets(resp, context=P.RESOURCE_REQ), "first RESOURCE_REQ")
    first = resp.incoming_resources[0]
    adv = lb.packets(ini, context=P.RESOURCE_ADV)[0]
    before = len(lb.packets(resp))
    deliver(resp, adv)
    if resp.incoming_resources != [first] or len(lb.packets(resp)) != before:
        fail("S10.5 a repeated advertisement restarted the transfer or was answered")
    print("PASS S10.5 repeated advertisement for a transfer in progress: ignored, nothing sent, progress kept")

    for strategy, callback, want, what in (
            (Link.ACCEPT_NONE, None, 0, "ACCEPT_NONE"),
            (Link.ACCEPT_APP, None, 0, "ACCEPT_APP without a callback"),
            (Link.ACCEPT_APP, lambda a: False, 1, "ACCEPT_APP refusing")):
        ini, resp = make_pair(lb, dest_in, dest_out)
        resp.set_resource_strategy(strategy)
        resp.set_resource_callback(callback)
        lb.peer[id(ini)] = None                    # delivered by hand, synchronously
        r = Resource(os.urandom(1000), ini)
        lb.wait_for(lambda: lb.packets(ini, context=P.RESOURCE_ADV), "RESOURCE_ADV")
        deliver(resp, lb.packets(ini, context=P.RESOURCE_ADV)[0])
        n = len(lb.packets(resp, context=P.RESOURCE_RCL))
        if n != want:
            fail(f"S10.9 {what}: {n} RCL packets, want {want}")
        if want:
            lb.wait_for(lambda: r.status == Resource.REJECTED, "sender status REJECTED")
    print("PASS S10.9 ACCEPT_NONE (and ACCEPT_APP with no callback): no answer; ACCEPT_APP refusing: RCL")

    good = dict(t=100, d=100, n=1, h=b"\x01" * 32, r=b"\x02" * 4, o=b"\x01" * 32, i=1, l=1, q=None, f=1, m=b"\x03" * 4)
    missing = {k: v for k, v in good.items() if k != "q"}
    for body, what in ((b"\xc1junk", "not msgpack"), (umsgpack.packb(missing), "key missing, hash readable"),
                       (umsgpack.packb(dict(good, t=4 * 1024 * 1024)), "t above 3 * MAX_EFFICIENT_SIZE")):
        ini, resp = make_pair(lb, dest_in, dest_out)
        resp.set_resource_strategy(Link.ACCEPT_ALL)
        lb.peer[id(ini)] = None
        pkt = RNS.Packet(ini, body, context=P.RESOURCE_ADV)
        pkt.send()
        deliver(resp, pkt)
        if resp.status != Link.CLOSED or lb.packets(resp, context=P.RESOURCE_RCL):
            fail(f"S10.9 malformed advertisement ({what}): link status {resp.status}, want CLOSED and no RCL")
        if not lb.packets(resp, context=P.LINKCLOSE):
            fail(f"S10.9 malformed advertisement ({what}): no LINKCLOSE sent")
    print("PASS S10.9 an advertisement that does not unpack closes the link (LINKCLOSE), with no RCL")


def verify_no_part_proofs(lb, dest_in, dest_out):
    ini, resp = make_pair(lb, dest_in, dest_out)
    resp.set_resource_strategy(Link.ACCEPT_ALL)
    r = Resource(os.urandom(3000), ini)
    lb.wait_for(lambda: r.status == Resource.COMPLETE, "transfer to complete")
    if len(lb.packets(ini, context=P.RESOURCE)) < 6:
        fail("S10.6 setup: expected at least 6 parts")
    proofs = [p.context for l in (ini, resp) for p in lb.packets(l, ptype=P.PROOF) if p.context != P.LRPROOF]
    if proofs != [P.RESOURCE_PRF]:
        fail(f"S10.6 PROOF packets during a transfer have contexts {proofs}, want one RESOURCE_PRF only")
    print("PASS S10.6 no per-packet PROOF for the advertisement, requests or parts; one RESOURCE_PRF at the end")


def verify_receipt_states(lb, dest_in, dest_out):
    if [getattr(RNS.RequestReceipt, n) for n in ("FAILED", "SENT", "DELIVERED", "RECEIVING", "READY")] != [0, 1, 2, 3, 4]:
        fail("S11.5 RequestReceipt state values changed")
    dest_in.register_request_handler("/big", lambda p, d, r, l, i, t: os.urandom(3000), allow=RNS.Destination.ALLOW_ALL)
    dest_in.register_request_handler("/none", lambda p, d, r, l, i, t: None, allow=RNS.Destination.ALLOW_ALL)

    # Single-packet request, Resource response stalled right after its advertisement.
    ini, resp = make_pair(lb, dest_in, dest_out)
    failed = threading.Event()
    real_req = Resource.request_next
    Resource.request_next = lambda self: None if self.link is ini else real_req(self)
    try:
        rec = ini.request("/big", failed_callback=lambda r: failed.set(), timeout=1)
        lb.wait_for(lambda: rec.status == RNS.RequestReceipt.RECEIVING, "RECEIVING")
        if ini.incoming_resources[0].received_count != 0:
            fail("S11.5 setup: parts arrived before the RECEIVING check")
        rec.request_timed_out(None)                # what the request timer calls
        if rec.status != RNS.RequestReceipt.RECEIVING or failed.is_set():
            fail("S11.5 the request timeout still applies in RECEIVING")
        ini.incoming_resources[0].cancel()
        _time.sleep(0.2)
        if rec.status != RNS.RequestReceipt.RECEIVING or failed.is_set() or rec not in ini.pending_requests:
            fail(f"S11.5 failed response Resource: status {rec.status}, failed_callback {failed.is_set()}; "
                 "upstream used to leave the receipt in RECEIVING")
    finally:
        Resource.request_next = real_req
    print("PASS S11.5 RECEIVING from the accepted response advertisement (no part yet); the request timeout no "
          "longer applies; a response Resource that fails leaves the receipt in RECEIVING, failed_callback unfired")

    # Request sent as a Resource, never answered.
    ini, resp = make_pair(lb, dest_in, dest_out)
    failed = threading.Event()
    lb.peer[id(ini)] = None
    rec = ini.request("/none", data=os.urandom(2000), failed_callback=lambda r: failed.set(), timeout=1.0)
    _time.sleep(1.2)
    if rec.started_at is not None or rec.status != RNS.RequestReceipt.SENT or failed.is_set():
        fail("S11.5 the response timeout ran while the request Resource was still being sent")
    lb.peer[id(ini)] = resp
    deliver(resp, lb.packets(ini, context=P.RESOURCE_ADV)[0])
    lb.wait_for(lambda: rec.status == RNS.RequestReceipt.DELIVERED, "DELIVERED")
    if rec.started_at is None:
        fail("S11.5 started_at not set when the request Resource concluded")
    if not failed.wait(5) or not 0.9 <= rec.concluded_at - rec.started_at <= 2.0:
        fail("S11.5 the response timeout did not run from the end of the request Resource")
    print("PASS S11.5 Resource request: SENT with no timeout running until the transfer concludes, then "
          "DELIVERED, then FAILED one timeout later")


def main():
    print(f"verify_resource_timing.py against RNS {RNS.__version__} / LXMF {LXMF.__version__}")
    init_minimal_rns()
    try:
        saved = (RM.time, RM.sleep, RM.RNS, RM.ResourceAdvertisement)
        RM.time, RM.sleep, RM.RNS, RM.ResourceAdvertisement = Clock, Clock.sleep, RNSProxy(), FakeAdv
        try:
            verify_adv_retry()
            verify_sender_idle()
            verify_proof_wait()
            verify_receiver_timeout()
        finally:
            RM.time, RM.sleep, RM.RNS, RM.ResourceAdvertisement = saved

        verify_thresholds()
        with Loopback() as lb:
            bob = RNS.Identity()
            dest_in = RNS.Destination(bob, RNS.Destination.IN, RNS.Destination.SINGLE, "verify_restiming", "srv")
            dest_out = RNS.Destination(bob, RNS.Destination.OUT, RNS.Destination.SINGLE, "verify_restiming", "srv")
            verify_advertisements(lb, dest_in, dest_out)
            verify_no_part_proofs(lb, dest_in, dest_out)
            verify_receipt_states(lb, dest_in, dest_out)
        print("ALL PASS", flush=True)
    finally:
        try: RNS.Reticulum.exit_handler()
        except Exception: pass
        sys.stdout, sys.stderr = sys.__stdout__, sys.__stderr__  # exit_handler detaches stdout


if __name__ == "__main__":
    main()
