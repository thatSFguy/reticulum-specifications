"""
Verifier for flows/lxmf-outbound-retry.md and SPEC.md S7.1: the LXMF
outbound retry schedule (LXMF >= 1.2).

Drives a real LXMRouter.process_outbound on a fake clock, one 4-second
jobloop tick at a time, with the network stubbed out: has_path, path
requests, drop_path, link establishment and LXMessage.send are recorded
instead of sent. Checks:

  1. OPPORTUNISTIC, path known, no proof ever: sends on attempts 1 and 2,
     rediscovers the path on attempt 3 (drop_path + path request), sends
     on attempts 4, 5 and 6, then FAILED. The attempt counter ends at
     MAX_DELIVERY_ATTEMPTS + 1.

  2. OPPORTUNISTIC, no path ever: handle_outbound requests the path and
     does not start an attempt; the first tick after PATH_REQUEST_WAIT
     sends once without a path, every later attempt is a path request,
     then FAILED.

  3. DIRECT, path known, link never activates: a link is built on
     attempts 1-4, the path is re-requested only once, and the message
     fails when the counter reaches MAX_DELIVERY_ATTEMPTS.

  4. schedule_attempt: wait = max(DELIVERY_RETRY_WAIT, round_trip), plus
     jitter up to the one-way MTU time when that exceeds 0.5 s;
     max_delivery_attempts = max(3, round(5 * 10 / round_trip)) when
     round_trip > 10; receipt_timeout set only on airtime-aware paths;
     path-request waits use max(PATH_REQUEST_WAIT, medium_path_timeout).

  5. request_path debounce: 60 s while any online interface is below
     2000 bit/s, otherwise max(PATH_REQUEST_WAIT, medium_path_timeout).

  6. Slow paths (round trip > 10 s): while one message is in flight on a
     slow path, every other message to a slow target is held, on any
     destination, and a held message neither counts attempts nor fails.
     When the in-flight message concludes, the next one starts at once.
     A DIRECT message is in flight only in SENDING: while its link is
     being built it holds later messages to the same target only.

  7. PROPAGATED with no outbound propagation node: handle_outbound fails
     the message and raises IOError.

Exit code 0 on PASS, non-zero on FAIL.
"""

from __future__ import annotations

import os
import sys
import tempfile
import time as _time

import RNS
import LXMF
import LXMF.LXMRouter  # noqa: F401  (the package re-exports the class under this name)
from LXMF import LXMessage, LXMRouter

LR = sys.modules["LXMF.LXMRouter"]
T0 = 1_000_000.0


def fail(msg: str) -> None:
    print(f"FAIL: {msg}")
    sys.exit(1)


class Clock:
    t = T0

    @staticmethod
    def time():
        return Clock.t

    @staticmethod
    def sleep(s):
        _time.sleep(min(s, 0.01))


class FakeLink:
    PENDING, HANDSHAKE, ACTIVE, STALE, CLOSED = (RNS.Link.PENDING, RNS.Link.HANDSHAKE,
                                                 RNS.Link.ACTIVE, RNS.Link.STALE, RNS.Link.CLOSED)
    built = []

    def __init__(self, destination, established_callback=None):
        self.status = FakeLink.PENDING
        self.activated_at = None
        self.initiator = True
        FakeLink.built.append(round(Clock.t - T0))

    def set_link_established_callback(self, cb):
        pass

    def teardown(self):
        self.status = FakeLink.CLOSED


class RNSProxy:
    """LXMRouter's view of RNS, with Link swapped for FakeLink."""
    Link = FakeLink

    def __getattr__(self, name):
        return getattr(RNS, name)


def init_minimal_rns():
    cfg_dir = tempfile.mkdtemp(prefix="rns-verify-lxmf-retry-")
    with open(os.path.join(cfg_dir, "config"), "w", encoding="utf-8") as f:
        f.write("[reticulum]\nenable_transport = No\nshare_instance = No\n")
    return RNS.Reticulum(configdir=cfg_dir, loglevel=0)


paths: set = set()
events: list = []
first_hop = [RNS.Reticulum.DEFAULT_PER_HOP_TIMEOUT]


def now():
    return round(Clock.t - T0)


def log(what):
    events.append((now(), what))


def fake_send(self):
    log(f"send#{self.delivery_attempts}")
    self.state = LXMessage.SENT if self.method == LXMessage.OPPORTUNISTIC else LXMessage.SENDING


def setup():
    init_minimal_rns()
    LR.time = Clock
    LR.RNS = RNSProxy()
    LXMRouter.jobloop = lambda self: None   # ticks are driven by hand
    router = LXMRouter(identity=RNS.Identity(), storagepath=tempfile.mkdtemp(prefix="lxmf-verify-retry-"))
    source = router.register_delivery_identity(RNS.Identity())

    T = RNS.Transport
    T.has_path = staticmethod(lambda h: h in paths)
    T.request_path = staticmethod(lambda h, *a, **k: log("path?"))
    T.first_hop_timeout = staticmethod(lambda h: first_hop[0])
    T.lowest_interface_bitrate = None
    RNS.Reticulum.drop_path = lambda self, h: (paths.discard(h), log("drop_path"))
    LXMessage.send = fake_send
    return router, source


def message(source, method):
    dst = RNS.Destination(RNS.Identity(), RNS.Destination.OUT, RNS.Destination.SINGLE, "lxmf", "delivery")
    return LXMessage(dst, source, "retry", desired_method=method), dst


def settle(router):
    _time.sleep(0.05)
    while router.outbound_processing_lock.locked():
        _time.sleep(0.01)


def reset(router):
    Clock.t += 10_000
    events.clear()
    FakeLink.built.clear()
    router.path_request_times = {}
    router.slow_path_cache = {}
    return Clock.t


def tick(router, until, msgs, hook=None):
    start = Clock.t
    while Clock.t - start < until and any(m in router.pending_outbound for m in msgs):
        Clock.t += LXMRouter.PROCESSING_INTERVAL
        if hook:
            hook()
        router.process_outbound()
        settle(router)


def rel(start):
    return [(t - round(start - T0), what) for t, what in events]


def verify_opportunistic_path_known(router, source):
    start = reset(router)
    m, d = message(source, LXMessage.OPPORTUNISTIC)
    paths.add(d.hash)
    router.handle_outbound(m)
    settle(router)

    def path_answers():
        if d.hash not in paths and any(e[1] == "drop_path" for e in events):
            paths.add(d.hash)

    tick(router, 300, [m], path_answers)
    got = [e for e in rel(start) if e[1] != "path?"]
    want = [(0, "send#1"), (12, "send#2"), (24, "drop_path"), (28, "send#4"), (40, "send#5"), (52, "send#6")]
    if got != want:
        fail(f"S7.1 opportunistic with a path: got {got}, want {want}")
    if not any(w == "path?" and t == 24 for t, w in rel(start)):
        fail("S7.1 opportunistic rediscovery did not request the path after drop_path")
    if m.state != LXMessage.FAILED or m.delivery_attempts != LXMRouter.MAX_DELIVERY_ATTEMPTS + 1:
        fail(f"S7.1 opportunistic end state {m.state:#x}, attempts {m.delivery_attempts}; want FAILED with 6")
    if now() - round(start - T0) != 64:
        fail(f"S7.1 opportunistic failed at +{now() - round(start - T0)} s, want +64 s")
    print("PASS S7.1 opportunistic, path known: sends on attempts 1,2 then rediscovery on 3, sends on 4,5,6; "
          "FAILED at +64 s with 4 s ticks")


def verify_opportunistic_no_path(router, source):
    start = reset(router)
    m, d = message(source, LXMessage.OPPORTUNISTIC)
    router.handle_outbound(m)
    settle(router)
    if rel(start) != [(0, "path?")] or m.delivery_attempts != 0:
        fail(f"S7.1 handle_outbound with no path: got {rel(start)}, attempts {m.delivery_attempts}; "
             f"want one path request and no attempt")
    tick(router, 300, [m])
    got = rel(start)
    want = [(0, "path?"), (8, "send#1"), (20, "path?"), (28, "path?"), (36, "path?"), (44, "path?"), (52, "path?")]
    if got != want:
        fail(f"S7.1 opportunistic with no path: got {got}, want {want}")
    if m.state != LXMessage.FAILED or now() - round(start - T0) != 60:
        fail(f"S7.1 opportunistic with no path: state {m.state:#x} at +{now() - round(start - T0)} s, want FAILED at +60 s")
    print("PASS S7.1 opportunistic, no path: preamble path request, one pathless send, then a path request "
          "per attempt; FAILED at +60 s")


def verify_direct_never_active(router, source):
    start = reset(router)
    m, d = message(source, LXMessage.DIRECT)
    paths.add(d.hash)
    router.handle_outbound(m)
    settle(router)

    def links_time_out():
        for link in list(router.direct_links.values()):
            if link.status == FakeLink.PENDING:
                link.status = FakeLink.CLOSED

    tick(router, 300, [m], links_time_out)
    built = [t - round(start - T0) for t in FakeLink.built]
    requests = [t for t, w in rel(start) if w == "path?"]
    if built != [0, 16, 32, 48]:
        fail(f"S7.1 DIRECT built links at +{built} s, want +[0, 16, 32, 48] s (4 attempts)")
    if len(requests) != 1:
        fail(f"S7.1 DIRECT re-requested the path {len(requests)} times for a never-activated link, want once")
    if m.state != LXMessage.FAILED or m.delivery_attempts != LXMRouter.MAX_DELIVERY_ATTEMPTS:
        fail(f"S7.1 DIRECT end state {m.state:#x}, attempts {m.delivery_attempts}; want FAILED with 5")
    if now() - round(start - T0) != 60:
        fail(f"S7.1 DIRECT failed at +{now() - round(start - T0)} s, want +60 s")
    print(f"PASS S7.1 DIRECT, link never activates: links built at +{built} s, one path re-request, "
          f"FAILED at +60 s when the counter reaches {LXMRouter.MAX_DELIVERY_ATTEMPTS}")


def verify_schedule(router, source):
    reset(router)
    per_hop = RNS.Reticulum.DEFAULT_PER_HOP_TIMEOUT
    for one_way, want_limit in [(0, 5), (2, 5), (4, 4), (10, 3), (60, 3)]:
        first_hop[0] = per_hop + one_way
        m, d = message(source, LXMessage.OPPORTUNISTIC)
        paths.add(d.hash)
        m.delivery_attempts = 1
        rt = router.destination_round_trip(d.hash)
        if abs(rt - (2 * one_way + per_hop)) > 1e-9:
            fail(f"S7.1 destination_round_trip = {rt}, want 2*{one_way}+{per_hop}")
        lo, hi = None, None
        for _ in range(40):
            router.schedule_attempt(m, d.hash)
            wait = m.next_delivery_attempt - Clock.t
            lo = wait if lo is None else min(lo, wait)
            hi = wait if hi is None else max(hi, wait)
        base = max(LXMRouter.DELIVERY_RETRY_WAIT, rt)
        if m.max_delivery_attempts != want_limit:
            fail(f"S7.1 round trip {rt} s: attempt limit {m.max_delivery_attempts}, want {want_limit}")
        if one_way > LXMRouter.AIRTIME_AWARE_MTU_TIME:
            if not (base <= lo and hi <= base + one_way and hi > base):
                fail(f"S7.1 round trip {rt} s: waits in [{lo}, {hi}], want jitter in [{base}, {base + one_way}]")
            want_rt = (base + one_way) * (want_limit - 1 + 1) + LXMRouter.PROCESSING_INTERVAL
            if abs(m.receipt_timeout - want_rt) > 1e-9:
                fail(f"S7.1 round trip {rt} s: receipt_timeout {m.receipt_timeout}, want {want_rt}")
        else:
            if lo != base or hi != base or m.receipt_timeout is not None:
                fail(f"S7.1 round trip {rt} s: waits [{lo}, {hi}], receipt_timeout {m.receipt_timeout}; "
                     f"want exactly {base} and None")
    first_hop[0] = per_hop

    RNS.Transport.lowest_interface_bitrate = 1200
    medium = 2 * (RNS.Reticulum.MTU * 8 / 1200) + per_hop
    m, d = message(source, LXMessage.OPPORTUNISTIC)
    router.schedule_attempt(m, d.hash, path_request=True)
    wait = m.next_delivery_attempt - Clock.t
    one_way = (medium - per_hop) / 2
    if not (medium <= wait <= medium + one_way) or not m.awaiting_path or m.max_delivery_attempts != 4:
        fail(f"S7.1 path-request wait {wait}, awaiting_path {m.awaiting_path}, limit {m.max_delivery_attempts}; "
             f"want [{medium:.2f}, {medium + one_way:.2f}], True, 4")
    RNS.Transport.lowest_interface_bitrate = None
    print("PASS S7.1 schedule_attempt: wait max(10, round trip) + jitter, attempt limit max(3, round(50/rt)) "
          "past 10 s, receipt_timeout on airtime-aware paths, path waits from medium_path_timeout")


def verify_debounce(router, source):
    reset(router)
    h = os.urandom(16)
    RNS.Transport.lowest_interface_bitrate = 1200
    checks = [(0, True), (30, False), (59, False), (61, True)]
    t0 = Clock.t
    for dt, want in checks:
        Clock.t = t0 + dt
        if router.request_path(h) != want:
            fail(f"S7.1 debounce at 1200 bit/s: request at +{dt} s returned {not want}, want {want}")
    reset(router)
    RNS.Transport.lowest_interface_bitrate = None
    t0 = Clock.t
    for dt, want in [(0, True), (6, False), (8, True)]:
        Clock.t = t0 + dt
        if router.request_path(h) != want:
            fail(f"S7.1 debounce on fast interfaces: request at +{dt} s returned {not want}, want {want}")
    print("PASS S7.1 request_path debounce: 60 s below 2000 bit/s, otherwise PATH_REQUEST_WAIT (7 s)")


def verify_slow_path_hold(router, source):
    reset(router)
    first_hop[0] = RNS.Reticulum.DEFAULT_PER_HOP_TIMEOUT + 4   # round trip 14 s: slow
    m1, d1 = message(source, LXMessage.OPPORTUNISTIC)
    m2_same = LXMessage(d1, source, "second", desired_method=LXMessage.OPPORTUNISTIC)
    m3, d3 = message(source, LXMessage.OPPORTUNISTIC)
    for m in (m1, m2_same, m3):
        paths.add(m.get_destination().hash)
    router.handle_outbound(m1)
    settle(router)
    router.handle_outbound(m2_same)
    settle(router)
    router.handle_outbound(m3)
    settle(router)
    # Stay before m1's path rediscovery: a dropped path has no round trip, so it stops counting as slow.
    tick(router, 24, [m1])
    if m1.state != LXMessage.SENT or not m1.sent_on_slow_path:
        fail(f"S7.1 slow path: first message state {m1.state:#x}, want SENT on a slow path")
    if m2_same.delivery_attempts or m3.delivery_attempts:
        fail(f"S7.1 slow path: held messages counted attempts ({m2_same.delivery_attempts}, {m3.delivery_attempts}), want 0")
    sends_before = [w for _, w in events if w.startswith("send")]
    m1._LXMessage__mark_delivered()   # fires concluded_callback -> outbound_concluded
    _time.sleep(0.2)
    settle(router)
    if m2_same.delivery_attempts != 1:
        fail(f"S7.1 slow path: after the in-flight message concluded, the next one has "
             f"{m2_same.delivery_attempts} attempts, want 1 at once")
    if m3.delivery_attempts != 0:
        fail("S7.1 slow path: a message to a different slow destination ran while another was in flight")
    for m in (m2_same, m3):
        if m in router.pending_outbound:
            router.pending_outbound.remove(m)
    first_hop[0] = RNS.Reticulum.DEFAULT_PER_HOP_TIMEOUT
    print(f"PASS S7.1 slow path: one message in flight across all slow destinations ({len(sends_before)} sends of "
          f"the first while others waited, none counted); the next starts as soon as it concludes")


def verify_slow_path_direct_hold(router, source):
    """A DIRECT message holds other slow targets only in SENDING, not while its link is being built."""
    reset(router)
    first_hop[0] = RNS.Reticulum.DEFAULT_PER_HOP_TIMEOUT + 4
    m1, d1 = message(source, LXMessage.DIRECT)
    m1_next = LXMessage(d1, source, "second", desired_method=LXMessage.DIRECT)
    m2, d2 = message(source, LXMessage.DIRECT)
    paths.update((d1.hash, d2.hash))
    for m in (m1, m1_next, m2):
        router.handle_outbound(m)
        settle(router)
    if m1.state != LXMessage.OUTBOUND or m1.delivery_attempts != 1:
        fail(f"S7.1 slow DIRECT setup: state {m1.state:#x}, attempts {m1.delivery_attempts}")
    if m2.delivery_attempts != 1 or m1_next.delivery_attempts != 0:
        fail(f"S7.1 slow DIRECT with a pending link: other target {m2.delivery_attempts} attempts (want 1), "
             f"same target {m1_next.delivery_attempts} (want 0)")
    for d in (d1, d2):
        router.direct_links[d.hash].status = FakeLink.ACTIVE
    router.process_outbound()
    settle(router)
    if m1.state != LXMessage.SENDING or m2.state != LXMessage.OUTBOUND:
        fail(f"S7.1 slow DIRECT on active links: states {m1.state:#x}, {m2.state:#x}; want SENDING, OUTBOUND (held)")
    for m in (m1, m1_next, m2):
        router.pending_outbound.remove(m)
    router.direct_links.clear()
    first_hop[0] = RNS.Reticulum.DEFAULT_PER_HOP_TIMEOUT
    print("PASS S7.1 slow path, DIRECT: building a link holds only later messages to the same target; "
          "SENDING on an active link holds every slow target")


def verify_propagated_without_node(router, source):
    reset(router)
    m, _ = message(source, LXMessage.PROPAGATED)
    try:
        router.handle_outbound(m)
    except IOError:
        pass
    else:
        fail("S7.1 PROPAGATED with no outbound node: handle_outbound did not raise IOError")
    if m.state != LXMessage.FAILED:
        fail(f"S7.1 PROPAGATED with no outbound node: state {m.state:#x}, want FAILED")
    print("PASS S7.1 PROPAGATED with no outbound propagation node: FAILED and IOError at submit")


def main():
    print(f"verify_lxmf_outbound_retry.py against RNS {RNS.__version__} / LXMF {LXMF.__version__}")
    if not hasattr(LXMRouter, "schedule_attempt"):
        fail("S7.1 this LXMF has no schedule_attempt (round-trip-scaled retries were added in LXMF 1.2)")
    router, source = setup()
    try:
        verify_opportunistic_path_known(router, source)
        verify_opportunistic_no_path(router, source)
        verify_direct_never_active(router, source)
        verify_schedule(router, source)
        verify_debounce(router, source)
        verify_slow_path_hold(router, source)
        verify_slow_path_direct_hold(router, source)
        verify_propagated_without_node(router, source)
        print("ALL PASS")
        sys.stdout.flush()
    finally:
        try: RNS.Reticulum.exit_handler()
        except Exception: pass
        sys.stdout, sys.stderr = sys.__stdout__, sys.__stderr__  # exit_handler detaches stdout


if __name__ == "__main__":
    main()
