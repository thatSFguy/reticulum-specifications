"""
Verifier for SPEC.md S4.1, announce timebase spacing (RNS >= 1.6.2).

Since RNS 1.6.2 Destination.announce emits at most one announce per
destination per wall-clock second (Destination.py `announce_timebase`):

  1. Three announce() calls within one second: the first is emitted at once,
     the second is deferred about 2.5 s and then emitted, and the third is
     dropped (one is already deferred).

  2. The deferred announce carries a later timebase in random_hash[5:10]
     than the first, so relays order it as the newer one (S4.5 step 6.3).

  3. Exempt: path_response=True is emitted at once within the same second,
     and send=False returns the packet at once.

  4. A send=False build still records the timebase, so a send in the same
     second after it is deferred.

Stamping stays on (the default), at DESTINATION_VALUE 6 so generation is
instant. Each case starts just after a second boundary so the calls fall
in one second.

Exit code 0 on PASS, non-zero on FAIL. Fails at RNS 1.6.1, which emits all
three announces at once.
"""

from __future__ import annotations

import os
import sys
import tempfile
import time

import RNS


def fail(msg: str) -> None:
    print(f"FAIL: {msg}")
    sys.exit(1)


def init_minimal_rns():
    cfg_dir = tempfile.mkdtemp(prefix="rns-verify-announce-timebase-")
    with open(os.path.join(cfg_dir, "config"), "w", encoding="utf-8") as f:
        f.write("[reticulum]\nenable_transport = No\nshare_instance = No\n")
    return RNS.Reticulum(configdir=cfg_dir, loglevel=0)


class Capture:
    """Swallow outbound packets, keeping (time, packet) for ANNOUNCEs."""
    def __init__(self):
        self.announces = []
        self.real = RNS.Transport.outbound

    def __enter__(self):
        def fake_outbound(packet):
            if packet.packet_type == RNS.Packet.ANNOUNCE:
                self.announces.append((time.time(), packet))
            return True
        RNS.Transport.outbound = staticmethod(fake_outbound)
        return self

    def __exit__(self, *a):
        RNS.Transport.outbound = self.real


def timebase(packet):
    # announce data: public_key(64) || name_hash(10) || random_hash(10) ...
    return int.from_bytes(packet.data[64 + 10 + 5:64 + 10 + 10], "big")


def next_second(dst):
    """Sleep until just after a second boundary later than dst's timebase."""
    while True:
        now = time.time()
        if int(now) > dst.announce_timebase and now - int(now) < 0.3:
            return
        time.sleep(1.0 - (now - int(now)) + 0.01)


def new_destination(aspect):
    d = RNS.Destination(RNS.Identity(), RNS.Destination.IN, RNS.Destination.SINGLE, "verify_announce_timebase", aspect)
    if not d._await_stamp():
        fail("S4.7 could not generate the test destination's stamp")
    return d


def verify_spacing():
    dst = new_destination("spacing")
    with Capture() as cap:
        next_second(dst)
        t0 = time.time()
        dst.announce(app_data=b"1")
        dst.announce(app_data=b"2")
        dst.announce(app_data=b"3")
        if int(time.time()) != int(t0):
            fail("test timing: the three announce() calls crossed a second boundary")
        if len(cap.announces) != 1:
            fail(f"S4.1 {len(cap.announces)} announces emitted at once within one second, want 1")
        if not dst.timebase_deferred_waiting:
            fail("S4.1 second announce in the same second was not deferred")
        time.sleep(4.0)

    if len(cap.announces) != 2:
        fail(f"S4.1 {len(cap.announces)} announces emitted in total, want 2 (third dropped)")
    (ta, a), (tb, b) = cap.announces
    if a.data[-len(b"1") - 18:-18] != b"1" or b.data[-len(b"2") - 18:-18] != b"2":
        fail("S4.1 the emitted announces are not the first and second calls")
    delay = tb - ta
    if not 2.3 <= delay <= 3.5:
        fail(f"S4.1 deferred announce emitted {delay:.2f} s after the first, want about 2.5 s")
    if not timebase(b) > timebase(a):
        fail(f"S4.1 deferred announce timebase {timebase(b)} is not later than {timebase(a)}")
    if dst.timebase_deferred_waiting:
        fail("S4.1 deferral flag still set after the deferred announce was sent")
    print(f"PASS S4.1 three announces in one second: first sent, second deferred {delay:.2f} s "
          f"(timebase {timebase(a)} -> {timebase(b)}), third dropped")


def verify_exemptions():
    dst = new_destination("exempt")
    with Capture() as cap:
        next_second(dst)
        t0 = time.time()
        dst.announce()
        dst.announce(path_response=True)
        built = dst.announce(send=False)
        if int(time.time()) != int(t0):
            fail("test timing: the announce() calls crossed a second boundary")
        if len(cap.announces) != 2:
            fail(f"S4.1 path response in the same second: {len(cap.announces)} announces emitted at once, want 2")
        if cap.announces[1][1].context != RNS.Packet.PATH_RESPONSE:
            fail("S4.1 the second emitted announce is not the path response")
        if built is None or built.packet_type != RNS.Packet.ANNOUNCE:
            fail("S4.1 send=False in the same second did not return the announce packet")
        if dst.timebase_deferred_waiting:
            fail("S4.1 an exempt call set the deferral flag")
    print("PASS S4.1 exempt: path_response and send=False build at once within the same second")


def verify_build_sets_timebase():
    dst = new_destination("build")
    with Capture() as cap:
        next_second(dst)
        t0 = time.time()
        dst.announce(send=False)
        dst.announce()
        if int(time.time()) != int(t0):
            fail("test timing: the announce() calls crossed a second boundary")
        if cap.announces or not dst.timebase_deferred_waiting:
            fail("S4.1 a send after a send=False build in the same second was not deferred")
        time.sleep(3.5)
    if len(cap.announces) != 1:
        fail(f"S4.1 deferred send after a send=False build: {len(cap.announces)} emitted, want 1")
    print("PASS S4.1 a send=False build records the timebase: a send in the same second is deferred")


def main():
    print(f"verify_announce_timebase.py against RNS {RNS.__version__}")
    init_minimal_rns()
    T = RNS.Transport
    T.DESTINATION_VALUE = 6.0
    try:
        if not hasattr(RNS.Destination(RNS.Identity(), RNS.Destination.IN, RNS.Destination.SINGLE,
                                       "verify_announce_timebase", "probe"), "announce_timebase"):
            fail("S4.1 this RNS has no announce timebase spacing (added in RNS 1.6.2)")
        verify_spacing()
        verify_exemptions()
        verify_build_sets_timebase()
    finally:
        try: RNS.Reticulum.exit_handler()
        except Exception: pass
        sys.stdout, sys.stderr = sys.__stdout__, sys.__stderr__  # exit_handler detaches stdout
    print("ALL PASS")


if __name__ == "__main__":
    main()
