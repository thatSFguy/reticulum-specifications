"""
Verifier for SPEC.md S7.3.5 — what a ratchet-less announce costs an LXMF
receiver besides forward secrecy.

  1. An LXMessage with no `desired_method` is packed as DIRECT, even when
     its content would fit a single opportunistic packet.
  2. An explicit DIRECT stays DIRECT for that same content: LXMF does not
     turn a small message into an opportunistic one.
  3. The same content is OPPORTUNISTIC only when the app asks for it.
  4. After a validated ratchet-less announce,
     `RNS.Identity.current_ratchet_id` returns None; after an announce
     with a ratchet it returns that ratchet's ID. This is the public API
     a sender can use to tell the two kinds of peer apart.
  5. An LXMRouter delivery destination has ratchets enabled, so upstream's
     own LXMF announces always carry one.

Announce stamps (S4.7) are switched off: they are a separate mechanism and
take minutes to generate.

Exit code 0 on PASS, non-zero on FAIL.
"""

from __future__ import annotations

import os
import sys
import tempfile

import RNS
import LXMF
from LXMF.LXMessage import LXMessage


def fail(msg: str) -> None:
    print(f"FAIL: {msg}")
    sys.exit(1)


def init_minimal_rns():
    cfg_dir = tempfile.mkdtemp(prefix="rns-verify-delivery-method-")
    with open(os.path.join(cfg_dir, "config"), "w", encoding="utf-8") as f:
        f.write("[reticulum]\nenable_transport = No\nshare_instance = No\n")
    return RNS.Reticulum(configdir=cfg_dir, loglevel=0)


def heard_announce(with_ratchet: bool) -> bytes:
    """Build an upstream announce, validate it as a receiver would, and
    return the destination hash."""
    dest = RNS.Destination(RNS.Identity(), RNS.Destination.IN, RNS.Destination.SINGLE,
                           "lxmf", "delivery")
    if with_ratchet:
        dest.enable_ratchets(os.path.join(tempfile.mkdtemp(), "ratchets"))
    sent = dest.announce(send=False)
    sent.pack()

    # A receiver does not own the destination it hears.
    RNS.Transport.deregister_destination(dest)
    received = RNS.Packet(None, sent.raw)
    if not received.unpack():
        fail("announce did not unpack")
    if received.context_flag != (1 if with_ratchet else 0):
        fail(f"context_flag {received.context_flag} with_ratchet={with_ratchet}")
    if RNS.Identity.validate_announce(received) is not True:
        fail(f"announce rejected, with_ratchet={with_ratchet}")
    if RNS.Identity.recall(dest.hash) is None:
        fail("identity not known after a validated announce")
    return dest.hash


def main():
    print(f"verify_delivery_method_default.py against RNS {RNS.__version__} / "
          f"LXMF {LXMF.__version__}")
    init_minimal_rns()
    RNS.Transport.STAMP_DESTINATIONS = False
    RNS.Transport.STAMPS_ENABLED = False
    try:
        source = RNS.Destination(RNS.Identity(), RNS.Destination.IN, RNS.Destination.SINGLE,
                                 "lxmf", "delivery")
        plain, ratcheted = heard_announce(False), heard_announce(True)

        # --- 1, 2, 3: the method is the app's choice, and defaults to DIRECT
        names = {LXMessage.DIRECT: "DIRECT", LXMessage.OPPORTUNISTIC: "OPPORTUNISTIC"}
        for heard in (plain, ratcheted):
            to = RNS.Destination(RNS.Identity.recall(heard), RNS.Destination.OUT,
                                 RNS.Destination.SINGLE, "lxmf", "delivery")
            for asked, want in ((None, LXMessage.DIRECT),
                                (LXMessage.DIRECT, LXMessage.DIRECT),
                                (LXMessage.OPPORTUNISTIC, LXMessage.OPPORTUNISTIC)):
                lxm = LXMessage(to, source, "hi", desired_method=asked)
                lxm.pack()
                if lxm.method != want:
                    fail(f"desired_method={asked}: packed as {lxm.method}, want {want}")
                if lxm.representation != LXMessage.PACKET:
                    fail(f"desired_method={asked}: a 2-byte message is not a single packet")
        print(f"PASS a 2-byte message with no desired_method is packed as {names[LXMessage.DIRECT]}, "
              "with or without a known ratchet")
        print("PASS it is OPPORTUNISTIC only when the app asks for that")

        # --- 4: what a sender can see
        if RNS.Identity.current_ratchet_id(plain) is not None:
            fail("current_ratchet_id is set for a ratchet-less peer")
        ratchet = RNS.Identity.get_ratchet(ratcheted)
        if ratchet is None or RNS.Identity.current_ratchet_id(ratcheted) != RNS.Identity._get_ratchet_id(ratchet):
            fail("current_ratchet_id does not name the announced ratchet")
        print("PASS current_ratchet_id: None after a ratchet-less announce, the ratchet's ID otherwise")

        # --- 5: upstream's own delivery destinations
        router = LXMF.LXMRouter(storagepath=tempfile.mkdtemp())
        own = router.register_delivery_identity(RNS.Identity(), display_name="x")
        announce = own.announce(send=False)
        announce.pack()
        if (announce.raw[0] >> 5) & 1 != 1:
            fail("an LXMRouter delivery destination announced without a ratchet")
        print("PASS an LXMRouter delivery destination announces a ratchet")
    finally:
        try:
            RNS.Reticulum.exit_handler()
        except Exception:
            pass
        sys.stdout, sys.stderr = sys.__stdout__, sys.__stderr__  # exit_handler detaches stdout

    print("ALL PASS")


if __name__ == "__main__":
    main()
