"""
Verifier for SPEC.md S5.7 (LXMF stamps and tickets).

Locks in the proof-of-work stamp and pre-shared ticket mechanisms by
exercising upstream LXMF.LXMStamper directly:

  1. Workblock construction is deterministic. Since LXMF 1.3.2 / RNS 1.6.2
     the default is NOT expanded (the workblock is the material itself);
     the legacy expanded form, still accepted, is 3000 HKDF rounds of 256
     bytes = 768,000 bytes.

  2. stamp_value() returns at least target_cost for a stamp that meets it
     (since RNS 1.6 the value is a float on a 1/256 grid whose floor is the
     leading-zero-bit count of SHA256(workblock || stamp)).
     LXStamper re-exports these primitives from RNS.Stamps since LXMF 1.3.

  3. stamp_valid() accepts a stamp meeting target_cost and rejects one
     that doesn't.

  4. End-to-end LXMessage.validate_stamp(target_cost) accepts a freshly-
     generated PoW stamp and rejects a tampered one. A tamper is chosen
     that an independent SHA-256 check says misses the target over both
     workblocks; a random one-byte flip clears a 4-bit target 1 time in 16.

  5. End-to-end LXMessage.validate_stamp(target_cost, tickets=[...])
     accepts a stamp built via the ticket shortcut
     truncated_hash(ticket || message_id) and rejects with a wrong
     ticket.

  6. S5.7.3 lengths: a ticket stamp is TRUNCATED_HASHLENGTH//8 = 16
     bytes — half of LXStamper.STAMP_SIZE — so payload element [4] is
     not fixed-width, and LXMessage.get_stamp() emits exactly that
     16-byte form when an outbound ticket is set, reporting
     COST_TICKET = 0x100 = 256 as the stamp value.

We use a low target_cost (4 bits) so PoW is fast — typical solve time
is <1s on a normal laptop. Real interop uses higher costs (8-16 bits).

Exit code 0 on PASS, non-zero on FAIL.
"""

from __future__ import annotations

import hashlib
import os
import sys
import tempfile

import RNS
import LXMF
from LXMF.LXMessage import LXMessage
from LXMF import LXStamper


def fail(msg: str) -> None:
    print(f"FAIL: {msg}")
    sys.exit(1)


def init_minimal_rns():
    cfg_dir = tempfile.mkdtemp(prefix="rns-verify-stamps-")
    cfg_path = os.path.join(cfg_dir, "config")
    with open(cfg_path, "w", encoding="utf-8") as f:
        f.write("[reticulum]\nenable_transport = No\nshare_instance = No\n")
    return RNS.Reticulum(configdir=cfg_dir, loglevel=0)


def verify_workblock_deterministic():
    """S5.7.2: the default workblock (LXMF >= 1.3.2) is the material itself;
    the legacy expanded one is HKDF-driven from the material and the same
    material must produce identical workblocks every time."""
    material = b"test_message_id_32_bytes______!!"        # 32B
    if LXStamper.WORKBLOCK_EXPAND_ROUNDS != 0 or LXStamper.WORKBLOCK_EXPAND_ROUNDS_LEGACY != 3000:
        fail(f"S5.7.2 (WORKBLOCK_EXPAND_ROUNDS, _LEGACY) = "
             f"{(LXStamper.WORKBLOCK_EXPAND_ROUNDS, getattr(LXStamper, 'WORKBLOCK_EXPAND_ROUNDS_LEGACY', None))}, "
             "want (0, 3000) (LXMF >= 1.3.2)")
    if LXStamper.stamp_workblock(material) != material:
        fail("S5.7.2 the default workblock is not the bare material")
    rounds = LXStamper.WORKBLOCK_EXPAND_ROUNDS_LEGACY
    wb1 = LXStamper.stamp_workblock(material, expand_rounds=rounds)
    wb2 = LXStamper.stamp_workblock(material, expand_rounds=rounds)
    if wb1 != wb2:
        fail("S5.7.2 workblock not deterministic for the same material")
    if len(wb1) != rounds * 256:
        fail(f"S5.7.2 legacy workblock is {len(wb1)} bytes, want {rounds * 256}")
    print(f"PASS S5.7.2 default workblock = the material; legacy {rounds}-round workblock is "
          f"deterministic, {len(wb1)} bytes")
    return wb1


def lz_meets(workblock, stamp, target_cost):
    """Independent of upstream: does SHA-256(workblock || stamp) have at
    least target_cost leading zero bits? (integer costs only)"""
    d = hashlib.sha256(workblock + stamp).digest()
    return 256 - int.from_bytes(d, "big").bit_length() >= target_cost


def tamper_missing(stamp, target_cost, *workblocks):
    """A one-byte change to stamp that misses target_cost over every workblock."""
    for i in range(len(stamp)):
        for bit in range(8):
            t = stamp[:i] + bytes([stamp[i] ^ (1 << bit)]) + stamp[i+1:]
            if not any(lz_meets(wb, t, target_cost) for wb in workblocks):
                return t
    fail("S5.7.2 no one-bit tamper of the stamp misses the target (should be ~impossible)")


def verify_stamp_search_and_validate(target_cost=4):
    """S5.7.2: search for a stamp with at least target_cost leading
    zero bits; validate against the same workblock; tamper a byte and
    confirm rejection.

    target_cost = 4 keeps the search fast — average 16 SHA-256 calls
    after the workblock is ready."""
    message_id = hashlib.sha256(b"test_lxm_for_stamp_verifier").digest()
    workblock  = LXStamper.stamp_workblock(message_id)

    # Brute-force search for a stamp with the required leading zeros
    counter = 0
    stamp = None
    while True:
        candidate = counter.to_bytes(32, "big")
        if LXStamper.stamp_valid(candidate, target_cost, workblock):
            stamp = candidate
            break
        counter += 1
        if counter > 1_000_000:
            fail(f"S5.7.2 brute-force search exceeded 1M iterations at cost={target_cost} "
                 f"(extremely unlikely; cost may have been mis-set)")

    print(f"PASS S5.7.2 stamp found at cost={target_cost} after {counter+1} iterations")

    if not LXStamper.stamp_valid(stamp, target_cost, workblock):
        fail("S5.7.2 freshly-found stamp does not validate (round-trip bug)")

    value = LXStamper.stamp_value(workblock, stamp)
    if value < target_cost:
        fail(f"S5.7.2 stamp_value = {value}, want >= {target_cost}")
    print(f"PASS S5.7.2 stamp_value = {value} (>= target_cost = {target_cost})")

    if not lz_meets(workblock, stamp, target_cost):
        fail("S5.7.2 stamp_valid accepted a stamp without target_cost leading zero bits")

    # Tamper a bit so an independent check says it misses -- must reject
    tampered = tamper_missing(stamp, target_cost, workblock)
    if LXStamper.stamp_valid(tampered, target_cost, workblock):
        fail("S5.7.2 tampered stamp was accepted")
    print("PASS S5.7.2 tampered stamp rejected")

    return message_id, stamp


def verify_lxmessage_validate_stamp(message_id, stamp, target_cost=4):
    """S5.7.4: end-to-end LXMessage.validate_stamp PoW path."""
    # We need an LXMessage with .hash == message_id. Cheapest way:
    # build one via the constructor, then forcibly set its hash to
    # match the message_id we used for the stamp.
    src_id = RNS.Identity()
    dst_id = RNS.Identity()
    src = RNS.Destination(src_id, RNS.Destination.IN, RNS.Destination.SINGLE,
                          "verify_stamps", "src")
    dst = RNS.Destination(dst_id, RNS.Destination.OUT, RNS.Destination.SINGLE,
                          "verify_stamps", "dst")
    RNS.Identity.remember(b"\x00"*32, dst.hash, dst_id.get_public_key(), None)

    lxm = LXMessage(destination=dst, source=src, content=b"x", title=b"",
                    fields={}, desired_method=LXMessage.OPPORTUNISTIC)
    # Don't actually pack — just set the fields validate_stamp reads
    lxm.message_id = message_id
    lxm.stamp = stamp

    if not lxm.validate_stamp(target_cost):
        fail(f"S5.7.4 LXMessage.validate_stamp rejected a valid PoW stamp "
             f"at cost={target_cost}")
    print(f"PASS S5.7.4 LXMessage.validate_stamp accepts valid PoW stamp")

    # Tamper and confirm rejection. validate_stamp tries the bare message_id
    # and then the legacy expanded workblock, so the tamper must miss both.
    legacy = LXStamper.stamp_workblock(message_id, expand_rounds=LXStamper.WORKBLOCK_EXPAND_ROUNDS_LEGACY)
    lxm.stamp = tamper_missing(stamp, target_cost, message_id, legacy)
    if lxm.validate_stamp(target_cost):
        fail("S5.7.4 LXMessage.validate_stamp accepted a tampered stamp")
    print("PASS S5.7.4 LXMessage.validate_stamp rejects tampered stamp")


def verify_ticket_shortcut(target_cost=4):
    """S5.7.3: ticket shortcut. stamp = SHA256(ticket || message_id)
    is accepted by validate_stamp(target_cost, tickets=[ticket])
    regardless of whether it would pass the PoW check."""
    src_id = RNS.Identity()
    dst_id = RNS.Identity()
    src = RNS.Destination(src_id, RNS.Destination.IN, RNS.Destination.SINGLE,
                          "verify_stamps", "src2")
    dst = RNS.Destination(dst_id, RNS.Destination.OUT, RNS.Destination.SINGLE,
                          "verify_stamps", "dst2")
    RNS.Identity.remember(b"\x00"*32, dst.hash, dst_id.get_public_key(), None)

    lxm = LXMessage(destination=dst, source=src, content=b"x", title=b"",
                    fields={}, desired_method=LXMessage.OPPORTUNISTIC)
    lxm.message_id = hashlib.sha256(b"ticket-shortcut-test").digest()

    # The wrong-ticket half of this check falls through to the PoW path, so
    # the ticket must be chosen such that its derived stamp does NOT happen to
    # satisfy target_cost by chance. A random 16-byte stamp clears a 4-bit
    # target ~6% of the time (1/2**target_cost), which made this verifier fail
    # roughly 1 CI run in 18 before the stamp was pinned this way. Search for a
    # ticket whose stamp misses the target; the loop exits on the first try
    # ~94% of the time.
    #
    # Since LXMF 1.3 validate_stamp also tries a NON-expanded workblock (the
    # bare message_id) before the expanded one -- SPEC.md S5.7.2 -- so the
    # pinned stamp has to miss BOTH, or the wrong-ticket check below passes
    # for the wrong reason roughly 1 run in 16.
    workblock = LXStamper.stamp_workblock(lxm.message_id, expand_rounds=LXStamper.WORKBLOCK_EXPAND_ROUNDS_LEGACY)
    workblock_ne = LXStamper.stamp_workblock(lxm.message_id, no_expand=True)
    for _ in range(64):
        ticket = os.urandom(LXMessage.TICKET_LENGTH)              # 16B
        expected_stamp = RNS.Identity.truncated_hash(ticket + lxm.message_id)
        if (LXStamper.stamp_value(workblock, expected_stamp) < target_cost and
                LXStamper.stamp_value(workblock_ne, expected_stamp) < target_cost):
            break
    else:
        fail("S5.7.3 could not find a ticket whose stamp misses the PoW target "
             f"in 64 tries at target_cost={target_cost} — this should be ~1 in 2**64")
    lxm.stamp = expected_stamp

    if not lxm.validate_stamp(target_cost, tickets=[ticket]):
        fail("S5.7.3 LXMessage.validate_stamp(tickets=...) rejected a valid ticket stamp")
    if lxm.stamp_value != LXMessage.COST_TICKET:
        fail(f"S5.7.3 stamp_value = {lxm.stamp_value}, want COST_TICKET")
    print("PASS S5.7.3 LXMessage.validate_stamp accepts ticket stamp shortcut")

    # With a wrong ticket the shortcut must not fire. The stamp was pinned
    # above to miss the PoW target, so the fall-through PoW path can't rescue
    # it either and validate_stamp returns False deterministically.
    wrong_ticket = os.urandom(LXMessage.TICKET_LENGTH)
    lxm.stamp_value = None
    if lxm.validate_stamp(target_cost, tickets=[wrong_ticket]):
        fail("S5.7.3 validate_stamp accepted with wrong ticket")
    if lxm.stamp_value == LXMessage.COST_TICKET:
        fail("S5.7.3 ticket shortcut fired for a ticket that does not derive the stamp")
    print("PASS S5.7.3 validate_stamp rejects ticket-shortcut stamp under wrong ticket")

    return lxm, ticket


def verify_ticket_stamp_length(lxm, ticket):
    """S5.7.3: a ticket stamp is 16 bytes, NOT STAMP_SIZE, and
    get_stamp() emits exactly that form when an outbound ticket is set.

    SPEC.md used to give this as SHA256(ticket || message_id)[:32].
    Upstream truncates to TRUNCATED_HASHLENGTH = 128 bits."""
    truncated_len = RNS.Identity.TRUNCATED_HASHLENGTH // 8
    if truncated_len != 16:
        fail(f"S5.7.3 TRUNCATED_HASHLENGTH//8 = {truncated_len}, want 16")
    if LXStamper.STAMP_SIZE != 32:
        fail(f"S5.7.3 STAMP_SIZE = {LXStamper.STAMP_SIZE}, want 32")
    if truncated_len == LXStamper.STAMP_SIZE:
        fail("S5.7.3 ticket stamps and PoW stamps are the same length — "
             "the spec claim that element [4] is not fixed-width is wrong")

    derived = RNS.Identity.truncated_hash(ticket + lxm.message_id)
    if len(derived) != 16:
        fail(f"S5.7.3 truncated_hash(ticket || message_id) is {len(derived)} "
             f"bytes, want 16")
    print(f"PASS S5.7.3 ticket stamp is {len(derived)} bytes "
          f"(STAMP_SIZE = {LXStamper.STAMP_SIZE}; element [4] is not fixed-width)")

    # get_stamp() emission side: with an outbound ticket set, the
    # emitted stamp must be the 16-byte ticket derivation, not a
    # 32-byte PoW stamp.
    lxm.outbound_ticket = ticket
    lxm.stamp_value     = None
    emitted = lxm.get_stamp()
    if emitted != derived:
        fail(f"S5.7.3 get_stamp() emitted {emitted!r}, want the ticket "
             f"derivation {derived!r}")
    if len(emitted) != 16:
        fail(f"S5.7.3 get_stamp() emitted {len(emitted)} bytes, want 16")
    print("PASS S5.7.3 get_stamp() emits the 16-byte ticket stamp")

    if LXMessage.COST_TICKET != 0x100:
        fail(f"S5.7.3 COST_TICKET = {LXMessage.COST_TICKET}, want 0x100 (256)")
    if lxm.stamp_value != LXMessage.COST_TICKET:
        fail(f"S5.7.3 get_stamp() set stamp_value = {lxm.stamp_value}, "
             f"want COST_TICKET")
    print(f"PASS S5.7.3 COST_TICKET = {LXMessage.COST_TICKET} (0x100) reported "
          f"as stamp_value")


def main():
    print(f"verify_stamps.py against RNS {RNS.__version__} / LXMF {LXMF.__version__}")
    print("(target_cost = 4 bits to keep the test fast — real interop uses 8-16)")
    init_minimal_rns()
    try:
        verify_workblock_deterministic()
        message_id, stamp = verify_stamp_search_and_validate(target_cost=4)
        verify_lxmessage_validate_stamp(message_id, stamp, target_cost=4)
        ticket_lxm, ticket = verify_ticket_shortcut(target_cost=4)
        verify_ticket_stamp_length(ticket_lxm, ticket)
    finally:
        try: RNS.Reticulum.exit_handler()
        except Exception: pass
        sys.stdout, sys.stderr = sys.__stdout__, sys.__stderr__  # exit_handler detaches stdout
    print("ALL PASS")


if __name__ == "__main__":
    main()
