"""
Verifier for SPEC.md S5.8.2 (peer-to-peer sync via `/offer`) and S5.8.4
(peering keys).

Drives upstream LXMF.LXMRouter.offer_request directly (no link, no
network) on a router stood up as a propagation node in a temp dir, and
LXMF.LXMPeer.generate_peering_key for the offering side:

  1. S5.8.2 transient_id is the 32-byte full SHA-256 of the propagated
     body: the node's propagation_entries keys are 32 bytes and equal
     hashlib.sha256(lxmf_data). A 16-byte truncation never matches, so a
     receiver asked about it reports it as wanted.

  2. S5.8.2 response shapes: True when every offered id is wanted,
     False when every offered id is already held, and the list of wanted
     ids when only a subset is wanted.

  3. S5.8.2 error codes: no remote identity -> ERROR_NO_IDENTITY (0xf0);
     a key that fails the PoW check -> ERROR_INVALID_KEY (0xf3); a
     non-list payload -> ERROR_INVALID_DATA (0xf4); from_static_only with
     an unlisted peer -> ERROR_NO_ACCESS (0xf1); throttled peer ->
     ERROR_THROTTLED (0xf6).

  4. S5.8.4 peering-key material: the offerer (LXMPeer) hashes
     receiver_identity.hash || offerer_identity.hash (identity hashes,
     16 + 16 bytes, NOT destination hashes), and the receiver validates
     against self.identity.hash || remote_identity.hash -- the same
     order. Since LXMF 1.3.2 the workblock is the 32-byte peering_id
     itself (WORKBLOCK_EXPAND_ROUNDS_PEERING == 0): recomputed with
     hashlib. A key valid only over the swapped order
     (offerer || receiver) is rejected with ERROR_INVALID_KEY.

The node's peering_cost is lowered to 8 so key search is fast; all
negative keys are chosen deterministically to fail both the
non-expanded and the legacy 25-round workblock, so no case is flaky.

Exit code 0 on PASS, non-zero on FAIL.
"""

from __future__ import annotations

import hashlib
import atexit
import os
import shutil
import sys
import tempfile
import time
import types

import RNS
import LXMF
from LXMF import LXStamper
from LXMF.LXMessage import LXMessage
from LXMF.LXMPeer import LXMPeer
from LXMF.LXMRouter import LXMRouter, APP_NAME

COST = 8


def fail(msg: str) -> None:
    print(f"FAIL: {msg}")
    sys.exit(1)


def init_minimal_rns(cfg_dir):
    with open(os.path.join(cfg_dir, "config"), "w", encoding="utf-8") as f:
        f.write("[reticulum]\nenable_transport = No\nshare_instance = No\n")
    return RNS.Reticulum(configdir=cfg_dir, loglevel=0)


def make_body(dest_hash, marker):
    filler = marker * ((LXMessage.LXMF_OVERHEAD // len(marker)) + 2)
    return dest_hash + filler


def pow_ok(material, key):
    """Independent check of a non-expanded peering key at integer COST:
    SHA-256(material || key) has at least COST leading zero bits."""
    return int.from_bytes(hashlib.sha256(material + key).digest(), "big") < (1 << (256 - COST))


def find_key(valid_for, invalid_for):
    """Deterministically search counter-derived 32-byte keys for one that
    is valid (non-expanded) for `valid_for` material (or None = any) and
    invalid under both non-expanded and legacy-25 workblocks for each
    material in `invalid_for`."""
    legacy = {m: LXStamper.stamp_workblock(m, expand_rounds=LXStamper.WORKBLOCK_EXPAND_ROUNDS_PEERING_LEGACY)
              for m in invalid_for}
    for n in range(1 << 22):
        key = hashlib.sha256(b"verify-offer" + n.to_bytes(4, "big")).digest()
        if valid_for is not None and not pow_ok(valid_for, key):
            continue
        if any(LXStamper.stamp_valid(key, COST, m) or LXStamper.stamp_valid(key, COST, legacy[m])
               for m in invalid_for):
            continue
        return key
    fail("could not find a deterministic test key")


def main():
    print(f"verify_propagation_offer.py against RNS {RNS.__version__} / LXMF {LXMF.__version__}")

    cfg_dir   = tempfile.mkdtemp(prefix="rns-verify-offer-")
    store_dir = tempfile.mkdtemp(prefix="lxmf-verify-offer-")
    init_minimal_rns(cfg_dir)
    try:
        receiver_identity = RNS.Identity()
        offerer_identity  = RNS.Identity()
        router = LXMRouter(identity=receiver_identity, storagepath=store_dir)
        # The store is deleted at the end, so skip LXMF's save-on-exit hook; it also raises
        # on this router at interpreter exit (propagation_destination is None).
        atexit.unregister(router.exit_handler)
        router.propagation_node = True
        router.messagepath      = os.path.join(store_dir, "messagestore")
        os.makedirs(router.messagepath, exist_ok=True)
        router.peering_cost = COST

        def offer(data, remote=offerer_identity, link_id=None):
            return router.offer_request("/offer", data, os.urandom(16), link_id or os.urandom(16),
                                        remote, time.time())

        # ---- S5.8.4 offerer side: LXMPeer.generate_peering_key -------------
        if LXStamper.WORKBLOCK_EXPAND_ROUNDS_PEERING != 0:
            fail(f"S5.8.4 WORKBLOCK_EXPAND_ROUNDS_PEERING = {LXStamper.WORKBLOCK_EXPAND_ROUNDS_PEERING}, want 0")
        receiver_pn_hash = RNS.Destination.hash_from_name_and_identity(
            f"{APP_NAME}.propagation", receiver_identity)
        stub_router = types.SimpleNamespace(identity=offerer_identity)
        peer = LXMPeer(stub_router, receiver_pn_hash)
        peer.identity     = receiver_identity
        peer.peering_cost = COST
        if not peer.generate_peering_key():
            fail("S5.8.4 LXMPeer.generate_peering_key returned False")
        key = peer.peering_key[0]
        if len(key) != 32:
            fail(f"S5.8.4 peering key is {len(key)} bytes, want 32")
        correct_id = receiver_identity.hash + offerer_identity.hash
        swapped_id = offerer_identity.hash + receiver_identity.hash
        if len(correct_id) != 32:
            fail(f"S5.8.4 peering_id is {len(correct_id)} bytes, want 32 (16 + 16 identity hashes)")
        if not pow_ok(correct_id, key):
            fail("S5.8.4 LXMPeer key does not satisfy SHA256(receiver_id_hash || offerer_id_hash "
                 "|| key) at the target cost (independent hashlib check)")
        print("PASS S5.8.4 LXMPeer key: SHA256(receiver_identity.hash || offerer_identity.hash || key) "
              f">= {COST} leading zero bits, non-expanded workblock")

        # ---- S5.8.2 transient ids are 32-byte full hashes ------------------
        client_dest_hash = RNS.Destination.hash_from_name_and_identity(f"{APP_NAME}.delivery", RNS.Identity())
        bodies = [make_body(client_dest_hash, bytes([0xa0 + i])) for i in range(3)]
        for b in bodies[:2]:
            if router.lxmf_propagation(b, stamp_value=1, stamp_data=os.urandom(LXStamper.STAMP_SIZE)) != True:
                fail("S5.8.2 lxmf_propagation did not accept a test body")
        held = [hashlib.sha256(b).digest() for b in bodies[:2]]
        new  = hashlib.sha256(bodies[2]).digest()
        for tid in router.propagation_entries:
            if len(tid) != 32:
                fail(f"S5.8.2 propagation_entries key is {len(tid)} bytes, want 32")
        if set(held) != set(router.propagation_entries.keys()):
            fail("S5.8.2 propagation_entries keys != hashlib.sha256(lxmf_data)")
        print("PASS S5.8.2 transient_id = SHA-256(lxmf_data), 32 bytes (propagation_entries keys)")

        # ---- S5.8.2 response shapes ---------------------------------------
        r = offer([key, [new]])
        if r is not True:
            fail(f"S5.8.2 offer of only unheld ids returned {r!r}, want True")
        r = offer([key, held])
        if r is not False:
            fail(f"S5.8.2 offer of only held ids returned {r!r}, want False")
        r = offer([key, held + [new]])
        if r != [new]:
            fail(f"S5.8.2 mixed offer returned {r!r}, want [the one unheld id]")
        print("PASS S5.8.2 responses: True (wants all), False (has all), [subset] (wants some)")

        r = offer([key, [h[:16] for h in held]])
        if r is not True:
            fail(f"S5.8.2 offer of 16-byte truncated ids of held messages returned {r!r}; "
                 "want True (truncated ids never match, so all are 'wanted')")
        print("PASS S5.8.2 16-byte truncated ids never match a stored entry (node asks for all)")

        # ---- S5.8.4 order / invalid keys ----------------------------------
        swapped_key = find_key(valid_for=swapped_id, invalid_for=[correct_id])
        if not LXStamper.validate_peering_key(swapped_id, swapped_key, COST):
            fail("internal: swapped_key not valid over swapped material")
        r = offer([swapped_key, [new]])
        if r != LXMPeer.ERROR_INVALID_KEY:
            fail(f"S5.8.4 key over offerer||receiver order returned {r!r}, want ERROR_INVALID_KEY")
        print("PASS S5.8.4 key built over the swapped order (offerer || receiver) is rejected (0xf3)")

        bad_key = find_key(valid_for=None, invalid_for=[correct_id])
        r = offer([bad_key, [new]])
        if r != LXMPeer.ERROR_INVALID_KEY or LXMPeer.ERROR_INVALID_KEY != 0xf3:
            fail(f"S5.8.2 invalid peering key returned {r!r}, want ERROR_INVALID_KEY (0xf3)")
        print("PASS S5.8.2 invalid peering key -> ERROR_INVALID_KEY (0xf3)")

        # ---- S5.8.2 other error codes -------------------------------------
        r = offer([key, [new]], remote=None)
        if r != LXMPeer.ERROR_NO_IDENTITY or r != 0xf0:
            fail(f"S5.8.2 unidentified offer returned {r!r}, want ERROR_NO_IDENTITY (0xf0)")
        print("PASS S5.8.2 no remote identity -> ERROR_NO_IDENTITY (0xf0)")

        r = offer(b"")
        if r != LXMPeer.ERROR_INVALID_DATA or r != 0xf4:
            fail(f"S5.8.2 non-list payload returned {r!r}, want ERROR_INVALID_DATA (0xf4)")
        print("PASS S5.8.2 non-list payload -> ERROR_INVALID_DATA (0xf4)")

        # Upstream's shape check is `type(data) != list and len(data) < 2`:
        # a short *list* slips past it and fails on data[1] inside the
        # try, so the handler returns None, not ERROR_INVALID_DATA.
        r = offer([key])
        if r is not None:
            fail(f"S5.8.2 one-element list payload returned {r!r}, upstream returns None")
        print("PASS S5.8.2 one-element list payload -> None (exception path), not 0xf4")

        router.from_static_only = True
        r = offer([key, [new]])
        router.from_static_only = False
        if r != LXMPeer.ERROR_NO_ACCESS or r != 0xf1:
            fail(f"S5.8.2 from_static_only offer returned {r!r}, want ERROR_NO_ACCESS (0xf1)")
        print("PASS S5.8.2 from_static_only, unlisted peer -> ERROR_NO_ACCESS (0xf1)")

        offerer_pn_hash = RNS.Destination.hash_from_name_and_identity(
            f"{APP_NAME}.propagation", offerer_identity)
        router.throttled_peers[offerer_pn_hash] = time.time() + 60
        r = offer([key, [new]])
        router.throttled_peers.pop(offerer_pn_hash, None)
        if r != LXMPeer.ERROR_THROTTLED or r != 0xf6:
            fail(f"S5.8.2 throttled offer returned {r!r}, want ERROR_THROTTLED (0xf6)")
        print("PASS S5.8.2 throttled peer -> ERROR_THROTTLED (0xf6)")

    finally:
        try: RNS.Reticulum.exit_handler()
        except Exception: pass
        sys.stdout, sys.stderr = sys.__stdout__, sys.__stderr__  # exit_handler detaches stdout
        shutil.rmtree(store_dir, ignore_errors=True)
        shutil.rmtree(cfg_dir, ignore_errors=True)

    print("ALL PASS")


if __name__ == "__main__":
    main()
