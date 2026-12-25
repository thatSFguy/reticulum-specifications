"""
Verifier for SPEC.md path-table and relay-forwarding behaviour on a
transport-enabled node (S4.5 step 6.3, S12.2, S12.3.4, S12.4, S7.5/S9.7, S16.1).

Runs one upstream RNS instance with `enable_transport = Yes` and stub
interfaces (real `RNS.Interfaces.Interface.Interface` subclasses whose
process_outgoing captures bytes), registered in RNS.Transport.interfaces.
Inbound processing is made synchronous (USE_INBOUND_QUEUE = False) and the
Transport job loop is held off via Transport.jobs_lock, so every outcome is
deterministic. Announces are built by hand (signed by the real identity,
carrying a real S4.7 stamp at a lowered cost of 6) so the random_hash
timebase can be chosen per case.

  1. S4.5 step 6.3 path-table replacement (Transport._inbound):
       - unknown destination: entry inserted with hops = wire hops + 1,
         next_hop = transport_id, expires = now + PATH_TIMEOUT, used = 0;
       - equal or fewer hops replace ONLY if the random_blob is new AND its
         emission timebase is strictly newer than every cached blob; fewer
         hops with an older or equal timebase do not replace;
       - more hops replace if the timebase is newer; with an older timebase
         they replace only if the path has expired, and (RNS >= 1.6) only if
         the announce gets past announce_prefilter, i.e. something is
         waiting on the destination (path request / queued rebroadcast);
       - a duplicate random_blob never replaces on an equal-gravity
         interface, but DOES replace when heard on a higher-gravity one, and
         (more hops, same timebase) when the path is marked unresponsive
         (table insertion only, no rebroadcast queued).
  2. S12.2.1-12.2.3 DATA forwarding of HEADER_2 addressed to our transport_id:
       remaining_hops > 1 -> flags unchanged, hops+1, transport_id rewritten;
       remaining_hops == 1 -> HEADER_1 BROADCAST, flags & 0x0F kept (so the
       context_flag bit 0x20 is cleared), transport_id stripped;
       reverse_table entry keyed by the truncated packet hash (S12.2.5);
       IDX_PT_USED stamped; a packet for another transport_id is dropped.
  3. S12.2.4 / S6.6 LINKREQUEST forwarding: link_table entry (10 fields,
     keyed by link_id computed independently with signalling stripped),
     MTU clamp to min(next-hop HW_MTU, previous-hop HW_MTU), signalling
     left alone when the path is not narrower, stripped when the outbound
     interface supports neither AUTOCONFIGURE_MTU nor FIXED_MTU or has no
     HW_MTU. S6.6.3: the same clamp for a LINKREQUEST addressed to a local
     destination, using the receiving interface.
  4. S12.4.1 / S12.4.2 / S16.1 path-expiry constants and the Transport.jobs
     cull: TTL by interface mode, never-used early expiry after
     unused_path_linger (x PATH_SLOW_LINGER_FACTOR on slow interfaces),
     hops > HOP_LIMITER, vanished interface. Paths do NOT expire "within
     minutes": the shortest lifetime of any path is the never-used linger.
  5. S12.3.4 announce rate control: defaults 3600 s / grace 5 / penalty 0;
     through Transport.inbound, six rapid announces are queued for
     rebroadcast and the seventh is not, though it still updates the route
     (not the timestamp or expiry); rebroadcast counts over a simulated 24 h.

Exit code 0 on PASS, non-zero on FAIL. Fails before RNS 1.6 (no IDX_PT_USED,
no prefilter, no gravity).
"""

from __future__ import annotations

import functools
import hashlib
import os
import struct
import sys
import tempfile
import time

import RNS
from RNS.Interfaces.Interface import Interface
from RNS.Transport import Transport as T
TM = sys.modules["RNS.Transport"]  # module (RNS.Transport is the class)


# The run ends in os._exit (RNS leaves non-daemon threads behind), so every
# line is flushed as it is printed.
print = functools.partial(print, flush=True)


def fail(msg: str) -> None:
    print(f"FAIL: {msg}", flush=True)
    os._exit(1)


def init_transport_rns():
    cfg_dir = tempfile.mkdtemp(prefix="rns-verify-transport-paths-")
    with open(os.path.join(cfg_dir, "config"), "w", encoding="utf-8") as f:
        f.write("[reticulum]\nenable_transport = Yes\nshare_instance = No\n")
    return RNS.Reticulum(configdir=cfg_dir, loglevel=0)


class StubIface(Interface):
    def __init__(self, name, hw_mtu=RNS.Reticulum.MTU, bitrate=10_000_000, gravity=0,
                 autoconf=True, register=True):
        super().__init__()
        self.name = name
        self.online = True
        self.HW_MTU = hw_mtu
        self.bitrate = bitrate
        self.gravity = gravity
        self.ifac_size = 0
        self.ifac_identity = None
        self.mode = Interface.MODE_FULL
        self.announce_rate_target = None
        self.AUTOCONFIGURE_MTU = autoconf
        self.sent = []
        self.violations = []
        if register:
            T.interfaces.append(self)

    def should_ingress_limit(self):
        return False

    def protocol_violation(self, description=None, level=None):
        self.violations.append(description)

    def process_outgoing(self, data):
        self.sent.append(bytes(data))

    def __str__(self):
        return f"StubIface[{self.name}]"


# --- announces -------------------------------------------------------------

class Announcer:
    """Builds signed, stamped HEADER_2 announces with a chosen random_hash."""

    def __init__(self):
        self.identity = RNS.Identity()
        d = RNS.Destination(self.identity, RNS.Destination.IN, RNS.Destination.SINGLE,
                            "verify_transport_paths", "dest")
        probe = d.announce(send=False)            # generates the S4.7 stamp
        self.hash, self.name_hash = d.hash, d.name_hash
        self.pub = self.identity.get_public_key()
        self.app_data = probe.data[64 + 10 + 10 + 64:]   # stamp trailer only
        T.deregister_destination(d)               # a remote destination to us
        if self.hash in T.destinations_map:
            fail("could not deregister the test destination")

    def raw(self, rand5: bytes, timebase: int, wire_hops: int, transport_id: bytes) -> bytes:
        random_hash = rand5 + timebase.to_bytes(5, "big")
        sig = self.identity.sign(self.hash + self.pub + self.name_hash + random_hash + self.app_data)
        data = self.pub + self.name_hash + random_hash + sig + self.app_data
        # HEADER_2 | TRANSPORT | SINGLE | ANNOUNCE
        return bytes([0x51, wire_hops]) + transport_id + self.hash + b"\x00" + data


def feed(raw, iface, waiting=False, dest=None):
    """Inject synchronously. Clears the rebroadcast queue so the S4.5
    prefilter applies; `waiting` puts a path request on the destination,
    which is what bypasses the prefilter."""
    with T.announce_table_lock:
        T.announce_table.clear()
    T.path_requests.clear()
    if waiting:
        T.path_requests[dest] = time.time()
    T.inbound(raw, iface)
    T.path_requests.clear()


def verify_path_replacement(A, G):
    ann = Announcer()
    D = ann.hash
    t0 = int(time.time()) - 10_000
    nh = lambda i: bytes([i]) * 16
    blob = lambda i: bytes([0xB0 + i]) * 5

    def entry():
        e = T.path_table.get(D)
        if e is None:
            fail("S4.5 step 6.3 destination vanished from path_table")
        return e

    def expect(desc, replaced, before_nh, new_nh):
        got = entry()[TM.IDX_PT_NEXT_HOP]
        if replaced and got != new_nh:
            fail(f"S4.5 step 6.3 {desc}: expected the path to be replaced (next hop "
                 f"{new_nh.hex()[:8]}), still {got.hex()[:8]}")
        if not replaced and got != before_nh:
            fail(f"S4.5 step 6.3 {desc}: expected the path to be kept (next hop "
                 f"{before_nh.hex()[:8]}), now {got.hex()[:8]}")

    # 1. fresh insert
    before = time.time()
    feed(ann.raw(blob(1), t0, 3, nh(1)), A)
    e = entry()
    if e[TM.IDX_PT_HOPS] != 4 or e[TM.IDX_PT_NEXT_HOP] != nh(1) or e[TM.IDX_PT_RVCD_IF] is not A:
        fail(f"S4.5 step 6.3 fresh entry hops={e[TM.IDX_PT_HOPS]} (want 4 = wire 3 + 1), "
             f"next_hop/interface wrong")
    if not (before + T.PATH_TIMEOUT - 1 <= e[TM.IDX_PT_EXPIRES] <= time.time() + T.PATH_TIMEOUT + 1):
        fail("S12.4.1 fresh entry on a MODE_FULL interface does not expire at now + PATH_TIMEOUT")
    if e[TM.IDX_PT_USED] != 0 or e[TM.IDX_PT_RANDBLOBS] != [blob(1) + t0.to_bytes(5, "big")]:
        fail("S12.4 fresh entry: IDX_PT_USED should be 0 and random_blobs = [random_hash]")
    if len(e) != 8 or not isinstance(e[TM.IDX_PT_PACKET], bytes) or len(e[TM.IDX_PT_PACKET]) != 32:
        fail("S12.4 entry is not 8 fields with IDX_PT_PACKET = 32-byte packet hash")
    print("PASS S4.5 step 6.3 unknown destination inserted: hops = wire hops + 1, next_hop = "
          "transport_id, expires = now + PATH_TIMEOUT, used = 0, [6] = packet hash")

    cur = nh(1)
    # 2. equal hops, newer timebase -> replaces
    feed(ann.raw(blob(2), t0 + 10, 3, nh(2)), A)
    expect("equal hops, newer timebase", True, cur, nh(2)); cur = nh(2)
    # 3. fewer hops, OLDER timebase, new blob -> kept (prefilter and _inbound both)
    feed(ann.raw(blob(3), t0 + 5, 1, nh(3)), A)
    expect("fewer hops, older timebase", False, cur, nh(3))
    feed(ann.raw(blob(3), t0 + 5, 1, nh(3)), A, waiting=True, dest=D)
    expect("fewer hops, older timebase (prefilter bypassed)", False, cur, nh(3))
    # 4. fewer hops, SAME timebase, different blob -> kept
    feed(ann.raw(blob(4), t0 + 10, 1, nh(4)), A, waiting=True, dest=D)
    expect("fewer hops, equal timebase, new blob", False, cur, nh(4))
    print("PASS S4.5 step 6.3 equal/fewer hops replace only with a strictly newer emission "
          "timebase; fewer hops with an older or equal timebase do NOT replace")
    # 5. fewer hops, newer -> replaces
    feed(ann.raw(blob(5), t0 + 20, 1, nh(5)), A)
    expect("fewer hops, newer timebase", True, cur, nh(5)); cur = nh(5)
    if entry()[TM.IDX_PT_HOPS] != 2:
        fail("S4.5 step 6.3 replaced entry did not take the new hop count")
    # 6. more hops, newer, not expired -> replaces
    feed(ann.raw(blob(6), t0 + 30, 6, nh(6)), A)
    expect("more hops, newer timebase", True, cur, nh(6)); cur = nh(6)
    # 7. more hops, older, not expired -> kept even with prefilter bypassed
    feed(ann.raw(blob(7), t0 + 25, 9, nh(7)), A, waiting=True, dest=D)
    expect("more hops, older timebase, path live", False, cur, nh(7))
    # 8. more hops, older, EXPIRED path
    with T.path_table_lock:
        entry()[TM.IDX_PT_EXPIRES] = 0
    feed(ann.raw(blob(8), t0 + 1, 9, nh(8)), A)
    expect("more hops, older timebase, path expired, nothing waiting (prefilter drops it)",
           False, cur, nh(8))
    feed(ann.raw(blob(8), t0 + 1, 9, nh(8)), A, waiting=True, dest=D)
    expect("more hops, older timebase, path expired, path request waiting", True, cur, nh(8))
    cur = nh(8)
    if entry()[TM.IDX_PT_EXPIRES] < time.time() + T.PATH_TIMEOUT - 5:
        fail("S4.5 step 6.3 replacement did not renew IDX_PT_EXPIRES")
    print("PASS S4.5 step 6.3 more hops replace with a newer timebase; with an older one only "
          "if the path expired AND something waits on it (RNS >= 1.6 announce_prefilter)")

    # 9. a duplicate random_blob never replaces at equal gravity. Use the
    # NEWEST blob in the history (blob 6): the gravity and unresponsive
    # rules compare against the newest cached timebase, not the blob of
    # the path currently installed (which, after case 8, is older).
    cur_blob, cur_tb = blob(6), t0 + 30
    nblobs = len(entry()[TM.IDX_PT_RANDBLOBS])
    feed(ann.raw(cur_blob, cur_tb, 0, nh(9)), A, waiting=True, dest=D)
    expect("duplicate random_blob, fewer hops, equal gravity", False, cur, nh(9))
    feed(ann.raw(cur_blob, cur_tb, 0, nh(9)), A)
    expect("duplicate random_blob, fewer hops, equal gravity, prefilter", False, cur, nh(9))
    if len(entry()[TM.IDX_PT_RANDBLOBS]) != nblobs:
        fail("S4.5 step 6.3 a rejected duplicate was added to random_blobs")
    # 10. same duplicate on a higher-gravity interface DOES replace
    feed(ann.raw(cur_blob, cur_tb, 10, nh(10)), G)
    expect("duplicate random_blob on a higher-gravity interface, more hops", False, cur, nh(10))
    feed(ann.raw(cur_blob, cur_tb, 9, nh(10)), G)
    expect("duplicate random_blob on a higher-gravity interface, equal hops", True, cur, nh(10))
    if entry()[TM.IDX_PT_RVCD_IF] is not G:
        fail("S4.5 step 6.3 gravity replacement did not switch the interface")
    cur = nh(10)
    print("PASS S4.5 step 6.3 a duplicate random_blob does not replace, EXCEPT an equal/fewer-hop "
          "copy heard on a higher-gravity interface (RNS >= 1.6)")
    # 11. duplicate, more hops, path marked unresponsive -> table insertion only
    T.mark_path_unresponsive(D)
    feed(ann.raw(cur_blob, cur_tb, 20, nh(11)), A)
    expect("duplicate random_blob, more hops, path unresponsive", True, cur, nh(11))
    if D in T.announce_table:
        fail("S4.5 step 6.3 unresponsive-path replacement queued a rebroadcast; it is "
             "table insertion only")
    print("PASS S4.5 step 6.3 a path marked unresponsive is replaced by the same announce via "
          "another next hop, without queueing a rebroadcast")


# --- relay forwarding ------------------------------------------------------

def trunc(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()[:16]


def verify_data_forwarding(in_if, out_if):
    me = T.identity.hash
    D2, D1, NHX = os.urandom(16), os.urandom(16), os.urandom(16)
    now = time.time()
    with T.path_table_lock:
        T.path_table[D2] = [now, NHX, 2, now + T.PATH_TIMEOUT, [], out_if, os.urandom(32), 0]
        T.path_table[D1] = [now, D1, 1, now + T.PATH_TIMEOUT, [], out_if, os.urandom(32), 0]

    for flags in (0x50, 0x70):    # HEADER_2|TRANSPORT|SINGLE|DATA, without/with context_flag
        payload = os.urandom(40)
        raw = bytes([flags, 3]) + me + D2 + b"\x00" + payload
        out_if.sent.clear()
        T.inbound(raw, in_if)
        want = bytes([flags, 4]) + NHX + D2 + b"\x00" + payload
        if out_if.sent != [want]:
            fail(f"S12.2.1 remaining_hops=2 forward: got {[s.hex() for s in out_if.sent]}, "
                 f"want {want.hex()}")
        rkey = trunc(bytes([flags & 0x0F]) + raw[18:])
        re = T.reverse_table.get(rkey)
        if re is None or re[0] is not in_if or re[1] is not out_if:
            fail("S12.2.5 no reverse_table entry [rcvd_if, outb_if, ts] under the truncated hash")
    if not T.path_table[D2][TM.IDX_PT_USED]:
        fail("S12.4.2 forwarding did not stamp IDX_PT_USED")
    print("PASS S12.2.1 remaining_hops > 1: flags byte unchanged (context_flag kept), hops+1, "
          "transport_id -> next hop; S12.2.5 reverse_table keyed by truncated hash; IDX_PT_USED set")

    for flags in (0x50, 0x70):
        payload = os.urandom(40)
        raw = bytes([flags, 5]) + me + D1 + b"\x00" + payload
        out_if.sent.clear()
        T.inbound(raw, in_if)
        want = bytes([flags & 0x0F, 6]) + D1 + b"\x00" + payload
        if out_if.sent != [want]:
            fail(f"S12.2.2 remaining_hops=1 forward: got {[s.hex() for s in out_if.sent]}, "
                 f"want {want.hex()}")
    print("PASS S12.2.2 remaining_hops == 1: HEADER_1 BROADCAST, flags & 0x0F (context_flag "
          "0x20 is CLEARED), hops+1, transport_id stripped")

    out_if.sent.clear()
    T.inbound(bytes([0x50, 1]) + os.urandom(16) + D2 + b"\x00" + os.urandom(40), in_if)
    if out_if.sent:
        fail("S12.2 a HEADER_2 DATA packet for another transport_id was forwarded")
    print("PASS S12.2 HEADER_2 DATA addressed to another transport_id is not forwarded")
    return D2, D1, NHX


def verify_lr_forwarding(D2, D1, NHX):
    me = T.identity.hash
    mode = RNS.Link.MODE_DEFAULT

    def sig(mtu):
        v = (mtu & 0x1FFFFF) | (((mode << 5) & 0xE0) << 16)   # independent of upstream helper
        return struct.pack(">I", v)[1:]

    def run(desc, in_mtu, out_if, lr_mtu, want_sig, dest=D2, rem=2):
        in_if = StubIface(f"lr-in-{desc}", hw_mtu=in_mtu)
        with T.path_table_lock:
            T.path_table[dest][TM.IDX_PT_RVCD_IF] = out_if
        keys = os.urandom(64)
        data = keys + (sig(lr_mtu) if lr_mtu else b"")
        raw = bytes([0x52, 2]) + me + dest + b"\x00" + data     # HEADER_2|TRANSPORT|SINGLE|LINKREQUEST
        out_if.sent.clear()
        t_before = time.time()
        T.inbound(raw, in_if)
        if len(out_if.sent) != 1:
            fail(f"S12.2.4 [{desc}] LINKREQUEST not forwarded exactly once: {len(out_if.sent)}")
        sent = out_if.sent[0]
        if rem > 1:
            head = bytes([0x52, 3]) + T.path_table[dest][TM.IDX_PT_NEXT_HOP] + dest + b"\x00"
        else:
            head = bytes([0x02, 3]) + dest + b"\x00"
        want = head + keys + want_sig
        if sent != want:
            fail(f"S12.2.4 [{desc}] forwarded LINKREQUEST {sent[len(head)+64:].hex() or '(none)'}"
                 f" signalling, want {want_sig.hex() or '(stripped)'}")
        hashable = bytes([raw[0] & 0x0F]) + raw[18:]          # S6.3, signalling excluded
        link_id = trunc(hashable[:-3] if lr_mtu else hashable)
        le = T.link_table.get(link_id)
        if le is None:
            fail(f"S12.2.4 [{desc}] no link_table entry under the independently computed link_id")
        if len(le) != 10 or le[TM.IDX_LT_NH_TRID] != T.path_table[dest][TM.IDX_PT_NEXT_HOP] \
                or le[TM.IDX_LT_NH_IF] is not out_if or le[TM.IDX_LT_REM_HOPS] != rem \
                or le[TM.IDX_LT_RCVD_IF] is not in_if or le[TM.IDX_LT_HOPS] != 3 \
                or le[TM.IDX_LT_DSTHASH] != dest or le[TM.IDX_LT_VALIDATED] is not False \
                or le[TM.IDX_LT_TRXB] != 0:
            fail(f"S12.2.4 [{desc}] link_table entry fields wrong: {le!r}")
        exp_tmo = (8 * RNS.Reticulum.MTU / out_if.bitrate) + RNS.Link.ESTABLISHMENT_TIMEOUT_PER_HOP * max(1, rem)
        if not (t_before + exp_tmo - 0.01 <= le[TM.IDX_LT_PROOF_TMO] <= time.time() + exp_tmo + 0.01):
            fail(f"S12.2.4 [{desc}] proof timeout is not now + 8*MTU/bitrate + "
                 f"ESTABLISHMENT_TIMEOUT_PER_HOP*max(1, remaining_hops)")
        p = RNS.Packet(None, sent); p.unpack()
        if RNS.Link.link_id_from_lr_packet(p) != link_id:
            fail(f"S6.6.3 [{desc}] relay rewrite changed the link_id")
        T.interfaces.remove(in_if)

    big = StubIface("out-8192", hw_mtu=8192)
    small = StubIface("out-1064", hw_mtu=1064)
    nonauto = StubIface("out-nonauto", hw_mtu=8192, autoconf=False)
    nomtu = StubIface("out-nomtu", hw_mtu=None)
    run("next hop narrower", 8192, small, 8192, sig(1064))
    run("previous hop narrower", 600, big, 8192, sig(600))
    run("path not narrower", 8192, big, 1000, sig(1000))
    run("no signalling", 8192, small, None, b"")
    print("PASS S12.2.4 LINKREQUEST: 10-field link_table entry under link_id; signalling clamped "
          "to min(next-hop HW_MTU, previous-hop HW_MTU) when either is below the requested MTU, "
          "left alone otherwise; link_id unchanged by the rewrite")
    run("outbound without AUTOCONFIGURE/FIXED_MTU", 8192, nonauto, 8192, b"")
    run("outbound HW_MTU None", 8192, nomtu, 8192, b"")
    print("PASS S6.6.6/S12.2.4 signalling stripped (67 -> 64 bytes) when the outbound interface "
          "has no HW_MTU or supports neither AUTOCONFIGURE_MTU nor FIXED_MTU")
    run("remaining_hops == 1 (stripped to HEADER_1)", 8192, small, 8192, sig(1064), dest=D1, rem=1)
    print("PASS S12.2.4 a LINKREQUEST with remaining_hops == 1 is forwarded as HEADER_1 and still "
          "clamped and recorded in link_table")
    for i in (big, small, nonauto, nomtu):
        T.interfaces.remove(i)


# --- expiry constants and culling -------------------------------------------

def verify_local_lr_clamp():
    """S6.6.3: a LINKREQUEST for a local destination is clamped before the destination sees it."""
    local = RNS.Destination(RNS.Identity(), RNS.Destination.IN, RNS.Destination.SINGLE,
                            "verify_transport_paths", "local")
    seen = []
    local.receive = lambda packet: seen.append(bytes(packet.data))
    sig = lambda mtu: ((mtu & 0x1FFFFF) | (((RNS.Link.MODE_DEFAULT << 5) & 0xE0) << 16)).to_bytes(3, "big")
    cases = [
        ("AUTOCONFIGURE_MTU, HW_MTU 8192", dict(hw_mtu=8192), 8192, sig(8192)),
        ("AUTOCONFIGURE_MTU, HW_MTU 1064", dict(hw_mtu=1064), 8192, sig(1064)),
        ("no MTU autoconfiguration", dict(hw_mtu=8192, autoconf=False), 8192, sig(500)),
        # The strip branch is unreachable: inbound's frame-size check cannot handle None.
        ("HW_MTU None", dict(hw_mtu=None), 8192, None),
        ("no signalling", dict(hw_mtu=1064), None, b""),
    ]
    for desc, kw, mtu, want in cases:
        iface = StubIface(f"local-{desc}", **kw)
        keys = os.urandom(64)
        seen.clear()
        # HEADER_1 | BROADCAST | SINGLE | LINKREQUEST
        T.inbound(bytes([0x02, 0]) + local.hash + b"\x00" + keys + (sig(mtu) if mtu else b""), iface)
        if seen != ([] if want is None else [keys + want]):
            fail(f"S6.6.3 local LINKREQUEST, {desc}: destination saw trailers "
                 f"{[s[64:].hex() for s in seen]}, want {'no delivery' if want is None else want.hex() or '(empty)'}")
        T.interfaces.remove(iface)
    T.deregister_destination(local)
    print("PASS S6.6.3 LINKREQUEST for a local destination: clamped to the receiving interface's HW_MTU, or to "
          "500 without AUTOCONFIGURE_MTU/FIXED_MTU; nothing is received at all when HW_MTU is None")


def verify_expiry(A):
    want = {
        "PATH_TIMEOUT": 7 * 24 * 3600, "AP_PATH_TIME": 24 * 3600, "ROAMING_PATH_TIME": 6 * 3600,
        "UNUSED_PATH_LINGER": 1.75 * 3600, "UNUSED_PATH_LINGER_LEAF": 12 * 60,
        "PATH_SLOW_BITRATE": 25000, "PATH_SLOW_LINGER_FACTOR": 10,
        "PATH_POOL_UNUSED_MAX": 1536, "PATH_POOL_UNUSED_MIN": 512, "PATH_POOL_USED_TARGET": 2048,
        "MAX_RANDOM_BLOBS": 64, "REVERSE_TIMEOUT": 180, "PATH_REQUEST_TIMEOUT": 15,
        "PATH_REQUEST_GATE_TIMEOUT": 45, "TUNNEL_TIMEOUT": 8 * 3600, "HOP_LIMITER": 128,
        "pool_size_check_interval": 300, "max_pr_tags": 16000, "pr_stamp_cache_max": 256,
        "hashlist_maxsize": 1_000_000,
    }
    for k, v in want.items():
        if getattr(T, k, None) != v:
            fail(f"S12.4.1/S16.1 Transport.{k} = {getattr(T, k, None)!r}, spec says {v!r}")
    for k in ("PATHFINDER_E", "DESTINATION_TIMEOUT"):
        if hasattr(T, k):
            fail(f"S12.4.1 Transport.{k} still exists; spec says RNS 1.6 removed it")
    if T.unused_path_linger != T.UNUSED_PATH_LINGER:
        fail("S12.4.2 a transport-enabled instance does not use UNUSED_PATH_LINGER")
    for mode, ttl in ((Interface.MODE_ACCESS_POINT, T.AP_PATH_TIME),
                      (Interface.MODE_ROAMING, T.ROAMING_PATH_TIME),
                      (Interface.MODE_FULL, T.PATH_TIMEOUT)):
        i = StubIface("mode", register=False); i.mode = mode
        if T.path_timeout_from_interface(i) != ttl:
            fail(f"S12.4.1 path_timeout_from_interface(mode {mode}) != {ttl}")
    print("PASS S12.4.1/S16.1 PATH_TIMEOUT 1 week, AP 1 day, ROAMING 6 h by interface mode; "
          "UNUSED_PATH_LINGER 1.75 h on a transport node (12 min leaf); pool 512/1536/2048; "
          "MAX_RANDOM_BLOBS 64, REVERSE_TIMEOUT 180 s, PR gate 45 s")

    slow = StubIface("slow", bitrate=10_000)
    gone = StubIface("gone", register=False)
    now = time.time()
    day = now + 24 * 3600
    cases = {   # name: (entry, survives)
        "never used, 2 h old":            ([now - 7200, b"a" * 16, 2, day, [], A, b"\0" * 32, 0], False),
        "never used, 1.5 h old":          ([now - 5400, b"a" * 16, 2, day, [], A, b"\0" * 32, 0], True),
        "never used, 2 h old, slow if":   ([now - 7200, b"a" * 16, 2, day, [], slow, b"\0" * 32, 0], True),
        "used, 2 h old":                  ([now - 7200, b"a" * 16, 2, day, [], A, b"\0" * 32, now - 7200], True),
        "used, expired":                  ([now, b"a" * 16, 2, now - 1, [], A, b"\0" * 32, now], False),
        "hops 0, expired":                ([now, b"a" * 16, 0, now - 1, [], A, b"\0" * 32, 0], True),
        "hops > HOP_LIMITER":             ([now, b"a" * 16, 129, day, [], A, b"\0" * 32, now], False),
        "interface removed":              ([now, b"a" * 16, 2, day, [], gone, b"\0" * 32, now], False),
    }
    keys = {}
    with T.path_table_lock:
        for name, (e, _) in cases.items():
            keys[name] = os.urandom(16)
            T.path_table[keys[name]] = e
    T.tables_last_culled = 0
    T.jobs_lock.release()
    try:
        T.jobs()
    finally:
        T.jobs_lock.acquire()
    for name, (_, survives) in cases.items():
        if (keys[name] in T.path_table) != survives:
            fail(f"S12.4.2 cull: path '{name}' {'was removed' if survives else 'survived'}")
    T.interfaces.remove(slow)
    print("PASS S12.4.2 Transport.jobs cull: never-used path dropped after unused_path_linger "
          "(x10 on a < 25 kbps interface), used path kept until expiry, hops-0 entries kept, "
          "hops > HOP_LIMITER and vanished-interface paths dropped")


def verify_announce_rate_control():
    r = RNS.Reticulum.get_instance()
    got = (r._default_ar_target(), r._default_ar_grace(), r._default_ar_penalty())
    if got != (3600, 5, 0):
        fail(f"S12.3.4 default target/grace/penalty = {got}, spec says (3600, 5, 0)")

    iface = StubIface("rate")
    iface.announce_rate_target, iface.announce_rate_grace, iface.announce_rate_penalty = got
    ann = Announcer()
    t0 = int(time.time()) - 1000
    before = None
    for n in range(1, 8):
        nh = bytes([n]) * 16
        feed(ann.raw(bytes([n]) * 5, t0 + n, 2, nh), iface)
        entry = T.path_table.get(ann.hash)
        if entry is None or entry[TM.IDX_PT_NEXT_HOP] != nh:
            fail(f"S12.3.4 announce {n} did not update the route")
        queued = ann.hash in T.announce_table
        if queued != (n <= 6):
            fail(f"S12.3.4 announce {n} {'was' if queued else 'was not'} queued for rebroadcast")
        times = (entry[TM.IDX_PT_TIMESTAMP], entry[TM.IDX_PT_EXPIRES])
        if n == 7 and times != before:
            fail("S12.3.4 a rate-blocked announce refreshed the path timestamp or expiry")
        before = times
    T.interfaces.remove(iface)
    print("PASS S12.3.4 announces 1-6 in quick succession are queued for rebroadcast, the 7th is "
          "not; it updates the route but not the timestamp or expiry")

    for minutes, sent, want in ((10, 144, 25), (30, 48, 20), (60, 24, 24)):
        table = type(T.announce_rate_table)(max_timestamps=T.MAX_RATE_TIMESTAMPS)
        passed = sum(not table.check_and_update(b"d" * 16, 1e6 + i * minutes * 60, *got)
                     for i in range(sent))
        if passed != want:
            fail(f"S12.3.4 every {minutes} min for 24 h: {passed} of {sent} pass, spec says {want}")
    print("PASS S12.3.4 rebroadcast over 24 h: 25 of 144 at 10 min, 20 of 48 at 30 min, 24 of 24 at 60 min")


def main():
    T.DESTINATION_VALUE = 6.0
    T.DESTINATION_COST = 6.0
    init_transport_rns()
    print(f"verify_transport_paths.py against RNS {RNS.__version__}")
    if not RNS.Reticulum.transport_enabled():
        fail("transport is not enabled")
    T.USE_INBOUND_QUEUE = False
    T.jobs_lock.acquire()          # hold the job loop off: no cull, no rebroadcast
    try:
        A = StubIface("A", gravity=0)
        G = StubIface("G", gravity=1)
        verify_path_replacement(A, G)
        in_if = StubIface("in", hw_mtu=8192)
        out_if = StubIface("out", hw_mtu=8192)
        D2, D1, NHX = verify_data_forwarding(in_if, out_if)
        verify_lr_forwarding(D2, D1, NHX)
        verify_local_lr_clamp()
        verify_expiry(A)
        verify_announce_rate_control()
    finally:
        T.jobs_lock.release()
    print("ALL PASS")


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except BaseException:
        import traceback
        traceback.print_exc()
        sys.stdout.flush()
        os._exit(1)
    finally:
        RNS.Reticulum.exit_handler()
        sys.stdout, sys.stderr = sys.__stdout__, sys.__stderr__  # exit_handler detaches stdout
    sys.stdout.flush()
    os._exit(0)
