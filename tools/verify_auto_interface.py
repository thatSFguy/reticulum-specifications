"""
Verifier for SPEC.md S8.6 (AutoInterface multicast discovery).

Drives upstream RNS.Interfaces.AutoInterface with no real sockets: the
host's NICs are hidden (list_interfaces returns []) so __init__ opens
nothing, and the module-level `socket` name in AutoInterface.py is
replaced by a fake that records sendto() and serves preset recvfrom()
datagrams. Checks:

  1. S8.6.2 / S8.6.3 constants: DEFAULT_DISCOVERY_PORT 29716,
     unicast_discovery_port = discovery_port + 1 (29717), DEFAULT_DATA_PORT
     42671, DEFAULT_GROUP_ID b"reticulum", HW_MTU 1196, ANNOUNCE_INTERVAL
     1.6, PEERING_TIMEOUT 22.0, PEER_JOB_INTERVAL 4.0, MCAST_ECHO_TIMEOUT
     6.5, reverse_peering_interval = 3.25 * ANNOUNCE_INTERVAL (5.2 s).

  2. S8.6.1 multicast address: recomputed with hashlib from
     SHA-256(group_id) for the default config, a custom group_id, every
     discovery_scope keyword (link 2 / admin 4 / site 5 / organisation 8 /
     global e) and both multicast_address_type keywords (temporary 1 /
     permanent 0). Defaults are temporary + link -> "ff12:0:...".

  3. S8.6.4 discovery body: the multicast announce (peer_announce) and
     the unicast reverse announce (reverse_announce) both send exactly
     the 32-byte token SHA-256(group_id || link_local_addr_utf8) -- no
     msgpack, no MTU, no IFAC. Multicast goes to
     mcast_discovery_address:discovery_port; reverse goes to
     peer_addr%ifname:discovery_port+1.

  4. S8.6.4 receiver: discovery_handler compares data[:32] against
     SHA-256(group_id || ipv6_src): a matching token calls add_peer; a
     token from a different group_id, or one computed over a different
     address than the datagram's source, is ignored. Bytes after the
     first 32 are not examined. Nothing is accepted before final_init.

  5. S8.6.5 data path: add_peer spawns an AutoInterfacePeer (HW_MTU 1196);
     its process_outgoing sends the packet bytes unchanged as one UDP
     datagram to peer_addr%ifindex:data_port; the UDP server handler
     passes one datagram as one packet to owner.inbound; a duplicate of
     the same datagram within MULTI_IF_DEQUE_TTL is dropped. A token
     from our own link-local address is an echo, not a peer.

Exit code 0 on PASS, non-zero on FAIL.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import shutil
import struct
import sys
import tempfile
import types

import RNS
import RNS.Interfaces.AutoInterface as AImod
from RNS.Interfaces.AutoInterface import AutoInterface, AutoInterfacePeer, AutoInterfaceHandler

IFNAME   = "eth9"
IFINDEX  = 7
OUR_LL   = "fe80::1"
PEER_LL  = "fe80::2"


def fail(msg: str) -> None:
    print(f"FAIL: {msg}")
    sys.exit(1)


def init_minimal_rns(cfg_dir):
    with open(os.path.join(cfg_dir, "config"), "w", encoding="utf-8") as f:
        f.write("[reticulum]\nenable_transport = No\nshare_instance = No\n")
    return RNS.Reticulum(configdir=cfg_dir, loglevel=0)


class NoNicAutoInterface(AutoInterface):
    """Hide host NICs so __init__ binds nothing."""
    def list_interfaces(self):
        return []


class FakeSocketModule:
    """Stands in for the `socket` module inside AutoInterface.py."""
    AF_INET6 = 10
    SOCK_DGRAM = 2
    SOL_SOCKET = 1
    SO_REUSEADDR = 2
    IPPROTO_IPV6 = 41
    IPV6_MULTICAST_IF = 17
    IPV6_JOIN_GROUP = 20

    def __init__(self):
        self.sent = []          # (data, sockaddr)
        self.opts = []          # (level, opt, value)
        self.recv_queue = []    # (data, src) served by recvfrom
        self.on_empty = None

    def if_nametoindex(self, name):
        return IFINDEX

    def getaddrinfo(self, host, port, family, socktype):
        return [(family, socktype, 17, "", (host, port, 0, 0))]

    def socket(self, family, socktype):
        mod = self

        class S:
            def setsockopt(self, level, opt, value): mod.opts.append((level, opt, value))
            def sendto(self, data, addr): mod.sent.append((bytes(data), addr))
            def recvfrom(self, n):
                if mod.recv_queue: return mod.recv_queue.pop(0)
                mod.on_empty()
                return (b"", None)
            def close(self): pass
        return S()


def expected_mcast(group_id, addr_type, scope):
    g = hashlib.sha256(group_id).digest()
    hextets = ["0"] + ["%02x" % int.from_bytes(g[i:i + 2], "big") for i in range(2, 14, 2)]
    return f"ff{addr_type}{scope}:" + ":".join(hextets)


def same_addr(a, b):
    return ipaddress.IPv6Address(a) == ipaddress.IPv6Address(b)


def make_iface(owner, **cfg):
    cfg.setdefault("name", "verify")
    iface = NoNicAutoInterface(owner, cfg)
    # Fields RNS.Reticulum._add_interface would normally set.
    iface.ifac_size = 16
    iface.ifac_netname = None
    iface.ifac_netkey = None
    iface.announce_rate_grace = None
    iface.announce_rate_penalty = None
    iface.mode = RNS.Interfaces.Interface.Interface.MODE_FULL
    return iface


def main():
    print(f"verify_auto_interface.py against RNS {RNS.__version__}")
    cfg_dir = tempfile.mkdtemp(prefix="rns-verify-auto-")
    init_minimal_rns(cfg_dir)
    real_socket = AImod.socket
    fake = FakeSocketModule()
    spawned = []
    try:
        inbound = []
        owner = types.SimpleNamespace(inbound=lambda data, iface: inbound.append((bytes(data), iface)))

        # ---- 1. constants / defaults ------------------------------------
        A = AutoInterface
        consts = {
            "DEFAULT_DISCOVERY_PORT": (A.DEFAULT_DISCOVERY_PORT, 29716),
            "DEFAULT_DATA_PORT":      (A.DEFAULT_DATA_PORT, 42671),
            "DEFAULT_GROUP_ID":       (A.DEFAULT_GROUP_ID, b"reticulum"),
            "HW_MTU":                 (A.HW_MTU, 1196),
            "ANNOUNCE_INTERVAL":      (A.ANNOUNCE_INTERVAL, 1.6),
            "PEERING_TIMEOUT":        (A.PEERING_TIMEOUT, 22.0),
            "PEER_JOB_INTERVAL":      (A.PEER_JOB_INTERVAL, 4.0),
            "MCAST_ECHO_TIMEOUT":     (A.MCAST_ECHO_TIMEOUT, 6.5),
            "MULTI_IF_DEQUE_TTL":     (A.MULTI_IF_DEQUE_TTL, 0.75),
        }
        for k, (got, want) in consts.items():
            if got != want: fail(f"S8.6 {k} = {got!r}, want {want!r}")

        iface = make_iface(owner)
        if iface.group_id != b"reticulum": fail(f"S8.6.1 default group_id {iface.group_id!r}")
        if iface.discovery_port != 29716 or iface.unicast_discovery_port != 29717 or iface.data_port != 42671:
            fail(f"S8.6.2 default ports {iface.discovery_port}/{iface.unicast_discovery_port}/{iface.data_port}, "
                 "want 29716/29717/42671")
        if abs(iface.reverse_peering_interval - 5.2) > 1e-9:
            fail(f"S8.6.3 reverse_peering_interval {iface.reverse_peering_interval}, want 5.2")
        custom = make_iface(owner, discovery_port="40000", data_port="40010")
        if custom.unicast_discovery_port != 40001 or custom.data_port != 40010:
            fail("S8.6.2 unicast_discovery_port must track discovery_port + 1")
        print("PASS S8.6.2/S8.6.3 ports 29716 / +1 = 29717 / 42671, group_id b'reticulum', HW_MTU 1196, "
              "intervals 1.6 / 22.0 / 4.0 / 6.5 s, reverse peering every 3.25 x 1.6 = 5.2 s")

        # ---- 2. multicast address derivation ----------------------------
        want = expected_mcast(b"reticulum", "1", "2")
        if iface.mcast_discovery_address != want:
            fail(f"S8.6.1 default mcast address {iface.mcast_discovery_address}, want {want}")
        if not iface.mcast_discovery_address.startswith("ff12:0:"):
            fail("S8.6.1 default address does not start ff12:0:")
        default_addr = iface.mcast_discovery_address
        scopes = {"link": "2", "admin": "4", "site": "5", "organisation": "8", "global": "e"}
        types_ = {"temporary": "1", "permanent": "0"}
        for skw, sv in scopes.items():
            for tkw, tv in types_.items():
                i2 = make_iface(owner, group_id="verify-group", discovery_scope=skw, multicast_address_type=tkw)
                w = expected_mcast(b"verify-group", tv, sv)
                if i2.mcast_discovery_address != w:
                    fail(f"S8.6.1 {skw}/{tkw}: {i2.mcast_discovery_address}, want {w}")
                ipaddress.IPv6Address(i2.mcast_discovery_address)  # must parse
        print(f"PASS S8.6.1 mcast address = ff<type><scope>:0:<SHA256(group_id)[2:14] as 6 hextets> "
              f"(default {default_addr}); 5 scopes x 2 types recomputed")

        # ---- 3. discovery token emission --------------------------------
        AImod.socket = fake
        iface.adopted_interfaces[IFNAME] = OUR_LL
        iface.link_local_addresses.append(OUR_LL)
        token = hashlib.sha256(b"reticulum" + OUR_LL.encode("utf-8")).digest()

        iface.peer_announce(IFNAME)
        if len(fake.sent) != 1: fail(f"S8.6.4 peer_announce sent {len(fake.sent)} datagrams, want 1")
        data, dst = fake.sent.pop()
        if data != token or len(data) != 32:
            fail(f"S8.6.4 multicast discovery body is {data.hex()} ({len(data)} B), "
                 f"want SHA256(group_id || link_local_addr) = {token.hex()}")
        if not same_addr(dst[0], default_addr) or dst[1] != 29716:
            fail(f"S8.6.4 multicast announce sent to {dst}, want {default_addr}:29716")
        if (FakeSocketModule.IPPROTO_IPV6, FakeSocketModule.IPV6_MULTICAST_IF, struct.pack("I", IFINDEX)) not in fake.opts:
            fail("S8.6.4 multicast announce did not set IPV6_MULTICAST_IF to the interface index")
        print("PASS S8.6.4 multicast discovery datagram = 32-byte SHA256(group_id || own_link_local_utf8), "
              "to mcast_addr:29716")

        iface.reverse_announce(IFNAME, PEER_LL)
        data, dst = fake.sent.pop()
        if data != token: fail("S8.6.4 reverse_announce body differs from the multicast token")
        if dst[0] != f"{PEER_LL}%{IFNAME}" or dst[1] != 29717:
            fail(f"S8.6.4 reverse announce sent to {dst}, want {PEER_LL}%{IFNAME}:29717")
        print("PASS S8.6.4 reverse (unicast) peering datagram = same 32-byte token, to peer%ifname:29717")

        # ---- 4. discovery receive / authentication ----------------------
        added = []
        iface.add_peer = lambda addr, ifn: added.append((addr, ifn))
        sock = fake.socket(fake.AF_INET6, fake.SOCK_DGRAM)

        def run(datagrams, final_init_done=True):
            added.clear()
            iface.detached = False
            iface.final_init_done = final_init_done
            fake.recv_queue = list(datagrams)
            fake.on_empty = lambda: setattr(iface, "detached", True)
            iface.discovery_handler(sock, IFNAME, announce=False)
            return list(added)

        peer_token = hashlib.sha256(b"reticulum" + PEER_LL.encode()).digest()
        src = (PEER_LL, 29716, 0, IFINDEX)
        if run([(peer_token, src)]) != [(PEER_LL, IFNAME)]:
            fail("S8.6.4 a valid token from the datagram's source did not call add_peer")
        if run([(peer_token + b"\x00" * 16, src)]) != [(PEER_LL, IFNAME)]:
            fail("S8.6.4 receiver should compare only data[:32]")
        wrong_group = hashlib.sha256(b"other-group" + PEER_LL.encode()).digest()
        if run([(wrong_group, src)]) != []:
            fail("S8.6.4 a token from a different group_id was accepted")
        if run([(peer_token, ("fe80::3", 29716, 0, IFINDEX))]) != []:
            fail("S8.6.4 a token computed over a different address than the source was accepted")
        if run([(peer_token[:31], src)]) != []:
            fail("S8.6.4 a truncated token was accepted")
        if run([(peer_token, src)], final_init_done=False) != []:
            fail("S8.6.4 a token was accepted before final_init completed")
        print("PASS S8.6.4 receiver accepts iff data[:32] == SHA256(group_id || ipv6_src); "
              "wrong group / spoofed source / short token rejected")
        del iface.add_peer

        # ---- 5. peers and the data path ---------------------------------
        iface.add_peer(OUR_LL, IFNAME)
        if iface.spawned_interfaces or iface.peers:
            fail("S8.6.3 our own echoed token created a peer")
        if IFNAME not in iface.initial_echoes:
            fail("S8.6.3 our own echoed token was not recorded as a multicast echo")
        iface.add_peer(PEER_LL, IFNAME)
        peer = iface.spawned_interfaces.get(PEER_LL)
        if not isinstance(peer, AutoInterfacePeer): fail("S8.6.5 add_peer did not spawn an AutoInterfacePeer")
        spawned.append(peer)
        if peer.HW_MTU != 1196: fail(f"S8.6.5 spawned peer HW_MTU {peer.HW_MTU}, want 1196")
        print("PASS S8.6.5 own-address token is a multicast echo; a peer token spawns AutoInterfacePeer (HW_MTU 1196)")

        pkt = os.urandom(200)
        fake.sent.clear()
        peer.process_outgoing(pkt)
        if len(fake.sent) != 1: fail("S8.6.5 one packet did not produce one datagram")
        data, dst = fake.sent[0]
        if data != pkt: fail("S8.6.5 outbound datagram is not the raw packet bytes")
        if dst[0] != f"{PEER_LL}%{IFINDEX}" or dst[1] != 42671:
            fail(f"S8.6.5 data sent to {dst}, want {PEER_LL}%{IFINDEX}:42671")

        iface.online = True
        handler = types.SimpleNamespace(request=(pkt, None), client_address=(PEER_LL, 42671, 0, IFINDEX),
                                        callback=iface.process_incoming)
        AutoInterfaceHandler.handle(handler)
        AutoInterfaceHandler.handle(handler)  # duplicate within MULTI_IF_DEQUE_TTL
        if len(inbound) != 1 or inbound[0][0] != pkt or inbound[0][1] is not peer:
            fail(f"S8.6.5 inbound delivery {[(len(d), i) for d, i in inbound]}, want exactly one raw packet via the peer")
        print("PASS S8.6.5 data: one packet = one raw UDP datagram to peer%ifindex:42671, no framing; "
              "duplicate within 0.75 s dropped")

    finally:
        AImod.socket = real_socket
        for p in spawned:
            try: p.detach(); p.teardown()
            except Exception: pass
        try: RNS.Reticulum.exit_handler()
        except Exception: pass
        sys.stdout, sys.stderr = sys.__stdout__, sys.__stderr__  # exit_handler detaches stdout
        shutil.rmtree(cfg_dir, ignore_errors=True)

    print("ALL PASS")


if __name__ == "__main__":
    main()
