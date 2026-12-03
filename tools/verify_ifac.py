"""
Verifier for SPEC.md S2.1 / S2.6 Interface Access Codes (IFAC).

Interfaces are configured through upstream's own config path: a temp
Reticulum config declares several interfaces of an external interface type
(a stub Interface subclass written into <configdir>/interfaces/ whose
process_outgoing captures the bytes it is handed), so
Reticulum._synthesize_interface parses networkname / passphrase / ifac_size
and derives the IFAC credentials exactly as it does for a real interface.
Everything below is then recomputed independently with hashlib and the
`cryptography` package (HKDF-SHA256, Ed25519) and compared byte-for-byte.

  1. Config: ifac_size is given in BITS and floored to bytes (64 -> 8,
     15 -> 1, 512 -> 64); a value below 8 bits is ignored and the class's
     DEFAULT_IFAC_SIZE is used, as it is when ifac_size is absent. The
     literal value "None" for network_name / passphrase is ignored.
     Default sizes per built-in interface class (16 or 8 bytes).

  2. Key derivation:
       origin   = SHA256(utf8(netname)) || SHA256(utf8(passphrase))
                  (either term omitted if not configured, in that order)
       ifac_key = HKDF-SHA256(ikm=SHA256(origin), salt=IFAC_SALT,
                              info="", L=64)
     ifac_identity is RNS.Identity.from_bytes(ifac_key): X25519 private =
     ifac_key[0:32], Ed25519 private seed = ifac_key[32:64].
     ifac_signature = Ed25519-sign(SHA256(ifac_key)) (local display only).

  3. Egress (Transport.transmit -> handle_outgoing_ifac), for each size:
       ifac  = Ed25519-sign(raw)[-ifac_size:]       (tail of the signature)
       mask  = HKDF-SHA256(ikm=ifac, salt=ifac_key, info="", L=len(raw)+ifac_size)
       wire  = [(raw[0]^mask[0]) | 0x80, raw[1]^mask[1]] || ifac
               || (raw[2+i] ^ mask[2+ifac_size+i] for each i)
     i.e. the IFAC field is inserted at offset 2 and is NOT masked; every
     other byte, including the flags byte and the hops byte, is XORed with
     the mask at the same wire offset; bit 7 of byte 0 is then forced to 1.
     handle_outgoing_ifac_legacy produces identical bytes.

  4. Ingress (Transport.inbound -> preprocess_inbound -> handle_ifac):
     the wire bytes are accepted on an interface with the same credentials
     and size, and the packet handed on is exactly the original raw (flag
     bit 7 cleared, IFAC removed, header and payload unmasked).

  5. Drops (each increments interface.ifac_violations and never reaches
     packet_filter): IFAC byte tampered, masked payload byte tampered,
     right size but different credentials, same credentials but different
     ifac_size, no IFAC flag on an IFAC interface, IFAC flag on an open
     interface, IFAC flag set but len(raw) <= 2 + ifac_size. An unflagged
     packet on an open interface is accepted (control).

  6. Upper bound: config does not clamp ifac_size; at 520 bits (65 bytes)
     the mask is one byte longer than the frame and transmit emits nothing.

Exit code 0 on PASS, non-zero on FAIL.
"""

from __future__ import annotations

import hashlib
import os
import sys
import tempfile
import traceback

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import RNS


def fail(msg: str) -> None:
    print(f"FAIL: {msg}")
    sys.exit(1)


# Independent copy of RNS/Reticulum.py IFAC_SALT (not read from RNS).
IFAC_SALT = bytes.fromhex("adf54d882c9a9b80771eb4995d702d4a3e733391b2a0f53f416d9f907e55cff8")

NETNAME = "verify-ifac-net"
NETKEY = "correct horse battery staple"

STUB_MODULE = '''
class IfacStub(Interface):
    def __init__(self, owner, configuration):
        super().__init__()
        c = Interface.get_config_obj(configuration)
        self.owner = owner
        self.name = c["name"]
        self.HW_MTU = 1064
        self.bitrate = 1000000
        self.online = True
        self.sent = []

    def process_outgoing(self, data):
        self.sent.append(bytes(data))
        self.txb += len(data)

    def __str__(self):
        return "IfacStub[" + self.name + "]"

interface_class = IfacStub
'''

# name -> (config lines, expected netname, expected netkey, expected ifac_size or None for "no IFAC")
INTERFACES = {
    "both64":   (["network_name = " + NETNAME, "passphrase = " + NETKEY, "ifac_size = 64"], NETNAME, NETKEY, 8),
    "both128":  (["network_name = " + NETNAME, "passphrase = " + NETKEY, "ifac_size = 128"], NETNAME, NETKEY, 16),
    "nameonly": (["networkname = " + NETNAME, "ifac_size = 64"], NETNAME, None, 8),
    "keyonly":  (["pass_phrase = " + NETKEY, "ifac_size = 15"], None, NETKEY, 1),
    "default":  (["passphrase = " + NETKEY], None, NETKEY, 16),
    "tiny":     (["passphrase = " + NETKEY, "ifac_size = 7"], None, NETKEY, 16),
    "full":     (["passphrase = " + NETKEY, "ifac_size = 512"], None, NETKEY, 64),
    "oversize": (["passphrase = " + NETKEY, "ifac_size = 520"], None, NETKEY, 65),
    "literal":  (["network_name = None", "passphrase = None"], None, None, None),
    "open":     ([], None, None, None),
}


def init_rns_with_stub_interfaces():
    cfg_dir = tempfile.mkdtemp(prefix="rns-verify-ifac-")
    os.makedirs(os.path.join(cfg_dir, "interfaces"), exist_ok=True)
    with open(os.path.join(cfg_dir, "interfaces", "IfacStub.py"), "w", encoding="utf-8") as f:
        f.write(STUB_MODULE)
    lines = ["[reticulum]", "enable_transport = No", "share_instance = No", "", "[interfaces]"]
    for name, (cfg, *_rest) in INTERFACES.items():
        lines += [f"  [[{name}]]", "    type = IfacStub", "    enabled = yes"] + ["    " + l for l in cfg]
    with open(os.path.join(cfg_dir, "config"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    return RNS.Reticulum(configdir=cfg_dir, loglevel=0)


def hkdf(ikm: bytes, salt: bytes, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=b"").derive(ikm)


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def expected_key(netname, netkey) -> bytes:
    origin = b""
    if netname is not None:
        origin += sha256(netname.encode("utf-8"))
    if netkey is not None:
        origin += sha256(netkey.encode("utf-8"))
    return hkdf(sha256(origin), IFAC_SALT, 64)


def ed_sign(ifac_key: bytes, msg: bytes) -> bytes:
    return Ed25519PrivateKey.from_private_bytes(ifac_key[32:64]).sign(msg)


def expected_wire(ifac_key: bytes, size: int, raw: bytes) -> bytes:
    ifac = ed_sign(ifac_key, raw)[-size:]
    mask = hkdf(ifac, ifac_key, len(raw) + size)
    out = bytes([(raw[0] ^ mask[0]) | 0x80, raw[1] ^ mask[1]]) + ifac
    out += bytes(b ^ mask[2 + size + i] for i, b in enumerate(raw[2:]))
    return out


def raw_pub(key) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


class InboundProbe:
    """Patch Transport.packet_filter to record what survives IFAC processing."""
    def __init__(self):
        self.seen = []
        self.real = RNS.Transport.packet_filter

    def __enter__(self):
        def fake_filter(packet):
            self.seen.append(bytes(packet.raw))
            return False  # stop processing here; we only care what got through
        RNS.Transport.packet_filter = staticmethod(fake_filter)
        return self

    def __exit__(self, *a):
        RNS.Transport.packet_filter = self.real


def feed(iface, wire):
    """Returns (accepted_raw_or_None, ifac_violations_delta)."""
    before = iface.ifac_violations
    with InboundProbe() as p:
        RNS.Transport.inbound(wire, iface)
    delta = iface.ifac_violations - before
    if len(p.seen) > 1:
        fail("probe saw more than one packet")
    return (p.seen[0] if p.seen else None), delta


def verify_config(ifs):
    for name, (_cfg, netname, netkey, size) in INTERFACES.items():
        i = ifs[name]
        if size is None:
            if i.ifac_identity is not None:
                fail(f"S2.6 interface {name}: IFAC enabled but should not be")
            continue
        if i.ifac_size != size:
            fail(f"S2.6 interface {name}: ifac_size {i.ifac_size}, want {size}")
        if (i.ifac_netname, i.ifac_netkey) != (netname, netkey):
            fail(f"S2.6 interface {name}: netname/netkey {(i.ifac_netname, i.ifac_netkey)}")
    if RNS.Interfaces.Interface.Interface.DEFAULT_IFAC_SIZE != 16:
        fail("S2.6 Interface.DEFAULT_IFAC_SIZE != 16")
    print("PASS S2.6 config: ifac_size in bits floored to bytes (64->8, 15->1, 512->64); "
          "<8 bits or absent -> DEFAULT_IFAC_SIZE; literal \"None\" names ignored")

    from RNS.Interfaces import (AutoInterface, BackboneInterface, I2PInterface, KISSInterface,
                                AX25KISSInterface, PipeInterface, RNodeInterface, RNodeMultiInterface,
                                SerialInterface, TCPInterface, UDPInterface, WeaveInterface)
    want = {
        AutoInterface.AutoInterface: 16, BackboneInterface.BackboneInterface: 16,
        BackboneInterface.BackboneClientInterface: 16, I2PInterface.I2PInterface: 16,
        TCPInterface.TCPClientInterface: 16, TCPInterface.TCPServerInterface: 16,
        UDPInterface.UDPInterface: 16, WeaveInterface.WeaveInterface: 16,
        RNodeInterface.RNodeInterface: 8, RNodeMultiInterface.RNodeMultiInterface: 8,
        SerialInterface.SerialInterface: 8, KISSInterface.KISSInterface: 8,
        AX25KISSInterface.AX25KISSInterface: 8, PipeInterface.PipeInterface: 8,
    }
    for cls, n in want.items():
        if cls.DEFAULT_IFAC_SIZE != n:
            fail(f"S2.6 {cls.__name__}.DEFAULT_IFAC_SIZE = {cls.DEFAULT_IFAC_SIZE}, want {n}")
    print("PASS S2.6 DEFAULT_IFAC_SIZE: 16 bytes for Auto/Backbone/I2P/TCP/UDP/Weave (and base Interface); "
          "8 bytes for RNode/RNodeMulti/Serial/KISS/AX25KISS/Pipe")


def verify_key_derivation(ifs):
    if RNS.Reticulum.IFAC_SALT != IFAC_SALT:
        fail("S2.6 Reticulum.IFAC_SALT differs from the documented constant")
    for name, (_cfg, netname, netkey, size) in INTERFACES.items():
        if size is None:
            continue
        i = ifs[name]
        k = expected_key(netname, netkey)
        if i.ifac_key != k:
            fail(f"S2.6 interface {name}: ifac_key does not match HKDF(SHA256(origin), IFAC_SALT, 64)")
        ed = Ed25519PrivateKey.from_private_bytes(k[32:])
        x = X25519PrivateKey.from_private_bytes(k[:32])
        if i.ifac_identity.sig_pub_bytes != raw_pub(ed.public_key()):
            fail(f"S2.6 interface {name}: ifac_identity Ed25519 key is not ifac_key[32:64]")
        if i.ifac_identity.pub_bytes != raw_pub(x.public_key()):
            fail(f"S2.6 interface {name}: ifac_identity X25519 key is not ifac_key[0:32]")
        if i.ifac_signature != ed.sign(sha256(k)):
            fail(f"S2.6 interface {name}: ifac_signature != sign(SHA256(ifac_key))")
    # Order and presence matter: name-only, key-only and both all differ.
    keys = {ifs[n].ifac_key for n in ("both64", "nameonly", "keyonly")}
    if len(keys) != 3:
        fail("S2.6 netname-only / passphrase-only / both should derive distinct keys")
    if ifs["both64"].ifac_key != ifs["both128"].ifac_key:
        fail("S2.6 ifac_size must not affect ifac_key")
    print("PASS S2.6 ifac_key = HKDF-SHA256(SHA256(SHA256(netname)||SHA256(passphrase)), IFAC_SALT, L=64); "
          "identity = X25519(key[0:32]) + Ed25519(key[32:64]); ifac_signature = sign(SHA256(ifac_key))")


def sample_raws():
    dest = RNS.Destination(None, RNS.Destination.OUT, RNS.Destination.PLAIN, "verify_ifac", "probe")
    out = []
    for payload in (b"x", b"interface access code probe", bytes(range(256)) + bytes(range(144))):
        p = RNS.Packet(dest, payload)
        p.pack()
        out.append(p.raw)
    return out


def verify_egress(ifs, raws):
    for name in ("both64", "both128", "nameonly", "keyonly", "default", "full"):
        i = ifs[name]
        n = i.ifac_size
        for raw in raws:
            i.sent.clear()
            RNS.Transport.transmit(i, raw)
            if len(i.sent) != 1:
                fail(f"S2.6 {name}: transmit emitted {len(i.sent)} frames")
            wire = i.sent[0]
            if len(wire) != len(raw) + n:
                fail(f"S2.6 {name}: wire length {len(wire)}, want {len(raw)}+{n}")
            if wire != expected_wire(i.ifac_key, n, raw):
                fail(f"S2.6 {name}: wire bytes differ from independent recomputation")
            if wire[2:2 + n] != ed_sign(i.ifac_key, raw)[-n:]:
                fail(f"S2.6 {name}: IFAC field is not the last {n} bytes of the signature")
            if not wire[0] & 0x80:
                fail(f"S2.6 {name}: IFAC flag not set")
            if RNS.Transport.handle_outgoing_ifac_legacy(i, raw) != wire:
                fail(f"S2.6 {name}: legacy and current egress transforms differ")
    # Unmasked bytes: flags and hops differ from the plaintext (with these fixed inputs).
    i = ifs["both64"]
    raw = raws[1]
    w = expected_wire(i.ifac_key, 8, raw)
    if (w[0] & 0x7f) == (raw[0] & 0x7f) and w[1] == raw[1]:
        fail("S2.6 flags and hops bytes appear unmasked")
    ifs["open"].sent.clear()
    RNS.Transport.transmit(ifs["open"], raw)
    if ifs["open"].sent != [raw]:
        fail("S2.6 open interface should transmit raw unchanged")
    print("PASS S2.6 egress: ifac = sign(raw)[-n:]; mask = HKDF(ifac, salt=ifac_key, L=len(raw)+n); "
          "wire = mask-XOR of [flags|0x80, hops] || ifac (unmasked) || rest; legacy == current; "
          "sizes 1, 8, 16, 64")


def verify_ingress(ifs, raws):
    for name in ("both64", "both128", "nameonly", "keyonly", "default", "full"):
        i = ifs[name]
        for raw in raws:
            wire = expected_wire(i.ifac_key, i.ifac_size, raw)
            got, dv = feed(i, wire)
            if got != raw or dv != 0:
                fail(f"S2.6 {name}: valid IFAC packet not accepted as original raw (dv={dv})")
    raw = raws[0]
    got, dv = feed(ifs["open"], raw)
    if got != raw or dv != 0:
        fail("S2.6 control: unflagged packet on open interface not accepted")
    print("PASS S2.6 ingress: valid IFAC frames accepted on matching interface; delivered bytes == original raw")


def expect_drop(iface, wire, what):
    got, dv = feed(iface, wire)
    if got is not None or dv != 1:
        fail(f"S2.6 {what}: not dropped as an IFAC violation (accepted={got is not None}, dv={dv})")


def verify_drops(ifs, raws):
    a = ifs["both64"]
    raw = raws[1]
    good = expected_wire(a.ifac_key, 8, raw)

    t = bytearray(good); t[2] ^= 0x01
    expect_drop(a, bytes(t), "tampered IFAC byte")
    t = bytearray(good); t[-1] ^= 0x01
    expect_drop(a, bytes(t), "tampered payload byte")

    # Same size, different credentials (netname-only vs netname+passphrase).
    b = ifs["nameonly"]
    if b.ifac_size != a.ifac_size or b.ifac_key == a.ifac_key:
        fail("test setup: nameonly should share size and differ in key")
    expect_drop(b, good, "frame from other credentials")

    # Same credentials, different size.
    expect_drop(ifs["both128"], good, "frame with 8-byte IFAC on 16-byte interface")

    expect_drop(a, raw, "unflagged packet on IFAC interface")
    expect_drop(ifs["open"], good, "IFAC-flagged packet on open interface")
    expect_drop(a, good[:2 + 8], "IFAC frame with len <= 2+ifac_size")
    print("PASS S2.6 drops: tampered IFAC, tampered payload, wrong key, wrong size, missing flag, "
          "unexpected flag, short frame -> ifac_violation, never reaches packet_filter")


def verify_oversize(ifs, raws):
    i = ifs["oversize"]
    raw = raws[1]
    # The emitted IFAC would be the full 64-byte signature while the mask is
    # len(raw)+65 bytes; the XOR overflows the frame length whenever mask[0]
    # is non-zero. Establish that independently for this fixed input first.
    ifac = ed_sign(i.ifac_key, raw)
    mask = hkdf(ifac, i.ifac_key, len(raw) + 65)
    if mask[0] == 0:
        fail("test setup: mask[0] == 0 for the fixed oversize input")
    i.sent.clear()
    RNS.Transport.transmit(i, raw)
    if i.sent:
        fail("S2.6 ifac_size 520 bits: expected transmit to emit nothing")
    print("PASS S2.6 ifac_size is not clamped above 512 bits; at 520 bits transmit emits nothing")


def main():
    try:
        init_rns_with_stub_interfaces()
        ifs = {i.name: i for i in RNS.Transport.interfaces if type(i).__name__ == "IfacStub"}
        if set(ifs) != set(INTERFACES):
            fail(f"stub interfaces not all created: {sorted(ifs)}")
        verify_config(ifs)
        verify_key_derivation(ifs)
        raws = sample_raws()
        verify_egress(ifs, raws)
        verify_ingress(ifs, raws)
        verify_drops(ifs, raws)
        verify_oversize(ifs, raws)
        print("ALL PASS")
    except Exception:
        # RNS installs an excepthook that can swallow tracebacks.
        traceback.print_exc(file=sys.stdout)
        sys.exit(1)
    finally:
        RNS.Reticulum.exit_handler()
        sys.stdout, sys.stderr = sys.__stdout__, sys.__stderr__  # exit_handler detaches stdout


if __name__ == "__main__":
    main()
