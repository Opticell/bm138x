# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Opticell Limited
# Derived from cgminer's driver-gekko.c (GPL-3.0-or-later); see NOTICE.
"""Agent proof-of-work stamp format.

The silicon dictates the shape: a BM1384 hashes exactly 80 bytes -- 76 we
choose, plus a 4-byte nonce it sweeps itself -- and scores the double-SHA256
Bitcoin-style, counting zero bits from the *end* of the raw digest. So the
stamp is an 80-byte struct, not a JSON blob, and the field boundaries are
placed to suit the hardware:

    offset  size  field
    0       1     version
    1       1     bits          difficulty claimed (leading zero bits)
    2       2     flags         reserved, must be zero
    4       4     timestamp     unix seconds, little-endian
    8       32    payload_hash  sha256(payload) -- binds the stamp to a request
    40      24    claimant      truncated sha256 of agent identity (0 = anon)
    ---- 64-byte midstate boundary ----
    64      8     context       caller-supplied (e.g. a server challenge)
    72      4     nonce_hi      host-swept, extends search past 2^32
    76      4     nonce         ASIC-swept

The midstate boundary at 64 is the load-bearing detail. Everything the host
varies between sweeps (nonce_hi) lives *after* it, so re-tasking the chip for
another 2^32 nonces never requires recomputing the midstate.
"""

import hashlib
import os
import struct
import time

VERSION = 1
SIZE = 80
MIDSTATE_BOUNDARY = 64


def _sha256(b):
    return hashlib.sha256(b).digest()


def sha256d(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def leading_zero_bits(digest):
    """Count zero bits Bitcoin-style: the digest is read little-endian, so the
    zeros accumulate at the tail of the raw byte string. This matches what the
    ASIC's ticket mask filters on -- using the other convention would make
    hardware and software disagree about difficulty."""
    n = 0
    for byte in reversed(digest):
        if byte:
            return n + (8 - byte.bit_length())
        n += 8
    return n


def payload_hash(payload):
    if isinstance(payload, str):
        payload = payload.encode('utf-8')
    return _sha256(payload)


def claimant_id(identity):
    """24-byte truncated identity hash; 192 bits is ample and keeps the
    midstate boundary aligned."""
    if identity is None:
        return b'\x00' * 24
    if isinstance(identity, str):
        identity = identity.encode('utf-8')
    return _sha256(identity)[:24]


def build_header(payload, bits, identity=None, context=b'', timestamp=None,
                 nonce_hi=0, nonce=0):
    """Assemble the 80-byte stamp. `nonce` is a placeholder when tasking an
    ASIC -- the chip supplies its own."""
    if not 0 <= bits <= 255:
        raise ValueError('bits out of range')
    ctx = context.encode('utf-8') if isinstance(context, str) else bytes(context)
    if len(ctx) > 8:
        ctx = _sha256(ctx)[:8]
    ctx = ctx.ljust(8, b'\x00')

    hdr = bytearray(SIZE)
    hdr[0] = VERSION
    hdr[1] = bits
    struct.pack_into('<I', hdr, 4, int(timestamp if timestamp is not None else time.time()))
    hdr[8:40] = payload_hash(payload)
    hdr[40:64] = claimant_id(identity)
    hdr[64:72] = ctx
    struct.pack_into('<I', hdr, 72, nonce_hi & 0xFFFFFFFF)
    struct.pack_into('<I', hdr, 76, nonce & 0xFFFFFFFF)
    return bytes(hdr)


def with_nonce(header, nonce, nonce_hi=None):
    h = bytearray(header)
    if nonce_hi is not None:
        struct.pack_into('<I', h, 72, nonce_hi & 0xFFFFFFFF)
    struct.pack_into('<I', h, 76, nonce & 0xFFFFFFFF)
    return bytes(h)


def achieved_bits(header):
    return leading_zero_bits(sha256d(header))


class Stamp:
    __slots__ = ('header', 'bits', 'elapsed', 'backend', 'hashes')

    def __init__(self, header, elapsed=0.0, backend='unknown', hashes=0):
        self.header = header
        self.bits = achieved_bits(header)
        self.elapsed = elapsed
        self.backend = backend
        self.hashes = hashes

    def to_dict(self):
        return {
            'stamp': self.header.hex(),
            'claimed_bits': self.header[1],
            'achieved_bits': self.bits,
            'nonce': struct.unpack_from('<I', self.header, 76)[0],
            'nonce_hi': struct.unpack_from('<I', self.header, 72)[0],
            'timestamp': struct.unpack_from('<I', self.header, 4)[0],
            'digest': sha256d(self.header)[::-1].hex(),
            'backend': self.backend,
            'elapsed_s': round(self.elapsed, 3),
            'hashes': self.hashes,
        }


def verify(stamp_hex, payload=None, identity=None, min_bits=None,
           max_age_s=300, now=None):
    """Verify a stamp. Cheap -- one double-SHA256 -- so a server can do this
    per request without hardware.

    Returns (ok, reason, info). A stamp only proves work was burned binding
    this payload to this identity; it says nothing about whether the sender is
    honest or authorised.
    """
    try:
        hdr = bytes.fromhex(stamp_hex)
    except ValueError:
        return False, 'stamp is not valid hex', {}
    if len(hdr) != SIZE:
        return False, 'stamp must be %d bytes, got %d' % (SIZE, len(hdr)), {}
    if hdr[0] != VERSION:
        return False, 'unsupported version %d' % hdr[0], {}
    if hdr[2:4] != b'\x00\x00':
        return False, 'reserved flags must be zero', {}

    claimed = hdr[1]
    achieved = achieved_bits(hdr)
    info = {'claimed_bits': claimed, 'achieved_bits': achieved,
            'timestamp': struct.unpack_from('<I', hdr, 4)[0]}

    if achieved < claimed:
        return False, 'work does not meet claimed difficulty (%d < %d)' % (
            achieved, claimed), info
    if min_bits is not None and claimed < min_bits:
        return False, 'difficulty %d below required %d' % (claimed, min_bits), info

    if max_age_s is not None:
        age = (now if now is not None else time.time()) - info['timestamp']
        info['age_s'] = round(age, 1)
        if age > max_age_s:
            return False, 'stamp expired (%.0fs old, limit %ds)' % (age, max_age_s), info
        if age < -60:
            return False, 'stamp timestamp is in the future', info

    if payload is not None and hdr[8:40] != payload_hash(payload):
        return False, 'stamp is not bound to this payload', info
    if identity is not None and hdr[40:64] != claimant_id(identity):
        return False, 'stamp is not bound to this identity', info

    return True, 'ok', info
