# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Opticell Limited
# Derived from cgminer's driver-gekko.c (GPL-3.0-or-later); see NOTICE.
"""Minimal SHA-256 internals.

The BM1384 wants a *midstate* -- the SHA-256 chaining value after the first
64 bytes of the 80-byte header -- which hashlib will not expose, so we carry
our own compression function. Everything here is validated against hashlib at
import time, so a typo in the constants cannot silently corrupt a job.
"""

import struct
from decimal import Decimal, getcontext


def _first_primes(n):
    primes, cand = [], 2
    while len(primes) < n:
        if all(cand % p for p in primes):
            primes.append(cand)
        cand += 1
    return primes


# Round constants and initial state are the fractional parts of the cube /
# square roots of the first primes. Derived rather than pasted: a mistyped
# table is the classic way to get a hash that is subtly, unfixably wrong.
getcontext().prec = 60
_P = _first_primes(64)
_frac = lambda p, root: int((Decimal(p) ** (Decimal(1) / root) % 1) * (1 << 32))
K = [_frac(p, Decimal(3)) for p in _P]
H0 = [_frac(p, Decimal(2)) for p in _P[:8]]

_MASK = 0xFFFFFFFF


def _rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & _MASK


def compress(state, block):
    """One SHA-256 block compression. `block` is 64 bytes."""
    w = list(struct.unpack('>16I', block))
    for i in range(16, 64):
        s0 = _rotr(w[i - 15], 7) ^ _rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
        s1 = _rotr(w[i - 2], 17) ^ _rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & _MASK)

    a, b, c, d, e, f, g, h = state
    for i in range(64):
        S1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
        ch = (e & f) ^ (~e & g)
        t1 = (h + S1 + ch + K[i] + w[i]) & _MASK
        S0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (S0 + maj) & _MASK
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & _MASK, c, b, a, (t1 + t2) & _MASK

    return [(x + y) & _MASK for x, y in zip(state, (a, b, c, d, e, f, g, h))]


def midstate(header80):
    """Midstate over the first 64 bytes, in the little-endian word order the
    mining world uses."""
    return struct.pack('<8I', *compress(list(H0), header80[:64]))


def _selfcheck():
    import hashlib
    # A full two-block SHA-256 built from our compress() must agree with
    # hashlib, which transitively proves K, H0 and the schedule.
    msg = bytes(range(64)) + b'abc'
    padded = msg + b'\x80' + b'\x00' * ((119 - len(msg)) % 64) + struct.pack('>Q', len(msg) * 8)
    st = list(H0)
    for i in range(0, len(padded), 64):
        st = compress(st, padded[i:i + 64])
    assert struct.pack('>8I', *st) == hashlib.sha256(msg).digest(), 'SHA-256 core mismatch'


_selfcheck()
