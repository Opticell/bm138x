# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Opticell Limited
# Derived from cgminer's driver-gekko.c (GPL-3.0-or-later); see NOTICE.
"""BM1384 driver, ported from cgminer's driver-gekko.c.

The init sequence is not optional and not obvious: the chip ships with its
cores closed and will emit only sporadic noise until they are ramped open by
~56 all-zero tasks. Sequence is

    reset -> chip count -> set PLL -> chain inactive -> open cores -> mine

Command framing: the 5-bit CRC is OR'd into the *last* byte of the buffer,
computed over 8*len-5 bits (27 for a 4-byte command).
"""

import math
import struct
import time

from . import sha256d

CORES = 55
MAX_JOB_ID = 0x1F
RX_LEN = 5
TASK_LEN = 64

# The all-zero ramp task has a known answer: healthy chips return this.
OPEN_CORE_NONCE = bytes.fromhex('7203EA83')


def bmcrc(data, bits):
    """5-bit CRC over the first `bits` bits (verbatim from driver-gekko.c)."""
    c = [1, 1, 1, 1, 1]
    idx = 0
    for i in range(bits):
        c1 = c[1]
        c[1] = c[0]
        c[0] = c[4] ^ (1 if data[idx] & (0x80 >> (i % 8)) else 0)
        c[4] = c[3]
        c[3] = c[2]
        c[2] = c1 ^ c[0]
        if (i + 1) % 8 == 0:
            idx += 1
    return (c[4] << 4) | (c[3] << 3) | (c[2] << 2) | (c[1] << 1) | c[0]


def cmd(body):
    """Frame a command the way compac_send does: CRC OR'd into the last byte."""
    b = bytearray(body)
    b[-1] |= bmcrc(bytes(b), 8 * len(b) - 5)
    return bytes(b)


def pll_for(frequency):
    """BM1384 PLL word (compac_set_frequency)."""
    frequency = min(max(frequency, 6.0), 500.0)
    frequency = math.ceil(100 * frequency / 625.0) * 6.25

    r = math.floor(math.log(frequency / 25.0) / math.log(2))
    r1 = 0x0785 - r
    r2 = 0x200 / pow(2, r)
    r3 = 25 * pow(2, r)
    p1 = r1 + r2 * (frequency - r3) / 6.25
    p2 = p1 * 2 + (0x7F + r)
    pll = int(p1 if int(frequency) % 25 == 0 else p2)
    if frequency < 100:
        pll = int(0x0783 - 0x80 * (100 - frequency) / 6.25)
    return pll, frequency


def ticket_mask_for(hashrate):
    m = pow(2, math.ceil(math.log(hashrate / (2.0 * 0xFFFFFFFF)) / math.log(2))) - 1
    return int(min(max(m, 0), 4000))


def flip_words(b):
    return b''.join(b[i:i + 4][::-1] for i in range(0, len(b), 4))


def midstate_for(header80):
    """SHA-256 state after the first 64 bytes, as little-endian words."""
    return struct.pack('<8I', *sha256d.compress(list(sha256d.H0), header80[:64]))


# Same convention the BM1387 turned out to use -- both come from cgminer's
# stuff_reverse() over the same work->midstate / work->data, so the layout is
# shared even though the field offsets differ:
#
#   midstate = unpack('<8I', task[0:32][::-1])
#   tail     = flip_words(task[52:64])[::-1]

def build_task(header80, ticket_mask=0, hcn=0xFFFFFFFF, job_id=0):
    """64-byte mining task (init_task, BM1384 branch)."""
    task = bytearray(TASK_LEN)
    task[0:32] = midstate_for(header80)[::-1]
    task[39] = ticket_mask & 0xFF
    struct.pack_into('>I', task, 40, hcn & 0xFFFFFFFF)
    task[52:64] = flip_words(header80[64:76][::-1])
    task[51] = job_id & 0xFF
    return bytes(task)


def nonce_le(rec):
    """The chip's 4 nonce bytes drop straight into header[76:80]."""
    return int.from_bytes(rec[0:4], 'little')


def parse_job_id(rec):
    """BM1384 tags records with job_id ^ 0x80 at rx[4]."""
    return rec[4] ^ 0x80


def ramp_task(job_id):
    """All-zero task used to open cores; only the job id is set."""
    task = bytearray(TASK_LEN)
    task[51] = job_id & 0xFF
    return bytes(task)


def is_cmd_response(rec):
    """cgminer: a record is a command response (not a nonce) when its last
    byte is <= 0x1F and CRC-checks."""
    return rec[-1] <= 0x1F and bmcrc(rec, 8 * len(rec) - 5) == rec[-1]


class Bm1384:
    def __init__(self, port, frequency=100.0, chips=1, log=print):
        self.port = port
        self.chips = chips
        self.log = log
        self.frequency = frequency
        self.ticket_mask = 0
        self.hcn = 0xFFFFFFFF
        self.healthy_cores = 0

    def _send(self, body, settle=0.02):
        self.port.write(cmd(body))
        time.sleep(settle)

    def reset(self):
        """Chip-count request; the reply confirms the chip is listening."""
        self.port.drain()
        self._send([0x84, 0x00, 0x00, 0x00], settle=0.1)
        return self.port.read(64, timeout=300)

    def count_chips(self, window=0.4):
        """Each chip answers the count command with a record starting 0x13."""
        self.port.drain()
        self.port.write(cmd([0x84, 0x00, 0x00, 0x00]))
        buf = bytearray()
        end = time.time() + window
        while time.time() < end:
            chunk = self.port.read(64, timeout=50)
            if chunk:
                buf.extend(chunk)
        found = 0
        while len(buf) >= RX_LEN:
            rec = bytes(buf[:RX_LEN]); del buf[:RX_LEN]
            if rec[0] == 0x13:
                found += 1
        self.chips_found = found
        return found

    def set_frequency(self, frequency=None):
        pll, actual = pll_for(self.frequency if frequency is None else frequency)
        self._send([0x82, (pll >> 8) & 0xFF, pll & 0xFF, 0x00])
        self._send([0x84, 0x00, 0x04, 0x00])
        self.frequency = actual
        hashrate = self.chips * actual * CORES * 1e6
        self.ticket_mask = ticket_mask_for(hashrate)
        self.log('  PLL 0x%04x -> %.2f MHz (%.2f GH/s nominal, ticket mask %d)'
                 % (pll, actual, hashrate / 1e9, self.ticket_mask))
        return actual

    def chain_inactive(self):
        self._send([0x85, 0x00, 0x00, 0x00])
        for i in range(self.chips):
            self._send([0x01, (0x100 // self.chips) * i, 0x00, 0x00])

    def open_cores(self):
        """Ramp the cores open.

        Note: unlike the BM1387, this chip's ramp task is all *zeros*, and the
        well-known open-core nonces (7203EA83 / E16BF809) are answers to the
        BM1387's 0xff work -- they score 0 and 1 zero bits here, so they can
        never appear. cgminer only logs them; it advances on ramp count. So
        the real proof that this chip mines is a known-answer test on real
        work, not anything observed during the ramp.
        """
        self.open_core_records = []
        buf = bytearray()
        for ramping in range(CORES + 2):
            self.port.write(ramp_task(ramping % MAX_JOB_ID))
            end = time.time() + 0.012
            while time.time() < end:
                chunk = self.port.read(64, timeout=5)
                if chunk:
                    buf.extend(chunk)
        end = time.time() + 0.5
        while time.time() < end:
            chunk = self.port.read(64, timeout=50)
            if chunk:
                buf.extend(chunk)
        while len(buf) >= RX_LEN:
            rec = bytes(buf[:RX_LEN]); del buf[:RX_LEN]
            self.open_core_records.append(rec)
        self.healthy_cores = sum(1 for r in self.open_core_records
                                 if not is_cmd_response(r))
        # cgminer: task_hcn = 0xffffffff / chips. This splits the nonce range
        # between chips. Leaving it at the full range makes every chip sweep
        # identical space -- they all still hash, but find the same nonces, so
        # a two-chip stick delivers one chip's worth of unique work.
        self.hcn = 0xFFFFFFFF // max(self.chips, 1)
        return self.healthy_cores

    def init(self):
        """Bring the chip up. Returns the number of chips detected -- the ramp
        yields no usable health signal on this part (see open_cores)."""
        self.reset()
        time.sleep(0.05)
        n = self.count_chips()
        self.log('  chips found: %d' % n)
        if n:
            # Must be adopted before chain_inactive: address assignment is
            # (0x100 / chips) * i per chip, so a stale count of 1 leaves the
            # second chip on a two-chip stick unaddressed and idle.
            self.chips = n
        self.set_frequency()
        self.chain_inactive()
        self.open_cores()
        return n

    def send_work(self, header80, job_id=0, **kw):
        self.port.write(build_task(header80, ticket_mask=self.ticket_mask,
                                   hcn=self.hcn, job_id=job_id, **kw))

    def read_records(self, duration, on_record=None):
        buf, out = bytearray(), []
        deadline = time.time() + duration
        while time.time() < deadline:
            chunk = self.port.read(64, timeout=100)
            if chunk:
                buf.extend(chunk)
                while len(buf) >= RX_LEN:
                    rec = bytes(buf[:RX_LEN]); del buf[:RX_LEN]
                    out.append(rec)
                    if on_record:
                        on_record(rec)
        return out


def sha256d_digest(data):
    import hashlib
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def leading_zero_bits(digest):
    n = 0
    for byte in reversed(digest):
        if byte:
            return n + (8 - byte.bit_length())
        n += 8
    return n


def check_nonce(header, nonce):
    hdr = header[:76] + struct.pack('<I', nonce & 0xFFFFFFFF)
    return leading_zero_bits(sha256d_digest(hdr))
