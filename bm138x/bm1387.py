# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Opticell Limited
# Derived from cgminer's driver-gekko.c (GPL-3.0-or-later); see NOTICE.
"""BM1387 driver for the GekkoScience NewPac (2x BM1387).

Ported from cgminer's driver-gekko.c, IDENT_GSH path. Shares the shape of the
BM1384 driver but almost none of the details:

                        BM1384 (TTbit)      BM1387 (NewPac)
    command CRC bits    8*len - 5           8*len - 8
    task length         64, no checksum     54, CRC16 tail
    RX record           5 bytes             7 bytes
    job id in record    rx[4] ^ 0x80        rx[5]
    cores               55                  114
    baud                115200 (marginal)   1.5 Mbps after bauddiv switch

The baud switch is the interesting one: the host tells the ASIC to change its
divider, then follows on the bridge. Running the link at 1.5 Mbps off a proper
FTDI part is far more robust than the CP2102 at a marginal 115200.
"""

import math
import struct
import time

from . import ftdi, sha256d

CORES = 114
MAX_JOB_ID = 0x7F
RX_LEN = 7
TASK_LEN = 54
TICKET_MASK = 0  # BM1387 always reports at difficulty 1

BAUDDIV_115200 = 0x19
BAUDDIV_1M5 = 0x01

# The all-0xff ramp task has known answers. A chip returning either of these
# is confirming healthy cores (cgminer calls this zero_check).
OPEN_CORE_NONCES = (bytes.fromhex('7203ea83'), bytes.fromhex('e16bf809'))

# MCU commands (the NewPac carries a small micro for temp / core voltage)
M1_GET_TEMP = 0x20
M2_SET_VCORE = 0x40


def bmcrc(data, bits):
    """5-bit CRC, identical to the BM1384 path."""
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


def crc16_false(data):
    """CRC-16/CCITT-FALSE: poly 0x1021, init 0xFFFF, no reflection."""
    crc = 0xFFFF
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def cmd(body):
    """BM1387 command framing: CRC over all but the last byte, OR'd in."""
    b = bytearray(body)
    b[-1] |= bmcrc(bytes(b), 8 * len(b) - 8)
    return bytes(b)


CHIP_COUNT = cmd([0x54, 0x05, 0x00, 0x00, 0x00])
CHAIN_INACTIVE = cmd([0x55, 0x05, 0x00, 0x00, 0x00])


def set_address(addr):
    return cmd([0x41, 0x05, addr & 0xFF, 0x00, 0x00])


def baud_cmd(bauddiv):
    return cmd([0x58, 0x09, 0x00, 0x1C, 0x00, 0x20, bauddiv & 0xFF, 0x00, 0x19])


def gateblk_cmd(bauddiv):
    # cgminer: gateblk[6] = 0x80 | bauddiv -- byte 6, not 7. GATEBLK is what
    # actually enables hashing, so a misplaced byte here looks exactly like
    # "chip responds to everything but never mines".
    return cmd([0x58, 0x09, 0x00, 0x1C, 0x40, 0x20, 0x80 | (bauddiv & 0xFF), 0x80, 0x01])


def freq_cmd(frequency):
    """compac_set_frequency, BM1387 branch. Returns (bytes, actual_MHz)."""
    frequency = min(max(frequency, 50.0), 900.0)
    frequency = math.ceil(100 * frequency / 625.0) * 6.25

    buf = [0x58, 0x09, 0x00, 0x0C, 0x00, 0x50, 0x02, 0x41, 0x00]
    if frequency < 400:
        buf[7] = 0x41
        buf[5] = int(frequency * 8 / 25)
    elif frequency < 600:
        buf[7] = 0x21
        buf[5] = int(frequency * 4 / 25)
    else:
        buf[7] = 0x11
        buf[5] = int(frequency * 2 / 25)
    return cmd(buf), frequency


def flip_words(b):
    """Byte-swap each 4-byte word in place."""
    return b''.join(b[i:i + 4][::-1] for i in range(0, len(b), 4))


def midstate_for(header80):
    """SHA-256 state after the first 64 bytes, as little-endian words."""
    return struct.pack('<8I', *sha256d.compress(list(sha256d.H0), header80[:64]))


# How the chip reads a task back. Determined empirically against the hardware:
# the all-0xff ramp task is palindromic, so it cannot reveal byte order, and a
# probe with asymmetric data was needed to pin these down.
#
#   midstate = unpack('<8I', task[20:52][::-1])
#   tail     = flip_words(task[8:20])[::-1]
#
# build_task inverts both. flip_words is its own inverse.

def build_task(header80, job_id=0):
    """54-byte mining task (init_task, BM1387 branch)."""
    task = bytearray(TASK_LEN)
    task[0] = 0x21
    task[1] = TASK_LEN
    task[2] = job_id & 0xFF
    task[3] = 0x01
    task[8:20] = flip_words(header80[64:76][::-1])
    task[20:52] = midstate_for(header80)[::-1]
    crc = crc16_false(bytes(task[:52]))
    task[52] = (crc >> 8) & 0xFF
    task[53] = crc & 0xFF
    return bytes(task)


def nonce_le(rec):
    """The chip's 4 nonce bytes drop straight into header[76:80], so as a
    little-endian uint32 the value is rec[0:4] read little-endian."""
    return int.from_bytes(rec[0:4], 'little')


def ramp_task(job_id=0):
    """Core-opening task: the work bytes are 0xff rather than real work."""
    task = bytearray(TASK_LEN)
    task[0] = 0x21
    task[1] = TASK_LEN
    task[2] = job_id & 0xFF
    task[3] = 0x01
    task[8:20] = b'\xff' * 12
    crc = crc16_false(bytes(task[:52]))
    task[52] = (crc >> 8) & 0xFF
    task[53] = crc & 0xFF
    return bytes(task)


def is_cmd_response(rec):
    return rec[-1] <= 0x1F and bmcrc(rec, 8 * len(rec) - 5) == rec[-1]


def parse_nonce(rec):
    """(nonce, job_id) from a 7-byte record. Nonce is big-endian in rx[0:4]."""
    return int.from_bytes(rec[0:4], 'big'), rec[5]


class NewPac:
    def __init__(self, port, frequency=100.0, chips=2, log=print):
        self.port = port
        self.chips = chips
        self.frequency = frequency
        self.log = log
        self.ticket_mask = TICKET_MASK
        self.chips_found = 0
        self.healthy_cores = 0

    def _send(self, framed, settle=0.02):
        self.port.write(framed)
        time.sleep(settle)

    def reset(self):
        """Pulse nRST via FTDI CBUS, then re-open the link at 115200."""
        self.port.toggle_reset()
        self.port.drain()

    def set_fast_baud(self):
        """Tell the ASIC to switch divider, then follow on the bridge."""
        self._send(baud_cmd(BAUDDIV_1M5), settle=0.005)
        self.port.set_baud_divisor(ftdi.DIV_1M5)
        time.sleep(0.005)

    def count_chips(self, window=0.5):
        """Each chip answers the count command with a record starting 0x13."""
        self.port.purge()
        self.port.write(CHIP_COUNT)
        found, buf = 0, bytearray()
        end = time.time() + window
        while time.time() < end:
            chunk = self.port.read(timeout=50)
            if chunk:
                buf.extend(chunk)
        while len(buf) >= RX_LEN:
            rec = bytes(buf[:RX_LEN]); del buf[:RX_LEN]
            if rec[0] == 0x13:
                found += 1
        self.chips_found = found
        return found

    def set_frequency(self, frequency=None):
        framed, actual = freq_cmd(self.frequency if frequency is None else frequency)
        self._send(framed)
        self.frequency = actual
        hashrate = self.chips * actual * CORES * 1e6
        self.log('  frequency -> %.2f MHz (%.1f GH/s nominal across %d chips)'
                 % (actual, hashrate / 1e9, self.chips))
        return actual

    def chain_inactive(self):
        for _ in range(3):
            self._send(CHAIN_INACTIVE, settle=0.005)
        for i in range(self.chips):
            self._send(set_address((0x100 // self.chips) * i), settle=0.005)
        self._send(gateblk_cmd(BAUDDIV_1M5))

    def open_cores(self):
        """Ramp cores open. The all-0xff ramp task has known answers, so a
        healthy chip identifies itself -- a free known-answer test."""
        self.healthy_cores = 0
        self.open_core_records = []
        buf = bytearray()
        for ramping in range(CORES + 2):
            self.port.write(ramp_task(ramping % MAX_JOB_ID))
            end = time.time() + 0.012
            while time.time() < end:
                chunk = self.port.read(timeout=5)
                if chunk:
                    buf.extend(chunk)
        end = time.time() + 1.0
        while time.time() < end:
            chunk = self.port.read(timeout=50)
            if chunk:
                buf.extend(chunk)
        while len(buf) >= RX_LEN:
            rec = bytes(buf[:RX_LEN]); del buf[:RX_LEN]
            self.open_core_records.append(rec)
            if rec[:4] in OPEN_CORE_NONCES:
                self.healthy_cores += 1
        return self.healthy_cores

    def init(self):
        self.log('  toggling nRST via FTDI CBUS...')
        self.reset()
        self.set_fast_baud()
        n = self.count_chips()
        self.log('  chips found: %d' % n)
        if n:
            self.chips = n
        self.set_frequency()
        self.chain_inactive()
        cores = self.open_cores()
        self.log('  open cores -> %d nonce records' % cores)
        return cores

    # -- onboard MCU ------------------------------------------------------
    #
    # The NewPac carries a small micro that owns the ASIC core voltage and a
    # temperature sensor. It shares the UART with the ASIC: FTDI CB0 selects
    # which one is listening (CB0 high -> micro, low -> ASIC).

    def micro_send(self, command, channel=0x00, value=0x00):
        self.port.set_cbus(0xF3)          # CB1 high, CB0 high -> micro
        time.sleep(0.002)
        self.port.read(timeout=1)         # discard anything stale
        payload = bytes([command | channel, value]) \
            if (value != 0x00 or command == M2_SET_VCORE) else bytes([command | channel])
        self.port.write(payload)
        resp = self.port.read(timeout=20)
        self.port.set_cbus(0xF2)          # CB1 high, CB0 low -> ASIC
        time.sleep(0.002)
        return resp

    def get_temp(self):
        """Returns (celsius, fahrenheit) or None when no micro answers."""
        r = self.micro_send(M1_GET_TEMP)
        if not r:
            return None
        c = r[0]
        return c, 32 + 1.8 * c

    def set_vcore(self, millivolts):
        """Core voltage. cgminer's default is 400 mV; range 300-810."""
        mv = int(min(max(millivolts, 300), 810))
        vcc = int((mv / 1000.0 - 0.3) / 0.002)
        self.micro_send(M2_SET_VCORE, 0x00, vcc)
        return mv, vcc

    def send_work(self, header80, job_id=0):
        self.port.write(build_task(header80, job_id))

    def read_records(self, duration, on_record=None):
        buf, out = bytearray(), []
        end = time.time() + duration
        while time.time() < end:
            chunk = self.port.read(timeout=100)
            if chunk:
                buf.extend(chunk)
                while len(buf) >= RX_LEN:
                    rec = bytes(buf[:RX_LEN]); del buf[:RX_LEN]
                    out.append(rec)
                    if on_record:
                        on_record(rec)
        return out
