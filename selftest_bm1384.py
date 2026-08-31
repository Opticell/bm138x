# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Opticell Limited
# Derived from cgminer's driver-gekko.c (GPL-3.0-or-later); see NOTICE.
"""Known-answer test for the TTbit (BM1384).

Tasks the chip with Bitcoin block 125552, whose correct nonce is public.
Every returned record is validated by actually hashing it, so a pass is proof
rather than inference.

Note this is the *only* trustworthy proof that a BM1384 mines. The ramp phase
offers no usable health signal: its task is all zeros, and the well-known
"open core" nonces are answers to the BM1387's 0xff work, so they can never
appear here. See README.
"""
import struct
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from bm138x import bm1384, sha256d
from bm138x.pow import stamp
from bm138x.cp210x import Cp210x

HEADER = bytes.fromhex(
    '01000000'
    '81cd02ab7e569e8bcd9317e2fe99f2de44d49ab2b8851ba4a308000000000000'
    'e320b6c2fffc8d750423db8b1eb942ae710e951ed797f7affc8892b0f1fc122b'
    'c7f5d74d' 'f2b9441a' '42a14695')
EXPECTED = bytes.fromhex('42a14695')   # header[76:80]
DURATION = 30.0
FREQUENCY = 100.0


def check_encoding():
    """Confirm the chip would read back the midstate and tail we intend."""
    task = bm1384.build_task(HEADER, job_id=1)
    chip_mid = struct.unpack('<8I', task[0:32][::-1])
    chip_tail = bm1384.flip_words(task[52:64])[::-1]
    true_mid = tuple(sha256d.compress(list(sha256d.H0), HEADER[:64]))
    ok = chip_mid == true_mid and chip_tail == HEADER[64:76]
    print('task encoding round-trip: %s' % ('OK' if ok else 'MISMATCH'))
    return ok


def main():
    if not check_encoding():
        print('FAIL - task encoding is wrong before hardware is even involved')
        return 1

    try:
        port = Cp210x()
    except RuntimeError as e:
        print('cannot open TTbit: %s' % e)
        return 1

    with port:
        chip = bm1384.Bm1384(port, frequency=FREQUENCY)
        print('\ninitialising TTbit:')
        chips = chip.init()
        if chips == 0:
            print('FAIL - no chip answered the count command')
            return 1

        nominal = chip.frequency * bm1384.CORES * chip.chips * 1e6
        print('\nmining block 125552 (%.1f GH/s nominal), %.0fs limit\n'
              % (nominal / 1e9, DURATION))
        port.drain()

        buf = bytearray()
        t0 = time.time()
        last = -1.0
        job = 1
        records = 0
        found = None

        while time.time() - t0 < DURATION and found is None:
            if time.time() - last > 0.5:
                port.write(bm1384.build_task(HEADER, ticket_mask=chip.ticket_mask,
                                             hcn=chip.hcn, job_id=job))
                job = (job + 1) % bm1384.MAX_JOB_ID
                last = time.time()
            chunk = port.read(64, timeout=10)
            if not chunk:
                continue
            buf.extend(chunk)
            while len(buf) >= bm1384.RX_LEN:
                rec = bytes(buf[:bm1384.RX_LEN]); del buf[:bm1384.RX_LEN]
                if bm1384.is_cmd_response(rec):
                    continue
                records += 1
                bits = stamp.leading_zero_bits(stamp.sha256d(HEADER[:76] + rec[0:4]))
                if bits >= 32:
                    tag = ' *** BLOCK 125552 NONCE ***' if rec[0:4] == EXPECTED else ''
                    print('[%5.2fs] nonce %s -> %d zero bits%s'
                          % (time.time() - t0, rec[0:4].hex(), bits, tag))
                    if rec[0:4] == EXPECTED:
                        found = rec

        print('\n%d nonce records' % records)
        if found:
            print('PASS - TTbit recovered the block 125552 nonce.')
            return 0
        print('FAIL - expected nonce not found.')
        return 1


if __name__ == '__main__':
    sys.exit(main())
