# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Opticell Limited
# Derived from cgminer's driver-gekko.c (GPL-3.0-or-later); see NOTICE.
"""Known-answer test for the GekkoScience NewPac (2x BM1387).

Tasks the chip with Bitcoin block 125552, whose correct nonce is public.
Every returned record is validated by actually hashing it, so a pass is proof
rather than inference.

Also checks the task encoding in software first, which localises a failure to
the hardware path rather than the byte layout.
"""
import struct
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from bm138x import bm1387, sha256d
from bm138x.pow import stamp
from bm138x.ftdi import Ftdi

HEADER = bytes.fromhex(
    '01000000'
    '81cd02ab7e569e8bcd9317e2fe99f2de44d49ab2b8851ba4a308000000000000'
    'e320b6c2fffc8d750423db8b1eb942ae710e951ed797f7affc8892b0f1fc122b'
    'c7f5d74d' 'f2b9441a' '42a14695')
EXPECTED_BYTES = bytes.fromhex('42a14695')   # header[76:80]
DURATION = 30.0
FREQUENCY = 200.0


def check_encoding():
    """Confirm the chip would read back the midstate and tail we intend."""
    task = bm1387.build_task(HEADER, job_id=1)
    chip_mid = struct.unpack('<8I', task[20:52][::-1])
    chip_tail = bm1387.flip_words(task[8:20])[::-1]
    true_mid = tuple(sha256d.compress(list(sha256d.H0), HEADER[:64]))
    ok = chip_mid == true_mid and chip_tail == HEADER[64:76]
    print('task encoding round-trip: %s' % ('OK' if ok else 'MISMATCH'))
    return ok


def main():
    if not check_encoding():
        print('FAIL - task encoding is wrong before hardware is even involved')
        return 1

    try:
        port = Ftdi()
    except RuntimeError as e:
        print('cannot open NewPac:\n  %s' % e)
        return 1

    with port:
        chip = bm1387.NewPac(port, frequency=FREQUENCY)
        print('\ninitialising NewPac:')
        chip.reset()
        chip.set_fast_baud()
        n = chip.count_chips()
        chip.chips = n or 2
        print('  chips found: %d' % n)
        freq = chip.set_frequency()
        chip.chain_inactive()
        cores = chip.open_cores()
        print('  open cores -> %d known-core nonces' % cores)
        if cores == 0:
            print('FAIL - chip did not come up')
            return 1

        nominal = freq * bm1387.CORES * chip.chips * 1e6
        print('\nmining block 125552 (%.1f GH/s nominal), %.0fs limit\n'
              % (nominal / 1e9, DURATION))
        port.drain(0.3)

        buf = bytearray()
        t0 = time.time()
        last = -1.0
        job = 1
        records = 0
        found = None

        while time.time() - t0 < DURATION and found is None:
            if time.time() - last > 0.3:
                port.write(bm1387.build_task(HEADER, job_id=job))
                job = (job + 1) % bm1387.MAX_JOB_ID
                last = time.time()
            chunk = port.read(timeout=10)
            if not chunk:
                continue
            buf.extend(chunk)
            while len(buf) >= bm1387.RX_LEN:
                rec = bytes(buf[:bm1387.RX_LEN]); del buf[:bm1387.RX_LEN]
                if bm1387.is_cmd_response(rec):
                    continue
                records += 1
                bits = stamp.leading_zero_bits(stamp.sha256d(HEADER[:76] + rec[0:4]))
                if bits >= 32:
                    tag = ' *** BLOCK 125552 NONCE ***' if rec[0:4] == EXPECTED_BYTES else ''
                    print('[%5.2fs] nonce %s -> %d zero bits%s'
                          % (time.time() - t0, rec[0:4].hex(), bits, tag))
                    if rec[0:4] == EXPECTED_BYTES:
                        found = rec

        print('\n%d nonce records' % records)
        if found:
            print('PASS - NewPac recovered the block 125552 nonce.')
            return 0
        print('FAIL - expected nonce not found.')
        return 1


if __name__ == '__main__':
    sys.exit(main())
