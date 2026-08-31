# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Opticell Limited
# Derived from cgminer's driver-gekko.c (GPL-3.0-or-later); see NOTICE.
import os
import sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from bm138x.pow import stamp
from bm138x.pow.backends import CpuBackend

def main():
    cpu = CpuBackend()
    print('backend:', cpu.status(), '\n')
    for bits in (12, 16, 20):
        hdr = stamp.build_header('resource:/tools/search?q=agents', bits=bits,
                                 identity='agent-alpha', context='chal-7f3a')
        t0 = time.time()
        s = cpu.mint(hdr, bits, timeout=120)
        if not s:
            print('bits=%-3d TIMEOUT' % bits); continue
        d = s.to_dict()
        print('bits=%-3d nonce=%-10d achieved=%-3d %.2fs  %s'
              % (bits, d['nonce'], d['achieved_bits'], d['elapsed_s'], d['digest'][:24] + '...'))
        ok, why, info = stamp.verify(d['stamp'],
                                     payload='resource:/tools/search?q=agents',
                                     identity='agent-alpha', min_bits=bits)
        print('        verify -> %s (%s)' % (ok, why))
        bad, why2, _ = stamp.verify(d['stamp'], payload='resource:/tools/OTHER')
        print('        wrong payload -> %s (%s)' % (bad, why2))
    cpu.close()

if __name__ == '__main__':
    main()
