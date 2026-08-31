# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Opticell Limited
# Derived from cgminer's driver-gekko.c (GPL-3.0-or-later); see NOTICE.
"""Python drivers for USB SHA-256 mining ASICs.

Supports the BM1384 (GekkoScience Compac / 2Pac, TTbit; CP2102 bridge) and the
BM1387 (GekkoScience NewPac; FTDI FT231X bridge), driven directly over libusb
with no cgminer and no COM port.

    from bm138x import bm1387
    from bm138x.ftdi import Ftdi

    with Ftdi() as port:
        chip = bm1387.NewPac(port, frequency=200.0)
        chip.init()
        chip.send_work(header80)
        for rec in chip.read_records(1.0):
            nonce_bytes = rec[0:4]

Ported from cgminer's driver-gekko.c and distributed under the GPL-3.0 as a
derived work; see NOTICE.
"""

__version__ = '0.1.0'
__all__ = ['sha256d', 'cp210x', 'ftdi', 'bm1384', 'bm1387']
