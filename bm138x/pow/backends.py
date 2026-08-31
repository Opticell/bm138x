# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Opticell Limited
# Derived from cgminer's driver-gekko.c (GPL-3.0-or-later); see NOTICE.
"""Minting backends.

Two implementations of one interface. The CPU backend is the reference: it
always works, needs no hardware, and defines correct behaviour. The BM1384
backend is an accelerator.

Both return stamps that are verified in software before being handed back, so
a backend can never emit an invalid stamp -- at worst it emits none. That
matters for the ASIC, whose protocol details are still being nailed down: a
half-working driver yields fewer stamps, never wrong ones.
"""

import hashlib
import os
import struct
import time
from concurrent.futures import ProcessPoolExecutor

from . import stamp

CHUNK = 1 << 18


def _leading_zero_bits(d):
    n = 0
    for byte in reversed(d):
        if byte:
            return n + (8 - byte.bit_length())
        n += 8
    return n


def _search(args):
    """Sweep a nonce range. Mirrors the ASIC's midstate trick: the first 64
    bytes are hashed once and the state reused for every candidate."""
    header, start, count, bits = args
    mid = hashlib.sha256(header[:64])
    tail = bytearray(header[64:80])
    quick = bits >= 8
    for i in range(count):
        n = (start + i) & 0xFFFFFFFF
        tail[12:16] = n.to_bytes(4, 'little')
        h = mid.copy()
        h.update(tail)
        d = hashlib.sha256(h.digest()).digest()
        if quick and d[31]:
            continue
        if _leading_zero_bits(d) >= bits:
            return n
    return None


class Backend:
    name = 'base'
    available = False

    def status(self):
        return {'backend': self.name, 'available': self.available}

    def mint(self, header, bits, timeout):
        raise NotImplementedError


class CpuBackend(Backend):
    name = 'cpu'
    available = True

    def __init__(self, workers=None):
        self.workers = workers or max(1, (os.cpu_count() or 2) - 1)
        self._pool = None

    def _get_pool(self):
        if self._pool is None:
            self._pool = ProcessPoolExecutor(max_workers=self.workers)
        return self._pool

    def status(self):
        return {'backend': self.name, 'available': True, 'workers': self.workers,
                'est_hashrate': '~%.1f MH/s' % (self.workers * 1.2),
                'note': 'reference backend; no hardware required'}

    def mint(self, header, bits, timeout=60.0):
        pool = self._get_pool()
        deadline = time.time() + timeout
        t0 = time.time()
        hashes = 0
        nonce_hi = struct.unpack_from('<I', header, 72)[0]
        base = 0
        while time.time() < deadline:
            batch = [(header, base + w * CHUNK, CHUNK, bits) for w in range(self.workers)]
            for res in pool.map(_search, batch):
                hashes += CHUNK
                if res is not None:
                    hdr = stamp.with_nonce(header, res)
                    return stamp.Stamp(hdr, time.time() - t0, self.name, hashes)
            base += self.workers * CHUNK
            if base > 0xFFFFFFFF:
                base = 0
                nonce_hi = (nonce_hi + 1) & 0xFFFFFFFF
                header = stamp.with_nonce(header, 0, nonce_hi)
        return None

    def close(self):
        if self._pool:
            self._pool.shutdown(wait=False)
            self._pool = None


class Bm1384Backend(Backend):
    """ASIC accelerator. Tasks the chip with the stamp header and validates
    every nonce it returns before accepting it."""

    name = 'bm1384'

    def __init__(self, frequency=100.0):
        self.frequency = frequency
        self.available = False
        self.detail = 'not initialised'
        self.chip = None
        self.port = None

    def probe(self):
        try:
            from ..cp210x import Cp210x
            from .. import bm1384
        except Exception as e:
            self.detail = 'driver import failed: %s' % e
            return self
        try:
            self.port = Cp210x()
            self.chip = bm1384.Bm1384(self.port, frequency=self.frequency,
                                      log=lambda *a: None)
            chips = self.chip.init()
            if chips > 0:
                self.available = True
                self.detail = '%d chip(s) @ %.1f MHz' % (chips, self.chip.frequency)
            else:
                self.detail = 'no chip answered the count command'
        except Exception as e:
            self.detail = 'probe failed: %s' % e
        return self

    def status(self):
        from .. import bm1384
        chips = self.chip.chips if self.chip else 1
        nominal = self.frequency * bm1384.CORES * chips * 1e6
        return {'backend': self.name, 'available': self.available,
                'detail': self.detail,
                'est_hashrate': '~%.1f GH/s nominal' % (nominal / 1e9)}

    def mint(self, header, bits, timeout=60.0, hi_start=None, stop=None):
        """Same sweep strategy as the NewPac: one task covers 2^32, and
        `nonce_hi` advances the search beyond that."""
        if not self.available:
            return None
        from .. import bm1384

        t0 = time.time()
        port = self.port
        hashrate = self.chip.frequency * bm1384.CORES * 1e6
        fullscan = min(max((1 << 32) / hashrate, 0.05), 2.0)

        nonce_hi = hi_start if hi_start is not None else struct.unpack_from('<I', header, 72)[0]
        job = 1
        hashes = 0
        buf = bytearray()

        while time.time() - t0 < timeout and not (stop and stop.is_set()):
            task_header = stamp.with_nonce(header, 0, nonce_hi)
            port.write(bm1384.build_task(task_header,
                                         ticket_mask=self.chip.ticket_mask,
                                         hcn=self.chip.hcn, job_id=job))
            job = (job + 1) % bm1384.MAX_JOB_ID

            scan_end = time.time() + fullscan
            while time.time() < scan_end:
                chunk = port.read(64, timeout=10)
                if not chunk:
                    continue
                buf.extend(chunk)
                while len(buf) >= bm1384.RX_LEN:
                    rec = bytes(buf[:bm1384.RX_LEN]); del buf[:bm1384.RX_LEN]
                    if bm1384.is_cmd_response(rec):
                        continue
                    candidate = task_header[:76] + rec[0:4]
                    if stamp.achieved_bits(candidate) >= bits:
                        return stamp.Stamp(candidate, time.time() - t0,
                                           self.name, hashes)
            hashes += 1 << 32
            nonce_hi = (nonce_hi + 1) & 0xFFFFFFFF
        return None

    def close(self):
        if self.port:
            try:
                self.port.close()
            except Exception:
                pass
            self.port = None


class NewPacBackend(Backend):
    """GekkoScience NewPac (2x BM1387) over FTDI. Same contract as the BM1384
    backend; every nonce is validated in software before it is accepted."""

    name = 'newpac'

    def __init__(self, frequency=100.0):
        self.frequency = frequency
        self.available = False
        self.detail = 'not initialised'
        self.chip = None
        self.port = None
        self.chips = 2

    def probe(self):
        try:
            from ..ftdi import Ftdi
            from .. import bm1387
        except Exception as e:
            self.detail = 'driver import failed: %s' % e
            return self
        try:
            self.port = Ftdi()
            self.chip = bm1387.NewPac(self.port, frequency=self.frequency,
                                      log=lambda *a: None)
            cores = self.chip.init()
            self.chips = self.chip.chips
            if cores > 0:
                self.available = True
                self.detail = ('%d chip(s), %d core records @ %.1f MHz, link at 1.5 Mbps'
                               % (self.chip.chips_found, cores, self.chip.frequency))
            else:
                self.detail = ('FTDI link up but no core records; chip may need '
                               'a powered hub or lower frequency')
        except Exception as e:
            self.detail = str(e).split('\n')[0]
        return self

    def status(self):
        from .. import bm1387
        nominal = self.frequency * bm1387.CORES * self.chips * 1e6
        return {'backend': self.name, 'available': self.available,
                'detail': self.detail,
                'est_hashrate': '~%.1f GH/s nominal' % (nominal / 1e9)}

    def mint(self, header, bits, timeout=60.0, hi_start=None, stop=None):
        """Sweep the ASIC.

        The chip reports every nonce reaching 32 zero bits and searches only
        the 4-byte nonce field, so one task covers 2^32. For difficulties
        above that we advance `nonce_hi`, which lives in the tail after the
        midstate boundary -- so re-tasking costs nothing extra.
        """
        if not self.available:
            return None
        from .. import bm1387

        t0 = time.time()
        port = self.port
        hashrate = self.chip.frequency * bm1387.CORES * self.chip.chips * 1e6
        fullscan = min(max((1 << 32) / hashrate, 0.05), 2.0)

        nonce_hi = hi_start if hi_start is not None else struct.unpack_from('<I', header, 72)[0]
        job = 1
        hashes = 0
        buf = bytearray()

        while time.time() - t0 < timeout and not (stop and stop.is_set()):
            task_header = stamp.with_nonce(header, 0, nonce_hi)
            port.write(bm1387.build_task(task_header, job_id=job))
            job = (job + 1) % bm1387.MAX_JOB_ID

            scan_end = time.time() + fullscan
            while time.time() < scan_end:
                chunk = port.read(timeout=10)
                if not chunk:
                    continue
                buf.extend(chunk)
                while len(buf) >= bm1387.RX_LEN:
                    rec = bytes(buf[:bm1387.RX_LEN]); del buf[:bm1387.RX_LEN]
                    if bm1387.is_cmd_response(rec):
                        continue
                    # The chip's 4 nonce bytes drop straight into the header.
                    candidate = task_header[:76] + rec[0:4]
                    if stamp.achieved_bits(candidate) >= bits:
                        return stamp.Stamp(candidate, time.time() - t0,
                                           self.name, hashes)
            hashes += 1 << 32
            nonce_hi = (nonce_hi + 1) & 0xFFFFFFFF
        return None

    def close(self):
        if self.port:
            try:
                self.port.close()
            except Exception:
                pass
            self.port = None


class PooledBackend(Backend):
    """Runs several ASICs concurrently on disjoint parts of the search space.

    Each device is handed a `nonce_hi` start far from the others, so they never
    duplicate work, and the first to find a stamp sets a shared stop flag.
    Threads are the right tool here: each device blocks on its own USB handle,
    so there is no shared state and nothing to contend on.
    """

    name = 'pool'

    def __init__(self, devices):
        self.devices = devices
        self.available = bool(devices)
        self.detail = ' + '.join(d.name for d in devices)

    def status(self):
        total = 0.0
        for d in self.devices:
            try:
                total += float(d.status()['est_hashrate'].split('~')[1].split()[0])
            except (KeyError, IndexError, ValueError):
                pass
        return {'backend': self.name, 'available': self.available,
                'detail': self.detail,
                'devices': [d.status() for d in self.devices],
                'est_hashrate': '~%.1f GH/s nominal combined' % total}

    def mint(self, header, bits, timeout=60.0):
        import threading

        # Ranges this far apart cannot collide within any realistic timeout.
        stride = 1 << 20
        stop = threading.Event()
        results = []
        lock = threading.Lock()

        def run(index, device):
            found = device.mint(header, bits, timeout=timeout,
                                hi_start=index * stride, stop=stop)
            if found is not None:
                with lock:
                    results.append(found)
                stop.set()

        threads = [threading.Thread(target=run, args=(i, d), daemon=True)
                   for i, d in enumerate(self.devices)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout + 5)

        if results:
            winner = results[0]
            winner.backend = 'pool:%s' % winner.backend
            return winner
        return None

    def close(self):
        for d in self.devices:
            d.close()


def select_backend(prefer_asic=True, frequency=100.0):
    """Return (chosen, [all statuses]). Pools every ASIC that comes up; falls
    back to a single device, then to CPU."""
    backends = []
    if prefer_asic:
        devices = []
        for cls in (NewPacBackend, Bm1384Backend):
            asic = cls(frequency).probe()
            backends.append(asic)
            if asic.available:
                devices.append(asic)
            else:
                asic.close()
        if len(devices) > 1:
            pool = PooledBackend(devices)
            backends.insert(0, pool)
            return pool, backends
        if devices:
            return devices[0], backends
    cpu = CpuBackend()
    backends.append(cpu)
    return cpu, backends
