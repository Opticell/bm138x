# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Opticell Limited
# Derived from cgminer's driver-gekko.c (GPL-3.0-or-later); see NOTICE.
"""FTDI FT231X transport for the GekkoScience NewPac.

Different bridge from the TTbit's CP2102, and the differences matter:

* The ASIC's nRST line hangs off FTDI **CBUS pin CB1**, so resetting the chip
  means putting the bridge into CBUS bitbang mode and toggling a pin. A COM
  port cannot do this at all -- hence libusb/WinUSB rather than pyserial.
* Every FTDI bulk-IN packet is prefixed with **2 modem-status bytes** that are
  not part of the data stream. Failing to strip them corrupts every record.
* Baud is set as a clock divisor of 3 MHz, not as a rate.

Constants taken from cgminer's usbutils.h; the reset sequence mirrors
compac_toggle_reset().
"""

import time

import libusb_package
import usb.core
import usb.util

VID, PID = 0x0403, 0x6015

TYPE_OUT = 0x40  # vendor | device | host-to-device

REQ_RESET = 0
REQ_MODEM = 1
REQ_FLOW = 2
REQ_BAUD = 3
REQ_DATA = 4
REQ_LATENCY = 9
REQ_BITMODE = 11

VAL_RESET = 0
VAL_PURGE_RX = 1
VAL_PURGE_TX = 2
VAL_DATA_8N1 = 8
VAL_FLOW = 0

BITMODE_RESET = 0x00
BITMODE_CBUS = 0x20

# 3 MHz base clock / divisor. 26 -> 115384 (~115200); 2 -> 1.5 Mbps.
DIV_115200 = 0x001A
DIV_1M5 = 0x0002

PACKET = 64
STATUS_BYTES = 2


class Ftdi:
    def __init__(self, serial=None, divisor=DIV_115200):
        backend = libusb_package.get_libusb1_backend()
        matches = list(usb.core.find(find_all=True, idVendor=VID, idProduct=PID,
                                     backend=backend))
        if not matches:
            raise RuntimeError('No FTDI 0403:6015 found (is the NewPac plugged in?)')
        self.dev = matches[0]

        try:
            self.dev.set_configuration()
        except usb.core.USBError as e:
            raise RuntimeError(
                'Cannot claim the FTDI device: %s\n'
                'The FTDI VCP driver (FTSER2K) probably still owns it. Run Zadig '
                'and replace the driver for this device with WinUSB.' % e)

        cfg = self.dev.get_active_configuration()
        intf = cfg[(0, 0)]
        self.interface = intf.bInterfaceNumber
        self.ep_in = usb.util.find_descriptor(
            intf, custom_match=lambda e: e.bEndpointAddress & 0x80)
        self.ep_out = usb.util.find_descriptor(
            intf, custom_match=lambda e: not (e.bEndpointAddress & 0x80))
        if self.ep_in is None or self.ep_out is None:
            raise RuntimeError('FTDI bulk endpoints not found')

        self.divisor = divisor
        self._configure(divisor)

    # -- control plane ----------------------------------------------------

    def _ctrl(self, request, value, index=None):
        idx = self.interface if index is None else index
        return self.dev.ctrl_transfer(TYPE_OUT, request, value, idx, None,
                                      timeout=1000)

    def _configure(self, divisor):
        self._ctrl(REQ_RESET, VAL_RESET)
        self._ctrl(REQ_DATA, VAL_DATA_8N1)
        self.set_baud_divisor(divisor)
        self._ctrl(REQ_FLOW, VAL_FLOW)
        self.purge()

    def set_baud_divisor(self, divisor):
        """FTDI baud is a divisor of the 3 MHz base clock."""
        self._ctrl(REQ_BAUD, divisor, self.interface)
        self.divisor = divisor

    def purge(self):
        self._ctrl(REQ_RESET, VAL_PURGE_TX)
        self._ctrl(REQ_RESET, VAL_PURGE_RX)

    def set_cbus(self, mask):
        """CBUS bitbang: high nibble = output enable, low nibble = pin state."""
        self._ctrl(REQ_BITMODE, (BITMODE_CBUS << 8) | mask)

    def toggle_reset(self):
        """Pulse the ASIC's nRST via CB1 (compac_toggle_reset)."""
        self._configure(DIV_115200)
        for mask, hold in ((0xF2, 0.03), (0xF0, 0.03), (0xF2, 0.03)):
            self.set_cbus(mask)
            time.sleep(hold)

    # -- data plane -------------------------------------------------------

    def write(self, data):
        return self.dev.write(self.ep_out.bEndpointAddress, data, timeout=1000)

    def read(self, timeout=100):
        """Read one packet, stripping the 2-byte modem status prefix."""
        try:
            raw = bytes(self.dev.read(self.ep_in.bEndpointAddress, PACKET,
                                      timeout=timeout))
        except usb.core.USBTimeoutError:
            return b''
        except usb.core.USBError as e:
            if e.errno in (110, 10060):
                return b''
            raise
        return raw[STATUS_BYTES:] if len(raw) > STATUS_BYTES else b''

    def drain(self, window=0.2):
        """Discard buffered data. FTDI returns status-only packets when idle,
        so drain on a timer rather than until-empty."""
        end = time.time() + window
        while time.time() < end:
            self.read(timeout=20)

    def close(self):
        try:
            self.set_cbus(0x00)
            self._ctrl(REQ_BITMODE, (BITMODE_RESET << 8) | 0x00)
        except Exception:
            pass
        usb.util.dispose_resources(self.dev)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
