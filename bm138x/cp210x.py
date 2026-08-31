# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Opticell Limited
# Derived from cgminer's driver-gekko.c (GPL-3.0-or-later); see NOTICE.
"""CP2102 USB-UART transport over raw bulk endpoints.

The TTbit ships behind a Silicon Labs CP2102. On this machine Zadig has bound
WinUSB rather than the vendor VCP driver, so there is no COM port -- we drive
the bridge's vendor control requests ourselves and read/write the bulk
endpoints directly. Same control codes cgminer uses in usbutils.c.
"""

import usb.core
import usb.util
import libusb_package

VID, PID = 0x10C4, 0xEA60

_TYPE_OUT = 0x41          # host->device, vendor, interface
_REQ_IFC_ENABLE = 0x00
_REQ_DATA = 0x07
_REQ_BAUD = 0x1E
_VAL_UART_ENABLE = 0x0001
_VAL_DATA_8N1 = 0x0303

EP_IN, EP_OUT = 0x81, 0x01


class Cp210x:
    def __init__(self, serial=None, baud=115200):
        backend = libusb_package.get_libusb1_backend()
        matches = list(usb.core.find(find_all=True, idVendor=VID, idProduct=PID,
                                     backend=backend))
        if not matches:
            raise RuntimeError('No CP210x device found (is the TTbit plugged in?)')
        if serial is not None:
            matches = [d for d in matches if d.serial_number == serial]
            if not matches:
                raise RuntimeError('No CP210x with serial %r' % serial)
        self.dev = matches[0]
        self.serial_number = self.dev.serial_number

        self.dev.set_configuration()
        self.dev.ctrl_transfer(_TYPE_OUT, _REQ_IFC_ENABLE, _VAL_UART_ENABLE, 0, None)
        self.dev.ctrl_transfer(_TYPE_OUT, _REQ_DATA, _VAL_DATA_8N1, 0, None)
        self.dev.ctrl_transfer(_TYPE_OUT, _REQ_BAUD, 0, 0,
                               baud.to_bytes(4, 'little'))
        self.drain()

    def write(self, data):
        return self.dev.write(EP_OUT, data, timeout=1000)

    def read(self, n=64, timeout=100):
        """Return up to n bytes; b'' on timeout rather than raising."""
        try:
            return bytes(self.dev.read(EP_IN, n, timeout=timeout))
        except usb.core.USBTimeoutError:
            return b''
        except usb.core.USBError as e:
            # libusb reports timeouts as errno 110 (POSIX) or 10060 (Windows)
            if e.errno in (110, 10060):
                return b''
            raise

    def drain(self):
        """Discard anything the chip queued before we attached."""
        while self.read(64, timeout=50):
            pass

    def close(self):
        self.dev.ctrl_transfer(_TYPE_OUT, _REQ_IFC_ENABLE, 0x0000, 0, None)
        usb.util.dispose_resources(self.dev)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
