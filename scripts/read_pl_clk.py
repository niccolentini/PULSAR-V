#!/usr/bin/env python3
"""Read the ZynqMP PS clock registers from U-Boot and compute the real pl_clk0.

Why: a PCAP-loaded bitstream reprograms only the PL. The PS PLLs and the
PL0 divider are set by the FSBL out of the SD card's BOOT.BIN. Whatever
frequency the Vivado project *requests* for pl_clk0 is irrelevant: the fabric
runs at whatever the installed FSBL configured, and the timing constraints and
UART baud divisor have to match that.

Registers (UG1085):
  CRL_APB base            0xFF5E0000
    IOPLL_CTRL   +0x020   FBDIV[14:8], DIV2[16]
    RPLL_CTRL    +0x030
    DPLL_CTRL    (CRF_APB 0xFD1A0000 +0x02C)
    PL0_REF_CTRL +0x0C0   SRCSEL[2:0], DIVISOR0[13:8], DIVISOR1[21:16], CLKACT[24]
PS_REF_CLK on ZCU102 is 33.333 MHz.
"""
import re
import subprocess
import sys
import time

try:
    import serial
except ImportError:
    sys.exit("pyserial missing")

import glob
import os

_ps = sorted(glob.glob("/dev/serial/by-id/*CP2108*if00*"))
PS_UART = _ps[0] if _ps else "/dev/ttyUSB1"
PROMPT = "ZynqMP>"
# Directory holding the lab's relay_on.sh / relay_off.sh (not part of this
# repository); set PULSARV_RELAY_DIR to use --power.
RELAY_DIR = os.environ.get("PULSARV_RELAY_DIR", "")
PS_REF_CLK_MHZ = 33.333333

CRL_APB = 0xFF5E0000
REG = {
    "IOPLL_CTRL":   CRL_APB + 0x020,
    "RPLL_CTRL":    CRL_APB + 0x030,
    "PL0_REF_CTRL": CRL_APB + 0x0C0,
}


def read_until(s, needle, timeout):
    buf, t0 = b"", time.time()
    while time.time() - t0 < timeout:
        d = s.read(4096)
        if d:
            buf += d
            if needle.encode() in buf:
                break
        time.sleep(0.02)
    return buf.decode(errors="replace")


def cmd(s, c, timeout=5):
    s.write((c + "\n").encode())
    s.flush()
    return read_until(s, PROMPT, timeout)


def md(s, addr):
    out = cmd(s, f"md.l {addr:#x} 1")
    m = re.search(rf"{addr:08x}:\s*([0-9a-fA-F]{{8}})", out)
    if not m:
        m = re.search(r":\s*([0-9a-fA-F]{8})", out)
    return int(m.group(1), 16) if m else None


def main():
    if not RELAY_DIR:
        sys.exit("set PULSARV_RELAY_DIR to the directory holding relay_on.sh "
                 "and relay_off.sh, which power-cycle the board")
    print("### power-cycling to reach U-Boot")
    subprocess.run(["bash", f"{RELAY_DIR}/relay_off.sh"], capture_output=True)
    time.sleep(6)
    subprocess.run(["bash", f"{RELAY_DIR}/relay_on.sh"], capture_output=True)

    s = serial.Serial(PS_UART, 115200, timeout=0.2)
    try:
        t0 = time.time()
        got = False
        while time.time() - t0 < 60:
            s.write(b" ")
            s.flush()
            d = s.read(4096)
            if d and PROMPT.encode() in d:
                got = True
                break
            time.sleep(0.05)
        if not got:
            s.write(b"\x03\n")
            time.sleep(1)
            got = PROMPT in cmd(s, "")
        if not got:
            sys.exit("no U-Boot prompt")
        print("### U-Boot prompt acquired\n")

        vals = {}
        for name, addr in REG.items():
            v = md(s, addr)
            vals[name] = v
            print(f"{name:14s} @ {addr:#010x} = {v:#010x}" if v is not None
                  else f"{name:14s} @ {addr:#010x} = <read failed>")
    finally:
        s.close()

    pl0 = vals.get("PL0_REF_CTRL")
    iopll = vals.get("IOPLL_CTRL")
    if pl0 is None:
        sys.exit("could not read PL0_REF_CTRL")

    srcsel = pl0 & 0x7
    div0 = (pl0 >> 8) & 0x3F
    div1 = (pl0 >> 16) & 0x3F
    clkact = (pl0 >> 24) & 0x1
    print(f"\nPL0_REF_CTRL: SRCSEL={srcsel} DIVISOR0={div0} DIVISOR1={div1} "
          f"CLKACT={clkact}")

    src_mhz = None
    if iopll is not None:
        fbdiv = (iopll >> 8) & 0x7F
        div2 = (iopll >> 16) & 0x1
        src_mhz = PS_REF_CLK_MHZ * fbdiv / (2.0 if div2 else 1.0)
        print(f"IOPLL: FBDIV={fbdiv} DIV2={div2} -> {src_mhz:.3f} MHz")

    if src_mhz and div0 and div1:
        pl_clk = src_mhz / (div0 * div1)
        print(f"\n==> pl_clk0 = {src_mhz:.3f} / ({div0} * {div1}) = "
              f"{pl_clk:.4f} MHz  (period {1000.0/pl_clk:.4f} ns)")
        print(f"==> set uart_clk_hz {int(round(pl_clk * 1e6))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
