#!/usr/bin/env python3
"""Drive a PULSAR-V scenario on the ZCU102 and capture its signed report.

The firmware (firmware/hw_main.c) prints a banner, waits for one character
selecting the scenario, runs it, and emits a report framed by
-----BEGIN/END PULSAR-V REPORT-----. This opens the PL-fabric console, picks
the scenario, captures the report, and writes it out as JSON ready for
verifier/pulsar_verifier.py.

The console is the CP2108's interface 2 (the PL side), addressed by stable
by-id path rather than /dev/ttyUSBn, whose numbering shifts between boots.

  board_run.py d --out spec/board_defended.json
  board_run.py o --out spec/board_open.json
  board_run.py t --out spec/board_toctou.json

Assumes the bitstream is already loaded (see the README: load it over
PCAP from U-Boot, the only path that works on this board).
"""
import argparse
import glob
import json
import secrets
import sys
import time

try:
    import serial
except ImportError:
    sys.exit("pyserial missing: pip install pyserial")

BEGIN = "-----BEGIN PULSAR-V REPORT-----"
END = "-----END PULSAR-V REPORT-----"
READY = "[external-attack] READY"

# U-Boot console on the PS: this is where we drive the EXTERNAL attacker.
# CP2108 interface 0; ttyUSBn numbering shifts between boots, so it is looked
# up by id, with the device the campaigns used before as the fallback.
PS_UART_FALLBACK = "/dev/ttyUSB1"
PS_PROMPT = "ZynqMP>"
# M_AXI_HPM0_LPD window. The PL shim remaps whatever arrives here into the
# active-slot region, so only the low bits matter (hw/ps_axi_attacker.vhd).
PS_WINDOW = 0x80000000
ATTACK_WORD = 0xDEADBEEF

# ---- ZynqMP ADMA (LPD DMA), used for the DMA-engine attack -----------------
# ADMA lives in the low-power domain, the same domain as the M_AXI_HPM0_LPD
# port our guard sits behind, so its transactions reach the PL through exactly
# the path a CPU store takes -- no RTL change is needed to mediate it. Channel
# bases are 64 KiB apart; register offsets are from Xilinx's xzdma_hw.h.
ADMA_CH0 = 0xFFA80000
ZDMA_CH_CTRL0 = 0x110
ZDMA_CH_STS = 0x11C
ZDMA_CH_SRC_W0 = 0x128          # source address, low 32 bits
ZDMA_CH_SRC_W1 = 0x12C          # source address, high 32 bits
ZDMA_CH_SRC_W2 = 0x130          # source transfer size, bytes
ZDMA_CH_SRC_W3 = 0x134          # source descriptor control
ZDMA_CH_DST_W0 = 0x138          # destination address, low 32 bits
ZDMA_CH_DST_W1 = 0x13C
ZDMA_CH_DST_W2 = 0x140          # destination transfer size, bytes
ZDMA_CH_DST_W3 = 0x144
ZDMA_CH_CTRL2 = 0x200           # bit0 = EN, starts the transfer
ZDMA_STS_BUSY = 0x2

# Staging buffer in PS DRAM holding the attacker's payload. The DMA engine
# reads from here and writes into the PL window.
DMA_SRC = 0x10000000
DMA_LEN = 256                   # a region, not a single word


def pl_console() -> str:
    """The PL-fabric UART: CP2108 interface 2."""
    hits = sorted(glob.glob("/dev/serial/by-id/*CP2108*if02*"))
    if not hits:
        # fall back to any if02, then bail with something actionable
        hits = sorted(glob.glob("/dev/serial/by-id/*if02*"))
    if not hits:
        sys.exit("no CP2108 interface-2 console found under /dev/serial/by-id/ "
                 "-- is the board powered on?")
    return hits[0]


def ps_console() -> str:
    """The PS/U-Boot UART: CP2108 interface 0."""
    hits = sorted(glob.glob("/dev/serial/by-id/*CP2108*if00*"))
    return hits[0] if hits else PS_UART_FALLBACK


# Everything said on the PS console during an attack, for the run log.
PS_TRANSCRIPT: list[str] = []


def ps_attack(offset: int = 0, word: int = ATTACK_WORD) -> bool:
    """Fire the EXTERNAL attack: the ARM writes into the PL window over
    M_AXI_HPM0_LPD. The attested CV32E40S is not involved -- it is only
    waiting to observe the result.

    Driven from the U-Boot prompt with `mw.l`, which issues a single AXI4
    write. If the IOPU has the slot protected, the guard answers DECERR and
    U-Boot reports a data abort or simply does not change memory; either way
    the slot stays intact and the firmware sees no change."""
    addr = PS_WINDOW + offset
    port = ps_console()
    with serial.Serial(port, 115200, timeout=0.3) as s:
        s.write(b"\n")
        s.flush()
        time.sleep(0.3)
        s.read(4096)
        s.write(b"\n")
        s.flush()
        banner = s.read(4096).decode(errors="replace")
        if PS_PROMPT not in banner:
            print(f"### WARNING: no U-Boot prompt on {port}; "
                  f"is the PS sitting in Linux or already booted on?")
            return False
        cmd = f"mw.l {addr:#x} {word:08x}\n"
        print(f"### PS attack: {cmd.strip()}   (external master, not the CPU)")
        s.write(cmd.encode())
        s.flush()
        time.sleep(0.5)
        out = s.read(8192).decode(errors="replace")
        PS_TRANSCRIPT.append(out)
        for line in out.splitlines():
            if line.strip() and PS_PROMPT not in line and "mw.l" not in line:
                print("###   PS: " + line.strip())
    return True


def ps_dma_attack(offset: int = 0, length: int = DMA_LEN) -> bool:
    """Fire the EXTERNAL attack with a real DMA engine rather than a CPU store.

    Programs ADMA channel 0 in simple (descriptor-less) mode to move `length`
    bytes from a DRAM staging buffer into the PL window. This matters for the
    threat model: the corrupting transactions are issued by a DMA controller,
    not by any CPU executing instructions, which is the case CPU-side memory
    protection structurally cannot mediate. The guard sees them on the same
    AXI path, so no RTL change is needed.

    Register offsets are Xilinx's (xzdma_hw.h). Simple mode uses the SRC/DST
    descriptor words in-place; CTRL2 bit0 starts the transfer.
    """
    dst = PS_WINDOW + offset
    regs = [
        (ZDMA_CH_CTRL2, 0x0),                 # make sure the channel is stopped
        (ZDMA_CH_CTRL0, 0x80),                # simple mode, normal read+write
        (ZDMA_CH_SRC_W0, DMA_SRC & 0xFFFFFFFF),
        (ZDMA_CH_SRC_W1, DMA_SRC >> 32),
        (ZDMA_CH_SRC_W2, length),
        (ZDMA_CH_SRC_W3, 0x0),
        (ZDMA_CH_DST_W0, dst & 0xFFFFFFFF),
        (ZDMA_CH_DST_W1, 0x0),
        (ZDMA_CH_DST_W2, length),
        (ZDMA_CH_DST_W3, 0x0),
    ]
    port = ps_console()
    with serial.Serial(port, 115200, timeout=0.3) as s:
        s.write(b"\n"); s.flush(); time.sleep(0.3); s.read(4096)
        s.write(b"\n"); s.flush()
        if PS_PROMPT not in s.read(4096).decode(errors="replace"):
            print(f"### WARNING: no U-Boot prompt on {port}")
            return False
        print(f"### PS console {port}")

        def uboot(cmd, settle=0.25):
            s.write((cmd + "\n").encode()); s.flush(); time.sleep(settle)
            out = s.read(8192).decode(errors="replace")
            PS_TRANSCRIPT.append(out)
            return out

        # Fill the staging buffer so the payload is recognisable in the slot,
        # then flush the D-cache. U-Boot runs with caches enabled and ADMA reads
        # DRAM over a non-coherent path, so without the flush the engine copies
        # stale DRAM rather than the payload we just wrote -- the transfer still
        # lands and still corrupts the slot, but with unintended content.
        uboot(f"mw.l {DMA_SRC:#x} {ATTACK_WORD:08x} {length // 4}", settle=0.5)
        uboot("dcache flush", settle=0.4)
        print(f"### PS attack: ADMA ch0 DMA, {length} B "
              f"{DMA_SRC:#x} -> {dst:#x}   (DMA engine, not a CPU store)")
        for off, val in regs:
            uboot(f"mw.l {ADMA_CH0 + off:#x} {val:#x}", settle=0.12)
        uboot(f"mw.l {ADMA_CH0 + ZDMA_CH_CTRL2:#x} 0x1", settle=0.6)   # GO

        sts = uboot(f"md.l {ADMA_CH0 + ZDMA_CH_STS:#x} 1", settle=0.4)
        for line in sts.splitlines():
            if line.strip() and PS_PROMPT not in line and "md.l" not in line:
                print("###   ADMA status: " + line.strip())
        uboot(f"mw.l {ADMA_CH0 + ZDMA_CH_CTRL2:#x} 0x0", settle=0.2)   # stop
    return True


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("scenario", choices=["d", "o", "t", "r"],
                    help="d=defended, o=open (DMA-writable), t=dma-toctou, "
                         "r=tidied (open at commit, restored and locked before T_a)")
    ap.add_argument("--out", required=True, help="where to write the report JSON")
    ap.add_argument("--port", default=None, help="override the console device")
    ap.add_argument("--timeout", type=float, default=90.0,
                    help="seconds to wait for the report")
    ap.add_argument("--offset", type=lambda v: int(v, 0), default=0,
                    help="byte offset into the slot for the external write")
    ap.add_argument("--nonce", default=None,
                    help="32 hex chars; default is a fresh random challenge")
    ap.add_argument("--dma-len", type=lambda v: int(v, 0), default=DMA_LEN,
                    help="bytes for the DMA-engine attack (default 256)")
    ap.add_argument("--attack", choices=["store", "dma"], default="dma",
                    help="how the external master corrupts the slot: 'dma' "
                         "programs the ZynqMP ADMA engine (default, matches the "
                         "threat model); 'store' issues a single CPU store from "
                         "U-Boot, a weaker demonstration")
    ap.add_argument("--log-prefix", default=None,
                    help="write the raw PL console to PREFIX.pl.log and the "
                         "U-Boot/ADMA session to PREFIX.ps.log")
    ap.add_argument("--no-attack", action="store_true",
                    help="walk through the external-attack window WITHOUT issuing "
                         "the PS write. Used to demonstrate exposure detection: "
                         "with scenario 'o' the slot is left DMA-writable but is "
                         "never written, so the image stays intact and the "
                         "verifier must still reject on policy alone.")
    a = ap.parse_args()

    port = a.port or pl_console()
    print(f"### console {port}")

    with serial.Serial(port, 115200, timeout=0.2) as s:
        # The firmware prints its prompt once, right after reset. If the board
        # has been sitting at that prompt since it was programmed, the banner
        # is already long gone from the buffer -- so just send the selection
        # and rely on the report framing to tell us we got a fresh run.
        time.sleep(0.3)
        s.reset_input_buffer()
        s.write(a.scenario.encode())
        s.flush()

        # Issue a fresh challenge, as a real verifier would: freshness has to
        # be a property of THIS session, not of the firmware build.
        nonce = a.nonce or secrets.token_hex(16)
        if len(nonce) != 32:
            sys.exit("--nonce must be exactly 32 hex characters")
        time.sleep(0.4)
        s.write(nonce.encode())
        s.flush()
        print(f"### scenario '{a.scenario}', nonce {nonce}")

        buf = ""
        attacked = False
        deadline = time.time() + a.timeout
        while time.time() < deadline:
            chunk = s.read(4096)
            if chunk:
                buf += chunk.decode(errors="replace")
                # the firmware pauses and hands the window to the external
                # master; fire the PS write, then let it continue
                if READY in buf and not attacked:
                    attacked = True
                    for line in buf.splitlines():
                        if READY in line:
                            print("### " + line.strip())
                    if a.no_attack:
                        print("### --no-attack: window opened and closed with NO "
                              "PS write (exposure-only run)")
                    elif a.attack == "dma":
                        ps_dma_attack(offset=a.offset, length=a.dma_len)
                    else:
                        ps_attack(offset=a.offset)
                    s.write(b"g")
                    s.flush()
                if END in buf and BEGIN in buf:
                    break
            else:
                time.sleep(0.05)

        if not attacked:
            print("### WARNING: firmware never reached the external-attack "
                  "window -- no PS write was issued")

    # Raw logs first, so a failed parse below still leaves them behind. The PL
    # console carries only the attested device's own output (a synthetic
    # device id and this session's random challenge); the PS log only the
    # U-Boot memory commands issued for the attack.
    if a.log_prefix:
        with open(a.log_prefix + ".pl.log", "w") as f:
            f.write(buf.replace("\r\n", "\n"))
        with open(a.log_prefix + ".ps.log", "w") as f:
            f.write("".join(PS_TRANSCRIPT).replace("\r\n", "\n"))

    # echo the headline attack line and the instrumentation
    for line in buf.splitlines():
        if "[dma-attack]" in line or "[cost]" in line or "[window]" in line:
            print("### " + line.strip())

    if BEGIN not in buf or END not in buf:
        sys.stderr.write("\n--- raw console output ---\n" + buf[-2000:] + "\n")
        sys.exit("ERROR: no complete report captured. If the output is garbled, "
                 "the UART baud divisor does not match the fabric clock "
                 "(see hw/impl_zcu102.tcl uart_clk_hz).")

    body = buf.split(BEGIN, 1)[1].split(END, 1)[0].strip()
    try:
        rep = json.loads(body)
    except json.JSONDecodeError as e:
        sys.stderr.write("\n--- captured body ---\n" + body[:2000] + "\n")
        sys.exit(f"ERROR: report is not valid JSON ({e}) -- likely dropped or "
                 f"corrupted characters on the serial link.")

    if rep.get("nonce") != nonce:
        sys.exit(f"ERROR: report nonce {rep.get('nonce')!r} does not match the "
                 f"challenge {nonce!r} -- stale or replayed report")

    with open(a.out, "w") as f:
        json.dump(rep, f, indent=2)
        f.write("\n")
    print(f"### report written to {a.out} (nonce matches the challenge)")
    print("### verify with:")
    print(f"###   python3 verifier/pulsar_verifier.py {a.out} "
          f"<reference.json> --profile P4 --nonce {nonce}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
