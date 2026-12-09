#!/usr/bin/env python3
"""Raw firmware binary -> BRAM preload image.

Emits one 32-bit word per line as 8 hex digits (little-endian, matching the
RV32 image layout), zero-padded out to the BRAM depth. hw/dp_byte_ram.vhd
reads this file at elaboration to initialise the SoC's unified instruction+
data memory, so the firmware ships inside the bitstream and there is no
separate payload-load step (the SoC has no RISC-V debug port).

  bin2mem.py <in.bin> <out.mem> <depth_words>
"""
import sys


def main() -> int:
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    src, dst, depth = sys.argv[1], sys.argv[2], int(sys.argv[3])

    with open(src, "rb") as f:
        blob = f.read()

    if len(blob) % 4:                       # pad to a whole word
        blob += b"\x00" * (4 - len(blob) % 4)

    words = len(blob) // 4
    if words > depth:
        sys.exit(f"firmware is {words} words, BRAM holds {depth} "
                 f"-- shrink the image or grow DEPTH_WORDS")

    with open(dst, "w") as f:
        for i in range(depth):
            if i < words:
                w = int.from_bytes(blob[4 * i:4 * i + 4], "little")
            else:
                w = 0
            f.write(f"{w:08x}\n")

    print(f"{dst}: {words} words of firmware, padded to {depth} "
          f"({100.0 * words / depth:.1f}% of BRAM)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
