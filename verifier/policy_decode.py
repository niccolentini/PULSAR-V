"""Decode attested gate configurations into effective permissions.

A digest shows that a configuration is the enrolled one, not what it allows.
The report therefore carries each gate's raw register words next to their
digest, and this module turns those words into the two facts the verifier
appraises for every protected range r:

  * write access  -- can the gate's master write any byte of r?
  * immutability  -- can the configuration change what that answer is,
                     short of a reset?

Two gates are modelled, each against the platform contract that names the
protected ranges (platform_*.json), never against the report:

  CPU gate  RISC-V PMP with Smepmp, for machine-mode accesses (the attested
            core runs all firmware in M-mode). Semantics follow the RISC-V
            privileged specification: the lowest-numbered matching entry
            decides; without mseccfg.MML an entry binds M-mode only when its
            L bit is set; with mseccfg.MMWP an unmatched M-mode access is
            denied; mseccfg.RLB lets locked entries be rewritten.
  I/O gate  the prototype IOPU (hw/iopu.vhd): disabled means allow; the first
            region whose NAPOT mask matches decides by its DMA-write bit; no
            match means allow; LOCK freezes CTRL and the region table.

Anything outside what is modelled -- mseccfg.MML set, or the reserved
R=0/W=1 permission encoding -- raises Unsupported, and the verifier treats
that as a failed check rather than guessing.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass

PMP_WORDS = 21      # pmpcfg0..3, pmpaddr0..15, mseccfg
IOPMP_WORDS = 14    # CTRL, NREGIONS, (BASE, MASK, PERM) x 4

MASK32 = 0xFFFFFFFF


class Unsupported(ValueError):
    """The configuration uses semantics this decoder does not model."""


# ---- raw samples ------------------------------------------------------------

def parse_raw(text: str, words: int) -> list[int]:
    """Parse a comma-joined sample of 8-hex-digit words, exactly as signed."""
    parts = text.split(",")
    if len(parts) != words:
        raise ValueError(f"expected {words} words, got {len(parts)}")
    out = []
    for p in parts:
        if len(p) != 8 or p.lower() != p:
            raise ValueError(f"malformed word {p!r}")
        out.append(int(p, 16))
    return out


def raw_digest(words: list[int]) -> str:
    """SHA-256 over the words as little-endian uint32, as the firmware hashes them."""
    return hashlib.sha256(struct.pack(f"<{len(words)}I", *words)).hexdigest()


@dataclass(frozen=True)
class Range:
    base: int
    size: int

    def addresses(self):
        return range(self.base, self.base + self.size)


def ranges_from_contract(contract: dict, gate: str) -> dict[str, Range]:
    """Protected ranges of one gate from a platform contract."""
    return {name: Range(int(r["base"], 16), int(r["size"]))
            for name, r in contract[gate]["protected"].items()}


# ---- I/O gate -----------------------------------------------------------------

CTRL_ENABLE = 0x1
CTRL_LOCK = 0x2
PERM_DMA_W = 0x2


@dataclass(frozen=True)
class IoGate:
    ctrl: int
    regions: tuple[tuple[int, int, int], ...]     # (base, mask, perm)

    @classmethod
    def from_words(cls, w: list[int]) -> "IoGate":
        if len(w) != IOPMP_WORDS:
            raise ValueError(f"I/O gate sample has {len(w)} words")
        n = w[1]
        if n * 3 + 2 != IOPMP_WORDS:
            raise Unsupported(f"NREGIONS={n}, the contract has {(IOPMP_WORDS - 2) // 3}")
        regions = tuple((w[2 + 3 * i], w[3 + 3 * i], w[4 + 3 * i]) for i in range(n))
        return cls(ctrl=w[0], regions=regions)

    @property
    def enabled(self) -> bool:
        return bool(self.ctrl & CTRL_ENABLE)

    @property
    def locked(self) -> bool:
        return bool(self.ctrl & CTRL_LOCK)

    def write_allowed(self, addr: int) -> bool:
        if not self.enabled:
            return True
        for base, mask, perm in self.regions:
            if (addr & ~mask & MASK32) == (base & ~mask & MASK32):
                return bool(perm & PERM_DMA_W)
        return True                                   # default-allow

    def writable(self, r: Range) -> bool:
        """Can the external master write any byte of r?

        The guard checks a transaction's start address, and the shim keeps a
        burst inside the slot, so every byte address is a possible start."""
        return any(self.write_allowed(a) for a in r.addresses())

    def immutable(self) -> bool:
        """LOCK freezes the whole configuration, CTRL included, until reset."""
        return self.locked


# ---- CPU gate -----------------------------------------------------------------

PMP_R, PMP_W, PMP_X, PMP_L = 0x01, 0x02, 0x04, 0x80
A_OFF, A_TOR, A_NA4, A_NAPOT = 0, 1, 2, 3
MSECCFG_MML, MSECCFG_MMWP, MSECCFG_RLB = 0x1, 0x2, 0x4
NENTRIES = 16


@dataclass(frozen=True)
class CpuGate:
    cfg: tuple[int, ...]       # 16 pmpNcfg bytes
    addr: tuple[int, ...]      # 16 pmpaddrN
    mseccfg: int

    @classmethod
    def from_words(cls, w: list[int]) -> "CpuGate":
        if len(w) != PMP_WORDS:
            raise ValueError(f"CPU gate sample has {len(w)} words")
        cfg = tuple((w[i // 4] >> (8 * (i % 4))) & 0xFF for i in range(NENTRIES))
        return cls(cfg=cfg, addr=tuple(w[4:20]), mseccfg=w[20])

    def _check_modelled(self) -> None:
        if self.mseccfg & MSECCFG_MML:
            raise Unsupported("mseccfg.MML is set; Smepmp M-mode lockdown is not modelled")
        for i, c in enumerate(self.cfg):
            if (c >> 3) & 0x3 != A_OFF and (c & (PMP_R | PMP_W)) == PMP_W:
                raise Unsupported(f"pmp{i}cfg uses the reserved R=0/W=1 encoding")

    def entry_range(self, i: int) -> tuple[int, int] | None:
        """[lo, hi) in bytes, or None if the entry matches nothing."""
        a = (self.cfg[i] >> 3) & 0x3
        if a == A_OFF:
            return None
        if a == A_TOR:
            lo = (self.addr[i - 1] << 2) if i > 0 else 0
            hi = self.addr[i] << 2
            return (lo, hi) if lo < hi else None
        if a == A_NA4:
            lo = self.addr[i] << 2
            return (lo, lo + 4)
        # NAPOT: pmpaddr = yyyy...y01...1 with t trailing ones -> 2^(t+3) bytes
        v, t = self.addr[i], 0
        while t < 32 and (v >> t) & 1:
            t += 1
        lo = (v & ~((1 << (t + 1)) - 1)) << 2
        return (lo, lo + (1 << (t + 3)))

    def _ranges(self) -> list[tuple[int, int] | None]:
        return [self.entry_range(i) for i in range(NENTRIES)]

    @staticmethod
    def _first(ranges, addr: int) -> int | None:
        for i, rng in enumerate(ranges):
            if rng and rng[0] <= addr < rng[1]:
                return i
        return None

    def first_match(self, addr: int) -> int | None:
        return self._first(self._ranges(), addr)

    def _m_write(self, ranges, addr: int) -> bool:
        i = self._first(ranges, addr)
        if i is None:
            return not (self.mseccfg & MSECCFG_MMWP)
        if not self.cfg[i] & PMP_L:
            return True          # without MML an unlocked entry does not bind M-mode
        return bool(self.cfg[i] & PMP_W)

    def m_write_allowed(self, addr: int) -> bool:
        """Would a one-byte M-mode store to addr succeed?"""
        self._check_modelled()
        return self._m_write(self._ranges(), addr)

    def writable(self, r: Range) -> bool:
        self._check_modelled()
        ranges = self._ranges()
        return any(self._m_write(ranges, a) for a in r.addresses())

    def immutable(self, r: Range) -> bool:
        """Can nothing short of a reset change how the gate treats r?

        RLB clear, and every entry up to the highest-numbered one that first
        matches a byte of r is locked: a lower-numbered unlocked entry could be
        reprogrammed to match r first. If some byte of r matches no entry,
        any unlocked entry could be programmed over it, so all must be locked.
        A locked entry's address register is locked with it."""
        self._check_modelled()
        if self.mseccfg & MSECCFG_RLB:
            return False
        ranges = self._ranges()
        k = -1
        for a in r.addresses():
            i = self._first(ranges, a)
            if i is None:
                k = NENTRIES - 1
                break
            k = max(k, i)
        return all(self.cfg[i] & PMP_L for i in range(k + 1))
