#!/usr/bin/env python3
"""Unit tests for policy_decode.py. Standard library only:

    python3 -m unittest verifier/test_policy_decode.py
"""
import hashlib
import struct
import unittest

from policy_decode import (CpuGate, IoGate, Range, Unsupported, IOPMP_WORDS,
                           PMP_WORDS, parse_raw, raw_digest)

JOURNAL = Range(0x80400000, 0x1000)
SLOT = Range(0xC0000000, 0x1000)

NAPOT, TOR, NA4 = 0x18, 0x08, 0x10
R, W, L = 0x01, 0x02, 0x80


def napot(r: Range) -> int:
    return (r.base >> 2) | ((r.size >> 3) - 1)


def cpu(entries, mseccfg=0) -> CpuGate:
    """entries: {index: (cfg_byte, pmpaddr)}"""
    w = [0] * PMP_WORDS
    for i, (c, a) in entries.items():
        w[i // 4] |= c << (8 * (i % 4))
        w[4 + i] = a
    w[20] = mseccfg
    return CpuGate.from_words(w)


def io(ctrl, regions) -> IoGate:
    w = [ctrl, 4]
    for i in range(4):
        b, m, p = regions[i] if i < len(regions) else (0, 0, 0)
        w += [b, m, p]
    return IoGate.from_words(w)


class RawSamples(unittest.TestCase):
    def test_parse_roundtrip_and_digest(self):
        words = [0x99, 0, 0xDEADBEEF] + [0] * (PMP_WORDS - 3)
        text = ",".join(f"{x:08x}" for x in words)
        self.assertEqual(parse_raw(text, PMP_WORDS), words)
        self.assertEqual(raw_digest(words),
                         hashlib.sha256(struct.pack(f"<{PMP_WORDS}I", *words)).hexdigest())

    def test_parse_rejects_wrong_count_and_case(self):
        with self.assertRaises(ValueError):
            parse_raw(",".join(["00000000"] * 13), IOPMP_WORDS)
        with self.assertRaises(ValueError):
            parse_raw(",".join(["0000000A"] + ["00000000"] * 13), IOPMP_WORDS)


class CpuGateDecode(unittest.TestCase):
    def test_napot_range(self):
        g = cpu({0: (NAPOT | R | L, napot(JOURNAL))})
        self.assertEqual(g.entry_range(0), (JOURNAL.base, JOURNAL.base + JOURNAL.size))

    def test_tor_and_na4_ranges(self):
        g = cpu({0: (0, 0x1000 >> 2), 1: (TOR | R | L, 0x2000 >> 2),
                 2: (NA4 | R | L, 0x3000 >> 2)})
        self.assertEqual(g.entry_range(1), (0x1000, 0x2000))
        self.assertEqual(g.entry_range(2), (0x3000, 0x3004))
        self.assertIsNone(g.entry_range(0))            # OFF

    def test_locked_readonly_denies_and_is_immutable(self):
        g = cpu({0: (NAPOT | R | L, napot(JOURNAL))})
        self.assertFalse(g.writable(JOURNAL))
        self.assertTrue(g.immutable(JOURNAL))

    def test_unlocked_entry_does_not_bind_m_mode(self):
        g = cpu({0: (NAPOT | R, napot(JOURNAL))})
        self.assertTrue(g.writable(JOURNAL))
        self.assertFalse(g.immutable(JOURNAL))

    def test_locked_writable(self):
        g = cpu({0: (NAPOT | R | W | L, napot(JOURNAL))})
        self.assertTrue(g.writable(JOURNAL))
        self.assertTrue(g.immutable(JOURNAL))

    def test_rlb_undoes_the_lock(self):
        g = cpu({0: (NAPOT | R | L, napot(JOURNAL))}, mseccfg=0x4)
        self.assertFalse(g.writable(JOURNAL))          # denied now...
        self.assertFalse(g.immutable(JOURNAL))         # ...but not for good

    def test_lower_unlocked_entry_breaks_immutability(self):
        # entry 1 locks the journal, but entry 0 is unlocked and could be
        # reprogrammed to match it first
        g = cpu({0: (0, 0), 1: (NAPOT | R | L, napot(JOURNAL))})
        self.assertFalse(g.writable(JOURNAL))
        self.assertFalse(g.immutable(JOURNAL))
        g2 = cpu({0: (L, 0), 1: (NAPOT | R | L, napot(JOURNAL))})   # locked OFF
        self.assertTrue(g2.immutable(JOURNAL))

    def test_first_match_wins(self):
        # a locked writable entry 0 over the journal overrides a read-only entry 1
        g = cpu({0: (NAPOT | R | W | L, napot(JOURNAL)),
                 1: (NAPOT | R | L, napot(JOURNAL))})
        self.assertTrue(g.writable(JOURNAL))

    def test_partial_cover(self):
        half = Range(JOURNAL.base, 0x800)
        g = cpu({0: (NAPOT | R | L, napot(half))})
        self.assertTrue(g.writable(JOURNAL))           # upper half unmatched
        self.assertFalse(g.immutable(JOURNAL))         # others unlocked

    def test_mmwp_denies_unmatched(self):
        self.assertTrue(cpu({}).writable(JOURNAL))
        self.assertFalse(cpu({}, mseccfg=0x2).writable(JOURNAL))

    def test_unmodelled_configurations_fail_closed(self):
        with self.assertRaises(Unsupported):
            cpu({0: (NAPOT | R | L, napot(JOURNAL))}, mseccfg=0x1).writable(JOURNAL)
        with self.assertRaises(Unsupported):
            cpu({0: (NAPOT | W | L, napot(JOURNAL))}).writable(JOURNAL)


class IoGateDecode(unittest.TestCase):
    def test_disabled_gate_permits_everything(self):
        self.assertTrue(io(0x2, [(SLOT.base, SLOT.size - 1, 0x1)]).writable(SLOT))

    def test_region_over_slot_denies(self):
        g = io(0x3, [(SLOT.base, SLOT.size - 1, 0x1)])
        self.assertFalse(g.writable(SLOT))
        self.assertTrue(g.immutable())

    def test_write_bit_permits(self):
        self.assertTrue(io(0x3, [(SLOT.base, SLOT.size - 1, 0x3)]).writable(SLOT))

    def test_unmatched_part_is_default_allow(self):
        g = io(0x1, [(SLOT.base, 0x7FF, 0x1)])         # covers half the slot
        self.assertTrue(g.writable(SLOT))
        self.assertFalse(g.immutable())

    def test_first_match_wins(self):
        allow_then_deny = io(0x1, [(SLOT.base, SLOT.size - 1, 0x3),
                                   (SLOT.base, SLOT.size - 1, 0x1)])
        self.assertTrue(allow_then_deny.writable(SLOT))
        elsewhere_then_deny = io(0x1, [(0x1000, 0xFFF, 0x3),
                                       (SLOT.base, SLOT.size - 1, 0x1)])
        self.assertFalse(elsewhere_then_deny.writable(SLOT))

    def test_region_count_is_part_of_the_contract(self):
        with self.assertRaises(Unsupported):
            IoGate.from_words([0x3, 3] + [0] * 12)


if __name__ == "__main__":
    unittest.main()
