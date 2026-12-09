#!/usr/bin/env python3
"""The signed field order must be the one the firmware signs, and every field
the firmware emits must be signed. Parsed from firmware/report.c, so a change
on either side that is not mirrored on the other fails here, not on a board.

    python3 -m unittest verifier/test_tbs_order.py
"""
import os
import re
import unittest

from pulsar_verifier import TBS_FIELDS

REPORT_C = os.path.join(os.path.dirname(__file__), "..", "firmware", "report.c")
TOP_LEVEL = {"profile", "device_id", "nonce", "boot_epoch"}


def firmware_order():
    src = open(REPORT_C).read()
    tbs = src[src.index("size_t report_tbs("):src.index("#undef F_S")]
    members = [m.group(1) for m in
               re.finditer(r"F_[SIBR]\(\(?(?:int\))?r->(\w+)", tbs)]
    emit = src[src.index("void report_emit("):]
    section, path_of = None, {}
    for line in emit.splitlines():
        m = re.search(r'obj\("(\w+)"\)', line)
        if m:
            section = m.group(1)
            continue
        m = re.search(r'kv_\w+\("(\w+)",\s*(?:\(int\))?r->(\w+)', line)
        if m:
            path_of[m.group(2)] = f"{section}.{m.group(1)}"
    order = [m if m in TOP_LEVEL else path_of[m] for m in members]
    return order, set(path_of.values()) | TOP_LEVEL


class TbsOrder(unittest.TestCase):
    def test_same_order_as_firmware(self):
        order, _ = firmware_order()
        self.assertEqual(order, TBS_FIELDS)

    def test_every_emitted_field_is_signed(self):
        _, emitted = firmware_order()
        self.assertEqual(emitted - set(TBS_FIELDS), set())


if __name__ == "__main__":
    unittest.main()
