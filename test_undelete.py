"""Unit tests for the non-GUI parts of undelete.pyw.

Run:  python -m unittest -v
Everything here works against a fake in-memory volume - no real disk is touched.
"""
import importlib.util
import os
import types
import unittest
from datetime import datetime, timezone


def filetime(y, m, d):
    """A Windows FILETIME for a UTC date."""
    return int((datetime(y, m, d, tzinfo=timezone.utc)
                - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds() * 10**7)

_HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location(
    "undelete", os.path.join(_HERE, "undelete.pyw"))
undelete = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(undelete)  # safe: the GUI only starts under __main__


class FakeVol:
    """In-memory stand-in for Volume - cluster/recsize/mft_start preset."""
    cluster, recsize, mft_start = 8, 8, 0

    def __init__(self, data):
        self.d = bytearray(data)
        self.size = len(data)

    def read(self, off, n):
        got = bytes(self.d[off:off + n])
        return got + bytes(max(0, n - len(got)))  # pad short reads like Volume.read

    def write(self, off, data):
        self.d[off:off + len(data)] = data


class RunListTests(unittest.TestCase):
    def test_absolute_and_delta_lcns(self):
        # [len=1|off=1] count=3 lcn=100, then count=2 delta=+5, terminator
        buf = bytes([0x11, 0x03, 100, 0x11, 0x02, 5, 0x00])
        self.assertEqual(undelete.runlist(buf), [(100, 3), (105, 2)])

    def test_sparse_run(self):
        # offset nibble 0 -> sparse cluster run (no real location)
        buf = bytes([0x01, 0x07, 0x00])
        self.assertEqual(undelete.runlist(buf), [(None, 7)])


class QueryTests(unittest.TestCase):
    def test_operators(self):
        self.assertEqual(undelete.split_query("foo ext:zip size:>2GB"),
                         ("zip", 2 * 1024 ** 3, "foo"))

    def test_empty(self):
        self.assertEqual(undelete.split_query(""), ("", 0, ""))


class MatchTests(unittest.TestCase):
    def setUp(self):
        self.x = dict(name="a.jpg", folder="pics", size=5, bin=False, drive="C",
                      modified=filetime(2024, 6, 15), created=0, deleted=0)

    def test_basic(self):
        m = undelete.matches
        self.assertTrue(m(self.x, "all", "", "All files", ""))
        self.assertTrue(m(self.x, "all", "", "Photos", "ext:jpg"))
        self.assertFalse(m(self.x, "all", "", "Photos", "ext:png"))
        self.assertFalse(m(self.x, "bin", "", "All files", ""))
        self.assertTrue(m(self.x, "folder", "C:\\pics", "All files", ""))
        self.assertFalse(m(self.x, "folder", "C:\\other", "All files", ""))
        self.assertFalse(m(self.x, "all", "", "All files", "size:>1kb"))

    def test_date_range(self):
        m = undelete.matches
        self.assertTrue(m(self.x, "all", "", "All files", "",
                          "Modified", "2024-01-01", "2024-12-31"))
        self.assertFalse(m(self.x, "all", "", "All files", "",
                           "Modified", "2025-01-01", ""))


class CarveTests(unittest.TestCase):
    JPG = bytes(1000) + b"\xff\xd8\xff" + b"x" * 500 + b"\xff\xd9" + bytes(500)

    def test_find_footer(self):
        v = FakeVol(self.JPG)
        self.assertEqual(undelete._find_footer(v, 1000, 3, b"\xff\xd9",
                                               60 * 1024 * 1024), 1503)
        self.assertEqual(undelete._find_footer(v, 1000, 3, b"\xff\xd9", 10), -1)

    def test_carve_free_space_only(self):
        orig = undelete.volume_bitmap
        try:
            undelete.volume_bitmap = lambda vol: b""  # everything reads as free
            carved = list(undelete.carve_signatures(FakeVol(self.JPG), lambda p: None))
            self.assertEqual(len(carved), 1)
            self.assertEqual(carved[0]["raw_range"], (1000, 505))
            self.assertEqual(carved[0]["state"], "Carved (raw signature)")

            undelete.volume_bitmap = lambda vol: bytes([0xFF]) * 4096  # all in use
            self.assertEqual(list(undelete.carve_signatures(FakeVol(self.JPG),
                                                          lambda p: None)), [])
        finally:
            undelete.volume_bitmap = orig


class WipeTests(unittest.TestCase):
    def test_overwrite_fills_and_reports(self):
        v = FakeVol(bytes(100))
        undelete._overwrite(v, 0, 100, os.urandom)
        self.assertTrue(any(v.d))
        ticks = []
        v2 = FakeVol(bytes(100))
        undelete._overwrite(v2, 0, 100, bytes, ticks.append)
        self.assertEqual(sum(ticks), 100)
        self.assertEqual(v2.d, bytearray(100))

    def test_wipe_clusters_ends_zeroed(self):
        v = FakeVol(bytes(4096))
        undelete.wipe_clusters(v, [(0, 512)], passes=1)
        self.assertEqual(v.d, bytearray(4096))  # random pass, then final zero pass

    def test_wipe_raw_range_bounds(self):
        v = FakeVol(bytes(256))
        pcts = []
        undelete.wipe_raw_range(v, 16, 200, passes=1, progress=pcts.append)
        self.assertEqual(v.d[:16], bytearray(16))     # untouched before the range
        self.assertEqual(v.d[216:], bytearray(40))    # untouched after it
        self.assertEqual(pcts[-1], 100)


class MftOffsetTests(unittest.TestCase):
    vol = types.SimpleNamespace(recsize=1024, cluster=8)

    def test_translation(self):
        self.assertEqual(undelete.mft_record_offset(self.vol, [(10, 256)], 0), 80)
        self.assertEqual(undelete.mft_record_offset(self.vol, [(10, 256)], 1), 80 + 1024)
        # record 2 spills past the first run into the second
        self.assertEqual(undelete.mft_record_offset(
            self.vol, [(10, 256), (500, 256)], 2), 500 * 8)
        self.assertIsNone(undelete.mft_record_offset(self.vol, [(10, 256)], 99))
        self.assertIsNone(undelete.mft_record_offset(self.vol, [(None, 256)], 0))
        self.assertIsNone(undelete.mft_record_offset(self.vol, [(10, 256)], None))


class MiscTests(unittest.TestCase):
    def test_date_text(self):
        self.assertEqual(undelete.date_text(0), "")
        self.assertRegex(undelete.date_text(133485456000000000),
                         r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}")
        self.assertEqual(undelete.date_text(2 ** 70), "")  # insane input, no crash


if __name__ == "__main__":
    unittest.main()
