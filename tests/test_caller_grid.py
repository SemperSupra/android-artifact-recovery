from pathlib import Path
import runpy
import unittest

grid = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/caller_grid.py"))


class GridTests(unittest.TestCase):
    def test_votes(self):
        for label in ("SIGN16", "ZERO16", "UNKNOWN"):
            for other in (label, "UNKNOWN"):
                self.assertEqual(grid["combine"](label, other), label)
                self.assertEqual(grid["combine"](other, label), label)

    def test_reject(self):
        for a, b in (("SIGN16", "ZERO16"), ("", "UNKNOWN")):
            with self.assertRaises((ValueError, RuntimeError, SystemExit, AssertionError)):
                grid["combine"](a, b)

    def test_control(self):
        record = dict(compiler="a", abi="arm64-v8a", optimization="-O1", helper="h", reader="r",
                      emulator="e", rows=[[1]], tls=[64], blocks=dict.fromkeys(grid["paths"], ["ret"]))
        other = dict(record, compiler="b", blocks=dict(record["blocks"], path_e=["nop", "ret"]))
        self.assertEqual(grid["compare_compilers"](record, other), 1)
        for key in ("compiler", "abi", "optimization", "helper", "reader", "emulator", "rows", "tls"):
            with self.assertRaises(ValueError):
                grid["compare_compilers"](record, dict(other, **{key: "a" if key == "compiler" else None}))

    def test_volatile(self):
        record = dict.fromkeys(("run", "revision", "abi", "optimization", "helper", "compiler",
                                "reader", "emulator", "rows", "tls"), "fixed")
        record.update(callers="a", blocks={"path_a": ["bl 0x4 <path_a+0x4>"], "path_b": ["b"]})
        changed = dict(record, callers="b", blocks={"path_a": ["x"], "path_b": ["y"]})
        grid["compare_volatile"](record, changed)
        for field in ("compiler", "rows", "helper"):
            with self.assertRaises(ValueError):
                grid["compare_volatile"](record, dict(changed, **{field: "other"}))
        with self.assertRaises(ValueError):
            grid["compare_volatile"](record, dict(changed, callers="a"))
        changed["blocks"]["path_a"] = ["bl 0x80 <path_a+0x8>"]
        with self.assertRaises(ValueError):
            grid["compare_volatile"](record, changed)
