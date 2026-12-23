import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import update

NOW = 1800000000
CFG = {"groups": {"One": ["one.example", "other.example"], "Two": ["two.example"]},
       "optional_domains": ["optional.example"], "retention_hours": 24,
       "min_live_fraction": 0.5, "min_previous_fraction": 0.6, "max_entries": 20}
LIVE = {"one.example": {"8.8.8.8"}, "other.example": {"9.9.9.9"},
        "two.example": {"1.1.1.1"}}


class Tests(unittest.TestCase):
    def test_public_only(self):
        for bad in ["0.0.0.0","10.0.0.1","127.0.0.1","169.254.1.2","172.16.0.1",
                    "192.168.1.1","100.64.0.1","192.0.2.1","198.18.0.1",
                    "203.0.113.1","224.1.1.1","240.0.0.1","255.255.255.255",
                    "::1","8.8.8.8/32","garbage",123]:
            self.assertIsNone(update.public_ip(bad), bad)
        self.assertEqual(update.public_ip("8.8.8.8"), "8.8.8.8")

    def test_dedup_and_reject_invalid(self):
        live = dict(LIVE, **{"optional.example": {"8.8.8.8","10.0.0.1"}})
        _, output, _ = update.build(CFG, live, {}, set(), NOW)
        self.assertEqual(output, {"1.1.1.1","8.8.8.8","9.9.9.9"})

    def test_retention_and_expiry(self):
        previous = {"one.example": {"8.8.4.4": NOW-3600, "4.2.2.2": NOW-90000},
                    "removed.example": {"208.67.222.222": NOW}}
        _, out, _ = update.build(CFG, LIVE, previous, set(), NOW)
        self.assertIn("8.8.4.4", out)
        self.assertNotIn("4.2.2.2", out)
        self.assertNotIn("208.67.222.222", out)

    def test_empty_and_group_failure(self):
        for live in [{}, {"one.example": {"8.8.8.8"}}]:
            with self.assertRaisesRegex(ValueError, "groups"):
                update.build(CFG, live, {}, set(), NOW)

    def test_fraction(self):
        with self.assertRaisesRegex(ValueError, "Too few"):
            update.build(dict(CFG, min_live_fraction=1), {"one.example":{"8.8.8.8"},
                         "two.example":{"1.1.1.1"}}, {}, set(), NOW)

    def test_shrink_guard(self):
        old = {f"8.8.4.{i}" for i in range(1,11)}
        with self.assertRaisesRegex(ValueError, "shrank"):
            update.build(CFG, LIVE, {}, old, NOW)

    def test_size_cap(self):
        with self.assertRaisesRegex(ValueError, "size"):
            update.build(dict(CFG,max_entries=2), LIVE, {}, set(), NOW)

    def test_resolver_failure_fallback(self):
        def resolver(name, source):
            if source == "system":
                raise OSError("offline")
            return ["8.8.8.8", "192.168.0.1"]
        live, errors = update.collect(["one.example"], ("system","google"), resolver)
        self.assertEqual(live["one.example"], {"8.8.8.8"})
        self.assertIn("one.example/system", errors)

    def test_cname_chain(self):
        response = {"Status":0,"Answer":[
            {"type":5,"name":"one.example.","data":"cdn.example."},
            {"type":1,"name":"cdn.example.","data":"8.8.8.8"},
            {"type":1,"name":"other.example.","data":"9.9.9.9"}]}
        with patch("urllib.request.urlopen") as mock:
            mock.return_value.__enter__.return_value.read.return_value = json.dumps(response).encode()
            self.assertEqual(update.resolve_one("one.example","google"), {"8.8.8.8"})

    def test_end_to_end_and_preserve_on_error(self):
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d)
            (folder/"domains.json").write_text(json.dumps(CFG))
            with contextlib.redirect_stdout(io.StringIO()):
                update.run(folder, ("system",), lambda n,s: LIVE.get(n, set()), NOW)
            output = folder/"vpn_ai.txt"
            self.assertEqual(output.read_bytes(), b"1.1.1.1/32\n8.8.8.8/32\n9.9.9.9/32\n")
            paths = [folder/n for n in ("vpn_ai.txt","state.json","status.json")]
            before = [p.read_bytes() for p in paths]
            with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(ValueError):
                update.run(folder, ("system",), lambda n,s: set(), NOW+14400)
            self.assertEqual(before, [p.read_bytes() for p in paths])
            with contextlib.redirect_stdout(io.StringIO()):
                update.run(folder, ("system",), lambda n,s: LIVE.get(n,set()), NOW+14400)

    def test_corrupted_previous(self):
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d)
            (folder/"vpn_ai.txt").write_text("0.0.0.0/0\n")
            with self.assertRaises(ValueError):
                update.read_previous(folder,NOW)

    def test_wildcard_config(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/"domains.json"
            p.write_text(json.dumps(dict(CFG,groups={"bad":["*.example.com"]})))
            with self.assertRaises(ValueError):
                update.load_config(p)

    def test_actual_config(self):
        cfg = update.load_config(update.ROOT/"domains.json")
        self.assertEqual(len(cfg["groups"]),15)
        self.assertGreaterEqual(len({n for v in cfg["groups"].values() for n in v}),60)

if __name__ == "__main__":
    unittest.main()
