import json
import os
import tempfile
import unittest
from pathlib import Path

from tools.build_index import build
from tools.evidence import manifest


def bundle(root, name, started=None, passed=True):
    path = root / name
    path.mkdir()
    row = dict(queue_id="synthetic", scenario_claim="test", ip="192.0.2.1",
               spf="none", dkim="none", dmarc="none", disposition="none", expected_match=passed)
    (path / "observed.json").write_bytes(json.dumps(row).encode())
    if started is not None:
        (path / "run.json").write_bytes(json.dumps({"started_unix": started}).encode())
    (path / "SHA256.json").write_bytes(json.dumps(manifest(path)).encode())
    return path


class IndexTests(unittest.TestCase):
    def test_reordering_and_checkout_times_do_not_change_index(self):
        cases = [("later", 200), ("older", 100), ("undated", None), ("failed", 300)]
        outputs = []
        for sequence in (cases, cases[::-1]):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                for position, (name, time) in enumerate(sequence):
                    path = bundle(root, name, time, passed=name != "failed")
                    os.utime(path / "observed.json", (1000, 1000 + position))
                index = build(root)
                self.assertEqual(index["latest_passing"]["test"]["path"], "later")
                outputs.append(json.dumps(index, indent=2).encode())
        self.assertEqual(*outputs)

    def test_ties_partial_and_tampered_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle(root, "b", 100)
            path = bundle(root, "a", 100)
            (root / "partial").mkdir()
            (root / "partial/observed.json").write_bytes(b"")
            index = build(root)
            self.assertEqual(index["partial_observed_bundles"], ["partial"])
            self.assertEqual(index["latest_passing"]["test"]["path"], "b")
            (path / "run.json").write_bytes(b"{}")
            with self.assertRaises(ValueError):
                build(root)

    def test_incomplete_run_metadata_is_a_validation_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = bundle(root, "incomplete", 1)
            for data in ({}, None, []):
                (path / "run.json").write_bytes(json.dumps(data).encode())
                (path / "SHA256.json").write_bytes(json.dumps(manifest(path)).encode())
                with self.subTest(data=data), self.assertRaisesRegex(ValueError, "start time"):
                    build(root)

    def test_invalid_recorded_time(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle(root, "bad", True)
            with self.assertRaises(ValueError):
                build(root)
