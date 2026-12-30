# Copyright (c) 2026 Erick Bourgeois, notaio
# SPDX-License-Identifier: Apache-2.0
"""Tests for fuzz_seeds.py: every target gets seeds, and one is a whole hybrid envelope."""

import json
import pathlib
import unittest

import fuzz_seeds

ROOT = pathlib.Path(__file__).resolve().parent.parent
CONFORMANCE = ROOT / "crates/sandboxpolicy-bundle/conformance"
# libFuzzer's longest input when it has no seed to size itself by.
UNSEEDED_MAX = 4096


class Seeds(unittest.TestCase):
    def setUp(self):
        docs = [json.loads((CONFORMANCE / f).read_text()) for f in fuzz_seeds.VECTOR_FILES]
        self.seeds = fuzz_seeds.seeds(docs)

    def test_every_fuzz_target_is_seeded(self):
        targets = {p.stem for p in (ROOT / "fuzz/fuzz_targets").glob("*.rs")}
        self.assertEqual(targets, set(self.seeds))
        for target, inputs in self.seeds.items():
            self.assertTrue(inputs, target)

    def test_an_envelope_longer_than_an_unseeded_run_reaches_is_there(self):
        self.assertGreater(max(map(len, self.seeds["verify_envelope"])), UNSEEDED_MAX)

    def test_a_broken_payload_is_skipped_not_fatal(self):
        for envelope in ("text", {}, {"payload": 1}, {"payload": "%%%"}):
            self.assertIsNone(fuzz_seeds.payload_of(envelope))


if __name__ == "__main__":
    unittest.main()
