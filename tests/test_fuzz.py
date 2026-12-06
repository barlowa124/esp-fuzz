"""Tests for esp-fuzz mutator, seeds, and fuzz loop."""

from __future__ import annotations

import os

import pytest

from esp_fuzz.mutate import Mutator
from esp_fuzz.run import run_fuzz
from esp_fuzz.seeds import _bsa_seed, _esp_seed, build_seeds, load_corpus
from esp_fuzz.targets import TARGETS, target_bsa, target_esp


class TestMutator:
    def test_deterministic(self):
        data = _esp_seed()
        a = Mutator(42).mutate(data, data)
        b = Mutator(42).mutate(data, data)
        assert a == b

    def test_mutation_changes(self):
        data = _esp_seed() * 4
        out = Mutator(1).mutate(data, data)
        assert out != data

    def test_empty_input_safe(self):
        assert Mutator(0).mutate(b"", None) == b""

    def test_size_fields_hit(self):
        # u32 overwrites should sometimes land on size fields; run many
        # iterations and confirm output stays bounded.
        data = _esp_seed()
        for s in range(20):
            out = Mutator(s).mutate(data, data)
            assert len(out) < len(data) * 4 + 2048


class TestSeeds:
    def test_seed_parses(self):
        seeds = build_seeds()
        st = target_esp(seeds["esp"][0])
        assert st["records"] >= 2
        assert st["groups"] >= 1

    def test_compressed_seed(self):
        seeds = build_seeds()
        st = target_esp(seeds["esp"][1])
        assert st["groups"] >= 1

    def test_bsa_seed_members(self):
        st = target_bsa(_bsa_seed())
        assert st["members"] >= 2
        assert st["files"] == 3

    def test_corpus_load(self, tmp_path):
        (tmp_path / "a.esp").write_bytes(_esp_seed())
        (tmp_path / "b.bsa").write_bytes(_bsa_seed())
        (tmp_path / "c.bin").write_bytes(b"\x00" * 32)
        seeds = load_corpus(str(tmp_path))
        assert len(seeds["esp"]) == 1
        assert len(seeds["bsa"]) == 1
        assert len(seeds["any"]) == 1


class TestFuzzLoop:
    def test_short_run(self, tmp_path):
        seeds = build_seeds()
        stats = run_fuzz(
            seeds, iterations=50, out_dir=str(tmp_path), seed=7,
            targets=("esp", "bsa"),
        )
        assert stats["iters"] == 50
        assert stats["crashes"] >= 0
        assert os.path.isdir(os.path.join(str(tmp_path), "crashes"))

    def test_crash_artifacts(self, tmp_path):
        # Feed pathological seeds likely to crash naive parsers.
        evil = [b"TES4" + b"\xff" * 100, b"BSA\x00" + b"\xff" * 200]
        seeds = {"esp": [evil[0]], "bsa": [evil[1]], "any": evil}
        stats = run_fuzz(
            seeds, iterations=200, out_dir=str(tmp_path), seed=3,
            targets=("esp", "bsa"),
        )
        crash_dir = os.path.join(str(tmp_path), "crashes")
        files = os.listdir(crash_dir)
        # parsers should reject bad magic without crashing; any saved
        # file must have a JSON sidecar.
        for f in files:
            if f.endswith(".bin"):
                assert os.path.exists(os.path.join(crash_dir, f + ".json"))

    def test_all_targets_importable(self):
        assert set(TARGETS) == {"esp", "bsa", "ba2", "pe"}
