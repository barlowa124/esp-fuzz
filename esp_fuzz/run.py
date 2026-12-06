"""Fuzz loop: mutate seeds, run parsers, save interesting outcomes."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import time

from .mutate import Mutator
from .targets import TARGETS, ParseErrors

CRASH_DIR = "crashes"
INTERESTING_DIR = "interesting"


def _tag(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:16]


def run_fuzz(
    seeds: dict[str, list[bytes]],
    iterations: int,
    out_dir: str,
    seed: int = 0,
    targets: tuple[str, ...] | None = None,
) -> dict:
    os.makedirs(out_dir, exist_ok=True)
    crash_dir = os.path.join(out_dir, CRASH_DIR)
    interesting_dir = os.path.join(out_dir, INTERESTING_DIR)
    os.makedirs(crash_dir, exist_ok=True)
    os.makedirs(interesting_dir, exist_ok=True)

    mut = Mutator(seed)
    stats = {"iters": 0, "parse_errors": 0, "crashes": 0,
             "interesting": 0}
    seen_crashes: set[str] = set()

    target_names = targets or tuple(TARGETS)
    t0 = time.time()

    for i in range(iterations):
        stats["iters"] += 1
        for tname in target_names:
            pool = seeds.get(tname) or seeds.get("any") or []
            if not pool:
                continue
            base = pool[mut.rng.randrange(len(pool))]
            other = pool[mut.rng.randrange(len(pool))]
            data = mut.mutate(base, other)
            fn = TARGETS[tname]
            try:
                stats_out = fn(data)
            except ParseErrors:
                stats["parse_errors"] += 1
                continue
            except Exception as exc:  # noqa: BLE001 - fuzzing catches all
                key = f"{tname}:{type(exc).__name__}"
                stats["crashes"] += 1
                if key not in seen_crashes:
                    seen_crashes.add(key)
                    path = os.path.join(crash_dir, f"{_tag(data)}_{tname}.bin")
                    with open(path, "wb") as fh:
                        fh.write(data)
                    meta = {
                        "target": tname,
                        "exception": type(exc).__name__,
                        "message": str(exc)[:300],
                        "sha256": hashlib.sha256(data).hexdigest(),
                        "iteration": i,
                    }
                    with open(path + ".json", "w") as fh:
                        json.dump(meta, fh, indent=2)
                continue
            # Interesting = parsed cleanly but flagged weird stats.
            if _is_interesting(stats_out):
                stats["interesting"] += 1
                path = os.path.join(
                    interesting_dir, f"{_tag(data)}_{tname}.json"
                )
                with open(path, "w") as fh:
                    json.dump(
                        {"target": tname, "stats": stats_out,
                         "sha256": hashlib.sha256(data).hexdigest()},
                        fh, indent=2,
                    )

    stats["seconds"] = round(time.time() - t0, 2)
    return stats


def _is_interesting(stats: dict) -> bool:
    if stats.get("truncated"):
        return True
    if stats.get("records", 0) > 100000:
        return True
    if stats.get("vmad", 0) > 0 and stats.get("records", 0) < 5:
        return True
    return False


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="esp-fuzz")
    sp = ap.add_subparsers(dest="cmd", required=True)
    rp = sp.add_parser("run", help="run fuzzing iterations")
    rp.add_argument("--iterations", type=int, default=1000)
    rp.add_argument("--seed", type=int, default=0)
    rp.add_argument("--out", default="fuzz-out")
    rp.add_argument("--targets", default="esp,bsa,ba2,pe")
    rp.add_argument("--corpus", help="dir of seed files (auto-detected)")
    args = ap.parse_args(argv)

    from .seeds import build_seeds, load_corpus

    seeds = build_seeds()
    if args.corpus:
        for kind, items in load_corpus(args.corpus).items():
            seeds.setdefault(kind, []).extend(items)
    targets = tuple(t.strip() for t in args.targets.split(",") if t.strip())
    stats = run_fuzz(seeds, args.iterations, args.out, args.seed, targets)
    print(json.dumps(stats, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
