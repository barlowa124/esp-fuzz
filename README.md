# esp-fuzz

Fuzzing rig for Bethesda plugin and archive parsers, with a path to
fuzzing spud's Papyrus VM. V1 mutates seeds from real mod files and
runs them through the modscan parsers. Crashes and hangs get
classified. Clean parse errors get logged as coverage.

Authorized targets are the operator's own parsers and engine. See
THREAT_MODEL.md for scope and attacker model.

## Status

Early. The mutational fuzzer and corpus layout are in place. Crash
triage is also done. The compiled fuzz target and spud VM coverage are
planned.

## Layout

```tree
espfuzz/
  mutate.py     havoc and splice mutations over seed bytes
  run.py        fuzz loop with timeouts and artifact capture
  triage.py     classify crashes and minimize reproducers
  corpus/       seed files by format (gitignored except tiny seeds)
  artifacts/    crashes and hangs (gitignored)
tests/          pytest suite
```

## Usage

```bash
python -m espfuzz run --corpus corpus/esp --target modscan.esp --seconds 300
python -m espfuzz triage artifacts/
```

## Signals

A run reports iterations per second and unique crash signatures. Hang
count is included too. Artifacts keep the raw input plus the parser's
exception or stack so a reproducer never depends on the fuzz loop
still running.
