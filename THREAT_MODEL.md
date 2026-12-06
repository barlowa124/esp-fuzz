# esp-fuzz threat model

## Scope

esp-fuzz is a fuzzing rig for Bethesda plugin and archive parsers,
with a path to fuzzing spud's native Papyrus VM. V1 runs a mutational
fuzzer against the modscan Python parsers. V2 adds compiled fuzz
targets if a native parser lands, plus Papyrus VM fuzzing through
spud's headless mode.

Authorized targets are the operator's own parsers and spud, the
operator's own engine project. No third-party binaries get fuzzed.

Out of scope are exploit development and crashing the live game.
Fuzzing network services is also out.

## Assets

- **Parser memory safety.** A crash in the scanner is a bug. A crash
  in a game engine is a remote-code-execution-adjacent risk when mods
  come from untrusted sources.
- **spud VM integrity.** Malicious mod scripts are a genuine attack
  surface for a native reimplementation.
- **Fuzzing host stability.** The desktop is a daily driver. Fuzzing
  runs nice-d with bounded time and memory.

## Trust boundaries

1. **Mutated inputs to parser.** Every input byte is attacker-shaped.
2. **Generated Papyrus to VM.** Script text and bytecode cross into
   the engine.
3. **Crash artifacts to triage.** Crashes can embed corpus data, so
   artifacts stay on local disk.

## Bug classes hunted

- **Memory corruption.** This class covers out-of-bounds access and
  integer overflow in size fields. Decompression bombs belong here
  too.
- **Non-termination.** Infinite loops in record walking and
  decompression-ratio attacks.
- **Resource exhaustion.** Huge allocations driven by untrusted length
  fields.
- **VM escape.** Papyrus native calls reaching outside the sandbox,
  plus unbounded recursion.

## Detection axes

- Sanitizer crashes once a compiled fuzz target exists. Python gets
  faulthandler and recursion limits for now.
- Timeouts and hangs.
- Memory growth anomalies across iterations.
- Differential behavior. The parser accepting what the game rejects,
  or the reverse, is a signal.

## Known limitations

- Python-level fuzzing finds logic bugs and hangs. Memory corruption
  needs the compiled fuzz target.
- Coverage is bounded by the seed corpus. Seeds come from the
  operator's mod stores.
- Papyrus VM fuzzing depends on spud's headless mode staying stable.

## Validation cases

1. A seed ESP with a truncated subrecord must parse or raise a clean
   parse error. A hang or recursion crash is a finding.
2. A BSA header claiming a giant uncompressed size must hit the
   decompressed-size cap.
3. Mutated VMAD script names must not produce unhandled exceptions.
4. A crashing input must minimize to a small reproducer before it gets
   filed.
