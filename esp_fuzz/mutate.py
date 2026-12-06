"""Deterministic mutation engine for Bethesda-format fuzzing."""

from __future__ import annotations

import random
import struct

INTERESTING = [0, 1, 0x7F, 0x80, 0xFF, 0x100, 0x7FFF, 0x8000, 0xFFFF,
               0x10000, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF]


class Mutator:
    def __init__(self, seed: int = 0):
        self.rng = random.Random(seed)

    def mutate(self, data: bytes, splicer: bytes | None = None) -> bytes:
        buf = bytearray(data)
        ops = self.rng.randint(1, 4)
        for _ in range(ops):
            if not buf:
                break
            choice = self.rng.randrange(9)
            if choice == 0:
                self._bitflip(buf)
            elif choice == 1:
                self._byte_set(buf)
            elif choice == 2:
                self._interesting_u32(buf)
            elif choice == 3:
                self._truncate(buf)
            elif choice == 4:
                self._extend(buf)
            elif choice == 5 and splicer:
                self._splice(buf, splicer)
            elif choice == 6:
                self._u32_overwrite(buf)
            elif choice == 7:
                self._delete_chunk(buf)
            else:
                self._clone_chunk(buf)
        return bytes(buf)

    def _bitflip(self, buf: bytearray) -> None:
        i = self.rng.randrange(len(buf))
        buf[i] ^= 1 << self.rng.randrange(8)

    def _byte_set(self, buf: bytearray) -> None:
        i = self.rng.randrange(len(buf))
        buf[i] = self.rng.choice(INTERESTING) & 0xFF

    def _interesting_u32(self, buf: bytearray) -> None:
        if len(buf) < 8:
            return
        i = self.rng.randrange(len(buf) - 4)
        val = self.rng.choice(INTERESTING)
        buf[i : i + 4] = struct.pack("<I", val & 0xFFFFFFFF)

    def _u32_overwrite(self, buf: bytearray) -> None:
        # Target size-like fields: overwrite with small/huge values.
        if len(buf) < 8:
            return
        i = self.rng.randrange(len(buf) - 4)
        val = self.rng.choice([0, 1, 4, 6, 24, 0x1000, 0x100000, 0x7FFFFFFF])
        buf[i : i + 4] = struct.pack("<I", val)

    def _truncate(self, buf: bytearray) -> None:
        if len(buf) < 2:
            return
        keep = self.rng.randrange(1, len(buf))
        del buf[keep:]

    def _extend(self, buf: bytearray) -> None:
        buf.extend(self.rng.randbytes(self.rng.randrange(1, 512)))

    def _delete_chunk(self, buf: bytearray) -> None:
        if len(buf) < 16:
            return
        i = self.rng.randrange(len(buf) - 8)
        n = self.rng.randrange(1, min(256, len(buf) - i))
        del buf[i : i + n]

    def _clone_chunk(self, buf: bytearray) -> None:
        if len(buf) < 8:
            return
        i = self.rng.randrange(len(buf) - 4)
        n = self.rng.randrange(1, min(128, len(buf) - i))
        chunk = bytes(buf[i : i + n])
        j = self.rng.randrange(len(buf))
        buf[j:j] = chunk

    def _splice(self, buf: bytearray, other: bytes) -> None:
        if len(buf) < 2 or len(other) < 2:
            return
        i = self.rng.randrange(len(buf))
        j = self.rng.randrange(len(other) - 1)
        n = self.rng.randrange(1, min(512, len(other) - j))
        buf[i:i] = other[j : j + n]
