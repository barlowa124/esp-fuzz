"""Seed corpus builder and loader for esp-fuzz."""

from __future__ import annotations

import os
import struct
import zlib


def _sub(tag: bytes, data: bytes) -> bytes:
    return tag + struct.pack("<H", len(data)) + data


def _record(tag: str, payload: bytes, flags: int = 0) -> bytes:
    body = zlib.compress(payload) if flags & 0x40000 else payload
    return (
        tag.encode()
        + struct.pack("<IIHHII", len(body), flags, 0x3C, 0, 0, 0)
        + body
    )


def _group(label: str, items: list[bytes]) -> bytes:
    body = label.encode() + struct.pack("<III", 0, 0, 0) + b"".join(items)
    return b"GRUP" + struct.pack("<I", 8 + len(body)) + body


def _esp_seed() -> bytes:
    tes4 = _record(
        "TES4",
        _sub(b"EDID", b"Seed\x00") + _sub(b"MAST", b"Skyrim.esm\x00"),
    )
    q = _record(
        "QUST",
        _sub(b"EDID", b"Q\x00")
        + _sub(b"VMAD", b"\x00" * 4 + b"script hello\x00"),
    )
    grp = _group("QUST", [q])
    return tes4 + grp


def _esp_compressed_seed() -> bytes:
    inner = _record("GMST", _sub(b"EDID", b"G\x00") + b"\x11" * 64)
    blob = zlib.compress(inner)
    grp = (
        b"GRUP"
        + struct.pack("<I", 24 + len(blob))
        + b"WRLD" + struct.pack("<III", 0, 0, 0) + blob
    )
    tes4 = _record("TES4", _sub(b"EDID", b"Seed\x00"))
    return tes4 + grp


def _bsa_seed() -> bytes:
    # v105 length-prefixed name: length byte counts the name bytes
    # plus the terminating NUL (strlen+1).
    name = b"textures\\foo.nif\x00"
    entry = bytes([len(name)]) + name
    # v105+ also stores bare NUL-terminated filenames in a names blob.
    bare = b"bar.nif\x00"
    return (
        b"BSA\x00"
        + struct.pack("<IIIIIII", 105, 0, 1, 3, 8, 8, 0)
        + entry + b"\x00" + entry + b"\x00" + entry
        + bare + bare
    )


def _ba2_seed() -> bytes:
    return b"BTDX" + struct.pack("<I", 1) + b"\x00" * 64


def _pe_seed() -> bytes:
    # Minimal MZ header; parser will reject deeper but mutations explore.
    return b"MZ" + b"\x00" * 62 + struct.pack("<I", 0x40) + b"PE\x00\x00" + b"\x00" * 256


def build_seeds() -> dict[str, list[bytes]]:
    return {
        "esp": [_esp_seed(), _esp_compressed_seed()],
        "bsa": [_bsa_seed()],
        "ba2": [_ba2_seed()],
        "pe": [_pe_seed()],
        "any": [_esp_seed(), _bsa_seed(), _ba2_seed()],
    }


def load_corpus(directory: str) -> dict[str, list[bytes]]:
    """Load seed files, sniffing target by magic bytes."""
    out: dict[str, list[bytes]] = {"any": []}
    for root, _dirs, files in os.walk(directory):
        for name in files:
            path = os.path.join(root, name)
            try:
                data = open(path, "rb").read(4 * 1024 * 1024)
            except OSError:
                continue
            if data[:4] in (b"TES4", b"ESGM"):
                out.setdefault("esp", []).append(data)
            elif data[:4] == b"BSA\x00":
                out.setdefault("bsa", []).append(data)
            elif data[:4] == b"BTDX":
                out.setdefault("ba2", []).append(data)
            elif data[:2] == b"MZ":
                out.setdefault("pe", []).append(data)
            else:
                out["any"].append(data)
    return out
