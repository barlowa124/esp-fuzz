"""Fuzz targets: Bethesda format parsers from the modscan repo."""

from __future__ import annotations

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_MODSCAN = os.path.normpath(os.path.join(_HERE, "..", "..", "modscan"))
if _MODSCAN not in sys.path:
    sys.path.insert(0, _MODSCAN)

try:
    from modscan.formats import bsa, esp, pe
except ImportError as exc:  # pragma: no cover
    raise ImportError(
        "modscan repo not found as sibling of esp-fuzz"
    ) from exc


class TargetResult:
    def __init__(self, name: str, ok: bool, stats: dict | None = None):
        self.name = name
        self.ok = ok
        self.stats = stats or {}


def _safe(fn, data: bytes) -> TargetResult:
    try:
        out = fn(data)
        return TargetResult(getattr(fn, "__name__", "target"), True, out)
    except (esp.ParseError, bsa.ParseError, pe.ParseError) as exc:
        return TargetResult(getattr(fn, "__name__", "target"), False,
                            {"parse_error": str(exc)[:120]})


def target_esp(data: bytes) -> dict:
    pl = esp.parse_plugin(data)
    return {
        "records": len(pl.records),
        "groups": pl.group_count,
        "compressed": pl.compressed_records,
        "truncated": pl.truncated,
        "vmad": sum(1 for r in pl.records if r.has_vmad),
    }


def target_bsa(data: bytes) -> dict:
    a = bsa.parse_bsa(data)
    return {"members": len(a.members), "files": a.file_count}


def target_ba2(data: bytes) -> dict:
    a = bsa.parse_ba2(data)
    return {"members": len(a.members)}


def target_pe(data: bytes) -> dict:
    pf = pe.parse_pe(data)
    return {
        "sections": len(pf.sections),
        "imports": sum(len(v) for v in pf.imports.values()),
    }


ParseErrors = (esp.ParseError, bsa.ParseError, pe.ParseError)

TARGETS = {
    "esp": target_esp,
    "bsa": target_bsa,
    "ba2": target_ba2,
    "pe": target_pe,
}
