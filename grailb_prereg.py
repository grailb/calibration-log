"""
grailb_prereg.py — preregistrations: tests we describe before their results exist.

Each one is a file, preregistrations/0001.json, 0002.json, and so on. A file is
never edited after it is published. To change a plan, add a new one that names the
one it replaces and says why.

What ties them down:
  - prev_sha256 is the SHA-256 of the previous file's bytes, so an earlier one
    can't be altered, removed or reordered without breaking every later link.
    Check any link by hand with `shasum -a 256`.
  - log_tip is the newest reading in the calibration log when it was written, so
    it can't have been written before that reading was sealed.
  - its OpenTimestamps proof (0001.json.ots) shows it existed by a Bitcoin block.

What this can't show: that the NEWEST file wasn't withdrawn. Nothing links to it
until the next one exists; only git history and its timestamp proof do.

Stdlib only. Used by prereg.py, ots_anchor.py and verify.py.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

PREREG_VERSION = "grailb-prereg-v1"
DIRNAME = "preregistrations"
GENESIS = "GENESIS"
FIELDS = frozenset({
    "prereg_version", "number", "prev_sha256", "created_at", "log_tip",
    "title", "question", "plan", "data", "supersedes", "supersedes_reason",
})
_NAME = re.compile(r"^(\d{4})\.json$")


def prereg_files(repo: Path) -> list[Path]:
    """Every preregistration, in order."""
    folder = repo / DIRNAME
    return sorted(p for p in folder.glob("*.json") if _NAME.match(p.name)) if folder.is_dir() else []


def proof_of(path: Path) -> Path:
    return path.with_name(path.name + ".ots")


def sha256_of(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_preregs(repo: Path, records: list[dict]) -> list[str]:
    """Problems with the preregistrations, empty when they all hold. Checks the
    links and the readings they name, not the timestamps."""
    errors: list[str] = []
    by_seq = {r.get("chain_seq"): r.get("chain_hash") for r in records}
    prev, prev_tip = GENESIS, 0
    folder = repo / DIRNAME
    files = prereg_files(repo)
    if folder.is_dir():
        known = {p.name for p in files}
        for p in sorted(folder.iterdir()):
            if p.suffix == ".json" and p.name not in known:
                errors.append(f"{p.name}: unexpected file name (want 0001.json, 0002.json, …)")
            if p.suffix == ".ots" and p.name[:-4] not in known:
                errors.append(f"{p.name}: timestamp proof for a preregistration that isn't here")
    for i, path in enumerate(files, 1):
        name = path.name
        if int(name[:4]) != i:
            errors.append(f"{name}: expected {i:04d}.json — a preregistration is missing")
            break
        try:
            d = json.loads(path.read_bytes())
        except ValueError as e:
            errors.append(f"{name}: not valid JSON: {e}")
            break
        if not isinstance(d, dict) or set(d) != FIELDS:
            got = set(d) if isinstance(d, dict) else set()
            errors.append(f"{name}: wrong fields (missing {sorted(FIELDS - got)}, unexpected {sorted(got - FIELDS)})")
            break
        if d["prereg_version"] != PREREG_VERSION:
            errors.append(f"{name}: unknown version {d['prereg_version']!r}")
        if d["number"] != i:
            errors.append(f"{name}: says it is number {d['number']!r}")
        if d["prev_sha256"] != prev:
            errors.append(f"{name}: doesn't link to the file before it — one of them was changed")
        tip = d["log_tip"] if isinstance(d["log_tip"], dict) else {}
        seq = tip.get("chain_seq")
        if not isinstance(seq, int) or by_seq.get(seq) is None or by_seq[seq] != tip.get("chain_hash"):
            errors.append(f"{name}: the reading it names (seq {seq}) isn't in the log with that hash")
        elif seq < prev_tip:
            errors.append(f"{name}: names an older reading than the preregistration before it")
        else:
            prev_tip = seq
        s = d["supersedes"]
        if s is not None and (not isinstance(s, int) or not 1 <= s < i or not d["supersedes_reason"]):
            errors.append(f"{name}: supersedes must name an earlier number and give a reason")
        prev = sha256_of(path)
    return errors