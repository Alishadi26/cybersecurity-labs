#!/usr/bin/env python3
"""File Integrity Monitor: detect added, removed and modified files using SHA-256.

    python -m tools.file_integrity_monitor baseline /etc/myapp -o baseline.json
    python -m tools.file_integrity_monitor check    /etc/myapp -b baseline.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path


def sha256_file(path: Path, chunk: int = 65536) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(chunk), b""):   # streaming: works for huge files
            h.update(block)
    return h.hexdigest()


def build_baseline(root: Path) -> dict[str, str]:
    return {
        str(p.relative_to(root)): sha256_file(p)
        for p in sorted(root.rglob("*"))
        if p.is_file() and not p.is_symlink()
    }


@dataclass
class Report:
    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    modified: list[str] = field(default_factory=list)

    @property
    def clean(self) -> bool:
        return not (self.added or self.removed or self.modified)


def compare(old: dict[str, str], new: dict[str, str]) -> Report:
    return Report(
        added=sorted(new.keys() - old.keys()),
        removed=sorted(old.keys() - new.keys()),
        modified=sorted(k for k in old.keys() & new.keys() if old[k] != new[k]),
    )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="SHA-256 file integrity monitor")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("baseline", help="record hashes of every file")
    b.add_argument("directory", type=Path)
    b.add_argument("-o", "--output", type=Path, default=Path("baseline.json"))
    c = sub.add_parser("check", help="compare against a baseline")
    c.add_argument("directory", type=Path)
    c.add_argument("-b", "--baseline", type=Path, default=Path("baseline.json"))
    args = ap.parse_args(argv)

    if not args.directory.is_dir():
        print(f"error: {args.directory} is not a directory", file=sys.stderr)
        return 2

    if args.cmd == "baseline":
        data = build_baseline(args.directory)
        args.output.write_text(json.dumps(data, indent=2))
        print(f"Baseline of {len(data)} files written to {args.output}")
        return 0

    report = compare(json.loads(args.baseline.read_text()), build_baseline(args.directory))
    for label, items, mark in (("ADDED", report.added, "+"), ("REMOVED", report.removed, "-"), ("MODIFIED", report.modified, "~")):
        for item in items:
            print(f"[{mark}] {label:<9}{item}")
    print("✅ No changes detected" if report.clean else "⚠  Integrity changes detected")
    return 0 if report.clean else 1     # non-zero exit → usable in scripts / cron alerts


if __name__ == "__main__":
    sys.exit(main())
