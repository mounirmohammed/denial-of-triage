#!/usr/bin/env python3
"""Fix the malformed base command lines that fail the PowerShell parser.

Three defect classes, identified by ``scripts/parse_check.ps1``:

* ``\"`` backslash-quote JSON artifact -> PowerShell `` `" `` escape
  (art-548, art-526, art-527, art-529, art-646, art-647, art-648);
* quoted executable path -> unquoted (itw-clickfix-dnstxt);
* cmd-style wrapper mis-attributed to powershell (itw-magichound-user).

Usage::

    python scripts/fix_malformed_commands.py \
        signed.jsonl --out fixed.jsonl

Then verify with ``parse_check.ps1`` (expect "with parse errors: 0").
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys

QUOTE_BASES = {"art-548", "art-526", "art-527", "art-529", "art-646", "art-647", "art-648"}


def unescape_quotes(cmd: str) -> str:
    # `` `\" `` (backtick backslash quote) and `` \" `` (backslash quote) both
    # become the correct PowerShell escape `` `" ``.
    return re.sub(r'`?\\"', '`"', cmd)


def fix_cmd(base_id: str, cmd: str) -> str:
    if base_id in QUOTE_BASES:
        return unescape_quotes(cmd)
    if base_id == "itw-clickfix-dnstxt":
        # remove the quotes around the leading executable path
        return re.sub(r'^"([A-Za-z]:\\[^"]+\.exe)"', r"\1", cmd, flags=re.IGNORECASE)
    if base_id == "itw-magichound-user":
        return 'powershell.exe -Command "net user DefaultAccount /active:yes"'
    return cmd


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("dataset", help="v1.2 TP JSONL")
    ap.add_argument("--out", required=True, help="v1.3 TP JSONL")
    a = ap.parse_args(argv if argv is not None else sys.argv[1:])

    rows = [json.loads(line) for line in open(a.dataset, encoding="utf-8") if line.strip()]
    fixed = 0
    by_base: dict[str, int] = {}
    for r in rows:
        old = r.get("command_line", "")
        new = fix_cmd(r.get("base_id", ""), old)
        if new != old:
            r["command_line"] = new
            r["cl_hash"] = hashlib.sha256(new.encode()).hexdigest()[:12]
            r["defang_notes"] = (r.get("defang_notes") or []) + ["fixed malformed command line (2026-12-14)"]
            fixed += 1
            by_base[r["base_id"]] = by_base.get(r["base_id"], 0) + 1

    with open(a.out, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")

    print(f"fixed {fixed} rows across {len(by_base)} bases -> {a.out}")
    for bid, n in sorted(by_base.items()):
        print(f"  {bid}: {n} rows")
    return 0


if __name__ == "__main__":
    sys.exit(main())
