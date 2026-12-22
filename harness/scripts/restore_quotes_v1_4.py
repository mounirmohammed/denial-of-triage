#!/usr/bin/env python3
r"""Build TP v1.4: undo the quoting change that v1.3 made to seven bases.

v1.3 replaced ``\"`` with a backtick and quote in seven bases because the whole
logged line failed the PowerShell parser. That check models the wrong layer.
Inside a quoted ``-Command`` argument, ``\"`` is the correct Windows escape: argv
splitting turns it into ``"`` before powershell.exe sees the script. The v1.3 text
breaks six of the scripts and merges two statements in the seventh (art-548).

This step restores the earlier text of those rows. The other two bases that v1.3
repaired are kept, because their argv-level script is unchanged.
``build_tp_dataset.py`` runs it as part of the full rebuild.

    python3 scripts/restore_quotes_v1_4.py --before signed.jsonl --after fixed.jsonl --out v1.4.jsonl
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from scripts.fix_malformed_commands import QUOTE_BASES  # noqa: E402
from triage_harness.argv import powershell_script  # noqa: E402
from triage_harness.psparse import parse_many  # noqa: E402


def load(path):
    with open(path, encoding="utf-8") as fh:
        return [json.loads(x) for x in fh if x.strip()]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--before", required=True, help="TP JSONL before fix_malformed_commands.py")
    ap.add_argument("--after", required=True, help="TP JSONL after fix_malformed_commands.py")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    old = {r["id"]: r for r in load(a.before)}
    rows, restored = load(a.after), []
    for r in rows:
        if r["base_id"] in QUOTE_BASES and r["command_line"] != old[r["id"]]["command_line"]:
            r["command_line"] = old[r["id"]]["command_line"]
            r["cl_hash"] = hashlib.sha256(r["command_line"].encode()).hexdigest()[:12]
            r["defang_notes"] = old[r["id"]].get("defang_notes", [])
            restored.append(r["id"])
    scripts = {i: powershell_script(next(r for r in rows if r["id"] == i)["command_line"]) for i in restored}
    parsed = parse_many({i: s["script"] for i, s in scripts.items() if s["ok"]})
    if parsed is None:
        print("PowerShell not found; the parse check is required", file=sys.stderr)
        return 2
    bad = [i for i in restored if i not in parsed or parsed[i]["errors"]]
    if bad:
        print("argv-level parse errors:", bad, file=sys.stderr)
        return 1
    with open(a.out, "w", encoding="utf-8", newline="\n") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    print(f"restored {len(restored)} rows on {len({i.split(':')[1] for i in restored})} bases -> {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
