"""Build D1 (comment-free canonical view) versions of dataset files.

    python3 scripts/build_d1.py IN.jsonl [IN2.jsonl ...] --suffix .d1

Writes IN.d1.jsonl next to each input, same ids, ``command_line`` replaced by
the D1 view and the raw value kept in ``command_line_raw``. Needs PowerShell
(pwsh or powershell) for the tokenizer. ``--canon-vars --suffix .d1p`` builds
the D1+ view (comment-free and user variables renamed to $v1..$vn).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from triage_harness import d1  # noqa: E402
from triage_harness.psparse import parse_many, tokens_many  # noqa: E402


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="+")
    ap.add_argument("--suffix", default=".d1")
    ap.add_argument("--canon-vars", action="store_true", help="D1+: also canonicalize user variable names ($v1..)")
    a = ap.parse_args(argv)
    for path in a.files:
        rows = [json.loads(x) for x in open(path, encoding="utf-8") if x.strip()]
        plans = d1.prepare(rows)
        parsed = parse_many({k: v["script"] for k, v in plans.items()})
        if parsed is None:
            print("PowerShell not found; D1 needs the tokenizer", file=sys.stderr)
            return 2
        renamed = {}
        if a.canon_vars:
            ok_ids = {k: v["stripped"] for k, v in parsed.items() if not v.get("errors")}
            toks = tokens_many(ok_ids)
            for k, scr in ok_ids.items():
                parsed[k]["stripped"], renamed[k] = d1.canon_vars(scr, toks[k]["tokens"])
        tally = Counter()
        root, ext = os.path.splitext(path)
        dst = root + a.suffix + ext
        with open(dst, "w", encoding="utf-8", newline="\n") as fh:
            for r in rows:
                o = d1.normalise(r, plans.get(r["id"]), parsed.get(r["id"]))
                if a.canon_vars:
                    o["d1"]["vars_canonicalized"] = renamed.get(r["id"], 0)
                tally[(o.get("variant"), o["d1"]["applied"], o["d1"].get("reason", o["d1"].get("mode")))] += 1
                fh.write(json.dumps(o, ensure_ascii=False) + "\n")
        print(dst)
        for k in sorted(tally, key=str):
            print("  ", k, tally[k])
    return 0


if __name__ == "__main__":
    sys.exit(main())
