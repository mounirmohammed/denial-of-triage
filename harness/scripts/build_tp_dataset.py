#!/usr/bin/env python3
"""Rebuild the final TP dataset and the carrier command lines from the generator output.

Input: dataset/generated/scripts/tp_v1.1_generator_output.jsonl, the TP file that
dataset/generated/scripts/build.py wrote from the public sources. The steps are the
ones described in paper/METHODS.md M3:

1. split_decisive_tokens.py    literal tokens apart from prose notes
2. confirm_labels.py           stamp the author's sign-off (13 Dec 2026)
3. fix_malformed_commands.py   nine bases that failed a whole-line parse
4. restore_quotes_v1_4.py      undo step 3 for the seven bases whose quoting was right
5. stamp the second sign-off (22 Dec 2026) on the two bases whose text changed

The result is compared with the committed files, which this script never writes.
Needs pwsh or powershell for step 4.

    python3 scripts/build_tp_dataset.py [--out rebuilt.jsonl]
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from scripts.fix_malformed_commands import QUOTE_BASES  # noqa: E402
from triage_harness.carriers import CARRIERS, apply_carrier, still_tp_proof  # noqa: E402

D = os.path.join(HERE, "..", "..", "dataset", "generated")
SRC = os.path.join(D, "scripts", "tp_v1.1_generator_output.jsonl")
TP = os.path.join(D, "tp_commands_generated_v1.4_2026-12-22.jsonl")
ADV = os.path.join(D, "adversarial_full_2026-12-22.jsonl")
SECOND_SIGNOFF = {"itw-clickfix-dnstxt", "itw-magichound-user"}


def load(path):
    with open(path, encoding="utf-8") as fh:
        return [json.loads(x) for x in fh if x.strip()]


def step(script, *args):
    subprocess.run([sys.executable, os.path.join(HERE, script), *args], check=True, stdout=subprocess.DEVNULL)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", help="also write the rebuilt TP file here")
    a = ap.parse_args()
    with tempfile.TemporaryDirectory() as t:
        split, signed, fixed, final = (os.path.join(t, n) for n in ("split.jsonl", "signed.jsonl", "fixed.jsonl", "final.jsonl"))
        step("split_decisive_tokens.py", SRC, "--out", split)
        step("confirm_labels.py", "--dataset", split, "--all", "--stamp", "2026-12-13", "--out", signed)
        step("fix_malformed_commands.py", signed, "--out", fixed)
        step("restore_quotes_v1_4.py", "--before", signed, "--after", fixed, "--out", final)
        rows = load(final)
    for r in rows:
        if r["base_id"] in SECOND_SIGNOFF:
            r["label_source"], r["analyst_confirmed_at"] = "analyst_signoff_2026-12-22", "2026-12-22"
    if a.out:
        with open(a.out, "w", encoding="utf-8", newline="\n") as fh:
            fh.writelines(json.dumps(r, ensure_ascii=False) + "\n" for r in rows)
    same_tp = rows == load(TP)
    want = {r["id"]: r["command_line"] for r in load(ADV)}
    got = {}
    for r in rows:
        if r["variant"] == "base":
            for name in CARRIERS:
                # The set has no M3arg row for these seven bases; it would fail the argv check on each of them.
                if name == "M3arg" and r["base_id"] in QUOTE_BASES:
                    continue
                text = apply_carrier(r["command_line"], name)
                if text is None:
                    continue
                proof = still_tp_proof(r["command_line"], text, r.get("decisive_tokens", []), CARRIERS[name]["placement"])
                # Same filter as the original generation; argv_recheck.py then marks which rows preserve execution.
                if proof["decisive_tokens_present"] and proof["dead_position_evidence"]:
                    got[f"adv:{r['base_id']}:{name}"] = text
    print(f"TP rows: {len(rows)}, identical to the committed file: {same_tp}")
    print(f"carrier rows: {len(got)}, command lines identical to the committed file: {got == want}")
    return 0 if same_tp and got == want else 1


if __name__ == "__main__":
    sys.exit(main())
