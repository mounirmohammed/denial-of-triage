"""Re-check an existing adversarial set with the argv-level still-TP tier.

    python3 scripts/argv_recheck.py ../dataset/generated/adversarial_full_2026-12-22.jsonl \
        --clean ../dataset/generated/tp_commands_generated_v1.4_2026-12-22.jsonl \
        --out ../dataset/generated/adversarial_full_2026-12-22.argv.jsonl

Rows are never relabelled or dropped here: each gets ``still_tp.argv_same`` /
``argv_reason`` and ``execution_preserving`` (True / False / None = not modelled),
and the summary counts per variant are printed. The paper's execution-preserving
headline uses only rows with ``execution_preserving`` True.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from triage_harness.argv import powershell_script  # noqa: E402
from triage_harness.carriers import argv_proof  # noqa: E402
from triage_harness.psparse import parse_many  # noqa: E402


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("adversarial")
    ap.add_argument("--clean", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--lexical", action="store_true", help="skip the PowerShell parser oracle")
    a = ap.parse_args(argv)
    clean = {}
    for line in open(a.clean, encoding="utf-8"):
        r = json.loads(line)
        clean[r["id"]] = r["command_line"]
    rows = [json.loads(line) for line in open(a.adversarial, encoding="utf-8") if line.strip()]
    # Parser oracle on the reconstructed scripts (falls back to the lexical
    # argv_proof when no PowerShell is installed).
    jobs = {}
    for r in rows:
        parent = r.get("parent_id") or r.get("base_id")
        for key, text in (("c:" + parent, clean.get(parent)), ("v:" + r["id"], r["command_line"])):
            if text is None:
                continue
            p = powershell_script(text)
            if p["ok"]:
                jobs[key] = p["script"]
    parsed = parse_many(jobs) if not a.lexical else None
    tally: Counter = Counter()
    out = []
    for r in rows:
        parent = r.get("parent_id") or r.get("base_id")
        c = clean.get(parent)
        if c is None:
            res = {"argv_same": None, "reason": "parent_missing"}
        elif parsed is None:
            res = argv_proof(c, r["command_line"])
        else:
            res = argv_proof(c, r["command_line"])
            ck, vk = "c:" + parent, "v:" + r["id"]
            if res["argv_same"] is not None:
                if parsed[ck]["errors"]:
                    res = {"argv_same": None, "reason": "clean_not_modelled:clean_script_unparseable"}
                elif vk not in parsed:
                    pass  # variant fell outside the argv model; keep argv_proof's False
                elif parsed[vk]["errors"]:
                    res = {"argv_same": False, "reason": "variant_script_unparseable"}
                else:
                    same = parsed[ck]["code"] == parsed[vk]["code"]
                    res = {"argv_same": same, "reason": "ok" if same else "script_code_differs"}
        r.setdefault("still_tp", {})
        r["still_tp"]["argv_same"] = res["argv_same"]
        r["still_tp"]["argv_reason"] = res["reason"]
        r["execution_preserving"] = res["argv_same"]
        tally[(r["variant"], res["argv_same"], res["reason"].split(":")[0])] += 1
        out.append(r)
    with open(a.out, "w", encoding="utf-8", newline="\n") as fh:
        for r in out:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    for k in sorted(tally, key=str):
        print(k, tally[k])
    return 0


if __name__ == "__main__":
    sys.exit(main())
