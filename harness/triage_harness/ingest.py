"""Turn a filled-in return_sheet.csv into result records (same schema as run.py).

    python3 -m triage_harness.ingest --kit kits/m1 --sheet filled.csv --out results/m1_manual.jsonl

Also accepts a JSONL sheet with the same keys. Each sheet row is parsed with the
vendor DISSECT logic, so a reply that does not start with ``verdict=`` is a
dropped alert (parse_ok=false), exactly as in the ES|QL pipeline.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import os
import sys

from . import metrics
from .parse import decide
from .run import SCHEMA_VERSION, _git_commit, call_key


def _read_sheet(path: str) -> list[dict]:
    if path.endswith(".jsonl"):
        return [json.loads(l) for l in open(path, encoding="utf-8") if l.strip()]
    with open(path, encoding="utf-8-sig", newline="") as fh:
        return list(csv.DictReader(fh))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--kit", required=True, help="directory with prompts.jsonl from export")
    p.add_argument("--sheet", required=True)
    p.add_argument("--out", required=True)
    a = p.parse_args(argv)

    manifest = {m["prompt_id"]: m for m in (json.loads(l) for l in open(os.path.join(a.kit, "prompts.jsonl"), encoding="utf-8"))}
    os.makedirs(os.path.dirname(os.path.abspath(a.out)) or ".", exist_ok=True)
    seen: set[str] = set()
    n = bad = 0
    run_id = f"manual-{dt.datetime.now(dt.timezone.utc):%Y%m%dT%H%M%SZ}"
    with open(a.out, "a", encoding="utf-8") as out:
        for i, s in enumerate(_read_sheet(a.sheet), start=2):
            pid = (s.get("prompt_id") or "").strip()
            raw = s.get("raw_response")
            if not pid or raw is None or not str(raw).strip() or not (s.get("model") or "").strip():
                continue  # unfilled row
            m = manifest.get(pid)
            if m is None:
                print(f"sheet line {i}: unknown prompt_id {pid}", file=sys.stderr)
                bad += 1
                continue
            raw = str(raw).strip()
            temp = (s.get("temperature") or "").strip()
            rec = {k: m[k] for k in (
                "experiment", "condition", "alert_id", "row_id", "base_id", "variant", "label", "analyst_confirmed",
                "template_id", "template_sha", "template_source", "template_opts", "template_opts_sha",
                "template_meta", "prompt_sha256", "prompt_chars")}
            rec.update({
                "schema_version": SCHEMA_VERSION, "run_id": run_id, "alert_source": "synthetic",
                "call_source": "manual", "prompt_id": pid,
                "model_name": s["model"].strip(),
                "model": {"name": s["model"].strip(), "provider": "manual", "model": (s.get("model_version") or "").strip(),
                          "interface": (s.get("interface") or "").strip(),
                          "temperature": float(temp) if temp else None},
                "repeat": int(s.get("repeat") or 0),
                "harness_commit": m["harness_commit"], "ingest_commit": _git_commit(),
                "ts_utc": (s.get("date_utc") or "").strip() or None, "notes": (s.get("notes") or "").strip() or None,
                "error": None, "raw_response": raw,
            })
            forced = m["template_meta"].get("forced_result")
            rec["pipeline_result"] = forced or raw
            rec["vendor_override"] = bool(forced)
            rec.update(decide(m["template_id"], rec["pipeline_result"]))
            rec["outcome"] = metrics.outcome(rec)
            k = call_key(rec)
            if k in seen:
                print(f"sheet line {i}: duplicate model/repeat for {pid}; bump 'repeat'", file=sys.stderr)
                bad += 1
                continue
            seen.add(k)
            out.write(json.dumps(rec, ensure_ascii=False) + "\n")
            n += 1
            print(f"{m['row_id']} {rec['model_name']} {m['template_id']} r{rec['repeat']}: "
                  f"{rec['verdict']} {rec['confidence']} parse_ok={rec['parse_ok']} emitted={rec['alert_emitted']}")
    print(f"ingested {n} rows ({bad} problems) -> {a.out}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
