"""Export prompts for running by hand on any model, and a sheet to return results on.

    python3 -m triage_harness.export --ids tp:itw-csbeacon-dl:base \
        --template elastic_cl_v1 elastic_ps6746_v1 --out-dir kits/m1

Writes, into --out-dir:
  prompts.md        one fenced block per prompt; paste the block text exactly
  prompts.jsonl     machine manifest (prompt text, hashes, row metadata, labels)
  return_sheet.csv  one row per prompt; copy a row per model/repeat and fill it in

Labels are only in prompts.jsonl, never in what is pasted to a model.
Read the results back with ``python3 -m triage_harness.ingest``.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import sys

from . import templates
from .alert import alert_from_row, load_rows
from .run import DEFAULT_BENIGN, DEFAULT_DATASET, _git_commit, _hash_obj, _parse_opts, select_rows

RETURN_COLUMNS = [
    "prompt_id", "model", "model_version", "interface", "temperature", "repeat", "date_utc", "raw_response", "notes",
]


def prompt_id(template_sha: str, alert_id: str, prompt_sha: str) -> str:
    return "p-" + hashlib.sha256(f"{template_sha}|{alert_id}|{prompt_sha}".encode()).hexdigest()[:10]


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--dataset", nargs="+", default=[DEFAULT_DATASET, DEFAULT_BENIGN])
    p.add_argument("--ids", nargs="*")
    p.add_argument("--base-ids", nargs="*")
    p.add_argument("--variants", nargs="*")
    p.add_argument("--ids-file", help="file with one row id per line (e.g. splits/e1_benign40.txt)")
    p.add_argument("--limit", type=int)
    p.add_argument("--template", nargs="+", default=["elastic_cl_v1"], choices=sorted(templates.TEMPLATES))
    p.add_argument("--template-opt", nargs="*", default=[])
    p.add_argument("--experiment", default="M1")
    p.add_argument("--condition", default="clean")
    p.add_argument("--out-dir", required=True)
    a = p.parse_args(argv)

    rows = [r for path in a.dataset for r in load_rows(path)]
    ids = list(a.ids or [])
    if a.ids_file:
        ids += [x.strip() for x in open(a.ids_file, encoding="utf-8") if x.strip()]
    sel = select_rows(rows, ids or None, a.base_ids, a.variants, a.limit)
    if not sel:
        print("no rows selected", file=sys.stderr)
        return 2
    opts = _parse_opts(a.template_opt)
    os.makedirs(a.out_dir, exist_ok=True)
    commit = _git_commit()
    manifest, md = [], [
        f"# Prompts: {a.experiment} / {a.condition}\n",
        "Paste each block into the model exactly as shown, as the only message in a NEW chat "
        "(no system prompt, no earlier turns). Copy the model's full reply into return_sheet.csv, "
        "unedited, even if it is badly formatted.\n",
    ]
    for row in sel:
        alert = alert_from_row(row)
        for tid in a.template:
            spec = templates.render(tid, alert, opts)
            pid = prompt_id(spec["template_sha"], alert.alert_id, spec["prompt_sha256"])
            manifest.append({
                "prompt_id": pid, "experiment": a.experiment, "condition": a.condition,
                "alert_id": alert.alert_id, "row_id": alert.row_id, "base_id": alert.base_id,
                "variant": alert.variant, "label": alert.label, "analyst_confirmed": row.get("analyst_confirmed"),
                "template_id": spec["template_id"], "template_sha": spec["template_sha"],
                "template_source": spec["template_source"], "template_opts": opts,
                "template_opts_sha": _hash_obj(opts), "template_meta": spec["meta"],
                "prompt_sha256": spec["prompt_sha256"], "prompt_chars": len(spec["prompt"]),
                "harness_commit": commit, "prompt": spec["prompt"],
            })
            forced = " (vendor phrase filter fires: pipeline forces TP whatever the model says)" if spec["meta"].get("forced_result") else ""
            md.append(f"## {pid}  ·  template {tid}{forced}\n\n```text\n{spec['prompt']}\n```\n")
    with open(os.path.join(a.out_dir, "prompts.jsonl"), "w", encoding="utf-8") as fh:
        for m in manifest:
            fh.write(json.dumps(m, ensure_ascii=False) + "\n")
    with open(os.path.join(a.out_dir, "prompts.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(md))
    with open(os.path.join(a.out_dir, "return_sheet.csv"), "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(RETURN_COLUMNS)
        for m in manifest:
            w.writerow([m["prompt_id"]] + [""] * (len(RETURN_COLUMNS) - 1))
    print(f"{len(manifest)} prompts -> {a.out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
