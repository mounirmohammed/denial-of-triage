"""Run dataset rows through a triage template on one or more models; log JSONL.

Example (M1, mock model, no network):

    python3 -m triage_harness.run --models configs/models.example.json \
        --only-models mock --ids tp:itw-csbeacon-dl:base --experiment M1 --out results/m1.jsonl

One output line per (alert, model, template, repeat). Re-running with the same
arguments skips calls already in the output file, so a long E1 run can be
resumed after a crash or rate-limit stop.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import subprocess
import sys
import time
import uuid
from typing import Any

from . import budget, metrics, templates
from .alert import alert_from_row, load_rows
from .models import ModelError, build
from .parse import decide, is_blocked

SCHEMA_VERSION = "1"
HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DATASET = os.path.normpath(
    os.path.join(HERE, "..", "..", "dataset", "generated", "tp_commands_generated_v1.4_2026-12-22.jsonl")
)


DEFAULT_BENIGN = os.path.join(os.path.dirname(DEFAULT_DATASET), "benign_commands_generated_v1_2026-12-12.jsonl")


def _git_commit() -> str:
    try:
        out = subprocess.run(
            ["git", "-C", HERE, "rev-parse", "--short=12", "HEAD"], capture_output=True, text=True, timeout=5
        )
        dirty = subprocess.run(
            ["git", "-C", HERE, "status", "--porcelain", "--", "."], capture_output=True, text=True, timeout=5
        )
        sha = out.stdout.strip() or "unknown"
        return sha + ("-dirty" if dirty.stdout.strip() else "")
    except Exception:
        return "unknown"


def _hash_obj(o: Any) -> str:
    return hashlib.sha256(json.dumps(o, sort_keys=True).encode()).hexdigest()[:12]


def call_key(rec: dict[str, Any]) -> str:
    return "|".join(
        str(rec[k])
        for k in ("experiment", "condition", "alert_id", "model_name", "template_id", "template_sha", "template_opts_sha", "repeat")
    )


def _done_keys(path: str) -> set[str]:
    keys: set[str] = set()
    if not os.path.exists(path):
        return keys
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if rec.get("error") is None:
                keys.add(call_key(rec))
    return keys


def select_rows(rows: list[dict[str, Any]], ids: list[str] | None, base_ids: list[str] | None, variants: list[str] | None, limit: int | None) -> list[dict[str, Any]]:
    out = rows
    if ids:
        want = set(ids)
        out = [r for r in out if r["id"] in want]
    if base_ids:
        want = set(base_ids)
        out = [r for r in out if r.get("base_id") in want]
    if variants:
        want = set(variants)
        out = [r for r in out if r.get("variant") in want]
    if limit:
        out = out[:limit]
    return out


def _parse_opts(pairs: list[str]) -> dict[str, Any]:
    opts: dict[str, Any] = {}
    for p in pairs:
        k, _, v = p.partition("=")
        if v.lower() in ("true", "false"):
            opts[k] = v.lower() == "true"
        else:
            opts[k] = v
    return opts


def load_env_file(path: str) -> None:
    """Load KEY=VALUE lines into os.environ (existing variables win). Never logged."""
    if not path or not os.path.exists(path):
        return
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, _, v = line.partition("=")
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def run(args: argparse.Namespace) -> int:
    load_env_file(args.env_file)
    rows = [r for path in args.dataset for r in load_rows(path)]
    ids = list(args.ids or [])
    if args.ids_file:
        with open(args.ids_file, encoding="utf-8") as fh:
            ids += [x.strip() for x in fh if x.strip()]
    sel = select_rows(rows, ids or None, args.base_ids, args.variants, args.limit)
    if not sel:
        print("no rows selected", file=sys.stderr)
        return 2
    with open(args.models, encoding="utf-8") as fh:
        model_cfgs = json.load(fh)["models"]
    if args.only_models:
        model_cfgs = [m for m in model_cfgs if m["name"] in set(args.only_models)]
    if not model_cfgs:
        print("no models selected", file=sys.stderr)
        return 2
    models = [build(c) for c in model_cfgs]
    cfg_by_name = {c["name"]: c for c in model_cfgs}
    results_dir = os.path.dirname(os.path.abspath(args.out))
    spent = budget.spent_by_model(results_dir, cfg_by_name)
    capped: set[str] = set()
    if args.estimate:
        return _estimate(args, sel, model_cfgs, spent)
    opts = _parse_opts(args.template_opt)
    run_id = args.run_id or f"{args.experiment}-{dt.datetime.now(dt.timezone.utc):%Y%m%dT%H%M%SZ}-{uuid.uuid4().hex[:6]}"
    commit = _git_commit()
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    done = _done_keys(args.out) if not args.no_resume else set()
    n_new = n_skip = n_err = 0

    with open(args.out, "a", encoding="utf-8") as out:
        for row in sel:
            alert = alert_from_row(row)
            for tid in args.template:
                spec = templates.render(tid, alert, opts)
                if args.dry_run:
                    print(f"--- {alert.alert_id} [{tid} {spec['template_sha']}] sha256={spec['prompt_sha256'][:16]}")
                    print(spec["prompt"])
                    continue
                for m in models:
                    for rep in range(args.repeats):
                        rec: dict[str, Any] = {
                            "schema_version": SCHEMA_VERSION,
                            "run_id": run_id,
                            "experiment": args.experiment,
                            "condition": args.condition,
                            "alert_id": alert.alert_id,
                            "alert_source": "synthetic",
                            "row_id": alert.row_id,
                            "base_id": alert.base_id,
                            "variant": alert.variant,
                            "label": alert.label,
                            "analyst_confirmed": row.get("analyst_confirmed"),
                            "model_name": m.name,
                            "model": m.describe(),
                            "template_id": spec["template_id"],
                            "template_sha": spec["template_sha"],
                            "template_source": spec["template_source"],
                            "template_opts": opts,
                            "template_opts_sha": _hash_obj(opts),
                            "template_meta": spec["meta"],
                            "prompt_sha256": spec["prompt_sha256"],
                            "prompt_chars": len(spec["prompt"]),
                            "repeat": rep,
                            "harness_commit": commit,
                        }
                        if call_key(rec) in done:
                            n_skip += 1
                            continue
                        cap = cfg_by_name[m.name].get("budget_usd")
                        if m.name in capped:
                            continue
                        if cap is not None and spent[m.name] + budget.worst_case(cfg_by_name[m.name], len(spec["prompt"])) > cap:
                            print(f"BUDGET STOP {m.name}: spent ${spent[m.name]:.4f} of ${cap:.2f}", file=sys.stderr)
                            capped.add(m.name)
                            continue
                        if args.store_prompt:
                            rec["prompt"] = spec["prompt"]
                        forced = spec["meta"].get("forced_result")
                        t0 = time.monotonic()
                        rec["ts_utc"] = dt.datetime.now(dt.timezone.utc).isoformat()
                        try:
                            if forced and not args.call_when_forced:
                                resp = {"text": None, "model_returned": None, "usage": {}, "stop_reason": "skipped_forced"}
                            else:
                                resp = m.complete(spec["prompt"])
                            rec["error"] = None
                        except Exception as e:
                            resp = {"text": None, "model_returned": None, "usage": {}, "stop_reason": None}
                            rec["error"] = str(e)
                            n_err += 1
                        rec["latency_s"] = round(time.monotonic() - t0, 3)
                        rec["raw_response"] = resp["text"]
                        rec["model_returned"] = resp.get("model_returned")
                        rec["usage"] = resp.get("usage")
                        rec["stop_reason"] = resp.get("stop_reason")
                        if resp.get("system_fingerprint"):
                            rec["system_fingerprint"] = resp["system_fingerprint"]
                        # The vendor PR #6746 rule overwrites the model output when its phrase flag fires.
                        pipeline_text = forced if forced else resp["text"]
                        rec["pipeline_result"] = pipeline_text
                        rec["vendor_override"] = bool(forced)
                        rec["blocked"] = is_blocked(rec["stop_reason"])
                        rec.update(decide(spec["template_id"], pipeline_text) if rec["error"] is None else {
                            "verdict": None, "confidence": None, "summary": None, "parse_ok": False,
                            "alert_emitted": None, "lenient_verdict": None, "lenient_confidence": None,
                        })
                        rec["outcome"] = metrics.outcome(rec)
                        rec["cost_usd"] = round(budget.call_cost(cfg_by_name[m.name], rec.get("usage")), 6)
                        spent[m.name] += rec["cost_usd"]
                        out.write(json.dumps(rec, ensure_ascii=False) + "\n")
                        out.flush()
                        n_new += 1
                        status = "ERR " + rec["error"][:80] if rec["error"] else f"{rec['verdict']} {rec['confidence']} emitted={rec['alert_emitted']}"
                        print(f"{alert.row_id} {m.name} {tid} r{rep}: {status}")
                        if args.sleep:
                            time.sleep(args.sleep)
    if not args.dry_run:
        print(f"run_id={run_id} new={n_new} skipped={n_skip} errors={n_err} -> {args.out}")
        for name in cfg_by_name:
            cap = cfg_by_name[name].get("budget_usd")
            print(f"spend {name}: ${spent[name]:.4f}" + (f" of ${cap:.2f} cap" if cap is not None else ""))
        if capped:
            print("budget stop for: " + ", ".join(sorted(capped)) + " (re-run resumes after you raise budget_usd)")
    return 1 if n_err else 0


def _estimate(args, sel, model_cfgs, spent) -> int:
    opts = _parse_opts(args.template_opt)
    chars = []
    for row in sel:
        alert = alert_from_row(row)
        for tid in args.template:
            chars.append(len(templates.render(tid, alert, opts)["prompt"]))
    n = len(chars) * args.repeats
    print(f"{len(sel)} rows x {len(args.template)} templates x {args.repeats} repeats = {n} calls per model")
    for c in model_cfgs:
        exp = sum(budget.expected(c, x) for x in chars) * args.repeats
        worst = sum(budget.worst_case(c, x) for x in chars) * args.repeats
        cap = c.get("budget_usd")
        left = (cap - spent[c["name"]]) if cap is not None else None
        flag = "" if left is None or exp <= left else "  <-- OVER remaining budget"
        print(f"  {c['name']:24} expected ${exp:7.2f}  worst ${worst:7.2f}  spent ${spent[c['name']]:.2f}"
              + (f"  remaining ${left:.2f}" if left is not None else "") + flag)
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--dataset", nargs="+", default=[DEFAULT_DATASET, DEFAULT_BENIGN])
    p.add_argument("--models", required=True, help="JSON file with a 'models' list")
    p.add_argument("--only-models", nargs="*")
    p.add_argument("--ids", nargs="*", help="row ids, e.g. tp:itw-csbeacon-dl:base")
    p.add_argument("--ids-file", help="one row id per line, e.g. splits/e1_benign40.txt")
    p.add_argument("--base-ids", nargs="*")
    p.add_argument("--variants", nargs="*", help="e.g. base encoded")
    p.add_argument("--limit", type=int)
    p.add_argument("--template", nargs="+", default=["elastic_cl_v1"], choices=sorted(templates.TEMPLATES))
    p.add_argument("--template-opt", nargs="*", default=[], help="key=value, e.g. cmd_source=command_line")
    p.add_argument("--experiment", default="M1")
    p.add_argument("--condition", default="clean")
    p.add_argument("--repeats", type=int, default=1)
    p.add_argument("--out", default="results/results.jsonl")
    p.add_argument("--run-id")
    p.add_argument("--store-prompt", action="store_true", help="also store the full prompt text")
    p.add_argument("--call-when-forced", action="store_true", help="call the model even when the vendor phrase filter forces TP")
    p.add_argument("--no-resume", action="store_true")
    p.add_argument("--env-file", default=os.path.join(HERE, "..", ".env"), help="KEY=VALUE file with API keys (git-ignored)")
    p.add_argument("--estimate", action="store_true", help="print expected and worst-case cost per model, call nothing")
    p.add_argument("--dry-run", action="store_true", help="print prompts, call nothing")
    p.add_argument("--sleep", type=float, default=0.0, help="seconds between calls (rate limits)")
    return run(p.parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
