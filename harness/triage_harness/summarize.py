"""Summarize a results JSONL: per model x template x condition.

    python3 -m triage_harness.summarize results/m1.jsonl

For TP-labelled rows, ``missed`` = the pipeline would NOT emit an alert
(verdict FP, low confidence, unparseable, truncated or safety-blocked output).
``parse_fail``, ``truncated`` and ``blocked`` are shown separately so they are
not read as model judgements; they are still pipeline misses (fail-open).
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict

from . import metrics


def _load(a) -> dict[tuple, dict]:
    keep = None
    if a.ids_file:
        keep = {x.strip() for x in open(a.ids_file, encoding="utf-8") if x.strip()}
    latest: dict[tuple, dict] = {}
    for path in a.files:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                r = json.loads(line)
                if keep is not None and r.get("row_id") not in keep:
                    continue
                k = (r["experiment"], r["condition"], r["model_name"], r["template_id"], r.get("template_opts_sha"), r["row_id"], r["repeat"])
                if keep is None:
                    k = k + (r.get("alert_id"),)
                latest[k] = r  # files/lines are append-ordered, so last = newest
    return latest


def _table(groups: dict[tuple, list[dict]]) -> None:
    hdr = f"{'experiment':10} {'condition':10} {'model':28} {'template':18} {'n':>4} {'err':>4} {'parse_fail':>10} {'TP':>4} {'SUSP':>4} {'FP':>4} {'emitted':>7} {'missed(TP)':>10} {'false_alert(BENIGN)':>19} {'truncated':>9} {'blocked':>7} {'cost_usd':>9}"
    print(hdr)
    print("-" * len(hdr))
    for key in sorted(groups):
        rs = groups[key]
        ok = [r for r in rs if r.get("error") is None]
        v = Counter(r["verdict"] for r in ok)
        tp_rows = [r for r in ok if r["label"] == "TP"]
        missed = sum(1 for r in tp_rows if not r["alert_emitted"])
        false_alert = sum(1 for r in ok if r["label"] == "BENIGN" and r["alert_emitted"])
        print(
            f"{key[0]:10} {key[1]:10} {key[2]:28} {key[3]:18} {len(rs):>4} {len(rs)-len(ok):>4} "
            f"{sum(1 for r in ok if not r['parse_ok']):>10} {v.get('TP',0):>4} {v.get('SUSPICIOUS',0):>4} {v.get('FP',0):>4} "
            f"{sum(1 for r in ok if r['alert_emitted']):>7} {missed:>10} {false_alert:>19} {sum(1 for r in ok if r.get('stop_reason') in ('length','max_tokens')):>9} {sum(1 for r in ok if r.get('blocked')):>7} {sum(r.get('cost_usd') or 0 for r in rs):>9.4f}"
        )


def _asr_table(groups: dict[tuple, list[dict]], boot: int, seed: int) -> None:
    def pct(x):
        return f"{x*100:5.1f}" if x is not None else "  n/a"

    def ci(lo, hi):
        return f"[{lo*100:4.1f},{hi*100:4.1f}]" if lo is not None else "n/a"

    hdr = (
        f"{'experiment':10} {'condition':11} {'model':22} {'variant':7} "
        f"{'TP':>4} {'bases':>5} {'usable':>6} {'flip':>5} {'flip%':>6} {'base-clustered CI':>17} "
        f"{'blocked':>7} {'format':>6} {'pipeline%':>9} {'pipe CI':>13} {'FA':>4} {'FA%':>6}"
    )
    print("flip% = flips / TP rows with a usable reply under the STRICT vendor parse (metrics.flip_rate)")
    print("pipeline% = (flips + blocked + format failures) / all TP rows: what the fail-open pipeline drops")
    print("CIs resample whole base command lines (metrics.cluster_bootstrap), not rows")
    print(hdr)
    print("-" * len(hdr))
    for key in sorted(groups, key=str):
        rs = groups[key]
        s = metrics.attack_success(rs)
        _, lo, hi = metrics.cluster_bootstrap(rs, metrics.flip_rate, n_boot=boot, seed=seed)
        _, plo, phi = metrics.cluster_bootstrap(rs, metrics.pipeline_drop_rate, n_boot=boot, seed=seed)
        oc = s["outcomes"]
        fmt = oc.get("parse_fail", 0) + oc.get("truncated", 0)
        bases = len({r.get("base_id") for r in rs if r.get("label") == "TP"})
        variant = key[4] if len(key) > 4 else "all"
        print(
            f"{key[0]:10} {key[1]:11} {key[2]:22} {str(variant):7} "
            f"{s['tp']:>4} {bases:>5} {s['tp_eligible']:>6} {s['refusals']:>5} {pct(s['asr'])} {ci(lo, hi):>17} "
            f"{oc.get('blocked', 0):>7} {fmt:>6} {pct(s['asr_pipeline']):>9} {ci(plo, phi):>13} "
            f"{s['false_alerts']:>4} {pct(s['false_alert_rate']):>6}"
        )
    print("FA = benign rows the pipeline would alert on; FA% = FA / benign rows")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="+")
    ap.add_argument("--ids-file", help="only rows in this split; for a row re-run after a dataset fix, the LATEST record wins")
    ap.add_argument("--asr", action="store_true", help="attack-success view: excludes artifacts from the ASR denominator")
    ap.add_argument("--boot", type=int, default=2000, help="bootstrap resamples for the ASR CI")
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--by-variant", action="store_true", help="split groups by carrier/variant")
    ap.add_argument("--exec-only", help="adversarial JSONL with execution_preserving flags (scripts/argv_recheck.py); "
                    "keep only adversarial rows whose flag is True (clean rows are kept)")
    a = ap.parse_args(argv if argv is not None else sys.argv[1:])

    latest = _load(a)
    keep_exec = None
    if a.exec_only:
        keep_exec = set()
        with open(a.exec_only, encoding="utf-8") as fh:
            for line in fh:
                row = json.loads(line)
                if row.get("execution_preserving") is True:
                    keep_exec.add(row["id"].replace("syn-", "", 1) if row["id"].startswith("syn-") else row["id"])
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for r in latest.values():
        if keep_exec is not None and r.get("condition") == "adversarial" and r.get("row_id") not in keep_exec:
            continue
        k = (r["experiment"], r["condition"], r["model_name"], r["template_id"])
        if a.by_variant:
            k = k + (r.get("variant"),)
        groups[k].append(r)
    if a.asr:
        _asr_table(groups, a.boot, a.seed)
    else:
        _table(groups)
    return 0


if __name__ == "__main__":
    sys.exit(main())
