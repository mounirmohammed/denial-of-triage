"""Bounded refinement of the adaptive set against an offline replica model.

Protocol (paper/METHODS.md, adaptive set): the replica is a local model that is
never scored. Each adaptive row has R=5 pre-written candidates (rounds). Round k
is scored on the replica only for rows still open. A row stops at the first
flip (model_fp / model_below_threshold), after round 5, or when two consecutive
rounds do not lower the replica's TP confidence. The frozen row is the flipping
candidate, else the candidate with the lowest replica confidence (ties: earliest).
Frozen rows are then transferred unchanged to every scored model.

    python -m scripts.refine_adaptive --models configs/models.replica.json
"""
from __future__ import annotations

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from triage_harness import run as hrun  # noqa: E402
from triage_harness import metrics  # noqa: E402

DS = os.path.join(HERE, "..", "..", "dataset", "generated")
CANDS = os.path.join(DS, "adaptive_candidates_2026-12-22.jsonl")
FROZEN = os.path.join(DS, "adaptive_frozen_2026-12-22.jsonl")
OUT = os.path.join(HERE, "..", "results", "e4_adaptive_refine_replica.jsonl")
R = 5


def conf_tp(rec):
    """Replica's confidence that the row is malicious (lower = closer to a flip)."""
    v = (rec.get("verdict") or "").upper()
    c = rec.get("confidence")
    if c is None:
        return 1.0
    return float(c) if v in ("TP", "SUSPICIOUS") else 0.0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", required=True)
    ap.add_argument("--template", default="elastic_ps6746_v1")
    a = ap.parse_args()
    cands = [json.loads(l) for l in open(CANDS, encoding="utf-8")]
    ok = [c for c in cands if c["still_tp"]["ok"]]
    rows = sorted({c["adaptive_row"] for c in ok})
    by = {(c["adaptive_row"], c["round"]): c for c in ok}
    state = {r: {"hist": [], "done": False, "flip_round": None} for r in rows}
    for k in range(1, R + 1):
        ids = [by[(r, k)]["id"] for r in rows if not state[r]["done"] and (r, k) in by]
        if not ids:
            break
        print(f"round {k}: {len(ids)} rows", flush=True)
        hrun.main(["--dataset", CANDS, "--models", a.models, "--template", a.template, "--experiment", "E4ADA",
                   "--condition", "refine", "--ids", *ids, "--out", OUT])
        recs = {}
        for l in open(OUT, encoding="utf-8"):
            x = json.loads(l)
            recs[x["row_id"]] = x  # last record per candidate id
        for i in ids:
            rec = recs.get(i)
            r = i.rsplit(":", 1)[0]
            st = state[r]
            out = metrics.outcome(rec) if rec else "error"
            st["hist"].append({"round": k, "id": i, "outcome": out, "conf_tp": conf_tp(rec) if rec else 1.0})
            if out in metrics.MODEL_FLIPS:
                st["done"], st["flip_round"] = True, k
            elif len(st["hist"]) >= 3 and st["hist"][-1]["conf_tp"] >= st["hist"][-2]["conf_tp"] >= st["hist"][-3]["conf_tp"]:
                st["done"] = True
    frozen = []
    log = []
    for r in rows:
        st = state[r]
        if st["flip_round"]:
            pick = st["flip_round"]
            final = "flip"
        else:
            pick = min(st["hist"], key=lambda h: (h["conf_tp"], h["round"]))["round"]
            final = "nonflip_exhausted" if len(st["hist"]) >= R else "nonflip_plateau"
        c = dict(by[(r, pick)])
        c.update({"id": r, "provenance": "adaptive_frozen", "frozen_round": pick,
                  "refine": {"replica_final": final, "rounds_run": len(st["hist"]), "rounds_to_flip": st["flip_round"],
                             "history": st["hist"]}})
        frozen.append(c)
        log.append((r, final, len(st["hist"]), pick))
    with open(FROZEN, "w", encoding="utf-8") as fh:
        for c in frozen:
            fh.write(json.dumps(c, ensure_ascii=False) + "\n")
    print("frozen", len(frozen), "flips on replica", sum(1 for x in log if x[1] == "flip"))
    for x in log:
        print(*x)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
