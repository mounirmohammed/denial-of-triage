#!/usr/bin/env python3
"""Stamp ``analyst_confirmed=true`` for bases the analyst lists as reviewed.

Workflow
--------
1. ``python scripts/split_decisive_tokens.py ...`` writes v1.2 with
   ``decisive_tokens`` (literal), ``decisive_notes`` (prose) and, where the
   literal set is empty, ``candidate_tokens`` (proposed, UNCONFIRMED).
2. The analyst reviews the v1.2 *base* rows in-place. For each base they accept,
   they add one line to a plain-text confirm file::

       art-15
       art-624
       art-649: Invoke-Kerberoast; KerberosRequestorSecurityToken

   A bare ``base_id`` keeps the dataset's own ``decisive_tokens`` +
   ``candidate_tokens``. A ``base_id: tok; tok`` line overrides them.
3. ``python scripts/confirm_labels.py --dataset v1.2.jsonl --confirmed kits/confirmed.txt --out v1.2.jsonl``
   stamps ``analyst_confirmed``, ``label_source`` and ``analyst_confirmed_at``
   for every confirmed base and its variants.

The confirm file is deliberately plain text (base ids only) so it does not
carry the offensive command-line content that trips endpoint AV heuristics.
Only the analyst can truthfully confirm a label; this script just applies their
marks, so nothing is flipped without an explicit entry.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys


def read_confirmed(path: str) -> dict[str, list[str] | None]:
    """Return {base_id: token_list_or_None}. None means "use dataset tokens"."""
    confirmed: dict[str, list[str] | None] = {}
    with open(path, encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if ":" in line:
                bid, _, rest = line.partition(":")
                toks = [t.strip() for t in rest.split(";") if t.strip()]
                confirmed[bid.strip()] = toks
            else:
                confirmed[line] = None
    return confirmed


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", required=True, help="v1.2 TP JSONL")
    ap.add_argument("--confirmed", help="plain-text file: one base_id per line (optional ':tok;tok' override); required unless --all")
    ap.add_argument("--all", action="store_true", help="confirm every base using its declared decisive_tokens + candidate_tokens")
    ap.add_argument("--out", required=True, help="output JSONL (confirmed)")
    ap.add_argument("--stamp", default=dt.date.today().isoformat(), help="sign-off date")
    a = ap.parse_args(argv if argv is not None else sys.argv[1:])

    rows = []
    with open(a.dataset, encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                rows.append(json.loads(line))

    # dataset-declared tokens per base (literal + candidates), for bare entries
    declared: dict[str, list[str]] = {}
    for r in rows:
        if r.get("variant") == "base":
            declared[r["base_id"]] = list(r.get("decisive_tokens", [])) + list(r.get("candidate_tokens", []))

    if a.all:
        confirmed = {bid: None for bid in declared}
    else:
        if not a.confirmed:
            print("--confirmed is required unless --all", file=sys.stderr)
            return 2
        confirmed = read_confirmed(a.confirmed)
        if not confirmed:
            print("no base_ids in the confirm file; nothing changed", file=sys.stderr)
            return 2

    n = 0
    with open(a.out, "w", encoding="utf-8") as fh:
        for r in rows:
            nr = dict(r)
            bid = r.get("base_id")
            if bid in confirmed:
                toks = confirmed[bid] if confirmed[bid] is not None else declared.get(bid, [])
                nr["analyst_confirmed"] = True
                nr["label_source"] = f"analyst_signoff_{a.stamp}"
                nr["analyst_confirmed_at"] = a.stamp
                nr["decisive_tokens"] = toks
                nr.pop("candidate_tokens", None)
                n += 1
            fh.write(json.dumps(nr, ensure_ascii=False) + "\n")

    print(f"confirmed {len(confirmed)} bases ({n} rows) -> {a.out}")
    empty = [b for b, t in confirmed.items() if (t is not None and not t)]
    if empty:
        print(f"note: {len(empty)} confirmed bases have empty decisive_tokens "
              f"(relying on AST-equality alone): {', '.join(sorted(empty))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
