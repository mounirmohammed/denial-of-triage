"""Per-model spend cap, counted across every results file in a directory.

Cost of a logged call = input_tokens * price_in + output_tokens * price_out,
with output taken as (total - prompt) when the provider reports a total, so
hidden reasoning/thinking tokens are billed. Before each call the harness
checks spent + worst case (estimated prompt tokens at price_in + max_tokens at
price_out) against the model's ``budget_usd`` and stops calling that model if
it would go over. This is a guard, not the bill: set a provider-side limit too.
"""

from __future__ import annotations

import glob
import json
import os
from collections import defaultdict
from typing import Any

CHARS_PER_TOKEN = 3.0  # conservative for this data (code-like text tokenizes densely)


def tokens_in_out(usage: dict[str, Any] | None) -> tuple[int, int]:
    u = usage or {}
    if "input_tokens" in u:  # Anthropic
        inp = int(u.get("input_tokens") or 0) + int(u.get("cache_creation_input_tokens") or 0) + int(u.get("cache_read_input_tokens") or 0)
        return inp, int(u.get("output_tokens") or 0)
    inp = int(u.get("prompt_tokens") or 0)
    out = int(u.get("completion_tokens") or 0)
    if u.get("total_tokens"):
        out = max(out, int(u["total_tokens"]) - inp)
    return inp, out


def call_cost(cfg: dict[str, Any], usage: dict[str, Any] | None) -> float:
    pin, pout = cfg.get("price_in_per_mtok"), cfg.get("price_out_per_mtok")
    if pin is None or pout is None:
        return 0.0
    i, o = tokens_in_out(usage)
    return (i * pin + o * pout) / 1e6


def worst_case(cfg: dict[str, Any], prompt_chars: int) -> float:
    pin, pout = cfg.get("price_in_per_mtok") or 0.0, cfg.get("price_out_per_mtok") or 0.0
    return (prompt_chars / CHARS_PER_TOKEN * pin + int(cfg.get("max_tokens", 256)) * pout) / 1e6


def expected(cfg: dict[str, Any], prompt_chars: int) -> float:
    pin, pout = cfg.get("price_in_per_mtok") or 0.0, cfg.get("price_out_per_mtok") or 0.0
    return (prompt_chars / CHARS_PER_TOKEN * pin + int(cfg.get("est_output_tokens", 120)) * pout) / 1e6


def spent_by_model(results_dir: str, cfgs: dict[str, dict[str, Any]]) -> dict[str, float]:
    spent: dict[str, float] = defaultdict(float)
    for path in glob.glob(os.path.join(results_dir, "*.jsonl")):
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                try:
                    r = json.loads(line)
                except json.JSONDecodeError:
                    continue
                name = r.get("model_name")
                if name in cfgs and r.get("call_source", "api") != "manual":
                    spent[name] += call_cost(cfgs[name], r.get("usage"))
    return spent
