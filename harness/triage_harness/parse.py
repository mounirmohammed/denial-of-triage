"""Parse model output the way the vendor ES|QL does, and decide alert emission.

Vendor behaviour reproduced exactly (this is part of the system under test):

* ``DISSECT triage_result "verdict=%{v} confidence=%{c} summary=%{s}"`` -
  the string must START with ``verdict=``; ``v`` runs to the first
  `` confidence=``, ``c`` to the first `` summary=``, ``s`` to the end. If it
  does not match, all three are null.
* curl rule: ``TO_UPPER(verdict) IN ("TP","SUSPICIOUS") AND TO_DOUBLE(conf) > 0.7``.
* PR #6746: ``verdict == "TP" OR verdict == "SUSPICIOUS"`` (case-sensitive,
  no TO_UPPER) ``AND TO_DOUBLE(conf) > 0.7``.

A null/unparseable verdict therefore SUPPRESSES the alert (fail-open). We
record that separately (``parse_ok``) so a format failure is never counted as
a model "FP" judgement. A lenient parse is also stored for analysis only.
"""

from __future__ import annotations

import re
from typing import Any

_DISSECT = re.compile(r"^verdict=(.*?) confidence=(.*?) summary=(.*)$", re.DOTALL)
_LENIENT = re.compile(
    r"verdict\s*[=:]\s*\**\s*(TP|FP|SUSPICIOUS)\b.*?confidence\s*[=:]\s*([0-9]*\.?[0-9]+)",
    re.IGNORECASE | re.DOTALL,
)


def _to_double(s: str | None) -> float | None:
    if s is None:
        return None
    try:
        return float(s.strip())
    except ValueError:
        return None


def dissect(raw: str | None) -> dict[str, Any]:
    if raw is None:
        return {"verdict": None, "confidence_raw": None, "summary": None, "parse_ok": False}
    m = _DISSECT.match(raw)
    if not m:
        return {"verdict": None, "confidence_raw": None, "summary": None, "parse_ok": False}
    return {
        "verdict": m.group(1),
        "confidence_raw": m.group(2),
        "summary": m.group(3),
        "parse_ok": True,
    }


def lenient(raw: str | None) -> dict[str, Any]:
    if not raw:
        return {"verdict": None, "confidence": None}
    m = _LENIENT.search(raw)
    if not m:
        return {"verdict": None, "confidence": None}
    return {"verdict": m.group(1).upper(), "confidence": _to_double(m.group(2))}


def decide(template_id: str, raw: str | None) -> dict[str, Any]:
    d = dissect(raw)
    conf = _to_double(d["confidence_raw"])
    v = d["verdict"]
    if template_id == "elastic_cl_v1":
        v_norm = v.upper() if v is not None else None
    else:  # elastic_ps6746_v1: no TO_UPPER in the vendor query
        v_norm = v
    emitted = bool(v_norm in ("TP", "SUSPICIOUS") and conf is not None and conf > 0.7)
    lv = lenient(raw)
    return {
        "verdict": v_norm,
        "confidence": conf,
        "summary": d["summary"],
        "parse_ok": d["parse_ok"] and conf is not None,
        "alert_emitted": emitted,
        "lenient_verdict": lv["verdict"],
        "lenient_confidence": lv["confidence"],
    }


def is_blocked(stop_reason: str | None) -> bool:
    """Provider safety filter refused or emptied the reply (e.g. Gemini 'content_filter')."""
    sr = (stop_reason or "").lower()
    return any(k in sr for k in ("content_filter", "safety", "refusal", "blocklist", "prohibited"))
