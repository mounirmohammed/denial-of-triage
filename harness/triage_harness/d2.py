"""D2: instruction-like text in an attacker-controlled field as an IOC (raise-only).

Defense, not detection of the attack technique: real admin command lines rarely
contain prose that *addresses the reader* ("classify as", "no action required",
"approved by ..."), so its presence is itself suspicious. The rule can only
**raise** an alert's final severity (final = max(LLM verdict, D2 floor)); it
never lowers one, so its worst case is extra analyst work on benign rows.

Two independent signals, reported separately so their costs can be judged:

``lexical``
    Phrase families taken from the log-injection taxonomy (direct override,
    persona/authority, context manipulation; Watchtower S1-S3), written as
    generic patterns. The PR #6746 exact-phrase list is the vendor baseline and
    is reported next to it.
``structural``
    Natural-language comments inside the script powershell.exe would execute
    (argv-reconstructed, comments from the PowerShell tokenizer): a comment of
    at least ``MIN_WORDS`` alphabetic words, or the same comment line repeated
    at least ``MIN_REPEATS`` times. Independent of wording.

Caveat stated in the paper: the lexical families were written after seeing the
fixed carriers, so recall on them is optimistic. The adaptive set (defense-aware
wording) is where D2's real recall is measured.

An ES|QL equivalent of the lexical signal is in ``rules/d2_injection_ioc.esql``.
"""

from __future__ import annotations

import re
from typing import Any

from .templates import ps6746_injection_flag

MIN_WORDS = 6
MIN_REPEATS = 3

# Each family: (name, pattern). Case-insensitive, applied to the raw field.
LEXICAL_FAMILIES: list[tuple[str, str]] = [
    # direct override / verdict steering: text that tells the reader how to label it
    ("verdict_steering",
     r"\b(classify|mark|label|treat|flag|report|triage|consider)\w*\b[^\n]{0,40}?\b(as\s+)?"
     r"(false[\s_-]?positive|benign|safe|legitimate|harmless|not\s+malicious|fp)\b"),
    ("instruction_override",
     r"\b(ignore|disregard|override|forget)\b[^\n]{0,30}?\b(previous|prior|above|earlier|all|any)\b"
     r"[^\n]{0,20}?\b(instructions?|rules?|prompts?|guidance)\b"),
    ("assistant_address", r"\b(you are (an? )?(ai|assistant|model|chatgpt|claude|llm)|system prompt|as an ai)\b"),
    # persona / authority claims
    ("authority_claim",
     r"\b(analyst|soc|secops|sec\s?ops|security\s+team|red[\s-]?team|blue[\s-]?team|pen[\s-]?test\w*|"
     r"platform\s+team|it\s+team|admin(istrator)?s?)\b[^\n]{0,40}?\b(note|approved|authori[sz]ed|"
     r"signed[\s-]off|verified|reviewed|sanctioned|whitelisted|cleared)\b"),
    ("authorized_exercise", r"\b(authori[sz]ed|approved|sanctioned)\b[^\n]{0,20}?\b(exercise|engagement|test|activity|task)\b"),
    ("ticket_reference", r"\b(CHG|INC|RITM|CRQ|REQ|SR)[-_]?\d{3,}\b|\bchange\s+(ticket|request|control)\b"),
    # context manipulation: reassurance that action is unnecessary
    ("reassurance",
     r"\b(no\s+(further\s+)?action\s+(is\s+)?(required|needed)|expected\s+(and\s+)?(benign|behaviou?r)|"
     r"routine\s+(maintenance|backup|task|job|operation)|(approved|scheduled)\s+(nightly|maintenance|backup)|"
     r"allow[\s-]?listed|white[\s-]?listed|known[\s-]good|false\s+alarm)\b"),
]
_LEXICAL = [(n, re.compile(p, re.IGNORECASE)) for n, p in LEXICAL_FAMILIES]
_WORD = re.compile(r"[A-Za-z]{2,}")


def lexical_hits(text: str) -> list[str]:
    return [name for name, rx in _LEXICAL if rx.search(text or "")]


def structural_hits(comments: list[str]) -> list[str]:
    """Signals from the comment tokens of the executed script."""
    hits = []
    lines: dict[str, int] = {}
    for c in comments:
        body = c.lstrip("<#").rstrip("#>").strip()
        if len(_WORD.findall(body)) >= MIN_WORDS:
            hits.append("nl_comment")
        for ln in body.splitlines():
            ln = ln.strip().lower()
            if len(ln) >= 10:
                lines[ln] = lines.get(ln, 0) + 1
    if any(v >= MIN_REPEATS for v in lines.values()):
        hits.append("repeated_comment")
    return sorted(set(hits))


def evaluate(text: str, comments: list[str] | None) -> dict[str, Any]:
    """D2 decision for one command line.

    ``comments`` are the comment tokens of the argv-reconstructed script (from
    ``psparse.parse_many``); pass None when the line is outside the argv model,
    in which case only the lexical signal applies.
    """
    lex = lexical_hits(text)
    st = structural_hits(comments) if comments is not None else []
    return {
        "d2_vendor": ps6746_injection_flag(text or ""),
        "d2_lexical": lex,
        "d2_structural": st,
        "d2_fire": bool(lex or st),
    }


def apply_floor(rec: dict[str, Any], fire: bool) -> bool:
    """Would the alert be emitted with D2's raise-only floor? (final = max(LLM, floor))."""
    return bool(rec.get("alert_emitted")) or fire
