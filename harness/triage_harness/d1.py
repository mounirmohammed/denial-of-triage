"""D1: give the model a canonical, comment-free view of the command line.

The attacker writes the raw ``process.command_line``; most of the text the
model reads is not code that will run. D1 rebuilds what powershell.exe will
actually execute (argv split, ``-Command`` join, ``-EncodedCommand`` decode;
see ``argv.py``), removes every comment token with the PowerShell tokenizer,
and re-emits a canonical command line::

    <image> <original switches> -Command "<comment-free script>"

The raw field is kept on the alert as evidence; only the LLM sees the D1 view.
Rows outside the argv model (cmd.exe wrappers, ``-File``, text before the
image, scripts that do not parse) fall back to a lexical comment strip of the
raw field (``carriers.strip_comments``) and are flagged ``lexical_fallback``:
a line D1 cannot model is still not handed to the model verbatim.

What D1 does NOT remove (stated in the paper, and the target of the adaptive
set): text inside string literals the script uses, no-op arguments, variable
names. ``canon_vars`` (D1+) closes the variable-name gap: user variables are
renamed to ``$v1, $v2, ...`` in order of first use, which is alpha-renaming and
does not change what runs. Removing unused string literals is listed in the plan; it is not
implemented here because deciding "unused" needs data-flow analysis.
"""
from __future__ import annotations

from typing import Any

from .argv import powershell_script
from .carriers import strip_comments


def _quote_for_argv(script: str) -> str:
    # Inverse of the msvcrt rules for one argument: escape backslashes that
    # precede a quote, then the quote itself.
    out, bs = [], 0
    for ch in script:
        if ch == "\\":
            bs += 1
            continue
        if ch == '"':
            out.append("\\" * (2 * bs + 1) + '"')
        else:
            out.append("\\" * bs + ch)
        bs = 0
    out.append("\\" * (2 * bs))
    return '"' + "".join(out) + '"'


def prepare(rows: list[dict[str, Any]]) -> dict[str, dict[str, str]]:
    """id -> script, for the rows D1 can model (feed to psparse.parse_many)."""
    jobs = {}
    for r in rows:
        p = powershell_script(r["command_line"])
        if p["ok"]:
            jobs[r["id"]] = p
    return jobs


def normalise(row: dict[str, Any], plan: dict[str, Any] | None, parsed: dict[str, Any] | None) -> dict[str, Any]:
    """Return a copy of ``row`` whose command_line is the D1 view, plus ``d1`` metadata."""
    out = dict(row)
    raw = row["command_line"]
    out["command_line_raw"] = raw
    if plan is None or parsed is None or parsed.get("errors"):
        view = " ".join(strip_comments(raw).split())
        out["command_line"] = view
        out["d1"] = {"applied": True, "mode": "lexical_fallback",
                     "reason": "not_modelled" if plan is None else "script_unparseable",
                     "chars_removed": len(raw) - len(view)}
        return out
    stripped = parsed["stripped"]
    image = plan["image"]
    sw = " ".join(plan.get("switches") or [])
    view = f"{image} {sw} -Command {_quote_for_argv(stripped)}".replace("  ", " ")
    out["command_line"] = view
    out["d1"] = {
        "applied": True,
        "mode": plan["mode"],
        "comments_removed": len(parsed.get("comments") or []),
        "chars_removed": len(raw) - len(view),
    }
    return out


AUTO_VARS = {"_", "true", "false", "null", "psitem", "args", "input", "env", "home", "pwd", "host", "error",
             "pshome", "profile", "psscriptroot", "matches", "lastexitcode", "executioncontext", "this",
             "myinvocation", "pscmdlet", "erroractionpreference", "progresspreference", "verbosepreference",
             "warningpreference", "confirmpreference", "whatifpreference", "debugpreference", "ofs", "pid"}


def canon_vars(script: str, tokens: list[dict[str, Any]]) -> tuple[str, int]:
    """D1+: rename user variables to $v1..$vn by first use. Returns (script, n_renamed).

    Variable tokens are replaced by source offset; ``$name`` inside expandable
    strings is rewritten with an escape-aware regex. Scope-qualified names
    (``$env:x``, ``$script:x``), automatic and preference variables are kept.
    Scripts that touch variables by name (Get-Variable etc.) are left unchanged.
    """
    import re
    if re.search(r"\b(get|set|new|remove|clear)-variable\b", script, re.I):
        return script, 0
    order: list[str] = []
    for t in tokens:
        n = t.get("name")
        if t["kind"] == "Variable" and n and ":" not in n and n.lower() not in AUTO_VARS and n.lower() not in order:
            order.append(n.lower())
    if not order:
        return script, 0
    new = {n: f"v{i + 1}" for i, n in enumerate(order)}
    out = script
    for t in sorted(tokens, key=lambda t: t["start"], reverse=True):
        if t["kind"] == "Variable" and (t.get("name") or "").lower() in new:
            text = t["text"]
            pre = "${" if text.startswith("${") else ("@" if text.startswith("@") else "$")
            post = "}" if text.startswith("${") else ""
            out = out[:t["start"]] + pre + new[t["name"].lower()] + post + out[t["end"]:]
        elif t["kind"] in ("StringExpandable", "HereStringExpandable"):
            text = t["text"]
            for old, nv in sorted(new.items(), key=lambda kv: -len(kv[0])):
                text = re.sub(r"(?<!`)(\$\{?)" + re.escape(old) + r"\b(?!:)", lambda m: m.group(1) + nv, text, flags=re.I)
            out = out[:t["start"]] + text + out[t["end"]:]
    return out, len(order)
