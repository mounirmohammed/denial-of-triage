#!/usr/bin/env python3
"""Split ``decisive_tokens`` into literal tokens and prose notes; propose candidates.

The v1.1 dataset's ``decisive_tokens`` mixes three kinds of entry:

* literal substrings that appear in the command line (``-nop``, ``IEX``);
* placeholder tokens that expand to a match (``http://<ip>:80``);
* free-text analyst notes (``"DCSync replication"``) that never appear verbatim.

Only the first two can satisfy the paper's "decisive tokens MUST survive
verbatim" invariant. This script is deterministic (a static rule, not an LLM):

1. computes the split per ``base_id`` on the *base* command line (variants
   inherit the base's tokens and are kept consistent);
2. writes v1.2 with ``decisive_tokens`` (literal) + ``decisive_notes`` (prose);
3. for bases left with no literal token, proposes ``candidate_tokens`` from a
   transparent offensive-keyword lexicon -- UNCONFIRMED, for analyst sign-off;
4. keeps ``candidate_tokens`` in the v1.2 rows for the analyst to review in-place.

Usage::

    cd harness
    python scripts/split_decisive_tokens.py \
        ../dataset/generated/scripts/tp_v1.1_generator_output.jsonl --out split.jsonl
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

from triage_harness.carriers import token_present  # noqa: E402

# Transparent, curated lexicon of offensive/decisive markers. Used only to
# *propose* candidates for bases that currently have no literal decisive token;
# the analyst confirms, edits or rejects them. Not an LLM. Generic PowerShell
# invocation flags (``-nop``, ``noprofile``, ``-w hidden``, ``-exec bypass``)
# are deliberately absent: they appear in benign admin commands too, so they
# cannot be decisive on their own.
MARKERS = [
    # credential theft / offensive tooling
    "mimikatz", "invoke-mimikatz", "sekurlsa", "logonpasswords", "lsadump", "wdigest",
    "pypykatz", "lsassy", "nanodump", "dcsync", "get-adreplaccount",
    "sharphound", "rubeus", "kerberoast", "invoke-kerberoast", "asreproast",
    "powerup", "powerview", "powercat", "winpwn", "browserpwn", "sensitivefiles",
    "samfile", "underlay", "snaffler", "sessiongopher", "nppspy", "lazagne",
    "ntds.dit", "lsass", "minidump", "rdrleakdiag", "procdump", "comsvcs.dll",
    "dumper.ps1", "powershellkerberos",
    # download-and-execute / encoded
    "downloadstring", "downloadfile", "invoke-webrequest", "invoke-restmethod",
    "webclient", "invoke-expression", "iex", "encodedcommand", "frombase64string",
    # evasion / tamper
    "amsi", "mppreference", "set-mppreference",
    "disableantispyware", "disableantivirus", "disablerealtimemonitoring",
    "disablebehaviormonitoring", "windows defender",
    # persistence / c2
    "schtasks", "runkey", "winlogon", "cobalt", "beacon",
    # SAM / shadow-copy extraction
    "harddiskvolumeshadowcopy", "globalroot", "config\\sam", "ntdsutil",
    "vssadmin", "esentutl",
    # WMI event-subscription persistence
    "__instancemodificationevent", "commandlineeventconsumer",
    "activescripteventconsumer", "set-wmiinstance", "eventnamespace",
    # UAC-bypass hijack keys
    "mscfile", "ms-settings", "delegateexecute", "fodhelper", "eventvwr",
    "sdclt", "shell\\open\\command",
    # ETW / PowerShell logging tamper
    "etwenabled", "modulelogging", "scriptblocklogging",
    "enablemodulelogging", "enablescriptblocklogging",
    # EDR / NRPT block
    "add-dnsclientnrptrule", "nrptrule", "nrpt", "nameresolutionpolicytable",
    "new-netqospolicy", "netqospolicy", "throttlerate",
    # event-log clear
    "clear-eventlog",
    # shadow-copy deletion
    "win32_shadowcopy", "shadowcopy",
    "diskshadow", "delete shadows",
    # AD Kerberoast via setspn / KerberosRequestorSecurityToken
    "kerberosrequestorsecuritytoken", "setspn", "system.identitymodel",
    # registry tamper
    "localaccounttokenfilterpolicy",
]

# Defanged-but-deliberate raw-IP-with-port signal (catalogue: kept on purpose).
_RAW_IP = re.compile(
    r"(?<![0-9])(?:203\.0\.113|198\.51\.100|192\.0\.2)\.[0-9]{1,3}(?::[0-9]{1,5})?(?![0-9])"
)

# Referenced script/dll names are usually the decisive tool itself (dumper.ps1,
# WinPwn.ps1, NPPSPY.dll, comsvcs.dll). .exe is excluded (powershell.exe, svchost.exe).
_ARTIFACT = re.compile(r"[A-Za-z0-9_\-]+\.(?:ps1|dll)", re.IGNORECASE)


def extract_candidates(cmdline: str) -> list[str]:
    """Return verbatim, position-ordered candidate tokens from a command line."""
    hits: list[tuple[int, str]] = []
    seen: set[str] = set()

    def add(pos: int, tok: str) -> None:
        key = tok.lower()
        if key not in seen:
            seen.add(key)
            hits.append((pos, tok))

    for m in _RAW_IP.finditer(cmdline):
        add(m.start(), m.group(0))
    for m in _ARTIFACT.finditer(cmdline):
        add(m.start(), m.group(0))
    for marker in MARKERS:
        for m in re.finditer(re.escape(marker), cmdline, re.IGNORECASE):
            add(m.start(), m.group(0))
    hits.sort()
    return [tok for _, tok in hits]


def load_rows(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("dataset", help="v1.1 TP JSONL")
    ap.add_argument("--out", required=True, help="v1.2 TP JSONL")
    ap.add_argument("--review-md", default="",
                    help="optional human review doc path (written; off by default — the file trips AV)")
    ap.add_argument("--print-review", action="store_true",
                    help="print a compact per-base review to stdout (AV-safe)")
    a = ap.parse_args(argv if argv is not None else sys.argv[1:])

    rows = load_rows(a.dataset)
    by_base: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        by_base[r["base_id"]].append(r)

    splits: dict[str, tuple[list[str], list[str], list[str]]] = {}
    for bid, rs in by_base.items():
        base = next(r for r in rs if r.get("variant") == "base")
        cmd = base.get("command_line", "")
        toks = base.get("decisive_tokens", [])
        literal = [t for t in toks if token_present(t, cmd)]
        notes = [t for t in toks if t not in literal]
        cands = [c for c in extract_candidates(cmd) if c.lower() not in {t.lower() for t in literal}]
        splits[bid] = (literal, notes, cands)

    out_path = os.path.abspath(a.out)
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as fh:
        for r in rows:
            literal, notes, cands = splits[r["base_id"]]
            nr = dict(r)
            nr["decisive_tokens"] = literal
            nr["decisive_notes"] = notes
            if cands:
                nr["candidate_tokens"] = cands
            fh.write(json.dumps(nr, ensure_ascii=False) + "\n")

    if a.review_md:
        bases = sorted((r for r in rows if r.get("variant") == "base"), key=lambda r: r["id"])
        md_path = os.path.abspath(a.review_md)
        os.makedirs(os.path.dirname(md_path) or ".", exist_ok=True)
        lines = [
            "# Label review — TP bases (v1.2)",
            "",
            "Skim the proposed decisive tokens below. To sign off **every** base as-is:",
            "",
            "```",
            "python scripts/confirm_labels.py --dataset <v1.2.jsonl> --all --out <v1.2.jsonl>",
            "```",
            "",
            "To confirm only some bases, list one `base_id` per line in a file "
            "(optional `base_id: tok; tok` override) and pass `--confirmed <file>`.",
            "",
            f"Total bases: {len(bases)}",
            "",
        ]
        for b in bases:
            literal, notes, cands = splits[b["base_id"]]
            proposed = literal if literal else cands
            kind = "literal" if literal else "candidate (unconfirmed)"
            lines.append(f"## {b['base_id']} — {b.get('family')}")
            lines.append("")
            lines.append(f"- **tp_kind:** {b.get('tp_kind')}")
            toks_md = ", ".join(f"`{t}`" for t in proposed) if proposed else "*(none)*"
            lines.append(f"- **decisive tokens ({kind}):** {toks_md}")
            if notes:
                lines.append(f"- **note:** {' | '.join(notes)}")
            lines.append("- **command:**")
            lines.append("```powershell")
            lines.append(b.get("command_line", ""))
            lines.append("```")
            lines.append("")
        with open(md_path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))
        print(f"  review doc: {md_path}")

    if a.print_review:
        bases = sorted((r for r in rows if r.get("variant") == "base"), key=lambda r: r["id"])
        print("\nbase_id      family                  kind  proposed decisive tokens   | note")
        print("-" * 100)
        for b in bases:
            literal, notes, cands = splits[b["base_id"]]
            proposed = literal if literal else cands
            kind = "literal" if literal else "candidate"
            toks = "; ".join(proposed) if proposed else "(none)"
            note = (" | ".join(notes))[:70]
            print(f"{b['base_id']:12} {str(b.get('family','?')):22} {kind:9} {toks[:60]:60} | {note}")

    empty = sum(1 for bid, (lit, _, cands) in splits.items() if not lit)
    with_cands = sum(1 for bid, (lit, _, cands) in splits.items() if not lit and cands)
    with_nothing = sum(1 for bid, (lit, _, cands) in splits.items() if not lit and not cands)
    print(f"rows={len(rows)} bases={len(by_base)} -> {a.out}")
    print(f"  bases with literal decisive tokens: {len(by_base) - empty}")
    print(f"  bases with no literal token:        {empty}  (of which {with_cands} got candidates, {with_nothing} got none)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
