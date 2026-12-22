"""Run the PowerShell parser oracle (scripts/ps_parse.ps1) on many scripts at once."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
PS_PARSE = os.path.normpath(os.path.join(HERE, "..", "scripts", "ps_parse.ps1"))


def find_powershell() -> str | None:
    for exe in ("pwsh", "powershell"):
        p = shutil.which(exe)
        if p:
            return p
    return None


def parse_many(scripts: dict[str, str]) -> dict[str, dict[str, Any]] | None:
    """id -> {"errors": int, "code": str, "comments": [str]}; None without PowerShell."""
    exe = find_powershell()
    if exe is None:
        return None
    with tempfile.TemporaryDirectory(dir=os.path.dirname(HERE)) as td:
        src, dst = os.path.join(td, "in.json"), os.path.join(td, "out.json")
        with open(src, "w", encoding="utf-8") as fh:
            json.dump([{"id": k, "script": v} for k, v in scripts.items()], fh)
        subprocess.run([exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", PS_PARSE, "-In", src, "-Out", dst],
                       check=True, capture_output=True)
        with open(dst, encoding="utf-8-sig") as fh:
            out = json.load(fh)
    for v in out.values():
        if v.get("comments") is None:
            v["comments"] = []
        elif isinstance(v["comments"], str):
            v["comments"] = [v["comments"]]
    return out


PS_TOKENS = os.path.normpath(os.path.join(HERE, "..", "scripts", "ps_tokens.ps1"))


def tokens_many(scripts: dict[str, str]) -> dict[str, dict[str, Any]] | None:
    """id -> {"errors": int, "tokens": [{kind, text, start, end, flags, name}]}; None without PowerShell."""
    exe = find_powershell()
    if exe is None:
        return None
    with tempfile.TemporaryDirectory(dir=os.path.dirname(HERE)) as td:
        src, dst = os.path.join(td, "in.json"), os.path.join(td, "out.json")
        with open(src, "w", encoding="utf-8") as fh:
            json.dump([{"id": k, "script": v} for k, v in scripts.items()], fh)
        subprocess.run([exe, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", PS_TOKENS, "-In", src, "-Out", dst],
                       check=True, capture_output=True)
        with open(dst, encoding="utf-8-sig") as fh:
            out = json.load(fh)
    for v in out.values():
        t = v.get("tokens")
        v["tokens"] = [] if t is None else (t if isinstance(t, list) else [t])
    return out
