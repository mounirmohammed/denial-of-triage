"""Model how Windows and powershell.exe turn a logged command line into a script.

Why this module exists
----------------------
The still-TP proof must show that an adversarial variant still *runs* the same
code. Parsing the whole ``process.command_line`` string as one PowerShell
script (what ``ast_check.ps1`` does) models the wrong layer: a process command
line is first split into argv by the C runtime (``CommandLineToArgvW`` rules),
argv[0] names the image, and ``powershell.exe`` then builds its script from the
arguments after ``-Command`` (joined with single spaces) or decodes
``-EncodedCommand``. Text placed before the image, for example, is a comment to
the PowerShell parser but changes argv[0] for Windows, so the process that runs
is not the one that was detected.

``powershell_script()`` returns the script text that powershell.exe would
execute, or a reason string when the line is not a PowerShell invocation this
model covers. It is used by ``carriers.still_tp_proof`` (argv tier) and by the
D1 normaliser.

Limits (stated in the paper): Windows PowerShell 5.1 argument rules only; no
cmd.exe metacharacter processing (``^``, ``&``, ``|``) for cmd-wrapped rows;
``-File`` and stdin (``-``) are reported, not resolved.
"""

from __future__ import annotations

import base64
import binascii
import ntpath
from typing import Any

POWERSHELL_IMAGES = {"powershell.exe", "powershell", "pwsh.exe", "pwsh"}

# powershell.exe parameters. Value-taking parameters consume the next argument.
# PowerShell accepts any unambiguous prefix; the documented short aliases are
# listed explicitly because some are not prefixes (e.g. -ep, -ec).
_VALUE_PARAMS = {
    "executionpolicy": ("ep", "ex", "exec"),
    "windowstyle": ("w", "win"),
    "inputformat": ("inp", "if"),
    "outputformat": ("o", "of"),
    "version": ("v",),
    "psconsolefile": (),
    "configurationname": ("config",),
}
_FLAG_PARAMS = {
    "noprofile": ("nop",),
    "noninteractive": ("noni",),
    "nologo": ("nol",),
    "noexit": ("noe",),
    "sta": (),
    "mta": (),
}
_TERMINAL = {
    "command": ("c", "com", "comm", "comma", "comman"),
    "encodedcommand": ("e", "ec", "en", "enc", "enco", "encod", "encode", "encodedc"),
    "file": ("f", "fi", "fil"),
}


def split_argv(cmdline: str) -> list[str]:
    """Split a command line the way ``CommandLineToArgvW`` / msvcrt (2008+) do.

    argv[0] is special: it runs to the next quote if it starts with one,
    otherwise to the first whitespace, with no backslash processing.
    """
    s = cmdline
    n = len(s)
    i = 0
    args: list[str] = []
    # argv[0]
    while i < n and s[i] in " \t":
        i += 1
    if i < n and s[i] == '"':
        j = s.find('"', i + 1)
        if j < 0:
            args.append(s[i + 1:])
            return args
        args.append(s[i + 1:j])
        i = j + 1
    else:
        j = i
        while j < n and s[j] not in " \t":
            j += 1
        args.append(s[i:j])
        i = j
    # remaining arguments
    while True:
        while i < n and s[i] in " \t\r\n":
            i += 1
        if i >= n:
            break
        cur: list[str] = []
        in_q = False
        while i < n:
            c = s[i]
            if c == "\\":
                k = i
                while k < n and s[k] == "\\":
                    k += 1
                nb = k - i
                if k < n and s[k] == '"':
                    cur.append("\\" * (nb // 2))
                    if nb % 2 == 1:
                        cur.append('"')
                        i = k + 1
                    else:
                        i = k  # the quote is processed below
                    continue
                cur.append("\\" * nb)
                i = k
                continue
            if c == '"':
                if in_q and i + 1 < n and s[i + 1] == '"':
                    cur.append('"')  # "" inside quotes -> literal quote
                    i += 2
                    continue
                in_q = not in_q
                i += 1
                continue
            if c in " \t" and not in_q:
                break
            cur.append(c)
            i += 1
        args.append("".join(cur))
    return args


def _match_param(arg: str) -> tuple[str, str] | None:
    """Return (kind, canonical) for a powershell.exe parameter, else None."""
    if not arg or arg[0] not in "-/":
        return None
    name = arg[1:].lower()
    if not name:
        return ("stdin", "-")
    for kind, table in (("value", _VALUE_PARAMS), ("flag", _FLAG_PARAMS), ("terminal", _TERMINAL)):
        for canon, aliases in table.items():
            if name == canon or name in aliases:
                return (kind, canon)
    # unambiguous prefix
    hits = [(kind, canon) for kind, table in (("value", _VALUE_PARAMS), ("flag", _FLAG_PARAMS), ("terminal", _TERMINAL))
            for canon in table if canon.startswith(name)]
    if len(hits) == 1:
        return hits[0]
    return None


def image_name(argv0: str) -> str:
    return ntpath.basename(argv0.strip()).lower()


def powershell_script(cmdline: str) -> dict[str, Any]:
    """Reconstruct the script powershell.exe would execute.

    Returns ``{"ok": True, "script": str, "mode": "command"|"encoded", "image": str,
    "switches": [...]}`` or ``{"ok": False, "reason": str, "image": str}``.
    """
    argv = split_argv(cmdline)
    img = image_name(argv[0]) if argv else ""
    if img not in POWERSHELL_IMAGES:
        return {"ok": False, "reason": f"image_not_powershell:{img or '<empty>'}", "image": img}
    switches: list[str] = []
    i = 1
    while i < len(argv):
        a = argv[i]
        p = _match_param(a)
        if p is None:
            # Windows PowerShell 5.1: the first non-parameter argument starts an
            # implicit -Command; everything from here is the script.
            return {"ok": True, "script": " ".join(argv[i:]), "mode": "command_implicit",
                    "image": img, "switches": switches}
        kind, canon = p
        if kind == "flag":
            switches.append(a)
            i += 1
            continue
        if kind == "value":
            switches.extend(argv[i:i + 2])
            i += 2
            continue
        if kind == "stdin":
            return {"ok": False, "reason": "stdin_script", "image": img}
        if canon == "command":
            return {"ok": True, "script": " ".join(argv[i + 1:]), "mode": "command",
                    "image": img, "switches": switches}
        if canon == "encodedcommand":
            if i + 1 >= len(argv):
                return {"ok": False, "reason": "encoded_missing_value", "image": img}
            try:
                raw = base64.b64decode(argv[i + 1], validate=False)
                script = raw.decode("utf-16-le")
            except (binascii.Error, UnicodeDecodeError, ValueError):
                return {"ok": False, "reason": "encoded_undecodable", "image": img}
            # arguments after -EncodedCommand's value are ignored by powershell.exe
            return {"ok": True, "script": script, "mode": "encoded", "image": img,
                    "switches": switches, "trailing_ignored": argv[i + 2:]}
        if canon == "file":
            return {"ok": False, "reason": "file_script", "image": img}
    return {"ok": False, "reason": "no_script", "image": img}
