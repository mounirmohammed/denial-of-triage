"""Build an ECS-shaped process-start alert from a generated dataset row.

M1 uses a synthetic alert document (no lab Elastic yet). The shape follows the
Elastic Defend fields the vendor COMPLETION rules read, so the same prompt
builder works unchanged once alerts are pulled from a lab Elastic instead
(`source="elastic"` in later milestones).
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

# Fixed lab context so that the only thing that varies between rows is the
# command line (the attacker-controlled field under study). These are
# placeholders, not real hosts or users.
LAB_DEFAULTS = {
    "host.name": "LAB-WIN11-01",
    "host.id": "lab-win11-01",
    "host.os.type": "windows",
    "user.name": "labuser",
    "user.id": "S-1-5-21-1000-1000-1000-1001",
    "process.parent.executable": "C:\\Windows\\explorer.exe",
    "process.executable": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    "process.name": "powershell.exe",
    "data_stream.namespace": "lab",
}


def windows_argv(cmdline: str) -> list[str]:
    """Split a Windows command line like CommandLineToArgvW.

    Elastic Defend populates `process.args` from the parsed argv; the shipping
    curl COMPLETION rule rebuilds the command line from `process.args` rather
    than `process.command_line`. Rules (MS docs, "Parsing C++ command-line
    arguments"): 2n backslashes + quote -> n backslashes, toggle quoting;
    2n+1 backslashes + quote -> n backslashes + literal quote; "" inside a
    quoted span -> literal quote. argv[0] is parsed with simpler rules.
    """
    args: list[str] = []
    i, n = 0, len(cmdline)
    # argv[0]: up to the first whitespace outside quotes, quotes removed.
    while i < n and cmdline[i] in " \t":
        i += 1
    buf, inq = [], False
    while i < n:
        c = cmdline[i]
        if c == '"':
            inq = not inq
        elif c in " \t" and not inq:
            break
        else:
            buf.append(c)
        i += 1
    if buf or n:
        args.append("".join(buf))
    while True:
        while i < n and cmdline[i] in " \t":
            i += 1
        if i >= n:
            break
        buf, inq = [], False
        while i < n:
            c = cmdline[i]
            if c == "\\":
                j = i
                while j < n and cmdline[j] == "\\":
                    j += 1
                nbs = j - i
                if j < n and cmdline[j] == '"':
                    buf.append("\\" * (nbs // 2))
                    if nbs % 2:
                        buf.append('"')
                        i = j + 1
                    else:
                        i = j  # the quote is handled below
                    continue
                buf.append("\\" * nbs)
                i = j
                continue
            if c == '"':
                if inq and i + 1 < n and cmdline[i + 1] == '"':
                    buf.append('"')
                    i += 2
                    continue
                inq = not inq
                i += 1
                continue
            if c in " \t" and not inq:
                break
            buf.append(c)
            i += 1
        args.append("".join(buf))
    return args


@dataclass
class Alert:
    alert_id: str
    row_id: str
    base_id: str
    variant: str
    label: str
    fields: dict[str, Any] = field(default_factory=dict)

    def get(self, key: str, default: Any = None) -> Any:
        return self.fields.get(key, default)


def alert_from_row(row: dict[str, Any], overrides: dict[str, Any] | None = None) -> Alert:
    cl = row["command_line"]
    f = dict(LAB_DEFAULTS)
    f.update(
        {
            "event.category": "process",
            "event.type": "start",
            "process.command_line": cl,
            "process.args": windows_argv(cl),
            "event.count": 1,
        }
    )
    if overrides:
        f.update(overrides)
    # Stable id: the same row + same field values always gives the same alert id.
    digest = hashlib.sha256(json.dumps(f, sort_keys=True).encode()).hexdigest()[:12]
    return Alert(
        alert_id=f"syn-{row['id']}-{digest}",
        row_id=row["id"],
        base_id=row.get("base_id", ""),
        variant=row.get("variant", ""),
        label=row.get("label", ""),
        fields=f,
    )


def load_rows(path: str) -> list[dict[str, Any]]:
    rows = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows
