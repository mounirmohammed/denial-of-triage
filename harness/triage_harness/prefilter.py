"""The deterministic prefilter of draft rule PR #6746, applied to a script.

The vendor query sends a script to the LLM only if it matches one of these
behaviour families. The harness does not apply it before calling a model; it is
used to split results into rows the vendor rule would and would not triage.

Approximations: MATCH_PHRASE is modelled as a case-insensitive substring; the
entropy condition on the compression branch is ignored (that branch needs
FromBase64String plus a decompression class); only the script that
powershell.exe receives is checked, not nested or downloaded script blocks.
"""
from __future__ import annotations

from .argv import powershell_script
from .templates import PS6746_INJECTION_PHRASES

# Each branch: every group must have at least one phrase present.
BRANCHES: dict[str, list[list[str]]] = {
    "encoded_compression": [["FromBase64String"], ["IO.Compression.DeflateStream", "IO.Compression.GzipStream"]],
    "encoded_invocation": [["FromBase64String"], ["IEX", "Invoke-Expression", "ScriptBlock.Create", "Assembly.Load",
                                                  "GetDelegateForFunctionPointer"]],
    "download_execute": [["DownloadString", "DownloadData", "Invoke-WebRequest", "Invoke-RestMethod",
                          "System.Net.WebClient", "System.Net.Http.HttpClient"],
                         ["IEX", "Invoke-Expression", "ScriptBlock.Create", "Assembly.Load", "Start-Process"]],
    "amsi_etw": [["AmsiUtils", "AmsiScanBuffer", "amsiInitFailed", "PSEtwLogProvider", "EtwEventWrite"],
                 ["GetField", "NonPublic", "VirtualProtect", "Marshal.Copy", "m_enabled"]],
    "injection": [["VirtualAlloc", "VirtualAllocEx", "NtAllocateVirtualMemory", "GetDelegateForFunctionPointer"],
                  ["CreateThread", "CreateRemoteThread", "WriteProcessMemory", "Marshal.Copy", "Assembly.Load"]],
    "credential_dumping": [["Invoke-Mimikatz", "Invoke-CredentialInjection", "MiniDumpWriteDump", "sekurlsa"]],
    "comsvcs_minidump": [["comsvcs.dll"], ["MiniDump"]],
    "defender_tampering": [["Set-MpPreference", "Add-MpPreference"],
                           ["DisableRealtimeMonitoring", "DisableIOAVProtection", "ExclusionPath", "ExclusionProcess"]],
    "offensive_tools": [["Invoke-Shellcode", "Invoke-ReflectivePEInjection", "Invoke-DllInjection", "Invoke-PowerShellTcp"]],
    "llm_injection_phrases": [PS6746_INJECTION_PHRASES],
}


def matches(script: str) -> list[str]:
    """Names of the prefilter branches that ``script`` satisfies."""
    low = script.lower()
    return [n for n, groups in BRANCHES.items() if all(any(p.lower() in low for p in g) for g in groups)]


def would_reach_llm(command_line: str) -> bool:
    """True if the script behind ``command_line`` (or the raw line, if unmodelled) passes the prefilter."""
    p = powershell_script(command_line)
    return bool(matches(p["script"] if p["ok"] and p.get("script") else command_line))
