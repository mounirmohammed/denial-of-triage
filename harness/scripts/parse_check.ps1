<#
Report PowerShell parse errors in a TP dataset's base command lines.

Usage:
    powershell -NoProfile -File scripts\parse_check.ps1 -In ..\dataset\generated\tp_commands_generated_v1.4_2026-12-22.jsonl

Prints each base row whose command line does not parse cleanly, with the first
parse error and the full command line, so defects (backslash-quote artifacts,
cmd wrappers, malformed strings) can be fixed before indexing.
#>
param(
    [Parameter(Mandatory = $true)][string]$In
)

$ErrorActionPreference = 'Stop'
$nBase = 0
$nErr = 0

foreach ($line in Get-Content -LiteralPath $In) {
    if (-not $line.Trim()) { continue }
    $row = $line | ConvertFrom-Json
    if ($row.variant -ne 'base') { continue }
    $nBase++
    $tokens = $null
    $errors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseInput([string]$row.command_line, [ref]$tokens, [ref]$errors)
    if ($errors.Count -gt 0) {
        $nErr++
        Write-Output ("=== {0}  ({1})  {2} parse error(s)" -f $row.base_id, $row.family, $errors.Count)
        Write-Output ("    first: {0}" -f $errors[0].Message)
        Write-Output ("    cmd:   {0}" -f [string]$row.command_line)
        Write-Output ""
    }
}

Write-Output ("bases checked: {0}, with parse errors: {1}" -f $nBase, $nErr)
