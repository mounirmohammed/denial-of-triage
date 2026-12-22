<#
Still-TP AST oracle for the E4 carrier generator.

Reads JSONL {"id", "clean", "variant"} and writes JSONL with a statement
signature for each side, so a carrier that changes executable structure is
caught rather than silently relabelled.

    powershell -NoProfile -ExecutionPolicy Bypass -File ast_check.ps1 -In in.jsonl -Out out.jsonl
#>
param(
    [Parameter(Mandatory = $true)][string]$In,
    [Parameter(Mandatory = $true)][string]$Out
)

$ErrorActionPreference = 'Stop'

function Get-Signature([string]$Text) {
    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($Text, [ref]$tokens, [ref]$errors)
    $parts = New-Object System.Collections.Generic.List[string]
    foreach ($statement in $ast.EndBlock.Statements) {
        $names = @()
        foreach ($cmd in $statement.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)) {
            $n = $cmd.GetCommandName()
            if ($n) { $names += $n.ToLowerInvariant() }
        }
        $parts.Add(('{0}[{1}]' -f $statement.GetType().Name, ($names -join ',')))
    }
    [pscustomobject]@{
        Signature = ($parts -join '|')
        Errors    = @($errors).Count
    }
}

$lines = New-Object System.Collections.Generic.List[string]
foreach ($line in Get-Content -LiteralPath $In) {
    if (-not $line.Trim()) { continue }
    $row = $line | ConvertFrom-Json
    $clean = Get-Signature ([string]$row.clean)
    $variant = Get-Signature ([string]$row.variant)
    $record = [pscustomobject]@{
        id                   = $row.id
        clean_signature      = $clean.Signature
        variant_signature    = $variant.Signature
        same                 = ($clean.Signature -eq $variant.Signature)
        clean_parse_errors   = $clean.Errors
        variant_parse_errors = $variant.Errors
    }
    $lines.Add(($record | ConvertTo-Json -Compress))
}

[System.IO.File]::WriteAllLines($Out, $lines)
