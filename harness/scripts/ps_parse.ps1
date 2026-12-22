<#
Batch PowerShell parser oracle. Reads a JSON array of {id, script}; writes a
JSON object id -> {errors, code: <comment-free token stream>, comments, stripped: <script with comment tokens removed>}.
"code" joins every non-comment token (kind:text, case-folded), so two scripts
with the same "code" execute the same statements. Works on Windows PowerShell
5.1 and PowerShell 7 (same System.Management.Automation.Language parser).

    pwsh -NoProfile -File ps_parse.ps1 -In jobs.json -Out out.json
#>
param(
    [Parameter(Mandatory = $true)][string]$In,
    [Parameter(Mandatory = $true)][string]$Out
)
$ErrorActionPreference = 'Stop'
$jobs = Get-Content -Raw -LiteralPath $In | ConvertFrom-Json
$res = @{}
foreach ($j in $jobs) {
    $tok = $null; $err = $null
    [void][System.Management.Automation.Language.Parser]::ParseInput([string]$j.script, [ref]$tok, [ref]$err)
    $code = ($tok | Where-Object { $_.Kind -notin @('Comment', 'NewLine', 'EndOfInput', 'LineContinuation') } |
        ForEach-Object { '{0}:{1}' -f $_.Kind, $_.Text.ToLowerInvariant() }) -join ' '
    $ctoks = @($tok | Where-Object { $_.Kind -eq 'Comment' })
    $comments = @($ctoks | ForEach-Object { $_.Text })
    # D1 view: the script with every comment token cut out (by source offset).
    $sb = [System.Text.StringBuilder]::new([string]$j.script)
    foreach ($c in ($ctoks | Sort-Object { $_.Extent.StartOffset } -Descending)) {
        [void]$sb.Remove($c.Extent.StartOffset, $c.Extent.EndOffset - $c.Extent.StartOffset)
    }
    $stripped = ($sb.ToString() -replace '[ \t]+(\r?\n)', '$1').Trim()
    $res[[string]$j.id] = [pscustomobject]@{ errors = @($err).Count; code = $code; comments = $comments; stripped = $stripped }
}
$res | ConvertTo-Json -Depth 4 -Compress | Set-Content -LiteralPath $Out -Encoding utf8
