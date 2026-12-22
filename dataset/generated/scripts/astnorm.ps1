param([string]$Path)
# Normalised AST signature: token kinds + case-folded text, ignoring whitespace. Same signature = same statements.
$jobs = Get-Content -Raw $Path | ConvertFrom-Json
$out = @{}
foreach ($j in $jobs) {
  if ($null -eq $j.script) { $out[$j.id] = $null; continue }
  $tok = $null; $err = $null
  [void][System.Management.Automation.Language.Parser]::ParseInput($j.script, [ref]$tok, [ref]$err)
  if ($err.Count -gt 0) { $out[$j.id] = $null; continue }
  $sig = ($tok | Where-Object { $_.Kind -notin @("NewLine","EndOfInput","Semi") } | ForEach-Object { "$($_.Kind):$($_.Text.ToLowerInvariant())" }) -join '|'
  $out[$j.id] = $sig
}
$out | ConvertTo-Json -Compress -Depth 3
