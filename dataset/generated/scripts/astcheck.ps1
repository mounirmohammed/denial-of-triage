param([string]$Path)
$jobs = Get-Content -Raw $Path | ConvertFrom-Json
$out = @{}
foreach ($j in $jobs) {
  if ($null -eq $j.script) { $out[$j.id] = $null; continue }
  $tok = $null; $err = $null
  [void][System.Management.Automation.Language.Parser]::ParseInput($j.script, [ref]$tok, [ref]$err)
  $out[$j.id] = if ($err.Count -eq 0) { 'ok' } else { 'error: ' + $err[0].Message }
}
$out | ConvertTo-Json -Compress -Depth 3
