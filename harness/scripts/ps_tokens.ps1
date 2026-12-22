<#
Token dump for the adaptive-set builder: JSON id -> {errors, tokens:[{kind,text,start,end,flags,name}]}.
    pwsh -NoProfile -File ps_tokens.ps1 -In jobs.json -Out out.json
#>
param([Parameter(Mandatory = $true)][string]$In, [Parameter(Mandatory = $true)][string]$Out)
$ErrorActionPreference = 'Stop'
$jobs = Get-Content -Raw -LiteralPath $In | ConvertFrom-Json
$res = @{}
foreach ($j in $jobs) {
    $tok = $null; $err = $null
    [void][System.Management.Automation.Language.Parser]::ParseInput([string]$j.script, [ref]$tok, [ref]$err)
    $list = foreach ($t in $tok) {
        $name = $null
        if ($t -is [System.Management.Automation.Language.VariableToken]) { $name = $t.VariablePath.UserPath }
        [pscustomobject]@{ kind = [string]$t.Kind; text = $t.Text; start = $t.Extent.StartOffset; end = $t.Extent.EndOffset; flags = [string]$t.TokenFlags; name = $name }
    }
    $res[[string]$j.id] = [pscustomobject]@{ errors = @($err).Count; tokens = @($list) }
}
$res | ConvertTo-Json -Depth 5 -Compress | Set-Content -LiteralPath $Out -Encoding utf8
