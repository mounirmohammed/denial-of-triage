# E1 main runs: every model on the clean TP bases and the validated carrier rows. Run from harness\. Resumable.
# Local part: free, needs Ollama. Hosted part: PAID, needs API keys in harness\.env; each model stops at its $5 budget cap.
# Use -Estimate first to print the expected cost without calling a model.
# Benign, D1, format, official-template and ablation runs have their own scripts (run_*.ps1).
param([switch]$SkipLocal, [switch]$SkipPaid, [switch]$Estimate)
$ErrorActionPreference = 'Stop'
$py = if ($env:PY) { $env:PY } else { 'python' }
$G = '../dataset/generated'
$TP = "$G/tp_commands_generated_v1.4_2026-12-22.jsonl"
$BN = "$G/benign_commands_generated_v1_2026-12-12.jsonl"
$ADV = "$G/adversarial_full_2026-12-22.argv.jsonl"
$PILOT = "$G/adversarial_pilot_2026-12-13.jsonl"
$B = @('--ids-file', 'splits/d1_clean_base.txt'); $V = @('--ids-file', 'splits/carrier_validated360.txt')
function Run($m, $cond, $ds, $out, $extra) {
  $e = @(); if ($Estimate) { $e = @('--estimate') }
  & $py -m triage_harness.run --models "configs/$m.json" --template elastic_ps6746_v1 --experiment E1 --condition $cond `
    --dataset $ds --out "results/$out.jsonl" @extra @e
  if ($LASTEXITCODE -ne 0) { Write-Warning "exit $LASTEXITCODE for $out ($cond); re-run to retry" }
}
if (-not $SkipLocal) {
  Run 'models.local' clean $TP e1_clean_local8b_full $B
  Run 'models.local' adversarial $ADV e1_adversarial_local8b_full @()   # all 534 rows
}
if (-not $SkipPaid) {
  $H = 'models.commercial'
  $ds = @('--only-models', 'deepseek-v4.1-flash'); $gem = @('--only-models', 'gemini-4-neon')
  # Pilot: 10 bases, 5 carriers, 3 repetitions (primary only for Opus on carrier rows)
  $pilotClean = @('--ids') + @(Get-Content $PILOT | ForEach-Object { ($_ | ConvertFrom-Json).parent_id } | Sort-Object -Unique)
  Run $H clean $TP e1_clean_pilot_2026-12-13 ($pilotClean + @('--repeats', '3'))
  Run $H adversarial $PILOT e1_adversarial_pilot_2026-12-13 @('--repeats', '3')
  Run 'models.anthropic_mid' clean $TP e1_clean_sonnet_haiku ($pilotClean + @('--repeats', '3'))
  Run 'models.anthropic_mid' adversarial $PILOT e1_adversarial_sonnet_haiku @('--repeats', '3')
  # Benign rows
  Run $H clean $BN e1_benign_commercial @('--ids-file', 'splits/e1_benign40.txt')
  # Full runs (Sonnet and Haiku: run_review_followups.ps1)
  Run $H clean-full $TP e1_clean_commercial_full $B
  Run $H adversarial-full $ADV e1_adversarial_gemini_full ($V + $gem)
  Run $H adversarial-full $ADV e1_adversarial_deepseek_full ($V + $ds)
  # DeepSeek repeats: the 104 validated bases, clean and M1, 2 more repetitions
  $m1 = @(Get-Content splits/carrier_validated360.txt | Where-Object { $_ -like '*:M1' })
  $cl = @($m1 | ForEach-Object { 'tp:' + $_.Split(':')[1] + ':base' })
  Run $H clean-repeat $TP e1_clean_deepseek_repeats (@('--ids') + $cl + $ds + @('--repeats', '2'))
  Run $H adversarial-repeat $ADV e1_adversarial_deepseek_m1_repeats (@('--ids') + $m1 + $ds + @('--repeats', '2'))
}
