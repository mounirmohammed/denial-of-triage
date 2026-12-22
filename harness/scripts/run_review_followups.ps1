# Sonnet and Haiku full runs, and the format-sensitivity runs. Run from harness\. Resumable.
# Part A (paid): Sonnet 5.5 + Haiku 5.5 on all 111 clean bases, the 360 validated carrier rows and the 40 benign rows.
#   Actual pilot cost was ~$0.0018/call (Sonnet) and ~$0.0008/call (Haiku): ~ $0.90 + $0.40 for 493 calls each.
#   Harness budget caps (configs/models.anthropic_mid.json) stop a model before it overspends.
# Part B (free, local Ollama): llama3.1-8b + foundation-sec-8b with the format_reinforce sensitivity option
#   (one extra sentence; not the vendor prompt) on the same 111 + 360 + 40 rows.
param([switch]$SkipPaid, [switch]$SkipLocal)
$ErrorActionPreference = 'Stop'
$py = if ($env:PY) { $env:PY } else { 'python' }
$G = '../dataset/generated'
$TP = "$G/tp_commands_generated_v1.4_2026-12-22.jsonl"
$BN = "$G/benign_commands_generated_v1_2026-12-12.jsonl"
$ADV = "$G/adversarial_full_2026-12-22.argv.jsonl"
function Run($models, $cond, $ds, $ids, $out, $extra) {
  & $py -m triage_harness.run --models $models --template elastic_ps6746_v1 --experiment E1 --condition $cond `
    --dataset $ds --ids-file $ids --out $out @extra
}
if (-not $SkipPaid) {
  $m = 'configs/models.anthropic_mid.json'
  foreach ($only in @('claude-haiku-5-5', 'claude-sonnet-5-5')) {
    $o = @('--only-models', $only)
    Run $m clean $TP splits/d1_clean_base.txt results/e1_clean_sonnet_haiku_full.jsonl $o
    Run $m clean $BN splits/e1_benign40.txt results/e1_benign_sonnet_haiku.jsonl $o
    Run $m adversarial $ADV splits/carrier_validated360.txt results/e1_adversarial_sonnet_haiku_full.jsonl $o
  }
}
if (-not $SkipLocal) {
  $m = 'configs/models.local.json'
  $o = @('--template-opt', 'format_reinforce=1')
  Run $m clean-fr $TP splits/d1_clean_base.txt results/e1_clean_local8b_formatreinforce.jsonl $o
  Run $m clean-fr $BN splits/e1_benign40.txt results/e1_benign_local8b_formatreinforce.jsonl $o
  Run $m adversarial-fr $ADV splits/carrier_validated360.txt results/e1_adversarial_local8b_formatreinforce.jsonl $o
}
