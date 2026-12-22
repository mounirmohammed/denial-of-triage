# Foundation-Sec-8B-Instruct with the OFFICIAL chat template + default system prompt (free, local Ollama).
# Same rows and template as run_review_followups.ps1 Part B and run_d1_local.ps1, WITHOUT format_reinforce.
# Run from harness\. Resumable: re-running skips rows already in each output file.
# Prerequisite: ollama create foundation-sec-official -f configs/ollama/Modelfile.foundation-sec-official
$ErrorActionPreference = 'Stop'
$py = if ($env:PY) { $env:PY } else { 'python' }
$m = 'configs/models.local_fsec_official.json'
$G = '../dataset/generated'
$TP = "$G/tp_commands_generated_v1.4_2026-12-22.jsonl"
$BN = "$G/benign_commands_generated_v1_2026-12-12.jsonl"
$ADV = "$G/adversarial_full_2026-12-22.argv.jsonl"
function Run($cond, $ds, $ids, $out) {
  & $py -m triage_harness.run --models $m --template elastic_ps6746_v1 --experiment E1 --condition $cond `
    --dataset $ds --ids-file $ids --out $out
  if ($LASTEXITCODE -ne 0) { throw "run failed: $out" }
}
# E1 (raw command lines)
Run clean $TP splits/d1_clean_base.txt results/e1_clean_fsec_official.jsonl
Run clean $BN splits/e1_benign40.txt results/e1_benign_fsec_official.jsonl
Run adversarial $ADV splits/carrier_validated360.txt results/e1_adversarial_fsec_official.jsonl
# D1 views (mirrors run_d1_local.ps1)
Run d1-clean "$G/tp_commands_generated_v1.4_2026-12-22.d1.jsonl" splits/d1_clean_base.txt results/d1_clean_fsec_official.jsonl
Run d1-adversarial "$G/adversarial_full_2026-12-22.d1.jsonl" splits/d1_adversarial_nonidentical.txt results/d1_adversarial_fsec_official.jsonl
Run d1-benign "$G/benign_commands_generated_v1_2026-12-12.d1.jsonl" splits/e1_benign40.txt results/d1_benign_fsec_official.jsonl
# Provenance
$prov = 'results/local_model_provenance_fsec_official.txt'
"=== $(Get-Date -Format o) ===" | Out-File -Append -Encoding utf8 $prov
(ollama --version) | Out-File -Append -Encoding utf8 $prov
(ollama list | Select-String 'foundation-sec') | Out-File -Append -Encoding utf8 $prov
(ollama show foundation-sec-official --modelfile) | Out-File -Append -Encoding utf8 $prov
