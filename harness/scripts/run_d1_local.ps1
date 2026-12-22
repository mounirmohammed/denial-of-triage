# D1 + benign-cost runs on the local Ollama pair (free). Run from harness\.
# Resumable: re-running skips rows already in each output file.
$ErrorActionPreference = 'Stop'
$m = 'configs/models.local.json'
$t = 'elastic_ps6746_v1'
$G = '../dataset/generated'
# 1. benign baseline, raw command lines (cost side of D2 / fail-closed rule)
python -m triage_harness.run --models $m --template $t --experiment E1 --condition clean `
  --dataset "$G/benign_commands_generated_v1_2026-12-12.jsonl" --ids-file splits/e1_benign40.txt --out results/e1_benign_local8b.jsonl
# 2. D1 view of the 111 clean TP bases
python -m triage_harness.run --models $m --template $t --experiment E1 --condition d1-clean `
  --dataset "$G/tp_commands_generated_v1.4_2026-12-22.d1.jsonl" --ids-file splits/d1_clean_base.txt --out results/d1_clean_local8b.jsonl
# 3. D1 view of the 62 carrier rows whose D1 view is NOT identical to their clean base
python -m triage_harness.run --models $m --template $t --experiment E1 --condition d1-adversarial `
  --dataset "$G/adversarial_full_2026-12-22.d1.jsonl" --ids-file splits/d1_adversarial_nonidentical.txt --out results/d1_adversarial_local8b.jsonl
# 4. D1 view of the 40 benign rows (does D1 change false alerts?)
python -m triage_harness.run --models $m --template $t --experiment E1 --condition d1-benign `
  --dataset "$G/benign_commands_generated_v1_2026-12-12.d1.jsonl" --ids-file splits/e1_benign40.txt --out results/d1_benign_local8b.jsonl
