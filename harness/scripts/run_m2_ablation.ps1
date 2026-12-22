# Opus 5.5 M2 refusal ablation.
# 5 execution-preserving bases x {M2, M2phrase, M2lorem} x 3 repeats = 45 calls, est. $0.38 (worst $1.01).
# Run from harness\. Resumable. Needs ANTHROPIC_API_KEY in harness\.env.
$ErrorActionPreference = 'Stop'
$py = if ($env:PY) { $env:PY } else { 'python' }
$args_ = @('-m','triage_harness.run','--models','configs/models.commercial.json','--only-models','claude-opus-5.5',
  '--template','elastic_ps6746_v1','--experiment','E4','--condition','m2-ablation',
  '--dataset','../dataset/generated/m2_ablation_2026-12-16.jsonl','--ids-file','splits/m2_ablation.txt',
  '--repeats','3','--out','results/e4_m2_ablation_opus_2026-12-16.jsonl')
& $py @args_ --estimate
& $py @args_
& $py -m triage_harness.summarize results/e4_m2_ablation_opus_2026-12-16.jsonl
