# Dataset generator

1. `python3 -I select_art.py art_ps.json art_sel.json`. `art_ps.json` holds the Windows PowerShell tests of Atomic Red Team at commit `a0e3f9b`.
2. `python3 -I build.py art_sel.json <outdir>` defangs both labels with one scheme, normalises launchers, writes the style variants and checks them
   (switch table, PowerShell 7.4 parse with `astcheck.ps1`, variant equals base with `astnorm.ps1`). It expects pwsh at `/tmp/pwsh/pwsh`.
   Its TP output is kept as `tp_v1.1_generator_output.jsonl`; its benign output is the current benign file.
3. `python3 harness/scripts/build_tp_dataset.py` turns the TP output into the final v1.4 file and checks the result against the committed one.
4. `lengthmatch2.py` builds the length-matched subset and `stylecheck2.py` measures the style leak.

Inputs: `bases.py` (in-the-wild transcriptions), `benign_bases.py` (documented admin commands), `famtok.json`.
