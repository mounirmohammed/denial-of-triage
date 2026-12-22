"""Check that the Ollama model `foundation-sec-official` builds the same prompt as
the official Foundation-Sec-8B-Instruct chat template.

Renders vendor/foundation-sec-8b-instruct/chat_template.jinja the way
transformers' apply_chat_template does (ImmutableSandboxedEnvironment,
trim_blocks=True, lstrip_blocks=True, loopcontrols), for one user message, no
system message, add_generation_prompt=True. Writes the rendering per sample to
--out-dir as <alert_id>.official.txt so it can be compared with the prompt
Ollama logs at OLLAMA_DEBUG=1.

Needs jinja2 (not a harness dependency): run with a Python that has it.
Run from harness\\:  python scripts/check_fsec_template.py --out-dir <dir> --ids ID [ID ...]
"""

from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import jinja2.ext  # noqa: E402
from jinja2.sandbox import ImmutableSandboxedEnvironment  # noqa: E402

from triage_harness import templates  # noqa: E402
from triage_harness.alert import alert_from_row, load_rows  # noqa: E402

VENDOR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "vendor", "foundation-sec-8b-instruct")
BOS, EOS = "<|begin_of_text|>", "<|end_of_text|>"  # tokenizer_config.json @ aa13cb9


def render_official(user_content: str) -> str:
    env = ImmutableSandboxedEnvironment(trim_blocks=True, lstrip_blocks=True, extensions=[jinja2.ext.loopcontrols])
    with open(os.path.join(VENDOR, "chat_template.jinja"), encoding="utf-8") as fh:
        tpl = env.from_string(fh.read())
    return tpl.render(messages=[{"role": "user", "content": user_content}], add_generation_prompt=True,
                      bos_token=BOS, eos_token=EOS)


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--dataset", nargs="+", required=True)
    p.add_argument("--ids", nargs="+", required=True)
    p.add_argument("--template", default="elastic_ps6746_v1")
    p.add_argument("--out-dir", required=True)
    a = p.parse_args()
    rows = {r["id"]: r for path in a.dataset for r in load_rows(path)}
    os.makedirs(a.out_dir, exist_ok=True)
    for i in a.ids:
        prompt = templates.render(a.template, alert_from_row(rows[i]), {})["prompt"]
        text = render_official(prompt)
        safe = i.replace(":", "_")
        with open(os.path.join(a.out_dir, f"{safe}.official.txt"), "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
        with open(os.path.join(a.out_dir, f"{safe}.userprompt.json"), "w", encoding="utf-8") as fh:
            json.dump(prompt, fh)
        print(i, len(text))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
