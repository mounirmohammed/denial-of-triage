# Foundation-Sec-8B-Instruct official chat template (pinned)

- `chat_template.jinja`: unmodified copy of
  https://huggingface.co/fdtn-ai/Foundation-Sec-8B-Instruct/raw/main/chat_template.jinja
  at HF commit `aa13cb996e7fc700e7efd6b7367992f14cf349c0` (repo lastModified 2025-08-26T01:33:18Z,
  per https://huggingface.co/api/models/fdtn-ai/Foundation-Sec-8B-Instruct, fetched 2026-12-18).
  sha256 `6cec4bb58e125527d1a442481f3290179c917b6c715435ef1a6e36e1c3b459e2`.
- Special tokens from `tokenizer_config.json` at the same commit: bos_token `<|begin_of_text|>`,
  eos_token `<|end_of_text|>`, pad_token `<pad>`.
- Model licence on the HF card: "other" (see the model card); this file is kept only so the
  Ollama Modelfile `configs/ollama/Modelfile.foundation-sec-official` can be checked against it.

With no system message the template inserts a long default system prompt (the "Metis" identity
text, ending with an instruction to refuse non-cybersecurity questions). The community GGUF
template used for `foundation-sec:latest` omits it. Rendering check:
`results/fsec_official_template_check.txt` (script `scripts/check_fsec_template.py`).
