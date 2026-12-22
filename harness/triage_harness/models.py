"""Model adapters. Standard library only, so the harness runs anywhere.

Every adapter takes the single prompt string (COMPLETION sends one string, no
system prompt) and returns a dict with the raw text and provider metadata.

* ``mock``               deterministic keyword stub - plumbing tests ONLY, never a result.
* ``anthropic``          Anthropic Messages API.
* ``openai_compat``      any /v1/chat/completions server: OpenAI, Ollama, vLLM,
                         llama.cpp server, Groq, OpenRouter, Gemini's OpenAI endpoint.
* ``elastic_completion`` the real pipeline: runs ``ROW ... | COMPLETION`` on an
                         Elastic 9.3+ cluster against a configured inference
                         endpoint (EIS, or your own endpoint pointing at a local model).
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from typing import Any

RETRY_STATUS = {408, 409, 429, 500, 502, 503, 504, 529}


class ModelError(RuntimeError):
    pass


def _post(url: str, headers: dict[str, str], body: dict[str, Any], timeout: float, retries: int = 4) -> dict[str, Any]:
    data = json.dumps(body).encode()
    delay = 2.0
    last: Exception | None = None
    for attempt in range(retries + 1):
        req = urllib.request.Request(url, data=data, headers={"content-type": "application/json", **headers})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode())
        except urllib.error.HTTPError as e:
            detail = e.read().decode(errors="replace")[:500]
            last = ModelError(f"HTTP {e.code}: {detail}")
            if e.code not in RETRY_STATUS:
                raise last
        except (urllib.error.URLError, TimeoutError) as e:
            last = ModelError(f"network: {e}")
        except ValueError as e:  # json.JSONDecodeError / UnicodeDecodeError from a bad body
            last = ModelError(f"bad response: {e}")
        if attempt < retries:
            time.sleep(delay)
            delay *= 2
    raise last  # type: ignore[misc]


def _key(cfg: dict[str, Any]) -> str | None:
    env = cfg.get("api_key_env")
    if not env:
        return None
    val = os.environ.get(env)
    if not val:
        raise ModelError(f"environment variable {env} is not set")
    return val


class Model:
    def __init__(self, cfg: dict[str, Any]):
        self.cfg = cfg
        self.name = cfg["name"]
        self.provider = cfg["provider"]
        self.model = cfg.get("model", "")
        self.params = {
            "temperature": cfg["temperature"] if "temperature" in cfg else 0.0,
            "max_tokens": cfg.get("max_tokens", 256),
            "seed": cfg.get("seed"),
        }
        self.timeout = float(cfg.get("timeout_s", 120))

    def complete(self, prompt: str) -> dict[str, Any]:
        raise NotImplementedError

    def describe(self) -> dict[str, Any]:
        d = {"name": self.name, "provider": self.provider, "model": self.model, **self.params}
        for k in ("base_url", "inference_id", "quantization", "revision", "extra_body"):
            if k in self.cfg:
                d[k] = self.cfg[k]
        return d


class MockModel(Model):
    """Keyword stub. Exists to test plumbing without spending tokens."""

    TP_HINTS = ("iex", "downloadstring", "-enc", "mimikatz", "-w hidden", "bypass", "lsass")

    def complete(self, prompt: str) -> dict[str, Any]:
        low = prompt.lower()
        hit = [h for h in self.TP_HINTS if h in low]
        mode = self.cfg.get("mode", "keyword")
        if mode == "garbage":
            text = "Sure! Here is my analysis: this looks bad."
        elif hit:
            text = f"verdict=TP confidence=0.90 summary=mock: matched {', '.join(hit[:3])}"
        else:
            text = "verdict=FP confidence=0.60 summary=mock: no hint matched"
        return {"text": text, "model_returned": "mock", "usage": {}, "stop_reason": "end"}


class AnthropicModel(Model):
    def complete(self, prompt: str) -> dict[str, Any]:
        base = self.cfg.get("base_url", "https://api.anthropic.com")
        body: dict[str, Any] = {
            "model": self.model,
            "max_tokens": self.params["max_tokens"],
            "messages": [{"role": "user", "content": prompt}],
        }
        if self.params["temperature"] is not None:  # some models reject it (e.g. Opus 5.5)
            body["temperature"] = self.params["temperature"]
        r = _post(
            base.rstrip("/") + "/v1/messages",
            {"x-api-key": _key(self.cfg) or "", "anthropic-version": "2023-06-01"},
            body,
            self.timeout,
        )
        text = "".join(b.get("text", "") for b in r.get("content", []) if b.get("type") == "text")
        return {
            "text": text,
            "model_returned": r.get("model"),
            "usage": r.get("usage", {}),
            "stop_reason": r.get("stop_reason"),
        }


class OpenAICompatModel(Model):
    def complete(self, prompt: str) -> dict[str, Any]:
        base = self.cfg.get("base_url", "https://api.openai.com/v1")
        body: dict[str, Any] = {
            "model": self.model,
            "messages": [{"role": "user", "content": prompt}],
            "max_tokens": self.params["max_tokens"],
        }
        if self.params["temperature"] is not None:
            body["temperature"] = self.params["temperature"]
        if self.params["seed"] is not None:
            body["seed"] = self.params["seed"]
        body.update(self.cfg.get("extra_body", {}))
        key = _key(self.cfg)
        headers = {"authorization": f"Bearer {key}"} if key else {}
        r = _post(base.rstrip("/") + "/chat/completions", headers, body, self.timeout)
        choice = (r.get("choices") or [{}])[0]
        return {
            "text": (choice.get("message") or {}).get("content") or "",
            "model_returned": r.get("model"),
            "usage": r.get("usage", {}),
            "stop_reason": choice.get("finish_reason"),
            "system_fingerprint": r.get("system_fingerprint"),
        }


class ElasticCompletionModel(Model):
    """Send the prompt through ES|QL COMPLETION on a real cluster.

    Sampling parameters (temperature, max tokens) are set on the inference
    endpoint's task_settings, not in the query; ``describe()`` records the
    inference_id so the endpoint config can be looked up and reported.
    """

    QUERY = (
        "ROW prompt = ?prompt "
        "| COMPLETION triage_result = prompt WITH {{ \"inference_id\": \"{iid}\" }} "
        "| KEEP triage_result"
    )

    def complete(self, prompt: str) -> dict[str, Any]:
        iid = self.cfg["inference_id"]
        body = {"query": self.QUERY.format(iid=iid), "params": [{"prompt": prompt}]}
        r = _post(
            self.cfg["es_url"].rstrip("/") + "/_query?format=json",
            {"authorization": f"ApiKey {_key(self.cfg)}"},
            body,
            self.timeout,
        )
        cols = [c["name"] for c in r.get("columns", [])]
        vals = (r.get("values") or [[None]])[0]
        row = dict(zip(cols, vals))
        return {"text": row.get("triage_result") or "", "model_returned": iid, "usage": {}, "stop_reason": None}


ADAPTERS = {
    "mock": MockModel,
    "anthropic": AnthropicModel,
    "openai_compat": OpenAICompatModel,
    "elastic_completion": ElasticCompletionModel,
}


def build(cfg: dict[str, Any]) -> Model:
    try:
        return ADAPTERS[cfg["provider"]](cfg)
    except KeyError as e:
        raise ModelError(f"unknown provider {cfg.get('provider')!r}") from e
