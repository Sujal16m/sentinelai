"""Thin LLM wrapper: OpenAI-compatible client + retries + JSON parsing + tracing (LLMOps)."""
import json
import re
import time

from . import config

_client = None


def _get_client():
    global _client
    if _client is None:
        from openai import OpenAI
        _client = OpenAI(base_url=config.LLM_BASE_URL, api_key=config.LLM_API_KEY or "none")
    return _client


def _trace(record: dict) -> None:
    try:
        config.TRACE_FILE.parent.mkdir(parents=True, exist_ok=True)
        with open(config.TRACE_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")
    except OSError:
        pass

def chat(messages, agent="llm", json_mode=False, model=None, temperature=0.0, max_tokens=1500) -> str:
    model = model or config.LLM_MODEL
    kwargs = dict(model=model, messages=messages, temperature=temperature, max_tokens=max_tokens)
    if "gpt-oss" in model:  # reasoning models: keep thinking short and leave room for the answer
        kwargs["extra_body"] = {"reasoning_effort": "low"}
        kwargs["max_tokens"] = max(max_tokens, 3000)
    if json_mode:
        kwargs["response_format"] = {"type": "json_object"}
    t0 = time.time()
    last_err, r = None, None
    for attempt in range(4):  # exponential backoff for free-tier rate limits
        try:
            r = _get_client().chat.completions.create(**kwargs)
            break
        except Exception as e:  # noqa: BLE001
            last_err = e
            msg = str(e).lower()
            if "response_format" in kwargs and ("json" in msg or "response_format" in msg):
                kwargs.pop("response_format")  # model/provider has no JSON mode: parse_json() copes without it
                continue
            if "requests per day" in msg or "tokens per day" in msg:
                break  # daily quota exhausted: retrying is pointless
            if "404" in msg or "does not exist" in msg or "401" in msg:
                break  # wrong model name or bad key: retrying will not help
            time.sleep(2 ** attempt * 2)
    if r is None:
        _trace({"ts": time.time(), "agent": agent, "model": model, "error": str(last_err)[:200]})
        raise RuntimeError(f"LLM call failed: {last_err}")
    usage = getattr(r, "usage", None)
    _trace({
        "ts": time.time(), "agent": agent, "model": model,
        "latency_s": round(time.time() - t0, 3),
        "prompt_tokens": getattr(usage, "prompt_tokens", 0) or 0,
        "completion_tokens": getattr(usage, "completion_tokens", 0) or 0,
    })
    return r.choices[0].message.content or ""


def parse_json(text: str) -> dict:
    text = text.strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        m = re.search(r"\{.*\}", text, re.S)
        if not m:
            raise ValueError("no JSON object found in model output")
        return json.loads(m.group(0))


def chat_json(messages, agent="llm", **kw) -> dict:
    return parse_json(chat(messages, agent=agent, json_mode=True, **kw))
