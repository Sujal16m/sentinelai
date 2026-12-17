"""FastAPI wrapper so a web frontend (e.g. Lovable) can call SentinelAI.
Run locally:  uvicorn api:app --reload --port 8000     (docs at http://localhost:8000/docs)"""
import json
import time

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from sentinel import config
from sentinel.graph import run_pipeline

app = FastAPI(title="SentinelAI API")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

_hits: dict = {}


def _limit(request: Request, per_min: int = 8):
    """Tiny in-memory rate limiter so strangers cannot burn your free LLM quota."""
    fwd = request.headers.get("x-forwarded-for", "")
    ip = fwd.split(",")[0].strip() or (request.client.host if request.client else "?")
    now = time.time()
    recent = [t for t in _hits.get(ip, []) if now - t < 60]
    if len(recent) >= per_min:
        raise HTTPException(429, "Too many requests. Try again in a minute.")
    _hits[ip] = recent + [now]


class AnalyzeIn(BaseModel):
    text: str = Field(min_length=1, max_length=5000)
    guards: bool = True


@app.get("/health")
def health():
    return {"ok": True, "model": config.LLM_MODEL}


@app.post("/analyze")
def analyze(body: AnalyzeIn, request: Request):
    _limit(request)
    try:
        out = run_pipeline(body.text, guards=body.guards, use_intel=bool(config.URLHAUS_AUTH_KEY))
    except Exception as e:  # noqa: BLE001
        raise HTTPException(502, f"Analysis failed: {str(e)[:200]}")
    if out.get("refused"):
        return {"refused": True, "message": out["report"]}
    v = out["verdict"]
    return {
        "refused": False, "verdict": v["verdict"], "confidence": v["confidence"], "summary": v["summary"],
        "findings": v["findings"], "mitre": v["mitre_techniques"], "risk_score": out.get("risk_score", 0),
        "injection": out.get("injection", []), "overrides": out.get("overrides", []),
        "evidence": out["evidence"], "iocs": out["iocs"], "report": out.get("report", ""),
        "attempts": out.get("attempts", 1), "kb_warning": out.get("kb_warning"),
    }


@app.get("/stats")
def stats():
    """LLMOps numbers from runs/traces.jsonl (resets when a free host restarts)."""
    rows = []
    if config.TRACE_FILE.exists():
        rows = [json.loads(l) for l in config.TRACE_FILE.read_text().splitlines() if l.strip()]
    ok = [r for r in rows if "latency_s" in r]
    lat = sorted(r["latency_s"] for r in ok)
    by_agent: dict = {}
    for r in ok:
        a = by_agent.setdefault(r["agent"], {"calls": 0, "tokens": 0})
        a["calls"] += 1
        a["tokens"] += r.get("prompt_tokens", 0) + r.get("completion_tokens", 0)
    return {"calls": len(rows), "errors": len(rows) - len(ok),
            "p50_s": lat[len(lat) // 2] if lat else 0,
            "p95_s": lat[min(len(lat) - 1, int(0.95 * len(lat)))] if lat else 0,
            "tokens": sum(a["tokens"] for a in by_agent.values()), "by_agent": by_agent}


@app.get("/results")
def results():
    """Eval results written by the evals/ scripts (commit results/*.json so the host has them)."""
    out = {}
    for name in ("verdict_eval", "redteam", "faithfulness"):
        p = config.RESULTS_DIR / f"{name}.json"
        if p.exists():
            out[name] = json.loads(p.read_text())
    return out