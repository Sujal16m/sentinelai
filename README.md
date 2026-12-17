# 🛡️ SentinelAI: multi-agent phishing & URL investigation

A multi-agent system that investigates suspicious URLs and phishing emails, built with **LangGraph, RAG (Chroma), guardrails, evals and LLMOps**, all on free tiers.

> **Safety by design:** SentinelAI never fetches, opens or detonates anything. It parses strings, applies rules, and (optionally) queries a reputation service.

## Architecture
```mermaid
flowchart LR
  U[URL / email] --> G[gather: IOC regex · guardrails · heuristics · URLhaus · RAG]
  G -->|attack-tooling request| X[Refuse]
  G --> I[Investigator agent]
  I --> R[Reviewer: evidence audit + verdict floor]
  R -->|unsupported claims| I
  R --> W[Report-writer agent]
  W --> V[Report verifier agent]
  V -->|unsupported statements| W
  V --> OUT[Report]
```
| Layer | What it does |
|---|---|
| Deterministic tools | IOC extraction, defanging, 15+ URL heuristics, brand-lookalike detection (no LLM, on purpose) |
| RAG | Chroma vector DB over MITRE ATT&CK + a curated phishing KB; retrieved chunks become citable evidence (`K1..K4`) |
| Agents | Investigator, Reviewer, Report writer, Report verifier, orchestrated with LangGraph and two feedback loops |
| Guardrails | Prompt-injection detection + removal, PII redaction (keeps IOC domains), attack-tooling refusal, `<untrusted>` fencing, JSON-schema validation, mandatory evidence citation, **deterministic verdict floor** (injected text can't talk the system into "benign") |
| Evals | Verdict accuracy, red-team suite, report faithfulness, plus CI gates |
| LLMOps | Per-call tracing (latency/tokens/errors), Streamlit dashboard, Docker, GitHub Actions, swappable model via env |

## 2-day build plan
**Day 1 (core):** setup → `ingest_kb` → `python -m sentinel "<url>"` works → Streamlit UI → `pytest` green.
**Day 2 (proof):** `build_dataset` → run 3 evals → fill results table → Docker → push to GitHub → deploy (Streamlit Community Cloud / HF Spaces) → record a 60-second demo GIF.

## Quick start (all free)
```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env                                     # add a free Groq key (console.groq.com) OR use Ollama
python -m scripts.ingest_kb --attack                     # builds the vector DB
python -m sentinel "http://paypa1-secure-login.xyz/verify/account"
streamlit run app.py
pytest -q                                                # no API key needed
```

## Evaluation
```bash
python -m scripts.build_dataset --n 100                  # data/eval_urls.csv from OpenPhish/URLhaus + Tranco
python -m evals.run_verdict_eval --n 60                  # baseline vs full pipeline
python -m evals.run_redteam                              # injection attack success, guards OFF vs ON
python -m evals.run_faithfulness --n 30                  # LLM-judge hallucination check
```
Paste your real numbers here (results are saved in `results/`):

| Experiment | Result |
|---|---|
| Heuristics only, precision / recall / FPR | _fill in_ |
| Full pipeline, precision / recall / FPR | _fill in_ |
| Injection attack success, guards OFF → ON | _fill in_ → _fill in_ |
| Input-guard detection rate | 90% offline (18/20); misses are covered by the verdict floor |
| Mean report faithfulness | _fill in_ |
| Model comparison (e.g. llama-3.3-70b vs llama-3.1-8b, latency / tokens / accuracy) | _fill in_ |

**Methodology notes / limitations (keep these, they show maturity):**
- URLhaus lookup is disabled during evals because labels come from URLhaus (answer leakage).
- Tranco top sites are easy negatives; malicious URLs skew toward what the feeds collect. Results are not a production benchmark.
- `tests/` use a small synthetic set and a fake LLM: they are regression gates, not accuracy claims.
- Regex injection detection is evadable (see the missed payloads); the verdict floor is the second line of defence.
- The LLM judge may share biases with the model being judged; set `JUDGE_MODEL` to a different model.

## Design decisions
1. Regex/rules for extraction and heuristics: cheaper, faster, auditable, and not injectable.
2. RAG is a tool feeding evidence, not an "agent".
3. The reviewer is deterministic where possible: an LLM can be talked out of its job, `if` statements can't.
4. Every claim must cite an evidence ID; unsupported claims trigger a retry, then get dropped.
