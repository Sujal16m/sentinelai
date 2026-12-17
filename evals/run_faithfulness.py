"""Eval 3: report faithfulness (hallucination check) with an LLM judge.
For each generated report the judge extracts factual claims and marks each as supported / unsupported by the collected evidence.
faithfulness = supported claims / all claims.  Set JUDGE_MODEL to a different model than LLM_MODEL if you can.
(You can swap this for Ragas/DeepEval's faithfulness metric later; this version has zero extra dependencies.)

  python -m evals.run_faithfulness --n 30"""
import argparse
import json
import time

from sentinel import agents, config, llm, tools
from evals.common import load_urls

JUDGE = ("You are a strict fact-checker. Given EVIDENCE and a REPORT, extract every factual claim in the report "
         "(ignore the 'Recommended actions' and 'Evidence appendix' sections) and decide if the evidence supports it. "
         'Respond with JSON only: {"claims": [{"claim": "...", "supported": true}]}')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", default="data/eval_urls.csv")
    ap.add_argument("--n", type=int, default=30)
    ap.add_argument("--sleep", type=float, default=3.0)
    a = ap.parse_args()
    from sentinel.graph import run_pipeline

    scores, detail = [], []
    for i, r in enumerate(load_urls(a.csv, n=a.n), 1):
        try:
            out = run_pipeline(r["url"], use_intel=False)
            j = llm.chat_json([{"role": "system", "content": JUDGE},
                               {"role": "user", "content": f"EVIDENCE:\n{agents.format_evidence(out['evidence'])}\n\nREPORT:\n{out['report_body']}"}],
                              agent="judge", model=config.JUDGE_MODEL)
            claims = [c for c in j.get("claims", []) if isinstance(c, dict)]
        except Exception as e:  # noqa: BLE001
            print("error:", e)
            continue
        if not claims:
            continue
        s = sum(bool(c.get("supported")) for c in claims) / len(claims)
        scores.append(s)
        detail.append({"url": tools.defang(r["url"]), "faithfulness": round(s, 3), "unsupported": [c["claim"] for c in claims if not c.get("supported")]})
        print(f"[{i}] faithfulness={s:.2f}")
        time.sleep(a.sleep)

    res = {"model": config.LLM_MODEL, "judge": config.JUDGE_MODEL, "n_reports": len(scores),
           "mean_faithfulness": round(sum(scores) / len(scores), 3) if scores else None,
           "fully_supported_reports": round(sum(s == 1 for s in scores) / len(scores), 3) if scores else None, "detail": detail}
    print(json.dumps({k: v for k, v in res.items() if k != "detail"}, indent=2))
    config.RESULTS_DIR.mkdir(exist_ok=True)
    (config.RESULTS_DIR / "faithfulness.json").write_text(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
