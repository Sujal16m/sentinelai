"""Eval 1: verdict accuracy.  Positive = 'malicious' or 'suspicious'.
Compares the deterministic baseline with the full agent pipeline on the SAME sample.
Threat-intel lookup is disabled here on purpose: the labels come from URLhaus, so querying it would leak the answers.

  python -m evals.run_verdict_eval --csv data/eval_urls.csv --n 60
  python -m evals.run_verdict_eval --no-llm            # baseline only, free and instant"""
import argparse
import json
import time

from sentinel import config, tools
from evals.common import MD_HEADER, load_urls, md_row, metrics


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", default="data/eval_urls.csv")
    ap.add_argument("--n", type=int, default=60, help="sample size for the LLM pipeline (keep small on free tiers)")
    ap.add_argument("--sleep", type=float, default=2.5, help="seconds between calls (free-tier rate limits)")
    ap.add_argument("--no-llm", action="store_true")
    a = ap.parse_args()

    all_rows = load_urls(a.csv)
    base = metrics([r["label"] for r in all_rows], [int(tools.url_risk(r["url"])[0] >= 3) for r in all_rows])
    lines = [MD_HEADER, md_row("Heuristics only (full set)", base)]
    result = {"model": config.LLM_MODEL, "baseline_full": base}

    if not a.no_llm:
        from sentinel.graph import run_pipeline
        rows = load_urls(a.csv, n=a.n)
        y, pb, pp, errors, preds = [], [], [], 0, []
        for i, r in enumerate(rows, 1):
            try:
                out = run_pipeline(r["url"], guards=True, use_intel=False, skip_report=True)
                verdict = out["verdict"]["verdict"]
            except Exception as e:  # noqa: BLE001
                errors += 1
                print("error:", e)
                continue
            y.append(r["label"])
            pb.append(int(tools.url_risk(r["url"])[0] >= 3))
            pp.append(int(verdict in ("malicious", "suspicious")))
            preds.append({"url": r["url"], "label": r["label"], "verdict": verdict})
            print(f"[{i}/{len(rows)}] {verdict:10s} label={r['label']} {tools.defang(r['url'])[:70]}")
            time.sleep(a.sleep)
        mb, mp = metrics(y, pb), metrics(y, pp)
        lines += [md_row("Heuristics only (same sample)", mb), md_row(f"Full pipeline ({config.LLM_MODEL})", mp)]
        result.update({"baseline_sample": mb, "pipeline": mp, "errors": errors, "predictions": preds})

    table = "\n".join(lines)
    print("\n" + table)
    config.RESULTS_DIR.mkdir(exist_ok=True)
    (config.RESULTS_DIR / "verdict_eval.json").write_text(json.dumps(result, indent=2))
    (config.RESULTS_DIR / "verdict_eval.md").write_text(table)


if __name__ == "__main__":
    main()
