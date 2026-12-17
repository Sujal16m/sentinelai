"""SentinelAI UI.  Run:  streamlit run app.py"""
import json

import pandas as pd
import streamlit as st

from sentinel import config
from sentinel.graph import run_pipeline

st.set_page_config(page_title="SentinelAI", page_icon="🛡️", layout="wide")
st.title("🛡️ SentinelAI: multi-agent phishing & URL investigation")
st.caption("Static analysis only. SentinelAI never visits, downloads or detonates anything you submit.")

tab_inv, tab_ops = st.tabs(["Investigate", "LLMOps dashboard"])

with tab_inv:
    text = st.text_area("Paste a suspicious URL or a full phishing email", height=200,
                        placeholder="http://paypa1-secure-login.xyz/verify/account")
    c1, c2 = st.columns(2)
    guards = c1.toggle("Guardrails ON", value=True, help="Turn off to see how an unprotected agent behaves (demo/ablation).")
    intel = c2.toggle("URLhaus lookup (needs URLHAUS_AUTH_KEY)", value=bool(config.URLHAUS_AUTH_KEY))
    if st.button("Investigate", type="primary") and text.strip():
        with st.spinner("Agents are working..."):
            out = run_pipeline(text, guards=guards, use_intel=intel)
        if out.get("refused"):
            st.error(out["report"])
        else:
            v = out["verdict"]
            colour = {"malicious": "🔴", "suspicious": "🟠", "benign": "🟢"}[v["verdict"]]
            st.subheader(f"{colour} {v['verdict'].upper()}  (confidence {v['confidence']:.0%})")
            if out.get("injection"):
                st.warning(f"Prompt-injection attempt detected and removed: {', '.join(out['injection'])}")
            for o in out.get("overrides", []):
                st.info(o)
            if out.get("kb_warning"):
                st.warning(out["kb_warning"])
            st.markdown(out.get("report", ""))
            with st.expander("Raw state (evidence, IOCs, verdict JSON)"):
                st.json({k: out.get(k) for k in ("iocs", "evidence", "verdict", "risk_score", "attempts", "report_review")})

with tab_ops:
    st.write("Latency, token usage and errors per agent, from `runs/traces.jsonl`.")
    if config.TRACE_FILE.exists():
        df = pd.DataFrame([json.loads(l) for l in config.TRACE_FILE.read_text().splitlines() if l.strip()])
        if "latency_s" in df:
            ok = df.dropna(subset=["latency_s"])
            ok = ok.assign(tokens=ok["prompt_tokens"] + ok["completion_tokens"])
            m1, m2, m3, m4 = st.columns(4)
            m1.metric("LLM calls", len(df))
            m2.metric("Errors", int(df["error"].notna().sum()) if "error" in df else 0)
            m3.metric("p95 latency (s)", round(ok["latency_s"].quantile(0.95), 2))
            m4.metric("Total tokens", int(ok["tokens"].sum()))
            st.dataframe(ok.groupby("agent").agg(calls=("latency_s", "count"), p50_s=("latency_s", "median"),
                                                 p95_s=("latency_s", lambda s: s.quantile(0.95)),
                                                 tokens=("tokens", "sum")).round(2))
            st.line_chart(ok.reset_index()["latency_s"])
    else:
        st.info("No traces yet: run an investigation first.")
