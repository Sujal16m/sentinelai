"""LangGraph orchestration with two feedback loops (investigator<->reviewer, writer<->report-verifier)."""
from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph

from . import agents


class State(TypedDict, total=False):
    raw_input: str
    guards: bool
    use_intel: bool
    skip_report: bool
    refused: bool
    iocs: dict
    injection: list
    clean_text: str
    evidence: list
    risk_score: float
    intel_hit: bool
    kb_warning: Any
    verdict: dict
    issues: list
    overrides: list
    attempts: int
    report: str
    report_body: str
    report_review: dict
    report_revisions: int


def _after_gather(s):
    return "end" if s.get("refused") else "investigate"


def _after_review(s):
    if s.get("issues") and s.get("attempts", 0) < 2:
        return "investigate"
    return "end" if s.get("skip_report") else "write_report"


def _after_verify(s):
    claims = (s.get("report_review") or {}).get("unsupported_claims")
    return "write_report" if claims and s.get("report_revisions", 0) < 2 else "end"


def build_graph():
    g = StateGraph(State)
    g.add_node("gather", agents.gather)
    g.add_node("investigate", agents.investigate)
    g.add_node("review", agents.review)
    g.add_node("write_report", agents.write_report)
    g.add_node("verify_report", agents.verify_report)
    g.add_edge(START, "gather")
    g.add_conditional_edges("gather", _after_gather, {"end": END, "investigate": "investigate"})
    g.add_edge("investigate", "review")
    g.add_conditional_edges("review", _after_review, {"investigate": "investigate", "write_report": "write_report", "end": END})
    g.add_edge("write_report", "verify_report")
    g.add_conditional_edges("verify_report", _after_verify, {"write_report": "write_report", "end": END})
    return g.compile()


_graph = None


def run_pipeline(text: str, guards: bool = True, use_intel: bool = True, skip_report: bool = False) -> dict:
    global _graph
    if _graph is None:
        _graph = build_graph()
    return _graph.invoke({"raw_input": text, "guards": guards, "use_intel": use_intel, "skip_report": skip_report})
