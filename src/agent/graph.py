import sqlite3
import time
from typing import Any

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.graph import END, START, StateGraph

from agent.nodes import (
    _add_trace,
    enrich_context_node,
    guardrail_node,
    hitl_pause_node,
    query_rewriter_node,
    researcher_node,
    safe_alternative_node,
    sandbox_execute_node,
    triage_node,
)
from core.config import settings
from core.schemas import AgentState


def escalate_node(state: AgentState) -> dict[str, object]:
    t0 = time.perf_counter()
    reason = state.get("guardrail_reason", "Blocked by safety policy")
    msg = f"ESCALATED: {reason} (auto-remediation aborted)"
    return {
        "status": "ESCALATED_TO_HUMAN_MANUAL",
        "execution_output": msg,
        "trace": _add_trace(state, "escalate", None, msg, t0),
    }


def _route_after_triage(state: AgentState) -> str:
    conf = state.get("triage", {}).get("confidence", "high")
    return "context_enricher" if conf == "low" else "researcher"


def _route_after_researcher(state: AgentState) -> str:
    ans = state.get("docs_answer", "")
    rewrites = state.get("rewrite_attempts", 0)
    if "No high-confidence" in ans and rewrites < settings.max_doc_rewrites:
        return "query_rewriter"
    return "guardrail"


def _route_after_guardrail(state: AgentState) -> str:
    tier = state.get("guardrail_tier", "SOFT_GATE")
    if tier == "SAFE_READ_ONLY":
        return "sandbox_executor"
    if tier == "SOFT_GATE":
        return "hitl_gate"
    if state.get("remediation_rewrites", 0) < settings.max_remediation_rewrites:
        return "safe_alternative"
    return "escalate"


def _route_after_hitl(state: AgentState) -> str:
    return END if state.get("status") == "REJECTED" else "sandbox_executor"


def build_sre_graph(checkpointer: BaseCheckpointSaver[Any] | None = None) -> Any:
    if checkpointer is None:
        conn = sqlite3.connect(settings.sqlite_db_path, check_same_thread=False)
        checkpointer = SqliteSaver(conn)

    builder = StateGraph(AgentState)
    builder.add_node("triage", triage_node)
    builder.add_node("context_enricher", enrich_context_node)
    builder.add_node("researcher", researcher_node)
    builder.add_node("query_rewriter", query_rewriter_node)
    builder.add_node("guardrail", guardrail_node)
    builder.add_node("safe_alternative", safe_alternative_node)
    builder.add_node("escalate", escalate_node)
    builder.add_node("hitl_gate", hitl_pause_node)
    builder.add_node("sandbox_executor", sandbox_execute_node)

    builder.add_edge(START, "triage")
    builder.add_conditional_edges("triage", _route_after_triage)
    builder.add_edge("context_enricher", "researcher")
    builder.add_conditional_edges("researcher", _route_after_researcher)
    builder.add_edge("query_rewriter", "researcher")
    builder.add_conditional_edges("guardrail", _route_after_guardrail)
    builder.add_edge("safe_alternative", "guardrail")
    builder.add_edge("escalate", END)
    builder.add_conditional_edges("hitl_gate", _route_after_hitl)
    builder.add_edge("sandbox_executor", END)

    return builder.compile(checkpointer=checkpointer, interrupt_before=["hitl_gate"])
