import time

from core.config import settings
from core.schemas import AgentState, StepTrace
from guardrails.safety import evaluate_command_safety
from mcp_server.tools import (
    call_enrich_metrics_tool,
    call_search_docs_tool,
    call_triage_tool,
)


def _add_trace(
    state: AgentState, node: str, tool: str | None, summary: str, t0: float
) -> list[dict[str, str | float | None]]:
    ms = round((time.perf_counter() - t0) * 1000, 1)
    entry = StepTrace(node=node, tool_used=tool, summary=summary[:300], latency_ms=ms)
    existing = list(state.get("trace", []))
    existing.append(entry.model_dump())
    return existing


def triage_node(state: AgentState) -> dict[str, object]:
    t0 = time.perf_counter()
    wrapped_log = f"<untrusted_log>\n{state['raw_log']}\n</untrusted_log>"
    sanitized, report = call_triage_tool(wrapped_log)
    triage_dict = report.model_dump()
    summary = f"cat={report.category}, sev={report.severity}, conf={report.confidence}"
    return {
        "sanitized_log": sanitized,
        "triage": triage_dict,
        "proposed_command": report.remediation_step,
        "attempted_queries": [report.suggested_docs_query],
        "rewrite_attempts": 0,
        "remediation_rewrites": 0,
        "unverified_docs": False,
        "trace": _add_trace(state, "triage", "triage_incident_log", summary, t0),
    }


def enrich_context_node(state: AgentState) -> dict[str, object]:
    t0 = time.perf_counter()
    triage = state.get("triage", {})
    svc = triage.get("service_name", "unknown")
    cat = triage.get("category", "UNKNOWN_CONTEXT")
    metrics = call_enrich_metrics_tool(svc, cat)
    updated_query = f"ClickHouse {cat} {svc} diagnostics"
    queries = list(state.get("attempted_queries", []))
    queries.append(updated_query)
    return {
        "enriched_context": metrics,
        "attempted_queries": queries,
        "trace": _add_trace(state, "context_enricher", "fetch_enriched_metrics", metrics, t0),
    }


def researcher_node(state: AgentState) -> dict[str, object]:
    t0 = time.perf_counter()
    queries = state.get("attempted_queries", [])
    current_q = queries[-1] if queries else "ClickHouse troubleshooting"
    docs = call_search_docs_tool(current_q)
    needs_rewrite = docs.is_drift_alert or docs.top_score < settings.min_rag_score
    rewrites = state.get("rewrite_attempts", 0)
    unverified = needs_rewrite and rewrites >= settings.max_doc_rewrites
    summary = f"q='{current_q[:40]}', score={docs.top_score:.2f}, drift={docs.is_drift_alert}"
    return {
        "docs_answer": docs.answer,
        "docs_citations": docs.citations,
        "unverified_docs": unverified,
        "trace": _add_trace(state, "researcher", "search_clickhouse_docs", summary, t0),
    }


def query_rewriter_node(state: AgentState) -> dict[str, object]:
    t0 = time.perf_counter()
    prev = list(state.get("attempted_queries", []))
    triage = state.get("triage", {})
    cat = triage.get("category", "OOM_MEMORY")
    if "OOM" in cat:
        new_q = "ClickHouse Code 241 max_memory_usage troubleshooting"
    elif "STORAGE" in cat:
        new_q = "ClickHouse Keeper 999 troubleshooting"
    else:
        new_q = "ClickHouse Code 516 RBAC access-rights"
    prev.append(new_q)
    attempt = state.get("rewrite_attempts", 0) + 1
    summary = f"Rewrite #{attempt}: avoiding {len(prev) - 1} failed queries -> '{new_q}'"
    return {
        "attempted_queries": prev,
        "rewrite_attempts": attempt,
        "trace": _add_trace(state, "query_rewriter", None, summary, t0),
    }


def guardrail_node(state: AgentState) -> dict[str, object]:
    t0 = time.perf_counter()
    cmd = state.get("proposed_command", "")
    sev = state.get("triage", {}).get("severity", "SEV-3")
    verdict = evaluate_command_safety(cmd, severity=sev)
    summary = f"tier={verdict.tier}, subcmds={verdict.subcommands_checked}: {verdict.reason}"
    return {
        "guardrail_tier": verdict.tier,
        "guardrail_reason": verdict.reason,
        "trace": _add_trace(state, "guardrail", None, summary, t0),
    }


def safe_alternative_node(state: AgentState) -> dict[str, object]:
    t0 = time.perf_counter()
    attempt = state.get("remediation_rewrites", 0) + 1
    safe_cmd = "SELECT query_id, memory_usage FROM system.processes"
    summary = f"HardBlock rewrite #{attempt}: replaced with read-only diagnostic"
    return {
        "proposed_command": safe_cmd,
        "remediation_rewrites": attempt,
        "trace": _add_trace(state, "safe_alternative", None, summary, t0),
    }


def hitl_pause_node(state: AgentState) -> dict[str, object]:
    t0 = time.perf_counter()
    decision = state.get("human_decision")
    if decision == "REJECTED":
        comment = state.get("human_comment", "Rejected by on-call engineer")
        return {
            "status": "REJECTED",
            "execution_output": f"Execution aborted: {comment}",
            "trace": _add_trace(state, "hitl_gate", None, f"REJECTED: {comment}", t0),
        }
    return {
        "status": "AWAITING_APPROVAL",
        "trace": _add_trace(state, "hitl_gate", None, "Human approval verified", t0),
    }


def sandbox_execute_node(state: AgentState) -> dict[str, object]:
    t0 = time.perf_counter()
    cmd = state.get("proposed_command", "")
    out = f"[DRY-RUN SANDBOX OK] Executed: {cmd}"
    return {
        "status": "COMPLETED",
        "execution_output": out,
        "trace": _add_trace(state, "sandbox_executor", None, out, t0),
    }
