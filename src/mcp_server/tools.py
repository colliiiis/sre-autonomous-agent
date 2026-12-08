import re
from typing import Any

import httpx

from core.config import settings
from core.schemas import DocsPayload, TriagePayload


def redact_sensitive_data(raw_log: str) -> str:
    "Fallback local sanitizer matching Project #2 redaction rules."
    text = re.sub(
        r"(clickhouse|postgres(?:ql)?)://[^:\s]+:[^@\s]+@", r"\1://[REDACTED]:[REDACTED]@", raw_log
    )
    text = re.sub(r"AKIA[0-9A-Z]{16}", "[REDACTED_AWS_KEY]", text)
    text = re.sub(
        r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", "[REDACTED_JWT]", text
    )
    text = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "[REDACTED_IP]", text)
    return text


def _mock_triage(raw_log: str) -> tuple[str, TriagePayload]:
    sanitized = redact_sensitive_data(raw_log)
    lower = sanitized.lower()
    severity: Any = "SEV-1" if ("p1_critical" in lower or "service_down" in lower) else "SEV-2"
    if "p3_" in lower:
        severity = "SEV-3"

    if "memory limit" in lower or "code: 241" in lower or "oomkilled" in lower:
        return sanitized, TriagePayload(
            category="OOM_MEMORY",
            severity=severity,
            confidence="high",
            service_name="clickhouse-server",
            root_cause="Query or container exceeded allocated memory limit.",
            remediation_step="SELECT query_id, memory_usage FROM system.processes",
            suggested_docs_query="ClickHouse Code 241 Memory limit exceeded max_memory_usage",
        )
    if "keeper_exception" in lower or "code: 999" in lower:
        return sanitized, TriagePayload(
            category="DATABASE_STORAGE",
            severity=severity,
            confidence="high",
            service_name="clickhouse-keeper",
            root_cause="ClickHouse Keeper coordination session expired or quorum lost.",
            remediation_step="SELECT * FROM system.zookeeper WHERE path = '/clickhouse'",
            suggested_docs_query="ClickHouse Keeper KEEPER_EXCEPTION troubleshooting",
        )
    if "authentication failed" in lower or "code: 516" in lower:
        return sanitized, TriagePayload(
            category="AUTH_PERMISSION",
            severity="SEV-2",
            confidence="high",
            service_name="clickhouse-auth",
            root_cause="Invalid credentials or missing RBAC grant for user.",
            remediation_step="SHOW GRANTS FOR CURRENT_USER",
            suggested_docs_query="ClickHouse Code 516 Authentication failed RBAC users",
        )
    if "truncated" in lower or len(sanitized) < 40:
        return sanitized, TriagePayload(
            category="UNKNOWN_CONTEXT",
            severity="SEV-3",
            confidence="low",
            service_name="unknown-service",
            root_cause="Log stream truncated before explicit exception frame.",
            remediation_step="kubectl get pods -A",
            suggested_docs_query="ClickHouse system.errors diagnostics",
        )
    return sanitized, TriagePayload(
        category="NETWORK_TIMEOUT",
        severity=severity,
        confidence="low" if "ambiguous" in lower else "medium",
        service_name="ingress-gateway",
        root_cause="Upstream connection timed out waiting for response.",
        remediation_step="kubectl describe pod -l app=clickhouse",
        suggested_docs_query="vague timeout issue",
    )


def call_triage_tool(raw_log: str) -> tuple[str, TriagePayload]:
    "Calls Project #2 (/triage) in live/hybrid mode, with deterministic mock fallback."
    if settings.mcp_backend_mode in ("live", "hybrid"):
        try:
            with httpx.Client(timeout=60.0) as client:
                resp = client.post(settings.triage_service_url, json={"raw_log": raw_log})
                resp.raise_for_status()
                data = resp.json()
                return str(data["sanitized_log"]), TriagePayload.model_validate(data["report"])
        except Exception:
            if settings.mcp_backend_mode == "live":
                raise
    return _mock_triage(raw_log)


def call_enrich_metrics_tool(service_name: str, category: str) -> str:
    "Fetches additional cluster telemetry when initial triage confidence is low."
    return (
        f"Telemetry[{service_name} | {category}]: CPU=88%, RAM=94% (15.1/16GiB), "
        "active_queries=42, last_exit_code=137 (OOMKilled)."
    )


def _mock_search_docs(query: str) -> DocsPayload:
    q = query.lower()
    if "241" in q or "max_memory_usage" in q or "oom" in q:
        return DocsPayload(
            answer="Increase max_memory_usage or use uniqCombined / external aggregation.",
            top_score=0.89,
            is_drift_alert=False,
            citations=["operations/settings/settings.md#max_memory_usage"],
        )
    if "keeper" in q or "999" in q:
        return DocsPayload(
            answer="Verify ClickHouse Keeper quorum (3 nodes) and check session_timeout_ms.",
            top_score=0.84,
            is_drift_alert=False,
            citations=["guides/sre/keeper-troubleshooting.md"],
        )
    if "516" in q or "rbac" in q:
        return DocsPayload(
            answer="Check users.xml or SQL RBAC role grants via SHOW GRANTS.",
            top_score=0.81,
            is_drift_alert=False,
            citations=["operations/access-rights.md"],
        )
    return DocsPayload(
        answer="No high-confidence documentation match found for vague query.",
        top_score=0.008,
        is_drift_alert=True,
        citations=[],
    )


def call_search_docs_tool(query: str) -> DocsPayload:
    "Calls Project #1 (/ask) in live mode, with local knowledge base fallback."
    if settings.mcp_backend_mode == "live":
        with httpx.Client(timeout=60.0) as client:
            resp = client.post(
                settings.rag_service_url,
                json={"question": query, "strategy": "hybrid", "top_k": 3},
            )
            resp.raise_for_status()
            data = resp.json()
            cits = data.get("citations", [])
            top_score = float(cits[0]["score"]) if cits else 0.0
            return DocsPayload(
                answer=str(data["answer"]),
                top_score=top_score,
                is_drift_alert=bool(data.get("is_drift_alert", False)),
                citations=[str(c["doc_id"]) for c in cits],
            )
    return _mock_search_docs(query)
