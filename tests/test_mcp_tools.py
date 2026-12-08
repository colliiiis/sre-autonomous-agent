from mcp_server.server import (
    fetch_enriched_metrics,
    search_clickhouse_docs,
    triage_incident_log,
)


def test_mcp_triage_tool_redacts_and_classifies() -> None:
    raw = "[P1_CRITICAL] Code: 241. Memory limit exceeded clickhouse://admin:secret@10.1.1.5:9000"
    res = triage_incident_log(raw)
    assert "[REDACTED]" in str(res["sanitized_log"])
    report = res["report"]
    assert isinstance(report, dict)
    assert report["category"] == "OOM_MEMORY"


def test_mcp_search_docs_and_drift_trigger() -> None:
    good = search_clickhouse_docs("ClickHouse Code 241 max_memory_usage")
    assert good["is_drift_alert"] is False

    bad = search_clickhouse_docs("vague unknown error")
    assert bad["is_drift_alert"] is True


def test_mcp_enrich_metrics() -> None:
    out = fetch_enriched_metrics("clickhouse-server", "OOM_MEMORY")
    assert "OOMKilled" in out
