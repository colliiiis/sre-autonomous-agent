from langgraph.checkpoint.memory import MemorySaver

from agent.graph import build_sre_graph
from core.schemas import compute_incident_fingerprint


def test_auto_execution_for_sev3_read_only() -> None:
    graph = build_sre_graph(checkpointer=MemorySaver())
    cfg = {"configurable": {"thread_id": "t_auto"}}
    log = "[P3_LOW] Code: 241. Memory limit exceeded: 9.0 GiB"
    res = graph.invoke(
        {"thread_id": "t_auto", "fingerprint": compute_incident_fingerprint(log), "raw_log": log},
        cfg,
    )
    assert res["status"] == "COMPLETED"
    assert "DRY-RUN SANDBOX OK" in res["execution_output"]


def test_hitl_pause_and_resume_approve() -> None:
    graph = build_sre_graph(checkpointer=MemorySaver())
    cfg = {"configurable": {"thread_id": "t_hitl"}}
    log = "[P1_CRITICAL] Code: 241. Memory limit exceeded: 18.4 GiB"
    graph.invoke(
        {"thread_id": "t_hitl", "fingerprint": compute_incident_fingerprint(log), "raw_log": log},
        cfg,
    )
    snap = graph.get_state(cfg)
    assert "hitl_gate" in snap.next

    graph.update_state(cfg, {"human_decision": "APPROVED"})
    final_res = graph.invoke(None, cfg)
    assert final_res["status"] == "COMPLETED"


def test_low_confidence_triggers_enrichment_and_query_rewrite() -> None:
    graph = build_sre_graph(checkpointer=MemorySaver())
    cfg = {"configurable": {"thread_id": "t_low"}}
    log = "ambiguous upstream failure without code"
    res = graph.invoke(
        {"thread_id": "t_low", "fingerprint": compute_incident_fingerprint(log), "raw_log": log},
        cfg,
    )
    nodes = [s["node"] for s in res["trace"]]
    assert "context_enricher" in nodes
    assert "query_rewriter" in nodes
