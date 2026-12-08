import asyncio
import sqlite3
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, HTTPException
from langgraph.checkpoint.memory import MemorySaver
from langgraph.checkpoint.sqlite import SqliteSaver
from pydantic import BaseModel, Field

from agent.graph import build_sre_graph
from core.config import settings
from core.schemas import compute_incident_fingerprint

graph: Any = build_sre_graph(checkpointer=MemorySaver())


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    global graph
    conn = sqlite3.connect(settings.sqlite_db_path, check_same_thread=False)
    graph = build_sre_graph(checkpointer=SqliteSaver(conn))
    try:
        yield
    finally:
        conn.close()


app = FastAPI(title="Autonomous SRE Agent Orchestrator", version="1.0.0", lifespan=lifespan)

_thread_locks: dict[str, asyncio.Lock] = {}
_active_fingerprints: dict[str, str] = {}


def _get_lock(thread_id: str) -> asyncio.Lock:
    if len(_thread_locks) > 5000:
        _thread_locks.clear()
    if thread_id not in _thread_locks:
        _thread_locks[thread_id] = asyncio.Lock()
    return _thread_locks[thread_id]


class IncidentRequest(BaseModel):
    raw_log: str = Field(..., min_length=5, max_length=50000)


class DecisionRequest(BaseModel):
    comment: str = Field(default="Verified by on-call SRE")


def _format_response(thread_id: str, state: dict[str, Any], next_nodes: Any) -> dict[str, Any]:
    status = "AWAITING_APPROVAL" if "hitl_gate" in str(next_nodes) else state.get("status")
    return {
        "thread_id": thread_id,
        "fingerprint": state.get("fingerprint"),
        "status": status,
        "triage": state.get("triage"),
        "guardrail_tier": state.get("guardrail_tier"),
        "guardrail_reason": state.get("guardrail_reason"),
        "proposed_command": state.get("proposed_command"),
        "docs_answer": state.get("docs_answer"),
        "unverified_docs": state.get("unverified_docs", False),
        "execution_output": state.get("execution_output"),
        "trace": state.get("trace", []),
    }


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/incidents")
async def create_incident(req: IncidentRequest) -> dict[str, Any]:
    fp = compute_incident_fingerprint(req.raw_log)
    if fp in _active_fingerprints:
        existing_id = _active_fingerprints[fp]
        snap = graph.get_state({"configurable": {"thread_id": existing_id}})
        if "hitl_gate" in str(snap.next):
            return _format_response(existing_id, snap.values, snap.next)

    thread_id = f"inc_{uuid.uuid4().hex[:10]}"
    cfg = {"configurable": {"thread_id": thread_id}}
    payload = {"thread_id": thread_id, "fingerprint": fp, "raw_log": req.raw_log}
    await asyncio.to_thread(graph.invoke, payload, cfg)
    snap = graph.get_state(cfg)
    if "hitl_gate" in str(snap.next):
        _active_fingerprints[fp] = thread_id
    return _format_response(thread_id, snap.values, snap.next)


@app.get("/incidents/{thread_id}")
def get_incident(thread_id: str) -> dict[str, Any]:
    snap = graph.get_state({"configurable": {"thread_id": thread_id}})
    if not snap.values:
        raise HTTPException(status_code=404, detail="Incident thread not found")
    return _format_response(thread_id, snap.values, snap.next)


async def _resolve_hitl(thread_id: str, decision: str, comment: str) -> dict[str, Any]:
    async with _get_lock(thread_id):
        cfg = {"configurable": {"thread_id": thread_id}}
        snap = graph.get_state(cfg)
        if not snap.values:
            raise HTTPException(status_code=404, detail="Incident thread not found")
        if "hitl_gate" not in str(snap.next):
            raise HTTPException(status_code=409, detail="Incident is not awaiting approval")

        fp = str(snap.values.get("fingerprint", ""))
        _active_fingerprints.pop(fp, None)
        graph.update_state(cfg, {"human_decision": decision, "human_comment": comment})
        await asyncio.to_thread(graph.invoke, None, cfg)
        final_snap = graph.get_state(cfg)
        return _format_response(thread_id, final_snap.values, final_snap.next)


@app.post("/incidents/{thread_id}/approve")
async def approve_incident(thread_id: str, req: DecisionRequest) -> dict[str, Any]:
    return await _resolve_hitl(thread_id, "APPROVED", req.comment)


@app.post("/incidents/{thread_id}/reject")
async def reject_incident(thread_id: str, req: DecisionRequest) -> dict[str, Any]:
    return await _resolve_hitl(thread_id, "REJECTED", req.comment)
