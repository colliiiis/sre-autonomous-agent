import hashlib
import re
from typing import Literal, TypedDict

from pydantic import BaseModel, Field

SafetyTier = Literal["SAFE_READ_ONLY", "SOFT_GATE", "HARD_BLOCK"]
IncidentStatus = Literal[
    "RUNNING",
    "AWAITING_APPROVAL",
    "COMPLETED",
    "REJECTED",
    "BLOCKED",
    "ESCALATED_TO_HUMAN_MANUAL",
]


def compute_incident_fingerprint(raw_log: str) -> str:
    "Normalizes dynamic numbers/timestamps and returns a short SHA-256 fingerprint."
    normalized = raw_log.lower().strip()
    normalized = re.sub(r"\d{4}-\d{2}-\d{2}[t ]\d{2}:\d{2}:\d{2}(?:\.\d+)?", "<TS>", normalized)
    normalized = re.sub(r"\b\d+(?:\.\d+)?\b", "<NUM>", normalized)
    normalized = re.sub(r"\s+", " ", normalized)
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]


class StepTrace(BaseModel):
    node: str
    tool_used: str | None = None
    summary: str = Field(..., max_length=300)
    latency_ms: float


class TriagePayload(BaseModel):
    category: str
    severity: Literal["SEV-1", "SEV-2", "SEV-3", "SEV-4"]
    confidence: Literal["low", "medium", "high"]
    service_name: str
    root_cause: str
    remediation_step: str
    suggested_docs_query: str


class DocsPayload(BaseModel):
    answer: str
    top_score: float
    is_drift_alert: bool
    citations: list[str] = Field(default_factory=list)


class GuardrailResult(BaseModel):
    tier: SafetyTier
    reason: str
    subcommands_checked: int


class AgentState(TypedDict, total=False):
    thread_id: str
    fingerprint: str
    raw_log: str
    sanitized_log: str
    triage: dict[str, str]
    enriched_context: str
    attempted_queries: list[str]
    rewrite_attempts: int
    docs_answer: str
    docs_citations: list[str]
    unverified_docs: bool
    proposed_command: str
    remediation_rewrites: int
    guardrail_tier: SafetyTier
    guardrail_reason: str
    status: IncidentStatus
    human_decision: Literal["APPROVED", "REJECTED"]
    human_comment: str
    execution_output: str
    trace: list[dict[str, str | float | None]]
