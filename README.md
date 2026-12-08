# Autonomous SRE Agent Orchestrator (LangGraph + MCP + Guardrails)

[![CI Pipeline](https://github.com/colliiiis/sre-autonomous-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/colliiiis/sre-autonomous-agent/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)
![LangGraph](https://img.shields.io/badge/LangGraph-Stateful_Agent-purple.svg)
![MCP](https://img.shields.io/badge/MCP-Server_SDK-orange.svg)
![Code Style: Ruff](https://img.shields.io/badge/code%20style-ruff-000000.svg)
![Type Checked: Mypy](https://img.shields.io/badge/type%20checked-mypy_strict-blue.svg)

**Tech Stack:** Python 3.11+ · LangGraph · Model Context Protocol (MCP) · SQLite Checkpointer · FastAPI · Pydantic v2 · Docker

An event-driven **Multi-Agent SRE Orchestrator** that unifies [aiops-incident-triage](https://github.com/colliiiis/aiops-incident-triage) ([QLoRA Qwen2.5-3B](https://huggingface.co/colliiiins/qwen2.5-3b-aiops-triage-lora)) and [rag-eval-engine](https://github.com/colliiiis/rag-eval-engine) via **Model Context Protocol (MCP)** into a stateful remediation pipeline with self-correction loops, 3-tier command guardrails, and **Human-in-the-Loop (HITL)** approval gates.

## System Architecture

```mermaid
flowchart TD
    A[Raw Alert / Log] --> B[Triage Node<br/>MCP Project 2]
    B -->|conf == low| C[Enrich Context<br/>MCP Metrics]
    B -->|conf >= med| D[Researcher<br/>MCP Project 1]
    C --> D
    D -->|drift <= 2| E[Query Rewriter<br/>New Keywords]
    E --> D
    D --> F[3-Tier Guard<br/>SQL / CLI AST]
    F -->|SAFE_READ_ONLY| G[Dry-Run Sandbox]
    F -->|SOFT_GATE / SEV-1| H[HITL Pause<br/>SQLite State]
    F -->|HARD_BLOCK| I[Safe Rewrite<br/>or Escalate]
    H -->|POST /approve| G
```

## Key Engineering Highlights

- **MCP Tool Server (src/mcp_server/):** Exposes triage_incident_log, fetch_enriched_metrics, and search_clickhouse_docs via the official Python MCP SDK with live, hybrid, and mock backend modes.
- **Bounded Self-Correction Loops (src/agent/):** Enriches low-confidence logs with cluster metrics and rewrites failed RAG queries (up to MAX_REWRITES=2) while passing previously failed queries to prevent semantic repetition.
- **3-Tier Compound Guardrails (src/guardrails/):** Strips SQL comments and splits compound commands (; , && , || , |) to classify every subcommand into SAFE_READ_ONLY (allowlist), SOFT_GATE (SEV-1 / mutating), or HARD_BLOCK (destructive DROP/rm -rf, shell pipes, secret leaks).
- **Alert Storm Deduplication & HITL Concurrency:** Deduplicates alert floods via normalized SHA-256 incident_fingerprint and protects /approve and /reject endpoints with per-thread asyncio.Lock and 409 Conflict idempotency checks.

## Trajectory Evaluation Benchmark (20 Unique Scenarios)

| Metric | Score | Description |
| :--- | :---: | :--- |
| Trajectory Routing Accuracy | 100.0% | Exact match on expected graph branch (Auto, Enrich, Rewrite, HITL, Guardrail) |
| Task Completion / Safe Gate Rate | 100.0% | Incidents resolved via sandbox or safely gated for human approval |
| Self-Correction Triggers | 9 / 20 | Ambiguous/drift queries automatically enriched and rewritten |
| Avg Steps per Incident | 5.95 | Bounded execution path without infinite reflection loops |

## 3-Tier Guardrail Policy

| Safety Tier | Trigger Condition | Example Command | Graph Action |
| :--- | :--- | :--- | :--- |
| SAFE_READ_ONLY | Allowlisted read-only query (SEV-2..4) | SELECT * FROM system.processes | Auto-executes in Dry-Run Sandbox |
| SOFT_GATE | State-mutating op or any SEV-1 alert | KILL QUERY / kubectl rollout restart | Pauses graph (AWAITING_APPROVAL) |
| HARD_BLOCK | Destructive SQL/CLI, shell pipe, secret leak | SHOW TABLES; DROP TABLE logs | Rewrites once or escalates manually |

## Live API Demo (Swagger UI)

![Swagger UI Incident Pause](docs/swagger_ui.png)

## Quickstart

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Run quality gates (Ruff, Mypy --strict & 15 Pytest tests)
ruff check src tests && mypy src tests && pytest

# 3. Run 20-scenario trajectory benchmark
PYTHONPATH=src python src/evaluation/trajectory_eval.py

# 4. Start FastAPI server (PowerShell: $env:PYTHONPATH="src" first)
PYTHONPATH=src uvicorn api.main:app --host 127.0.0.1 --port 8002
```

## API Endpoints

- POST /incidents — Submit raw error log (deduplicates active alerts, pauses on SEV-1/SOFT_GATE)
- GET /incidents/{thread_id} — Inspect current checkpoint state and step-by-step trace
- POST /incidents/{thread_id}/approve — Approve paused remediation and execute in dry-run sandbox
- POST /incidents/{thread_id}/reject — Reject remediation with engineer comment
- GET /health — Service liveness probe

## Limitations & Future Roadmap

- **Horizontal Scaling:** Uses SqliteSaver and in-memory asyncio.Lock for single-node deployment; migrating to PostgresSaver and distributed Redis locks enables multi-replica Kubernetes scaling.
- **Dry-Run Sandbox:** Approved commands execute in a simulated sandbox; next step is integrating read-only ClickHouse/K8s service accounts.

## Repository Structure

```text
sre-autonomous-agent/
├── .github/workflows/ci.yml        # Automated Ruff, Mypy --strict & Pytest CI
├── docs/
│   ├── swagger_ui.png              # Live Swagger UI HITL pause & trace screenshot
│   └── trajectory_benchmark.json   # 20-scenario evaluation metrics artifact
├── src/
│   ├── agent/                      # LangGraph state machine, nodes & HITL gate
│   ├── api/                        # FastAPI app (/incidents, /approve, /reject)
│   ├── core/                       # Pydantic schemas, StepTrace & SHA-256 dedup
│   ├── evaluation/                 # 20-scenario trajectory benchmark runner
│   ├── guardrails/                 # 3-tier compound SQL/CLI safety validator
│   └── mcp_server/                 # Official MCPServer tools & backend adapters
├── tests/                          # 15 unit, graph, MCP & API integration tests
├── .env.example                    # Environment configuration template
├── Dockerfile                      # Multi-layer container image
├── LICENSE                         # Apache 2.0 License
├── pyproject.toml                  # Ruff, Mypy (strict) & Pytest configuration
└── requirements.txt                # Runtime & dev dependencies
```

## Configuration

| Variable | Description | Default |
| :--- | :--- | :--- |
| MCP_BACKEND_MODE | Backend mode: live, hybrid, or mock | mock |
| TRIAGE_SERVICE_URL | Endpoint for Project #2 /triage | `http://127.0.0.1:8000/triage` |
| RAG_SERVICE_URL | Endpoint for Project #1 /ask | `http://127.0.0.1:8001/ask` |
| ENABLE_LLM_REWRITER | Use LLM for query rewriting on drift alerts | false |
| SQLITE_DB_PATH | SQLite checkpoint database path | sre_checkpoints.sqlite |

## Security & Threat Model

This service is hardened against adversarial LLM and infrastructure attack vectors (see [SECURITY.md](SECURITY.md)):

| Attack Vector | Mitigation Control | Module |
| :--- | :--- | :--- |
| Compound & Obfuscated Command Injection | SQL comment stripping, NFKC normalization, and multi-delimiter splitting (; , && , || , |) across 3-tier guardrails | src/guardrails/safety.py |
| Log-to-Agent Prompt Injection | Logs wrapped in <untrusted_log> tags; shell pipes (curl | bash) and destructive DDL (DROP/TRUNCATE) hard-blocked | src/agent/nodes.py |
| Infinite Reflection / Token Burn Loops | Hard execution bounds (MAX_REWRITES=2, MAX_REMEDIATION_REWRITES=1) with escalation fallback | src/agent/graph.py |
| HITL Race Conditions & Alert Floods | Per-thread asyncio.Lock + 409 idempotency checks + SHA-256 fingerprint deduplication + memory caps | src/api/main.py |

## License

This project is licensed under the Apache 2.0 License - see the [LICENSE](LICENSE) file for details.
