# Security Policy — Autonomous SRE Agent Orchestrator

## Supported Versions

| Version | Supported |
| :--- | :---: |
| main (latest) | Yes |

## Security & Threat Model

This service is hardened against adversarial LLM and infrastructure attack vectors (see [SECURITY.md](SECURITY.md)):

| Attack Vector | Mitigation Control | Module |
| :--- | :--- | :--- |
| Compound & Obfuscated Command Injection | SQL comment stripping, NFKC normalization, and multi-delimiter splitting (; , && , || , |) across 3-tier guardrails | src/guardrails/safety.py |
| Log-to-Agent Prompt Injection | Logs wrapped in <untrusted_log> tags; shell pipes (curl | bash) and destructive DDL (DROP/TRUNCATE) hard-blocked | src/agent/nodes.py |
| Infinite Reflection / Token Burn Loops | Hard execution bounds (MAX_REWRITES=2, MAX_REMEDIATION_REWRITES=1) with escalation fallback | src/agent/graph.py |
| HITL Race Conditions & Alert Floods | Per-thread asyncio.Lock + 409 idempotency checks + SHA-256 fingerprint deduplication + memory caps | src/api/main.py |

## Reporting a Vulnerability

Please report suspected security vulnerabilities via GitHub Security Advisories or private issue disclosure before public release.