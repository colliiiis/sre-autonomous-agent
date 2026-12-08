import asyncio
from typing import Any

from mcp.server import MCPServer

from mcp_server.tools import (
    call_enrich_metrics_tool,
    call_search_docs_tool,
    call_triage_tool,
)

mcp = MCPServer("sre-incident-tools")


@mcp.tool()
def triage_incident_log(raw_log: str) -> dict[str, object]:
    "Sanitizes raw error log and classifies root cause, severity, and confidence."
    sanitized, report = call_triage_tool(raw_log)
    return {"sanitized_log": sanitized, "report": report.model_dump()}


@mcp.tool()
def fetch_enriched_metrics(service_name: str, category: str) -> str:
    "Fetches runtime CPU/RAM/OOM telemetry when triage confidence is low."
    return call_enrich_metrics_tool(service_name, category)


@mcp.tool()
def search_clickhouse_docs(query: str) -> dict[str, object]:
    "Searches ClickHouse technical documentation with drift detection."
    return call_search_docs_tool(query).model_dump()


def invoke_mcp_tool(tool_name: str, arguments: dict[str, Any]) -> Any:
    "Dispatches tool execution through the registered MCPServer tool manager."
    tool = mcp._tool_manager.get_tool(tool_name)
    if tool is None:
        raise ValueError(f"Unknown MCP tool: {tool_name}")
    res = tool.fn(**arguments)
    if asyncio.iscoroutine(res):
        return asyncio.run(res)
    return res


if __name__ == "__main__":
    mcp.run()
