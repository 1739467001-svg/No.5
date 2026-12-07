from __future__ import annotations

from typing import Any, Dict, List

from .data_catalog import catalog
from .policy_engine import apply_row_masking, inspect_sql_security
from .verifier import run_verification

MCP_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "trustgate_search_catalog",
        "description": "检索杭州市公共数据可信目录，返回表元信息、官方开放级别（openType）与字段完整性画像。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "业务关键词，如：医疗机构、定点药店、夜间儿科"}
            },
            "required": ["query"],
        },
    },
    {
        "name": "trustgate_governed_query",
        "description": "通过入口合规网关执行受限只读 SQL 查询，自动拦截 SELECT * 并执行 PII 动态脱敏。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "sql": {"type": "string", "description": "受限只读 SELECT 语句"},
                "open_type": {"type": "string", "enum": ["A", "B"], "default": "B"},
            },
            "required": ["sql"],
        },
    },
    {
        "name": "trustgate_verify_claims",
        "description": "执行双闸门事实验证，返回逐句核验结果、幻觉拦截说明与 SHA-256 证据溯源胶囊。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "自然语言医疗查询问题"},
                "scenario_id": {"type": "string", "description": "可选场景ID"},
            },
            "required": ["query"],
        },
    },
]


def handle_mcp_rpc(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Minimal JSON-RPC 2.0 MCP Server handler for tools/list and tools/call."""
    rpc_id = payload.get("id", 1)
    method = payload.get("method", "")
    params = payload.get("params", {}) or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "serverInfo": {"name": "trustgate-mcp-server", "version": "1.0.0"},
                "capabilities": {"tools": {}},
            },
        }

    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {"tools": MCP_TOOLS},
        }

    if method == "tools/call":
        tool_name = params.get("name")
        args = params.get("arguments", {}) or {}
        if tool_name == "trustgate_search_catalog":
            res = catalog.route_tables(args.get("query", ""))
            return {"jsonrpc": "2.0", "id": rpc_id, "result": {"content": [{"type": "json", "data": res}]}}

        if tool_name == "trustgate_governed_query":
            sql = args.get("sql", "")
            open_type = args.get("open_type", "B")
            sec = inspect_sql_security(sql, open_type=open_type)
            if not sec["allowed"]:
                return {
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": {"isError": True, "policy_check": sec},
                }
            rows, sha = catalog.execute_readonly_sql(sql)
            masked = apply_row_masking(rows, open_type=open_type)
            return {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "policy_check": sec,
                    "sha256": sha,
                    "masked_field_count": masked["masked_field_count"],
                    "rows": masked["masked_rows"],
                },
            }

        if tool_name == "trustgate_verify_claims":
            res = run_verification(
                query=args.get("query", "统计杭州市西湖区三级甲等公立医院数量"),
                scenario_id=args.get("scenario_id"),
            )
            return {"jsonrpc": "2.0", "id": rpc_id, "result": {"content": [{"type": "json", "data": res}]}}

        return {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "error": {"code": -32601, "message": f"Unknown tool: {tool_name}"},
        }

    return {
        "jsonrpc": "2.0",
        "id": rpc_id,
        "error": {"code": -32601, "message": f"Unsupported MCP method: {method}"},
    }
