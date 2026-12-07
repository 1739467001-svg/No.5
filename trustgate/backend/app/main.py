from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import FastAPI, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .config import DATA_MODE, FRONTEND_DIR, HZDATA_BASE_URL, PUBLIC_BASE_URL
from .data_catalog import catalog
from .mcp_server import MCP_TOOLS, handle_mcp_rpc
from .report_generator import generate_compliance_report, generate_public_data_suggestions
from .verifier import PRESET_SCENARIOS, run_verification

app = FastAPI(
    title="数盾 · TrustGate — 公共数据 AI 可信调用与事实验证网关",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory session store for collected public data optimization suggestions
collected_suggestions: List[Dict[str, Any]] = []


class VerifyRequest(BaseModel):
    query: str
    scenario_id: Optional[str] = None
    data_mode: str = "hybrid"


class SuggestionItem(BaseModel):
    sourceCode: str
    title: str
    issue: str
    recommendation: str


class SqlSandboxRequest(BaseModel):
    sql: str
    open_type: str = "B"


@app.post("/api/sql-sandbox")
def run_sql_sandbox(req: SqlSandboxRequest) -> Dict[str, Any]:
    from .policy_engine import apply_row_masking, inspect_sql_security

    sec = inspect_sql_security(req.sql, open_type=req.open_type)
    if not sec["allowed"]:
        return {
            "allowed": False,
            "policy_check": sec,
            "rows": [],
            "masking": None,
            "sha256": None,
            "timestamp": catalog.get_utc_timestamp(),
        }
    try:
        rows, sha = catalog.execute_readonly_sql(req.sql)
        masked = apply_row_masking(rows, open_type=req.open_type)
        return {
            "allowed": True,
            "policy_check": sec,
            "rows": masked["masked_rows"],
            "masking": {
                "masked_field_count": masked["masked_field_count"],
                "masked_cell_count": masked["masked_cell_count"],
                "field_diffs": masked["field_diffs"],
            },
            "sha256": sha,
            "timestamp": catalog.get_utc_timestamp(),
        }
    except Exception as exc:
        return {
            "allowed": False,
            "policy_check": {
                **sec,
                "allowed": False,
                "violations": [{"rule": "RULE_SQL_SYNTAX_ERROR", "severity": "MEDIUM", "message": f"SQL 执行异常：{exc}"}],
            },
            "rows": [],
            "masking": None,
            "sha256": None,
            "timestamp": catalog.get_utc_timestamp(),
        }


@app.get("/api/health")
def health_check() -> Dict[str, Any]:
    return {
        "status": "ok",
        "service": "trustgate-backend",
        "data_mode": DATA_MODE,
        "hzdata_base_url": HZDATA_BASE_URL,
        "official_total_tables": catalog.official_total_tables,
        "local_snapshot_tables": len(catalog.tables),
        "public_base_url": PUBLIC_BASE_URL,
    }


@app.get("/api/scenarios")
def list_scenarios() -> Dict[str, Any]:
    return {
        "scenarios": PRESET_SCENARIOS,
        "official_total_tables": catalog.official_total_tables,
        "dataset_note": catalog.dataset_note,
    }


@app.get("/api/catalog")
async def get_catalog(
    page: int = Query(1, ge=1),
    size: int = Query(10, ge=1, le=50),
    source: str = Query("snapshot"),
) -> Dict[str, Any]:
    if source == "live":
        return await catalog.fetch_live_catalog(page=page, size=size)
    return {
        "mode": "snapshot",
        "total": catalog.official_total_tables,
        "records": catalog.list_local_tables(),
    }


@app.get("/api/official-medical")
def get_official_medical_catalog() -> Dict[str, Any]:
    import json
    from .config import DATA_DIR

    path = DATA_DIR / "official_medical_catalog.json"
    if not path.exists():
        return {"source_platform": HZDATA_BASE_URL, "total_medical_found": 0, "downloaded_sample_count": 0, "tables": []}
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


@app.post("/api/verify")
def verify_query(req: VerifyRequest) -> Dict[str, Any]:
    return run_verification(
        query=req.query,
        scenario_id=req.scenario_id,
        data_mode=req.data_mode,
    )


@app.get("/api/suggestions")
def list_suggestions() -> Dict[str, Any]:
    return {"items": collected_suggestions, "count": len(collected_suggestions)}


@app.post("/api/suggestions")
def add_suggestion(item: SuggestionItem) -> Dict[str, Any]:
    payload = item.model_dump()
    if not any(x["sourceCode"] == payload["sourceCode"] and x["issue"] == payload["issue"] for x in collected_suggestions):
        collected_suggestions.append(payload)
    return {"status": "added", "count": len(collected_suggestions), "items": collected_suggestions}


@app.get("/api/reports/compliance")
def get_compliance_report(download: bool = False) -> PlainTextResponse:
    content = generate_compliance_report()
    headers = {}
    if download:
        headers["Content-Disposition"] = 'attachment; filename="trustgate_compliance_report.md"'
    return PlainTextResponse(content=content, media_type="text/markdown; charset=utf-8", headers=headers)


@app.get("/api/reports/suggestions")
def get_suggestions_report(download: bool = False) -> PlainTextResponse:
    content = generate_public_data_suggestions(collected_suggestions)
    headers = {}
    if download:
        headers["Content-Disposition"] = 'attachment; filename="public_data_suggestions.md"'
    return PlainTextResponse(content=content, media_type="text/markdown; charset=utf-8", headers=headers)


@app.get("/mcp/tools")
def mcp_list_tools() -> Dict[str, Any]:
    return {"server": "trustgate-mcp-server", "protocol": "2024-11-05", "tools": MCP_TOOLS}


@app.post("/mcp/rpc")
def mcp_rpc_endpoint(payload: Dict[str, Any]) -> Dict[str, Any]:
    return handle_mcp_rpc(payload)


# Serve static frontend directly at root when running without Nginx
if FRONTEND_DIR.exists():
    app.mount("/", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="frontend")
