from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    import httpx
except ImportError:  # pragma: no cover - optional for local stdlib test
    httpx = None

from .config import DATA_MODE, HZDATA_BASE_URL, PROBE_DIR, SNAPSHOT_FILE


class PublicDataCatalog:
    """Dual-mode public data catalog: local SQLite snapshot + live hzdata.coze.site passthrough."""

    def __init__(self) -> None:
        self.tables: Dict[str, Dict[str, Any]] = {}
        self.table_by_sql_name: Dict[str, Dict[str, Any]] = {}
        self.official_total_tables: int = 23897
        self.dataset_note: str = ""
        self.conn = sqlite3.connect(":memory:", check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._load_snapshots()
        self._load_probe_metadata()

    def _load_snapshots(self) -> None:
        if not SNAPSHOT_FILE.exists():
            return
        with open(SNAPSHOT_FILE, "r", encoding="utf-8") as f:
            payload = json.load(f)
        self.dataset_note = payload.get("dataset_note", "")
        for tbl in payload.get("tables", []):
            self._register_sqlite_table(tbl)

    def _load_probe_metadata(self) -> None:
        page1 = PROBE_DIR / "tables_page1.json"
        if page1.exists():
            try:
                with open(page1, "r", encoding="utf-8") as f:
                    d = json.load(f)
                if isinstance(d, dict) and d.get("total"):
                    self.official_total_tables = int(d["total"])
            except Exception:
                pass

    def _register_sqlite_table(self, tbl: Dict[str, Any]) -> None:
        sc = tbl["sourceCode"]
        sql_name = tbl["tableName"]
        cols = tbl["columns"]
        rows = tbl.get("rows", [])

        cur = self.conn.cursor()
        col_defs = []
        for col in cols:
            sample_val = next((r.get(col) for r in rows if r.get(col) is not None), None)
            col_type = "INTEGER" if isinstance(sample_val, int) else "TEXT"
            col_defs.append(f'"{col}" {col_type}')
        cur.execute(f'DROP TABLE IF EXISTS "{sql_name}"')
        cur.execute(f'CREATE TABLE "{sql_name}" ({", ".join(col_defs)})')

        placeholders = ", ".join(["?"] * len(cols))
        col_list = ", ".join([f'"{c}"' for c in cols])
        for row in rows:
            vals = [row.get(c) for c in cols]
            cur.execute(f'INSERT INTO "{sql_name}" ({col_list}) VALUES ({placeholders})', vals)
        self.conn.commit()

        # Precompute missing rates per column for data quality diagnostics
        missing_stats: Dict[str, float] = {}
        total_rows = max(len(rows), 1)
        for col in cols:
            null_cnt = sum(1 for r in rows if r.get(col) is None or str(r.get(col)).strip() == "")
            missing_stats[col] = round(null_cnt / total_rows * 100, 1)

        enriched = dict(tbl)
        enriched["missing_stats"] = missing_stats
        self.tables[sc] = enriched
        self.table_by_sql_name[sql_name] = enriched

    def list_local_tables(self) -> List[Dict[str, Any]]:
        out = []
        for t in self.tables.values():
            out.append({
                "sourceCode": t["sourceCode"],
                "title": t["title"],
                "provider": t["provider"],
                "openType": t["openType"],
                "regionName": t["regionName"],
                "updateCycle": t["updateCycle"],
                "dataCount": t["dataCount"],
                "tableName": t["tableName"],
                "columns": t["columns"],
                "missing_stats": t["missing_stats"],
            })
        return out

    async def fetch_live_catalog(self, page: int = 1, size: int = 10) -> Dict[str, Any]:
        if DATA_MODE == "snapshot" or httpx is None:
            return {
                "mode": "snapshot",
                "total": self.official_total_tables,
                "records": self.list_local_tables()[:size],
            }
        url = f"{HZDATA_BASE_URL}/api/tables?page={page}&size={size}"
        try:
            async with httpx.AsyncClient(timeout=6.0) as client:
                resp = await client.get(url)
                resp.raise_for_status()
                data = resp.json()
                return {
                    "mode": "live",
                    "total": data.get("total", self.official_total_tables),
                    "records": data.get("records", []),
                }
        except Exception as exc:
            return {
                "mode": "snapshot_fallback",
                "fallback_reason": str(exc),
                "total": self.official_total_tables,
                "records": self.list_local_tables()[:size],
            }

    def route_tables(self, query: str) -> List[Dict[str, Any]]:
        q = query.strip()
        scored: List[Tuple[float, Dict[str, Any]]] = []
        keyword_map = {
            "hz_medical_institutions": ["医院", "三甲", "公立", "床位", "医疗机构", "等级", "西湖", "上城", "拱墅", "滨江", "发热门诊"],
            "hz_med_pharmacies": ["药店", "医保", "定点", "药房", "电话", "联系方式", "地址", "法人", "负责人", "慢病"],
            "hz_night_clinic_capacity": ["夜间", "儿科", "急诊", "候诊", "排队", "24小时", "基层", "缺失", "实时"],
        }
        for t in self.tables.values():
            sql_name = t["tableName"]
            kws = keyword_map.get(sql_name, [])
            hits = sum(1 for k in kws if k in q)
            score = round(min(0.98, 0.42 + hits * 0.14), 2) if hits > 0 else 0.25
            scored.append((score, t))
        scored.sort(key=lambda x: x[0], reverse=True)
        return [
            {
                "sourceCode": t["sourceCode"],
                "title": t["title"],
                "provider": t["provider"],
                "openType": t["openType"],
                "tableName": t["tableName"],
                "regionName": t["regionName"],
                "dataCount": t["dataCount"],
                "similarity": score,
                "missing_stats": t["missing_stats"],
            }
            for score, t in scored
        ]

    def execute_readonly_sql(self, sql: str) -> Tuple[List[Dict[str, Any]], str]:
        cur = self.conn.cursor()
        cur.execute(sql)
        rows = [dict(r) for r in cur.fetchall()]
        digest_input = json.dumps({"sql": sql, "rows": rows}, ensure_ascii=False, sort_keys=True)
        sha256_hash = hashlib.sha256(digest_input.encode("utf-8")).hexdigest()[:16]
        return rows, sha256_hash

    def get_utc_timestamp(self) -> str:
        return datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S %z")


catalog = PublicDataCatalog()
