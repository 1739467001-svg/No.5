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

    def ingest_uploaded_table(
        self,
        filename: str,
        raw_text: str,
        title: str = "",
        provider: str = "管理员上传资产表",
        open_type: str = "B",
    ) -> Dict[str, Any]:
        """Parse CSV or JSON (including hzdata official preview JSON), profile PII/nulls, and hot-load into SQLite."""
        import csv
        import io
        import re
        from .policy_engine import SENSITIVE_COLUMNS

        text = raw_text.strip()
        if not text:
            raise ValueError("上传文件内容为空")

        rows: List[Dict[str, Any]] = []
        cols: List[str] = []
        source_code = f"UPLOAD_{int(datetime.now().timestamp())}"

        if filename.lower().endswith(".json") or text.startswith("{") or text.startswith("["):
            parsed = json.loads(text)
            # Support official hzdata.coze.site downloaded table JSON directly
            if isinstance(parsed, dict) and "resource" in parsed:
                meta = parsed.get("metadata") or {}
                source_code = parsed.get("sourceCode") or meta.get("sourceCode") or source_code
                title = title or meta.get("title") or filename
                provider = meta.get("provider") or provider
                open_type = meta.get("openType") or open_type
                arr = parsed.get("resource", {}).get("preview", {}).get("result", {}).get("data", [])
                if len(arr) >= 2:
                    cols = [str(h).strip() or f"col_{i}" for i, h in enumerate(arr[0])]
                    for r in arr[1:]:
                        rows.append({cols[i]: (r[i] if i < len(r) else None) for i in range(len(cols))})
            elif isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
                cols = list(parsed[0].keys())
                rows = parsed
            elif isinstance(parsed, dict) and isinstance(parsed.get("rows"), list) and parsed["rows"]:
                rows = parsed["rows"]
                cols = parsed.get("columns") or list(rows[0].keys())
            else:
                raise ValueError("不支持的 JSON 结构，请上传对象数组或官方数据表 JSON")
        else:
            reader = csv.DictReader(io.StringIO(text))
            cols = [c.strip() for c in (reader.fieldnames or []) if c]
            rows = [dict(r) for r in reader]

        if not cols or not rows:
            raise ValueError("未能解析出有效字段或数据行")

        slug = re.sub(r"[^a-zA-Z0-9_]+", "_", Path(filename).stem).strip("_").lower() or "custom_asset"
        sql_name = f"uploaded_{slug[:28]}"
        tbl_meta = {
            "sourceCode": source_code,
            "resourceId": sql_name,
            "title": title or Path(filename).stem,
            "provider": provider,
            "description": f"管理员于 {self.get_utc_timestamp()} 导入的最新数据资产表（{filename}）",
            "instruction": "包含字段：" + "、".join(cols[:12]),
            "sourceType": "UPLOAD",
            "dataType": "动态导入表",
            "openType": open_type,
            "regionName": "杭州市/浙江省",
            "updateCycle": "实时导入",
            "dataCount": len(rows),
            "crawlStatus": "success",
            "tableName": sql_name,
            "columns": cols,
            "rows": rows,
        }
        self._register_sqlite_table(tbl_meta)

        # Profile nulls, static masks, and sensitive column hints
        total_cells = max(len(cols) * len(rows), 1)
        null_cells = sum(1 for r in rows for c in cols if r.get(c) is None or str(r.get(c)).strip() == "")
        mask_cells = sum(1 for r in rows for c in cols if r.get(c) is not None and "*" in str(r.get(c)))
        pii_hints = [
            c for c in cols
            if c in SENSITIVE_COLUMNS or any(k in c for k in ["电话", "手机", "姓名", "身份证", "证件", "地址", "医师", "法人"])
        ]

        return {
            "success": True,
            "sourceCode": source_code,
            "title": tbl_meta["title"],
            "provider": provider,
            "openType": open_type,
            "tableName": sql_name,
            "rowCount": len(rows),
            "columnCount": len(cols),
            "columns": cols,
            "nullRate": round(null_cells / total_cells * 100, 1),
            "maskedRate": round(mask_cells / total_cells * 100, 1),
            "sensitiveColumns": pii_hints,
            "timestamp": self.get_utc_timestamp(),
        }

    def execute_readonly_sql(self, sql: str) -> Tuple[List[Dict[str, Any]], str]:
        cur = self.conn.cursor()
        cur.execute(sql)
        rows = [dict(r) for r in cur.fetchall()]
        digest_input = json.dumps({"sql": sql, "rows": rows}, ensure_ascii=False, sort_keys=True)
        sha256_hash = hashlib.sha256(digest_input.encode("utf-8")).hexdigest()[:16]
        return rows, sha256_hash

    def search_official_medical(self, query: str, top_k: int = 5) -> List[Dict[str, Any]]:
        """Lightweight keyword/character relevance search across all 162 official medical tables."""
        q = query.strip()
        if not q:
            return []
        candidates: List[Dict[str, Any]] = []
        full_probe = PROBE_DIR / "medical_tables_catalog.json"
        local_off = SNAPSHOT_FILE.parent / "official_medical_catalog.json"
        source_path = full_probe if full_probe.exists() else local_off
        if not source_path.exists():
            return []
        try:
            with open(source_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            tables = data.get("tables", [])
        except Exception:
            return []

        # Extract meaningful 2-char bigrams + keywords from query
        stop = set("的了是在有和与及对请帮我查询统计分析多少哪些怎么如何杭州浙江市省")
        chars = [c for c in q if "\u4e00" <= c <= "\u9fff" and c not in stop]
        tokens = set(chars)
        for i in range(len(chars) - 1):
            tokens.add(chars[i] + chars[i + 1])

        scored: List[Tuple[float, Dict[str, Any]]] = []
        for t in tables:
            title = str(t.get("title", ""))
            desc = str(t.get("description", ""))
            prov = str(t.get("provider", ""))
            score = 0.0
            for tok in tokens:
                w = 3.0 if len(tok) >= 2 else 0.6
                if tok in title:
                    score += w * 2.5
                elif tok in desc or tok in prov:
                    score += w * 0.8
            if score > 0:
                scored.append((score, t))

        scored.sort(key=lambda x: (x[0], int(x[1].get("dataCount") or 0)), reverse=True)
        for sc, t in scored[:top_k]:
            candidates.append({
                "sourceCode": t.get("sourceCode", ""),
                "title": t.get("title", ""),
                "provider": t.get("provider", ""),
                "openType": t.get("openType", "B"),
                "regionName": t.get("regionName", "浙江省"),
                "dataCount": int(t.get("dataCount") or 0),
                "description": str(t.get("description", ""))[:220],
                "similarity": round(min(0.99, 0.50 + sc / 25.0), 2),
            })
        return candidates

    def get_utc_timestamp(self) -> str:
        return datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S %z")


catalog = PublicDataCatalog()
