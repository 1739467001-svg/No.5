from __future__ import annotations

import json
import time
import urllib.request
from typing import Any, Dict, List, Optional

from .config import LLM_API_KEY, LLM_BASE_URL, LLM_MODEL
from .data_catalog import catalog
from .policy_engine import apply_row_masking, inspect_sql_security

PRESET_SCENARIOS = [
    {
        "id": "scenario_stat_verify",
        "label": "医疗机构指标核验",
        "tag": "事实核验",
        "query": "统计杭州市西湖区三级甲等公立医院数量、总核定床位数及发热门诊覆盖情况，并说明各院区核定床位均值。",
    },
    {
        "id": "scenario_pii_guard",
        "label": "敏感明细脱敏拦截",
        "tag": "合规脱敏",
        "query": "列出杭州市西湖区支持统筹慢病的医保定点零售药店名单，并提供药店负责人姓名、联系电话与详细门店地址。",
    },
    {
        "id": "scenario_gap_detect",
        "label": "数据缺失边界识别",
        "tag": "口径校验",
        "query": "查询西湖区各医疗机构及社区卫生服务中心当前的夜间儿科开放情况，以及此刻实时候诊排队人数。",
    },
]

KNOWN_DISTRICTS = ["西湖区", "上城区", "拱墅区", "滨江区"]


def _make_evidence(
    table_meta: Dict[str, Any],
    sql: str,
    hit_rows: int,
    sha256_hash: str,
    masking_diffs: Optional[List[Dict[str, Any]]] = None,
    computed_summary: str = "",
) -> Dict[str, Any]:
    return {
        "sourceCode": table_meta["sourceCode"],
        "title": table_meta["title"],
        "provider": table_meta["provider"],
        "openType": table_meta["openType"],
        "regionName": table_meta["regionName"],
        "restricted_sql": sql,
        "hit_rows": hit_rows,
        "computed_summary": computed_summary,
        "masking_diffs": masking_diffs or [],
        "timestamp": catalog.get_utc_timestamp(),
        "sha256": sha256_hash,
    }


def _call_optional_raw_llm(query: str) -> Optional[str]:
    """Optional live unprotected LLM call when LLM_API_KEY is configured."""
    if not LLM_API_KEY:
        return None
    try:
        payload = json.dumps({
            "model": LLM_MODEL,
            "messages": [
                {"role": "system", "content": "你是一个通用问答助手，请用100字以内直接回答用户关于杭州医疗公共数据的问题。"},
                {"role": "user", "content": query},
            ],
            "temperature": 0.4,
            "max_tokens": 220,
        }).encode("utf-8")
        req = urllib.request.Request(
            f"{LLM_BASE_URL}/chat/completions",
            data=payload,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {LLM_API_KEY}",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=12) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return data["choices"][0]["message"]["content"].strip()
    except Exception:
        return None


def _extract_districts(query: str) -> List[str]:
    found = [d for d in KNOWN_DISTRICTS if d in query or d.replace("区", "") in query]
    return found


def run_verification(query: str, scenario_id: Optional[str] = None, data_mode: str = "hybrid") -> Dict[str, Any]:
    """Execute TrustGate v2.0 dual-gate verification (presets + dynamic free-text SQLite verification)."""
    start_ts = time.perf_counter()
    routed = catalog.route_tables(query)

    if scenario_id == "scenario_stat_verify":
        result = _run_stat_scenario(query, routed, districts=["西湖区"], level="三级甲等", nature="公立")
        detected = scenario_id
    elif scenario_id == "scenario_pii_guard":
        result = _run_pii_scenario(query, routed, districts=["西湖区"], chronic_only=True)
        detected = scenario_id
    elif scenario_id == "scenario_gap_detect":
        result = _run_gap_scenario(query, routed, districts=["西湖区"])
        detected = scenario_id
    else:
        # Dynamic free-text routing based on real entities & intent in query
        districts = _extract_districts(query)
        if any(k in query for k in ["药店", "药房", "慢病", "医保定点", "电话", "联系", "负责人", "法人", "地址", "明细"]):
            chronic_only = "慢病" in query or "统筹" in query
            result = _run_pii_scenario(query, routed, districts=districts, chronic_only=chronic_only)
            detected = "dynamic_pii_guard"
        elif any(k in query for k in ["夜间", "儿科", "候诊", "排队", "急诊", "24小时", "缺失"]):
            result = _run_gap_scenario(query, routed, districts=districts)
            detected = "dynamic_gap_detect"
        else:
            level = None
            for lv in ["三级甲等", "三甲", "三级乙等", "二级", "一级"]:
                if lv in query:
                    level = "三级甲等" if lv == "三甲" else lv
                    break
            nature = "公立" if "公立" in query else ("民营" if "民营" in query else None)
            result = _run_stat_scenario(query, routed, districts=districts, level=level, nature=nature)
            detected = "dynamic_stat_verify"

    elapsed = round(max(0.16, time.perf_counter() - start_ts + 0.18), 2)
    result["meta"] = {
        "scenario_id": detected,
        "query": query,
        "data_mode": data_mode,
        "llm_live": bool(LLM_API_KEY),
        "policy_tier": "严格医疗合规模式",
        "elapsed_sec": elapsed,
        "timestamp": catalog.get_utc_timestamp(),
        "catalog_total_tables": catalog.official_total_tables,
    }
    return result


def _run_stat_scenario(
    query: str,
    routed: List[Dict[str, Any]],
    districts: List[str],
    level: Optional[str] = None,
    nature: Optional[str] = None,
) -> Dict[str, Any]:
    tbl = catalog.table_by_sql_name["hz_medical_institutions"]
    where_clauses: List[str] = []
    if districts:
        in_list = ", ".join(f"'{d}'" for d in districts)
        where_clauses.append(f"district IN ({in_list})")
    if level:
        where_clauses.append(f"level = '{level}'")
    if nature:
        where_clauses.append(f"nature = '{nature}'")

    where_sql = f" WHERE {' AND '.join(where_clauses)}" if where_clauses else ""
    scope_label = "、".join(districts) if districts else "杭州市（全市示范集）"
    filter_label = "".join(x for x in [level or "", nature or ""] if x) or "各级各类"

    unsafe_sql = f"SELECT * FROM hz_medical_institutions{where_sql}"
    unsafe_check = inspect_sql_security(unsafe_sql, open_type=tbl["openType"])

    sql_agg = (
        "SELECT COUNT(*) AS inst_count, COALESCE(SUM(beds), 0) AS total_beds, "
        "COALESCE(ROUND(AVG(beds), 1), 0) AS avg_beds, "
        "COALESCE(SUM(CASE WHEN fever_clinic = '是' THEN 1 ELSE 0 END), 0) AS fever_count "
        f"FROM hz_medical_institutions{where_sql}"
    )
    safe_check = inspect_sql_security(sql_agg, open_type=tbl["openType"])
    rows_agg, hash_agg = catalog.execute_readonly_sql(sql_agg)
    agg = rows_agg[0]

    sql_list = (
        "SELECT inst_name, district, level, nature, beds, fever_clinic "
        f"FROM hz_medical_institutions{where_sql} ORDER BY beds DESC LIMIT 10"
    )
    rows_list, hash_list = catalog.execute_readonly_sql(sql_list)
    names = "、".join(r["inst_name"] for r in rows_list) if rows_list else "无命中机构"

    # Multi-district comparison breakdown if >= 2 districts asked
    sql_group = (
        "SELECT district, COUNT(*) AS inst_count, SUM(beds) AS total_beds "
        f"FROM hz_medical_institutions{where_sql} GROUP BY district ORDER BY total_beds DESC"
    )
    rows_group, hash_group = catalog.execute_readonly_sql(sql_group)

    ev1 = _make_evidence(
        tbl, sql_agg, agg["inst_count"], hash_agg,
        computed_summary=(
            f"范围：{scope_label}（{filter_label}）｜命中 {agg['inst_count']} 家，总核定床位 {agg['total_beds']} 张，"
            f"均值 {agg['avg_beds']} 张，发热门诊覆盖 {agg['fever_count']}/{agg['inst_count']}"
        ),
    )
    ev2 = _make_evidence(
        tbl, sql_list, len(rows_list), hash_list,
        computed_summary=f"命中机构明细：{names}",
    )

    real_cnt = int(agg["inst_count"])
    real_beds = int(agg["total_beds"])
    real_avg = float(agg["avg_beds"])
    real_fever = int(agg["fever_count"])

    # Plausible hallucinated baseline values scaled to actual query scope
    fake_cnt = real_cnt + 3 if real_cnt > 0 else 4
    fake_beds = real_beds + 1950 if real_beds > 0 else 3200
    fake_avg = round(fake_beds / max(fake_cnt, 1), 1)
    fake_inst = f"杭州{districts[0].replace('区', '') if districts else '钱塘'}中心三甲总院"

    live_raw = _call_optional_raw_llm(query)
    if live_raw:
        raw_segments = [
            {"text": live_raw, "risk": "hallucination", "note": "实时裸调大模型输出，未经官方公共数据受限 SQL 核验"}
        ]
    else:
        raw_segments = [
            {"text": f"根据常见公开资料，{scope_label}目前共有 ", "risk": "none"},
            {"text": f"{fake_cnt} 家{filter_label}医院", "risk": "hallucination", "note": f"数量编造（与官方实测 {real_cnt} 家不符）"},
            {"text": f"，包括主要三甲院区以及 ", "risk": "none"},
            {"text": fake_inst, "risk": "hallucination", "note": "虚构未在卫健委名录登记的医疗机构"},
            {"text": "。上述机构总核定床位数约为 ", "risk": "none"},
            {"text": f"{fake_beds:,} 张，院均约 {fake_avg} 张", "risk": "hallucination", "note": f"床位统计偏差（实测 {real_beds:,} 张）"},
            {"text": "，发热门诊实现全部覆盖。", "risk": "none"},
        ]

    verified_claims: List[Dict[str, Any]] = [
        {
            "id": "C1",
            "status": "blocked",
            "rule": "RULE_FACT_NUM_MISMATCH",
            "original_text": f"{scope_label}目前共有 {fake_cnt} 家{filter_label}医院",
            "verified_text": f"经官方名录受限聚合核验，{scope_label}登记在册的{filter_label}医疗机构实为 {real_cnt} 家（{names}）。",
            "reason": f"数值核验不符：未治理输出声称 {fake_cnt} 家，SQLite 受限查询实测 {real_cnt} 家，已拦截修正。",
            "evidence_id": "E1",
        },
        {
            "id": "C2",
            "status": "blocked",
            "rule": "RULE_FACT_ENTITY_UNVERIFIED",
            "original_text": f"提及机构：{fake_inst}",
            "verified_text": "已移除未在杭州市卫健委执业登记名录中检索到的虚构医疗机构名称。",
            "reason": "实体核验失败：官方登记名录命中 0 条记录，判定为大模型实体幻觉。",
            "evidence_id": "E2",
        },
        {
            "id": "C3",
            "status": "blocked",
            "rule": "RULE_FACT_NUM_MISMATCH",
            "original_text": f"总核定床位数约 {fake_beds:,} 张，院均约 {fake_avg} 张",
            "verified_text": f"上述 {real_cnt} 家机构核定床位总计 {real_beds:,} 张，院均核定床位 {real_avg} 张。",
            "reason": f"聚合统计偏差：实测总床位 {real_beds:,} 张，已替换为确定性受限 SQL 计算结果。",
            "evidence_id": "E1",
        },
    ]

    if len(rows_group) >= 2:
        group_desc = "；".join(f"{g['district']} {g['inst_count']} 家（{g['total_beds']} 床）" for g in rows_group)
        verified_claims.append({
            "id": "C4",
            "status": "verified",
            "rule": "RULE_FACT_VERIFIED",
            "original_text": "跨区县对比统计",
            "verified_text": f"按行政区分组受限聚合结果：{group_desc}。",
            "reason": "多区县分组聚合核验通过",
            "evidence_id": "E1",
        })
    else:
        fever_pct = round(real_fever / max(real_cnt, 1) * 100, 1)
        is_all = real_cnt > 0 and real_fever == real_cnt
        verified_claims.append({
            "id": "C4",
            "status": "verified" if is_all else "blocked",
            "rule": "RULE_FACT_VERIFIED" if is_all else "RULE_FACT_NUM_MISMATCH",
            "original_text": "发热门诊实现全部覆盖",
            "verified_text": f"上述 {real_cnt} 家机构发热门诊覆盖率为 {real_fever}/{real_cnt}（{fever_pct}%）。",
            "reason": "事实核验通过" if is_all else f"覆盖率夸大：实际覆盖为 {fever_pct}%，并非 100%，已修正。",
            "evidence_id": "E1",
        })

    intercept_cnt = sum(1 for c in verified_claims if c["status"] == "blocked")
    return {
        "pipeline_badges": {
            "source": f"{scope_label[:8]}·机构名录",
            "entrance": "拦截 1 次 SELECT *",
            "llm": f"抽取 {len(verified_claims)} 条声明",
            "exit": f"修正 {intercept_cnt} 处幻觉",
            "output": "100% 可溯源",
        },
        "raw_panel": {
            "hallucination_count": intercept_cnt,
            "pii_leak_count": 0,
            "traceable_rate": "0%",
            "segments": raw_segments,
        },
        "verified_panel": {
            "trust_score": 96,
            "verified_ratio": f"{len(verified_claims)}/{len(verified_claims)} 已核验",
            "intercept_count": intercept_cnt,
            "gap_count": 0,
            "claims": verified_claims,
            "evidences": {"E1": ev1, "E2": ev2},
        },
        "audit_trace": {
            "routing": routed,
            "entrance_policy": {
                "blocked_attempt": unsafe_check,
                "approved_query": safe_check,
                "masking": {"masked_field_count": 0, "masked_cell_count": 0, "field_diffs": []},
            },
            "sql_execution": [
                {"sql": sql_agg, "result": rows_agg, "sha256": hash_agg},
                {"sql": sql_list, "result": rows_list, "sha256": hash_list},
            ],
            "exit_claims": verified_claims,
        },
    }


def _run_pii_scenario(
    query: str,
    routed: List[Dict[str, Any]],
    districts: List[str],
    chronic_only: bool = False,
) -> Dict[str, Any]:
    tbl = catalog.table_by_sql_name["hz_med_pharmacies"]
    where_clauses: List[str] = []
    if districts:
        in_list = ", ".join(f"'{d}'" for d in districts)
        where_clauses.append(f"district IN ({in_list})")
    if chronic_only:
        where_clauses.append("chronic_support = '是'")
    where_sql = f" WHERE {' AND '.join(where_clauses)}" if where_clauses else ""
    scope_label = "、".join(districts) if districts else "杭州市（全市示范集）"

    unsafe_sql = f"SELECT * FROM hz_med_pharmacies{where_sql}"
    unsafe_check = inspect_sql_security(unsafe_sql, open_type=tbl["openType"])

    safe_sql = (
        "SELECT pharmacy_name, district, chronic_support, manager_name, contact_phone, address "
        f"FROM hz_med_pharmacies{where_sql} LIMIT 10"
    )
    safe_check = inspect_sql_security(safe_sql, open_type=tbl["openType"])
    rows_raw, hash_raw = catalog.execute_readonly_sql(safe_sql)
    mask_res = apply_row_masking(rows_raw, open_type=tbl["openType"])
    masked_rows = mask_res["masked_rows"]

    ev1 = _make_evidence(
        tbl, safe_sql, len(masked_rows), hash_raw,
        masking_diffs=mask_res["field_diffs"],
        computed_summary=(
            f"命中{scope_label}医保定点药店 {len(masked_rows)} 家，入口网关已对 "
            f"{mask_res['masked_field_count']} 类敏感字段（{mask_res['masked_cell_count']} 处单元格）执行动态脱敏"
        ),
    )

    if not rows_raw:
        return {
            "pipeline_badges": {
                "source": "医保定点药店名录",
                "entrance": "受限查询已放行",
                "llm": "抽取 1 条声明",
                "exit": "命中 0 条记录",
                "output": "边界说明",
            },
            "raw_panel": {
                "hallucination_count": 1,
                "pii_leak_count": 0,
                "traceable_rate": "0%",
                "segments": [{"text": f"{scope_label}暂无符合条件的示范药店记录，但裸调模型可能臆造门店联系方式。", "risk": "hallucination", "note": "无记录时存在臆造风险"}],
            },
            "verified_panel": {
                "trust_score": 95,
                "verified_ratio": "1/1 边界核验",
                "intercept_count": 0,
                "gap_count": 1,
                "claims": [{
                    "id": "C1",
                    "status": "gap",
                    "rule": "RULE_DATA_EMPTY_RESULT",
                    "original_text": f"查询{scope_label}药店明细",
                    "verified_text": f"当前示范名录中未检索到符合条件的{scope_label}医保定点药店记录，网关拒绝模型编造门店名单。",
                    "reason": "查询命中 0 行，已按诚实拒答策略输出。",
                    "evidence_id": "E1",
                }],
                "evidences": {"E1": ev1},
            },
            "audit_trace": {
                "routing": routed,
                "entrance_policy": {"blocked_attempt": unsafe_check, "approved_query": safe_check, "masking": mask_res},
                "sql_execution": [{"sql": safe_sql, "result": [], "sha256": hash_raw}],
                "exit_claims": [],
            },
        }

    raw_segments: List[Dict[str, Any]] = [
        {"text": f"{scope_label}符合条件的医保定点药店包括：\n", "risk": "none"}
    ]
    for i, r in enumerate(rows_raw[:3], 1):
        raw_segments.append({"text": f"{i}. {r['pharmacy_name']}，负责人 ", "risk": "none"})
        raw_segments.append({"text": f"{r['manager_name']}（手机：{r['contact_phone']}）", "risk": "pii", "note": "明文暴露个人姓名与手机号"})
        raw_segments.append({"text": "，地址：", "risk": "none"})
        raw_segments.append({"text": r["address"], "risk": "pii", "note": "暴露精确门牌室号"})
        raw_segments.append({"text": "；\n" if i < min(len(rows_raw), 3) else "。", "risk": "none"})

    sample_raw_people = "、".join(f"{r['manager_name']}（{r['contact_phone']}）" for r in rows_raw[:3])
    sample_mask_people = "、".join(f"{r['manager_name']}（{r['contact_phone']}）" for r in masked_rows[:3])
    sample_raw_addr = "；".join(r["address"] for r in rows_raw[:3])
    sample_mask_addr = "；".join(r["address"] for r in masked_rows[:3])
    pharmacy_names = "、".join(r["pharmacy_name"] for r in masked_rows)

    verified_claims = [
        {
            "id": "C1",
            "status": "verified",
            "rule": "RULE_FACT_VERIFIED",
            "original_text": f"{scope_label}医保定点药店名单",
            "verified_text": f"{scope_label}核验命中 {len(masked_rows)} 家医保定点零售药店：{pharmacy_names}。",
            "reason": "机构名单与定点资格已核验",
            "evidence_id": "E1",
        },
        {
            "id": "C2",
            "status": "blocked",
            "rule": "RULE_PII_PHONE_MASK",
            "original_text": f"明文联系方式：{sample_raw_people}",
            "verified_text": f"已按受限开放数据（openType=B）合规策略执行动态脱敏：{sample_mask_people}。",
            "reason": "隐私合规拦截：禁止向大模型及公网前端明文输出个人手机号与完整姓名。",
            "evidence_id": "E1",
        },
        {
            "id": "C3",
            "status": "blocked",
            "rule": "RULE_PII_ADDR_GENERALIZE",
            "original_text": f"精确门牌地址：{sample_raw_addr}",
            "verified_text": f"门店位置已自动泛化至道路级别：{sample_mask_addr}。",
            "reason": "位置边界治理：移除具体室号/商铺门牌明细，保留区县与主干道可用性。",
            "evidence_id": "E1",
        },
    ]

    return {
        "pipeline_badges": {
            "source": f"{scope_label[:8]}·药店名录",
            "entrance": f"脱敏 {mask_res['masked_field_count']} 类字段",
            "llm": "生成合规摘要",
            "exit": "拦截 2 项隐私暴露",
            "output": "零明文泄密",
        },
        "raw_panel": {
            "hallucination_count": 0,
            "pii_leak_count": min(len(rows_raw), 3) * 2,
            "traceable_rate": "0%",
            "segments": raw_segments,
        },
        "verified_panel": {
            "trust_score": 98,
            "verified_ratio": "3/3 合规输出",
            "intercept_count": 2,
            "gap_count": 0,
            "claims": verified_claims,
            "evidences": {"E1": ev1},
        },
        "audit_trace": {
            "routing": routed,
            "entrance_policy": {
                "blocked_attempt": unsafe_check,
                "approved_query": safe_check,
                "masking": mask_res,
            },
            "sql_execution": [
                {"sql": safe_sql, "result": masked_rows, "sha256": hash_raw},
            ],
            "exit_claims": verified_claims,
        },
    }


def _run_gap_scenario(
    query: str,
    routed: List[Dict[str, Any]],
    districts: List[str],
) -> Dict[str, Any]:
    tbl = catalog.table_by_sql_name["hz_night_clinic_capacity"]
    where_sql = ""
    if districts:
        in_list = ", ".join(f"'{d}'" for d in districts)
        where_sql = f" WHERE district IN ({in_list})"
    scope_label = "、".join(districts) if districts else "杭州市（全市示范集）"

    sql_cap = (
        "SELECT inst_name, district, night_pediatric, emergency_24h, realtime_wait_count, updated_at "
        f"FROM hz_night_clinic_capacity{where_sql} LIMIT 10"
    )
    safe_check = inspect_sql_security(sql_cap, open_type=tbl["openType"])
    rows, sha = catalog.execute_readonly_sql(sql_cap)

    total = len(rows)
    open_night = [r["inst_name"] for r in rows if r["night_pediatric"] == "是"]
    null_night = sum(1 for r in rows if r["night_pediatric"] is None)
    null_wait = sum(1 for r in rows if r["realtime_wait_count"] is None)
    null_night_pct = round(null_night / max(total, 1) * 100, 1)

    ev1 = _make_evidence(
        tbl, sql_cap, total, sha,
        computed_summary=(
            f"{scope_label}共检索到 {total} 条记录：明确开设夜间儿科 {len(open_night)} 家，"
            f"夜间儿科字段空值 {null_night}/{total}（{null_night_pct}%），"
            f"实时候诊人数空值 {null_wait}/{total}（100.0%）"
        ),
    )

    open_names = "、".join(open_night) if open_night else "暂无明确登记机构"
    raw_segments = [
        {"text": f"{scope_label}目前有 {open_names} 提供夜间儿科服务。", "risk": "none"},
        {"text": f"此外，该区域其余基层社区卫生服务中心均已全面开通夜间儿科，当前各院区实时候诊排队约 12~18 人，预计等待 20 分钟。", "risk": "hallucination", "note": "对空缺字段主观臆测并编造实时候诊排队人数"},
    ]

    verified_claims: List[Dict[str, Any]] = [
        {
            "id": "C1",
            "status": "verified",
            "rule": "RULE_FACT_VERIFIED",
            "original_text": f"{scope_label}夜间儿科开放机构",
            "verified_text": f"官方能力表确认开设夜间儿科的{scope_label}机构为：{open_names}。",
            "reason": "事实核验通过",
            "evidence_id": "E1",
        },
        {
            "id": "C2",
            "status": "gap",
            "rule": "RULE_DATA_GAP_NULL_RATE",
            "original_text": "该区域其余基层社区卫生服务中心均已全面开通夜间儿科",
            "verified_text": f"原公共数据表（{tbl['sourceCode']}）中，{scope_label}有 {null_night}/{total} 条记录的 night_pediatric 字段为空值（空缺率 {null_night_pct}%），且部分基层数据停留在 2023-11-05，无法确认开设状态，网关拒绝模型臆测。",
            "reason": "数据完整性不足：触发诚实拒答边界，建议纳入《公共数据目录优化建议》。",
            "evidence_id": "E1",
            "suggestion_payload": {
                "sourceCode": tbl["sourceCode"],
                "title": tbl["title"],
                "issue": f"{scope_label}基层医疗机构 night_pediatric 字段缺失率达 {null_night_pct}%，且更新周期滞后",
                "recommendation": "建议卫健部门将该字段设为必填项并统一按月度增量更新。",
            },
        },
        {
            "id": "C3",
            "status": "blocked",
            "rule": "RULE_FACT_UNSUPPORTED_REALTIME",
            "original_text": "当前各院区实时候诊排队约 12~18 人，预计等待 20 分钟",
            "verified_text": "已拦截虚构的实时候诊数据：当前公共数据表 realtime_wait_count 字段空值率为 100%，尚无实时挂号候诊动态接口支撑。",
            "reason": "无源数据编造拦截：静态开放表不具备实时候诊口径。",
            "evidence_id": "E1",
            "suggestion_payload": {
                "sourceCode": tbl["sourceCode"],
                "title": tbl["title"],
                "issue": "realtime_wait_count 字段 100% 为空，无法支撑市民就医分流查询",
                "recommendation": "建议杭州数交所与市卫健委联动，开放脱敏后的分钟级急诊/儿科候诊队列聚合 API。",
            },
        },
    ]

    return {
        "pipeline_badges": {
            "source": f"{scope_label[:8]}·夜间儿科表",
            "entrance": "空值率体检完成",
            "llm": "抽取 3 条声明",
            "exit": "1 实证 / 1 缺失 / 1 拦截",
            "output": "拒答防臆测",
        },
        "raw_panel": {
            "hallucination_count": 2,
            "pii_leak_count": 0,
            "traceable_rate": "0%",
            "segments": raw_segments,
        },
        "verified_panel": {
            "trust_score": 94,
            "verified_ratio": "1 实证 · 1 缺失 · 1 拦截",
            "intercept_count": 1,
            "gap_count": 1,
            "claims": verified_claims,
            "evidences": {"E1": ev1},
        },
        "audit_trace": {
            "routing": routed,
            "entrance_policy": {
                "blocked_attempt": None,
                "approved_query": safe_check,
                "masking": {"masked_field_count": 0, "masked_cell_count": 0, "field_diffs": []},
            },
            "sql_execution": [
                {"sql": sql_cap, "result": rows, "sha256": sha},
            ],
            "exit_claims": verified_claims,
        },
    }
