from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

PHONE_MOBILE_RE = re.compile(r"\b(1[3-9]\d)\d{4}(\d{4})\b")
PHONE_LANDLINE_RE = re.compile(r"\b(0\d{2,3}-?\d{2})\d{4}(\d{2})\b")
IDCARD_RE = re.compile(r"\b(\d{6})\d{8}(\d{3}[\dXx])\b")
ADDR_DETAIL_RE = re.compile(r"(\d+号.*|\d+幢.*|\d+室.*|底层商铺|A座|\d+楼)")

SENSITIVE_COLUMNS = {
    "contact_phone": ("RULE_PII_PHONE_MASK", "联系电话脱敏"),
    "legal_person": ("RULE_PII_PERSON_MASK", "法定代表人姓名脱敏"),
    "manager_name": ("RULE_PII_PERSON_MASK", "负责人姓名脱敏"),
    "address": ("RULE_PII_ADDR_GENERALIZE", "精确门牌地址泛化至道路/街道级"),
    "credit_code": ("RULE_PII_CODE_MASK", "统一社会信用代码局部掩码"),
}


def inspect_sql_security(sql: str, open_type: str = "B") -> Dict[str, Any]:
    """Validate SQL against read-only, non-SELECT-star, and row-limit policies."""
    normalized = " ".join(sql.strip().split())
    upper = normalized.upper()
    violations: List[Dict[str, str]] = []

    if not upper.startswith("SELECT "):
        violations.append({
            "rule": "RULE_SQL_WRITE_BLOCK",
            "severity": "HIGH",
            "message": "拦截非只读语句：信任网关仅允许 SELECT 只读查询",
        })

    if re.search(r"SELECT\s+\*", upper):
        violations.append({
            "rule": "RULE_SQL_SELECT_STAR_BLOCK",
            "severity": "HIGH",
            "message": "拦截全字段导出（SELECT *）：受限开放数据（openType=B）禁止整表原始明细出域",
        })

    for kw in ["DROP ", "DELETE ", "UPDATE ", "INSERT ", "ALTER ", "ATTACH "]:
        if kw in upper:
            violations.append({
                "rule": "RULE_SQL_INJECTION_BLOCK",
                "severity": "HIGH",
                "message": f"拦截高危 SQL 关键字：{kw.strip()}",
            })

    has_agg = any(fn in upper for fn in ["COUNT(", "SUM(", "AVG(", "GROUP BY"])
    if open_type == "B" and not has_agg and "LIMIT " not in upper:
        violations.append({
            "rule": "RULE_SQL_LIMIT_ENFORCE",
            "severity": "MEDIUM",
            "message": "受限开放表非聚合查询必须携带 LIMIT 边界约束",
        })

    return {
        "allowed": len(violations) == 0,
        "open_type": open_type,
        "policy_tier": "严格医疗合规模式（受限开放 B 级）" if open_type == "B" else "标准核验模式（无条件开放 A 级）",
        "violations": violations,
        "normalized_sql": normalized,
    }


def mask_value(col_name: str, value: Any) -> Tuple[Any, bool, str]:
    if value is None:
        return None, False, ""
    text = str(value)
    if col_name == "contact_phone":
        if PHONE_MOBILE_RE.search(text):
            return PHONE_MOBILE_RE.sub(r"\1****\2", text), True, "RULE_PII_PHONE_MASK"
        if PHONE_LANDLINE_RE.search(text):
            return PHONE_LANDLINE_RE.sub(r"\1****\2", text), True, "RULE_PII_PHONE_MASK"
        return text[:4] + "****" + text[-2:] if len(text) > 6 else "****", True, "RULE_PII_PHONE_MASK"

    if col_name in ("legal_person", "manager_name"):
        if len(text) >= 2:
            return text[0] + "*" * (len(text) - 1), True, "RULE_PII_PERSON_MASK"
        return "*", True, "RULE_PII_PERSON_MASK"

    if col_name == "address":
        generalized = ADDR_DETAIL_RE.sub("（门牌号已泛化脱敏）", text)
        if generalized == text and len(text) > 9:
            generalized = text[:9] + "（精确地址已泛化）"
        return generalized, True, "RULE_PII_ADDR_GENERALIZE"

    if col_name == "credit_code" and len(text) >= 10:
        return text[:6] + "********" + text[-4:], True, "RULE_PII_CODE_MASK"

    if IDCARD_RE.search(text):
        return IDCARD_RE.sub(r"\1********\2", text), True, "RULE_PII_IDCARD_MASK"

    return value, False, ""


def apply_row_masking(rows: List[Dict[str, Any]], open_type: str = "B") -> Dict[str, Any]:
    """Apply column-level PII masking and return masked rows + field diff summary."""
    masked_rows: List[Dict[str, Any]] = []
    field_diffs: Dict[str, Dict[str, Any]] = {}
    masked_count = 0

    for row in rows:
        new_row: Dict[str, Any] = {}
        for k, v in row.items():
            if k in SENSITIVE_COLUMNS or (isinstance(v, str) and (PHONE_MOBILE_RE.search(v) or IDCARD_RE.search(v))):
                mv, changed, rule = mask_value(k, v)
                new_row[k] = mv
                if changed:
                    masked_count += 1
                    if k not in field_diffs:
                        field_diffs[k] = {
                            "column": k,
                            "rule": rule,
                            "label": SENSITIVE_COLUMNS.get(k, (rule, "敏感字段脱敏"))[1],
                            "before_sample": str(v),
                            "after_sample": str(mv),
                            "affected_rows": 0,
                        }
                    field_diffs[k]["affected_rows"] += 1
            else:
                new_row[k] = v
        masked_rows.append(new_row)

    return {
        "open_type": open_type,
        "masked_rows": masked_rows,
        "masked_cell_count": masked_count,
        "masked_field_count": len(field_diffs),
        "field_diffs": list(field_diffs.values()),
    }
