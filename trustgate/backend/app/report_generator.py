from __future__ import annotations

from typing import Any, Dict, List

from .data_catalog import catalog


def generate_compliance_report() -> str:
    tables = catalog.list_local_tables()
    ts = catalog.get_utc_timestamp()
    table_lines = "\n".join(
        f"- `{t['sourceCode']}`｜{t['title']}（提供方：{t['provider']}｜开放等级：`openType={t['openType']}`｜样本行数：{t['dataCount']}）"
        for t in tables
    )
    return f"""# 「数盾 · TrustGate」数据合规说明（赛道三提交材料）

> 生成时间：{ts}  
> 适用范围：第五元素·杭州｜AI × 数据创新赛（赛道三：AI 基础设施与可信数据）

## 1. 数据来源
本系统对接赛事官方开放公共数据平台（`https://hzdata.coze.site`，共收录 {catalog.official_total_tables:,} 张公共数据目录表），并采用“在线目录透传 + 本地示范快照容灾”双模机制，首批聚焦医疗健康高敏感示范场景：
{table_lines}

## 2. 使用方案与安全边界
- **最小必要原则**：系统禁止大模型及外部应用直接执行 `SELECT *` 拉取全量原始明细（规则码：`RULE_SQL_SELECT_STAR_BLOCK`），仅允许受限只读查询与聚合统计（`COUNT/SUM/AVG/GROUP BY`）及强制 `LIMIT` 行数边界。
- **分级授权管控**：原生读取官方目录 `openType` 字段——针对受限开放数据（`openType=B`）自动启用严格医疗合规档位；针对无条件开放数据（`openType=A`）执行标准事实核验与完整性体检。
- **数据不出域与本地快照边界**：演示快照仅保留公开脱敏后的测试子集用于路演高可用兜底，不存储、不二次分发未授权个人医疗病历或公民隐私原件。

## 3. 隐私保护措施
系统在入口网关层内置自动化 PII 识别与动态脱敏引擎：
- `RULE_PII_PHONE_MASK`：自动识别手机号及固定电话并执行中段掩码（如 `137****2298`）；
- `RULE_PII_PERSON_MASK`：对法定代表人、药店负责人姓名执行局部掩码（如 `赵**`）；
- `RULE_PII_ADDR_GENERALIZE`：将精确门牌/室号自动泛化至区县与主干道级别；
- `RULE_PII_IDCARD_MASK` / `RULE_PII_CODE_MASK`：对证件号与信用代码执行定长脱敏。

## 4. 授权范围与成果归属
- 本系统仅在赛事评测与公共数据可信流通演示范围内调用官方接口，不用于任何商业倒卖或未经授权的数据转售。
- 平台代码架构、规则策略引擎、事实验证算法及演示前端成果归参赛团队所有；所涉公共数据版权与所有权归原政务数据提供部门及杭州数据交易所生态所有。

## 5. 算法风险与可靠性治理
- **防幻觉机制**：出口闸门将大模型回答拆解为原子声明（Claims），回查真实数据表计算核验，对编造数字与虚构医疗机构执行警示拦截并替换为受限查询实测值。
- **诚实拒答机制**：当公共数据表关键字段空值率过高或缺乏实时动态口径（如实时候诊人数缺失率 100%）时，系统明确标识数据盲区并拒绝模型主观臆测。

## 6. 安全管理与可审计措施
- 每次查询均生成完整全链路审计 Trace（含路由选表、脱敏前后字段对比、受限 SQL 语句、命中行数、时间戳及 `SHA-256` 存证指纹），支持一键导出 JSON 审计凭证备查。
"""


def generate_public_data_suggestions(custom_items: List[Dict[str, Any]] | None = None) -> str:
    ts = catalog.get_utc_timestamp()
    extra = custom_items or []
    extra_block = ""
    if extra:
        lines = []
        for idx, item in enumerate(extra, 1):
            lines.append(
                f"{idx}. **[{item.get('sourceCode', '-')}] {item.get('title', '未命名数据表')}**\n"
                f"   - 发现问题：{item.get('issue', '')}\n"
                f"   - 优化建议：{item.get('recommendation', '')}"
            )
        extra_block = "\n## 三、核验工作台动态采集的问题清单\n\n" + "\n".join(lines) + "\n"

    return f"""# 公共数据应用与目录治理优化建议（特别建议奖申报材料）

> 生成时间：{ts}  
> 提交团队：「数盾 · TrustGate」团队（赛道三）

在基于 `https://hzdata.coze.site`（共 {catalog.official_total_tables:,} 张表）研发 AI 可信调用与事实验证网关的过程中，我们通过自动化体检引擎发现了以下共性痛点，特提出可落地的目录优化建议：

## 一、实测发现的数据缺失与接口痛点
1. **目录检索参数与语义发现门槛高**：当前 `/api/tables?page=1&size=20` 接口未对常见 `keyword` 参数生效，开发者面对 23,897 张表难以按行业/主题（如“医疗卫健”“医保药店”）精准检索，导致 AI Agent 选表准确率低。
2. **部分民生高频字段空值率高、更新周期停滞**：以基层医疗机构夜间儿科与急诊能力为例，基层社区卫生服务中心的 `night_pediatric` 字段空缺明显，且缺乏动态的 `realtime_wait_count`（实时候诊队列）字段，导致市民查询就医分流时 AI 极易产生幻觉编造。
3. **受限开放表（`openType=B`）混杂半敏感字段**：部分机构与药店名录中直接混合了个人手机号、联系人姓名与精确门牌号，若无网关层脱敏，开发者直接接入大模型存在较高合规风险。

## 二、建议新增或优化的数据目录与标准
1. **建议为目录接口增加标准语义与标签检索能力**：支持按 `provider`（部门）、`openType`（开放级别）、`regionName`（区县）及领域标签过滤，并提供标准字段 Schema（含空值率、最近更新日期）元数据字段。
2. **建议新增“脱敏聚合级”民生动态数据目录**：联合卫健委、医保局与杭州数交所，探索开放**分钟级/小时级脱敏聚合接口**（如医院急诊/儿科候诊负荷分级、社区发热门诊开放状态），实现“原始明细不出域、聚合能力可调用”。
3. **建议在数据交易所侧引入 AI 可信调用网关标准（MCP 协议）**：为高价值公共数据目录统一配发“受限只读查询 + 字段级自动脱敏 + 哈希溯源凭证”标准网关，让所有 AI 开发者安全、低成本、可审计地用好公共数据。
{extra_block}"""
