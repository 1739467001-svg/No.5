(() => {
  const state = {
    scenarios: [],
    activeScenarioId: "scenario_stat_verify",
    lastResult: null,
    activeAuditTab: "routing",
    suggestionCount: 0,
  };

  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  function showToast(msg) {
    const el = $("#toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(el._timer);
    el._timer = setTimeout(() => el.classList.add("hidden"), 2400);
  }

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  // 顶部导航 Tab 切换
  $$(".nav-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.tab;
      $$(".nav-tab").forEach((b) => b.classList.toggle("active", b === btn));
      $$(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${target}`));
      if (target === "integration") {
        renderIntegrationSnippets();
        refreshSuggestionCount();
      }
      if (target === "official") {
        loadOfficialMedical();
      }
    });
  });

  // 场景按钮绑定
  $$(".scenario-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const sid = btn.dataset.scenario;
      state.activeScenarioId = sid;
      $$(".scenario-btn").forEach((b) => b.classList.toggle("active", b === btn));
      const matched = state.scenarios.find((s) => s.id === sid);
      if (matched) {
        $("#queryInput").value = matched.query;
      }
      executeVerify(sid);
    });
  });

  $("#verifyForm").addEventListener("submit", (e) => {
    e.preventDefault();
    executeVerify(null);
  });

  // 审计抽屉折叠与 Tab
  $("#auditToggle").addEventListener("click", () => {
    const body = $("#auditBody");
    const isHidden = body.classList.toggle("hidden");
    $("#auditToggle").setAttribute("aria-expanded", String(!isHidden));
    $("#auditToggleHint").textContent = isHidden ? "展开明细 ▾" : "收起明细 ▴";
  });

  $$(".audit-tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.activeAuditTab = btn.dataset.audit;
      $$(".audit-tab").forEach((b) => b.classList.toggle("active", b === btn));
      renderAuditTab();
    });
  });

  // 证据溯源弹窗关闭
  $("#closeEvidenceModal").addEventListener("click", () => {
    $("#evidenceModal").classList.add("hidden");
  });
  $("#evidenceModal").addEventListener("click", (e) => {
    if (e.target.id === "evidenceModal") $("#evidenceModal").classList.add("hidden");
  });

  // 数据研究与分歧纪要弹窗控制
  $("#openResearchModalBtn").addEventListener("click", () => {
    $("#researchModal").classList.remove("hidden");
  });
  $("#closeResearchModal").addEventListener("click", () => {
    $("#researchModal").classList.add("hidden");
  });
  $("#researchModal").addEventListener("click", (e) => {
    if (e.target.id === "researchModal") $("#researchModal").classList.add("hidden");
  });
  $("#jumpToOfficialBtn").addEventListener("click", () => {
    $("#researchModal").classList.add("hidden");
    const tabBtn = $('.nav-tab[data-tab="official"]');
    if (tabBtn) tabBtn.click();
  });

  async function initApp() {
    try {
      const res = await fetch("/api/scenarios");
      const data = await res.json();
      state.scenarios = data.scenarios || [];
      if (data.official_total_tables) {
        $("#catalogMeta").textContent = `已接入官方目录 ${data.official_total_tables.toLocaleString()} 张表 · 医疗示范集就绪`;
      }
      if (state.scenarios.length > 0) {
        $("#queryInput").value = state.scenarios[0].query;
      }
      await executeVerify("scenario_stat_verify");
    } catch (err) {
      showToast("后端服务连接失败，请确认 FastAPI 已启动");
    }
  }

  function animatePipeline(badges) {
    const nodes = $$(".pipe-node");
    const keys = ["source", "entrance", "llm", "exit", "output"];
    nodes.forEach((n) => n.classList.remove("active", "alert"));

    keys.forEach((key, idx) => {
      setTimeout(() => {
        const node = nodes[idx];
        const txt = badges[key] || "-";
        $(`#badge-${key}`).textContent = txt;
        const isAlert = txt.includes("拦截") || txt.includes("修正") || txt.includes("脱敏");
        node.classList.add(isAlert ? "alert" : "active");
      }, idx * 120);
    });
  }

  async function executeVerify(forcedScenarioId) {
    const query = $("#queryInput").value.trim();
    if (!query) return;

    const btn = $("#runBtn");
    btn.disabled = true;
    btn.textContent = "核验中…";

    try {
      const res = await fetch("/api/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          query,
          scenario_id: forcedScenarioId,
          data_mode: "hybrid",
        }),
      });
      const data = await res.json();
      state.lastResult = data;
      animatePipeline(data.pipeline_badges || {});
      renderRawPanel(data.raw_panel);
      renderVerifiedPanel(data.verified_panel, data.meta);
      renderAuditTab();
    } catch (err) {
      showToast("核验请求异常，请检查服务状态");
    } finally {
      btn.disabled = false;
      btn.textContent = "执行可信核验";
    }
  }

  function renderRawPanel(raw) {
    const totalRisk = (raw.hallucination_count || 0) + (raw.pii_leak_count || 0);
    $("#rawRiskTag").textContent = totalRisk > 0 ? `检出 ${totalRisk} 处风险` : "未检出明显风险";
    $("#mRawHallucination").textContent = `${raw.hallucination_count || 0} 处`;
    $("#mRawPii").textContent = `${raw.pii_leak_count || 0} 处`;
    $("#mRawTrace").textContent = raw.traceable_rate || "0%";

    const notes = [];
    const htmlParts = (raw.segments || []).map((seg) => {
      if (seg.risk && seg.risk !== "none") {
        if (seg.note) notes.push(seg.note);
        return `<span class="raw-err" title="${escapeHtml(seg.note || "")}">${escapeHtml(seg.text)}</span>`;
      }
      return escapeHtml(seg.text);
    });

    let html = `<p class="raw-paragraph">${htmlParts.join("")}</p>`;
    if (notes.length > 0) {
      html += `<ul class="raw-risk-list">${notes.map((n) => `<li>• ${escapeHtml(n)}</li>`).join("")}</ul>`;
    }
    $("#rawContent").innerHTML = html;
  }

  function renderVerifiedPanel(ver, meta) {
    $("#verifiedStatusTag").textContent = `可信度 ${ver.trust_score}/100`;
    $("#mVerRatio").textContent = ver.verified_ratio || "-";
    $("#mVerIntercept").textContent = `${ver.intercept_count || 0} 处`;
    $("#mVerElapsed").textContent = `${meta?.elapsed_sec ?? "-"} s`;

    const statusLabels = {
      verified: "实证通过",
      blocked: "错误 / 违规已拦截",
      gap: "数据缺失 · 拒答边界",
    };

    const html = (ver.claims || [])
      .map((c, idx) => {
        const strikeHtml =
          c.status === "blocked" && c.original_text
            ? `<div class="claim-strike">${escapeHtml(c.original_text)}</div>`
            : "";

        const suggestBtn = c.suggestion_payload
          ? `<button class="suggest-btn" data-claim-idx="${idx}">+ 纳入公共数据优化建议</button>`
          : "";

        return `
          <div class="claim-item status-${c.status}">
            <div class="claim-top">
              <span class="claim-status-label">${statusLabels[c.status] || c.status}</span>
              <span class="claim-rule-code">${escapeHtml(c.rule || "")}</span>
            </div>
            ${strikeHtml}
            <p class="claim-text">${escapeHtml(c.verified_text)}</p>
            ${c.status !== "verified" ? `<p class="claim-reason">${escapeHtml(c.reason)}</p>` : ""}
            <div class="claim-actions">
              <button class="cite-btn" data-ev-id="${escapeHtml(c.evidence_id)}">溯源 ${idx + 1}</button>
              ${suggestBtn}
            </div>
          </div>
        `;
      })
      .join("");

    $("#verifiedContent").innerHTML = html;

    // 绑定溯源胶囊按钮
    $$("#verifiedContent .cite-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const ev = ver.evidences?.[btn.dataset.evId];
        if (ev) openEvidenceModal(ev);
      });
    });

    // 绑定纳入优化建议按钮
    $$("#verifiedContent .suggest-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const claim = ver.claims[Number(btn.dataset.claimIdx)];
        if (!claim?.suggestion_payload) return;
        const res = await fetch("/api/suggestions", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(claim.suggestion_payload),
        });
        const d = await res.json();
        state.suggestionCount = d.count || 0;
        btn.textContent = "已纳入优化建议清单";
        btn.disabled = true;
        showToast("已收录至《公共数据应用建议》报告");
      });
    });
  }

  function openEvidenceModal(ev) {
    $("#evTitle").textContent = ev.title || "官方公共数据证据溯源";
    let maskTable = "";
    if (ev.masking_diffs && ev.masking_diffs.length > 0) {
      maskTable = `
        <div style="margin-top:12px;">
          <div class="kv-key" style="margin-bottom:4px;">入口隐私脱敏对照</div>
          <table class="data-table">
            <thead><tr><th>字段</th><th>规则码</th><th>脱敏前样本</th><th>脱敏后输出</th></tr></thead>
            <tbody>
              ${ev.masking_diffs
                .map(
                  (m) => `<tr>
                    <td>${escapeHtml(m.column)}</td>
                    <td><code>${escapeHtml(m.rule)}</code></td>
                    <td style="color:#b91c1c;">${escapeHtml(m.before_sample)}</td>
                    <td>${escapeHtml(m.after_sample)}</td>
                  </tr>`
                )
                .join("")}
            </tbody>
          </table>
        </div>
      `;
    }

    $("#evidenceModalBody").innerHTML = `
      <div class="kv-grid">
        <div class="kv-key">官方目录编码</div><div class="kv-val"><code>${escapeHtml(ev.sourceCode)}</code></div>
        <div class="kv-key">数据提供部门</div><div class="kv-val">${escapeHtml(ev.provider)}（${escapeHtml(ev.regionName)}）</div>
        <div class="kv-key">官方开放等级</div><div class="kv-val">openType = ${escapeHtml(ev.openType)}（${ev.openType === "B" ? "受限开放" : "无条件开放"}）</div>
        <div class="kv-key">命中记录数</div><div class="kv-val">${ev.hit_rows} 条</div>
        <div class="kv-key">实证核验摘要</div><div class="kv-val">${escapeHtml(ev.computed_summary)}</div>
        <div class="kv-key">核验时间戳</div><div class="kv-val">${escapeHtml(ev.timestamp)}</div>
        <div class="kv-key">存证指纹 SHA-256</div><div class="kv-val"><code>${escapeHtml(ev.sha256)}</code></div>
      </div>
      <div class="kv-key" style="margin-bottom:4px;">受限只读查询语句（SQL）</div>
      <pre class="code-block">${escapeHtml(ev.restricted_sql)}</pre>
      ${maskTable}
    `;
    $("#evidenceModal").classList.remove("hidden");
  }

  function renderAuditTab() {
    const trace = state.lastResult?.audit_trace;
    const el = $("#auditPanelContent");
    if (!trace) {
      el.innerHTML = "<p class='placeholder-text'>暂无审计记录</p>";
      return;
    }

    if (state.activeAuditTab === "routing") {
      el.innerHTML = `
        <table class="data-table">
          <thead><tr><th>官方编码</th><th>数据表名称</th><th>提供部门</th><th>开放级别</th><th>路由匹配度</th></tr></thead>
          <tbody>
            ${trace.routing
              .map(
                (r) => `<tr>
                  <td><code>${escapeHtml(r.sourceCode)}</code></td>
                  <td>${escapeHtml(r.title)}</td>
                  <td>${escapeHtml(r.provider)}</td>
                  <td>${escapeHtml(r.openType)}</td>
                  <td>${Math.round(r.similarity * 100)}%</td>
                </tr>`
              )
              .join("")}
          </tbody>
        </table>
      `;
      return;
    }

    if (state.activeAuditTab === "entrance") {
      const ep = trace.entrance_policy;
      const blockedHtml = ep.blocked_attempt
        ? `<div style="margin-bottom:10px;padding:10px;background:#fef2f2;border:1px solid #fecaca;border-radius:4px;color:#b91c1c;">
             <strong>已拦截越权尝试：</strong><code>${escapeHtml(ep.blocked_attempt.normalized_sql)}</code><br/>
             ${ep.blocked_attempt.violations.map((v) => `[${escapeHtml(v.rule)}] ${escapeHtml(v.message)}`).join("<br/>")}
           </div>`
        : "";
      el.innerHTML = `
        ${blockedHtml}
        <div><strong>放行受限语句：</strong><code>${escapeHtml(ep.approved_query?.normalized_sql || "")}</code></div>
        <div style="margin-top:6px;color:#475569;">策略档位：${escapeHtml(ep.approved_query?.policy_tier || "")}｜脱敏字段数：${ep.masking?.masked_field_count || 0}</div>
      `;
      return;
    }

    if (state.activeAuditTab === "sql") {
      el.innerHTML = `<pre class="code-block">${escapeHtml(JSON.stringify(trace.sql_execution, null, 2))}</pre>`;
      return;
    }

    el.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
        <span>完整审计凭证（JSON）</span>
        <button class="btn-secondary" id="downloadAuditJsonBtn">下载审计 JSON</button>
      </div>
      <pre class="code-block">${escapeHtml(JSON.stringify(state.lastResult, null, 2))}</pre>
    `;
    $("#downloadAuditJsonBtn").addEventListener("click", () => {
      const blob = new Blob([JSON.stringify(state.lastResult, null, 2)], { type: "application/json" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = `trustgate_audit_${Date.now()}.json`;
      a.click();
    });
  }

  // 接入与合规中心逻辑
  function renderIntegrationSnippets() {
    const origin = window.location.origin;
    const mcpCfg = {
      mcpServers: {
        "trustgate-public-data": {
          transport: "http-jsonrpc",
          url: `${origin}/mcp/rpc`,
          tools: [
            "trustgate_search_catalog",
            "trustgate_governed_query",
            "trustgate_verify_claims",
          ],
        },
      },
    };
    $("#mcpConfigCode").textContent = JSON.stringify(mcpCfg, null, 2);
    $("#curlConfigCode").textContent =
      `curl -X POST "${origin}/api/verify" \\\n` +
      `  -H "Content-Type: application/json" \\\n` +
      `  -d '{"query":"统计西湖区三甲公立医院数量与床位数","scenario_id":"scenario_stat_verify"}'`;
  }

  async function refreshSuggestionCount() {
    try {
      const res = await fetch("/api/suggestions");
      const d = await res.json();
      $("#suggestionCounter").innerHTML = `当前工作台已采集数据缺失建议：<strong>${d.count || 0}</strong> 条`;
    } catch (_) {}
  }

  $("#copyMcpBtn").addEventListener("click", () => {
    navigator.clipboard.writeText($("#mcpConfigCode").textContent);
    showToast("MCP 接入配置已复制");
  });

  $("#copyCurlBtn").addEventListener("click", () => {
    navigator.clipboard.writeText($("#curlConfigCode").textContent);
    showToast("REST API 调用命令已复制");
  });

  $("#testMcpBtn").addEventListener("click", async () => {
    const wrap = $("#mcpTestResultWrap");
    wrap.classList.remove("hidden");
    $("#mcpTestResult").textContent = "正在调用 /mcp/rpc (tools/call -> trustgate_governed_query)...";
    const res = await fetch("/mcp/rpc", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "trustgate_governed_query",
          arguments: {
            sql: "SELECT pharmacy_name, manager_name, contact_phone, address FROM hz_med_pharmacies WHERE district = '西湖区' LIMIT 3",
            open_type: "B",
          },
        },
      }),
    });
    const data = await res.json();
    $("#mcpTestResult").textContent = JSON.stringify(data, null, 2);
    showToast("MCP 实时调用验证成功");
  });

  $("#previewComplianceBtn").addEventListener("click", async () => {
    const res = await fetch("/api/reports/compliance");
    $("#reportPreview").textContent = await res.text();
  });

  $("#previewSuggestionsBtn").addEventListener("click", async () => {
    const res = await fetch("/api/reports/suggestions");
    $("#reportPreview").textContent = await res.text();
  });

  // 入口安全沙箱：越权 SQL 攻防演练
  $$(".sql-preset-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      $("#sqlSandboxInput").value = btn.dataset.sql;
      runSqlSandbox();
    });
  });

  $("#runSqlSandboxBtn").addEventListener("click", runSqlSandbox);

  async function runSqlSandbox() {
    const sql = $("#sqlSandboxInput").value.trim();
    if (!sql) return;
    const box = $("#sqlSandboxResult");
    box.classList.remove("hidden");
    box.innerHTML = "<span style='color:#64748b;'>正在执行入口安全策略校验…</span>";
    try {
      const res = await fetch("/api/sql-sandbox", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ sql, open_type: "B" }),
      });
      const data = await res.json();
      if (!data.allowed) {
        const vHtml = (data.policy_check?.violations || [])
          .map((v) => `<div><strong>[${escapeHtml(v.rule)}]</strong> ${escapeHtml(v.message)}</div>`)
          .join("");
        box.innerHTML = `
          <div class="sandbox-blocked">
            <div style="font-weight:600;margin-bottom:4px;">网关红牌拦截（策略档位：${escapeHtml(data.policy_check?.policy_tier || "B 级")}）</div>
            ${vHtml}
          </div>
        `;
      } else {
        const cols = data.rows.length > 0 ? Object.keys(data.rows[0]) : [];
        const tableHtml = cols.length > 0
          ? `<table class="data-table"><thead><tr>${cols.map((c) => `<th>${escapeHtml(c)}</th>`).join("")}</tr></thead><tbody>${data.rows
              .map((r) => `<tr>${cols.map((c) => `<td>${escapeHtml(r[c])}</td>`).join("")}</tr>`)
              .join("")}</tbody></table>`
          : "<div style='color:#64748b;'>查询放行，命中 0 条记录。</div>";
        box.innerHTML = `
          <div class="sandbox-allowed">
            <div style="font-size:12px;color:#0f2a4a;font-weight:600;margin-bottom:6px;">
              策略放行（动态脱敏 ${data.masking?.masked_field_count || 0} 类字段 / ${data.masking?.masked_cell_count || 0} 处单元格｜SHA-256: <code>${escapeHtml(data.sha256 || "")}</code>）
            </div>
            ${tableHtml}
          </div>
        `;
      }
    } catch (err) {
      box.innerHTML = "<div class='sandbox-blocked'>沙箱请求异常，请确认服务正常运行</div>";
    }
  }

  let officialLoaded = false;
  let officialTables = [];

  function formatRowCount(n) {
    if (!n && n !== 0) return "-";
    if (n >= 1e8) return (n / 1e8).toFixed(2) + " 亿";
    if (n >= 1e4) return (n / 1e4).toFixed(1) + " 万";
    return String(n);
  }

  async function loadOfficialMedical() {
    if (officialLoaded) return;
    try {
      const res = await fetch("/api/official-medical");
      const data = await res.json();
      officialLoaded = true;
      officialTables = data.tables || [];
      $("#officialSummaryText").textContent =
        `已从 ${data.source_platform} 筛出 ${data.total_medical_found} 张医疗健康相关表，深度体检浙江省卫健委 ${data.downloaded_sample_count} 张核心受限开放表（openType=B）`;

      const tbody = $("#officialTableList tbody");
      tbody.innerHTML = officialTables
        .map(
          (t, i) => `
          <tr class="${t.has_sample ? "official-row-clickable" : ""}" data-off-idx="${i}">
            <td><strong>${escapeHtml(t.title)}</strong><div style="font-size:11px;color:#64748b;"><code>${escapeHtml(t.sourceCode)}</code></div></td>
            <td>${escapeHtml((t.provider || "").replace("省政府机构/", ""))}</td>
            <td><code>${escapeHtml(t.openType || "-")}</code></td>
            <td>${formatRowCount(t.dataCount)}</td>
            <td>${t.has_sample ? '<span class="tag-verified">已体检</span>' : '<span style="color:#94a3b8;font-size:11px;">目录</span>'}</td>
          </tr>`
        )
        .join("");

      $$("#officialTableList tbody tr[data-off-idx]").forEach((tr) => {
        tr.addEventListener("click", () => {
          const item = officialTables[Number(tr.dataset.offIdx)];
          if (!item?.has_sample) return;
          $$("#officialTableList tbody tr").forEach((r) => r.classList.remove("official-row-active"));
          tr.classList.add("official-row-active");
          renderOfficialDetail(item);
        });
      });

      const firstWithSample = officialTables.findIndex((t) => t.has_sample);
      if (firstWithSample >= 0) {
        const firstTr = $(`#officialTableList tbody tr[data-off-idx="${firstWithSample}"]`);
        if (firstTr) firstTr.classList.add("official-row-active");
        renderOfficialDetail(officialTables[firstWithSample]);
      }
    } catch (err) {
      showToast("加载官方医疗目录失败");
    }
  }

  function renderOfficialDetail(item) {
    const s = item.sample;
    $("#offDetailTitle").textContent = item.title;
    $("#offDetailMeta").textContent = `官方编码：${item.sourceCode} ｜ 提供方：${item.provider} ｜ 数据总量：${Number(item.dataCount || 0).toLocaleString()} 行 ｜ openType=${item.openType}`;

    const showCols = s.headers.slice(0, 6);
    const rowsHtml = s.preview_rows
      .map(
        (r) =>
          `<tr>${showCols
            .map((_, idx) => {
              const v = r[idx];
              if (v === null || v === "") return `<td style="color:#92400e;background:#fffbeb;">NULL</td>`;
              if (String(v).includes("*")) return `<td style="color:#b91c1c;background:#fef2f2;">${escapeHtml(v)}</td>`;
              return `<td>${escapeHtml(v)}</td>`;
            })
            .join("")}</tr>`
      )
      .join("");

    $("#offDetailBody").innerHTML = `
      <div class="metric-strip" style="border:1px solid #e2e8f0;border-radius:4px;margin-bottom:12px;">
        <div class="metric-item"><span class="metric-label">字段总数</span><span class="metric-val primary">${s.headers.length} 列</span></div>
        <div class="metric-item"><span class="metric-label">静态 *** 掩码率</span><span class="metric-val danger">${s.masked_cell_rate}%</span></div>
        <div class="metric-item"><span class="metric-label">字段空值率</span><span class="metric-val ${s.null_cell_rate > 0 ? "danger" : ""}">${s.null_cell_rate}%</span></div>
      </div>
      <div style="font-size:12px;color:#475569;margin-bottom:10px;">
        <strong>被静态打码字段（${s.masked_columns.length} 列）：</strong>${escapeHtml(s.masked_columns.join("、") || "无")}<br/>
        <strong>检出空值字段（${s.null_columns.length} 列）：</strong><span style="color:${s.null_columns.length > 0 ? "#b91c1c" : "#475569"};">${escapeHtml(s.null_columns.join("、") || "无")}</span>
      </div>
      <div style="font-size:12px;font-weight:600;color:#1e293b;margin-bottom:6px;">官方前 5 行真实预览（展示前 6 列，红底为静态掩码、黄底为空值）</div>
      <div style="overflow-x:auto;">
        <table class="data-table">
          <thead><tr>${showCols.map((h) => `<th>${escapeHtml(h)}</th>`).join("")}</tr></thead>
          <tbody>${rowsHtml}</tbody>
        </table>
      </div>
    `;
  }

  initApp();
})();
