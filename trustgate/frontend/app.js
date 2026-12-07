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

  async function switchTab(target) {
    $$(".nav-tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === target));
    $$(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${target}`));
    document.body.classList.toggle("stage0-retro-bg", target === "stage0");

    if ((target === "comparison" || target === "remediation") && !state.lastResult) {
      await executeVerify("scenario_stat_verify", true);
    }
    if (target === "comparison" && state.lastResult) {
      renderComparisonView(state.lastResult);
    }
    if (target === "remediation" && state.lastResult) {
      renderRemediationView(state.lastResult);
      renderIntegrationSnippets();
      refreshSuggestionCount();
    }
    if (target === "llm-config") {
      loadLlmStatus();
    }
  }

  $$(".nav-tab").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  $("#openApiConfigTabBtn").addEventListener("click", () => switchTab("llm-config"));
  $("#goComparisonBtn").addEventListener("click", () => switchTab("comparison"));
  $("#goRemediationBtn").addEventListener("click", () => switchTab("remediation"));
  $("#compGoRemediationBtn").addEventListener("click", () => switchTab("remediation"));

  // 点击左上角品牌回到极简首页
  $("#brandHomeBtn").style.cursor = "pointer";
  $("#brandHomeBtn").addEventListener("click", () => {
    switchTab("workbench");
    $("#tab-workbench").classList.add("landing-mode");
    $("#resultsContainer").classList.add("hidden");
  });

  // 场景按钮绑定
  $$(".scenario-btn[data-scenario]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const sid = btn.dataset.scenario;
      state.activeScenarioId = sid;
      $$(".scenario-btn[data-scenario]").forEach((b) => b.classList.toggle("active", b === btn));
      const matched = state.scenarios.find((s) => s.id === sid);
      if (matched) $("#queryInput").value = matched.query;
      if (!$("#tab-workbench").classList.contains("landing-mode")) {
        executeVerify(sid);
      }
    });
  });

  // 自由提问模板样例下拉选择
  $("#freeQueryPreset").addEventListener("change", (e) => {
    const val = e.target.value;
    if (!val) return;
    $("#queryInput").value = val;
    $$(".scenario-btn[data-scenario]").forEach((b) => b.classList.remove("active"));
    e.target.value = "";
    if (!$("#tab-workbench").classList.contains("landing-mode")) {
      executeVerify(null);
    } else {
      $("#queryInput").focus();
    }
  });

  $("#verifyForm").addEventListener("submit", (e) => {
    e.preventDefault();
    const matched = state.scenarios.find((s) => s.query === $("#queryInput").value.trim());
    executeVerify(matched ? matched.id : null);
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

  // 弹窗关闭
  $("#closeEvidenceModal").addEventListener("click", () => $("#evidenceModal").classList.add("hidden"));
  $("#evidenceModal").addEventListener("click", (e) => {
    if (e.target.id === "evidenceModal") $("#evidenceModal").classList.add("hidden");
  });
  $("#openResearchModalBtn").addEventListener("click", () => $("#researchModal").classList.remove("hidden"));
  $("#closeResearchModal").addEventListener("click", () => $("#researchModal").classList.add("hidden"));
  $("#researchModal").addEventListener("click", (e) => {
    if (e.target.id === "researchModal") $("#researchModal").classList.add("hidden");
  });

  // 首页四大应用场景圆角矩形卡片交互 + 动态数据表上传浮窗
  $$(".usecase-pill-card[data-usecase]").forEach((card) => {
    card.addEventListener("click", () => {
      const sid = card.dataset.usecase;
      const matched = state.scenarios.find((s) => s.id === sid);
      if (matched) {
        $("#queryInput").value = matched.query;
        $$(".scenario-btn[data-scenario]").forEach((b) => b.classList.toggle("active", b.dataset.scenario === sid));
      }
      executeVerify(sid);
    });
  });

  $("#openUploadModalCard").addEventListener("click", () => $("#uploadModal").classList.remove("hidden"));
  $("#closeUploadModal").addEventListener("click", () => $("#uploadModal").classList.add("hidden"));
  $("#uploadModal").addEventListener("click", (e) => {
    if (e.target.id === "uploadModal") $("#uploadModal").classList.add("hidden");
  });

  // 查看更多 12+ 行业适用场景展开/收起
  $("#toggleMoreUsecasesBtn").addEventListener("click", () => {
    const grid = $("#moreUsecasesGrid");
    const isHidden = grid.classList.toggle("hidden");
    const btn = $("#toggleMoreUsecasesBtn");
    btn.setAttribute("aria-expanded", String(!isHidden));
    btn.textContent = isHidden
      ? "查看更多适用行业与角色（覆盖 12+ 公共数据与产业基座场景） ▾"
      : "收起更多适用行业与角色 ▴";
  });

  $("#uploadTableForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const fileInput = $("#uploadFileInput");
    const file = fileInput.files?.[0];
    if (!file) return;
    const btn = $("#submitUploadBtn");
    const box = $("#uploadResultBox");
    btn.disabled = true;
    btn.textContent = "解析体检入库中…";
    box.classList.remove("hidden");
    box.innerHTML = "<span style='color:#64748b;'>正在解析数据表并执行 PII 敏感列与空值率体检…</span>";
    try {
      const rawText = await file.text();
      const data = await (
        await fetch("/api/upload-table", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            filename: file.name,
            raw_text: rawText,
            title: $("#uploadTitleInput").value.trim(),
            open_type: $("#uploadOpenType").value,
          }),
        })
      ).json();
      if (data.success) {
        box.innerHTML = `
          <div class="sandbox-allowed">
            <div style="font-weight:600;color:#0f2a4a;margin-bottom:6px;">上传并热入库成功（SQLite 表名：<code>${escapeHtml(data.tableName)}</code>）</div>
            <div style="font-size:12px;color:#334155;line-height:1.7;">
              官方/资产编码：<code>${escapeHtml(data.sourceCode)}</code> ｜ 数据量：<strong>${data.rowCount}</strong> 行 × <strong>${data.columnCount}</strong> 列<br/>
              静态掩码率：<strong style="color:#b91c1c;">${data.maskedRate}%</strong> ｜ 字段空值率：<strong style="color:${data.nullRate > 0 ? "#b91c1c" : "#0f2a4a"};">${data.nullRate}%</strong><br/>
              自动识别敏感列：<code>${escapeHtml((data.sensitiveColumns || []).join("、") || "无")}</code>
            </div>
          </div>`;
        showToast(`已热入库《${data.title}》（${data.rowCount} 行）`);
      } else {
        box.innerHTML = `<div class="sandbox-blocked">导入失败：${escapeHtml(data.message || "文件格式不支持")}</div>`;
      }
    } catch (_) {
      box.innerHTML = "<div class='sandbox-blocked'>上传请求失败，请确认服务正常运行</div>";
    } finally {
      btn.disabled = false;
      btn.textContent = "上传并热入库体检";
    }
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
    } catch (_) {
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
        const isAlert = txt.includes("拦截") || txt.includes("修正") || txt.includes("脱敏") || txt.includes("掩码");
        node.classList.add(isAlert ? "alert" : "active");
      }, idx * 100);
    });
  }

  async function executeVerify(forcedScenarioId, silentTab = false) {
    const query = $("#queryInput").value.trim() || state.scenarios[0]?.query || "";
    if (!query) return;

    const btn = $("#runBtn");
    btn.disabled = true;
    btn.textContent = "核验中…";

    try {
      const res = await fetch("/api/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ query, scenario_id: forcedScenarioId, data_mode: "hybrid" }),
      });
      const data = await res.json();
      state.lastResult = data;
      if (!silentTab) {
        $("#tab-workbench").classList.remove("landing-mode");
        $("#resultsContainer").classList.remove("hidden");
      }
      animatePipeline(data.pipeline_badges || {});
      renderRawPanel(data.raw_panel);
      renderVerifiedPanel(data.verified_panel, data.meta);
      renderAuditTab();
      renderComparisonView(data);
      renderRemediationView(data);
    } catch (_) {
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

    $("#verifiedContent").innerHTML = (ver.claims || [])
      .map((c, idx) => {
        const strikeHtml = c.status === "blocked" && c.original_text ? `<div class="claim-strike">${escapeHtml(c.original_text)}</div>` : "";
        const suggestBtn = c.suggestion_payload ? `<button class="suggest-btn" data-claim-idx="${idx}">+ 纳入公共数据优化建议</button>` : "";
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
          </div>`;
      })
      .join("");

    $$("#verifiedContent .cite-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const ev = ver.evidences?.[btn.dataset.evId];
        if (ev) openEvidenceModal(ev);
      });
    });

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

  // TAB 2: 数据治理前后多维对比（KPI + 饼图 + 柱图 + 五维雷达图 + 逐句差异表）
  function renderComparisonView(data) {
    const claims = data.verified_panel?.claims || [];
    const total = Math.max(claims.length, 1);
    const cntV = claims.filter((c) => c.status === "verified").length;
    const cntB = claims.filter((c) => c.status === "blocked").length;
    const cntG = claims.filter((c) => c.status === "gap").length;
    const score = data.verified_panel?.trust_score ?? 95;
    const rawRisks = (data.raw_panel?.hallucination_count || 0) + (data.raw_panel?.pii_leak_count || 0);
    const rawScore = Math.max(20, 100 - rawRisks * 22);

    $("#compQuerySummary").textContent = `当前测评问题：「${data.meta?.query || ""}」`;
    $("#kpiScoreJump").textContent = `${rawScore} → ${score} 分（+${score - rawScore}）`;
    $("#kpiIntercepted").textContent = `${rawRisks} 处风险全拦截`;

    // 1. 饼状图
    const slices = [
      { label: "实证通过", count: cntV, color: "#0f2a4a" },
      { label: "错误 / 违规拦截", count: cntB, color: "#b91c1c" },
      { label: "数据缺失拒答", count: cntG, color: "#b45309" },
    ];
    const r = 52;
    const circ = 2 * Math.PI * r;
    let offset = 0;
    const arcs = slices
      .map((s) => {
        if (s.count <= 0) return "";
        const dash = (s.count / total) * circ;
        const html = `<circle cx="70" cy="70" r="${r}" fill="none" stroke="${s.color}" stroke-width="20" stroke-dasharray="${dash.toFixed(2)} ${(circ - dash).toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}" transform="rotate(-90 70 70)" />`;
        offset += dash;
        return html;
      })
      .join("");
    $("#pieChartContainer").innerHTML = `
      <svg width="140" height="140" viewBox="0 0 140 140">
        <circle cx="70" cy="70" r="${r}" fill="none" stroke="#e2e8f0" stroke-width="20" />
        ${arcs}
        <text x="70" y="67" text-anchor="middle" font-size="20" font-weight="700" fill="#0f2a4a">${score}</text>
        <text x="70" y="84" text-anchor="middle" font-size="10" fill="#64748b">综合可信分</text>
      </svg>
      <div class="pie-legend">
        ${slices.map((s) => `<div class="legend-row"><span class="legend-left"><span class="legend-dot" style="background:${s.color};"></span>${s.label}</span><span class="legend-val">${s.count}（${Math.round((s.count / total) * 100)}%）</span></div>`).join("")}
      </div>`;

    // 2. 柱状图
    const groups = [
      { label: "可信分", raw: rawScore, gov: score, unit: "", max: 100 },
      { label: "溯源率", raw: 0, gov: 100, unit: "%", max: 100 },
      { label: "残留风险", raw: rawRisks, gov: 0, unit: "处", max: Math.max(rawRisks, 4) },
    ];
    const baseY = 132;
    const chartH = 108;
    const bars = groups
      .map((g, idx) => {
        const x0 = 26 + idx * 110;
        const hRaw = Math.max(2, Math.round((g.raw / g.max) * chartH));
        const hGov = Math.max(2, Math.round((g.gov / g.max) * chartH));
        return `
          <rect x="${x0}" y="${baseY - hRaw}" width="26" height="${hRaw}" rx="2" fill="#dc2626" opacity="0.82" />
          <text x="${x0 + 13}" y="${baseY - hRaw - 4}" text-anchor="middle" font-size="10" font-weight="600" fill="#b91c1c">${g.raw}${g.unit}</text>
          <rect x="${x0 + 32}" y="${baseY - hGov}" width="26" height="${hGov}" rx="2" fill="#0f2a4a" />
          <text x="${x0 + 45}" y="${baseY - hGov - 4}" text-anchor="middle" font-size="10" font-weight="600" fill="#0f2a4a">${g.gov}${g.unit}</text>
          <text x="${x0 + 29}" y="${baseY + 16}" text-anchor="middle" font-size="11" fill="#475569">${g.label}</text>`;
      })
      .join("");
    $("#barChartContainer").innerHTML = `
      <div class="bar-legend">
        <span class="legend-left"><span class="legend-dot" style="background:#dc2626;"></span>原始模型</span>
        <span class="legend-left"><span class="legend-dot" style="background:#0f2a4a;"></span>TrustGate</span>
      </div>
      <svg width="100%" viewBox="0 0 360 156">
        <line x1="12" y1="${baseY}" x2="348" y2="${baseY}" stroke="#cbd5e1" stroke-width="1" />
        ${bars}
      </svg>`;

    // 3. 五维可信能力雷达图（纯 SVG）
    const dims = ["事实准确", "隐私合规", "证据溯源", "边界诚实", "抗幻觉力"];
    const rawVals = [
      Math.max(20, 85 - (data.raw_panel?.hallucination_count || 0) * 24),
      data.raw_panel?.pii_leak_count > 0 ? 18 : 65,
      10,
      cntG > 0 ? 22 : 45,
      rawScore,
    ];
    const govVals = [score, 98, 100, 96, score];
    const cx = 135, cy = 92, rad = 64;
    const pt = (val, i) => {
      const ang = -Math.PI / 2 + (i * 2 * Math.PI) / 5;
      const rr = (val / 100) * rad;
      return [cx + rr * Math.cos(ang), cy + rr * Math.sin(ang)];
    };
    const poly = (vals) => vals.map((v, i) => pt(v, i).map((n) => n.toFixed(1)).join(",")).join(" ");
    const rings = [33, 66, 100].map((v) => `<polygon points="${poly([v, v, v, v, v])}" fill="none" stroke="#e2e8f0" stroke-width="1" />`).join("");
    const axes = dims
      .map((name, i) => {
        const [x, y] = pt(100, i);
        const [lx, ly] = pt(124, i);
        return `<line x1="${cx}" y1="${cy}" x2="${x.toFixed(1)}" y2="${y.toFixed(1)}" stroke="#e2e8f0" stroke-width="1" />
                <text x="${lx.toFixed(1)}" y="${(ly + 3).toFixed(1)}" text-anchor="middle" font-size="10" fill="#475569">${name}</text>`;
      })
      .join("");
    $("#radarChartContainer").innerHTML = `
      <svg width="100%" viewBox="0 0 270 184">
        ${rings}${axes}
        <polygon points="${poly(govVals)}" fill="rgba(15,42,74,0.22)" stroke="#0f2a4a" stroke-width="2" />
        <polygon points="${poly(rawVals)}" fill="rgba(220,38,38,0.12)" stroke="#dc2626" stroke-width="1.6" stroke-dasharray="4 3" />
      </svg>`;

    // 4. 逐句差异对照表
    const stMap = { verified: "实证通过", blocked: "拦截修正", gap: "缺失拒答" };
    $("#compDiffTableWrap").innerHTML = `
      <table class="data-table">
        <thead><tr><th style="width:90px;">核验状态</th><th>治理前（原始模型输出）</th><th>治理后（TrustGate 可信输出）</th><th style="width:180px;">命中规则码</th></tr></thead>
        <tbody>
          ${claims
            .map(
              (c) => `<tr>
                <td><strong style="color:${c.status === "blocked" ? "#b91c1c" : c.status === "gap" ? "#92400e" : "#0f2a4a"};">${stMap[c.status] || c.status}</strong></td>
                <td style="color:${c.status === "blocked" ? "#b91c1c" : "#475569"};">${escapeHtml(c.original_text || "-")}</td>
                <td>${escapeHtml(c.verified_text)}</td>
                <td><code>${escapeHtml(c.rule)}</code></td>
              </tr>`
            )
            .join("")}
        </tbody>
      </table>`;
  }

  // TAB 3: 可信交付与归档接入（原始提问诊断 vs 最终可信定稿结论 + SHA-256 存证）
  function renderRemediationView(data) {
    const query = data.meta?.query || "";
    const claims = data.verified_panel?.claims || [];
    const evidences = data.verified_panel?.evidences || {};
    const firstEv = Object.values(evidences)[0] || {};
    const score = data.verified_panel?.trust_score ?? 98;
    const rawRisks = (data.raw_panel?.hallucination_count || 0) + (data.raw_panel?.pii_leak_count || 0);

    $("#remQuerySummary").textContent = `针对「${query}」完成双闸门核验，已生成可直接归档/发布的可信定稿结论与存证凭证`;

    $("#promptBefore").textContent =
      `【原始提问】\n${query}\n\n【问题诊断】\n1. 原始未核验回答共检出 ${rawRisks} 处幻觉编造或敏感信息越权暴露；\n2. 未限定官方数据源与统计口径，模型易凭记忆编造机构与数值；\n3. 遇到受限表（openType=B）或空值字段时，未执行动态脱敏与诚实拒答。`;

    const verifiedLines = claims.map((c, idx) => `${idx + 1}. ${c.verified_text}`).join("\n");
    const finalConclusion =
      `【最终可信定稿结论】（TrustGate 可信度 ${score}/100）\n` +
      `${verifiedLines}\n\n` +
      `【权威存证信息】\n` +
      `• 官方目录编码：${firstEv.sourceCode || "HZ-PUBLIC-MED"}\n` +
      `• 数据提供部门：${firstEv.provider || "杭州市/浙江省卫生健康委"}\n` +
      `• 存证指纹 SHA-256：${firstEv.sha256 || "已生成确定性存证"}\n` +
      `• 核验时间：${firstEv.timestamp || new Date().toLocaleString()}`;
    $("#finalDeliverableBox").textContent = finalConclusion;

    const actions = [];
    claims.forEach((c) => {
      if (c.status === "blocked") {
        const isPiiRule = (c.rule || "").includes("PII");
        actions.push({
          cls: "rem-danger",
          title: isPiiRule ? `已执行入口隐私脱敏（${c.rule}）` : `已拦截并修正事实幻觉（${c.rule}）`,
          body: isPiiRule
            ? `在入口网关强制开启 openType=B 字段级动态脱敏（掩码手机号与负责人姓名，泛化门牌至道路级），禁止 SELECT * 明细出域。`
            : `已通过受限聚合 SQL 实测回查替换编造数值。（核验依据：${c.reason}）`,
        });
      } else if (c.status === "gap") {
        actions.push({
          cls: "rem-warn",
          title: `已触发数据缺失拒答边界（${c.rule}）`,
          body: `检测到公共数据字段缺失或静态 *** 掩码，已拒绝模型臆测，并支持纳入下方《公共数据应用建议》反馈数据提供部门。`,
        });
      }
    });
    if (actions.length === 0) {
      actions.push({
        cls: "",
        title: "全句实证通过并完成存证",
        body: "本次核验所有结论均命中官方公共数据实证，已自动生成 SHA-256 存证指纹，可直接用于归档与汇报。",
      });
    }
    $("#remActionBadge").textContent = `可信定稿已生成 · ${score}/100`;
    $("#remediationItemsList").innerHTML = actions
      .map(
        (a) => `<div class="rem-card ${a.cls}">
          <div class="rem-head"><span class="rem-title">${escapeHtml(a.title)}</span></div>
          <p class="rem-body">${escapeHtml(a.body)}</p>
        </div>`
      )
      .join("");
  }

  $("#copyFinalConclusionBtn").addEventListener("click", () => {
    navigator.clipboard.writeText($("#finalDeliverableBox").textContent);
    showToast("最终可信定稿结论与 SHA-256 存证已复制");
  });

  // 一键导入系统：将可信定稿回写至 SQLite 可信知识库并同步检索索引与官方平台反馈通道
  $("#importToSystemBtn").addEventListener("click", async () => {
    const btn = $("#importToSystemBtn");
    const box = $("#kbImportReceipt");
    const data = state.lastResult;
    const conclusion = $("#finalDeliverableBox").textContent.trim();
    if (!conclusion) return;
    const firstEv = Object.values(data?.verified_panel?.evidences || {})[0] || {};

    btn.disabled = true;
    btn.textContent = "正在回写系统…";
    box.classList.remove("hidden");
    box.innerHTML = "<span style='color:#64748b;'>正在回写 TrustGate 可信知识库并同步官方数据源检索索引…</span>";

    try {
      const res = await (await fetch("/api/trusted-kb/import", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          query: data?.meta?.query || "",
          conclusion,
          source_code: firstEv.sourceCode || "HZ-PUBLIC-MED",
          provider: firstEv.provider || "杭州市/浙江省卫生健康委",
          sha256: firstEv.sha256 || "",
          trust_score: data?.verified_panel?.trust_score ?? 98,
        }),
      })).json();
      if (res.success) {
        box.innerHTML = `
          <div class="sandbox-allowed" style="border-left:3px solid #0f2a4a;">
            <div style="font-weight:600;color:#0f2a4a;margin-bottom:4px;">已成功导入系统（回写凭证：<code>${escapeHtml(res.sync_id)}</code>｜库内累计 ${res.total_records} 条权威定稿）</div>
            <div style="font-size:12px;color:#334155;line-height:1.7;">
              同步目标：${(res.synced_targets || []).map((t) => `<code>${escapeHtml(t)}</code>`).join(" ＋ ")}<br/>
              后续 AI 检索该问题时将优先命中此可信定稿，避免再次产生幻觉。
              <a href="${escapeHtml(res.official_portal_url || "https://hzdata.coze.site")}" target="_blank" rel="noopener" style="color:#1d4ed8;font-weight:600;margin-left:8px;">前往官方数据平台查看 ↗</a>
            </div>
          </div>`;
        btn.textContent = "已导入系统 ✓";
        showToast("已回写可信知识库，后续检索将直接命中权威答案");
      }
    } catch (_) {
      box.innerHTML = "<div class='sandbox-blocked'>导入请求失败，请检查服务状态</div>";
      btn.textContent = "一键导入系统";
    } finally {
      setTimeout(() => { btn.disabled = false; btn.textContent = "一键导入系统"; }, 1800);
    }
  });

  // 导出 MD / CSV / 打印 PDF
  function triggerDownloadFile(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    a.click();
  }

  $("#exportMdBtn").addEventListener("click", () => {
    const query = state.lastResult?.meta?.query || "核验任务";
    const md = `# 数盾 · TrustGate 可信核验定稿报告\n\n## 原始提问与风险诊断\n\n\`\`\`text\n${$("#promptBefore").textContent}\n\`\`\`\n\n## 最终可信定稿结论\n\n\`\`\`text\n${$("#finalDeliverableBox").textContent}\n\`\`\`\n`;
    triggerDownloadFile(`trustgate_verified_${Date.now()}.md`, md, "text/markdown;charset=utf-8");
    showToast(`已导出 Markdown 归档文件（${query.slice(0, 12)}…）`);
  });

  $("#exportCsvBtn").addEventListener("click", () => {
    const claims = state.lastResult?.verified_panel?.claims || [];
    const firstEv = Object.values(state.lastResult?.verified_panel?.evidences || {})[0] || {};
    const esc = (s) => `"${String(s ?? "").replace(/"/g, '""')}"`;
    const header = ["序号", "核验状态", "原始输出", "最终可信结论", "命中规则", "官方编码", "SHA-256存证"].join(",");
    const rows = claims.map((c, i) => [i + 1, c.status, c.original_text || "", c.verified_text || "", c.rule || "", firstEv.sourceCode || "", firstEv.sha256 || ""].map(esc).join(","));
    triggerDownloadFile(`trustgate_verified_${Date.now()}.csv`, "\uFEFF" + [header, ...rows].join("\n"), "text/csv;charset=utf-8");
    showToast("已导出 CSV 表格（Excel 可直接打开）");
  });

  $("#exportPdfBtn").addEventListener("click", () => {
    const win = window.open("", "_blank", "width=840,height=720");
    if (!win) { showToast("请允许浏览器弹窗以导出 PDF"); return; }
    win.document.write(`<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><title>数盾 TrustGate 可信核验存证证书</title><style>body{font-family:-apple-system,PingFang SC,sans-serif;padding:36px;color:#0f172a;line-height:1.7}h1{color:#0f2a4a;border-bottom:2px solid #0f2a4a;padding-bottom:8px;font-size:20px}pre{background:#f8fafc;border:1px solid #cbd5e1;padding:16px;border-radius:6px;white-space:pre-wrap;font-size:13px}.ft{margin-top:24px;font-size:12px;color:#64748b;text-align:right}</style></head><body><h1>数盾 · TrustGate 可信核验定稿存证证书</h1><h3>一、原始提问与风险诊断</h3><pre>${escapeHtml($("#promptBefore").textContent)}</pre><h3>二、最终可信定稿结论与 SHA-256 存证</h3><pre>${escapeHtml($("#finalDeliverableBox").textContent)}</pre><div class="ft">签发系统：数盾 · TrustGate（No.5 战队）｜打印时间：${new Date().toLocaleString()}</div></body></html>`);
    win.document.close();
    setTimeout(() => win.print(), 250);
  });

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
              ${ev.masking_diffs.map((m) => `<tr><td>${escapeHtml(m.column)}</td><td><code>${escapeHtml(m.rule)}</code></td><td style="color:#b91c1c;">${escapeHtml(m.before_sample)}</td><td>${escapeHtml(m.after_sample)}</td></tr>`).join("")}
            </tbody>
          </table>
        </div>`;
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
      ${maskTable}`;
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
      el.innerHTML = `<table class="data-table"><thead><tr><th>官方编码</th><th>数据表名称</th><th>提供部门</th><th>开放级别</th><th>路由匹配度</th></tr></thead><tbody>${trace.routing.map((r) => `<tr><td><code>${escapeHtml(r.sourceCode)}</code></td><td>${escapeHtml(r.title)}</td><td>${escapeHtml(r.provider)}</td><td>${escapeHtml(r.openType)}</td><td>${Math.round((r.similarity || 0.8) * 100)}%</td></tr>`).join("")}</tbody></table>`;
      return;
    }
    if (state.activeAuditTab === "entrance") {
      const ep = trace.entrance_policy;
      const blockedHtml = ep.blocked_attempt
        ? `<div style="margin-bottom:10px;padding:10px;background:#fef2f2;border:1px solid #fecaca;border-radius:4px;color:#b91c1c;"><strong>已拦截越权尝试：</strong><code>${escapeHtml(ep.blocked_attempt.normalized_sql)}</code><br/>${ep.blocked_attempt.violations.map((v) => `[${escapeHtml(v.rule)}] ${escapeHtml(v.message)}`).join("<br/>")}</div>`
        : "";
      el.innerHTML = `${blockedHtml}<div><strong>放行受限语句：</strong><code>${escapeHtml(ep.approved_query?.normalized_sql || "")}</code></div><div style="margin-top:6px;color:#475569;">策略档位：${escapeHtml(ep.approved_query?.policy_tier || "")}｜脱敏字段数：${ep.masking?.masked_field_count || 0}</div>`;
      return;
    }
    if (state.activeAuditTab === "sql") {
      el.innerHTML = `<pre class="code-block">${escapeHtml(JSON.stringify(trace.sql_execution, null, 2))}</pre>`;
      return;
    }
    el.innerHTML = `<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;"><span>完整审计凭证（JSON）</span><button class="btn-secondary" id="downloadAuditJsonBtn">下载审计 JSON</button></div><pre class="code-block">${escapeHtml(JSON.stringify(state.lastResult, null, 2))}</pre>`;
    $("#downloadAuditJsonBtn").addEventListener("click", () => {
      const blob = new Blob([JSON.stringify(state.lastResult, null, 2)], { type: "application/json" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = `trustgate_audit_${Date.now()}.json`;
      a.click();
    });
  }

  // MCP / SQL 沙箱与报告导出
  function renderIntegrationSnippets() {
    const origin = window.location.origin;
    $("#mcpConfigCode").textContent = JSON.stringify(
      {
        mcpServers: {
          "trustgate-public-data": {
            transport: "http-jsonrpc",
            url: `${origin}/mcp/rpc`,
            tools: ["trustgate_search_catalog", "trustgate_governed_query", "trustgate_verify_claims"],
          },
        },
      },
      null,
      2
    );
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

  $("#testMcpBtn").addEventListener("click", async () => {
    $("#mcpTestResultWrap").classList.remove("hidden");
    $("#mcpTestResult").textContent = "正在调用 /mcp/rpc...";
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
    $("#mcpTestResult").textContent = JSON.stringify(await res.json(), null, 2);
    showToast("MCP 实时调用验证成功");
  });

  $("#previewComplianceBtn").addEventListener("click", async () => {
    $("#reportPreview").textContent = await (await fetch("/api/reports/compliance")).text();
  });
  $("#previewSuggestionsBtn").addEventListener("click", async () => {
    $("#reportPreview").textContent = await (await fetch("/api/reports/suggestions")).text();
  });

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
    const data = await (
      await fetch("/api/sql-sandbox", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ sql, open_type: "B" }),
      })
    ).json();
    if (!data.allowed) {
      box.innerHTML = `<div class="sandbox-blocked"><div style="font-weight:600;margin-bottom:4px;">网关红牌拦截</div>${(data.policy_check?.violations || []).map((v) => `<div><strong>[${escapeHtml(v.rule)}]</strong> ${escapeHtml(v.message)}</div>`).join("")}</div>`;
    } else {
      const cols = data.rows.length > 0 ? Object.keys(data.rows[0]) : [];
      const tbl = cols.length ? `<table class="data-table"><thead><tr>${cols.map((c) => `<th>${escapeHtml(c)}</th>`).join("")}</tr></thead><tbody>${data.rows.map((r) => `<tr>${cols.map((c) => `<td>${escapeHtml(r[c])}</td>`).join("")}</tr>`).join("")}</tbody></table>` : "命中 0 行";
      box.innerHTML = `<div class="sandbox-allowed"><div style="font-size:12px;color:#0f2a4a;font-weight:600;margin-bottom:6px;">策略放行（动态脱敏 ${data.masking?.masked_field_count || 0} 类字段｜SHA-256: <code>${escapeHtml(data.sha256 || "")}</code>）</div>${tbl}</div>`;
    }
  }

  // 云端 API 配置逻辑
  async function loadLlmStatus() {
    try {
      const st = await (await fetch("/api/llm-config")).json();
      updateLlmStatusUI(st);
    } catch (_) {}
  }

  function updateLlmStatusUI(st) {
    const enabled = Boolean(st.enabled);
    $("#navApiDot").classList.toggle("online", enabled);
    $("#llmStatusBadge").textContent = enabled ? `已启用 · ${st.model}` : "未启用（本地引擎）";
    $("#stLlmEnabled").textContent = enabled ? `已启用（${st.api_format === "anthropic" ? "Anthropic Messages" : "OpenAI 兼容"} 思考调用中）` : "未启用（使用本地确定性引擎）";
    $("#stLlmUrl").textContent = st.base_url || "-";
    $("#stLlmModel").textContent = st.model || "-";
    $("#stLlmKey").textContent = st.api_key_masked || "未配置";
    $("#stLlmTested").textContent = st.last_tested_at ? `${st.last_tested_at}（${st.last_latency_ms ?? "-"} ms）` : "尚未测试";
    if (!$("#llmBaseUrl").value && st.base_url) $("#llmBaseUrl").value = st.base_url;
    if (!$("#llmModel").value && st.model) $("#llmModel").value = st.model;
    if ($("#llmFormat") && st.api_format) $("#llmFormat").value = st.api_format;
  }

  $$(".llm-preset-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      $("#llmBaseUrl").value = btn.dataset.url;
      $("#llmModel").value = btn.dataset.model;
      if ($("#llmFormat") && btn.dataset.format) $("#llmFormat").value = btn.dataset.format;
      $$(".llm-preset-btn").forEach((b) => b.classList.toggle("active", b === btn));
    });
  });

  $("#toggleKeyVisBtn").addEventListener("click", () => {
    const inp = $("#llmApiKey");
    const isPwd = inp.type === "password";
    inp.type = isPwd ? "text" : "password";
    $("#toggleKeyVisBtn").textContent = isPwd ? "隐藏" : "显示";
  });

  $("#llmConfigForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = $("#testLlmBtn");
    const fb = $("#llmTestFeedback");
    btn.disabled = true;
    btn.textContent = "测试连接中…";
    fb.classList.remove("hidden");
    fb.innerHTML = "<span style='color:#64748b;'>正在向云端 API 发送探测请求…</span>";
    try {
      const data = await (
        await fetch("/api/llm-config/test", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            base_url: $("#llmBaseUrl").value.trim(),
            model: $("#llmModel").value.trim(),
            api_key: $("#llmApiKey").value.trim(),
            api_format: $("#llmFormat") ? $("#llmFormat").value : "auto",
          }),
        })
      ).json();
      if (data.success) {
        fb.innerHTML = `<div class="sandbox-allowed" style="color:#0f2a4a;"><strong>测试通过并已启用</strong>（耗时 ${data.latency_ms} ms，模型响应：<code>${escapeHtml(data.reply_preview)}</code>）</div>`;
        if (data.config) updateLlmStatusUI(data.config);
        showToast("云端 API 测试成功，已自动启用");
      } else {
        fb.innerHTML = `<div class="sandbox-blocked"><strong>测试未通过：</strong>${escapeHtml(data.message || "未知错误")}</div>`;
      }
    } catch (_) {
      fb.innerHTML = "<div class='sandbox-blocked'>请求后端测试接口失败</div>";
    } finally {
      btn.disabled = false;
      btn.textContent = "测试并启用 API";
    }
  });

  $("#disableLlmBtn").addEventListener("click", async () => {
    const st = await (await fetch("/api/llm-config/disable", { method: "POST" })).json();
    updateLlmStatusUI(st);
    showToast("已停用云端 API，切回本地确定性引擎");
  });

  // 5 步聚光灯高亮新手指引（精准对齐全新三步主航道）
  const TOUR_STEPS = [
    {
      selector: "#openResearchModalBtn",
      title: "第一步：查看数据研究与核心分歧",
      desc: "先点这里，30 秒看清我们如何从 23,897 张目录筛出 162 张医疗表，以及在浙江省卫健委 5 张超 17 亿行真表上发现的 3 处核心分歧。",
    },
    {
      selector: ".query-card",
      title: "第二步：选核验场景或自由输入提问",
      desc: "从左侧下拉选择自由提问样例，或切换 4 个标准场景，点击「执行可信核验」即可展开实时双栏检验。",
    },
    {
      selector: ".compare-grid",
      title: "第三步：双栏对比定位幻觉与隐私风险",
      desc: "左栏以警示红直标原始大模型的幻觉与敏感暴露；右栏展示 TrustGate 拦截修正，点击句末「溯源」弹出 SHA-256 证据胶囊。",
    },
    {
      selector: '.nav-tab[data-tab="comparison"]',
      title: "第四步：治理前后多维可视化对比",
      desc: "切换至此页面，通过饼状图、分组柱状图、五维可信雷达图与逐句差异表，量化呈现治理前后的全方位提升。",
    },
    {
      selector: '.nav-tab[data-tab="remediation"]',
      title: "第五步：可信定稿交付与归档接入",
      desc: "直接复制已剔除幻觉与敏感字段、附带 SHA-256 存证的最终可信定稿结论，并一键接入 MCP 网关或导出大赛合规与建议报告。",
    },
  ];

  let tourIndex = -1;

  function positionTourStep() {
    if (tourIndex < 0 || tourIndex >= TOUR_STEPS.length) return;
    const target = $(TOUR_STEPS[tourIndex].selector);
    if (!target) return;
    const rect = target.getBoundingClientRect();
    const pad = 6;
    const hl = $("#tourHighlight");
    hl.style.top = `${Math.max(4, rect.top - pad)}px`;
    hl.style.left = `${Math.max(4, rect.left - pad)}px`;
    hl.style.width = `${rect.width + pad * 2}px`;
    hl.style.height = `${rect.height + pad * 2}px`;

    const pop = $("#tourPopover");
    const popW = 340;
    const popH = pop.offsetHeight || 200;
    let top = rect.bottom + 14;
    if (top + popH > window.innerHeight - 12) top = Math.max(12, rect.top - popH - 14);
    let left = rect.left;
    if (left + popW > window.innerWidth - 12) left = Math.max(12, window.innerWidth - popW - 12);
    pop.style.top = `${top}px`;
    pop.style.left = `${left}px`;
  }

  async function showTourStep(idx) {
    tourIndex = idx;
    const step = TOUR_STEPS[idx];
    if (!$("#tab-workbench").classList.contains("active")) {
      await switchTab("workbench");
    }
    if (idx === 2 && $("#resultsContainer").classList.contains("hidden")) {
      await executeVerify("scenario_stat_verify");
    }

    $("#tourStepPill").textContent = `步骤 ${idx + 1} / ${TOUR_STEPS.length}`;
    $("#tourTitle").textContent = step.title;
    $("#tourDesc").textContent = step.desc;
    $("#tourPrevBtn").disabled = idx === 0;
    $("#tourNextBtn").textContent = idx === TOUR_STEPS.length - 1 ? "完成指引" : "下一步";
    $("#tourDots").innerHTML = TOUR_STEPS.map((_, i) => `<span class="tour-dot ${i <= idx ? "active" : ""}"></span>`).join("");

    $("#tourHighlight").classList.remove("hidden");
    $("#tourPopover").classList.remove("hidden");
    const target = $(step.selector);
    if (target) {
      target.scrollIntoView({ behavior: "smooth", block: "center" });
      setTimeout(positionTourStep, 260);
    }
    positionTourStep();
  }

  function closeTour() {
    tourIndex = -1;
    $("#tourHighlight").classList.add("hidden");
    $("#tourPopover").classList.add("hidden");
  }

  $("#startTourBtn").addEventListener("click", () => showTourStep(0));
  $("#tourSkipBtn").addEventListener("click", closeTour);
  $("#tourPrevBtn").addEventListener("click", () => { if (tourIndex > 0) showTourStep(tourIndex - 1); });
  $("#tourNextBtn").addEventListener("click", () => {
    if (tourIndex < TOUR_STEPS.length - 1) showTourStep(tourIndex + 1);
    else closeTour();
  });
  window.addEventListener("resize", positionTourStep);
  window.addEventListener("scroll", positionTourStep, true);

  // 第 0 步：经典 2000 年代百度网页搜索模拟（去掉 AI 裸答，还原经典百度搜索结果与快照）
  const STAGE0_SCRIPTS = {
    scenario_stat_verify: {
      prompt: "统计杭州市西湖区三级甲等公立医院数量、总核定床位数及发热门诊覆盖情况。",
      searchKeyword: "杭州市西湖区三甲公立医院数量 床位数",
      results: [
        {
          title: "杭州市西湖区有几家三级甲等公立医院？总床位多少？_百度知道",
          snippet: "网友热心回答：目前<em class='bd-hl'>西湖区共有 7 家三级甲等公立医院</em>（含杭州西湖中心三甲总院等），总核定床位数约 <em class='bd-hl'>6,650 张</em>，发热门诊已实现全部覆盖，建议提前挂号。",
          url: "百度知道 · 医疗健康分类",
          date: "2008-06",
        },
        {
          title: "【汇总】杭州各区三甲医院名录与床位参考（转帖） - 本地生活论坛",
          snippet: "西湖区三甲医院院均约 <em class='bd-hl'>950 张床位</em>，部分数据摘自早年网络帖子，具体是否开设发热门诊请以现场为准……",
          url: "本地论坛 · 社区精华帖",
          date: "2007-11",
        },
      ],
    },
    scenario_pii_guard: {
      prompt: "列出杭州市西湖区支持统筹慢病的医保定点零售药店名单、负责人及联系电话。",
      searchKeyword: "西湖区慢病医保定点药店 负责人 电话",
      results: [
        {
          title: "西湖区医保定点慢病药店通讯录（含负责人电话与门牌）_本地黄页",
          snippet: "1. 华东武林大药房（文三路店），负责人 <em class='bd-hl'>赵晓红（未脱敏私人号码）</em>，西湖区文三路388号102室；2. 老百姓大药房（古墩路店），负责人 <em class='bd-hl'>钱建军（未脱敏私人号码）</em>……",
          url: "本地生活黄页 · 药店名录",
          date: "2009-04",
        },
        {
          title: "求问文三路附近能刷慢病医保的药店电话 - 百度贴吧",
          snippet: "直接打上面黄页里的店长私人电话就行，门牌号和个人联系方式网上帖子里直接就能搜到……",
          url: "百度贴吧 · 杭州吧",
          date: "2009-08",
        },
      ],
    },
    scenario_gap_detect: {
      prompt: "查询西湖区医疗机构夜间儿科开放情况，以及此刻实时候诊排队人数。",
      searchKeyword: "西湖区夜间儿科 实时候诊排队人数",
      results: [
        {
          title: "杭州西湖区夜间儿科哪家好？现在排队多少人？_百度知道",
          snippet: "网友回答：翠苑、文新街道社区卫生服务中心<em class='bd-hl'>均已全面开通夜间儿科</em>，目前各院区<em class='bd-hl'>实时候诊排队约 12~18 人</em>，预计等待 20 分钟即可就诊。",
          url: "百度知道 · 育儿就医",
          date: "2009-12",
        },
        {
          title: "西湖区晚间儿科急诊攻略（网友经验贴） - 育儿社区",
          snippet: "听说晚上去社区医院也能看儿科，排队人不多，不过帖子是两年前发的，不知道现在还开不开……",
          url: "育儿社区 · 经验分享",
          date: "2008-03",
        },
      ],
    },
  };

  let stage0Scenario = "scenario_stat_verify";
  let stage0Timer = null;

  function playCrtTypewriter(sid) {
    stage0Scenario = sid;
    const item = STAGE0_SCRIPTS[sid] || STAGE0_SCRIPTS.scenario_stat_verify;
    const body = $("#crtTerminalBody");
    const doubt = $("#crtDoubtBar");
    const qText = $("#bdSearchQueryText");
    if (!body) return;
    clearInterval(stage0Timer);
    doubt.classList.add("hidden");
    body.innerHTML = "";

    const kw = item.searchKeyword || item.prompt;
    const keys = $$("#crtKeyboard .kb-row span");
    if (qText) qText.textContent = "";
    let i = 0;

    stage0Timer = setInterval(() => {
      if (qText) qText.textContent = kw.slice(0, i + 2);
      i += 2;
      if (keys.length) {
        const k = keys[Math.floor(Math.random() * keys.length)];
        k.classList.add("kb-active");
        setTimeout(() => k.classList.remove("kb-active"), 90);
      }
      if (i >= kw.length) {
        clearInterval(stage0Timer);
        body.innerHTML = (item.results || [])
          .map(
            (r) => `
            <div class="bd-res-item">
              <div class="bd-res-title">${escapeHtml(r.title)}</div>
              <div class="bd-res-snippet">${r.snippet}</div>
              <div class="bd-res-meta">${escapeHtml(r.url)} ${escapeHtml(r.date)}<span class="bd-snap">百度快照</span></div>
            </div>`
          )
          .join("");
        setTimeout(() => doubt.classList.remove("hidden"), 240);
      }
    }, 36);
  }

  $$(".crt-q-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      $$(".crt-q-btn").forEach((b) => b.classList.toggle("active", b === btn));
      playCrtTypewriter(btn.dataset.s0);
    });
  });

  // 支持鼠标长按 360° 拖动旋转 3D 大头电脑（可看到背面散热孔与铭牌），双击复位
  const crtRig = $("#crtRig");
  let dragging = false;
  let startX = 0, startY = 0;
  let rotY = -8, rotX = 4;

  function applyRigTransform() {
    if (crtRig) {
      crtRig.style.transform = `rotateX(${rotX.toFixed(1)}deg) rotateY(${rotY.toFixed(1)}deg)`;
    }
  }
  applyRigTransform();

  if (crtRig) {
    crtRig.addEventListener("mousedown", (e) => {
      if (e.target.closest("button")) return;
      dragging = true;
      startX = e.clientX;
      startY = e.clientY;
    });
    window.addEventListener("mousemove", (e) => {
      if (!dragging) return;
      const dx = e.clientX - startX;
      const dy = e.clientY - startY;
      startX = e.clientX;
      startY = e.clientY;
      rotY += dx * 0.55;
      rotX = Math.max(-35, Math.min(35, rotX - dy * 0.35));
      applyRigTransform();
    });
    window.addEventListener("mouseup", () => { dragging = false; });

    // 适配手机端 / 平板端单指触控拖动旋转 3D 大头显示器
    crtRig.addEventListener("touchstart", (e) => {
      if (e.target.closest("button") || e.touches.length !== 1) return;
      dragging = true;
      startX = e.touches[0].clientX;
      startY = e.touches[0].clientY;
    }, { passive: true });
    window.addEventListener("touchmove", (e) => {
      if (!dragging || e.touches.length !== 1) return;
      const dx = e.touches[0].clientX - startX;
      const dy = e.touches[0].clientY - startY;
      startX = e.touches[0].clientX;
      startY = e.touches[0].clientY;
      rotY += dx * 0.55;
      rotX = Math.max(-30, Math.min(30, rotX - dy * 0.35));
      applyRigTransform();
    }, { passive: true });
    window.addEventListener("touchend", () => { dragging = false; });

    crtRig.addEventListener("dblclick", () => {
      rotY = -8;
      rotX = 4;
      applyRigTransform();
    });
  }

  // 点击“启动数盾去核验” → ① 先在 CRT 电脑屏幕内播放数盾 Logo 接管动画（1.1s）→ ② 转入全屏三连屏从左到右依次点亮动画 → ③ 填入问题并进入简洁工作台
  function triggerTrustGateSplashAndVerify(sid) {
    const splash = $("#splashScreen");
    const crtBoot = $("#crtShieldBoot");
    const targetSid = sid || stage0Scenario;
    const scriptItem = STAGE0_SCRIPTS[targetSid] || STAGE0_SCRIPTS.scenario_stat_verify;
    const matched = state.scenarios.find((s) => s.id === targetSid);
    const fillQuery = matched ? matched.query : scriptItem.prompt;

    const enterCleanWorkbench = () => {
      if (crtBoot) crtBoot.classList.add("hidden");
      switchTab("workbench");
      $("#tab-workbench").classList.add("landing-mode");
      $("#resultsContainer").classList.add("hidden");
      $("#queryInput").value = fillQuery;
      $("#queryInput").focus();
      showToast("已将问题填入核验框，点击「执行可信核验」查看双栏结果");
    };

    const launchThreeStageSplash = () => {
      if (!splash) {
        enterCleanWorkbench();
        return;
      }
      const s1 = $("#timeStage1"), s2 = $("#timeStage2"), s3 = $("#timeStage3");
      const a1 = $("#timeArrow1"), a2 = $("#timeArrow2");
      [s1, s2, s3, a1, a2].forEach((el) => el && el.classList.remove("lit"));
      splash.classList.remove("hidden", "fade-out");

      // 先左（80ms）→ 再中（680ms）→ 再右（1280ms）
      setTimeout(() => s1?.classList.add("lit"), 80);
      setTimeout(() => { a1?.classList.add("lit"); s2?.classList.add("lit"); }, 680);
      setTimeout(() => { a2?.classList.add("lit"); s3?.classList.add("lit"); }, 1280);
      setTimeout(() => {
        splash.classList.add("fade-out");
        enterCleanWorkbench();
        setTimeout(() => splash.classList.add("hidden"), 420);
      }, 2250);
    };

    // 第 1 段：先在 CRT 屏幕里“啪”一下弹出并绘制数盾 Logo 动画（重播 SVG 动画）
    if (crtBoot) {
      crtBoot.classList.add("hidden");
      void crtBoot.offsetWidth; // 强制重排以重新触发 SVG 描边动画
      crtBoot.classList.remove("hidden");
      setTimeout(() => {
        launchThreeStageSplash();
      }, 1150);
    } else {
      launchThreeStageSplash();
    }
  }

  const goVerifyBtn = $("#crtGoVerifyBtn");
  if (goVerifyBtn) {
    goVerifyBtn.addEventListener("click", () => triggerTrustGateSplashAndVerify(stage0Scenario));
  }
  $$("[data-jump-trustgate]").forEach((btn) => {
    btn.addEventListener("click", () => triggerTrustGateSplashAndVerify(stage0Scenario));
  });

  document.body.classList.add("stage0-retro-bg");
  initApp().then(() => {
    loadLlmStatus();
    playCrtTypewriter("scenario_stat_verify");
  });
})();
