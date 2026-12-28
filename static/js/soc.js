(() => {
    "use strict";

    function escapeHtml(value) {
        return String(value ?? "")
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#39;");
    }

    function readJsonScript(id) {
        const el = document.getElementById(id);
        if (!el) return null;
        try {
            return JSON.parse(el.textContent || "null");
        } catch {
            return null;
        }
    }

    function severityBadgeClass(sev) {
        const s = String(sev || "LOW").toUpperCase();
        if (s === "CRITICAL") return "badge-critical";
        if (s === "HIGH") return "badge-high";
        if (s === "MEDIUM") return "badge-medium";
        return "badge-low";
    }

    // --- 1. Live Flow Inspector Console ---
    const predictForm = document.getElementById("predictForm");
    if (predictForm) {
        const presets = readJsonScript("presetsData") || {};

        // Mode tabs (Single vs Batch)
        document.querySelectorAll("[data-mode-tab]").forEach((btn) => {
            btn.addEventListener("click", () => {
                const mode = btn.getAttribute("data-mode-tab");
                document.querySelectorAll("[data-mode-tab]").forEach((b) => {
                    const active = b === btn;
                    b.classList.toggle("active", active);
                    b.setAttribute("aria-selected", active ? "true" : "false");
                });
                document.getElementById("modeSingle").classList.toggle("hidden", mode !== "single");
                document.getElementById("modeBatch").classList.toggle("hidden", mode !== "batch");
            });
        });

        // Domain tabs
        document.querySelectorAll("[data-domain-tab]").forEach((btn) => {
            btn.addEventListener("click", () => {
                const target = btn.getAttribute("data-domain-tab");
                document.querySelectorAll("[data-domain-tab]").forEach((b) => b.classList.toggle("active", b === btn));
                document.querySelectorAll("[data-domain-panel]").forEach((panel) => {
                    panel.classList.toggle("active", panel.getAttribute("data-domain-panel") === target);
                });
            });
        });

        function applyPayloadToForm(payload) {
            Object.entries(payload).forEach(([key, val]) => {
                const field = predictForm.elements.namedItem(key);
                if (field) {
                    field.value = String(val);
                }
            });
        }

        // Scenario presets
        document.querySelectorAll("[data-preset]").forEach((btn) => {
            btn.addEventListener("click", () => {
                const key = btn.getAttribute("data-preset");
                if (!presets[key]) return;
                document.querySelectorAll("[data-preset]").forEach((b) => b.classList.toggle("active", b === btn));
                applyPayloadToForm(presets[key].payload);
            });
        });

        const resetBtn = document.getElementById("resetFlowBtn");
        if (resetBtn) {
            resetBtn.addEventListener("click", () => {
                predictForm.reset();
                document.querySelectorAll("[data-preset]").forEach((b) => b.classList.remove("active"));
            });
        }

        function renderVerdict(data) {
            const res = data.result;
            const verdictEmpty = document.getElementById("verdictEmpty");
            const verdictResult = document.getElementById("verdictResult");
            const reportLink = document.getElementById("openReportLink");

            verdictEmpty.classList.add("hidden");
            verdictResult.classList.remove("hidden");
            if (reportLink && data.alert_id) {
                reportLink.href = `/explanation/${encodeURIComponent(data.alert_id)}`;
                reportLink.classList.remove("hidden");
            }

            const maxAbsShap = Math.max(
                0.01,
                ...(res.top_factors || []).map((f) => Math.abs(Number(f.shap) || 0))
            );

            const shapRows = (res.top_factors || [])
                .map((f) => {
                    const widthPct = Math.min(100, (Math.abs(f.shap) / maxAbsShap) * 100).toFixed(1);
                    const sign = f.shap >= 0 ? "+" : "";
                    const cls = f.shap >= 0 ? "threat" : "normal";
                    return `
                        <div class="shap-row" title="${escapeHtml(f.hint)}">
                            <span class="shap-label">${escapeHtml(f.display)}</span>
                            <div class="shap-bar-track">
                                <div class="shap-bar-fill ${cls}" style="width: ${widthPct}%"></div>
                            </div>
                            <span class="shap-num">${sign}${Number(f.shap).toFixed(3)}</span>
                        </div>
                    `;
                })
                .join("");

            const votesHtml = Object.entries(res.model_votes || {})
                .map(
                    ([name, pct]) => `
                    <div class="vote-chip">
                        <div class="vote-name">${escapeHtml(name.replace("_", " "))}</div>
                        <div class="vote-val">${Number(pct).toFixed(1)}%</div>
                    </div>`
                )
                .join("");

            const iocsHtml = (res.ioc_findings || []).map((i) => `<li>${escapeHtml(i)}</li>`).join("");
            const playbookHtml = (res.mitigation || []).map((m) => `<li>${escapeHtml(m)}</li>`).join("");

            verdictResult.innerHTML = `
                <div class="verdict-banner ${res.prediction === 1 ? "threat" : "safe"}">
                    <div>
                        <div style="display:flex;align-items:center;gap:8px;margin-bottom:4px;">
                            <span class="badge ${severityBadgeClass(res.severity)}">${escapeHtml(res.severity)}</span>
                            <span class="badge badge-info">${escapeHtml(res.attack_category)}</span>
                        </div>
                        <div style="font-size:15px;font-weight:600;">
                            ${res.prediction === 1 ? "Threat Activity Detected" : "Normal Baseline Traffic"}
                        </div>
                    </div>
                    <div style="text-align:right;">
                        <div class="kpi-label">Risk Score</div>
                        <div class="risk-score-big" style="color:${res.prediction === 1 ? "var(--crimson)" : "var(--emerald)"}">
                            ${Number(res.risk_score).toFixed(1)}%
                        </div>
                        <div class="mono" style="font-size:11px;color:var(--text-muted);">${escapeHtml(res.latency_ms)} ms</div>
                    </div>
                </div>
                <p class="verdict-summary">${escapeHtml(res.summary)}</p>
                <div class="section-subhead">Ensemble Consensus</div>
                <div class="votes-grid">${votesHtml}</div>
                <div class="section-subhead">Top TreeSHAP Drivers (Log-Odds)</div>
                <div class="shap-list">${shapRows}</div>
                <div class="section-subhead">Security IOC Checks</div>
                <ul class="bullet-list">${iocsHtml}</ul>
                <div class="section-subhead">Mitigation Playbook</div>
                <ul class="bullet-list">${playbookHtml}</ul>
            `;
        }

        async function refreshKpis() {
            try {
                const resp = await fetch("/api/v1/metrics");
                if (!resp.ok) return;
                const json = await resp.json();
                if (!json.success) return;
                const a = json.analytics;
                const elTotal = document.getElementById("kpiTotalEvents");
                const elOpen = document.getElementById("kpiOpenThreats");
                const elRisk = document.getElementById("kpiAvgRisk");
                const elLat = document.getElementById("kpiLatency");
                if (elTotal) elTotal.textContent = a.total_events;
                if (elOpen) elOpen.textContent = a.open_threats;
                if (elRisk) elRisk.textContent = `${a.avg_risk_score}%`;
                if (elLat) elLat.textContent = `${a.avg_latency_ms} ms`;
            } catch {
                // Non-critical telemetry refresh
            }
        }

        predictForm.addEventListener("submit", async (e) => {
            e.preventDefault();
            const errBox = document.getElementById("singleError");
            const btn = document.getElementById("submitPredictBtn");
            errBox.classList.add("hidden");
            btn.disabled = true;
            btn.textContent = "Scoring Flow...";

            const formData = new FormData(predictForm);
            const payload = {};
            formData.forEach((value, key) => {
                if (key === "protocol_type" || key === "service" || key === "flag") {
                    payload[key] = String(value);
                } else {
                    const num = Number(value);
                    payload[key] = Number.isFinite(num) ? num : 0;
                }
            });

            try {
                const response = await fetch("/api/v1/predict", {
                    method: "POST",
                    headers: { "Content-Type": "application/json", "X-Requested-With": "soc-dashboard" },
                    body: JSON.stringify(payload),
                });
                const data = await response.json();
                if (!response.ok || data.error || data.success === false) {
                    throw new Error(data.error || "Prediction request failed.");
                }
                renderVerdict(data);
                refreshKpis();
            } catch (err) {
                errBox.textContent = err.message || "Unexpected error during flow inspection.";
                errBox.classList.remove("hidden");
            } finally {
                btn.disabled = false;
                btn.textContent = "Run Ensemble Inspection";
            }
        });

        // Batch upload
        const batchForm = document.getElementById("batchForm");
        const batchDropzone = document.getElementById("batchDropzone");
        const batchFileInput = document.getElementById("batchFileInput");

        if (batchDropzone && batchFileInput) {
            ["dragenter", "dragover"].forEach((ev) =>
                batchDropzone.addEventListener(ev, (e) => {
                    e.preventDefault();
                    batchDropzone.classList.add("dragover");
                })
            );
            ["dragleave", "drop"].forEach((ev) =>
                batchDropzone.addEventListener(ev, (e) => {
                    e.preventDefault();
                    batchDropzone.classList.remove("dragover");
                })
            );
            batchDropzone.addEventListener("drop", (e) => {
                if (e.dataTransfer && e.dataTransfer.files.length > 0) {
                    batchFileInput.files = e.dataTransfer.files;
                }
            });
        }

        if (batchForm) {
            batchForm.addEventListener("submit", async (e) => {
                e.preventDefault();
                const errBox = document.getElementById("batchError");
                const outBox = document.getElementById("batchResults");
                const btn = document.getElementById("submitBatchBtn");
                errBox.classList.add("hidden");

                if (!batchFileInput.files || batchFileInput.files.length === 0) {
                    errBox.textContent = "Select a .csv, .txt, or .arff file first.";
                    errBox.classList.remove("hidden");
                    return;
                }

                btn.disabled = true;
                btn.textContent = "Analyzing Flows...";
                const fd = new FormData();
                fd.append("file", batchFileInput.files[0]);

                try {
                    const resp = await fetch("/api/v1/predict/batch", {
                        method: "POST",
                        headers: { "X-Requested-With": "soc-dashboard" },
                        body: fd,
                    });
                    const data = await resp.json();
                    if (!resp.ok || data.success === false) {
                        throw new Error(data.error || "Batch triage failed.");
                    }

                    const s = data.summary;
                    const rowsHtml = (data.flows || [])
                        .map(
                            (f) => `
                        <tr>
                            <td class="mono">#${escapeHtml(f.row_index)}</td>
                            <td><span class="badge ${severityBadgeClass(f.severity)}">${escapeHtml(f.severity)}</span></td>
                            <td class="mono">${escapeHtml(f.attack_category)}</td>
                            <td class="mono"><strong>${Number(f.risk_score).toFixed(1)}%</strong></td>
                            <td class="mono">${escapeHtml(f.protocol_type)}/${escapeHtml(f.service)} [${escapeHtml(f.flag)}]</td>
                            <td class="mono">${Number(f.src_bytes).toFixed(0)}B / ${Number(f.dst_bytes).toFixed(0)}B</td>
                            <td>${escapeHtml(f.ioc_summary)}</td>
                        </tr>`
                        )
                        .join("");

                    outBox.classList.remove("hidden");
                    outBox.innerHTML = `
                        <div class="kpi-strip" style="margin-bottom:14px;">
                            <div class="kpi-card">
                                <div class="kpi-label">Flows Scored</div>
                                <div class="kpi-value">${s.total_flows}</div>
                                <div class="kpi-meta">${s.latency_ms} ms total</div>
                            </div>
                            <div class="kpi-card">
                                <div class="kpi-label">Threats Flagged</div>
                                <div class="kpi-value danger">${s.threats_detected}</div>
                                <div class="kpi-meta">${data.persisted_alerts} saved to queue</div>
                            </div>
                            <div class="kpi-card">
                                <div class="kpi-label">Critical</div>
                                <div class="kpi-value danger">${s.severity_counts.CRITICAL || 0}</div>
                            </div>
                            <div class="kpi-card">
                                <div class="kpi-label">High</div>
                                <div class="kpi-value" style="color:var(--orange)">${s.severity_counts.HIGH || 0}</div>
                            </div>
                            <div class="kpi-card">
                                <div class="kpi-label">Normal</div>
                                <div class="kpi-value ok">${s.normal_flows}</div>
                            </div>
                        </div>
                        <div class="table-wrap">
                            <table class="soc-table">
                                <thead>
                                    <tr>
                                        <th>Row</th>
                                        <th>Severity</th>
                                        <th>Category</th>
                                        <th>Risk</th>
                                        <th>Signature</th>
                                        <th>Bytes (Src/Dst)</th>
                                        <th>Primary Finding</th>
                                    </tr>
                                </thead>
                                <tbody>${rowsHtml}</tbody>
                            </table>
                        </div>
                    `;
                    refreshKpis();
                } catch (err) {
                    errBox.textContent = err.message || "Batch upload failed.";
                    errBox.classList.remove("hidden");
                } finally {
                    btn.disabled = false;
                    btn.textContent = "Analyze Batch File";
                }
            });
        }
    }

    // --- 2. Triage Queue Inline Actions (/history) ---
    document.querySelectorAll(".alert-status-select").forEach((sel) => {
        sel.addEventListener("change", async () => {
            const id = sel.getAttribute("data-alert-id");
            const status = sel.value;
            sel.disabled = true;
            try {
                const resp = await fetch(`/api/v1/alerts/${encodeURIComponent(id)}`, {
                    method: "PATCH",
                    headers: { "Content-Type": "application/json", "X-Requested-With": "soc-dashboard" },
                    body: JSON.stringify({ status }),
                });
                if (!resp.ok) throw new Error("Failed to update status");
            } catch {
                alert("Could not update alert status.");
            } finally {
                sel.disabled = false;
            }
        });
    });

    document.querySelectorAll(".delete-alert-btn").forEach((btn) => {
        btn.addEventListener("click", async () => {
            const id = btn.getAttribute("data-alert-id");
            btn.disabled = true;
            try {
                const resp = await fetch(`/api/v1/alerts/${encodeURIComponent(id)}`, {
                    method: "DELETE",
                    headers: { "X-Requested-With": "soc-dashboard" },
                });
                if (resp.ok) {
                    const row = document.querySelector(`[data-alert-row="${id}"]`);
                    if (row) row.remove();
                }
            } finally {
                btn.disabled = false;
            }
        });
    });

    // --- 3. Charts on /analytics and /explanation ---
    function initCharts() {
        if (typeof window.Chart === "undefined") return;
        const cv = (n, d) => getComputedStyle(document.documentElement).getPropertyValue(n).trim() || d;
        Chart.defaults.color = cv("--text-secondary", "#94a3b8");
        Chart.defaults.borderColor = cv("--border-subtle", "#1e293b");
        Chart.defaults.font.family = "'JetBrains Mono', monospace";

        const analyticsData = readJsonScript("analyticsData");
        if (analyticsData) {
            const summary = analyticsData.summary || {};
            const meta = analyticsData.meta || {};
            const timeline = summary.timeline || [];

            const tCanvas = document.getElementById("timelineChart");
            if (tCanvas) {
                new Chart(tCanvas, {
                    type: "line",
                    data: {
                        labels: timeline.map((t) => `#${t.id}`),
                        datasets: [
                            {
                                label: "Risk Score (%)",
                                data: timeline.map((t) => t.risk_score),
                                borderColor: "#38bdf8",
                                backgroundColor: "rgba(56, 189, 248, 0.14)",
                                fill: true,
                                tension: 0.25,
                                pointRadius: 3,
                            },
                        ],
                    },
                    options: {
                        responsive: true,
                        maintainAspectRatio: false,
                        scales: { y: { min: 0, max: 100 } },
                    },
                });
            }

            const catCanvas = document.getElementById("categoryChart");
            if (catCanvas) {
                const cats = summary.category_distribution || {};
                const labels = Object.keys(cats);
                const vals = Object.values(cats);
                new Chart(catCanvas, {
                    type: "doughnut",
                    data: {
                        labels: labels.length ? labels : ["No Data"],
                        datasets: [
                            {
                                data: vals.length ? vals : [1],
                                backgroundColor: ["#ef4444", "#f97316", "#f59e0b", "#10b981", "#38bdf8", "#64748b"],
                                borderWidth: 1,
                            },
                        ],
                    },
                    options: {
                        responsive: true,
                        maintainAspectRatio: false,
                        plugins: { legend: { position: "right" } },
                    },
                });
            }

            const benchCanvas = document.getElementById("benchmarkChart");
            if (benchCanvas && meta.test_benchmarks) {
                const keys = Object.keys(meta.test_benchmarks);
                new Chart(benchCanvas, {
                    type: "bar",
                    data: {
                        labels: keys.map((k) => k.toUpperCase()),
                        datasets: [
                            {
                                label: "Hold-Out F1",
                                data: keys.map((k) => meta.test_benchmarks[k].f1),
                                backgroundColor: "#38bdf8",
                            },
                            {
                                label: "Hold-Out ROC-AUC",
                                data: keys.map((k) => meta.test_benchmarks[k].roc_auc),
                                backgroundColor: "#10b981",
                            },
                        ],
                    },
                    options: {
                        responsive: true,
                        maintainAspectRatio: false,
                        scales: { y: { min: 0.5, max: 1.0 } },
                    },
                });
            }

            const impCanvas = document.getElementById("globalImportanceChart");
            if (impCanvas && meta.top_global_features) {
                const top = meta.top_global_features.slice(0, 10);
                new Chart(impCanvas, {
                    type: "bar",
                    data: {
                        labels: top.map((f) => f.feature),
                        datasets: [
                            {
                                label: "Relative Gain Importance",
                                data: top.map((f) => f.importance),
                                backgroundColor: "#38bdf8",
                            },
                        ],
                    },
                    options: {
                        indexAxis: "y",
                        responsive: true,
                        maintainAspectRatio: false,
                        plugins: { legend: { display: false } },
                    },
                });
            }
        }

        const explainFactors = readJsonScript("explainData");
        const shapCanvas = document.getElementById("shapExplainChart");
        if (shapCanvas && Array.isArray(explainFactors) && explainFactors.length > 0) {
            new Chart(shapCanvas, {
                type: "bar",
                data: {
                    labels: explainFactors.map((f) => f.display),
                    datasets: [
                        {
                            label: "TreeSHAP Contribution (Log-Odds)",
                            data: explainFactors.map((f) => f.shap),
                            backgroundColor: explainFactors.map((f) => (f.shap >= 0 ? "#ef4444" : "#10b981")),
                        },
                    ],
                },
                options: {
                    indexAxis: "y",
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: { legend: { display: false } },
                },
            });
        }
    }

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", initCharts);
    } else {
        initCharts();
    }
})();
