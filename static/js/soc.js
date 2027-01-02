(() => {
    "use strict";

    function el(tag, props = {}, ...kids) {
        const node = document.createElement(tag);
        for (const [k, v] of Object.entries(props)) {
            if (k === "class") node.className = v;
            else if (k === "text") node.textContent = v;
            else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
            else if (v !== null && v !== undefined) node.setAttribute(k, String(v));
        }
        for (const kid of kids.flat()) {
            if (kid !== null && kid !== undefined) {
                node.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
            }
        }
        return node;
    }

    function csrfHeaders(extra = {}) {
        const meta = document.querySelector('meta[name="csrf-token"]');
        const headers = { "X-Requested-With": "soc-dashboard", ...extra };
        if (meta && meta.content) {
            headers["X-CSRF-Token"] = meta.content;
        }
        return headers;
    }

    function readJsonScript(id) {
        const node = document.getElementById(id);
        if (!node) return null;
        try {
            return JSON.parse(node.textContent || "null");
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
                document.querySelectorAll("[data-domain-tab]").forEach((b) => {
                    const active = b === btn;
                    b.classList.toggle("active", active);
                    b.setAttribute("aria-selected", active ? "true" : "false");
                });
                document.querySelectorAll("[data-domain-panel]").forEach((panel) => {
                    panel.classList.toggle("active", panel.getAttribute("data-domain-panel") === target);
                });
            });
        });

        function applyPayloadToForm(payload) {
            Object.entries(payload).forEach(([key, val]) => {
                const field = predictForm.elements.namedItem(key);
                if (field) field.value = String(val);
            });
        }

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

            const isThreat = res.prediction === 1;
            const maxAbsShap = Math.max(
                0.01,
                ...(res.top_factors || []).map((f) => Math.abs(Number(f.shap) || 0))
            );

            const riskNum = el("div", { class: "risk-score-big", text: `${Number(res.risk_score || 0).toFixed(1)}%` });
            riskNum.style.color = isThreat ? "var(--crimson)" : "var(--emerald)";

            const banner = el(
                "div",
                { class: `verdict-banner ${isThreat ? "threat" : "safe"}` },
                el(
                    "div",
                    {},
                    el(
                        "div",
                        { style: "display:flex;align-items:center;gap:8px;margin-bottom:4px;" },
                        el("span", { class: `badge ${severityBadgeClass(res.severity)}`, text: res.severity }),
                        el("span", { class: "badge badge-info", text: res.attack_category })
                    ),
                    el("div", {
                        style: "font-size:15px;font-weight:600;",
                        text: isThreat ? "Threat Activity Detected" : "Normal Baseline Traffic",
                    })
                ),
                el(
                    "div",
                    { style: "text-align:right;" },
                    el("div", { class: "kpi-label", text: "Risk Score" }),
                    riskNum,
                    el("div", { class: "mono", style: "font-size:11px;color:var(--text-muted);", text: `${Number(res.latency_ms || 0)} ms` })
                )
            );

            const votesGrid = el("div", { class: "votes-grid" });
            Object.entries(res.model_votes || {}).forEach(([name, pct]) => {
                votesGrid.append(
                    el(
                        "div",
                        { class: "vote-chip" },
                        el("div", { class: "vote-name", text: name.replace(/_/g, " ") }),
                        el("div", { class: "vote-val", text: `${Number(pct || 0).toFixed(1)}%` })
                    )
                );
            });

            const shapList = el("div", { class: "shap-list" });
            (res.top_factors || []).forEach((f) => {
                const sv = Number(f.shap) || 0;
                const widthPct = Math.min(100, (Math.abs(sv) / maxAbsShap) * 100).toFixed(1);
                const fill = el("div", { class: `shap-bar-fill ${sv >= 0 ? "threat" : "normal"}` });
                fill.style.width = `${widthPct}%`;
                shapList.append(
                    el(
                        "div",
                        { class: "shap-row", title: f.hint || "" },
                        el("span", { class: "shap-label", text: f.display }),
                        el("div", { class: "shap-bar-track" }, fill),
                        el("span", { class: "shap-num", text: `${sv >= 0 ? "+" : ""}${sv.toFixed(3)}` })
                    )
                );
            });

            const iocList = el("ul", { class: "bullet-list" });
            (res.ioc_findings || []).forEach((i) => iocList.append(el("li", { text: i })));

            const playbookList = el("ul", { class: "bullet-list" });
            (res.mitigation || []).forEach((m) => playbookList.append(el("li", { text: m })));

            verdictResult.replaceChildren(
                banner,
                el("p", { class: "verdict-summary", text: res.summary || "" }),
                el("div", { class: "section-subhead", text: "Ensemble Consensus" }),
                votesGrid,
                el("div", { class: "section-subhead", text: "Top XGBoost TreeSHAP Drivers (Log-Odds)" }),
                shapList,
                el("div", { class: "section-subhead", text: "Security IOC Checks" }),
                iocList,
                el("div", { class: "section-subhead", text: "Mitigation Playbook" }),
                playbookList
            );
        }

        async function refreshKpis() {
            try {
                const resp = await fetch("/api/v1/metrics", { headers: csrfHeaders() });
                if (!resp.ok) return;
                const json = await resp.json().catch(() => null);
                if (!json || !json.success) return;
                const a = json.analytics;
                const elTotal = document.getElementById("kpiTotalEvents");
                const elOpen = document.getElementById("kpiOpenThreats");
                const elRisk = document.getElementById("kpiAvgRisk");
                const elLat = document.getElementById("kpiLatency");
                if (elTotal) elTotal.textContent = String(a.total_events);
                if (elOpen) elOpen.textContent = String(a.open_threats);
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
                    headers: csrfHeaders({ "Content-Type": "application/json" }),
                    body: JSON.stringify(payload),
                });
                const data = await response.json().catch(() => ({ success: false, error: `HTTP ${response.status}` }));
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
                        headers: csrfHeaders(),
                        body: fd,
                    });
                    const data = await resp.json().catch(() => ({ success: false, error: `HTTP ${resp.status}` }));
                    if (!resp.ok || data.success === false) {
                        throw new Error(data.error || "Batch triage failed.");
                    }

                    const s = data.summary || {};
                    const sevCounts = s.severity_counts || {};
                    const kpiStrip = el(
                        "div",
                        { class: "kpi-strip", style: "margin-bottom:14px;" },
                        el(
                            "div", { class: "kpi-card" },
                            el("div", { class: "kpi-label", text: "Flows Scored" }),
                            el("div", { class: "kpi-value", text: String(Number(s.total_flows || 0)) }),
                            el("div", { class: "kpi-meta", text: `${Number(s.latency_ms || 0)} ms total` })
                        ),
                        el(
                            "div", { class: "kpi-card" },
                            el("div", { class: "kpi-label", text: "Threats Flagged" }),
                            el("div", { class: "kpi-value danger", text: String(Number(s.threats_detected || 0)) }),
                            el("div", { class: "kpi-meta", text: `${Number(data.persisted_alerts || 0)} saved to queue` })
                        ),
                        el(
                            "div", { class: "kpi-card" },
                            el("div", { class: "kpi-label", text: "Critical" }),
                            el("div", { class: "kpi-value danger", text: String(Number(sevCounts.CRITICAL || 0)) })
                        ),
                        el(
                            "div", { class: "kpi-card" },
                            el("div", { class: "kpi-label", text: "High" }),
                            el("div", { class: "kpi-value", style: "color:var(--orange)", text: String(Number(sevCounts.HIGH || 0)) })
                        ),
                        el(
                            "div", { class: "kpi-card" },
                            el("div", { class: "kpi-label", text: "Normal" }),
                            el("div", { class: "kpi-value ok", text: String(Number(s.normal_flows || 0)) })
                        )
                    );

                    const tbody = el("tbody");
                    (data.flows || []).forEach((f) => {
                        tbody.append(
                            el(
                                "tr", {},
                                el("td", { class: "mono", text: `#${f.row_index}` }),
                                el("td", {}, el("span", { class: `badge ${severityBadgeClass(f.severity)}`, text: f.severity })),
                                el("td", { class: "mono", text: f.attack_category }),
                                el("td", { class: "mono" }, el("strong", { text: `${Number(f.risk_score || 0).toFixed(1)}%` })),
                                el("td", { class: "mono", text: `${f.protocol_type}/${f.service} [${f.flag}]` }),
                                el("td", { class: "mono", text: `${Number(f.src_bytes || 0).toFixed(0)}B / ${Number(f.dst_bytes || 0).toFixed(0)}B` }),
                                el("td", { text: f.ioc_summary || "" })
                            )
                        );
                    });

                    const tableWrap = el(
                        "div",
                        { class: "table-wrap" },
                        el(
                            "table",
                            { class: "soc-table" },
                            el(
                                "thead", {},
                                el(
                                    "tr", {},
                                    el("th", { text: "Row" }),
                                    el("th", { text: "Severity" }),
                                    el("th", { text: "Category" }),
                                    el("th", { text: "Risk" }),
                                    el("th", { text: "Signature" }),
                                    el("th", { text: "Bytes (Src/Dst)" }),
                                    el("th", { text: "Primary Finding" })
                                )
                            ),
                            tbody
                        )
                    );

                    outBox.classList.remove("hidden");
                    outBox.replaceChildren(kpiStrip, tableWrap);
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
        let prev = sel.value;
        sel.addEventListener("focus", () => { prev = sel.value; });
        sel.addEventListener("change", async () => {
            const id = sel.getAttribute("data-alert-id");
            const status = sel.value;
            sel.disabled = true;
            try {
                const resp = await fetch(`/api/v1/alerts/${encodeURIComponent(id)}`, {
                    method: "PATCH",
                    headers: csrfHeaders({ "Content-Type": "application/json" }),
                    body: JSON.stringify({ status }),
                });
                if (!resp.ok) throw new Error("Failed to update status");
                prev = status;
            } catch {
                sel.value = prev;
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
                    headers: csrfHeaders(),
                });
                if (resp.ok) {
                    const row = btn.closest("tr");
                    if (row) row.remove();
                } else {
                    alert("Could not delete alert.");
                }
            } catch {
                alert("Could not delete alert.");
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
                    options: { responsive: true, maintainAspectRatio: false, scales: { y: { min: 0, max: 100 } } },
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
                    options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { position: "right" } } },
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
                            { label: "Hold-Out F1", data: keys.map((k) => meta.test_benchmarks[k].f1), backgroundColor: "#38bdf8" },
                            { label: "Hold-Out ROC-AUC", data: keys.map((k) => meta.test_benchmarks[k].roc_auc), backgroundColor: "#10b981" },
                        ],
                    },
                    options: { responsive: true, maintainAspectRatio: false, scales: { y: { min: 0.5, max: 1.0 } } },
                });
            }

            const impCanvas = document.getElementById("globalImportanceChart");
            if (impCanvas && meta.top_global_features) {
                const top = meta.top_global_features.slice(0, 10);
                new Chart(impCanvas, {
                    type: "bar",
                    data: {
                        labels: top.map((f) => f.feature),
                        datasets: [{ label: "Relative Gain Importance", data: top.map((f) => f.importance), backgroundColor: "#38bdf8" }],
                    },
                    options: { indexAxis: "y", responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } } },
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
                options: { indexAxis: "y", responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } } },
            });
        }
    }

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", initCharts);
    } else {
        initCharts();
    }
})();
