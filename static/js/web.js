/* Sentinel SOC: website traffic pages (traffic / attackers / sites).
   SECURITY: every value from a monitored request is attacker-controlled. Never use innerHTML with it:
   all dynamic text goes through el()/text nodes. */
(() => {
    "use strict";
    const $ = (id) => document.getElementById(id);
    const HDR = { "Content-Type": "application/json", "X-Requested-With": "soc-dashboard" };

    function el(tag, props = {}, ...kids) {
        const n = document.createElement(tag);
        for (const [k, v] of Object.entries(props)) {
            if (k === "class") n.className = v;
            else if (k === "text") n.textContent = v;
            else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
            else if (v !== null && v !== undefined) n.setAttribute(k, v);
        }
        for (const kid of kids.flat()) if (kid !== null && kid !== undefined) n.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
        return n;
    }
    async function api(url, opts = {}) {
        const r = await fetch(url, { ...opts, headers: { ...HDR, ...(opts.headers || {}) } });
        const j = await r.json().catch(() => ({ success: false, error: "Bad response" }));
        if (!r.ok || j.success === false) throw new Error(j.error || `HTTP ${r.status}`);
        return j;
    }
    const fmtTime = (ts) => new Date(ts * 1000).toLocaleTimeString([], { hour12: false });
    const fmtDT = (ts) => new Date(ts * 1000).toLocaleString([], { hour12: false });
    const sevBadge = (s) => el("span", { class: `badge badge-${(s || "info").toLowerCase()}`, text: s || "INFO" });
    const trunc = (s, n) => (s && s.length > n ? s.slice(0, n) + "…" : s || "");
    function copy(text, btn) {
        navigator.clipboard.writeText(text).then(() => { const o = btn.textContent; btn.textContent = "Copied"; setTimeout(() => (btn.textContent = o), 1200); });
    }
    function showErr(id, msg) { const b = $(id); if (!b) return; b.textContent = msg; b.classList.remove("hidden"); setTimeout(() => b.classList.add("hidden"), 7000); }

    /* ======================= TRAFFIC PAGE ======================= */
    function initTraffic() {
        let lastId = 0, oldestId = Infinity, paused = false, chart = null;
        const body = $("feedBody");
        const filters = () => {
            const p = new URLSearchParams();
            if ($("fSite").value) p.set("site", $("fSite").value);
            if ($("fSev").value) p.set("min_severity", $("fSev").value);
            if ($("fCat").value) p.set("category", $("fCat").value);
            if ($("fStatus").value) p.set("status", $("fStatus").value);
            if ($("fQ").value.trim()) p.set("q", $("fQ").value.trim());
            if ($("fThreats").checked) p.set("threats_only", "1");
            return p;
        };
        function row(e) {
            const tr = el("tr", { class: "feed-row", tabindex: "0", "data-id": e.id });
            const open = () => openDetail(e.id);
            tr.addEventListener("click", open);
            tr.addEventListener("keydown", (k) => { if (k.key === "Enter") open(); });
            tr.append(
                el("td", { class: "mono", text: fmtTime(e.ts) }), el("td", {}, sevBadge(e.severity)),
                el("td", { class: "mono", text: `${Math.round(e.risk)}` }), el("td", { text: e.category }),
                el("td", { class: "mono", text: e.client_ip || "—" }),
                el("td", { class: "mono req-cell", title: e.url }, el("b", { text: e.method + " " }), trunc(e.url, 80)),
                el("td", { class: "why-cell", text: trunc(e.summary, 90) }), el("td", { text: e.status }));
            return tr;
        }
        function clearPlaceholder() { const p = body.querySelector(".muted-cell"); if (p) p.closest("tr").remove(); }
        async function loadInitial() {
            lastId = 0; oldestId = Infinity; body.replaceChildren();
            const j = await api("/api/v1/web/events?limit=100&" + filters());
            j.events.forEach((e) => { body.append(row(e)); lastId = Math.max(lastId, e.id); oldestId = Math.min(oldestId, e.id); });
            if (!j.events.length) body.append(el("tr", {}, el("td", { colspan: 8, class: "muted-cell", text: "No matching events yet." })));
        }
        async function poll() {
            if (paused) return;
            try {
                const j = await api(`/api/v1/web/events?limit=200&since_id=${lastId}&` + filters());
                if (j.events.length) {
                    clearPlaceholder();
                    [...j.events].reverse().forEach((e) => { body.prepend(row(e)); lastId = Math.max(lastId, e.id); });
                    while (body.children.length > 400) body.lastChild.remove();
                }
                $("livePill").classList.remove("offline"); $("liveText").textContent = "live";
            } catch { $("livePill").classList.add("offline"); $("liveText").textContent = "disconnected"; }
        }
        function bars(container, items, key, label) {
            container.replaceChildren();
            if (!items.length) { container.append(el("div", { class: "muted-cell", text: "No data yet." })); return; }
            const max = Math.max(...items.map((i) => i.n));
            items.forEach((i) => container.append(el("div", { class: "bar-row" },
                el("span", { class: "bar-label", title: i[key], text: trunc(i[key], 38) }),
                el("span", { class: "bar-track" }, el("span", { class: "bar-fill", style: `width:${Math.max(4, (i.n / max) * 100)}%` })),
                el("span", { class: "bar-num mono", text: i.n }))));
        }
        async function refresh() {
            try {
                const q = $("fSite").value ? "?site=" + $("fSite").value : "";
                const j = await api("/api/v1/web/overview" + q);
                const k = j.kpi;
                $("kRpm").textContent = k.rpm; $("kReq24").textContent = `${k.requests_24h.toLocaleString()} in 24h`;
                $("kThreats").textContent = k.threats_24h; $("kHigh").textContent = k.high_24h; $("kOpen").textContent = k.open_threats;
                $("kAttackers").textContent = k.attackers_24h; $("kBlocked").textContent = k.blocked_ips;
                const p = j.pipeline; $("kQueue").textContent = `${p.queue_depth}`; $("kPipe").textContent = `queue / ${p.avg_score_ms} ms per req${p.dropped ? " / " + p.dropped + " dropped" : ""}`;
                bars($("catBars"), j.categories, "category"); bars($("pathList"), j.top_paths, "path");
                if (window.Chart) {
                    const labels = j.series.map((s) => fmtTime(s.t).slice(0, 5));
                    const ds = [j.series.map((s) => s.total), j.series.map((s) => s.flagged)];
                    if (!chart) {
                        chart = new Chart($("tsChart"), { type: "line", data: { labels, datasets: [
                            { label: "Requests", data: ds[0], borderColor: "#38bdf8", backgroundColor: "rgba(56,189,248,.12)", fill: true, tension: .25, pointRadius: 0 },
                            { label: "Flagged", data: ds[1], borderColor: "#ef4444", backgroundColor: "rgba(239,68,68,.2)", fill: true, tension: .25, pointRadius: 0 }] },
                            options: { responsive: true, maintainAspectRatio: false, animation: false, interaction: { mode: "index", intersect: false },
                                plugins: { legend: { labels: { color: "#94a3b8" } } },
                                scales: { x: { ticks: { color: "#64748b", maxTicksLimit: 8 }, grid: { color: "#1e293b" } }, y: { beginAtZero: true, ticks: { color: "#64748b", precision: 0 }, grid: { color: "#1e293b" } } } } });
                    } else { chart.data.labels = labels; chart.data.datasets[0].data = ds[0]; chart.data.datasets[1].data = ds[1]; chart.update(); }
                }
            } catch { /* transient */ }
        }
        /* ---- detail drawer ---- */
        async function openDetail(id) {
            const d = $("detail"); d.classList.remove("hidden"); d.replaceChildren(el("div", { class: "panel-body", text: "Loading…" }));
            try { renderDetail((await api(`/api/v1/web/events/${id}`)).event); } catch (e) { d.replaceChildren(el("div", { class: "panel-body error-banner", text: e.message })); }
        }
        function section(title, ...kids) { return el("div", {}, el("div", { class: "section-subhead", text: title }), ...kids); }
        function renderDetail(e) {
            const d = $("detail"), r = e.request || {};
            const params = [...(r.query_params || []), ...(r.body_params || [])];
            const status = el("select", { "aria-label": "Status" }, ["open", "investigating", "resolved", "false_positive"].map((s) => el("option", { value: s, text: s.replace("_", " "), ...(s === e.status ? { selected: "" } : {}) })));
            const note = el("textarea", { rows: 3, maxlength: 2000, placeholder: "Analyst note" }); note.value = e.note || "";
            const hours = el("select", { "aria-label": "Block duration" }, [["24", "24 hours"], ["168", "7 days"], ["720", "30 days"], ["", "Permanent"]].map(([v, t]) => el("option", { value: v, text: t })));
            const save = async (extra = {}) => {
                try { await api(`/api/v1/web/events/${e.id}`, { method: "PATCH", body: JSON.stringify({ status: status.value, note: note.value, ...extra }) }); refresh(); loadInitial(); }
                catch (x) { showErr("detailErr", x.message); }
            };
            const hits = (e.hits || []).map((h) => el("li", {}, el("b", { text: `${h.rule_id} `, class: "mono" }), `${h.name} `, el("span", { class: "muted-cell", text: `[${h.location}${h.param ? "/" + h.param : ""}] ` }), el("code", { class: "mono", text: trunc(h.evidence, 100) })));
            const grams = (e.ngrams || []).map((g) => el("span", { class: "vote-chip", title: `weight ${g.weight}` }, el("span", { class: "vote-name mono", text: JSON.stringify(g.ngram) }), el("span", { class: "vote-val", text: g.weight })));
            d.replaceChildren(
                el("div", { class: "drawer-head" }, el("div", {}, sevBadge(e.severity), ` ${e.category}`), el("button", { class: "btn-secondary", type: "button", text: "Close", onclick: () => d.classList.add("hidden") })),
                el("div", { class: "drawer-body" },
                    el("div", { class: "error-banner hidden", id: "detailErr" }),
                    el("p", { text: e.summary }),
                    el("div", { class: "kv" }, el("span", { text: "Risk" }), el("b", { class: "mono", text: `${e.risk}` }), el("span", { text: "Signature" }), el("b", { class: "mono", text: `${Math.round((e.sig_score || 0) * 100)}%` }),
                        el("span", { text: "ML score" }), el("b", { class: "mono", text: `${Math.round((e.ml_prob || 0) * 100)}%` }), el("span", { text: "Source" }), el("b", { class: "mono", text: e.client_ip || "—" }),
                        el("span", { text: "Time" }), el("b", { text: fmtDT(e.ts) }), el("span", { text: "OWASP" }), el("b", { text: e.owasp || "—" }), el("span", { text: "MITRE" }), el("b", { class: "mono", text: e.mitre || "—" })),
                    section("Request (secrets redacted)", el("pre", { class: "codeblock", text: `${e.method} ${e.url}\nHost: ${e.host || ""}\n` + Object.entries(r.headers || {}).map(([k, v]) => `${k}: ${v}`).join("\n") + (params.length ? "\n\n" + params.map(([k, v]) => `${k} = ${v}`).join("\n") : "") })),
                    hits.length ? section("Signatures matched", el("ul", { class: "bullet-list" }, hits)) : null,
                    grams.length ? section("ML: most suspicious character patterns", el("div", { class: "votes-grid" }, grams)) : null,
                    (e.playbook || []).length ? section("Playbook", el("ul", { class: "bullet-list" }, e.playbook.map((p) => el("li", { text: p })))) : null,
                    section("Respond",
                        el("div", { class: "row-gap" }, status, el("button", { class: "btn-secondary", type: "button", text: "Save status", onclick: () => save() })),
                        note,
                        el("div", { class: "row-gap" },
                            el("button", { class: "btn-secondary", type: "button", text: "✔ True positive", onclick: () => save({ feedback: "tp" }) }),
                            el("button", { class: "btn-secondary", type: "button", text: "✖ False positive", onclick: () => { status.value = "false_positive"; save({ feedback: "fp" }); } })),
                        e.client_ip ? el("div", { class: "row-gap" }, hours, el("button", { class: "btn-primary", type: "button", text: `Block ${e.client_ip}`, onclick: async () => {
                            try { await api("/api/v1/web/block", { method: "POST", body: JSON.stringify({ ip: e.client_ip, site_id: e.site_id, hours: hours.value || null, reason: `${e.category} (event ${e.id})` }) }); showErr("detailErr", `Added to blocklist feed.`); refresh(); }
                            catch (x) { showErr("detailErr", x.message); } } })) : null)));
        }
        ["fSite", "fSev", "fCat", "fStatus", "fThreats"].forEach((id) => $(id).addEventListener("change", () => { loadInitial(); refresh(); }));
        let t; $("fQ").addEventListener("input", () => { clearTimeout(t); t = setTimeout(loadInitial, 300); });
        $("fPause").addEventListener("click", (ev) => { paused = !paused; ev.target.textContent = paused ? "Resume" : "Pause"; });
        $("loadMore").addEventListener("click", async () => {
            if (!isFinite(oldestId)) return;
            const j = await api(`/api/v1/web/events?limit=100&before_id=${oldestId}&` + filters());
            j.events.forEach((e) => { body.append(row(e)); oldestId = Math.min(oldestId, e.id); });
        });
        loadInitial().then(poll); refresh();
        setInterval(poll, 2000); setInterval(refresh, 5000);
    }

    /* ======================= ATTACKERS PAGE ======================= */
    function initAttackers() {
        let rules = {}, fmt = "nginx";
        async function load() {
            const q = new URLSearchParams({ hours: $("aHours").value }); if ($("aSite").value) q.set("site", $("aSite").value);
            try {
                const j = await api("/api/v1/web/attackers?" + q), b = $("atkBody"); b.replaceChildren();
                if (!j.attackers.length) b.append(el("tr", {}, el("td", { colspan: 8, class: "muted-cell", text: "No attacker activity in this window." })));
                j.attackers.forEach((a) => b.append(el("tr", {},
                    el("td", { class: "mono", text: a.ip }), el("td", { text: a.events }), el("td", { text: a.high }), el("td", { class: "mono", text: Math.round(a.max_risk) }),
                    el("td", { text: a.cats.join(", ") }), el("td", { text: a.paths }), el("td", { class: "mono", text: fmtDT(a.last_seen) }),
                    el("td", {}, a.blocked ? el("button", { class: "btn-secondary", type: "button", text: "Unblock", onclick: async () => { try { await api("/api/v1/web/block/" + encodeURIComponent(a.ip), { method: "DELETE" }); load(); loadBlocks(); } catch (x) { showErr("aErr", x.message); } } })
                        : el("button", { class: "btn-primary", type: "button", text: "Block 24h", onclick: async () => { try { await api("/api/v1/web/block", { method: "POST", body: JSON.stringify({ ip: a.ip, hours: 24, reason: "Blocked from Attackers view: " + a.cats.slice(0, 2).join(", ") }) }); load(); loadBlocks(); } catch (x) { showErr("aErr", x.message); } } })))));
            } catch (x) { showErr("aErr", x.message); }
        }
        async function loadBlocks() {
            const j = await api("/api/v1/web/blocklist"); rules = j.rules;
            const list = $("blockList"); list.replaceChildren();
            if (!j.blocks.length) list.append(el("div", { class: "muted-cell", text: "None." }));
            j.blocks.forEach((b) => list.append(el("div", { class: "bar-row" }, el("span", { class: "mono", text: b.ip }), el("span", { class: "bar-label", text: trunc(b.reason, 60) }), el("span", { class: "mono", text: b.expires_at ? "until " + fmtDT(b.expires_at) : "permanent" }))));
            paintRules();
        }
        function paintRules() { $("ruleOut").textContent = (rules[fmt] || "").trim() || "No IPs blocked."; }
        const tabs = $("ruleTabs");
        ["nginx", "apache", "iptables", "ufw", "cloudflare", "plain"].forEach((f, i) => tabs.append(el("button", { class: "tab-btn" + (i ? "" : " active"), type: "button", text: f, onclick: (ev) => { fmt = f; tabs.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active")); ev.target.classList.add("active"); paintRules(); } })));
        $("copyRules").addEventListener("click", (ev) => copy($("ruleOut").textContent, ev.target));
        $("aSite").addEventListener("change", load); $("aHours").addEventListener("change", load);
        load(); loadBlocks(); setInterval(load, 10000);
    }

    /* ======================= SITES PAGE ======================= */
    function initSites() {
        const baseUrl = JSON.parse($("baseUrl").textContent);
        let snips = {}, active = "nginx", key = "sk_YOUR_KEY", domain = "xyz.com";
        const keyed = (s) => s.split("sk_YOUR_KEY").join(key);
        function paint() { $("snipOut").textContent = keyed(snips[active] || "Create a site first."); }
        async function loadSnips() {
            const j = await api("/api/v1/web/integration?domain=" + encodeURIComponent(domain));
            snips = { nginx: j.nginx, apache: j.apache,
                curl: `# Send one event (or {"events":[...]} up to 1000) from any language/app, fire-and-forget:\ncurl -X POST ${baseUrl}/api/v1/ingest \\\n  -H "X-Api-Key: sk_YOUR_KEY" -H "Content-Type: application/json" \\\n  -d '{"method":"GET","url":"/products?id=1","client_ip":"198.51.100.9","headers":{"user-agent":"Mozilla/5.0"},"status":200}'\n\n# Or ship whole nginx/Apache access-log lines:\ncurl -X POST ${baseUrl}/api/v1/ingest/logs -H "X-Api-Key: sk_YOUR_KEY" --data-binary @access.log\n`,
                pull: `# On the website server (cron every minute): fetch SOC-blocked IPs and reload nginx\n* * * * * root curl -fsS -H "X-Api-Key: sk_YOUR_KEY" ${baseUrl}/api/v1/blocklist.nginx -o /etc/nginx/soc-blocklist.conf.new && mv /etc/nginx/soc-blocklist.conf.new /etc/nginx/soc-blocklist.conf && nginx -t -q && nginx -s reload\n# and in nginx http{} add:  include /etc/nginx/soc-blocklist.conf;\n# Apache: use /api/v1/blocklist.apache. Plain list: /api/v1/blocklist.txt\n` };
            paint();
        }
        async function loadSites() {
            const j = await api("/api/v1/web/sites"), b = $("siteBody"), sel = $("testSite"); b.replaceChildren(); sel.replaceChildren();
            j.sites.filter((s) => s.active).forEach((s) => {
                sel.append(el("option", { value: s.id, text: `${s.name} (${s.domain})` }));
                b.append(el("tr", {}, el("td", { text: s.name }), el("td", { text: s.domain }), el("td", { class: "mono", text: s.key_prefix + "…" }),
                    el("td", { text: (s.requests || 0).toLocaleString() }), el("td", { text: s.threats }), el("td", { text: s.last_seen ? fmtDT(s.last_seen) : "never" }),
                    el("td", { class: "mono", text: s.ml_threshold ? `${s.ml_threshold} (calibrated, n=${s.baseline_n})` : "learning: signatures only" }),
                    el("td", {}, el("button", { class: "btn-danger-ghost", type: "button", text: "Remove", onclick: async () => { if (confirm(`Remove ${s.name}? Its key stops working.`)) { await api("/api/v1/web/sites/" + s.id, { method: "DELETE" }); loadSites(); } } }))));
            });
            if (j.sites.length && domain === "xyz.com") { domain = j.sites.filter((s) => s.active).slice(-1)[0]?.domain || domain; loadSnips(); }
        }
        $("siteForm").addEventListener("submit", async (ev) => {
            ev.preventDefault();
            try {
                const j = await api("/api/v1/web/sites", { method: "POST", body: JSON.stringify({ name: $("sName").value, domain: $("sDomain").value }) });
                key = j.api_key; domain = j.site.domain; $("keyVal").textContent = key; $("keyBox").classList.remove("hidden");
                await loadSites(); await loadSnips();
            } catch (x) { showErr("sErr", x.message); }
        });
        $("copyKey").addEventListener("click", (ev) => copy(key, ev.target));
        $("copySnip").addEventListener("click", (ev) => copy($("snipOut").textContent, ev.target));
        document.querySelectorAll("[data-snip]").forEach((b) => b.addEventListener("click", () => { active = b.dataset.snip; document.querySelectorAll("[data-snip]").forEach((x) => x.classList.toggle("active", x === b)); paint(); }));
        $("testBtn").addEventListener("click", async () => {
            const sid = Number($("testSite").value); if (!sid) return showErr("sErr", "Create a site first.");
            try { const j = await api("/api/v1/web/test-attack", { method: "POST", body: JSON.stringify({ site_id: sid }) }); $("testMsg").textContent = `Sent ${j.submitted} requests. Open Web Traffic to see them.`; loadSites(); }
            catch (x) { showErr("sErr", x.message); }
        });
        loadSites().then(loadSnips);
    }

    document.addEventListener("DOMContentLoaded", () => {
        if ($("feedBody")) initTraffic();
        if ($("atkBody")) initAttackers();
        if ($("siteForm")) initSites();
    });
})();
