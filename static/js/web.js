/* AI threat detect: website traffic pages (traffic / attackers / sites).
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
        const meta = document.querySelector('meta[name="csrf-token"]');
        const extra = meta && meta.content ? { "X-CSRF-Token": meta.content } : {};
        const r = await fetch(url, { ...opts, headers: { ...HDR, ...extra, ...(opts.headers || {}) } });
        const j = await r.json().catch(() => ({ success: false, error: "Bad response" }));
        if (!r.ok || j.success === false) throw new Error(j.error || `HTTP ${r.status}`);
        return j;
    }
    const fmtTime = (ts) => new Date(ts * 1000).toLocaleTimeString([], { hour12: false });
    const fmtDT = (ts) => new Date(ts * 1000).toLocaleString([], { hour12: false });
    const sevBadge = (s) => el("span", { class: `badge badge-${(s || "info").toLowerCase()}`, text: s || "INFO" });
    const trunc = (s, n) => (s && s.length > n ? s.slice(0, n) + "…" : s || "");
    function copy(text, btn) {
        if (!navigator.clipboard) return;
        navigator.clipboard.writeText(text).then(() => { const o = btn.textContent; btn.textContent = "Copied"; setTimeout(() => (btn.textContent = o), 1200); }).catch(() => {});
    }
    function showErr(id, msg) { const b = $(id); if (!b) return; b.textContent = msg; b.classList.remove("hidden"); setTimeout(() => b.classList.add("hidden"), 7000); }

    const repClass = (r) => ({ malicious: "badge-critical", suspicious: "badge-high" }[r] || "badge-info");
    /* ---------------- UI effects (theme-aware widgets) ---------------- */
    const reduceMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const cssv = (n, d) => getComputedStyle(document.documentElement).getPropertyValue(n).trim() || d;
    function countTo(node, target, suffix = "") {
        node.classList.remove("is-loading");
        const to = Number(target);
        if (!Number.isFinite(to) || reduceMotion) { node.textContent = target + suffix; return; }
        const from = Number(node.dataset.v || 0), t0 = performance.now(), dur = 700;
        node.dataset.v = to;
        (function step(t) {
            const k = Math.min(1, (t - t0) / dur), e = 1 - Math.pow(1 - k, 3);
            const v = from + (to - from) * e;
            node.textContent = (Number.isInteger(to) ? Math.round(v) : v.toFixed(1)) + suffix;
            if (k < 1) requestAnimationFrame(step);
        })(t0);
    }
    function spark(svg, series, classes) {
        const NS = "http://www.w3.org/2000/svg", W = 100, H = 26;
        svg.replaceChildren();
        const max = Math.max(1, ...series.flat());
        series.forEach((ys, i) => {
            const pl = document.createElementNS(NS, "polyline");
            pl.setAttribute("class", classes[i]);
            pl.setAttribute("points", ys.map((y, x) => `${(x / Math.max(1, ys.length - 1)) * W},${H - 2 - (y / max) * (H - 4)}`).join(" "));
            svg.append(pl);
        });
    }
    const GAUGE_LEN = 188.5; // length of the 180° arc (r=60)
    function paintGauge(threats, high) {
        // Transparent heuristic: high/critical findings weigh 8x more than other flagged requests; saturates at 100.
        const raw = high * 4 + Math.max(0, threats - high) * 0.5;
        const score = Math.round(100 * (1 - Math.exp(-raw / 30)));
        const lv = score < 20 ? ["LOW", "--emerald"] : score < 45 ? ["GUARDED", "--info"] : score < 70 ? ["ELEVATED", "--orange"] : ["SEVERE", "--crimson"];
        const arc = $("gArc"); if (!arc) return;
        arc.style.setProperty("--ok-c", `var(${lv[1]})`);
        arc.style.strokeDashoffset = GAUGE_LEN * (1 - score / 100);
        $("gLevel").textContent = lv[0]; $("gLevel").style.color = `var(${lv[1]})`;
        $("gScore").textContent = `score ${score} / 100`;
    }
    function toast(e, open) {
        const stack = $("toastStack"); if (!stack) return;
        const t = el("div", { class: `toast ${e.severity === "HIGH" ? "high" : ""}`, role: "status", tabindex: "0" },
            el("b", { text: `${e.severity} · ${e.category}` }), el("span", { text: `${e.client_ip || "?"} ${trunc(e.url, 60)}` }));
        const kill = () => { t.classList.add("out"); setTimeout(() => t.remove(), 300); };
        t.addEventListener("click", () => { open(e.id); kill(); });
        t.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); open(e.id); kill(); } });
        stack.append(t); while (stack.children.length > 4) stack.firstChild.remove();
        setTimeout(kill, 7000);
    }

    /* ======================= SHARED: request detail drawer + analyst verdicts ======================= */
    const MARK_TEXT = {
        fn: ["bad", "You marked this as an attack the AI missed. It is counted as a miss and will be used to retrain the model."],
        tp: ["good", "You confirmed this attack. Counted as caught by the AI."],
        fp: ["", "You marked this as a false alarm. It will teach the model to leave similar requests alone."],
    };
    function makeDetail(onChange) {
        async function open(id) {
            const d = $("detail"); d.classList.remove("hidden"); d.replaceChildren(el("div", { class: "panel-body", text: "Loading…" }));
            try { render((await api(`/api/v1/web/events/${id}`)).event); } catch (e) { d.replaceChildren(el("div", { class: "panel-body error-banner", text: e.message })); }
        }
        function intelBlock(i, ip) {
            const extra = el("div", { class: "muted-cell" });
            const box = el("div", {},
                el("div", { class: "kv" }, el("span", { text: "Country" }), el("b", { text: i.country ? `${i.country_name} (${i.country})` : "unknown" }),
                    el("span", { text: "Reputation" }), el("b", {}, el("span", { class: `badge ${repClass(i.reputation)}`, text: i.reputation.toUpperCase() }))),
                i.reasons.length ? el("ul", { class: "bullet-list" }, i.reasons.map((r) => el("li", { text: r }))) : null, extra);
            api(`/api/v1/web/ip/${encodeURIComponent(ip)}`).then((j) => {
                if (!j.abuseipdb_enabled) return;
                extra.append(el("button", { class: "btn-secondary", type: "button", text: "Check AbuseIPDB", onclick: async () => {
                    try { const a = (await api(`/api/v1/web/ip/${encodeURIComponent(ip)}?deep=1`)).intel.abuseipdb || {};
                        extra.replaceChildren(a.error ? a.error : `AbuseIPDB: confidence ${a.score}% · ${a.reports} reports · ${a.isp || "?"}`); } catch (x) { extra.textContent = x.message; } } }));
            }).catch(() => {});
            return box;
        }
        const section = (title, ...kids) => el("div", {}, el("div", { class: "section-subhead", text: title }), ...kids);
        function render(e) {
            const d = $("detail"), r = e.request || {};
            const flagged = !!e.is_threat;
            const params = [...(r.query_params || []), ...(r.body_params || [])];
            const status = el("select", { "aria-label": "Status" }, ["open", "investigating", "resolved", "false_positive"].map((s) => el("option", { value: s, text: s.replace("_", " "), ...(s === e.status ? { selected: "" } : {}) })));
            const note = el("textarea", { rows: 3, maxlength: 2000, placeholder: "Analyst note" }); note.value = e.note || "";
            const hours = el("select", { "aria-label": "Block duration" }, [["24", "24 hours"], ["168", "7 days"], ["720", "30 days"], ["", "Permanent"]].map(([v, t]) => el("option", { value: v, text: t })));
            const save = async () => {
                try { await api(`/api/v1/web/events/${e.id}`, { method: "PATCH", body: JSON.stringify({ status: status.value, note: note.value }) }); showErr("detailErr", "Saved."); onChange(); }
                catch (x) { showErr("detailErr", x.message); }
            };
            const mark = async (v) => {
                try { await api(`/api/v1/web/events/${e.id}/mark`, { method: "POST", body: JSON.stringify({ verdict: v }) }); onChange(); document.dispatchEvent(new CustomEvent("soc-refresh-help")); open(e.id); }
                catch (x) { showErr("detailErr", x.message); }
            };
            const mk = MARK_TEXT[e.feedback];
            const verdictBox = el("div", { class: "verdict-box" },
                mk ? el("p", {}, el("b", { text: e.feedback === "fn" ? "Missed by AI. " : e.feedback === "tp" ? "Confirmed. " : "False alarm. " }), mk[1]) :
                    el("p", { text: flagged ? "The AI flagged this request. Was it right?" : "The AI called this request clean. If it is actually an attack, mark it: that counts as a miss." }),
                el("div", { class: "row-gap" },
                    !mk && flagged ? el("button", { class: "mini good", type: "button", text: "✔ Confirm attack", onclick: () => mark("attack") }) : null,
                    !mk && !flagged ? el("button", { class: "mini bad", type: "button", text: "⚑ Mark as attack (AI missed it)", onclick: () => mark("attack") }) : null,
                    !mk && flagged ? el("button", { class: "mini", type: "button", text: "✖ False alarm", onclick: () => mark("benign") }) : null,
                    mk ? el("button", { class: "mini", type: "button", text: "Undo mark", onclick: () => mark("clear") }) : null));
            const hits = (e.hits || []).map((h) => el("li", {}, el("b", { text: `${h.rule_id} `, class: "mono" }), `${h.name} `, el("span", { class: "muted-cell", text: `[${h.location}${h.param ? "/" + h.param : ""}] ` }), el("code", { class: "mono", text: trunc(h.evidence, 100) })));
            const grams = (e.ngrams || []).map((g) => el("span", { class: "vote-chip", title: `weight ${g.weight}` }, el("span", { class: "vote-name mono", text: JSON.stringify(g.ngram) }), el("span", { class: "vote-val", text: g.weight })));
            d.replaceChildren(
                el("div", { class: "drawer-head" }, el("div", {}, flagged ? sevBadge(e.severity) : el("span", { class: `badge ${e.feedback === "fn" ? "badge-missed" : "badge-clean"}`, text: e.feedback === "fn" ? "MISSED BY AI" : "CLEAN" }), ` ${e.category}`), el("button", { class: "btn-secondary", type: "button", text: "Close", onclick: () => d.classList.add("hidden") })),
                el("div", { class: "drawer-body" },
                    el("div", { class: "error-banner hidden", id: "detailErr" }),
                    el("p", { text: e.summary }),
                    el("div", { class: "kv" }, el("span", { text: "Risk" }), el("b", { class: "mono", text: `${e.risk}` }), el("span", { text: "Signature" }), el("b", { class: "mono", text: `${Math.round((e.sig_score || 0) * 100)}%` }),
                        el("span", { text: "ML score" }), el("b", { class: "mono", text: `${Math.round((e.ml_prob || 0) * 100)}%` }), el("span", { text: "Source" }), el("b", { class: "mono", text: e.client_ip || "—" }),
                        el("span", { text: "Time" }), el("b", { text: fmtDT(e.ts) }), el("span", { text: "OWASP" }), el("b", { text: e.owasp || "—" }), el("span", { text: "MITRE" }), el("b", { class: "mono", text: e.mitre || "—" })),
                    section("Analyst verdict", verdictBox),
                    e.intel && !e.intel.private ? section("Source intelligence", intelBlock(e.intel, e.client_ip)) : null,
                    section("Request (secrets redacted)", el("pre", { class: "codeblock", text: `${e.method} ${e.url}\nHost: ${e.host || ""}\n` + Object.entries(r.headers || {}).map(([k, v]) => `${k}: ${v}`).join("\n") + (params.length ? "\n\n" + params.map(([k, v]) => `${k} = ${v}`).join("\n") : "") })),
                    hits.length ? section("Signatures matched", el("ul", { class: "bullet-list" }, hits)) : null,
                    grams.length ? section("ML: most suspicious character patterns", el("div", { class: "votes-grid" }, grams)) : null,
                    (e.playbook || []).length ? section("Playbook", el("ul", { class: "bullet-list" }, e.playbook.map((p) => el("li", { text: p })))) : null,
                    section("Respond",
                        el("div", { class: "row-gap" }, status, el("button", { class: "btn-secondary", type: "button", text: "Save status", onclick: save })), note,
                        e.client_ip ? el("div", { class: "row-gap" }, hours, el("button", { class: "btn-primary", type: "button", text: `Block ${e.client_ip}`, onclick: async () => {
                            try { await api("/api/v1/web/block", { method: "POST", body: JSON.stringify({ ip: e.client_ip, site_id: e.site_id, hours: hours.value || null, reason: `${e.category} (event ${e.id})` }) }); showErr("detailErr", `Added to blocklist feed.`); onChange(); }
                            catch (x) { showErr("detailErr", x.message); } } })) : null)));
        }
        return { open };
    }

    /* ---- clear / recall banner, shared by Monitor and All Requests ---- */
    function bindClear(clearBtn, recallBtn, siteSel, reload) {
        const S = window.SOC;
        async function paint() {
            const b = $("clearBanner"), at = S ? S.clearedAt() : 0;
            b.classList.toggle("hidden", !at); if (!at) return;
            let extra = "";
            try { const h = await api(`/api/v1/web/events/hidden?before_ts=${at}${siteSel && siteSel.value ? "&site=" + siteSel.value : ""}`); extra = ` · ${h.requests.toLocaleString()} requests (${h.flagged.toLocaleString()} flagged) hidden`; } catch { /* count is optional */ }
            $("clearText").replaceChildren(el("b", { text: "Screen cleared" }), ` at ${fmtTime(at)}${extra}. Only newer traffic is shown. Nothing was deleted.`);
        }
        clearBtn.addEventListener("click", () => S.clear());
        recallBtn.addEventListener("click", () => S.recall());
        if (S) S.onClearChange(() => { paint(); reload(); });
        paint();
        return paint;
    }
    const since = () => (window.SOC && window.SOC.sinceParam()) || "";

    /* ======================= TRAFFIC PAGE ======================= */
    function initTraffic() {
        let lastId = 0, oldestId = Infinity, paused = false, primed = false, minutes = 60;
        const charts = {};
        const body = $("feedBody");
        const detail = makeDetail(() => { loadInitial(); refresh(); });
        const filters = () => {
            const p = new URLSearchParams();
            if ($("fSite").value) p.set("site", $("fSite").value);
            if ($("fSev").value) p.set("min_severity", $("fSev").value);
            if ($("fCat").value) p.set("category", $("fCat").value);
            if ($("fStatus").value) p.set("status", $("fStatus").value);
            if ($("fQ").value.trim()) p.set("q", $("fQ").value.trim());
            if ($("fThreats").checked) p.set("threats_only", "1");
            const s = since(); if (s) p.set("since_ts", s.split("=")[1]);
            return p;
        };
        function row(e) {
            const flagged = e.is_threat || e.feedback === "fn";
            const tr = el("tr", { class: `feed-row sev-${e.severity}${flagged ? " flagged" : ""}${primed ? " fresh" : ""}`, tabindex: "0", "data-id": e.id });
            const open = () => detail.open(e.id);
            tr.addEventListener("click", open);
            tr.addEventListener("keydown", (k) => { if (k.key === "Enter") open(); });
            tr.append(
                el("td", { class: "mono", text: fmtTime(e.ts) }), el("td", {}, flagged ? sevBadge(e.severity) : el("span", { class: "badge badge-clean", text: "CLEAN" })),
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
            if (!j.events.length) body.append(el("tr", {}, el("td", { colspan: 8, class: "muted-cell", text: since() ? "Nothing new since you cleared the screen." : "No matching events yet." })));
            primed = true;
        }
        let pollBusy = false;
        async function poll() {
            if (paused || pollBusy || document.hidden) return;
            pollBusy = true;
            try {
                // Ascending order guarantees no intermediate alerts are skipped under burst load
                const order = lastId > 0 ? "&order=asc" : "";
                const j = await api(`/api/v1/web/events?limit=200&since_id=${lastId}${order}&` + filters());
                if (j.events.length) {
                    clearPlaceholder();
                    const ordered = lastId > 0 ? j.events : [...j.events].reverse();
                    ordered.forEach((e) => {
                        body.prepend(row(e));
                        lastId = Math.max(lastId, e.id);
                        if (e.severity === "CRITICAL" || e.severity === "HIGH") toast(e, detail.open);
                    });
                    while (body.children.length > 400) body.lastChild.remove();
                    if (body.lastChild && body.lastChild.dataset?.id) {
                        oldestId = Number(body.lastChild.dataset.id) || oldestId;
                    }
                }
                $("livePill").classList.remove("offline"); $("liveText").textContent = "live";
            } catch { $("livePill").classList.add("offline"); $("liveText").textContent = "disconnected"; }
            finally { pollBusy = false; }
        }
        /* ---- world map of attack origins (incremental SVG update; coastline built once) ---- */
        const NS = "http://www.w3.org/2000/svg";
        let world = null, worldFailed = false, mapSvg = null, mapDotsLayer = null;
        async function drawMap(origins) {
            const box = $("worldMap"); if (!box || worldFailed) return;
            if (!world) {
                try {
                    const r = await fetch("/api/v1/web/map/world.json");
                    if (!r.ok) { worldFailed = true; return; }
                    world = await r.json();
                } catch { worldFailed = true; return; }
            }
            if (!mapSvg) {
                mapSvg = document.createElementNS(NS, "svg");
                mapSvg.setAttribute("viewBox", `0 0 ${world.w} ${world.h}`);
                mapSvg.setAttribute("class", "map-svg");
                mapSvg.setAttribute("aria-hidden", "true");
                const land = document.createElementNS(NS, "path");
                land.setAttribute("d", world.d); land.setAttribute("class", "map-land");
                mapDotsLayer = document.createElementNS(NS, "g");
                mapSvg.append(land, mapDotsLayer);
                box.replaceChildren(mapSvg);
            }
            const proj = (lon, lat) => [(lon + 180) / 360 * world.w, (world.top - Math.max(world.bot, Math.min(world.top, lat))) / (world.top - world.bot) * world.h];
            const max = Math.max(1, ...origins.map((o) => o.threats)), nowS = Date.now() / 1000;
            const frag = document.createDocumentFragment();
            origins.filter((o) => o.lat != null).forEach((o) => {
                const [x, y] = proj(o.lon, o.lat), r = 5 + 20 * Math.sqrt(o.threats / max);
                const g = document.createElementNS(NS, "g");
                g.setAttribute("class", "map-dot" + (o.high ? " hot" : "") + (nowS - o.last_ts < 120 ? " live" : ""));
                const c = document.createElementNS(NS, "circle");
                c.setAttribute("cx", x); c.setAttribute("cy", y); c.setAttribute("r", r.toFixed(1));
                const t = document.createElementNS(NS, "title");
                t.textContent = `${o.name} (approx. country): ${o.threats} threats from ${o.ips} IPs`;
                g.append(c, t); frag.append(g);
            });
            mapDotsLayer.replaceChildren(frag);
            box.setAttribute("aria-label", origins.length
                ? `World map of approximate attack origins: ${origins.length} countries`
                : "World map of approximate attack origins: no data");
        }
        function drawOrigins(origins) {
            const list = $("originList"); if (!list) return;
            bars(list, origins.slice(0, 8).map((o) => ({ category: `${o.name} (${o.country})`, n: o.threats })), "category");
            $("mapNote").textContent = origins.length ? `${origins.length} countries` : "";
        }
        function bars(container, items, key) {
            container.replaceChildren();
            if (!items.length) { container.append(el("div", { class: "muted-cell", text: "No data yet." })); return; }
            const max = Math.max(...items.map((i) => i.n));
            items.forEach((i) => container.append(el("div", { class: "bar-row" },
                el("span", { class: "bar-label", title: i[key], text: trunc(i[key], 38) }),
                el("span", { class: "bar-track" }, el("span", { class: "bar-fill", style: `width:${Math.max(4, (i.n / max) * 100)}%` })),
                el("span", { class: "bar-num mono", text: i.n }))));
        }

        /* ---- charts (Chart.js; colours come from the active theme) ---- */
        const palette = () => [cssv("--c1", "#95A4FC"), cssv("--c2", "#BAEDBD"), cssv("--c3", "#1C1C1C"), cssv("--c4", "#B1E3FF"), cssv("--c5", "#A8C5DA"), cssv("--c6", "#A1E3CB")];
        const axis = () => ({ ticks: { color: cssv("--text-muted", "#8294B0"), font: { size: 11 } }, grid: { color: cssv("--line", "#eee"), drawTicks: false }, border: { display: false } });
        function recolor() {
            if (charts.ts) {
                const light = document.documentElement.getAttribute("data-theme") === "light";
                const a = light ? cssv("--text-primary", "#1C1C1C") : cssv("--c1", "#8DA2FF"), bad = cssv("--crimson", "#C62839");
                const d = charts.ts.data.datasets;
                d[0].borderColor = a; d[1].borderColor = bad;
                const g = charts.ts.ctx.createLinearGradient(0, 0, 0, 240); g.addColorStop(0, a + "22"); g.addColorStop(1, a + "00"); d[0].backgroundColor = g;
                ["x", "y"].forEach((k) => { Object.assign(charts.ts.options.scales[k], axis(), { display: true }); charts.ts.options.scales[k].grid.display = k === "y"; });
                charts.ts.update("none");
            }
            if (charts.sev) { charts.sev.options.scales.x.ticks.color = cssv("--text-muted"); charts.sev.options.scales.y.ticks.color = cssv("--text-muted"); charts.sev.options.scales.y.grid.color = cssv("--line"); charts.sev.update("none"); }
            if (charts.loc) { charts.loc.data.datasets[0].backgroundColor = locColors(charts.loc.data.labels.length); charts.loc.data.datasets[0].borderColor = cssv("--panel", "#fff"); charts.loc.update("none"); }
        }
        const locColors = (n) => { const p = palette(); return Array.from({ length: n }, (_, i) => p[i % p.length]); };
        window.addEventListener("soc-theme", () => setTimeout(recolor, 30));
        function drawTs(series) {
            if (!window.Chart || !$("tsChart")) return;
            const labels = series.map((s) => fmtTime(s.t).slice(0, 5)), ds = [series.map((s) => s.total), series.map((s) => s.flagged)];
            if (!charts.ts) {
                charts.ts = new Chart($("tsChart"), { type: "line", data: { labels, datasets: [
                    { label: "All requests", data: ds[0], fill: true, tension: .4, pointRadius: 0, borderWidth: 1.6 },
                    { label: "Flagged", data: ds[1], fill: false, tension: .4, pointRadius: 0, borderWidth: 1.6, borderDash: [4, 4] }] },
                    options: { responsive: true, maintainAspectRatio: false, animation: { duration: reduceMotion ? 0 : 700 }, interaction: { mode: "index", intersect: false },
                        plugins: { legend: { display: false }, tooltip: { padding: 10, cornerRadius: 8 } },
                        scales: { x: { ticks: { maxTicksLimit: 8 } }, y: { beginAtZero: true, ticks: { precision: 0, maxTicksLimit: 5 } } } } });
                recolor();
            } else { charts.ts.data.labels = labels; charts.ts.data.datasets[0].data = ds[0]; charts.ts.data.datasets[1].data = ds[1]; charts.ts.update(); }
        }
        function drawSev(sev) {
            if (!window.Chart || !$("sevChart")) return;
            const names = ["CRITICAL", "HIGH", "MEDIUM", "LOW"], vals = names.map((n) => sev[n] || 0);
            const cols = [cssv("--crimson"), cssv("--orange"), cssv("--c1"), cssv("--c4")];
            if (!charts.sev) {
                charts.sev = new Chart($("sevChart"), { type: "bar", data: { labels: names.map((n) => n[0] + n.slice(1).toLowerCase()), datasets: [{ data: vals, backgroundColor: cols, borderRadius: 8, borderSkipped: false, maxBarThickness: 44 }] },
                    options: { responsive: true, maintainAspectRatio: false, animation: { duration: reduceMotion ? 0 : 700 }, plugins: { legend: { display: false }, tooltip: { padding: 10, cornerRadius: 8 } },
                        scales: { x: { grid: { display: false }, border: { display: false }, ticks: { color: cssv("--text-muted") } }, y: { beginAtZero: true, border: { display: false }, grid: { color: cssv("--line") }, ticks: { precision: 0, maxTicksLimit: 5, color: cssv("--text-muted") } } } } });
            } else { charts.sev.data.datasets[0].data = vals; charts.sev.data.datasets[0].backgroundColor = cols; charts.sev.update(); }
        }
        function drawLoc(origins) {
            const leg = $("locLegend"); if (!leg) return;
            const top = origins.slice(0, 5), rest = origins.slice(5).reduce((n, o) => n + o.threats, 0);
            const items = top.map((o) => ({ name: o.name, n: o.threats })); if (rest) items.push({ name: "Other", n: rest });
            const total = items.reduce((n, i) => n + i.n, 0), cols = locColors(Math.max(1, items.length));
            leg.replaceChildren();
            if (!items.length) leg.append(el("li", { class: "muted-cell", text: "No attacks with a known country yet." }));
            items.forEach((i, k) => leg.append(el("li", {}, el("i", { style: `background:${cols[k]}` }), el("span", { text: i.name }), el("b", { text: `${Math.round((i.n / total) * 1000) / 10}%` }))));
            if (!window.Chart || !$("locChart")) return;
            const labels = items.length ? items.map((i) => i.name) : ["none"], data = items.length ? items.map((i) => i.n) : [1];
            const colors = items.length ? cols : [cssv("--bg-elevated")];
            if (!charts.loc) {
                charts.loc = new Chart($("locChart"), { type: "doughnut", data: { labels, datasets: [{ data, backgroundColor: colors, borderColor: cssv("--panel"), borderWidth: 3, hoverOffset: 4 }] },
                    options: { responsive: true, maintainAspectRatio: false, cutout: "62%", animation: { duration: reduceMotion ? 0 : 700 }, plugins: { legend: { display: false }, tooltip: { enabled: items.length > 0 } } } });
            } else { charts.loc.data.labels = labels; charts.loc.data.datasets[0].data = data; charts.loc.data.datasets[0].backgroundColor = colors; charts.loc.options.plugins.tooltip.enabled = items.length > 0; charts.loc.update(); }
        }
        async function refresh() {
            try {
                const q = new URLSearchParams({ minutes }); if ($("fSite").value) q.set("site", $("fSite").value);
                const s = since(); if (s) q.set("since_ts", s.split("=")[1]);
                const j = await api("/api/v1/web/overview?" + q);
                const k = j.kpi, win = s ? "since clear" : "in 24h";
                countTo($("kRpm"), k.rpm); $("kReq24").textContent = `${k.requests_24h.toLocaleString()} ${win}`;
                countTo($("kThreats"), k.threats_24h); $("kHigh").textContent = k.high_24h; countTo($("kOpen"), k.open_threats);
                countTo($("kAttackers"), k.attackers_24h); $("kBlocked").textContent = k.blocked_ips;
                paintGauge(k.threats_24h, k.high_24h);
                if ($("spA")) { spark($("spA"), [j.series.map((x) => x.total)], ["s-a"]); spark($("spB"), [j.series.map((x) => x.flagged)], ["s-b"]); }
                const p = j.pipeline; $("livePill").title = `queue ${p.queue_depth} · ${p.avg_score_ms} ms per request${p.dropped ? " · " + p.dropped + " dropped" : ""}`;
                bars($("catBars"), j.categories.slice(0, 6), "category"); bars($("pathList"), j.top_paths.slice(0, 5), "path");
                const cn = j.country_names || {};
                const origins = (j.origins || []).map((o) => ({ ...o, name: (cn[o.country] || {}).name || o.country, lat: (cn[o.country] || {}).lat, lon: (cn[o.country] || {}).lon }));
                drawMap(origins); drawOrigins(origins); drawLoc(origins); drawSev(j.severity || {}); drawTs(j.series);
            } catch { /* transient */ }
            try {
                const st = (await api("/api/v1/web/ai-stats" + ($("fSite").value ? "?site=" + $("fSite").value : ""))).stats;
                countTo($("kMissed"), st.missed); $("kCaught").textContent = st.caught; $("kFalse").textContent = st.false_alarms;
                $("kMissRate").textContent = st.miss_rate === null ? "no reviews yet" : `${Math.round(st.miss_rate * 100)}% of confirmed attacks were missed`;
            } catch { /* ignore */ }
        }
        const repLink = () => { const q = new URLSearchParams({ hours: $("rHours").value }); if ($("fSite").value) q.set("site", $("fSite").value); $("rLink").href = "/api/v1/web/report.pdf?" + q; };
        ["rHours", "fSite"].forEach((id) => $(id).addEventListener("change", repLink));
        ["fSite", "fSev", "fCat", "fStatus", "fThreats"].forEach((id) => $(id).addEventListener("change", () => { loadInitial(); refresh(); paintBanner(); }));
        let t; $("fQ").addEventListener("input", () => { clearTimeout(t); t = setTimeout(loadInitial, 300); });
        $("fPause").addEventListener("click", (ev) => { paused = !paused; ev.target.textContent = paused ? "Resume" : "Pause"; });
        $("winTabs").querySelectorAll("button").forEach((b) => b.addEventListener("click", () => {
            minutes = Number(b.dataset.min); $("winTabs").querySelectorAll("button").forEach((x) => x.classList.toggle("active", x === b));
            if (charts.ts) { charts.ts.data.labels = []; } refresh();
        }));
        $("loadMore").addEventListener("click", async () => {
            if (!isFinite(oldestId)) return;
            const j = await api(`/api/v1/web/events?limit=100&before_id=${oldestId}&` + filters());
            j.events.forEach((e) => { body.append(row(e)); oldestId = Math.min(oldestId, e.id); });
        });
        const paintBanner = bindClear($("fClear"), $("fRecall"), $("fSite"), () => { loadInitial(); refresh(); });
        loadInitial().then(poll).catch(() => {}); refresh();
        setInterval(poll, 2000); setInterval(() => { if (!document.hidden) refresh(); }, 5000);
        document.addEventListener("visibilitychange", () => { if (!document.hidden) { poll(); refresh(); } });
    }

    /* ======================= ALL REQUESTS PAGE ======================= */
    function initRequests() {
        let lastId = 0, oldestId = Infinity, paused = false, primed = false, verdict = "";
        const body = $("reqBody"), shown = new Map();      // id -> event, for counters and CSV export
        const detail = makeDetail(() => { reloadRows(); loadStats(); });
        const params = new URLSearchParams(location.search);
        if (params.get("q")) $("rQ").value = params.get("q").slice(0, 100);
        if (["flagged", "clean", "missed", "reviewed"].includes(params.get("verdict"))) verdict = params.get("verdict");
        $("vSeg").querySelectorAll("button").forEach((b) => b.classList.toggle("active", b.dataset.v === verdict));
        const filters = () => {
            const p = new URLSearchParams({ kind: "request" });
            if ($("rSite").value) p.set("site", $("rSite").value);
            if (verdict) p.set("verdict", verdict);
            if ($("rCat").value) p.set("category", $("rCat").value);
            if ($("rQ").value.trim()) p.set("q", $("rQ").value.trim());
            const s = since(); if (s) p.set("since_ts", s.split("=")[1]);
            return p;
        };
        const isFlagged = (e) => !!e.is_threat || e.feedback === "fn";
        function counters() {
            let f = 0, c = 0; shown.forEach((e) => { if (isFlagged(e)) f++; else c++; });
            $("qTotal").textContent = shown.size.toLocaleString(); $("qFlagged").textContent = f.toLocaleString(); $("qClean").textContent = c.toLocaleString();
        }
        async function loadStats() {
            try {
                const st = (await api("/api/v1/web/ai-stats" + ($("rSite").value ? "?site=" + $("rSite").value : ""))).stats;
                $("qMissed").textContent = st.missed;
                $("qMissMeta").textContent = st.reviewed ? `${st.caught} caught · ${st.false_alarms} false alarms reviewed` : "analyst-marked attacks";
            } catch { /* ignore */ }
        }
        async function doMark(e, v, tr) {
            try {
                const r = await api(`/api/v1/web/events/${e.id}/mark`, { method: "POST", body: JSON.stringify({ verdict: v }) });
                e.feedback = r.feedback; shown.set(e.id, e); tr.replaceWith(row(e, false)); counters(); loadStats();
                toast({ severity: "HIGH", category: r.feedback === "fn" ? "Marked as a miss" : r.feedback === "tp" ? "Attack confirmed" : r.feedback === "fp" ? "Marked as false alarm" : "Mark cleared", client_ip: e.client_ip, url: e.url }, detail.open);
                document.dispatchEvent(new CustomEvent("soc-refresh-help"));
            } catch (x) { showErr("rErr", x.message); }
        }
        function row(e, fresh) {
            const flagged = isFlagged(e), fb = e.feedback;
            const tr = el("tr", { class: `feed-row sev-${e.severity}${flagged ? " flagged" : ""}${fresh && primed ? " fresh" : ""}`, tabindex: "0", "data-id": e.id });
            const open = () => detail.open(e.id);
            tr.addEventListener("click", open); tr.addEventListener("keydown", (k) => { if (k.key === "Enter" && k.target === tr) open(); });
            const btn = (cls, text, v, tip) => el("button", { class: `mini ${cls}`, type: "button", text, title: tip, onclick: (ev) => { ev.stopPropagation(); doMark(e, v, tr); } });
            const actions = !fb ? (flagged ? [btn("good", "Confirm", "attack", "Yes, this is an attack"), btn("", "False alarm", "benign", "Not an attack")]
                : [btn("bad", "Mark as attack", "attack", "The AI missed this: counts as a miss")]) : [btn("", "Undo", "clear", "Remove my mark")];
            const verdictCell = fb === "fn" ? el("span", { class: "badge badge-missed", text: "MISSED BY AI" }) : e.is_threat ? sevBadge(e.severity) : el("span", { class: "badge badge-clean", text: "CLEAN" });
            const analyst = fb ? el("span", { class: `badge badge-${fb === "fn" ? "missed" : fb}`, text: { fn: "attack (marked)", tp: "confirmed", fp: "false alarm" }[fb] }) : "";
            const ccode = e.country ? ` ${e.country}` : "";
            tr.append(el("td", { class: "mono", title: fmtDT(e.ts), text: fmtTime(e.ts) }), el("td", {}, verdictCell), el("td", { class: "mono", text: `${Math.round(e.risk)}` }),
                el("td", { class: "mono", text: e.method }), el("td", { class: "mono req-cell", title: e.url, text: trunc(e.kind === "behavior" ? e.summary : e.url, 90) }),
                el("td", { class: "mono", text: (e.client_ip || "—") + ccode }), el("td", { class: "mono", text: e.status_code || "—" }), el("td", {}, analyst), el("td", {}, el("div", { class: "row-actions" }, actions)));
            return tr;
        }
        function put(e, mode) { shown.set(e.id, e); const tr = row(e, mode === "new"); if (mode === "old") body.append(tr); else body.prepend(tr); }
        async function reloadRows() {
            lastId = 0; oldestId = Infinity; body.replaceChildren(); shown.clear();
            const j = await api("/api/v1/web/events?limit=100&" + filters());
            j.events.forEach((e) => { put(e, "old"); lastId = Math.max(lastId, e.id); oldestId = Math.min(oldestId, e.id); });
            if (!j.events.length) body.append(el("tr", {}, el("td", { colspan: 9, class: "muted-cell", text: since() ? "Nothing new since you cleared the screen." : "No requests match. Connect a site and send it traffic." })));
            primed = true; counters();
        }
        let pollBusy = false;
        async function poll() {
            if (paused || pollBusy || document.hidden) return;
            pollBusy = true;
            try {
                const order = lastId > 0 ? "&order=asc" : "";
                const j = await api(`/api/v1/web/events?limit=200&since_id=${lastId}${order}&` + filters());
                if (j.events.length) {
                    const ph = body.querySelector(".muted-cell"); if (ph) ph.closest("tr").remove();
                    const ordered = lastId > 0 ? j.events : [...j.events].reverse();
                    ordered.forEach((e) => { put(e, "new"); lastId = Math.max(lastId, e.id); });
                    while (body.children.length > 500) { const last = body.lastChild; shown.delete(Number(last.dataset.id)); last.remove(); }
                    if (body.lastChild && body.lastChild.dataset?.id) {
                        oldestId = Number(body.lastChild.dataset.id) || oldestId;
                    }
                    counters();
                }
                $("livePill").classList.remove("offline"); $("liveText").textContent = "live";
            } catch { $("livePill").classList.add("offline"); $("liveText").textContent = "disconnected"; }
            finally { pollBusy = false; }
        }
        $("vSeg").querySelectorAll("button").forEach((b) => b.addEventListener("click", () => { verdict = b.dataset.v; $("vSeg").querySelectorAll("button").forEach((x) => x.classList.toggle("active", x === b)); reloadRows(); }));
        ["rSite", "rCat"].forEach((id) => $(id).addEventListener("change", () => { reloadRows(); loadStats(); paintBanner(); }));
        let t; $("rQ").addEventListener("input", () => { clearTimeout(t); t = setTimeout(reloadRows, 300); });
        $("rPause").addEventListener("click", (ev) => { paused = !paused; ev.target.textContent = paused ? "Resume" : "Pause"; });
        $("rMore").addEventListener("click", async () => {
            if (!isFinite(oldestId)) return;
            const j = await api(`/api/v1/web/events?limit=100&before_id=${oldestId}&` + filters());
            j.events.forEach((e) => { put(e, "old"); oldestId = Math.min(oldestId, e.id); }); counters();
        });
        $("rCsv").addEventListener("click", () => {
            // Request data is attacker-controlled: neutralise spreadsheet formulas (=, +, -, @, tab, CR) before export.
            const cell = (v) => { let s = String(v ?? ""); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return `"${s.replace(/"/g, '""')}"`; };
            const head = ["time", "verdict", "risk", "method", "url", "client_ip", "country", "http_status", "category", "analyst_mark"];
            const lines = [head.join(",")];
            [...shown.values()].sort((a, b) => b.id - a.id).forEach((e) => lines.push([new Date(e.ts * 1000).toISOString(), isFlagged(e) ? (e.feedback === "fn" ? "missed_by_ai" : e.severity) : "clean", e.risk, e.method, e.url, e.client_ip, e.country, e.status_code, e.category, e.feedback || ""].map(cell).join(",")));
            const blobUrl = URL.createObjectURL(new Blob([lines.join("\n")], { type: "text/csv" }));
            const a = el("a", { href: blobUrl, download: "requests.csv" });
            document.body.append(a); a.click(); a.remove();
            setTimeout(() => URL.revokeObjectURL(blobUrl), 1000);
        });
        const paintBanner = bindClear($("rClear"), $("rRecall"), $("rSite"), () => reloadRows());
        reloadRows().then(() => { const o = Number(params.get("open")); if (o) detail.open(o); }).catch(() => {});
        loadStats();
        setInterval(poll, 2000);
        setInterval(() => { if (!document.hidden) loadStats(); }, 10000);
        document.addEventListener("visibilitychange", () => { if (!document.hidden) { poll(); loadStats(); } });
    }

    /* ======================= ATTACKERS PAGE ======================= */
    function initAttackers() {
        let rules = {}, fmt = "nginx";
        async function load() {
            const q = new URLSearchParams({ hours: $("aHours").value }); if ($("aSite").value) q.set("site", $("aSite").value);
            try {
                const j = await api("/api/v1/web/attackers?" + q), b = $("atkBody"); b.replaceChildren();
                if (!j.attackers.length) b.append(el("tr", {}, el("td", { colspan: 10, class: "muted-cell", text: "No attacker activity in this window." })));
                j.attackers.forEach((a) => b.append(el("tr", {},
                    el("td", { class: "mono", text: a.ip }), el("td", { text: a.country ? `${a.country_name} (${a.country})` : "—" }),
                    el("td", {}, el("span", { class: `badge ${repClass(a.reputation)}`, title: (a.rep_reasons || []).join("; "), text: a.reputation })), el("td", { text: a.events }), el("td", { text: a.high }), el("td", { class: "mono", text: Math.round(a.max_risk) }),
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

    /* ======================= INCIDENTS PAGE ======================= */
    function initIncidents() {
        async function load() {
            const q = new URLSearchParams(); if ($("iSite").value) q.set("site", $("iSite").value); if ($("iStatus").value) q.set("status", $("iStatus").value);
            try {
                const j = await api("/api/v1/web/incidents?" + q), b = $("incBody"); b.replaceChildren();
                $("iCount").textContent = `${j.incidents.length} shown`;
                if (!j.incidents.length) b.append(el("tr", {}, el("td", { colspan: 9, class: "muted-cell", text: "No incidents for this filter." })));
                j.incidents.forEach((i) => b.append(el("tr", { class: `feed-row sev-${i.severity}`, tabindex: "0", onclick: () => open(i.id) },
                    el("td", { class: "mono", text: i.id }), el("td", {}, sevBadge(i.severity)), el("td", { text: trunc(i.title, 90) }), el("td", { class: "mono", text: i.client_ip }),
                    el("td", { text: i.event_count }), el("td", { class: "mono", text: Math.round(i.max_risk) }), el("td", { class: "mono", text: fmtDT(i.first_seen) }),
                    el("td", { class: "mono", text: fmtDT(i.last_seen) }), el("td", { text: i.status.replace("_", " ") }))));
            } catch (x) { showErr("iErr", x.message); }
        }
        async function open(id) {
            const d = $("detail"); d.classList.remove("hidden"); d.replaceChildren(el("div", { class: "panel-body", text: "Loading…" }));
            try { render((await api(`/api/v1/web/incidents/${id}`)).incident); } catch (x) { d.replaceChildren(el("div", { class: "panel-body error-banner", text: x.message })); }
        }
        function render(i) {
            const d = $("detail");
            const status = el("select", { "aria-label": "Status" }, ["open", "investigating", "resolved", "false_positive"].map((s) => el("option", { value: s, text: s.replace("_", " "), ...(s === i.status ? { selected: "" } : {}) })));
            const note = el("textarea", { rows: 3, maxlength: 2000, placeholder: "Case notes" }); note.value = i.note || "";
            const save = async () => { try { await api(`/api/v1/web/incidents/${i.id}`, { method: "PATCH", body: JSON.stringify({ status: status.value, note: note.value }) }); showErr("dErr", "Saved."); load(); } catch (x) { showErr("dErr", x.message); } };
            const hours = el("select", { "aria-label": "Block duration" }, [["24", "24 hours"], ["168", "7 days"], ["720", "30 days"], ["", "Permanent"]].map(([v, t]) => el("option", { value: v, text: t })));
            const intel = i.intel || {};
            const timeline = i.events.map((e) => el("li", {}, el("span", { class: "mono muted-cell", text: fmtDT(e.ts) + " " }), sevBadge(e.severity), ` ${e.category} `, el("code", { class: "mono", text: trunc(e.kind === "behavior" ? e.summary : `${e.method} ${e.url}`, 90) })));
            d.replaceChildren(
                el("div", { class: "drawer-head" }, el("div", {}, sevBadge(i.severity), ` Incident #${i.id}`), el("button", { class: "btn-secondary", type: "button", text: "Close", onclick: () => d.classList.add("hidden") })),
                el("div", { class: "drawer-body" },
                    el("div", { class: "error-banner hidden", id: "dErr" }),
                    el("p", { text: i.title }),
                    el("div", { class: "kv" }, el("span", { text: "Source" }), el("b", { class: "mono", text: i.client_ip }),
                        el("span", { text: "Country" }), el("b", { text: intel.country ? `${intel.country_name} (${intel.country})` : "unknown" }),
                        el("span", { text: "Reputation" }), el("b", {}, el("span", { class: `badge ${repClass(intel.reputation || "")}`, text: (intel.reputation || "unknown").toUpperCase() })),
                        el("span", { text: "Site" }), el("b", { text: i.site_name || "—" }), el("span", { text: "Events" }), el("b", { class: "mono", text: i.event_count }),
                        el("span", { text: "Window" }), el("b", { text: `${fmtDT(i.first_seen)} → ${fmtDT(i.last_seen)}` })),
                    el("div", {}, el("div", { class: "section-subhead", text: "Attack stages (in order seen)" }), el("div", { class: "row-gap" }, i.categories.map((c, n) => el("span", { class: "badge badge-info", text: `${n + 1}. ${c}` })))),
                    i.playbook.length ? el("div", {}, el("div", { class: "section-subhead", text: "Recommended response" }), el("ul", { class: "bullet-list" }, i.playbook.map((p) => el("li", { text: p })))) : null,
                    el("div", {}, el("div", { class: "section-subhead", text: `Timeline (${i.events.length}${i.event_count > i.events.length ? " of " + i.event_count : ""})` }), el("ul", { class: "bullet-list timeline" }, timeline)),
                    el("div", {}, el("div", { class: "section-subhead", text: "Respond" }),
                        el("div", { class: "row-gap" }, status, el("button", { class: "btn-secondary", type: "button", text: "Save", onclick: save })), note,
                        el("div", { class: "row-gap" }, hours, el("button", { class: "btn-primary", type: "button", text: `Block ${i.client_ip}`, onclick: async () => {
                            try { await api("/api/v1/web/block", { method: "POST", body: JSON.stringify({ ip: i.client_ip, site_id: i.site_id, hours: hours.value || null, reason: `Incident #${i.id}: ${trunc(i.title, 80)}` }) }); showErr("dErr", "Added to blocklist feed."); }
                            catch (x) { showErr("dErr", x.message); } } })))));
        }
        ["iSite", "iStatus"].forEach((id) => $(id).addEventListener("change", load));
        load(); setInterval(load, 10000);
    }

    /* ======================= SITES PAGE ======================= */
    function initSites() {
        const baseUrl = JSON.parse($("baseUrl").textContent);
        async function loadNotify() {
            try {
                const n = (await api("/api/v1/web/notify")).notify, box = $("notifyChannels"); box.replaceChildren();
                Object.entries(n.channels).forEach(([k, on]) => box.append(el("span", { class: `badge ${on ? "badge-low" : "badge-info"}`, text: `${k}: ${on ? "on" : "off"}` })));
                $("notifyInfo").textContent = Object.values(n.channels).some(Boolean)
                    ? `Sends ${n.min_severity}+ alerts, once per attacker/category per window. Sent ${n.sent}, failed ${n.failed}, held back ${n.suppressed}${n.last_error ? " · last error: " + n.last_error : ""}.`
                    : "No channel configured yet: alerts stay on the dashboard only.";
            } catch (x) { showErr("notifyErr", x.message); }
        }
        $("notifyTest").addEventListener("click", async () => {
            try { const r = (await api("/api/v1/web/notify/test", { method: "POST", body: "{}" })).results; showErr("notifyErr", Object.entries(r).map(([k, v]) => `${k}: ${v}`).join(" · ")); loadNotify(); }
            catch (x) { showErr("notifyErr", x.message); }
        });
        loadNotify();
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
            try { const j = await api("/api/v1/web/test-attack", { method: "POST", body: JSON.stringify({ site_id: sid }) }); $("testMsg").textContent = `Sent ${j.submitted} requests. Open Web Traffic to see them.`; try { localStorage.setItem("soc-did-test", "1"); } catch (e) { /* ignore */ } document.dispatchEvent(new CustomEvent("soc-refresh-help")); loadSites(); }
            catch (x) { showErr("sErr", x.message); }
        });
        loadSites().then(loadSnips);
    }

    /* ======================= ANALYST DATA & RETRAIN PAGE ======================= */
    function initData() {
        let labelFilter = "", lastScores = new Map(), pollTimer = null, wasRunning = false;
        const setBanner = (id, msg, timeoutMs = 7000) => {
            const b = $(id); if (!b) return;
            b.textContent = msg; b.classList.remove("hidden");
            if (timeoutMs > 0) setTimeout(() => b.classList.add("hidden"), timeoutMs);
        };
        const clearBanners = () => { $("cdErr")?.classList.add("hidden"); $("cdOk")?.classList.add("hidden"); };
        const showOk = (msg) => { $("cdErr")?.classList.add("hidden"); setBanner("cdOk", msg, 8000); };
        const showFail = (msg) => { $("cdOk")?.classList.add("hidden"); setBanner("cdErr", msg, 9000); };

        // Sync label -> default family so benign defaults to "normal"
        const syncLabelFamily = (lblSel, famSel) => {
            lblSel.addEventListener("change", () => {
                if (lblSel.value === "0") { famSel.value = "normal"; famSel.disabled = true; }
                else { famSel.disabled = false; if (famSel.value === "normal") famSel.value = "anomalous"; }
            });
        };
        syncLabelFamily($("sdLabel"), $("sdFamily"));
        syncLabelFamily($("bdLabel"), $("bdFamily"));
        syncLabelFamily($("udLabel"), $("udFamily"));

        // Mode tabs (single / bulk / upload)
        const forms = { single: $("singleDataForm"), bulk: $("bulkDataForm"), upload: $("uploadDataForm") };
        document.querySelectorAll("[data-dmode]").forEach((btn) => {
            btn.addEventListener("click", () => {
                const mode = btn.dataset.dmode;
                document.querySelectorAll("[data-dmode]").forEach((b) => {
                    const active = b === btn;
                    b.classList.toggle("active", active);
                    b.setAttribute("aria-selected", active ? "true" : "false");
                });
                Object.entries(forms).forEach(([k, f]) => f.classList.toggle("hidden", k !== mode));
            });
        });

        function renderStats(stats, model) {
            if (stats) {
                $("cdTotal").textContent = Number(stats.total || 0).toLocaleString();
                $("cdSplit").textContent = `${stats.malicious || 0} malicious · ${stats.benign || 0} benign`;
                $("cdPending").textContent = Number(stats.pending_retrain || 0).toLocaleString();
            }
            if (model && model.version) {
                $("cdModelVer").textContent = `v${model.version}`;
                $("cdModelRows").textContent = `${Number(model.rows || 0).toLocaleString()} training rows`;
                $("rtTrainedAt").textContent = model.trained_at || "unknown";
                $("rtCustomInModel").textContent = String(model.analyst_custom_rows ?? (model.sources?.analyst_custom || 0));
                $("rtFeedbackInModel").textContent = String(model.feedback_rows ?? (model.sources?.feedback || 0));
                const v = model.validation_in_distribution;
                if (v) {
                    $("cdModelAuc").textContent = Number(v.auc).toFixed(4);
                    $("cdModelMetrics").textContent = `recall ${(v.recall * 100).toFixed(1)}% · FPR ${(v.fpr * 100).toFixed(2)}%`;
                }
                const box = $("sourceBars");
                if (box && model.sources) {
                    box.replaceChildren();
                    const entries = Object.entries(model.sources).sort((a, b) => b[1] - a[1]);
                    const maxVal = Math.max(1, ...entries.map((e) => Number(e[1]) || 0));
                    if (!entries.length) {
                        box.append(el("div", { class: "muted-cell", text: "No training source data yet." }));
                    }
                    entries.forEach(([k, n]) => {
                        const pct = Math.max(2, Math.round((Number(n) / maxVal) * 100));
                        box.append(el("div", { class: "bar-row" },
                            el("span", { class: "mono", text: k }),
                            el("span", { class: "bar-track" }, el("span", { class: "bar-fill", style: `width:${pct}%` })),
                            el("span", { class: "mono", text: Number(n).toLocaleString() })));
                    });
                }
            }
        }

        function renderRows(entries) {
            const tbody = $("cdBody");
            tbody.replaceChildren();
            if (!entries.length) {
                tbody.append(el("tr", {}, el("td", { colspan: 9, class: "muted-cell", text: "No analyst-collected samples match this filter yet." })));
                return;
            }
            entries.forEach((r) => {
                const isMal = Number(r.label) === 1;
                const sc = lastScores.get(r.id);
                const verdictCell = sc
                    ? el("td", {},
                        el("span", { class: sc.matches_label ? "match-ok" : "match-miss", text: sc.is_threat ? `Flagged (${sc.category})` : "Clean" }),
                        el("div", { class: "field-hint mono", text: `ML ${(sc.ml_prob * 100).toFixed(1)}% · sig ${(sc.sig_score * 100).toFixed(0)}%` }))
                    : el("td", { class: "muted-cell", text: "—" });
                const riskCell = sc
                    ? el("td", {}, sevBadge(sc.severity), el("span", { class: "mono", text: ` ${Math.round(sc.risk)}` }))
                    : el("td", { class: "mono muted-cell", text: "—" });
                tbody.append(el("tr", {},
                    el("td", { class: "mono", text: r.ts ? fmtDT(r.ts) : "—" }),
                    el("td", {}, el("span", { class: `badge ${isMal ? "badge-high" : "badge-low"}`, text: isMal ? "MALICIOUS" : "BENIGN" })),
                    el("td", { class: "mono", text: r.family || (isMal ? "anomalous" : "normal") }),
                    el("td", { class: "mono", text: r.method || "GET" }),
                    el("td", { class: "req-cell mono", title: r.url + (r.body ? "\nBody: " + r.body : ""), text: trunc(r.url, 80) }),
                    el("td", { class: "why-cell", title: r.note || "", text: r.note ? trunc(r.note, 48) : "—" }),
                    verdictCell,
                    riskCell,
                    el("td", { style: "text-align:right" },
                        el("button", {
                            class: "btn-danger-ghost",
                            type: "button",
                            text: "Delete",
                            onclick: async () => {
                                if (!confirm(`Remove sample ${trunc(r.url, 60)} from the dataset?`)) return;
                                try {
                                    const j = await api(`/api/v1/web/custom-data/${encodeURIComponent(r.id)}`, { method: "DELETE" });
                                    lastScores.delete(r.id);
                                    renderStats(j.stats);
                                    showOk("Sample removed from dataset.");
                                    loadData();
                                } catch (x) { showFail(x.message); }
                            },
                        }))));
            });
        }

        function currentQuery() {
            const p = new URLSearchParams();
            if (labelFilter) p.set("label", labelFilter);
            if ($("cdFamFilter").value) p.set("family", $("cdFamFilter").value);
            if ($("cdSearch").value.trim()) p.set("q", $("cdSearch").value.trim());
            p.set("limit", "200");
            return p;
        }

        async function loadData() {
            try {
                const j = await api("/api/v1/web/custom-data?" + currentQuery());
                renderStats(j.stats, j.model);
                renderRows(j.entries || []);
            } catch (x) { showFail(x.message); }
        }

        async function runScore(silent = false) {
            const btn = $("scoreBtn");
            btn.disabled = true;
            try {
                const body = {
                    label: labelFilter || undefined,
                    family: $("cdFamFilter").value || undefined,
                    q: $("cdSearch").value.trim() || undefined,
                    limit: 200,
                };
                const j = await api("/api/v1/web/custom-data/score", { method: "POST", body: JSON.stringify(body) });
                lastScores = new Map((j.scores || []).map((s) => [s.id, s]));
                const accTxt = j.accuracy !== null ? `${(j.accuracy * 100).toFixed(1)}% label agreement (${j.matched_label}/${j.total_scored})` : "no samples scored";
                const engineTxt = j.detector_ready ? `model v${j.model_version}` : "rules-only";
                $("cdScoreSummary").textContent = `Scored with ${engineTxt}: ${accTxt}`;
                if (!silent) showOk(`Ran active detector (${engineTxt}) on ${j.total_scored} sample(s): ${accTxt}.`);
                await loadData();
            } catch (x) {
                if (!silent) showFail(x.message);
            } finally {
                btn.disabled = false;
            }
        }

        function paintRetrain(rt, model, custom) {
            const badge = $("retrainBadge"), prog = $("rtProgress"), info = $("rtInfo"), btn = $("retrainBtn");
            const st = rt.state || "idle";
            badge.textContent = st.toUpperCase();
            badge.className = "badge " + ({ running: "badge-high", succeeded: "badge-low", failed: "badge-critical" }[st] || "badge-info");
            $("rtStateText").textContent = rt.message || st;
            renderStats(custom, model);
            const running = st === "running";
            btn.disabled = running;
            prog.classList.toggle("hidden", !running);
            if (running) {
                info.classList.remove("hidden");
                info.textContent = `Training in progress (${rt.elapsed_s || 0}s elapsed) — ${rt.message}`;
                wasRunning = true;
                if (!pollTimer) pollTimer = setInterval(pollRetrain, 2000);
            } else {
                if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
                if (st === "succeeded") {
                    info.classList.remove("hidden");
                    info.textContent = rt.message;
                    if (wasRunning) {
                        wasRunning = false;
                        showOk(rt.message);
                        runScore(true);
                    }
                } else if (st === "failed") {
                    info.classList.add("hidden");
                    if (wasRunning) { wasRunning = false; showFail(`${rt.message} ${rt.error || ""}`); }
                } else {
                    info.classList.add("hidden");
                }
            }
        }

        async function pollRetrain() {
            try {
                const j = await api("/api/v1/web/retrain/status");
                paintRetrain(j.retrain, j.model, j.custom);
            } catch { /* transient poll failure */ }
        }

        // Single submit
        $("singleDataForm").addEventListener("submit", async (ev) => {
            ev.preventDefault(); clearBanners();
            const btn = $("sdSubmit"); btn.disabled = true;
            try {
                const j = await api("/api/v1/web/custom-data", {
                    method: "POST",
                    body: JSON.stringify({
                        mode: "single",
                        label: Number($("sdLabel").value),
                        family: $("sdFamily").value,
                        method: $("sdMethod").value,
                        url: $("sdUrl").value,
                        body: $("sdBody").value,
                        user_agent: $("sdUa").value,
                        note: $("sdNote").value,
                    }),
                });
                if (j.added) {
                    showOk(`Added ${j.added} sample to ${j.path}. Click "Re-train & run model" when ready.`);
                    $("sdUrl").value = ""; $("sdBody").value = ""; $("sdNote").value = "";
                } else {
                    showOk(`Sample already exists in dataset (${j.duplicates} duplicate skipped).`);
                }
                renderStats(j.stats);
                await loadData();
            } catch (x) { showFail(x.message); }
            finally { btn.disabled = false; }
        });

        // Bulk submit
        $("bulkDataForm").addEventListener("submit", async (ev) => {
            ev.preventDefault(); clearBanners();
            const btn = $("bdSubmit"); btn.disabled = true;
            try {
                const j = await api("/api/v1/web/custom-data", {
                    method: "POST",
                    body: JSON.stringify({
                        mode: "bulk",
                        label: Number($("bdLabel").value),
                        family: $("bdFamily").value,
                        format: $("bdFormat").value,
                        text: $("bdText").value,
                        note: $("bdNote").value,
                    }),
                });
                showOk(`Added ${j.added} sample(s) to ${j.path} (${j.duplicates || 0} duplicates, ${j.skipped || 0} skipped).`);
                $("bdText").value = ""; $("bdNote").value = "";
                renderStats(j.stats);
                await loadData();
            } catch (x) { showFail(x.message); }
            finally { btn.disabled = false; }
        });

        // File upload submit (multipart — do not force JSON Content-Type)
        $("uploadDataForm").addEventListener("submit", async (ev) => {
            ev.preventDefault(); clearBanners();
            const file = $("udFile").files?.[0];
            if (!file) return showFail("Choose a .txt, .csv, or .jsonl file first.");
            const btn = $("udSubmit"); btn.disabled = true;
            try {
                const fd = new FormData();
                fd.append("file", file);
                fd.append("label", $("udLabel").value);
                fd.append("family", $("udFamily").value);
                fd.append("method", $("udMethod").value);
                fd.append("note", $("udNote").value);
                const meta = document.querySelector('meta[name="csrf-token"]');
                const headers = { "X-Requested-With": "soc-dashboard" };
                if (meta && meta.content) headers["X-CSRF-Token"] = meta.content;
                const r = await fetch("/api/v1/web/custom-data/upload", { method: "POST", body: fd, headers });
                const j = await r.json().catch(() => ({ success: false, error: "Bad response" }));
                if (!r.ok || j.success === false) throw new Error(j.error || `HTTP ${r.status}`);
                showOk(`Uploaded ${j.added} sample(s) to ${j.path} (${j.duplicates || 0} duplicates, ${j.skipped || 0} skipped).`);
                $("udFile").value = ""; $("udNote").value = "";
                renderStats(j.stats);
                await loadData();
            } catch (x) { showFail(x.message); }
            finally { btn.disabled = false; }
        });

        // Re-train & run model
        $("retrainBtn").addEventListener("click", async () => {
            clearBanners();
            const btn = $("retrainBtn"); btn.disabled = true;
            try {
                const j = await api("/api/v1/web/retrain", {
                    method: "POST",
                    body: JSON.stringify({
                        include_feedback: $("optFeedback").checked,
                        include_extra: $("optExtra").checked,
                    }),
                });
                wasRunning = true;
                paintRetrain(j.retrain);
                showOk("Re-training started in the background. The live model will reload automatically when done.");
            } catch (x) {
                btn.disabled = false;
                showFail(x.message);
                pollRetrain();
            }
        });

        $("scoreBtn").addEventListener("click", () => runScore(false));
        $("cdRefresh").addEventListener("click", loadData);
        $("cdFamFilter").addEventListener("change", loadData);
        let searchTimer;
        $("cdSearch").addEventListener("input", () => { clearTimeout(searchTimer); searchTimer = setTimeout(loadData, 250); });
        $("cdLabelSeg").querySelectorAll("button").forEach((b) => {
            b.addEventListener("click", () => {
                labelFilter = b.dataset.l || "";
                $("cdLabelSeg").querySelectorAll("button").forEach((x) => x.classList.toggle("active", x === b));
                loadData();
            });
        });

        loadData();
        pollRetrain();
    }

    document.addEventListener("DOMContentLoaded", () => {
        if ($("feedBody")) initTraffic();
        if ($("reqBody")) initRequests();
        if ($("atkBody")) initAttackers();
        if ($("incBody")) initIncidents();
        if ($("siteForm")) initSites();
        if ($("dataWorkspace")) initData();
    });
})();
