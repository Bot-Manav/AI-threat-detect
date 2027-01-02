/* App shell: sidebar, right rail (notifications / activities / top attackers), screen "clear & recall",
   getting-started checklist. SECURITY: values from monitored requests are attacker-controlled; this file only
   writes them with textContent / text nodes (never innerHTML). */
(() => {
    "use strict";
    const $ = (id) => document.getElementById(id);
    const root = $("appShell");
    if (!root) return;
    const store = {
        get(k, d = null) { try { const v = localStorage.getItem(k); return v === null ? d : v; } catch { return d; } },
        set(k, v) { try { localStorage.setItem(k, v); } catch { /* storage blocked: state just won't persist */ } },
        del(k) { try { localStorage.removeItem(k); } catch { /* ignore */ } },
    };
    function el(tag, props = {}, ...kids) {
        const n = document.createElement(tag);
        for (const [k, v] of Object.entries(props)) {
            if (k === "class") n.className = v; else if (k === "text") n.textContent = v;
            else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
            else if (v !== null && v !== undefined) n.setAttribute(k, v);
        }
        for (const kid of kids.flat()) if (kid !== null && kid !== undefined) n.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
        return n;
    }
    async function api(url) {
        const meta = document.querySelector('meta[name="csrf-token"]');
        const headers = { "X-Requested-With": "soc-dashboard" };
        if (meta && meta.content) headers["X-CSRF-Token"] = meta.content;
        const r = await fetch(url, { headers });
        const j = await r.json().catch(() => ({ success: false, error: "Bad response" }));
        if (!r.ok || j.success === false) throw new Error(j.error || `HTTP ${r.status}`);
        return j;
    }
    function ago(ts) {
        const s = Math.max(0, Date.now() / 1000 - ts);
        if (s < 45) return "Just now";
        if (s < 3600) return `${Math.round(s / 60)} min ago`;
        if (s < 86400) return `${Math.round(s / 3600)} h ago`;
        return new Date(ts * 1000).toLocaleDateString([], { month: "short", day: "numeric" });
    }
    const trunc = (s, n) => (s && s.length > n ? s.slice(0, n) + "…" : s || "");

    /* ------------ clear / recall (screen only: nothing is ever deleted) ------------ */
    const CLEAR_KEY = "soc-cleared-since";
    const listeners = [];
    const SOC = {
        el, api, ago, trunc, store,
        clearedAt() { const v = parseFloat(store.get(CLEAR_KEY, "0")); return v > 0 ? v : 0; },
        sinceParam() { const v = SOC.clearedAt(); return v ? `since_ts=${v}` : ""; },
        clear() { store.set(CLEAR_KEY, String(Date.now() / 1000)); fire(); },
        recall() { store.del(CLEAR_KEY); fire(); },
        onClearChange(fn) { listeners.push(fn); },
    };
    function fire() { syncRecall(); listeners.forEach((f) => { try { f(); } catch { /* one bad listener must not block others */ } }); pollRail(); }
    window.SOC = SOC;
    function syncRecall() {
        const b = $("recallBtn"); if (!b) return;
        const on = SOC.clearedAt() > 0;
        b.hidden = !on; b.classList.toggle("on", on);
    }
    $("recallBtn")?.addEventListener("click", () => SOC.recall());
    window.addEventListener("storage", (e) => { if (e.key === CLEAR_KEY) fire(); });   // other tab cleared/recalled
    syncRecall();

    /* ------------ sidebar / rail toggles ------------ */
    const narrowRail = () => window.matchMedia("(max-width: 1400px)").matches;
    const narrowSide = () => window.matchMedia("(max-width: 900px)").matches;
    if (store.get("soc-side") === "0" && !narrowSide()) root.classList.add("no-side");
    if (store.get("soc-rail") === "0" || narrowRail()) root.classList.add("no-rail");
    $("sideToggle")?.addEventListener("click", () => {
        if (narrowSide()) root.classList.toggle("side-open");
        else { root.classList.toggle("no-side"); store.set("soc-side", root.classList.contains("no-side") ? "0" : "1"); }
    });
    function toggleRail(force) {
        if (narrowRail()) root.classList.toggle("rail-open", force);
        else { root.classList.toggle("no-rail", force === undefined ? undefined : !force); store.set("soc-rail", root.classList.contains("no-rail") ? "0" : "1"); }
    }
    $("railToggle")?.addEventListener("click", () => toggleRail());
    $("bellBtn")?.addEventListener("click", () => { const open = narrowRail() ? root.classList.contains("rail-open") : !root.classList.contains("no-rail"); toggleRail(!open); $("bellPip").hidden = true; store.set("soc-bell-seen", String(Date.now() / 1000)); });
    $("scrim")?.addEventListener("click", () => root.classList.remove("side-open", "rail-open"));
    document.addEventListener("keydown", (e) => {
        if (e.key === "Escape") {
            root.classList.remove("side-open", "rail-open");
            const drawer = $("detail");
            if (drawer && !drawer.classList.contains("hidden")) drawer.classList.add("hidden");
        }
        if (e.key === "/" && !/^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName || "")) { e.preventDefault(); $("topQ")?.focus(); }
    });
    const grp = $("toolsGroup");
    if (grp) {
        const saved = store.get("soc-tools");
        if (saved !== null && !grp.classList.contains("open") && saved === "1") grp.classList.add("open");
        grp.querySelector(".side-group-head").addEventListener("click", (e) => {
            const open = grp.classList.toggle("open"); e.currentTarget.setAttribute("aria-expanded", open); store.set("soc-tools", open ? "1" : "0");
        });
    }
    const q = new URLSearchParams(location.search).get("q");
    if (q && $("topQ")) $("topQ").value = q;

    /* ------------ right rail ------------ */
    const sevIco = (s) => (s === "CRITICAL" ? "crit" : s === "HIGH" ? "high" : "");
    function paintNotes(events) {
        const ul = $("railNotes"); if (!ul) return; ul.replaceChildren();
        if (!events.length) { ul.append(el("li", { class: "rail-empty", text: "No high-severity alerts." })); return; }
        events.forEach((e) => ul.append(el("li", {}, el("a", { class: "feed-item", href: `/requests?open=${encodeURIComponent(e.id)}` },
            el("span", { class: `fi-ico ${sevIco(e.severity)}`, text: e.severity === "CRITICAL" ? "!!" : "!" }),
            el("span", { class: "fi-main" }, el("b", { text: `${e.category} from ${e.client_ip || "?"}` }), el("span", { text: `${ago(e.ts)} · ${trunc(e.url, 38)}` }))))));
    }
    function paintActs(acts) {
        const ul = $("railActs"); if (!ul) return; ul.replaceChildren();
        if (!acts.length) { ul.append(el("li", { class: "rail-empty", text: "Analyst actions will show up here." })); return; }
        acts.slice(0, 8).forEach((a) => ul.append(el("li", { class: "feed-item" },
            el("span", { class: `fi-ico ${a.kind === "mark" ? "ok" : a.kind === "block" ? "crit" : ""}`, text: { mark: "✓", block: "⛔", unblock: "↺", incident: "#", site: "+", custom_data: "⊞", retrain: "↻" }[a.kind] || "•" }),
            el("span", { class: "fi-main" }, el("b", { text: trunc(a.text, 70), title: a.text }), el("span", { text: ago(a.ts) })))));
    }
    function paintAtk(rows) {
        const ul = $("railAtk"); if (!ul) return; ul.replaceChildren();
        if (!rows.length) { ul.append(el("li", { class: "rail-empty", text: "No attacker activity." })); return; }
        rows.slice(0, 5).forEach((a) => ul.append(el("li", {}, el("a", { class: "feed-item", href: "/attackers" },
            el("span", { class: `fi-ico ${a.high ? "crit" : "high"}`, text: (a.country || "??").slice(0, 2) }),
            el("span", { class: "fi-main" }, el("b", { class: "mono", text: a.ip }), el("span", { text: `${a.events} events · ${a.blocked ? "blocked" : a.reputation}` }))))));
    }
    let newestNote = 0, railBusy = false, helpBusy = false;
    async function pollRail() {
        if (railBusy || document.hidden) return;
        railBusy = true;
        const since = SOC.sinceParam();
        try {
            const [ev, ac, at] = await Promise.all([
                api(`/api/v1/web/events?min_severity=HIGH&threats_only=1&kind=request&limit=6${since ? "&" + since : ""}`),
                api("/api/v1/web/activity?limit=8"), api("/api/v1/web/attackers?hours=24")]);
            paintNotes(ev.events); paintActs(ac.activity); paintAtk(at.attackers);
            const top = ev.events[0]?.ts || 0;
            if (top > newestNote) {
                if (newestNote && top > parseFloat(store.get("soc-bell-seen", "0"))) $("bellPip").hidden = false;
                newestNote = top;
            }
        } catch { /* transient: keep what is on screen */ }
        finally { railBusy = false; }
    }

    /* ------------ getting-started checklist + nav badge ------------ */
    async function pollHelp() {
        if (helpBusy || document.hidden) return;
        helpBusy = true;
        try {
            const [sites, stats, ov] = await Promise.all([api("/api/v1/web/sites"), api("/api/v1/web/ai-stats"), api("/api/v1/web/overview?minutes=5")]);
            const active = sites.sites.filter((s) => s.active);
            const reqs = active.reduce((n, s) => n + (s.requests || 0), 0), threats = active.reduce((n, s) => n + (s.threats || 0), 0);
            if (document.body.dataset.page === "traffic" && threats) store.set("soc-seen-monitor", "1");
            const done = {
                site: active.length > 0, traffic: reqs > 0, test: store.get("soc-did-test") === "1" || threats > 0,
                review: store.get("soc-seen-monitor") === "1", teach: (stats.stats.reviewed || 0) > 0,
            };
            let n = 0;
            document.querySelectorAll("#helpSteps li").forEach((li) => { const d = !!done[li.dataset.step]; li.classList.toggle("done", d); n += d; });
            const bar = $("helpBar"); if (bar) bar.style.width = `${(n / 5) * 100}%`;
            document.querySelectorAll("#helpMain .help-step").forEach((st) => st.classList.toggle("done", !!done[st.dataset.step]));
            document.dispatchEvent(new CustomEvent("soc-help", { detail: done }));
            const badge = $("navFlagged"), open = ov.kpi.open_threats;
            if (badge) { badge.hidden = !open; badge.textContent = open > 99 ? "99+" : open; }
        } catch { /* ignore */ }
        finally { helpBusy = false; }
    }
    pollRail(); pollHelp();
    setInterval(pollRail, 8000); setInterval(pollHelp, 15000);
    document.addEventListener("visibilitychange", () => { if (!document.hidden) { pollRail(); pollHelp(); } });
    document.addEventListener("soc-refresh-help", pollHelp);
})();
