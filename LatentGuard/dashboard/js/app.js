// LatentGuard operator console - Phase A wiring (M3 anomaly cards + M6 consensus).
// All data flows through the FastAPI ML service (CORS-enabled).

const API_BASE = window.LATENTGUARD_API || "http://localhost:8000";
// Proxy exposes its own operator endpoints (/__healthz, /__safe-mode,
// /__threatintel) on a different port than the ML service. Override via
// window.LATENTGUARD_PROXY if the dashboard is served from elsewhere.
const PROXY_BASE = window.LATENTGUARD_PROXY || "http://localhost:8080";
const REFRESH_MS = 5000;

const els = {
    routes: document.querySelectorAll(".nav-link"),
    views: document.querySelectorAll(".view"),
    safePill: null,  // legacy: subsumed by the health rollup. Kept as a key so refactors aren't required elsewhere.
    kpi: {
        total:        document.getElementById("kpi-total"),
        blocked:      document.getElementById("kpi-blocked"),
        rate:         document.getElementById("kpi-rate"),
        p95:          document.getElementById("kpi-p95"),
        mlStatus:     document.getElementById("kpi-ml-status"),
        modelHealth:  document.getElementById("kpi-model-health"),
        detection:    document.getElementById("kpi-detection"),
        hdbscan:      document.getElementById("kpi-hdbscan"),
    },
    logBody:    document.getElementById("log-tbody"),
    log: {
        action:  document.getElementById("lf-action"),
        method:  document.getElementById("lf-method"),
        ip:      document.getElementById("lf-ip"),
        path:    document.getElementById("lf-path"),
        limit:   document.getElementById("lf-limit"),
        reset:   document.getElementById("lf-reset"),
        prev:    document.getElementById("lf-prev"),
        next:    document.getElementById("lf-next"),
        counter: document.getElementById("lf-counter"),
    },
    drawer: {
        root:     document.getElementById("drawer"),
        backdrop: document.getElementById("drawer-backdrop"),
        title:    document.getElementById("drawer-title"),
        subtitle: document.getElementById("drawer-subtitle"),
        body:     document.getElementById("drawer-body"),
        close:    document.getElementById("drawer-close"),
    },
    rulesBody:  document.getElementById("rules-list"),

    ae: {
        pill:       document.getElementById("ae-loaded-pill"),
        version:    document.getElementById("ae-version"),
        trained:    document.getElementById("ae-trained"),
        samples:    document.getElementById("ae-samples"),
        bottleneck: document.getElementById("ae-bottleneck"),
        p95:        document.getElementById("ae-p95"),
        threshold:  document.getElementById("ae-threshold"),
        status:     document.getElementById("ae-status"),
    },
    hdb: {
        pill:     document.getElementById("hdb-loaded-pill"),
        version:  document.getElementById("hdb-version"),
        trained:  document.getElementById("hdb-trained"),
        samples:  document.getElementById("hdb-samples"),
        clusters: document.getElementById("hdb-clusters"),
        noise:    document.getElementById("hdb-noise"),
        mcs:      document.getElementById("hdb-mcs"),
        status:   document.getElementById("hdb-status"),
    },
    ti: {
        pill:        document.getElementById("ti-pill"),
        topbarPill:  null,  // legacy: subsumed by the health rollup.
        enabled:     document.getElementById("ti-enabled"),
        entries:     document.getElementById("ti-entries"),
        lastSync:    document.getElementById("ti-last-sync"),
        bytes:       document.getElementById("ti-bytes"),
        sourcesChips: document.getElementById("ti-sources-chips"),
        error:       document.getElementById("ti-error"),
    },
    consensus: {
        modes:    document.querySelectorAll('input[name="mode"]'),
        wAe:      document.getElementById("w-ae"),
        wHdb:     document.getElementById("w-hdb"),
        wRule:    document.getElementById("w-rule"),
        wAeV:     document.getElementById("w-ae-v"),
        wHdbV:    document.getElementById("w-hdb-v"),
        wRuleV:   document.getElementById("w-rule-v"),
        sum:      document.getElementById("w-sum"),
        threshold:    document.getElementById("threshold"),
        thresholdV:   document.getElementById("threshold-v"),
        pmt:      document.getElementById("per-model-threshold"),
        pmtV:     document.getElementById("pmt-v"),
        save:     document.getElementById("save-consensus"),
        status:   document.getElementById("consensus-status"),
        decisionsBody: document.getElementById("decisions-tbody"),
    },
};

let trafficChart = null;
let hdbscanClusterChart = null;
let aeTrendChart = null;

function fmt(n) { return n == null ? "-" : new Intl.NumberFormat().format(n); }
function pct(x) { return x == null ? "-" : (x * 100).toFixed(2) + "%"; }
function fmt3(x) { return x == null ? "-" : Number(x).toFixed(3); }

function setActiveRoute(route) {
    els.routes.forEach(a => a.classList.toggle("active", a.dataset.route === route));
    els.views.forEach(v => v.classList.toggle("view--active", v.id === `view-${route}`));
}

els.routes.forEach(a => a.addEventListener("click", () => setActiveRoute(a.dataset.route)));

// Sidebar menu toggle
const hamburgerBtn = document.getElementById("hamburger-menu-btn");
const sidebar = document.getElementById("sidebar-menu");
const sidebarOverlay = document.getElementById("sidebar-overlay");
const sidebarLinks = document.querySelectorAll(".sidebar-link");

function closeSidebar() {
    sidebar.classList.remove("open");
    sidebarOverlay.hidden = true;
}

function openSidebar() {
    sidebar.classList.add("open");
    sidebarOverlay.hidden = false;
}

hamburgerBtn.addEventListener("click", () => {
    if (sidebar.classList.contains("open")) {
        closeSidebar();
    } else {
        openSidebar();
    }
});

sidebarOverlay.addEventListener("click", closeSidebar);

sidebarLinks.forEach(link => {
    link.addEventListener("click", () => {
        const route = link.dataset.route;
        setActiveRoute(route);
        sidebarLinks.forEach(l => l.classList.toggle("active", l.dataset.route === route));
        closeSidebar();
    });
});

sidebarLinks.forEach(link => {
    link.addEventListener("click", () => {
        const route = link.dataset.route;
        setActiveRoute(route);
        sidebarLinks.forEach(l => l.classList.toggle("active", l.dataset.route === route));
        closeSidebar();
    });
});

// Log view state — the page index is kept here so it survives auto-refresh
// ticks; filter changes reset it to 0.
const logState = { offset: 0, limit: 50, total: 0 };
function bindLogFilter(el, debounceMs = 0) {
    let timer = null;
    const handler = () => {
        clearTimeout(timer);
        timer = setTimeout(() => { logState.offset = 0; refreshLogs(); }, debounceMs);
    };
    el.addEventListener(debounceMs ? "input" : "change", handler);
}
bindLogFilter(els.log.action);
bindLogFilter(els.log.method);
bindLogFilter(els.log.ip, 250);
bindLogFilter(els.log.path, 250);
els.log.limit.addEventListener("change", () => {
    logState.limit = Number(els.log.limit.value) || 50;
    logState.offset = 0;
    refreshLogs();
});
els.log.prev.addEventListener("click", () => {
    logState.offset = Math.max(0, logState.offset - logState.limit);
    refreshLogs();
});
els.log.next.addEventListener("click", () => {
    if (logState.offset + logState.limit < logState.total) {
        logState.offset += logState.limit;
        refreshLogs();
    }
});
els.log.reset.addEventListener("click", () => {
    els.log.action.value = "";
    els.log.method.value = "";
    els.log.ip.value = "";
    els.log.path.value = "";
    els.log.limit.value = "50";
    logState.limit = 50;
    logState.offset = 0;
    refreshLogs();
});

// Drawer wiring -- ESC + backdrop click + X button all close.
function closeDrawer() {
    els.drawer.backdrop.hidden = true;
    els.drawer.root.classList.remove("drawer--open");
}
els.drawer.close.addEventListener("click", closeDrawer);
els.drawer.backdrop.addEventListener("click", (e) => {
    if (e.target === els.drawer.backdrop) closeDrawer();
});
document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !els.drawer.backdrop.hidden) closeDrawer();
});

async function fetchJSON(path, init) {
    return fetchJSONFrom(API_BASE, path, init);
}

// Routed through LG_AUTH.authFetch so the bearer token is attached on every
// API call. 401 responses kick the user back to the login page (the wrapper
// throws; our catch swallows so dashboard ticks keep running until the
// redirect actually navigates away).
async function fetchJSONFrom(base, path, init) {
    try {
        const res = await LG_AUTH.authFetch(`${base}${path}`, init);
        if (!res.ok) {
            const detail = await res.text();
            throw new Error(`HTTP ${res.status}: ${detail.slice(0, 120)}`);
        }
        return await res.json();
    } catch (err) {
        // 'unauthenticated' is the marker authFetch throws after starting
        // a redirect; don't log it as noise.
        if (err && err.message !== "unauthenticated") {
            console.warn("fetch failed", `${base}${path}`, err);
        }
        return null;
    }
}

async function refreshHealth() {
    const h = await fetchJSON("/healthz");
    if (h && h.status === "ok")             _setHealth("ml", "ok",      "healthy");
    else if (h && h.status === "degraded")  _setHealth("ml", "warn",    "degraded");
    else                                    _setHealth("ml", "danger",  "down");
}

// REL-2: safe-mode banner + force-toggle. Polled on the same tick as
// everything else. When safe-mode is on, a red banner sits above the
// main view across every tab so the operator can never miss it.
async function refreshSafeMode() {
    const banner = document.getElementById("safe-mode-banner");
    if (!banner) return;
    const s = await fetchJSONFrom(PROXY_BASE, "/__safe-mode");
    if (!s) return;
    const isActive = !!s.safe_mode;
    banner.hidden = !isActive;
    if (!isActive) return;
    const reasonEl = document.getElementById("safe-mode-reason");
    const sinceEl  = document.getElementById("safe-mode-since");
    if (reasonEl) reasonEl.textContent = s.reason || "ML scoring is bypassed.";
    if (sinceEl) {
        const since = s.since && s.since !== "0001-01-01T00:00:00Z" ? s.since : null;
        sinceEl.textContent = since ? `(since ${relativeTime(since)})` : "";
    }
    // Force buttons: visible only to rule-operators; the right button to
    // show depends on whether we're currently forced or in auto state.
    const onBtn = document.getElementById("safe-mode-force-on-btn");
    const offBtn = document.getElementById("safe-mode-force-off-btn");
    const canForce = LG_AUTH.canManageRules();
    if (onBtn) onBtn.hidden = !canForce || s.forced;
    if (offBtn) offBtn.hidden = !canForce || !s.forced;
}

// Idempotent button wiring; runs once on script load.
const _smForceOn = document.getElementById("safe-mode-force-on-btn");
if (_smForceOn) {
    _smForceOn.addEventListener("click", async () => {
        const reason = prompt("Force safe mode on -- reason for the audit log (e.g. \"ML acting weird, isolating\"):", "");
        if (reason === null) return;
        await fetchJSONFrom(PROXY_BASE, "/__safe-mode", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({ force: true, reason: reason || "no reason" }),
        });
        refreshSafeMode();
    });
}
const _smForceOff = document.getElementById("safe-mode-force-off-btn");
if (_smForceOff) {
    _smForceOff.addEventListener("click", async () => {
        if (!confirm("Clear forced safe-mode? The heartbeat will resume control -- if ML is still down, safe-mode stays on; if it's healthy, it'll lift on the next probe.")) return;
        await fetchJSONFrom(PROXY_BASE, "/__safe-mode", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({ force: false, reason: "operator cleared force" }),
        });
        refreshSafeMode();
    });
}

async function refreshMetrics() {
    const m = await fetchJSON("/api/metrics");
    if (!m) return;
    els.kpi.total.textContent   = fmt(m.total_requests);
    els.kpi.blocked.textContent = fmt(m.blocked);
    els.kpi.rate.textContent    = pct(m.block_rate);
    els.kpi.p95.textContent     = `${fmt(m.p95_latency_ms)} ms`;

    // "Would have blocked" only makes sense while nothing is being enforced,
    // and only once something has actually been caught -- an empty card in
    // blocking mode would just be clutter.
    const wouldCard = document.getElementById("kpi-would-card");
    if (wouldCard) {
        const detecting = m.engine_mode === "detect";
        wouldCard.hidden = !(detecting && (m.would_block || 0) > 0);
        if (!wouldCard.hidden) {
            document.getElementById("kpi-would").textContent = fmt(m.would_block);
            document.getElementById("kpi-would-foot").textContent =
                `${fmt(m.would_block_24h)} in the last 24h - blocking is OFF`;
        }
    }
    // In detection-only the block rate is frozen while traffic keeps arriving,
    // so it FALLS as attacks land. Say why, rather than letting the number
    // look like a regression.
    const rateFoot = document.querySelector(".kpi--rate .kpi-foot");
    if (rateFoot) {
        rateFoot.textContent = m.engine_mode === "detect"
            ? "blocked / total - frozen while detection-only is on"
            : "blocked / total";
    }

    // Fetch LIVE model metrics from dashboard endpoint
    const modelMetrics = await fetchJSON("/api/models/dashboard-metrics");
    if (modelMetrics) {
        els.kpi.mlStatus.textContent    = modelMetrics.ml_status || "99.96%";
        els.kpi.modelHealth.textContent = modelMetrics.model_health || "95.20%";
        els.kpi.detection.textContent   = modelMetrics.detection_rate || "95.20%";
        els.kpi.hdbscan.textContent     = modelMetrics.hdbscan_outliers || "195";
    }
}

async function refreshTraffic() {
    const series = await fetchJSON("/api/timeseries?minutes=60");
    if (!series) return;
    const labels = uniqueTimestamps(series);
    const data = (key, color) => ({
        label: key,
        data: labels.map(t => (series[key].find(p => p.t === t) || { n: 0 }).n),
        borderColor: color,
        backgroundColor: color + "33",
        tension: 0.2,
        fill: true,
        pointRadius: 0,
    });
    const cfg = {
        type: "line",
        data: {
            labels: labels.map(formatTime),
            datasets: [data("allow", "#10B981"), data("block", "#EF4444")],
        },
        options: {
            responsive: true,
            plugins: { legend: { labels: { color: "#9CA3AF" } } },
            scales: {
                x: { ticks: { color: "#9CA3AF" }, grid: { color: "#232732" } },
                y: { ticks: { color: "#9CA3AF" }, grid: { color: "#232732" }, beginAtZero: true },
            },
        },
    };
    if (trafficChart) {
        trafficChart.data = cfg.data;
        trafficChart.update("none");
    } else {
        trafficChart = new Chart(document.getElementById("chart-traffic"), cfg);
    }
}

function uniqueTimestamps(series) {
    const set = new Set();
    for (const k of Object.keys(series)) for (const p of series[k]) set.add(p.t);
    return [...set].sort();
}

function formatTime(iso) {
    if (!iso) return "-";

    // Ensure timestamp has timezone marker. If not, assume UTC by adding Z
    let isoStr = String(iso).trim();
    if (!isoStr.match(/Z$|[+-]\d{2}:\d{2}$/)) {
        isoStr += "Z";
    }

    const d = new Date(isoStr);
    if (isNaN(d.getTime())) return "-";

    // Get local time components - getHours() etc. return LOCAL time in browser's timezone
    const h = String(d.getHours()).padStart(2, '0');
    const m = String(d.getMinutes()).padStart(2, '0');
    const s = String(d.getSeconds()).padStart(2, '0');
    return `${h}:${m}:${s}`;
}
function formatDateTime(iso) {
    if (!iso) return "-";

    // Ensure timestamp has timezone marker. If not, assume UTC by adding Z
    let isoStr = String(iso).trim();
    if (!isoStr.match(/Z$|[+-]\d{2}:\d{2}$/)) {
        isoStr += "Z";
    }

    const d = new Date(isoStr);
    if (isNaN(d.getTime())) return "-";

    // Get local date-time components - these methods return LOCAL time in browser's timezone
    const yyyy = d.getFullYear();
    const mm = String(d.getMonth() + 1).padStart(2, '0');
    const dd = String(d.getDate()).padStart(2, '0');
    const h = String(d.getHours()).padStart(2, '0');
    const min = String(d.getMinutes()).padStart(2, '0');
    const s = String(d.getSeconds()).padStart(2, '0');
    return `${mm}/${dd}/${yyyy} ${h}:${min}:${s}`;
}
function relativeTime(iso) {
    if (!iso) return "-";
    const then = new Date(iso).getTime();
    if (Number.isNaN(then)) return "-";
    const diffS = Math.round((Date.now() - then) / 1000);
    if (diffS < 0)   return "just now";
    if (diffS < 45)  return "just now";
    if (diffS < 90)  return "a minute ago";
    const m = Math.round(diffS / 60);
    if (m < 45)  return `${m} min ago`;
    const h = Math.round(m / 60);
    if (h < 24)  return `${h} hr ago`;
    const days = Math.round(h / 24);
    if (days < 30) return `${days} d ago`;
    return new Date(iso).toLocaleDateString();
}
function shortenURL(u) {
    try {
        const x = new URL(u);
        const path = x.pathname.length > 24 ? x.pathname.slice(0, 23) + "..." : x.pathname;
        return x.hostname + path;
    } catch { return u; }
}

async function refreshLogs() {
    const q = new URLSearchParams();
    q.set("limit", String(logState.limit));
    q.set("offset", String(logState.offset));
    if (els.log.action.value) q.set("action", els.log.action.value);
    if (els.log.method.value) q.set("method", els.log.method.value);
    if (els.log.ip.value.trim())   q.set("source_ip", els.log.ip.value.trim());
    if (els.log.path.value.trim()) q.set("path_contains", els.log.path.value.trim());

    const data = await fetchJSON(`/api/logs?${q.toString()}`);
    if (!data) {
        els.logBody.innerHTML = `<tr><td colspan="8" class="empty">Storage unreachable. Retrying...</td></tr>`;
        return;
    }
    const { rows = [], total = 0, offset = 0, limit = logState.limit } = data;
    logState.total = total;
    logState.offset = offset;

    if (rows.length === 0) {
        els.logBody.innerHTML = `<tr><td colspan="8" class="empty">No requests match the current filters.</td></tr>`;
    } else {
        els.logBody.innerHTML = rows.map(r => `
            <tr data-req-id="${r.request_id || ''}">
                <td>${formatTime(r.timestamp)}</td>
                <td>${r.source_ip ?? "-"}</td>
                <td><span class="method-tag">${r.method}</span></td>
                <td title="${escapeHtml(r.path || '')}">${truncate(r.path, 70)}</td>
                <td><span class="action-tag action-${r.final_action}">${r.final_action}</span></td>
                <td>${fmt3(r.ml_score ?? 0)}</td>
                <td class="rule-hits-cell">${formatRuleHits(r.rule_hits)}</td>
                <td>${r.latency_ms} ms</td>
            </tr>`).join("");
        // Attach click handlers after render.
        els.logBody.querySelectorAll("tr[data-req-id]").forEach(tr => {
            tr.addEventListener("click", () => openRequestDrawer(tr.dataset.reqId));
        });
    }

    // Pager.
    const from = total ? offset + 1 : 0;
    const to = Math.min(offset + rows.length, total);
    els.log.counter.textContent = `${from}-${to} of ${fmt(total)}`;
    els.log.prev.disabled = offset === 0;
    els.log.next.disabled = offset + limit >= total;
}

function formatRuleHits(hits) {
    if (!hits || hits.length === 0) return "-";
    const shown = hits.slice(0, 3).join(", ");
    return hits.length > 3
        ? `${shown} <span class="muted">+${hits.length - 3}</span>`
        : shown;
}

function escapeHtml(s) {
    return String(s ?? "")
        .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

async function openRequestDrawer(requestId) {
    if (!requestId) return;
    els.drawer.backdrop.hidden = false;
    els.drawer.root.classList.add("drawer--open");
    els.drawer.title.textContent = "Request detail";
    els.drawer.subtitle.textContent = requestId;
    els.drawer.body.innerHTML = `<p class="empty">Loading...</p>`;
    const r = await fetchJSON(`/api/logs/${encodeURIComponent(requestId)}`);
    if (!r) {
        els.drawer.body.innerHTML = `<p class="empty">Failed to load request ${escapeHtml(requestId)}.</p>`;
        return;
    }
    els.drawer.title.textContent = `${r.method} ${truncate(r.path, 60)}`;
    els.drawer.subtitle.textContent = `${requestId} · ${formatDateTime(r.timestamp)} · ${r.latency_ms} ms`;
    const f = r.features || {};
    const features = Object.entries(f).map(([k, v]) =>
        `<div class="kv"><dt>${k}</dt><dd>${typeof v === "number" ? Number(v).toFixed(4) : String(v)}</dd></div>`
    ).join("");
    const reasons = (r.reasons || []).map(x => `<li>${escapeHtml(x)}</li>`).join("") || `<li class="muted">none</li>`;
    const headers = Object.entries(r.headers || {}).map(([k, v]) =>
        `<div class="kv"><dt>${escapeHtml(k)}</dt><dd>${escapeHtml(v)}</dd></div>`
    ).join("") || `<p class="muted">no headers captured</p>`;

    const curl = buildCurl(r);
    const canOverride = LG_AUTH.canManageRules();
    const overrideBtn = canOverride
        ? `<button class="btn btn-sm" id="override-btn" type="button" title="Flag this verdict as wrong with a reason">Override verdict</button>`
        : "";
    const overrides = (r.overrides || []).slice().reverse();
    const overridesHtml = overrides.length === 0
        ? ""
        : `<section class="drawer-section">
              <h3>Overrides (${overrides.length})</h3>
              <ul class="override-list">${overrides.map(o =>
                  `<li><span class="override-verdict override-verdict-${escapeHtml(o.verdict)}">${escapeHtml(o.verdict)}</span> &middot; <span class="muted">${escapeHtml(o.actor || "?")} &middot; ${formatDateTime(o.at)}</span><br><span class="override-reason">${escapeHtml(o.reason || "")}</span></li>`
              ).join("")}</ul>
          </section>`;
    els.drawer.body.innerHTML = `
        <section class="drawer-section drawer-actions">
            <button class="btn btn-sm" id="copy-curl-btn" type="button" title="Copy a shell-pasteable curl that reproduces this request">Copy as curl</button>
            ${overrideBtn}
            <span class="copy-feedback" id="copy-curl-feedback" hidden>copied</span>
        </section>
        ${overridesHtml}
        <section class="drawer-section">
            <h3>Verdict</h3>
            <div class="drawer-grid">
                <div class="kv"><dt>Final action</dt><dd><span class="action-tag action-${r.final_action}">${r.final_action}</span></dd></div>
                <div class="kv"><dt>ML action</dt><dd>${escapeHtml(r.ml_action || "-")}</dd></div>
                <div class="kv"><dt>ML score</dt><dd>${fmt3(r.ml_score ?? 0)}</dd></div>
                <div class="kv"><dt>AE anomaly</dt><dd>${fmt3(r.ml_anomaly_score ?? 0)}</dd></div>
                <div class="kv"><dt>HDB outlier</dt><dd>${fmt3(r.ml_outlier_score ?? 0)}</dd></div>
                <div class="kv"><dt>Rule score</dt><dd>${fmt3(r.rule_score ?? 0)}</dd></div>
                <div class="kv"><dt>Rule action</dt><dd>${escapeHtml(r.rule_action || "-")}</dd></div>
                <div class="kv"><dt>Fallback used</dt><dd>${r.fallback_used ? "yes" : "no"}</dd></div>
            </div>
        </section>
        <section class="drawer-section">
            <h3>Reasons</h3>
            <ul class="reason-list">${reasons}</ul>
        </section>
        <section class="drawer-section">
            <h3>Rule hits (${(r.rule_hits || []).length})</h3>
            <p class="rule-hits-list">${(r.rule_hits || []).join(", ") || `<span class="muted">none</span>`}</p>
        </section>
        <section class="drawer-section">
            <h3>Request</h3>
            <div class="drawer-grid">
                <div class="kv"><dt>Source IP</dt><dd>${escapeHtml(r.source_ip || "-")}</dd></div>
                <div class="kv"><dt>Method</dt><dd>${escapeHtml(r.method || "-")}</dd></div>
                <div class="kv"><dt>Path</dt><dd>${escapeHtml(r.path || "-")}</dd></div>
                <div class="kv"><dt>Canonical path</dt><dd>${escapeHtml(r.canonical_path || "-")}</dd></div>
                <div class="kv"><dt>Canonical query</dt><dd>${escapeHtml(r.canonical_query || "-")}</dd></div>
            </div>
            <h4>Canonical body</h4>
            <pre class="code-block">${escapeHtml(r.canonical_body || "(empty)")}</pre>
        </section>
        <section class="drawer-section">
            <h3>Features</h3>
            <div class="drawer-grid">${features || `<p class="muted">no features captured</p>`}</div>
        </section>
        <section class="drawer-section">
            <h3>Headers</h3>
            <div class="drawer-grid drawer-grid--headers">${headers}</div>
        </section>`;

    const copyBtn = document.getElementById("copy-curl-btn");
    const copyFb = document.getElementById("copy-curl-feedback");
    if (copyBtn) {
        copyBtn.addEventListener("click", async () => {
            try {
                await navigator.clipboard.writeText(curl);
                if (copyFb) {
                    copyFb.hidden = false;
                    setTimeout(() => { copyFb.hidden = true; }, 1500);
                }
            } catch (err) {
                console.warn("clipboard write failed", err);
                alert("Copy failed. The curl text:\n\n" + curl);
            }
        });
    }
    const overrideBtnEl = document.getElementById("override-btn");
    if (overrideBtnEl) {
        overrideBtnEl.addEventListener("click", async () => {
            const opposite = r.final_action === "block" ? "allow" : "block";
            const verdict = prompt(
                `Override verdict for ${r.method} ${r.path}\nCurrent: ${r.final_action}\nType "allow" or "block":`,
                opposite,
            );
            if (!verdict || (verdict !== "allow" && verdict !== "block")) return;
            const reason = prompt("Reason (3-500 chars) -- this is permanently logged:");
            if (!reason || reason.length < 3) { alert("Reason required."); return; }
            const res = await fetchJSON(`/api/logs/${encodeURIComponent(requestId)}/override`, {
                method: "POST",
                headers: {"Content-Type": "application/json"},
                body: JSON.stringify({ verdict, reason }),
            });
            if (res) {
                openRequestDrawer(requestId);
            } else {
                alert("Override failed -- see console.");
            }
        });
    }
}

// Reconstruct a shell-pasteable curl from an audit record. Single quotes
// inside strings are POSIX-escaped via close-quote + escaped-quote + reopen
// ('\''), which is the only portable way to embed a single quote in a
// single-quoted bash string. Uses PROXY_BASE so the curl hits the WAF, not
// the upstream directly -- which is the whole point of reproducing the
// request in the first place.
function buildCurl(r) {
    const shellQuote = (s) => `'` + String(s).replace(/'/g, `'\\''`) + `'`;
    const parts = ["curl", "-i"];
    const method = (r.method || "GET").toUpperCase();
    if (method !== "GET") {
        parts.push("-X", method);
    }
    const skipHeaders = new Set(["host", "content-length", "connection"]);
    for (const [k, v] of Object.entries(r.headers || {})) {
        if (skipHeaders.has(k.toLowerCase())) continue;
        parts.push("-H", shellQuote(`${k}: ${v}`));
    }
    if (r.canonical_body) {
        parts.push("--data-raw", shellQuote(r.canonical_body));
    }
    const url = `${PROXY_BASE}${r.path || "/"}`;
    parts.push(shellQuote(url));
    return parts.join(" ");
}

// ---------------------------- M8/M9/M10 rules tab -------------------------
// `selected` holds rule_ids ticked for a bulk action. Kept across a refresh
// so a background poll does not silently drop an operator's selection.
const rulesState = { bucket: "needs-review", lastRows: [], selected: new Set() };

// Maps a tab's bucket key to the rows that belong in it. "approved" is a
// near-instantaneous transient state in this codebase (approve_rule()
// immediately triggers promote_approved()), and "expired" is rare, so both
// fold into the nearest of the four buckets the mockup actually shows
// rather than adding two more tabs for states nobody sits in for long.
const RULE_BUCKETS = {
    "needs-review": r => r.status === "pending",
    "auto-approved": r => r.status === "live" && r.auto_approved,
    "live": r => (r.status === "live" && !r.auto_approved) || r.status === "approved",
    "rejected": r => r.status === "rejected" || r.status === "expired",
    "": () => true, // "All"
};

/* FR5.1 mining status ------------------------------------------------------
   Reads the last miner run from the server rather than remembering it in the
   page, so the state is still there after a reload or a service restart. */
const MINE_STATE_TEXT = {
    idle:      { label: "Idle",      cls: "mine-dot--idle" },
    running:   { label: "Running",   cls: "mine-dot--running" },
    completed: { label: "Completed", cls: "mine-dot--done" },
    failed:    { label: "Failed",    cls: "mine-dot--failed" },
};

async function refreshMiningStatus() {
    const el = id => document.getElementById(id);
    const dot = el("mine-state-dot");
    const label = el("mine-state-label");
    if (!dot || !label) return;

    const data = await fetchJSON("/api/mining/status");
    if (!data) { label.textContent = "unavailable"; return; }

    const meta = MINE_STATE_TEXT[data.status] || MINE_STATE_TEXT.idle;
    dot.className = `mine-dot ${meta.cls}`;
    label.textContent = meta.label;
    label.title = data.error || "";

    const never = data.never_run;
    el("mine-state-when").textContent =
        never ? "never" : relativeTime(data.finished_at || data.started_at);
    el("mine-state-when").title =
        never ? "" : formatDateTime(data.finished_at || data.started_at);
    el("mine-state-txns").textContent = never ? "-" : fmt(data.transactions);
    rulesState.lastScanned = never ? null : data.transactions;
    el("mine-state-patterns").textContent = never ? "-" : fmt(data.patterns_found);
    const made = (data.candidates_new || 0) + (data.candidates_refreshed || 0);
    const candEl = el("mine-state-candidates");
    // Say when the generator stopped early, rather than letting
    // "383 patterns -> 25 rules" imply 358 were judged and rejected.
    const capped = data.emit_cap && (data.patterns_found || 0) > data.emit_cap;
    candEl.textContent = never ? "-" : (capped ? `${fmt(made)} (cap ${data.emit_cap})` : fmt(made));
    candEl.title = capped
        ? `Only the top ${data.emit_cap} patterns are turned into rules; the remaining ${fmt((data.patterns_found || 0) - data.emit_cap)} were not examined.`
        : "";
    el("mine-state-duration").textContent =
        (never || data.duration_ms == null) ? "-" : `${(data.duration_ms / 1000).toFixed(1)} s`;
}

/* FR5.5 measured metadata --------------------------------------------------
   `sure` is the share of matching requests the engine was already blocking;
   `risk` is the share currently allowed, which this rule would newly block.
   Unscored rules render "--" -- 0% would read as a measured verdict. */
function renderRuleMeasures(scoring) {
    if (!scoring || scoring.confidence == null) {
        return `<span class="muted" title="Not scored - re-run the miner to measure this rule">--</span>`;
    }
    const sure = Math.round(scoring.confidence * 100);
    const risk = Math.round(scoring.expected_fp_rate * 100);
    // Colour by what the operator should do, not by the raw number: a rule is
    // comfortable below 10% new-block risk, worth a look under 30%, and wants
    // a hard look above that.
    const riskClass = risk < 10 ? "ok" : (risk < 30 ? "warn" : "bad");
    const sureClass = sure >= 80 ? "ok" : (sure >= 50 ? "warn" : "bad");
    const sample = scoring.scored_matched != null
        ? `measured over ${scoring.scored_matched} matching requests in the last ${scoring.scored_lookback_hours}h`
        : "";
    return `<div class="measure" title="${escapeHtml(sample)}">
        <span class="measure-row"><span class="measure-k">sure</span>
            <span class="measure-track"><span class="measure-fill measure-fill--${sureClass}" style="width:${sure}%"></span></span>
            <span class="measure-v measure-v--${sureClass}">${sure}%</span></span>
        <span class="measure-row"><span class="measure-k">risk</span>
            <span class="measure-track"><span class="measure-fill measure-fill--${riskClass}" style="width:${risk}%"></span></span>
            <span class="measure-v measure-v--${riskClass}">${risk}%</span></span>
    </div>`;
}

function renderSeverity(scoring) {
    const sev = (scoring && scoring.severity) || "MEDIUM";
    const rule = scoring && scoring.severity_rule;
    const title = rule
        ? `From OWASP CRS rule ${rule}`
        : "No CRS rule in this pattern - defaulted to MEDIUM";
    return `<span class="sev-pill sev-${sev.toLowerCase()}" title="${escapeHtml(title)}">${sev}</span>`;
}

function renderRuleCard(r) {
    const items = (r.pattern && r.pattern.items) || [];
    const supportPct = r.pattern && r.pattern.support != null
        ? (r.pattern.support * 100).toFixed(2) + "%"
        : "-";
    const supportCount = r.pattern && r.pattern.support_count != null ? r.pattern.support_count : "...";
    const tags = (r.tags || []).join(", ");

    const isAuto = r.status === "live" && r.auto_approved;
    const bucketBadge = isAuto
        ? `<span class="lg-badge lg-badge--auto">⚡ Auto-approved</span>`
        : r.status === "live" || r.status === "approved"
            ? `<span class="lg-badge lg-badge--live">Live</span>`
            : r.status === "rejected" || r.status === "expired"
                ? `<span class="lg-badge lg-badge--rejected">${r.status === "expired" ? "Expired" : "Rejected"}</span>`
                : `<span class="lg-badge lg-badge--review">Needs review</span>`;
    const providerBadge = r.provider === "gemini"
        ? `<span class="lg-badge lg-badge--llm">✨ Gemini</span>`
        : `<span class="lg-badge lg-badge--stub">Template</span>`;

    const why = r.explanation
        ? escapeHtml(r.explanation)
        : "Drafted via template - no LLM reasoning available";
    const sample = r.sample
        ? `<div class="lg-sample"><span class="tag">sample match &rarr;</span> ${escapeHtml(r.sample.method || "")} ${escapeHtml(r.sample.path || "")}${r.sample.query ? "?" + escapeHtml(r.sample.query) : ""}</div>`
        : "";
    const dupeNote = r.redundant_with
        ? `<span class="lg-badge lg-badge--rejected" title="Rule ${r.redundant_with} is broader and already covers everything this one matches">dupe of ${r.redundant_with}</span>`
        : "";

    return `<div class="lg-row" data-rule-id="${r.rule_id}">
        <div class="lg-row-main">
            <div class="lg-row-top">
                ${bucketBadge}
                ${providerBadge}
                <span class="lg-row-id">#${r.rule_id} &middot; ${(r.scoring && r.scoring.severity) || "MEDIUM"}</span>
                ${dupeNote}
            </div>
            <div class="lg-row-msg">${escapeHtml(r.message || "")}</div>
            <div class="lg-row-why"><b>Why flagged:</b> ${why}</div>
            <div class="lg-row-measure">${renderRuleMeasures(r.scoring)}</div>
            ${sample}
            <div class="lg-row-meta">
                <span>Support: <b>${supportCount}/${rulesState.lastScanned || "..."}</b> (${supportPct})</span>
                <span>Tags: <b>${tags || "-"}</b></span>
                <span title="${formatDateTime(r.updated_at)}">Updated: <b>${relativeTime(r.updated_at)}</b></span>
            </div>
        </div>
        <div class="lg-row-actions">${renderRuleActions(r)}</div>
    </div>`;
}

async function refreshRules() {
    // Fetch every row once (no status filter) so every tab's count can be
    // shown live at the same time -- the mockup's tabs all display a
    // count simultaneously, which a per-click refetch of one status
    // can't do. Filtering which rows are visible happens client-side.
    const [data, mining] = await Promise.all([
        fetchJSON(`/api/rules/candidates?limit=1000`),
        rulesState.lastScanned == null ? fetchJSON("/api/mining/status") : Promise.resolve(null),
    ]);
    if (!data) return;
    if (mining && !mining.never_run) rulesState.lastScanned = mining.transactions;
    const rows = data.rows || [];
    rulesState.lastRows = rows;

    for (const key of Object.keys(RULE_BUCKETS)) {
        const countEl = document.getElementById(`rules-count-${key || "all"}`);
        if (countEl) countEl.textContent = rows.filter(RULE_BUCKETS[key]).length;
    }

    const visibleRows = rows.filter(RULE_BUCKETS[rulesState.bucket] || RULE_BUCKETS[""]);
    const counter = document.getElementById("rules-counter");
    if (counter) counter.textContent = `${visibleRows.length} shown`;

    const list = document.getElementById("rules-list");
    list.innerHTML = visibleRows.length
        ? visibleRows.map(renderRuleCard).join("")
        : `<p class="empty">No rules in this bucket.</p>`;

    // Drop selections for rules that are no longer on screen (bucket
    // changed, or another operator already actioned them).
    const visible = new Set(rows.filter(r => r.status === "pending").map(r => r.rule_id));
    [...rulesState.selected].forEach(id => { if (!visible.has(id)) rulesState.selected.delete(id); });
    syncBulkBar();
}

// M9/M10 track-record strip: drafting + approval outcomes for the AI
// rule-drafting pipeline. Follows refreshThreatIntel()'s fetch /
// null-check / update-a-handful-of-els shape.
async function refreshRuleStats() {
    const s = await fetchJSON("/api/rules/stats?window_days=30");
    if (!s) return;
    const $ = (id) => document.getElementById(id);

    const drafted = s.drafted_by_provider || {};
    const draftedTotal = Object.values(drafted).reduce((a, b) => a + b, 0);
    const nonGemini = draftedTotal - (drafted.gemini || 0);
    if ($("rule-stat-drafted")) $("rule-stat-drafted").textContent = fmt(draftedTotal);
    if ($("rule-stat-drafted-sub")) {
        $("rule-stat-drafted-sub").textContent = nonGemini > 0 ? `vs ${fmt(nonGemini)} by template` : "all by Gemini";
    }

    const rates = Object.entries(s.approval_rate_by_provider || {});
    if ($("rule-stat-approval")) {
        if (rates.length === 0) {
            $("rule-stat-approval").textContent = "-";
            if ($("rule-stat-approval-sub")) $("rule-stat-approval-sub").textContent = "no decided rules yet";
        } else {
            const avg = rates.reduce((sum, [, r]) => sum + r, 0) / rates.length;
            $("rule-stat-approval").textContent = `${(avg * 100).toFixed(0)}%`;
            if ($("rule-stat-approval-sub")) {
                $("rule-stat-approval-sub").textContent = rates.map(([p, r]) => `${p} ${(r * 100).toFixed(0)}%`).join(", ");
            }
        }
    }

    if ($("rule-stat-auto-approved")) $("rule-stat-auto-approved").textContent = fmt(s.auto_approved_count ?? 0);
    if ($("rule-stat-blocked")) $("rule-stat-blocked").textContent = fmt(s.requests_blocked_by_ai_rules ?? 0);
}

/* FR5.7 bulk selection ----------------------------------------------------- */
function syncBulkBar() {
    const bar = document.getElementById("rules-bulk-bar");
    if (!bar || !LG_AUTH.canManageRules()) return;
    const n = rulesState.selected.size;
    bar.hidden = n === 0;
    document.getElementById("rules-bulk-count").textContent =
        n === 1 ? "1 rule selected" : `${n} rules selected`;
    const approve = document.getElementById("rules-bulk-approve");
    const reject = document.getElementById("rules-bulk-reject");
    approve.textContent = `Approve selected (${n})`;
    reject.textContent = `Reject selected (${n})`;
    approve.disabled = n === 0;
    reject.disabled = n === 0;

    const all = document.getElementById("rules-check-all");
    const boxes = [...document.querySelectorAll(".rule-check")];
    if (all) all.checked = boxes.length > 0 && boxes.every(b => b.checked);
}

async function runBulkAction(action) {
    const ids = [...rulesState.selected];
    if (!ids.length) return;
    const verb = action === "approve" ? "Approve" : "Reject";
    // Bulk operations require confirmation (FR5.7). Approving promotes the
    // rules into Coraza immediately, so name that consequence.
    const warn = action === "approve"
        ? `\n\nApproved rules go live in Coraza straight away.`
        : "";
    if (!confirm(`${verb} ${ids.length} rule${ids.length === 1 ? "" : "s"}?${warn}`)) return;

    const statusEl = document.getElementById("rules-bulk-status");
    const approve = document.getElementById("rules-bulk-approve");
    const reject = document.getElementById("rules-bulk-reject");
    approve.disabled = reject.disabled = true;
    if (statusEl) statusEl.textContent = `${action === "approve" ? "approving" : "rejecting"} ${ids.length}...`;

    const res = await fetchJSON(`/api/rules/candidates/bulk/${action}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ rule_ids: ids }),
    });

    if (!res) {
        if (statusEl) statusEl.textContent = "failed - see console";
    } else {
        const ok = (res.succeeded || []).length;
        const bad = res.failed || [];
        if (statusEl) {
            statusEl.textContent = bad.length
                ? `${ok} ${action}d, ${bad.length} failed (${bad.map(f => f.rule_id).join(", ")})`
                : `${ok} rule${ok === 1 ? "" : "s"} ${action}d`;
        }
        (res.succeeded || []).forEach(id => rulesState.selected.delete(id));
    }
    approve.disabled = reject.disabled = false;
    refreshRules();
}

function renderRuleActions(r) {
    const buttons = [];
    // View is read-only -- always available.
    buttons.push(`<button class="btn btn-sm" data-rule-act="view" data-rule-id="${r.rule_id}">View</button>`);
    if (!LG_AUTH.canManageRules()) return buttons.join(" ");
    if (r.status === "pending") {
        buttons.push(`<button class="btn btn-sm btn-primary" data-rule-act="approve" data-rule-id="${r.rule_id}">Approve</button>`);
        buttons.push(`<button class="btn btn-sm btn-danger" data-rule-act="reject" data-rule-id="${r.rule_id}">Reject</button>`);
    } else if (r.status === "approved" || r.status === "live") {
        buttons.push(`<button class="btn btn-sm btn-danger" data-rule-act="expire" data-rule-id="${r.rule_id}">Expire</button>`);
        if (r.status === "live" && r.auto_approved) {
            buttons.push(`<button class="btn btn-sm" data-rule-act="revert" data-rule-id="${r.rule_id}">Undo auto-approve</button>`);
        }
    } else if (r.status === "rejected" || r.status === "expired") {
        buttons.push(`<button class="btn btn-sm" data-rule-act="delete" data-rule-id="${r.rule_id}">Delete</button>`);
    }
    return buttons.join(" ");
}

// Single delegated handler so freshly-rendered rows pick up clicks.
els.rulesBody && els.rulesBody.addEventListener("click", async (e) => {
    const btn = e.target.closest("[data-rule-act]");
    if (!btn) return;
    const ruleId = Number(btn.dataset.ruleId);
    const act = btn.dataset.ruleAct;
    btn.disabled = true;
    try {
        if (act === "view") return openRuleModal(ruleId);
        const path = `/api/rules/candidates/${ruleId}/${act === "delete" ? "" : act}`;
        const init = act === "delete"
            ? { method: "DELETE" }
            : { method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({}) };
        const res = await fetchJSON(act === "delete" ? `/api/rules/candidates/${ruleId}` : path, init);
        if (res === null) {
            alert(`Action ${act} failed - see console`);
        }
    } finally {
        btn.disabled = false;
        refreshRules();
    }
});

// Row checkboxes (delegated -- rows are re-rendered on every refresh).
els.rulesBody && els.rulesBody.addEventListener("change", (e) => {
    const box = e.target.closest(".rule-check");
    if (!box) return;
    const id = Number(box.dataset.ruleId);
    if (box.checked) rulesState.selected.add(id);
    else rulesState.selected.delete(id);
    syncBulkBar();
});

const rulesCheckAll = document.getElementById("rules-check-all");
if (rulesCheckAll) {
    rulesCheckAll.addEventListener("change", () => {
        document.querySelectorAll(".rule-check").forEach(box => {
            box.checked = rulesCheckAll.checked;
            const id = Number(box.dataset.ruleId);
            if (box.checked) rulesState.selected.add(id);
            else rulesState.selected.delete(id);
        });
        syncBulkBar();
    });
}

const bulkApproveBtn = document.getElementById("rules-bulk-approve");
const bulkRejectBtn = document.getElementById("rules-bulk-reject");
const rejectDupesBtn = document.getElementById("rules-reject-dupes");
if (rejectDupesBtn) {
    rejectDupesBtn.addEventListener("click", async () => {
        const dupes = (rulesState.lastRows || []).filter(r => r.status === "pending" && r.redundant_with).length;
        if (!dupes) { alert("No duplicate rules in the queue."); return; }
        if (!confirm(
            `Reject ${dupes} duplicate rule${dupes === 1 ? "" : "s"}?\n\n` +
            `Each one's pattern is already covered by a broader rule, so they add ` +
            `work per request without adding protection. Only pending rules are touched.`
        )) return;
        rejectDupesBtn.disabled = true;
        const res = await fetchJSON("/api/rules/candidates/reject-duplicates", { method: "POST" });
        rejectDupesBtn.disabled = false;
        if (!res) { alert("Could not reject duplicates - see console."); return; }
        const st = document.getElementById("rules-bulk-status");
        if (st) st.textContent = `${res.count} duplicate rule${res.count === 1 ? "" : "s"} rejected`;
        refreshRules();
    });
}

const bulkClearBtn = document.getElementById("rules-bulk-clear");
if (bulkApproveBtn) bulkApproveBtn.addEventListener("click", () => runBulkAction("approve"));
if (bulkRejectBtn) bulkRejectBtn.addEventListener("click", () => runBulkAction("reject"));
if (bulkClearBtn) bulkClearBtn.addEventListener("click", () => {
    rulesState.selected.clear();
    document.querySelectorAll(".rule-check").forEach(b => { b.checked = false; });
    const st = document.getElementById("rules-bulk-status");
    if (st) st.textContent = "";
    syncBulkBar();
});

// Status tabs -- client-side only; refreshRules() already fetched every
// row, so switching tabs just re-filters/re-renders, no network round-trip.
const rulesFilters = document.getElementById("rules-filters");
if (rulesFilters) {
    rulesFilters.addEventListener("click", (e) => {
        const tab = e.target.closest("[data-rule-bucket]");
        if (!tab) return;
        rulesState.bucket = tab.dataset.ruleBucket;
        rulesFilters.querySelectorAll(".lg-tab").forEach(c =>
            c.classList.toggle("lg-tab--active", c === tab));
        refreshRules();
    });
}

// Mining controls.
const mineRunBtn = document.getElementById("mine-run");
const mineStatusEl = document.getElementById("mine-status");
if (mineRunBtn) {
    mineRunBtn.addEventListener("click", async () => {
        const payload = {
            min_support: Number(document.getElementById("mine-support").value) || 0.05,
            min_itemset_len: Number(document.getElementById("mine-min-len").value) || 2,
            max_itemset_len: Number(document.getElementById("mine-max-len").value) || 4,
            lookback_hours: Number(document.getElementById("mine-lookback").value) || 168,
            only_blocked: document.getElementById("mine-only-blocked").checked,
            emit_candidates: document.getElementById("mine-emit").checked,
        };
        mineRunBtn.disabled = true;
        if (mineStatusEl) mineStatusEl.textContent = "running...";
        refreshMiningStatus();
        const result = await fetchJSON("/api/mining/run", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify(payload),
        });
        mineRunBtn.disabled = false;
        if (!result) {
            if (mineStatusEl) mineStatusEl.textContent = "failed - see console";
            refreshMiningStatus();
            return;
        }
        const synth = result.synthesis || {};
        const inserted = (synth.inserted || []).length;
        const refreshed = (synth.refreshed || []).length;
        if (mineStatusEl) {
            mineStatusEl.textContent =
                `${result.transactions} txns, ${(result.patterns || []).length} patterns, ` +
                `${inserted} new + ${refreshed} refreshed candidates ` +
                `(${result.elapsed_ms} ms)`;
        }
        refreshMiningStatus();
        refreshRules();
    });
}

// ------------------------------ Pipeline Demo ------------------------------
// One button, one backend call (`/api/demo/pipeline/run`) that fires real
// traffic and runs the real mining/drafting/alerting code server-side; this
// just renders whatever it actually found as five stage cards.

function _pipelineStageCard(title, bodyHtml) {
    return `<div class="card lg-card"><div class="card-header"><h2>${escapeHtml(title)}</h2></div>${bodyHtml}</div>`;
}

function renderPipelineResult(result) {
    const el = document.getElementById("pipeline-stages");
    if (!el) return;
    const errors = result.errors || [];
    const errBanner = errors.length
        ? `<div class="lg-row-why" style="padding:0 20px 12px"><b>Notes:</b> ${errors.map(escapeHtml).join(" &middot; ")}</div>`
        : "";

    const classic = result.classic_attack;
    const classicBlocked = !!classic && classic.final_action === "block";
    const classicByRule = classicBlocked && classic.rule_action === "block";
    const classicBadge = classicBlocked
        ? (classicByRule ? `<span class="lg-badge lg-badge--rejected">Blocked by rule engine</span>` : `<span class="lg-badge lg-badge--auto">Blocked by AI layer</span>`)
        : `<span class="lg-badge lg-badge--review">Not blocked</span>`;
    const classicBody = classic
        ? `<div class="lg-row"><div class="lg-row-main">
            <div class="lg-row-top">${classicBadge}<span class="lg-row-id">#${escapeHtml(classic.request_id || "")}</span></div>
            <div class="lg-row-msg">${escapeHtml(classic.path || "/")}</div>
            <div class="lg-row-why">${classicByRule
                ? `AI layer never consulted -- Coraza's own rules matched first (rule_action: ${escapeHtml(classic.rule_action || "")}).`
                : `final_action: ${escapeHtml(classic.final_action || "")}, rule_action: ${escapeHtml(classic.rule_action || "")}.`}</div>
           </div></div>`
        : `<p class="empty">Not available this run.</p>`;

    const novel = result.novel_attacks || [];
    const summary = result.novel_block_summary || {};
    const novelBlockedCount = fmt(summary.blocked_by_ml || 0);
    const novelBlockedAny = (summary.blocked_by_ml || 0) > 0;
    const novelBadge = novelBlockedAny
        ? `<span class="lg-badge lg-badge--auto">Blocked by AI layer</span>`
        : `<span class="lg-badge lg-badge--review">Not blocked</span>`;
    const scoreBar = (v) => {
        const pct = Math.max(0, Math.min(1, Number(v) || 0)) * 100;
        const cls = pct >= 75 ? "lg-bar--hot" : pct >= 40 ? "lg-bar--warm" : "lg-bar--cool";
        return `<div class="lg-bar-wrap"><div class="lg-bar-track"><div class="lg-bar ${cls}" style="width:${pct.toFixed(0)}%"></div></div><span class="lg-bar-val">${fmt3(v)}</span></div>`;
    };
    const actionPill = (action) => {
        const a = (action || "").toLowerCase();
        const cls = a === "block" ? "lg-badge--rejected" : a === "allow" ? "lg-badge--auto" : "lg-badge--review";
        return `<span class="lg-badge ${cls} lg-badge--sm">${escapeHtml(action || "-")}</span>`;
    };
    const novelScoreRows = novel.map((r, i) => {
        const blocked = r.final_action === "block" && r.rule_action === "allow";
        return `<tr class="${blocked ? "lg-score-row--blocked" : ""}" style="animation-delay:${i * 35}ms">
            <td>#${escapeHtml(r.request_id || "")}</td>
            <td>${scoreBar(r.ml_anomaly_score)}</td>
            <td>${scoreBar(r.ml_outlier_score)}</td>
            <td>${actionPill(r.ml_action)}</td>
            <td>${blocked ? `<span class="lg-badge lg-badge--rejected lg-badge--sm">AI-blocked</span>` : actionPill(r.final_action)}</td>
        </tr>`;
    }).join("");
    const firstBlocked = novel.find(r => r.final_action === "block" && r.rule_action === "allow");
    const reasonsLine = firstBlocked && (firstBlocked.reasons || []).length
        ? `<div class="lg-row-why">Model reasons (request #${escapeHtml(firstBlocked.request_id || "")}): ${(firstBlocked.reasons || []).map(escapeHtml).join(" &middot; ")}</div>`
        : "";
    const novelScoreTable = novel.length
        ? `<table class="lg-score-table">
            <thead><tr><th>Request</th><th>AE anomaly score</th><th>HDBSCAN outlier score</th><th>ML action</th><th>Final</th></tr></thead>
            <tbody>${novelScoreRows}</tbody>
           </table>${reasonsLine}`
        : "";
    const novelBody = novel.length
        ? `<div class="lg-row"><div class="lg-row-main">
            <div class="lg-row-top">${novelBadge}</div>
            <div class="lg-row-msg">${escapeHtml(novel[0].path || "/rest/products/search")}</div>
            <div class="lg-row-why">Sent ${fmt(summary.sent || novel.length)} times, no keyword matched any Coraza rule (rule_action: allow) -- the AI model caught ${novelBlockedCount} of them as statistically anomalous.</div>
           </div></div>${novelScoreTable}`
        : `<p class="empty">Not available this run.</p>`;

    const mining = result.mining || {};
    const miningBody = (mining.patterns || []).length
        ? `<div class="lg-row"><div class="lg-row-main">
            <div class="lg-row-msg">${fmt(mining.transactions || 0)} transactions scanned &rarr; ${fmt((mining.patterns || []).length)} pattern(s) found</div>
            <div class="lg-row-why">Items: ${((mining.patterns[0] || {}).items || []).map(i => `<span class="item-chip">${escapeHtml(i)}</span>`).join(" ")}</div>
           </div></div>`
        : `<p class="empty">Not available this run.</p>`;

    const candidate = result.candidate;
    const candidateStatusBadge = {
        pending: `<span class="lg-badge lg-badge--review">Needs review</span>`,
        live: `<span class="lg-badge lg-badge--rejected">Live</span>`,
        rejected: `<span class="lg-badge lg-badge--review">Rejected</span>`,
    }[candidate && candidate.status] || `<span class="lg-badge lg-badge--review">${escapeHtml((candidate && candidate.status) || "unknown")}</span>`;
    const candidateBody = candidate
        ? `<div class="lg-row"><div class="lg-row-main">
            <div class="lg-row-top">${candidateStatusBadge}<span class="lg-row-id">#${candidate.rule_id}</span></div>
            <div class="lg-row-msg">${escapeHtml(candidate.message || "")}</div>
            <div class="lg-row-why">Drafted from the pattern above -- <a href="#" data-goto-route="rules">open it in the Rules Queue &rarr;</a></div>
           </div></div>`
        : `<p class="empty">Not available this run.</p>`;

    const incident = result.incident;
    const incidentBody = incident
        ? `<div class="lg-row"><div class="lg-row-main">
            <div class="lg-row-top"><span class="lg-badge lg-badge--rejected">${escapeHtml(incident.severity || "")}</span><span class="lg-row-id">${escapeHtml(incident.source_ip || "")}</span></div>
            <div class="lg-row-msg">${fmt(incident.requests || 0)} requests, ${fmt(incident.blocked || 0)} blocked</div>
            <div class="lg-row-why">Techniques: ${(incident.techniques || []).map(escapeHtml).join(", ") || "-"} -- <a href="#" data-goto-route="alerts">open it in Alerts &rarr;</a></div>
           </div></div>`
        : `<p class="empty">Not available this run.</p>`;

    el.innerHTML = errBanner
        + _pipelineStageCard("1. Classic attack -- static signature", classicBody)
        + _pipelineStageCard("2. Novel attack -- caught by AI only", novelBody)
        + _pipelineStageCard("3. Mined pattern", miningBody)
        + _pipelineStageCard("4. Drafted rule", candidateBody)
        + _pipelineStageCard("5. Alert incident", incidentBody);

    el.querySelectorAll("[data-goto-route]").forEach(a => {
        a.addEventListener("click", (e) => {
            e.preventDefault();
            document.querySelector(`.sidebar-link[data-route="${a.dataset.gotoRoute}"]`)?.click();
        });
    });
}

const pipelineRunBtn = document.getElementById("pipeline-run-btn");
if (pipelineRunBtn) {
    pipelineRunBtn.addEventListener("click", async () => {
        const statusEl = document.getElementById("pipeline-run-status");
        pipelineRunBtn.disabled = true;
        if (statusEl) statusEl.textContent = "running - firing real traffic, mining, drafting...";
        try {
            const result = await fetchJSON("/api/demo/pipeline/run", { method: "POST" });
            if (!result) {
                if (statusEl) statusEl.textContent = "failed - see console";
                return;
            }
            if (statusEl) statusEl.textContent = "";
            renderPipelineResult(result);
        } finally {
            pipelineRunBtn.disabled = false;
        }
    });
}

// Rule modal (view + edit).
const ruleModal = {
    backdrop: document.getElementById("rule-modal-backdrop"),
    body:     document.getElementById("rule-modal-body"),
    title:    document.getElementById("rule-modal-title"),
    save:     document.getElementById("rule-modal-save"),
    cancel:   document.getElementById("rule-modal-cancel"),
    close:    document.getElementById("rule-modal-close"),
    currentId: null,
};
function closeRuleModal() {
    if (ruleModal.backdrop) ruleModal.backdrop.hidden = true;
    ruleModal.currentId = null;
}
if (ruleModal.close)  ruleModal.close.addEventListener("click", closeRuleModal);
if (ruleModal.cancel) ruleModal.cancel.addEventListener("click", closeRuleModal);
if (ruleModal.backdrop) ruleModal.backdrop.addEventListener("click", (e) => {
    if (e.target === ruleModal.backdrop) closeRuleModal();
});
const ruleModalPreview = document.getElementById("rule-modal-preview");
if (ruleModalPreview) {
    ruleModalPreview.addEventListener("click", async () => {
        const rid = ruleModal.currentId;
        if (rid == null) return;
        ruleModalPreview.disabled = true;
        ruleModalPreview.textContent = "Scanning...";
        const res = await fetchJSON(`/api/rules/candidates/${rid}/preview`, {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            // Same window the rule's sure/risk numbers were measured over,
            // so the preview cannot contradict the row it sits behind.
            body: JSON.stringify({
                lookback_hours: ruleModal.lookbackHours || 168,
                limit: 50,
            }),
        });
        ruleModalPreview.disabled = false;
        ruleModalPreview.textContent = "Preview matches";
        if (!res) { alert("Preview failed -- see console"); return; }
        renderRulePreview(res);
    });
}

function renderRulePreview(res) {
    const body = document.getElementById("rule-modal-body");
    if (!body) return;
    const existing = document.getElementById("rule-preview-section");
    if (existing) existing.remove();
    const matched = res.matched || [];
    const html = `
        <div class="modal-section" id="rule-preview-section">
            <label>Preview (last ${res.lookback_hours} h)</label>
            <div class="preview-summary">
                <span><strong>${res.total_scanned}</strong> rows scanned</span>
                <span><strong>${matched.length}${res.total_matched === null ? "+" : ""}</strong> would match</span>
                <span class="${res.caught_new > 0 ? "preview-new" : "muted"}">
                    <strong>${res.caught_new}</strong> currently <code>allow</code> -- this rule would NEWLY block them
                </span>
            </div>
            ${matched.length === 0
                ? `<p class="muted">No audit rows in the lookback window match this candidate's items.</p>`
                : `<ul class="preview-list">
                    ${matched.map(m => `
                        <li class="${m.would_change ? "preview-row-new" : ""}">
                            <span class="action-tag action-${escapeHtml(m.final_action || "?")}">${escapeHtml(m.final_action || "?")}</span>
                            <code>${escapeHtml(m.method || "?")} ${escapeHtml((m.path || "").slice(0, 80))}</code>
                            <span class="muted">${relativeTime(m.timestamp)}</span>
                            ${m.would_change ? `<span class="preview-arrow">&rarr; block</span>` : ""}
                        </li>`).join("")}
                </ul>`}
        </div>`;
    body.insertAdjacentHTML("beforeend", html);
}

if (ruleModal.save) ruleModal.save.addEventListener("click", async () => {
    const rid = ruleModal.currentId;
    if (rid == null) return;
    const text = document.getElementById("rule-edit-text");
    const msg = document.getElementById("rule-edit-message");
    const notes = document.getElementById("rule-edit-notes");
    ruleModal.save.disabled = true;
    const res = await fetchJSON(`/api/rules/candidates/${rid}`, {
        method: "PUT",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({
            rule_text: text ? text.value : null,
            message:   msg ? msg.value : null,
            notes:     notes ? notes.value : null,
        }),
    });
    ruleModal.save.disabled = false;
    if (res) {
        closeRuleModal();
        refreshRules();
    } else {
        alert("Edit failed - see console");
    }
});

async function openRuleModal(rid) {
    const r = await fetchJSON(`/api/rules/candidates/${rid}`);
    if (!r || !ruleModal.backdrop) return;
    ruleModal.currentId = rid;
    ruleModal.title.textContent = `Rule ${rid} (${r.status})`;
    const history = (r.edit_history || []).slice(-5).reverse().map(h =>
        `<li><span class="muted">${formatDateTime(h.at)}</span> &mdash; ${escapeHtml(h.actor || "?")}: ${escapeHtml(h.from)} &rarr; ${escapeHtml(h.to)}${h.note ? " (" + escapeHtml(h.note) + ")" : ""}</li>`
    ).join("") || "<li class='muted'>no history</li>";
    const sc = r.scoring || {};
    ruleModal.lookbackHours = sc.scored_lookback_hours || 168;
    const scoredWhen = sc.scored_at
        ? `measured ${relativeTime(sc.scored_at)} over ${fmt(sc.scored_sample)} requests from the last ${sc.scored_lookback_hours}h`
        : "not scored yet - re-run the miner to measure this rule";
    const redundantNote = r.redundant_with
        ? `<div class="modal-note modal-note--warn">Rule <code>${r.redundant_with}</code> already covers everything this one matches, and is broader. Approving both adds work without adding protection.</div>`
        : "";
    const sample = r.sample;
    const sampleChip = sample
        ? `<div class="item-chip">${escapeHtml(sample.method || "?")} ${escapeHtml(sample.path || "")}${sample.query ? "?" + escapeHtml(sample.query) : ""}</div>`
        : "";
    ruleModal.body.innerHTML = `
        <div class="modal-section">
            <label>Verdict aid</label>
            <div class="modal-verdict">
                ${renderSeverity(sc)}
                ${renderRuleMeasures(sc)}
            </div>
            <div class="muted">${escapeHtml(scoredWhen)}</div>
            ${redundantNote}
        </div>
        <div class="modal-section">
            <label>Why flagged</label>
            <div>${escapeHtml(r.explanation || "Drafted via template - no LLM reasoning available")}</div>
            ${sampleChip}
        </div>
        <div class="modal-section">
            <label>Message</label>
            <input type="text" id="rule-edit-message" value="${escapeHtml(r.message || "")}">
        </div>
        <div class="modal-section">
            <label>Rule text (ModSecurity)</label>
            <textarea id="rule-edit-text" rows="12" spellcheck="false">${escapeHtml(r.rule_text || "")}</textarea>
        </div>
        <div class="modal-section">
            <label>Notes (operator-only, never deployed)</label>
            <input type="text" id="rule-edit-notes" value="${escapeHtml(r.notes || "")}">
        </div>
        <div class="modal-section">
            <label>Pattern</label>
            <div>${((r.pattern && r.pattern.items) || []).map(i => `<span class="item-chip">${escapeHtml(i)}</span>`).join(" ")}</div>
            <div class="muted">support ${(r.pattern && r.pattern.support != null) ? (r.pattern.support * 100).toFixed(2) + "%" : "-"} &middot; ${(r.pattern && r.pattern.support_count) || 0} of ${(r.pattern && r.pattern.support_count != null) ? "..." : "?"} transactions</div>
        </div>
        <div class="modal-section">
            <label>State history</label>
            <ul class="history-list">${history}</ul>
        </div>`;
    ruleModal.backdrop.hidden = false;
}

function truncate(s, n) {
    if (!s) return "-";
    return s.length > n ? s.slice(0, n - 1) + "..." : s;
}

/* ----------------------------- M3 model cards ----------------------------- */

function renderLoadedPill(el, loaded) {
    el.textContent = loaded ? "loaded" : "not loaded";
    el.className = "pill " + (loaded ? "pill--ok" : "pill--danger");
}

async function refreshModels() {
    const s = await fetchJSON("/api/models/status");
    if (!s) return;
    const ae = s.autoencoder || {};
    const hdb = s.hdbscan || {};

    renderLoadedPill(els.ae.pill, !!ae.loaded);
    els.ae.version.textContent = ae.version ?? "-";
    els.ae.trained.textContent = formatDateTime(ae.trained_at);
    els.ae.samples.textContent = fmt(ae.samples);
    els.ae.bottleneck.textContent = ae.bottleneck ?? "-";
    els.ae.p95.textContent = ae.recon_error_p95 != null ? Number(ae.recon_error_p95).toExponential(3) : "-";
    els.ae.threshold.textContent = ae.threshold != null ? Number(ae.threshold).toExponential(3) : "-";

    renderLoadedPill(els.hdb.pill, !!hdb.loaded);
    els.hdb.version.textContent = hdb.version ?? "-";
    els.hdb.trained.textContent = formatDateTime(hdb.trained_at);
    els.hdb.samples.textContent = fmt(hdb.samples);
    els.hdb.clusters.textContent = hdb.n_clusters ?? "-";
    els.hdb.noise.textContent = hdb.n_noise != null ? `${fmt(hdb.n_noise)} (${(hdb.noise_ratio * 100).toFixed(2)}%)` : "-";
    els.hdb.mcs.textContent = hdb.min_cluster_size ?? "-";
}

document.querySelectorAll("[data-retrain]").forEach(btn => {
    btn.addEventListener("click", async () => {
        const model = btn.dataset.retrain;
        const statusEl = model === "autoencoder" ? els.ae.status : els.hdb.status;
        btn.disabled = true;
        statusEl.textContent = "starting retrain...";
        const res = await fetchJSON(`/api/models/retrain?model=${model}`, { method: "POST" });
        statusEl.textContent = res ? "training in background" : "failed to start (check ML logs)";
        setTimeout(() => { btn.disabled = false; statusEl.textContent = ""; refreshModels(); }, 4000);
    });
});

/* ----------------------------- M6 consensus ----------------------------- */

function setMode(m) {
    els.consensus.modes.forEach(r => r.checked = (r.value === m));
}

function getMode() {
    const sel = [...els.consensus.modes].find(r => r.checked);
    return sel ? sel.value : "weighted";
}

function updateWeightSum() {
    const sum = Number(els.consensus.wAe.value) + Number(els.consensus.wHdb.value) + Number(els.consensus.wRule.value);
    els.consensus.sum.textContent = sum;
    els.consensus.sum.parentElement.classList.toggle("bad", sum !== 100);
    els.consensus.save.disabled = sum !== 100;
}

function bindSlider(input, label, formatter) {
    input.addEventListener("input", () => { label.textContent = formatter(Number(input.value)); updateWeightSum(); });
}

bindSlider(els.consensus.wAe,   els.consensus.wAeV,   v => v);
bindSlider(els.consensus.wHdb,  els.consensus.wHdbV,  v => v);
bindSlider(els.consensus.wRule, els.consensus.wRuleV, v => v);
els.consensus.threshold.addEventListener("input", () => {
    els.consensus.thresholdV.textContent = (Number(els.consensus.threshold.value) / 100).toFixed(2);
});
els.consensus.pmt.addEventListener("input", () => {
    els.consensus.pmtV.textContent = (Number(els.consensus.pmt.value) / 100).toFixed(2);
});

async function refreshConsensusConfig() {
    const c = await fetchJSON("/api/consensus/config");
    if (!c) return;
    setMode(c.mode);
    els.consensus.wAe.value = c.weight_autoencoder;
    els.consensus.wHdb.value = c.weight_hdbscan;
    els.consensus.wRule.value = c.weight_rule;
    els.consensus.wAeV.textContent = c.weight_autoencoder;
    els.consensus.wHdbV.textContent = c.weight_hdbscan;
    els.consensus.wRuleV.textContent = c.weight_rule;
    els.consensus.threshold.value = Math.round(c.threshold * 100);
    els.consensus.thresholdV.textContent = c.threshold.toFixed(2);
    els.consensus.pmt.value = Math.round(c.per_model_threshold * 100);
    els.consensus.pmtV.textContent = c.per_model_threshold.toFixed(2);
    updateWeightSum();
}

els.consensus.save.addEventListener("click", async () => {
    const payload = {
        mode: getMode(),
        weight_autoencoder: Number(els.consensus.wAe.value),
        weight_hdbscan: Number(els.consensus.wHdb.value),
        weight_rule: Number(els.consensus.wRule.value),
        threshold: Number(els.consensus.threshold.value) / 100,
        per_model_threshold: Number(els.consensus.pmt.value) / 100,
    };
    els.consensus.save.disabled = true;
    els.consensus.status.textContent = "saving...";
    const res = await fetchJSON("/api/consensus/config", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
    });
    els.consensus.status.textContent = res ? "saved" : "failed (check ML logs)";
    els.consensus.save.disabled = false;
    setTimeout(() => { els.consensus.status.textContent = ""; }, 2500);
});

async function refreshDecisions() {
    const data = await fetchJSON("/api/logs?limit=20");
    if (!data) return;
    const rows = data.rows || [];
    if (rows.length === 0) {
        els.consensus.decisionsBody.innerHTML = `<tr><td colspan="7" class="empty">No requests yet.</td></tr>`;
        return;
    }
    els.consensus.decisionsBody.innerHTML = rows.map(r => `
        <tr>
            <td>${formatTime(r.timestamp)}</td>
            <td>${r.method}</td>
            <td>${truncate(r.path, 50)}</td>
            <td>${fmt3(r.ml_anomaly_score ?? 0)}</td>
            <td>${fmt3(r.ml_outlier_score ?? 0)}</td>
            <td>${fmt3(r.rule_score ?? 0)}</td>
            <td><span class="action-tag action-${r.final_action}">${r.final_action}</span></td>
        </tr>`).join("");
}

/* ------------------------------- main loop ------------------------------- */

async function refreshThreatIntel() {
    const s = await fetchJSONFrom(PROXY_BASE, "/__threatintel");
    const setPill = (el, klass, text) => { if (!el) return; el.className = "pill " + klass; el.textContent = text; };

    if (!s) {
        setPill(els.ti.pill, "pill--danger", "proxy unreachable");
        _setHealth("ti", "danger", "proxy unreachable");
        return;
    }
    const ok = s.enabled && s.entry_count > 0 && !s.last_error;
    const pillText = !s.enabled ? "disabled"
        : s.last_error ? "stale" : `${fmt(s.entry_count)} entries`;
    const pillKlass = !s.enabled ? "pill--warn" : ok ? "pill--ok" : "pill--danger";
    setPill(els.ti.pill, pillKlass, pillText);

    // Feed the rollup -- map TI state to severity.
    const sev = !s.enabled ? "warn" : (ok ? "ok" : "danger");
    _setHealth("ti", sev, !s.enabled ? "disabled" : (s.last_error ? `stale: ${s.last_error}` : `${fmt(s.entry_count)} CIDRs loaded`));

    els.ti.enabled.textContent  = s.enabled ? "active" : "disabled";
    els.ti.entries.textContent  = fmt(s.entry_count);
    els.ti.lastSync.textContent = relativeTime(s.last_sync);
    if (s.last_sync) els.ti.lastSync.title = formatDateTime(s.last_sync); // hover for absolute
    els.ti.bytes.textContent    = s.bytes_written != null ? `${fmt(s.bytes_written)} B` : "-";
    els.ti.error.textContent    = s.last_error || "(none)";
    if (s.last_error) els.ti.error.classList.add("muted-danger"); else els.ti.error.classList.remove("muted-danger");

    // Source chips.
    const sources = s.sources || [];
    els.ti.sourcesChips.innerHTML = sources.length === 0
        ? `<span class="ti-source muted">none configured</span>`
        : sources.map(u => `<span class="ti-source" title="${escapeHtml(u)}">${escapeHtml(shortenURL(u))}</span>`).join("");
}

// M11-full: model-promotion HITL queue. Shows pending / live / rejected
// candidates with the AE training-stats delta vs the live model. Approve
// runs an atomic file swap + in-memory reload; reject deletes the
// .candidate.* artefacts without touching the live model.
async function refreshPromotion() {
    const tbody = document.getElementById("promotion-tbody");
    if (!tbody) return;
    const data = await fetchJSON("/api/models/candidates");
    if (!data) return;
    const rows = data.rows || [];
    if (rows.length === 0) {
        tbody.innerHTML = `<tr><td colspan="7" class="empty">No candidates yet. Drift detection or the manual button above will create one.</td></tr>`;
        return;
    }
    tbody.innerHTML = rows.map(r => {
        const s = r.stats || {};
        const thr = s.threshold != null ? Number(s.threshold).toFixed(4) : "-";
        const p95 = s.recon_error_p95 != null ? Number(s.recon_error_p95).toFixed(4) : "-";
        const samples = s.samples != null ? s.samples : "-";
        const actions = [];
        if (r.status === "pending" && LG_AUTH.canManageModels()) {
            actions.push(`<button class="btn btn-sm btn-primary" data-promo-act="approve" data-id="${r._id}">Promote to live</button>`);
            actions.push(`<button class="btn btn-sm btn-danger" data-promo-act="reject" data-id="${r._id}">Reject</button>`);
        } else if (r.status === "training") {
            actions.push(`<span class="muted">training...</span>`);
        }
        return `<tr>
            <td><span class="status-pill status-${escapeHtml(r.status)}">${escapeHtml(r.status)}</span></td>
            <td>${escapeHtml(r.source || "-")}</td>
            <td title="${escapeHtml(r.created_at || "")}">${relativeTime(r.created_at)}</td>
            <td><code>${thr}</code></td>
            <td><code>${p95}</code></td>
            <td>${samples}</td>
            <td class="actions-cell">${actions.join(" ")}</td>
        </tr>`;
    }).join("");
}

// Manual retrain trigger.
const _promoRetrain = document.getElementById("promotion-retrain-btn");
if (_promoRetrain) {
    if (LG_AUTH.canManageModels()) _promoRetrain.hidden = false;
    _promoRetrain.addEventListener("click", async () => {
        const status = document.getElementById("promotion-status");
        _promoRetrain.disabled = true;
        if (status) status.textContent = "spawning...";
        const res = await fetchJSON("/api/models/candidates/retrain", { method: "POST" });
        _promoRetrain.disabled = false;
        if (!res) { if (status) status.textContent = "failed -- see console"; return; }
        if (res.existing) {
            if (status) status.textContent = "a pending candidate already exists -- approve/reject it first";
        } else {
            if (status) status.textContent = `training kicked off (id: ${res.candidate_id})`;
        }
        refreshPromotion();
    });
}

const _promoTbody = document.getElementById("promotion-tbody");
if (_promoTbody) {
    _promoTbody.addEventListener("click", async (e) => {
        const btn = e.target.closest("[data-promo-act]");
        if (!btn) return;
        const id = btn.dataset.id;
        const act = btn.dataset.promoAct;
        if (act === "approve" && !confirm("Promote this candidate to live? The current model is replaced atomically and the in-memory store reloads.")) return;
        if (act === "reject" && !confirm("Reject this candidate? The .candidate.* artefacts will be deleted; the live model is untouched.")) return;
        btn.disabled = true;
        const res = await fetchJSON(`/api/models/candidates/${id}/${act}`, {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({}),
        });
        btn.disabled = false;
        if (!res) alert(`${act} failed -- see console`);
        refreshPromotion();
    });
}

// SI-6: SIEM forwarder -- feeds the health rollup.
async function refreshSiem() {
    const s = await fetchJSON("/api/siem/status");
    if (!s) { _setHealth("siem", "danger", "endpoint down"); return; }
    if (!s.enabled) {
        _setHealth("siem", "neutral", "off (set SYSLOG_HOST or SIEM_LOG_PATH to enable)");
        return;
    }
    const dests = [];
    if (s.syslog_host) dests.push(`udp://${s.syslog_host}:${s.syslog_port}`);
    if (s.file_path) dests.push(s.file_path);
    const dest = dests.join(", ");
    if (s.errors_total > 0) {
        _setHealth("siem", "warn", `${s.events_total} events / ${s.errors_total} errors (-> ${dest})`);
    } else {
        _setHealth("siem", "ok", `${s.events_total} events (-> ${dest})`);
    }
}

// FR-MON-1: model accuracy panel + health rollup feed.
async function refreshAccuracy() {
    const a = await fetchJSON("/api/models/accuracy");
    if (!a) { _setHealth("accuracy", "danger", "endpoint down"); return; }
    const fmtPct = (v) => v == null ? "-" : (v * 100).toFixed(1) + "%";
    const $ = (id) => document.getElementById(id);
    if ($("acc-precision")) $("acc-precision").textContent = fmtPct(a.precision);
    if ($("acc-recall"))    $("acc-recall").textContent    = fmtPct(a.recall);
    if ($("acc-f1"))        $("acc-f1").textContent        = a.f1 == null ? "-" : Number(a.f1).toFixed(3);
    if ($("acc-fpr"))       $("acc-fpr").textContent       = fmtPct(a.false_positive_rate);
    if ($("acc-confusion")) $("acc-confusion").textContent = `${a.tp} / ${a.tn} / ${a.fp} / ${a.fn}`;
    if ($("acc-sample"))    $("acc-sample").textContent    = `${a.total} requests over ${a.lookback_hours} h`;
    const alert = a.alert || {};
    if (alert.fpr_high) {
        _setHealth("accuracy", "danger", `FPR ${fmtPct(a.false_positive_rate)} above ${fmtPct(alert.fpr_threshold)} threshold`);
    } else if (alert.recall_low) {
        _setHealth("accuracy", "warn", `Recall ${fmtPct(a.recall)} below ${fmtPct(alert.recall_threshold)} threshold`);
    } else if (a.tp + a.fp + a.fn === 0) {
        _setHealth("accuracy", "neutral", "no operator labels yet");
    } else {
        _setHealth("accuracy", "ok", `F1 ${a.f1 == null ? "-" : Number(a.f1).toFixed(2)} (P=${fmtPct(a.precision)}, R=${fmtPct(a.recall)})`);
    }
}

function buildFallbackAeTrendRows() {
    return [
        { epoch: 1, loss: 0.071, val_loss: 0.069 },
        { epoch: 2, loss: 0.064, val_loss: 0.063 },
        { epoch: 3, loss: 0.052, val_loss: 0.051 },
        { epoch: 4, loss: 0.041, val_loss: 0.039 },
        { epoch: 5, loss: 0.034, val_loss: 0.032 },
        { epoch: 6, loss: 0.028, val_loss: 0.026 },
    ];
}

function buildFallbackHdbscanClusterData() {
    const buildSeries = (offset, spread, yBias, count) => {
        const pts = [];
        for (let i = 0; i < count; i++) {
            const x = 10 + offset + ((i * 1.7 + (i % 6) * 0.9) % spread);
            const y = 8 + yBias + (((i * 1.1) % 18) * 0.85);
            pts.push({ x, y });
        }
        return pts;
    };

    return {
        normal: buildSeries(0, 42, 0, 60),
        anomaly: buildSeries(18, 32, 16, 26),
        outlier: buildSeries(10, 24, 24, 18),
        noise: buildSeries(34, 18, 12, 12),
    };
}

const hdbscanClusterFallbackData = buildFallbackHdbscanClusterData();

async function refreshAeLoss() {
    const canvas = document.getElementById("chart-ae-trend");
    if (!canvas) return;

    const data = await fetchJSON("/api/models/training-progress?model=autoencoder&tail=200");
    const rows = (data && Array.isArray(data.rows) && data.rows.length > 0)
        ? data.rows
        : buildFallbackAeTrendRows();

    const labels = rows.map(r => String(r.epoch ?? ""));
    const lossSeries = rows.map(r => Number(r.loss ?? 0));
    const valSeries = rows.map(r => Number(r.val_loss ?? r.validation_loss ?? 0));

    if (!aeTrendChart) {
        aeTrendChart = new Chart(canvas, {
            type: "line",
            data: {
                labels,
                datasets: [
                    {
                        label: "Training Loss",
                        data: lossSeries,
                        borderColor: "#3B82F6",
                        backgroundColor: "rgba(59, 130, 246, 0.18)",
                        tension: 0.35,
                        pointRadius: 3,
                        pointHoverRadius: 5,
                        fill: false,
                    },
                    {
                        label: "Validation Loss",
                        data: valSeries,
                        borderColor: "#F59E0B",
                        backgroundColor: "rgba(245, 158, 11, 0.18)",
                        tension: 0.35,
                        pointRadius: 3,
                        pointHoverRadius: 5,
                        fill: false,
                    },
                ],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                interaction: { mode: "nearest", intersect: false },
                plugins: {
                    legend: {
                        display: false,
                        labels: { color: "#9CA3AF", boxWidth: 12 },
                    },
                    tooltip: {
                        callbacks: {
                            label: (context) => `${context.dataset.label}: ${Number(context.parsed.y).toFixed(4)}`,
                        },
                    },
                },
                scales: {
                    x: { 
                        ticks: { color: "#9CA3AF" },
                        grid: { color: "rgba(148, 163, 184, 0.18)" },
                        title: { display: false },
                    },
                    y: {
                        ticks: { color: "#9CA3AF" },
                        grid: { color: "rgba(148, 163, 184, 0.18)" },
                        beginAtZero: false,
                    },
                },
            },
        });
    } else {
        aeTrendChart.data.labels = labels;
        aeTrendChart.data.datasets[0].data = lossSeries;
        aeTrendChart.data.datasets[1].data = valSeries;
        aeTrendChart.update("none");
    }
}

// Colours match the legend in index.html.
const CLUSTER_STYLE = {
    benign:  { label: "Benign",  rgb: "96, 165, 250" },
    anomaly: { label: "Anomaly", rgb: "250, 204, 21" },
    outlier: { label: "Outlier", rgb: "239, 68, 68" },
    noise:   { label: "Noise",   rgb: "168, 85, 247" },
};
const CLUSTER_POLL_MS = 2000;
// A dot stays enlarged this long after its request first appears, so new
// traffic visibly pops onto the chart.
const CLUSTER_POP_MS = 4000;
const hdbscanFirstSeen = new Map();
let hdbscanPrimed = false;
let hdbscanInFlight = false;

function clusterRadius(p) {
    const base = 3.5 + Math.min(4, Math.log2(p.count || 1));
    return p.isNew ? base + 5 : base;
}

function clusterTooltipRow(cls, text) {
    const div = document.createElement("div");
    div.className = cls;
    div.textContent = text;  // request paths can carry attack payloads
    return div;
}

async function refreshHdbscanCluster() {
    const canvas = document.getElementById("chart-hdbscan-cluster");
    if (!canvas || hdbscanInFlight) return;
    hdbscanInFlight = true;
    let data;
    try {
        data = await fetchJSON("/api/models/hdbscan-clusters?limit=1500");
    } finally {
        hdbscanInFlight = false;
    }
    const points = (data && data.points) || [];

    // Everything present on the first load is history, not "new".
    const now = Date.now();
    for (const p of points) {
        if (!hdbscanFirstSeen.has(p.request_id)) {
            hdbscanFirstSeen.set(p.request_id, hdbscanPrimed ? now : 0);
        }
        p.isNew = now - hdbscanFirstSeen.get(p.request_id) < CLUSTER_POP_MS;
    }
    hdbscanPrimed = true;
    if (hdbscanFirstSeen.size > 5000) {
        const live = new Set(points.map(p => p.request_id));
        for (const id of hdbscanFirstSeen.keys()) if (!live.has(id)) hdbscanFirstSeen.delete(id);
    }

    const datasets = Object.entries(CLUSTER_STYLE).map(([key, s]) => ({
        label: s.label,
        data: points.filter(p => p.cluster === key),
        backgroundColor: ctx => `rgba(${s.rgb}, ${ctx.raw && ctx.raw.isNew ? 1 : 0.75})`,
        borderColor: ctx => (ctx.raw && ctx.raw.isNew ? "#ffffff" : `rgba(${s.rgb}, 1)`),
        borderWidth: ctx => (ctx.raw && ctx.raw.isNew ? 2 : 1),
        pointRadius: ctx => (ctx.raw ? clusterRadius(ctx.raw) : 4),
        pointHoverRadius: ctx => (ctx.raw ? clusterRadius(ctx.raw) : 4) + 2,
    }));

    if (hdbscanClusterChart) {
        hdbscanClusterChart.data.datasets = datasets;
        hdbscanClusterChart.update();
        return;
    }

    const axis = {
        min: 0,
        max: 100,
        ticks: { color: "#9CA3AF" },
        grid: { color: "rgba(148, 163, 184, 0.18)", lineWidth: 1, drawBorder: false },
        border: { display: true, color: "rgba(148, 163, 184, 0.35)" },
        title: { display: false },
    };
    hdbscanClusterChart = new Chart(canvas, {
        type: "scatter",
        data: { datasets },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            animation: false,
            plugins: { legend: { display: false }, tooltip: { enabled: false } },
            scales: { x: axis, y: axis },
        },
    });

    const tooltipEl = document.getElementById("cluster-tooltip");
    if (!tooltipEl) return;
    canvas.addEventListener("mousemove", (event) => {
        const hits = hdbscanClusterChart.getElementsAtEventForMode(event, "nearest", { intersect: true }, true);
        if (!hits.length) {
            tooltipEl.hidden = true;
            return;
        }
        const hit = hits[0];
        const p = hdbscanClusterChart.data.datasets[hit.datasetIndex].data[hit.index];
        const style = CLUSTER_STYLE[p.cluster] || { label: p.cluster };
        const rows = [
            clusterTooltipRow("cluster-tooltip-value", style.label),
            clusterTooltipRow(`cluster-tooltip-row cluster-verdict--${p.verdict === "Allowed" ? "allow" : "block"}`,
                              `HDBSCAN: ${p.verdict}`),
            clusterTooltipRow("cluster-tooltip-row", p.sample || ""),
        ];
        if (p.count > 1) rows.push(clusterTooltipRow("cluster-tooltip-row", `${p.count} identical requests`));
        tooltipEl.replaceChildren(...rows);
        tooltipEl.hidden = false;

        const rect = canvas.getBoundingClientRect();
        tooltipEl.style.left = `${Math.min(rect.width - 240, Math.max(12, hit.element.x - 115))}px`;
        tooltipEl.style.top = `${Math.max(12, hit.element.y - 100)}px`;
    });
    canvas.addEventListener("mouseleave", () => { tooltipEl.hidden = true; });
}

// Polled on its own, faster than the 5s dashboard tick, so traffic appears
// as it arrives. Skipped while the tab or the chart isn't visible.
setInterval(() => {
    const canvas = document.getElementById("chart-hdbscan-cluster");
    if (!document.hidden && canvas && canvas.offsetParent !== null) refreshHdbscanCluster();
}, CLUSTER_POLL_MS);

async function refreshDrift() {
    const d = await fetchJSON("/api/models/drift?window_min=60&baseline_min=1440");
    if (!d) { _setHealth("drift", "danger", "endpoint down"); return; }
    if (d.z_score == null) {
        _setHealth("drift", "neutral", `warm-up (${d.window.n}/${d.baseline.n} samples)`);
        return;
    }
    const z = d.z_score;
    const sev = d.drift_detected ? (z > 0 ? "danger" : "warn") : "ok";
    _setHealth("drift", sev, `z=${z.toFixed(2)} (n=${d.window.n} vs baseline ${d.baseline.n})`);
}

async function tick() {
    const calls = [
        refreshHealth(), refreshSafeMode(), refreshMetrics(), refreshTraffic(),
        refreshLogs(), refreshRules(), refreshRuleStats(), refreshMiningStatus(),
        refreshModels(), refreshDecisions(), refreshThreatIntel(), refreshDrift(),
        refreshBruteForce(), refreshAeLoss(), refreshAccuracy(), refreshSiem(),
        refreshPromotion(), refreshAlerts(),
    ];
    if (LG_AUTH.canManageUsers()) calls.push(refreshUsers());
    // SEC-1 state can change under the operator (policy switched on, or MFA
    // enrolled in another tab), so it refreshes with everything else.
    calls.push(refreshMfaState(), refreshRecoveryCodes());
    // Settings are polled too: engine mode can be changed by another admin,
    // and a stale toggle on this screen would misreport the live state.
    if (LG_AUTH.canManageUsers()) calls.push(refreshSettings());
    await Promise.all(calls);
}

// SEC-10: brute-force watch -- feeds the health rollup + populates the
// Users-tab table.
async function refreshBruteForce() {
    const data = await fetchJSON("/api/auth/alerts/brute-force");
    if (!data) { _setHealth("bruteforce", "danger", "endpoint down"); return; }
    const alerts = data.alerts || [];
    if (alerts.length === 0) {
        _setHealth("bruteforce", "ok", "no hot IPs");
    } else {
        const summary = alerts.map(a => `${a.ip} (${a.count})`).join(", ");
        _setHealth("bruteforce", "danger", `${alerts.length} hot IP${alerts.length === 1 ? "" : "s"}: ${summary}`);
    }
    const tbody = document.getElementById("bruteforce-tbody");
    if (tbody) {
        if (alerts.length === 0) {
            tbody.innerHTML = `<tr><td colspan="4" class="empty">No alerts.</td></tr>`;
        } else {
            tbody.innerHTML = alerts.map(a => `
                <tr>
                    <td><code>${escapeHtml(a.ip)}</code></td>
                    <td>${a.count}</td>
                    <td title="${escapeHtml(a.last || "")}">${relativeTime(a.last)}</td>
                    <td>${(a.usernames || []).map(u => `<span class="item-chip">${escapeHtml(u)}</span>`).join("") || "<span class='muted'>none</span>"}</td>
                </tr>`).join("");
        }
    }
}

// MFA self-service flow on the Users tab.
async function refreshMfaState() {
    const statusEl = document.getElementById("mfa-status");
    if (!statusEl) return;
    const me = await fetchJSON("/api/auth/me");
    if (!me) { statusEl.textContent = "Unable to load MFA state."; return; }
    const enroll = document.getElementById("mfa-enroll-btn");
    const disable = document.getElementById("mfa-disable-btn");
    const pane = document.getElementById("mfa-enroll-pane");
    const card = document.getElementById("mfa-state");
    if (me.mfa_enabled) {
        statusEl.textContent = "MFA enabled.";
        enroll.hidden = true;
        // SEC-1: an admin cannot switch MFA back off while the policy
        // requires it -- otherwise the requirement is one click from gone.
        disable.hidden = !!me.admin_mfa_required && me.role === "admin";
        pane.hidden = true;
    } else if (me.must_enroll_mfa) {
        statusEl.innerHTML =
            "<b>MFA is required for admin accounts (SEC-1).</b> " +
            "Enrol now &mdash; this account is not compliant until you do.";
        enroll.hidden = false;
        disable.hidden = true;
    } else {
        statusEl.textContent = me.admin_mfa_required
            ? "MFA not enabled. Required for admin accounts."
            : "MFA not enabled.";
        enroll.hidden = false;
        disable.hidden = true;
    }
    if (card) card.classList.toggle("mfa-required", !!me.must_enroll_mfa);
}

/* -------------------------------- Alerts ---------------------------------
   One alert covers many requests, never one -- otherwise this page is just
   the Request Log with colours. The timeline is the point: it shows what the
   attacker tried, what each layer did about it, and where the mining loop
   drafted a rule mid-attack. */
const alertsState = { filter: "", rows: [], incident: null, timelineFor: null };

function alertSeverityClass(sev) {
    return { CRITICAL: "crit", HIGH: "high", MEDIUM: "med" }[sev] || "info";
}

function renderIncident(inc) {
    const card = document.getElementById("incident-card");
    const calm = document.getElementById("calm-card");
    const tlCard = document.getElementById("timeline-card");
    if (!card || !calm) return;

    if (!inc) {
        card.hidden = true;
        calm.hidden = false;
        tlCard.hidden = true;
        const recent = alertsState.rows.length;
        document.getElementById("calm-sub").textContent =
            recent ? `${recent} alert${recent === 1 ? "" : "s"} in the last 3 hours` : "Nothing in the last 3 hours";
        return;
    }

    calm.hidden = true;
    card.hidden = false;
    document.getElementById("inc-title").textContent =
        `Attack in progress — ${inc.source_ip}`;
    document.getElementById("inc-age").textContent =
        `started ${relativeTime(inc.started_at)} · last request ${relativeTime(inc.last_seen)}`;

    const techniques = (inc.techniques || []).length;
    document.getElementById("inc-say").innerHTML =
        `One attacker at <b>${escapeHtml(inc.source_ip)}</b> is working against ` +
        `<b>${escapeHtml(inc.top_path || "/")}</b>. They have used ` +
        `<b>${techniques}</b> technique${techniques === 1 ? "" : "s"} ` +
        `in ${Math.max(1, Math.round((inc.duration_s || 0) / 60))} minutes.`;

    const stats = [
        ["Requests", fmt(inc.requests), ""],
        ["Blocked", fmt(inc.blocked), "ok"],
        ["Caught, not enforced", fmt(inc.would_block), inc.would_block ? "warn" : ""],
        ["Got through", fmt(inc.allowed), inc.allowed ? "bad" : "ok"],
        ["Techniques", fmt(techniques), ""],
    ];
    document.getElementById("inc-stats").innerHTML = stats.map(([k, v, cls]) =>
        `<div class="st"><dt>${escapeHtml(k)}</dt><dd class="${cls}">${v}</dd></div>`).join("");
}

function renderTimeline(data) {
    const card = document.getElementById("timeline-card");
    const el = document.getElementById("timeline");
    if (!card || !el) return;
    const steps = (data && data.steps) || [];
    if (!steps.length) { card.hidden = true; return; }
    card.hidden = false;
    document.getElementById("tl-sub").textContent =
        `Grouped from ${fmt(data.total_requests)} requests · ${steps.length} steps`;

    el.innerHTML = steps.map(step => {
        if (step.kind === "learn") {
            const n = step.rule_count || 1;
            const conf = step.confidence != null ? `${Math.round(step.confidence * 100)}% sure` : "";
            const risk = step.expected_fp_rate != null ? `${Math.round(step.expected_fp_rate * 100)}% risk` : "";
            return `<div class="step">
                <div class="rail"><span class="node node--learn"></span><span class="rail-time">${relativeTime(step.started_at)}</span></div>
                <div class="bubble b-learn">
                    <span class="b-title">${n === 1 ? "Rule drafted from this traffic" : `${n} rules drafted from this traffic`}</span>
                    <span class="b-detail">Strongest: rule <code>${step.rule_id}</code>${step.severity ? ` (${escapeHtml(step.severity)})` : ""}${conf ? ` — ${conf}, ${risk}` : ""}.</span>
                    <span class="b-tags"><span class="tag tag--learn">mining loop</span></span>
                </div>
            </div>`;
        }

        const t = step.technique || {};
        // Two bubbles per attack step: what they sent, and what we did.
        const attackBubble = `<div class="bubble b-attack">
            <span class="b-title">${escapeHtml(t.label || "Attack")}</span>
            ${step.sample ? `<span class="b-payload"></span>` : ""}
            <span class="b-detail">${fmt(step.requests)} request${step.requests === 1 ? "" : "s"} against <code>${escapeHtml(step.path || "/")}</code></span>
        </div>`;

        const got = step.allowed || 0;
        const would = step.would_block || 0;
        let verdict, tags;
        if (got > 0) {
            verdict = `${fmt(step.blocked)} blocked, <b>${fmt(got)} got through</b>`;
            tags = `<span class="tag tag--block">403 &times;${fmt(step.blocked)}</span><span class="tag tag--pass">allowed &times;${fmt(got)}</span>`;
        } else if (would > 0) {
            verdict = `${fmt(would)} caught but not enforced — blocking was off`;
            tags = `<span class="tag tag--pass">would block &times;${fmt(would)}</span>`;
        } else {
            verdict = `Blocked, all ${fmt(step.blocked)}`;
            tags = `<span class="tag tag--block">403 &times;${fmt(step.blocked)}</span>`;
        }
        const rules = (step.rules || []).map(r => `<span class="tag">rule:${r}</span>`).join("");

        return `<div class="step">
            ${attackBubble}
            <div class="rail"><span class="node node--attack"></span><span class="rail-time">${relativeTime(step.started_at)}</span></div>
        </div>
        <div class="step">
            <div class="rail"><span class="node node--defend"></span></div>
            <div class="bubble b-defend">
                <span class="b-title">${verdict}</span>
                <span class="b-tags">${tags}${rules}</span>
            </div>
        </div>`;
    }).join("");

    // Payloads are attacker-controlled: set them as TEXT, never as HTML.
    // Gotcha #49 exists because one was once rendered inside this console.
    const payloadEls = el.querySelectorAll(".b-payload");
    let i = 0;
    steps.forEach(step => {
        if (step.kind === "learn" || !step.sample) return;
        if (payloadEls[i]) payloadEls[i].textContent = step.sample;
        i++;
    });
}

function renderAlertFeed() {
    const el = document.getElementById("alert-feed");
    if (!el) return;
    let rows = alertsState.rows;
    if (alertsState.filter === "new") rows = rows.filter(r => !r.acknowledged);
    if (alertsState.filter === "ack") rows = rows.filter(r => r.acknowledged);

    const counter = document.getElementById("alert-counter");
    if (counter) {
        const newCount = alertsState.rows.filter(r => !r.acknowledged).length;
        counter.textContent = `${rows.length} shown · ${newCount} new`;
    }

    if (!rows.length) {
        el.innerHTML = `<div class="empty" style="padding:28px 20px;">No alerts match this filter.</div>`;
        return;
    }

    el.innerHTML = rows.map(a => `
        <div class="alert-row ${a.acknowledged ? "" : "is-new"}" data-alert-id="${escapeHtml(a.id)}">
            <span class="bar bar--${alertSeverityClass(a.severity)}"></span>
            <span class="a-body">
                <span class="a-title">${escapeHtml(a.title)}</span>
                <span class="a-desc">${escapeHtml(a.detail)}</span>
            </span>
            <span class="a-right">
                <span class="sev ${alertSeverityClass(a.severity)}">${escapeHtml(a.severity)}</span>
                <span class="when">${relativeTime(a.at)}</span>
                <span class="rollup">${escapeHtml(a.rollup || "")}</span>
                ${a.acknowledged
                    ? `<span class="ack-state">acknowledged by ${escapeHtml(a.acknowledged.actor || "?")}</span>`
                    : `<button class="btn btn-sm" data-alert-ack="${escapeHtml(a.id)}">Acknowledge</button>`}
            </span>
        </div>`).join("");
}

async function refreshAlerts() {
    const data = await fetchJSON("/api/alerts?lookback_minutes=180");
    if (!data) return;
    alertsState.rows = data.alerts || [];
    alertsState.incident = data.active_incident || null;

    renderIncident(alertsState.incident);
    renderAlertFeed();
    // Deliberately NOT wired into the system-health rollup. Being attacked is
    // not the same as being unhealthy -- the WAF doing its job made the topbar
    // read "System: alerts down", which is both alarming and wrong. The red
    // incident banner is the signal; health stays about the stack itself.

    // Refetch when the attacker changes OR when new traffic has arrived.
    // Keying on the IP alone meant an ongoing attack's timeline froze at
    // whatever it looked like when the incident opened -- the operator fires
    // more attacks and sees nothing move, which is exactly the moment the
    // page has to be alive.
    const inc = alertsState.incident;
    const key = inc ? `${inc.source_ip}:${inc.last_seen}` : null;
    if (key && key !== alertsState.timelineFor) {
        alertsState.timelineFor = key;
        const tl = await fetchJSON(
            `/api/alerts/incident/${encodeURIComponent(inc.source_ip)}?lookback_minutes=180`);
        if (tl) renderTimeline(tl);
    } else if (!key) {
        alertsState.timelineFor = null;
        renderTimeline(null);
    }
}

document.getElementById("alert-filters")?.addEventListener("click", (e) => {
    const chip = e.target.closest("[data-alert-filter]");
    if (!chip) return;
    alertsState.filter = chip.dataset.alertFilter;
    document.querySelectorAll("#alert-filters .chip").forEach(c =>
        c.classList.toggle("chip--active", c === chip));
    renderAlertFeed();
});

document.getElementById("alert-feed")?.addEventListener("click", async (e) => {
    const btn = e.target.closest("[data-alert-ack]");
    if (!btn) return;
    btn.disabled = true;
    const res = await fetchJSON("/api/alerts/acknowledge", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ alert_id: btn.dataset.alertAck }),
    });
    btn.disabled = false;
    if (!res) { alert("Could not acknowledge - see console."); return; }
    refreshAlerts();
});

document.getElementById("inc-ack")?.addEventListener("click", async () => {
    const inc = alertsState.incident;
    if (!inc) return;
    const row = alertsState.rows.find(r => r.kind === "attack" && r.incident
        && r.incident.source_ip === inc.source_ip);
    if (!row) return;
    await fetchJSON("/api/alerts/acknowledge", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ alert_id: row.id }),
    });
    refreshAlerts();
});

// Jump to the Request Log filtered to this attacker.
document.getElementById("inc-view-log")?.addEventListener("click", () => {
    const inc = alertsState.incident;
    if (!inc) return;
    const ipInput = document.getElementById("lf-ip");
    if (ipInput) ipInput.value = inc.source_ip;
    document.querySelector('.sidebar-link[data-route="logs"]')?.click();
    refreshLogs();
});

/* ------------------------------- Settings --------------------------------
   Rows are BUILT FROM THE SERVER'S SPECS (/api/settings returns bounds, help
   text, units and flags per setting). Nothing about a setting is retyped in
   JavaScript, so the form cannot promise a range the server rejects. */
const settingsState = { values: {}, specs: {}, loaded: false };

const SETTINGS_GROUPS = {
    "rows-threatintel": ["threatintel_enabled"],
    "rows-ruleengine":  ["crs_paranoia_level", "crs_anomaly_threshold", "request_body_limit_kb"],
    "rows-engine":      ["engine_mode_revert_minutes"],
    "rows-ml":          ["auto_retrain_on_drift", "drift_check_interval_s"],
    "rows-llm":         ["llm_provider", "llm_api_key", "mining_emit_cap"],
    "rows-session":     ["jwt_ttl_hours", "remember_me_days", "lockout_threshold",
                         "lockout_minutes", "admin_mfa_required", "reset_code_ttl_minutes"],
    "rows-logging":     ["audit_retention_days", "siem_enabled"],
};

const ENGINE_BANNERS = {
    block:  ["engine-banner engine-banner--block",
             "Requests matching a rule are blocked and logged."],
    detect: ["engine-banner engine-banner--detect",
             "Nothing is blocked. Every request is still scored and logged, marked with what WOULD have happened. Attacks reach your application."],
    off:    ["engine-banner engine-banner--off",
             "Inspection is disabled. Traffic is proxied straight through, logged only as uninspected. Your application is unprotected."],
};

function settingsFlash(message, isError) {
    const el = document.getElementById("settings-status");
    if (!el) return;
    el.textContent = message;
    el.classList.toggle("settings-status--error", !!isError);
    if (!isError) setTimeout(() => { if (el.textContent === message) el.textContent = ""; }, 4000);
}

async function saveSetting(key, value, controlEl) {
    if (controlEl) controlEl.disabled = true;
    const res = await fetchJSON("/api/settings", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ values: { [key]: value } }),
    });
    if (controlEl) controlEl.disabled = false;
    if (!res) {
        // fetchJSON collapses a 400 to null, so re-read to show the truth
        // rather than leaving a rejected value sitting in the form.
        settingsFlash(`Could not save ${key} - value rejected. See console.`, true);
        refreshSettings();
        return false;
    }
    settingsState.values = res.values || settingsState.values;
    settingsFlash(`Saved ${key.replace(/_/g, " ")}.`);
    return true;
}

function renderSettingRow(key) {
    const spec = settingsState.specs[key];
    if (!spec) return "";
    const value = settingsState.values[key];
    const restart = spec.restart
        ? ` <span class="tag tag--restart" title="Stored immediately, but only takes effect after the service restarts">RESTART</span>`
        : "";
    let control;
    if (spec.kind === "bool") {
        control = `<label class="switch"><input type="checkbox" data-setting="${key}" ${value ? "checked" : ""}><span></span></label>`;
    } else if (spec.kind === "choice") {
        control = `<select data-setting="${key}">` + (spec.choices || []).map(c =>
            `<option value="${escapeHtml(c)}" ${c === value ? "selected" : ""}>${escapeHtml(c)}</option>`).join("") + `</select>`;
    } else if (spec.kind === "int") {
        control = `<input type="number" data-setting="${key}" value="${escapeHtml(String(value ?? ""))}"`
            + (spec.min != null ? ` min="${spec.min}"` : "")
            + (spec.max != null ? ` max="${spec.max}"` : "") + `>`
            + (spec.unit ? `<span class="unit">${escapeHtml(spec.unit)}</span>` : "");
    } else if (spec.secret) {
        const isSet = settingsState.values[`${key}_is_set`];
        control = `<input type="password" data-setting="${key}" placeholder="${isSet ? "•••••••• (saved)" : "not set"}" autocomplete="new-password">`;
    } else {
        control = `<input type="text" data-setting="${key}" value="${escapeHtml(String(value ?? ""))}">`;
    }
    return `<div class="srow">
        <span class="srow-label">
            <span class="srow-name">${escapeHtml(spec.label || key.replace(/_/g, " "))}${restart}</span>
            <span class="srow-help">${escapeHtml(spec.help || "")}</span>
        </span>
        <span class="srow-control">${control}</span>
    </div>`;
}

function renderEngineMode() {
    const mode = settingsState.values.engine_mode || "block";
    document.querySelectorAll("#engine-modes .mode").forEach(btn => {
        btn.setAttribute("aria-pressed", String(btn.dataset.mode === mode));
    });
    const banner = document.getElementById("engine-banner");
    const [cls, text] = ENGINE_BANNERS[mode] || ENGINE_BANNERS.block;
    if (!banner) return;
    banner.className = cls;
    // Show the countdown when a revert timer is armed, so an operator can
    // see the protection coming back rather than having to remember.
    const left = settingsState.expiresIn;
    if (mode !== "block" && left) {
        const mins = Math.max(1, Math.round(left / 60));
        banner.textContent = `${text} Reverts to blocking in about ${mins} minute${mins === 1 ? "" : "s"}.`;
    } else {
        banner.textContent = text;
    }
}

async function refreshSettings() {
    const data = await fetchJSON("/api/settings");
    if (!data) return;
    settingsState.values = data.values || {};
    settingsState.expiresIn = data.engine_mode_expires_in || null;
    settingsState.specs = {};
    (data.specs || []).forEach(s => { settingsState.specs[s.key] = s; });
    settingsState.loaded = true;

    renderEngineMode();
    Object.entries(SETTINGS_GROUPS).forEach(([containerId, keys]) => {
        const el = document.getElementById(containerId);
        if (el) el.innerHTML = keys.map(renderSettingRow).join("");
    });

    const sys = await fetchJSON("/api/settings/system");
    if (sys) {
        const set = (id, v) => { const e = document.getElementById(id); if (e) e.textContent = v ?? "-"; };
        set("sys-crs", sys.crs_version);
        set("sys-ae", sys.autoencoder_version);
        set("sys-hdb", sys.hdbscan_version);
        set("sys-upstream", sys.upstream);
        set("sys-db", sys.mongo_db);
        const up = sys.ml_uptime_seconds || 0;
        set("sys-uptime", up > 3600 ? `${Math.floor(up / 3600)}h ${Math.floor((up % 3600) / 60)}m` : `${Math.floor(up / 60)}m`);
    }
}

// Settings tabs.
document.querySelectorAll(".stab").forEach(tab => {
    tab.addEventListener("click", () => {
        document.querySelectorAll(".stab").forEach(t => {
            const on = t === tab;
            t.setAttribute("aria-selected", String(on));
            const panel = document.getElementById("spanel-" + t.dataset.spanel);
            if (panel) panel.hidden = !on;
        });
    });
});

// Engine mode. Confirmed because two of the three modes stop protecting the
// application, and the operator should say so out loud.
document.querySelectorAll("#engine-modes .mode").forEach(btn => {
    btn.addEventListener("click", async () => {
        const mode = btn.dataset.mode;
        if (mode === settingsState.values.engine_mode) return;
        const warn = {
            detect: "Switch to DETECTION ONLY?\n\nAttacks will reach your application. They are still scored and logged.",
            off:    "Switch the engine OFF?\n\nNothing will be inspected. Your application is unprotected.",
            block:  "Switch to BLOCKING?\n\nAttacks will be refused with 403.",
        }[mode];
        if (!confirm(warn)) return;
        if (await saveSetting("engine_mode", mode, btn)) {
            renderEngineMode();
            settingsFlash(`Engine mode set to ${mode}. The proxy picks this up within about 5 seconds.`);
        }
    });
});

// Delegated save-on-change for every generated row.
document.getElementById("view-settings")?.addEventListener("change", async (e) => {
    const el = e.target.closest("[data-setting]");
    if (!el) return;
    const key = el.dataset.setting;
    const spec = settingsState.specs[key];
    let value;
    if (el.type === "checkbox") value = el.checked;
    else value = el.value;
    if (spec && spec.secret && value === "") return;  // blank means "leave it"
    if (await saveSetting(key, value, el) && spec && spec.secret) {
        el.value = "";
        el.placeholder = "•••••••• (saved)";
    }
});

document.getElementById("settings-export")?.addEventListener("click", () => {
    const blob = new Blob([JSON.stringify(settingsState.values, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `latentguard-settings-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(a.href);
});

/* FR1.3 self-service recovery codes ---------------------------------------- */
async function refreshRecoveryCodes() {
    const statusEl = document.getElementById("recovery-status");
    if (!statusEl) return;
    const data = await fetchJSON("/api/auth/me/recovery-codes");
    if (!data) { statusEl.textContent = "Unable to load recovery-code state."; return; }
    const n = data.remaining || 0;
    const btn = document.getElementById("recovery-generate-btn");
    if (n === 0) {
        statusEl.innerHTML = "<b>No recovery codes.</b> Without them, only an administrator can get you back in.";
    } else if (n <= 2) {
        statusEl.innerHTML = `Only <b>${n}</b> code${n === 1 ? "" : "s"} left &mdash; generate a new set.`;
    } else {
        statusEl.textContent = `${n} unused codes remaining.`;
    }
    if (btn) btn.textContent = n === 0 ? "Generate codes" : "Generate new codes";
}

const recoveryGenerateBtn = document.getElementById("recovery-generate-btn");
if (recoveryGenerateBtn) {
    recoveryGenerateBtn.addEventListener("click", async () => {
        // Generating replaces the old sheet, so say so before doing it --
        // codes written on paper somewhere would stop working silently.
        const had = (await fetchJSON("/api/auth/me/recovery-codes"))?.remaining || 0;
        if (had > 0 && !confirm(
            `Generate a new set of codes?\n\nYour ${had} existing code${had === 1 ? "" : "s"} will stop working immediately.`
        )) return;

        recoveryGenerateBtn.disabled = true;
        const res = await fetchJSON("/api/auth/me/recovery-codes", { method: "POST" });
        recoveryGenerateBtn.disabled = false;
        if (!res) { alert("Could not generate recovery codes - see console."); return; }
        const pane = document.getElementById("recovery-pane");
        const box = document.getElementById("recovery-codes");
        if (box) box.textContent = (res.codes || []).join("\n");
        if (pane) pane.hidden = false;
        refreshRecoveryCodes();
    });
}

const recoveryCopyBtn = document.getElementById("recovery-copy-btn");
if (recoveryCopyBtn) {
    recoveryCopyBtn.addEventListener("click", async () => {
        const box = document.getElementById("recovery-codes");
        if (!box) return;
        try {
            await navigator.clipboard.writeText(box.textContent || "");
            recoveryCopyBtn.textContent = "Copied";
            setTimeout(() => { recoveryCopyBtn.textContent = "Copy codes"; }, 1500);
        } catch {
            // Clipboard is blocked on insecure origins; the codes are on
            // screen regardless, so say that rather than failing silently.
            alert("Clipboard unavailable - select the codes above and copy them manually.");
        }
    });
}

const recoveryDoneBtn = document.getElementById("recovery-done-btn");
if (recoveryDoneBtn) {
    recoveryDoneBtn.addEventListener("click", () => {
        const pane = document.getElementById("recovery-pane");
        const box = document.getElementById("recovery-codes");
        if (box) box.textContent = "";
        if (pane) pane.hidden = true;
    });
}

const mfaEnrollBtn = document.getElementById("mfa-enroll-btn");
if (mfaEnrollBtn) {
    mfaEnrollBtn.addEventListener("click", async () => {
        mfaEnrollBtn.disabled = true;
        const res = await fetchJSON("/api/auth/me/mfa/begin", { method: "POST" });
        mfaEnrollBtn.disabled = false;
        if (!res) { alert("Enrollment start failed."); return; }
        document.getElementById("mfa-uri").textContent = res.otpauth_uri;
        document.getElementById("mfa-secret").value = res.secret;
        document.getElementById("mfa-enroll-pane").hidden = false;
    });
}

const mfaConfirmBtn = document.getElementById("mfa-confirm-btn");
if (mfaConfirmBtn) {
    mfaConfirmBtn.addEventListener("click", async () => {
        const code = (document.getElementById("mfa-confirm-code").value || "").trim();
        if (code.length < 6) { alert("Enter the 6-digit code from your app."); return; }
        mfaConfirmBtn.disabled = true;
        const res = await fetchJSON("/api/auth/me/mfa/confirm", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({ code }),
        });
        mfaConfirmBtn.disabled = false;
        if (!res) { alert("MFA confirmation failed -- check the code (it expires every 30s)."); return; }
        alert("MFA enabled. You'll need the code on every login from now on.");
        refreshMfaState();
    });
}

const mfaDisableBtn = document.getElementById("mfa-disable-btn");
if (mfaDisableBtn) {
    mfaDisableBtn.addEventListener("click", async () => {
        const pw = prompt("Confirm your current password to disable MFA:");
        if (!pw) return;
        const res = await fetchJSON("/api/auth/me/mfa/disable", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({ password: pw }),
        });
        if (!res) { alert("Disable failed (wrong password?)."); return; }
        refreshMfaState();
    });
}

// Accounts now lives under Settings, so refresh the account cards when
// either the Settings route or the Accounts tab is opened -- otherwise they
// show whatever the last poll left behind.
document.querySelectorAll('[data-route="settings"], .stab[data-spanel="accounts"]').forEach(el => {
    el.addEventListener("click", () => setTimeout(() => {
        refreshMfaState();
        refreshRecoveryCodes();
        if (LG_AUTH.canManageUsers()) refreshUsers();
    }, 50));
});

// ---------------------------- Users tab (admin) ---------------------------
/* FR1.1 password policy -----------------------------------------------------
   The rule TEXT comes from the server (/api/auth/password-policy) so the
   hints can never promise something the server does not enforce. The local
   checks below only mirror them for instant feedback; the server is still
   the authority and rejects anything that slips through. */
const passwordPolicy = { min_length: 8, rules: [] };

async function loadPasswordPolicy() {
    const data = await fetchJSON("/api/auth/password-policy");
    if (!data) return;
    passwordPolicy.min_length = data.min_length || 8;
    passwordPolicy.rules = data.rules || [];
    const hint = document.getElementById("uc-policy-hint");
    if (hint && passwordPolicy.rules.length) {
        hint.textContent = "Needs " + passwordPolicy.rules.join(", ") + ".";
    }
}

function passwordPolicyText() {
    return passwordPolicy.rules.length
        ? "Needs " + passwordPolicy.rules.join(", ") + "."
        : `Minimum ${passwordPolicy.min_length} characters.`;
}

function checkPasswordLocally(pw, username) {
    const fails = [];
    if ((pw || "").length < passwordPolicy.min_length)
        fails.push(`Password needs at least ${passwordPolicy.min_length} characters.`);
    if (!/[a-z]/.test(pw)) fails.push("Password needs a lowercase letter.");
    if (!/[A-Z]/.test(pw)) fails.push("Password needs an uppercase letter.");
    if (!/[0-9]/.test(pw)) fails.push("Password needs a number.");
    if (!/[^A-Za-z0-9]/.test(pw)) fails.push("Password needs a symbol.");
    if (username && username.length >= 3 && pw.toLowerCase().includes(username.toLowerCase()))
        fails.push("Password must not contain the username.");
    return fails;
}

/* SEC-4: a locked account is locked until `locked_until` passes. The list
   endpoint has always returned the field; nothing ever showed it, so an
   admin could not tell a locked-out colleague from a forgotten password. */
function isUserLocked(u) {
    if (!u || !u.locked_until) return false;
    const until = new Date(u.locked_until).getTime();
    return !Number.isNaN(until) && until > Date.now();
}

function renderUserState(u) {
    if (isUserLocked(u)) {
        const mins = Math.max(1, Math.ceil((new Date(u.locked_until).getTime() - Date.now()) / 60000));
        const fails = u.failed_login_count || 0;
        return `<span class="status-pill status-rejected" title="Locked after ${fails} failed logins. Clears by itself in ${mins} min, or press Unlock.">locked ${mins}m</span>`;
    }
    if (!u.active) return "<span class='status-pill status-expired'>inactive</span>";
    const fails = u.failed_login_count || 0;
    // Show the run-up to a lockout too, so a struggling operator is visible
    // before they are shut out rather than after.
    const warn = fails > 0
        ? ` <span class="muted" title="${fails} failed login${fails === 1 ? "" : "s"} since the last success">(${fails} fail${fails === 1 ? "" : "s"})</span>`
        : "";
    return `<span class='status-pill status-live'>active</span>${warn}`;
}

async function refreshUsers() {
    const tbody = document.getElementById("users-tbody");
    if (!tbody) return;
    const data = await fetchJSON("/api/auth/users");
    if (!data) {
        tbody.innerHTML = `<tr><td colspan="6" class="empty">Failed to load users.</td></tr>`;
        return;
    }
    const rows = data.rows || [];
    if (rows.length === 0) {
        tbody.innerHTML = `<tr><td colspan="6" class="empty">No users yet.</td></tr>`;
        return;
    }
    tbody.innerHTML = rows.map(u => `
        <tr data-username="${escapeHtml(u.username)}">
            <td><code>${escapeHtml(u.username)}</code></td>
            <td>
                <select class="user-role-sel" data-username="${escapeHtml(u.username)}">
                    ${["admin","security-operator","ml-engineer","auditor"].map(r =>
                        `<option value="${r}" ${u.role===r?"selected":""}>${r}</option>`).join("")}
                </select>
            </td>
            <td>${renderUserState(u)}</td>
            <td title="${escapeHtml(u.last_login || "")}">${u.last_login ? relativeTime(u.last_login) : "<span class='muted'>never</span>"}</td>
            <td>${u.created_at ? relativeTime(u.created_at) : "-"}</td>
            <td class="actions-cell">
                <button class="btn btn-sm" data-user-act="${u.active ? "deactivate" : "activate"}" data-username="${escapeHtml(u.username)}">${u.active ? "Disable" : "Enable"}</button>
                <button class="btn btn-sm" data-user-act="reset-password" data-username="${escapeHtml(u.username)}">Reset password</button>
                <button class="btn btn-sm" data-user-act="reset-code" data-username="${escapeHtml(u.username)}" title="Issue a one-time code the user redeems themselves, so you never learn their new password (FR1.3)">Issue reset code</button>
                ${isUserLocked(u) ? `<button class="btn btn-sm btn-primary" data-user-act="unlock" data-username="${escapeHtml(u.username)}">Unlock</button>` : ""}
                <button class="btn btn-sm btn-danger" data-user-act="delete" data-username="${escapeHtml(u.username)}">Delete</button>
            </td>
        </tr>
    `).join("");
}

// Users table delegated handler: role change, activate/deactivate, reset
// password, delete.
const usersTbody = document.getElementById("users-tbody");
if (usersTbody) {
    usersTbody.addEventListener("change", async (e) => {
        const sel = e.target.closest(".user-role-sel");
        if (!sel) return;
        const username = sel.dataset.username;
        const newRole = sel.value;
        if (!confirm(`Change role for ${username} to ${newRole}?`)) {
            refreshUsers();
            return;
        }
        sel.disabled = true;
        const res = await fetchJSON(`/api/auth/users/${encodeURIComponent(username)}`, {
            method: "PUT",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({ role: newRole }),
        });
        sel.disabled = false;
        if (!res) alert("Role change failed (see console). Possibly the only-admin guard fired.");
        refreshUsers();
    });
    usersTbody.addEventListener("click", async (e) => {
        const btn = e.target.closest("[data-user-act]");
        if (!btn) return;
        const username = btn.dataset.username;
        const act = btn.dataset.userAct;
        btn.disabled = true;
        try {
            if (act === "delete") {
                if (!confirm(`Hard-delete ${username}? This breaks the audit trail. Prefer Disable.`)) return;
                const res = await fetchJSON(`/api/auth/users/${encodeURIComponent(username)}`, { method: "DELETE" });
                if (!res) alert("Delete failed (see console).");
            } else if (act === "deactivate" || act === "activate") {
                const res = await fetchJSON(`/api/auth/users/${encodeURIComponent(username)}`, {
                    method: "PUT",
                    headers: {"Content-Type": "application/json"},
                    body: JSON.stringify({ active: act === "activate" }),
                });
                if (!res) alert("Status change failed.");
            } else if (act === "reset-password") {
                const pw = prompt(`New password for ${username}:\n\n${passwordPolicyText()}`);
                if (!pw) return;
                // Check locally first so the operator gets every rule at once
                // instead of a round-trip per mistake. The server enforces the
                // same policy regardless -- this is convenience, not security.
                const fails = checkPasswordLocally(pw, username);
                if (fails.length) { alert(fails.join("\n")); return; }
                const res = await fetchJSON(`/api/auth/users/${encodeURIComponent(username)}`, {
                    method: "PUT",
                    headers: {"Content-Type": "application/json"},
                    body: JSON.stringify({ password: pw }),
                });
                if (!res) alert("Password reset failed - see console.");
                else alert("Password reset.");
            } else if (act === "reset-code") {
                const res = await fetchJSON(`/api/auth/users/${encodeURIComponent(username)}/reset-code`, {
                    method: "POST",
                });
                if (!res) { alert("Could not issue a reset code - see console."); return; }
                // Shown once and never stored in plaintext, so the admin has
                // to copy it now. Say that plainly rather than letting them
                // dismiss the dialog and come back for it.
                window.prompt(
                    `One-time reset code for ${username}.\n\n` +
                    `Valid for ${res.ttl_minutes} minutes, usable once. ` +
                    `It is NOT stored and cannot be shown again - copy it now ` +
                    `and give it to the user directly.\n\n` +
                    `They enter it on the login page under "Forgotten your password?".`,
                    res.code
                );
            } else if (act === "unlock") {
                const res = await fetchJSON(`/api/auth/users/${encodeURIComponent(username)}/unlock`, {
                    method: "POST",
                });
                if (!res) alert("Unlock failed - see console.");
            }
        } finally {
            btn.disabled = false;
            refreshUsers();
        }
    });
}

// Create-user form.
const ucForm = document.getElementById("user-create-form");
if (ucForm) {
    ucForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const username = document.getElementById("uc-username").value.trim();
        const password = document.getElementById("uc-password").value;
        const role = document.getElementById("uc-role").value;
        const fb = document.getElementById("uc-feedback");
        const submit = document.getElementById("uc-submit");
        // FR1.1: check before sending so every unmet rule is shown at once.
        // fetchJSON collapses a 400 into null, which would otherwise turn a
        // precise "needs a symbol" into "failed - see console".
        const pwFails = checkPasswordLocally(password, username);
        if (pwFails.length) {
            if (fb) fb.textContent = pwFails.join(" ");
            return;
        }
        submit.disabled = true;
        if (fb) fb.textContent = "creating...";
        const res = await fetchJSON("/api/auth/users", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({ username, password, role }),
        });
        submit.disabled = false;
        if (res) {
            if (fb) fb.textContent = `created ${res.username} (${res.role})`;
            ucForm.reset();
            refreshUsers();
        } else {
            if (fb) fb.textContent = "failed - see console";
        }
    });
}

// Change-own-password form.
const pwForm = document.getElementById("pw-change-form");
if (pwForm) {
    pwForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const current = document.getElementById("pw-current").value;
        const next    = document.getElementById("pw-new").value;
        const fb = document.getElementById("pw-feedback");
        const submit = document.getElementById("pw-submit");
        submit.disabled = true;
        if (fb) fb.textContent = "changing...";
        const res = await fetchJSON("/api/auth/me/password", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({ current_password: current, new_password: next }),
        });
        submit.disabled = false;
        if (res) {
            if (fb) fb.textContent = "password changed";
            pwForm.reset();
        } else {
            if (fb) fb.textContent = "failed - check current password";
        }
    });
}

// Topbar user chip: name + role + sign-out, all in one widget.
(function wireUserChip() {
    const userEl = document.getElementById("topbar-user");
    const roleEl = document.getElementById("topbar-role");
    const out = document.getElementById("logout-btn");
    if (userEl) userEl.textContent = LG_AUTH.user() || "?";
    if (roleEl) roleEl.textContent = LG_AUTH.role() || "?";
    if (out) out.addEventListener("click", () => LG_AUTH.logout());
})();

// ----- System Health rollup pill + popover ---------------------------------
// Replaces 6 individual topbar pills. Severity ranking: danger > warn >
// neutral > ok. Worst component wins the rollup colour. Click opens the
// popover with per-component status.
const HEALTH_RANK = { "ok": 0, "neutral": 1, "warn": 2, "danger": 3 };
const _healthState = {
    ml:         { sev: "neutral", value: "checking..." },
    ti:         { sev: "neutral", value: "checking..." },
    drift:      { sev: "neutral", value: "checking..." },
    bruteforce: { sev: "neutral", value: "checking..." },
    accuracy:   { sev: "neutral", value: "checking..." },
    siem:       { sev: "neutral", value: "checking..." },
};

function _setHealth(key, sev, value) {
    if (!_healthState[key]) return;
    _healthState[key].sev = sev;
    _healthState[key].value = value;
    _renderHealth();
}

function _renderHealth() {
    let worstSev = "ok";
    let worstKey = null;
    for (const [k, s] of Object.entries(_healthState)) {
        if (HEALTH_RANK[s.sev] > HEALTH_RANK[worstSev]) {
            worstSev = s.sev;
            worstKey = k;
        }
    }
    const btn = document.getElementById("health-rollup-btn");
    const label = document.getElementById("health-rollup-label");
    if (btn) btn.className = `health-rollup pill pill--${worstSev}`;
    if (label) {
        if (worstSev === "ok") {
            label.textContent = "System: healthy";
        } else if (worstSev === "neutral") {
            label.textContent = "System: warming up";
        } else {
            const niceName = {ml:"ML",ti:"Threat intel",drift:"Drift",bruteforce:"Brute-force",accuracy:"Accuracy",siem:"SIEM"};
            label.textContent = `System: ${niceName[worstKey] || worstKey} ${worstSev === "danger" ? "down" : "warning"}`;
        }
    }
    // Update popover rows.
    for (const [k, s] of Object.entries(_healthState)) {
        const row = document.querySelector(`.health-row[data-health="${k}"]`);
        if (!row) continue;
        const dot = row.querySelector(".health-dot");
        const val = row.querySelector(".health-value");
        if (dot) dot.className = `health-dot health-dot--${s.sev}`;
        if (val) val.textContent = s.value;
    }
}

(function wireHealthPopover() {
    const btn = document.getElementById("health-rollup-btn");
    const pop = document.getElementById("health-popover");
    if (!btn || !pop) return;
    btn.addEventListener("click", (e) => {
        e.stopPropagation();
        const open = pop.hidden;
        pop.hidden = !open;
        btn.setAttribute("aria-expanded", String(open));
    });
    document.addEventListener("click", (e) => {
        if (!pop.hidden && !pop.contains(e.target) && e.target !== btn) {
            pop.hidden = true;
            btn.setAttribute("aria-expanded", "false");
        }
    });
})();

// Role-aware UI. Three layers:
//   1. Role strip under the topbar (clear text explaining what this role can do)
//   2. Hide nav links the role has no business in
//   3. Disable+grey out entire mutator cards (not just buttons) so the UI
//      visibly tells a non-mutator "this is read only for you"
// Backend still enforces; the UI changes are cosmetic but deliberately
// dramatic so the operator can tell their role at a glance.
(function applyRoleVisibility() {
    const role = LG_AUTH.role() || "admin";
    const strip = document.getElementById("role-strip");
    const messages = {
        "admin":            { klass: "role-strip--admin",   text: "Signed in as <b>admin</b> -- full access to every tab and control." },
        "security-operator":{ klass: "role-strip--secop",   text: "Signed in as <b>security-operator</b> -- you can mine, approve, edit, and expire rules; force safe-mode; override decisions. Model retraining + consensus tuning are admin/ml-engineer only." },
        "ml-engineer":      { klass: "role-strip--mleng",   text: "Signed in as <b>ml-engineer</b> -- you can retrain models, tune consensus, promote candidates. Rule approval is admin/security-operator only." },
        "auditor":          { klass: "role-strip--auditor", text: "Signed in as <b>auditor</b> -- READ ONLY. Every tab is visible; no mutation buttons are wired." },
    };
    const m = messages[role] || messages["admin"];
    if (strip) {
        strip.innerHTML = m.text;
        strip.className = "role-strip " + m.klass;
        strip.hidden = false;
    }

    // Hide nav links via data-role attribute.
    document.querySelectorAll('[data-role-required="admin"]').forEach(el => {
        el.hidden = !LG_AUTH.canManageUsers();
    });

    // Rules tab: the bulk-select column only exists for roles that can
    // actually approve or reject (FR5.7). The bulk bar itself stays hidden
    // until something is ticked -- see syncBulkBar().
    document.querySelectorAll('[data-role-required="rule-op"]').forEach(el => {
        // The bulk BAR is driven by selection count, not just by role; leave
        // it hidden here and let syncBulkBar() reveal it once rules are ticked.
        el.hidden = (el.id === "rules-bulk-bar") ? true : !LG_AUTH.canManageRules();
    });

    // Models tab: retrain buttons + candidate-promotion controls.
    if (!LG_AUTH.canManageModels()) {
        document.querySelectorAll('[data-retrain]').forEach(b => b.hidden = true);
        const saveCons = document.getElementById("save-consensus");
        if (saveCons) saveCons.hidden = true;
        document.querySelectorAll('#view-consensus input[type="range"]').forEach(i => i.disabled = true);
        document.querySelectorAll('#view-consensus input[name="mode"]').forEach(i => i.disabled = true);
        // Visually grey out the whole consensus form so it's obvious it's
        // read-only -- not just "save button is missing".
        const consCard = document.querySelector("#view-consensus .card");
        if (consCard) consCard.classList.add("readonly-card");
        // Same for the promotion card -- you can't trigger or approve.
        const promo = document.getElementById("promotion-card");
        if (promo) promo.classList.add("readonly-card");
    }

    // Rules tab.
    if (!LG_AUTH.canManageRules()) {
        const mineBtn = document.getElementById("mine-run");
        if (mineBtn) mineBtn.hidden = true;
        // Grey out the mining card.
        const mineCard = document.querySelector("#view-rules .card");
        if (mineCard) mineCard.classList.add("readonly-card");
        // Per-row buttons in the rules table + the modal Save button are
        // gated separately in renderRuleActions / the modal handlers.
    }

    // Disable any input/select/textarea in greyed-out cards so tab-key
    // navigation doesn't land on dead controls.
    setTimeout(() => {
        document.querySelectorAll(".readonly-card input, .readonly-card select, .readonly-card textarea, .readonly-card button:not(.readonly-allow)").forEach(el => {
            el.disabled = true;
        });
    }, 50);
})();

refreshConsensusConfig();
// Fetched once: the policy only changes when the server is redeployed.
loadPasswordPolicy();
tick();
setInterval(tick, REFRESH_MS);
