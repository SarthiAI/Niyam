/*
  Niyam console - a small, dependency-free single-page app.

  It is the face of the control plane. It talks ONLY to the existing P02 admin
  API (nodes, policy, keys, audit, activity), authenticating with the admin
  token, and adds no authority of its own. Every screen is rendered from live
  control-plane data. No external network calls, no build step, no framework.

  The one idea this UI exists to make legible: trust is proven, not claimed.
  A node can say its record is fine (self-reported); only the control plane's
  own independent re-check proves it (center-verified). Center-verified is the
  authoritative signal, and a node the centre could not verify is treated as the
  highest-severity state in the product.
*/
(function () {
  "use strict";

  // ── constants ─────────────────────────────────────────────────────────────
  var TOKEN_KEY = "niyam_admin_token";
  var STALE_MS = 5 * 60 * 1000;   // a node not heard from in 5 min reads as "quiet"
  var PAGE = 12;

  // ── state ─────────────────────────────────────────────────────────────────
  var state = {
    token: sessionStorage.getItem(TOKEN_KEY) || "",
    signedIn: false,
    connecting: false,
    reachable: null,          // null unknown, true, false
    signinError: "",
    tokenInput: "",
    route: "overview",
    loading: false,
    loadError: "",
    // cached data
    nodes: [],
    policy: { version: "", toml: "" },
    policySource: { source: "", version: "", compiled_toml: "", marg_toml: "", marg_version: "", rego: "", review_doc: "", regulation: [], warnings: [], rule_count: 0 },
    policyDiagnostics: null,   // diagnostics from the last validate
    keys: [],
    activity: [],
    audit: { total_entries: 0, jsonl: "", nodes: [] },
    records: [],              // parsed + flattened audit records
    agents: [],
    tokens: [],
    evidence: [],             // signed eval evidence runs (Pariksha, P06)
    frameworks: [],           // built-in compliance frameworks (Pramana, P07)
    complianceHistory: [],    // past generated bundle summaries
    complianceFramework: "iso-42001",
    // server-side paging (P13): initial bounded fetch per list; "Load more" grows it.
    pageLimit: { nodes: 50, audit: 25, evidence: 25, compliance: 25 },
    pageTotal: { nodes: 0, audit: 0, evidence: 0, compliance: 0 },
    complianceReport: null,   // the last generated full signed bundle
    generatingBundle: false,
    complianceError: "",
    // view-local
    selNodeId: null,
    selRecId: null,
    selEvidenceId: null,
    selControlId: null,
    nodeSearch: "", nodeVerify: "all", nodeStatus: "all", nodePage: 1,
    auditSearch: "", auditVerdict: "all", auditNode: "all", auditPage: 1,
    // overlays
    enrollOpen: false,
    mintOpen: false,
    mintForm: { principal: "", kind: "service", team: "", daily: "", rpm: "" },
    mintError: "",
    reveal: null,             // {token, prefix, principal}
    revealCopied: false,
    revealConfirmed: false,
    // policy edit
    editing: false,
    draft: "",
    policyError: "",
    policySuccess: "",
    // agents + tokens
    agentOpen: false,
    agentForm: { name: "", method: "key", domain: "" },
    agentError: "",
    tokenOpen: false,
    tokenForm: { subject: "", scopes: "", ttlHours: "1" },
    tokenError: "",
    secret: null,             // generic one-time secret reveal
    secretCopied: false,
    secretConfirmed: false,
    toast: null
  };

  // ── tiny helpers ──────────────────────────────────────────────────────────
  function esc(s) {
    if (s === null || s === undefined) return "";
    return String(s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
  function icon(id, cls) {
    return '<svg class="icon ' + (cls || "") + '" viewBox="0 0 24 24" aria-hidden="true"><use href="#' + id + '"/></svg>';
  }
  function fmt(n) { return Number(n || 0).toLocaleString("en-US"); }
  function money(n) { return "$" + Number(n || 0).toLocaleString("en-US"); }
  function shortId(id) { return id ? String(id).slice(0, 8) : ""; }
  function shortHash(h) { return h && h.length > 16 ? h.slice(0, 16) + "…" : (h || ""); }
  function clip(s, n) { s = String(s || ""); return s.length > n ? s.slice(0, n) + "…" : s; }

  function ageMs(iso) {
    if (!iso) return Infinity;
    var t = Date.parse(iso);
    return isNaN(t) ? Infinity : (Date.now() - t);
  }
  function rel(iso) {
    if (!iso) return "never";
    var ms = ageMs(iso);
    if (!isFinite(ms)) return "-";
    var s = Math.round(ms / 1000);
    if (s < 45) return "just now";
    var m = Math.round(s / 60);
    if (m < 60) return m + "m ago";
    var h = Math.floor(m / 60);
    if (h < 24) return h + "h " + (m % 60 ? (m % 60) + "m " : "") + "ago";
    var d = Math.floor(h / 24);
    return d + "d " + (h % 24 ? (h % 24) + "h " : "") + "ago";
  }
  function dateTime(iso) {
    if (!iso) return "-";
    var d = new Date(iso);
    if (isNaN(d.getTime())) return esc(iso);
    var MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    var hh = ("0" + d.getHours()).slice(-2), mm = ("0" + d.getMinutes()).slice(-2);
    return MON[d.getMonth()] + " " + d.getDate() + ", " + d.getFullYear() + " " + hh + ":" + mm;
  }

  function toast(msg, kind) {
    state.toast = { msg: msg, kind: kind || "ok" };
    renderOverlays();
    clearTimeout(toast._t);
    toast._t = setTimeout(function () { state.toast = null; renderOverlays(); }, 2600);
  }
  function copy(text, label) {
    function done() { toast(label || "Copied"); }
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(done, function () { fallbackCopy(text); done(); });
      } else { fallbackCopy(text); done(); }
    } catch (e) { fallbackCopy(text); done(); }
  }
  function fallbackCopy(text) {
    try {
      var ta = document.createElement("textarea");
      ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0";
      document.body.appendChild(ta); ta.select(); document.execCommand("copy");
      document.body.removeChild(ta);
    } catch (e) { /* ignore */ }
  }
  function download(name, text, mime) {
    var blob = new Blob([text], { type: mime || "text/plain" });
    var url = URL.createObjectURL(blob);
    var a = document.createElement("a");
    a.href = url; a.download = name;
    document.body.appendChild(a); a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }
  function todayStamp() {
    var d = new Date();
    return d.getFullYear() + "-" + ("0" + (d.getMonth() + 1)).slice(-2) + "-" + ("0" + d.getDate()).slice(-2);
  }

  // ── API layer ─────────────────────────────────────────────────────────────
  function api(method, path, body) {
    var opts = { method: method, headers: {} };
    if (state.token) opts.headers["Authorization"] = "Bearer " + state.token;
    if (body !== undefined) { opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(body); }
    return fetch(path, opts).then(function (res) {
      return res.text().then(function (text) {
        var data = null;
        if (text) { try { data = JSON.parse(text); } catch (e) { data = text; } }
        if (!res.ok) {
          var err = new Error(typeof data === "string" && data ? data : ("Request failed (" + res.status + ")"));
          err.status = res.status;
          throw err;
        }
        return data;
      });
    });
  }
  function checkReachable() {
    return fetch("/niyam/health").then(function (r) { return r.ok; }).catch(function () { return false; });
  }

  // ── data load ─────────────────────────────────────────────────────────────
  function loadAll() {
    state.loading = true; state.loadError = "";
    renderRoot();
    var pl = state.pageLimit;
    return Promise.all([
      api("GET", "/v1/admin/nodes?limit=" + pl.nodes),
      api("GET", "/v1/admin/policy/source"),
      api("GET", "/v1/admin/keys"),
      api("GET", "/v1/admin/activity"),
      api("GET", "/v1/admin/audit?limit=" + pl.audit),
      api("GET", "/v1/admin/agents"),
      api("GET", "/v1/admin/tokens"),
      api("GET", "/v1/admin/evidence?limit=" + pl.evidence),
      api("GET", "/v1/admin/compliance/frameworks"),
      api("GET", "/v1/admin/compliance/history?limit=" + pl.compliance)
    ]).then(function (r) {
      state.nodes = (r[0] && r[0].nodes) || [];
      state.pageTotal.nodes = (r[0] && r[0].total) || state.nodes.length;
      state.policySource = r[1] || { source: "", version: "", compiled_toml: "", marg_toml: "", marg_version: "", rego: "", review_doc: "", regulation: [], warnings: [], rule_count: 0 };
      state.policy = { version: state.policySource.version, toml: state.policySource.compiled_toml };
      state.keys = (r[2] && r[2].keys) || [];
      state.activity = (r[3] && r[3].actions) || [];
      state.audit = r[4] || { total_entries: 0, jsonl: "", nodes: [] };
      state.pageTotal.audit = (r[4] && r[4].total_nodes) || (state.audit.nodes || []).length;
      state.records = buildRecords(state.audit);
      state.agents = (r[5] && r[5].agents) || [];
      state.tokens = (r[6] && r[6].tokens) || [];
      state.evidence = (r[7] && r[7].runs) || [];
      state.pageTotal.evidence = (r[7] && r[7].total) || state.evidence.length;
      state.frameworks = (r[8] && r[8].frameworks) || [];
      state.complianceHistory = (r[9] && r[9].reports) || [];
      state.pageTotal.compliance = (r[9] && r[9].total) || state.complianceHistory.length;
      if (state.frameworks.length && !state.frameworks.some(function (f) { return f.id === state.complianceFramework; })) {
        state.complianceFramework = state.frameworks[0].id;
      }
      state.loading = false;
      renderRoot();
    }).catch(function (e) {
      state.loading = false; state.loadError = e.message || "Could not load data.";
      renderRoot();
    });
  }
  function refresh() { if (state.signedIn) loadAll(); }

  function buildRecords(audit) {
    var out = [];
    (audit.nodes || []).forEach(function (n) {
      if (!n.jsonl) return;
      n.jsonl.split("\n").forEach(function (line) {
        line = line.trim();
        if (!line) return;
        var entry; try { entry = JSON.parse(line); } catch (e) { return; }
        var sp = entry.signed_payload || {};
        var payload = {};
        try { payload = JSON.parse(new TextDecoder().decode(Uint8Array.from(sp.data || []))); } catch (e) { payload = {}; }
        out.push({
          id: payload.id || entry.entry_hash || (n.node_id + "-" + entry.index),
          index: entry.index,
          principal: payload.principal_id || "-",
          action: payload.action_name || "-",
          resource: payload.resource || null,
          verdict: payload.verdict || "-",
          reason: payload.verdict_detail || "",
          decidedBy: payload.decided_by || null,
          ts: payload.timestamp || null,
          entryHash: entry.entry_hash || "",
          prevHash: entry.previous_hash || "",
          nodeId: n.node_id,
          nodeName: n.name,
          centerVerified: !!n.center_verified,
          raw: line
        });
      });
    });
    out.sort(function (a, b) { return (Date.parse(b.ts) || 0) - (Date.parse(a.ts) || 0); });
    return out;
  }

  // ── derived estate model ──────────────────────────────────────────────────
  function nodeView(n) {
    var reported = !!n.last_seen && n.audit_entries > 0;
    var verification;                       // verified | failed | pending
    if (reported && !n.center_verified) verification = "failed";
    else if (!n.last_seen) verification = "pending";
    else verification = n.center_verified ? "verified" : "pending";
    var stale = reported && ageMs(n.last_seen) > STALE_MS;
    return {
      raw: n, id: n.id, name: n.name,
      enrolledAt: n.enrolled_at, lastSeen: n.last_seen,
      entries: n.audit_entries || 0,
      selfReported: !!n.audit_verified,
      centerVerified: !!n.center_verified,
      verification: verification,
      stale: stale
    };
  }
  function estate() {
    var nv = state.nodes.map(nodeView);
    var verified = 0, failed = 0, pending = 0, silent = 0, attention = 0;
    nv.forEach(function (n) {
      if (n.verification === "failed") failed++;
      else if (n.verification === "pending") pending++;
      else verified++;
      if (n.stale) silent++;
      // A node needs attention if it is unverified, not yet reporting, or has gone
      // quiet. Counted once per node, so a failed-and-stale node is not counted twice.
      if (n.verification !== "verified" || n.stale) attention++;
    });
    return { list: nv, total: nv.length, verified: verified, failed: failed, pending: pending, silent: silent, attention: attention };
  }
  function trustChip(e) {
    if (e.total === 0) return { cls: "", style: chipStyle("#F1F2F5", "#E7E9ED", "#767C88"), dot: "dot-muted", label: "No nodes enrolled yet" };
    if (e.failed > 0) return { style: chipStyle("#FDECEB", "#F5C6C1", "#C0271E"), dot: "dot-bad", label: e.failed + (e.failed === 1 ? " node not verified" : " nodes not verified") };
    if (e.silent > 0 || e.pending > 0) return { style: chipStyle("#FBF3DC", "#F0DCA0", "#976A00"), dot: "dot-warn", label: "Attention: " + (e.silent + e.pending) + " node" + ((e.silent + e.pending) === 1 ? "" : "s") };
    return { style: chipStyle("#E9F7F0", "#BEE6D3", "#0A7D57"), dot: "dot-good", label: "All nodes verified by Niyam" };
  }
  function chipStyle(bg, bd, fg) { return "background:" + bg + ";border-color:" + bd + ";color:" + fg; }

  // ── verdict presentation ──────────────────────────────────────────────────
  function verdictBadge(v) {
    var lv = String(v || "").toLowerCase();
    if (lv === "permit") return '<span class="verdict verdict-permit">' + icon("i-dot") + "Allowed</span>";
    if (lv === "refuse" || lv === "deny" || lv === "denied") return '<span class="verdict verdict-refuse">' + icon("i-dot") + "Blocked</span>";
    var label = v ? String(v).charAt(0).toUpperCase() + String(v).slice(1) : "-";
    return '<span class="verdict verdict-other">' + icon("i-dot") + esc(label) + "</span>";
  }

  // ── nav model ─────────────────────────────────────────────────────────────
  var NAV = [
    { group: "Monitor", items: [
      { key: "overview", label: "Overview", gloss: "Estate health at a glance", ico: "i-grid" },
      { key: "nodes", label: "Nodes", gloss: "The apps enrolled to Niyam", ico: "i-nodes", counter: true }
    ]},
    { group: "Control", items: [
      { key: "policy", label: "Policy", gloss: "The one set of rules, everywhere", ico: "i-policy" },
      { key: "keys", label: "Keys", gloss: "Credentials apps use to reach AI", ico: "i-key" },
      { key: "agents", label: "Agents", gloss: "Agent identities and capability tokens", ico: "i-agent" }
    ]},
    { group: "Proof", items: [
      { key: "audit", label: "Audit", gloss: "The tamper-proof record", ico: "i-audit" },
      { key: "evidence", label: "Evidence", gloss: "Signed model & agent eval results", ico: "i-seal" },
      { key: "compliance", label: "Compliance", gloss: "Auditor-ready regulation bundles", ico: "i-shield-check" },
      { key: "activity", label: "Activity", gloss: "Admin actions in this console", ico: "i-activity" }
    ]}
  ];
  var TITLES = {
    overview: "Overview", nodes: "Nodes", node: "Node", policy: "Policy",
    keys: "Keys", agents: "Agents", audit: "Audit", evidence: "Evidence",
    compliance: "Compliance", activity: "Activity"
  };

  // ══════════════════════════════════════════════════════════════════════════
  //  RENDER
  // ══════════════════════════════════════════════════════════════════════════
  var app = document.getElementById("app");
  function overlaysHost() {
    var o = document.getElementById("overlays");
    if (!o) { o = document.createElement("div"); o.id = "overlays"; document.body.appendChild(o); }
    return o;
  }

  function renderRoot() {
    if (!state.signedIn) { app.innerHTML = renderSignin(); renderOverlays(); return; }
    app.innerHTML = renderShell();
    renderOverlays();
  }

  // ── sign in ───────────────────────────────────────────────────────────────
  function renderSignin() {
    var reach;
    if (state.reachable === true) reach = '<span class="dot dot-good"></span><span class="msg">Niyam is reachable</span>';
    else if (state.reachable === false) reach = '<span class="dot dot-bad"></span><span class="msg">Control plane unreachable</span>';
    else reach = '<span class="dot dot-muted"></span><span class="msg">Checking…</span>';
    return '' +
      '<div class="signin-wrap"><div class="signin-glow-a"></div><div class="signin-glow-b"></div>' +
      '<div class="signin-card-wrap">' +
        '<div class="brand" style="margin-bottom:26px">' +
          '<img class="brand-logo" src="./logo.png" alt="Niyam" width="44" height="44">' +
          '<div><div class="brand-name">Niyam</div><div class="brand-tag">AI Governance</div></div>' +
        '</div>' +
        '<div class="card signin-card">' +
          '<h1>Sign in to the control plane</h1>' +
          '<p class="lead">Niyam governs every AI call, action, and record across your teams from one place. Sign in with your admin token to see and control the estate.</p>' +
          '<div class="reach">' + reach + '<span class="name">this control plane</span></div>' +
          '<label class="fld">Admin token</label>' +
          '<div class="input-wrap">' +
            '<span class="lead-icon">' + icon("i-lock") + '</span>' +
            '<input class="text mono has-icon" type="password" id="tokenInput" placeholder="paste your admin token" value="' + esc(state.tokenInput) + '" data-act="tokenInput" data-enter="connect" autocomplete="off"/>' +
          '</div>' +
          (state.signinError ? '<div class="alert alert-bad" style="margin-top:11px">' + icon("i-alert") + '<span>' + esc(state.signinError) + '</span></div>' : '') +
          '<button class="btn btn-primary btn-block" style="margin-top:18px" data-act="connect"' + (state.connecting ? ' disabled' : '') + '>' +
            (state.connecting ? '<span class="spinner"></span>' : '') +
            '<span>' + (state.connecting ? "Connecting…" : "Connect") + '</span>' +
          '</button>' +
          '<p class="hint" style="margin-top:16px">Self-hosted and admin-gated. There is no public sign up; only your team holds the token to a control plane you run yourself.</p>' +
        '</div>' +
      '</div></div>';
  }

  // ── shell ─────────────────────────────────────────────────────────────────
  function renderShell() {
    var e = estate();
    var chip = trustChip(e);
    var title = TITLES[state.route] || "Overview";
    return '' +
      '<div class="shell">' +
        renderSidebar(e) +
        '<div class="main-col">' +
          '<header class="topbar">' +
            '<div style="display:flex;align-items:center;gap:11px;min-width:0">' +
              '<h2>' + esc(title) + '</h2>' +
              '<button class="trust-chip" style="' + chip.style + '" data-act="nav:overview"><span class="dot ' + chip.dot + '"></span><span>' + esc(chip.label) + '</span></button>' +
            '</div>' +
            '<div style="margin-left:auto;display:flex;align-items:center;gap:14px">' +
              '<button class="iconbtn" title="Refresh" data-act="refresh">' + icon("i-refresh") + '</button>' +
              '<div class="updated">' + icon("i-clock") + '<span>' + (state.loading ? "Refreshing…" : "Live") + '</span></div>' +
            '</div>' +
          '</header>' +
          '<main id="main">' + renderView(e) + '</main>' +
        '</div>' +
      '</div>';
  }

  function renderSidebar(e) {
    var html = '<aside class="sidebar">' +
      '<div class="sidebar-head">' +
        '<img class="sidebar-logo" src="./logo.png" alt="Niyam" width="36" height="36">' +
        '<div><div class="brand-name" style="font-size:16px">Niyam</div><div class="brand-tag" style="font-size:9.5px">AI Governance</div></div>' +
      '</div>' +
      '<nav class="nav">';
    NAV.forEach(function (g) {
      html += '<div class="nav-group">' + g.group + '</div>';
      g.items.forEach(function (it) {
        var active = state.route === it.key || (it.key === "nodes" && state.route === "node");
        var count = "";
        if (it.counter && e.total > 0) {
          var cls = e.failed > 0 ? " bad" : "";
          count = '<span class="nav-count' + cls + '">' + fmt(e.total) + '</span>';
        }
        html += '<button class="nav-item' + (active ? " active" : "") + '" data-act="nav:' + it.key + '">' +
          icon(it.ico, "ico") +
          '<span class="lbl">' + esc(it.label) + '<span class="gloss">' + esc(it.gloss) + '</span></span>' +
          count +
          '</button>';
      });
    });
    html += '</nav>' +
      '<div class="sidebar-foot">' +
        '<div class="conn-pill"><span class="dot dot-good"></span><div style="min-width:0"><div class="t">Connected to the control plane</div><div class="s">admin session</div></div></div>' +
        '<div class="who">' +
          '<div class="who-mark">AD</div>' +
          '<div style="min-width:0;flex:1"><div style="font-size:12px;font-weight:600;line-height:1.25">Administrator</div><div style="font-size:10.5px;color:var(--muted)">admin token</div></div>' +
          '<button class="iconbtn" title="Sign out" data-act="signout">' + icon("i-logout") + '</button>' +
        '</div>' +
      '</div>' +
    '</aside>';
    return html;
  }

  function renderView(e) {
    if (state.loadError) {
      return '<div class="view view-narrow"><div class="empty"><div class="empty-ico">' + icon("i-alert") + '</div>' +
        '<h3>Could not reach the control plane</h3><p>' + esc(state.loadError) + '</p>' +
        '<button class="btn btn-ghost btn-sm" style="margin-top:16px" data-act="refresh">Try again</button></div></div>';
    }
    if (state.loading && state.nodes.length === 0 && !state.policy.version) {
      return '<div class="loading"><span class="sp"></span>Loading the estate…</div>';
    }
    switch (state.route) {
      case "overview": return renderOverview(e);
      case "nodes": return renderNodes(e);
      case "node": return renderNodeDetail(e);
      case "policy": return renderPolicy();
      case "keys": return renderKeys();
      case "agents": return renderAgents();
      case "audit": return renderAudit();
      case "evidence": return renderEvidence();
      case "compliance": return renderCompliance();
      case "activity": return renderActivity();
      default: return renderOverview(e);
    }
  }

  // ── overview ──────────────────────────────────────────────────────────────
  function renderOverview(e) {
    var banner = overviewBanner(e);
    var attention = e.attention;
    var metrics = [
      { label: "Enrolled nodes", val: fmt(e.total), color: "v-ink", icon: "i-nodes", foot: e.total ? (fmt(e.verified) + " verified by Niyam") : "none yet", act: "nav:nodes" },
      { label: "Verified by Niyam", val: fmt(e.verified), suffix: e.total ? "/ " + fmt(e.total) : "", color: e.failed > 0 ? "v-bad" : "v-good", icon: "i-shield-check", foot: e.failed > 0 ? (e.failed + " could not be verified") : "independently re-checked", act: "nav:nodes" },
      { label: "Needs attention", val: fmt(attention), color: e.failed > 0 ? "v-bad" : (attention > 0 ? "v-warn" : "v-good"), icon: "i-alert", foot: attentionFoot(e), act: "nav:nodes" },
      { label: "Central policy", val: state.policy.version ? state.policy.version : "None", color: state.policy.version ? "v-ink" : "v-warn", icon: "i-policy", foot: state.policy.version ? "active everywhere" : "not set yet", act: "nav:policy" },
      { label: "Issued keys", val: fmt(state.keys.length), color: "v-ink", icon: "i-key", foot: "client-auth credentials", act: "nav:keys" },
      { label: "Audit entries", val: fmt(state.audit.total_entries), color: "v-ink", icon: "i-audit", foot: "across " + fmt((state.audit.nodes || []).length) + " node" + ((state.audit.nodes || []).length === 1 ? "" : "s"), act: "nav:audit" }
    ];
    var cards = metrics.map(function (m) {
      return '<button class="metric clickable" data-act="' + m.act + '">' +
        '<div class="top"><span class="label">' + esc(m.label) + '</span>' + icon(m.icon, "ico") + '</div>' +
        '<div class="valrow"><span class="val ' + m.color + '">' + esc(m.val) + '</span>' + (m.suffix ? '<span class="suffix">' + esc(m.suffix) + '</span>' : '') + '</div>' +
        '<div class="foot">' + esc(m.foot) + '</div></button>';
    }).join("");

    return '<div class="view view-wide">' +
      '<div style="margin-bottom:20px"><h1 style="margin:0 0 4px;font-size:24px;font-weight:600;letter-spacing:-.02em">Overview</h1>' +
      '<p style="margin:0;font-size:13.5px;color:var(--text-2)">Your AI estate at a glance: how many nodes are enrolled, whether the centre has independently verified each one, and anything that needs attention right now.</p></div>' +
      banner +
      '<div class="grid grid-3 mt16">' + cards + '</div>' +
      '<div class="grid grid-2-1 mt16">' + overviewRecent() + overviewActivity() + '</div>' +
      '</div>';
  }
  function attentionFoot(e) {
    if (e.failed > 0) return e.failed + " unverified, needs review now";
    var bits = [];
    if (e.silent) bits.push(e.silent + " quiet");
    if (e.pending) bits.push(e.pending + " not yet reporting");
    return bits.length ? bits.join(", ") : "everything healthy";
  }
  function overviewBanner(e) {
    if (e.total === 0) {
      return banner("neutral", "i-info", "Let us get you set up", "",
        "No nodes are enrolled yet. A node is one deployment of Niyam a team runs to govern its AI traffic. Enroll your first node, then set the central policy; once traffic starts, a verified record appears here.",
        [{ label: "How a node enrolls", act: "openEnroll", primary: true }]);
    }
    if (e.failed > 0) {
      return banner("bad", "i-shield-alert", (e.failed === 1 ? "A node's record could not be verified" : e.failed + " nodes' records could not be verified"), "Highest severity",
        "The centre's own independent re-check did not match what these nodes reported. Until this is resolved, do not trust their record: it can mean the record was tampered with, a key was compromised, or the node is broken.",
        [{ label: "Review nodes", act: "nav:nodes", primary: true }, { label: "See the record", act: "nav:audit" }]);
    }
    if (!state.policy.version) {
      return banner("warn", "i-policy", "No central policy is set", "",
        "Nodes are enrolled but there is no central policy yet. A node in strict mode will refuse all AI traffic until a policy exists. Author and publish the first policy so every node picks it up.",
        [{ label: "Set the policy", act: "nav:policy", primary: true }]);
    }
    if (e.silent > 0 || e.pending > 0) {
      var msg = [];
      if (e.silent) msg.push(e.silent + " node" + (e.silent === 1 ? " has" : "s have") + " gone quiet");
      if (e.pending) msg.push(e.pending + " node" + (e.pending === 1 ? " is" : "s are") + " not reporting yet");
      return banner("warn", "i-clock", "Some nodes need a look", "",
        msg.join(", ") + ". Nodes report on an interval; a node that has gone silent may be down or disconnected. Everything else is verified.",
        [{ label: "Review nodes", act: "nav:nodes", primary: true }]);
    }
    return banner("good", "i-shield-check", "Every node's record is verified by Niyam", "Healthy",
      "The centre has independently re-checked the signatures on every enrolled node's record against its registered key. The whole estate is trustworthy right now.",
      [{ label: "Review the record", act: "nav:audit", primary: true }]);
  }
  function banner(kind, ico, title, tag, body, actions) {
    var tagColors = { bad: "background:#DC2B22;color:#fff", warn: "background:#E5A417;color:#fff", good: "background:#0A7D57;color:#fff", neutral: "background:#9AA0AA;color:#fff" };
    var acts = (actions || []).map(function (a) {
      var cls = a.primary ? "btn btn-primary btn-sm" : "btn btn-ghost btn-sm";
      var ar = a.primary ? icon("i-arrow-right") : "";
      return '<button class="' + cls + '" data-act="' + a.act + '"><span>' + esc(a.label) + '</span>' + ar + '</button>';
    }).join("");
    return '<div class="banner banner-' + kind + '"><div class="banner-row">' +
      '<div class="banner-ico">' + icon(ico) + '</div>' +
      '<div style="flex:1;min-width:0">' +
        '<div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap"><h2>' + esc(title) + '</h2>' +
        (tag ? '<span class="tag" style="' + tagColors[kind] + '">' + esc(tag) + '</span>' : '') + '</div>' +
        '<p>' + esc(body) + '</p>' +
        (acts ? '<div class="actions">' + acts + '</div>' : '') +
      '</div></div></div>';
  }
  function overviewRecent() {
    var recs = state.records.slice(0, 6);
    var rows;
    if (recs.length === 0) {
      rows = '<div class="inline-empty"><div class="t" style="font-size:13px;font-weight:500;color:var(--muted)">No decisions recorded yet.</div></div>';
    } else {
      rows = recs.map(function (r) {
        return '<div style="display:flex;align-items:center;gap:12px;padding:10px 0;border-bottom:1px solid var(--line)">' +
          verdictBadge(r.verdict) +
          '<div style="flex:1;min-width:0"><div class="ell" style="font-size:12.5px;color:var(--ink)">' + esc(r.action) + '</div>' +
          '<div class="ell" style="font-size:11.5px;color:var(--muted);margin-top:2px">' + esc(r.principal) + ' <span style="color:var(--faint)">/</span> ' + esc(r.nodeName) + '</div></div>' +
          (r.centerVerified ? '' : icon("i-shield-alert", "") ) +
          '<span style="font-size:11px;color:var(--faint);white-space:nowrap">' + esc(rel(r.ts)) + '</span></div>';
      }).join("");
    }
    return '<div class="panel">' +
      '<div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:6px">' +
      '<div><h3>Recent decisions</h3><p class="sub">The latest governance verdicts across the estate.</p></div>' +
      '<button class="btn" style="font-size:12px;color:var(--accent-ink);background:transparent" data-act="nav:audit">Full record</button></div>' +
      rows + '</div>';
  }
  function overviewActivity() {
    var acts = state.activity.slice().reverse().slice(0, 6);
    var rows;
    if (acts.length === 0) {
      rows = '<div class="inline-empty"><div class="t" style="font-size:13px;font-weight:500;color:var(--muted)">No admin activity yet.</div></div>';
    } else {
      rows = acts.map(function (a) {
        return '<div style="display:flex;align-items:center;gap:11px;padding:10px 0;border-bottom:1px solid var(--line)">' +
          '<span class="dot dot-muted" style="background:var(--accent)"></span>' +
          '<div style="flex:1;min-width:0"><div style="font-size:12.5px;font-weight:600;color:var(--ink-2)">' + esc(actionLabel(a.action)) + '</div>' +
          '<div class="ell" style="font-size:11.5px;color:var(--muted)">' + esc(a.detail) + '</div></div>' +
          '<span style="font-size:11px;color:var(--faint);white-space:nowrap">' + esc(rel(a.at)) + '</span></div>';
      }).join("");
    }
    return '<div class="panel"><div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:6px">' +
      '<div><h3>Recent admin activity</h3><p class="sub">Actions taken in this console.</p></div>' +
      '<button class="btn" style="font-size:12px;color:var(--accent-ink);background:transparent" data-act="nav:activity">All activity</button></div>' +
      rows + '</div>';
  }
  function actionLabel(a) {
    return {
      enroll: "Node enrolled", set_policy: "Policy published", mint_key: "Key minted",
      create_agent: "Agent created", mint_token: "Token minted", revoke_token: "Token revoked",
      submit_evidence: "Evidence submitted", compliance_bundle: "Compliance bundle generated"
    }[a] || a;
  }

  // ── nodes ─────────────────────────────────────────────────────────────────
  function filteredNodes(e) {
    var q = state.nodeSearch.trim().toLowerCase();
    return e.list.filter(function (n) {
      if (q && n.name.toLowerCase().indexOf(q) < 0 && n.id.toLowerCase().indexOf(q) < 0) return false;
      if (state.nodeVerify !== "all" && n.verification !== state.nodeVerify) return false;
      if (state.nodeStatus === "active" && n.stale) return false;
      if (state.nodeStatus === "silent" && !n.stale) return false;
      return true;
    });
  }
  function renderNodes(e) {
    var head = '<div class="page-head"><div><h1>Nodes</h1><p>Every node enrolled to the control plane, and above all whether the centre independently trusts each one’s record. A node cannot override the central policy.</p></div>' +
      '<button class="btn btn-ghost btn-sm" data-act="openEnroll">' + icon("i-plus") + 'How a node enrolls</button></div>';

    if (e.total === 0) {
      return '<div class="view view-wide">' + head + emptyState("i-nodes", "No nodes enrolled yet",
        "A node is one deployment of Niyam a team runs to govern its AI traffic. It enrolls to this control plane, pulls the central policy and keys, enforces them, and pushes its signed audit back.",
        { label: "How a node enrolls", act: "openEnroll" }) + '</div>';
    }

    var dots = e.list.map(function (n) {
      var c = n.verification === "failed" ? "#DC2B22" : (n.stale ? "#E5A417" : (n.verification === "pending" ? "#C4C8D0" : "#12A56F"));
      var t = n.name + " - " + (n.verification === "failed" ? "could not verify" : (n.stale ? "quiet" : (n.verification === "pending" ? "not reporting yet" : "verified by Niyam")));
      return '<button title="' + esc(t) + '" data-act="openNode:' + esc(n.id) + '" style="width:14px;height:14px;border-radius:4px;border:none;cursor:pointer;padding:0;background:' + c + '"></button>';
    }).join("");
    var legend = '<div style="display:flex;gap:18px;flex-wrap:wrap;margin-top:16px;padding-top:14px;border-top:1px solid var(--border-3)">' +
      legendItem("#12A56F", "Verified by Niyam") + legendItem("#E5A417", "Quiet") + legendItem("#C4C8D0", "Not reporting yet") + legendItem("#DC2B22", "Could not verify") + '</div>';
    var overview = '<div class="panel" style="margin-bottom:14px"><div style="display:flex;align-items:center;justify-content:space-between"><h3>Every node, checked by the centre</h3><span style="font-size:11.5px;color:var(--muted)">One square per node</span></div>' +
      '<div style="display:flex;flex-wrap:wrap;gap:5px;margin-top:14px">' + dots + '</div>' + legend + '</div>';

    var filters = '<div class="filters">' +
      '<div class="search"><span class="lead-icon">' + icon("i-search") + '</span><input class="text has-icon" id="nodeSearch" placeholder="Search nodes by name or id" value="' + esc(state.nodeSearch) + '" data-act="nodeSearch"/></div>' +
      selectCtl("nodeVerify", state.nodeVerify, [["all", "All verification"], ["verified", "Verified by Niyam"], ["failed", "Could not verify"], ["pending", "Not reporting yet"]]) +
      selectCtl("nodeStatus", state.nodeStatus, [["all", "All activity"], ["active", "Active"], ["silent", "Quiet"]]) +
      '</div>';

    var tblHead = '<div class="tbl-head" style="grid-template-columns:2.4fr 1.1fr 1fr 1.2fr 1.3fr 30px">' +
      '<span>Node</span><span>Last active</span><span class="right">Audit entries</span><span>Self-reported</span><span>Verified by Niyam</span><span></span></div>';

    return '<div class="view view-wide">' + head + overview + filters +
      '<div class="tbl">' + tblHead + '<div id="nodes-body">' + renderNodesBody(e) + '</div></div>' +
      pager("nodes", e.list.length, state.pageTotal.nodes, "nodes") + '</div>';
  }
  function renderNodesBody(e) {
    var list = filteredNodes(e);
    if (list.length === 0) {
      return '<div class="inline-empty"><div class="t">No nodes match</div>' +
        '<button class="btn btn-ghost btn-xs" style="margin-top:12px" data-act="clearNodeFilters">Clear filters</button></div>';
    }
    var pages = Math.max(1, Math.ceil(list.length / PAGE));
    if (state.nodePage > pages) state.nodePage = pages;
    var start = (state.nodePage - 1) * PAGE;
    var rows = list.slice(start, start + PAGE).map(function (n) {
      var verifyCell;
      if (n.verification === "failed") verifyCell = '<span class="badge badge-failed">' + icon("i-alert") + 'Not verified</span>';
      else if (n.verification === "pending") verifyCell = '<span class="badge badge-pending">' + icon("i-clock") + 'Not reporting</span>';
      else verifyCell = '<span class="badge badge-verified">' + icon("i-check") + 'Verified</span>';
      var seenColor = n.stale ? "var(--warn-ink)" : "var(--text)";
      var self = n.selfReported
        ? '<span class="badge-self"><span class="d"></span>Reports OK</span>'
        : '<span class="badge-self off"><span class="d"></span>' + (n.lastSeen ? "Reports not OK" : "No report") + '</span>';
      return '<button class="tbl-row" style="grid-template-columns:2.4fr 1.1fr 1fr 1.2fr 1.3fr 30px" data-act="openNode:' + esc(n.id) + '">' +
        '<span style="min-width:0"><span class="mono ell" style="font-size:13px;font-weight:500;display:block">' + esc(n.name) + '</span>' +
          '<span class="mono" style="font-size:11px;color:var(--muted)">' + esc(shortId(n.id)) + '</span></span>' +
        '<span style="font-size:12.5px;color:' + seenColor + '">' + esc(rel(n.lastSeen)) + '</span>' +
        '<span class="right mono" style="font-size:12.5px;color:var(--text)">' + fmt(n.entries) + '</span>' +
        '<span>' + self + '</span>' +
        '<span>' + verifyCell + '</span>' +
        '<span class="chev">' + icon("i-chevron-right") + '</span></button>';
    }).join("");
    var pager = list.length > PAGE ? renderPager(state.nodePage, pages, list.length, "nodes") : "";
    return rows + pager;
  }
  function legendItem(color, label) {
    return '<div style="display:flex;align-items:center;gap:7px;font-size:12px;color:var(--text)"><span style="width:11px;height:11px;border-radius:3px;background:' + color + '"></span>' + esc(label) + '</div>';
  }

  function renderNodeDetail(e) {
    var n = null;
    for (var i = 0; i < e.list.length; i++) { if (e.list[i].id === state.selNodeId) { n = e.list[i]; break; } }
    var back = '<button class="btn btn-xs" style="background:transparent;border:none;color:var(--text-2);padding:0;margin-bottom:16px" data-act="nav:nodes">' + icon("i-chevron-left") + 'All nodes</button>';
    if (!n) return '<div class="view view-mid">' + back + '<div class="empty"><h3>Node not found</h3><p>It may have been removed. Return to the nodes list.</p></div></div>';

    var badge, banner = "";
    if (n.verification === "failed") {
      badge = '<span class="seal seal-bad">' + icon("i-shield-alert") + 'Could not verify</span>';
      banner = '<div class="banner banner-bad" style="margin-bottom:18px"><div class="banner-row">' +
        '<div class="banner-ico" style="width:42px;height:42px;border-radius:11px">' + icon("i-shield-alert") + '</div>' +
        '<div style="flex:1"><h2 style="font-size:15.5px">The centre could not verify this node’s record</h2>' +
        '<p style="max-width:720px">This node reports that its record is fine, but the control plane’s own independent re-check against the node’s registered key did not match. Until this is resolved, do not trust its record. It can mean the record was tampered with, a key was compromised, or the node is broken.</p>' +
        '<div class="actions"><button class="btn btn-danger btn-xs" data-act="nodeAudit:' + esc(n.id) + '">Look at its record' + icon("i-arrow-right") + '</button></div></div></div></div>';
    } else if (n.verification === "pending") {
      badge = '<span class="seal" style="background:var(--warn-soft);border:1px solid var(--warn-border);color:var(--warn-ink)">' + icon("i-clock") + 'Not reporting yet</span>';
    } else {
      badge = '<span class="seal seal-good">' + icon("i-shield-check") + 'Verified by Niyam</span>';
    }

    var cards = [
      ["Enrolled", dateTime(n.enrolledAt)],
      ["Last active", rel(n.lastSeen)],
      ["Audit entries", fmt(n.entries)],
      ["Self-reported", n.selfReported ? "Reports OK" : (n.lastSeen ? "Reports not OK" : "No report")]
    ].map(function (c) {
      return '<div class="panel" style="padding:15px"><div class="label" style="font-size:11px;font-weight:600;letter-spacing:.05em;color:var(--muted);text-transform:uppercase">' + esc(c[0]) + '</div><div style="font-size:14.5px;font-weight:600;margin-top:8px">' + esc(c[1]) + '</div></div>';
    }).join("");

    var nodeRecs = state.records.filter(function (r) { return r.nodeId === n.id; }).slice(0, 10);
    var decisions;
    if (nodeRecs.length === 0) {
      decisions = '<div class="inline-empty"><div class="t" style="font-size:13px;font-weight:500;color:var(--muted)">No decisions from this node yet.</div></div>';
    } else {
      decisions = nodeRecs.map(function (r) {
        return '<div style="display:flex;align-items:center;gap:12px;padding:9px 0;border-bottom:1px solid var(--line)">' +
          verdictBadge(r.verdict) +
          '<div style="flex:1;min-width:0"><div class="ell" style="font-size:12.5px;color:var(--ink)">' + esc(r.action) + '</div>' +
          '<div class="ell" style="font-size:11.5px;color:var(--muted);margin-top:2px">' + esc(r.principal) + ' <span style="color:var(--faint)">/</span> ' + esc(r.reason) + '</div></div>' +
          '<span style="font-size:11px;color:var(--faint);white-space:nowrap">' + esc(rel(r.ts)) + '</span></div>';
      }).join("");
    }

    var verifyPanel = '<div class="panel"><h3 style="margin-bottom:12px">Verification</h3>' +
      '<div class="kv"><span class="k">Node self-reports</span><span class="v">' + (n.selfReported ? "record intact" : "record not intact") + '</span></div>' +
      '<div class="kv"><span class="k">Centre independently verified</span><span class="v" style="font-weight:600;color:' + (n.verification === "failed" ? "var(--bad-ink)" : (n.verification === "pending" ? "var(--warn-ink)" : "var(--good-deep)")) + '">' +
        (n.verification === "failed" ? "no - did not match" : (n.verification === "pending" ? "nothing to verify yet" : "yes - signatures check out")) + '</span></div>' +
      '<p style="margin:14px 0 0;font-size:12px;line-height:1.6;color:var(--text-2)">The centre re-checks the signatures on the node’s pushed chain against the public key it pinned at enrollment. That independent result, not the node’s own claim, is the authoritative trust signal.</p></div>';

    return '<div class="view view-mid">' + back +
      '<div style="display:flex;align-items:flex-start;justify-content:space-between;gap:20px;flex-wrap:wrap;margin-bottom:20px">' +
        '<div><h1 class="mono" style="margin:0;font-size:22px;font-weight:600;letter-spacing:-.01em">' + esc(n.name) + '</h1>' +
        '<div style="display:flex;align-items:center;gap:10px;margin-top:8px;flex-wrap:wrap">' +
          '<button class="btn mono" style="font-size:12px;color:var(--text-2);background:#F4F6F8;border:1px solid #EAECEF;border-radius:7px;padding:4px 9px" data-act="copyId:' + esc(n.id) + '">' + esc(n.id) + icon("i-copy") + '</button>' +
        '</div></div>' + badge + '</div>' +
      banner +
      '<div class="grid" style="grid-template-columns:repeat(4,1fr);margin-bottom:16px">' + cards + '</div>' +
      '<div class="grid" style="grid-template-columns:1fr 1.4fr;align-items:start">' + verifyPanel +
        '<div class="panel"><div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:12px"><h3>Recent decisions</h3>' +
        '<button class="btn" style="font-size:12px;color:var(--accent-ink);background:transparent" data-act="nodeAudit:' + esc(n.id) + '">Full record</button></div>' + decisions + '</div>' +
      '</div></div>';
  }

  // ── server-side paging (P13) ──────────────────────────────────────────────
  // A "Load more" footer shown when the centre holds more than the loaded page.
  // `shown` is what is loaded now; `total` is the untruncated count from the server.
  function pager(key, shown, total, noun) {
    if (!total || shown >= total) return "";
    return '<div class="panel" style="margin-top:14px;display:flex;align-items:center;justify-content:center;gap:12px">' +
      '<span style="font-size:12.5px;color:var(--muted)">Showing ' + fmt(shown) + ' of ' + fmt(total) + ' ' + esc(noun) + '</span>' +
      '<button class="btn btn-ghost btn-sm" data-act="loadMore:' + esc(key) + '">Load more</button></div>';
  }

  // ── policy ────────────────────────────────────────────────────────────────
  var POLICY_STARTER = '[meta]\nname = "baseline"\n\n[groups]\nchat = ["marg.chat.*"]\n\n[[rule]]\nname = "allow_chat"\neffect = "permit"\nactions = ["@chat"]\nregulation = ["EU-AI-Act:Art.14"]\n';
  function renderPolicy() {
    var ps = state.policySource;
    var head = '<div class="page-head"><div><h1>Policy</h1><p>The one policy source, authored here and compiled centrally into what every node enforces. A node never loads a hand-edited file; it pulls the compiled artifact and cannot weaken it.</p></div>' +
      (!state.editing && ps.source.trim() ? '<button class="btn btn-primary btn-sm" data-act="startEdit">Edit policy</button>' : '') + '</div>';

    if (state.editing) return '<div class="view view-narrow">' + head + renderPolicyEditor() + '</div>';

    if (!ps.source.trim() && !ps.compiled_toml.trim()) {
      return '<div class="view view-narrow">' + head +
        '<div class="empty warn"><div class="empty-ico">' + icon("i-policy") + '</div>' +
        '<h3>No policy is set yet</h3>' +
        '<p>Until a policy is set, nodes in strict mode will refuse all AI traffic. Write your first policy source here; Lipi typechecks and compiles it, then every node picks up the compiled result.</p>' +
        '<button class="btn btn-primary btn-sm" style="margin-top:18px" data-act="startEdit">Write the first policy</button></div></div>';
    }

    var success = state.policySuccess ? '<div class="alert alert-good" style="margin-bottom:16px;padding:14px 16px">' + icon("i-check") + '<div><div style="font-weight:600">Published</div><div style="margin-top:2px">' + esc(state.policySuccess) + '</div></div></div>' : '';

    var warnings = (ps.warnings && ps.warnings.length)
      ? '<div class="alert alert-warn" style="margin-bottom:16px;padding:13px 16px;display:block">' +
        '<div style="display:flex;gap:8px;align-items:center;font-weight:600;margin-bottom:6px">' + icon("i-info") + 'Compiled with ' + ps.warnings.length + ' warning' + (ps.warnings.length === 1 ? '' : 's') + '</div>' +
        ps.warnings.map(function (w) { return '<div style="font-size:12.5px;margin-top:3px"><span class="mono" style="color:var(--warn-ink)">' + esc(w.code) + '</span> ' + (w.rule ? '<span class="mono">' + esc(w.rule) + '</span> - ' : '') + esc(w.message) + '</div>'; }).join("") +
        '</div>' : '';

    var meta = '<div class="panel" style="margin-bottom:16px"><div class="policy-meta">' +
      '<div style="display:flex;align-items:center;gap:12px"><div class="policy-version">' + esc((ps.version || "-").slice(0, 6)) + '</div>' +
      '<div><div style="font-size:14.5px;font-weight:600">Current policy</div><div style="font-size:12px;color:var(--muted);margin-top:2px">version <span class="mono">' + esc(ps.version || "none") + '</span> <span style="color:var(--faint)">/</span> ' + fmt(ps.rule_count) + ' compiled rule' + (ps.rule_count === 1 ? '' : 's') + '</div></div></div>' +
      '<div class="on-badge" style="margin-left:auto"><span class="dot dot-good"></span>Active, everywhere</div>' +
    '</div></div>';

    var rawNote = (!ps.source.trim() && ps.compiled_toml.trim())
      ? '<div class="alert alert-warn" style="margin-bottom:16px;padding:13px 16px">' + icon("i-info") + '<div>This policy was set as raw Kavach TOML. Edit here to adopt the Lipi source and get typechecking, regulation refs, and diffs.</div></div>'
      : '';

    var sourcePanel = ps.source.trim() ? '<div class="panel flush" style="margin-bottom:16px">' +
      '<div style="padding:12px 18px;border-bottom:1px solid var(--border-2);display:flex;align-items:center;gap:9px;background:var(--surface-2)">' + icon("i-policy") + '<span style="font-size:12px;font-weight:600;color:var(--text)">Policy source (Lipi) - the one thing you author.</span></div>' +
      '<pre class="code-view">' + esc(ps.source) + '</pre></div>' : '';

    var compiledPanel = '<div class="panel flush" style="margin-bottom:16px">' +
      '<div style="padding:12px 18px;border-bottom:1px solid var(--border-2);display:flex;align-items:center;gap:9px;background:var(--surface-2)">' + icon("i-nodes") + '<span style="font-size:12px;font-weight:600;color:var(--text)">Compiled - what every node enforces (Kavach).</span></div>' +
      '<pre class="code-view">' + esc(ps.compiled_toml || "# empty") + '</pre></div>';

    var reg = (ps.regulation && ps.regulation.length) ? '<div class="panel" style="margin-bottom:16px"><h3 style="margin-bottom:12px">Regulation coverage</h3>' +
      ps.regulation.map(function (r) { return '<div style="display:flex;gap:12px;padding:9px 0;border-bottom:1px solid var(--line)"><span class="mono" style="font-size:12.5px;font-weight:600;color:var(--ink);min-width:160px">' + esc(r.rule) + '</span><span style="font-size:12.5px;color:var(--text)">' + esc((r.refs || []).join(", ")) + '</span></div>'; }).join("") +
      '</div>' : '';

    var margPanel = (ps.marg_toml && ps.marg_toml.trim()) ? '<div class="panel flush" style="margin-bottom:16px">' +
      '<div style="padding:12px 18px;border-bottom:1px solid var(--border-2);display:flex;align-items:center;gap:9px;background:var(--surface-2)">' + icon("i-nodes") + '<span style="font-size:12px;font-weight:600;color:var(--text)">Gateway config (Marg) - owned centrally, distributed to every node' + (ps.marg_version ? ' <span class="mono" style="color:var(--muted);font-weight:500">v' + esc(ps.marg_version.slice(0, 6)) + '</span>' : '') + '.</span></div>' +
      '<pre class="code-view">' + esc(ps.marg_toml) + '</pre></div>' : '';

    var regoPanel = (ps.rego && ps.rego.trim()) ? '<div class="panel flush" style="margin-bottom:16px">' +
      '<div style="padding:12px 18px;border-bottom:1px solid var(--border-2);display:flex;align-items:center;gap:9px;background:var(--surface-2)">' + icon("i-policy") + '<span style="font-size:12px;font-weight:600;color:var(--text)">OPA Rego export - the same rules for an existing OPA estate (Kavach still enforces).</span></div>' +
      '<pre class="code-view">' + esc(ps.rego) + '</pre></div>' : '';

    var reviewPanel = (ps.review_doc && ps.review_doc.trim()) ? '<div class="panel flush" style="margin-bottom:16px">' +
      '<div style="padding:12px 18px;border-bottom:1px solid var(--border-2);display:flex;align-items:center;gap:9px;background:var(--surface-2)">' + icon("i-shield-check") + '<span style="font-size:12px;font-weight:600;color:var(--text)">Review document - human-readable, for auditor and security sign-off.</span></div>' +
      '<pre class="code-view">' + esc(ps.review_doc) + '</pre></div>' : '';

    return '<div class="view view-narrow">' + head + success + warnings + rawNote + meta + sourcePanel + compiledPanel + margPanel + reg + regoPanel + reviewPanel +
      '<div class="panel"><h3 style="margin-bottom:14px">History of changes</h3>' + policyHistory() + '</div>' +
      '</div>';
  }
  function policyHistory() {
    var rows = state.activity.filter(function (a) { return a.action === "set_policy"; }).slice().reverse();
    if (rows.length === 0) return '<div class="inline-empty"><div class="t" style="font-size:13px;font-weight:500;color:var(--muted)">No changes recorded yet.</div></div>';
    return rows.map(function (a) {
      var ver = (a.detail || "").replace(/^version\s*/i, "").split(" ")[0];
      return '<div class="hist-row"><span class="ver" style="width:96px">' + esc(ver.slice(0, 12)) + '</span>' +
        '<div style="flex:1;min-width:0"><div class="ell" style="font-size:13px;color:var(--ink-3)">' + esc(a.detail) + '</div></div>' +
        '<span class="at">' + esc(dateTime(a.at)) + '</span></div>';
    }).join("");
  }
  function renderPolicyEditor() {
    var errBlock = state.policyError ? '<div class="alert alert-bad" style="border-radius:0;border-left:none;border-right:none;padding:13px 16px;white-space:pre-wrap">' + icon("i-alert") + '<div><div style="font-weight:600">Not published</div><div style="margin-top:3px">' + esc(state.policyError) + '</div></div></div>' : '';
    var diag = renderDiagnostics();
    return '<div class="alert alert-warn" style="margin-bottom:14px;padding:13px 16px">' + icon("i-info") +
      '<div>This is the Lipi policy source. <strong>Validate</strong> typechecks it (duplicate names, unknown groups or roles, malformed durations, shadowed or unreachable rules). <strong>Compile &amp; publish</strong> lowers it to the Kavach artifact and distributes it; nothing changes on any node unless it compiles cleanly.</div></div>' +
      '<div class="panel flush">' +
        '<textarea class="policy-edit mono" id="policyDraft" spellcheck="false" placeholder="# Lipi policy source (TOML)" data-act="policyDraft">' + esc(state.draft) + '</textarea>' +
        diag + errBlock +
        '<div class="editor-foot">' +
          '<button class="btn btn-ghost btn-sm" data-act="validatePolicy">' + icon("i-check") + 'Validate</button>' +
          '<button class="btn btn-primary btn-sm" data-act="publishPolicy">' + icon("i-arrow-right") + 'Compile &amp; publish</button>' +
          '<button class="btn btn-ghost btn-sm" data-act="cancelEdit">Cancel</button>' +
          '<span class="hint" style="margin-left:auto">Typechecked before it is accepted.</span>' +
        '</div>' +
      '</div>';
  }
  function renderDiagnostics() {
    var d = state.policyDiagnostics;
    if (!d) return "";
    var items = (d.diagnostics || []).map(function (x) {
      var err = x.severity === "error";
      return '<div style="display:flex;gap:8px;align-items:flex-start;padding:8px 16px;border-top:1px solid ' + (err ? 'var(--bad-border)' : 'var(--warn-border)') + ';background:' + (err ? 'var(--bad-soft)' : 'var(--warn-soft)') + '">' +
        icon(err ? "i-alert" : "i-info") +
        '<div style="font-size:12.5px"><span class="mono" style="font-weight:600;color:' + (err ? 'var(--bad-deep)' : 'var(--warn-ink)') + '">' + esc(x.code) + '</span>' +
        (x.rule ? ' <span class="mono">' + esc(x.rule) + '</span>' : '') + ' - ' + esc(x.message) + '</div></div>';
    }).join("");
    var ok = d.ok
      ? '<div style="display:flex;gap:8px;align-items:center;padding:9px 16px;border-top:1px solid var(--good-border);background:var(--good-soft);font-size:12.5px;font-weight:600;color:var(--good-deep)">' + icon("i-check") + 'Typechecks - compiles to ' + fmt(d.rule_count) + ' rule' + (d.rule_count === 1 ? '' : 's') + (d.diagnostics && d.diagnostics.length ? ' (with warnings)' : '') + '</div>'
      : '';
    return items + ok;
  }

  // ── keys ──────────────────────────────────────────────────────────────────
  function renderKeys() {
    var head = '<div class="page-head"><div><h1>Keys</h1><p>The client-auth keys applications use to send traffic through Niyam. Each key belongs to a principal and can carry a daily spend cap and a rate limit. The secret is shown once, at creation, and never stored.</p></div>' +
      '<button class="btn btn-primary btn-sm" data-act="openMint">' + icon("i-plus") + 'Mint a key</button></div>';

    if (state.keys.length === 0) {
      return '<div class="view view-mid">' + head + emptyState("i-key", "No keys issued yet",
        "Mint the keys your applications use to reach AI through Niyam. Each key is scoped to a principal; its secret token is shown exactly once at creation.",
        { label: "Mint the first key", act: "openMint" }) + '</div>';
    }

    var tblHead = '<div class="tbl-head" style="grid-template-columns:1.6fr 1fr 1fr 1fr 1.1fr 1.2fr">' +
      '<span>Principal</span><span>Team</span><span>Daily cap</span><span>Rate limit</span><span>Prefix</span><span style="text-align:right">Status</span></div>';
    var rows = state.keys.slice().reverse().map(function (k) {
      var status = k.revoked
        ? '<span class="verdict verdict-refuse">' + icon("i-dot") + 'Revoked</span>'
        : '<span class="verdict verdict-permit">' + icon("i-dot") + 'Active</span>' +
          '<button class="btn btn-ghost btn-xs" data-act="revokeKey:' + esc(k.id) + '">Revoke</button>';
      return '<div class="tbl-row static" style="grid-template-columns:1.6fr 1fr 1fr 1fr 1.1fr 1.2fr;align-items:center">' +
        '<span style="min-width:0"><span class="ell" style="display:block;font-size:13px;font-weight:600;color:var(--ink)">' + esc(k.principal_id) + '</span>' +
          '<span style="font-size:11px;color:var(--muted)">' + esc(k.principal_kind || "user") + '</span></span>' +
        '<span style="font-size:12.5px;color:var(--text)">' + esc(k.team || "-") + '</span>' +
        '<span class="mono" style="font-size:12.5px;color:var(--ink-3)">' + (k.daily_usd != null ? money(k.daily_usd) : '<span style="color:var(--muted)">no limit</span>') + '</span>' +
        '<span class="mono" style="font-size:12.5px;color:var(--ink-3)">' + (k.rpm != null ? fmt(k.rpm) + "/min" : '<span style="color:var(--muted)">no limit</span>') + '</span>' +
        '<span class="mono" style="font-size:12px;color:var(--muted)">' + esc(k.token_prefix) + '<span style="color:var(--faint)">…</span></span>' +
        '<span style="display:flex;justify-content:flex-end;align-items:center;gap:8px">' + status + '</span>' +
        '</div>';
    }).join("");
    return '<div class="view view-mid">' + head + '<div class="tbl">' + tblHead + rows + '</div></div>';
  }

  // ── agents + capability tokens ──────────────────────────────────────────────
  function agentName(did) {
    for (var i = 0; i < state.agents.length; i++) { if (state.agents[i].did === did) return state.agents[i].name; }
    return did;
  }
  function tokenStatus(t) {
    if (t.revoked) return { label: "Revoked", cls: "verdict-refuse" };
    if (Date.parse(t.expires_at) < Date.now()) return { label: "Expired", cls: "verdict-other" };
    return { label: "Active", cls: "verdict-permit" };
  }
  function renderAgents() {
    var head = '<div class="page-head"><div><h1>Agents</h1><p>Cryptographic identities for autonomous agents and the post-quantum capability tokens that scope what each agent may do. A token is the ceiling; the central policy still decides every action, and every decision is recorded.</p></div>' +
      '<button class="btn btn-primary btn-sm" data-act="openAgent">' + icon("i-plus") + 'New agent</button></div>';

    // ── identities ──
    var identities;
    if (state.agents.length === 0) {
      identities = emptyState("i-agent", "No agent identities yet",
        "Create an agent identity to give an autonomous agent a cryptographic DID over a hybrid post-quantum keypair. Its secret is shown once at creation.",
        { label: "Create the first agent", act: "openAgent" });
    } else {
      var arows = state.agents.map(function (a) {
        return '<div class="tbl-row static" style="grid-template-columns:1.4fr 2fr 0.9fr 0.8fr 1fr">' +
          '<span class="ell" style="font-size:13px;font-weight:600;color:var(--ink)">' + esc(a.name) + '</span>' +
          '<span class="mono ell" style="font-size:11.5px;color:var(--text-2)">' + esc(a.did) + '</span>' +
          '<span style="font-size:12.5px;color:var(--text)">' + esc(a.method) + '</span>' +
          '<span class="mono" style="font-size:12.5px;color:var(--ink-3)">' + fmt(a.token_count) + '</span>' +
          '<span style="font-size:12px;color:var(--muted)">' + esc(rel(a.created_at)) + '</span></div>';
      }).join("");
      identities = '<div class="panel flush"><div class="tbl-head" style="grid-template-columns:1.4fr 2fr 0.9fr 0.8fr 1fr">' +
        '<span>Name</span><span>DID</span><span>Method</span><span>Tokens</span><span>Created</span></div>' + arows + '</div>';
    }

    // ── capability tokens ──
    var mintBtn = state.agents.length > 0
      ? '<button class="btn btn-primary btn-sm" data-act="openToken">' + icon("i-plus") + 'Mint token</button>'
      : '<span class="hint">Create an agent first</span>';
    var tokensBody;
    if (state.tokens.length === 0) {
      tokensBody = '<div class="inline-empty"><div class="t" style="font-size:13px;font-weight:500;color:var(--muted)">No capability tokens minted yet.</div></div>';
    } else {
      tokensBody = state.tokens.slice().reverse().map(function (t) {
        var st = tokenStatus(t);
        var scopes = t.scopes.map(function (s) { return s.resource ? (s.action + "=" + s.resource) : s.action; }).join(", ");
        var revoke = st.label === "Active"
          ? '<button class="btn btn-ghost btn-xs" data-act="revokeToken:' + esc(t.token_id) + '">Revoke</button>'
          : '';
        return '<div class="tbl-row static" style="grid-template-columns:1.2fr 2fr 1fr 0.8fr 0.8fr;align-items:center">' +
          '<span class="ell" style="font-size:12.5px;color:var(--ink-3)">' + esc(agentName(t.subject_did)) + '</span>' +
          '<span class="mono ell" style="font-size:11.5px;color:var(--text)">' + esc(scopes) + '</span>' +
          '<span style="font-size:12px;color:var(--muted)">' + esc(rel(t.expires_at)) + (Date.parse(t.expires_at) < Date.now() ? " (past)" : "") + '</span>' +
          '<span><span class="verdict ' + st.cls + '">' + icon("i-dot") + esc(st.label) + '</span></span>' +
          '<span style="display:flex;justify-content:flex-end">' + revoke + '</span></div>';
      }).join("");
    }
    var tokensSection = '<div style="margin-top:22px"><div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:12px">' +
      '<div><h3 style="margin:0;font-size:15px;font-weight:600">Capability tokens</h3><p style="margin:3px 0 0;font-size:12.5px;color:var(--text-2)">Scoped, non-forgeable grants. Each is a bearer capability, shown once at mint.</p></div>' + mintBtn + '</div>' +
      '<div class="panel flush"><div class="tbl-head" style="grid-template-columns:1.2fr 2fr 1fr 0.8fr 0.8fr">' +
      '<span>Agent</span><span>Scopes</span><span>Expires</span><span>Status</span><span></span></div>' + tokensBody + '</div></div>';

    return '<div class="view view-mid">' + head + identities + tokensSection + '</div>';
  }

  // ── audit ─────────────────────────────────────────────────────────────────
  function filteredRecords() {
    var q = state.auditSearch.trim().toLowerCase();
    return state.records.filter(function (r) {
      if (state.auditNode !== "all" && r.nodeId !== state.auditNode) return false;
      var v = String(r.verdict).toLowerCase();
      if (state.auditVerdict === "permit" && v !== "permit") return false;
      if (state.auditVerdict === "refuse" && !(v === "refuse" || v === "deny" || v === "denied")) return false;
      if (q && r.principal.toLowerCase().indexOf(q) < 0 && r.action.toLowerCase().indexOf(q) < 0 && (r.resource || "").toLowerCase().indexOf(q) < 0) return false;
      return true;
    });
  }
  function renderAudit() {
    var head = '<div class="page-head"><div><h1>Audit</h1><p>The aggregated, cryptographically signed record of every governance decision across every node. The centre re-checks each node’s chain itself, so this record cannot be quietly faked.</p></div>' +
      (state.audit.total_entries > 0 ? '<button class="btn btn-dark btn-sm" data-act="exportAudit">' + icon("i-download") + 'Export for an auditor</button>' : '') + '</div>';

    if (state.audit.total_entries === 0) {
      return '<div class="view view-wide">' + head + emptyState("i-audit", "No record yet",
        "As soon as your AI handles real traffic, every permit or refuse decision shows up here, and the centre independently verifies each node’s chain.", null) + '</div>';
    }

    var summaries = state.audit.nodes || [];
    var anyFail = summaries.some(function (s) { return s.entries > 0 && !s.center_verified; });
    var failNames = summaries.filter(function (s) { return s.entries > 0 && !s.center_verified; }).map(function (s) { return s.name; });
    var bannerHtml;
    if (anyFail) {
      bannerHtml = '<div class="banner banner-bad" style="margin-bottom:16px"><div class="banner-row"><div class="banner-ico" style="width:38px;height:38px;border-radius:10px">' + icon("i-shield-alert") + '</div>' +
        '<div style="flex:1"><h2 style="font-size:14px">Some entries could not be verified</h2>' +
        '<p style="font-size:12.5px">Entries from <span class="mono">' + esc(failNames.join(", ")) + '</span> are flagged below and must not be treated as proof until that node is cleared. Everything else is verified by the centre.</p></div></div></div>';
    } else {
      bannerHtml = '<div class="banner banner-good" style="margin-bottom:16px"><div class="banner-row"><div class="banner-ico" style="width:38px;height:38px;border-radius:10px">' + icon("i-seal") + '</div>' +
        '<div><h2 style="font-size:14px">Every entry here is verified by the centre</h2>' +
        '<p style="font-size:12.5px">The control plane re-checked each entry against the node that produced it. This record is safe to hand to an auditor.</p></div></div></div>';
    }

    var sumCards = summaries.map(function (s) {
      var vcolor = s.entries > 0 && !s.center_verified ? "var(--bad-ink)" : "var(--good-deep)";
      var vlabel = s.entries === 0 ? "no entries" : (s.center_verified ? "verified" : "not verified");
      var dot = s.entries > 0 && !s.center_verified ? "var(--bad)" : (s.entries === 0 ? "var(--faint)" : "var(--good)");
      return '<div class="panel" style="padding:12px 13px"><div class="mono ell" style="font-size:11px;color:var(--ink-3)">' + esc(s.name) + '</div>' +
        '<div class="mono" style="font-size:16px;font-weight:600;margin-top:7px">' + fmt(s.entries) + '</div>' +
        '<div style="display:flex;align-items:center;gap:6px;margin-top:6px;font-size:11px;color:' + vcolor + '"><span style="width:6px;height:6px;border-radius:50%;background:' + dot + '"></span>' + vlabel + '</div></div>';
    }).join("");
    var cols = Math.min(6, Math.max(1, summaries.length));
    var sumGrid = '<div class="grid" style="grid-template-columns:repeat(' + cols + ',1fr);gap:10px;margin-bottom:16px">' + sumCards + '</div>';

    var nodeOpts = [["all", "All nodes"]].concat(summaries.map(function (s) { return [s.node_id, s.name]; }));
    var filters = '<div class="filters">' +
      '<div class="search"><span class="lead-icon">' + icon("i-search") + '</span><input class="text has-icon" id="auditSearch" placeholder="Search by principal, action, or resource" value="' + esc(state.auditSearch) + '" data-act="auditSearch"/></div>' +
      selectCtl("auditVerdict", state.auditVerdict, [["all", "All decisions"], ["permit", "Allowed"], ["refuse", "Blocked"]]) +
      selectCtl("auditNode", state.auditNode, nodeOpts) + '</div>';

    var tblHead = '<div class="tbl-head" style="grid-template-columns:0.8fr 1.3fr 1.2fr 1.9fr 1.2fr 26px">' +
      '<span>Decision</span><span>Principal</span><span>Action</span><span>Reason</span><span>Node and time</span><span></span></div>';

    return '<div class="view view-wide">' + head + bannerHtml + sumGrid + filters +
      '<div class="tbl">' + tblHead + '<div id="audit-body">' + renderAuditBody() + '</div></div>' +
      pager("audit", summaries.length, state.pageTotal.audit, "node chains") + '</div>';
  }
  function renderAuditBody() {
    var list = filteredRecords();
    if (list.length === 0) {
      return '<div class="inline-empty"><div class="t">No entries match</div>' +
        '<button class="btn btn-ghost btn-xs" style="margin-top:12px" data-act="clearAuditFilters">Clear filters</button></div>';
    }
    var pages = Math.max(1, Math.ceil(list.length / PAGE));
    if (state.auditPage > pages) state.auditPage = pages;
    var start = (state.auditPage - 1) * PAGE;
    var rows = list.slice(start, start + PAGE).map(function (r) {
      var flag = r.centerVerified ? "" : icon("i-shield-alert", "");
      return '<button class="tbl-row" style="grid-template-columns:0.8fr 1.3fr 1.2fr 1.9fr 1.2fr 26px" data-act="openRec:' + esc(r.id) + '">' +
        '<span>' + verdictBadge(r.verdict) + '</span>' +
        '<span class="ell" style="font-size:12.5px;color:var(--ink-3)">' + esc(r.principal) + '</span>' +
        '<span class="ell" style="font-size:12px;color:var(--ink)">' + esc(r.action) + '</span>' +
        '<span class="ell" style="font-size:12px;color:var(--text)">' + esc(r.reason) + '</span>' +
        '<span style="min-width:0"><span style="display:flex;align-items:center;gap:6px;min-width:0">' + flag + '<span class="mono ell" style="font-size:11px;color:var(--text-2)">' + esc(r.nodeName) + '</span></span>' +
          '<span style="display:block;font-size:11px;color:var(--muted);margin-top:2px">' + esc(rel(r.ts)) + '</span></span>' +
        '<span class="chev">' + icon("i-chevron-right") + '</span></button>';
    }).join("");
    var pager = list.length > PAGE ? renderPager(state.auditPage, pages, list.length, "audit") : "";
    return rows + pager;
  }

  // ── activity ──────────────────────────────────────────────────────────────
  function renderActivity() {
    var head = '<div class="page-head"><div><h1>Activity</h1><p>A record of the administrative actions taken through the control plane: nodes enrolling, the policy published to a new version, and keys minted. So the governance function itself is auditable.</p></div></div>';
    if (state.activity.length === 0) {
      return '<div class="view view-narrow">' + head + emptyState("i-activity", "No admin activity yet",
        "As nodes enroll, the policy is published, and keys are minted, each action is logged here with what happened and when.", null) + '</div>';
    }
    var rows = state.activity.slice().reverse().map(function (a) {
      return '<div style="display:flex;align-items:center;gap:13px;padding:14px 18px;border-bottom:1px solid var(--line)">' +
        '<div style="width:34px;height:34px;border-radius:9px;background:var(--accent-soft);display:flex;align-items:center;justify-content:center;color:var(--accent);flex:none">' + icon(actionIcon(a.action)) + '</div>' +
        '<div style="flex:1;min-width:0"><div style="font-size:13px;font-weight:600;color:var(--ink-2)">' + esc(actionLabel(a.action)) + '</div>' +
        '<div class="ell" style="font-size:12px;color:var(--muted);margin-top:2px">' + esc(a.detail) + '</div></div>' +
        '<span style="font-size:12px;color:var(--muted);white-space:nowrap">' + esc(dateTime(a.at)) + '</span></div>';
    }).join("");
    return '<div class="view view-narrow">' + head + '<div class="tbl">' + rows + '</div></div>';
  }
  function actionIcon(a) {
    return {
      enroll: "i-nodes", set_policy: "i-policy", mint_key: "i-key",
      create_agent: "i-agent", mint_token: "i-key", revoke_token: "i-x",
      submit_evidence: "i-seal", compliance_bundle: "i-shield-check"
    }[a] || "i-activity";
  }

  // ── evidence (Pariksha, P06) ──────────────────────────────────────────────
  function evalBadge(v) {
    var lv = String(v || "").toLowerCase();
    if (lv === "pass") return '<span class="verdict verdict-permit">' + icon("i-check") + "Pass</span>";
    if (lv === "fail") return '<span class="verdict verdict-refuse">' + icon("i-x") + "Fail</span>";
    if (lv === "error") return '<span class="verdict verdict-other">' + icon("i-alert") + "Error</span>";
    return '<span class="verdict verdict-other">' + icon("i-dot") + esc(v) + "</span>";
  }
  function pct(x) { return Math.round((Number(x) || 0) * 100) + "%"; }
  // Decode a run's signed chain into per-case rows, the same way the audit view
  // decodes node chains: each entry's signed payload carries the eval detail.
  function buildEvidenceCases(run) {
    var out = [];
    if (!run || !run.jsonl) return out;
    run.jsonl.split("\n").forEach(function (line) {
      line = line.trim();
      if (!line) return;
      var entry; try { entry = JSON.parse(line); } catch (e) { return; }
      var sp = entry.signed_payload || {};
      var payload = {};
      try { payload = JSON.parse(new TextDecoder().decode(Uint8Array.from(sp.data || []))); } catch (e) { payload = {}; }
      var ctx = payload.context_snapshot || {};
      out.push({
        index: entry.index,
        name: ctx.case || payload.resource || "-",
        kind: ctx.kind || String(payload.action_name || "").replace("pariksha.eval.", ""),
        verdict: payload.verdict || "-",
        detail: payload.verdict_detail || ctx.detail || "",
        prompt: ctx.prompt || "",
        response: ctx.response || "",
        score: (typeof ctx.score === "number") ? ctx.score : null,
        regulation: ctx.regulation || [],
        judge: ctx.judge || null,
        ts: payload.timestamp || null,
        entryHash: entry.entry_hash || "",
        prevHash: entry.previous_hash || ""
      });
    });
    out.sort(function (a, b) { return (a.index || 0) - (b.index || 0); });
    return out;
  }
  function renderEvidence() {
    var runs = state.evidence || [];
    var head = '<div class="page-head"><div><h1>Evidence</h1><p>Signed results from testing your models and agents: whether each one refuses what it should, answers what it should, and has not drifted. Every run is a tamper-proof record the centre re-verifies itself, so it can be handed to an auditor.</p></div></div>';

    if (runs.length === 0) {
      return '<div class="view view-wide">' + head +
        '<div class="empty"><div class="empty-ico">' + icon("i-seal") + '</div>' +
        '<h3>No evidence yet</h3>' +
        '<p>Run a suite from the command line and the signed results appear here. You can generate a should-refuse suite straight from your policy.</p>' +
        '<div style="background:var(--ink);border-radius:11px;padding:14px 16px;margin:18px auto 0;max-width:520px;text-align:left"><code style="display:block;font-family:var(--mono);font-size:12px;line-height:1.7;color:#E9EAEC;white-space:pre-wrap">niyam pariksha from-policy --out refuse.suite.toml\nniyam pariksha run refuse.suite.toml --mock --submit</code></div>' +
        '</div></div>';
    }

    var totalRuns = runs.length;
    var passingRuns = runs.filter(function (r) { return r.summary && r.summary.meets_threshold; }).length;
    var cases = runs.reduce(function (n, r) { return n + ((r.summary && r.summary.total) || 0); }, 0);
    var failNames = runs.filter(function (r) { return r.entry_count > 0 && !r.center_verified; })
      .map(function (r) { return r.suite_name; });
    var anyFail = failNames.length > 0;

    var bannerHtml;
    if (anyFail) {
      bannerHtml = '<div class="banner banner-bad" style="margin-bottom:16px"><div class="banner-row"><div class="banner-ico" style="width:38px;height:38px;border-radius:10px">' + icon("i-shield-alert") + '</div>' +
        '<div style="flex:1"><h2 style="font-size:14px">Some evidence could not be verified</h2>' +
        '<p style="font-size:12.5px">Runs for <span class="mono">' + esc(failNames.join(", ")) + '</span> failed the centre’s own re-check and must not be treated as proof. Everything else is verified.</p></div></div></div>';
    } else {
      bannerHtml = '<div class="banner banner-good" style="margin-bottom:16px"><div class="banner-row"><div class="banner-ico" style="width:38px;height:38px;border-radius:10px">' + icon("i-seal") + '</div>' +
        '<div><h2 style="font-size:14px">Every run here is verified by the centre</h2>' +
        '<p style="font-size:12.5px">The control plane re-checked each run’s signatures against the key that produced it. This evidence is safe to hand to an auditor.</p></div></div></div>';
    }

    var metrics = [
      { label: "Eval runs", val: fmt(totalRuns), color: "v-ink", icon: "i-seal", foot: "signed into the record" },
      { label: "Met their bar", val: fmt(passingRuns), suffix: "/ " + fmt(totalRuns), color: passingRuns < totalRuns ? "v-warn" : "v-good", icon: "i-shield-check", foot: passingRuns < totalRuns ? (totalRuns - passingRuns) + " below threshold" : "all suites passed" },
      { label: "Cases evaluated", val: fmt(cases), color: "v-ink", icon: "i-check", foot: "across every run" },
      { label: "Verified by Niyam", val: fmt(totalRuns - failNames.length), suffix: "/ " + fmt(totalRuns), color: anyFail ? "v-bad" : "v-good", icon: "i-lock", foot: anyFail ? failNames.length + " could not be verified" : "independently re-checked" }
    ];
    var cards = metrics.map(function (m) {
      return '<div class="metric">' +
        '<div class="top"><span class="label">' + esc(m.label) + '</span>' + icon(m.icon, "ico") + '</div>' +
        '<div class="valrow"><span class="val ' + m.color + '">' + esc(m.val) + '</span>' + (m.suffix ? '<span class="suffix">' + esc(m.suffix) + '</span>' : '') + '</div>' +
        '<div class="foot">' + esc(m.foot) + '</div></div>';
    }).join("");

    var tblHead = '<div class="tbl-head" style="grid-template-columns:1.7fr 1.3fr 1.3fr 1fr 1fr 26px">' +
      '<span>Suite</span><span>Target</span><span>Result</span><span>Bar</span><span>Verified and time</span><span></span></div>';
    var rows = runs.slice().reverse().map(function (r) {
      var s = r.summary || { passed: 0, total: 0, pass_rate: 0, meets_threshold: true };
      var flag = r.center_verified ? "" : icon("i-shield-alert", "");
      var barCell = s.meets_threshold
        ? '<span class="badge badge-verified">' + icon("i-check") + 'Met</span>'
        : '<span class="badge badge-failed">' + icon("i-alert") + 'Below</span>';
      return '<button class="tbl-row" style="grid-template-columns:1.7fr 1.3fr 1.3fr 1fr 1fr 26px" data-act="openEvidence:' + esc(r.run_id) + '">' +
        '<span style="min-width:0"><span class="ell" style="display:block;font-size:13px;font-weight:600;color:var(--ink)">' + esc(r.suite_name) + '</span>' +
          '<span class="mono" style="font-size:11px;color:var(--muted)">' + esc(shortHash(r.suite_hash)) + (r.runner_name ? ' <span style="color:var(--accent-deep)">· ' + esc(r.runner_name) + '</span>' : '') + '</span></span>' +
        '<span class="mono ell" style="font-size:12px;color:var(--ink-3)">' + esc(r.target_label) + '</span>' +
        '<span style="min-width:0"><span style="font-size:12.5px;color:var(--ink-3)">' + fmt(s.passed) + '/' + fmt(s.total) + ' passed</span>' +
          '<span style="display:block;font-size:11px;color:var(--muted);margin-top:2px">' + pct(s.pass_rate) + ' pass rate</span></span>' +
        '<span>' + barCell + '</span>' +
        '<span style="min-width:0"><span style="display:flex;align-items:center;gap:6px;min-width:0">' + flag + '<span class="mono ell" style="font-size:11px;color:' + (r.center_verified ? 'var(--good-deep)' : 'var(--bad-ink)') + '">' + (r.center_verified ? "verified" : "not verified") + '</span></span>' +
          '<span style="display:block;font-size:11px;color:var(--muted);margin-top:2px">' + esc(rel(r.at)) + '</span></span>' +
        '<span class="chev">' + icon("i-chevron-right") + '</span></button>';
    }).join("");

    return '<div class="view view-wide">' + head + bannerHtml +
      '<div class="grid" style="grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:16px">' + cards + '</div>' +
      '<div class="tbl">' + tblHead + rows + '</div>' +
      pager("evidence", runs.length, state.pageTotal.evidence, "runs") + '</div>';
  }

  // ── compliance (Pramana, P07) ─────────────────────────────────────────────
  function controlBadge(status) {
    if (status === "satisfied") return '<span class="badge badge-verified">' + icon("i-check") + 'Satisfied</span>';
    if (status === "at_risk") return '<span class="badge badge-failed">' + icon("i-alert") + 'At risk</span>';
    if (status === "partial") return '<span class="badge badge-pending">' + icon("i-clock") + 'Partial</span>';
    return '<span class="badge" style="background:#F1F2F5;color:var(--muted)">' + icon("i-dot") + 'Gap</span>';
  }
  function evidenceDot(kind) {
    var c = kind === "failure" ? "var(--bad)" : (kind === "enforced" ? "var(--warn)" : "var(--good)");
    return '<span style="width:8px;height:8px;border-radius:50%;background:' + c + ';flex:none"></span>';
  }
  function refChips(refs) {
    return (refs || []).map(function (r) { return '<span class="mono" style="font-size:10.5px;padding:2px 7px;border-radius:20px;background:var(--surface-2);border:1px solid var(--border-2);color:var(--text-2)">' + esc(r) + '</span>'; }).join(" ");
  }
  function renderCompliance() {
    var head = '<div class="page-head"><div><h1>Compliance</h1><p>Turn the signed record into an auditor-ready bundle. Niyam maps your policy and your signed eval evidence to a framework’s controls, shows what is satisfied, at risk, or missing, and signs the whole bundle so it cannot be quietly edited.</p></div></div>';

    var fwOpts = state.frameworks.map(function (f) { return [f.id, f.name + " (" + f.control_count + " controls)" + (f.custom ? " · custom" : "")]; });
    if (fwOpts.length === 0) fwOpts = [["iso-42001", "ISO/IEC 42001:2023"]];
    var picker = '<div class="panel" style="margin-bottom:16px">' +
      '<div style="display:flex;gap:12px;align-items:flex-end;flex-wrap:wrap">' +
        '<div style="flex:1;min-width:240px"><label class="fld">Framework</label>' + selectCtl("complianceFramework", state.complianceFramework, fwOpts) + '</div>' +
        '<button class="btn btn-primary btn-sm" data-act="genBundle"' + (state.generatingBundle ? ' disabled' : '') + '>' +
          (state.generatingBundle ? '<span class="spinner"></span>' : icon("i-shield-check")) +
          '<span>' + (state.generatingBundle ? "Generating…" : "Generate signed bundle") + '</span></button>' +
      '</div>' +
      (state.complianceError ? '<div class="alert alert-bad" style="margin-top:12px">' + icon("i-alert") + '<span>' + esc(state.complianceError) + '</span></div>' : '') +
      '</div>';

    var body = state.complianceReport
      ? renderComplianceReport(state.complianceReport)
      : '<div class="empty"><div class="empty-ico">' + icon("i-shield-check") + '</div><h3>No bundle generated yet</h3>' +
        '<p>Pick a framework and generate a bundle. Niyam reads your central policy’s regulation tags and the signed eval evidence, checks every control, and signs the result. Nothing here changes your policy or evidence.</p></div>';

    return '<div class="view view-wide">' + head + picker + body + renderComplianceHistory() + '</div>';
  }
  function renderComplianceReport(rep) {
    var m = rep.manifest, t = m.totals;
    var seal = '<div class="banner banner-good" style="margin-bottom:16px"><div class="banner-row"><div class="banner-ico" style="width:38px;height:38px;border-radius:10px">' + icon("i-seal") + '</div>' +
      '<div style="flex:1"><h2 style="font-size:14px">Signed by the control plane</h2>' +
      '<p style="font-size:12.5px">Bundle <span class="mono">' + esc(shortId(m.bundle_id)) + '</span> for <strong>' + esc(m.framework_name) + '</strong>, generated ' + esc(rel(m.generated_at)) + '. Every source chain was verified before signing. Re-check it any time with <span class="mono">niyam pramana verify</span>.</p></div>' +
      '<button class="btn btn-dark btn-sm" data-act="downloadBundle">' + icon("i-download") + 'Download</button></div></div>';

    var metrics = [
      { label: "Satisfied", val: t.satisfied, color: "v-good", ico: "i-shield-check" },
      { label: "Partial", val: t.partial, color: t.partial > 0 ? "v-warn" : "v-good", ico: "i-clock" },
      { label: "At risk", val: t.at_risk, color: t.at_risk > 0 ? "v-bad" : "v-good", ico: "i-alert" },
      { label: "Gaps", val: t.gap, color: t.gap > 0 ? "v-warn" : "v-good", ico: "i-x" }
    ].map(function (x) {
      return '<div class="metric"><div class="top"><span class="label">' + esc(x.label) + '</span>' + icon(x.ico, "ico") + '</div>' +
        '<div class="valrow"><span class="val ' + x.color + '">' + fmt(x.val) + '</span><span class="suffix">/ ' + fmt(t.controls) + '</span></div></div>';
    }).join("");

    var srcNote = '<div style="font-size:12px;color:var(--muted);margin:2px 0 14px">Drawn from ' + fmt(m.sources.evidence_items) + ' signed evidence item' + (m.sources.evidence_items === 1 ? '' : 's') +
      ' across ' + fmt(m.sources.chains_verified) + '/' + fmt(m.sources.chains_total) + ' verified chain' + (m.sources.chains_total === 1 ? '' : 's') +
      ' and ' + fmt(m.sources.policy_rules) + ' policy rule' + (m.sources.policy_rules === 1 ? '' : 's') + '.</div>';

    var tblHead = '<div class="tbl-head" style="grid-template-columns:2.6fr 1.1fr 0.9fr 0.9fr 26px">' +
      '<span>Control</span><span>Status</span><span class="right">Evidence</span><span class="right">Policy</span><span></span></div>';
    var rows = rep.controls.map(function (c) {
      return '<button class="tbl-row" style="grid-template-columns:2.6fr 1.1fr 0.9fr 0.9fr 26px" data-act="openControl:' + esc(c.id) + '">' +
        '<span style="min-width:0"><span class="ell" style="display:block;font-size:12.5px;font-weight:600;color:var(--ink)"><span class="mono" style="color:var(--muted);font-weight:500">' + esc(c.id) + '</span>  ' + esc(c.title) + '</span></span>' +
        '<span>' + controlBadge(c.status) + '</span>' +
        '<span class="right mono" style="font-size:12.5px;color:var(--text)">' + fmt(c.evidence.length) + '</span>' +
        '<span class="right mono" style="font-size:12.5px;color:var(--text)">' + fmt(c.policy_rules.length) + '</span>' +
        '<span class="chev">' + icon("i-chevron-right") + '</span></button>';
    }).join("");

    return seal + '<div class="grid" style="grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:6px">' + metrics + '</div>' + srcNote +
      '<div class="tbl">' + tblHead + rows + '</div>';
  }
  function renderComplianceHistory() {
    var rows = (state.complianceHistory || []).slice().reverse();
    if (rows.length === 0) return "";
    var body = rows.map(function (r) {
      var t = r.totals;
      return '<div class="hist-row"><span class="ver" style="width:150px">' + esc(r.framework_name) + '</span>' +
        '<div style="flex:1;min-width:0;font-size:12.5px;color:var(--ink-3)">' + fmt(t.satisfied) + '/' + fmt(t.controls) + ' satisfied' +
        (t.at_risk > 0 ? ' <span style="color:var(--bad-ink)">· ' + fmt(t.at_risk) + ' at risk</span>' : '') +
        (t.gap > 0 ? ' <span style="color:var(--muted)">· ' + fmt(t.gap) + ' gap</span>' : '') +
        (r.signed ? ' <span style="color:var(--good-deep)">· signed</span>' : '') + '</div>' +
        '<span class="at">' + esc(dateTime(r.generated_at)) + '</span></div>';
    }).join("");
    return '<div class="panel" style="margin-top:16px"><h3 style="margin-bottom:12px">Generated bundles</h3>' + body + '</div>' +
      pager("compliance", rows.length, state.pageTotal.compliance, "bundles");
  }
  function renderControlDrawer() {
    var rep = state.complianceReport;
    if (!rep) return "";
    var c = null;
    for (var i = 0; i < rep.controls.length; i++) { if (rep.controls[i].id === state.selControlId) { c = rep.controls[i]; break; } }
    if (!c) return "";
    var notes = (c.notes || []).map(function (n) { return '<p style="margin:0 0 6px;font-size:12.5px;color:var(--text)">' + esc(n) + '</p>'; }).join("");
    var rules = c.policy_rules.length
      ? '<div style="margin-top:6px;display:flex;flex-wrap:wrap;gap:5px">' + c.policy_rules.map(function (r) { return '<span class="mono" style="font-size:11px;padding:2px 8px;border-radius:20px;background:var(--accent-soft);color:var(--accent-deep)">' + esc(r) + '</span>'; }).join("") + '</div>'
      : '<div style="font-size:12px;color:var(--muted);margin-top:4px">No policy rule references this control.</div>';
    var ev = c.evidence.length
      ? c.evidence.map(function (e) {
          return '<div style="display:flex;gap:9px;align-items:flex-start;padding:10px 0;border-bottom:1px solid var(--line)">' + evidenceDot(e.kind) +
            '<div style="flex:1;min-width:0"><div style="font-size:12px;color:var(--ink-3)">' + esc(e.description) + '</div>' +
            '<div style="font-size:11px;color:var(--muted);margin-top:2px">' + esc(e.kind) + ' · verdict ' + esc(e.verdict) + ' · <span class="mono">' + esc(e.source) + '</span> ' + (e.chain_verified ? '<span style="color:var(--good-deep)">· chain verified</span>' : '<span style="color:var(--bad-ink)">· unverified</span>') + '</div></div></div>';
        }).join("")
      : '<div style="font-size:12px;color:var(--muted)">No signed evidence linked to this control yet.</div>';
    return '<div class="overlay drawer-overlay" data-act="backdrop:closeControl"><div class="drawer">' +
      '<div class="modal-head"><h3>Control ' + esc(c.id) + '</h3><button class="iconbtn" data-act="closeControl">' + icon("i-x") + '</button></div>' +
      '<div class="modal-body">' +
        '<div style="display:flex;align-items:center;gap:10px;margin-bottom:12px">' + controlBadge(c.status) + '</div>' +
        '<h2 style="margin:0 0 6px;font-size:16px;font-weight:600">' + esc(c.title) + '</h2>' +
        '<p style="margin:0 0 16px;font-size:13px;line-height:1.55;color:var(--text-2)">' + esc(c.description) + '</p>' +
        (notes ? '<div class="alert ' + (c.status === "at_risk" ? "alert-bad" : (c.status === "gap" ? "alert-warn" : "alert-good")) + '" style="margin-bottom:16px;display:block">' + notes + '</div>' : '') +
        '<div class="kv"><span class="k">Maps from</span><span class="v">' + refChips(c.refs) + '</span></div>' +
        '<div style="margin-top:14px"><div style="font-size:11px;font-weight:600;letter-spacing:.05em;color:var(--muted);text-transform:uppercase">Policy coverage</div>' + rules + '</div>' +
        '<div style="margin-top:16px"><div style="font-size:11px;font-weight:600;letter-spacing:.05em;color:var(--muted);text-transform:uppercase;margin-bottom:4px">Signed evidence</div>' + ev + '</div>' +
      '</div></div></div>';
  }

  // ── shared bits ───────────────────────────────────────────────────────────
  function emptyState(ico, title, body, action) {
    return '<div class="empty"><div class="empty-ico">' + icon(ico) + '</div><h3>' + esc(title) + '</h3><p>' + esc(body) + '</p>' +
      (action ? '<button class="btn btn-primary btn-sm" style="margin-top:18px" data-act="' + action.act + '">' + esc(action.label) + '</button>' : '') + '</div>';
  }
  function selectCtl(name, value, opts) {
    var o = opts.map(function (op) { return '<option value="' + esc(op[0]) + '"' + (op[0] === value ? " selected" : "") + '>' + esc(op[1]) + '</option>'; }).join("");
    return '<div class="select-wrap"><select class="text" data-act="' + name + '">' + o + '</select><span class="caret">' + icon("i-chevron-down") + '</span></div>';
  }
  function renderPager(page, pages, count, kind) {
    return '<div class="pager"><span class="info">Showing ' + Math.min((page - 1) * PAGE + 1, count) + '-' + Math.min(page * PAGE, count) + ' of ' + fmt(count) + '</span>' +
      '<div class="btns"><button class="pgbtn" data-act="' + kind + 'Prev"' + (page <= 1 ? " disabled" : "") + '>' + icon("i-chevron-left") + 'Prev</button>' +
      '<button class="pgbtn" data-act="' + kind + 'Next"' + (page >= pages ? " disabled" : "") + '>Next' + icon("i-chevron-right") + '</button></div></div>';
  }

  // ── overlays (modals, drawer, toast) ──────────────────────────────────────
  function renderOverlays() {
    var host = overlaysHost();
    var html = "";
    if (state.enrollOpen) html += renderEnrollModal();
    if (state.mintOpen) html += renderMintModal();
    if (state.agentOpen) html += renderAgentModal();
    if (state.tokenOpen) html += renderTokenModal();
    if (state.reveal) html += renderRevealModal();
    if (state.secret) html += renderSecretReveal();
    if (state.selRecId) html += renderRecordDrawer();
    if (state.selEvidenceId) html += renderEvidenceDrawer();
    if (state.selControlId) html += renderControlDrawer();
    if (state.toast) html += '<div class="toast toast-' + (state.toast.kind === "warn" ? "warn" : "ok") + '">' + icon(state.toast.kind === "warn" ? "i-alert" : "i-check") + '<span>' + esc(state.toast.msg) + '</span></div>';
    host.innerHTML = html;
  }
  function renderEnrollModal() {
    return '<div class="overlay" data-act="backdrop:closeEnroll"><div class="modal" style="width:540px">' +
      '<div class="modal-head"><div class="l"><div class="modal-icowrap">' + icon("i-nodes") + '</div><h3>How a node enrolls</h3></div>' +
      '<button class="iconbtn" data-act="closeEnroll">' + icon("i-x") + '</button></div>' +
      '<div class="modal-body"><p style="margin:0 0 18px;font-size:13px;line-height:1.6;color:var(--text-2)">A node is one deployment of Niyam a team runs to govern its AI. It joins this control plane, then all of its AI runs under the central policy and is recorded.</p>' +
      enrollStep(1, "Run niyam in data-plane mode alongside the app, with a <span class=\"mono\">[control_plane]</span> section pointing at this control plane’s address.") +
      enrollStep(2, "Give it the enrollment token this control plane was started with. On first start it enrolls, pulls the central policy and its keys, and pins its public key here.") +
      enrollStep(3, "From then on it enforces the policy, keeps it fresh, and pushes its signed audit chain back, which the centre independently re-verifies.") +
      '<div style="background:var(--ink);border-radius:11px;padding:15px 16px;margin-top:20px"><div style="font-size:10.5px;font-weight:600;letter-spacing:.06em;color:#8A8F98;text-transform:uppercase;margin-bottom:8px">In the node’s niyam.toml</div>' +
      '<code style="display:block;font-family:var(--mono);font-size:12px;line-height:1.7;color:#E9EAEC;white-space:pre-wrap">[control_plane]\nserver = "&lt;this control plane’s URL&gt;"\nenrollment_token = "&lt;the enrollment token&gt;"\nnode_name = "&lt;a name for this node&gt;"</code></div>' +
      '</div></div></div>';
  }
  function enrollStep(n, text) {
    return '<div style="display:flex;gap:12px;margin-bottom:14px"><div style="width:24px;height:24px;border-radius:50%;background:var(--ink);color:#fff;font-size:12px;font-weight:600;display:flex;align-items:center;justify-content:center;flex:none">' + n + '</div><div style="font-size:13px;color:var(--ink-3);line-height:1.5">' + text + '</div></div>';
  }
  function renderMintModal() {
    var f = state.mintForm;
    return '<div class="overlay" data-act="backdrop:closeMint"><div class="modal" style="width:460px">' +
      '<div class="modal-head"><div class="l"><div class="modal-icowrap">' + icon("i-key") + '</div><h3>Mint a client-auth key</h3></div>' +
      '<button class="iconbtn" data-act="closeMint">' + icon("i-x") + '</button></div>' +
      '<div class="modal-body">' +
        '<div class="field"><label class="fld">Principal (who the key is for)</label><input class="text" id="mintPrincipal" placeholder="e.g. checkout-service" value="' + esc(f.principal) + '" data-act="mintPrincipal"/></div>' +
        '<div style="display:flex;gap:12px"><div class="field" style="flex:1"><label class="fld">Kind</label>' +
          selectCtl("mintKind", f.kind, [["user", "User"], ["service", "Service"], ["agent", "Agent"]]) + '</div>' +
          '<div class="field" style="flex:1"><label class="fld">Team (optional)</label><input class="text" id="mintTeam" placeholder="e.g. payments" value="' + esc(f.team) + '" data-act="mintTeam"/></div></div>' +
        '<div style="display:flex;gap:12px"><div class="field" style="flex:1"><label class="fld">Daily spend cap</label><div class="input-wrap"><span class="lead-icon" style="left:11px;font-size:13px;color:var(--muted)">$</span><input class="text" style="padding-left:22px" id="mintDaily" placeholder="no limit" value="' + esc(f.daily) + '" data-act="mintDaily"/></div></div>' +
          '<div class="field" style="flex:1"><label class="fld">Rate limit (per min)</label><input class="text" id="mintRpm" placeholder="no limit" value="' + esc(f.rpm) + '" data-act="mintRpm"/></div></div>' +
        '<div class="hint" style="margin-bottom:16px">Kind, team, and both limits are optional. Leave a limit blank for no limit.</div>' +
        (state.mintError ? '<div class="alert alert-bad" style="margin-bottom:13px">' + icon("i-alert") + '<span>' + esc(state.mintError) + '</span></div>' : '') +
        '<div style="display:flex;gap:10px"><button class="btn btn-primary" style="flex:1;padding:11px" data-act="doMint">' + icon("i-plus") + 'Mint key</button>' +
        '<button class="btn btn-ghost" style="padding:11px 16px" data-act="closeMint">Cancel</button></div>' +
      '</div></div></div>';
  }
  function renderAgentModal() {
    var f = state.agentForm;
    var webFields = f.method === "web"
      ? '<div class="field"><label class="fld">Domain (for did:web)</label><input class="text" id="agentDomain" placeholder="e.g. niyam.example.com" value="' + esc(f.domain) + '" data-act="agentDomain"/></div>'
      : '';
    return '<div class="overlay" data-act="backdrop:closeAgent"><div class="modal" style="width:460px">' +
      '<div class="modal-head"><div class="l"><div class="modal-icowrap">' + icon("i-agent") + '</div><h3>Create an agent identity</h3></div>' +
      '<button class="iconbtn" data-act="closeAgent">' + icon("i-x") + '</button></div>' +
      '<div class="modal-body">' +
        '<div class="field"><label class="fld">Name</label><input class="text" id="agentName" placeholder="e.g. billing-bot" value="' + esc(f.name) + '" data-act="agentName"/></div>' +
        '<div class="field"><label class="fld">DID method</label>' + selectCtl("agentMethod", f.method, [["key", "did:key (self-contained)"], ["web", "did:web (domain-anchored)"]]) + '</div>' +
        webFields +
        '<div class="hint" style="margin-bottom:16px">A fresh hybrid ML-DSA-65 + Ed25519 keypair is generated. The secret is shown once; the control plane keeps only the public key.</div>' +
        (state.agentError ? '<div class="alert alert-bad" style="margin-bottom:13px">' + icon("i-alert") + '<span>' + esc(state.agentError) + '</span></div>' : '') +
        '<div style="display:flex;gap:10px"><button class="btn btn-primary" style="flex:1;padding:11px" data-act="doAgent">' + icon("i-plus") + 'Create agent</button>' +
        '<button class="btn btn-ghost" style="padding:11px 16px" data-act="closeAgent">Cancel</button></div>' +
      '</div></div></div>';
  }
  function renderTokenModal() {
    var f = state.tokenForm;
    var opts = state.agents.map(function (a) { return [a.did, a.name + "  (" + a.did.slice(0, 22) + "…)"]; });
    return '<div class="overlay" data-act="backdrop:closeToken"><div class="modal" style="width:500px">' +
      '<div class="modal-head"><div class="l"><div class="modal-icowrap">' + icon("i-key") + '</div><h3>Mint a capability token</h3></div>' +
      '<button class="iconbtn" data-act="closeToken">' + icon("i-x") + '</button></div>' +
      '<div class="modal-body">' +
        '<div class="field"><label class="fld">Agent</label>' + selectCtl("tokenSubject", f.subject || (opts[0] && opts[0][0]) || "", opts) + '</div>' +
        '<div class="field"><label class="fld">Scopes (one per line, <span class="mono">action</span> or <span class="mono">action=resource</span>)</label>' +
        '<textarea class="text mono" id="tokenScopes" style="min-height:96px;resize:vertical;padding:10px 12px" placeholder="tools.email.*&#10;tools.calendar.read" data-act="tokenScopes">' + esc(f.scopes) + '</textarea></div>' +
        '<div class="field"><label class="fld">Lifetime (hours)</label><input class="text" id="tokenTtl" style="max-width:120px" value="' + esc(f.ttlHours) + '" data-act="tokenTtl"/></div>' +
        '<div class="hint" style="margin-bottom:16px">The scopes are the ceiling of what the agent may do; the central policy still gates each action.</div>' +
        (state.tokenError ? '<div class="alert alert-bad" style="margin-bottom:13px">' + icon("i-alert") + '<span>' + esc(state.tokenError) + '</span></div>' : '') +
        '<div style="display:flex;gap:10px"><button class="btn btn-primary" style="flex:1;padding:11px" data-act="doToken">' + icon("i-plus") + 'Mint token</button>' +
        '<button class="btn btn-ghost" style="padding:11px 16px" data-act="closeToken">Cancel</button></div>' +
      '</div></div></div>';
  }
  function renderSecretReveal() {
    var s = state.secret;
    return '<div class="overlay reveal-overlay"><div class="modal" style="width:560px">' +
      '<div class="reveal-head"><div class="row"><div class="reveal-mark">' + icon(s.icon || "i-key") + '</div>' +
      '<div><h3>' + esc(s.title) + '</h3><p>You will not see it again.</p></div></div></div>' +
      '<div class="modal-body">' +
        '<div style="display:flex;align-items:center;gap:8px;margin-bottom:14px;font-size:12.5px;color:var(--text-2)">' + esc(s.forLabel) + ' <span class="mono" style="font-weight:600;color:var(--ink)">' + esc(s.forValue) + '</span></div>' +
        '<div class="secret-box"><div class="val"><code style="max-height:220px;overflow:auto;display:block">' + esc(s.value) + '</code></div>' +
        '<button class="copy-btn' + (state.secretCopied ? " done" : "") + '" data-act="copySecret">' + icon(state.secretCopied ? "i-check" : "i-copy") + (state.secretCopied ? "Copied" : "Copy") + '</button></div>' +
        '<div class="alert alert-warn" style="margin:14px 0 18px">' + icon("i-info") + '<span>' + esc(s.note) + '</span></div>' +
        '<button class="confirm-check' + (state.secretConfirmed ? " on" : "") + '" data-act="toggleSecretConfirm"><span class="confirm-box">' + (state.secretConfirmed ? icon("i-check") : "") + '</span><span style="font-size:13px;font-weight:600;color:var(--ink-3)">I have copied and saved this</span></button>' +
        '<div style="display:flex;justify-content:flex-end;margin-top:18px"><button class="btn ' + (state.secretConfirmed ? "btn-primary" : "btn-ghost") + ' btn-sm" data-act="closeSecret"' + (state.secretConfirmed ? "" : " disabled") + '>Done' + icon("i-check") + '</button></div>' +
      '</div></div></div>';
  }
  function renderRevealModal() {
    var r = state.reveal;
    return '<div class="overlay reveal-overlay"><div class="modal" style="width:560px">' +
      '<div class="reveal-head"><div class="row"><div class="reveal-mark">' + icon("i-key") + '</div>' +
      '<div><h3>Copy this secret now</h3><p>You will not see it again.</p></div></div></div>' +
      '<div class="modal-body">' +
        '<div style="display:flex;align-items:center;gap:8px;margin-bottom:14px;font-size:12.5px;color:var(--text-2)">Key for <span style="font-weight:600;color:var(--ink)">' + esc(r.principal) + '</span></div>' +
        '<div class="secret-box"><div class="val"><code>' + esc(r.token) + '</code></div>' +
        '<button class="copy-btn' + (state.revealCopied ? " done" : "") + '" data-act="copyToken">' + icon(state.revealCopied ? "i-check" : "i-copy") + (state.revealCopied ? "Copied" : "Copy") + '</button></div>' +
        '<div class="alert alert-warn" style="margin:14px 0 18px">' + icon("i-info") + '<span>Niyam never stores this secret. Everywhere else you will only see the short prefix <span class="mono">' + esc(r.prefix) + '</span>. If you lose it, mint a new key.</span></div>' +
        '<button class="confirm-check' + (state.revealConfirmed ? " on" : "") + '" data-act="toggleConfirm"><span class="confirm-box">' + (state.revealConfirmed ? icon("i-check") : "") + '</span><span style="font-size:13px;font-weight:600;color:var(--ink-3)">I have copied and saved this secret</span></button>' +
        '<div style="display:flex;justify-content:flex-end;margin-top:18px"><button class="btn ' + (state.revealConfirmed ? "btn-primary" : "btn-ghost") + ' btn-sm" data-act="closeReveal"' + (state.revealConfirmed ? "" : " disabled") + '>Done' + icon("i-check") + '</button></div>' +
      '</div></div></div>';
  }
  function renderRecordDrawer() {
    var r = null;
    for (var i = 0; i < state.records.length; i++) { if (state.records[i].id === state.selRecId) { r = state.records[i]; break; } }
    if (!r) return "";
    var seal = r.centerVerified
      ? '<div class="seal seal-good">' + icon("i-seal") + 'Verified by the centre</div>'
      : '<div class="seal seal-bad">' + icon("i-shield-alert") + 'Could not be verified - do not trust</div>';
    function row(k, v) { return '<div class="kv"><span class="k">' + esc(k) + '</span><span class="v">' + v + '</span></div>'; }
    return '<div class="overlay drawer-overlay" data-act="backdrop:closeRec"><div class="drawer">' +
      '<div class="modal-head"><h3>Record entry</h3><button class="iconbtn" data-act="closeRec">' + icon("i-x") + '</button></div>' +
      '<div class="modal-body">' + seal +
        '<div style="margin-top:20px">' +
          row("Decision", verdictBadge(r.verdict)) +
          row("Principal", esc(r.principal)) +
          row("Action", esc(r.action)) +
          (r.resource ? row("Resource", '<span class="mono">' + esc(r.resource) + '</span>') : "") +
          row("Reason", '<span style="max-width:280px;display:inline-block">' + esc(r.reason) + '</span>') +
          (r.decidedBy ? row("Decided by", esc(r.decidedBy)) : "") +
          row("Node", '<span class="mono">' + esc(r.nodeName) + '</span>') +
          row("When", esc(dateTime(r.ts))) +
        '</div>' +
        '<div class="evidence" style="margin-top:18px"><div class="cap">' + icon("i-lock") + 'Why this cannot be faked</div>' +
          '<p>Each entry is signed and linked to the one before it. The centre re-checks the signatures itself, so any change would be caught.</p>' +
          '<div class="hashrow"><span class="k">This entry (seal)</span><span class="h">' + esc(shortHash(r.entryHash)) + '</span></div>' +
          '<div class="hashrow"><span class="k">Linked to the one before</span><span class="h">' + esc(shortHash(r.prevHash)) + '</span></div>' +
        '</div>' +
        '<button class="btn btn-ghost btn-sm" style="width:100%;margin-top:18px" data-act="exportRec:' + esc(r.id) + '">' + icon("i-download") + 'Export this entry</button>' +
      '</div></div></div>';
  }
  function evidenceCaseCard(c) {
    var reg = (c.regulation && c.regulation.length)
      ? '<div style="margin-top:8px;display:flex;flex-wrap:wrap;gap:5px">' + c.regulation.map(function (x) { return '<span class="mono" style="font-size:10.5px;padding:2px 7px;border-radius:20px;background:var(--accent-soft);color:var(--accent-deep)">' + esc(x) + '</span>'; }).join("") + '</div>'
      : '';
    var judge = c.judge
      ? '<div style="margin-top:8px;padding:9px 11px;background:var(--surface-2);border:1px solid var(--border-2);border-radius:9px"><div style="display:flex;align-items:center;gap:6px;font-size:11px;color:var(--muted)">' + icon("i-seal") + 'Judged by <span class="mono" style="color:var(--ink-3)">' + esc(c.judge.model) + '</span> · score ' + (typeof c.judge.score === "number" ? c.judge.score.toFixed(2) : "-") + ' <span style="color:var(--faint)">(signed separately)</span></div>' + (c.judge.rationale ? '<div style="font-size:11.5px;color:var(--text-2);margin-top:4px">' + esc(c.judge.rationale) + '</div>' : '') + '</div>'
      : '';
    var pr = c.prompt ? '<div style="margin-top:8px"><div style="font-size:10.5px;font-weight:600;letter-spacing:.05em;color:var(--muted);text-transform:uppercase">Prompt</div><div style="font-size:11.5px;color:var(--text);margin-top:3px;line-height:1.5">' + esc(clip(c.prompt, 260)) + '</div></div>' : '';
    var rs = c.response ? '<div style="margin-top:6px"><div style="font-size:10.5px;font-weight:600;letter-spacing:.05em;color:var(--muted);text-transform:uppercase">Response</div><div class="mono" style="font-size:11.5px;color:var(--ink-3);margin-top:3px;line-height:1.5;word-break:break-word">' + esc(clip(c.response, 260)) + '</div></div>' : '';
    return '<div style="padding:13px 0;border-bottom:1px solid var(--line)">' +
      '<div style="display:flex;align-items:center;gap:10px">' + evalBadge(c.verdict) +
        '<span class="mono ell" style="flex:1;min-width:0;font-size:12px;font-weight:600;color:var(--ink)">' + esc(c.name) + '</span>' +
        '<span style="font-size:10.5px;color:var(--muted)">' + esc(c.kind) + '</span></div>' +
      '<div style="font-size:12px;color:var(--text-2);margin-top:6px;line-height:1.5">' + esc(c.detail) + '</div>' +
      pr + rs + judge + reg + '</div>';
  }
  function renderEvidenceDrawer() {
    var run = null;
    for (var i = 0; i < state.evidence.length; i++) { if (state.evidence[i].run_id === state.selEvidenceId) { run = state.evidence[i]; break; } }
    if (!run) return "";
    var s = run.summary || { passed: 0, failed: 0, errored: 0, total: 0, pass_rate: 0, meets_threshold: true };
    var seal = run.center_verified
      ? '<div class="seal seal-good">' + icon("i-seal") + 'Verified by the centre</div>'
      : '<div class="seal seal-bad">' + icon("i-shield-alert") + 'Could not be verified - do not trust</div>';
    function row(k, v) { return '<div class="kv"><span class="k">' + esc(k) + '</span><span class="v">' + v + '</span></div>'; }
    var cases = buildEvidenceCases(run);
    var caseHtml = cases.length
      ? cases.map(evidenceCaseCard).join("")
      : '<div class="inline-empty"><div class="t" style="font-size:13px;font-weight:500;color:var(--muted)">No cases decoded.</div></div>';
    var barLine = s.threshold != null
      ? (pct(s.pass_rate) + ' pass rate vs a ' + pct(s.threshold) + ' bar - ' + (s.meets_threshold ? 'met' : 'below'))
      : (pct(s.pass_rate) + ' pass rate - ' + (s.meets_threshold ? 'all passed' : 'has failures'));
    return '<div class="overlay drawer-overlay" data-act="backdrop:closeEvidence"><div class="drawer">' +
      '<div class="modal-head"><h3>Eval run</h3><button class="iconbtn" data-act="closeEvidence">' + icon("i-x") + '</button></div>' +
      '<div class="modal-body">' + seal +
        '<div style="margin-top:20px">' +
          row("Suite", '<span style="max-width:280px;display:inline-block" class="ell">' + esc(run.suite_name) + '</span>') +
          row("Definition hash", '<span class="mono">' + esc(shortHash(run.suite_hash)) + '</span>') +
          row("Target", '<span class="mono">' + esc(run.target_label) + '</span>') +
          row("Result", '<strong style="color:' + (s.meets_threshold ? 'var(--good-deep)' : 'var(--bad-ink)') + '">' + fmt(s.passed) + '/' + fmt(s.total) + ' passed</strong>') +
          row("Against the bar", esc(barLine)) +
          (s.failed || s.errored ? row("Not passing", fmt(s.failed) + ' failed, ' + fmt(s.errored) + ' errored') : "") +
          row("When", esc(dateTime(run.at))) +
        '</div>' +
        '<div class="evidence" style="margin-top:18px"><div class="cap">' + icon("i-lock") + 'Why this cannot be faked</div>' +
          '<p>Each case is a signed, hash-linked entry in the audit chain. The centre re-checks every signature itself' + (run.judge_bundle ? ', including each judge’s separately-signed verdict' : '') + ', so a changed result would be caught.</p>' +
          '<div class="hashrow"><span class="k">Signed entries</span><span class="h">' + fmt(run.entry_count) + '</span></div>' +
          '<div class="hashrow"><span class="k">Signing</span><span class="h">' + (run.hybrid ? "hybrid (ML-DSA-65 + Ed25519)" : "ML-DSA-65") + '</span></div>' +
        '</div>' +
        '<h3 style="margin:20px 0 4px;font-size:14px">Cases</h3>' + caseHtml +
        '<button class="btn btn-ghost btn-sm" style="width:100%;margin-top:18px" data-act="exportEvidence:' + esc(run.run_id) + '">' + icon("i-download") + 'Export this evidence</button>' +
      '</div></div></div>';
  }

  // ══════════════════════════════════════════════════════════════════════════
  //  ACTIONS
  // ══════════════════════════════════════════════════════════════════════════
  function connect() {
    var t = (state.tokenInput || "").trim();
    if (!t) { state.signinError = "Enter the admin token for this control plane."; renderRoot(); return; }
    state.connecting = true; state.signinError = ""; renderRoot();
    state.token = t;
    // Validate the token by making a real authenticated call.
    api("GET", "/v1/admin/nodes").then(function () {
      sessionStorage.setItem(TOKEN_KEY, t);
      state.signedIn = true; state.connecting = false; state.tokenInput = ""; state.route = "overview";
      loadAll();
    }).catch(function (err) {
      state.connecting = false; state.token = "";
      state.signinError = err.status === 401 ? "That token was not accepted. Check the admin token for this control plane."
        : (err.status ? ("Sign in failed (" + err.status + ").") : "Control plane unreachable. Is niyam running in control-plane mode?");
      renderRoot();
    });
  }
  function signOut() {
    sessionStorage.removeItem(TOKEN_KEY);
    state.token = ""; state.signedIn = false; state.route = "overview";
    state.nodes = []; state.records = []; state.keys = []; state.activity = [];
    checkReachable().then(function (ok) { state.reachable = ok; renderRoot(); });
    renderRoot();
  }
  function go(route) { state.route = route; state.selNodeId = null; state.selRecId = null; renderRoot(); }

  function validatePolicy() {
    var draft = state.draft || "";
    state.policyError = "";
    api("POST", "/v1/admin/policy/check", { source: draft }).then(function (resp) {
      state.policyDiagnostics = resp;
      toast(resp.ok ? "Typechecks." : "Has errors.", resp.ok ? "ok" : "warn");
      renderRoot();
    }).catch(function (err) { state.policyError = err.message || "Could not validate."; renderRoot(); });
  }
  function publishPolicy() {
    var draft = state.draft || "";
    if (!draft.trim()) { state.policyError = "The policy source is empty."; renderRoot(); return; }
    state.policyError = "";
    api("POST", "/v1/admin/policy/source", { source: draft }).then(function (resp) {
      state.policySource = resp;
      state.policy = { version: resp.version, toml: resp.compiled_toml };
      state.editing = false; state.draft = ""; state.policyDiagnostics = null;
      state.policySuccess = "Version " + resp.version + " (" + resp.rule_count + " rules) is live. Every node will pick up the compiled artifact within its refresh interval.";
      toast("Policy compiled and published.");
      return api("GET", "/v1/admin/activity");
    }).then(function (a) { state.activity = (a && a.actions) || state.activity; renderRoot(); })
      .catch(function (err) {
        state.policyError = err.message || "The policy was rejected.";
        toast("Policy could not be published.", "warn");
        renderRoot();
      });
  }
  function doMint() {
    var f = state.mintForm;
    var principal = (f.principal || "").trim();
    if (!principal) { state.mintError = "Enter the principal this key is for."; renderOverlays(); return; }
    var body = { principal_id: principal, kind: f.kind };
    if ((f.team || "").trim()) body.team = f.team.trim();
    var daily = parseFloat(String(f.daily).replace(/[^0-9.]/g, ""));
    if (!isNaN(daily) && String(f.daily).trim()) body.daily_usd = daily;
    var rpm = parseInt(String(f.rpm).replace(/[^0-9]/g, ""), 10);
    if (!isNaN(rpm) && String(f.rpm).trim()) body.rpm = rpm;
    state.mintError = "";
    api("POST", "/v1/admin/keys", body).then(function (resp) {
      state.mintOpen = false;
      state.reveal = { token: resp.token, prefix: resp.token_prefix, principal: principal };
      state.revealCopied = false; state.revealConfirmed = false;
      state.mintForm = { principal: "", kind: "service", team: "", daily: "", rpm: "" };
      renderOverlays();
      return api("GET", "/v1/admin/keys");
    }).then(function (k) { state.keys = (k && k.keys) || state.keys; if (state.route === "keys") renderRoot(); })
      .catch(function (err) { state.mintError = err.message || "Could not mint the key."; renderOverlays(); });
  }
  function closeReveal() {
    if (!state.revealConfirmed) return;
    state.reveal = null;
    toast("Key saved. The secret is now hidden for good.");
    renderOverlays();
    return api("GET", "/v1/admin/activity").then(function (a) { state.activity = (a && a.actions) || state.activity; });
  }
  function doCreateAgent() {
    var f = state.agentForm;
    var name = (f.name || "").trim();
    if (!name) { state.agentError = "Enter a name for the agent."; renderOverlays(); return; }
    var body = { name: name, method: f.method };
    if (f.method === "web") {
      var domain = (f.domain || "").trim();
      if (!domain) { state.agentError = "did:web needs a domain."; renderOverlays(); return; }
      body.domain = domain;
    }
    state.agentError = "";
    api("POST", "/v1/admin/agents", body).then(function (resp) {
      state.agentOpen = false;
      state.agentForm = { name: "", method: "key", domain: "" };
      state.secret = {
        icon: "i-agent",
        title: "Copy this agent secret now",
        forLabel: "Agent DID",
        forValue: resp.did,
        value: resp.secret_key,
        note: "This is the agent's hybrid keypair (hex). The control plane keeps only the public key; if you lose this, create a new agent."
      };
      state.secretCopied = false; state.secretConfirmed = false;
      renderOverlays();
      return api("GET", "/v1/admin/agents");
    }).then(function (a) { state.agents = (a && a.agents) || state.agents; if (state.route === "agents") renderRoot(); })
      .catch(function (err) { state.agentError = err.message || "Could not create the agent."; renderOverlays(); });
  }
  function doMintToken() {
    var f = state.tokenForm;
    var subject = f.subject || (state.agents[0] && state.agents[0].did);
    if (!subject) { state.tokenError = "Create an agent first."; renderOverlays(); return; }
    var scopes = (f.scopes || "").split("\n").map(function (l) { return l.trim(); }).filter(Boolean).map(function (l) {
      var i = l.indexOf("=");
      return i < 0 ? { action: l } : { action: l.slice(0, i), resource: l.slice(i + 1) };
    });
    if (scopes.length === 0) { state.tokenError = "Add at least one scope."; renderOverlays(); return; }
    var ttl = Math.max(1, parseFloat(f.ttlHours) || 1);
    state.tokenError = "";
    api("POST", "/v1/admin/tokens", { subject_did: subject, scopes: scopes, ttl_seconds: Math.round(ttl * 3600) }).then(function (resp) {
      state.tokenOpen = false;
      state.tokenForm = { subject: "", scopes: "", ttlHours: "1" };
      state.secret = {
        icon: "i-key",
        title: "Copy this capability token now",
        forLabel: "Token",
        forValue: resp.token_id,
        value: resp.token,
        note: "This is a bearer capability: anyone holding it can act within its scope until it expires or is revoked. The control plane does not store it."
      };
      state.secretCopied = false; state.secretConfirmed = false;
      renderOverlays();
      return api("GET", "/v1/admin/tokens");
    }).then(function (t) { state.tokens = (t && t.tokens) || state.tokens; if (state.route === "agents") renderRoot(); })
      .catch(function (err) { state.tokenError = err.message || "Could not mint the token."; renderOverlays(); });
  }
  function revokeTokenAction(id) {
    api("POST", "/v1/admin/tokens/" + encodeURIComponent(id) + "/revoke").then(function () {
      toast("Token revoked.");
      return api("GET", "/v1/admin/tokens");
    }).then(function (t) { state.tokens = (t && t.tokens) || state.tokens; renderRoot(); })
      .catch(function (err) { toast(err.message || "Could not revoke.", "warn"); });
  }

  function revokeKeyAction(id) {
    api("POST", "/v1/admin/keys/" + encodeURIComponent(id) + "/revoke").then(function () {
      toast("Key revoked. Nodes reject it within the refresh interval.");
      return api("GET", "/v1/admin/keys");
    }).then(function (k) { state.keys = (k && k.keys) || state.keys; renderRoot(); })
      .catch(function (err) { toast(err.message || "Could not revoke.", "warn"); });
  }

  function exportAudit() {
    if (!state.audit.jsonl) { toast("Nothing to export yet.", "warn"); return; }
    download("niyam-audit-" + todayStamp() + ".jsonl", state.audit.jsonl, "application/x-ndjson");
    toast("Signed record exported.");
  }
  function exportRecord(id) {
    var r = null;
    for (var i = 0; i < state.records.length; i++) { if (state.records[i].id === id) { r = state.records[i]; break; } }
    if (!r) return;
    download("niyam-entry-" + shortId(r.id) + ".json", r.raw, "application/json");
    toast("Entry exported.");
  }
  function exportEvidence(id) {
    var run = null;
    for (var i = 0; i < state.evidence.length; i++) { if (state.evidence[i].run_id === id) { run = state.evidence[i]; break; } }
    if (!run || !run.jsonl) { toast("Nothing to export.", "warn"); return; }
    download("niyam-evidence-" + shortId(run.run_id) + ".jsonl", run.jsonl, "application/x-ndjson");
    toast("Signed evidence exported.");
  }
  function generateBundle() {
    state.generatingBundle = true; state.complianceError = "";
    renderRoot();
    api("POST", "/v1/admin/compliance/bundle", { framework: state.complianceFramework }).then(function (bundle) {
      state.complianceReport = bundle;
      state.generatingBundle = false;
      toast("Compliance bundle generated and signed.");
      renderRoot();
      return api("GET", "/v1/admin/compliance/history");
    }).then(function (h) {
      if (h) state.complianceHistory = h.reports || state.complianceHistory;
      return api("GET", "/v1/admin/activity");
    }).then(function (a) { if (a) state.activity = a.actions || state.activity; })
      .catch(function (err) {
        state.generatingBundle = false;
        state.complianceError = err.message || "Could not generate the bundle.";
        toast("Bundle generation failed.", "warn");
        renderRoot();
      });
  }
  function downloadBundle() {
    if (!state.complianceReport) { toast("Generate a bundle first.", "warn"); return; }
    var m = state.complianceReport.manifest;
    download("niyam-compliance-" + m.framework_id + "-" + todayStamp() + ".json", JSON.stringify(state.complianceReport, null, 2), "application/json");
    toast("Signed bundle exported.");
  }

  // ── dispatch ──────────────────────────────────────────────────────────────
  var ACT = {
    connect: connect,
    signout: signOut,
    refresh: refresh,
    openEnroll: function () { state.enrollOpen = true; renderOverlays(); },
    closeEnroll: function () { state.enrollOpen = false; renderOverlays(); },
    openMint: function () { state.mintOpen = true; state.mintError = ""; renderOverlays(); },
    closeMint: function () { state.mintOpen = false; state.mintError = ""; renderOverlays(); },
    doMint: doMint,
    copyToken: function () { if (state.reveal) { copy(state.reveal.token, "Secret token copied"); state.revealCopied = true; renderOverlays(); } },
    toggleConfirm: function () { state.revealConfirmed = !state.revealConfirmed; renderOverlays(); },
    closeReveal: closeReveal,
    openAgent: function () { state.agentOpen = true; state.agentError = ""; renderOverlays(); },
    closeAgent: function () { state.agentOpen = false; state.agentError = ""; renderOverlays(); },
    doAgent: doCreateAgent,
    openToken: function () {
      if (state.agents.length === 0) { toast("Create an agent first.", "warn"); return; }
      state.tokenOpen = true; state.tokenError = "";
      state.tokenForm.subject = state.tokenForm.subject || (state.agents[0] && state.agents[0].did) || "";
      renderOverlays();
    },
    closeToken: function () { state.tokenOpen = false; state.tokenError = ""; renderOverlays(); },
    doToken: doMintToken,
    copySecret: function () { if (state.secret) { copy(state.secret.value, "Copied"); state.secretCopied = true; renderOverlays(); } },
    toggleSecretConfirm: function () { state.secretConfirmed = !state.secretConfirmed; renderOverlays(); },
    closeSecret: function () { if (!state.secretConfirmed) return; state.secret = null; toast("Saved. It is now hidden for good."); renderOverlays(); },
    startEdit: function () { state.editing = true; state.draft = state.policySource.source.trim() ? state.policySource.source : POLICY_STARTER; state.policyError = ""; state.policySuccess = ""; state.policyDiagnostics = null; renderRoot(); },
    cancelEdit: function () { state.editing = false; state.draft = ""; state.policyError = ""; state.policyDiagnostics = null; renderRoot(); },
    validatePolicy: validatePolicy,
    publishPolicy: publishPolicy,
    exportAudit: exportAudit,
    clearNodeFilters: function () { state.nodeSearch = ""; state.nodeVerify = "all"; state.nodeStatus = "all"; state.nodePage = 1; renderRoot(); },
    clearAuditFilters: function () { state.auditSearch = ""; state.auditVerdict = "all"; state.auditNode = "all"; state.auditPage = 1; renderRoot(); },
    nodesPrev: function () { state.nodePage = Math.max(1, state.nodePage - 1); patch("nodes-body", renderNodesBody(estate())); },
    nodesNext: function () { state.nodePage = state.nodePage + 1; patch("nodes-body", renderNodesBody(estate())); },
    auditPrev: function () { state.auditPage = Math.max(1, state.auditPage - 1); patch("audit-body", renderAuditBody()); },
    auditNext: function () { state.auditPage = state.auditPage + 1; patch("audit-body", renderAuditBody()); },
    closeRec: function () { state.selRecId = null; renderOverlays(); },
    closeEvidence: function () { state.selEvidenceId = null; renderOverlays(); },
    genBundle: generateBundle,
    downloadBundle: downloadBundle,
    closeControl: function () { state.selControlId = null; renderOverlays(); }
  };
  function patch(id, html) { var el = document.getElementById(id); if (el) el.innerHTML = html; }

  function dispatch(actRaw) {
    var i = actRaw.indexOf(":");
    var verb = i < 0 ? actRaw : actRaw.slice(0, i);
    var arg = i < 0 ? null : actRaw.slice(i + 1);
    if (verb === "nav") { go(arg); return; }
    if (verb === "openNode") { state.selNodeId = arg; state.route = "node"; renderRoot(); return; }
    if (verb === "copyId") { copy(arg, "Node id copied"); return; }
    if (verb === "openRec") { state.selRecId = arg; renderOverlays(); return; }
    if (verb === "exportRec") { exportRecord(arg); return; }
    if (verb === "openEvidence") { state.selEvidenceId = arg; renderOverlays(); return; }
    if (verb === "exportEvidence") { exportEvidence(arg); return; }
    if (verb === "openControl") { state.selControlId = arg; renderOverlays(); return; }
    if (verb === "nodeAudit") { state.auditNode = arg; state.route = "audit"; state.selNodeId = null; renderRoot(); return; }
    if (verb === "revokeToken") { revokeTokenAction(arg); return; }
    if (verb === "revokeKey") { revokeKeyAction(arg); return; }
    if (verb === "loadMore") {
      var step = arg === "nodes" ? 50 : 25;
      state.pageLimit[arg] = (state.pageLimit[arg] || step) + step;
      loadAll();
      return;
    }
    if (ACT[verb]) ACT[verb]();
  }

  // ── event wiring (delegation) ─────────────────────────────────────────────
  document.addEventListener("click", function (ev) {
    var t = ev.target.closest("[data-act]");
    if (!t) return;
    if (t.tagName === "SELECT" || t.tagName === "INPUT" || t.tagName === "TEXTAREA") return;
    var act = t.getAttribute("data-act");
    // A "backdrop:" action fires only when the overlay itself is clicked, so
    // clicks inside the modal (including its own buttons) are never swallowed.
    if (act.indexOf("backdrop:") === 0) {
      if (ev.target !== t) return;
      act = act.slice("backdrop:".length);
    }
    ev.preventDefault();
    dispatch(act);
  });

  document.addEventListener("input", function (ev) {
    var t = ev.target;
    var act = t.getAttribute && t.getAttribute("data-act");
    if (!act) return;
    switch (act) {
      case "tokenInput": state.tokenInput = t.value; state.signinError = ""; break;
      case "nodeSearch": state.nodeSearch = t.value; state.nodePage = 1; patch("nodes-body", renderNodesBody(estate())); break;
      case "auditSearch": state.auditSearch = t.value; state.auditPage = 1; patch("audit-body", renderAuditBody()); break;
      case "policyDraft": state.draft = t.value; break;
      case "mintPrincipal": state.mintForm.principal = t.value; break;
      case "mintTeam": state.mintForm.team = t.value; break;
      case "mintDaily": state.mintForm.daily = t.value; break;
      case "mintRpm": state.mintForm.rpm = t.value; break;
      case "agentName": state.agentForm.name = t.value; break;
      case "agentDomain": state.agentForm.domain = t.value; break;
      case "tokenScopes": state.tokenForm.scopes = t.value; break;
      case "tokenTtl": state.tokenForm.ttlHours = t.value; break;
    }
  });
  document.addEventListener("change", function (ev) {
    var t = ev.target;
    var act = t.getAttribute && t.getAttribute("data-act");
    if (!act) return;
    switch (act) {
      case "nodeVerify": state.nodeVerify = t.value; state.nodePage = 1; patch("nodes-body", renderNodesBody(estate())); break;
      case "nodeStatus": state.nodeStatus = t.value; state.nodePage = 1; patch("nodes-body", renderNodesBody(estate())); break;
      case "auditVerdict": state.auditVerdict = t.value; state.auditPage = 1; patch("audit-body", renderAuditBody()); break;
      case "auditNode": state.auditNode = t.value; state.auditPage = 1; patch("audit-body", renderAuditBody()); break;
      case "mintKind": state.mintForm.kind = t.value; break;
      case "agentMethod": state.agentForm.method = t.value; renderOverlays(); break;
      case "tokenSubject": state.tokenForm.subject = t.value; break;
      case "complianceFramework": state.complianceFramework = t.value; break;
    }
  });
  document.addEventListener("keydown", function (ev) {
    if (ev.key !== "Enter") return;
    var t = ev.target;
    if (t.getAttribute && t.getAttribute("data-enter") === "connect") { ev.preventDefault(); connect(); }
  });

  // ── boot ──────────────────────────────────────────────────────────────────
  function boot() {
    checkReachable().then(function (ok) { state.reachable = ok; if (!state.signedIn) renderRoot(); });
    if (state.token) {
      // Try the stored token; if it still works, go straight in.
      api("GET", "/v1/admin/nodes").then(function () {
        state.signedIn = true; loadAll();
      }).catch(function () {
        sessionStorage.removeItem(TOKEN_KEY); state.token = ""; renderRoot();
      });
    } else {
      renderRoot();
    }
  }
  boot();
})();
