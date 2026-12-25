/* NETSHIELD Interactive Dashboard Controller
 * CSP-safe (no inline handlers), XSS-safe (textContent / strict DOM builders).
 */
(function () {
  "use strict";

  const SECTION_META = {
    overview: ["Network Security Overview", "Live status, metrics, and recent security events"],
    ssrf: ["SSRF Vulnerability Lab", "Compare unvalidated server-side requests with hardened SSRF defenses"],
    lfi: ["LFI Vulnerability Lab", "Sandboxed local file inclusion and canonical path protection"],
    topology: ["Network Topology & Segmentation", "Docker bridge isolation, live IPs, and service health"],
    firewall: ["Firewall & Port Filtering Lab", "Controlled probes and DOCKER-USER iptables policy"],
    ids: ["IDS – Intrusion Detection System", "Signature & behavioral alerts (detect-only)"],
    ips: ["IPS – Controlled Prevention Engine", "Active application-layer policy enforcement vs detect-only"],
    monitoring: ["Network Traffic Monitoring", "Live connection metadata and PCAP capture helper"],
    tests: ["Automated Test Results", "Actual PASS / FAIL / SKIP outcomes from the test runner"],
    documentation: ["Documentation Library", "Architecture, security guides, audit, and final report"],
  };

  let ipsEnabledState = true;
  let currentSection = "overview";
  const inFlight = new Set();

  function el(tag, attrs, text) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (k === "className") node.className = v;
        else if (k === "style") node.setAttribute("style", v);
        else node.setAttribute(k, v);
      }
    }
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearEl(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
  }

  function statusBadge(value) {
    const v = String(value || "").toUpperCase();
    let cls = "badge badge-neutral";
    if (["ALLOWED", "ALLOW", "OPEN", "REACHABLE", "SUCCESS", "PASS", "CLEAN", "ONLINE", "HEALTHY", "RECORDED"].includes(v)) {
      cls = "badge badge-matcha";
    } else if (["BLOCKED", "PREVENTED", "DROP", "FAIL", "HIGH", "CRITICAL", "EXPOSED_RESTRICTED"].includes(v)) {
      cls = "badge badge-danger";
    } else if (["WARNING", "ALERT", "UNREACHABLE", "UNAVAILABLE", "SKIP", "TIMEOUT", "ERROR", "SANDBOX_SAFETY_BLOCK"].includes(v)) {
      cls = "badge badge-warning";
    }
    return el("span", { className: cls }, v || "UNKNOWN");
  }

  function prettyResponse(raw) {
    if (raw === null || raw === undefined || raw === "") return "";
    if (typeof raw !== "string") return JSON.stringify(raw, null, 2);
    try {
      return JSON.stringify(JSON.parse(raw), null, 2);
    } catch (_e) {
      return raw;
    }
  }

  async function safeFetch(key, url, options, button) {
    if (inFlight.has(key)) return null;
    inFlight.add(key);
    const prevText = button ? button.textContent : "";
    if (button) {
      button.disabled = true;
      button.textContent = "Working...";
    }
    try {
      const resp = await fetch(url, options);
      const data = await resp.json();
      return { ok: resp.ok, status: resp.status, data };
    } catch (err) {
      return { ok: false, status: 0, data: { status: "error", message: "Network error: " + err.message } };
    } finally {
      inFlight.delete(key);
      if (button) {
        button.disabled = false;
        button.textContent = prevText;
      }
    }
  }

  function switchSection(name) {
    if (!SECTION_META[name]) name = "overview";
    currentSection = name;
    document.querySelectorAll(".view-panel").forEach((p) => {
      p.classList.toggle("active", p.id === "view-" + name);
    });
    document.querySelectorAll(".sidebar-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.section === name);
    });
    document.getElementById("topbar-heading").textContent = SECTION_META[name][0];
    document.getElementById("topbar-sub").textContent = SECTION_META[name][1];

    if (name === "overview") loadOverview();
    if (name === "topology") loadTopology();
    if (name === "firewall") loadFirewall();
    if (name === "ids" || name === "ips") loadIdsIps();
    if (name === "monitoring") loadMonitoring();
    if (name === "tests") loadTests();
    if (name === "documentation") loadDocs();
  }

  // ---------------- Overview ----------------
  async function loadOverview() {
    const res = await safeFetch("overview", "/api/overview");
    if (!res || !res.data) return;
    const d = res.data;

    document.getElementById("top-app-status").textContent = "App: Online";
    const apiBadge = document.getElementById("top-api-status");
    const apiOnline = d.status && d.status.internal_api === "online";
    apiBadge.textContent = apiOnline ? "Internal API: Online" : "Internal API: Unreachable";
    apiBadge.className = apiOnline ? "badge badge-matcha" : "badge badge-warning";

    const m = d.metrics || {};
    document.getElementById("kpi-allowed").textContent = m.allowed_count ?? 0;
    document.getElementById("kpi-blocked").textContent = m.blocked_count ?? 0;
    document.getElementById("kpi-ids").textContent = d.ids_alerts ?? 0;
    ipsEnabledState = Boolean(d.ips_enabled);
    document.getElementById("kpi-ips").textContent = ipsEnabledState ? "Active" : "Detect-Only";
    document.getElementById("kpi-ips").style.color = ipsEnabledState ? "var(--matcha)" : "var(--warning)";
    document.getElementById("overview-source").textContent =
      d.status && d.status.data_source === "live-docker-api"
        ? "Live Docker Engine API"
        : "Live TCP probes + Compose metadata";

    const portsBox = document.getElementById("overview-ports");
    clearEl(portsBox);
    const ports = (d.topology_summary && d.topology_summary.ports) || {};
    const table = el("table");
    const thead = el("thead");
    const hrow = el("tr");
    ["Port", "Service", "Expected", "Live State"].forEach((h) => hrow.appendChild(el("th", null, h)));
    thead.appendChild(hrow);
    table.appendChild(thead);
    const tbody = el("tbody");
    ["8000", "8001", "8002"].forEach((p) => {
      const info = ports[p];
      if (!info) return;
      const tr = el("tr");
      tr.appendChild(el("td", null, ":" + p));
      tr.appendChild(el("td", null, info.service));
      const expTd = el("td");
      expTd.appendChild(statusBadge(info.expected_policy));
      tr.appendChild(expTd);
      const actTd = el("td");
      actTd.appendChild(statusBadge(info.decision));
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    const wrap = el("div", { className: "table-wrap" });
    wrap.appendChild(table);
    portsBox.appendChild(wrap);

    const eventsBody = document.getElementById("overview-events-body");
    clearEl(eventsBody);
    const events = d.recent_events || [];
    if (!events.length) {
      const tr = el("tr");
      tr.appendChild(el("td", { colspan: "6", className: "muted" }, "No events recorded yet. Run a lab test to populate live telemetry."));
      eventsBody.appendChild(tr);
      return;
    }
    events.forEach((ev) => {
      const tr = el("tr");
      tr.appendChild(el("td", null, ev.time));
      tr.appendChild(el("td", null, ev.category.toUpperCase()));
      tr.appendChild(el("td", null, ev.mode));
      const resTd = el("td");
      resTd.appendChild(statusBadge(ev.result));
      tr.appendChild(resTd);
      tr.appendChild(el("td", null, ev.destination));
      tr.appendChild(el("td", null, ev.details));
      eventsBody.appendChild(tr);
    });
  }

  // ---------------- SSRF Lab ----------------
  async function initSsrfPresets() {
    const res = await safeFetch("ssrf-cfg", "/api/ssrf-config");
    if (!res || !res.data) return;
    const container = document.getElementById("ssrf-presets");
    clearEl(container);
    (res.data.sample_targets || []).forEach((item) => {
      const chip = el("button", { type: "button", className: "preset-chip" }, item.label);
      chip.addEventListener("click", () => {
        document.getElementById("ssrf-url").value = item.url;
      });
      container.appendChild(chip);
    });
  }

  async function runSsrfTest(mode, btn) {
    const urlVal = document.getElementById("ssrf-url").value.trim();
    const policy = document.getElementById("ssrf-policy").value;
    const allowlist = document.getElementById("ssrf-allowlist").value;
    const box = document.getElementById("ssrf-result");
    box.style.display = "block";
    clearEl(box);
    box.appendChild(el("p", { className: "muted" }, "Executing " + mode + " SSRF test..."));

    const res = await safeFetch(
      "ssrf-" + mode,
      "/api/ssrf-test",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mode, url: urlVal, policy, allowed_hosts: allowlist }),
      },
      btn
    );
    clearEl(box);
    if (!res) return;
    const d = res.data || {};
    const meta = el("div", { className: "meta-row" });
    meta.appendChild(statusBadge(d.security_decision || d.status));
    meta.appendChild(el("span", { className: "badge badge-neutral" }, "Mode: " + mode.toUpperCase()));
    if (d.http_status !== null && d.http_status !== undefined) {
      meta.appendChild(el("span", { className: "badge badge-neutral" }, "HTTP " + d.http_status));
    }
    if (d.elapsed_ms !== undefined) {
      meta.appendChild(el("span", { className: "badge badge-neutral" }, d.elapsed_ms + " ms"));
    }
    meta.appendChild(el("span", { className: "badge badge-matcha" }, "LIVE EXECUTION"));
    box.appendChild(meta);

    box.appendChild(el("p", { style: "margin:6px 0;font-weight:600;" }, d.message || d.error || "Completed."));
    if (d.target || d.target_url) {
      box.appendChild(el("div", { className: "muted" }, "Target: " + (d.target_url || d.target)));
    }
    if (d.pinned_ip) {
      box.appendChild(el("div", { className: "muted" }, "Pinned Validated IP: " + d.pinned_ip));
    }
    if (Array.isArray(d.checks_passed) && d.checks_passed.length) {
      const ul = el("ul", { className: "muted", style: "margin:8px 0 0;padding-left:18px;" });
      d.checks_passed.forEach((c) => ul.appendChild(el("li", null, c)));
      box.appendChild(ul);
    }
    if (d.explanation || d.weakness) {
      box.appendChild(el("p", { className: "muted", style: "margin:8px 0 0;" }, d.explanation || d.weakness));
    }
    if (d.response) {
      box.appendChild(el("pre", null, prettyResponse(d.response)));
    }
    loadOverview();
  }

  // ---------------- LFI Lab ----------------
  async function initLfiPresets() {
    const res = await safeFetch("lfi-cfg", "/api/lfi-files");
    if (!res || !res.data) return;
    const container = document.getElementById("lfi-presets");
    clearEl(container);
    (res.data.sample_payloads || []).forEach((item) => {
      const chip = el("button", { type: "button", className: "preset-chip" }, item.label);
      chip.addEventListener("click", () => {
        document.getElementById("lfi-file").value = item.file;
      });
      container.appendChild(chip);
    });
  }

  async function runLfiTest(mode, btn) {
    const fileVal = document.getElementById("lfi-file").value;
    const box = document.getElementById("lfi-result");
    box.style.display = "block";
    clearEl(box);
    box.appendChild(el("p", { className: "muted" }, "Testing LFI payload in " + mode + " mode..."));

    const res = await safeFetch(
      "lfi-" + mode,
      "/api/lfi-test",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mode, file: fileVal }),
      },
      btn
    );
    clearEl(box);
    if (!res) return;
    const d = res.data || {};
    const meta = el("div", { className: "meta-row" });
    meta.appendChild(statusBadge(d.security_decision || d.status));
    meta.appendChild(el("span", { className: "badge badge-neutral" }, "Mode: " + mode.toUpperCase()));
    meta.appendChild(el("span", { className: "badge badge-neutral" }, "HTTP " + res.status));
    if (d.resolved_scope) {
      meta.appendChild(el("span", { className: "badge badge-neutral" }, d.resolved_scope));
    }
    box.appendChild(meta);
    box.appendChild(el("p", { style: "margin:6px 0;font-weight:600;" }, d.message || d.error || "Done."));
    if (d.sandbox_note || d.weakness) {
      box.appendChild(el("p", { className: "muted", style: "margin:4px 0;" }, d.sandbox_note || d.weakness));
    }
    if (d.content) {
      box.appendChild(el("pre", null, d.content));
    }
    loadOverview();
  }

  // ---------------- Network Topology ----------------
  function buildTopologySvg(data) {
    const ns = "http://www.w3.org/2000/svg";
    const s = (tag, attrs, text) => {
      const n = document.createElementNS(ns, tag);
      for (const [k, v] of Object.entries(attrs || {})) n.setAttribute(k, v);
      if (text !== undefined) n.textContent = text;
      return n;
    };
    const svg = s("svg", { viewBox: "0 0 820 260", class: "topology-svg", role: "img", "aria-label": "Interactive Network Topology" });

    // Zone boxes
    svg.appendChild(s("rect", { x: 16, y: 18, width: 230, height: 220, rx: 10, fill: "#0F1A33", stroke: "#253657", "stroke-dasharray": "5 4" }));
    svg.appendChild(s("text", { x: 30, y: 40, fill: "#A8B3C9", "font-size": 11, "font-weight": 700 }, "EXTERNAL / CLIENT"));

    svg.appendChild(s("rect", { x: 274, y: 18, width: 236, height: 220, rx: 10, fill: "#0F1A33", stroke: "#E879A8", "stroke-dasharray": "5 4" }));
    svg.appendChild(s("text", { x: 288, y: 40, fill: "#E879A8", "font-size": 11, "font-weight": 700 }, "FRONTEND BRIDGE"));

    svg.appendChild(s("rect", { x: 540, y: 18, width: 264, height: 220, rx: 10, fill: "#0F1A33", stroke: "#A3C98B", "stroke-dasharray": "5 4" }));
    svg.appendChild(s("text", { x: 554, y: 40, fill: "#A3C98B", "font-size": 11, "font-weight": 700 }, "BACKEND (internal: true)"));

    // Nodes
    svg.appendChild(s("rect", { x: 46, y: 92, width: 170, height: 74, rx: 8, fill: "#15223C", stroke: "#324872" }));
    svg.appendChild(s("text", { x: 131, y: 122, "text-anchor": "middle", fill: "#F4F6FC", "font-size": 13, "font-weight": 700 }, "User / Browser"));
    svg.appendChild(s("text", { x: 131, y: 142, "text-anchor": "middle", fill: "#A8B3C9", "font-size": 11 }, "HTTP localhost:5001"));

    svg.appendChild(s("rect", { x: 302, y: 80, width: 180, height: 100, rx: 8, fill: "#15223C", stroke: "#E879A8", "stroke-width": 1.6 }));
    svg.appendChild(s("text", { x: 392, y: 108, "text-anchor": "middle", fill: "#F4F6FC", "font-size": 13, "font-weight": 700 }, "netshield-app"));
    svg.appendChild(s("text", { x: 392, y: 128, "text-anchor": "middle", fill: "#A8B3C9", "font-size": 10.5 }, "Flask :5000 (host :5001)"));
    svg.appendChild(s("text", { x: 392, y: 146, "text-anchor": "middle", fill: "#E879A8", "font-size": 10.5 }, "IP: " + (data.app_ip || "dynamic")));
    svg.appendChild(s("text", { x: 392, y: 164, "text-anchor": "middle", fill: "#A8B3C9", "font-size": 9.5 }, "SSRF · LFI · IDS/IPS"));

    svg.appendChild(s("rect", { x: 568, y: 66, width: 208, height: 128, rx: 8, fill: "#15223C", stroke: "#A3C98B", "stroke-width": 1.6 }));
    svg.appendChild(s("text", { x: 672, y: 92, "text-anchor": "middle", fill: "#F4F6FC", "font-size": 13, "font-weight": 700 }, "netshield-internal-api"));
    svg.appendChild(s("text", { x: 672, y: 112, "text-anchor": "middle", fill: "#A3C98B", "font-size": 10.5 }, "IP: " + (data.internal_api_ip || "unresolved")));

    const p8000 = data.ports["8000"] || {};
    const p8001 = data.ports["8001"] || {};
    const p8002 = data.ports["8002"] || {};
    svg.appendChild(s("text", { x: 672, y: 136, "text-anchor": "middle", fill: p8000.reachable ? "#A3C98B" : "#FCD34D", "font-size": 10.5 }, ":8000 API -> " + (p8000.decision || "N/A")));
    svg.appendChild(s("text", { x: 672, y: 155, "text-anchor": "middle", fill: p8001.reachable ? "#FCA5A5" : "#A3C98B", "font-size": 10.5 }, ":8001 Restricted -> " + (p8001.decision || "N/A")));
    svg.appendChild(s("text", { x: 672, y: 174, "text-anchor": "middle", fill: p8002.reachable ? "#A3C98B" : "#FCD34D", "font-size": 10.5 }, ":8002 Permitted -> " + (p8002.decision || "N/A")));

    // Links
    svg.appendChild(s("line", { x1: 216, y1: 129, x2: 300, y2: 129, stroke: "#A3C98B", "stroke-width": 2 }));
    svg.appendChild(s("text", { x: 258, y: 120, "text-anchor": "middle", fill: "#A3C98B", "font-size": 9.5, "font-weight": 700 }, "5001->5000"));

    svg.appendChild(s("line", { x1: 482, y1: 129, x2: 566, y2: 129, stroke: "#F59E0B", "stroke-width": 2, "stroke-dasharray": "6 4" }));
    svg.appendChild(s("text", { x: 524, y: 118, "text-anchor": "middle", fill: "#FCD34D", "font-size": 9.5, "font-weight": 700 }, "DOCKER-USER"));
    svg.appendChild(s("text", { x: 524, y: 146, "text-anchor": "middle", fill: "#A8B3C9", "font-size": 9 }, "iptables filter"));
    return svg;
  }

  async function loadTopology() {
    const res = await safeFetch("topo", "/api/network/topology");
    if (!res || !res.data) return;
    const d = res.data;
    document.getElementById("topo-honesty-note").textContent = d.honesty_note;
    const vis = document.getElementById("topo-visual");
    clearEl(vis);
    vis.appendChild(buildTopologySvg(d));

    const cBody = document.getElementById("topo-containers-body");
    clearEl(cBody);
    (d.containers || []).forEach((c) => {
      const tr = el("tr");
      tr.appendChild(el("td", null, c.name));
      const st = el("td");
      st.appendChild(statusBadge(c.state));
      tr.appendChild(st);
      const netStr = Object.entries(c.networks || {})
        .map(([k, v]) => k + ": " + v.ip)
        .join(" | ");
      tr.appendChild(el("td", null, netStr || "none"));
      tr.appendChild(el("td", null, c.source));
      cBody.appendChild(tr);
    });

    const nBody = document.getElementById("topo-networks-body");
    clearEl(nBody);
    (d.networks || []).forEach((n) => {
      const tr = el("tr");
      tr.appendChild(el("td", null, n.name));
      tr.appendChild(el("td", null, n.driver));
      tr.appendChild(el("td", null, n.internal ? "Yes" : "No"));
      tr.appendChild(el("td", null, n.subnet + " / " + n.gateway));
      nBody.appendChild(tr);
    });
  }

  // ---------------- Firewall ----------------
  async function loadFirewall() {
    const res = await safeFetch("fw", "/api/firewall/overview");
    if (!res || !res.data) return;
    const rulesBody = document.getElementById("fw-rules-body");
    clearEl(rulesBody);
    (res.data.rules || []).forEach((r) => {
      const tr = el("tr");
      tr.appendChild(el("td", null, r.id));
      tr.appendChild(el("td", null, r.chain));
      tr.appendChild(el("td", null, r.source));
      tr.appendChild(el("td", null, r.destination));
      tr.appendChild(el("td", null, r.port + "/" + r.protocol));
      const dTd = el("td");
      dTd.appendChild(statusBadge(r.action.includes("DROP") ? "BLOCKED" : "ALLOWED"));
      tr.appendChild(dTd);
      tr.appendChild(el("td", null, r.reason));
      rulesBody.appendChild(tr);
    });

    const logsBody = document.getElementById("fw-logs-body");
    clearEl(logsBody);
    const logs = res.data.recent_logs || [];
    if (!logs.length) {
      const tr = el("tr");
      tr.appendChild(el("td", { colspan: "6", className: "muted" }, "No firewall probes recorded yet."));
      logsBody.appendChild(tr);
      return;
    }
    logs.forEach((l) => {
      const tr = el("tr");
      tr.appendChild(el("td", null, l.time));
      tr.appendChild(el("td", null, l.source_ip));
      tr.appendChild(el("td", null, l.destination));
      tr.appendChild(el("td", null, l.port ?? "-"));
      const dTd = el("td");
      dTd.appendChild(statusBadge(l.result));
      tr.appendChild(dTd);
      tr.appendChild(el("td", null, l.details));
      logsBody.appendChild(tr);
    });
  }

  async function runFirewallProbe(port, btn) {
    const box = document.getElementById("fw-test-result");
    box.style.display = "block";
    clearEl(box);
    box.appendChild(el("p", { className: "muted" }, "Probing internal-api TCP port " + port + "..."));
    const res = await safeFetch(
      "fw-probe-" + port,
      "/api/firewall/test",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ port: Number(port) }),
      },
      btn
    );
    clearEl(box);
    if (!res) return;
    const d = res.data || {};
    const meta = el("div", { className: "meta-row" });
    meta.appendChild(statusBadge(d.decision || d.status));
    meta.appendChild(el("span", { className: "badge badge-neutral" }, "Port " + d.port + "/TCP"));
    meta.appendChild(el("span", { className: "badge badge-neutral" }, "Expected: " + (d.expected_policy || "-")));
    box.appendChild(meta);
    box.appendChild(el("p", { style: "margin:6px 0;font-weight:600;" }, d.reason || d.message || "Completed."));
    box.appendChild(el("div", { className: "muted" }, "Source: " + (d.source_ip || "-") + " -> Destination: " + (d.destination_ip || "-")));
    loadFirewall();
  }

  // ---------------- IDS & IPS ----------------
  async function loadIdsIps() {
    const res = await safeFetch("ids-ips", "/api/ids-ips/summary");
    if (!res || !res.data) return;
    const { ids, ips, rules } = res.data;

    document.getElementById("ids-total-count").textContent = ids.total_alerts;
    document.getElementById("ips-total-count").textContent = ips.total_actions;
    ipsEnabledState = Boolean(ips.enabled);
    const badge = document.getElementById("ips-mode-badge");
    badge.textContent = ipsEnabledState ? "Active Prevention" : "Detect-Only";
    badge.className = ipsEnabledState ? "badge badge-matcha" : "badge badge-warning";

    const rBody = document.getElementById("ids-rules-body");
    clearEl(rBody);
    (rules || []).forEach((r) => {
      const tr = el("tr");
      tr.appendChild(el("td", null, r.id));
      tr.appendChild(el("td", null, r.name));
      const sv = el("td");
      sv.appendChild(statusBadge(r.severity));
      tr.appendChild(sv);
      tr.appendChild(el("td", null, r.category));
      tr.appendChild(el("td", null, r.description));
      rBody.appendChild(tr);
    });

    const aBody = document.getElementById("ids-alerts-body");
    clearEl(aBody);
    if (!ids.recent_alerts.length) {
      const tr = el("tr");
      tr.appendChild(el("td", { colspan: "5", className: "muted" }, "No IDS alerts recorded yet."));
      aBody.appendChild(tr);
    } else {
      ids.recent_alerts.forEach((a) => {
        const tr = el("tr");
        tr.appendChild(el("td", null, a.time));
        const sv = el("td");
        sv.appendChild(statusBadge(a.severity));
        tr.appendChild(sv);
        tr.appendChild(el("td", null, a.source_ip));
        tr.appendChild(el("td", null, a.destination));
        tr.appendChild(el("td", null, a.details));
        aBody.appendChild(tr);
      });
    }

    const pBody = document.getElementById("ips-actions-body");
    clearEl(pBody);
    if (!ips.recent_actions.length) {
      const tr = el("tr");
      tr.appendChild(el("td", { colspan: "5", className: "muted" }, "No IPS prevention actions recorded yet."));
      pBody.appendChild(tr);
    } else {
      ips.recent_actions.forEach((a) => {
        const tr = el("tr");
        tr.appendChild(el("td", null, a.time));
        tr.appendChild(el("td", null, a.source_ip));
        tr.appendChild(el("td", null, a.destination));
        const ac = el("td");
        ac.appendChild(statusBadge(a.result));
        tr.appendChild(ac);
        tr.appendChild(el("td", null, a.details));
        pBody.appendChild(tr);
      });
    }
  }

  async function runIdsInspect(btn) {
    const destination = document.getElementById("ids-dest").value.trim();
    const payload = document.getElementById("ids-payload").value.trim();
    const port = document.getElementById("ids-port").value.trim();
    const box = document.getElementById("ids-inspect-result");
    box.style.display = "block";
    clearEl(box);

    const res = await safeFetch(
      "ids-inspect",
      "/api/ids-ips/inspect",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ destination, payload, port: port ? Number(port) : null }),
      },
      btn
    );
    if (!res) return;
    const d = res.data || {};
    const meta = el("div", { className: "meta-row" });
    meta.appendChild(statusBadge(d.ids_decision));
    meta.appendChild(el("span", { className: "badge badge-neutral" }, "Alerts: " + (d.alert_count ?? 0)));
    meta.appendChild(statusBadge(d.ips_decision));
    box.appendChild(meta);
    if (Array.isArray(d.alerts) && d.alerts.length) {
      const ul = el("ul", { className: "muted", style: "margin:8px 0 0;padding-left:18px;" });
      d.alerts.forEach((a) => ul.appendChild(el("li", null, "[" + a.rule_id + "] " + a.name + " (" + a.severity + ")")));
      box.appendChild(ul);
    } else {
      box.appendChild(el("p", { className: "muted", style: "margin:6px 0 0;" }, "No IDS rules matched this input."));
    }
    loadIdsIps();
  }

  async function toggleIps(btn) {
    const res = await safeFetch(
      "ips-toggle",
      "/api/ids-ips/toggle",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ enabled: !ipsEnabledState }),
      },
      btn
    );
    if (res && res.ok) loadIdsIps();
  }

  async function runIpsDemo(btn) {
    const out = document.getElementById("ips-demo-output");
    clearEl(out);
    const res = await safeFetch("ips-demo", "/api/ids-ips/demo", { method: "POST" }, btn);
    if (!res || !res.data) return;
    const d = res.data;
    out.appendChild(el("p", { className: "muted" }, d.note));
    const list = el("div", { className: "step-list" });
    (d.steps || []).forEach((s) => {
      const item = el("div", { className: "step-item" });
      item.appendChild(el("div", { className: "step-num" }, s.step));
      const body = el("div");
      body.appendChild(el("strong", null, s.label + " — " + s.target));
      body.appendChild(el("div", { className: "muted" }, s.explanation));
      item.appendChild(body);
      const badges = el("div", { style: "display:flex;gap:6px;flex-wrap:wrap;justify-content:flex-end;" });
      badges.appendChild(el("span", { className: "badge badge-warning" }, "IDS: " + s.ids_result));
      badges.appendChild(statusBadge(s.ips_result));
      item.appendChild(badges);
      list.appendChild(item);
    });
    out.appendChild(list);
    loadIdsIps();
  }

  // ---------------- Monitoring ----------------
  async function loadMonitoring() {
    const res = await safeFetch("mon", "/api/monitoring/traffic");
    if (!res || !res.data) return;
    document.getElementById("mon-honesty-note").textContent = res.data.honesty_note;
    const body = document.getElementById("mon-body");
    clearEl(body);
    const records = res.data.records || [];
    if (!records.length) {
      const tr = el("tr");
      tr.appendChild(el("td", { colspan: "8", className: "muted" }, "No traffic metadata recorded yet."));
      body.appendChild(tr);
      return;
    }
    records.forEach((r) => {
      const tr = el("tr");
      tr.appendChild(el("td", null, r.time));
      tr.appendChild(el("td", null, r.protocol));
      tr.appendChild(el("td", null, r.source));
      tr.appendChild(el("td", null, r.destination));
      tr.appendChild(el("td", null, r.port ?? "-"));
      tr.appendChild(el("td", null, r.state));
      const sp = el("td");
      sp.appendChild(statusBadge(r.suspicious ? "WARNING" : "CLEAN"));
      tr.appendChild(sp);
      tr.appendChild(el("td", null, r.note));
      body.appendChild(tr);
    });
  }

  // ---------------- Tests ----------------
  async function loadTests() {
    const res = await safeFetch("tests", "/api/tests/results");
    if (!res || !res.data) return;
    const d = res.data;
    const sum = d.summary || {};
    const sumBox = document.getElementById("tests-summary");
    clearEl(sumBox);
    const row = el("div", { className: "meta-row" });
    row.appendChild(el("span", { className: "badge badge-neutral" }, "Total: " + (sum.total ?? 0)));
    row.appendChild(el("span", { className: "badge badge-matcha" }, "PASS: " + (sum.passed ?? 0)));
    row.appendChild(el("span", { className: "badge badge-danger" }, "FAIL: " + (sum.failed ?? 0)));
    row.appendChild(el("span", { className: "badge badge-warning" }, "SKIP: " + (sum.skipped ?? 0)));
    sumBox.appendChild(row);
    if (d.message) sumBox.appendChild(el("p", { className: "muted" }, d.message));

    const body = document.getElementById("tests-body");
    clearEl(body);
    const list = d.tests || [];
    if (!list.length) {
      const tr = el("tr");
      tr.appendChild(el("td", { colspan: "4", className: "muted" }, "Run `python tests/run_all.py` on a Python/Docker host to generate actual PASS/FAIL results."));
      body.appendChild(tr);
      return;
    }
    list.forEach((t) => {
      const tr = el("tr");
      tr.appendChild(el("td", null, t.suite || "-"));
      tr.appendChild(el("td", null, t.name || "-"));
      const st = el("td");
      st.appendChild(statusBadge(t.status));
      tr.appendChild(st);
      tr.appendChild(el("td", null, t.details || ""));
      body.appendChild(tr);
    });
  }

  // ---------------- Documentation ----------------
  async function loadDocs() {
    const res = await safeFetch("docs-list", "/api/docs");
    if (!res || !res.data) return;
    const list = document.getElementById("doc-list");
    clearEl(list);
    (res.data.docs || []).forEach((doc, idx) => {
      const btn = el("button", { type: "button", className: "doc-item" + (idx === 0 ? " active" : "") }, doc.title);
      btn.addEventListener("click", () => {
        document.querySelectorAll(".doc-item").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        openDoc(doc.id);
      });
      list.appendChild(btn);
    });
    if (res.data.docs && res.data.docs.length) openDoc(res.data.docs[0].id);
  }

  async function openDoc(docId) {
    const viewer = document.getElementById("doc-content");
    viewer.textContent = "Loading document...";
    const res = await safeFetch("doc-" + docId, "/api/docs/" + encodeURIComponent(docId));
    if (!res || !res.ok) {
      viewer.textContent = "Document not available.";
      return;
    }
    viewer.textContent = res.data.content || "";
  }

  // ---------------- Wire Events ----------------
  document.addEventListener("DOMContentLoaded", () => {
    document.querySelectorAll(".sidebar-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchSection(btn.dataset.section));
    });
    document.querySelectorAll("[data-nav]").forEach((btn) => {
      btn.addEventListener("click", () => switchSection(btn.dataset.nav));
    });
    document.getElementById("btn-refresh-global").addEventListener("click", () => switchSection(currentSection));
    document.getElementById("btn-ssrf-vuln").addEventListener("click", (e) => runSsrfTest("vulnerable", e.currentTarget));
    document.getElementById("btn-ssrf-prot").addEventListener("click", (e) => runSsrfTest("protected", e.currentTarget));
    document.getElementById("btn-lfi-vuln").addEventListener("click", (e) => runLfiTest("vulnerable", e.currentTarget));
    document.getElementById("btn-lfi-prot").addEventListener("click", (e) => runLfiTest("protected", e.currentTarget));
    document.getElementById("btn-refresh-topo").addEventListener("click", loadTopology);
    document.querySelectorAll("[data-fw-port]").forEach((btn) => {
      btn.addEventListener("click", (e) => runFirewallProbe(e.currentTarget.dataset.fwPort, e.currentTarget));
    });
    document.getElementById("btn-ids-inspect").addEventListener("click", (e) => runIdsInspect(e.currentTarget));
    document.getElementById("btn-ips-toggle").addEventListener("click", (e) => toggleIps(e.currentTarget));
    document.getElementById("btn-ips-demo").addEventListener("click", (e) => runIpsDemo(e.currentTarget));
    document.getElementById("btn-refresh-mon").addEventListener("click", loadMonitoring);
    document.getElementById("btn-refresh-tests").addEventListener("click", loadTests);

    initSsrfPresets();
    initLfiPresets();

    const initial = document.body.dataset.initialSection || "overview";
    switchSection(initial);
  });
})();
