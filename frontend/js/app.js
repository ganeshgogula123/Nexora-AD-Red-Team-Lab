(() => {
  "use strict";

  const MODULES = [
    { id: "overview", group: "Command", label: "Executive Overview", icon: "◈", title: "Executive Overview", sub: "Key metrics, risk breakdown & quick status" },
    { id: "architecture", group: "Command", label: "Project Architecture", icon: "⬡", title: "Project Architecture", sub: "Isolated Docker dashboard vs. non-routed AD lab network" },
    { id: "ad-lab", group: "Command", label: "AD Lab Architecture", icon: "⛨", title: "Active Directory Lab Architecture", sub: "OUs, groups, SPNs, admins & 16 GB / 8 GB / Standard builds" },
    { id: "graph", group: "Attack Paths", label: "Attack Path Visualizer", icon: "⤳", title: "Interactive Attack-Path Graph", sub: "BloodHound-compatible model of nexora.local" },
    { id: "path-a", group: "Attack Paths", label: "Attack Path A", icon: "A", title: "Path A — Credential Exposure", sub: "Intermediate · hr.ananya → Deploy$ → svc_deploy → DA" },
    { id: "path-b", group: "Attack Paths", label: "Attack Path B", icon: "B", title: "Path B — Kerberoasting", sub: "Advanced · hr.ananya → svc_sql TGS → SRV-APP01 → DA" },
    { id: "path-c", group: "Attack Paths", label: "Attack Path C", icon: "C", title: "Path C — ACL GenericAll", sub: "Expert · it.priya → Helpdesk → adm_srvops → DA" },
    { id: "mitre", group: "Security", label: "MITRE ATT&CK Mapping", icon: "▤", title: "MITRE ATT&CK Mapping", sub: "Enterprise techniques mapped to lab stages & controls" },
    { id: "findings", group: "Security", label: "Security Findings", icon: "⚠", title: "Security Findings", sub: "Detailed vulnerabilities with CVSS, impact & root cause" },
    { id: "risk", group: "Security", label: "Risk Assessment", icon: "◔", title: "Risk Assessment", sub: "CVSS distribution & likelihood/impact matrix" },
    { id: "remediation", group: "Security", label: "Remediation Roadmap", icon: "✓", title: "Remediation Recommendations", sub: "Prioritised P0 / P1 / P2 hardening plan" },
    { id: "evidence", group: "Assurance", label: "Evidence & Verification", icon: "◎", title: "Evidence & Verification", sub: "Honest split: Static / Simulated / App vs. Pending Live Lab" },
    { id: "docs", group: "Assurance", label: "Technical Documentation", icon: "☰", title: "Technical Documentation", sub: "Offline reader for manuals, audit & guides" },
    { id: "reports", group: "Assurance", label: "Reports", icon: "⤓", title: "Reports & Data Exports", sub: "Download client-ready PDF report & verified JSON models" },
    { id: "about", group: "Assurance", label: "About Nexora", icon: "ℹ", title: "About Nexora Systems", sub: "Objectives, zero-cost policy, disclaimer & license options" },
  ];

  const NODE_POS = {
    u_hr_ananya: { x: 85, y: 120 },
    g_domain_users: { x: 270, y: 65 },
    share_deploy: { x: 475, y: 65 },
    u_svc_deploy: { x: 675, y: 65 },
    u_svc_sql: { x: 450, y: 205 },
    u_it_priya: { x: 85, y: 345 },
    g_helpdesk: { x: 280, y: 345 },
    u_adm_srvops: { x: 485, y: 345 },
    g_server_ops: { x: 745, y: 215 },
    c_srv_app01: { x: 925, y: 215 },
    u_adm_breakglass: { x: 1055, y: 335 },
    g_domain_admins: { x: 1110, y: 120 },
  };

  const state = {
    dataset: null,
    model: null,
    activeModule: "overview",
    graphFilter: "ALL",
    playbackStep: 0,
    severityFilter: "ALL",
    search: "",
    activeDocIndex: 0,
  };

  const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  function initTheme() {
    const meta = document.querySelector('meta[name="color-scheme"]');
    const btn = document.getElementById("themeToggle");
    const systemPref = () => (window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
    const rendered = () => {
      const m = meta.content;
      return m === "light" || m === "dark" ? m : systemPref();
    };
    btn.addEventListener("click", () => {
      const target = rendered() === "dark" ? "light" : "dark";
      if (target === systemPref()) {
        try { localStorage.removeItem("color-scheme"); } catch (_) {}
        meta.content = "light dark";
      } else {
        try { localStorage.setItem("color-scheme", target); } catch (_) {}
        meta.content = target;
      }
    });
    window.addEventListener("storage", (e) => {
      if (e.key === "color-scheme") {
        meta.content = e.newValue === "light" || e.newValue === "dark" ? e.newValue : "light dark";
      }
    });
  }

  function buildNav() {
    const nav = document.getElementById("navList");
    const groups = [...new Set(MODULES.map((m) => m.group))];
    nav.innerHTML = groups.map((g) => {
      const items = MODULES.filter((m) => m.group === g)
        .map((m) => `<button type="button" class="nav-btn" data-mod="${m.id}" aria-current="${m.id === state.activeModule ? "page" : "false"}"><span aria-hidden="true">${m.icon}</span><span>${esc(m.label)}</span></button>`)
        .join("");
      return `<div class="nav-group">${esc(g)}</div>${items}`;
    }).join("");
    nav.querySelectorAll(".nav-btn").forEach((b) => {
      b.addEventListener("click", () => {
        navigate(b.dataset.mod);
        closeSidebar();
      });
    });
  }

  function openSidebar() {
    document.getElementById("sidebar").classList.add("open");
    document.getElementById("backdrop").hidden = false;
    document.getElementById("menuBtn").setAttribute("aria-expanded", "true");
  }
  function closeSidebar() {
    document.getElementById("sidebar").classList.remove("open");
    if (document.getElementById("nodeDrawer").hidden) document.getElementById("backdrop").hidden = true;
    document.getElementById("menuBtn").setAttribute("aria-expanded", "false");
  }

  function showNodeDrawer(nodeId) {
    const node = state.model.nodes.find((n) => n.id === nodeId);
    if (!node) return;
    const edges = state.model.edges.filter((e) => e.source === nodeId || e.target === nodeId);
    document.getElementById("drawerTitle").textContent = node.label;
    document.getElementById("drawerBody").innerHTML = `
      <p><strong>Type:</strong> ${esc(node.type)}<br>
      <strong>ID:</strong> <code>${esc(node.id)}</code><br>
      <strong>Paths:</strong> ${(node.path || []).map((p) => `<span class="badge b-info">${esc(p)}</span>`).join(" ")}</p>
      ${node.ou ? `<p><strong>OU:</strong> ${esc(node.ou)}</p>` : ""}
      ${node.spn ? `<p><strong>SPN:</strong> <code>${esc(node.spn)}</code></p>` : ""}
      ${node.unconstrained_delegation ? `<p><span class="badge b-critical">Unconstrained Delegation Enabled</span></p>` : ""}
      <h3>Connected Relationships (${edges.length})</h3>
      <ul>${edges.map((e) => `<li><code>${esc(e.source)}</code> —[${esc(e.label)}${e.mitre ? ` · ${esc(e.mitre)}` : ""}]→ <code>${esc(e.target)}</code></li>`).join("")}</ul>
    `;
    document.getElementById("nodeDrawer").hidden = false;
    document.getElementById("backdrop").hidden = false;
  }

  function hideDrawer() {
    document.getElementById("nodeDrawer").hidden = true;
    if (!document.getElementById("sidebar").classList.contains("open")) document.getElementById("backdrop").hidden = true;
  }

  function renderDonutSvg(counts) {
    const total = Math.max(1, counts.reduce((s, c) => s + c.value, 0));
    let offset = 0;
    const r = 56, circ = 2 * Math.PI * r;
    const segs = counts.map((c) => {
      const len = (c.value / total) * circ;
      const el = `<circle r="${r}" cx="80" cy="80" fill="none" stroke="${c.color}" stroke-width="22" stroke-dasharray="${len} ${circ - len}" stroke-dashoffset="${-offset}" transform="rotate(-90 80 80)" />`;
      offset += len;
      return el;
    }).join("");
    const legend = counts.map((c) => `<div style="display:flex;align-items:center;gap:8px;font-size:13px;"><span style="width:12px;height:12px;border-radius:3px;background:${c.color};display:inline-block;"></span><span>${esc(c.label)}: <strong>${c.value}</strong></span></div>`).join("");
    return `<div style="display:flex;gap:20px;align-items:center;flex-wrap:wrap;"><svg width="160" height="160" viewBox="0 0 160 160" role="img" aria-label="Findings severity breakdown chart">${segs}<text x="80" y="76" text-anchor="middle" fill="currentColor" font-size="22" font-weight="800">${total}</text><text x="80" y="95" text-anchor="middle" fill="#94a3b8" font-size="11">findings</text></svg><div style="display:flex;flex-direction:column;gap:6px;">${legend}</div></div>`;
  }

  function renderOverview() {
    const k = state.dataset.kpis;
    const sevCounts = [
      { label: "Critical", value: k.critical_findings, color: "#ef4444" },
      { label: "High", value: k.high_findings, color: "#f97316" },
      { label: "Medium", value: k.medium_findings, color: "#eab308" },
    ];
    const bars = state.dataset.attack_paths.map((p) => {
      const w = Math.min(100, p.hops * 14);
      return `<div style="margin-bottom:12px;"><div style="display:flex;justify-content:space-between;font-size:13px;margin-bottom:4px;"><strong>Path ${p.id}: ${esc(p.title)}</strong><span>${p.hops} hops · ${esc(p.difficulty)}</span></div><div style="background:var(--surface-2);border-radius:99px;height:10px;overflow:hidden;"><div style="height:100%;width:${w}%;background:var(--accent);"></div></div></div>`;
    }).join("");
    return `
      <div class="grid-kpis">
        <div class="kpi-card"><div class="kpi-val">${k.attack_paths}</div><div class="kpi-lbl">Independent Attack Paths</div></div>
        <div class="kpi-card"><div class="kpi-val">${k.users_count}</div><div class="kpi-lbl">Department User Accounts</div></div>
        <div class="kpi-card"><div class="kpi-val">${k.service_accounts}</div><div class="kpi-lbl">SPN Service Accounts</div></div>
        <div class="kpi-card"><div class="kpi-val" style="color:var(--crit)">${k.critical_findings}</div><div class="kpi-lbl">Critical Findings</div></div>
        <div class="kpi-card"><div class="kpi-val">${k.mitre_techniques}</div><div class="kpi-lbl">MITRE ATT&amp;CK Techniques</div></div>
        <div class="kpi-card"><div class="kpi-val">${k.organizational_units}</div><div class="kpi-lbl">Active Directory OUs</div></div>
      </div>
      <div class="grid-2">
        <section class="card"><h2>Severity Distribution</h2>${renderDonutSvg(sevCounts)}</section>
        <section class="card"><h2>Attack-Path Complexity (Hops to Domain Admins)</h2>${bars}</section>
      </div>
      <section class="card">
        <h2>Project Readiness Snapshot</h2>
        <p>This dashboard is served by a hardened, non-root, read-only Nginx container with zero connection to the isolated Active Directory VirtualBox network. All static validations, security scans, and graph reachability checks are complete; live VM screenshots remain honestly marked as <strong>Pending Live Lab</strong> until run on a VirtualBox host.</p>
        <div class="toolbar">
          <button class="pill-btn active" type="button" data-jump="graph">Explore Attack-Path Graph</button>
          <button class="pill-btn" type="button" data-jump="findings">Review Security Findings</button>
          <button class="pill-btn" type="button" data-jump="evidence">Check Verification Status</button>
        </div>
      </section>
    `;
  }

  function renderArchitecture() {
    return `
      <section class="card">
        <h2>Security-Separated Dual Architecture</h2>
        <p>The Dockerized static dashboard runs exclusively on localhost (<code>127.0.0.1:8080</code>) and has <strong>no network route</strong> to the vulnerable Active Directory VirtualBox internal switch (<code>nexora-isolated</code>).</p>
        <div class="svg-box">
          <svg width="100%" viewBox="0 0 960 280" role="img" aria-label="Nexora architecture separation diagram">
            <rect x="20" y="20" width="420" height="240" rx="14" fill="none" stroke="#38bdf8" stroke-width="2" stroke-dasharray="6,4"/>
            <text x="40" y="46" fill="#38bdf8" font-size="13" font-weight="700">ZONE A: Docker Application Stack (Read-Only)</text>
            <rect x="45" y="75" width="165" height="72" rx="10" fill="#0c4a6e" stroke="#38bdf8"/>
            <text x="127" y="106" text-anchor="middle" fill="#fff" font-size="13" font-weight="700">Nginx Frontend</text>
            <text x="127" y="126" text-anchor="middle" fill="#bae6fd" font-size="11">Non-root · 127.0.0.1:8080</text>
            <rect x="245" y="75" width="165" height="72" rx="10" fill="#1e293b" stroke="#94a3b8"/>
            <text x="327" y="106" text-anchor="middle" fill="#fff" font-size="13" font-weight="700">Python Verifier</text>
            <text x="327" y="126" text-anchor="middle" fill="#cbd5e1" font-size="11">On-demand profile</text>
            <rect x="115" y="175" width="225" height="58" rx="10" fill="#0f172a" stroke="#64748b"/>
            <text x="227" y="200" text-anchor="middle" fill="#fff" font-size="12" font-weight="700">JSON / Markdown / PDF Assets</text>
            <text x="227" y="218" text-anchor="middle" fill="#94a3b8" font-size="10">No secrets · No backend DB required</text>

            <line x1="480" y1="20" x2="480" y2="260" stroke="#ef4444" stroke-width="3" stroke-dasharray="8,6"/>
            <text x="480" y="14" text-anchor="middle" fill="#ef4444" font-size="11" font-weight="700">AIR-GAP / NO ROUTE</text>

            <rect x="520" y="20" width="420" height="240" rx="14" fill="none" stroke="#f97316" stroke-width="2" stroke-dasharray="6,4"/>
            <text x="540" y="46" fill="#f97316" font-size="13" font-weight="700">ZONE B: VirtualBox Isolated Lab (nexora-isolated)</text>
            <rect x="545" y="75" width="165" height="65" rx="10" fill="#7c2d12" stroke="#fb923c"/>
            <text x="627" y="103" text-anchor="middle" fill="#fff" font-size="13" font-weight="700">DC01 (10.10.20.10)</text>
            <text x="627" y="122" text-anchor="middle" fill="#fed7aa" font-size="11">AD DS · DNS · Deploy$</text>
            <rect x="745" y="75" width="165" height="65" rx="10" fill="#7f1d1d" stroke="#f87171"/>
            <text x="827" y="103" text-anchor="middle" fill="#fff" font-size="13" font-weight="700">SRV-APP01 (.20)</text>
            <text x="827" y="122" text-anchor="middle" fill="#fecaca" font-size="11">Unconstrained Deleg.</text>
            <rect x="545" y="168" width="165" height="65" rx="10" fill="#1e3a8a" stroke="#60a5fa"/>
            <text x="627" y="196" text-anchor="middle" fill="#fff" font-size="13" font-weight="700">WS01 / HR / DEV</text>
            <text x="627" y="215" text-anchor="middle" fill="#bfdbfe" font-size="11">Foothold Workstations</text>
            <rect x="745" y="168" width="165" height="65" rx="10" fill="#312e81" stroke="#a5b4fc"/>
            <text x="827" y="196" text-anchor="middle" fill="#fff" font-size="13" font-weight="700">Kali / Attack Host</text>
            <text x="827" y="215" text-anchor="middle" fill="#c7d2fe" font-size="11">No NAT / No Bridged NIC</text>
          </svg>
        </div>
      </section>
      <div class="grid-2">
        <section class="card"><h3>Why No Mandatory Flask Backend?</h3><p>All dashboard visualizations, documentation, and reports operate cleanly on verified static JSON/Markdown/PDF assets served by unprivileged Nginx. This eliminates unnecessary attack surface, runtime dependencies, and paid backend hosting requirements while remaining compatible with free GitHub Pages hosting.</p></section>
        <section class="card"><h3>Python Verification Runner</h3><p>Model validation, schema checks, graph BFS reachability testing, PDF report regeneration, and secret scanning run via an optional on-demand Docker Compose profile (<code>--profile verify</code>) or locally with standard Python 3.12.</p></section>
      </div>
    `;
  }

  function renderAdLab() {
    const ad = state.dataset.ad_structure;
    const profiles = state.dataset.hardware_profiles.map((hp) => `
      <div class="card">
        <h3>${esc(hp.name)}</h3>
        <p><strong>${esc(hp.ram_target)}</strong> — ${esc(hp.recommended_for)}</p>
        <div class="table-wrapper" role="region" tabindex="0" aria-label="${esc(hp.name)} VM specification">
          <table><caption>Virtual machines for ${esc(hp.name)}</caption>
            <thead><tr><th>VM</th><th>Role</th><th>OS</th><th>RAM</th><th>vCPU</th><th>Disk</th></tr></thead>
            <tbody>${hp.vms.map((v) => `<tr><th scope="row">${esc(v.name)}</th><td data-label="Role">${esc(v.role)}</td><td data-label="OS">${esc(v.os)}</td><td data-label="RAM">${v.ram_mb} MB</td><td data-label="vCPU">${v.cpus}</td><td data-label="Disk">${v.disk_gb} GB</td></tr>`).join("")}</tbody>
          </table>
        </div>
      </div>
    `).join("");

    return `
      ${profiles}
      <div class="grid-2">
        <section class="card">
          <h3>Organizational Units (${ad.ous.length})</h3>
          <div class="table-wrapper" role="region" tabindex="0" aria-label="Organizational Units">
            <table><caption>Active Directory OU Hierarchy</caption><thead><tr><th>OU</th><th>Parent</th><th>Purpose</th></tr></thead>
            <tbody>${ad.ous.map((o) => `<tr><th scope="row">${esc(o.name)}</th><td data-label="Parent"><code>${esc(o.parent)}</code></td><td data-label="Purpose">${esc(o.purpose)}</td></tr>`).join("")}</tbody></table>
          </div>
        </section>
        <section class="card">
          <h3>Security Groups (${ad.groups.length})</h3>
          <div class="table-wrapper" role="region" tabindex="0" aria-label="Security Groups">
            <table><caption>Security Groups &amp; Risk Level</caption><thead><tr><th>Group</th><th>Risk</th><th>Purpose</th></tr></thead>
            <tbody>${ad.groups.map((g) => `<tr><th scope="row">${esc(g.name)}</th><td data-label="Risk"><span class="badge b-${g.risk.toLowerCase()}">${esc(g.risk)}</span></td><td data-label="Purpose">${esc(g.purpose)}</td></tr>`).join("")}</tbody></table>
          </div>
        </section>
      </div>
      <section class="card">
        <h3>SPN Service &amp; Privileged Accounts</h3>
        <div class="table-wrapper" role="region" tabindex="0" aria-label="SPN Service Accounts">
          <table><caption>SPN Service Accounts</caption><thead><tr><th>Account</th><th>SPN</th><th>Path</th><th>Intentional Weakness</th></tr></thead>
          <tbody>${ad.service_accounts.map((s) => `<tr><th scope="row"><code>${esc(s.sam)}</code></th><td data-label="SPN"><code>${esc(s.spn)}</code></td><td data-label="Path"><span class="badge b-info">${esc(s.path)}</span></td><td data-label="Weakness">${esc(s.issue)}</td></tr>`).join("")}</tbody></table>
        </div>
      </section>
    `;
  }

  function renderGraphView() {
    const f = state.graphFilter;
    const edgeColors = { A: "#38bdf8", B: "#fbbf24", C: "#f472b6" };
    const nodeColors = { User: "#1e3a8a", Group: "#334155", FileShare: "#78350f", Computer: "#0f766e" };
    const shortLbl = (txt) => {
      const clean = txt.replace("@nexora.local", "").replace("@NEXORA.LOCAL", "").replace("\\\\DC01\\Deploy$\\deploy.config", "Deploy$\\config").replace(".NEXORA.LOCAL", "");
      return clean.length > 18 ? clean.slice(0, 17) + "…" : clean;
    };
    const nodesHtml = state.model.nodes.map((n) => {
      const p = NODE_POS[n.id] || { x: 200, y: 200 };
      const active = f === "ALL" || (n.path || []).includes(f);
      const fill = n.objective ? "#991b1b" : (nodeColors[n.type] || "#1e293b");
      return `<g class="gnode" data-nid="${esc(n.id)}" opacity="${active ? 1 : 0.18}" style="cursor:pointer" tabindex="0" role="button" aria-label="Inspect ${esc(n.label)}">
        <rect x="${p.x - 68}" y="${p.y - 22}" width="136" height="44" rx="9" fill="${fill}" stroke="${n.objective ? "#fecaca" : "#e2e8f0"}" stroke-width="${n.objective ? 2.2 : 1}"/>
        <text x="${p.x}" y="${p.y + 4}" text-anchor="middle" fill="#fff" font-size="11" font-weight="600">${esc(shortLbl(n.label))}</text>
      </g>`;
    }).join("");
    const activeChain = f !== "ALL" ? (state.model.paths[f] ? state.dataset.attack_paths.find((ap) => ap.id === f)?.chain || [] : []) : [];
    const seenEdgeLabels = new Set();
    const edgesHtml = state.model.edges.map((e) => {
      const a = NODE_POS[e.source], b = NODE_POS[e.target];
      if (!a || !b) return "";
      const isMatch = f === "ALL" || e.path === f;
      const inPlayback = !state.playbackStep || f === "ALL" || (activeChain.indexOf(e.target) > 0 && activeChain.indexOf(e.target) <= state.playbackStep);
      const mx = (a.x + b.x) / 2, my = (a.y + b.y) / 2 - 14;
      const labelKey = `${e.source}->${e.target}`;
      const showLabel = isMatch && (f !== "ALL" || !seenEdgeLabels.has(labelKey));
      seenEdgeLabels.add(labelKey);
      const lbl = e.label.replace("UnconstrainedDelegationPath", "UnconstDeleg").replace("DelegatedTGTExposure", "TGTExposure");
      return `<g opacity="${isMatch && inPlayback ? 1 : 0.12}">
        <line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke="${edgeColors[e.path] || "#94a3b8"}" stroke-width="${isMatch ? 2.4 : 1.2}" marker-end="url(#nexArrow)"/>
        ${showLabel ? `<rect x="${mx - 40}" y="${my - 10}" width="80" height="15" rx="4" fill="#0e1526" stroke="#334155" stroke-width="0.6" opacity="0.92"/><text x="${mx}" y="${my + 1}" text-anchor="middle" fill="#e2e8f0" font-size="9" font-weight="600">${esc(lbl)}</text>` : ""}
      </g>`;
    }).join("");

    return `
      <section class="card">
        <div class="toolbar">
          ${["ALL", "A", "B", "C"].map((id) => `<button type="button" class="pill-btn ${f === id ? "active" : ""}" data-gfilter="${id}">${id === "ALL" ? "All Paths" : `Path ${id}`}</button>`).join("")}
          ${f !== "ALL" ? `<button type="button" class="pill-btn" id="stepBtn">Step Forward (${state.playbackStep || "All"})</button><button type="button" class="pill-btn" id="resetStepBtn">Reset</button>` : ""}
        </div>
        <p>Click any node (or press Enter) to inspect its AD object metadata and abused relationships in the side drawer.</p>
        <div class="svg-box">
          <svg width="100%" viewBox="0 0 1220 430" role="img" aria-label="Interactive BloodHound-style Active Directory attack graph">
            <defs><marker id="nexArrow" markerWidth="8" markerHeight="6" refX="8" refY="3" orient="auto"><polygon points="0 0,8 3,0 6" fill="#94a3b8"/></marker></defs>
            ${edgesHtml}
            ${nodesHtml}
          </svg>
        </div>
      </section>
    `;
  }

  function renderSinglePath(pathId) {
    const p = state.dataset.attack_paths.find((x) => x.id === pathId);
    if (!p) return `<div class="empty-state">Attack path not found.</div>`;
    return `
      <div class="grid-kpis">
        <div class="kpi-card"><div class="kpi-val">${esc(p.difficulty)}</div><div class="kpi-lbl">Difficulty</div></div>
        <div class="kpi-card"><div class="kpi-val">${p.hops}</div><div class="kpi-lbl">Hops to Domain Admins</div></div>
        <div class="kpi-card"><div class="kpi-val">${p.mitre.length}</div><div class="kpi-lbl">MITRE Techniques</div></div>
      </div>
      <section class="card">
        <h2>Path ${esc(p.id)}: ${esc(p.title)}</h2>
        <p>${esc(p.summary)}</p>
        <p><strong>Foothold:</strong> <code>${esc(p.foothold)}</code> → <strong>Objective:</strong> <code>${esc(p.objective)}</code></p>
        <div class="toolbar">${p.mitre.map((m) => `<span class="badge b-info">${esc(m)}</span>`).join("")}</div>
      </section>
      <section class="card">
        <h3>Execution Walkthrough (Isolated Lab Only)</h3>
        ${p.steps.map((s) => `<div class="step-card"><strong>Step ${s.step}: ${esc(s.action)}</strong> <span class="badge b-info">${esc(s.mitre)}</span><div style="font-size:12px;color:var(--muted);margin:4px 0;">Tool: ${esc(s.tool)}</div><div class="code-block">${esc(s.command)}</div></div>`).join("")}
      </section>
    `;
  }

  function renderMitre() {
    const q = state.search.toLowerCase();
    const rows = state.dataset.mitre_mapping.filter((m) => !q || `${m.id} ${m.name} ${m.tactic} ${m.asset} ${m.control}`.toLowerCase().includes(q));
    if (!rows.length) return `<div class="empty-state">No MITRE techniques match "${esc(state.search)}".</div>`;
    return `<section class="card"><div class="table-wrapper" role="region" tabindex="0" aria-label="MITRE ATT&CK Mapping Table">
      <table><caption>MITRE ATT&amp;CK Enterprise Mapping (${rows.length})</caption>
      <thead><tr><th>ID</th><th>Technique</th><th>Tactic</th><th>Paths</th><th>Lab Asset</th><th>Defensive Control</th></tr></thead>
      <tbody>${rows.map((m) => `<tr><th scope="row"><code>${esc(m.id)}</code></th><td data-label="Technique">${esc(m.name)}</td><td data-label="Tactic">${esc(m.tactic)}</td><td data-label="Paths">${m.paths.map((p) => `<span class="badge b-info">${esc(p)}</span>`).join(" ")}</td><td data-label="Asset">${esc(m.asset)}</td><td data-label="Control">${esc(m.control)}</td></tr>`).join("")}</tbody></table>
    </div></section>`;
  }

  function renderFindings() {
    const q = state.search.toLowerCase();
    const rows = state.dataset.findings.filter((f) => {
      const okSev = state.severityFilter === "ALL" || f.severity === state.severityFilter;
      const okQ = !q || `${f.id} ${f.title} ${f.asset} ${f.mitre} ${f.category} ${f.description}`.toLowerCase().includes(q);
      return okSev && okQ;
    });
    const filters = ["ALL", "Critical", "High", "Medium"].map((s) => `<button type="button" class="pill-btn ${state.severityFilter === s ? "active" : ""}" data-sev="${s}">${s}</button>`).join("");
    const cards = rows.length ? rows.map((f) => `
      <article class="finding-card">
        <header>
          <div><span class="badge b-${f.severity.toLowerCase()}">${esc(f.severity)} · CVSS ${f.cvss}</span> <strong>${esc(f.id)}: ${esc(f.title)}</strong></div>
          <div><span class="badge b-info">${esc(f.mitre)}</span> <span class="badge b-verified">${esc(f.status)}</span></div>
        </header>
        <p><strong>Asset:</strong> <code>${esc(f.asset)}</code> · <strong>Category:</strong> ${esc(f.category)} · <strong>Path(s):</strong> ${esc(f.path)}</p>
        <p>${esc(f.description)}</p>
        <p><strong>Impact:</strong> ${esc(f.impact)}<br><strong>Root Cause:</strong> ${esc(f.root_cause)}<br><strong>Remediation (${esc(f.priority)} / ${esc(f.timeline)}):</strong> ${esc(f.remediation)}</p>
      </article>`).join("") : `<div class="empty-state">No findings match your current filters.</div>`;
    return `<section class="card"><div class="toolbar">${filters}</div>${cards}</section>`;
  }

  function renderRisk() {
    const bars = state.dataset.findings.map((f) => {
      const color = f.severity === "Critical" ? "#ef4444" : f.severity === "High" ? "#f97316" : "#eab308";
      return `<div style="margin-bottom:12px;"><div style="display:flex;justify-content:space-between;font-size:13px;"><strong>${esc(f.id)} — ${esc(f.title)}</strong><span>CVSS ${f.cvss}</span></div><div style="background:var(--surface-2);height:12px;border-radius:99px;margin-top:4px;overflow:hidden;"><div style="width:${f.cvss * 10}%;height:100%;background:${color};"></div></div></div>`;
    }).join("");
    return `<section class="card"><h2>CVSS v3.1 Risk Scores</h2><p>Scores reflect enterprise impact inside a typical Active Directory domain with identical misconfigurations.</p>${bars}</section>`;
  }

  function renderRemediation() {
    const ordered = [...state.dataset.findings].sort((a, b) => a.priority.localeCompare(b.priority));
    return `<section class="card"><div class="table-wrapper" role="region" tabindex="0" aria-label="Prioritised Remediation Roadmap">
      <table><caption>Remediation Roadmap (P0 Immediate → P2 Hardening)</caption>
      <thead><tr><th>Priority</th><th>Finding</th><th>Timeline</th><th>Recommended Action</th></tr></thead>
      <tbody>${ordered.map((f) => `<tr><th scope="row"><span class="badge ${f.priority === "P0" ? "b-critical" : f.priority === "P1" ? "b-high" : "b-medium"}">${esc(f.priority)}</span></th><td data-label="Finding">${esc(f.id)}: ${esc(f.title)}</td><td data-label="Timeline">${esc(f.timeline)}</td><td data-label="Action">${esc(f.remediation)}</td></tr>`).join("")}</tbody></table>
    </div></section>`;
  }

  function renderEvidence() {
    return `<section class="card">
      <h2>Verification &amp; Evidence Status</h2>
      <p>Distinguishes clearly between <strong>Static Validation</strong>, <strong>Simulated Testing</strong>, <strong>Security/App Validation</strong>, and <strong>Pending Live Lab Testing</strong>. Zero evidence is fabricated.</p>
      <div class="table-wrapper" role="region" tabindex="0" aria-label="Evidence verification table">
        <table><caption>Verification Checklist</caption><thead><tr><th>Check</th><th>Category</th><th>Status</th><th>Detail</th></tr></thead>
        <tbody>${state.dataset.evidence_status.map((e) => `<tr><th scope="row">${esc(e.item)}</th><td data-label="Category">${esc(e.category)}</td><td data-label="Status"><span class="badge ${e.status === "VERIFIED" || e.status === "CHECKED" ? "b-verified" : "b-pending"}">${esc(e.status)}</span></td><td data-label="Detail">${esc(e.detail)}</td></tr>`).join("")}</tbody></table>
      </div>
    </section>`;
  }

  function mdToHtml(md) {
    let html = esc(md);
    html = html.replace(/```[\w-]*\n([\s\S]*?)```/g, (_, code) => `<pre><code>${code}</code></pre>`);
    html = html.replace(/^### (.*)$/gm, "<h3>$1</h3>").replace(/^## (.*)$/gm, "<h2>$1</h2>").replace(/^# (.*)$/gm, "<h1>$1</h1>");
    html = html.replace(/\*\*(.*?)\*\*/g, "<strong>$1</strong>").replace(/`([^`\n]+)`/g, "<code>$1</code>");
    html = html.replace(/\n\n+/g, "<br><br>").replace(/\n- /g, "<br>• ");
    return html;
  }

  function renderDocs() {
    const docs = state.dataset.docs_index;
    const list = docs.map((d, i) => `<button type="button" class="pill-btn ${i === state.activeDocIndex ? "active" : ""}" style="text-align:left;" data-doc="${i}">${esc(d.title)}</button>`).join("");
    return `<section class="card"><div class="doc-layout"><div class="doc-list">${list}</div><div class="doc-viewer" id="docContent">Loading document…</div></div></section>`;
  }

  async function loadDocContent(index) {
    const doc = state.dataset.docs_index[index];
    const box = document.getElementById("docContent");
    if (!doc || !box) return;
    try {
      const r = await fetch(doc.path);
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      box.innerHTML = mdToHtml(await r.text());
    } catch (err) {
      box.innerHTML = `<div class="empty-state">Unable to load ${esc(doc.path)} (${esc(err.message)}).</div>`;
    }
  }

  function renderReports() {
    return `<section class="card"><h2>Downloadable Reports &amp; Verified Datasets</h2>
      <div class="grid-2">${state.dataset.reports_index.map((r) => `<div class="finding-card"><header><strong>${esc(r.title)}</strong><span class="badge b-info">${esc(r.type)}</span></header><p>${esc(r.size)}</p><a class="pill-btn active" style="text-decoration:none;display:inline-block;" href="${esc(r.url)}" target="_blank" rel="noopener">Open / Download</a></div>`).join("")}</div>
    </section>`;
  }

  function renderAbout() {
    const p = state.dataset.project;
    return `<section class="card">
      <h2>About ${esc(p.name)} — ${esc(p.subtitle)}</h2>
      <p><strong>Project Code:</strong> <code>${esc(p.code)}</code> · <strong>Target Domain:</strong> <code>${esc(p.domain)}</code> · <strong>Version:</strong> ${esc(p.version)}</p>
      <h3>Security Disclaimer</h3>
      <p>Nexora is built solely for authorized cybersecurity education, research, and defensive validation inside an isolated, non-routed virtual network. This is an independent educational simulation created during a virtual traineeship and does not represent employment, affiliation, or endorsement by any external company. Never execute offensive techniques or provisioning scripts on systems you do not own or lack written authorization to test.</p>
      <h3>Zero-Cost &amp; Open-Source Stack</h3>
      <p>Built exclusively with free tools: HTML5, CSS3, JavaScript, SVG, Nginx (unprivileged), Python 3.12 standard library, ReportLab, VirtualBox, Microsoft Evaluation ISOs, and GitHub Actions free tier. No paid APIs, cloud bills, or credit-card-gated services required.</p>
      <h3>Open-Source License Status</h3>
      <p>${esc(p.license_status)}</p>
    </section>`;
  }

  function renderCurrent() {
    const mod = MODULES.find((m) => m.id === state.activeModule) || MODULES[0];
    document.getElementById("pageTitle").textContent = mod.title;
    document.getElementById("pageSubtitle").textContent = mod.sub;
    const root = document.getElementById("viewRoot");

    const map = {
      overview: renderOverview,
      architecture: renderArchitecture,
      "ad-lab": renderAdLab,
      graph: renderGraphView,
      "path-a": () => renderSinglePath("A"),
      "path-b": () => renderSinglePath("B"),
      "path-c": () => renderSinglePath("C"),
      mitre: renderMitre,
      findings: renderFindings,
      risk: renderRisk,
      remediation: renderRemediation,
      evidence: renderEvidence,
      docs: renderDocs,
      reports: renderReports,
      about: renderAbout,
    };
    root.innerHTML = (map[mod.id] || renderOverview)();

    // Wire contextual handlers
    root.querySelectorAll("[data-jump]").forEach((b) => b.addEventListener("click", () => navigate(b.dataset.jump)));
    root.querySelectorAll("[data-gfilter]").forEach((b) => b.addEventListener("click", () => {
      state.graphFilter = b.dataset.gfilter;
      state.playbackStep = 0;
      renderCurrent();
    }));
    root.querySelectorAll(".gnode").forEach((g) => {
      g.addEventListener("click", () => showNodeDrawer(g.dataset.nid));
      g.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); showNodeDrawer(g.dataset.nid); } });
    });
    const stepBtn = document.getElementById("stepBtn");
    if (stepBtn) stepBtn.addEventListener("click", () => {
      const chain = state.dataset.attack_paths.find((ap) => ap.id === state.graphFilter)?.chain || [];
      state.playbackStep = state.playbackStep >= chain.length - 1 ? 1 : state.playbackStep + 1;
      renderCurrent();
    });
    const resetBtn = document.getElementById("resetStepBtn");
    if (resetBtn) resetBtn.addEventListener("click", () => { state.playbackStep = 0; renderCurrent(); });
    root.querySelectorAll("[data-sev]").forEach((b) => b.addEventListener("click", () => { state.severityFilter = b.dataset.sev; renderCurrent(); }));
    root.querySelectorAll("[data-doc]").forEach((b) => b.addEventListener("click", () => {
      state.activeDocIndex = Number(b.dataset.doc);
      renderCurrent();
    }));
    if (mod.id === "docs") loadDocContent(state.activeDocIndex);
  }

  function navigate(modId) {
    if (!MODULES.some((m) => m.id === modId)) modId = "overview";
    state.activeModule = modId;
    window.location.hash = modId;
    document.querySelectorAll(".nav-btn").forEach((b) => b.setAttribute("aria-current", b.dataset.mod === modId ? "page" : "false"));
    renderCurrent();
  }

  async function bootstrap() {
    initTheme();
    buildNav();
    document.getElementById("menuBtn").addEventListener("click", () => {
      document.getElementById("sidebar").classList.contains("open") ? closeSidebar() : openSidebar();
    });
    document.getElementById("drawerClose").addEventListener("click", hideDrawer);
    document.getElementById("backdrop").addEventListener("click", () => { hideDrawer(); closeSidebar(); });
    document.addEventListener("keydown", (e) => { if (e.key === "Escape") { hideDrawer(); closeSidebar(); } });
    document.getElementById("globalSearch").addEventListener("input", (e) => {
      state.search = e.target.value;
      if (["mitre", "findings"].includes(state.activeModule)) renderCurrent();
    });

    const banner = document.getElementById("stateBanner");
    try {
      const [dsRes, modRes] = await Promise.all([
        fetch("data/nexora_dataset.json"),
        fetch("data/bloodhound_model_nexora.json"),
      ]);
      if (!dsRes.ok || !modRes.ok) throw new Error(`Failed to fetch datasets (${dsRes.status}/${modRes.status})`);
      state.dataset = await dsRes.json();
      state.model = await modRes.json();
      banner.hidden = true;
      document.getElementById("viewRoot").hidden = false;
      const hashMod = window.location.hash.replace("#", "");
      navigate(hashMod || "overview");
    } catch (err) {
      banner.classList.add("error");
      banner.textContent = `Unable to load dashboard data: ${err.message}. Serve via Nginx/Docker or a local HTTP server (not file://).`;
    }
  }

  bootstrap();
})();
