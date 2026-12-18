(function () {
  "use strict";

  var state = {
    authenticated: false,
    csrfToken: "",
    activeTab: "overview",
    snapshot: null,
    severityFilter: "",
    searchFilter: "",
    timer: null
  };

  var TAB_TITLES = {
    overview: "Overview",
    devices: "Devices",
    requests: "Connection Requests",
    network: "Network & Tunneling",
    security: "Authentication & Security",
    activity: "Live Activity",
    terminals: "Terminal Sessions",
    apps: "Applications",
    transfers: "File Transfers",
    database: "Database & History",
    health: "System Health",
    reports: "Audit Reports"
  };

  function el(tag, attrs, text) {
    var node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        if (k === "className") node.className = attrs[k];
        else node.setAttribute(k, attrs[k]);
      });
    }
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function makeCard(title, val) {
    var c = el("div", { className: "card" });
    c.appendChild(el("h3", null, title));
    c.appendChild(el("div", { className: "val" }, val === undefined || val === null ? "-" : String(val)));
    return c;
  }

  function makeTable(headers, rows) {
    var tbl = el("table");
    var thead = el("thead");
    var hr = el("tr");
    headers.forEach(function (h) { hr.appendChild(el("th", null, h)); });
    thead.appendChild(hr);
    tbl.appendChild(thead);

    var tbody = el("tbody");
    if (!rows || rows.length === 0) {
      var er = el("tr");
      var td = el("td", { colspan: String(headers.length), className: "muted" }, "No records.");
      er.appendChild(td);
      tbody.appendChild(er);
    } else {
      rows.forEach(function (cells) {
        var tr = el("tr");
        cells.forEach(function (cell) {
          if (cell instanceof Node) {
            var td = el("td");
            td.appendChild(cell);
            tr.appendChild(td);
          } else {
            tr.appendChild(el("td", null, cell === undefined || cell === null ? "-" : String(cell)));
          }
        });
        tbody.appendChild(tr);
      });
    }
    tbl.appendChild(tbody);
    return tbl;
  }

  async function apiFetch(url, opts) {
    var options = opts || {};
    var headers = Object.assign({}, options.headers || {});
    if (options.method && options.method !== "GET") {
      headers["Content-Type"] = "application/json";
      if (state.csrfToken) headers["X-Dashboard-CSRF"] = state.csrfToken;
    }
    var resp = await fetch(url, {
      method: options.method || "GET",
      headers: headers,
      body: options.body ? JSON.stringify(options.body) : undefined,
      credentials: "same-origin"
    });
    var data = await resp.json().catch(function () { return {}; });
    if (!resp.ok) {
      var msg = (data.detail && data.detail.message) || data.detail || ("HTTP " + resp.status);
      var err = new Error(msg);
      err.status = resp.status;
      throw err;
    }
    return data;
  }

  async function postAction(url, body, confirmMsg) {
    if (confirmMsg && !window.confirm(confirmMsg)) return;
    try {
      await apiFetch(url, { method: "POST", body: Object.assign({ confirm: true }, body || {}) });
      await refreshSnapshot();
    } catch (e) {
      window.alert("Action failed: " + e.message);
    }
  }

  function renderTab() {
    var root = document.getElementById("tabContent");
    clear(root);
    var s = state.snapshot;
    if (!s) {
      root.appendChild(el("p", { className: "muted" }, "Loading PC Agent telemetry..."));
      return;
    }

    var tab = state.activeTab;
    var ov = s.overview || {};

    if (tab === "overview") {
      var g = el("div", { className: "grid" });
      g.appendChild(makeCard("PC Agent Status", ov.agent_status));
      g.appendChild(makeCard("PC Identity", ov.pc_device_id));
      g.appendChild(makeCard("Machine", ov.machine_name));
      g.appendChild(makeCard("Relay State", ov.relay_state + (ov.relay_authenticated ? " (Auth)" : "")));
      g.appendChild(makeCard("Paired Devices", ov.paired_devices_count));
      g.appendChild(makeCard("Pending Requests", ov.pending_requests_count));
      g.appendChild(makeCard("Active Terminals", ov.active_terminals_count));
      g.appendChild(makeCard("CPU / Memory", ov.cpu_percent + "% / " + ov.memory_mb + " MB"));
      g.appendChild(makeCard("Uptime (s)", Math.round(ov.uptime_sec || 0)));
      g.appendChild(makeCard("DB Security Events", (s.database && s.database.counts && s.database.counts.security_events) || 0));
      root.appendChild(g);
      root.appendChild(el("h3", null, "Recent Security Events"));
      root.appendChild(makeTable(
        ["Time", "Severity", "Type", "Device", "Summary"],
        (s.security_events || []).slice(0, 8).map(function (ev) {
          return [ev.timestamp, ev.severity, ev.event_type, ev.device_id || "-", ev.summary];
        })
      ));
    } else if (tab === "devices") {
      root.appendChild(makeTable(
        ["Name", "Device ID", "Status", "Revoked", "Key Fingerprint", "Last Seen", "Actions"],
        (s.devices || []).map(function (d) {
          var wrap = el("div", { style: "display:flex;gap:6px" });
          if (!d.revoked) {
            var revBtn = el("button", { className: "btn danger" }, "Revoke");
            revBtn.onclick = function () {
              postAction("/api/v1/dashboard/actions/revoke_device", { device_id: d.device_id, reason: "owner_revoked" },
                "Revoke paired device '" + d.device_name + "'?");
            };
            wrap.appendChild(revBtn);
          }
          if (ov.active_controller_session_id && d.online) {
            var discBtn = el("button", { className: "btn secondary" }, "Disconnect");
            discBtn.onclick = function () {
              postAction("/api/v1/dashboard/actions/disconnect_session", { session_id: ov.active_controller_session_id },
                "Disconnect active session " + ov.active_controller_session_id + "?");
            };
            wrap.appendChild(discBtn);
          }
          return [d.device_name, d.device_id, d.online ? "Online" : "Offline", d.revoked ? "Yes" : "No", d.public_key_fingerprint || "-", d.last_seen_at || "-", wrap];
        })
      ));
    } else if (tab === "requests") {
      root.appendChild(makeTable(
        ["Request ID", "APK ID", "Device Name", "Received", "Actions"],
        (s.connection_requests || []).map(function (r) {
          var wrap = el("div", { style: "display:flex;gap:6px" });
          var appBtn = el("button", { className: "btn" }, "Approve");
          appBtn.onclick = function () {
            postAction("/api/v1/dashboard/actions/approve_connect", { apk_id: r.apk_id, pc_id: r.pc_id, request_id: r.request_id },
              "Approve connection from " + r.apk_id + "?");
          };
          var rejBtn = el("button", { className: "btn danger" }, "Reject");
          rejBtn.onclick = function () {
            postAction("/api/v1/dashboard/actions/reject_connect", { apk_id: r.apk_id, pc_id: r.pc_id, request_id: r.request_id, reason: "user_declined" },
              "Reject connection from " + r.apk_id + "?");
          };
          wrap.appendChild(appBtn);
          wrap.appendChild(rejBtn);
          return [r.request_id || "-", r.apk_id, r.apk_name || "-", r.received_at || "-", wrap];
        })
      ));
    } else if (tab === "network") {
      var n = s.network || {};
      var ng = el("div", { className: "grid" });
      ng.appendChild(makeCard("Relay URL", n.relay_url));
      ng.appendChild(makeCard("Relay State", n.relay_state));
      ng.appendChild(makeCard("PC Local IPv4", n.pc_local_ipv4));
      ng.appendChild(makeCard("PC Local IPv6", n.pc_local_ipv6));
      ng.appendChild(makeCard("Android Client IP", n.android_client_ip));
      ng.appendChild(makeCard("Encryption", n.encryption_algorithm));
      root.appendChild(ng);
      root.appendChild(el("h3", null, "Tunneling & Encryption Layers"));
      root.appendChild(makeTable(
        ["Layer", "Status"],
        (n.layers || []).map(function (l) { return [l.layer, l.status]; })
      ));
    } else if (tab === "security") {
      var tb = el("div", { className: "toolbar" });
      var sel = el("select");
      ["", "critical", "high", "medium", "low", "info"].forEach(function (sv) {
        var opt = el("option", { value: sv }, sv ? sv.toUpperCase() : "All Severities");
        if (state.severityFilter === sv) opt.selected = true;
        sel.appendChild(opt);
      });
      sel.onchange = function () { state.severityFilter = sel.value; refreshSnapshot(); };
      tb.appendChild(sel);
      root.appendChild(tb);
      root.appendChild(makeTable(
        ["Time", "Severity", "Event Type", "Device", "Summary"],
        (s.security_events || []).map(function (ev) {
          return [ev.timestamp, ev.severity, ev.event_type, ev.device_id || "-", ev.summary];
        })
      ));
    } else if (tab === "activity") {
      var atb = el("div", { className: "toolbar" });
      var inp = el("input", { type: "text", placeholder: "Search action/detail...", value: state.searchFilter });
      var go = el("button", { className: "btn secondary" }, "Filter");
      go.onclick = function () { state.searchFilter = inp.value; refreshSnapshot(); };
      atb.appendChild(inp);
      atb.appendChild(go);
      root.appendChild(atb);
      root.appendChild(makeTable(
        ["Time", "Category", "Action", "Status", "Device", "Detail"],
        (s.activities || []).map(function (a) {
          return [a.timestamp, a.category, a.action, a.status, a.device_id || "-", a.detail || "-"];
        })
      ));
    } else if (tab === "terminals") {
      root.appendChild(makeTable(
        ["Terminal ID", "Shell", "CWD", "Status", "PID", "Created"],
        (s.terminals || []).map(function (t) {
          return [t.terminal_id, t.shell, t.cwd, t.status, t.pid, t.created_at];
        })
      ));
    } else if (tab === "apps") {
      root.appendChild(makeTable(
        ["Display Name", "App ID", "Running", "HWND", "Has Icon", "Source"],
        (s.applications || []).map(function (a) {
          return [a.display_name, a.app_id, a.running ? "Running" : "Stopped", a.hwnd || "-", a.has_icon ? "Yes" : "No", a.source];
        })
      ));
    } else if (tab === "transfers") {
      root.appendChild(makeTable(
        ["Transfer ID", "Direction", "File Name", "Size", "Status", "Verified", "Started"],
        (s.file_transfers || []).map(function (f) {
          return [f.transfer_id, f.direction, f.file_name, f.file_size, f.status, f.verified ? "Yes" : "No", f.started_at];
        })
      ));
    } else if (tab === "database") {
      var db = s.database || {};
      var dbg = el("div", { className: "grid" });
      dbg.appendChild(makeCard("DB Status", db.status));
      dbg.appendChild(makeCard("Schema Version", db.schema_version));
      dbg.appendChild(makeCard("Last Write", db.last_write_at || "-"));
      dbg.appendChild(makeCard("Retention Cap", db.retention_max_rows_per_table + " rows/table"));
      root.appendChild(dbg);
      var chkBtn = el("button", { className: "btn", style: "margin-bottom:14px" }, "Run SQLite Integrity Check");
      chkBtn.onclick = function () {
        postAction("/api/v1/dashboard/actions/db_integrity_check", {}, "Run SQLite PRAGMA integrity_check?");
      };
      root.appendChild(chkBtn);
      var cnts = db.counts || {};
      root.appendChild(makeTable(
        ["Table", "Record Count"],
        Object.keys(cnts).map(function (k) { return [k, cnts[k]]; })
      ));
    } else if (tab === "health") {
      var h = s.system_health || {};
      var hg = el("div", { className: "grid" });
      hg.appendChild(makeCard("CPU %", h.cpu_percent));
      hg.appendChild(makeCard("Memory (MB)", h.memory_mb));
      hg.appendChild(makeCard("Disk Free (GB)", h.disk_free_gb));
      hg.appendChild(makeCard("Threads", h.thread_count));
      hg.appendChild(makeCard("Capture Active", h.capture_streaming ? "Yes" : "No"));
      hg.appendChild(makeCard("Allowlist Loaded", h.terminal_allowlist_loaded ? "Yes" : "No"));
      root.appendChild(hg);
    } else if (tab === "reports") {
      var expBtn = el("button", { className: "btn", style: "margin-bottom:14px" }, "Download Redacted Diagnostic Report");
      expBtn.onclick = function () {
        if (window.confirm("Export redacted operational metadata (secrets, keys, and typed text excluded)?")) {
          window.open("/api/v1/dashboard/export", "_blank", "noopener");
        }
      };
      root.appendChild(expBtn);
      root.appendChild(el("h3", null, "Dashboard Administrative Audit Trail"));
      root.appendChild(makeTable(
        ["Time", "Actor", "Action", "Target", "Status", "Detail"],
        (s.dashboard_audits || []).map(function (a) {
          return [a.timestamp, a.actor, a.action, a.target || "-", a.status, a.detail || "-"];
        })
      ));
    }
  }

  async function refreshSnapshot() {
    if (!state.authenticated) return;
    try {
      var q = [];
      if (state.severityFilter) q.push("severity=" + encodeURIComponent(state.severityFilter));
      if (state.searchFilter) q.push("search=" + encodeURIComponent(state.searchFilter));
      var url = "/api/v1/dashboard/snapshot" + (q.length ? ("?" + q.join("&")) : "");
      state.snapshot = await apiFetch(url);
      document.getElementById("lastUpdatedText").textContent = "Last update: " + state.snapshot.generated_at;
      var badge = document.getElementById("liveStatusBadge");
      badge.textContent = "Live";
      badge.className = "badge ok";
      renderTab();
    } catch (e) {
      if (e.status === 401) {
        setLoggedOut();
      } else {
        var b = document.getElementById("liveStatusBadge");
        b.textContent = "Reconnecting";
        b.className = "badge warn";
      }
    }
  }

  function setLoggedIn(csrf) {
    state.authenticated = true;
    state.csrfToken = csrf || "";
    document.getElementById("loginView").classList.add("hidden");
    document.getElementById("appView").classList.remove("hidden");
    refreshSnapshot();
    if (state.timer) clearInterval(state.timer);
    state.timer = setInterval(refreshSnapshot, 3000);
  }

  function setLoggedOut() {
    state.authenticated = false;
    state.csrfToken = "";
    state.snapshot = null;
    if (state.timer) {
      clearInterval(state.timer);
      state.timer = null;
    }
    document.getElementById("appView").classList.add("hidden");
    document.getElementById("loginView").classList.remove("hidden");
  }

  document.getElementById("loginForm").addEventListener("submit", async function (ev) {
    ev.preventDefault();
    var errEl = document.getElementById("loginError");
    errEl.textContent = "";
    try {
      var res = await apiFetch("/api/v1/dashboard/login", {
        method: "POST",
        body: { passcode: document.getElementById("passcodeInput").value }
      });
      document.getElementById("passcodeInput").value = "";
      setLoggedIn(res.csrf_token);
    } catch (e) {
      errEl.textContent = e.message || "Authentication failed.";
    }
  });

  document.getElementById("logoutBtn").addEventListener("click", async function () {
    try {
      await apiFetch("/api/v1/dashboard/logout", { method: "POST", body: {} });
    } catch (_) {}
    setLoggedOut();
  });

  document.querySelectorAll(".nav-btn").forEach(function (btn) {
    btn.addEventListener("click", function () {
      document.querySelectorAll(".nav-btn").forEach(function (b) { b.classList.remove("active"); });
      btn.classList.add("active");
      state.activeTab = btn.getAttribute("data-tab");
      document.getElementById("pageTitle").textContent = TAB_TITLES[state.activeTab] || "Overview";
      renderTab();
    });
  });

  apiFetch("/api/v1/dashboard/session").then(function (res) {
    if (res && res.authenticated) setLoggedIn(res.csrf_token);
  }).catch(function () {
    var b = document.getElementById("liveStatusBadge");
    if (b) {
      b.textContent = "Agent Offline";
      b.className = "badge danger";
    }
  });
})();
