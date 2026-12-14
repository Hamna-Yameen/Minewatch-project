(() => {
  let selectedPid = null;
  let pendingCommandId = null;
  let cpuChart = null;

  function escapeHtml(value) {
    const str = value === null || value === undefined ? "" : String(value);
    return str
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function tierClass(tier) {
    if (tier === "Likely miner") return "danger";
    if (tier === "Suspicious") return "warn";
    if (tier === "Normal") return "ok";
    if (tier === "Safe") return "safe";
    return "muted";
  }

  async function api(url, options = {}) {
    const resp = await fetch(url, { credentials: "same-origin", ...options });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.error || `HTTP ${resp.status}`);
    }
    return data;
  }

  function switchScreen(name) {
    document.querySelectorAll(".tab").forEach((b) => {
      b.classList.toggle("active", b.dataset.screen === name);
    });
    document.querySelectorAll(".screen").forEach((s) => {
      s.classList.toggle("active", s.id === `screen-${name}`);
    });
    if (name === "alerts") loadAlerts();
    if (name === "safelist") loadSafeList();
    if (name === "detail" && selectedPid !== null) loadProcessDetail(selectedPid);
  }

  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => switchScreen(btn.dataset.screen));
  });

  function updateChart(samples) {
    const recent = [...samples].reverse().slice(-30);
    const labels = recent.map((s) => new Date(s.sampled_at * 1000).toLocaleTimeString());
    const values = recent.map((s) => s.cpu);
    const ctx = document.getElementById("cpuChart").getContext("2d");

    if (!cpuChart) {
      cpuChart = new Chart(ctx, {
        type: "line",
        data: {
          labels,
          datasets: [{
            label: "Sampled Process CPU %",
            data: values,
            borderColor: "#6366f1",
            backgroundColor: "rgba(99, 102, 241, 0.2)",
            tension: 0.25,
            fill: true,
          }],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          animation: false,
          scales: {
            y: { beginAtZero: true, suggestedMax: 100, ticks: { color: "#94a3b8" } },
            x: { ticks: { color: "#94a3b8", maxTicksLimit: 8 } },
          },
          plugins: { legend: { labels: { color: "#f1f5f9" } } },
        },
      });
    } else {
      cpuChart.data.labels = labels;
      cpuChart.data.datasets[0].data = values;
      cpuChart.update();
    }
  }

  async function loadOverview() {
    try {
      const data = await api("/api/overview");
      const c = data.counts;
      document.getElementById("cnt-total").textContent = c.total;
      document.getElementById("cnt-normal").textContent = c.normal;
      document.getElementById("cnt-suspicious").textContent = c.suspicious;
      document.getElementById("cnt-likely").textContent = c.likely_miner;
      document.getElementById("cnt-unscored").textContent = c.unscored;
      document.getElementById("cnt-safe").textContent = c.safe;

      const ag = data.agent_status;
      const badge = document.getElementById("agent-status-badge");
      badge.textContent = ag.online
        ? `Agent: Online (PID ${ag.agent_pid || "?"})`
        : "Agent: Offline";
      badge.className = `badge ${ag.online ? "online" : "offline"}`;

      const eff = data.effective_settings;
      const modeBadge = document.getElementById("mode-badge");
      modeBadge.textContent = eff.demo_mode ? "Mode: Demo" : "Mode: Normal";
      document.getElementById("effective-settings-bar").textContent =
        `Active settings — Demo mode: ${eff.demo_mode ? "ON" : "OFF"} | ` +
        `Sample interval: ${eff.sample_interval_seconds}s | ` +
        `CPU windows: ${eff.cpu_short_seconds}s (${eff.short_samples} samples) / ${eff.cpu_long_seconds}s (${eff.long_samples} samples) | ` +
        `Net persistence: ${eff.net_persist_seconds}s | ` +
        `History size: ${eff.history_size} samples`;

      const tbody = document.getElementById("top-processes-body");
      tbody.innerHTML = data.top_processes
        .map(
          (p) => `<tr class="clickable" data-pid="${Number(p.pid)}">
            <td>${Number(p.pid)}</td>
            <td>${escapeHtml(p.name)}</td>
            <td>${Number(p.cpu).toFixed(1)}%</td>
            <td>${p.score === null ? "unscored" : Number(p.score)}</td>
            <td class="${tierClass(p.tier)}">${escapeHtml(p.tier)}</td>
            <td class="mono">${escapeHtml(p.effective_path)}</td>
          </tr>`
        )
        .join("");

      tbody.querySelectorAll("tr").forEach((row) => {
        row.addEventListener("click", () => {
          selectedPid = Number(row.dataset.pid);
          switchScreen("detail");
        });
      });

      updateChart(data.samples || []);
    } catch (err) {
      document.getElementById("effective-settings-bar").textContent = `Error: ${err.message}`;
    }
  }

  async function loadProcessDetail(pid) {
    document.getElementById("detail-empty").classList.add("hidden");
    document.getElementById("detail-content").classList.remove("hidden");
    document.getElementById("confirm-box").classList.add("hidden");
    document.getElementById("action-msg").textContent = "";

    try {
      const data = await api(`/api/processes/${pid}`);
      const p = data.process;
      document.getElementById("det-title").textContent = `${p.name} (PID ${p.pid})`;
      document.getElementById("det-path").textContent = p.effective_path || "(no path)";
      document.getElementById("det-meta").innerHTML = `
        <div><strong>CPU:</strong> ${Number(p.cpu).toFixed(1)}%</div>
        <div><strong>Score:</strong> ${p.score === null ? "unscored" : Number(p.score)}</div>
        <div><strong>Tier:</strong> <span class="${tierClass(p.tier)}">${escapeHtml(p.tier)}</span></div>
        <div><strong>Parent:</strong> ${escapeHtml(p.parent_name || "unknown")} (${Number(p.ppid)})</div>
        <div><strong>Protected:</strong> ${p.protected ? `Yes (${escapeHtml(p.protected_reason)})` : "No"}</div>
        <div><strong>Safe Listed:</strong> ${p.safe_listed ? "Yes" : "No"}</div>
      `;

      const termBtn = document.getElementById("btn-terminate");
      termBtn.disabled = Boolean(p.protected);
      termBtn.title = p.protected ? p.protected_reason : "Request process termination";

      const safeBtn = document.getElementById("btn-mark-safe");
      safeBtn.disabled = !p.effective_path;

      const reasonsEl = document.getElementById("det-reasons");
      reasonsEl.innerHTML = (p.reasons && p.reasons.length)
        ? p.reasons.map((r) => `<li>${escapeHtml(r)}</li>`).join("")
        : "<li>No behavioral flags triggered</li>";

      const connsEl = document.getElementById("det-conns");
      connsEl.innerHTML = (p.connections && p.connections.length)
        ? p.connections
            .map(
              (c) => `<tr>
                <td class="mono">${escapeHtml(c.remote_ip)}</td>
                <td>${Number(c.remote_port)}</td>
                <td>${escapeHtml(c.hostname || "-")}</td>
                <td>${escapeHtml(c.status)}</td>
                <td>${Number(c.duration_seconds).toFixed(0)}</td>
              </tr>`
            )
            .join("")
        : '<tr><td colspan="5" class="muted">No active remote connections</td></tr>';

      safeBtn.onclick = async () => {
        try {
          await api("/api/safe-list", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ name: p.name, full_path: p.effective_path }),
          });
          document.getElementById("action-msg").textContent = "Added to Safe List.";
          loadProcessDetail(pid);
        } catch (e) {
          document.getElementById("action-msg").textContent = `Error: ${e.message}`;
        }
      };

      termBtn.onclick = async () => {
        try {
          const res = await api(`/api/processes/${pid}/terminate`, { method: "POST" });
          const cmd = res.command;
          pendingCommandId = cmd.id;
          document.getElementById("confirm-text").textContent =
            `Confirm terminate PID ${cmd.pid} (${cmd.name})? Confirmation expires in 2 minutes.`;
          document.getElementById("confirm-box").classList.remove("hidden");
        } catch (e) {
          document.getElementById("action-msg").textContent = `Blocked: ${e.message}`;
        }
      };
    } catch (err) {
      document.getElementById("action-msg").textContent = `Error: ${err.message}`;
    }
  }

  document.getElementById("btn-confirm-term").addEventListener("click", async () => {
    if (!pendingCommandId) return;
    try {
      await api(`/api/commands/${pendingCommandId}/confirm`, { method: "POST" });
      document.getElementById("confirm-box").classList.add("hidden");
      document.getElementById("action-msg").textContent =
        "Termination confirmed. Agent will execute within seconds...";
      pendingCommandId = null;
    } catch (err) {
      document.getElementById("action-msg").textContent = `Failed: ${err.message}`;
    }
  });

  document.getElementById("btn-cancel-term").addEventListener("click", () => {
    pendingCommandId = null;
    document.getElementById("confirm-box").classList.add("hidden");
  });

  async function loadAlerts() {
    try {
      const data = await api("/api/detections");
      const tbody = document.getElementById("alerts-body");
      tbody.innerHTML = data.detections
        .map(
          (d) => `<tr>
            <td>${new Date(d.detected_at * 1000).toLocaleString()}</td>
            <td>${Number(d.pid)}</td>
            <td>${escapeHtml(d.name)}</td>
            <td>${Number(d.score)}</td>
            <td class="${tierClass(d.tier)}">${escapeHtml(d.tier)}</td>
            <td>${escapeHtml((d.reasons || []).join("; "))}</td>
            <td class="mono">${escapeHtml(d.effective_path)}</td>
          </tr>`
        )
        .join("");
    } catch (err) {
      document.getElementById("alerts-body").innerHTML = `<tr><td colspan="7">${escapeHtml(err.message)}</td></tr>`;
    }
  }

  async function loadSafeList() {
    try {
      const data = await api("/api/safe-list");
      const tbody = document.getElementById("safelist-body");
      tbody.innerHTML = data.safe_list
        .map(
          (s) => `<tr>
            <td>${escapeHtml(s.name)}</td>
            <td class="mono">${escapeHtml(s.full_path)}</td>
            <td>${new Date(s.added_at * 1000).toLocaleString()}</td>
            <td><button class="btn btn-secondary btn-del-safe" data-id="${Number(s.id)}">Remove</button></td>
          </tr>`
        )
        .join("");

      tbody.querySelectorAll(".btn-del-safe").forEach((btn) => {
        btn.addEventListener("click", async () => {
          await api(`/api/safe-list/${Number(btn.dataset.id)}`, { method: "DELETE" });
          loadSafeList();
        });
      });
    } catch (err) {
      document.getElementById("safelist-body").innerHTML = `<tr><td colspan="4">${escapeHtml(err.message)}</td></tr>`;
    }
  }

  document.getElementById("safelist-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const name = document.getElementById("sl-name").value.trim();
    const full_path = document.getElementById("sl-path").value.trim();
    if (!name || !full_path) return;
    await api("/api/safe-list", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name, full_path }),
    });
    document.getElementById("sl-name").value = "";
    document.getElementById("sl-path").value = "";
    loadSafeList();
  });

  // ---- Control Center ----
  const byId = (id) => document.getElementById(id);
  const cpuPoints = [];
  let sysChart = null;
  let scenarios = {};
  let lastKey = null;
  let lastTier = null;
  let calmPending = false;
  let labBusy = false;
  let closed = false;

  function logEvent(text, cls) {
    const li = document.createElement("li");
    li.className = cls || "";
    li.textContent = `${new Date().toLocaleTimeString()}  ${text}`;
    byId("event-log").prepend(li);
    while (byId("event-log").children.length > 30) byId("event-log").lastChild.remove();
  }

  async function post(url, body) {
    byId("lab-msg").textContent = "";
    try {
      await api(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}) });
    } catch (e) {
      byId("lab-msg").textContent = e.message;
    }
    refreshLab();
  }

  function setBanner(state, title, text) {
    byId("banner").className = `banner state-${state}`;
    byId("banner-title").textContent = title;
    byId("banner-text").textContent = text;
  }

  function drawCards(running) {
    const grid = byId("lab-grid");
    if (!grid.children.length) {
      grid.innerHTML = Object.entries(scenarios).map(([key, s]) => `
        <div class="lab-card" data-key="${escapeHtml(key)}">
          <h3>${escapeHtml(s.title)}</h3>
          <p class="muted">${escapeHtml(s.about)}</p>
          <p class="muted">Expected: ${escapeHtml(s.expected)}</p>
          <button class="btn btn-primary">Launch</button>
        </div>`).join("");
      grid.querySelectorAll(".lab-card button").forEach((b) => {
        b.addEventListener("click", () => {
          b.disabled = true;
          post("/api/lab/launch", { scenario: b.parentElement.dataset.key });
        });
      });
    }
    grid.querySelectorAll(".lab-card").forEach((card) => {
      const on = Boolean(running && running.key === card.dataset.key);
      const tier = on ? running.process?.tier : "";
      card.className = "lab-card" + (on ? (tier === "Likely miner" ? " detected" : " launched") : "");
      const btn = card.querySelector("button");
      btn.disabled = Boolean(running);
      btn.textContent = on ? (tier === "Likely miner" ? "DETECTED" : "LAUNCHED") : "Launch";
    });
  }

  function drawChart(cpu, attacking) {
    cpuPoints.push({ t: new Date().toLocaleTimeString(), cpu, attacking });
    if (cpuPoints.length > 60) cpuPoints.shift();
    if (!sysChart) {
      sysChart = new Chart(byId("sysChart").getContext("2d"), {
        type: "line",
        data: { labels: [], datasets: [{ label: "Total CPU %", data: [], borderColor: "#22c55e", tension: 0.25,
          segment: { borderColor: (c) => (cpuPoints[c.p1DataIndex]?.attacking ? "#ef4444" : "#22c55e") } }] },
        options: { responsive: true, maintainAspectRatio: false, animation: false,
          scales: { y: { min: 0, max: 100 }, x: { ticks: { maxTicksLimit: 8 } } } },
      });
    }
    sysChart.data.labels = cpuPoints.map((p) => p.t);
    sysChart.data.datasets[0].data = cpuPoints.map((p) => p.cpu);
    sysChart.update();
  }

  async function refreshLab() {
    if (labBusy || closed) return;
    labBusy = true;
    try {
      const data = await api("/api/lab");
      const overview = await api("/api/overview");
      scenarios = data.scenarios;
      const run = data.running;
      const p = run?.process;
      const tier = p?.tier;
      const cpu = Math.round(data.system_cpu);
      byId("sys-cpu").textContent = cpu;
      drawCards(run);
      drawChart(cpu, Boolean(run));

      if (run && run.key !== lastKey) {
        logEvent(`${run.key === "normal" ? "NORMAL PROGRAM STARTED" : "ATTACK LAUNCHED"}: ${scenarios[run.key].title}`, "warn");
        lastTier = null;
      }
      if (run && (tier === "Suspicious" || tier === "Likely miner") && tier !== lastTier) {
        logEvent(`${tier.toUpperCase()} detected (score ${p.score})`, tierClass(tier));
        lastTier = tier;
      }
      if (!run && lastKey) {
        logEvent("Test stopped", "safe");
        calmPending = true;
      }
      lastKey = run ? run.key : null;
      if (calmPending && !run && cpu < 50) {
        logEvent(`CPU is back to normal (${cpu}%)`, "ok");
        calmPending = false;
      }

      const flagged = overview.counts.likely_miner;
      if (!overview.agent_status.online) {
        setBanner("off", "AGENT OFFLINE", "Waiting for the agent. If this stays, check data/logs/agent.log");
      } else if (run && tier === "Likely miner") {
        setBanner("danger", "MINER DETECTED", `Score ${p.score}. See the reasons below.`);
      } else if (run && run.key === "normal") {
        setBanner("warn", "NORMAL HEAVY PROGRAM RUNNING", `CPU is high, but there is no pool connection. Status: ${tier || "checking"}.`);
      } else if (run && tier === "Suspicious") {
        setBanner("warn", "SUSPICIOUS ACTIVITY", `Score ${p.score}. Still watching.`);
      } else if (run) {
        setBanner("warn", "ATTACK LAUNCHED - checking", `Watching for ${run.seconds}s. Detection needs a few samples.`);
      } else if (flagged) {
        setBanner("danger", "MINER DETECTED", "Open the Overview tab to inspect the process.");
      } else if (cpu >= 70) {
        setBanner("warn", "CPU IS HIGH", "No test is running and no likely miner is found.");
      } else {
        setBanner("ok", "SYSTEM NORMAL", "CPU is working normally and no likely miner is found.");
      }

      byId("live-panel").classList.toggle("hidden", !run);
      if (run) {
        const score = p?.score ?? 0;
        byId("live-title").textContent = scenarios[run.key].title;
        byId("score-fill").style.width = `${Math.min(100, score)}%`;
        byId("score-fill").style.background = score >= 60 ? "#ef4444" : score >= 30 ? "#f59e0b" : "#22c55e";
        byId("live-score").textContent = `Score ${score} - ${tier || "starting"} - CPU used by this test: ${p ? Math.round(p.cpu) : 0}%`;
        byId("live-reasons").innerHTML = (p?.reasons || []).map((r) => `<li>${escapeHtml(r)}</li>`).join("");
      }
    } catch (e) {
      setBanner("off", "NOT CONNECTED", e.message);
    } finally {
      labBusy = false;
    }
  }

  byId("btn-stop").addEventListener("click", () => post("/api/lab/stop"));
  byId("btn-quit").addEventListener("click", async () => {
    if (!confirm("Close MineWatch and stop all tests?")) return;
    closed = true;
    await api("/api/quit", { method: "POST" }).catch(() => {});
    setBanner("off", "MINEWATCH CLOSED", "You can close this window.");
    switchScreen("control");
  });

  loadOverview();
  setInterval(loadOverview, 5000);
  refreshLab();
  setInterval(refreshLab, 2000);
})();
