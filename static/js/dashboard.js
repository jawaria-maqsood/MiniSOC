// MiniSOC Dashboard
// Fetches initial state from the REST API, then stays live via Socket.IO.

const socket = io();

let currentFilter = "ALL";
let selectedIncidentId = null;
let riskChart = null;

// ---------- Socket connection status ----------

const statusPill = document.getElementById("connection-status");

socket.on("connect", () => {
  statusPill.classList.add("connected");
  statusPill.innerHTML = '<span class="dot"></span> Live';
});

socket.on("disconnect", () => {
  statusPill.classList.remove("connected");
  statusPill.innerHTML = '<span class="dot"></span> Disconnected';
});

// ---------- Fetch helpers ----------

async function fetchJSON(url) {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`Request failed: ${url}`);
  return res.json();
}

async function refreshStats() {
  const stats = await fetchJSON("/api/stats");
  document.getElementById("stat-total").textContent = stats.total_threats;
  document.getElementById("stat-critical").textContent = stats.critical;
  document.getElementById("stat-high").textContent = stats.high;
  updateRiskChart(stats);
}

async function refreshIncidents() {
  const incidents = await fetchJSON(`/api/incidents?severity=${currentFilter}`);
  renderIncidentTable(incidents);
}

async function refreshTopSources() {
  const sources = await fetchJSON("/api/top-sources");
  renderTopSources(sources);
}

// ---------- Rendering: Incident table ----------

function formatTime(ts) {
  // ts looks like "2026-09-10 11:30:42" — show just the time portion
  const parts = ts.split(" ");
  return parts.length > 1 ? parts[1] : ts;
}

function renderIncidentTable(incidents) {
  const body = document.getElementById("incident-table-body");
  body.innerHTML = "";

  if (incidents.length === 0) {
    body.innerHTML = '<tr class="empty-row"><td colspan="4">No incidents match this filter.</td></tr>';
    return;
  }

  for (const incident of incidents) {
    const row = document.createElement("tr");
    row.dataset.id = incident.id;
    if (incident.id === selectedIncidentId) row.classList.add("selected");

    row.innerHTML = `
      <td>${formatTime(incident.timestamp)}</td>
      <td>${incident.source_ip}</td>
      <td>${incident.alert_type}</td>
      <td><span class="risk-badge sev-${incident.severity}">${incident.risk_score}</span></td>
    `;
    row.addEventListener("click", () => selectIncident(incident));
    body.appendChild(row);
  }
}

function prependIncidentRow(incident) {
  // Only prepend live if it matches the current filter
  if (currentFilter !== "ALL" && incident.severity !== currentFilter) return;

  const body = document.getElementById("incident-table-body");
  const emptyRow = body.querySelector(".empty-row");
  if (emptyRow) emptyRow.remove();

  const row = document.createElement("tr");
  row.dataset.id = incident.id;
  row.classList.add("new-row");
  row.innerHTML = `
    <td>${formatTime(incident.timestamp)}</td>
    <td>${incident.source_ip}</td>
    <td>${incident.alert_type}</td>
    <td><span class="risk-badge sev-${incident.severity}">${incident.risk_score}</span></td>
  `;
  row.addEventListener("click", () => selectIncident(incident));
  body.prepend(row);
}

// ---------- Rendering: Incident detail ----------

function selectIncident(incident) {
  selectedIncidentId = incident.id;

  document.querySelectorAll("#incident-table-body tr").forEach(tr => {
    tr.classList.toggle("selected", tr.dataset.id === incident.id);
  });

  const detail = document.getElementById("incident-detail");
  detail.classList.remove("empty");
  detail.innerHTML = `
    <div class="detail-row"><span class="detail-label">Incident</span><span class="detail-value">${incident.id}</span></div>
    <div class="detail-row"><span class="detail-label">Type</span><span class="detail-value">${incident.alert_type}</span></div>
    <div class="detail-row"><span class="detail-label">Source</span><span class="detail-value">${incident.source_ip}</span></div>
    <div class="detail-row"><span class="detail-label">Destination</span><span class="detail-value">${incident.destination_ip || "—"}</span></div>
    <div class="detail-row"><span class="detail-label">Risk Score</span><span class="detail-value sev-${incident.severity}">${incident.risk_score} / 100</span></div>
    <div class="detail-row"><span class="detail-label">Severity</span><span class="detail-value sev-${incident.severity}">${incident.severity}</span></div>
    <div class="detail-block">
      <span class="detail-label">Description</span>
      <p>${incident.description || "No additional details."}</p>
    </div>
    <div class="detail-block">
      <span class="detail-label">Recommended Action</span>
      <p>${incident.recommended_action || "—"}</p>
    </div>
  `;
}

// ---------- Rendering: Top sources ----------

function renderTopSources(sources) {
  const body = document.getElementById("top-sources-body");
  body.innerHTML = "";

  if (sources.length === 0) {
    body.innerHTML = '<tr class="empty-row"><td colspan="2">No data yet.</td></tr>';
    return;
  }

  for (const s of sources) {
    const row = document.createElement("tr");
    row.innerHTML = `<td>${s.source_ip}</td><td>${s.incident_count}</td>`;
    body.appendChild(row);
  }
}

// ---------- Rendering: Risk distribution chart ----------

function updateRiskChart(stats) {
  const ctx = document.getElementById("risk-chart").getContext("2d");
  const data = [stats.low, stats.medium, stats.high, stats.critical];

  if (riskChart) {
    riskChart.data.datasets[0].data = data;
    riskChart.update();
    return;
  }

  riskChart = new Chart(ctx, {
    type: "bar",
    data: {
      labels: ["Low", "Medium", "High", "Critical"],
      datasets: [{
        data: data,
        backgroundColor: ["#3ecf8e", "#e8b93d", "#e8843d", "#e5484d"],
        borderRadius: 2,
        maxBarThickness: 42,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: {
        x: {
          grid: { display: false },
          ticks: { color: "#6b7686", font: { family: "IBM Plex Mono", size: 11 } },
        },
        y: {
          beginAtZero: true,
          ticks: { color: "#6b7686", precision: 0, font: { family: "IBM Plex Mono", size: 11 } },
          grid: { color: "#171e29" },
        },
      },
    },
  });
}

// ---------- Filters ----------

document.getElementById("severity-filter").addEventListener("click", (e) => {
  const btn = e.target.closest(".filter-btn");
  if (!btn) return;

  document.querySelectorAll(".filter-btn").forEach(b => b.classList.remove("active"));
  btn.classList.add("active");
  currentFilter = btn.dataset.severity;
  refreshIncidents();
});

// ---------- Live updates ----------

socket.on("new_incident", (incident) => {
  prependIncidentRow(incident);
  refreshStats();
  refreshTopSources();
});

// ---------- Init ----------

async function init() {
  try {
    await Promise.all([refreshStats(), refreshIncidents(), refreshTopSources()]);
  } catch (err) {
    console.error("MiniSOC dashboard failed to load initial data:", err);
  }
}

init();
