"use strict";

const HISTORY = 60; // points kept in the throughput chart
const PROBES = 30;
const $ = (selector) => document.querySelector(selector);
const css = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();

const state = { interfaces: {}, devices: {}, pings: {}, dns: {}, capture: {}, throughput: [] };
const hostColors = new Map(); // a host keeps its colour while the page is open
const charts = {};

// ---------- formatting ----------
function bytes(value) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let n = Number(value) || 0;
  let unit = 0;
  while (n >= 1024 && unit < units.length - 1) {
    n /= 1024;
    unit++;
  }
  return `${n >= 100 || unit === 0 ? Math.round(n) : n.toFixed(1)} ${units[unit]}`;
}

const millis = (nanoseconds) => (nanoseconds ? `${(nanoseconds / 1e6).toFixed(1)} ms` : "–");

function ago(timestamp) {
  const seconds = Math.max(0, (Date.now() - new Date(timestamp)) / 1000);
  if (seconds < 60) return "just now";
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min ago`;
  return `${Math.floor(seconds / 3600)} h ago`;
}

const health = (loss) =>
  loss < 10 ? ["good", "Healthy"] : loss < 50 ? ["warn", "Degraded"] : ["bad", "Down"];

// ---------- DOM helpers ----------
// Everything is set as text: hostnames are chosen by other devices on the network.
function node(tag, text = "", className = "") {
  const element = document.createElement(tag);
  element.textContent = text;
  element.className = className;
  return element;
}

function badge([level, label]) {
  const element = node("span", "", `badge ${level}`);
  element.append(node("i"), node("span", label));
  return element;
}

function fill(table, rows, emptyMessage) {
  const body = $(`${table} tbody`);
  if (!rows.length) {
    const cell = node("td", emptyMessage, "empty");
    cell.colSpan = $(`${table} thead tr`).children.length;
    const row = node("tr");
    row.append(cell);
    body.replaceChildren(row);
    return;
  }
  body.replaceChildren(...rows.map((cells) => {
    const row = node("tr");
    row.append(...cells.map(([content, className]) => {
      const cell = node("td", "", className || "");
      cell.append(content);
      return cell;
    }));
    return row;
  }));
}

// ---------- charts ----------
const crosshair = {
  id: "crosshair",
  afterDatasetsDraw(chart) {
    const active = chart.tooltip?.getActiveElements();
    if (!active?.length) return;
    const { ctx, chartArea } = chart;
    ctx.save();
    ctx.strokeStyle = css("--axis");
    ctx.beginPath();
    ctx.moveTo(active[0].element.x, chartArea.top);
    ctx.lineTo(active[0].element.x, chartArea.bottom);
    ctx.stroke();
    ctx.restore();
  },
};

function lineChart(id, format) {
  return new Chart($(id), {
    type: "line",
    data: { labels: [], datasets: [] },
    plugins: [crosshair],
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: false,
      interaction: { mode: "index", intersect: false },
      elements: { point: { radius: 0, hoverRadius: 4 }, line: { borderWidth: 2, cubicInterpolationMode: "monotone" } },
      plugins: {
        legend: { display: false },
        tooltip: { callbacks: { label: (c) => ` ${c.dataset.label}: ${format(c.parsed.y)}` } },
      },
      scales: {
        x: { grid: { display: false }, ticks: { maxTicksLimit: 6, maxRotation: 0 } },
        y: { beginAtZero: true, ticks: { maxTicksLimit: 5, callback: (v) => format(v) } },
      },
    },
  });
}

function dataset(label, data, slot, filled = false) {
  const color = css(`--s${slot}`);
  return { label, data, borderColor: color, backgroundColor: filled ? `${color}1f` : color, fill: filled };
}

function drawChart(chart, legend, labels, datasets) {
  for (const axis of Object.values(chart.options.scales)) {
    axis.ticks.color = css("--muted");
    axis.grid.color = css("--grid");
    axis.grid.borderColor = css("--axis");
  }
  chart.data = { labels, datasets };
  chart.update();
  $(legend).replaceChildren(...datasets.map((d, i) => {
    const item = node("span");
    item.append(node("i", "", `c${d.slot ?? i + 1}`), node("span", d.label));
    return item;
  }));
}

const clock = (t) => new Date(t).toLocaleTimeString([], { hour12: false });

function drawCharts() {
  drawChart(charts.throughput, "#bandwidth-legend", state.throughput.map((p) => clock(p.time)), [
    dataset("Download", state.throughput.map((p) => p.rx), 1, true),
    dataset("Upload", state.throughput.map((p) => p.tx), 2, true),
  ]);

  const hosts = Object.keys(state.pings).sort().slice(0, 5); // five distinct colours
  for (const host of hosts) if (!hostColors.has(host)) hostColors.set(host, (hostColors.size % 5) + 1);
  const recent = hosts.map((host) => (state.pings[host].history || []).slice(-PROBES));
  const longest = recent.reduce((a, b) => (b.length > a.length ? b : a), []);
  drawChart(charts.latency, "#latency-legend", longest.map((p) => clock(p.timestamp)), hosts.map((host, i) => ({
    // A failed probe leaves a gap rather than showing as 0 ms.
    ...dataset(host, [...Array(longest.length - recent[i].length).fill(null),
      ...recent[i].map((p) => (p.success ? p.latency / 1e6 : null))], hostColors.get(host)),
    slot: hostColors.get(host),
  })));
}

// ---------- tables and summary ----------
function drawSummary() {
  const interfaces = Object.values(state.interfaces);
  const sum = (key) => interfaces.reduce((total, i) => total + (i[key] || 0), 0);
  $("#total-rx").textContent = `${bytes(sum("speed_rx"))}/s`;
  $("#total-tx").textContent = `${bytes(sum("speed_tx"))}/s`;

  const devices = Object.values(state.devices);
  $("#active-devices").textContent = devices.filter((d) => d.is_active).length;
  $("#total-devices").textContent = `of ${devices.length} seen`;

  const pings = Object.values(state.pings);
  if (!pings.length) return;
  // Unreachable hosts have no latency and must not pull the average down.
  const reachable = pings.filter((p) => p.avg_latency > 0);
  $("#avg-latency").textContent = millis(reachable.reduce((t, p) => t + p.avg_latency, 0) / (reachable.length || 1));
  const loss = pings.reduce((t, p) => t + p.packet_loss, 0) / pings.length;
  $("#packet-loss").textContent = `${loss.toFixed(1)}%`;
  $("#health").replaceChildren(badge(health(loss)));
}

function drawPings() {
  fill("#ping-table", Object.values(state.pings).sort((a, b) => a.host.localeCompare(b.host)).map((p) => {
    const probes = node("div", "", "probes");
    probes.append(...(p.history || []).slice(-PROBES).map((point) => {
      const bar = node("i", "", point.success ? "" : "fail");
      bar.title = `${clock(point.timestamp)}: ${point.success ? millis(point.latency) : "no reply"}`;
      return bar;
    }));
    return [[p.host, "mono"], [badge(health(p.packet_loss))], [probes], [millis(p.last_latency), "num"],
      [millis(p.avg_latency), "num"], [`${p.packet_loss.toFixed(1)}%`, "num"], [p.method || "–"]];
  }), "Waiting for the first probe…");
}

function drawDevices() {
  const term = $("#device-search").value.trim().toLowerCase();
  const showOffline = $("#show-inactive").checked;
  const all = Object.values(state.devices);
  const shown = all
    .filter((d) => showOffline || d.is_active)
    .filter((d) => `${d.ip} ${d.mac} ${d.hostname}`.toLowerCase().includes(term))
    .sort((a, b) => a.ip.localeCompare(b.ip, undefined, { numeric: true }));
  $("#device-count").textContent = all.length ? shown.length : "";
  fill("#devices-table", shown.map((d) => [[d.ip, "mono"], [d.hostname || "–"], [d.mac || "–", "mono"],
    [ago(d.last_seen)], [badge(d.is_active ? ["good", "Online"] : ["", "Offline"])]]),
  all.length ? "No devices match." : "No devices found yet.");
}

function drawInterfaces() {
  // Interfaces that have never carried traffic only add clutter.
  const used = Object.values(state.interfaces)
    .filter((i) => i.bytes_rx || i.bytes_tx)
    .sort((a, b) => b.bytes_rx + b.bytes_tx - (a.bytes_rx + a.bytes_tx));
  fill("#interfaces-table", used.map((i) => [[i.name, "mono"], [`${bytes(i.speed_rx)}/s`, "num"],
    [`${bytes(i.speed_tx)}/s`, "num"], [bytes(i.bytes_rx), "num"], [bytes(i.bytes_tx), "num"]]),
  "No traffic yet.");
}

const topCounts = (counts) => Object.entries(counts || {}).sort((a, b) => b[1] - a[1]).slice(0, 4)
  .map(([name, n]) => `${name} ${n}`).join(" · ");

function drawLogs() {
  const { dns, capture } = state;
  $("#dns-card").hidden = !dns.enabled;
  if (dns.enabled) {
    $("#dns-summary").textContent = `${dns.total} total · ${topCounts(dns.counts)}`;
    fill("#dns-table", (dns.entries || []).map((q) => [[clock(q.time)], [q.name, "mono"], [q.type], [q.result],
      [q.source], [millis(q.took), "num"], [q.client, "mono"]]), "No lookups yet.");
  }
  $("#capture-card").hidden = !capture.enabled;
  if (capture.enabled) {
    $("#capture-summary").textContent = `${capture.total} total · ${topCounts(capture.counts)}`;
    fill("#capture-table", (capture.entries || []).map((p) => [[clock(p.time)], [p.protocol], [p.source, "mono"],
      [p.destination, "mono"], [bytes(p.length), "num"], [p.info || "–"]]), "No packets yet.");
  }
}

function draw() {
  drawSummary();
  drawCharts();
  drawPings();
  drawDevices();
  drawInterfaces();
  drawLogs();
}

// ---------- data ----------
function receive(data) {
  state.interfaces = data.interfaces || {};
  state.devices = data.devices || {};
  state.pings = data.pings || {};
  state.dns = data.dns || {};
  state.capture = data.capture || {};
  state.throughput.push({ time: data.timestamp, rx: data.total_rx || 0, tx: data.total_tx || 0 });
  state.throughput.splice(0, state.throughput.length - HISTORY);
  $("#last-update").textContent = `Updated ${clock(data.timestamp)}`;
  draw();
}

// Fill the throughput chart with what the server already recorded.
async function loadHistory() {
  try {
    const result = await (await fetch("api/traffic")).json();
    const seconds = new Map();
    for (const i of Object.values(result.data.interfaces)) {
      for (const p of i.history || []) {
        const key = Math.round(new Date(p.timestamp) / 1000);
        const total = seconds.get(key) || { time: p.timestamp, rx: 0, tx: 0 };
        total.rx += p.speed_rx;
        total.tx += p.speed_tx;
        seconds.set(key, total);
      }
    }
    const older = [...seconds.keys()].sort((a, b) => a - b).map((key) => seconds.get(key));
    state.throughput = [...older, ...state.throughput].slice(-HISTORY);
  } catch (error) {
    console.warn("No traffic history:", error);
  }
}

function setConnection(level, label) {
  const element = $("#connection");
  element.className = `badge ${level}`;
  element.lastElementChild.textContent = label;
}

function connect() {
  const socket = new WebSocket(`${location.protocol === "https:" ? "wss:" : "ws:"}//${location.host}/ws`);
  socket.onopen = () => setConnection("good", "Live");
  socket.onmessage = (event) => receive(JSON.parse(event.data));
  socket.onclose = () => {
    setConnection("bad", "Disconnected");
    setTimeout(connect, 5000);
  };
}

// ---------- start ----------
function setTheme(theme) {
  document.documentElement.dataset.theme = theme;
}
let stored = null;
try { stored = localStorage.getItem("theme"); } catch { /* storage blocked */ }
setTheme(stored || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"));

$("#theme").addEventListener("click", () => {
  const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  setTheme(next);
  try { localStorage.setItem("theme", next); } catch { /* storage blocked */ }
  draw();
});
$("#device-search").addEventListener("input", drawDevices);
$("#show-inactive").addEventListener("change", drawDevices);
document.addEventListener("click", (event) => {
  for (const menu of document.querySelectorAll(".menu[open]")) {
    if (!menu.contains(event.target) || event.target.closest("a")) menu.open = false;
  }
});

Chart.defaults.font.family = getComputedStyle(document.body).fontFamily;
charts.throughput = lineChart("#bandwidth-chart", (v) => `${bytes(v)}/s`);
charts.latency = lineChart("#latency-chart", (v) => `${Math.round(v * 10) / 10} ms`);
draw();
loadHistory().then(connect);
