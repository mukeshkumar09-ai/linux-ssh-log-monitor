"use strict";

const byId = (id) => document.getElementById(id);
const filters = byId("filters");

// Usernames come from attackers, so every value is added as text, never as HTML.
function cell(content, className) {
  const td = document.createElement("td");
  if (className) td.className = className;
  td.append(content ?? "");
  return td;
}

function row(...cells) {
  const tr = document.createElement("tr");
  tr.append(...cells);
  return tr;
}

function ago(iso) {
  if (!iso) return "Never";
  const seconds = Math.max(0, (Date.now() - new Date(iso)) / 1000);
  if (seconds < 60) return "Just now";
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} h ago`;
  return new Date(iso).toLocaleDateString();
}

function shortList(names) {
  return names.length > 4
    ? `${names.slice(0, 4).join(", ")} and ${names.length - 4} more`
    : names.join(", ");
}

function badge(level) {
  const span = document.createElement("span");
  span.className = `badge ${level}`;
  span.textContent = level;
  return span;
}

function drawChart(hours) {
  const peak = Math.max(...hours, 1);
  byId("chart").replaceChildren(
    ...hours.map((count, index) => {
      const bar = document.createElement("div");
      bar.style.height = `${(count / peak) * 100}%`;
      bar.title = `${count} failed, ${23 - index} to ${24 - index} hours ago`;
      if (count === peak) bar.dataset.count = count;
      return bar;
    })
  );
}

function incidentRow(item) {
  const link = document.createElement("a");
  link.href = `/incidents/${item.id}`;
  link.textContent = item.ip;
  const address = document.createElement("div");
  address.append(link);
  if (item.location && !item.location.startsWith("Private")) {
    const place = document.createElement("div");
    place.className = "muted";
    place.textContent = item.location;
    address.append(place);
  }
  const status = item.rule ? `${item.status}, ${item.rule}ed` : item.status;
  return row(
    cell(badge(item.level)),
    cell(address),
    cell(shortList(item.usernames)),
    cell(item.failures, "num"),
    cell(ago(item.last_seen)),
    cell(status)
  );
}

async function refresh() {
  const query = new URLSearchParams(new FormData(filters));
  byId("export").href = `/export.csv?${query}`;
  try {
    const response = await fetch(`/data?${query}`);
    if (response.redirected) return void (location.href = "/login");
    if (!response.ok) throw new Error(response.status);
    const data = await response.json();
    for (const key of ["high", "failed", "attackers"]) byId(key).textContent = data[key];
    byId("high").classList.toggle("alarm", data.high > 0);
    drawChart(data.hours);
    byId("incidents").replaceChildren(...data.incidents.map(incidentRow));
    byId("empty").hidden = data.incidents.length > 0;
    byId("accounts").replaceChildren(
      ...data.accounts.map((a) =>
        row(cell(a.username), cell(a.attempts, "num"), cell(a.ips, "num"))
      )
    );
    byId("servers").replaceChildren(
      ...data.servers.map((s) =>
        row(cell(s.name), cell(s.online ? "Online" : "Offline", s.online ? "good" : "alarm"), cell(ago(s.last_seen)))
      )
    );
    byId("updated").textContent = `Live. Updated ${new Date().toLocaleTimeString()}`;
  } catch {
    byId("updated").textContent = "Connection lost. Trying again.";
  }
}

filters.addEventListener("submit", (event) => event.preventDefault());
filters.addEventListener("input", refresh);
refresh();
setInterval(refresh, 5000);
