"use strict";
const byId = id => document.getElementById(id);
const network = byId("network");
const settings = window.localStorage;
let tab = "Overview";
let status = null;
let reachable = false;
let rows = [];
let token = settings.getItem("ghost-token");
let chat = null;
let chatSync = false;
let messageKey = "";
let lastSeen = 0;
byId("nick").value = settings.getItem("ghost-nick") || "";

async function api(path, body) {
  const headers = {"X-Ghost": "1"};
  if (token) headers.Authorization = "Bearer " + token;
  const options = {headers, cache: "no-store", signal: AbortSignal.timeout(3500)};
  if (body !== undefined) {
    headers["Content-Type"] = "text/plain;charset=UTF-8";
    Object.assign(options, {method: "POST", body});
  }
  const response = await fetch("/api/" + path, options);
  if (!response.ok) {
    const error = new Error(await response.text() || "Ошибка " + response.status);
    error.status = response.status;
    throw error;
  }
  return response.status === 204 ? null : response.json();
}

function element(tag, value, css) {
  const node = document.createElement(tag);
  node.textContent = value;
  if (css) node.className = css;
  return node;
}

function card(grid, title, detail, source, css = "") {
  const node = element("article", "", "card " + css);
  node.append(element("strong", title), element("p", detail), element("small", source));
  grid.append(node);
}

const confidence = {confirmed: "Подтверждено", inferred: "Вывод", unknown: "Unknown"};
function evidence(record) {
  return [confidence[record.confidence], record.time, record.source].join(" · ");
}

function topology(container) {
  const links = new Map();
  for (const r of rows.filter(r => r.confidence === "confirmed" && r.via)) {
    const gateway = r.kind === "route" && r.detail.match(/gateway=(?!—)(\S+)/)?.[1];
    let detail, destination = r.entity;
    if (r.kind === "address") detail = "Адрес интерфейса";
    else if (gateway) {
      detail = "Маршрут через шлюз";
      destination = gateway + " → " + r.entity;
    } else if (r.kind === "route" && /scope=link\b/.test(r.detail)) {
      detail = "Маршрут с областью link";
    } else if (r.kind === "neighbor" && /MAC=(?!Unknown)(\S+)/.test(r.detail) &&
        (/NUD=(REACHABLE|STALE|DELAY|PROBE|PERMANENT|NOARP)\b/.test(r.detail) ||
         (r.detail.startsWith("ARP flags=") && (Number(r.detail.split(" ")[1].split("=")[1]) & 2)))) {
      detail = "Запись в кэше соседей";
    }
    if (!detail) continue;
    if (!links.has(r.via)) links.set(r.via, []);
    links.get(r.via).push({destination, detail, source: evidence(r)});
  }
  if (!links.size) {
    container.append(element("p", "Unknown · нет подтверждённых записей для карты."));
    return;
  }
  for (const [device, edges] of links) {
    const group = element("section", "", "card topology");
    group.append(element("h3", device));
    for (const {destination, detail, source} of edges) {
      const row = element("div", "", "relation");
      row.append(element("strong", "→ " + destination), element("p", detail), element("small", source));
      group.append(row);
    }
    container.append(group);
  }
}

function renderNetwork() {
  const messenger = tab === "Messenger";
  network.hidden = messenger;
  byId("messenger").hidden = !messenger;
  if (messenger) return;
  network.replaceChildren(element("h2", tab));
  if (tab === "Settings") {
    network.append(element("p", "Ключ WPA2 задаётся через USB. Кириллица и латиница используют локальный Reaver при наличии файла. Иначе используется системный шрифт."));
    return;
  }
  if (tab === "Cyber Range") {
    network.append(element("p", "Полигон запускается на Linux и доступен через loopback. Порты выводятся при запуске."),
      element("code", "python3 linux/range_lab.py serve"),
      element("p", "Задания: найти заголовок X-Ghost-Challenge в HTTP, прочитать запись TXT в DNS и разобрать префикс длины в ответе TCP. Команда check сверяет ответ с живым сервисом."));
    return;
  }
  if (!status || !status.updated) {
    network.append(element("p", reachable ? "Unknown · ESP ещё не принял снимок Linux." : "Unknown · ESP недоступен."));
    return;
  }
  if (!reachable || status.agent === "offline")
    network.append(element("p", "Показан последний снимок. Текущие сведения о Linux недоступны.", "muted"));
  const grid = element("div", "", "grid");
  network.append(grid);
  if (tab === "Topology") return topology(grid);
  const kinds = {
    Overview: ["interface", "dns", "dhcp", "segment"],
    Discovery: ["neighbor", "vendor", "advertisement"],
    Inspector: ["address", "route", "service", "diagnostic"],
    Events: ["event"]
  };
  const relevant = rows.filter(r => kinds[tab]?.includes(r.kind));
  if (!relevant.length)
    grid.append(element("p", tab === "Events" ? "В снимке нет записей об изменениях." : "Unknown · раздел отсутствует в снимке."));
  for (const r of relevant)
    card(grid, [r.entity, r.via].filter(Boolean).join(" · "), r.detail, evidence(r));
}

async function refreshStatus() {
  try {
    const next = await api("status");
    rows = next.rows.split("\n").filter(Boolean).map(row => {
      const [, kind, confidence, source, time, entity, via, detail] = row.split("\t");
      return {kind, confidence, source, time, entity, via, detail};
    });
    status = next;
    reachable = true;
  } catch {
    reachable = false;
  }
  const updated = status?.updated || "Unknown";
  const line = reachable
    ? `ESP Online · Linux ${status.agent === "online" ? "Online" : "Offline"} · Последний снимок ${updated} · Свободная память ${status.free_heap} Б · Клиенты Wi-Fi ${status.stations}`
    : `ESP Offline · Linux Unknown · Последний снимок ${updated}`;
  if (byId("status").textContent !== line) {
    byId("status").textContent = line;
    renderNetwork();
  } else {
    const key = status?.rows;
    if (key !== refreshStatus.previousRows) renderNetwork();
  }
  refreshStatus.previousRows = status?.rows;
}

function renderChat() {
  byId("profile-action").textContent = token ? "Сохранить никнейм" : "Войти";
  byId("conversation").hidden = !chat;
  if (!chat) {
    byId("badge").hidden = true;
    byId("messages").replaceChildren();
    byId("people").textContent = "";
    return;
  }
  const unread = chat.messages.filter(m => m.id > lastSeen && m.from !== chat.self).length;
  if (tab === "Messenger" && document.visibilityState === "visible") {
    lastSeen = Math.max(lastSeen, ...chat.messages.map(m => m.id));
    settings.setItem(messageKey, String(lastSeen));
    byId("badge").hidden = true;
  } else {
    byId("badge").hidden = unread === 0;
    byId("badge").textContent = String(unread);
  }
  byId("people").textContent = "На связи: " + chat.people.map(p => p.nick).join(", ");
  const select = byId("recipient");
  const selected = select.value;
  select.replaceChildren(new Option("Общий чат", "0"));
  for (const p of chat.people.filter(p => p.id !== chat.self)) select.add(new Option(p.nick, p.id));
  if ([...select.options].some(o => o.value === selected)) select.value = selected;
  const list = byId("messages");
  const wasAtBottom = list.scrollHeight - list.scrollTop - list.clientHeight < 24;
  list.replaceChildren(...chat.messages.map(m =>
    element("li", `${m.to ? "ЛС · " : ""}${m.nick}: ${m.body}`)));
  if (wasAtBottom) list.scrollTop = list.scrollHeight;
}

async function refreshChat() {
  if (!token || chatSync) return;
  chatSync = true;
  try {
    chat = await api("messages");
    const key = `ghost-seen-${chat.boot}-${chat.self}`;
    if (key !== messageKey) {
      messageKey = key;
      lastSeen = Number(settings.getItem(key)) || 0;
    }
    byId("chat-error").textContent = "";
    renderChat();
  } catch (error) {
    if (error.status === 401) {
      settings.removeItem("ghost-token");
      token = null;
      chat = null;
      renderChat();
    }
    byId("chat-error").textContent = error.message;
  } finally {
    chatSync = false;
  }
}

for (const button of document.querySelectorAll("nav button")) {
  button.addEventListener("click", () => {
    document.querySelector("nav [aria-current]").removeAttribute("aria-current");
    button.setAttribute("aria-current", "page");
    tab = button.dataset.tab;
    renderNetwork();
    renderChat();
  });
}

byId("profile").addEventListener("submit", async event => {
  event.preventDefault();
  const nick = byId("nick").value.trim();
  try {
    if (token) await api("nick", nick);
    else {
      token = (await api("join", nick)).token;
      settings.setItem("ghost-token", token);
    }
    settings.setItem("ghost-nick", nick);
    await refreshChat();
  } catch (error) {
    byId("chat-error").textContent = error.message;
  }
});

byId("send").addEventListener("submit", async event => {
  event.preventDefault();
  const input = byId("message");
  try {
    await api("send", byId("recipient").value + "\n" + input.value);
    input.value = "";
    await refreshChat();
  } catch (error) {
    byId("chat-error").textContent = error.message;
  }
});

document.addEventListener("visibilitychange", renderChat);
renderNetwork();
renderChat();
async function poll() {
  await refreshStatus();
  await refreshChat();
  setTimeout(poll, 3500);
}
poll();
