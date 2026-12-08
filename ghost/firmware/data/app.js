"use strict";
const byId = id => document.getElementById(id);
const network = byId("network");
const settings = window.localStorage;
let tab = "home";
let mode = "devices";
let view = "";
let exerciseKey = "http";
const labDrafts = new Map();
let status = null;
let reachable = false;
let token = settings.getItem("ghost-token");
let chat = null;
let chatSync = false;
let chatSending = false;
let messageKey = "";
let thread = null;
let chatReachable = false;
let readState = {};
let lastMessagesKey = "";
const peers = new Map();
const times = new Map();
const chatDrafts = new Map();
byId("nick").value = settings.getItem("ghost-nick") || "";

async function api(path, body) {
  const headers = {"X-Ghost": "1"};
  if (token && path !== "status") headers.Authorization = "Bearer " + token;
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

function technicalText(tag, value) {
  const node = element(tag, "", "technical");
  fillTechnical(node, value);
  return node;
}
function fillTechnical(node, value) {
  node.replaceChildren();
  for (const part of value.match(/[^/:]*[/:]|[^/:]+/g) || []) {
    if (!part) continue;
    node.append(part);
    if (/[/:]$/.test(part)) node.append(document.createElement("wbr"));
  }
}

const confidence = {confirmed: "Есть запись", inferred: "Вывод по записи", unknown: "Неизвестно"};
const topics = {
  interface: ["Интерфейс", "Точка подключения Linux. Имя и состояние показывают, какой сетевой интерфейс известен системе."],
  address: ["IP и префикс", "IP адресует узел. Число после косой черты задаёт общую часть адресов подсети и помогает понять, какие адреса могут быть локальными."],
  route: ["Маршрут и шлюз", "Маршрут говорит, куда Linux передаст пакет. Маршрут по умолчанию используется, когда нет более точного. Шлюз — следующий узел по этой записи."],
  neighbor: ["Сосед и MAC", "Кэш связывает IP соседа с MAC, адресом на локальном канале. Запись STALE устарела, REACHABLE подтверждалась недавно, FAILED или INCOMPLETE означают сбой или незавершённое сопоставление."],
  dns: ["DNS", "Служба переводит имена в IP. Записанный адрес показывает, куда настроен обращаться Linux. Адрес 127.x.x.x или ::1 указывает на эту же машину."],
  dhcp: ["DHCP и аренда", "DHCP выдаёт настройки на ограниченный срок. Сведения об аренде помогают узнать, кто выдал адрес, как долго он действует и какие DNS или шлюз были предложены."],
  service: ["Локальные сокеты", "TCP LISTEN ждёт соединений. UDP сокет может принимать датаграммы. Адрес и порт показывают, где программа слушает. Видимость с другого узла по ним не установлена."],
  segment: ["Подсеть", "Подсеть рассчитана по адресу и длине префикса интерфейса. Это оценка диапазона адресов. Границы кабельной сети и число устройств из неё не следуют."],
  advertisement: ["mDNS и DNS-SD", "Устройства могут объявлять локальные сервисы. PTR в кэше указывает на объявленный тип. Он не подтверждает, что сервис доступен сейчас или принадлежит конкретному узлу."],
  vendor: ["Префикс MAC (OUI)", "Реестр связывает начало глобального MAC с организацией. Это подсказка о владельце префикса, по которой нельзя установить модель или назначение устройства."],
  diagnostic: ["Проверка TCP", "Подключение к одному согласованному адресу и порту. Успех подтверждает соединение в этот момент. Протокол приложения и роль сервера остаются неизвестны."],
  event: ["Запись журнала", "Наблюдаемое изменение или ограничение переданного снимка. Событие относится к данным Linux и к указанному времени."]
};

const parameters = {
  mtu: ["Размер пакета (MTU)", "Максимальный размер пакета на интерфейсе. Помогает объяснить, когда крупный пакет нужно передавать иначе."],
  UP: ["Состояние UP", "Интерфейс считается поднятым. Это не доказывает доступность интернета."],
  DOWN: ["Состояние DOWN", "Интерфейс выключен или канал не поднят. Это состояние сообщает Linux."],
  gateway: ["Следующий узел", "IP, на который Linux передаёт пакет по маршруту."],
  table: ["Таблица маршрутов", "Набор правил направления пакетов. Linux может выбирать разные таблицы в зависимости от правил маршрутизации."],
  metric: ["Приоритет маршрута", "При прочих равных Linux обычно предпочитает маршрут с меньшей метрикой."],
  protocol: ["Источник маршрута", "Как Linux классифицирует происхождение записи: например, установлена ядром или получена через DHCP."],
  scope: ["Область маршрута", "Ограничивает применение записи. link означает маршрут через локальный канал, host относится к самой машине."],
  type: ["Тип маршрута", "Определяет действие по записи. Например, unicast направляет трафик одному получателю, unreachable сообщает о недостижимости."],
  NUD: ["Состояние соседа (NUD)", "Оценка записи в ядре. REACHABLE проверена недавно, STALE устарела, DELAY ждёт проверки, PROBE проверяется, FAILED не подтвердилась, INCOMPLETE ещё не содержит готового сопоставления. PERMANENT означает постоянную запись, NOARP — отсутствие проверки через этот механизм."],
  MAC: ["Адрес канала (MAC)", "Идентификатор интерфейса на локальном канале. Он может быть изменён, поэтому совпадение не доказывает идентичность устройства."],
  "ARP flags": ["Флаги ARP", "Состояние записи IPv4. Бит 0x2 означает, что Linux знает MAC для этого IP."],
  nameserver: ["Адрес DNS", "Куда локальный резолвер отправляет запросы имён."],
  search: ["Список доменов поиска", "Суффиксы, которые резолвер может добавлять к коротким именам."],
  domain: ["Домен поиска", "Суффикс, который резолвер может добавлять к короткому имени."],
  dhcp_server_identifier: ["Идентификатор сервера", "Адрес, указанный сервером в аренде DHCP. Он отражает конфигурацию этой аренды."],
  dhcp_lease_time: ["Срок аренды", "На какой срок сервер выдал настройки."],
  expiry: ["Истечение аренды", "Время, после которого требуется обновить выданные настройки."],
  ip_address: ["Выданный IPv4", "Адрес, выданный этой машине по DHCP."],
  ip6_address: ["Выданный IPv6", "IPv6, выданный в аренду."],
  subnet_mask: ["Маска сети", "Граница между общей частью адресов подсети и адресом отдельного узла."],
  routers: ["Предложенные шлюзы", "Адреса шлюзов, полученные при настройке. Активный маршрут нужно сверять с таблицей маршрутизации."],
  domain_name_servers: ["Предложенные DNS", "Адреса DNS, полученные при настройке. Текущий системный выбор показан в разделе DNS."],
  dhcp6_name_servers: ["Предложенные DNS IPv6", "Адреса DNS, полученные из DHCPv6."],
  max_life: ["Действительность аренды", "Максимальный срок, в течение которого адрес может оставаться действительным."],
  preferred_life: ["Предпочтительный срок", "До какого срока адрес предпочтителен для новых локальных соединений."],
  "kernel state": ["Состояние сокета в ядре", "Код 0A означает слушающий TCP, 07 в данном источнике обозначает локальный UDP без установленного соединения."]
};
Object.assign(parameters, {
  ADDRESS: parameters.ip_address, NETMASK: parameters.subnet_mask, ROUTER: parameters.routers,
  DNS: parameters.domain_name_servers, SERVER_ADDRESS: parameters.dhcp_server_identifier,
  LIFETIME: parameters.dhcp_lease_time
});

let selectedDevice = null;
let deviceFilter = "all";
let deviceLimit = 12;
const drafts = new Map();
const expanded = new Set();
const savedKey = "ghost-intelligence-snapshots-v1";
const journal = new Map();
let model = {nodes: new Map(), links: [], raw: [], summaries: [], partial: false};
let mapView = null;
let compareA = "", compareB = "", saveMessage = "";
let lastRendered = "";

function fields(row) {
  return Object.fromEntries(row.detail.split(" · ").filter(part => part.includes("=")).map(part => {
    const index = part.indexOf("=");
    return [part.slice(0, index), part.slice(index + 1)];
  }));
}
function parseRows(payload) {
  return payload.split("\n").filter(line => line.startsWith("R\t")).flatMap(line => {
    const [, kind, certainty, source, time, entity, via, detail, ...extra] = line.split("\t");
    return detail !== undefined && !extra.length && Object.hasOwn(topics, kind) && Object.hasOwn(confidence, certainty)
      ? [{kind, confidence: certainty, source, time, entity, via, detail}] : [];
  });
}
function noteRow(record) {
  return record.kind === "event" && /^GHOST Intelligence 2(?: · |$)/.test(record.source);
}
function recordedMac(row) {
  const values = fields(row);
  const mac = values.MAC || "";
  const valid = /^(?:[\da-f]{2}:){5}[\da-f]{2}$/i.test(mac) &&
    mac !== "00:00:00:00:00:00" && !(parseInt(mac, 16) & 1);
  return valid && (["REACHABLE", "STALE", "DELAY", "PROBE", "PERMANENT", "NOARP"]
    .some(state => values.NUD?.split(",").includes(state)) || Boolean(Number(values["ARP flags"]) & 2));
}
function addr(value) {
  return typeof value === "string" && (/(?:^[\da-f:]+(?::[\da-f.:]+)+)(?:%[\w.-]+)?$/i.test(value) ||
    /^(?:\d{1,3}\.){3}\d{1,3}$/.test(value) && value.split(".").every(n => Number(n) <= 255));
}
function usableHop(value) {
  return addr(value) && value !== "0.0.0.0" && !/^:+$/.test(value) &&
    !/^ff[\da-f]{2}:/i.test(value) && !/^(?:22[4-9]|23\d)\./.test(value);
}
function displayTime(value) {
  const parsed = Date.parse(value);
  return Number.isFinite(parsed)
    ? new Intl.DateTimeFormat("ru", {dateStyle: "short", timeStyle: "medium", timeZone: "UTC"}).format(parsed) + " UTC"
    : "Время неизвестно";
}
function evidence(record) {
  return [confidence[record.confidence], displayTime(record.time), record.source].join(" · ");
}
function reasons(record) {
  const detail = record.detail;
  if (/operation not permitted|permission denied|access denied|accessdenied/i.test(detail))
    return "Среда или права Linux не разрешили прочитать источник. Доступны только данные из других источников.";
  if (/timed out|timeout/i.test(detail)) return "Источник не ответил за отведённое время.";
  if (/utility unavailable|not found|unknown command/i.test(detail)) return "Нужной системной утилиты нет или она не поддерживает этот режим.";
  if (/invalid json/i.test(detail)) return "Системная утилита вернула формат, который агент не может разобрать.";
  if (/lease/i.test(detail)) return "Не удалось прочитать подходящие параметры аренды DHCP. Сеть может использовать статическую настройку или другой менеджер.";
  if (/no service ptr/i.test(detail)) return "В локальном кэше mDNS не найдено объявлений нужного типа.";
  if (/failed to connect|could not connect|connection refused/i.test(detail))
    return "Локальная служба недоступна или её интерфейс чтения выключен.";
  if (/no readable resolver/i.test(detail)) return "В системном файле DNS нет доступных записей о резолвере.";
  if (/file unavailable/i.test(detail)) return "Системный файл отсутствует или недоступен для чтения.";
  if (/records omitted/i.test(detail)) return "Часть записей не поместилась в буфер ESP.";
  if (record.kind === "vendor") return "Для префикса нет подходящей записи локального реестра.";
  return "Источник не предоставил сведения. Точный ответ источника доступен в технических данных.";
}

function makeModel(records) {
  const raw = records.filter(r => !noteRow(r));
  const result = {
    raw,
    nodes: new Map(),
    links: [],
    summaries: records.filter(r => noteRow(r) && r.via.startsWith("summary:")),
    partial: raw.some(r => r.kind === "event" && r.source === "UART")
  };
  function node(type, via, label, r) {
    const id = JSON.stringify([type, via, label]);
    if (!result.nodes.has(id)) result.nodes.set(id, {id, type, via, label, facts: [], roles: []});
    const item = result.nodes.get(id);
    if (r && !item.facts.includes(r)) item.facts.push(r);
    return item;
  }
  function edge(parent, child, r) {
    const prior = result.links.find(link => link.parent === parent.id && link.child === child.id);
    if (prior) {
      if (r.confidence === "confirmed") prior.confirmed = true;
    } else result.links.push({parent: parent.id, child: child.id, confirmed: r.confidence === "confirmed"});
  }
  for (const r of raw) {
    if (r.kind === "interface" && r.confidence === "confirmed") {
      node("interface", r.entity, r.entity, r);
    } else if (r.via && ["address", "segment", "neighbor", "route"].includes(r.kind) &&
               r.confidence !== "unknown") {
      const field = fields(r).gateway;
      const direct = fields(r).scope === "link" && /\/\d+$/.test(r.entity);
      if (r.kind === "route" && !usableHop(field) && !direct) continue;
      if (r.kind === "neighbor" && !addr(r.entity)) continue;
      const adapter = node("interface", r.via, r.via, r);
      if (r.kind === "segment" || r.kind === "route" && !usableHop(field)) {
        const segment = node("segment", r.via, r.entity.replace(/^IPv[46] /, ""), r);
        edge(adapter, segment, r);
      } else if (r.kind === "route" && usableHop(field)) {
        const peer = node("peer", r.via, field, r);
        edge(adapter, peer, r);
      } else if (r.kind === "neighbor") {
        const peer = node("peer", r.via, r.entity, r);
        if (recordedMac(r)) edge(adapter, peer, r);
      }
    }
  }
  for (const device of result.nodes.values()) {
    if (device.type !== "peer") continue;
    const candidateCount = [...result.nodes.values()].filter(n => n.type === "peer" && n.label === device.label).length;
    for (const r of raw) {
      if (r.kind === "vendor" && r.via === device.via && r.entity === device.label) device.facts.push(r);
      const sameScope = r.via === device.via || (!r.via && candidateCount === 1 && !/^fe[89ab]/i.test(device.label));
      if (!sameScope || r.confidence !== "confirmed") continue;
      if (r.kind === "dns" && r.detail === device.label) {
        device.facts.push(r);
        device.roles.push({record: r, title: "Указан в настройках DNS",
          limit: "Этот же IP указан как адрес DNS. Ответы службы и тип устройства по записи не установлены."});
      }
      if (r.kind === "dhcp" && /(?:dhcp_server_identifier|SERVER_ADDRESS)$/.test(r.entity) && r.detail === device.label) {
        device.facts.push(r);
        device.roles.push({record: r, title: "Указан в аренде DHCP",
          limit: "Запись связывает адрес с выдачей параметров. Другие функции оборудования неизвестны."});
      }
    }
    const route = device.facts.find(r => r.kind === "route" && r.confidence === "confirmed");
    if (route) device.roles.unshift({record: route, title: "Указан как следующий шлюз",
      limit: "Таблица Linux направляет через этот IP часть трафика. Из неё нельзя установить модель или набор остальных функций."});
  }
  return result;
}

function details(label, key) {
  const node = element("details", "", "disclosure");
  node.append(element("summary", label));
  if (key) {
    node.open = expanded.has(key);
    node.addEventListener("toggle", () => {
      if (node.open) expanded.add(key);
      else expanded.delete(key);
    });
  }
  return node;
}
function explainFields(record) {
  const options = Object.keys(fields(record)).filter(name => Object.hasOwn(parameters, name)).map(name => parameters[name]);
  if (record.kind === "dhcp" || record.kind === "dns") {
    const suffix = record.entity.split(" ").at(-1);
    if (Object.hasOwn(parameters, suffix)) options.push(parameters[suffix]);
    else if (/^IP[46]\.DNS/.test(suffix)) options.push(parameters.nameserver);
  }
  if (record.kind === "interface") {
    const [state, mac, mtu] = record.detail.split(" · ");
    if (Object.hasOwn(parameters, state)) options.push(parameters[state]);
    if (mac && mac.includes(":")) options.push(parameters.MAC);
    if (mtu && /^\d+$/.test(mtu)) options.push(parameters.mtu);
  }
  if (!options.length) return null;
  const list = element("dl", "", "terms");
  for (const [title, detail] of new Set(options)) list.append(element("dt", title), element("dd", detail));
  return list;
}
function evidenceItem(record) {
  const row = element("article", "", "evidence-row");
  row.append(element("h4", topics[record.kind][0] + " · " + record.entity),
    element("p", record.detail || "Значение содержится в названии записи.", record.detail ? "technical" : "muted"),
    element("small", evidence(record)));
  const help = explainFields(record);
  if (help) row.append(help);
  return row;
}
function appendEvidence(container, records, stateKey = "evidence") {
  const panel = details(`Технические данные · ${records.length}`, stateKey);
  const grouped = new Map();
  for (const record of records) {
    if (!grouped.has(record.kind)) grouped.set(record.kind, []);
    grouped.get(record.kind).push(record);
  }
  for (const [kind, records] of grouped) {
    const section = details(topics[kind][0] + ` (${records.length})`, stateKey + ":" + kind);
    section.append(element("p", topics[kind][1], "muted"));
    section.addEventListener("toggle", () => {
      if (section.open && section.childElementCount === 2) section.append(...records.map(evidenceItem));
    });
    if (section.open) section.append(...records.map(evidenceItem));
    panel.append(section);
  }
  if (!records.length) panel.append(element("p", "Подходящих записей нет."));
  container.append(panel);
}
function button(label, action, css = "") {
  const node = element("button", label, css);
  node.type = "button";
  node.addEventListener("click", action);
  return node;
}
function icon(name) {
  const img = svg("svg", {class: "icon", "aria-hidden": "true"});
  img.append(svg("use", {href: "#i-" + name}));
  return img;
}
function iconButton(name, label, action) {
  const control = button("", action, "icon-button");
  control.setAttribute("aria-label", label);
  control.append(icon(name));
  return control;
}
function labeledButton(name, label, action, css = "") {
  const control = button("", action, css);
  control.append(icon(name), element("span", label));
  return control;
}
function focusHeading() {
  const heading = network.querySelector("h1");
  if (heading) { heading.tabIndex = -1; heading.focus({preventScroll: true}); }
}
function selectTab(name, changeFocus = true) {
  tab = name;
  view = "";
  byId("workspace").scrollTop = 0;
  renderNetwork();
  if (changeFocus && tab !== "chat") focusHeading();
}
function networkView(next) {
  view = next;
  byId("workspace").scrollTop = 0;
  renderNetwork();
  focusHeading();
}
function investigate(id) {
  selectedDevice = id;
  networkView("device");
}
function empty(container, name, title, copy, action) {
  const panel = element("section", "", "surface empty");
  panel.append(icon(name), element("h2", title), element("p", copy, "muted"));
  if (action) panel.append(action);
  container.append(panel);
}
function deviceName(device) {
  if (device.type === "interface") return "Интерфейс Linux";
  if (device.type === "segment") return "Подсеть";
  if (device.roles.some(role => role.record.kind === "route")) return "Шлюз по данным Linux";
  if (device.facts.some(record => record.kind === "neighbor" && recordedMac(record))) return "Сосед по данным Linux";
  return "IP из неполной записи";
}
function heading(title, copy, css = "") {
  const node = element("div", "", "page-heading " + css);
  node.append(element("h1", title));
  if (copy) node.append(element("p", copy));
  return node;
}
function connection(name, glyph, state, text) {
  const line = element("div", "", "connection-row" + (state ? " online" : ""));
  const data = element("span", "", "status-inline connection-text");
  data.append(element("i", "", "status-dot"), element("span", text));
  line.append(icon(glyph), element("strong", name), data);
  return line;
}
function staleNotice() {
  if (status?.updated && (!reachable || status.agent !== "online")) {
    network.append(element("p", "Показан последний полученный снимок. Свежих данных пока нет.", "notice"));
  }
}
function renderHome() {
  const intro = heading("Обзор сети", "Посмотрите, что Linux знает о доступной части сети.", "home-head");
  intro.append(labeledButton("arrow", "Исследовать сеть", () => { mode = "devices"; selectTab("network"); },
    "primary hero-action"));
  network.append(intro);
  const layout = element("div", "", "home-layout");
  const overview = element("section", "", "surface home-facts");
  overview.append(element("h2", "Что уже известно"));
  const summary = element("ul", "", "fact-list");
  if (model.summaries.length) {
    for (const item of model.summaries.slice(0, 3)) {
      const row = element("li", "", item.confidence === "unknown" ? "unknown" : "");
      const end = item.detail.indexOf(". ");
      let short = end < 0 ? item.detail : item.detail.slice(0, end + 1);
      const count = short.match(/: (\d+)\./)?.[1];
      if (count && item.via === "summary:local") short = "Точек подключения с IP-адресом: " + count;
      if (count && item.via === "summary:peer") short = "Записей о соседях в кэше: " + count;
      row.append(element("h3", item.entity), element("p", short));
      summary.append(row);
    }
    overview.append(summary);
  } else {
    overview.append(element("p", status?.updated
      ? "Снимок получен. Откройте сеть, чтобы посмотреть доступные узлы и карту."
      : "Первый снимок появится здесь после подключения USB и запуска агента Linux.", "muted"));
  }
  const sidebar = element("div", "", "home-side");
  const link = element("section", "", "surface home-connections");
  const espText = reachable ? "Подключена" : statusChecked ? "Недоступна" : "Подключение";
  const agentUp = reachable && status?.agent === "online";
  const agentText = agentUp ? "Подключён" : reachable ? "Нет связи" : "Неизвестно";
  link.id = "status";
  link.append(element("h2", "Подключение"), connection("ESP", "chip", reachable, espText),
    connection("Агент Linux", "terminal", agentUp, agentText));
  if (status?.updated) link.append(element("p", "Снимок · " + displayTime(status.updated), "connection-note"));
  if (status?.updated && !agentUp) link.append(element("p", "Сведения сохранены в последнем снимке.", "connection-note"));
  const shortcuts = element("section", "", "surface shortcut-list");
  const actions = [
    ["chat", "Чат в локальной сети", () => selectTab("chat")],
    ["lab", "Учебные упражнения", () => selectTab("lab")]
  ];
  for (const [glyph, label, action] of actions) {
    const control = labeledButton(glyph, label, action);
    control.append(icon("chevron"));
    shortcuts.append(control);
  }
  sidebar.append(link, shortcuts);
  layout.append(overview, sidebar);
  network.append(layout);
}
function deviceBrief(device) {
  if (device.type === "interface") return "Интерфейс и настройки локальной машины";
  const gateway = device.roles.find(role => role.record.kind === "route");
  if (gateway) return "Этот адрес указан следующим узлом в маршруте Linux";
  if (device.roles.length) return device.roles[0].title;
  if (device.type === "segment") return "Диапазон адресов из настроек интерфейса";
  return device.facts.some(recordedMac)
    ? "Linux сохранил соответствие IP и MAC в кэше"
    : "Linux знает IP, но сопоставление с MAC пока не подтверждено";
}
function renderDevices() {
  const rank = node => node.roles.some(role => role.record.kind === "route") ? 0
    : node.type === "peer" ? 1 : node.type === "interface" ? 2 : 3;
  const all = [...model.nodes.values()].sort((a, b) => rank(a) - rank(b) || a.label.localeCompare(b.label));
  if (!all.length) return empty(network, "network", "Устройства пока не видны",
    "Подключите ESP к Linux по USB и запустите агент. После первого снимка здесь появятся известные узлы.");
  const filter = element("select");
  filter.id = "device-filter";
  filter.setAttribute("aria-label", "Показать узлы");
  for (const [key, label] of [["all", "Все узлы"], ["peer", "Соседи и шлюзы"],
    ["interface", "Интерфейсы Linux"], ["segment", "Подсети"]]) filter.add(new Option(label, key));
  filter.value = deviceFilter;
  filter.addEventListener("change", () => {
    deviceFilter = filter.value;
    deviceLimit = 12;
    renderNetwork();
    byId("device-filter")?.focus({preventScroll: true});
  });
  const panel = element("section", "", "surface");
  const tools = element("div", "", "filter-row");
  tools.append(element("h2", "Известные узлы"), filter);
  panel.append(tools);
  const list = element("ul", "", "device-list");
  const shown = all.filter(device => deviceFilter === "all" || device.type === deviceFilter);
  for (const device of shown.slice(0, deviceLimit)) {
    const item = element("li");
    const control = button("", () => investigate(device.id), "device-row");
    const copy = element("span", "", "device-copy");
    copy.append(technicalText("strong", device.label), element("span", deviceBrief(device)));
    control.append(icon(device.type === "interface" ? "chip" : device.type === "segment" ? "layers" : "network"),
      copy, icon("chevron"));
    item.append(control);
    list.append(item);
  }
  panel.append(list);
  if (!shown.length) panel.append(element("p", "В этом снимке нет узлов выбранного типа.", "muted"));
  if (shown.length > deviceLimit) panel.append(button("Показать ещё", () => { deviceLimit += 12; renderNetwork(); }));
  network.append(panel);
}
function svg(tag, attributes = {}) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [key, value] of Object.entries(attributes)) node.setAttribute(key, value);
  return node;
}
function renderMap() {
  const graphNodes = [...model.nodes.values()];
  if (!graphNodes.length) {
    return empty(network, "network", "Карта пока пуста", "Она появится после снимка с известными адресами и интерфейсами.");
  }
  const legend = element("p", "", "legend");
  legend.append(element("span", "Запись Linux", "solid"), element("span", "Подсеть по префиксу", "dashed"));
  const panel = element("section", "", "surface map-panel");
  panel.append(legend);
  const diagram = svg("svg", {class: "map", role: "group", "aria-label": "Карта сети"});
  const coordinates = new Map();
  const linked = new Set(model.links.map(link => link.child));
  let y = 52;
  for (const node of graphNodes.filter(n => n.type === "interface")) {
    const children = graphNodes.filter(n => n.type !== "interface" && n.via === node.via && linked.has(n.id));
    const top = y;
    for (const child of children) {
      coordinates.set(child.id, {x: 321, y});
      y += 68;
    }
    coordinates.set(node.id, {x: 105, y: (top + Math.max(top, y - 68)) / 2});
    y = Math.max(y, top + 68) + 18;
  }
  for (const node of graphNodes.filter(n => !coordinates.has(n.id))) {
    coordinates.set(node.id, {x: 321, y});
    y += 68;
  }
  const width = 432, height = Math.max(175, y);
  diagram.style.setProperty("--map-ratio", width + " / " + Math.min(height, 500));
  const fit = () => ({x: 0, y: 0, w: width, h: height});
  if (!mapView || mapView.base !== height) mapView = {...fit(), base: height};
  function show() {
    diagram.setAttribute("viewBox", [mapView.x, mapView.y, mapView.w, mapView.h].join(" "));
    diagram.classList.toggle("zoomed", mapView.w < width);
    zoomReadout.textContent = Math.round(width / mapView.w * 100) + "%";
  }
  function zoom(scale) {
    const next = Math.min(width * 1.5, Math.max(width / 4, mapView.w / scale));
    const nextH = Math.min(height * 1.5, Math.max(160, mapView.h * (next / mapView.w)));
    const focus = coordinates.get(selectedDevice);
    const x = focus?.x ?? mapView.x + mapView.w / 2;
    const y = focus?.y ?? mapView.y + mapView.h / 2;
    mapView = {x: x - next / 2, y: y - nextH / 2, w: next, h: nextH, base: height};
    show();
  }
  const toolbar = element("div", "", "actions map-controls");
  const zoomIn = iconButton("plus", "Увеличить карту", () => zoom(1.35));
  const zoomOut = iconButton("minus", "Уменьшить карту", () => zoom(1 / 1.35));
  const zoomReadout = element("output");
  toolbar.append(zoomIn, zoomOut, iconButton("target", "Центрировать карту", () => {
    mapView = {...fit(), base: height};
    if (selectedDevice) zoom(1.35);
    else show();
  }), zoomReadout);
  for (const link of model.links) {
    const left = coordinates.get(link.parent), right = coordinates.get(link.child);
    diagram.append(svg("line", {x1: left.x, y1: left.y, x2: right.x, y2: right.y,
      class: link.confirmed ? "map-link" : "map-link inferred"}));
  }
  const pick = element("select");
  pick.setAttribute("aria-label", "Узел на карте");
  pick.add(new Option("Выбрать узел", ""));
  const inspection = element("div", "", "map-selection");
  inspection.setAttribute("aria-live", "polite");
  const marks = new Map();
  function updateSelection() {
    const device = model.nodes.get(selectedDevice);
    inspection.replaceChildren();
    pick.value = device?.id || "";
    for (const [id, mark] of marks) mark.setAttribute("aria-pressed", String(device?.id === id));
    if (!device) {
      inspection.append(element("p", "Нажмите на узел или выберите его из списка."));
      return;
    }
    inspection.append(technicalText("strong", device.label),
      element("p", deviceName(device) + (device.type === "interface" ? "" : ` · ${device.via}`)),
      button("Об узле", () => investigate(device.id), "primary"));
  }
  for (const device of graphNodes) {
    const {x, y} = coordinates.get(device.id);
    const label = device.label.length > 15
      ? device.label.slice(0, 8) + "…" + device.label.slice(-5) : device.label;
    pick.add(new Option(`${device.label} · ${deviceName(device)}`, device.id));
    const mark = svg("g", {class: "map-node", role: "button", tabindex: "0", "aria-label": device.label + " · " + deviceName(device)});
    const title = svg("title");
    title.textContent = device.label;
    const line = svg("text", {x, y: y + 5, "text-anchor": "middle"});
    line.textContent = label;
    mark.append(title, svg("rect", {x: x - 86, y: y - 24, width: 172, height: 48, rx: 7}), line);
    const choose = () => { selectedDevice = device.id; updateSelection(); };
    mark.addEventListener("click", choose);
    mark.addEventListener("keydown", event => {
      if (event.key === " " || event.key === "Enter") { event.preventDefault(); choose(); }
    });
    marks.set(device.id, mark);
    diagram.append(mark);
  }
  pick.addEventListener("change", () => {
    selectedDevice = pick.value || null;
    updateSelection();
    if (selectedDevice) zoom(mapView.w > width * .8 ? 1.35 : 1);
  });
  let drag = null;
  diagram.addEventListener("pointerdown", event => {
    if ((event.pointerType === "touch" && mapView.w >= width) || event.target.closest(".map-node")) return;
    diagram.setPointerCapture(event.pointerId);
    drag = {x: event.clientX, y: event.clientY};
  });
  diagram.addEventListener("pointermove", event => {
    if (!drag) return;
    const matrix = diagram.getScreenCTM();
    if (!matrix?.a || !matrix.d) return;
    mapView.x -= (event.clientX - drag.x) / matrix.a;
    mapView.y -= (event.clientY - drag.y) / matrix.d;
    drag = {x: event.clientX, y: event.clientY};
    show();
  });
  diagram.addEventListener("lostpointercapture", () => { drag = null; });
  show();
  updateSelection();
  const mapFrame = element("div", "", "map-frame");
  mapFrame.append(diagram);
  panel.append(toolbar, mapFrame, pick, inspection,
    element("p", "Линии описывают записи Linux. Физические соединения и текущая доступность узлов остаются неизвестны.", "muted"));
  network.append(panel);
}
function renderInvestigation() {
  const device = model.nodes.get(selectedDevice);
  network.append(labeledButton("back", mode === "map" ? "К карте" : "К устройствам",
    () => networkView(""), "quiet back"));
  if (!device) return empty(network, "info", "Узел больше не показан",
    "В последнем снимке нет этой записи. Это не означает, что устройство отключилось.");
  const title = heading(device.label, deviceName(device));
  const addressTitle = title.querySelector("h1");
  addressTitle.className = "technical-heading";
  fillTechnical(addressTitle, device.label);
  network.append(title);
  const layout = element("div", "", "detail-layout");
  const base = element("section", "", "surface");
  function section(title, text) {
    const node = element("section", "", "detail-section");
    node.append(element("h2", title), element("p", text, "muted"));
    base.append(node);
    return node;
  }
  const role = section("Возможное назначение", device.roles.length ? "Роль следует из настроек Linux." :
    device.type === "peer" ? "Назначение неизвестно." : deviceName(device));
  for (const info of device.roles) role.append(element("p", info.title), element("small", info.limit));
  const facts = section("Что подтверждено", deviceBrief(device) + ".");
  const known = device.facts.filter(fact => fact.confidence === "confirmed");
  if (known.length) facts.append(element("small", evidence(known[0])));
  else facts.append(element("small", "К этой карточке приложены только выводы по записям."));
  section("Что неизвестно", device.type === "peer"
    ? "Доступен ли узел сейчас, какая это модель и какие службы он выполняет."
    : "Полный состав сети и физические соединения по этим данным не видны.");
  section("Что поможет уточнить", device.type === "peer"
    ? "Документация владельца или подтверждённая конфигурация службы."
    : "Схема сети владельца или актуальная конфигурация интерфейса.");
  const supporting = element("section", "", "surface");
  appendEvidence(supporting, device.facts, "device:" + device.id);
  layout.append(base, supporting);
  network.append(layout);
  const draft = drafts.get(device.id) || {text: "", refs: new Set(), shown: false};
  drafts.set(device.id, draft);
  const form = element("div", "", "hypothesis");
  const input = element("textarea");
  input.id = "hypothesis-text";
  input.rows = 3;
  input.maxLength = 400;
  input.value = draft.text;
  const label = element("label", "Ваша гипотеза о назначении");
  label.htmlFor = input.id;
  const proof = element("fieldset");
  proof.append(element("legend", "На какие записи опираетесь"));
  for (const r of device.facts) {
    const choice = element("label", "", "proof");
    const box = element("input");
    box.type = "checkbox";
    const key = recordKey(r) + r.detail;
    box.checked = draft.refs.has(key);
    box.addEventListener("change", () => { if (box.checked) draft.refs.add(key); else draft.refs.delete(key); });
    const description = element("span", topics[r.kind][0] + " · ");
    description.append(technicalText("span", r.entity));
    choice.append(box, description);
    proof.append(choice);
  }
  const preview = element("article", "", "hypothesis-preview");
  function showHypothesis() {
    preview.replaceChildren();
    if (!draft.shown) return;
    if (!draft.text.trim()) {
      preview.append(element("p", "Введите гипотезу."));
      return;
    }
    preview.append(element("strong", "Гипотеза пользователя · не подтверждена"),
      element("p", draft.text.trim()));
    const attached = device.facts.filter(r => draft.refs.has(recordKey(r) + r.detail));
    preview.append(element("p", attached.length ? `Текущих записей в обосновании: ${attached.length}` : "Обоснование пока не выбрано."));
    if (attached.length) appendEvidence(preview, attached, "hypothesis:" + device.id);
  }
  input.addEventListener("input", () => { draft.text = input.value; });
  form.append(label, input, proof, button("Показать гипотезу", () => { draft.shown = true; showHypothesis(); }), preview);
  showHypothesis();
  const hypotheses = details("Моя гипотеза", "draft:" + device.id);
  hypotheses.append(form);
  supporting.append(hypotheses);
}

function renderJournal() {
  const actions = element("div", "", "actions");
  actions.append(labeledButton("layers", "Сравнить снимки", () => networkView("compare")));
  if (status?.updated) actions.append(button("Сохранить снимок", () => { view = "compare"; saveSnapshot(); }));
  network.append(actions);
  const panel = element("section", "", "surface");
  panel.append(element("h2", "Изменения сети"));
  network.append(panel);
  const entries = [...journal.values()].sort((a, b) => b.time.localeCompare(a.time));
  if (!entries.length) {
    panel.append(element("p", "Записанных изменений пока нет. Агент сравнивает последовательные снимки.", "muted"));
    return;
  }
  const list = element("ol", "", "entry-list");
  for (const e of entries) {
    const item = element("li", "", "card");
    item.append(element("h3", e.entity), element("p", e.detail), element("small", evidence(e)));
    list.append(item);
  }
  panel.append(list);
}

function getSaved() {
  try {
    const value = JSON.parse(settings.getItem(savedKey) || "[]");
    return Array.isArray(value) ? value.filter(entry =>
      entry && typeof entry.id === "string" && typeof entry.time === "string" &&
      typeof entry.rows === "string" && entry.rows.length <= 6144).slice(0, 8) : [];
  } catch {
    return [];
  }
}
function writeSaved(snapshots) {
  try {
    settings.setItem(savedKey, JSON.stringify(snapshots));
    return true;
  } catch {
    saveMessage = "Браузер не разрешил запись или хранилище заполнено.";
    return false;
  }
}
function saveSnapshot() {
  const saved = getSaved();
  if (saved.some(entry => entry.time === status.updated && entry.rows === status.rows)) {
    saveMessage = "Этот снимок уже сохранён.";
  } else if (saved.length >= 8) {
    saveMessage = "Достигнут предел в восемь снимков. Удалите один, чтобы сохранить новый.";
  } else {
    const item = {id: Date.now().toString(36), time: status.updated, rows: status.rows};
    if (writeSaved([...saved, item])) {
      if (saved.length) [compareA, compareB] = [saved[saved.length - 1].id, item.id];
      else compareA = item.id;
      saveMessage = "Снимок сохранён в этом браузере.";
    }
  }
  renderNetwork();
}
function recordKey(r) {
  return JSON.stringify([r.kind, r.via, r.entity, r.source]);
}
function comparableValue(r) {
  if (r.kind === "neighbor" && recordedMac(r)) return fields(r).MAC.toLowerCase();
  return r.detail;
}
function compareSaved(a, b) {
  function grouped(entry) {
    const observations = new Map();
    for (const r of parseRows(entry.rows)) {
      if (r.kind === "event" || r.confidence === "unknown") continue;
      const key = recordKey(r);
      if (!observations.has(key)) observations.set(key, new Map());
      observations.get(key).set(r.confidence + comparableValue(r), r);
    }
    return observations;
  }
  const previous = grouped(a), current = grouped(b);
  const delta = [];
  for (const key of new Set([...previous.keys(), ...current.keys()])) {
    const x = previous.get(key) || new Map(), y = current.get(key) || new Map();
    const before = [...x.keys()].filter(value => !y.has(value)).map(value => x.get(value));
    const after = [...y.keys()].filter(value => !x.has(value)).map(value => y.get(value));
    if (before.length || after.length) delta.push({before, after});
  }
  return delta;
}
function renderComparison() {
  const saved = getSaved();
  network.append(element("p", "Снимки сохраняются по вашей команде в хранилище этого браузера. Они могут содержать IP, MAC и имена интерфейсов."));
  if (status?.updated && status.rows) network.append(button("Сохранить текущий снимок", saveSnapshot, "primary"));
  if (saveMessage) {
    const line = element("p", saveMessage);
    line.setAttribute("role", "status");
    network.append(line);
  }
  if (!saved.length) {
    network.append(element("p", "Сохранённых снимков пока нет."));
    return;
  }
  const controls = element("div", "", "actions");
  function picker(name, value, changed) {
    const select = element("select");
    select.setAttribute("aria-label", name);
    select.add(new Option(name, ""));
    for (const [i, entry] of saved.entries()) select.add(new Option(`${i + 1} · ${displayTime(entry.time)}`, entry.id));
    select.value = saved.some(s => s.id === value) ? value : "";
    select.addEventListener("change", () => { changed(select.value); renderNetwork(); });
    return select;
  }
  controls.append(picker("Снимок A", compareA, value => { compareA = value; }),
    picker("Снимок B", compareB, value => { compareB = value; }));
  network.append(controls);
  const a = saved.find(s => s.id === compareA), b = saved.find(s => s.id === compareB);
  if (a && b && a.id !== b.id) {
    const delta = compareSaved(a, b);
    network.append(element("p", delta.length
      ? `Отличающихся групп записей: ${delta.length}. Запись могла исчезнуть из кэша или не попасть в переданную часть снимка.`
      : "В доступных записях различий нет. Снимки показывают только то, что смог прочитать Linux."));
    const output = details(`Различия (${delta.length})`, "snapshot:delta");
    if (delta.length && !expanded.has("snapshot:delta-collapsed")) output.open = true;
    output.addEventListener("toggle", () => {
      if (output.open) expanded.delete("snapshot:delta-collapsed");
      else expanded.add("snapshot:delta-collapsed");
    });
    for (const {before, after} of delta) {
      const row = after[0] || before[0];
      const label = before.length && after.length ? "Значение изменилось" : (before.length ? "Только в A" : "Только в B");
      const entry = details(`${label} · ${topics[row.kind][0]} · ${row.entity}`);
      if (before.length) entry.append(element("h3", "Снимок A"), ...before.map(evidenceItem));
      if (after.length) entry.append(element("h3", "Снимок B"), ...after.map(evidenceItem));
      output.append(entry);
    }
    network.append(output);
  } else network.append(element("p", "Для сравнения выберите два разных сохранённых снимка."));
  const management = details("Удалить сохранённый снимок", "snapshot:manage");
  for (const entry of saved) {
    management.append(button("Удалить · " + displayTime(entry.time), () => {
      if (writeSaved(saved.filter(item => item.id !== entry.id))) saveMessage = "Снимок удалён.";
      renderNetwork();
    }));
  }
  network.append(management);
}

const exercises = {
  http: {
    name: "HTTP", title: "Найти заголовок ответа",
    goal: "Узнайте, что сервер передал в X-Ghost-Challenge.",
    why: "Заголовки описывают ответ. По ним клиент может понять, как обращаться с содержимым, даже когда тело пустое.",
    observe: 'curl --noproxy "*" -i "http://127.0.0.1:{port}/exercise"',
    read: "Найдите строку X-Ghost-Challenge и возьмите значение после двоеточия.",
    explanation: "Значение пришло в метаданных HTTP. У ответа есть статус и заголовки, даже если длина тела равна нулю."
  },
  dns: {
    name: "DNS", title: "Прочитать текстовую DNS-запись",
    goal: "Получите запись TXT для имени exercise.ghost.test.",
    why: "DNS возвращает не только IP-адреса. Записи TXT передают произвольный текст, например данные для подтверждения домена.",
    observe: "dig @127.0.0.1 -p {port} exercise.ghost.test TXT +short",
    read: "Скопируйте значение TXT без окружающих кавычек.",
    explanation: "Вопрос включает имя и тип TXT. Сервер вернул текстовую запись для этого имени по UDP."
  },
  tcp: {
    name: "TCP", title: "Отделить длину от сообщения",
    goal: "Прочитайте сообщение из TCP-потока с заголовком длины.",
    why: "TCP передаёт поток байтов. Границы сообщений определяет прикладной протокол.",
    observe: "nc 127.0.0.1 {port} | xxd",
    read: "Первые два байта — длина в сетевом порядке. Пропустите их и возьмите следующие байты как ASCII-текст.",
    explanation: "Два первых байта задают длину полезной нагрузки. Получатель читает столько байтов, сколько указал отправитель."
  }
};
let statusChecked = false;
function renderLab() {
  network.append(heading("Лаборатория", "Три упражнения на вашем Linux. Учебные сервисы доступны только на этой машине."));
  const layout = element("div", "", "lab-layout");
  const menu = element("div", "", "surface lab-menu");
  for (const [key, exercise] of Object.entries(exercises)) {
    const control = button("", () => {
      exerciseKey = key;
      renderNetwork();
      network.querySelector(".lab-menu [aria-pressed=true]")?.focus({preventScroll: true});
    });
    control.append(element("span", exercise.name), icon("chevron"));
    control.setAttribute("aria-pressed", String(key === exerciseKey));
    menu.append(control);
  }
  const task = exercises[exerciseKey];
  const draft = labDrafts.get(exerciseKey) || {port: "", answer: ""};
  labDrafts.set(exerciseKey, draft);
  const panel = element("article", "", "surface exercise");
  panel.append(element("h2", task.title), element("p", task.goal), element("p", task.why, "purpose"));
  const steps = element("ol", "", "steps");
  function step(label) {
    const node = element("li");
    node.append(element("h3", label));
    steps.append(node);
    return node;
  }
  const launch = step("Запустите локальный сервис");
  launch.append(element("p", "В терминале Linux из папки ghost/ запустите:", "muted"),
    element("code", "python3 linux/range_lab.py serve", "command"),
    element("p", "Оставьте его запущенным. Возьмите порт из строки " + task.name + ".", "muted"));
  const query = step("Посмотрите ответ");
  const portLabel = element("label", "Порт сервиса");
  const port = element("input");
  port.id = "lab-port";
  port.type = "text";
  port.inputMode = "numeric";
  port.maxLength = 5;
  port.placeholder = "Из вывода команды";
  port.value = draft.port;
  portLabel.htmlFor = port.id;
  const observeCode = element("code", "", "command");
  query.append(portLabel, port, observeCode, element("p", task.read, "muted"));
  const check = step("Сверьте с живым сервисом");
  const fields = element("div", "", "lab-inputs");
  const answerLabel = element("label", "Найденное значение");
  const answer = element("input");
  answer.maxLength = 10;
  answer.autocomplete = "off";
  answer.spellcheck = false;
  answer.placeholder = "10 символов";
  answer.value = draft.answer;
  answerLabel.append(answer);
  fields.append(answerLabel);
  const checkCode = element("code", "", "command");
  const help = element("p", "", "muted");
  check.append(fields, checkCode, help);
  function updateCommands() {
    draft.port = port.value;
    draft.answer = answer.value;
    const validPort = /^\d{1,5}$/.test(draft.port) && Number(draft.port) >= 1 && Number(draft.port) <= 65535;
    const validAnswer = /^[a-f0-9]{10}$/i.test(draft.answer.trim());
    const portText = validPort ? String(Number(draft.port)) : "ПОРТ";
    observeCode.textContent = task.observe.replace("{port}", portText);
    checkCode.textContent = `python3 linux/range_lab.py check ${exerciseKey} ${portText} ${validAnswer ? draft.answer.trim() : "ОТВЕТ"}`;
    help.textContent = validPort && validAnswer
      ? "Выполните эту команду на Linux. Она заново запросит сервис и сообщит, совпал ли ответ."
      : "Укажите порт и найденное значение, затем выполните команду в терминале Linux.";
  }
  port.addEventListener("input", updateCommands);
  answer.addEventListener("input", updateCommands);
  updateCommands();
  const explanation = details("Как понимать результат", "lab:" + exerciseKey);
  explanation.append(element("p", task.explanation),
    element("p", "При несовпадении проверьте порт и извлечённое значение. После перезапуска сервиса ответ меняется.", "muted"));
  panel.append(steps, explanation);
  layout.append(menu, panel);
  network.append(layout);
}
function renderSettings() {
  network.append(labeledButton("back", "Назад", () => selectTab(returnTab), "quiet back"),
    heading("Настройки", "Устройство, подключение и хранение данных."));
  const system = element("section", "", "surface");
  system.append(element("h2", "Устройство"));
  if (reachable) {
    for (const [label, value] of [["Свободная память", status.free_heap + " Б"], ["Клиенты Wi-Fi", String(status.stations)]]) {
      const row = element("p", "", "system-value");
      row.append(element("span", label, "muted"), technicalText("strong", value));
      system.append(row);
    }
  } else system.append(element("p", "Параметры устройства недоступны, пока ESP не отвечает.", "muted"));
  system.append(element("p", "Пароль точки доступа WPA2 настраивается через USB."));
  const security = element("section", "", "surface");
  security.append(element("h2", "Чат и приватность"),
    element("p", "Чат работает в Wi-Fi GHOST. Доступ к личным сообщениям ограничен сессией отправителя и получателя. HTTP не шифрует сообщения и токены на уровне приложения."),
    element("p", "Время отправки рассчитано по возрасту сообщения на ESP и часам телефона. Без данных о возрасте время не показывается.", "muted"));
  network.append(system, security);
}
let returnTab = "home";
function renderNetwork() {
  for (const nav of document.querySelectorAll(".main-nav button")) {
    if (nav.dataset.tab === tab) nav.setAttribute("aria-current", "page");
    else nav.removeAttribute("aria-current");
  }
  byId("settings-button").setAttribute("aria-pressed", String(tab === "settings"));
  network.hidden = tab === "chat";
  byId("chat-screen").hidden = tab !== "chat";
  if (tab === "chat") return renderChat();
  const focus = document.activeElement;
  const restoreDraft = focus?.id === "hypothesis-text" ? [focus.selectionStart, focus.selectionEnd] : null;
  network.dataset.screen = tab;
  network.replaceChildren();
  if (tab === "home") return renderHome();
  if (tab === "lab") return renderLab();
  if (tab === "settings") return renderSettings();
  if (view === "device") {
    renderInvestigation();
    if (restoreDraft && byId("hypothesis-text")) {
      byId("hypothesis-text").focus({preventScroll: true});
      byId("hypothesis-text").setSelectionRange(...restoreDraft);
    }
    return;
  }
  if (view === "compare") {
    network.append(labeledButton("back", "К истории", () => networkView(""), "quiet back"),
      heading("Сравнение снимков"));
    return renderComparison();
  }
  const intros = {
    devices: "Что известно об устройствах и откуда взялись сведения.",
    map: "Интерфейсы, соседние узлы и вычисленные подсети.",
    history: "Что изменилось и как сопоставить сохранённые снимки."
  };
  network.append(heading("Сеть", intros[mode]));
  const tabs = element("div", "", "segmented");
  tabs.setAttribute("role", "group");
  tabs.setAttribute("aria-label", "Виды данных о сети");
  for (const [key, label] of [["devices", "Устройства"], ["map", "Карта"], ["history", "История"]]) {
    const item = button(label, () => {
      mode = key;
      byId("workspace").scrollTop = 0;
      renderNetwork();
      network.querySelector(".segmented [aria-pressed=true]")?.focus({preventScroll: true});
    });
    item.setAttribute("aria-pressed", String(mode === key));
    tabs.append(item);
  }
  network.append(tabs);
  staleNotice();
  if (model.partial) network.append(element("p", "Снимок частичный. Часть записей не поместилась в буфер ESP.", "notice"));
  ({devices: renderDevices, map: renderMap, history: renderJournal})[mode]();
  if (mode === "devices" && model.raw.length) {
    const panel = element("section", "", "surface");
    const unknown = model.raw.filter(r => r.confidence === "unknown");
    if (unknown.length) {
      const limits = details("Почему части сведений нет", "limits");
      for (const r of unknown) limits.append(element("p", reasons(r)), element("small", evidence(r)));
      panel.append(limits);
    }
    appendEvidence(panel, model.raw);
    network.append(panel);
  }
}
async function refreshStatus() {
  try {
    const next = await api("status");
    if (!status || next.rows !== status.rows) {
      const rows = parseRows(next.rows);
      model = makeModel(rows);
      for (const row of rows.filter(r => noteRow(r) && r.via.startsWith("log:"))) {
        journal.set(JSON.stringify([row.time, row.source, row.entity, row.detail]), row);
        while (journal.size > 40) journal.delete(journal.keys().next().value);
      }
    }
    status = next;
    reachable = true;
  } catch {
    reachable = false;
  }
  statusChecked = true;
  const stateLabel = byId("header-state");
  stateLabel.textContent = reachable ? "ESP подключена" : "ESP недоступна";
  stateLabel.dataset.online = String(reachable);
  const state = JSON.stringify([reachable, status?.agent, status?.updated, status?.rows]);
  if (state !== lastRendered && !["chat", "lab"].includes(tab)) renderNetwork();
  lastRendered = state;
}
function conversationOf(message) {
  return message.to === 0 ? 0 : (message.from === chat.self ? message.to : message.from);
}
function chatAvatar(id) {
  return icon(id === 0 ? "group" : "person");
}
function threadLabel(id) {
  return id === 0 ? "Общий чат" : (peers.get(id) || `Участник ${id}`);
}
function markRead(id, messages) {
  if (id === null || tab !== "chat" || document.visibilityState !== "visible") return;
  const latest = Math.max(readState[id] || 0, ...messages.map(m => m.id));
  if (latest === (readState[id] || 0)) return;
  readState[id] = latest;
  try { settings.setItem(messageKey, JSON.stringify(readState)); } catch {}
}
function countUnread(messages, id) {
  return messages.filter(m => m.from !== chat.self && m.id > (readState[id] || 0)).length;
}
const sendTime = new Intl.DateTimeFormat("ru", {hour: "2-digit", minute: "2-digit"});
const olderTime = new Intl.DateTimeFormat("ru", {day: "numeric", month: "short", hour: "2-digit", minute: "2-digit"});
function bubble(message, isGroup) {
  const own = message.from === chat.self;
  const base = element("article", "", "bubble" + (own ? " own" : ""));
  if (isGroup && !own) base.append(element("strong", message.nick));
  base.append(element("p", message.body));
  const when = times.get(message.id);
  if (when === undefined) base.append(element("span", "Время неизвестно", "no-clock"));
  else {
    const date = new Date(when);
    const fmt = date.toDateString() === new Date().toDateString() ? sendTime : olderTime;
    const displayed = element("time", fmt.format(date));
    displayed.dateTime = date.toISOString();
    displayed.title = "По часам этого устройства";
    base.append(displayed);
  }
  return base;
}
function renderChat() {
  byId("profile-action").textContent = token ? "Изменить" : "Войти";
  const list = byId("thread-list"), log = byId("messages");
  const opened = chat && thread !== null;
  const visible = Boolean(opened);
  byId("chat-screen").querySelector(".chat-layout").dataset.thread = String(visible);
  for (const id of ["thread-header", "messages", "send"]) byId(id).hidden = !visible;
  const placeholder = byId("chat-placeholder");
  placeholder.hidden = visible;
  if (!visible) {
    const title = chat ? "Выберите диалог" : "Чат GHOST";
    placeholder.replaceChildren(icon("chat"), element("h2", title),
      element("p", chat ? "Начните с общего чата или выберите участника." :
        "Укажите имя, чтобы открыть общий чат и личные диалоги.", "muted"));
  }
  list.replaceChildren();
  if (!chat) {
    list.append(element("p", token ? "Подключаемся к чату…" : "После входа здесь появятся диалоги.", "muted"));
    byId("badge").hidden = true;
    log.replaceChildren();
    lastMessagesKey = "";
    return;
  }
  const recent = new Map([[0, []]]);
  for (const person of chat.people) {
    if (person.id !== chat.self) recent.set(person.id, []);
    peers.set(person.id, person.nick);
  }
  for (const msg of chat.messages) {
    const id = conversationOf(msg);
    if (!recent.has(id)) recent.set(id, []);
    if (msg.from !== chat.self && !peers.has(msg.from)) peers.set(msg.from, msg.nick);
    recent.get(id).push(msg);
  }
  const active = chat.people.some(person => person.id === thread);
  const messages = recent.get(thread) || [];
  const previous = log.scrollTop;
  const atEnd = log.scrollHeight - previous - log.clientHeight < 34;
  const prefix = messageKey + ":" + thread + ":";
  const sameThread = lastMessagesKey.startsWith(prefix);
  if (opened && (!sameThread || atEnd)) markRead(thread, messages);
  for (const [id, history] of recent) {
    const otherOnline = chatReachable && chat.people.some(person => person.id === id);
    const latest = history.at(-1);
    const count = countUnread(history, id);
    const row = button("", () => openThread(id), "thread-row");
    if (id === thread) row.setAttribute("aria-current", "true");
    const avatar = element("span", "", "avatar");
    avatar.append(chatAvatar(id));
    const text = element("span", "", "thread-copy");
    text.append(element("strong", threadLabel(id)), element("small",
      latest?.body || (id === 0 ? "Доступен всем участникам" : otherOnline ? "На связи" : "Нет подтверждения связи")));
    row.append(avatar, text);
    if (count) row.append(element("span", String(count), "count-badge"));
    row.setAttribute("aria-label", threadLabel(id) + (count ? `, новых: ${count}` : ""));
    list.append(row);
  }
  const security = details("Доступ к сообщениям", "chat:privacy");
  security.append(element("p", "Личные сообщения доступны двум сессиям. Подключение использует HTTP без шифрования на уровне приложения.", "muted"));
  list.append(security);
  const unread = [...recent].reduce((n, [id, history]) => n + countUnread(history, id), 0);
  byId("badge").hidden = !unread;
  byId("badge").textContent = String(unread);
  if (!opened) { lastMessagesKey = ""; return; }
  byId("thread-avatar").replaceChildren(chatAvatar(thread));
  byId("thread-title").textContent = threadLabel(thread);
  byId("thread-subtitle").textContent = !chatReachable ? "Связь с ESP потеряна"
    : thread === 0 ? "Сообщения видны всем участникам" : active ? "На связи · личный диалог" : "Личный диалог";
  byId("send").querySelector("button").disabled = !chatReachable || chatSending;
  const key = prefix + messages.map(m => m.id).join(",");
  if (key !== lastMessagesKey) {
    log.replaceChildren(...messages.map(m => bubble(m, thread === 0)));
    if (!messages.length) log.append(element("p", "Начните разговор первым сообщением.", "chat-empty"));
    log.scrollTop = !sameThread || atEnd ? log.scrollHeight : previous;
    lastMessagesKey = key;
  }
}
function openThread(id) {
  thread = id;
  byId("message").value = id === null ? "" : (chatDrafts.get(id) || "");
  byId("send-error").textContent = "";
  renderChat();
}
function chatError(error) {
  return ({400: "Проверьте длину и формат текста.", 401: "Сессия истекла. Войдите снова.",
    404: "Сессия собеседника больше недоступна.", 409: "Имя занято или достигнут предел участников.",
    429: "Подождите немного перед отправкой."})[error.status] || "Нет ответа от чата. Проверьте Wi-Fi GHOST.";
}
async function refreshChat() {
  if (!token || chatSync) return;
  chatSync = true;
  try {
    const result = await api("messages");
    const received = Date.now();
    const key = `ghost-read-v3-${result.boot}-${result.self}`;
    if (key !== messageKey) {
      messageKey = key;
      peers.clear();
      times.clear();
      chatDrafts.clear();
      lastMessagesKey = "";
      try { readState = JSON.parse(settings.getItem(key) || "{}") || {}; } catch { readState = {}; }
    }
    const ids = new Set(result.messages.map(m => m.id));
    for (const id of times.keys()) if (!ids.has(id)) times.delete(id);
    for (const m of result.messages) {
      if (Number.isFinite(m.age_ms) && m.age_ms >= 0 && !times.has(m.id)) times.set(m.id, received - m.age_ms);
    }
    chat = result;
    chatReachable = true;
    byId("chat-error").textContent = "";
    const readWasStale = !chat.people.some(member => member.id === chat.self);
    if (readWasStale) chatReachable = false;
  } catch (error) {
    chatReachable = false;
    if (error.status === 401) {
      settings.removeItem("ghost-token");
      token = null;
      chat = null;
      thread = null;
    }
    byId("chat-error").textContent = chatError(error);
  } finally {
    chatSync = false;
    renderChat();
  }
}
for (const control of document.querySelectorAll(".main-nav button")) {
  control.addEventListener("click", () => {
    selectTab(control.dataset.tab);
    if (tab === "chat") refreshChat();
  });
}
document.querySelector(".brand").addEventListener("click", () => selectTab("home"));
byId("settings-button").addEventListener("click", () => {
  if (tab === "settings") return selectTab(returnTab);
  returnTab = tab;
  selectTab("settings");
});
byId("chat-back").addEventListener("click", () => openThread(null));
byId("profile").addEventListener("submit", async event => {
  event.preventDefault();
  const nick = byId("nick").value.trim();
  if (!nick || new TextEncoder().encode(nick).length > 32) {
    byId("chat-error").textContent = "Имя должно занимать от 1 до 32 байт.";
    return;
  }
  try {
    if (token) await api("nick", nick);
    else {
      token = (await api("join", nick)).token;
      settings.setItem("ghost-token", token);
    }
    settings.setItem("ghost-nick", nick);
    await refreshChat();
  } catch (error) {
    byId("chat-error").textContent = chatError(error);
  }
});
byId("message").addEventListener("input", event => {
  if (thread !== null) chatDrafts.set(thread, event.target.value);
});
byId("send").addEventListener("submit", async event => {
  event.preventDefault();
  if (thread === null || !chatReachable || chatSending) return;
  const target = thread;
  const input = byId("message");
  const value = input.value.trim();
  if (!value || new TextEncoder().encode(value).length > 240) {
    byId("send-error").textContent = "Сообщение должно занимать от 1 до 240 байт.";
    return;
  }
  const send = byId("send").querySelector("button");
  if (send.disabled) return;
  chatSending = true;
  send.disabled = true;
  try {
    await api("send", target + "\n" + value);
    if (chatDrafts.get(target)?.trim() === value) chatDrafts.delete(target);
    if (thread === target && input.value.trim() === value) input.value = "";
    byId("send-error").textContent = "";
    await refreshChat();
  } catch (error) {
    byId("send-error").textContent = chatError(error);
  } finally {
    chatSending = false;
    send.disabled = !chatReachable;
  }
});
byId("messages").addEventListener("scroll", () => {
  const log = byId("messages");
  if (chat && thread !== null && log.scrollHeight - log.scrollTop - log.clientHeight < 16) {
    const before = readState[thread] || 0;
    markRead(thread, chat.messages.filter(m => conversationOf(m) === thread));
    if ((readState[thread] || 0) > before) renderChat();
  }
}, {passive: true});
document.addEventListener("visibilitychange", renderChat);
if (window.visualViewport) {
  const geometry = () => {
    const viewport = window.visualViewport;
    const editing = ["INPUT", "TEXTAREA"].includes(document.activeElement?.tagName);
    const keyboard = tab === "chat" && innerWidth <= 680 && editing && viewport.height < screen.height - 155;
    document.documentElement.style.setProperty("--app-height", Math.round(viewport.height) + "px");
    document.documentElement.classList.toggle("keyboard", keyboard);
  };
  window.visualViewport.addEventListener("resize", geometry);
  document.addEventListener("focusin", geometry);
  document.addEventListener("focusout", () => requestAnimationFrame(geometry));
  geometry();
}
renderNetwork();
renderChat();
async function poll() {
  await refreshStatus();
  await refreshChat();
  setTimeout(poll, 3500);
}
poll();
