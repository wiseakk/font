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
let replyDraft = null;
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
  const raw = records.filter(r => !noteRow(r) && !(r.kind === "interface" && r.source.endsWith("/statistics")));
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
const toolCatalog = [
  ["devices", "network", "Устройства сети", "Сведения Linux о знакомых адресах и узлах."],
  ["map", "layers", "Карта инфраструктуры", "Интерфейсы, шлюзы, соседи и подсети на схеме."],
  ["radar", "wifi", "Wi-Fi Radar", "Измерить видимые точки доступа 2,4 ГГц силами ESP."],
  ["tcp", "terminal", "Server Inspector", "Проверить одно разрешённое TCP-подключение."],
  ["dns", "info", "DNS Explorer", "Запросить записи одного имени через DNS Linux."],
  ["routes", "arrow", "Маршрутизация", "Узнать, куда Linux направляет IPv4 и IPv6."],
  ["health", "chip", "Network Health", "Посмотреть скорость, ошибки и состояние интерфейсов."],
  ["chat", "chat", "Messenger", "Общение через точку доступа GHOST."],
  ["lab", "lab", "Cyber Lab", "Разобрать реальные ответы учебных служб на Linux."]
];
function openTool(key) {
  if (key === "chat" || key === "lab") return selectTab(key);
  if (key === "devices" || key === "map") { mode = key; return selectTab("network"); }
  tab = "network";
  networkView(key);
}
function homeTools() {
  const panel = element("section", "", "surface");
  panel.id = "tools-directory";
  panel.append(element("h2", "Инструменты"));
  const grid = element("div", "", "tool-directory");
  for (const [key, glyph, title, copy] of toolCatalog) {
    const item = button("", () => openTool(key), "tool-tile");
    item.dataset.tool = key;
    const label = element("span", "", "device-copy");
    label.append(element("strong", title), element("small", copy));
    item.append(icon(glyph), label, icon("chevron"));
    grid.append(item);
  }
  panel.append(grid);
  return panel;
}
function toolHeading(title, copy) {
  network.append(labeledButton("back", "К инструментам", () => selectTab("home"), "quiet back"), heading(title, copy));
}
const diagnostics = {tcp: {ip: "", port: "", consent: false}, dns: {name: ""}};
const toolResults = {};
let toolAvailable = false;
let jobTask = null, jobStarting = false;
const toolError = {
  "tcp-not-authorized": "Эта пара IP и порта не разрешена при запуске Linux-агента.",
  "dns-not-authorized": "Для DNS запустите агент с --tools --allow-dns.",
  "no-resolver": "В /etc/resolv.conf нет адреса DNS, который агент может использовать.",
  "rate-limit": "Подождите перед повторной проверкой. TCP — 30 с, DNS — 15 с.",
  "invalid-input-or-response": "Источник вернул неожиданные данные или адрес введён неверно.",
  "invalid-target": "Введите числовой IP и порт 1–65535.",
  "local-io": "Локальный источник или учебный сервис недоступен.",
  "no-snapshot": "Этой версии снимка уже нет у агента. Дождитесь нового снимка.",
  "transfer": "Получены повреждённые или неполные данные UART.",
  "previous-job-cancelling": "Предыдущая операция ещё отменяется. Попробуйте через несколько секунд.",
  "offline": "Нет ответа от ESP или агент перестал принимать команды.",
  "invalid-task": "Такая операция недоступна."
};
const toolHelp = {
  A: "IPv4-адрес имени.", AAAA: "IPv6-адрес имени.", CNAME: "Псевдоним другого DNS-имени.",
  MX: "Сервер приёма почты. Меньшее число означает более высокий приоритет.",
  TXT: "Текст, опубликованный владельцем записи.", NS: "Серверы имён, указанные для зоны."
};
const dnsErrors = {
  answer: "Получен ответ", NODATA: "Имя ответило, записи этого типа нет",
  NXDOMAIN: "Имя не существует по ответу DNS", SERVFAIL: "Сбой обработки на DNS",
  REFUSED: "DNS отказал в обработке", FORMERR: "DNS отклонил формат", NOTIMP: "Операция не поддерживается DNS",
  timeout: "Истёк тайм-аут", "resolver-unreachable": "Резолвер недоступен", "invalid-reply": "Ответ не прошёл проверку",
  truncated: "UDP-ответ усечён · результат неполный"
};
function rowsFrom(payload) {
  return payload.split("\n").filter(line => line.includes("\t")).map(line => {
    const at = line.indexOf("\t");
    return [line.slice(0, at), line.slice(at + 1)];
  });
}
function factLine(term, value, note = "") {
  const line = element("div", "", "tool-fact");
  line.append(element("strong", term), technicalText("span", value));
  if (note) line.append(element("small", note));
  return line;
}
function refreshPanels() {
  for (const panel of document.querySelectorAll("[data-result-for]")) paintJob(panel.dataset.resultFor, panel);
}
async function requestJob(owner, fields) {
  if (jobStarting || jobTask) return;
  jobStarting = true;
  toolResults[owner] = {state: "queued", rows: []};
  refreshPanels();
  try {
    const response = await api("job", fields.join("\t"));
    jobTask = {owner, id: response.id};
    toolResults[owner].state = response.state;
  } catch (error) {
    const hint = error.status === 503 ? "offline" : error.status === 409 ? "rate-limit" : "invalid-task";
    toolResults[owner] = {state: "done", rows: [["error", hint]]};
  } finally {
    jobStarting = false;
    refreshPanels();
  }
}
function acceptPage(rows) {
  const meta = Object.fromEntries(rows);
  if (meta.error) return;
  if (pageState.time !== meta.snapshot) pageState.facts = [];
  if (pageState.time === meta.snapshot && pageState.cursor === null) return;
  pageState.time = meta.snapshot;
  for (const [key, value] of rows) {
    if (key !== "fact") continue;
    try {
      const row = JSON.parse(value);
      if (Object.hasOwn(topics, row.kind) && typeof row.entity === "string" && typeof row.detail === "string"
          && typeof row.time === "string" && typeof row.source === "string" && typeof row.via === "string") {
        pageState.facts.push(row);
      }
    } catch {}
  }
  sampleHealth(pageState.facts);
  pageState.cursor = meta.next ? Number(meta.next) : null;
  pageState.total = Number(meta.total) || 0;
  if (tab === "network" && view === "pages") renderNetwork();
}
async function syncJob() {
  if (jobStarting) return;
  try {
    const response = await api("job");
    const switched = toolAvailable !== response.available;
    toolAvailable = response.available;
    if (jobTask) {
      const task = jobTask;
      const result = response.id !== task.id
        ? {state: "expired", rows: []} : {state: response.state, rows: rowsFrom(response.rows)};
      toolResults[task.owner] = result;
      if (!["queued", "running"].includes(result.state)) {
        jobTask = null;
        if (task.owner === "pages" && result.state === "done") acceptPage(result.rows);
        if (task.owner === "analysis" && result.state === "done") acceptAnalysis(result.rows);
      }
      refreshPanels();
    } else if (switched) {
      refreshPanels();
      const manual = byId("lab-manual");
      if (toolAvailable && manual && !manual.contains(document.activeElement)) manual.open = false;
    }
  } catch {
    toolAvailable = false;
    if (jobTask) {
      toolResults[jobTask.owner] = {state: "expired", rows: []};
      jobTask = null;
      refreshPanels();
    }
  }
}
function jobPanel(owner) {
  const panel = element("section", "", "surface tool-results");
  panel.dataset.resultFor = owner;
  paintJob(owner, panel);
  return panel;
}
function paintJob(owner, panel) {
  const result = toolResults[owner];
  // Do not replace an answer field while a user is typing into it.
  if (panel.jobResult === result && result?.state === "done") return;
  panel.jobResult = result;
  panel.replaceChildren();
  panel.append(element("h2", owner === "lab" ? "Живой ответ" : "Результат"));
  if (!result) {
    const copy = toolAvailable ? "Запустите проверку, чтобы получить фактический ответ." :
      "Подключите Linux по USB и запустите агент с --tools. Для TCP и DNS нужны отдельные разрешения.";
    panel.append(element("p", copy, "muted"));
    return;
  }
  if (["queued", "running"].includes(result.state)) {
    const line = element("p", result.state === "queued" ? "Ожидаем подтверждение агента…" : "Агент выполняет запрос…", "muted");
    line.setAttribute("role", "status");
    panel.append(line);
    if (jobTask?.owner === owner) panel.append(button("Отменить", async () => {
      try { await api("job/cancel", String(jobTask.id)); await syncJob(); }
      catch { panel.append(element("p", "Не удалось связаться с ESP.", "notice")); }
    }));
    return;
  }
  if (result.state !== "done") {
    panel.append(element("p", result.state === "cancelled" ? "Операция отменена." : "Истёк срок операции или пропала связь.", "notice"));
    return;
  }
  const values = Object.fromEntries(result.rows);
  if (values.error) {
    panel.append(element("p", toolError[values.error] || values.error, "notice"));
    return;
  }
  if (owner === "tcp") {
    const status = {connected: "Соединение установлено", refused: "Узел отклонил соединение",
      unreachable: "Адрес недостижим", timeout: "Соединение не установлено за 3 с"};
    panel.append(element("p", status[values.tcp] || "Соединение не установлено: " + values.tcp),
      factLine("Цель", `[${values.address}]:${values.port}`));
    if (values.ms) panel.append(factLine("Время установки TCP", values.ms + " ms", "Это время соединения, а не ICMP ping и не время ответа приложения."));
    const hint = {22: "SSH", 53: "DNS", 80: "HTTP", 443: "HTTPS"}[values.port];
    panel.append(element("p", hint ? `Номер порта обычно используют для ${hint}. Фактический прикладной протокол не проверялся.`
      : "Назначение службы неизвестно. Проверялось только TCP-соединение.", "muted"));
  } else if (owner === "dns") {
    panel.append(factLine("Имя", values.name), factLine("DNS из настроек Linux", values.resolver));
    const groups = element("div", "", "dns-results");
    for (const [type, description] of Object.entries(toolHelp)) {
      const field = values[type + " status"];
      if (!field) continue;
      const [code, elapsed] = field.split(" · ");
      const group = element("article", "", "tool-fact");
      group.append(element("strong", type), element("small", (dnsErrors[code] || code) + (elapsed ? " · " + elapsed : "")));
      for (const [key, value] of result.rows) if (key === type) group.append(technicalText("span", value));
      group.append(element("small", description));
      groups.append(group);
    }
    panel.append(groups);
    if (values.limit) panel.append(element("p", "Ответ ограничен размером буфера.", "notice"));
  } else if (owner === "lab") paintLiveExercise(panel, values, result.rows);
  else panel.append(element("p", "Страница получена. Данные и источники показаны ниже.", "muted"));
}
function renderInspector() {
  toolHeading("Server Inspector", "Одна проверка TCP к адресу и порту, разрешённым на Linux. GHOST не отправляет данные приложению.");
  const form = element("form", "", "surface tool-form");
  const ip = element("input"), port = element("input");
  ip.placeholder = "192.0.2.10 или 2001:db8::1";
  port.placeholder = "443";
  ip.maxLength = 47;
  port.maxLength = 5;
  port.inputMode = "numeric";
  const scope = diagnostics.tcp;
  ip.value = scope.ip; port.value = scope.port;
  const fields = element("div", "", "lab-inputs");
  function field(label, input, key) {
    const box = element("label", label);
    box.append(input);
    input.addEventListener("input", () => { scope[key] = input.value; });
    fields.append(box);
  }
  field("Разрешённый IP", ip, "ip"); field("Порт TCP", port, "port");
  const permit = element("label", "", "proof");
  const agree = element("input");
  agree.type = "checkbox"; agree.required = true; agree.checked = scope.consent;
  agree.addEventListener("change", () => { scope.consent = agree.checked; });
  permit.append(agree, element("span", "У меня есть разрешение на проверку этого адреса и порта."));
  const action = element("button", "Проверить TCP", "primary");
  for (const input of [ip, port]) input.addEventListener("input", () => { scope.consent = false; agree.checked = false; });
  ip.required = port.required = true;
  port.pattern = "[0-9]{1,5}";
  form.append(fields, permit, action);
  form.addEventListener("submit", event => {
    event.preventDefault();
    if (agree.checked) requestJob("tcp", ["tcp", ip.value.trim(), port.value.trim()]);
  });
  network.append(form, jobPanel("tcp"));
}
function renderDnsExplorer() {
  toolHeading("DNS Explorer", "Запросите A, AAAA, CNAME, MX, TXT и NS для одного введённого имени. Используется DNS из /etc/resolv.conf на Linux.");
  const form = element("form", "", "surface tool-form");
  const name = element("input");
  const label = element("label", "Полное доменное имя");
  name.required = true; name.maxLength = 230; name.placeholder = "example.org";
  name.value = diagnostics.dns.name;
  name.addEventListener("input", () => { diagnostics.dns.name = name.value; });
  label.append(name);
  form.append(label, element("button", "Запросить DNS", "primary"));
  form.addEventListener("submit", event => {
    event.preventDefault();
    if (name.value && new TextEncoder().encode(name.value.trim()).length <= 230)
      requestJob("dns", ["dns", name.value.trim()]);
  });
  network.append(form, jobPanel("dns"));
}
function renderRoutes() {
  toolHeading("Маршрутизация", "Как Linux выбирает интерфейс и следующий шлюз. Запись маршрута не подтверждает доступность назначения.");
  staleNotice();
  const panel = element("section", "", "surface route-list");
  const routes = model.raw.filter(row => row.kind === "route" && row.confidence === "confirmed");
  if (!routes.length) panel.append(element("p", "Подтверждённых маршрутов в снимке нет.", "muted"));
  for (const route of routes) {
    const data = fields(route);
    const item = element("article", "", "detail-section");
    item.append(technicalText("h2", route.entity),
      element("p", [route.via ? "Интерфейс " + route.via : "", data.gateway && data.gateway !== "—" ? "Шлюз " + data.gateway : "Прямой маршрут или маршрут без указанного шлюза"].filter(Boolean).join(" · ")),
      element("small", evidence(route)));
    panel.append(item);
  }
  const unknown = model.raw.filter(row => row.kind === "route" && row.confidence === "unknown");
  for (const row of unknown) panel.append(element("p", reasons(row), "notice"));
  network.append(panel);
  if (status?.updated) network.append(button("Добавочные записи Linux", () => networkView("pages")));
}
const pageState = {time: null, cursor: 0, total: 0, facts: []};
function renderPages() {
  toolHeading("Дополнительные записи Linux", "Агент отдаёт исходный снимок по пять записей. Смена снимка не меняет уже показанную страницу.");
  const time = pageState.time || status?.updated;
  if (time) {
    network.append(element("p", pageState.total ? `Получено ${pageState.facts.length} записей из ${pageState.total}` : "Запросите первую страницу.", "muted"));
    if (pageState.cursor !== null)
      network.append(button("Загрузить следующую страницу", () => requestJob("pages", ["page", time, String(pageState.cursor)]), "primary"));
    network.append(button("Начать с последнего снимка", () => {
      pageState.time = null; pageState.cursor = 0; pageState.total = 0; pageState.facts = [];
      delete toolResults.pages;
      renderNetwork();
    }, "quiet"));
  }
  network.append(jobPanel("pages"));
  if (pageState.facts.length) appendEvidence(network, pageState.facts.slice(-40), "paged-evidence");
}

let radarReading = null, radarChannel = 0, radarIndex = -1, radarOrder = "signal", radarAccess = "all", radarBusy = false;
let radarError = "";
function frequency(channel) { return channel === 14 ? 2484 : 2407 + channel * 5; }
const privacyLabels = ["Открытая", "WEP", "WPA", "WPA2", "WPA/WPA2"];
function updateRadar() {
  if (tab === "network" && view === "radar") renderNetwork();
}
async function readRadar(resume = false) {
  try {
    radarReading = await api("radar");
    if (Number.isFinite(radarReading.age_ms)) radarReading.measured = Date.now() - radarReading.age_ms;
    if (radarReading.state === "running" && (resume || tab === "network" && view === "radar")) setTimeout(readRadar, 1100);
  } catch { radarError = "ESP не ответила. Данные радара недоступны."; }
  finally { updateRadar(); }
}
async function scanRadar() {
  if (radarBusy || radarReading?.state === "running") return;
  radarBusy = true; radarError = ""; radarIndex = -1; updateRadar();
  try {
    radarReading = await api("radar", "scan");
    if (Number.isFinite(radarReading.age_ms)) radarReading.measured = Date.now() - radarReading.age_ms;
    setTimeout(readRadar, 850);
  } catch (error) {
    radarError = error.status === 429 ? "Дождитесь окончания паузы между измерениями."
      : "Запустить измерение не удалось. Возможна нехватка памяти или потеря связи с ESP.";
    await readRadar();
  } finally { radarBusy = false; updateRadar(); }
}
function renderRadar() {
  toolHeading("Wi-Fi Radar", "ESP слушает объявления точек доступа в диапазоне 2,4 ГГц. Linux для этого не нужен.");
  const running = radarBusy || radarReading?.state === "running";
  const next = button(running ? "Измерение идёт…" : "Измерить эфир", scanRadar, "primary");
  next.disabled = running;
  network.append(next);
  if (radarError || radarReading?.state === "error") network.append(element("p", radarError || "Измерение не завершилось. Показаны последние доступные результаты.", "notice"));
  if (!Number.isFinite(radarReading?.age_ms)) {
    network.append(element("p", "Снимка пока нет. Во время смены каналов Wi-Fi GHOST может кратко замедлиться.", "muted"));
    if (!radarReading && !radarBusy && !radarError) readRadar();
    return;
  }
  const data = radarReading;
  const panel = element("section", "", "surface");
  panel.append(element("h2", `Точек в измерении: ${data.total}`),
    element("small", "Последнее измерение · " + displayTime(new Date(data.measured).toISOString())));
  const chart = element("div", "", "channels");
  chart.setAttribute("aria-label", "Выбор канала Wi-Fi");
  const peak = Math.max(1, ...data.counts);
  for (const [index, count] of data.counts.entries()) {
    const item = button("", () => {
      radarChannel = radarChannel === index + 1 ? 0 : index + 1; radarIndex = -1; updateRadar();
    }, "channel");
    item.setAttribute("aria-label", `Канал ${index + 1}: ${count} точек`);
    item.setAttribute("aria-pressed", String(radarChannel === index + 1));
    const bar = element("span", "", "channel-height");
    bar.style.setProperty("--level", Math.max(4, count / peak * 58) + "px");
    item.append(element("small", String(count)), bar, element("strong", String(index + 1)));
    chart.append(item);
  }
  panel.append(chart, element("p", "Высота столбца — число точек на канале, а не загрузка эфира. При выборе канала показаны также потенциально перекрывающиеся частоты для ширины около 20–22 МГц.", "muted"));
  if (radarChannel) {
    const nearby = data.counts.reduce((sum, count, index) => {
      const delta = Math.abs(frequency(index + 1) - frequency(radarChannel));
      return sum + (delta && delta <= 20 ? count : 0);
    }, 0);
    panel.append(factLine("Соседние частоты для канала " + radarChannel, String(nearby), "Оценка по центральным частотам, без измерения фактической ширины канала."));
  }
  network.append(panel);
  const list = element("section", "", "surface");
  const toolbar = element("div", "", "actions");
  function options(label, values, current, action) {
    const input = element("select");
    input.setAttribute("aria-label", label);
    for (const [key, title] of values) input.add(new Option(title, key));
    input.value = current;
    input.addEventListener("change", () => { action(input.value); radarIndex = -1; updateRadar(); });
    return input;
  }
  toolbar.append(options("Сортировка", [["signal", "По сигналу"], ["channel", "По каналу"]], radarOrder, value => { radarOrder = value; }),
    options("Фильтр защиты", [["all", "Любая защита"], ["secure", "С защитой"], ["open", "Открытые"]], radarAccess, value => { radarAccess = value; }));
  list.append(element("h2", "Точки доступа"), toolbar);
  const networks = data.aps.map((ap, i) => ({...ap, i})).filter(ap =>
    (!radarChannel || Math.abs(frequency(ap.channel) - frequency(radarChannel)) <= 20) &&
    (radarAccess === "all" || (radarAccess === "open" ? ap.security === 0 : ap.security > 0 && ap.security <= 4)));
  networks.sort((a, b) => radarOrder === "signal" ? b.rssi - a.rssi : a.channel - b.channel || b.rssi - a.rssi);
  const listBody = element("ul", "", "device-list");
  for (const ap of networks) {
    const item = element("li");
    const choice = labeledButton("wifi", (ap.ssid || "SSID не объявлен") + ` · ${ap.rssi} dBm`, () => {
      radarIndex = ap.i; updateRadar();
    }, "device-row");
    choice.setAttribute("aria-pressed", String(ap.i === radarIndex));
    item.append(choice);
    listBody.append(item);
  }
  list.append(listBody);
  if (!networks.length) list.append(element("p", "Точек по выбранному фильтру нет.", "muted"));
  if (data.total > data.aps.length) list.append(element("small", "В списке сохранены только 18 сильнейших сигналов. Диаграмма учитывает все точки снимка."));
  network.append(list);
  const ap = data.aps[radarIndex];
  if (ap) {
    const selected = element("section", "", "surface");
    selected.id = "radar-selected";
    selected.append(element("h2", ap.ssid || "SSID не объявлен"), factLine("Частота", frequency(ap.channel) + " MHz · канал " + ap.channel),
      factLine("Сигнал", ap.rssi + " dBm · " + (ap.rssi >= -58 ? "сильный" : ap.rssi >= -72 ? "средний" : "слабый"),
        "RSSI показывает мощность принятого сигнала, а не скорость подключения."),
      factLine("Защита", privacyLabels[ap.security] || "Не определено"));
    network.append(selected);
  }
}
const healthSeries = new Map();
let healthDevice = "";
function sampleHealth(records) {
  for (const row of records.filter(r => r.kind === "interface" && r.source.endsWith("/statistics"))) {
    if (!healthSeries.has(row.entity)) healthSeries.set(row.entity, []);
    const list = healthSeries.get(row.entity);
    if (!list.some(point => point.time === row.time)) {
      list.push({time: row.time, values: fields(row)});
      list.sort((a, b) => a.time.localeCompare(b.time));
      if (list.length > 35) list.shift();
    }
  }
}
function renderHealth() {
  toolHeading("Network Health", "Скорость рассчитана из разницы счётчиков Linux. Физическая скорость канала и скорость интернета — разные величины.");
  staleNotice();
  const selector = element("select");
  selector.setAttribute("aria-label", "Интерфейс для графика");
  for (const name of healthSeries.keys()) selector.add(new Option(name));
  if (!healthSeries.has(healthDevice)) healthDevice = selector.value;
  selector.value = healthDevice;
  selector.addEventListener("change", () => { healthDevice = selector.value; renderNetwork(); });
  if (!healthSeries.size) {
    empty(network, "chip", "Нет счётчиков интерфейсов", "Ожидается снимок от актуального агента Linux. Права root не нужны.");
  } else {
    network.append(selector);
    const list = healthSeries.get(healthDevice);
    const current = list.at(-1);
    const values = current.values;
    const panel = element("section", "", "surface");
    panel.append(element("h2", "Трафик интерфейса"), element("small", "Источник: sysfs Linux · " + displayTime(current.time)));
    const chart = svg("svg", {class: "health-chart", viewBox: "0 0 360 125", role: "img", "aria-label": "История приёма и передачи в байтах в секунду"});
    const plotRows = list.filter(point => Number.isFinite(Date.parse(point.time)));
    const max = Math.max(1, ...plotRows.flatMap(row => [Number(row.values.rx_Bps) || 0, Number(row.values.tx_Bps) || 0]));
    const begin = Date.parse(plotRows[0]?.time), span = Date.parse(plotRows.at(-1)?.time) - begin || 1;
    let measurements = 0;
    for (const [key, css] of [["rx_Bps", "rx"], ["tx_Bps", "tx"]]) {
      let path = "", last = false;
      for (const row of plotRows) {
        const value = Number(row.values[key]);
        if (!Number.isFinite(value)) { last = false; continue; }
        const roundX = 12 + (Date.parse(row.time) - begin) / span * 336;
        const roundY = 108 - value / max * 95;
        path += (last ? "L" : "M") + roundX + " " + roundY + " ";
        chart.append(svg("circle", {cx: roundX, cy: roundY, r: 2, class: css}));
        last = true; measurements += 1;
      }
      chart.append(svg("path", {d: path, class: css}));
    }
    if (measurements) panel.append(chart, element("small", `Шкала 0–${max} Б/с · Фиолетовый — приём, зелёный — передача`));
    else panel.append(element("p", "Скорость станет доступна после двух сопоставимых измерений счётчиков.", "muted"));
    panel.append(factLine("Приём / передача", `${values.rx_Bps ?? "—"} / ${values.tx_Bps ?? "—"} Б/с`),
      factLine("Физический линк", values.link_Mbps ? values.link_Mbps + " Мбит/с" : "Не сообщается", "sysfs сообщает номинальную скорость только на поддерживаемых интерфейсах."),
      factLine("Состояние и несущая", `${values.state} · ${values.carrier}`, "Несущая 1 означает наличие сигнала канала, 0 — отсутствие."),
      factLine("Всего пакетов RX / TX", `${values.rx_packets ?? "—"} / ${values.tx_packets ?? "—"}`),
      factLine("Ошибки RX / TX", `${values.rx_errors ?? "—"} / ${values.tx_errors ?? "—"}`),
      factLine("Отброшено RX / TX", `${values.rx_dropped ?? "—"} / ${values.tx_dropped ?? "—"}`, "Счётчик ядра по этому интерфейсу. Он не измеряет потери в интернете."));
    network.append(panel);
  }
  const changes = [...journal.values()].filter(row => row.via === "log:gateway" || row.via === "log:link").slice(-3);
  const diagnostics = element("section", "", "surface");
  diagnostics.append(element("h2", "Задержка и маршрут"));
  const tcp = toolResults.tcp?.state === "done" ? Object.fromEntries(toolResults.tcp.rows) : {};
  if (tcp.ms) diagnostics.append(factLine("Последняя установка TCP", `${tcp.ms} ms · [${tcp.address}]:${tcp.port}`));
  else diagnostics.append(element("p", "Задержка неизвестна. При желании выполните одно разрешённое измерение TCP.", "muted"));
  diagnostics.append(button("Открыть Server Inspector", () => openTool("tcp")));
  for (const event of changes) diagnostics.append(element("p", event.entity + " · " + event.detail));
  if (!changes.length) diagnostics.append(element("small", "В текущей истории нет изменений шлюза."));
  network.append(diagnostics);
}

function paintLiveExercise(panel, values, rows) {
  const protocol = values.protocol;
  if (protocol !== exerciseKey) {
    panel.append(element("p", "Показан ответ другого упражнения. Запустите выбранный опыт.", "muted"));
    return;
  }
  const answer = {http: values["X-Ghost-Challenge"], dns: values.TXT, tcp: values.ASCII}[protocol];
  panel.append(element("p", "Сервис был запущен на " + values.loopback + " и остановлен после получения ответа.", "muted"));
  for (const [key, value] of rows.filter(([key]) => !["protocol", "loopback", "ASCII"].includes(key))) {
    const hint = {Header: "12 байт: ID запроса, флаги и счётчики секций.",
      Question: "К какому имени и типу относится вопрос.", Length: "Первые 2 байта, длина в сетевом порядке.",
      Payload: "Байты сообщения после поля длины.", ASCII: "Те же байты в текстовом виде.",
      Status: "Статус HTTP сообщает об успешности запроса.", "Content-Length": "Размер тела ответа в байтах."}[key];
    panel.append(factLine(key, value, hint));
  }
  if (!answer) return;
  const prompt = {http: "Какое значение передано в X-Ghost-Challenge?", dns: "Какое значение у TXT?",
    tcp: "Какой текст кодируют байты после длины?"}[protocol];
  const form = element("form", "", "tool-form live-answer");
  const input = element("input");
  input.required = true; input.maxLength = 64;
  const label = element("label", prompt); label.append(input);
  const result = element("p", "", "muted"); result.setAttribute("role", "status");
  form.append(label, element("button", "Проверить ответ", "primary"), result);
  form.addEventListener("submit", event => {
    event.preventDefault();
    if (input.value.trim() !== answer) {
      result.textContent = "Пока не совпадает. Сверьте поле в полученном ответе.";
      return;
    }
    const progress = new Set((settings.getItem("ghost-lab-progress") || "").split(",").filter(value => value));
    progress.add(protocol);
    settings.setItem("ghost-lab-progress", [...progress].join(","));
    result.textContent = `Ответ совпал с фактическим результатом. Освоено: ${progress.size} из 3.`;
    if (byId("lab-progress")) byId("lab-progress").textContent = `Освоено: ${progress.size} из 3`;
  });
  const hints = details("Подсказка", "live-hint:" + protocol);
  hints.append(element("p", exercises[protocol].read));
  panel.append(hints, form);
}

const compactReport = {time: "", nodes: [], cursor: 0, total: 0, loaded: 0};
const intelRoles = {
  self: "Свой компьютер", gateway: "Шлюз", server: "Сервер", switch: "Коммутатор",
  ap: "Точка доступа", workstation: "Рабочая станция", mobile: "Мобильное устройство",
  printer: "Принтер", unknown: "Роль неизвестна", other: "Другое устройство"
};
const intelTrust = {confirmed: "Есть подтверждение", inferred: "Вывод по источникам",
  declared: "Указано в отчёте", unknown: "Не установлено"};
let intelSummary = null;
function acceptAnalysis(rows) {
  const values = Object.fromEntries(rows);
  if (!values.snapshot || values.error) return;
  if (compactReport.time !== values.snapshot) Object.assign(compactReport, {nodes: [], loaded: 0});
  compactReport.time = values.snapshot;
  for (const [key, content] of rows) {
    if (key !== "node") continue;
    try {
      const row = JSON.parse(content);
      if (typeof row.label === "string" && Object.hasOwn(intelRoles, row.role)) {
        compactReport.loaded += 1;
        compactReport.nodes.push(row);
      }
    } catch {}
  }
  compactReport.total = Number(values.total) || 0;
  compactReport.nodes = compactReport.nodes.slice(-40);
  compactReport.cursor = values.next ? Number(values.next) : null;
  if (view === "analysis" && tab === "network") renderNetwork();
}
function renderAnalysis() {
  toolHeading("Анализ выборки", "Отчёт собран из последних наблюдений Linux. Радио ESP и инструменты диагностики здесь не запускаются.");
  staleNotice();
  if (!intelSummary) {
    empty(network, "network", "Нет аналитической сводки", "Подключите USB и запустите агент GHOST 5.0. Для постраничного отчёта добавьте --tools.");
    return;
  }
  const main = element("section", "", "surface");
  main.append(element("h2", `Учтено узлов: ${intelSummary.known}`),
    element("p", `Не отнесены к отдельным узлам: ${intelSummary.unresolved}. Записи кэша: ${intelSummary.neighbors}. Наблюдения DHCP: ${intelSummary.leases}.`),
    element("p", "Количество относится к этой выборке. Доступность узлов и полный состав сети по нему не установлены.", "muted"));
  if (intelSummary.gateways?.length) main.append(factLine("Настроенный шлюз", intelSummary.gateways[0]));
  main.append(element("h3", "Роли учтённых узлов"));
  for (const [role, count] of Object.entries(intelSummary.roles || {})) {
    if (Object.hasOwn(intelRoles, role)) main.append(factLine(intelRoles[role], String(count)));
  }
  main.append(element("small", `Роль неизвестна в ${intelSummary.unknown} записях выборки · расхождений: ${intelSummary.conflicts}`));
  network.append(main);
  const links = element("div", "", "actions");
  links.append(button("Карта наблюдений ESP", () => { view = ""; mode = "map"; renderNetwork(); }));
  if (status?.updated && compactReport.cursor !== null)
    links.append(button("Загрузить страницу отчёта", () => requestJob("analysis",
      ["analysis", compactReport.time || status.updated, String(compactReport.cursor)]), "primary"));
  if (compactReport.time && compactReport.time !== status?.updated)
    links.append(button("Начать со свежей сводки", () => {
      Object.assign(compactReport, {time: "", nodes: [], cursor: 0, total: 0, loaded: 0});
      delete toolResults.analysis; renderNetwork();
    }));
  network.append(links, jobPanel("analysis"));
  if (compactReport.nodes.length) {
    const records = element("section", "", "surface");
    records.append(element("h2", `Узлы в отчёте · ${compactReport.loaded}/${compactReport.total}`));
    if (compactReport.loaded > compactReport.nodes.length) {
      records.append(element("p", "Показаны последние 40 загруженных записей.", "muted"));
    }
    for (const node of compactReport.nodes) {
      const line = factLine(node.label || node.id, node.address || node.id,
        `${intelRoles[node.role]} · ${intelTrust[node.confidence] || "Неизвестно"}`);
      const proof = details("Основание");
      proof.append(element("p", [node.ref, node.source, node.time].filter(Boolean).join(" · "), "technical"));
      line.append(proof);
      records.append(line);
    }
    network.append(records);
  }
  const ai = element("section", "", "surface");
  ai.append(element("h2", "Аналитик на компьютере"),
    element("p", "Для полной карты, сравнения и вопросов Ollama запустите интерфейс Linux."),
    element("code", "python3 linux/analyst.py --ollama", "technical"),
    element("p", "Откройте на том же компьютере http://127.0.0.1:8765/", "muted"));
  network.append(ai);
}

function renderHome() {
  const intro = heading("Обзор сети", "Посмотрите, что Linux знает о доступной части сети.", "home-head");
  const quick = element("div", "", "actions");
  quick.append(labeledButton("arrow", "Анализировать сеть", () => { tab = "network"; networkView("analysis"); },
    "primary hero-action"), button("Все инструменты", () => byId("tools-directory").scrollIntoView({block: "start"})),
    button("Исследовать сеть", () => { mode = "devices"; selectTab("network"); }, "quiet"));
  intro.append(quick);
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
  sidebar.append(link);
  layout.append(overview, sidebar);
  network.append(layout, homeTools());
}
function knownName(device) {
  const local = device.facts.find(r => r.source === "/etc/hosts" && fields(r).name);
  return local ? fields(local).name : "";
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
    const alias = knownName(device);
    if (alias) copy.append(element("strong", alias));
    copy.append(technicalText(alias ? "span" : "strong", device.label), element("span", deviceBrief(device)));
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
  const hostPoint = {x: 105, y: 29};
  let y = 109;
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
  for (const node of graphNodes.filter(item => item.type === "interface")) {
    const dest = coordinates.get(node.id);
    diagram.append(svg("line", {x1: hostPoint.x, y1: hostPoint.y, x2: dest.x, y2: dest.y, class: "host-link"}));
  }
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
  const host = svg("g", {class: "map-host"});
  const hostLabel = svg("text", {x: hostPoint.x, y: hostPoint.y + 5, "text-anchor": "middle"});
  hostLabel.textContent = "Компьютер Linux";
  host.append(svg("rect", {x: hostPoint.x - 86, y: hostPoint.y - 20, width: 172, height: 40, rx: 8}), hostLabel);
  diagram.append(host);
  const pick = element("select");
  pick.setAttribute("aria-label", "Узел на карте");
  const search = element("input");
  search.placeholder = "Поиск по IP или имени";
  search.setAttribute("aria-label", "Поиск узла карты");
  const chooser = element("div", "", "actions map-search");
  chooser.append(search, pick);
  function filterNodes() {
    const term = search.value.trim().toLowerCase();
    pick.replaceChildren(new Option("Выбрать узел", ""));
    for (const item of graphNodes) if ((item.label + " " + knownName(item)).toLowerCase().includes(term))
      pick.add(new Option(`${item.label} · ${deviceName(item)}`, item.id));
    if ([...pick.options].some(option => option.value === selectedDevice)) pick.value = selectedDevice;
  }
  search.addEventListener("input", filterNodes);
  filterNodes();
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

    const mark = svg("g", {class: "map-node", role: "button", tabindex: "0", "aria-label": device.label + " · " + deviceName(device)});
    const title = svg("title");
    title.textContent = device.label;
    const line = svg("text", {x: x + 7, y: y + 5, "text-anchor": "middle"});
    const marker = device.type === "interface" ? "chip" : device.type === "segment" ? "layers"
      : device.roles.some(role => role.record.kind === "route") ? "arrow" : "network";
    const glyph = svg("use", {href: "#i-" + marker, x: x - 76, y: y - 7, width: 14, height: 14, class: "map-icon"});
    line.textContent = label;
    mark.append(title, svg("rect", {x: x - 86, y: y - 24, width: 172, height: 48, rx: 7}), glyph, line);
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
  panel.append(toolbar, chooser, mapFrame, inspection,
    element("p", "Линии описывают записи Linux. Физические соединения и текущая доступность узлов остаются неизвестны.", "muted"));
  network.append(panel);
}
function renderInvestigation() {
  const device = model.nodes.get(selectedDevice);
  network.append(labeledButton("back", mode === "map" ? "К карте" : "К устройствам",
    () => networkView(""), "quiet back"));
  if (!device) return empty(network, "info", "Узел больше не показан",
    "В последнем снимке нет этой записи. Это не означает, что устройство отключилось.");
  const title = heading(knownName(device) || device.label, deviceName(device));
  const addressTitle = title.querySelector("h1");
  if (knownName(device)) title.append(factLine("Адрес", device.label, "Имя задано локально в /etc/hosts."));
  else {
    addressTitle.className = "technical-heading";
    fillTechnical(addressTitle, device.label);
  }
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
  const mac = device.facts.find(recordedMac);
  const vendor = device.facts.find(row => row.kind === "vendor" && row.confidence === "inferred");
  if (mac) facts.append(factLine("MAC в кэше", fields(mac).MAC));
  if (vendor) facts.append(factLine("Возможный производитель", vendor.detail, "Сопоставление префикса в локальной базе OUI."));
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
  const content = element("div", "", "lab-job");
  const start = element("section", "", "surface");
  const progress = (settings.getItem("ghost-lab-progress") || "").split(",").filter(value => value).length;
  const progressLabel = element("small", `Освоено: ${progress} из 3`);
  progressLabel.id = "lab-progress";
  start.append(element("h2", task.title), element("p", task.goal), element("p", task.why, "muted"),
    progressLabel,
    button("Новое задание", () => requestJob("lab", ["lab", exerciseKey]), "primary"));
  const manual = details("Запуск вручную из терминала", "manual:" + exerciseKey);
  manual.id = "lab-manual";
  manual.open = !toolAvailable;
  manual.append(panel);
  content.append(start, jobPanel("lab"), manual);
  layout.append(menu, content);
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
  network.dataset.wide = String(tab === "network" && mode === "map" && !view);
  const instrument = {radar: renderRadar, tcp: renderInspector, dns: renderDnsExplorer, routes: renderRoutes,
    health: renderHealth, pages: renderPages, analysis: renderAnalysis}[view];
  if (instrument && tab === "network") return instrument();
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
    if (model.partial) network.append(button("Добавочные записи Linux", () => networkView("pages")));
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
      const note = rows.find(row => noteRow(row) && row.via === "intel5:overview");
      try { intelSummary = note ? JSON.parse(note.detail) : null; } catch { intelSummary = null; }
      sampleHealth(rows);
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
  if (state !== lastRendered && !["chat", "lab"].includes(tab) &&
      !["radar", "tcp", "dns", "pages"].includes(view)) renderNetwork();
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
function renderReplyDraft() {
  byId("compose-reply")?.remove();
  if (!replyDraft) return;
  const line = element("div", "", "compose-reply");
  line.id = "compose-reply";
  line.append(element("p", "Ответ для " + replyDraft.nick + " · " + replyDraft.body),
    button("Отмена", () => { replyDraft = null; renderReplyDraft(); }, "quiet"));
  byId("send").prepend(line);
}
async function copyMessage(body, node, notice) {
  try {
    if (window.isSecureContext && navigator.clipboard) await navigator.clipboard.writeText(body);
    else {
      const field = element("textarea", "", "clipboard-stage");
      field.value = body;
      document.body.append(field);
      field.select();
      let copied;
      try { copied = document.execCommand("copy"); } finally { field.remove(); }
      if (!copied) throw Error();
    }
    notice.textContent = "Скопировано";
  } catch {
    const range = document.createRange();
    range.selectNodeContents(node);
    const selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    notice.textContent = "Текст выделен. Используйте команду копирования браузера.";
  }
}
function bubble(message, isGroup, threadMessages) {
  const own = message.from === chat.self;
  const base = element("article", "", "bubble" + (own ? " own" : ""));
  if (isGroup && !own) base.append(element("strong", message.nick));
  if (message.reply_to) {
    const parent = threadMessages.find(item => item.id === message.reply_to);
    base.append(element("blockquote", parent ? parent.nick + " · " + parent.body : "Сообщение вышло из краткой истории.", "reply-quote"));
  }
  const body = element("p", message.body);
  base.append(body);
  const footer = element("div", "", "bubble-footer");
  const actions = element("div", "", "actions message-actions");
  actions.hidden = true;
  const notice = element("small");
  notice.setAttribute("role", "status");
  const menu = button("⋯", () => {
    actions.hidden = !actions.hidden;
    menu.setAttribute("aria-expanded", String(!actions.hidden));
  }, "quiet message-more");
  menu.setAttribute("aria-label", "Действия с сообщением");
  menu.setAttribute("aria-expanded", "false");
  actions.append(button("Ответить", () => {
    replyDraft = message;
    renderReplyDraft();
    actions.hidden = true;
    menu.setAttribute("aria-expanded", "false");
    byId("message").focus();
  }, "quiet"), button("Копировать", () => copyMessage(message.body, body, notice), "quiet"), notice);
  footer.append(menu);
  const when = times.get(message.id);
  if (when === undefined) footer.append(element("span", "Время неизвестно", "no-clock"));
  else {
    const date = new Date(when);
    const fmt = date.toDateString() === new Date().toDateString() ? sendTime : olderTime;
    const displayed = element("time", fmt.format(date));
    displayed.dateTime = date.toISOString();
    displayed.title = "По часам этого устройства";
    footer.append(displayed);
  }
  base.append(footer, actions);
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
    log.replaceChildren(...messages.map(m => bubble(m, thread === 0, messages)));
    if (!messages.length) log.append(element("p", "Начните разговор первым сообщением.", "chat-empty"));
    log.scrollTop = !sameThread || atEnd ? log.scrollHeight : previous;
    lastMessagesKey = key;
  }
}
function openThread(id) {
  if (thread !== id) { replyDraft = null; renderReplyDraft(); }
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
    if (replyDraft) await api("reply", target + "\n" + replyDraft.id + "\n" + value);
    else await api("send", target + "\n" + value);
    if (thread === target) { replyDraft = null; renderReplyDraft(); }
    if (chatDrafts.get(target)?.trim() === value) chatDrafts.delete(target);
    if (thread === target && input.value.trim() === value) input.value = "";
    byId("send-error").textContent = "";
    await refreshChat();
  } catch (error) {
    byId("send-error").textContent = error.status === 404 && replyDraft
      ? "Исходное сообщение вышло из истории или сессия собеседника недоступна." : chatError(error);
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
async function pollTools() {
  if (jobTask || tab === "lab" || (tab === "network" && ["tcp", "dns", "pages", "analysis"].includes(view))) await syncJob();
  setTimeout(pollTools, jobTask ? 650 : 1900);
}
pollTools();
