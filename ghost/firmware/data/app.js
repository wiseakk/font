"use strict";
const byId = id => document.getElementById(id);
const network = byId("network");
const settings = window.localStorage;
let tab = "Intelligence";
let status = null;
let reachable = false;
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
  return "Источник не предоставил сведения. Точный ответ источника доступен в Evidence.";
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
    element("p", record.detail || "Значение содержится в названии записи.", "technical"),
    element("small", evidence(record)));
  const help = explainFields(record);
  if (help) row.append(help);
  return row;
}
function appendEvidence(container, records, stateKey = "evidence") {
  const panel = details(`Evidence · исходные записи (${records.length})`, stateKey);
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
function selectTab(name) {
  for (const control of document.querySelectorAll("nav button")) {
    if (control.dataset.tab === name) control.setAttribute("aria-current", "page");
    else control.removeAttribute("aria-current");
  }
  const menu = document.querySelector(".nav-more");
  if (menu.open && menu.contains(document.activeElement)) menu.querySelector("summary").focus();
  menu.open = false;
  tab = name;
  renderNetwork();
  renderChat();
}
function investigate(id) {
  selectedDevice = id;
  selectTab("Investigation");
  network.querySelector("h2")?.focus({preventScroll: true});
  network.scrollIntoView({block: "start"});
}
function deviceName(device) {
  if (device.type === "interface") return "Интерфейс Linux";
  if (device.type === "segment") return "Подсеть";
  if (device.roles.some(role => role.record.kind === "route")) return "Шлюз по данным Linux";
  if (device.facts.some(record => record.kind === "neighbor" && recordedMac(record))) return "Сосед по данным Linux";
  return "IP из неполной записи";
}
function renderIntelligence() {
  const hero = element("section", "", "lead");
  const peers = [...model.nodes.values()].filter(n => n.type === "peer").length;
  hero.append(element("p", model.summaries.length
    ? "Что Linux знает о доступной части сети"
    : "Снимок получен. Связи на карте строятся по записям Linux.", "hero-text"),
    element("p", model.summaries.length
      ? "Сводка основана на конфигурации и локальном кэше. Узлы могли измениться после сбора."
      : "Для кратких пояснений запустите Linux-агент GHOST 2.0. Карта, карточки и Evidence доступны по этому снимку.", "muted"));
  const actions = element("div", "", "actions");
  actions.append(button("Открыть карту", () => selectTab("Map"), "primary"),
    button(`Карточки узлов (${peers})`, () => selectTab("Devices")));
  hero.append(actions);
  network.append(hero);
  if (model.summaries.length) {
    const grid = element("div", "", "grid");
    for (const summary of model.summaries) {
      const item = element("article", "", "card");
      item.append(element("h3", summary.entity), element("p", summary.detail), element("small", confidence[summary.confidence]));
      grid.append(item);
    }
    network.append(grid);
  }
  const limits = model.raw.filter(r => r.confidence === "unknown");
  const missing = details(`Что осталось неизвестным${limits.length ? " · " + limits.length : ""}`, "intelligence:limits");
  if (limits.length) {
    for (const r of limits) {
      const item = element("article", "", "evidence-row");
      item.append(element("strong", topics[r.kind][0]), element("p", reasons(r)), element("small", evidence(r)));
      missing.append(item);
    }
  } else missing.append(element("p", "Снимок не содержит ошибок чтения. Назначение устройств, физические соединения и полная доступность этой сети остаются неизвестны."));
  network.append(missing);
  appendEvidence(network, model.raw);
}
function renderDevices() {
  const all = [...model.nodes.values()].sort((a, b) => a.type.localeCompare(b.type) || a.label.localeCompare(b.label));
  const filter = element("select");
  filter.setAttribute("aria-label", "Показать узлы");
  for (const [key, label] of [["all", "Все узлы"], ["peer", "Соседи и шлюзы"],
    ["interface", "Интерфейсы Linux"], ["segment", "Подсети"]]) filter.add(new Option(label, key));
  filter.value = deviceFilter;
  filter.addEventListener("change", () => {
    deviceFilter = filter.value;
    deviceLimit = 12;
    renderNetwork();
    network.querySelector("select")?.focus();
  });
  network.append(element("p", "Выберите карточку, чтобы увидеть основания для вывода о назначении."), filter);
  const grid = element("div", "", "grid device-grid");
  const list = all.filter(device => deviceFilter === "all" || device.type === deviceFilter);
  for (const device of list.slice(0, deviceLimit)) {
    const control = button("", () => investigate(device.id), "card device");
    control.append(element("small", deviceName(device)), element("strong", device.label, "technical"),
      element("span", (device.type !== "interface" ? device.via + " · " : "") + device.facts.length + " записей"));
    grid.append(control);
  }
  network.append(grid);
  if (!list.length) network.append(element("p", "В переданном снимке нет записей этой категории."));
  if (list.length > deviceLimit)
    network.append(button(`Показать ещё (${list.length - deviceLimit})`, () => { deviceLimit += 12; renderNetwork(); }));
}
function svg(tag, attributes = {}) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [key, value] of Object.entries(attributes)) node.setAttribute(key, value);
  return node;
}
function renderMap() {
  const graphNodes = [...model.nodes.values()];
  if (!graphNodes.length) {
    network.append(element("p", "В снимке нет записей, позволяющих построить карту."));
    return;
  }
  const legend = element("p", "", "legend");
  legend.append(element("span", "Запись Linux", "solid"), element("span", "Подсеть по префиксу", "dashed"));
  network.append(legend);
  const diagram = svg("svg", {class: "map", role: "group", "aria-label": "Карта сети"});
  const coordinates = new Map();
  const linked = new Set(model.links.map(link => link.child));
  let y = 52;
  for (const node of graphNodes.filter(n => n.type === "interface")) {
    const children = graphNodes.filter(n => n.type !== "interface" && n.via === node.via && linked.has(n.id));
    const top = y;
    for (const child of children) {
      coordinates.set(child.id, {x: 455, y});
      y += 68;
    }
    coordinates.set(node.id, {x: 130, y: (top + Math.max(top, y - 68)) / 2});
    y = Math.max(y, top + 68) + 18;
  }
  for (const node of graphNodes.filter(n => !coordinates.has(n.id))) {
    coordinates.set(node.id, {x: 455, y});
    y += 68;
  }
  const width = 660, height = Math.max(175, y);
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
  const zoomIn = button("+", () => zoom(1.35));
  zoomIn.setAttribute("aria-label", "Увеличить карту");
  const zoomOut = button("−", () => zoom(1 / 1.35));
  zoomOut.setAttribute("aria-label", "Уменьшить карту");
  const zoomReadout = element("output");
  toolbar.append(zoomIn, zoomOut, button("Вся сеть", () => { mapView = {...fit(), base: height}; show(); }), zoomReadout);
  for (const link of model.links) {
    const left = coordinates.get(link.parent), right = coordinates.get(link.child);
    diagram.append(svg("line", {x1: left.x, y1: left.y, x2: right.x, y2: right.y,
      class: link.confirmed ? "map-link" : "map-link inferred"}));
  }
  const pick = element("select");
  pick.setAttribute("aria-label", "Узел на карте");
  pick.add(new Option("Выбрать узел", ""));
  const inspection = element("div", "", "card map-selection");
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
    inspection.append(element("strong", device.label, "technical"),
      element("p", deviceName(device) + (device.type === "interface" ? "" : ` · ${device.via}`)),
      button("Открыть Investigation", () => investigate(device.id), "primary"));
  }
  for (const device of graphNodes) {
    const {x, y} = coordinates.get(device.id);
    const label = device.label.length > 23 ? device.label.slice(0, 20) + "…" : device.label;
    pick.add(new Option(`${device.label} · ${deviceName(device)}`, device.id));
    const mark = svg("g", {class: "map-node", role: "button", tabindex: "0", "aria-label": device.label + " · " + deviceName(device)});
    const title = svg("title");
    title.textContent = device.label;
    const line = svg("text", {x, y: y + 5, "text-anchor": "middle"});
    line.textContent = label;
    mark.append(title, svg("rect", {x: x - 100, y: y - 24, width: 200, height: 48, rx: 7}), line);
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
  network.append(toolbar, diagram, pick, inspection,
    element("p", "Линии показывают конфигурацию или запись кэша. Узел без линии известен по неполной записи. Кабели и связи между соседями из этих данных не видны.", "muted"));
}
function renderInvestigation() {
  const values = [...model.nodes.values()];
  if (!values.length) {
    network.append(element("p", "Для исследования нужен снимок с узлами."));
    return;
  }
  const pick = element("select");
  pick.setAttribute("aria-label", "Выбрать узел для исследования");
  pick.add(new Option("Выбрать узел", ""));
  for (const device of values) pick.add(new Option(`${device.label} · ${deviceName(device)}`, device.id));
  pick.value = model.nodes.has(selectedDevice) ? selectedDevice : "";
  pick.addEventListener("change", () => { selectedDevice = pick.value || null; renderNetwork(); });
  network.append(pick);
  const device = model.nodes.get(selectedDevice);
  if (!device) {
    network.append(element("p", "Выберите узел здесь, на карте или в списке устройств."));
    return;
  }
  const verdict = element("article", "", "card investigation");
  verdict.append(element("h3", device.label, "technical"), element("p", deviceName(device)));
  if (!device.roles.length) {
    verdict.append(element("p", device.type === "peer"
      ? "Назначение оборудования неизвестно. Адрес или MAC сами по себе не определяют роль."
      : "Эта карточка описывает локальную конфигурацию Linux."));
  }
  for (const role of device.roles) {
    const item = element("section", "", "evidence-row");
    item.append(element("strong", role.title), element("p", role.limit), element("small", evidence(role.record)));
    verdict.append(item);
  }
  network.append(verdict);
  if (device.type === "peer") {
    const aid = element("p", "Что помогло бы уточнить роль: согласованная документация владельца или подтверждённая конфигурация службы.");
    network.append(aid);
  }
  const draft = drafts.get(device.id) || {text: "", refs: new Set(), shown: false};
  drafts.set(device.id, draft);
  const form = element("section", "", "card hypothesis");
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
    choice.append(box, element("span", topics[r.kind][0] + " · " + r.entity, "technical"));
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
  network.append(form);
  appendEvidence(network, device.facts, "device:" + device.id);
}

function renderJournal() {
  network.append(element("p", "Журнал выделяет изменения настроек и подтверждаемых записей. Обычное старение кэша не считается отключением."));
  const entries = [...journal.values()].sort((a, b) => b.time.localeCompare(a.time));
  if (!entries.length) {
    network.append(element("p", "Значимых изменений пока нет. Для сравнения агенту нужны два последовательных снимка."));
    return;
  }
  const list = element("ol", "", "entry-list");
  for (const e of entries) {
    const item = element("li", "", "card");
    item.append(element("h3", e.entity), element("p", e.detail), element("small", evidence(e)));
    list.append(item);
  }
  network.append(list);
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

const viewTitles = {
  Intelligence: "Intelligence", Devices: "Устройства", Map: "Карта сети",
  Investigation: "Investigation", Events: "Журнал", Compare: "Снимки",
  "Cyber Range": "Cyber Range", Settings: "Настройки"
};
function renderNetwork() {
  const messenger = tab === "Messenger";
  network.hidden = messenger;
  byId("messenger").hidden = !messenger;
  if (messenger) return;
  const focus = document.activeElement;
  const restoreDraft = focus?.id === "hypothesis-text" ? [focus.selectionStart, focus.selectionEnd] : null;
  const heading = element("h2", viewTitles[tab]);
  heading.tabIndex = -1;
  network.replaceChildren(heading);
  if (tab === "Settings") {
    network.append(
      element("p", "Ключ WPA2 задаётся через USB. Reaver берётся из локального образа LittleFS. При отсутствии файла браузер использует системный шрифт."),
      element("p", "Свободная память показывает остаток RAM ESP для текущих задач. Клиенты Wi-Fi — число подключений к точке доступа. Участники чата учитываются отдельно."),
      element("p", "Снимки и гипотезы относятся к сети Linux. Снимки хранятся по вашей команде в браузере, гипотезы остаются в открытой вкладке.")
    );
    return;
  }
  if (tab === "Cyber Range") {
    network.append(element("p", "Полигон запускается на Linux и доступен через loopback. Порты выводятся при запуске."),
      element("code", "python3 linux/range_lab.py serve"),
      element("p", "Задания: найти заголовок X-Ghost-Challenge в HTTP, прочитать запись TXT в DNS и разобрать префикс длины в ответе TCP. Команда check сверяет ответ с живым сервисом."));
    return;
  }
  if (tab === "Compare") return renderComparison();
  if (!status?.updated) {
    network.append(element("p", reachable
      ? "ESP ещё не принял снимок. Подключите USB и запустите агент Linux."
      : "ESP не ответил. Проверьте подключение к Wi-Fi GHOST-Local."));
    return;
  }
  if (!reachable || status.agent === "offline")
    network.append(element("p", "Свежих данных нет. Показан последний принятый снимок.", "notice"));
  if (model.partial)
    network.append(element("p", "Снимок частичный. Часть записей не поместилась в буфер ESP.", "notice"));
  ({Intelligence: renderIntelligence, Devices: renderDevices, Map: renderMap,
    Investigation: renderInvestigation, Events: renderJournal})[tab]?.();
  if (restoreDraft && byId("hypothesis-text")) {
    byId("hypothesis-text").focus({preventScroll: true});
    byId("hypothesis-text").setSelectionRange(...restoreDraft);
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
  const updated = status?.updated ? displayTime(status.updated) : "нет снимка";
  const line = reachable
    ? `ESP Online · Linux ${status.agent === "online" ? "Online" : "Offline"} · ${updated}`
    : `ESP Offline · Linux Unknown · ${updated}`;
  if (byId("status").textContent !== line) byId("status").textContent = line;
  byId("system-metrics").textContent = reachable ? `Свободная память ${status.free_heap} Б · Клиенты Wi-Fi ${status.stations}` : "";
  const state = JSON.stringify([reachable, status?.agent, status?.updated, status?.rows]);
  if (state !== lastRendered) renderNetwork();
  lastRendered = state;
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

for (const control of document.querySelectorAll("nav button")) {
  control.addEventListener("click", () => selectTab(control.dataset.tab));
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
