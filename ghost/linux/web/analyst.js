"use strict";
const out = document.querySelector("#intel");
const scroll = document.querySelector("#workspace");
const ROLE = {
  self: "Собственный компьютер", gateway: "Маршрутизатор или шлюз", switch: "Коммутатор",
  ap: "Точка доступа", server: "Сервер", workstation: "Рабочая станция", mobile: "Мобильное устройство",
  printer: "Принтер", other: "Другое устройство", unknown: "Неизвестный узел"
};
const PROOF = {confirmed: "Есть подтверждение в источнике", inferred: "Вывод по нескольким признакам",
  declared: "Заявлено в отчёте", unknown: "Не установлено"};
const LINK = {configured_route: "Настроенный маршрут", computed_subnet: "Подсеть по префиксу",
  learned_port: "Коммутатор выучил MAC через порт", lldp: "Соседство по LLDP",
  declared_physical: "Физический линк из инвентаря"};
const SOURCE = {self: "Локальный сборщик", self_address: "Адрес Linux", neighbor: "Соседский кэш",
  gateway: "Маршрут по умолчанию", dhcp: "DHCP", router: "Отчёт маршрутизатора",
  router_empty: "Пустой отчёт маршрутизатора", switch: "Таблица коммутатора",
  lldp: "LLDP", inventory: "Инвентарь", peer: "Другая сторона записи", vendor: "Локальный OUI",
  prefix: "Подсеть по префиксу", local_service: "Сокет Linux", dns: "Настройка DNS",
  advertisement: "Объявление службы", unavailable: "Недоступный источник", service_group: "Привязки приложения",
  linux_fdb: "Локальная таблица моста", linux_lldp: "Локальный LLDP", tunnel: "Тип интерфейса Linux",
  source_status: "Состояние источника", application_api: "Ответ API приложения", archive_timeline: "История архива"};
const ICON = {
  self: "M3 5h18v12H3z M9 21h6m-3-4v4", gateway:"M4 13h16v6H4z M7 16h.1m3 0h.1 M7 13V5m10 8V5",
  switch:"M3 7h18v10H3z M6 13h2m3 0h2m3 0h2", ap:"M12 19h.1 M8 15a6 6 0 0 1 8 0 M4 11a11 11 0 0 1 16 0",
  server:"M4 4h16v7H4z M4 13h16v7H4z M7 8h.1m0 8h.1", workstation:"M3 5h18v12H3z M8 21h8m-4-4v4",
  mobile:"M7 3h10v18H7z M11 17h2", printer:"M6 9V3h12v6 M4 17H2v-8h20v8h-2 M6 14h12v7H6z",
  other:"M4 4h16v16H4z M9 9h6v6H9z", unknown:"M9 8a3 3 0 0 1 6 0c0 3-3 3-3 6m0 3h.01 M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0",
  segment:"m12 4 9 5-9 5-9-5zm-9 9 9 5 9-5"
};
let section = "report", report = null, saved = [], modelList = [], imported = 0;
let liveReport = null, offlineOnly = false, studies = [], currentStudy = "", currentFrame = 0;
let selectingStudy = false, studyError = "", archivePrior = "", rawView = null;
let studyWindow = "study", stateReady = false;
let pendingArchiveFile = null, uploadingStudy = false;
let busy = false, importMessage = "", stateMessage = "", modelMessage = "", comparison = null, comparisonId = "";
let graphRole = "", search = "", selected = "", camera = null;
let taskId = "", thread = [], waiting = false, priorId = "";
let modelId = localStorage.getItem("ghost-intel-model");
let contextTokens = Number(localStorage.getItem("ghost-intel-context")) || 8192;
let responseTokens = Number(localStorage.getItem("ghost-intel-length")) || 1024;
let privacy = "masked", contextDevice = "", modelsChecked = false;
let level = 30;
const openGroups = new Set();
const deviceAnswers = new Map();

function el(tag, label = "", css = "") {
  const node = document.createElement(tag);
  node.textContent = label;
  if (css) node.className = css;
  return node;
}
function svg(tag, fields = {}) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [key, value] of Object.entries(fields)) node.setAttribute(key, value);
  return node;
}
function icon(name) {
  const node = svg("svg", {class: "icon", "aria-hidden": "true", viewBox: "0 0 24 24"});
  node.append(svg("path", {d: ICON[name] || ICON.unknown}));
  return node;
}
function button(label, fn, css = "") {
  const node = el("button", label, css);
  node.type = "button";
  node.addEventListener("click", fn);
  return node;
}
function panel(title, css = "") {
  const node = el("section", "", "surface " + css);
  if (title) node.append(el("h2", title));
  return node;
}
function disclosure(title) {
  const node = el("details", "", "disclosure");
  node.append(el("summary", title));
  return node;
}
function headline(title, copy) {
  const node = el("div", "", "page-heading");
  node.append(el("h1", title), el("p", copy));
  return node;
}
async function request(path, data) {
  const options = {cache: "no-store"};
  if (data !== undefined) Object.assign(options, {method: "POST",
    headers: {"Content-Type": "application/json", "X-Ghost-Intel": "1"}, body: JSON.stringify(data)});
  const response = await fetch("/api/" + path, options);
  const payload = await response.json();
  if (!response.ok) throw new Error(payload.error || "Локальный источник недоступен.");
  return payload;
}
function go(next) {
  section = next;
  scroll.scrollTop = 0;
  render();
  if ((next === "data" || next === "chat") && !offlineOnly && !currentStudy) refreshSaved();
  if (next === "chat" && !modelsChecked) updateModels();
}
function textTime(value) {
  const time = Date.parse(value);
  return Number.isFinite(time) ? new Date(time).toLocaleString("ru-RU") : "Время неизвестно";
}
function evidenceRow(e) {
  const row = el("article", "", "evidence-row");
  row.append(el("strong", SOURCE[e.kind] || e.kind), el("small", `${e.source} · ${textTime(e.time)} · ${e.scope}`));
  const values = [["IP", e.ip], ["MAC", e.mac], ["Имя", e.name], ["Тип", e.topic], ["Сведения", e.detail],
    ["Роль в отчёте", ROLE[e.role]], ["Порт", e.port], ["Порт соседа", e.peer_port], ["Служба", e.service],
    ["Состояние", e.state], ["Диапазон", e.prefix], ["Процесс", e.process], ["Назначение приложения", e.application],
    ["Действует до", e.expires_at ? textTime(e.expires_at) : ""]].filter(([, value]) => value);
  for (const [key, value] of values) row.append(el("p", `${key} · ${value}`, "technical"));
  for (const bind of (e.binds || []).slice(0, 12)) row.append(el("p", `${bind.protocol.toUpperCase()} · ${bind.address} · порт ${bind.port}`, "technical"));
  return row;
}
function openEvidence(refs, table = report?.evidence || {}) {
  const dialog = document.querySelector("#evidence-dialog");
  const body = dialog.querySelector(".dialog-body");
  body.replaceChildren(el("h2", "Доказательства"));
  for (const ref of refs) {
    const evidence = table[ref];
    if (evidence) {
      const row = evidenceRow(evidence);
      row.append(el("small", ref, "technical"));
      body.append(row);
    }
  }
  if (body.childElementCount === 1) body.append(el("p", "Нет отдельных записей для этого вывода.", "muted"));
  dialog.showModal();
}
function proofButton(refs, table) {
  return button("Показать доказательства", () => openEvidence(refs, table), "quiet");
}
function proofGroup(refs, table = report?.evidence || {}, title = "Доказательства") {
  const found = [...new Set(refs)].filter(ref => table[ref]);
  if (!found.length) return el("span");
  const details = disclosure(`${title} · ${found.length}`);
  details.addEventListener("toggle", () => {
    if (!details.open || details.childElementCount > 1) return;
    for (const ref of found.slice(0, 20)) details.append(evidenceRow(table[ref]));
    if (found.length > 20) details.append(el("small", "Показаны первые 20 записей."));
  });
  return details;
}
async function analyze() {
  if (busy) return;
  busy = true;
  stateMessage = "Читаю локальные источники и объединяю наблюдения…";
  render();
  try {
    report = await request("analyze", {});
    liveReport = report;
    stateMessage = "Отчёт обновлён.";
    comparison = null;
  } catch (error) { stateMessage = error.message; }
  finally { busy = false; render(); }
}
function coverage() {
  const box = disclosure("Охват и ограничения");
  box.append(el("p", "Количество относится к учтённым записям. IP и MAC могут измениться. Соседский кэш не подтверждает текущую доступность или физическое соединение."));
  const unknown = Object.values(report.evidence).filter(row => row.kind === "unavailable");
  for (const evidence of unknown.slice(0, 20)) box.append(evidenceRow(evidence));
  const sources = [...new Set(report.coverage.map(row => row[0]))];
  if (sources.length) {
    const nested = disclosure(`Источники (${sources.length})`);
    for (const source of sources) nested.append(el("p", source, "technical"));
    box.append(nested);
  }
  return box;
}
function roleList(devices = report.devices, choose = device => {
  selected = device.id; search = ""; graphRole = ""; camera = null; go("map");
}) {
  const list = panel("Роли оборудования", "role-list");
  const groups = new Map();
  for (const device of devices) {
    for (const role of device.roles) {
      if (!groups.has(role.role)) groups.set(role.role, []);
      groups.get(role.role).push([device, role]);
    }
  }
  for (const [name, values] of groups) {
    const group = disclosure(`${ROLE[name]} · ${values.length}`);
    group.open = openGroups.has(name);
    group.addEventListener("toggle", () => {
      if (group.open) openGroups.add(name); else openGroups.delete(name);
      if (group.open && group.childElementCount === 1) {
        for (const [device, role] of values.slice(0, 30)) {
          const line = el("div", "", "intel-item");
          const title = el("strong", device.label), trust = el("small", PROOF[role.confidence], "trust");
          line.append(icon(name), title, trust, button("Об узле", () => choose(device), "quiet"));
          group.append(line);
        }
        if (values.length > 30) group.append(el("p", "Первые 30. Остальные доступны через поиск карты.", "muted"));
      }
    });
    if (group.open) queueMicrotask(() => group.dispatchEvent(new Event("toggle")));
    list.append(group);
  }
  list.append(el("small", "Один узел может выполнять несколько функций. Числа групп могут пересекаться."));
  return list;
}
function summary() {
  const first = panel("Краткое заключение", "insight");
  const gateways = report.devices.filter(device => device.roles.some(role => role.role === "gateway" && role.confidence === "confirmed"));
  if (!gateways.length) first.append(el("p", "Шлюз по умолчанию не установлен по доступным данным."));
  else {
    const names = gateways.map(d => d.addresses[0] || d.label);
    first.append(el("p", (gateways.length === 1 ? "Настроенный шлюз: " : "Настроенные шлюзы: ") + names.slice(0, 5).join(", ")));
    first.append(proofButton(gateways.flatMap(d => d.roles.filter(role => role.role === "gateway").flatMap(role => role.evidence)).slice(0, 12)));
  }
  const sources = Object.values(report.evidence).filter(e => ["dns", "local_service", "advertisement"].includes(e.kind));
  const local = sources.filter(e => e.kind === "local_service");
  const dns = [...new Set(sources.filter(e => e.kind === "dns" && e.topic !== "search").map(e => e.detail))];
  const services = sources.filter(e => e.kind === "advertisement");
  if (dns.length) first.append(el("p", "Настройки DNS: " + dns.slice(0, 4).join(", ")));
  first.append(el("p", `Записей о локальных сокетах: ${local.length}. Кэшированных объявлений: ${services.length}.`));
  if (sources.length) first.append(proofButton(sources.slice(0, 12).map(e => e.id)));
  if (report.subnets.length) first.append(el("p", `Диапазонов по префиксам интерфейсов: ${report.subnets.length}.`));
  const described = report.links.filter(edge => ["lldp", "declared_physical", "learned_port"].includes(edge.kind));
  first.append(el("p", described.length ? `Связей по данным LLDP, FDB или инвентаря: ${described.length}.`
    : "Для карты физических подключений нужны отчёты LLDP или данные администратора.", "muted"));
  first.append(el("p", `Роль не установлена у ${report.counts.unknown_roles} узлов. ${report.conflicts.length ? "Есть расхождения между источниками." : "Конфликтов идентичности в доступных сведениях не выделено."}`, "muted"));
  first.append(button("К карте сети", () => go("map")));
  return first;
}
function renderReport() {
  const heading = headline("Анализ инфраструктуры", currentStudy || offlineOnly
    ? "Разберите сохранённые наблюдения по снимку, карте и отчёту."
    : "Объедините локальные наблюдения и отчёты администратора в одну карту.");
  const actions = el("div", "", "actions");
  if (!currentStudy && !offlineOnly) {
    const main = button(busy ? "Анализ выполняется…" : "Анализировать сеть", analyze, "primary");
    main.disabled = busy || selectingStudy || !stateReady;
    actions.append(main);
  }
  actions.append(button("Задать вопрос", () => go("chat")));
  heading.append(actions);
  out.append(heading);
  if (studies.length || offlineOnly || currentStudy) out.append(researchPicker());
  if (stateMessage) {
    const note = el("p", stateMessage, "muted"); note.setAttribute("role", "status"); out.append(note);
  }
  if (!report) {
    const start = panel(offlineOnly ? "Откройте сохранённую сеть" : "Источники для первого анализа");
    start.append(el("p", offlineOnly ? "Импортируйте архив .ghost, созданный Collector. Исходная сеть для анализа не нужна."
      : "Начните с пассивных наблюдений Linux или откройте архив Collector."));
    start.append(button(offlineOnly ? "Импортировать архив" : "Данные и архивы", () => go("data")));
    out.append(start);
    return;
  }
  if (report.deep) {
    renderDeepReport(report.deep);
    return;
  }
  const grid = el("div", "", "intel-metrics");
  for (const [label, value, note] of [
    ["Учтено узлов", report.counts.known, "Собственный Linux включён в выборку"],
    ["Соседский кэш", report.counts.source_rows.neighbor || 0, "Число записей"],
    ["Таблицы DHCP", report.counts.source_rows.dhcp || 0, "Число наблюдений аренды"],
    ["Неопределённые записи", report.counts.unresolved, "Вне числа учтённых узлов"]
  ]) {
    const card = panel("", "metric");
    card.append(el("strong", String(value), "metric-number"), el("span", label), el("small", note));
    grid.append(card);
  }
  out.append(grid);
  const content = el("div", "", "intel-grid");
  content.append(summary(), roleList());
  out.append(content);
  if (report.counts.active_by_source.length) {
    const active = panel("Активные клиенты по отчётам");
    for (const row of report.counts.active_by_source) {
      active.append(el("p", `${row.source} · ${row.scope} · ${row.nodes} узлов (${row.rows} записей)`),
        proofButton(row.evidence.slice(0, 12)));
    }
    active.append(el("small", "Числа относятся к последнему отчёту каждого источника. Они не суммируются."));
    out.append(active);
  }
  if (report.conflicts.length) {
    const conflicts = panel("Что требует сверки");
    for (const item of report.conflicts.slice(0, 20)) {
      conflicts.append(el("p", `${item.scope} · ${item.value} · ${item.text}`), proofButton(item.evidence));
    }
    out.append(conflicts);
  }
  out.append(coverage());
}
function renderDeepReport(deep) {
  const block = panel("Охват исследования");
  block.append(el("small", `${report.archive ? "Сохранённый снимок" : "Снимок Linux"} · ${textTime(report.time)}`));
  const counts = el("dl", "", "coverage-counts");
  for (const [key, label, present, note] of [
    ["local", "Узлы, известные Linux", true, "Компьютер, настроенный шлюз и различимые узлы из локальных источников"],
    ["router", "Клиенты маршрутизатора", deep.availability.router, "Клиенты из последнего отчёта каждого источника"],
    ["lease", "Действующая DHCP-аренда", deep.availability.lease, "Срок был действующим на момент снимка"],
    ["active", "Недавняя подтверждённая активность", deep.availability.active, "REACHABLE в Linux или недавняя ассоциация с AP"],
    ["unidentified", "Неидентифицированные записи", true, "Вне числа самостоятельных узлов"]
  ]) {
    const cell = el("div", "", "coverage-count");
    cell.append(el("dt", label), el("dd", present ? String(deep.counts[key].nodes) : "Нет данных"), el("small", note));
    counts.append(cell);
  }
  block.append(counts);
  const unknownTerm = deep.counts.lease_without_expiry.nodes;
  if (unknownTerm) block.append(el("small", `Действующими в отчёте отмечены ещё ${unknownTerm} аренд без указанного срока.`));
  const sourceList = disclosure("Что и когда удалось прочитать");
  for (const source of deep.sources) {
    const state = {available: "Доступен", unavailable: "Недоступен", missing: "Отчёт не предоставлен"}[source.status];
    const head = el("p", `${source.source} · ${state}${source.time ? " · " + textTime(source.time) : ""}`);
    sourceList.append(head);
    if (source.reason && source.reason !== state) sourceList.append(el("small", source.reason));
  }
  block.append(sourceList, proofGroup(Object.values(deep.counts).flatMap(row => row.evidence), report.evidence, "Основания подсчёта"));
  out.append(block);
  if (deep.client_reports.length) {
    const exports = disclosure("Клиенты и аренды по источникам");
    for (const row of deep.client_reports) exports.append(el("p", `${row.source} · ${row.scope} · ${row.nodes} узлов · ${textTime(row.time)}`));
    block.append(exports);
  }
  const conclusion = panel("Аналитическое заключение", "deep-conclusion");
  for (const section of deep.sections) {
    const item = el("section", "", "conclusion-section");
    item.append(el("h3", section.title), el("p", section.text));
    if (section.id === "topology") item.append(button("К карте сети", () => go("map"), "quiet"));
    if (section.id === "services") item.append(button("Привязки приложений", () => document.querySelector("#service-attribution")?.scrollIntoView(), "quiet"));
    conclusion.append(item);
  }
  conclusion.append(proofGroup(deep.sections.flatMap(section => section.evidence)));
  const terms = disclosure("Термины и правила интерпретации");
  for (const rule of Object.values(deep.rules)) terms.append(el("p", rule.text));
  conclusion.append(terms, button("Обсудить заключение", () => {
    questionDraft = "Объясни устройство этой сети, назначение известных служб и главные пробелы.";
    contextDevice = ""; go("chat");
  }));
  out.append(conclusion, servicePanel(deep), roleList());
  if (report.policies) out.append(policyPanels());
  if (report.archive) out.append(archiveInterfaces(deep));
  if (report.conflicts.length) {
    const conflicts = panel("Что требует сверки");
    for (const item of report.conflicts.slice(0, 20)) conflicts.append(el("p", `${item.scope} · ${item.value} · ${item.text}`));
    conflicts.append(proofGroup(report.conflicts.flatMap(item => item.evidence)));
    out.append(conflicts);
  }
}
function servicePanel(deep) {
  const list = panel("Локальные службы");
  list.id = "service-attribution";
  list.append(el("p", "Привязка показывает, на каких адресах ядро принимает трафик. Внешняя доступность зависит от маршрутов, фильтрации и правил приложения.", "muted"));
  const groups = deep.services.map(id => report.evidence[id]).sort((a, b) => Number(b.confirmed_owner) - Number(a.confirmed_owner));
  if (deep.socket_counts) {
    const c = deep.socket_counts;
    list.append(el("p", `Строк источника ${c.source_rows} · уникальных привязок ${c.exported_bindings} · исключено ${c.excluded_rows}`),
      el("small", `Повторы ${c.duplicates} · неподдерживаемые строки ${c.excluded_invalid} · предел ${c.excluded_limit}`));
  }
  for (const ref of deep.local_apis || []) {
    const app = report.evidence[ref];
    list.append(el("p", app.application), el("small", app.detail), proofGroup([ref], report.evidence, "Ответ локального API"));
  }
  if (!groups.length) list.append(el("p", "Слушающие привязки не обнаружены в доступных источниках."));
  const search = el("input");
  search.placeholder = "Процесс, адрес или порт";
  search.setAttribute("aria-label", "Поиск службы");
  const results = el("div");
  let pageSize = 25;
  function draw() {
    results.replaceChildren();
    const query = search.value.trim().toLowerCase();
    const visible = groups.filter(app => !query || [app.process, app.application, ...app.binds.flatMap(bind =>
      [bind.protocol, bind.address, String(bind.port)])].some(value => value.toLowerCase().includes(query)));
    if (!visible.length && query) results.append(el("p", "По запросу ничего не найдено."));
    for (const app of visible.slice(0, pageSize)) {
    const bindingCount = app.binds.length;
    const bindingLabel = new Intl.PluralRules("ru").select(bindingCount);
    const bindingWord = {one: "привязка", few: "привязки", many: "привязок", other: "привязок"}[bindingLabel];
    const owner = {not_reported: "Источник без сведений о процессе", permission_denied: "Доступ к сведениям ограничен",
      source_unavailable: "Источник атрибуции недоступен", redacted: "Имя удалено при экспорте"}[app.owner_state];
    const group = disclosure(`${app.process || owner || "Процесс не виден"} · ${bindingCount} ${bindingWord}`);
    if (app.application) group.append(el("p", app.application), el("small", "Типичное назначение по имени процесса · предположение"));
    group.append(el("p", app.basis), el("small", `${app.source} · ${textTime(app.time)}`));
    for (const bind of app.binds.slice(0, 80)) {
      const meaning = {loopback: "Только на самом компьютере", wildcard: "Привязка ко всем адресам семейства", interface: "Привязан к конкретному сетевому адресу"}[bind.reach];
      group.append(el("p", `${bind.protocol.toUpperCase()} · ${bind.address} · порт ${bind.port}`, "technical"),
        el("small", `${meaning}${bind.port_hint ? " · Подсказка по порту: " + bind.port_hint : ""}`));
    }
    if (app.binds.length > 80) group.append(el("small", "Показаны первые 80 привязок."));
      results.append(group);
    }
    if (visible.length > pageSize) results.append(button(`Показать ещё · ${visible.length - pageSize}`, () => {
      pageSize += 25; draw();
    }));
  }
  if (groups.length) {
    search.addEventListener("input", () => { pageSize = 25; draw(); });
    list.append(search, results); draw();
  }
  return list;
}
function selectedCard(device) {
  const box = panel(device.label);
  const label = device.counted ? "Учтён в выборке" : "Адрес или запись без подтверждённой идентичности";
  box.append(el("small", `${device.scope} · ${label}`));
  if (device.addresses.length || device.macs.length) {
    const addresses = disclosure("Адреса из локального отчёта");
    if (device.addresses.length) addresses.append(el("p", device.addresses.join(" · "), "technical"));
    if (device.macs.length) addresses.append(el("p", device.macs.join(" · "), "technical"));
    box.append(addresses);
  }
  if (device.manufacturers?.length) box.append(el("p", device.manufacturers.join(" · ")), el("small", device.manufacturer_basis));
  if (device.functions?.length) box.append(el("p", `Подтверждённое назначение или функция · ${device.functions.join(" · ")}`));
  if (device.last_observed) box.append(el("small", `Последнее наблюдение · ${textTime(device.last_observed)}`));
  if (device.sources?.length) box.append(el("p", `Источники · ${device.sources.slice(0, 5).join(" · ")}`, "muted"));
  if (device.observed_active?.length) box.append(proofGroup(device.observed_active, report.evidence, "Подтверждение недавней активности"));
  for (const role of device.roles) {
    const line = el("div", "", "intel-proof");
    line.append(el("strong", ROLE[role.role]), el("small", PROOF[role.confidence]), el("p", role.why),
      proofButton(role.evidence));
    box.append(line);
  }
  const attached = report.links.filter(edge => edge.from === device.id || edge.to === device.id);
  if (attached.length) {
    const links = disclosure("Известные связи");
    const names = new Map([...report.devices, ...report.subnets].map(node => [node.id, node.label]));
    for (const edge of attached) {
      const other = edge.from === device.id ? edge.to : edge.from;
      links.append(el("p", `${names.get(other) || other} · ${LINK[edge.kind]}${edge.ports.some(Boolean) ? " · " + edge.ports.join(" / ") : ""}`), proofButton(edge.evidence));
    }
    box.append(links);
  }
  const generated = deviceAnswers.get(device.id);
  if (generated?.report === report) {
    const ai = disclosure("Краткое объяснение аналитика");
    ai.append(el("small", generated.kind === "hypothesis" ? "Гипотеза" : "Интерпретация"), markdown(generated.text),
      proofGroup(generated.evidence, generated.table, "Основания объяснения"));
    box.append(ai);
  }
  box.append(proofButton(device.evidence.slice(0, 30)), button("Спросить об этом узле", () => {
    contextDevice = device.id;
    questionDraft = "Что можно сказать об этом устройстве?";
    go("chat");
  }));
  return box;
}
function mapView(target) {
  const mobile = matchMedia("(max-width: 680px)").matches;
  const map = svg("svg", {class: mobile ? "intel-map mobile-map" : "intel-map", role: "group", "aria-label": "Карта инфраструктуры"});
  const term = search.trim().toLowerCase();
  const candidates = report.devices.filter(d =>
    (!graphRole || d.roles.some(r => r.role === graphRole)) &&
    (!term || [d.label, ...d.addresses, ...d.macs].some(value => value.toLowerCase().includes(term))));
  const logical = candidates.slice(0, level);
  const selectedNode = candidates.find(d => d.id === selected);
  if (selectedNode && !logical.includes(selectedNode)) logical.push(selectedNode);
  const lanes = [[], [], []];
  for (const node of logical) {
    const role = node.roles[0].role;
    lanes[role === "self" || role === "gateway" ? 0 : role === "switch" || role === "ap" ? 1 : 2].push(node);
  }
  if (!search && !graphRole) lanes[1].push(...report.subnets.slice(0, 12));
  const displayed = lanes.flat(), positions = new Map();
  const logicalWidth = mobile ? 320 : 790, markWidth = mobile ? 144 : 212;
  let shortest = 210;
  if (mobile) {
    for (const [index, node] of displayed.entries()) {
      positions.set(node.id, {x: 80 + index % 2 * 160, y: 38 + Math.floor(index / 2) * 55});
    }
    shortest = Math.max(shortest, 23 + Math.ceil(displayed.length / 2) * 55);
    map.setAttribute("width", logicalWidth);
    map.setAttribute("height", shortest);
  } else {
    for (const [index, lane] of lanes.entries()) {
      for (const [row, d] of lane.entries()) positions.set(d.id, {x: 135 + index * 260, y: 62 + row * 59});
      shortest = Math.max(shortest, 73 + lane.length * 59);
    }
  }
  const full = {x: 0, y: 0, w: logicalWidth, h: shortest};
  if (!camera || camera.total !== shortest || camera.width !== logicalWidth)
    camera = {...full, total: shortest, width: logicalWidth};
  const legend = el("div", "", "legend intel-legend");
  for (const [kind, label] of Object.entries(LINK)) legend.append(el("span", label, kind));
  const actions = el("div", "", "actions");
  const zoomText = el("small");
  function paint() {
    map.setAttribute("viewBox", [camera.x, camera.y, camera.w, camera.h].join(" "));
    zoomText.textContent = `${Math.round(full.w / camera.w * 100)}%`;
    map.classList.toggle("zoomed", camera.w < full.w);
  }
  function zoom(multiplier) {
    const w = Math.max(150, Math.min(full.w, camera.w / multiplier));
    const h = full.h * w / full.w;
    const focus = positions.get(selected) || {x: camera.x + camera.w / 2, y: camera.y + camera.h / 2};
    camera = w === full.w ? {...full, total: shortest, width: logicalWidth}
      : {x: focus.x - w / 2, y: focus.y - h / 2, w, h, total: shortest, width: logicalWidth};
    paint();
  }
  actions.append(button("+", () => zoom(1.33)), button("−", () => zoom(1 / 1.33)),
    button("Вся сеть", () => { camera = {...full, total: shortest, width: logicalWidth}; paint(); }), zoomText);
  for (const edge of report.links) {
    const left = positions.get(edge.from), right = positions.get(edge.to);
    if (!left || !right) continue;
    const line = svg("line", {x1: left.x, y1: left.y, x2: right.x, y2: right.y, class: "intel-edge " + edge.kind});
    const title = svg("title"); title.textContent = LINK[edge.kind] + " " + edge.ports.join(" / "); line.append(title);
    map.append(line);
  }
  const inspect = el("div", "", "selected-node");
  const marks = new Map();
  for (const item of displayed) {
    const {x, y} = positions.get(item.id);
    const role = item.roles?.[0]?.role || "segment";
    const mark = svg("g", {class: "map-mark map-mark-" + role, role: "button", tabindex: 0, "aria-label": item.label});
    const left = x - markWidth / 2;
    const label = svg("text", {x: left + 35, y: y + 5});
    const characters = mobile ? 14 : 19;
    label.textContent = item.label.length <= characters ? item.label : item.label.slice(0, characters - 8) + "…" + item.label.slice(-6);
    const title = svg("title"); title.textContent = item.label + " · " + (ROLE[role] || "Подсеть");
    const glyph = svg("svg", {x: left + 10, y: y - 10, width: 20, height: 20, viewBox: "0 0 24 24", class: "map-glyph"});
    glyph.append(svg("path", {d: ICON[role]}));
    mark.append(title, svg("rect", {x: left, y: y - 21, width: markWidth, height: 42, rx: 9}), glyph, label);
    marks.set(item.id, mark);
    function choose() { selected = item.id; selection(); }
    mark.addEventListener("click", choose);
    mark.addEventListener("keydown", event => {
      if (["Enter", " "].includes(event.key)) { event.preventDefault(); choose(); }
    });
    map.append(mark);
  }
  function selection() {
    const node = displayed.find(item => item.id === selected);
    for (const [id, mark] of marks) mark.setAttribute("aria-pressed", String(node?.id === id));
    inspect.replaceChildren();
    if (node?.roles) inspect.append(selectedCard(node));
    else if (node) {
      const box = panel(node.label);
      box.append(el("p", "Вычисленная подсеть интерфейса. Это не физический сегмент."), proofButton(node.evidence));
      inspect.append(box);
    }
  }
  let drag = null;
  map.addEventListener("pointerdown", event => {
    if (event.target.closest(".map-mark") || (event.pointerType === "touch" && camera.w >= full.w)) return;
    drag = {x: event.clientX, y: event.clientY};
    map.setPointerCapture(event.pointerId);
  });
  map.addEventListener("pointermove", event => {
    if (!drag) return;
    const scale = map.getScreenCTM()?.a;
    if (!scale) return;
    camera.x -= (event.clientX - drag.x) / scale;
    camera.y -= (event.clientY - drag.y) / scale;
    drag = {x: event.clientX, y: event.clientY};
    paint();
  });
  map.addEventListener("lostpointercapture", () => { drag = null; });
  paint(); selection();
  target.replaceChildren(legend, actions, map, el("small", `Показано ${logical.length} из ${candidates.length} узлов по фильтру.`), inspect);
  if (candidates.length > logical.length) target.append(button("Показать ещё", () => { level += 30; mapView(target); }));
  if (candidates.length) target.append(roleList(candidates, device => {
    selected = device.id;
    if (!marks.has(selected)) { mapView(target); return; }
    selection();
    inspect.scrollIntoView({block: "nearest"});
  }));
}
function policyPanels() {
  const wrap = el("div", "", "policy-observations");
  for (const [kind, group] of Object.entries(report.policies)) {
    const box = panel(group.title);
    box.append(el("small", `${group.count} записей · ${textTime(report.time)}`), el("p", group.guidance));
    box.append(proofGroup(group.refs, report.evidence));
    box.append(button("Исходные записи категории", () => {
      rawView = {category: kind, rows: [], offset: 0, total: 0, limit: 50};
      go("data");
      document.querySelector("#archive-raw")?.scrollIntoView();
    }, "quiet"));
    if (kind === "veyon") {
      const guide = disclosure("Архитектура и проверка конфигурации");
      guide.append(el("p", "Master → аутентификация → Veyon Server → правила доступа → разрешённая функция"));
      for (const item of report.veyon_reference || []) {
        const link = el("a", item.title);
        link.href = item.url; link.target = "_blank"; link.rel = "noopener noreferrer";
        const section = el("section");
        section.append(link, el("p", item.text));
        guide.append(section);
      }
      box.append(guide);
    }
    wrap.append(box);
  }
  return wrap;
}

function renderMap() {
  out.append(headline("Карта сети", "Цвет и тип линии показывают, откуда взялась связь. Узел открывает доказательства."));
  if (report?.archive) out.append(el("small", `Из архива · ${report.archive.title} · ${textTime(report.time)}`));
  if (!report) { out.append(button("Перейти к анализу", () => go("report"), "primary")); return; }
  const filters = el("div", "", "actions");
  const input = el("input");
  input.setAttribute("aria-label", "Поиск по IP, MAC или имени");
  input.placeholder = "Поиск по IP, MAC или имени";
  input.value = search;
  const select = el("select");
  select.setAttribute("aria-label", "Фильтр по роли");
  select.add(new Option("Все роли", ""));
  for (const [key, label] of Object.entries(ROLE)) select.add(new Option(label, key));
  select.value = graphRole;
  const canvas = panel("", "map-wrapper");
  function update() { level = 30; camera = null; mapView(canvas); }
  input.addEventListener("input", () => { search = input.value; update(); });
  select.addEventListener("change", () => { graphRole = select.value; update(); });
  filters.append(input, select);
  out.append(filters, canvas);
  mapView(canvas);
  if (report.policies) {
    const local = panel("Политики в точке сбора");
    for (const kind of ["firewall", "network_policy", "dns", "proxy", "veyon"]) {
      const group = report.policies[kind];
      local.append(proofGroup(group.refs, report.evidence, group.title));
    }
    if (report.veyon_binding) {
      const binding = report.veyon_binding;
      local.append(el("p", `Настройка Veyon · TCP ${binding.port} · ${binding.binding_observed
        ? "видна привязка на этом порту" : "привязка в снимке отсутствует"}`),
      proofGroup(binding.refs, report.evidence, "Основания сопоставления"));
    }
    out.append(local);
  }
}

function modelPicker() {
  const select = el("select");
  select.setAttribute("aria-label", "Модель Ollama");
  select.add(new Option("Без нейросети", ""));
  for (const model of modelList) select.add(new Option(model.name, model.name));
  select.value = modelList.some(item => item.name === modelId) ? modelId : "";
  select.addEventListener("change", () => { modelId = select.value; localStorage.setItem("ghost-intel-model", modelId); });
  return select;
}
async function updateModels() {
  modelsChecked = true;
  try {
    const stack = await request("models");
    modelList = stack.models;
    if (stack.report) {
      liveReport = stack.report;
      if (!currentStudy) report = liveReport;
    }
    if (modelId === null || (modelId && !modelList.some(model => model.name === modelId)))
      modelId = modelList[0]?.name || null;
    modelMessage = stack.enabled
      ? (modelList.length ? "Доступны локальные модели GGUF." : "Совместимых локальных моделей не найдено.")
      : "Подключение отключено. Запустите GHOST без --no-ollama.";
  } catch (error) { modelMessage = error.message; }
  render();
}
async function refreshSaved() {
  try { saved = (await request("snapshots")).snapshots; }
  catch (error) { importMessage = error.message; }
  if (section === "data" || section === "chat") render();
}
function snapshotPicker() {
  const select = el("select");
  select.setAttribute("aria-label", "Сохранённый снимок");
  select.add(new Option("Без сравнения", ""));
  for (const entry of saved) select.add(new Option(entry.label + " · " + textTime(entry.time), entry.id));
  return select;
}
let importFile = null, importPreview = null;
async function previewImport(options) {
  importPreview = null;
  try {
    importPreview = await request("import/preview", {...importFile, options});
    importMessage = "";
  } catch (error) { importMessage = error.message; }
  render();
}
function importWizard() {
  const box = panel("Административные отчёты");
  const file = el("input");
  file.type = "file"; file.accept = ".csv,.json,.txt,.tsv,.leases";
  file.setAttribute("aria-label", "Отчёт CSV или JSON");
  const picker = el("label", "", "upload-picker");
  const filename = el("span", importFile?.name || "Выбрать файл");
  picker.append(file, filename);
  file.addEventListener("change", () => { filename.textContent = file.files[0]?.name || "Выбрать файл"; });
  const upload = el("div", "", "actions");
  upload.append(picker, button("Предпросмотр", async () => {
    try {
      const chosen = file.files[0];
      if (!chosen || chosen.size > 512 * 1024) throw Error("Выберите UTF-8 файл до 512 КиБ.");
      importFile = {name: chosen.name, content: await chosen.text()};
      await previewImport({});
    } catch (error) { importMessage = error.message; render(); }
  }, "primary"));
  box.append(el("p", "Добавьте клиентские списки, DHCP, LLDP, таблицы коммутаторов или инвентарь. GHOST предложит соответствие столбцов."), 
    el("small", `Принято записей: ${imported}. Поддерживаются CSV, TSV, JSON и dnsmasq .leases.`), upload);
  if (!importPreview) return box;
  const data = importPreview;
  const workspace = el("div", "", "import-preview");
  workspace.append(el("h3", "Предпросмотр отчёта"), el("p", `Готовы: ${data.ready} · дубликаты: ${data.duplicates} · требуют исправления: ${data.invalid}`));
  if (data.conflicts) workspace.append(el("p", `Противоречащих IP/MAC: ${data.conflicts}. Записи сохраняются для сверки.`, "notice"));
  const options = {...data.defaults, mapping: {...data.mapping}};
  const confirm = button("Импортировать", async () => {
    try {
      const result = await request("import/commit", {token: data.token});
      imported = result.total;
      if (result.report) report = result.report;
      if (result.report) liveReport = result.report;
      importPreview = null; importFile = null;
      importMessage = `Добавлено записей: ${result.added}. Дубликаты пропущены.`;
    } catch (error) { importMessage = error.message; }
    render();
  }, "primary");
  confirm.disabled = data.ready === 0;
  let switchField;
  function edit(key, value) {
    options[key] = value; confirm.disabled = true;
    if (key === "kind" && switchField) switchField.hidden = value !== "switch";
  }
  const fields = el("div", "", "import-fields");
  fields.append(labelled("Тип отчёта", optionPicker("Тип отчёта", Object.entries(data.types), options.kind,
    value => edit("kind", value))));
  for (const [key, title, placeholder] of [
    ["scope", "Сегмент", "Например, if:enp3s0"],
    ["source", "Название источника", "Например, домашний маршрутизатор"],
    ["switch_asset", "ID коммутатора для FDB", "Если таблица не содержит ID коммутатора"]
  ]) {
    const input = el("input");
    input.value = key === "scope" && /^report:[a-f0-9]{12}$/.test(options[key]) ? "" : options[key];
    input.placeholder = key === "scope" && !input.value ? "Отдельный сегмент" : placeholder;
    input.addEventListener("input", () => edit(key, input.value));
    const field = labelled(title, input);
    if (key === "switch_asset") {
      switchField = field; field.hidden = options.kind !== "switch";
    }
    fields.append(field);
  }
  const observed = el("input");
  observed.type = "datetime-local";
  const timestamp = new Date(options.observed_at);
  if (Number.isFinite(timestamp.getTime())) {
    observed.value = new Date(timestamp.getTime() - timestamp.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
  }
  observed.addEventListener("input", () => edit("observed_at", observed.value ? new Date(observed.value).toISOString() : ""));
  fields.append(labelled("Время для строк без даты", observed));
  workspace.append(fields, el("small", "Сегменты изолированы по умолчанию. Укажите if:имя интерфейса, если отчёт относится к тому же сегменту, что и Linux."));
  const mapping = disclosure("Сопоставление столбцов");
  const selectors = el("div", "", "import-fields");
  for (const [key, caption] of Object.entries(data.labels)) {
    const select = optionPicker(caption + " · колонка", [["", "Пропустить"], ...data.columns.map(col => [col, col])],
      options.mapping[key] || "", value => {
        if (value) options.mapping[key] = value; else delete options.mapping[key];
        confirm.disabled = true;
      });
    selectors.append(labelled(caption, select));
  }
  mapping.append(selectors); workspace.append(mapping);
  if (data.sample.length) {
    const wrapper = el("div", "", "import-scroll");
    const table = el("table");
    const headers = ["name", "ip", "mac", "state", "scope"];
    const row = el("tr");
    for (const key of headers) row.append(el("th", data.labels[key]));
    table.append(row);
    for (const sample of data.sample) {
      const entry = el("tr");
      for (const key of headers) entry.append(el("td", sample[key] || "—"));
      table.append(entry);
    }
    wrapper.append(table); workspace.append(wrapper);
  }
  if (data.errors.length) {
    const details = disclosure("Почему строки пропущены");
    for (const error of data.errors) details.append(el("p", error));
    workspace.append(details);
  }
  const actions = el("div", "", "actions");
  actions.append(button("Обновить предпросмотр", () => previewImport(options)), confirm);
  workspace.append(actions);
  box.append(workspace);
  return box;
}
function studyPath(action, query = {}) {
  const params = new URLSearchParams({frame: String(currentFrame), ...query});
  return "studies/" + currentStudy + "/" + action + "?" + params;
}

async function changeStudy(id, frame) {
  if (waiting || selectingStudy || busy) return;
  const study = studies.find(item => item.id === id);
  if (!study && offlineOnly) return;
  studyError = "";
  const number = study ? (frame === undefined ? study.frames.length - 1 : frame) : 0;
  if ((study?.id || "") === currentStudy && number === currentFrame && report) { render(); return; }
  selectingStudy = true;
  render();
  try {
    let next = liveReport;
    if (study) {
      next = await request(`studies/${id}/report?frame=${number}`);
      if (next.archive?.id !== id) throw Error("Получен отчёт другого исследования.");
    }
    currentStudy = study?.id || "";
    currentFrame = number;
    report = next;
    thread = []; live = null; priorId = ""; contextDevice = "";
    selected = ""; graphRole = ""; search = ""; camera = null;
    rawView = null; comparison = null; archivePrior = "";
    stateMessage = "";
  } catch (error) { studyError = error.message; }
  finally { selectingStudy = false; render(); }
}

function researchPicker() {
  const bar = el("div", "", "study-controls");
  const values = offlineOnly ? [["", "Выберите архив"]] : [["", "Текущая сеть Linux"]];
  for (const study of studies) values.push([study.id, study.title]);
  const chooser = optionPicker("Исследование", values, currentStudy, id => changeStudy(id));
  chooser.disabled = waiting || selectingStudy || busy || uploadingStudy;
  bar.append(labelled("Исследование", chooser));
  const active = studies.find(study => study.id === currentStudy);
  if (active) {
    const snapshots = active.frames.map(frame => [String(frame.number), `${frame.number + 1} · ${textTime(frame.time)}`]);
    const selector = optionPicker("Снимок исследования", snapshots, String(currentFrame),
      value => changeStudy(active.id, Number(value)));
    selector.disabled = chooser.disabled;
    bar.append(labelled("Снимок", selector));
    const privacy = active.identity.privacy === "masked" ? "Адреса заменены псевдонимами" : "Адреса из сохранённой выборки";
    bar.append(el("small", `Из архива · ${privacy}`));
  }
  if (selectingStudy) bar.append(el("small", "Открываю исследование…"));
  if (studyError) bar.append(el("p", studyError, "notice"));
  return bar;
}

function studyManager() {
  const box = panel("Исследования .ghost");
  box.append(researchPicker());
  const file = el("input");
  file.type = "file"; file.accept = ".ghost";
  const label = el("label", "", "upload-picker");
  const name = el("span", pendingArchiveFile?.name || "Выбрать архив");
  file.setAttribute("aria-label", "Архив .ghost");
  file.addEventListener("change", () => {
    pendingArchiveFile = file.files[0] || null;
    name.textContent = pendingArchiveFile?.name || "Выбрать архив";
  });
  label.append(file, name);
  const actions = el("div", "", "actions");
  const upload = button("Импортировать архив", async () => {
    const chosen = pendingArchiveFile;
    if (!chosen) { studyError = "Выберите файл .ghost."; render(); return; }
    uploadingStudy = true;
    render();
    try {
      const response = await fetch("/api/studies/import", {method: "POST",
        headers: {"X-Ghost-Intel": "1", "X-Ghost-Name": encodeURIComponent(chosen.name),
          "Content-Type": "application/vnd.ghost.capture"}, body: chosen});
      const result = await response.json();
      if (!response.ok) throw Error(result.error || "Архив не прочитан.");
      studies = (await request("studies")).studies;
      pendingArchiveFile = null;
      uploadingStudy = false;
      await changeStudy(result.id);
    } catch (error) { studyError = error.message; uploadingStudy = false; render(); }
  }, "primary");
  upload.disabled = waiting || busy || selectingStudy || uploadingStudy || !stateReady;
  actions.append(label, upload);
  box.append(actions);
  if (studies.length > 1) {
    const merge = disclosure("Объединить совместимые архивы");
    const chosen = new Set();
    for (const item of studies) {
      const checkbox = el("input"); checkbox.type = "checkbox";
      checkbox.addEventListener("change", () => {
        if (checkbox.checked) chosen.add(item.id); else chosen.delete(item.id);
      });
      const row = el("label", "", "study-option");
      row.append(checkbox, el("span", `${item.title} · ${item.frames.length} снимков`));
      merge.append(row);
    }
    const title = el("input");
    title.placeholder = "Название объединённого исследования";
    title.maxLength = 90;
    merge.append(title, button("Объединить архивы", async () => {
      try {
        const merged = await request("studies/merge", {ids: [...chosen], title: title.value});
        studies = (await request("studies")).studies;
        await changeStudy(merged.id);
      } catch (error) { studyError = error.message; render(); }
    }));
    box.append(merge);
  }
  return box;
}

function archiveInterfaces(deep) {
  const box = panel("Интерфейсы из архива");
  const grouped = new Map();
  for (const ref of deep.interface_rows || []) {
    const item = report.evidence[ref];
    if (!grouped.has(item.scope)) grouped.set(item.scope, []);
    grouped.get(item.scope).push(item);
  }
  for (const [scope, observations] of grouped) {
    const group = disclosure(scope);
    for (const observation of observations) {
      const accepted = ["topic", "state", "carrier", "mtu", "speed_mbps", "master", "parent", "vlan",
        "rx_bytes", "tx_bytes", "rx_packets", "tx_packets", "rx_errors", "tx_errors", "rx_dropped", "tx_dropped"];
      const values = accepted.filter(key => observation[key] !== undefined).map(key => key + "=" + observation[key]);
      group.append(el("small", observation.source), el("p", values.join(" · "), "technical"));
    }
    box.append(group);
  }
  if (!grouped.size) box.append(el("p", "Типы, MTU и счётчики интерфейсов отсутствуют в этом снимке."));
  return box;
}

function archiveData() {
  const box = panel("Сохранённые наблюдения");
  const study = studies.find(item => item.id === currentStudy);
  if (!study) return box;
  const links = el("div", "", "actions");
  for (const [format, caption] of [["html", "Отчёт HTML"], ["md", "Отчёт Markdown"]]) {
    const link = el("a", caption);
    link.href = "/api/" + studyPath(format);
    link.download = "ghost-report." + format;
    links.append(link);
  }
  box.append(el("p", `Снимок ${currentFrame + 1} из ${study.frames.length} · ${textTime(report.time)}`), links);
  if (study.frames.length > 1) {
    const previous = optionPicker("Предыдущий снимок для сравнения",
      [["", "Выберите снимок"], ...study.frames.filter(item => item.number !== currentFrame)
        .map(item => [String(item.number), `${item.number + 1} · ${textTime(item.time)}`])], archivePrior,
      value => { archivePrior = value; });
    previous.disabled = selectingStudy || uploadingStudy;
    const row = el("div", "", "actions");
    const compareButton = button("Сравнить снимки", async () => {
      const prior = previous.value;
      if (prior === "") return;
      archivePrior = prior;
      const active = currentStudy, frame = currentFrame;
      try {
        const result = await request(studyPath("compare", {prior}));
        if (active === currentStudy && frame === currentFrame) { comparison = result; render(); }
      } catch (error) { studyError = error.message; render(); }
    });
    compareButton.disabled = previous.disabled;
    row.append(previous, compareButton);
    box.append(row);
  }
  if (comparison) {
    box.append(el("p", comparison.coverage_changed ? "Охват источников изменился." : "Набор источников совпадает."));
    for (const [key, caption] of [["only_current", "Только в текущей выборке"], ["only_previous", "Только в сохранённой"],
      ["changed", "Изменились адреса или назначения"]]) {
      const items = disclosure(`${caption} · ${comparison[key].length}`);
      for (const id of comparison[key]) items.append(el("p", comparison.names[id] || id, "technical"));
      box.append(items);
    }
  }
  const sources = disclosure("Состояния источников в архиве");
  const missing = Object.entries(report.archive.uncollected_categories || {});
  if (missing.length) {
    const unavailable = disclosure(`Категории без данных · ${missing.length}`);
    for (const [category, states] of missing) unavailable.append(el("p", `${category} · ${states.join(", ")}`));
    box.append(unavailable);
  }
  for (const source of report.archive.source_status) {
    const title = {available: "Доступен", empty: "Пуст", unavailable: "Недоступен", error: "Ошибка", not_provided: "Не предоставлен"}[source.status];
    sources.append(el("p", `${source.source} · ${source.category} · ${title} · ${source.count} записей`),
      el("small", `${textTime(source.time)}${source.reason ? " · " + source.reason : ""}`));
  }
  const limits = disclosure("Ограничения сбора");
  for (const detail of report.archive.limits) limits.append(el("p", detail));
  box.append(sources, limits, rawPanel());
  return box;
}

function rawPanel() {
  const box = panel("Исходные записи");
  box.id = "archive-raw";
  const input = el("input");
  input.setAttribute("aria-label", "Поиск исходного наблюдения");
  input.placeholder = "Найти адрес, интерфейс или источник";
  input.value = rawView?.term || "";
  const fixed = [["", "Все наблюдения снимка"], ["administrative", "Административные отчёты"],
    ["changes", "История изменений"], ["sources", "Состояния источников"]];
  const available = [...new Set([...(rawView?.categories || []), ...Object.keys(report.policies || {})])];
  const kinds = available.map(kind => [kind, report.policies?.[kind]?.title || kind]);
  const select = optionPicker("Категория исходных записей", fixed.concat(kinds), rawView?.category || "", () => {});
  async function load(offset = 0) {
    const active = currentStudy, frame = currentFrame;
    try {
      const result = await request(studyPath("raw", {offset, category: select.value, q: input.value}));
      if (active === currentStudy && frame === currentFrame) {
        rawView = {...result, term: input.value, category: select.value};
        render();
      }
    } catch (error) { studyError = error.message; render(); }
  }
  const filters = el("div", "", "actions");
  filters.append(input, select, button("Показать записи", () => load()));
  box.append(filters);
  if (rawView) {
    const text = rawView.rows.length
      ? `${rawView.offset + 1}–${rawView.offset + rawView.rows.length} из ${rawView.total}`
      : "Записей по выбранному фильтру нет.";
    box.append(el("small", text));
    for (const row of rawView.rows) {
      const evidence = disclosure(row.entity || row.kind || row.category || row.type || row.stage ||
        `${row.before} → ${row.after}`);
      evidence.append(el("pre", JSON.stringify(row, null, 2), "technical archive-json"));
      box.append(evidence);
    }
    const pages = el("div", "", "actions");
    if (rawView.offset) pages.append(button("Назад", () => load(Math.max(0, rawView.offset - rawView.limit))));
    if (rawView.offset + rawView.limit < rawView.total) pages.append(button("Далее", () => load(rawView.offset + rawView.limit)));
    box.append(pages);
  }
  return box;
}

function renderData() {
  out.append(headline("Данные и настройки", "Добавьте разрешённые отчёты, сохраните выборку и настройте локальную модель."));
  out.append(studyManager());
  if (currentStudy && report?.archive) {
    out.append(archiveData());
    return;
  }
  if (offlineOnly) return;
  const forms = el("div", "", "intel-grid");
  const files = importWizard();
  const settings = panel("Локальная модель");
  settings.append(el("p", "GHOST подключается к установленному Ollama на 127.0.0.1:11434. Режим передачи сетевых данных выбирается в чате.", "muted"),
    modelPicker(), button("Найти модели", updateModels), el("p", modelMessage, "muted"));
  forms.append(files, settings);
  out.append(forms);
  if (importMessage) out.append(el("p", importMessage, "notice"));
  const history = panel("Сохранённые снимки");
  const name = el("input");
  name.maxLength = 60; name.placeholder = "Название снимка"; name.setAttribute("aria-label", "Название снимка");
  const choices = snapshotPicker();
  choices.value = comparisonId;
  choices.addEventListener("change", () => { comparisonId = choices.value; });
  const save = button("Сохранить текущий", async () => {
    try { await request("save", {label: name.value}); importMessage = "Снимок сохранён локально."; await refreshSaved(); }
    catch (error) { importMessage = error.message; render(); }
  }, "primary");
  save.disabled = !report;
  const now = el("div", "", "actions"); now.append(name, save);
  const compareAction = button("Сравнить с текущим", async () => {
    if (!choices.value) return;
    try { comparison = await request("compare", {id: choices.value}); render(); }
    catch (error) { importMessage = error.message; render(); }
  });
  const row = el("div", "", "actions"); row.append(choices, compareAction);
  history.append(el("p", "Снимки сохраняются только после команды пользователя."), now, row);
  if (comparison) {
    history.append(el("small", comparison.coverage_changed ? "Охват источников изменился." : "Набор источников совпадает."));
    for (const [key, label] of [["only_current", "Только в текущей выборке"], ["only_previous", "Только в сохранённой"],
      ["changed", "Изменились адреса или назначения"]]) {
      const list = disclosure(`${label} · ${comparison[key].length}`);
      for (const id of comparison[key].slice(0, 80)) list.append(el("p", comparison.names[id] || id, "technical"));
      history.append(list);
    }
  }
  out.append(history);
}
let questionDraft = "";
let live = null;
const QUESTIONS = [
  "Объясни устройство этой сети.",
  "Какие устройства обнаружены?",
  "Что можно сказать об этом устройстве?",
  "Что необычного в текущей конфигурации?",
  "Как работают найденные сетевые службы?",
  "Почему часть инфраструктуры недоступна для анализа?"
];
const BLOCK_LABEL = {fact: "Данные снимка", analysis: "Интерпретация", hypothesis: "Гипотеза",
  explanation: "Техническое пояснение", gap: "Чего не хватает"};

function inlineMarkdown(parent, text) {
  const pattern = /(`[^`\n]+`|\*\*[^*\n]+\*\*|\*[^*\n]+\*)/g;
  let from = 0;
  for (const match of text.matchAll(pattern)) {
    parent.append(document.createTextNode(text.slice(from, match.index)));
    const token = match[0];
    if (token.startsWith("`")) parent.append(el("code", token.slice(1, -1)));
    else if (token.startsWith("**")) parent.append(el("strong", token.slice(2, -2)));
    else parent.append(el("em", token.slice(1, -1)));
    from = match.index + token.length;
  }
  parent.append(document.createTextNode(text.slice(from)));
}

function markdown(text) {
  const content = el("div", "", "answer-markdown");
  let list = null, code = null;
  for (const line of text.split(/\r?\n/)) {
    if (line.startsWith("```")) {
      if (code) code = null;
      else {
        const pre = el("pre");
        code = el("code"); pre.append(code); content.append(pre);
      }
      list = null;
      continue;
    }
    if (code) { code.append(document.createTextNode(line + "\n")); continue; }
    const bullet = line.match(/^\s*(?:([-*+])|(\d+)\.)\s+(.+)$/);
    if (bullet) {
      const tag = bullet[2] ? "ol" : "ul";
      if (list?.localName !== tag) { list = el(tag); content.append(list); }
      const item = el("li"); inlineMarkdown(item, bullet[3]); list.append(item);
      continue;
    }
    list = null;
    if (!line.trim()) continue;
    const heading = line.match(/^#{1,6}\s+(.+)$/), quote = line.match(/^>\s*(.+)$/);
    const block = el(heading ? "h3" : quote ? "blockquote" : "p");
    inlineMarkdown(block, heading?.[1] || quote?.[1] || line);
    content.append(block);
  }
  return content;
}

function renderAnswers(log) {
  const previous = log.scrollHeight;
  const top = scroll.scrollTop;
  const nearEnd = scroll.scrollHeight - scroll.clientHeight - top < 210;
  log.replaceChildren();
  if (!thread.length && !live) {
    const suggestions = el("div", "", "question-suggestions");
    for (const question of QUESTIONS) suggestions.append(button(question, () => {
      const box = document.querySelector("#question");
      questionDraft = question;
      box.value = question;
      box.focus();
    }));
    log.append(suggestions);
  }
  for (const item of [...thread, ...(live ? [live] : [])]) {
    if (item.type === "user") {
      const card = panel("", "user-question"); card.append(el("p", item.question)); log.append(card);
      continue;
    }
    const pending = item === live;
    const card = panel(item.model ? "Ответ локальной модели" : pending ? "Аналитик" : "Сводка GHOST", "analyst-reply");
    const evidence = new Set();
    for (const entry of item.answer?.items || []) {
      const piece = el("section", "", "answer-block answer-" + entry.kind);
      piece.append(el("small", BLOCK_LABEL[entry.kind] || "Ответ", "answer-label"));
      if (entry.text) piece.append(markdown(entry.text));
      for (const fact of entry.facts || []) {
        const row = el("div", "", "answer-fact");
        row.append(el("p", fact.text));
        for (const ref of fact.evidence) evidence.add(ref);
        piece.append(row);
      }
      for (const ref of entry.evidence) evidence.add(ref);
      card.append(piece);
    }
    if (evidence.size) card.append(proofGroup(evidence, item.evidence, "Доказательства ответа"));
    if (pending) card.append(el("p", item.answer?.items?.length ? "Модель продолжает ответ…" : "Жду первый проверенный блок…", "muted chat-progress"));
    if (item.state === "cancelled") card.append(el("p", "Генерация остановлена.", "notice"));
    if (item.error) card.append(el("p", item.error, "notice"));
    for (const message of item.answer?.warnings || []) card.append(el("p", message, "notice"));
    log.append(card);
  }
  if (log.isConnected && log.scrollHeight !== previous) scroll.scrollTop = nearEnd ? scroll.scrollHeight : top;
}

async function ask(retry = false) {
  if (waiting) return;
  const last = retry ? thread.findLast(item => item.type === "user") : null;
  const question = last?.question || questionDraft.trim();
  if (!question) return;
  if (last) thread = thread.slice(0, thread.lastIndexOf(last) + 1);
  else {
    questionDraft = "";
    thread.push({type: "user", question});
    if (thread.length > 32) thread = thread.slice(-31);
  }
  const history = thread.filter(item => item.type === "agent" && item.id && item.answer?.status === "answer")
    .slice(-5).map(item => item.id);
  waiting = true;
  live = {type: "agent", model: modelId};
  const context = {device: contextDevice, report};
  render();
  scroll.scrollTop = scroll.scrollHeight;
  try {
    const data = await request("ask", {question, model: modelId || "", prior: currentStudy ? "" : priorId, history,
      research: currentStudy || null, frame: currentFrame,
      prior_frame: currentStudy && archivePrior !== "" ? Number(archivePrior) : null,
      settings: {context: contextTokens, length: responseTokens, privacy, device: contextDevice,
        window: currentStudy && !contextDevice ? studyWindow : "frame"}});
    taskId = data.id;
    if (section === "chat") render();
    pollAnswer(taskId, 0, context);
  } catch (error) {
    waiting = false; live = null;
    thread.push({type: "agent", error: error.message});
    if (section === "chat") render();
  }
}

async function pollAnswer(id, displayed, context) {
  try {
    const data = await request("answer/" + id);
    if (id !== taskId) return;
    if (data.state === "running" || data.state === "cancelling") {
      const count = data.answer?.items?.length || 0;
      if (count !== displayed) {
        live = {type: "agent", ...data};
        const log = document.querySelector(".analyst-thread");
        if (log) renderAnswers(log);
      }
      setTimeout(() => pollAnswer(id, count, context), 325);
      return;
    }
    thread.push({type: "agent", ...data});
    if (context.device && data.model && data.state === "done") {
      const links = context.report?.links.filter(link => link.from === context.device || link.to === context.device) || [];
      const device = context.report?.devices.find(node => node.id === context.device);
      const grounds = new Set([...(device?.evidence || []), ...links.flatMap(link => link.evidence)]);
      const explanation = data.answer?.items?.find(item => ["analysis", "hypothesis"].includes(item.kind)
        && item.evidence.some(ref => grounds.has(ref)));
      if (explanation) deviceAnswers.set(context.device, {...explanation, report: context.report, table: data.evidence,
        text: explanation.text.length <= 420 ? explanation.text : explanation.text.slice(0, 417) + "…"});
    }
  } catch (error) {
    thread.push({type: "agent", error: error.message});
  }
  waiting = false; taskId = ""; live = null;
  if (section === "chat") {
    const nearEnd = scroll.scrollHeight - scroll.clientHeight - scroll.scrollTop < 210;
    render();
    if (nearEnd) scroll.scrollTop = scroll.scrollHeight;
  }
}

function optionPicker(name, values, active, save) {
  const select = el("select");
  select.setAttribute("aria-label", name);
  for (const [value, caption] of values) select.add(new Option(caption, value));
  select.value = active;
  select.addEventListener("change", () => save(select.value));
  return select;
}

function labelled(name, control) {
  const label = el("label", "", "chat-control");
  label.append(el("span", name), control);
  return label;
}

function renderChat() {
  out.append(headline("Аналитик GHOST", "Разберите свою сеть или задайте общий вопрос о сетевых технологиях."));
  const controls = panel("", "chat-context");
  const primary = el("div", "", "chat-settings");
  const allDevices = report?.devices || [];
  const visibleDevices = allDevices.slice(0, 120);
  const selectedDevice = allDevices.find(device => device.id === contextDevice);
  if (selectedDevice && !visibleDevices.includes(selectedDevice)) visibleDevices.push(selectedDevice);
  const devices = [["", "Вся выборка"], ...visibleDevices.map(device =>
    [device.id, [device.label, ...device.addresses.slice(0, 1).filter(ip => ip !== device.label)].join(" · ")])];
  if (!devices.some(([id]) => id === contextDevice)) contextDevice = "";
  primary.append(labelled("Модель", modelPicker()),
    labelled("Устройство", optionPicker("Устройство", devices, contextDevice, value => { contextDevice = value; })),
    button("Найти модели", updateModels));
  if (allDevices.length > 120) primary.append(button("Найти устройство на карте", () => go("map")));
  if (currentStudy) {
    primary.append(labelled("Охват ответа", optionPicker("Охват ответа", [["study", "Всё исследование"],
      ["frame", "Текущий снимок"]], studyWindow, value => { studyWindow = value; })));
    controls.append(el("small", `Источники из архива · ${report.archive.title} · ${textTime(report.time)}`));
  }
  controls.append(primary);
  if (!report) controls.append(button(offlineOnly ? "Открыть архив" : "Собрать снимок сети",
    () => go(offlineOnly ? "data" : "report"), "quiet"));
  if (modelMessage) controls.append(el("small", modelMessage, "muted"));
  const extra = disclosure("Контекст, приватность и длина");
  const options = el("div", "", "chat-settings");
  const selectedArchive = studies.find(item => item.id === currentStudy);
  const prior = selectedArchive ? optionPicker("Снимок для сравнения",
    [["", "Без сравнения"], ...selectedArchive.frames.filter(item => item.number !== currentFrame)
      .map(item => [String(item.number), `${item.number + 1} · ${textTime(item.time)}`])], archivePrior,
    value => { archivePrior = value; }) : snapshotPicker();
  if (!selectedArchive) {
    prior.value = priorId;
    prior.addEventListener("change", () => { priorId = prior.value; });
  }
  prior.disabled = !report;
  options.append(labelled("Снимок для сравнения", prior),
    labelled("Контекст", optionPicker("Размер контекста", [4096, 8192, 16384, 32768].map(n => [n, n + " токенов"]),
      contextTokens, value => {
        contextTokens = Number(value);
        if (responseTokens > contextTokens / 3) responseTokens = 1024;
        localStorage.setItem("ghost-intel-context", String(contextTokens));
        localStorage.setItem("ghost-intel-length", String(responseTokens));
        render();
        document.querySelector(".chat-context details").open = true;
        document.querySelector('[aria-label="Размер контекста"]').focus();
      })),
    labelled("Длина ответа", optionPicker("Длина ответа", [512, 1024, 2048, 4096].filter(n => n <= contextTokens / 3)
      .map(n => [n, "До " + n + " токенов"]), responseTokens, value => {
        responseTokens = Number(value);
        localStorage.setItem("ghost-intel-length", value);
      })),
    labelled("Данные для модели", optionPicker("Приватность", [["masked", "Обезличенные сведения"],
      ["own", "Моя сеть · локальные IP"]], privacy, value => { privacy = value; })));
  extra.append(options, el("small", "В обезличенном режиме модель видит псевдонимы. Для своей сети можно передать адреса, прочитанные локально. Импортированные имена и необработанные отчёты исключены."));
  controls.append(extra);
  const log = el("div", "", "analyst-thread");
  renderAnswers(log);
  const form = el("form", "", "surface analyst-compose");
  const question = el("textarea");
  question.id = "question"; question.required = true; question.maxLength = 600;
  question.placeholder = "Задайте вопрос или продолжите разговор…";
  question.setAttribute("aria-label", "Вопрос о сети");
  question.value = questionDraft;
  question.addEventListener("input", () => { questionDraft = question.value; });
  question.addEventListener("keydown", event => {
    if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) { event.preventDefault(); form.requestSubmit(); }
  });
  const actions = el("div", "", "compose-actions");
  const submit = el("button", waiting ? "Генерация…" : "Спросить", "primary");
  submit.disabled = waiting;
  actions.append(submit);
  if (waiting && taskId) actions.append(button("Отменить", async () => {
    try { await request("cancel", {id: taskId}); }
    catch (error) { form.append(el("p", error.message, "notice")); }
  }));
  if (!waiting && thread.length) {
    actions.append(button("Повторить ответ", () => ask(true)),
      button("Новый диалог", () => { thread = []; questionDraft = ""; render(); }));
  }
  form.append(question, actions);
  form.addEventListener("submit", event => { event.preventDefault(); ask(); });
  out.append(controls, log, form);
}
function render() {
  const top = scroll.scrollTop;
  out.replaceChildren();
  for (const tab of document.querySelectorAll("nav button")) {
    if (tab.dataset.tab === section) tab.setAttribute("aria-current", "page");
    else tab.removeAttribute("aria-current");
  }
  ({report: renderReport, map: renderMap, data: renderData, chat: renderChat})[section]();
  scroll.scrollTop = top;
}
for (const tab of document.querySelectorAll("nav button")) {
  const icons = {report: "self", map: "switch", chat: "server", data: "other"};
  tab.prepend(icon(icons[tab.dataset.tab]));
  tab.addEventListener("click", () => go(tab.dataset.tab));
}
document.querySelector(".brand").addEventListener("click", () => go("report"));
document.querySelector("#close-evidence").addEventListener("click", () => document.querySelector("#evidence-dialog").close());
render();
Promise.all([request("state"), request("studies")]).then(async ([state, library]) => {
  liveReport = state.report; report = liveReport; imported = state.imported;
  offlineOnly = state.offline; studies = library.studies;
  stateReady = true;
  if (offlineOnly && studies.length) await changeStudy(studies[0].id);
  else render();
}).catch(error => { stateMessage = error.message; render(); });
