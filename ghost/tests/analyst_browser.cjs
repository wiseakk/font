"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { spawn } = require("node:child_process");
const readline = require("node:readline");
const { chromium } = require(process.env.GHOST_PLAYWRIGHT || "playwright");

async function main() {
  const process = spawn("python3", [path.join(__dirname, "web_fixture.py")], {stdio: ["ignore", "pipe", "inherit"]});
  let browser;
  try {
    const lines = readline.createInterface({input: process.stdout})[Symbol.asyncIterator]();
    const base = (await lines.next()).value;
    assert.match(base, /^http:\/\/127\.0\.0\.1:\d+\/$/);
    const forbidden = [], errors = [];
    const screenshotDir = globalThis.process.env.GHOST_SCREENSHOTS;
    if (screenshotDir) fs.mkdirSync(screenshotDir, {recursive: true});
    browser = await chromium.launch({executablePath: globalThis.process.env.GHOST_BROWSER});
    for (const [width, height] of [[360, 740], [390, 844], [1920, 1080]]) {
      const context = await browser.newContext({viewport: {width, height}, isMobile: width < 500,
        hasTouch: width < 500, reducedMotion: "reduce", deviceScaleFactor: 1});
      const page = await context.newPage();
      page.setDefaultTimeout(15000);
      page.on("pageerror", error => errors.push(error.message));
      await page.route("**/*", route => {
        if (!route.request().url().startsWith(base)) {
          forbidden.push(route.request().url());
          return route.abort();
        }
        return route.continue();
      });
      async function shot(name) {
        const noOverflow = await page.evaluate(() => {
          const main = document.querySelector("#workspace");
          return document.documentElement.scrollWidth <= innerWidth && main.scrollWidth <= main.clientWidth + 2;
        });
        assert.ok(noOverflow, name);
        if (!screenshotDir) return;
        await page.evaluate(async () => { await document.fonts.ready; });
        await page.screenshot({path: path.join(screenshotDir, `${width}x${height}-${name}.png`), animations: "disabled"});
      }
      const nav = name => page.getByRole("navigation").getByRole("button", {name, exact: true}).click();
      await page.goto(base);
      if (width === 360) {
        await nav("Аналитик");
        await page.getByText("Доступны локальные модели GGUF.", {exact: true}).waitFor();
        await page.getByLabel("Вопрос о сети").fill("Что такое DNS?");
        await page.getByRole("button", {name: "Спросить", exact: true}).click();
        await page.locator(".answer-markdown strong").getByText("DNS", {exact: true}).waitFor();
        await page.getByRole("button", {name: "Новый диалог", exact: true}).click();
        await nav("Обзор");
      }
      await page.getByRole("button", {name: "Анализировать сеть", exact: true}).click();
      await page.getByText("Отчёт обновлён.", {exact: true}).waitFor();
      await page.getByText("Что требует сверки", {exact: true}).waitFor();
      await page.getByRole("heading", {name: "Охват исследования", exact: true}).waitFor();
      await page.getByRole("heading", {name: "Аналитическое заключение", exact: true}).waitFor();
      await shot("report");
      const local = page.locator("#service-attribution");
      await local.getByText("ollama · 2 привязки", {exact: true}).click();
      assert.equal(await local.locator("details[open]").getByText("Только на самом компьютере", {exact: true}).count(), 2);
      await local.getByText("ollama · 2 привязки", {exact: true}).evaluate(node => node.scrollIntoView({block: "start"}));
      await shot("local-services");
      await nav("Карта");
      await page.getByRole("group", {name: "Карта инфраструктуры"}).waitFor();
      assert.ok(await page.locator("line.computed_subnet").count());
      assert.ok(await page.locator("line.declared_physical").count());
      await shot("topology");
      await page.getByLabel("Поиск по IP, MAC или имени").fill("Принтер");
      await page.getByRole("button", {name: "Принтер A", exact: true}).click();
      await page.getByRole("heading", {name: "Принтер A", exact: true}).waitFor();
      await page.getByRole("button", {name: "Показать доказательства", exact: true}).first().click();
      await page.getByRole("dialog").getByText("Объявление службы", {exact: true}).waitFor();
      await page.getByRole("button", {name: "Закрыть", exact: true}).click();
      await page.getByRole("button", {name: "+", exact: true}).click();
      await nav("Данные");
      await page.getByLabel("Название снимка").fill("Контрольный образец");
      await page.getByRole("button", {name: "Сохранить текущий", exact: true}).click();
      await page.getByText("Снимок сохранён локально.", {exact: true}).waitFor();
      const saved = page.getByLabel("Сохранённый снимок");
      await saved.selectOption({index: 1});
      await page.getByRole("button", {name: "Сравнить с текущим", exact: true}).click();
      await page.getByText("Набор источников совпадает.", {exact: true}).waitFor();
      await page.locator("#workspace").evaluate(main => { main.scrollTop = 0; });
      await shot("data");
      await page.getByLabel("Отчёт CSV или JSON").setInputFiles({
        name: `inventory-${width}.csv`, mimeType: "text/csv",
        buffer: Buffer.from("Type of equipment;IP Address;Host Name;observed_at\nServer;192.0.2.90;File server;2026-01-01T10:00:00Z\nServer;192.0.2.90;File server;2026-01-01T10:00:00Z\n")
      });
      await page.getByRole("button", {name: "Предпросмотр", exact: true}).click();
      await page.getByText(/Готовы: 1 · дубликаты: 1/).waitFor();
      await page.getByText("Сопоставление столбцов", {exact: true}).click();
      assert.equal(await page.getByLabel("IP-адрес · колонка", {exact: true}).inputValue(), "IP Address");
      await page.getByText("Сопоставление столбцов", {exact: true}).click();
      await page.getByRole("heading", {name: "Предпросмотр отчёта", exact: true}).evaluate(node => node.scrollIntoView({block: "start"}));
      await shot("import");
      await page.getByRole("button", {name: "Импортировать", exact: true}).click();
      await page.getByText(/Добавлено записей/).waitFor();
      await nav("Аналитик");
      await page.getByText("Доступны локальные модели GGUF.", {exact: true}).waitFor();
      await shot("analyst-start");
      await page.getByLabel("Модель Ollama").selectOption("fixture:local");
      await page.getByLabel("Устройство").selectOption({label: "Принтер A · 192.0.2.40"});
      await page.getByText("Контекст, приватность и длина", {exact: true}).click();
      await page.getByLabel("Размер контекста").selectOption("16384");
      await page.getByLabel("Длина ответа").selectOption("2048");
      await page.getByLabel("Вопрос о сети").fill("Что известно о маршрутизации?");
      await page.getByRole("button", {name: "Спросить", exact: true}).click();
      await page.locator(".answer-markdown strong").getByText("Маршрут", {exact: true}).waitFor();
      await page.getByText("Модель продолжает ответ…", {exact: true}).waitFor();
      await page.getByText(/^Доказательства ответа ·/).first().click();
      assert.equal(await page.locator(".analyst-reply details[open]").count(), 1);
      await page.getByRole("button", {name: "Повторить ответ", exact: true}).waitFor();
      await page.locator(".user-question").last().evaluate(card => card.scrollIntoView({block: "start"}));
      await shot("analyst");
      await page.getByLabel("Вопрос о сети").fill("А почему?");
      await page.getByRole("button", {name: "Спросить", exact: true}).click();
      await page.getByText(/Уточнение к предыдущему вопросу/).waitFor();
      await page.getByRole("button", {name: "Повторить ответ", exact: true}).click();
      await page.getByText(/Уточнение к предыдущему вопросу/).waitFor();
      await page.getByRole("button", {name: "Повторить ответ", exact: true}).waitFor();
      await page.getByLabel("Вопрос о сети").fill("Проверка отмены");
      await page.getByRole("button", {name: "Спросить", exact: true}).click();
      await page.getByRole("button", {name: "Отменить", exact: true}).click();
      await page.getByText("Генерация остановлена.", {exact: true}).waitFor();
      await page.getByLabel("Модель Ollama").selectOption("");
      await page.getByLabel("Вопрос о сети").fill("Сколько учтено узлов?");
      await page.getByRole("button", {name: "Спросить", exact: true}).click();
      await page.getByText(/Учтено узлов в выборке:/).last().waitFor();
      await page.getByLabel("Модель Ollama").selectOption("fixture:local");
      await page.getByLabel("Вопрос о сети").fill("Что можно сказать об этом устройстве?");
      await page.getByRole("button", {name: "Спросить", exact: true}).click();
      await page.getByText(/Назначение узла можно уточнить/).waitFor();
      await page.getByRole("button", {name: "Повторить ответ", exact: true}).waitFor();
      await nav("Карта");
      await page.getByLabel("Поиск по IP, MAC или имени").fill("Принтер");
      await page.getByRole("button", {name: "Принтер A", exact: true}).click();
      await page.getByText("Краткое объяснение аналитика", {exact: true}).click();
      await page.getByText(/Назначение узла можно уточнить/).waitFor();
      await page.locator(".selected-node").evaluate(node => node.scrollIntoView({block: "start"}));
      await shot("device");
      await context.close();
    }
    assert.deepEqual(errors, []);
    assert.deepEqual(forbidden, []);
    console.log("Chromium: охват, службы, мастер импорта, карта, объяснение узла, сравнение и чат в 360×740, 390×844 и 1920×1080.");
  } finally {
    if (browser) await browser.close();
    process.kill("SIGINT");
    await new Promise(resolve => { if (process.exitCode !== null) resolve(); else process.once("exit", resolve); });
  }
}
main().catch(error => { console.error(error); process.exitCode = 1; });
