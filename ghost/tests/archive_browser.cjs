"use strict";
const assert = require("node:assert/strict");
const path = require("node:path");
const fs = require("node:fs");
const readline = require("node:readline");
const {spawn} = require("node:child_process");
const {chromium} = require(process.env.GHOST_PLAYWRIGHT || "playwright");

async function smoke() {
  const fixture = spawn("python3", [path.join(__dirname, "archive_browser_fixture.py")],
    {stdio: ["ignore", "pipe", "inherit"]});
  let browser;
  try {
    const lines = readline.createInterface({input: fixture.stdout})[Symbol.asyncIterator]();
    const settings = JSON.parse((await lines.next()).value);
    const screenshots = process.env.GHOST_SCREENSHOTS;
    if (screenshots) fs.mkdirSync(screenshots, {recursive: true});
    browser = await chromium.launch({executablePath: process.env.GHOST_BROWSER});
    const outside = [], errors = [];
    for (const [width, height] of [[390, 844], [1920, 1080]]) {
      const context = await browser.newContext({viewport: {width, height}, isMobile: width < 500,
        hasTouch: width < 500, acceptDownloads: true, deviceScaleFactor: 1});
      const page = await context.newPage();
      page.setDefaultTimeout(18000);
      page.on("pageerror", error => { errors.push(error.message); console.error(error.message); });
      await page.route("**/*", route => {
        if (!route.request().url().startsWith(settings.base)) {
          outside.push(route.request().url());
          return route.abort();
        }
        return route.continue();
      });
      const nav = name => page.getByRole("navigation").getByRole("button", {name, exact: true}).click();
      const shot = async name => {
        assert.equal(await page.evaluate(() => {
          const main = document.querySelector("#workspace");
          return document.documentElement.scrollWidth <= innerWidth && main.scrollWidth <= main.clientWidth + 2;
        }), true);
        if (screenshots) {
          await page.evaluate(() => document.fonts.ready);
          await page.screenshot({path: path.join(screenshots, `${width}x${height}-${name}.png`), animations: "disabled"});
        }
      };
      await page.goto(settings.base);
      await nav("Данные");
      const file = page.getByLabel("Архив .ghost", {exact: true});
      async function uploadArchive(filename) {
        await file.setInputFiles(filename);
        const [response] = await Promise.all([page.waitForResponse(r => r.url().endsWith("/api/studies/import")),
          page.getByRole("button", {name: "Импортировать архив", exact: true}).click()]);
        assert.equal(response.ok(), true, `archive upload HTTP ${response.status()}`);
        await page.waitForFunction(title => {
          const selector = document.querySelector('[aria-label="Исследование"]');
          return selector?.selectedOptions[0]?.textContent === title && !selector.disabled;
        }, path.basename(filename, ".ghost"));
      }
      await uploadArchive(settings.archive);
      try {
        await page.getByRole("heading", {name: "Сохранённые наблюдения"}).waitFor();
      } catch (error) {
        console.error((await page.locator("#workspace .notice").allTextContents()).join("\n"));
        throw error;
      }
      await page.getByText(/^Снимок 2 из 2/).waitFor();
      await page.getByLabel("Предыдущий снимок для сравнения").selectOption("0");
      const [comparison] = await Promise.all([page.waitForResponse(response => response.url().includes("/compare?")),
        page.getByRole("button", {name: "Сравнить снимки", exact: true}).click()]);
      assert.equal(comparison.ok(), true, `archive compare HTTP ${comparison.status()}`);
      await page.getByText(/^(Охват источников изменился|Набор источников совпадает)\.$/).waitFor();
      await page.getByLabel("Категория исходных записей").selectOption("changes");
      await page.getByRole("button", {name: "Показать записи"}).click();
      await page.getByText("1–1 из 1", {exact: true}).waitFor();
      await page.getByLabel("Категория исходных записей").selectOption("firewall");
      await page.getByRole("button", {name: "Показать записи"}).click();
      const rule = page.locator("#archive-raw details").filter({hasText: /"policy": "drop"/});
      await rule.locator("summary").click();
      await page.getByText(/"policy": "drop"/).waitFor();
      await shot("archive-data");
      const [download] = await Promise.all([page.waitForEvent("download"), page.getByRole("link", {name: "Отчёт HTML"}).click()]);
      assert.equal(download.suggestedFilename(), "ghost-report.html");
      const saved = fs.readFileSync(await download.path(), "utf8");
      assert.match(saved, /192\.0\.2\.97/);
      assert.doesNotMatch(saved, /198\.51\.100\.96/);
      assert.match(saved, /policy=drop/);
      await nav("Обзор");
      await page.getByRole("heading", {name: "Аналитическое заключение", exact: true}).waitFor();
      await page.getByRole("heading", {name: "Firewall Intelligence", exact: true}).waitFor();
      assert.equal(await page.getByRole("button", {name: "Анализировать сеть", exact: true}).count(), 0);
      await shot("archive-overview");
      await nav("Карта");
      await page.getByRole("group", {name: "Карта инфраструктуры"}).waitFor();
      await page.getByText("Firewall Intelligence · 1", {exact: true}).click();
      await page.getByText(/policy=drop/).waitFor();
      await shot("archive-map");
      await page.getByLabel("Поиск по IP, MAC или имени").fill("192.0.2.97");
      await page.getByRole("button", {name: "192.0.2.97", exact: true}).click();
      await page.getByRole("heading", {name: "192.0.2.97", exact: true}).waitFor();
      await nav("Аналитик");
      await page.getByLabel("Охват ответа", {exact: true}).selectOption("study");
      await page.getByText("Доступны локальные модели GGUF.", {exact: true}).waitFor();
      await page.getByLabel("Вопрос о сети").fill("Чем отличаются снимки в архиве?");
      await page.getByRole("button", {name: "Спросить", exact: true}).click();
      await page.getByRole("heading", {name: "Ответ локальной модели", exact: true}).waitFor();
      await page.getByRole("button", {name: "Повторить ответ", exact: true}).waitFor();
      await shot("archive-chat");
      await nav("Данные");
      await uploadArchive(settings.other);
      await page.getByText(/^Снимок 1 из 1/).waitFor();
      await nav("Карта");
      await page.getByLabel("Поиск по IP, MAC или имени").fill("192.0.2.97");
      assert.equal(await page.getByRole("button", {name: "192.0.2.97", exact: true}).count(), 0);
      await page.getByLabel("Поиск по IP, MAC или имени").fill("198.51.100.96");
      await page.getByRole("button", {name: "198.51.100.96", exact: true}).waitFor();
      await context.close();
    }
    assert.deepEqual(outside, []);
    assert.deepEqual(errors, []);
    console.log("Chromium: перенос .ghost, изоляция исследований, карта, история, отчёт и диалог на Linux.");
  } finally {
    if (browser) await browser.close();
    fixture.kill("SIGINT");
    await new Promise(resolve => fixture.exitCode !== null ? resolve() : fixture.once("exit", resolve));
  }
}
smoke().catch(error => { console.error(error); process.exitCode = 1; });
