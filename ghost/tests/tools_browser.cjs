"use strict";
const assert = require("node:assert/strict");
const { execFileSync, spawn } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const readline = require("node:readline");
const { chromium } = require(process.env.GHOST_PLAYWRIGHT || "playwright");
const root = path.resolve(__dirname, "..");

async function main() {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), "ghost-4-"));
  let browser, peer;
  try {
    const binary = path.join(temp, "peer");
    execFileSync("g++", ["-std=c++17", "-Wall", "-Wextra", "-Werror", "-I" + path.join(__dirname, "native"),
      path.join(__dirname, "native", "peer.cpp"), "-o", binary]);
    const data = path.join(temp, "fs");
    fs.cpSync(path.join(root, "firmware", "data"), data, {recursive: true});
    fs.writeFileSync(path.join(data, "ap.key"), require("node:crypto").randomBytes(18).toString("base64url"));
    peer = spawn("python3", [path.join(__dirname, "tools_bridge.py"), binary, data], {stdio: ["pipe", "pipe", "inherit"]});
    const replies = readline.createInterface({input: peer.stdout})[Symbol.asyncIterator]();
    const startup = (await replies.next()).value;
    assert.match(startup, /^TEST\t\d+$/);
    const approvedPort = startup.split("\t")[1];
    let queue = Promise.resolve();
    function control(command) {
      const job = queue.then(async () => {
        peer.stdin.write(command + "\n");
        const reply = await replies.next();
        assert.equal(reply.done, false);
        return reply.value;
      });
      queue = job.catch(() => {});
      return job;
    }
    const output = process.env.GHOST_SCREENSHOTS;
    if (output) fs.mkdirSync(output, {recursive: true});
    browser = await chromium.launch({executablePath: process.env.GHOST_BROWSER});
    const errors = [], external = [];
    async function device(width, height) {
      const mobile = width === 390;
      const context = await browser.newContext({viewport: {width, height}, isMobile: mobile, hasTouch: mobile,
        reducedMotion: "reduce", deviceScaleFactor: 1});
      const page = await context.newPage();
      page.setDefaultTimeout(18000);
      page.on("pageerror", error => errors.push(error.message));
      await page.route("**/*", async route => {
        const req = route.request(), url = new URL(req.url());
        if (url.hostname !== "192.168.4.1") {
          external.push(url.hostname);
          return route.abort();
        }
        let head = `${req.method()} ${url.pathname} HTTP/1.1\r\nHost: 192.168.4.1\r\n`;
        const headers = req.headers();
        for (const header of ["x-ghost", "authorization", "content-type"]) {
          if (headers[header]) head += `${header}: ${headers[header]}\r\n`;
        }
        const body = req.postDataBuffer();
        if (body) head += `Content-Length: ${body.length}\r\n`;
        const request = Buffer.concat([Buffer.from(head + "\r\n"), body || Buffer.alloc(0)]);
        const reply = Buffer.from(await control("HTTP " + request.toString("hex")), "hex");
        const index = reply.indexOf("\r\n\r\n");
        assert.ok(index > 0);
        const [status, ...lines] = reply.subarray(0, index).toString().split("\r\n");
        const h = Object.fromEntries(lines.map(line => {
          const at = line.indexOf(":");
          return [line.slice(0, at), line.slice(at + 1).trim()];
        }));
        await route.fulfill({status: Number(status.split(" ")[1]), headers: h, body: reply.subarray(index + 4)});
      });
      await page.goto("http://192.168.4.1/");
      await page.locator("#status").getByText("Подключён", {exact: true}).waitFor();
      return page;
    }
    async function shot(page, name) {
      assert.equal(await page.evaluate(() => {
        const main = document.querySelector("#workspace");
        return main.scrollWidth <= main.clientWidth + 1 && document.documentElement.scrollWidth <= innerWidth;
      }), true);
      if (output) {
        const {width, height} = page.viewportSize();
        await page.evaluate(async () => { await document.fonts.ready; });
        await page.screenshot({path: path.join(output, `${width}x${height}-${name}.png`), animations: "disabled"});
      }
    }
    async function tool(page, name) {
      if (!await page.locator(`[data-tool="${name}"]`).count()) {
        await page.locator('.main-nav [data-tab="home"]').click();
      }
      await page.locator(`[data-tool="${name}"]`).click();
    }
    async function action(page, endpoint, body) {
      return page.evaluate(async ([endpoint, body]) => {
        const response = await fetch("/api/" + endpoint, {method: "POST", headers: {"X-Ghost": "1",
          "Content-Type": "text/plain;charset=UTF-8"}, body});
        return response.status;
      }, [endpoint, body]);
    }
    const phone = await device(390, 844);
    const desktop = await device(1920, 1080);
    for (const page of [phone, desktop]) {
      await page.getByRole("button", {name: "Анализировать сеть", exact: true}).click();
      await page.getByText(/^Учтено узлов: /).waitFor();
      await page.getByRole("button", {name: "Загрузить страницу отчёта"}).click();
      await page.getByRole("heading", {name: /Узлы в отчёте/}).waitFor();
      await shot(page, "esp-analysis");
      await page.locator('.main-nav [data-tab="home"]').click();
      await page.getByRole("button", {name: "Все инструменты", exact: true}).click();
      await shot(page, "tools-home");
      await tool(page, "radar");
      if (page === phone) await page.getByRole("button", {name: "Измерить эфир"}).click();
      await page.getByText("Точек в измерении: 2").waitFor();
      await page.getByRole("button", {name: /Канал 1:/}).click();
      await page.getByRole("button", {name: /GHOST fixture WPA2/}).click();
      assert.match(await page.locator("#radar-selected").innerText(), /2412 MHz/);
      await page.locator("#workspace").evaluate(main => { main.scrollTop = 0; });
      await shot(page, "radar");
      await page.locator("#radar-selected").scrollIntoViewIfNeeded();
      await shot(page, "radar-detail");
      await tool(page, "map");
      await shot(page, "map");
      await page.getByLabel("Поиск узла карты").fill("192.0.2.254");
      await page.getByLabel("Узел на карте").selectOption({label: "192.0.2.254 · Шлюз по данным Linux"});
      await shot(page, "map-selection");
      await tool(page, "routes");
      await page.getByRole("heading", {name: "Маршрутизация"}).waitFor();
      await shot(page, "routes");
      await tool(page, "health");
      await page.waitForFunction(() => document.querySelectorAll(".health-chart circle").length >= 4);
      await shot(page, "health");
      await tool(page, "devices");
      await page.getByRole("button", {name: /192.0.2.254/}).first().click();
      await shot(page, "device");
    }
    // Serialize the shared job slot; the fixture accelerates only the rate-limit clock.
    for (const [page, wait] of [[phone, 0], [desktop, 1]]) {

      console.log(wait ? "Проверяю live-инструменты на desktop." : "Проверяю live-инструменты на мобильном экране.");
      await tool(page, "tcp");
      await page.getByLabel("Разрешённый IP").fill("127.0.0.1");
      await page.getByLabel("Порт TCP").fill(approvedPort);
      await page.getByLabel("У меня есть разрешение", {exact: false}).check();
      await page.getByRole("button", {name: "Проверить TCP"}).click();
      await page.getByText("Соединение установлено", {exact: true}).waitFor();
      await shot(page, "inspector");
      await tool(page, "dns");
      await page.getByLabel("Полное доменное имя").fill("exercise.test");
      await page.getByRole("button", {name: "Запросить DNS"}).click();
      await page.getByText(/192\.0\.2\.31/).waitFor();
      await shot(page, "dns");
      await tool(page, "lab");
      await page.getByRole("button", {name: "Новое задание"}).click();
      await page.getByText(/Сервис был запущен на 127\.0\.0\.1/).waitFor();
      const challenge = (await page.locator(".tool-fact").filter({hasText: "X-Ghost-Challenge"}).locator(".technical").innerText()).trim();
      await page.getByLabel(/Какое значение передано/).fill(challenge);
      await page.getByRole("button", {name: "Проверить ответ"}).click();
      await page.getByText(/Ответ совпал с фактическим результатом/).waitFor();
      await page.locator("#workspace").evaluate(main => { main.scrollTop = 0; });
      await shot(page, "lab");
      await page.getByText(/Ответ совпал с фактическим результатом/).scrollIntoViewIfNeeded();
      await shot(page, "lab-answer");
      for (const [protocol, record] of [["DNS", "TXT"], ["TCP", "Payload"]]) {
        await page.locator(".lab-menu").getByRole("button", {name: protocol, exact: true}).click();
        await page.getByRole("button", {name: "Новое задание"}).click();
        const value = page.locator(".tool-fact").filter({has: page.getByText(record, {exact: true})}).locator(".technical");
        await value.waitFor();
        const data = (await value.innerText()).trim();
        const answer = protocol === "DNS" ? data : Buffer.from(data.replace(/ /g, ""), "hex").toString("ascii");
        await page.locator(".live-answer input").fill(answer);
        await page.getByRole("button", {name: "Проверить ответ"}).click();
        await page.getByText(/Ответ совпал с фактическим результатом/).waitFor();
        await shot(page, "lab-" + protocol.toLowerCase());
      }
      await page.getByText("Освоено: 3 из 3", {exact: true}).waitFor();
    }
    await tool(phone, "routes");
    await phone.getByRole("button", {name: "Добавочные записи Linux"}).click();
    await phone.getByRole("button", {name: "Загрузить следующую страницу"}).click();
    await phone.getByText(/Получено 5 записей из/).waitFor();
    await phone.getByRole("button", {name: "Загрузить следующую страницу"}).click();
    await phone.getByText(/Получено (?:[6-9]|1\d) записей из/).waitFor();
    // Exercise the real capability gate for unsupported actions.
    const rejected = await action(desktop, "job", "cmd\tid");
    assert.equal(rejected, 400);
    assert.deepEqual(errors, []);
    assert.deepEqual(external, []);
    console.log("Chromium: radar, TCP, DNS, Health, routes, map, nodes and real Lab via UART.");
  } finally {
    if (browser) await browser.close();
    if (peer) {
      peer.stdin.end();
      await new Promise(resolve => { if (peer.exitCode !== null) resolve(); else peer.once("exit", resolve); });
    }
    fs.rmSync(temp, {recursive: true, force: true});
  }
}
main().catch(error => { console.error(error); process.exitCode = 1; });
