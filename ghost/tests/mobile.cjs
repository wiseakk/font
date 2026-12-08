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
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), "ghost-browser-"));
  let browser, peer;
  try {
    const binary = path.join(temp, "peer");
    execFileSync("g++", ["-std=c++17", "-Wall", "-Wextra", "-Werror",
      "-I" + path.join(__dirname, "native"), path.join(__dirname, "native", "peer.cpp"), "-o", binary]);
    const data = path.join(temp, "fs");
    fs.cpSync(path.join(root, "firmware", "data"), data, {recursive: true});
    fs.writeFileSync(path.join(data, "ap.key"), require("node:crypto").randomBytes(18).toString("base64url"));
    peer = spawn(binary, [data, "-1"]);
    const replies = readline.createInterface({input: peer.stdout})[Symbol.asyncIterator]();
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
    const wire = execFileSync("python3", ["-c", [
      "import ghost, wire, intelligence",
      "s=ghost.collect()",
      "s['notes']=intelligence.Intelligence().update(s)",
      "print((b'H\\t1\\t1\\n'+b''.join(wire.frames(s, 1))).hex())",
    ].join(";")], {cwd: path.join(root, "linux"), encoding: "utf8"}).trim();
    const [previewA, previewB] = execFileSync("python3", [path.join(__dirname, "test_intelligence.py")],
      {encoding: "utf8"}).trim().split("\n");

    browser = await chromium.launch({executablePath: process.env.GHOST_BROWSER});
    let lost = false;
    const external = [], errors = [];
    const screenshotDir = process.env.GHOST_SCREENSHOTS;
    if (screenshotDir) fs.mkdirSync(screenshotDir, {recursive: true});
    async function screenshot(page, name) {
      if (!screenshotDir) return;
      await page.evaluate(async () => { await document.fonts.ready; });
      const {width, height} = page.viewportSize();
      await page.screenshot({path: path.join(screenshotDir, `${width}x${height}-${name}.png`), animations: "disabled"});
    }
    async function phone(width = 360, height = 740) {
      const mobile = width < 700;
      const context = await browser.newContext({viewport: {width, height}, hasTouch: mobile, isMobile: mobile, deviceScaleFactor: 1, reducedMotion: "reduce"});
      const page = await context.newPage();
      page.setDefaultTimeout(16000);
      page.on("pageerror", error => errors.push(error.message));
      page.on("console", event => {
        if (event.type() === "error" && /Content Security Policy/.test(event.text())) errors.push(event.text());
      });
      await page.route("**/*", async route => {
        const request = route.request();
        const url = new URL(request.url());
        if (url.hostname !== "192.168.4.1") {
          external.push(url.hostname);
          return route.abort();
        }
        if (lost && url.pathname === "/api/status") return route.abort();
        const data = request.postDataBuffer();
        const headers = request.headers();
        let head = `${request.method()} ${url.pathname} HTTP/1.1\r\nHost: 192.168.4.1\r\n`;
        for (const header of ["x-ghost", "authorization", "content-type"]) {
          if (headers[header]) head += `${header}: ${headers[header]}\r\n`;
        }
        if (data) head += `Content-Length: ${data.length}\r\n`;
        const payload = Buffer.concat([Buffer.from(head + "\r\n"), data || Buffer.alloc(0)]);
        const response = Buffer.from(await control("HTTP " + payload.toString("hex")), "hex");
        const endOfHeaders = response.indexOf("\r\n\r\n");
        assert.ok(endOfHeaders >= 0);
        const [status, ...lines] = response.subarray(0, endOfHeaders).toString().split("\r\n");
        const result = {};
        for (const line of lines) {
          const index = line.indexOf(":");
          result[line.slice(0, index)] = line.slice(index + 1).trim();
        }
        await route.fulfill({status: Number(status.split(" ")[1]), headers: result, body: response.subarray(endOfHeaders + 4)});
      });
      await page.goto("http://192.168.4.1/");
      await page.getByText("ESP подключена", {exact: true}).waitFor();
      return page;
    }
    async function go(page, name) {
      await page.locator(`.main-nav [data-tab="${name}"]`).click();
      assert.equal(await page.locator(".main-nav [aria-current=page]").getAttribute("data-tab"), name);
    }
    async function noOverflow(page) {
      assert.equal(await page.evaluate(() => {
        const main = document.querySelector("#workspace");
        return document.documentElement.scrollWidth <= innerWidth && main.scrollWidth <= main.clientWidth + 1 &&
          document.querySelectorAll(".main-nav button").length === 4;
      }), true);
    }
    async function join(page, name) {
      await go(page, "chat");
      await page.locator("#nick").fill(name);
      await page.locator("#profile-action").click();
      await page.getByRole("button", {name: /^Общий чат(?:, новых: \d+)?$/}).waitFor();
    }
    async function send(page, text) {
      await page.locator("#message").fill(text);
      await page.getByRole("button", {name: "Отправить"}).click();
      await page.locator(".bubble.own p").filter({hasText: text}).last().waitFor();
    }
    const alice = await phone();
    assert.match(await alice.locator("#status").innerText(), /Нет связи/);
    await screenshot(alice, "home-empty");
    await go(alice, "network");
    await alice.getByText("Устройства пока не видны").waitFor();
    await screenshot(alice, "network-empty");
    console.log("Проверяю реальные данные и сетевые экраны.");
    await control("WIRE " + wire);
    await go(alice, "home");
    await alice.locator("#status").getByText("Подключён", {exact: true}).waitFor();
    await control("WIRE " + previewA);
    await alice.getByText("Есть маршрут по умолчанию", {exact: true}).waitFor();
    await alice.getByText("192.0.2.1 через test0", {exact: false}).waitFor();
    await alice.getByRole("button", {name: "Исследовать сеть"}).click();
    await alice.getByText("Известные узлы").waitFor();
    await alice.getByText("Почему части сведений нет", {exact: true}).click();
    await alice.getByText(/не разрешили прочитать источник/).waitFor();
    await alice.getByRole("group", {name: "Виды данных о сети"}).getByRole("button", {name: "Карта", exact: true}).click();
    await alice.getByRole("button", {name: "Увеличить карту"}).click();
    assert.match(await alice.locator(".map-controls output").innerText(), /135%/);
    assert.ok(await alice.locator("line.map-link.inferred").count());
    assert.equal(await alice.locator("line.map-link").count(), 3);
    await alice.getByLabel("Узел на карте").selectOption({label: "192.0.2.1 · Шлюз по данным Linux"});
    await alice.getByRole("button", {name: "Центрировать карту"}).click();
    await alice.getByRole("button", {name: "Об узле"}).click();
    await alice.getByText("Указан как следующий шлюз", {exact: true}).waitFor();
    for (const expected of ["Возможное назначение", "Что подтверждено", "Что неизвестно", "Что поможет уточнить"]) {
      await alice.getByRole("heading", {name: expected}).waitFor();
    }
    await alice.getByText(/Технические данные ·/).first().click();
    await alice.getByText("Маршрут и шлюз (1)", {exact: true}).click();
    await alice.getByText("Приоритет маршрута", {exact: true}).waitFor();
    await alice.getByText("Моя гипотеза", {exact: true}).click();
    await alice.getByLabel("Ваша гипотеза о назначении").fill("<b>Возможное назначение</b>");
    await alice.locator(".proof input").first().check();
    await alice.getByRole("button", {name: "Показать гипотезу"}).click();
    assert.match(await alice.locator(".hypothesis-preview").innerText(), /не подтверждена/);
    assert.equal(await alice.locator(".hypothesis-preview b").count(), 0);
    await alice.getByRole("button", {name: "К карте"}).click();
    await alice.getByRole("button", {name: "История", exact: true}).click();
    await alice.getByRole("button", {name: "Сравнить снимки"}).click();
    assert.equal(await alice.evaluate(() => localStorage.getItem("ghost-intelligence-snapshots-v1")), null);
    await alice.getByRole("button", {name: "Сохранить текущий снимок"}).click();
    await control("WIRE " + previewB);
    await alice.waitForFunction(async () => {
      const result = await fetch("/api/status", {headers: {"X-Ghost": "1"}}).then(r => r.json());
      return result.updated?.includes("10:01:00");
    });
    // Confirm the UI received preview B through its own poll.
    await alice.getByRole("button", {name: "К истории"}).click();
    await alice.getByText("Изменился маршрут через шлюз · IPv4", {exact: true}).waitFor();
    await alice.getByRole("button", {name: "Сравнить снимки"}).click();
    await alice.getByRole("button", {name: "Сохранить текущий снимок"}).click();
    await alice.getByText("Значение изменилось · Маршрут и шлюз · IPv4 default").waitFor();
    await alice.reload();
    await go(alice, "network");
    await alice.getByRole("button", {name: "История", exact: true}).click();
    await alice.getByRole("button", {name: "Сравнить снимки"}).click();
    await alice.getByLabel("Снимок A").selectOption({index: 1});
    await alice.getByLabel("Снимок B").selectOption({index: 2});
    await alice.getByText("Значение изменилось · Маршрут и шлюз · IPv4 default").waitFor();
    await control("TIME 120001");
    await go(alice, "home");
    await alice.locator("#status").getByText("Нет связи", {exact: true}).waitFor();
    await screenshot(alice, "linux-offline");
    lost = true;
    await alice.getByText("ESP недоступна", {exact: true}).waitFor();
    await screenshot(alice, "esp-offline");
    lost = false;
    await alice.getByText("ESP подключена", {exact: true}).waitFor();
    await alice.locator("#status").getByText("Нет связи", {exact: true}).waitFor();

    console.log("Проверяю чат, режим Offline и изменение высоты окна.");
    const bob = await phone(390, 844);
    await join(alice, "Мира");
    await join(bob, "Лёша");
    await alice.getByRole("button", {name: "Лёша", exact: true}).click();
    const xss = "<img onerror=alert(1) src=x>";
    await send(alice, xss);
    await bob.locator("#badge:not([hidden])").waitFor();
    await bob.getByRole("button", {name: /Мира, новых: 1/}).click();
    await bob.locator(".bubble p").getByText(xss, {exact: true}).waitFor();
    assert.equal(await bob.locator("#messages img").count(), 0);
    assert.ok(await bob.locator("#messages time[datetime]").count());
    await bob.getByRole("button", {name: "Действия с сообщением"}).first().click();
    await bob.getByRole("button", {name: "Копировать", exact: true}).click();
    await bob.getByText(/Скопировано|Текст выделен/).waitFor();
    await bob.getByRole("button", {name: "Ответить", exact: true}).click();
    await send(bob, "Получено.");
    await bob.locator(".reply-quote").getByText(xss, {exact: false}).waitFor();
    await bob.getByRole("button", {name: "К диалогам"}).click();
    await bob.getByRole("button", {name: /^Общий чат(?:, новых: \d+)?$/}).click();
    assert.equal(await bob.locator("#messages").getByText(xss, {exact: true}).count(), 0);
    await control("TIME 800"); // Respect the firmware's 750 ms send interval.
    await send(bob, "Лаборатория запущена на локальной машине.");
    await bob.locator("#message").focus();
    await bob.setViewportSize({width: 390, height: 475});
    await bob.waitForFunction(() => {
      const input = document.querySelector("#message");
      return input.getBoundingClientRect().bottom <= visualViewport.height + 1 &&
        input === document.activeElement;
    });
    await screenshot(bob, "chat-short-viewport");
    await bob.setViewportSize({width: 390, height: 844});
    await bob.locator("#message").blur();
    await bob.reload();
    await go(bob, "chat");
    await bob.getByRole("button", {name: "Мира", exact: true}).click();
    await bob.locator(".bubble p").getByText(xss, {exact: true}).waitFor();

    // Screenshots below only use the native test device, reserved addresses and test users.
    const visual = execFileSync("python3", [path.join(__dirname, "visual_fixture.py")],
      {encoding: "utf8"}).trim();
    await control("WIRE " + visual);
    for (const [width, height, name] of [[360, 740, "Саша"], [390, 844, "Лена"], [1920, 1080, "Рома"]]) {
      console.log(`Снимаю интерфейс ${width}×${height}.`);
      const page = await phone(width, height);
      await page.getByText("Есть маршрут по умолчанию", {exact: true}).waitFor();
      await noOverflow(page);
      await screenshot(page, "home");
      await go(page, "network");
      await noOverflow(page);
      await screenshot(page, "network");
      if (width === 390) {
        const list = page.locator(".device-list");
        await list.getByText(/2001:db8/).first().waitFor();
        await list.getByRole("button").filter({hasText: /2001:db8/}).first().click();
        await noOverflow(page);
        await screenshot(page, "device-long");
        await page.getByRole("button", {name: "К устройствам"}).click();
      }
      await page.getByRole("group", {name: "Виды данных о сети"}).getByRole("button", {name: "Карта", exact: true}).click();
      await noOverflow(page);
      await screenshot(page, "map");
      await join(page, name);
      await noOverflow(page);
      await screenshot(page, "chat");
      await page.getByRole("button", {name: /^Общий чат(?:, новых: \d+)?$/}).click();
      await send(page, "Понял, проверю свой результат.");
      await screenshot(page, "dialog");
      await go(page, "lab");
      await noOverflow(page);
      await screenshot(page, "lab");
      if (width === 390) {
        await page.getByText("Как понимать результат", {exact: true}).click();
        await page.getByText("Как понимать результат", {exact: true}).scrollIntoViewIfNeeded();
        await page.locator("#workspace").evaluate(main => { main.scrollTop = main.scrollHeight; });
        await screenshot(page, "lab-check");
      }
      await page.getByRole("button", {name: "Настройки", exact: true}).click();
      await page.getByRole("heading", {name: "Настройки", exact: true}).waitFor();
      if (width === 390) await screenshot(page, "settings");
      await page.context().close();
    }

    // Verify that the commands generated by the lab screen check a live loopback service.
    const lab = spawn("python3", ["linux/range_lab.py", "serve"], {cwd: root});
    try {
      const rows = readline.createInterface({input: lab.stdout})[Symbol.asyncIterator]();
      const page = await phone();
      await go(page, "lab");
      for (const protocol of ["http", "dns", "tcp"]) {
        const line = (await rows.next()).value;
        const port = line.match(/127\.0\.0\.1:(\d+)$/)[1];
        const answer = execFileSync("python3", ["-c", "import range_lab,sys; print(range_lab.observe(sys.argv[1],int(sys.argv[2])))",
          protocol, port], {cwd: path.join(root, "linux"), encoding: "utf8"}).trim();
        await page.getByRole("button", {name: protocol.toUpperCase(), exact: true}).click();
        await page.getByLabel("Порт сервиса").fill(port);
        await page.getByLabel("Найденное значение").fill(answer);
        const command = await page.locator(".steps li").last().locator("code").innerText();
        assert.equal(command, `python3 linux/range_lab.py check ${protocol} ${port} ${answer}`);
        assert.match(execFileSync("python3", command.split(" ").slice(1), {cwd: root, encoding: "utf8"}), /совпадает/);
      }
      await page.context().close();
    } finally { lab.kill("SIGINT"); }
    assert.deepEqual(errors, []);
    assert.deepEqual(external, []);
    console.log("Chromium: 360×740, 390×844, 1920×1080; локальный UI, чат, снимки, Offline, карта, лаборатория.");
  } finally {
    if (browser) await browser.close();
    if (peer) peer.stdin.end();
    fs.rmSync(temp, {recursive: true, force: true});
  }
}

main().catch(error => { console.error(error); process.exitCode = 1; });
