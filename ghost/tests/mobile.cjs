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
    const external = [];
    async function screenshot(page, name) {
      if (process.env.GHOST_SCREENSHOTS)
        await page.screenshot({path: path.join(process.env.GHOST_SCREENSHOTS, name + ".png"), fullPage: true});
    }
    async function phone() {
      const context = await browser.newContext({viewport: {width: 360, height: 740}, hasTouch: true, isMobile: true});
      const page = await context.newPage();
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
      await page.waitForFunction(() => document.querySelector("#status").textContent.includes("ESP Online"));
      return page;
    }
    async function go(page, name) {
      const item = page.locator(`[data-tab="${name}"]`);
      if (!await item.isVisible()) await page.locator(".nav-more summary").click();
      await item.click();
    }
    const alice = await phone();
    assert.match(await alice.locator("#status").innerText(), /Linux Offline/);
    await control("WIRE " + wire);
    await alice.waitForFunction(() => document.querySelector("#status").textContent.includes("Linux Online"));
    await alice.waitForSelector("#network .card");
    assert.equal(await alice.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
    const pageErrors = [];
    alice.on("pageerror", error => pageErrors.push(error.message));
    await control("WIRE " + previewA);
    await alice.getByText("Есть маршрут по умолчанию", {exact: true}).waitFor();
    await alice.getByText("192.0.2.1 через test0", {exact: false}).waitFor();
    await screenshot(alice, "intelligence");
    await alice.getByText("Что осталось неизвестным", {exact: false}).click();
    assert.match(await alice.locator("#network").innerText(), /не разрешили прочитать источник/);
    const raw = alice.locator("summary").filter({hasText: "Evidence · исходные записи"});
    assert.equal(await alice.locator(".evidence-row h4").count(), 0);
    await raw.click();
    await alice.getByText("Маршрут и шлюз (1)", {exact: true}).click();
    await alice.getByText("Приоритет маршрута", {exact: true}).waitFor();
    await alice.locator('[data-tab="Map"]').click();
    await alice.getByRole("button", {name: "Увеличить карту"}).click();
    assert.match(await alice.locator(".map-controls output").innerText(), /135%/);
    assert.ok(await alice.locator("line.map-link.inferred").count());
    assert.ok(await alice.locator("line.map-link:not(.inferred)").count());
    const unlinked = alice.getByRole("button", {name: "192.0.2.8 · IP из неполной записи"});
    await unlinked.waitFor();
    assert.equal(await alice.locator("line.map-link").count(), 3);
    await screenshot(alice, "map");
    await alice.getByLabel("Узел на карте").selectOption({label: "192.0.2.1 · Шлюз по данным Linux"});
    await alice.getByRole("button", {name: "Открыть Investigation"}).click();
    await alice.getByText("Указан как следующий шлюз", {exact: true}).waitFor();
    await alice.getByLabel("Ваша гипотеза о назначении").fill("<b>Возможное назначение</b>");
    await alice.locator(".proof input").first().check();
    await alice.getByRole("button", {name: "Показать гипотезу"}).click();
    assert.match(await alice.locator(".hypothesis-preview").innerText(), /не подтверждена/);
    assert.match(await alice.locator(".hypothesis-preview").innerText(), /Текущих записей в обосновании: 1/);
    assert.equal(await alice.locator(".hypothesis-preview b").count(), 0);
    await go(alice, "Compare");
    assert.equal(await alice.evaluate(() => localStorage.getItem("ghost-intelligence-snapshots-v1")), null);
    await alice.getByRole("button", {name: "Сохранить текущий снимок"}).click();
    await control("WIRE " + previewB);
    await alice.waitForFunction(() => document.querySelector("#status").textContent.includes("10:01:00"));
    await alice.getByRole("button", {name: "Сохранить текущий снимок"}).click();
    await alice.getByText("Значение изменилось · Маршрут и шлюз · IPv4 default").waitFor();
    await go(alice, "Events");
    await alice.getByText("Изменился маршрут через шлюз · IPv4", {exact: true}).waitFor();
    for (const [tab, title] of [["Devices", "Устройства"], ["Map", "Карта сети"], ["Investigation", "Investigation"],
      ["Compare", "Снимки"], ["Cyber Range", "Cyber Range"], ["Settings", "Настройки"]]) {
      await go(alice, tab);
      assert.equal(await alice.locator("#network h2").innerText(), title);
      assert.equal(await alice.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
    }
    await alice.reload();
    await go(alice, "Compare");
    await alice.getByLabel("Снимок A").selectOption({index: 1});
    await alice.getByLabel("Снимок B").selectOption({index: 2});
    await alice.getByText("Значение изменилось · Маршрут и шлюз · IPv4 default").waitFor();
    await control("TIME 120001");
    await alice.waitForFunction(() => document.querySelector("#status").textContent.includes("Linux Offline"));
    lost = true;
    await alice.waitForFunction(() => document.querySelector("#status").textContent.includes("ESP Offline"));
    lost = false;
    await control("WIRE " + wire);
    await alice.waitForFunction(() => document.querySelector("#status").textContent.includes("Linux Online"));
    const bob = await phone();
    for (const [page, name] of [[alice, "Alice"], [bob, "Боб"]]) {
      await page.locator('[data-tab="Messenger"]').click();
      await page.locator("#nick").fill(name);
      await page.locator("#profile-action").click();
      await page.waitForSelector("#conversation");
    }
    await bob.locator('[data-tab="Intelligence"]').click();
    await alice.waitForFunction(() => [...document.querySelector("#recipient").options].some(o => o.text === "Боб"));
    await alice.locator("#recipient").selectOption({label: "Боб"});
    const body = "<img onerror=alert(1) src=x>";
    await alice.locator("#message").fill(body);
    await alice.getByRole("button", {name: "Отправить"}).click();
    await bob.waitForSelector("#badge:not([hidden])");
    assert.equal(await bob.locator("#badge").textContent(), "1");
    await bob.locator('[data-tab="Messenger"]').click();
    assert.match(await bob.locator("#messages").innerText(), /ЛС · Alice/);
    assert.ok((await bob.locator("#messages").innerText()).includes(body));
    assert.equal(await bob.locator("#messages img").count(), 0);
    await bob.reload();
    await bob.locator('[data-tab="Messenger"]').click();
    await bob.waitForSelector("#messages li");
    assert.ok((await bob.locator("#messages").innerText()).includes(body));
    assert.deepEqual(pageErrors, []);
    assert.deepEqual(external, []);
    console.log("Chromium 360×740: Intelligence, map zoom/edges, evidence, hypotheses, opt-in snapshots, journal, Offline/recovery, chat, XSS and offline assets OK.");
  } finally {
    if (browser) await browser.close();
    if (peer) peer.stdin.end();
    fs.rmSync(temp, {recursive: true, force: true});
  }
}

main().catch(error => { console.error(error); process.exitCode = 1; });
