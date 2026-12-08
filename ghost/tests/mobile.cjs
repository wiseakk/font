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
      "import ghost, wire",
      "s=ghost.collect()",
      "print((b'H\\t1\\t1\\n'+b''.join(wire.frames(s, 1))).hex())",
    ].join(";")], {cwd: path.join(root, "linux"), encoding: "utf8"}).trim();

    browser = await chromium.launch({executablePath: process.env.GHOST_BROWSER});
    let lost = false;
    const external = [];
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
    const alice = await phone();
    assert.match(await alice.locator("#status").innerText(), /Linux Offline/);
    await control("WIRE " + wire);
    await alice.waitForFunction(() => document.querySelector("#status").textContent.includes("Linux Online"));
    await alice.waitForSelector("#network .card");
    assert.equal(await alice.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
    for (const tab of ["Discovery", "Topology", "Inspector", "Events", "Cyber Range", "Settings"]) {
      await alice.getByRole("button", {name: tab, exact: true}).click();
      assert.equal(await alice.locator("#network h2").innerText(), tab);
      assert.equal(await alice.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
    }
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
    await bob.locator('[data-tab="Overview"]').click();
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
    assert.deepEqual(external, []);
    console.log("Chromium 360×740: UART status, Offline/recovery, layout, chat, unread, XSS, reload, local assets OK.");
  } finally {
    if (browser) await browser.close();
    if (peer) peer.stdin.end();
    fs.rmSync(temp, {recursive: true, force: true});
  }
}

main().catch(error => { console.error(error); process.exitCode = 1; });
