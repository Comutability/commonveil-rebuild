// Leptos trial (docs/LEPTOS_TRIAL.md): open the built trial page in Chromium, time it, run axe,
// and go through the screen as a person would. CI's leptos-trial job runs it; it needs
// rust/trials/leptos-lock/pkg built and `playwright` installed (the job installs it, not the app).
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { chromium } from "playwright";

const root = path.resolve(import.meta.dirname, "../../rust/trials/leptos-lock");
const axeSource = fs.readFileSync(path.resolve(import.meta.dirname, "../../node_modules/axe-core/axe.min.js"), "utf8");
const types = { ".html": "text/html", ".js": "text/javascript", ".wasm": "application/wasm" };
const server = http.createServer((req, res) => {
  const file = path.join(root, decodeURIComponent(new URL(req.url, "http://x").pathname).replace(/\/$/, "/index.html"));
  if (!file.startsWith(root) || !fs.existsSync(file)) return res.writeHead(404).end();
  res.writeHead(200, { "content-type": types[path.extname(file)] || "application/octet-stream" }).end(fs.readFileSync(file));
}).listen(0);
const url = `http://127.0.0.1:${server.address().port}/`;
const fail = (m) => { console.error(`FAIL: ${m}`); process.exitCode = 1; };

const browser = await chromium.launch();
try {
  const page = await browser.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  const t0 = Date.now();
  await page.goto(url);
  await page.getByRole("heading", { name: "Passcode lock" }).waitFor();
  const visibleMs = Date.now() - t0;
  const mountedMs = await page.evaluate(() => window.__mountedMs);

  await page.addScriptTag({ content: axeSource });
  const axe = async () => (await page.evaluate(() => window.axe.run(document, { runOnly: ["wcag2a", "wcag2aa", "wcag21aa", "best-practice"] }))).violations;
  const off = await axe();

  // Turn it on, as a person would: by the labels.
  const submit = page.getByRole("button", { name: "Turn on" });
  if (!(await submit.isDisabled())) fail("Turn on should start disabled");
  await page.getByLabel("Passcode", { exact: true }).fill("short");
  await page.getByLabel("Type it again").fill("short");
  if (!(await submit.isDisabled())) fail("a 5-character passcode should not be accepted");
  await page.getByLabel("Passcode", { exact: true }).fill("correct horse battery");
  await page.getByLabel("Type it again").fill("correct horse batterx");
  await submit.click();
  if ((await page.getByRole("alert").textContent())?.trim() !== "The two passcodes don't match.") fail("mismatch message");
  await page.getByLabel("Type it again").fill("correct horse battery");
  await page.getByRole("button", { name: "Turn on" }).click();
  await page.getByText("This browser is now locked with your passcode.").waitFor();
  await page.getByText("On.", { exact: true }).waitFor();
  const on = await axe();
  await page.getByLabel("Lock after").selectOption("60");
  await page.getByText("Saved.").waitFor();
  // A failed save puts the choice back to the time still in use.
  await page.evaluate(() => { window.__failNextIdle = true; });
  await page.getByLabel("Lock after").selectOption("5");
  await page.getByRole("alert").filter({ hasText: "Couldn't save that." }).waitFor();
  if ((await page.getByLabel("Lock after").inputValue()) !== "60") fail("a failed save should show the saved time again");
  // Change the passcode.
  await page.getByRole("button", { name: "Change passcode" }).click();
  await page.getByLabel("New passcode").fill("a different long passcode");
  await page.getByLabel("Type it again").fill("a different long passcode");
  await page.getByRole("button", { name: "Change passcode" }).click();
  await page.getByText("Passcode changed.").waitFor();
  await page.getByText("On.", { exact: true }).waitFor();
  await page.getByRole("button", { name: "Turn off" }).click();
  await page.getByText("The lock is off.", { exact: false }).waitFor();

  // Keyboard: every control reachable by Tab, in reading order.
  const order = [];
  await page.getByRole("heading", { name: "Passcode lock" }).click();
  for (let i = 0; i < 5; i++) {
    await page.keyboard.press("Tab");
    order.push(await page.evaluate(() => { const el = document.activeElement; return !el || el === document.body ? "(out of the page)" : el.id || el.textContent.trim().slice(0, 40); }));
  }

  const report = { visibleMs, mountedMs: Math.round(mountedMs), axeViolationsOff: off.map((v) => v.id), axeViolationsOn: on.map((v) => v.id), tabOrder: order, pageErrors: errors };
  console.log(JSON.stringify(report, null, 2));
  if (off.length || on.length) fail(`axe found: ${[...off, ...on].map((v) => `${v.id} (${v.nodes.length})`).join(", ")}`);
  if (errors.length) fail(`page errors: ${errors.join("; ")}`);
  if (process.env.GITHUB_STEP_SUMMARY) {
    fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `\n### Leptos trial in Chromium\n\n| Measure | Result |\n| --- | --- |\n| Page open to section visible | ${visibleMs} ms |\n| WebAssembly load and mount | ${Math.round(mountedMs)} ms |\n| axe violations (lock off / on) | ${off.length} / ${on.length} |\n| Tab order | ${order.join(" → ")} |\n`);
  }
} finally {
  await browser.close();
  server.close();
}
