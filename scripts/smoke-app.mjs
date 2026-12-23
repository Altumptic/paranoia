#!/usr/bin/env node
// Starts the PACKAGED desktop app for real, opens a file in it and checks what is on screen.
//
//   node scripts/smoke-app.mjs --dir apps/desktop/out/win-unpacked --file target/release/paranoia-engine.exe \
//        --version 0.10.0 [--shot smoke.png] [--no-sandbox] [--timeout 120]
//
// It drives the window with app-driver.mjs. Checks, in order:
//   - the window opens and the desktop bridge is there;
//   - the app's version is the package version and the engine is the one shipped in the package;
//   - the file given on the command line is analysed: the list column, the work panel and a function list with rows;
//   - no uncaught exception or console error on the way, and no network request at all.
// Then it asks the app to close (Browser.close) and waits for it to exit.
//
// Needs Node 22 (global WebSocket and fetch). On Linux run it under xvfb-run with --no-sandbox
// (CI runners cannot give chrome-sandbox the setuid bit).
import { writeFileSync } from "node:fs";

import { launch, sleep } from "./app-driver.mjs";

const args = process.argv.slice(2);
const opt = (name, fallback) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : fallback;
};
const flag = (name) => args.includes(name);
const dir = opt("--dir");
const sample = opt("--file");
const version = opt("--version");
const shot = opt("--shot");
const timeoutS = Number(opt("--timeout", "120"));
if (!dir || !sample || !version) {
  console.error("usage: smoke-app.mjs --dir UNPACKED_DIR --file SAMPLE --version X.Y.Z [--shot FILE] [--no-sandbox] [--timeout SECONDS]");
  process.exit(2);
}

const problems = [];
const fail = (m) => problems.push(m);
const deadline = Date.now() + timeoutS * 1000;

let app;

async function main() {
  app = await launch({ dir, file: sample, sandbox: !flag("--no-sandbox"), deadline });
  console.log(`smoke: ${app.exe}`);
  const { ev, send } = app;

  // The desktop bridge and the engine.
  const bridge = await ev(`!!window.paranoia && typeof window.paranoia.info === "function"`);
  if (!bridge) fail("the desktop bridge (window.paranoia) is missing");
  const info = await ev(`window.paranoia.info()`);
  console.log(`smoke: app ${info?.version}, Electron ${info?.electron}, ${info?.platform}`);
  if (info?.version !== version) fail(`the app says version ${info?.version}, the package is ${version}`);
  if (!/resources/i.test(String(info?.engine))) fail(`the engine is not the packaged one: ${info?.engine}`);

  // The file given on the command line is opened and analysed.
  const name = sample.split(/[\\/]/).pop();
  let state;
  while (Date.now() < deadline) {
    state = await ev(`(() => {
      // Class names, not labels: the interface language is a preference. The right column is left out, it hides on narrow windows.
      const panels = document.querySelectorAll('aside.side, main.stage').length;
      return { panels, hasFile: document.body.innerText.includes(${JSON.stringify(name)}), functions: document.querySelectorAll('.fn-row').length };
    })()`);
    if (state.panels >= 2 && state.hasFile && state.functions > 0) break;
    await sleep(1000);
  }
  console.log(`smoke: panels ${state?.panels}, file shown ${state?.hasFile}, functions ${state?.functions}`);
  if (!state || state.panels < 2) fail(`expected the list column and the work panel, found ${state?.panels} of 2`);
  if (!state?.hasFile) fail(`the window never showed ${name}`);
  if (!state || state.functions < 1) fail("the function list stayed empty");

  // Everything below goes by id and class, not by label: the interface language is a preference.
  // The About tab carries the triage sections.
  const triage = await ev(`["ab-built-h", "ab-cap-h", "ab-topf-h"].filter((id) => !document.getElementById(id))`);
  if (triage.length) fail(`the About tab lacks ${triage.join(", ")}`);

  // Each main tab opens and becomes the selected one.
  for (const tab of ["disasm", "graph", "pseudo", "hex", "overview"]) {
    await ev(`document.getElementById("tab-${tab}")?.click()`);
    await sleep(300);
    if (!(await ev(`document.getElementById("tab-${tab}")?.getAttribute("aria-selected") === "true"`))) fail(`the ${tab} tab did not open`);
  }

  // The preferences dialog opens from the settings menu and closes with Escape.
  await ev(`document.querySelector(".settings-btn")?.click()`);
  await sleep(300);
  await ev(`(() => {
    const head = document.querySelector('.sm-head[data-group="settings"]');
    if (head && head.getAttribute("aria-expanded") !== "true") head.click();
  })()`);
  await sleep(300);
  await ev(`document.querySelector('.sm-items [role="menuitem"]')?.click()`);
  await sleep(300);
  if (!(await ev(`!!document.querySelector(".modal.prefs")`))) fail("the preferences dialog did not open");
  await ev(`window.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }))`);
  await sleep(300);
  if (await ev(`!!document.querySelector(".modal.prefs")`)) fail("the preferences dialog did not close");
  console.log("smoke: triage, tabs and preferences checked");

  if (shot) {
    const s = await send("Page.captureScreenshot", { format: "png" });
    if (s.result?.data) writeFileSync(shot, Buffer.from(s.result.data, "base64"));
  }
  await sleep(500); // let late errors arrive
  for (const l of app.errors) fail(l);
  await app.close();
}

try {
  await main();
} catch (e) {
  fail(String(e.message ?? e));
}
// The app should leave by itself after being asked to close.
if (app) {
  const { left, requests } = await app.cleanup();
  if (!left) fail("the app did not exit after being asked to close");
  for (const url of requests) fail(`the app asked the network for ${url} by itself`);
  console.log(`smoke: network requests ${requests.length}`);
}
if (problems.length) {
  console.error("smoke: FAILED");
  for (const p of problems) console.error(`  - ${p}`);
  if (app?.output().trim()) console.error(`--- app output (tail) ---\n${app.output().slice(-3000)}`);
  process.exit(1);
}
console.log("smoke: ok");
