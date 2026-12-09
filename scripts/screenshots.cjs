// Takes the README screenshots from the browser build, so they always show the current interface.
//
//   CI (frontend job, workflow_dispatch) runs it under xvfb. By hand: build apps/desktop, serve apps/desktop/dist with a
//   sample binary at /sample.bin, then
//   electron scripts/screenshots.cjs http://127.0.0.1:4173 docs/screenshots
//
// The window is shown (under xvfb on CI): a hidden window cannot be captured. Electron is used only as a browser here: the page is the same one the browser build serves.
// Each shot sets the theme, opens the sample, goes to a view and saves a 1440x900 PNG.
const { app, BrowserWindow } = require("electron");
const fs = require("node:fs");
const path = require("node:path");

const [url, outDir] = process.argv.slice(-2);
const LOG = path.join(process.env.TEMP || ".", "paranoia-shots.log");
const log = (...a) => fs.appendFileSync(LOG, a.map(String).join(" ") + "\n");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function key(win, keyCode, modifiers = []) {
  win.webContents.sendInputEvent({ type: "keyDown", keyCode, modifiers });
  if (keyCode.length === 1) win.webContents.sendInputEvent({ type: "char", keyCode, modifiers });
  win.webContents.sendInputEvent({ type: "keyUp", keyCode, modifiers });
  await sleep(700);
}

/** Clicks the centre tab with this label (Overview, Disassembly, Graph, Pseudocode, ...). */
async function tab(win, label) {
  await js(win, `[...document.querySelectorAll("button")].find((b) => b.textContent.trim() === ${JSON.stringify(label)})?.click();`);
  await sleep(1500);
}

async function js(win, code) {
  return win.webContents.executeJavaScript(`(async () => { ${code} })()`);
}

async function fresh(win, theme) {
  await win.loadURL(url);
  await js(win, `localStorage.setItem("paranoia.theme", "${theme}"); localStorage.removeItem("paranoia.prefs");`);
  await win.loadURL(url);
  await sleep(1200);
}

async function open(win) {
  await js(win, `
    const buf = await (await fetch("/sample.bin")).arrayBuffer();
    const dt = new DataTransfer();
    dt.items.add(new File([buf], "gzip", { type: "application/octet-stream" }));
    const target = document.querySelector("main button") || document.body;
    for (const type of ["dragenter", "dragover", "drop"]) target.dispatchEvent(new DragEvent(type, { dataTransfer: dt, bubbles: true, cancelable: true }));
  `);
  for (let i = 0; i < 60; i++) {
    await sleep(500);
    if (await js(win, `return document.querySelectorAll(".fn-row").length > 5`)) break;
  }
  await sleep(800);
}

/** Goes to a function of moderate size (12 – 40 blocks), so the graph and pseudocode fit the window. */
async function pickFunction(win) {
  await js(win, `
    const sortBtn = document.querySelector('button[title="Change sort order"]');
    for (let i = 0; i < 4 && sortBtn && !/xrefs/.test(sortBtn.textContent); i++) { sortBtn.click(); await new Promise(r => setTimeout(r, 150)); }
    const rows = [...document.querySelectorAll(".fn-row")];
    const blocks = (r) => +((/(\\d+) blocks/.exec(r.title) || [])[1] || 0);
    const good = rows.find((r) => blocks(r) >= 8 && blocks(r) <= 30) || rows.sort((a, b) => blocks(b) - blocks(a))[0];
    good.click();
  `);
  await sleep(900);
}

async function shot(win, name) {
  await js(win, `document.activeElement && document.activeElement.blur && document.activeElement.blur();`);
  await sleep(300);
  // The DevTools protocol renders the page itself, which works without a GPU (capturePage does not under xvfb).
  const { data } = await win.webContents.debugger.sendCommand("Page.captureScreenshot", { format: "png" });
  const png = Buffer.from(data, "base64");
  fs.writeFileSync(path.join(outDir, name), png);
  log("saved", name, `${png.readUInt32BE(16)}x${png.readUInt32BE(20)}`);
}

app.disableHardwareAcceleration();

app.whenReady().then(async () => {
  const win = new BrowserWindow({ width: 1440, height: 900, show: true, useContentSize: true, webPreferences: { backgroundThrottling: false } });
  win.webContents.debugger.attach("1.3");
  try {
    await fresh(win, "light");
    await shot(win, "welcome-light.png");

    await fresh(win, "dark");
    await open(win);
    await tab(win, "Overview");
    await shot(win, "overview-dark.png");
    await pickFunction(win);
    await tab(win, "Graph");
    await shot(win, "graph-dark.png");
    await tab(win, "Pseudocode");
    await shot(win, "pseudocode-dark.png");

    await fresh(win, "light");
    await open(win);
    await pickFunction(win);
    await tab(win, "Disassembly");
    await shot(win, "listing-light.png");

    await fresh(win, "dark");
    await open(win);
    await js(win, `
      const help = [...document.querySelectorAll('[role="menuitem"]')].find((m) => m.textContent.trim() === "Help");
      help.click(); await new Promise(r => setTimeout(r, 300));
      [...document.querySelectorAll("*")].find((e) => e.children.length === 0 && e.textContent.trim() === "About Paranoia").click();
      await new Promise(r => setTimeout(r, 400));
      [...document.querySelectorAll('[role="tab"]')].find((t) => t.textContent.trim() === "Standards").click();
    `);
    await sleep(600);
    await shot(win, "about-standards-dark.png");
  } catch (e) {
    log("error", e && e.stack);
    process.exitCode = 1;
  }
  app.quit();
});
