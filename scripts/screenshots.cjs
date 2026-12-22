// Takes the README screenshots from the browser build, so they always show the current interface.
//
//   CI (frontend job, workflow_dispatch) runs it under xvfb. By hand: build apps/desktop, serve apps/desktop/dist with a
//   sample binary at /sample.bin, then
//   electron scripts/screenshots.cjs http://127.0.0.1:4173 docs/screenshots
//
// The window is shown (under xvfb on CI): a hidden window cannot be captured. Electron is used only as a browser here: the page is the same one the browser build serves.
// Each shot sets the theme and the language (Ukrainian), opens the sample, goes to a view and saves a 1440x900 PNG.
// Selectors are the stable ids and roles of the interface: #tab-<view>, .fn-row, .settings-btn, .sm-head[data-group], not the labels.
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

/** Opens a centre tab by its stable id (overview, disasm, graph, pseudo, hex), whatever the interface language. */
async function tab(win, id) {
  await js(win, `document.getElementById("tab-${id}")?.click();`);
  await sleep(1500);
}

async function js(win, code) {
  return win.webContents.executeJavaScript(`(async () => { ${code} })()`);
}

/** Starts a clean page with this theme; the interface language is set through the preferences key (Ukrainian by default). */
async function fresh(win, theme, lang = "uk") {
  await win.loadURL(url);
  await js(win, `localStorage.setItem("paranoia.theme", "${theme}"); localStorage.setItem("paranoia.prefs", JSON.stringify({ lang: "${lang}" }));`);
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

/** Goes to a function of moderate size (8 - 30 blocks) that other code calls, so the graph, the C view and the right column all have content. The row tooltip holds the counts in either language. */
async function pickFunction(win) {
  // The list is virtualised, so it is scrolled a screen at a time until a fitting row is mounted.
  await js(win, `
    let good = null;
    const list = document.querySelector(".fn-row").closest(".side-body") || document.querySelector(".side-body");
    const scroller = [list, ...list.querySelectorAll("*")].find((e) => e.scrollHeight > e.clientHeight + 40) || list;
    const calls = (r) => +(((/посилань: (\\d+)/.exec(r.title) || /(\\d+) xrefs/.exec(r.title)) || [])[1] || 0);
    const size = (r) => +(((/блоків: (\\d+)/.exec(r.title) || /(\\d+) blocks/.exec(r.title)) || [])[1] || 0);
    for (let i = 0; i < 40 && !good; i++) {
      good = [...document.querySelectorAll(".fn-row")].find((r) => size(r) >= 8 && size(r) <= 30 && calls(r) > 0);
      if (!good) {
        scroller.scrollTop += scroller.clientHeight;
        await new Promise((r) => setTimeout(r, 150));
      }
    }
    (good || document.querySelector(".fn-row")).click();
  `);
  await sleep(900);
}

/** Opens the settings menu in the header (the group with the first command is already expanded). */
async function openSettingsMenu(win) {
  await js(win, `document.querySelector(".settings-btn").click();`);
  await sleep(500);
}

/** Opens the preferences dialog from the "settings" group of the settings menu. */
async function openPreferences(win) {
  await openSettingsMenu(win);
  await js(win, `
    const head = document.querySelector('.sm-head[data-group="settings"]');
    if (head.getAttribute("aria-expanded") !== "true") head.click(); // a click on an open group would close it
    await new Promise((r) => setTimeout(r, 300));
    document.querySelector('.sm-items [role="menuitem"]').click();
  `);
  await sleep(700);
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
    // Welcome screen, light theme.
    await fresh(win, "light");
    await shot(win, "welcome-light.png");

    // Dark theme, the main screens: Про файл, Код, Схема, Як на C, Байти.
    await fresh(win, "dark");
    await open(win);
    await tab(win, "overview");
    await shot(win, "overview-dark.png");
    await pickFunction(win);
    await tab(win, "disasm");
    await shot(win, "listing-dark.png");
    await tab(win, "graph");
    await shot(win, "graph-dark.png");
    await tab(win, "pseudo");
    await shot(win, "pseudocode-dark.png");
    await tab(win, "hex");
    await shot(win, "bytes-dark.png");

    // The settings menu (every command of the old menu bar) and the preferences dialog (language, theme, sizes).
    await tab(win, "disasm");
    await openSettingsMenu(win);
    await shot(win, "settings-menu-dark.png");
    await key(win, "Escape");
    await openPreferences(win);
    await shot(win, "preferences-dark.png");

    // One light shot of the code screen.
    await fresh(win, "light");
    await open(win);
    await pickFunction(win);
    await tab(win, "disasm");
    await shot(win, "listing-light.png");
  } catch (e) {
    log("error", e && e.stack);
    process.exitCode = 1;
  }
  app.quit();
});
