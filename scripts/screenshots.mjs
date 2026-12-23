// Takes the pictures of the README, the walkthrough (docs/WALKTHROUGH.md) and the launch kit from the PACKAGED desktop
// app, doing in it what the walkthrough describes. Linux with X11 only: the app's own file dialog is driven with xdotool.
//
//   node scripts/screenshots.mjs --dir apps/desktop/out/linux-unpacked --old gzip-1.12-1ubuntu3 --new gzip-1.12-1ubuntu3.2
//
//   xvfb-run -a -s "-screen 0 1600x1000x24" sh -c 'openbox & node scripts/screenshots.mjs …'   (without a display)
//
// --old and --new are /usr/bin/gzip from the two Ubuntu 24.04 packages of the walkthrough; other files are refused, so
// the pictures always match the text. The pictures are 1440x900 at twice the resolution, in docs/screenshots.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { basename, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { launch, sleep } from "./app-driver.mjs";

const args = process.argv.slice(2);
const opt = (name) => (args.includes(name) ? args[args.indexOf(name) + 1] : undefined);
const [dir, oldFile, newFile] = ["--dir", "--old", "--new"].map(opt);
if (!dir || !oldFile || !newFile) {
  console.error("usage: screenshots.mjs --dir UNPACKED_DIR --old GZIP --new GZIP");
  process.exit(2);
}
const SHA256 = { old: "99873309b1f3197f3b4e6014c9c32b0c3ed75a3c66eeaaf42833be3941d28b17", new: "afea077ce127d4fa9ad410d3066ba2b54dea19c0b44f04adf56c72d5f7b7a9bb" };
for (const [which, file] of [["old", oldFile], ["new", newFile]]) {
  const sum = createHash("sha256").update(readFileSync(file)).digest("hex");
  if (sum !== SHA256[which]) throw new Error(`${file}: SHA-256 is ${sum}, the walkthrough uses ${SHA256[which]}`);
}

const out = join(fileURLToPath(new URL("..", import.meta.url)), "docs/screenshots");
mkdirSync(out, { recursive: true });

/** One run of the app on a clean profile, with this theme and language. */
async function session(theme, lang, steps) {
  const app = await launch({ dir, sandbox: false, deadline: Date.now() + 60_000 });
  const { ev, send } = app;
  const until = async (what, expression) => {
    for (let i = 0; i < 100; i++) {
      if (await ev(expression)) return;
      await sleep(200);
    }
    throw new Error(`waited 20 s for ${what}`);
  };
  const click = async (selector, text) => {
    const found = await ev(`(() => {
      const e = [...document.querySelectorAll(${JSON.stringify(selector)})].find((e) => ${JSON.stringify(text ?? "")} === "" || e.textContent.includes(${JSON.stringify(text ?? "")}));
      e?.click();
      return !!e;
    })()`);
    if (!found) throw new Error(`nothing to click: ${selector} ${text ?? ""}`);
    await sleep(600);
  };
  const KEYS = { Escape: 27, Enter: 13 };
  const ui = {
    ev,
    until,
    click,
    /** A key press; `modifiers` as in the DevTools protocol (2 is Ctrl). */
    async key(key, modifiers = 0) {
      const k = { key, code: key.length === 1 ? `Key${key.toUpperCase()}` : key, windowsVirtualKeyCode: KEYS[key] ?? key.toUpperCase().charCodeAt(0), modifiers };
      await send("Input.dispatchKeyEvent", { type: "keyDown", ...k, ...(key.length === 1 && !modifiers ? { text: key } : key === "Enter" ? { text: "\\r" } : {}) });
      await send("Input.dispatchKeyEvent", { type: "keyUp", ...k });
      await sleep(500);
    },
    async type(text) {
      await send("Input.insertText", { text });
      await sleep(500);
    },
    /** A command of the settings menu. */
    async command(group, label) {
      await click(".settings-btn");
      if (!(await ev(`document.querySelector('.sm-head[data-group="${group}"]').getAttribute("aria-expanded") === "true"`))) await click(`.sm-head[data-group="${group}"]`);
      await click('.sm-items [role^="menuitem"]', label);
    },
    /** Goes to an address or name through the search box. */
    async go(to) {
      await ui.key("k", 2);
      await ui.type(to);
      await ui.key("Enter");
      await sleep(900);
    },
    /** Renames a function with its Rename button. */
    async name(from, to) {
      await ui.go(from);
      await click("button", "Rename");
      await until("the rename dialog", `!!document.querySelector("#edit-title")`);
      await ev(`document.querySelector("#edit-title ~ input").select()`);
      await ui.type(to);
      await ui.key("Enter");
      await ui.until(`the name ${to}`, `document.body.innerText.includes(${JSON.stringify(to)})`);
    },
    tab: async (id) => (await click(`#tab-${id}`), await sleep(900)),
    /** Answers the system's file dialog. */
    async chooseFile(path) {
      await sleep(1500);
      const x = (...a) => execFileSync("xdotool", a, { stdio: ["ignore", "ignore", "inherit"] });
      x("key", "ctrl+l");
      x("type", "--delay", "15", resolve(path));
      await sleep(400);
      x("key", "alt+o"); // the Open button; Return cancels the dialog here
    },
    /** Opens a file with Ctrl O and waits for its functions. */
    async open(path) {
      await ui.key("o", 2);
      await ui.chooseFile(path);
      await until(`the functions of ${path}`, `document.querySelectorAll(".fn-row").length > 5 && document.body.innerText.includes(${JSON.stringify(basename(path))})`);
      await sleep(800);
    },
    async shot(name) {
      await ev(`document.activeElement?.blur()`);
      await sleep(400);
      const r = await send("Page.captureScreenshot", { format: "png" });
      writeFileSync(join(out, `${name}.png`), Buffer.from(r.result.data, "base64"));
      console.log(`${name}.png`);
    },
  };
  let failure = null;
  try {
    await send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 2, mobile: false });
    // As the preferences store them.
    await ev(`localStorage.setItem("paranoia.theme", "${theme}"); localStorage.setItem("paranoia.prefs", JSON.stringify({ lang: "${lang}" })); location.reload()`);
    await sleep(1500);
    await steps(ui);
    if (app.errors.length) throw new Error(app.errors.join("\\n"));
  } catch (e) {
    failure = e;
    await ui.shot("failed").catch(() => {});
  }
  await app.close();
  await app.cleanup();
  if (failure) throw failure;
}

// The README: the main screens, on the patched file.
await session("light", "en", async (ui) => {
  await ui.shot("welcome-light");
  await ui.open(newFile);
  await ui.go("sub_B5C0");
  await ui.tab("disasm");
  await ui.shot("listing-light");
});
await session("dark", "en", async (ui) => {
  await ui.open(newFile);
  await ui.shot("overview-dark");
  await ui.go("sub_5E80");
  await ui.tab("graph");
  await ui.shot("graph-dark");
  await ui.tab("pseudo");
  await ui.shot("pseudocode-dark");
  await ui.tab("hex");
  await ui.shot("bytes-dark");
  await ui.click(".settings-btn");
  await ui.shot("settings-menu-dark");
  await ui.key("Escape");
  await ui.command("settings", "Preferences");
  await ui.shot("preferences-dark");
});
// The interface as it starts: Ukrainian.
await session("light", "uk", async (ui) => {
  await ui.open(newFile);
  await ui.shot("overview-uk-light");
});

// The walkthrough.
await session("light", "en", async (ui) => {
  await ui.open(oldFile);
  await ui.shot("walkthrough-1-about");
  await ui.command("analysis", "Compare with another file");
  await ui.chooseFile(newFile);
  await ui.until("the comparison", `!!document.querySelector(".cmp-row")`);
  await ui.shot("walkthrough-2-compare");
  await ui.click(".cmp-row", "sub_B7F0");
  await ui.until("both sides", `document.querySelectorAll(".cmp-code").length === 2`);
  // To the lines only the new file has: the two arrays are cleared there.
  await ui.ev(`document.querySelectorAll(".cmp-code").forEach((c) => {
    const line = [...c.querySelectorAll(".cmp-line")].find((l) => /punpcklwd/.test(l.textContent));
    c.scrollTop = line.offsetTop - c.offsetTop - 40;
  })`);
  await ui.shot("walkthrough-3-side-by-side");
  await ui.click(".cmp-modal .modal-actions .btn", "Close");

  // Names in the old file, kept in function memory.
  await ui.name("sub_B7F0", "unlzh");
  await ui.name("sub_D300", "unlzw");
  await ui.command("analysis", "Function memory");
  await ui.click(".mem-modal .btn", "Learn this file");
  await ui.key("Escape");

  // The new file: the names from memory, then who else uses one of the arrays.
  await ui.open(newFile);
  await ui.command("analysis", "Function memory");
  await ui.click(".mem-modal .btn", "Recognise");
  await ui.until("recognised functions", `document.querySelector(".mem-modal").textContent.includes("unlzh")`);
  await ui.shot("walkthrough-4-recognised");
  await ui.click(".mem-modal .btn", "Apply");
  await ui.key("Escape");
  await ui.go("0x7DE40");
  await ui.until("the references", `document.body.innerText.includes("References to this address")`);
  await ui.shot("walkthrough-5-shared-array");
});
