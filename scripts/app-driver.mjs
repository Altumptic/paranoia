// Starts the packaged desktop app and drives its window over the Chrome DevTools protocol: used by smoke-app.mjs and
// screenshots.mjs. The page itself has DevTools disabled, but the remote-debugging port is still served.
//
// On Linux run the callers under xvfb-run with sandbox: false (CI runners cannot give chrome-sandbox the setuid bit).
import { spawn } from "node:child_process";
import { existsSync, readdirSync, readFileSync, statSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** The app's executable inside an electron-builder "unpacked" directory. */
function findApp(d) {
  if (process.platform === "win32") return join(d, "Paranoia.exe");
  if (process.platform === "darwin") {
    const macos = join(d, "Paranoia.app", "Contents", "MacOS");
    return join(macos, readdirSync(macos)[0]);
  }
  // Linux: the Electron binary is by far the largest file at the top of the folder.
  const files = readdirSync(d).map((n) => join(d, n)).filter((p) => statSync(p).isFile());
  return files.sort((a, b) => statSync(b).size - statSync(a).size)[0];
}

/**
 * Starts the app in `dir` on a clean profile with `file` on its command line (none: the welcome screen) and attaches
 * to its window. Throws when no window appears before `deadline` (a time in ms).
 */
export async function launch({ dir, file, sandbox = true, deadline }) {
  const exe = findApp(resolve(dir));
  if (!existsSync(exe)) throw new Error(`no app at ${exe}`);
  const port = 9300 + Math.floor(Math.random() * 500);
  const profile = mkdtempSync(join(tmpdir(), "terrako-app-"));
  const netLog = join(profile, "net-log.json");
  const args = [`--remote-debugging-port=${port}`, `--user-data-dir=${profile}`, `--log-net-log=${netLog}`];
  if (!sandbox) args.push("--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage");
  if (file) args.push(resolve(file));
  const child = spawn(exe, args, { stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, PARANOIA_DATA_DIR: join(profile, "data") } });
  let output = "";
  child.stdout.on("data", (d) => (output += d));
  child.stderr.on("data", (d) => (output += d));
  let exited = null;
  child.on("exit", (code, sig) => (exited = { code, sig }));

  /**
   * Waits for the app to leave (`left`: it did so by itself), removes its profile and returns the web addresses it
   * asked for, from Chromium's own network log.
   */
  const cleanup = async () => {
    for (let i = 0; i < 20 && !exited; i++) await sleep(500);
    const left = !!exited;
    if (!left) child.kill(); // the only process ended by force is the one started above
    if (!existsSync(netLog)) throw new Error("the app wrote no network log");
    const requests = [...new Set(readFileSync(netLog, "utf8").match(/"(?:https?|wss?):\/\/[^" ]+(?=")/g) ?? [])].map((u) => u.slice(1));
    rmSync(profile, { recursive: true, force: true, maxRetries: 5 });
    return { left, requests };
  };

  try {
    let page;
    while (!page) {
      if (exited) throw new Error(`the app exited before showing a window (code ${exited.code}, signal ${exited.sig})\n${output.slice(-2000)}`);
      if (Date.now() > deadline) throw new Error("no window appeared before the timeout");
      try {
        page = (await (await fetch(`http://127.0.0.1:${port}/json`)).json()).find((t) => t.type === "page");
      } catch {
        /* not listening yet */
      }
      if (!page) await sleep(500);
    }
    const ws = new WebSocket(page.webSocketDebuggerUrl);
    await new Promise((res, rej) => {
      ws.onopen = res;
      ws.onerror = () => rej(new Error("could not attach to the window"));
    });
    let id = 0;
    const pending = new Map();
    /** Uncaught exceptions and console errors of the page. */
    const errors = [];
    ws.onmessage = (m) => {
      const d = JSON.parse(m.data);
      if (d.id && pending.has(d.id)) {
        pending.get(d.id)(d);
        pending.delete(d.id);
      } else if (d.method === "Runtime.exceptionThrown") {
        errors.push(`exception: ${d.params.exceptionDetails.text} ${(d.params.exceptionDetails.exception?.description ?? "").slice(0, 300)}`);
      } else if (d.method === "Runtime.consoleAPICalled" && d.params.type === "error") {
        errors.push(`console.error: ${d.params.args.map((a) => a.value ?? a.description).join(" ").slice(0, 300)}`);
      }
    };
    const send = (method, params = {}) =>
      new Promise((res) => {
        const i = ++id;
        pending.set(i, res);
        ws.send(JSON.stringify({ id: i, method, params }));
      });
    /** Evaluates an expression in the page. */
    const ev = async (expression) => {
      const r = await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
      if (r.result?.exceptionDetails) throw new Error(`page script failed: ${r.result.exceptionDetails.exception?.description ?? r.result.exceptionDetails.text}`);
      return r.result?.result?.value;
    };
    await send("Runtime.enable");

    /** Asks the whole browser to close; it never answers, because the connection goes away with it. */
    const close = async () => {
      ws.close();
      const meta = await (await fetch(`http://127.0.0.1:${port}/json/version`)).json();
      const control = new WebSocket(meta.webSocketDebuggerUrl);
      await new Promise((res) => {
        control.onopen = () => {
          control.send(JSON.stringify({ id: 1, method: "Browser.close" }));
          res();
        };
        control.onerror = res;
      });
    };
    return { exe, send, ev, errors, close, cleanup, output: () => output };
  } catch (e) {
    await cleanup().catch(() => {});
    throw e;
  }
}
