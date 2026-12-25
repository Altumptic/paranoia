#!/usr/bin/env node
// End-to-end smoke test for a built `paranoia` CLI binary across Windows, Linux and macOS.
//
//   node scripts/smoke-cli.mjs --bin target/release/paranoia --sample target/release/paranoia --version 0.10.0-rc.2
//
// Checks:
//   1. `--version` prints `paranoia <version>`
//   2. `info <sample>` succeeds and reports format/arch
//   3. `triage <sample> --json` returns valid JSON with toolchain, capabilities and top_functions
//   4. `query <sample> inventory` returns valid `paranoia-query/1` JSON
//   5. `query <sample> triage` returns valid JSON
//   6. `mcp --root <dir>` speaks clean JSON-RPC over stdio (initialize, tools/list, tools/call triage_summary)
//   7. `memory sync-export` + `memory sync-import` round-trip in an isolated temp PARANOIA_DATA_DIR
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";

const args = process.argv.slice(2);
const opt = (name) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
};
const binPath = opt("--bin");
const samplePath = opt("--sample");
const version = opt("--version");
if (!binPath || !samplePath || !version) {
  console.error("usage: smoke-cli.mjs --bin PATH --sample SAMPLE --version X.Y.Z");
  process.exit(2);
}

const bin = resolve(binPath);
const sample = resolve(samplePath);
if (!existsSync(bin)) throw new Error(`CLI binary not found: ${bin}`);
if (!existsSync(sample)) throw new Error(`sample binary not found: ${sample}`);

const dataDir = mkdtempSync(join(tmpdir(), "paranoia-cli-smoke-"));
const syncDir = join(dataDir, "kb-sync");
const env = { ...process.env, PARANOIA_DATA_DIR: dataDir };

function run(cliArgs) {
  const r = spawnSync(bin, cliArgs, { env, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  if (r.error) throw new Error(`spawn failed for "${cliArgs.join(" ")}": ${r.error.message}`);
  if (r.status !== 0) {
    throw new Error(`command failed (exit ${r.status}): paranoia ${cliArgs.join(" ")}\nstdout: ${r.stdout.slice(0, 800)}\nstderr: ${r.stderr.slice(0, 800)}`);
  }
  return r.stdout;
}

function checkMcp() {
  return new Promise((res, rej) => {
    const child = spawn(bin, ["mcp", "--root", dirname(sample)], { env, stdio: ["pipe", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    const msgs = [];
    const timer = setTimeout(() => {
      child.kill();
      rej(new Error(`MCP smoke test timed out\nstderr: ${stderr.slice(-800)}`));
    }, 30_000);

    child.stdout.on("data", (chunk) => {
      stdout += chunk.toString("utf8");
      let nl;
      while ((nl = stdout.indexOf("\n")) >= 0) {
        const line = stdout.slice(0, nl).trim();
        stdout = stdout.slice(nl + 1);
        if (!line) continue;
        try {
          msgs.push(JSON.parse(line));
        } catch (e) {
          clearTimeout(timer);
          child.kill();
          rej(new Error(`MCP printed non-JSON line to stdout: ${line.slice(0, 200)} (${e.message})`));
          return;
        }
        if (msgs.some((m) => m.id === 3)) {
          child.stdin.end();
        }
      }
    });
    child.stderr.on("data", (chunk) => (stderr += chunk.toString("utf8")));
    child.on("error", (e) => {
      clearTimeout(timer);
      rej(e);
    });
    child.on("exit", (code) => {
      clearTimeout(timer);
      if (code !== 0) {
        rej(new Error(`MCP exited with code ${code}\nstderr: ${stderr.slice(-800)}`));
        return;
      }
      const init = msgs.find((m) => m.id === 1);
      const list = msgs.find((m) => m.id === 2);
      const call = msgs.find((m) => m.id === 3);
      if (!init?.result?.serverInfo) return rej(new Error("MCP initialize missing serverInfo"));
      const tools = list?.result?.tools ?? [];
      if (!tools.some((t) => t.name === "triage_summary")) return rej(new Error("MCP tools/list missing triage_summary"));
      if (call?.error) return rej(new Error(`MCP triage_summary returned error: ${JSON.stringify(call.error)}`));
      if (!Array.isArray(call?.result?.content) || call.result.content.length === 0) {
        return rej(new Error("MCP triage_summary returned empty content"));
      }
      res(tools.length);
    });

    const send = (obj) => child.stdin.write(JSON.stringify(obj) + "\n");
    send({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "smoke-cli", version: "1.0.0" } } });
    send({ jsonrpc: "2.0", method: "notifications/initialized" });
    send({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} });
    send({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "triage_summary", arguments: { file: basename(sample) } } });
  });
}

try {
  // 1. --version
  const ver = run(["--version"]).trim();
  if (!ver.startsWith(`Terrako ${version}`)) throw new Error(`unexpected --version output: "${ver}" (expected prefix "Terrako ${version}")`);
  console.log(`smoke-cli: version ok (${ver})`);

  // A reader that closes our output early (`| head`) is not an error to print about.
  if (process.platform !== "win32") {
    const piped = spawnSync("sh", ["-c", '"$0" functions "$1" | head -n 1', bin, sample], { encoding: "utf8" });
    if (!piped.stdout.trim() || piped.stderr.trim()) throw new Error(`output closed early by head: ${piped.stderr}`);
    console.log("smoke-cli: closed output ok");
  }

  // 2. info
  const info = run(["info", sample]);
  if (!info.trim()) throw new Error("paranoia info produced empty output");
  console.log("smoke-cli: info ok");

  // 3. triage --json
  const triage = JSON.parse(run(["triage", sample, "--json"]));
  for (const key of ["toolchain", "capabilities", "top_functions"]) {
    if (!(key in triage)) throw new Error(`paranoia triage --json missing "${key}"`);
  }
  console.log(`smoke-cli: triage ok (caps=${triage.capabilities.length}, top_fns=${triage.top_functions.length})`);

  // 4. query inventory
  const inv = JSON.parse(run(["query", sample, "inventory"]));
  if (inv.format !== "paranoia-query/1") throw new Error(`unexpected query format: ${inv.format}`);
  console.log("smoke-cli: query inventory ok");

  // 5. query triage
  const qt = JSON.parse(run(["query", sample, "triage"]));
  if (!qt || typeof qt !== "object") throw new Error("query triage did not return a JSON object");
  console.log("smoke-cli: query triage ok");

  // 6. mcp stdio JSON-RPC
  const toolCount = await checkMcp();
  console.log(`smoke-cli: mcp ok (${toolCount} tools, clean JSON-RPC stdout)`);

  // 7. memory sync-export / sync-import round-trip
  run(["memory", "sync-export", syncDir]);
  run(["memory", "sync-import", syncDir]);
  console.log("smoke-cli: memory sync round-trip ok");

  console.log("smoke-cli: ok");
} finally {
  rmSync(dataDir, { recursive: true, force: true });
}
