// Quoting of the copyable agent commands (src/agentSnippets.ts). Where bash and PowerShell are installed
// the quoted words are also run through them.
// Run: node --test scripts/agent-snippets.test.mjs
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { transformSync } from "rolldown/utils";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const js = transformSync("agentSnippets.ts", readFileSync(join(root, "src", "agentSnippets.ts"), "utf8"), { lang: "ts" }).code;
const S = await import(`data:text/javascript;base64,${Buffer.from(js).toString("base64")}`);

const HOSTILE = ["a$(echo pwned).exe", "x;id", "a`id`b", "a&calc", "a|b", 'say "hi"', "it's", "curly\u2019;calc;\u2018", "$env:PATH", "%PATH%", "@args", "a,b", "(x)", "{y}", "C:\\Program Files\\t\\s.exe", "<path/to/samples>", "#c", "~/x", "*?[a]", ""];

/** The shell, or null where it is not installed (WSL's bash.exe does not count). */
function run(cmd, args) {
  try {
    return execFileSync(cmd, args, { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
  } catch {
    return null;
  }
}

test("bash and PowerShell quoting of hostile names", () => {
  assert.equal(S.quoteArg("bash", "x;id"), "'x;id'");
  assert.equal(S.quoteArg("bash", "$(id)"), "'$(id)'");
  assert.equal(S.quoteArg("bash", "it's"), "'it'\\''s'");
  assert.equal(S.quoteArg("bash", "a\nb"), "$'a\\x0ab'");
  assert.equal(S.quoteArg("powershell", "x;id"), "'x;id'");
  assert.equal(S.quoteArg("powershell", "a$(calc).exe"), "'a$(calc).exe'");
  assert.equal(S.quoteArg("powershell", "it\u2019s"), "'it\u2019\u2019s'");
  assert.equal(S.quoteArg("powershell", "--"), "'--'");
  assert.equal(S.quoteArg("powershell", "--root"), "--root");
  assert.equal(S.quoteArg("bash", "/usr/bin/paranoia"), "/usr/bin/paranoia");
});

test("bash reads every quoted word back unchanged", (t) => {
  if (process.platform === "win32" || run("bash", ["-c", "true"]) === null) return t.skip("no native bash");
  const words = [...HOSTILE, "new\nline", "esc\x1b[201~"];
  const out = run("bash", ["-c", `printf '%s\\0' ${words.map((w) => S.quoteArg("bash", w)).join(" ")}`]);
  assert.deepEqual(out.split("\0").slice(0, -1), words);
});

test("PowerShell reads every quoted word back unchanged", (t) => {
  const exe = ["pwsh", "powershell"].find((e) => run(e, ["-NoProfile", "-Command", "1"]) !== null);
  if (!exe) return t.skip("no PowerShell");
  const words = HOSTILE.filter((w) => w !== "");
  const script = `[Console]::OutputEncoding = [Text.Encoding]::UTF8; function Show { foreach ($a in $args) { [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([string]$a)) } }; Show ${words.map((w) => S.quoteArg("powershell", w)).join(" ")}`;
  const out = run(exe, ["-NoProfile", "-EncodedCommand", Buffer.from(script, "utf16le").toString("base64")]);
  assert.deepEqual(out.trim().split(/\r?\n/).map((l) => Buffer.from(l, "base64").toString("utf8")), words);
});

test("PowerShell query lines use the call operator; bash lines do not", () => {
  const ps = S.reaCommands("powershell", "C:\\Program Files\\Terrako\\paranoia.exe", "C:\\s\\a$(calc).exe");
  const queries = ps.split("\n").filter((l) => l.includes(" query "));
  assert.equal(queries.length, 6);
  for (const l of queries) assert.ok(l.startsWith("& 'C:\\Program Files\\Terrako\\paranoia.exe' query 'C:\\s\\a$(calc).exe' "), l);
  assert.ok(ps.includes("$env:REA_PARANOIA_COMMAND = 'C:\\Program Files\\Terrako\\paranoia.exe'"));
  const sh = S.reaCommands("bash", "/opt/a b/paranoia", "/tmp/x;id/s");
  assert.ok(sh.includes("\n'/opt/a b/paranoia' query '/tmp/x;id/s' info"));
  assert.ok(sh.includes("export REA_PARANOIA_COMMAND='/opt/a b/paranoia'"));
});

test("Claude Code command quotes the root folder", () => {
  assert.equal(S.claudeCodeCommand("bash", "paranoia", ["mcp", "--root", "/x/$(id)"]), "claude mcp add paranoia -- paranoia mcp --root '/x/$(id)'");
  assert.equal(S.claudeCodeCommand("powershell", "paranoia", ["mcp", "--root", "D:\\a;b"]), "claude mcp add paranoia '--' paranoia mcp --root 'D:\\a;b'");
});

test("a typed command path survives a refresh", () => {
  assert.equal(S.nextCliPath("C:\\my\\paranoia.exe", true, "paranoia.exe"), "C:\\my\\paranoia.exe");
  assert.equal(S.nextCliPath("paranoia", false, "/usr/bin/paranoia"), "/usr/bin/paranoia");
  assert.equal(S.nextCliPath("", true, "/usr/bin/paranoia"), "/usr/bin/paranoia");
});
