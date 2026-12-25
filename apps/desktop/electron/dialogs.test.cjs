const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const D = require("./dialogs.cjs");
const ai = require("./ai.cjs");

test("agreeing to send a function does not cover a whole-file report", () => {
  const c = D.createConsent();
  c.add("api.example.com", "explain", "code 1");
  assert.ok(c.has("api.example.com", "chat", "code 2"));
  assert.ok(!c.has("api.example.com", "triage", "report of a.exe"));
  c.add("api.example.com", "triage", "report of a.exe");
  assert.ok(c.has("api.example.com", "triageChat", "report of a.exe"));
  // Another file, even one with the same name, has another report.
  assert.ok(!c.has("api.example.com", "triage", "report of the other a.exe"));
  assert.ok(!c.has("other.example.com", "triage", "report of a.exe"));
  c.clear();
  assert.ok(!c.has("api.example.com", "explain", "code 1"));
  const main = fs.readFileSync(path.join(__dirname, "main.cjs"), "utf8");
  assert.match(main, /aiConsent\.has\(ep\.host, req\.task, req\.code\)/);
  assert.match(main, /aiConsent\.add\(ep\.host, req\.task, req\.code\)/);
});

test("the file report dialog describes a file report, in both languages", () => {
  const d = D.sendDialog({ lang: "en", task: "triage", host: "h", chars: 10, name: "a.exe", redaction: "R." });
  assert.match(d.detail, /whole file/);
  assert.match(d.detail, /strings/);
  assert.doesNotMatch(d.message, /function/);
  assert.match(D.sendDialog({ lang: "uk", task: "triage", host: "h", chars: 10, name: "a.exe", redaction: "" }).detail, /весь файл/);
  assert.match(D.clearLedgerDialog("uk").buttons[1], /Очистити/);
  assert.equal(D.clearLedgerDialog("fr").buttons[0], "Cancel");
});

test("both languages have the same keys and placeholders", () => {
  assert.deepEqual(Object.keys(D.TEXT.uk).sort(), Object.keys(D.TEXT.en).sort());
  const holes = (s) => [...s.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort();
  for (const k of Object.keys(D.TEXT.en)) assert.deepEqual(holes(D.TEXT.uk[k]), holes(D.TEXT.en[k]), k);
  assert.match(ai.redactionSummary(true, true, "uk"), /<str#N len=L>.*<ip#N>/);
  assert.match(ai.redactionSummary(false, false, "uk"), /вимкнено/);
});

test("the agent's ledger is not the assistant's ledger", () => {
  const p = ai.ledgerPaths("/data");
  assert.notEqual(p.agent, p.assistant);
  assert.equal(path.basename(p.assistant), "assistant-ledger.jsonl");
  const main = fs.readFileSync(path.join(__dirname, "main.cjs"), "utf8");
  assert.match(main, /ledgerPath: ai\.ledgerPaths\(dataDir\)\.agent/);
});
