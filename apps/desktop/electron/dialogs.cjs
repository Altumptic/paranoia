// Text of the native confirmation dialogs that follow the interface language, and the record of what the
// person has agreed to send. The main process owns the wording: the page only says which language.

const crypto = require("node:crypto");

const langOf = (lang) => (lang === "uk" ? "uk" : "en");

const TEXT = {
  en: {
    cancel: "Cancel",
    send: "Send",
    clearTitle: "Clear disclosure ledger",
    clearMessage: "Delete the AI assistant disclosure ledger?",
    clearDetail: "This removes assistant-ledger.jsonl from Terrako's local data folder. You will not be able to verify past requests afterwards.",
    clearButton: "Clear ledger",
    functionTitle: "Send function code",
    functionMessage: "Send this function to {host}?",
    functionDetail: "{chars} characters of decompiled code for “{name}” will leave this computer. {redaction}\n\nTerrako asks once per session for each host.",
    fileTitle: "Send a report about the whole file",
    fileMessage: "Send a report about “{name}” to {host}?",
    fileDetail:
      "This is data about the whole file, not one function: its name, format and toolchain, section names, imported API names, up to 15 of its most used strings and up to 15 function names with addresses ({chars} characters). Follow-up questions about the file send the report again. {redaction}\n\nTerrako asks once per session for each report and host.",
  },
  uk: {
    cancel: "Скасувати",
    send: "Надіслати",
    clearTitle: "Очищення журналу",
    clearMessage: "Видалити журнал переданого помічнику?",
    clearDetail: "Файл assistant-ledger.jsonl буде видалено з локальної теки даних Terrako. Після цього перевірити попередні запити не вдасться.",
    clearButton: "Очистити журнал",
    functionTitle: "Надсилання коду функції",
    functionMessage: "Надіслати цю функцію на {host}?",
    functionDetail: "Цей комп'ютер залишать {chars} символів декомпільованого коду функції «{name}». {redaction}\n\nTerrako питає один раз за сеанс для кожного вузла.",
    fileTitle: "Надсилання звіту про весь файл",
    fileMessage: "Надіслати звіт про «{name}» на {host}?",
    fileDetail:
      "Це дані про весь файл, а не про одну функцію: його назва, формат та інструменти збирання, назви секцій, назви імпортованих API, до 15 найуживаніших рядків і до 15 назв функцій з адресами ({chars} символів). Додаткові запитання про файл надсилають звіт знову. {redaction}\n\nTerrako питає один раз за сеанс для кожного звіту та вузла.",
  },
};

const fill = (s, p) => s.replace(/\{(\w+)\}/g, (m, k) => (k in p ? String(p[k]) : m));

function clearLedgerDialog(lang) {
  const t = TEXT[langOf(lang)];
  return { type: "warning", title: t.clearTitle, message: t.clearMessage, detail: t.clearDetail, buttons: [t.cancel, t.clearButton], defaultId: 0, cancelId: 0, noLink: true };
}

/** What a task sends: one function's code, or a report about the whole file. */
const scopeOf = (task) => (task === "triage" || task === "triageChat" ? "file" : "function");

function sendDialog({ lang, task, host, chars, name, redaction }) {
  const t = TEXT[langOf(lang)];
  const scope = scopeOf(task);
  const p = { host, chars, name: String(name ?? "").slice(0, 80), redaction };
  return {
    type: scope === "file" ? "warning" : "question",
    title: t[`${scope}Title`],
    message: fill(t[`${scope}Message`], p),
    detail: fill(t[`${scope}Detail`], p),
    buttons: [t.cancel, t.send],
    defaultId: 0,
    cancelId: 0,
    noLink: true,
  };
}

/** Agreement to send one function does not cover a whole-file report, and each report is agreed on its own.
 *  The report is told apart by its text, not the file's name: two samples can share a name. */
function createConsent() {
  const given = new Set();
  const key = (host, task, content) => JSON.stringify(scopeOf(task) === "file" ? [host, "file", crypto.createHash("sha256").update(String(content ?? "")).digest("hex")] : [host, "function"]);
  return {
    has: (host, task, content) => given.has(key(host, task, content)),
    add: (host, task, content) => void given.add(key(host, task, content)),
    clear: () => given.clear(),
  };
}

module.exports = { TEXT, clearLedgerDialog, sendDialog, scopeOf, createConsent };
