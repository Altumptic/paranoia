import { AlertTriangle, Check, Copy, Plug, RefreshCw, ShieldCheck } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";

import { desktop, type AgentStatus } from "../engine/client";
import { useStore } from "../store";
import { useModal } from "./useModal";

type ClientTab = "rea" | "claude-code" | "json" | "opencode-codex";

const TABS: { id: ClientTab; label: string }[] = [
  { id: "rea", label: "REA" },
  { id: "claude-code", label: "Claude Code" },
  { id: "json", label: "Claude Desktop / Cursor / Gemini" },
  { id: "opencode-codex", label: "OpenCode / Codex" },
];

function parentDir(filePath: string | null): string {
  if (!filePath) return "<path/to/samples>";
  const idx = Math.max(filePath.lastIndexOf("\\"), filePath.lastIndexOf("/"));
  return idx > 0 ? filePath.slice(0, idx) : filePath;
}

function quoteShell(arg: string): string {
  if (!/[\s"'$`]/.test(arg)) return arg;
  return `"${arg.replace(/"/g, '\\"')}"`;
}

function tomlString(s: string): string {
  return JSON.stringify(s);
}

/** Assistant → Connect REA / MCP…: configures external AI agents and REA with safe defaults. */
export function AgentConnectDialog() {
  const open = useStore((s) => s.agentConnectOpen);
  const currentPath = useStore((s) => s.path);
  const toast = useStore((s) => s.toast);
  const close = () => useStore.getState().set("agentConnectOpen", false);

  const [tab, setTab] = useState<ClientTab>("rea");
  const [status, setStatus] = useState<AgentStatus | null>(null);
  const [cliPath, setCliPath] = useState("paranoia");
  const [rootDir, setRootDir] = useState("<path/to/samples>");
  const [redactStrings, setRedactStrings] = useState(true);
  const [redactIps, setRedactIps] = useState(true);
  const [useLedger, setUseLedger] = useState(true);
  const [useMemory, setUseMemory] = useState(true);
  const [useWorkspace, setUseWorkspace] = useState(false);
  const [allowWrites, setAllowWrites] = useState(false);
  const [copied, setCopied] = useState<string | null>(null);

  const ref = useRef<HTMLDivElement>(null);
  useModal(ref, open);

  const refresh = useCallback(async () => {
    if (!desktop?.agent) return;
    try {
      const s = await desktop.agent.status();
      setStatus(s);
      if (s.paranoiaPath) setCliPath(s.paranoiaPath);
    } catch {
      /* leave manual path */
    }
  }, []);

  useEffect(() => {
    if (!open) return;
    setRootDir(parentDir(currentPath));
    void refresh();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") close();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, currentPath, refresh]);

  if (!open) return null;

  const isWin = desktop?.platform === "win32";
  const sep = isWin ? "\\" : "/";
  const ledgerFile = status?.ledgerPath ?? `${rootDir}${sep}agent-ledger.jsonl`;

  const mcpArgs: string[] = ["mcp", "--root", rootDir];
  if (redactStrings) mcpArgs.push("--redact-strings");
  if (redactIps) mcpArgs.push("--redact-ips");
  if (useLedger) mcpArgs.push("--ledger", ledgerFile);
  if (useMemory) mcpArgs.push("--memory");
  if (useWorkspace) mcpArgs.push("--workspace");
  if (allowWrites) mcpArgs.push("--allow-writes");

  const reaSnippet = isWin
    ? [
        `$env:REA_PARANOIA_COMMAND = ${JSON.stringify(cliPath)}`,
        `$env:REA_ANALYSIS_PROVIDER = "paranoia"`,
        `rea doctor --provider paranoia`,
        ``,
        `# Quick queries (paranoia-query/1)`,
        `${quoteShell(cliPath)} query ${quoteShell(currentPath ?? `${rootDir}\\sample.exe`)} info`,
        `${quoteShell(cliPath)} query ${quoteShell(currentPath ?? `${rootDir}\\sample.exe`)} triage`,
        `${quoteShell(cliPath)} query ${quoteShell(currentPath ?? `${rootDir}\\sample.exe`)} inventory`,
        `${quoteShell(cliPath)} query ${quoteShell(currentPath ?? `${rootDir}\\sample.exe`)} cfg 0x401000`,
        `${quoteShell(cliPath)} query ${quoteShell(currentPath ?? `${rootDir}\\sample.exe`)} bytes 0x401000 64`,
        `${quoteShell(cliPath)} query ${quoteShell(currentPath ?? `${rootDir}\\sample.exe`)} types`,
      ].join("\n")
    : [
        `export REA_PARANOIA_COMMAND=${quoteShell(cliPath)}`,
        `export REA_ANALYSIS_PROVIDER=paranoia`,
        `rea doctor --provider paranoia`,
        ``,
        `# Quick queries (paranoia-query/1)`,
        `${quoteShell(cliPath)} query ${quoteShell(currentPath ?? `${rootDir}/sample`)} info`,
        `${quoteShell(cliPath)} query ${quoteShell(currentPath ?? `${rootDir}/sample`)} triage`,
        `${quoteShell(cliPath)} query ${quoteShell(currentPath ?? `${rootDir}/sample`)} inventory`,
        `${quoteShell(cliPath)} query ${quoteShell(currentPath ?? `${rootDir}/sample`)} cfg 0x401000`,
        `${quoteShell(cliPath)} query ${quoteShell(currentPath ?? `${rootDir}/sample`)} bytes 0x401000 64`,
        `${quoteShell(cliPath)} query ${quoteShell(currentPath ?? `${rootDir}/sample`)} types`,
      ].join("\n");

  const claudeCodeSnippet = `claude mcp add paranoia -- ${[quoteShell(cliPath), ...mcpArgs.map(quoteShell)].join(" ")}`;

  const jsonSnippet = JSON.stringify(
    {
      mcpServers: {
        paranoia: {
          command: cliPath,
          args: mcpArgs,
        },
      },
    },
    null,
    2,
  );

  const opencodeSnippet = JSON.stringify(
    {
      mcp: {
        servers: {
          paranoia: {
            type: "local",
            command: [cliPath, ...mcpArgs],
          },
        },
      },
    },
    null,
    2,
  );

  const codexSnippet = [
    `[mcp_servers.paranoia]`,
    `command = ${tomlString(cliPath)}`,
    `args = [${mcpArgs.map(tomlString).join(", ")}]`,
  ].join("\n");

  const copyText = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(id);
      toast("Copied configuration to clipboard", "success");
      setTimeout(() => setCopied((c) => (c === id ? null : c)), 2000);
    } catch {
      toast("Could not copy to clipboard", "error");
    }
  };

  return (
    <div className="modal-veil" onMouseDown={close}>
      <div
        ref={ref}
        className="modal agent-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="agent-title"
        onMouseDown={(e) => e.stopPropagation()}
      >
        <div className="agent-head">
          <h2 className="modal-title" id="agent-title">
            <Plug size={16} aria-hidden="true" /> Connect REA &amp; MCP agents
          </h2>
          {desktop?.agent && (
            <button type="button" className="btn sm" onClick={() => void refresh()} aria-label="Refresh CLI status">
              <RefreshCw size={13} aria-hidden="true" /> Refresh
            </button>
          )}
        </div>

        <p className="muted small">
          Paranoia exposes a local-only engine over <code>paranoia query</code> (for REA) and <code>paranoia mcp</code> (for Claude Code, Cursor, Gemini CLI,
          OpenCode and Codex). Nothing leaves your machine unless the agent sends tool output to a hosted model.
        </p>

        {status && (
          <div className="agent-status-row">
            <span className={`triage-pill ${status.paranoiaFound ? "ok" : "warn"}`}>
              {status.paranoiaFound ? <ShieldCheck size={12} aria-hidden="true" /> : <AlertTriangle size={12} aria-hidden="true" />}
              {status.paranoiaFound ? "paranoia CLI found" : "paranoia CLI not found on PATH"}
            </span>
            <span className={`triage-pill ${status.reaFound ? "ok" : "info"}`}>
              {status.reaFound ? "REA found on PATH" : "REA not detected (install via npx rea-agents setup)"}
            </span>
          </div>
        )}

        <div className="agent-fields">
          <label className="agent-field">
            <span className="small muted">paranoia executable path</span>
            <input className="input mono" value={cliPath} onChange={(e) => setCliPath(e.target.value)} spellCheck={false} />
          </label>
          <label className="agent-field">
            <span className="small muted">Allowed samples directory (--root)</span>
            <input className="input mono" value={rootDir} onChange={(e) => setRootDir(e.target.value)} spellCheck={false} />
          </label>
        </div>

        <div className="agent-toggles">
          <label className="ai-check">
            <input type="checkbox" checked={redactStrings} onChange={(e) => setRedactStrings(e.target.checked)} />
            <span>Redact strings (<code>--redact-strings</code>)</span>
          </label>
          <label className="ai-check">
            <input type="checkbox" checked={redactIps} onChange={(e) => setRedactIps(e.target.checked)} />
            <span>Redact IP-like constants (<code>--redact-ips</code>)</span>
          </label>
          <label className="ai-check">
            <input type="checkbox" checked={useLedger} onChange={(e) => setUseLedger(e.target.checked)} />
            <span>Record disclosure ledger (<code>--ledger</code>)</span>
          </label>
          <label className="ai-check">
            <input type="checkbox" checked={useMemory} onChange={(e) => setUseMemory(e.target.checked)} />
            <span>Enable function memory (<code>--memory</code>)</span>
          </label>
          <label className="ai-check">
            <input type="checkbox" checked={useWorkspace} onChange={(e) => setUseWorkspace(e.target.checked)} />
            <span>Share desktop workspace (<code>--workspace</code>; close app first)</span>
          </label>
          <label className="ai-check">
            <input type="checkbox" checked={allowWrites} onChange={(e) => setAllowWrites(e.target.checked)} />
            <span>Allow write tools (<code>--allow-writes</code>)</span>
          </label>
        </div>

        {allowWrites && (
          <div className="ai-warn" role="alert">
            <AlertTriangle size={14} aria-hidden="true" />
            <span>Write tools let the agent rename functions, edit comments, set prototypes and variable types. Keep off for untrusted samples.</span>
          </div>
        )}

        <div className="pref-tabs" role="tablist" aria-label="Agent clients">
          {TABS.map((t) => (
            <button
              key={t.id}
              type="button"
              role="tab"
              aria-selected={tab === t.id}
              className={`pref-tab${tab === t.id ? " on" : ""}`}
              onClick={() => setTab(t.id)}
            >
              {t.label}
            </button>
          ))}
        </div>

        {tab === "rea" && (
          <SnippetBlock
            id="rea"
            title="REA provider configuration & query commands"
            code={reaSnippet}
            copied={copied}
            onCopy={copyText}
          />
        )}
        {tab === "claude-code" && (
          <SnippetBlock id="claude-code" title="Add to Claude Code" code={claudeCodeSnippet} copied={copied} onCopy={copyText} />
        )}
        {tab === "json" && (
          <SnippetBlock
            id="json"
            title="claude_desktop_config.json / ~/.cursor/mcp.json / ~/.gemini/settings.json"
            code={jsonSnippet}
            copied={copied}
            onCopy={copyText}
          />
        )}
        {tab === "opencode-codex" && (
          <div className="agent-stack">
            <SnippetBlock id="opencode" title="OpenCode (opencode.json)" code={opencodeSnippet} copied={copied} onCopy={copyText} />
            <SnippetBlock id="codex" title="Codex (~/.codex/config.toml)" code={codexSnippet} copied={copied} onCopy={copyText} />
          </div>
        )}

        <div className="modal-actions">
          <span className="muted small">Esc to close</span>
          <button type="button" className="btn sm primary" onClick={close}>
            Done
          </button>
        </div>
      </div>
    </div>
  );
}

function SnippetBlock({
  id,
  title,
  code,
  copied,
  onCopy,
}: {
  id: string;
  title: string;
  code: string;
  copied: string | null;
  onCopy: (id: string, text: string) => void;
}) {
  return (
    <div className="agent-snippet">
      <div className="agent-snippet-head">
        <span className="small muted">{title}</span>
        <button type="button" className="btn sm" onClick={() => void onCopy(id, code)}>
          {copied === id ? <Check size={12} aria-hidden="true" /> : <Copy size={12} aria-hidden="true" />}
          {copied === id ? "Copied" : "Copy"}
        </button>
      </div>
      <pre className="agent-code mono selectable">{code}</pre>
    </div>
  );
}
