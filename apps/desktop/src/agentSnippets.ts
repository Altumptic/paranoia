/**
 * Text of the copyable commands in the "Connect an agent" dialog. The arguments include the opened file's
 * path and folder, which come from whoever made the file or the archive, so every one of them is quoted
 * for the shell it will be pasted into. No imports, so scripts/agent-snippets.test.mjs runs this file as is.
 */

export type Shell = "powershell" | "bash";

/** A bash word that is always literal: single quotes, or `$'…'` when the text has control characters. */
export function bashLiteral(arg: string): string {
  // eslint-disable-next-line no-control-regex
  if (/[\x00-\x1f\x7f]/.test(arg)) {
    const body = arg.replace(/[\\'\x00-\x1f\x7f]/g, (c) => (c === "\\" || c === "'" ? `\\${c}` : `\\x${c.charCodeAt(0).toString(16).padStart(2, "0")}`));
    return `$'${body}'`;
  }
  return `'${arg.replace(/'/g, "'\\''")}'`;
}

/** A PowerShell verbatim string. PowerShell also ends it on the typographic single quotes, so those are doubled too. */
export function powershellLiteral(arg: string): string {
  return `'${arg.replace(/['\u2018\u2019\u201a\u201b]/g, "$&$&")}'`;
}

/** Quotes only what needs it; anything outside a short safe set is quoted. */
export function quoteArg(shell: Shell, arg: string): string {
  if (shell === "bash") return /^[A-Za-z0-9_\-./:=,+@%]+$/.test(arg) ? arg : bashLiteral(arg);
  const bare = /^-/.test(arg) ? /^--?[A-Za-z][A-Za-z-]*$/.test(arg) && arg !== "--" : /^[A-Za-z0-9_\\/.-]+$/.test(arg);
  return bare ? arg : powershellLiteral(arg);
}

export function claudeCodeCommand(shell: Shell, cliPath: string, mcpArgs: string[]): string {
  return ["claude", "mcp", "add", "paranoia", ...["--", cliPath, ...mcpArgs].map((a) => quoteArg(shell, a))].join(" ");
}

const QUERIES = ["info", "triage", "inventory", "cfg 0x401000", "bytes 0x401000 64", "types"];

export function reaCommands(shell: Shell, cliPath: string, sample: string): string {
  const env =
    shell === "powershell"
      ? [`$env:REA_PARANOIA_COMMAND = ${powershellLiteral(cliPath)}`, `$env:REA_ANALYSIS_PROVIDER = 'paranoia'`]
      : [`export REA_PARANOIA_COMMAND=${quoteArg(shell, cliPath)}`, `export REA_ANALYSIS_PROVIDER=paranoia`];
  // PowerShell runs a quoted path only after the call operator `&`.
  const call = shell === "powershell" ? "& " : "";
  return [
    ...env,
    `rea doctor --provider paranoia`,
    ``,
    `# Quick queries (paranoia-query/1)`,
    ...QUERIES.map((q) => `${call}${quoteArg(shell, cliPath)} query ${quoteArg(shell, sample)} ${q}`),
  ].join("\n");
}

/** The command path after a look for the CLI: a path the person typed is kept. */
export function nextCliPath(current: string, typed: boolean, detected: string | null | undefined): string {
  if (typed && current.trim()) return current;
  return detected || current;
}
