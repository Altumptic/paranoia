/**
 * The plain-language summary of a function ("Що вона робить"), built by fixed rules from data the engine
 * really produced: the function's callees, its size and counts, whether it was recognised as a library
 * function. Nothing here guesses beyond that: a sentence is only returned when a rule matches, and
 * explainFunction() says so when there is not enough data (`enough: false`).
 *
 * This module is pure (no React, no store, no i18n imports) so scripts/explain.test.mjs can run it directly.
 * It returns dictionary keys and parameters; the caller turns them into text with t(). The gloss ids map to
 * the keys "gloss.<id>" in the dictionaries.
 */
import type { Callee } from "./engine/types";

/** Ids of the plain-language glosses; the text is the dictionary key `gloss.<id>`. */
export type GlossId =
  | "len"
  | "alloc"
  | "free"
  | "copy"
  | "fill"
  | "compare"
  | "format"
  | "print"
  | "open"
  | "close"
  | "read"
  | "write"
  | "exit"
  | "error"
  | "stack"
  | "number"
  | "find"
  | "time"
  | "env"
  | "sleep"
  | "lock"
  | "unlock"
  | "loadlib"
  | "net"
  | "run"
  | "oom"
  | "dup"
  | "append";

/** Base names (lower case, decoration stripped) of well-known C library and Windows API functions. */
const GLOSS: Record<string, GlossId> = {};
function add(id: GlossId, names: string): void {
  for (const n of names.split(/\s+/)) if (n) GLOSS[n.toLowerCase()] = id;
}
add("len", "strlen wcslen strnlen lstrlen lstrlenw mbstrlen");
add("alloc", "malloc calloc realloc reallocarray aligned_alloc posix_memalign memalign valloc heapalloc heaprealloc virtualalloc localalloc globalalloc coTaskmemalloc xmalloc xcalloc xrealloc xmemdup0 new newarray");
add("free", "free heapfree virtualfree localfree globalfree cotaskmemfree delete");
add("copy", "memcpy memmove mempcpy strcpy strncpy stpcpy wcscpy wcsncpy lstrcpy lstrcpyn copymemory rtlcopymemory rtlmovememory bcopy");
add("append", "strcat strncat wcscat lstrcat");
add("fill", "memset bzero zeromemory rtlzeromemory rtlfillmemory explicit_bzero securezeromemory");
add("compare", "memcmp bcmp strcmp strncmp strcasecmp strncasecmp stricmp wcscmp wcsncmp lstrcmp lstrcmpi strcoll");
add("format", "sprintf snprintf vsprintf vsnprintf swprintf wsprintf asprintf vasprintf");
add("print", "printf vprintf fprintf vfprintf puts fputs putchar putc fputc dprintf outputdebugstring");
add("open", "fopen fopen64 open open64 openat creat createfile createfilew createfilea fdopen freopen");
add("close", "fclose close closehandle closesocket");
add("read", "read fread fgets getline getc fgetc readfile recv recvfrom pread");
add("write", "write fwrite writefile send sendto pwrite fflush");
add("exit", "exit _exit abort exitprocess terminateprocess quick_exit");
add("error", "perror error err warn warnx errx verr verrx");
add("stack", "stack_chk_fail stack_chk_fail_local security_check_cookie report_gsfailure");
add("number", "atoi atol atoll atof strtol strtoul strtoll strtoull strtod strtof wcstol");
add("find", "strchr strrchr strstr strpbrk memchr strspn strcspn wcschr wcsstr strtok strtok_r");
add("time", "time gettimeofday clock_gettime clock gettickcount gettickcount64 getsystemtime querypeformancecounter queryperformancecounter localtime gmtime");
add("env", "getenv secure_getenv getenvironmentvariable");
add("sleep", "sleep usleep nanosleep sleepex");
add("lock", "pthread_mutex_lock pthread_mutex_trylock entercriticalsection acquiresrwlockexclusive sem_wait");
add("unlock", "pthread_mutex_unlock leavecriticalsection releasesrwlockexclusive sem_post");
add("loadlib", "dlopen dlsym loadlibrary loadlibrarya loadlibraryw loadlibraryex getprocaddress getmodulehandle");
add("net", "socket connect bind listen accept getaddrinfo wsastartup internetopen internetconnect gethostbyname");
add("run", "system execve execv execvp execl execlp fork vfork posix_spawn createprocess createprocessa createprocessw shellexecute winexec");
add("oom", "xalloc_die xalloc_fail oom out_of_memory memory_exhausted");
add("dup", "strdup strndup wcsdup xstrdup xstrndup");

/** The name without decoration: import prefixes, PLT/thunk marks, fortify suffixes, WinAPI A/W and stdcall suffixes. */
export function baseName(name: string): string {
  let n = name.trim();
  n = n.replace(/@plt$|@got(\.plt)?$/i, "").replace(/@\d+$/, "").replace(/^(__imp_|imp_|_imp__|j_|\.)/i, "");
  n = n.replace(/@@?[A-Za-z_][\w.]*$/, ""); // glibc symbol versions: strlen@GLIBC_2.2.5
  n = n.replace(/^_+/, "").replace(/_chk$/i, "").replace(/^_+/, "");
  return n;
}

/** The plain-language gloss of a well-known library function, or null when the name is not in the dictionary. */
export function glossOf(name: string): GlossId | null {
  const base = baseName(name).toLowerCase();
  if (!base) return null;
  if (GLOSS[base]) return GLOSS[base];
  // WinAPI ANSI/wide variants and the Ex family (CreateFileW, VirtualAllocEx).
  const stem = base.replace(/(ex)?[aw]$/, "").replace(/ex$/, "");
  if (stem !== base && stem.length > 3 && GLOSS[stem]) return GLOSS[stem];
  // C++ operators and libstdc++ names of the allocation functions.
  if (/^_?znwm|^_?znam|^_?znwj/i.test(name)) return "alloc";
  if (/^_?zdlpv|^_?zdapv/i.test(name)) return "free";
  return null;
}

/** An automatic name the engine gives to code nobody named: sub_6A90, loc_…, fun_…, nullsub_1. */
export function isAutoName(name: string): boolean {
  return /^(sub|loc|fun|func|nullsub|unk|j_sub|thunk_fun)_[0-9A-Fa-f]+$/.test(name);
}

export interface FunctionFacts {
  name: string;
  address: number;
  size: number;
  instructions: number;
  blocks: number;
  calls: number;
  /** How many places call this function. */
  xrefs: number;
  library?: boolean;
  isImportThunk: boolean;
  callees: Pick<Callee, "name" | "count" | "is_import">[];
  /** Names already used in the program: a suggestion never repeats one. */
  taken?: ReadonlySet<string>;
}

/** One sentence: the dictionary key (`explain.*`) and its parameters. */
export interface Sentence {
  key: string;
  params: Record<string, string | number>;
}

export interface Suggestion {
  name: string;
  /** The rule that matched, as a dictionary key (`explain.rule.*`). */
  rule: string;
}

export interface Explanation {
  sentences: Sentence[];
  /** At least one sentence came from a rule (not only counts); false means "not enough data". */
  enough: boolean;
  /** The text infers something (a rule matched): the "Terrako's guess, check against the code" caption applies. */
  inferred: boolean;
  suggestion: Suggestion | null;
}

/** A callee with its gloss, most-called first, with a stable order. */
export function glossedCallees(callees: FunctionFacts["callees"]): { name: string; gloss: GlossId; count: number }[] {
  const out: { name: string; gloss: GlossId; count: number }[] = [];
  const seen = new Set<string>();
  for (const c of callees) {
    const g = glossOf(c.name);
    if (!g || seen.has(c.name)) continue;
    seen.add(c.name);
    out.push({ name: c.name, gloss: g, count: c.count });
  }
  return out.sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));
}

/**
 * The suggestion rule: a small function that only calls a length function, an allocator and a copy
 * function (plus at most a "no memory" handler) is shaped like strdup; one that only calls an allocator and
 * the "no memory" handler is shaped like xmalloc. Only automatically named functions get a suggestion, and a
 * name that is already used is never suggested.
 */
export function suggestName(f: FunctionFacts): Suggestion | null {
  if (!isAutoName(f.name) || f.isImportThunk || f.instructions > 90) return null;
  const g = glossedCallees(f.callees);
  const ids = new Set(g.map((c) => c.gloss));
  const distinct = new Set(f.callees.map((c) => c.name));
  const unglossed = [...distinct].filter((n) => glossOf(n) == null);
  if (unglossed.length > 0) return null;
  const free = (name: string) => !f.taken?.has(name);
  if (ids.has("len") && ids.has("alloc") && ids.has("copy") && distinct.size <= 4) {
    const name = ids.has("oom") ? "xstrdup" : "strdup_copy";
    if (free(name)) return { name, rule: "explain.rule.strdup" };
  }
  if (ids.has("alloc") && ids.has("oom") && distinct.size === 2) {
    if (free("xmalloc")) return { name: "xmalloc", rule: "explain.rule.xmalloc" };
  }
  return null;
}

/** Builds the summary from the facts. Every sentence is backed by a field of `f`. */
export function explainFunction(f: FunctionFacts): Explanation {
  const sentences: Sentence[] = [];
  let inferred = false;
  let enough = false;
  const suggestion = suggestName(f);
  const g = glossedCallees(f.callees);

  if (f.isImportThunk) {
    sentences.push({ key: "explain.thunk", params: {} });
    enough = true;
  } else if (suggestion?.rule === "explain.rule.strdup") {
    sentences.push({ key: "explain.shape.strdup", params: {} });
    inferred = true;
    enough = true;
  } else if (suggestion?.rule === "explain.rule.xmalloc") {
    sentences.push({ key: "explain.shape.xmalloc", params: {} });
    inferred = true;
    enough = true;
  } else if (f.callees.length === 1 && f.instructions <= 12) {
    sentences.push({ key: "explain.wrapper", params: { callee: f.callees[0].name } });
    enough = true;
  }
  if (f.library && !f.isImportThunk) {
    sentences.push({ key: "explain.library", params: {} });
    enough = true;
  }
  if (g.length > 0 && !suggestion) {
    const list = g
      .slice(0, 4)
      .map((c) => c.name)
      .join(", ");
    sentences.push({ key: "explain.calls", params: { list, count: Math.min(4, g.length) } });
    inferred = true;
    enough = true;
  }
  if (f.instructions > 0) {
    sentences.push({ key: f.blocks <= 1 ? "explain.facts.linear" : "explain.facts", params: { count: f.instructions, blocks: f.blocks } });
  }
  return { sentences, enough, inferred, suggestion };
}
