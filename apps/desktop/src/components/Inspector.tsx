import { Bookmark, MessageSquare } from "lucide-react";
import { useEffect, useMemo, useState } from "react";

import { desktop } from "../engine/client";
import type { Xref } from "../engine/types";
import { explainFunction, glossOf, isAutoName } from "../explain";
import { useT, type Key, type TFunction } from "../i18n";
import { withKeys } from "../shortcuts";
import { fmtAddr, hex, useStore } from "../store";
import type { Facts } from "../useFacts";

const KIND_KEY: Record<Xref["kind"], Key> = { call: "xref.call", jump: "xref.jump", data: "xref.data" };
const LIST_LIMIT = 12;

/**
 * The right column: plain sections, no cards. On the "Про файл" tab it holds "З чого почати" and the file's
 * fingerprint; on the others the summary of the function under the cursor, what it calls and who calls it,
 * and the details of the address folded below.
 */
export function Inspector({ facts }: { facts: Facts }) {
  const tab = useStore((s) => s.centerTab);
  return (
    <aside className="insp" aria-label={useT()("insp.label")}>
      {tab === "overview" ? <FileColumn /> : <FunctionColumn facts={facts} />}
    </aside>
  );
}

// ------------------------------------------------------------------------------------------------

function FileColumn() {
  const t = useT();
  const info = useStore((s) => s.info)!;
  const stats = useStore((s) => s.stats);
  const functions = useStore((s) => s.functions);
  const st = useStore.getState;

  const main = useMemo(() => functions.find((f) => f.name === "main"), [functions]);
  const unnamed = useMemo(() => functions.filter((f) => isAutoName(f.name) && !f.is_import_thunk && !f.library).length, [functions]);
  const entry = main?.address ?? info.entry ?? functions[0]?.address ?? null;
  const strings = stats?.strings ?? 0;

  const copy = async () => {
    const text = `SHA-256: ${info.hashes.sha256}\nMD5: ${info.hashes.md5}`;
    try {
      await navigator.clipboard.writeText(text);
      st().toast(t("common.copied"), "success");
    } catch {
      st().toast(t("common.copyFailed"), "error");
    }
  };

  return (
    <>
      <section className="insp-sec" aria-labelledby="insp-start">
        <h2 id="insp-start" className="insp-h">
          {t("about.start")}
        </h2>
        <div className="hints">
          {entry != null && (
            <button className="hint-row" onClick={() => st().goto(entry, { tab: "disasm" })}>
              <span className="hint-title">{main ? t("start.openMain") : t("start.openEntry")}</span>
              <span className="hint-sub">{main ? t("start.openMain.sub") : t("start.openEntry.sub")}</span>
            </button>
          )}
          {desktop && unnamed > 0 && (
            <button className="hint-row" onClick={() => st().openBatchName()}>
              <span className="hint-title">{t("start.name", { count: unnamed })}</span>
              <span className="hint-sub">{t("start.name.sub")}</span>
            </button>
          )}
          {strings > 0 && (
            <button
              className="hint-row"
              onClick={() => {
                st().set("sidebarOpen", true);
                st().set("sidebarTab", "strings");
              }}
            >
              <span className="hint-title">{t("start.strings", { count: strings })}</span>
              <span className="hint-sub">{t("start.strings.sub")}</span>
            </button>
          )}
        </div>
      </section>

      <section className="insp-sec" aria-labelledby="insp-print">
        <h2 id="insp-print" className="insp-h">
          {t("about.fingerprint")}
        </h2>
        <dl className="print">
          <dt>{t("about.sha256")}</dt>
          <dd className="mono" title={info.hashes.sha256}>
            {shortHash(info.hashes.sha256)}
          </dd>
          <dt>{t("about.md5")}</dt>
          <dd className="mono" title={info.hashes.md5}>
            {shortHash(info.hashes.md5)}
          </dd>
        </dl>
        <button className="btn sm" onClick={copy}>
          {t("common.copy")}
        </button>
      </section>
    </>
  );
}

function shortHash(h: string): string {
  return h.length > 16 ? `${h.slice(0, 8)}…${h.slice(-5)}` : h;
}

// ------------------------------------------------------------------------------------------------

function sentenceText(t: TFunction, key: string, params: Record<string, string | number>): string {
  return t(key as Key, params);
}

function FunctionColumn({ facts }: { facts: Facts }) {
  const t = useT();
  const info = useStore((s) => s.info);
  const functions = useStore((s) => s.functions);
  const cursor = useStore((s) => s.cursor);
  const goto = useStore((s) => s.goto);
  const [dismissed, setDismissed] = useState<Set<number>>(new Set());
  const [more, setMore] = useState(false);
  const { fn, callees, callers, addr } = facts;

  const taken = useMemo(() => new Set(functions.map((f) => f.name)), [functions]);
  const explained = useMemo(
    () =>
      fn
        ? explainFunction({
            name: fn.name,
            address: fn.address,
            size: fn.size,
            instructions: fn.instructions,
            blocks: fn.blocks,
            calls: fn.calls,
            xrefs: fn.xrefs,
            library: fn.library,
            isImportThunk: fn.is_import_thunk,
            callees,
            taken,
          })
        : null,
    [fn, callees, taken],
  );

  // The assistant is optional: its button appears only when the desktop app has an endpoint set.
  const [ai, setAi] = useState<{ host: string; local: boolean } | null>(null);
  const revision = useStore((s) => s.revision);
  useEffect(() => {
    if (!desktop) return;
    let live = true;
    desktop.ai
      .get()
      .then((s) => live && setAi(s.endpoint ? { host: s.host, local: s.local } : null))
      .catch(() => live && setAi(null));
    return () => {
      live = false;
    };
  }, [revision, fn?.address]);

  const direct = useMemo(() => callers.filter((x) => x.kind !== "data"), [callers]);
  // Without a direct call, the places that take the address (a call through a pointer).
  const callerRows = direct.length > 0 ? direct : callers;
  const suggestion = explained?.suggestion && fn && !dismissed.has(fn.address) ? explained.suggestion : null;

  if (cursor == null || !addr) return <div className="insp-empty">{t("insp.empty")}</div>;

  return (
    <>
      {fn && explained && (
        <section className="insp-sec" aria-labelledby="insp-what">
          <h2 id="insp-what" className="insp-h">
            {t("panel.whatItDoes")}
          </h2>
          <div className="insp-text">
            {!explained.enough && <p>{t("panel.guess.notEnough")}</p>}
            {explained.sentences.map((s, i) => (
              <p key={i}>{sentenceText(t, s.key, s.params)}</p>
            ))}
          </div>
          {explained.inferred && <p className="insp-caption">{t("panel.guess.caption")}</p>}
          {suggestion && (
            <div className="insp-actions">
              <button
                className="btn primary"
                title={t(suggestion.rule as Key)}
                onClick={() => {
                  useStore.getState().rename(fn.address, suggestion.name);
                }}
              >
                {t("panel.nameAs", { name: suggestion.name })}
              </button>
              <button className="btn" onClick={() => setDismissed(new Set(dismissed).add(fn.address))}>
                {t("panel.dismiss")}
              </button>
            </div>
          )}
          {ai && (
            <button className="link-btn" onClick={() => useStore.getState().askAssistant("explain")} title={t(ai.local ? "panel.assistant.local" : "panel.assistant.remote", { host: ai.host })}>
              {t("panel.assistant.ask")}
            </button>
          )}
        </section>
      )}

      {fn && callees.length > 0 && (
        <section className="insp-sec" aria-labelledby="insp-calls">
          <h2 id="insp-calls" className="insp-h">
            {t("panel.calls")}
          </h2>
          <ul className="plain-list">
            {(more ? callees : callees.slice(0, LIST_LIMIT)).map((c) => {
              const g = glossOf(c.name);
              return (
                <li key={c.address}>
                  <button className="plain-row" onClick={() => goto(c.address)} title={`${c.name} · ${fmtAddr(c.address, info)}`}>
                    <span className={`plain-name ${isAutoName(c.name) ? "mono auto" : ""}`}>{c.name}</span>
                    {g && <span className="plain-note">{t(`gloss.${g}` as Key)}</span>}
                  </button>
                </li>
              );
            })}
          </ul>
          {callees.length > LIST_LIMIT && !more && (
            <button className="link-btn" onClick={() => setMore(true)}>
              {t("panel.showMore", { count: callees.length - LIST_LIMIT })}
            </button>
          )}
        </section>
      )}

      {fn && (
        <section className="insp-sec" aria-labelledby="insp-callers">
          <h2 id="insp-callers" className="insp-h">
            {t("panel.calledBy")}
          </h2>
          {direct.length === 0 && <p className="insp-muted">{t("panel.calledBy.none")}{callers.length > 0 && ` ${t("panel.addressTaken")}`}</p>}
          {callerRows.length > 0 && (
            <ul className="plain-list">
              {callerRows.slice(0, 200).map((x) => (
                <li key={`${x.from}-${x.kind}`}>
                  <button className="plain-row" onClick={() => goto(x.from, { tab: "disasm" })} title={`${t(KIND_KEY[x.kind])} · ${fmtAddr(x.from, info)}`}>
                    <span className="plain-name link">{x.function_name ?? "—"}</span>
                    <span className="plain-addr mono">0x{hex(x.from)}</span>
                  </button>
                </li>
              ))}
              {callerRows.length > 200 && <li className="insp-muted">{t("panel.andMore", { count: callerRows.length - 200 })}</li>}
            </ul>
          )}
        </section>
      )}

      <AddressDetails facts={facts} open={!fn} />
    </>
  );
}

/** Everything the old inspector showed about the address itself, folded away until asked for. */
function AddressDetails({ facts, open }: { facts: Facts; open: boolean }) {
  const t = useT();
  const info = useStore((s) => s.info);
  const cursor = useStore((s) => s.cursor)!;
  const goto = useStore((s) => s.goto);
  const { addr, comment, frame, refs } = facts;
  const bookmark = useStore((s) => s.annotations.bookmarks?.[String(cursor)]);
  if (!addr) return null;
  const set = useStore.getState().set;
  return (
    <details className="insp-more" open={open || undefined}>
      <summary className="insp-h">{t("panel.address")}</summary>
      <div className="insp-address mono selectable">{fmtAddr(cursor, info)}</div>
      {addr.name && <div className="insp-name mono selectable">{addr.name}</div>}
      <dl className="kv">
        <dt>{t("addr.section")}</dt>
        <dd>{addr.section ?? "—"}</dd>
        <dt>{t("addr.offset")}</dt>
        <dd className="mono">{addr.offset != null ? `0x${hex(addr.offset)}` : t("addr.notInFile")}</dd>
        <dt>{t("addr.memory")}</dt>
        <dd>{addr.executable ? t("addr.code") : t("addr.data")}</dd>
        {addr.region && (
          <>
            <dt>{t("addr.region")}</dt>
            <dd>{addr.region}</dd>
          </>
        )}
        {addr.source && (
          <>
            <dt>{t("addr.source")}</dt>
            <dd className="mono selectable ellipsis" title={addr.source}>
              {addr.source.split(/[\\/]/).pop()}
            </dd>
          </>
        )}
      </dl>
      {addr.register && (
        <div className="insp-reg">
          <div className="small muted">
            {addr.register.description || t("addr.register")} · {t("addr.bits", { count: addr.register.bits })}
          </div>
          {addr.register.fields.length > 0 && (
            <table className="insp-fields mono small">
              <tbody>
                {addr.register.fields.map((f) => (
                  <tr key={f.name} title={f.description}>
                    <td>{f.width === 1 ? `[${f.lsb}]` : `[${f.lsb + f.width - 1}:${f.lsb}]`}</td>
                    <td>{f.name}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}
      <div className="insp-actions">
        <button className="btn sm" onClick={() => set("dialog", { kind: "comment", va: cursor, initial: comment ?? "" })} title={withKeys(t("m.comment"), ";")}>
          <MessageSquare size={13} aria-hidden="true" /> {t("addr.comment")}
        </button>
        <button
          className={`btn sm ${bookmark ? "on" : ""}`}
          aria-pressed={!!bookmark}
          title={bookmark ? t("addr.bookmarked", { text: bookmark }) : withKeys(t("addr.bookmark"), "Alt+M")}
          onClick={() => set("dialog", { kind: "bookmark", va: cursor, initial: bookmark ?? "" })}
        >
          <Bookmark size={13} aria-hidden="true" /> {t("addr.bookmark")}
        </button>
      </div>
      {comment && <div className="insp-comment selectable">{comment}</div>}

      {refs.length > 0 && (
        <>
          <h3 className="insp-h2">{t("panel.refsTo", { count: refs.length })}</h3>
          <ul className="plain-list">
            {refs.slice(0, 200).map((x) => (
              <li key={`${x.from}-${x.kind}`}>
                <button className="plain-row" onClick={() => goto(x.from, { tab: "disasm" })}>
                  <span className="plain-name link">{x.function_name ?? "—"}</span>
                  <span className="plain-addr mono">
                    {t(KIND_KEY[x.kind])} 0x{hex(x.from)}
                  </span>
                </button>
              </li>
            ))}
          </ul>
        </>
      )}

      {frame && frame.vars.length > 0 && (
        <>
          <h3 className="insp-h2">{t("panel.stack", { count: frame.vars.length })}</h3>
          <div className="insp-muted mono">
            {t("frame.summary", { base: frame.base, locals: frame.local_size.toString(16).toUpperCase() })}
            {frame.saved.length ? ` · ${t("frame.saves", { regs: frame.saved.join(", ") })}` : ""}
          </div>
          <table className="frame-table mono">
            <tbody>
              {frame.vars.slice(0, 200).map((v) => (
                <tr key={v.offset} role="row" tabIndex={0} onKeyDown={(e) => e.key === "Enter" && goto(v.first_use)} onClick={() => goto(v.first_use)} title={t("frame.firstUse", { addr: fmtAddr(v.first_use, info) })}>
                  <td className="fr-off">
                    {v.offset < 0 ? "-" : "+"}
                    {Math.abs(v.offset).toString(16).toUpperCase()}
                  </td>
                  <td className="fr-name">{v.name}</td>
                  <td className="fr-size">{v.size ? `${v.size}b` : ""}</td>
                  <td className="fr-rw">
                    {v.reads ? <span className="xk-data">r{v.reads}</span> : null} {v.writes ? <span className="xk-jump">w{v.writes}</span> : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
    </details>
  );
}
