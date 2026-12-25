import { useStore, fmtAddr } from "../../store";
import type { BinaryInfo, TriageReport } from "../../engine/types";
import { useT, type Key } from "../../i18n";
import { packerReason } from "../../triageReport";

/** Category names come from the engine (triage.rs, CAP_RULES) in English. */
const CATEGORY: Record<string, Key> = {
  "Process injection": "about.cap.injection",
  "Persistence": "about.cap.persistence",
  "Credential & privilege": "about.cap.privilege",
  "Anti-debug & evasion": "about.cap.antidebug",
  "Network & C2": "about.cap.network",
  "Cryptography": "about.cap.crypto",
  "Execution & shell": "about.cap.execution",
  "Dynamic resolution": "about.cap.dynamic",
};

const PACKER: Record<string, Key> = {
  clean: "about.packer.clean",
  review: "about.packer.review",
  likely_packed: "about.packer.likely",
};

/** What the file was built with, whether it looks packed, what its imports allow and where to look first. */
export function Triage({ info, triage }: { info: BinaryInfo; triage: TriageReport }) {
  const t = useT();
  const goto = useStore((s) => s.goto);
  const xrefs = (va: number) => useStore.getState().set("xrefsFor", va);
  const tc = triage.toolchain;
  const known = tc.language && tc.language !== "Unknown";
  const built = known ? [tc.language, tc.compiler !== tc.language ? tc.compiler : null, tc.version].filter(Boolean).join(" · ") : t("about.toolchain.unknown");
  const level = triage.packer.level;
  const reason = (text: string) => {
    const r = packerReason(text);
    if (!r) return text;
    const { id, ...params } = r;
    return t(`about.reason.${id}`, params);
  };

  return (
    <>
      <section aria-labelledby="ab-built-h" className="ab-secs">
        <h2 id="ab-built-h" className="ab-h">
          {t("about.built")}
        </h2>
        <dl className="ab-kv">
          <div>
            <dt>{t("about.toolchain")}</dt>
            <dd>
              {built}
              {known && tc.confidence === "low" && <span className="ab-dim"> ({t("about.toolchain.guess")})</span>}
            </dd>
          </div>
          {tc.module && (
            <div>
              <dt>{t("about.toolchain.module")}</dt>
              <dd className="mono selectable">{tc.module}</dd>
            </div>
          )}
          <div>
            <dt>{t("about.packer")}</dt>
            <dd className={level === "clean" ? undefined : "ab-attn"}>{t(PACKER[level] ?? "about.packer.review")}</dd>
          </div>
        </dl>
        {level !== "clean" && triage.packer.reasons.length > 0 && (
          <ul className="ab-reasons">
            {triage.packer.reasons.map((r) => (
              <li key={r} lang={packerReason(r) ? undefined : "en"}>{reason(r)}</li>
            ))}
          </ul>
        )}
      </section>

      <section aria-labelledby="ab-cap-h" className="ab-secs">
        <h2 id="ab-cap-h" className="ab-h">
          {t("about.caps")}
        </h2>
        <p className="ab-explain">{triage.capabilities.length ? t("about.caps.explain") : t("about.caps.none")}</p>
        {triage.capabilities.length > 0 && (
          <ul className="ab-caps">
            {triage.capabilities.map((c) => (
              <li key={c.category}>
                <span className="ab-cap-name">
                  {CATEGORY[c.category] ? t(CATEGORY[c.category]) : c.category}
                  {c.severity === "high" && <small className="ab-attn">{t("about.caps.first")}</small>}
                </span>
                <span className="ab-cap-apis">
                  {c.matches.slice(0, 12).map((m) =>
                    m.address ? (
                      <button key={`${m.address}-${m.name}`} type="button" className="link mono" title={t("about.caps.callers", { count: m.callers })} onClick={() => xrefs(m.address)}>
                        {m.name}
                      </button>
                    ) : (
                      <span key={m.name} className="mono">
                        {m.name}
                      </span>
                    ),
                  )}
                  {c.matches.length > 12 && <span className="ab-dim">+{c.matches.length - 12}</span>}
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>

      <div className="ab-cols">
        <section aria-labelledby="ab-topf-h">
          <h2 id="ab-topf-h" className="ab-h">
            {t("about.topFunctions")}
          </h2>
          {triage.top_functions.length === 0 ? (
            <p className="ab-muted">{t("about.topFunctions.none")}</p>
          ) : (
            <ul className="ab-top">
              {triage.top_functions.slice(0, 8).map((f) => (
                <li key={f.address}>
                  <button type="button" className="link mono ellipsis" title={fmtAddr(f.address, info)} onClick={() => goto(f.address, { tab: "pseudo" })}>
                    {f.name}
                  </button>
                  <span className="ab-dim">{t("about.topFunctions.size", { count: f.instructions })}</span>
                </li>
              ))}
            </ul>
          )}
        </section>
        <section aria-labelledby="ab-tops-h">
          <h2 id="ab-tops-h" className="ab-h">
            {t("about.topStrings")}
          </h2>
          {triage.top_strings.length === 0 ? (
            <p className="ab-muted">{t("about.topStrings.none")}</p>
          ) : (
            <ul className="ab-top">
              {triage.top_strings.slice(0, 8).map((s, i) => (
                <li key={`${s.offset}-${i}`}>
                  {s.address != null ? (
                    <button type="button" className="link mono ellipsis" title={s.value} onClick={() => xrefs(s.address!)}>
                      {s.value}
                    </button>
                  ) : (
                    <span className="mono ellipsis">{s.value}</span>
                  )}
                  <span className="ab-dim">{t("about.topStrings.refs", { count: s.xrefs })}</span>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </>
  );
}
