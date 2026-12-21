import { useState } from "react";

import { useT } from "../../i18n";
import { useStore } from "../../store";
import { fingerprint } from "./logic";

/** "Відбиток файлу": SHA-256 and MD5 as computed by the engine when the file was loaded, with one copy button. */
export function Fingerprint() {
  const t = useT();
  const info = useStore((s) => s.info);
  const [copied, setCopied] = useState(false);
  if (!info) return null;
  const rows = fingerprint(info.hashes);
  if (rows.length === 0) return null;
  const name = (id: "sha256" | "md5") => t(id === "sha256" ? "about.sha256" : "about.md5");
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(rows.map((r) => `${name(r.id)}: ${r.value}`).join("\n"));
      setCopied(true);
      setTimeout(() => setCopied(false), 1400);
    } catch {
      useStore.getState().toast(t("about.copyFailed"), "error");
    }
  };
  return (
    <section className="ab-fp" aria-labelledby="ab-fp-h">
      <h3 id="ab-fp-h" className="ab-fp-h">
        {t("about.fingerprint")}
      </h3>
      <dl className="ab-fp-list">
        {rows.map((r) => (
          <div key={r.id} className="ab-fp-row">
            <dt>{name(r.id)}</dt>
            <dd className="mono selectable" title={r.value}>
              {r.short}
            </dd>
          </div>
        ))}
      </dl>
      <button className="btn sm" onClick={copy} aria-live="polite">
        {copied ? t("about.copied") : t("about.copyHash")}
      </button>
    </section>
  );
}
