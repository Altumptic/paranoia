import { AlertTriangle, Check, Minus } from "lucide-react";
import { useMemo, useState } from "react";

import type { BinaryInfo } from "../../engine/types";
import { useLang, useT, type Key } from "../../i18n";
import { fmtAddr, useStore } from "../../store";
import { AboutHeading } from "../overview/AboutHeading";
import { Triage } from "../overview/Triage";
import { EntropyChart } from "../overview/EntropyChart";
import { ENTROPY_PACKED, accessWords, functionCounts, mainSections, protectionCount, protections, sectionAt, type SectionRow } from "../overview/logic";
import { useFormatSize } from "../overview/shared";
import "../overview/overview.css";

/** Header fields come from the loaders in English; known names are shown in plain Ukrainian. */
const HEADER_KEYS: Record<string, Key> = {
  "COFF symbols": "hdr.coff_symbols",
  "CPU": "hdr.cpu",
  "Characteristics": "hdr.characteristics",
  "Checksum": "hdr.checksum",
  "Class": "hdr.class",
  "DLL characteristics": "hdr.dll_characteristics",
  "Debug info": "hdr.debug_info",
  "Go function table": "hdr.go_function_table",
  "Universal binary": "hdr.universal_binary",
  "Data": "hdr.data",
  "Entry point (RVA)": "hdr.entry_point_rva",
  "Entry point": "hdr.entry_point",
  "File type": "hdr.file_type",
  "Flags": "hdr.flags",
  "Image base": "hdr.image_base",
  "Image": "hdr.image",
  "Install name": "hdr.install_name",
  "Internal name": "hdr.internal_name",
  "Interpreter": "hdr.interpreter",
  "Linker": "hdr.linker",
  "Load commands": "hdr.load_commands",
  "Machine": "hdr.machine",
  "Minimum OS": "hdr.minimum_os",
  "OS version": "hdr.os_version",
  "OS/ABI": "hdr.os_abi",
  "PDB GUID": "hdr.pdb_guid",
  "PDB path": "hdr.pdb_path",
  "Program headers": "hdr.program_headers",
  "RPATH": "hdr.rpath",
  "RUNPATH": "hdr.runpath",
  "Rich header": "hdr.rich_header",
  "SONAME": "hdr.soname",
  "Section headers": "hdr.section_headers",
  "Sections": "hdr.sections",
  "Size of image": "hdr.size_of_image",
  "Subsystem": "hdr.subsystem",
  "Timestamp": "hdr.timestamp",
  "Type": "hdr.type",
  "UUID": "hdr.uuid",
  "Vector table": "hdr.vector_table",
};

/**
 * "Про файл": plain facts about the opened file. `heading` is false when the shell already shows the file
 * name and sentence (AboutHeading) above its tabs. The right-hand column ("З чого почати", "Відбиток файлу")
 * belongs to the shell's Inspector (Fingerprint, startFacts).
 */
export function OverviewView({ heading = true }: { heading?: boolean }) {
  const t = useT();
  const lang = useLang();
  const info = useStore((s) => s.info)!;
  const stats = useStore((s) => s.stats);
  const triage = useStore((s) => s.triage);
  const functions = useStore((s) => s.functions);
  const cursor = useStore((s) => s.cursor);
  const goto = useStore((s) => s.goto);
  const size = useFormatSize();
  const [hoverSec, setHoverSec] = useState<number | null>(null);

  const counts = useMemo(() => functionCounts(functions), [functions]);
  const prot = useMemo(() => protections(info.mitigations), [info.mitigations]);
  const { have, total } = protectionCount(prot);
  const main = useMemo(() => mainSections(info.sections, 8), [info.sections]);

  // Blue part of the chart: the section under the pointer in the table, else the one that holds the cursor.
  const regionSec = hoverSec != null ? info.sections[hoverSec] : sectionAt(info.sections, cursor);
  const region = regionSec && regionSec.raw_size > 0 ? { name: regionSec.name, offset: regionSec.offset, length: regionSec.raw_size } : null;
  // "Most of the file" is said only for the whole-file figure; high sections are named, not generalised.
  const packed = info.entropy >= ENTROPY_PACKED;
  const dense = info.sections.filter((s) => s.raw_size > 0 && s.entropy >= ENTROPY_PACKED).map((s) => s.name);

  const open = (r: SectionRow) => r.vaddr && goto(r.vaddr, { tab: r.perms.x ? "disasm" : "hex" });
  const num = (v: number | undefined) => (v == null ? "—" : v.toLocaleString(lang === "uk" ? "uk-UA" : "en-US"));

  return (
    <div className="overview ab">
      {heading && <AboutHeading />}

      <section className="ab-stats" aria-label={t("about.stats.label")}>
        <Stat value={functions.length ? num(counts.total) : num(stats?.functions)} label={t("about.stat.functions", { count: functions.length || stats?.functions || 0, named: counts.named })} />
        <Stat value={functions.length ? num(counts.library) : "—"} label={t("about.stat.library", { count: counts.library })} />
        <Stat value={num(stats?.strings)} label={t("about.stat.strings", { count: stats?.strings ?? 0 })} />
        <Stat
          value={total > 0 ? t("about.stat.protections.value", { have, total }) : "—"}
          label={total > 0 ? t("about.stat.protections") : t("about.stat.protections.none")}
          good={total > 0 && have === total}
        />
      </section>

      {info.warnings.length > 0 && (
        <section className="ab-warn" aria-label={t("about.warnings")}>
          {info.warnings.map((w) => (
            <p key={w}>
              <AlertTriangle size={14} aria-hidden="true" /> <span>{w}</span>
            </p>
          ))}
        </section>
      )}

      <div className="ab-cols">
        <section aria-labelledby="ab-prot-h">
          <h2 id="ab-prot-h" className="ab-h">
            {t("about.protection")}
          </h2>
          {prot.length === 0 ? (
            <p className="ab-muted">{t("about.protection.none")}</p>
          ) : (
            <ul className="ab-prot">
              {prot.map((p) => (
                <li key={p.rawName} className={p.enabled ? "on" : "off"}>
                  {p.enabled ? <Check size={16} aria-hidden="true" className="ab-ico ok" /> : <Minus size={16} aria-hidden="true" className="ab-ico" />}
                  <span className="ab-prot-name">
                    {p.id === "unknown" ? p.rawName : t(`about.protection.${p.id}`)}
                    {!p.enabled && <small className="ab-prot-miss" aria-hidden="true">{t("about.protection.notFound")}</small>}
                    <span className="ab-sr">: {p.enabled ? t("about.protection.on") : t("about.protection.off")}.</span>
                  </span>
                  <span className="ab-prot-tech">
                    <span className="mono">{p.tech}</span>
                  </span>
                </li>
              ))}
            </ul>
          )}
        </section>

        <section aria-labelledby="ab-ent-h">
          <h2 id="ab-ent-h" className="ab-h">
            {t("about.entropy")}
          </h2>
          <p className="ab-explain">{packed ? t("about.entropy.explainPacked") : dense.length ? t("about.entropy.explainDense", { names: dense.slice(0, 3).join(", ") }) : t("about.entropy.explain")}</p>
          <EntropyChart info={info} region={region} />
        </section>
      </div>

      {triage && <Triage info={info} triage={triage} />}

      <section aria-labelledby="ab-sec-h" className="ab-secs">
        <h2 id="ab-sec-h" className="ab-h">
          {t("about.sections")}
        </h2>
        {main.rows.length === 0 ? (
          <p className="ab-muted">{t("about.sections.none")}</p>
        ) : (
          <table className="ab-table">
            <thead>
              <tr>
                <th scope="col">{t("about.sections.name")}</th>
                <th scope="col">{t("about.sections.what")}</th>
                <th scope="col" className="num">
                  {t("about.sections.size")}
                </th>
                <th scope="col" className="end">
                  {t("about.sections.access")}
                </th>
              </tr>
            </thead>
            <tbody>
              {main.rows.map((r) => (
                <tr key={r.index} onMouseEnter={() => setHoverSec(r.index)} onMouseLeave={() => setHoverSec(null)} onFocus={() => setHoverSec(r.index)} onBlur={() => setHoverSec(null)}>
                  <td>
                    <button className="link mono ab-sec-name" onClick={() => open(r)} aria-label={t("about.sections.open", { name: r.name })}>
                      {r.name}
                    </button>
                  </td>
                  <td>{t(`about.section.${r.kind ?? r.fallback}`)}</td>
                  <td className="num">{size(r.size)}</td>
                  <td className="end">{accessWords(r.perms).map((a) => t(`about.access.${a}`)).join(", ") || t("about.access.none")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {main.hidden > 0 && <p className="ab-muted ab-more">{t("about.sections.more", { count: main.hidden })}</p>}
      </section>

      <Details info={info} />
    </div>
  );
}

function Stat({ value, label, good }: { value: string; label: string; good?: boolean }) {
  // The dictionary sentence starts with the number ("130 функцій, 7 з назвами"): screen readers get it whole,
  // sighted users get the big number plus the rest as the caption.
  const caption = label.replace(/^\d+\s+/, "");
  return (
    <div className="ab-stat">
      <div className="ab-sr">{/^\d/.test(label) ? label : `${value} ${label}`}</div>
      <div className={`ab-num${good ? " good" : ""}`} aria-hidden="true">
        {value}
      </div>
      <div className="ab-stat-label" aria-hidden="true">
        {caption}
      </div>
    </div>
  );
}

/** Everything the old overview showed that the calm screen does not: headers, libraries, other hashes, every section. */
function Details({ info }: { info: BinaryInfo }) {
  const t = useT();
  const goto = useStore((s) => s.goto);
  const hex = (v: number) => v.toString(16).toUpperCase();
  return (
    <details className="ab-details">
      <summary>{t("about.details")}</summary>
      <div className="ab-details-body">
        <p className="ab-kvline">
          <span className="ab-dim">{t("about.details.entry")}</span>{" "}
          {info.entry ? (
            <button className="link mono" onClick={() => goto(info.entry)}>
              {fmtAddr(info.entry, info)}
            </button>
          ) : (
            <span>{t("about.details.entry.none")}</span>
          )}
          <span className="ab-dim"> · {t("about.details.entropyTotal", { value: info.entropy.toFixed(2) })}</span>
        </p>

        <h3 className="ab-h2">{t("about.details.headers")}</h3>
        <dl className="ab-kv">
          {info.headers.map((h) => (
            <div key={h.key}>
              <dt>{HEADER_KEYS[h.key] ? t(HEADER_KEYS[h.key]) : h.key}</dt>
              <dd className="mono selectable">{h.value}</dd>
            </div>
          ))}
        </dl>

        <h3 className="ab-h2">{t("about.details.libraries")}</h3>
        {info.libraries.length === 0 ? (
          <p className="ab-muted">{t("about.details.libraries.none")}</p>
        ) : (
          <ul className="ab-libs">
            {info.libraries.map((l) => (
              <li key={l} className="mono">
                {l}
                <span className="ab-dim"> · {info.imports.filter((i) => i.library === l).length}</span>
              </li>
            ))}
          </ul>
        )}

        <h3 className="ab-h2">{t("about.details.hashes")}</h3>
        <dl className="ab-kv">
          <div>
            <dt>SHA-1</dt>
            <dd className="mono selectable">{info.hashes.sha1}</dd>
          </div>
          {info.hashes.imphash && (
            <div>
              <dt>{t("about.details.imphash")}</dt>
              <dd className="mono selectable">{info.hashes.imphash}</dd>
            </div>
          )}
        </dl>

        <h3 className="ab-h2">{t("about.details.sections")}</h3>
        <div className="ab-scroll">
          <table className="ab-table ab-all">
            <thead>
              <tr>
                <th scope="col">{t("about.sections.name")}</th>
                <th scope="col">{t("about.details.col.address")}</th>
                <th scope="col" className="num">{t("about.details.col.vsize")}</th>
                <th scope="col" className="num">{t("about.details.col.offset")}</th>
                <th scope="col" className="num">{t("about.details.col.rawsize")}</th>
                <th scope="col">{t("about.details.col.perms")}</th>
                <th scope="col" className="num">{t("about.details.col.entropy")}</th>
              </tr>
            </thead>
            <tbody>
              {info.sections.map((s, i) => (
                <tr key={i}>
                  <td>
                    {s.vaddr ? (
                      <button className="link mono ab-sec-name" onClick={() => goto(s.vaddr, { tab: s.perms.x ? "disasm" : "hex" })} aria-label={t("about.sections.open", { name: s.name })}>
                        {s.segment ? `${s.segment},${s.name}` : s.name}
                      </button>
                    ) : (
                      <span className="mono">{s.segment ? `${s.segment},${s.name}` : s.name}</span>
                    )}
                  </td>
                  <td className="mono ab-dim">{fmtAddr(s.vaddr, info)}</td>
                  <td className="mono num">{hex(s.vsize)}</td>
                  <td className="mono num">{hex(s.offset)}</td>
                  <td className="mono num">{hex(s.raw_size)}</td>
                  <td>{accessWords(s.perms).map((a) => t(`about.access.${a}`)).join(", ") || t("about.access.none")}</td>
                  <td className="mono num">{s.entropy.toFixed(2)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </details>
  );
}
