import { useT } from "../../i18n";
import { archLabel, useStore } from "../../store";
import { programFacts } from "./logic";
import { useFormatSize } from "./shared";

/**
 * File name (serif) and one plain sentence about what the file is. The sentence is assembled from the
 * format, kind, bit width, architecture and size the engine reported; it never says what the program does.
 */
export function useAboutSentence(): string {
  const t = useT();
  const info = useStore((s) => s.info);
  const size = useFormatSize();
  if (!info) return "";
  const f = programFacts(info, archLabel(info.arch));
  const sentence = t("about.sub", {
    noun: t(`about.noun.${f.noun}`),
    os: f.os ? t(`about.os.${f.os}`) : "",
    bits: f.bits,
    arch: f.arch,
    size: size(info.file_size),
  });
  return f.packedLooking ? `${sentence} · ${t("about.sub.packed")}` : sentence;
}

export function AboutHeading() {
  const t = useT();
  const info = useStore((s) => s.info);
  const size = useFormatSize();
  if (!info) return null;
  const f = programFacts(info, archLabel(info.arch));
  const sentence = t("about.sub", {
    noun: t(`about.noun.${f.noun}`),
    os: f.os ? t(`about.os.${f.os}`) : "",
    bits: f.bits,
    arch: f.arch,
    size: size(info.file_size),
  });
  return (
    <div className="ab-heading">
      <h1 className="ab-title selectable">{info.file_name}</h1>
      <p className="ab-sub">
        {sentence}
        {f.packedLooking && <> · {t("about.sub.packed")}</>}
      </p>
    </div>
  );
}
