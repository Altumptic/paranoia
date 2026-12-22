import { useT } from "../../i18n";
import { useLang } from "../../i18n";
import { formatSize } from "./logic";

/** Size formatter bound to the interface language (95,3 КБ / 95.3 KB). */
export function useFormatSize() {
  const t = useT();
  const lang = useLang();
  const units = { b: t("about.unit.b"), kb: t("about.unit.kb"), mb: t("about.unit.mb") };
  return (n: number) => formatSize(n, units, lang === "uk" ? "uk-UA" : "en-US");
}
