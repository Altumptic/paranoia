import { ArrowUpRight, Trash2 } from "lucide-react";

import { getBackend, isDesktop } from "../engine/client";
import { pickFile } from "../files";
import { useT, type TFunction } from "../i18n";
import { archLabel, formatLabel, useStore } from "../store";
import { AppIcon } from "./Logo";
import { SettingsMenu } from "./MenuBar";

const SHORTCUTS: [string, "welcome.key.open" | "welcome.key.go" | "welcome.key.graph" | "welcome.key.pseudo" | "welcome.key.rename" | "welcome.key.comment" | "welcome.key.xrefs" | "welcome.key.back"][] = [
  ["Ctrl O", "welcome.key.open"],
  ["Ctrl K", "welcome.key.go"],
  ["Space", "welcome.key.graph"],
  ["Tab", "welcome.key.pseudo"],
  ["N", "welcome.key.rename"],
  [";", "welcome.key.comment"],
  ["X", "welcome.key.xrefs"],
  ["Esc", "welcome.key.back"],
];

function ago(ts: number, t: TFunction): string {
  const s = Math.round((Date.now() - ts) / 1000);
  if (s < 60) return t("ago.now");
  if (s < 3600) return t("ago.min", { count: Math.floor(s / 60) });
  if (s < 86400) return t("ago.hour", { count: Math.floor(s / 3600) });
  return t("ago.day", { count: Math.floor(s / 86400) });
}

function sizeText(n: number, t: TFunction): string {
  const f = (v: number) => v.toFixed(1).replace(".", ",");
  if (n < 1024) return `${n} ${t("unit.b")}`;
  if (n < 1024 * 1024) return `${f(n / 1024)} ${t("unit.kb")}`;
  return `${f(n / 1024 / 1024)} ${t("unit.mb")}`;
}

export function Welcome() {
  const t = useT();
  const open = useStore((s) => s.open);
  const recent = useStore((s) => s.recent);
  const toast = useStore((s) => s.toast);

  const choose = async () => {
    const src = await pickFile();
    if (src) open(src);
  };

  return (
    <div className="welcome">
      <div className="titlebar-drag" />
      <header className="welcome-top">
        <span className="brand static">
          <AppIcon size={28} className="brand-mark" />
          <span className="brand-name">{t("app.name")}</span>
        </span>
        <SettingsMenu only={["file", "help", "settings"]} />
      </header>

      <main className="welcome-inner">
        <section className="hero">
          <h1>{t("welcome.title")}</h1>
          <p className="tagline">{t("welcome.tagline")}</p>
        </section>

        {/* The drop target: a click anywhere on it is a pointer shortcut for the button, which is the one control. */}
        <section className="drop-zone" role="presentation" onClick={choose}>
          <div className="drop-text">
            <div className="drop-title">{t("welcome.drop")}</div>
            <div className="drop-sub">{t("welcome.drop.sub")}</div>
          </div>
          <button
            className="btn primary"
            onClick={(e) => {
              e.stopPropagation();
              choose();
            }}
          >
            {t("welcome.open")}
          </button>
        </section>
        <p className="private-note">{isDesktop ? t("welcome.private.native") : t("welcome.private.wasm")}</p>

        <div className="welcome-cols">
          <section aria-labelledby="w-recent">
            <h2 id="w-recent" className="w-h">
              {t("welcome.recent")}
              {recent.length > 0 && <span className="count">{recent.length}</span>}
            </h2>
            {recent.length === 0 ? (
              <p className="w-muted">{t("welcome.recent.empty")}</p>
            ) : (
              <ul className="recent-list">
                {recent.map((r) => (
                  <li key={r.sha256}>
                    <button
                      className="recent-item"
                      onClick={() => {
                        if (r.path) open({ kind: "path", path: r.path });
                        else {
                          toast(t("welcome.recent.again", { name: r.name }));
                          choose();
                        }
                      }}
                      title={r.path ?? r.sha256}
                    >
                      <span className="recent-name">{r.name}</span>
                      <span className="recent-meta">
                        {formatLabel(r.format)} · {archLabel(r.arch)} · {sizeText(r.size, t)} · {ago(r.openedAt, t)}
                      </span>
                      <ArrowUpRight size={14} className="recent-go" aria-hidden="true" />
                    </button>
                    <button
                      className="icon-btn recent-x"
                      title={t("welcome.recent.remove")}
                      aria-label={t("welcome.recent.removeNamed", { name: r.name })}
                      onClick={async () => {
                        await getBackend().removeRecent(r.sha256);
                        useStore.getState().loadRecent();
                      }}
                    >
                      <Trash2 size={13} aria-hidden="true" />
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </section>

          <section aria-labelledby="w-keys">
            <h2 id="w-keys" className="w-h">
              {t("welcome.keys")}
            </h2>
            <div className="shortcuts">
              {SHORTCUTS.map(([k, v]) => (
                <div key={k} className="shortcut">
                  <span>{t(v)}</span>
                  <span className="keys">
                    {k.split(" ").map((p) => (
                      <span key={p} className="kbd">
                        {p}
                      </span>
                    ))}
                  </span>
                </div>
              ))}
            </div>
          </section>
        </div>

        <section className="features" aria-label={t("welcome.features")}>
          {(["formats", "cpus", "decompiler", "private"] as const).map((f) => (
            <div key={f} className="feature">
              <h3 className="feature-title">{t(`welcome.f.${f}.title` as const)}</h3>
              <p className="feature-text">{t(`welcome.f.${f}.text` as const)}</p>
            </div>
          ))}
        </section>

        <footer className="welcome-foot">
          <span>{t("welcome.version", { version: __APP_VERSION__ })}</span>
          <span className="dot" aria-hidden="true" />
          <span>{t("welcome.license")}</span>
          <span className="dot" aria-hidden="true" />
          <span>{isDesktop ? t("welcome.engine.native") : t("welcome.engine.wasm")}</span>
        </footer>
      </main>
    </div>
  );
}
