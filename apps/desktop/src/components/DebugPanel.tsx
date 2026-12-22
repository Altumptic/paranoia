import { ArrowDownToLine, CornerDownRight, Pause, Play, Redo2, Square, Trash2, X } from "lucide-react";

import { debug } from "../debug";
import { useT } from "../i18n";
import { fmtAddr, hex, useStore } from "../store";

/** Debugger panel: controls, registers, stack and breakpoints. */
export function DebugPanel() {
  const t = useT();
  const open = useStore((s) => s.debugOpen);
  const d = useStore((s) => s.debug);
  const bps = useStore((s) => s.breakpoints);
  const info = useStore((s) => s.info);
  const cursor = useStore((s) => s.cursor);
  if (!open) return null;
  const st = useStore.getState;
  const paused = d?.state === "paused";
  const live = d?.state === "paused" || d?.state === "running";
  const inImage = (rt: number) => (d && d.base && rt >= d.base ? rt - d.base + (info?.image_base ?? 0) : null);

  return (
    <section className="console debug-panel">
      <div className="console-bar">
        <span className="side-title">{t("dlg.dbg.title")}</span>
        <span className={`dbg-state dbg-${d?.state ?? "idle"}`}>{d ? (d.state === "paused" ? d.reason || t("dlg.dbg.paused") : d.state === "running" ? t("dlg.dbg.running") : d.reason || t(d.state === "exited" ? "dlg.dbg.exited" : "dlg.dbg.notStarted")) : t("dlg.dbg.notStarted")}</span>
        <span className="flex1" />
        <button className="btn sm" onClick={() => (live ? debug.cmd("continue") : debug.start())} disabled={d?.state === "running"} title={live ? t("dlg.dbg.continueTip") : t("dlg.dbg.startTip")}>
          <Play size={13} /> {live ? t("dlg.dbg.continue") : t("dlg.dbg.start")} <span className="kbd">F9</span>
        </button>
        <button className="icon-btn" onClick={() => debug.cmd("pause")} disabled={d?.state !== "running"} title={t("dlg.dbg.pause")}>
          <Pause size={15} />
        </button>
        <button className="icon-btn" onClick={() => debug.cmd("step_into")} disabled={!paused} title={t("dlg.dbg.stepInto")}>
          <ArrowDownToLine size={15} />
        </button>
        <button className="icon-btn" onClick={() => debug.cmd("step_over")} disabled={!paused} title={t("dlg.dbg.stepOver")}>
          <Redo2 size={15} />
        </button>
        <button className="icon-btn" onClick={() => cursor != null && debug.runTo(cursor)} disabled={!paused || cursor == null} title={t("dlg.dbg.runTo")}>
          <CornerDownRight size={15} />
        </button>
        <button className="icon-btn" onClick={() => debug.cmd("stop")} disabled={!live} title={t("dlg.dbg.stop")}>
          <Square size={14} />
        </button>
        <button
          className="icon-btn"
          title={t("common.close")}
          onClick={() => {
            if (live) debug.cmd("stop");
            st().set("debugOpen", false);
          }}
        >
          <X size={14} />
        </button>
      </div>
      <div className="debug-body">
        <div className="dbg-col">
          <div className="dbg-title">{t("dlg.dbg.registers")}</div>
          <div className="regs mono">
            {(d?.regs ?? []).map(([n, v]) => {
              const sva = inImage(v);
              const narrow = n.startsWith("e");
              return (
                <div key={n} className="reg">
                  <span className="reg-n">{n}</span>
                  <button className={`reg-v ${sva != null ? "link-tok" : ""}`} onClick={() => sva != null && st().goto(sva)} title={sva != null ? t("dlg.dbg.goto", { addr: fmtAddr(sva, info) }) : undefined}>
                    {hex(v, narrow ? 8 : 16)}
                  </button>
                </div>
              );
            })}
            {!d?.regs?.length && <div className="muted small">{t("dlg.dbg.regsHint")}</div>}
          </div>
        </div>
        <div className="dbg-col">
          <div className="dbg-title">{t("dlg.dbg.stack")}</div>
          <div className="mono stack">
            {(d?.stack ?? []).map(([a, v], i) => {
              const sva = inImage(v);
              const word = d?.regs?.some(([n]) => n === "esp") ? 4 : 8;
              return (
                <div key={a} className="reg">
                  <span className="reg-n">{i === 0 ? (word === 4 ? "esp" : d?.regs?.some(([n]) => n === "sp") ? "sp" : "rsp") : `+${(i * word).toString(16)}`}</span>
                  <button className={`reg-v ${sva != null ? "link-tok" : ""}`} onClick={() => sva != null && st().goto(sva)}>
                    {hex(v, word * 2)}
                  </button>
                </div>
              );
            })}
          </div>
        </div>
        <div className="dbg-col">
          <div className="dbg-title">
            {t("dlg.dbg.breakpoints")} <span className="count">{bps.size}</span>
          </div>
          <div className="mono">
            {[...bps].sort((a, b) => a - b).map((b) => (
              <div key={b} className="reg bp-row">
                <span className="bp-dot" />
                <button className="reg-v link-tok" onClick={() => st().goto(b)}>
                  {fmtAddr(b, info)}
                </button>
                <button className="icon-btn" title={t("dlg.dbg.remove")} onClick={() => debug.toggleBreakpoint(b)}>
                  <Trash2 size={12} />
                </button>
              </div>
            ))}
            {bps.size === 0 && <div className="muted small">{t("dlg.dbg.bpHint")}</div>}
          </div>
        </div>
      </div>
    </section>
  );
}
