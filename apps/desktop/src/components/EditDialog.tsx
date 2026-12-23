import { useEffect, useRef, useState } from "react";

import { debug } from "../debug";
import { setOperand } from "../operands";
import { useT, type Key } from "../i18n";
import { fmtAddr, useStore } from "../store";
import { useModal } from "./useModal";

const TITLES: Record<NonNullable<ReturnType<typeof useStore.getState>["dialog"]>["kind"], Key> = {
  rename: "dlg.edit.t.rename",
  bookmark: "dlg.edit.t.bookmark",
  comment: "dlg.edit.t.comment",
  struct: "dlg.edit.t.struct",
  assemble: "dlg.edit.t.assemble",
  enum: "dlg.edit.t.enum",
  vartype: "dlg.edit.t.vartype",
  varname: "dlg.edit.t.varname",
  proto: "dlg.edit.t.proto",
  region: "dlg.edit.t.region",
  gdb: "dlg.edit.t.gdb",
};

/** Rename / comment prompt (N and ; in the listing). */
export function EditDialog() {
  const tr = useT();
  const dialog = useStore((s) => s.dialog);
  const info = useStore((s) => s.info);
  const [value, setValue] = useState("");
  const [choices, setChoices] = useState<[string, string][]>([]);
  const [pick, setPick] = useState(0);
  const [found, setFound] = useState<string[]>([]);
  const ref = useRef<HTMLInputElement & HTMLTextAreaElement>(null);
  const box = useRef<HTMLDivElement>(null);
  useModal(box, dialog != null);

  useEffect(() => {
    if (dialog) {
      setValue(dialog.initial);
      setChoices([]);
      setPick(0);
      if (dialog.kind === "enum" && dialog.value != null) {
        const param = /^([A-Za-z_]\w*)/.exec(dialog.ins?.comment ?? "")?.[1];
        useStore.getState().session?.enumCandidates(dialog.value, param).then(setChoices).catch(() => {});
      }
      setTimeout(() => ref.current?.select(), 0);
    }
  }, [dialog]);

  // Struct names offered while typing: the user's Local Types plus the debug-info (DWARF / PDB) ones.
  const wantsStruct = dialog?.kind === "struct" || dialog?.kind === "vartype";
  useEffect(() => {
    if (!wantsStruct) return;
    const q = value.replace(/\[.*$/, "").replace(/\*/g, "").trim();
    const t = setTimeout(() => {
      useStore.getState().session?.findTypes(q, 30).then((h) => setFound(h.filter((x) => x.kind === "struct").map((x) => x.name))).catch(() => {});
    }, 120);
    return () => clearTimeout(t);
  }, [wantsStruct, value]);

  if (!dialog) return null;
  const close = () => useStore.getState().set("dialog", null);
  const filtered = choices.filter(([e, t]) => !value.trim() || (e + " " + t).toLowerCase().includes(value.trim().toLowerCase()));
  const pickEnum = async (name: string) => {
    close();
    if (dialog.ins) await setOperand(dialog.ins, "enum", name);
  };
  const submit = async () => {
    const st = useStore.getState();
    close();
    if (dialog.kind === "rename") {
      const v = value.trim();
      if (v && !/^[A-Za-z_.$@?][\w.$@?:<>~-]*$/.test(v)) {
        st.toast(tr("dlg.edit.err.name"), "error");
        return;
      }
      await st.rename(dialog.va, v);
      st.toast(v ? tr("dlg.edit.ok.renamed", { name: v }) : tr("dlg.edit.ok.nameReset"), "success");
    } else if (dialog.kind === "struct") {
      const m = /^\s*([A-Za-z_]\w*)\s*(?:\[\s*(\d+)\s*\])?\s*$/.exec(value);
      if (!m) {
        st.toast(tr("dlg.edit.err.struct"), "error");
        return;
      }
      try {
        await st.session!.applyStruct(dialog.va, m[1], m[2] ? Number(m[2]) : 1);
        await st.afterEdit(false);
        st.toast(tr("dlg.edit.ok.applied", { name: `${m[1]}${m[2] ? `[${m[2]}]` : ""}` }), "success");
      } catch (e) {
        st.toast(e instanceof Error ? e.message : String(e), "error");
      }
    } else if (dialog.kind === "vartype") {
      const v = value.trim();
      if (v && !/^(struct\s+)?[A-Za-z_]\w*\s*\*$/.test(v)) {
        st.toast(tr("dlg.edit.err.vartype"), "error");
        return;
      }
      try {
        await st.session!.setVarType(dialog.va, dialog.varName ?? "", v);
        await st.afterEdit(false);
        st.toast(v ? tr("dlg.edit.ok.typeSet", { name: dialog.varName ?? "", type: v }) : tr("dlg.edit.ok.typeReset", { name: dialog.varName ?? "" }), "success");
      } catch (e) {
        st.toast(e instanceof Error ? e.message : String(e), "error");
      }
    } else if (dialog.kind === "gdb") {
      // `host:port [load base in hex]`, e.g. 127.0.0.1:1234 — the main process asks for confirmation.
      const m = /^([A-Za-z0-9._-]+)?:(\d{1,5})(?:\s+(?:base=)?(?:0x)?([0-9a-f]+))?$/i.exec(value.trim());
      if (!m || +m[2] < 1 || +m[2] > 65535) {
        st.toast(tr("dlg.edit.err.gdb"), "error");
        return;
      }
      await debug.connect(m[1] || "127.0.0.1", parseInt(m[2], 10), m[3] ? parseInt(m[3], 16) : undefined);
    } else if (dialog.kind === "region") {
      // `NAME START SIZE [kind]`, addresses in hex; `-START` removes the region that starts there.
      const v = value.trim();
      try {
        const rm = /^-\s*(?:0x)?([0-9a-f]+)$/i.exec(v);
        if (rm) {
          await st.session!.removeRegion(parseInt(rm[1], 16));
          await st.afterEdit(false);
          st.toast(tr("dlg.edit.ok.regionRemoved"), "success");
          return;
        }
        const m = /^(.+?)\s+(?:0x)?([0-9a-f]+)\s+(?:0x)?([0-9a-f]+)(?:\s+(ram|flash|rom|peripheral|other))?$/i.exec(v);
        if (!m) throw new Error(tr("dlg.edit.err.region"));
        await st.session!.setRegion(m[1], parseInt(m[2], 16), parseInt(m[3], 16), (m[4] ?? "other").toLowerCase());
        await st.afterEdit(false);
        st.toast(tr("dlg.edit.ok.regionSet", { name: m[1] }), "success");
      } catch (e) {
        st.toast(e instanceof Error ? e.message.replace(/^Error invoking remote method '[^']+': (Error: )?/, "") : String(e), "error");
      }
    } else if (dialog.kind === "proto") {
      const v = value.trim();
      try {
        await st.session!.setPrototype(dialog.va, v);
        await st.afterEdit(false);
        st.toast(v ? tr("dlg.edit.ok.protoSet") : tr("dlg.edit.ok.protoRemoved"), "success");
      } catch (e) {
        st.toast(e instanceof Error ? e.message.replace(/^Error invoking remote method '[^']+': (Error: )?/, "") : String(e), "error");
      }
    } else if (dialog.kind === "varname") {
      const v = value.trim();
      try {
        await st.session!.setVarName(dialog.va, dialog.varName ?? "", v);
        await st.afterEdit(false);
        st.toast(v ? tr("dlg.edit.ok.varRenamed", { name: dialog.varName ?? "", to: v }) : tr("dlg.edit.ok.varRestored", { name: dialog.varName ?? "" }), "success");
      } catch (e) {
        st.toast(e instanceof Error ? e.message : String(e), "error");
      }
    } else if (dialog.kind === "enum") {
      const c = filtered[Math.min(pick, filtered.length - 1)];
      if (!c || !dialog.ins) {
        st.toast(choices.length ? tr("dlg.edit.err.enumFilter") : tr("dlg.edit.err.enumNone"), "error");
        return;
      }
      await setOperand(dialog.ins, "enum", c[0]);
    } else if (dialog.kind === "assemble") {
      try {
        const bytes = await st.session!.assemble(dialog.va, value, true);
        await st.afterEdit(false);
        st.toast(tr("dlg.edit.ok.assembled", { count: bytes.length / 2, bytes: bytes.replace(/(..)/g, "$1 ").trim() }), "success");
      } catch (e) {
        st.toast(e instanceof Error ? e.message : String(e), "error");
      }
    } else if (dialog.kind === "bookmark") {
      await st.bookmark(dialog.va, value.trim() ? value.trim() : null);
      st.toast(value.trim() ? tr("dlg.edit.ok.bmSaved") : tr("dlg.edit.ok.bmRemoved"), "success");
    } else {
      await st.comment(dialog.va, value);
    }
  };

  const isRename = dialog.kind !== "comment";
  const structNames = [...new Set([...Object.keys(useStore.getState().annotations.types?.structs ?? {}), ...found])];
  return (
    <div className="modal-veil" onMouseDown={close}>
      <div ref={box} className="modal" role="dialog" aria-modal="true" aria-labelledby="edit-title" onMouseDown={(e) => e.stopPropagation()}>
        <h2 className="modal-title" id="edit-title">
          {tr(TITLES[dialog.kind])}{" "}
          {dialog.kind === "vartype" || dialog.kind === "varname" ? <span className="mono muted">{dialog.varName}</span> : <span className="mono muted">{fmtAddr(dialog.va, info)}</span>}
        </h2>
        {isRename ? (
          <input
            ref={ref}
            aria-label={tr("dlg.edit.newValue")}
            className="input mono"
            value={value}
            onChange={(e) => setValue(e.target.value)}
            list={dialog.kind === "struct" ? "struct-names" : dialog.kind === "vartype" ? "vartype-names" : undefined}
            placeholder={
              dialog.kind === "enum"
                ? tr("dlg.edit.ph.enum", { value: dialog.value != null && dialog.value < 0 ? "-0x" + (-dialog.value).toString(16) : "0x" + (dialog.value ?? 0).toString(16) })
                : dialog.kind === "struct"
                ? structNames.length
                  ? tr("dlg.edit.ph.struct", { name: structNames[0] })
                  : tr("dlg.edit.ph.structNone")
                : dialog.kind === "vartype"
                ? structNames.length
                  ? tr("dlg.edit.ph.vartype", { name: structNames[0] })
                  : tr("dlg.edit.ph.vartypeNone")
                : dialog.kind === "varname"
                ? tr("dlg.edit.ph.varname")
                : dialog.kind === "proto"
                ? tr("dlg.edit.ph.proto")
                : dialog.kind === "gdb"
                ? tr("dlg.edit.ph.gdb")
                : dialog.kind === "region"
                ? tr("dlg.edit.ph.region")
                : dialog.kind === "assemble"
                ? tr("dlg.edit.ph.assemble")
                : dialog.kind === "bookmark"
                  ? tr("dlg.edit.ph.bookmark")
                  : tr("dlg.edit.ph.rename")
            }
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                // Closing gives focus back at once: without this, the same key press would click what gets it.
                e.preventDefault();
                submit();
              }
              if (e.key === "Escape") close();
              if (dialog.kind === "enum" && (e.key === "ArrowDown" || e.key === "ArrowUp")) {
                e.preventDefault();
                setPick((p) => Math.max(0, Math.min(filtered.length - 1, p + (e.key === "ArrowDown" ? 1 : -1))));
              }
            }}
          />
        ) : null}
        {dialog.kind === "enum" && (
          <div className="enum-list mono">
            {filtered.map(([e, t], i) => (
              <button key={e} className={`enum-row ${i === Math.min(pick, filtered.length - 1) ? "sel" : ""}`} onMouseEnter={() => setPick(i)} onClick={() => pickEnum(e)}>
                <span className="enum-text">{t}</span>
                <span className="muted small">{e}</span>
              </button>
            ))}
            {filtered.length === 0 && <div className="muted small">{choices.length ? tr("dlg.edit.enumNoMatch") : tr("dlg.edit.enumNoMember")}</div>}
          </div>
        )}
        {dialog.kind === "struct" && (
          <datalist id="struct-names">
            {structNames.map((n) => (
              <option key={n} value={n} />
            ))}
          </datalist>
        )}
        {dialog.kind === "vartype" && (
          <datalist id="vartype-names">
            {structNames.map((n) => (
              <option key={n} value={`${n} *`} />
            ))}
          </datalist>
        )}
        {dialog.kind === "comment" && (
          <textarea
            ref={ref}
            className="input mono textarea"
            aria-label={tr("dlg.edit.comment")}
            value={value}
            rows={4}
            onChange={(e) => setValue(e.target.value)}
            placeholder={tr("dlg.edit.ph.comment")}
            onKeyDown={(e) => {
              if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) submit();
              if (e.key === "Escape") close();
            }}
          />
        )}
        <div className="modal-actions">
          <span className="muted small">{tr(isRename ? "dlg.edit.hintEnter" : "dlg.edit.hintCtrlEnter")}</span>
          <button className="btn sm" onClick={close}>
            {tr("common.cancel")}
          </button>
          <button className="btn sm primary" onClick={submit}>
            {tr("dlg.save")}
          </button>
        </div>
      </div>
    </div>
  );
}
