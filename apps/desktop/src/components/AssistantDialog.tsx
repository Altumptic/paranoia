import { AlertTriangle } from "lucide-react";
import { useEffect, useRef, useState } from "react";

import { desktop, type AiSettings } from "../engine/client";
import { useT } from "../i18n";
import { useStore } from "../store";
import { useModal } from "./useModal";

/** Model servers. Local ones keep everything on this computer; hosted ones need an API key and get
 *  the decompiled text of the function you ask about. "Load models" fills in the model names a
 *  server actually offers, so presets only carry a model where one is a safe default. */
const PRESETS: { label: string; endpoint: string; model: string; local?: boolean }[] = [
  { label: "Ollama", endpoint: "http://127.0.0.1:11434/v1", model: "", local: true },
  { label: "LM Studio", endpoint: "http://127.0.0.1:1234/v1", model: "", local: true },
  { label: "llama.cpp", endpoint: "http://127.0.0.1:8080/v1", model: "", local: true },
  { label: "Jan", endpoint: "http://127.0.0.1:1337/v1", model: "", local: true },
  { label: "vLLM", endpoint: "http://127.0.0.1:8000/v1", model: "", local: true },
  { label: "Claude", endpoint: "https://api.anthropic.com/v1", model: "claude-opus-5-5" },
  { label: "OpenAI / Codex", endpoint: "https://api.openai.com/v1", model: "" },
  { label: "OpenCode", endpoint: "https://opencode.ai/inference/openai/v1", model: "" },
  { label: "DeepSeek", endpoint: "https://api.deepseek.com/v1", model: "deepseek-chat" },
  { label: "Kimi", endpoint: "https://api.moonshot.ai/v1", model: "" },
  { label: "Gemini", endpoint: "https://generativelanguage.googleapis.com/v1beta/openai", model: "" },
  { label: "Mistral", endpoint: "https://api.mistral.ai/v1", model: "" },
  { label: "Grok", endpoint: "https://api.x.ai/v1", model: "" },
  { label: "Groq", endpoint: "https://api.groq.com/openai/v1", model: "" },
  { label: "Together", endpoint: "https://api.together.xyz/v1", model: "" },
  { label: "OpenRouter", endpoint: "https://openrouter.ai/api/v1", model: "" },
];

function useEsc(open: boolean, close: () => void) {
  useEffect(() => {
    if (!open) return;
    const key = (e: KeyboardEvent) => e.key === "Escape" && close();
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  });
}

const cleanError = (e: unknown) => (e instanceof Error ? e.message.replace(/^Error invoking remote method '[^']+': (Error: )?/, "") : String(e));

/** Assistant → Settings: which model server to use. Off until an endpoint is set. */
export function AiSettingsDialog() {
  const t = useT();
  const open = useStore((s) => s.aiSettingsOpen);
  const [cur, setCur] = useState<AiSettings | null>(null);
  const [endpoint, setEndpoint] = useState("");
  const [model, setModel] = useState("");
  const [key, setKey] = useState("");
  const [redactStrings, setRedactStrings] = useState(false);
  const [redactIps, setRedactIps] = useState(false);
  const [models, setModels] = useState<string[]>([]);
  const [note, setNote] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const close = () => useStore.getState().set("aiSettingsOpen", false);
  useEsc(open, close);

  useEffect(() => {
    if (!open || !desktop) return;
    setErr(null);
    setNote(null);
    setModels([]);
    setKey("");
    desktop.ai
      .get()
      .then((s) => {
        setCur(s);
        setEndpoint(s.endpoint);
        setModel(s.model);
        setRedactStrings(s.redactStrings);
        setRedactIps(s.redactIps);
      })
      .catch((e) => setErr(String(e)));
  }, [open]);
  const ref = useRef<HTMLDivElement>(null);
  useModal(ref, open && !!desktop);

  if (!open || !desktop) return null;
  const remote = endpoint.trim() !== "" && !/^https?:\/\/(localhost|127(\.\d+){3}|\[::1\])(:|\/|$)/i.test(endpoint.trim());

  /** Saves the fields (a remote host is confirmed natively) and runs `then` on success. */
  const run = async (then?: () => Promise<void>, clearKey = false) => {
    setBusy(true);
    setErr(null);
    setNote(null);
    try {
      const s = await desktop!.ai.set({ endpoint, model, key: clearKey ? "" : key ? key : undefined, redactStrings, redactIps });
      setCur(s);
      setKey("");
      if (then) await then();
      else {
        useStore.getState().toast(s.endpoint ? t(s.local ? "dlg.ai.usesLocal" : "dlg.ai.uses", { host: s.host }) : t("dlg.ai.off"), "success");
        close();
      }
    } catch (e) {
      setErr(cleanError(e));
    } finally {
      setBusy(false);
    }
  };
  const loadModels = () =>
    run(async () => {
      const ids = await desktop!.ai.models();
      setModels(ids);
      setNote(ids.length ? t("dlg.ai.models", { count: ids.length }) : t("dlg.ai.noModels"));
      if (!model && ids.length) setModel(ids[0]);
    });
  const test = () =>
    run(async () => {
      const r = await desktop!.ai.test();
      setNote(t("dlg.ai.answered", { host: r.host, seconds: (r.millis / 1000).toFixed(1), text: r.text }));
    });

  return (
    <div className="modal-veil" onMouseDown={close}>
      <div ref={ref} className="modal ai-modal" role="dialog" aria-modal="true" aria-labelledby="ai-settings-title" onMouseDown={(e) => e.stopPropagation()}>
        <h2 className="modal-title" id="ai-settings-title">
          {t("dlg.ai.title")}
        </h2>
        <p className="muted small">
          {t("dlg.ai.intro")}
        </p>
        <div className="ai-presets-head muted small">{t("dlg.ai.local")}</div>
        <div className="ai-presets">
          {PRESETS.filter((p) => p.local).map((p) => (
            <button key={p.label} className={`btn sm${endpoint === p.endpoint ? " on" : ""}`} aria-pressed={endpoint === p.endpoint} onClick={() => (setEndpoint(p.endpoint), setModel(p.model), setModels([]))}>
              {p.label}
            </button>
          ))}
        </div>
        <div className="ai-presets-head muted small">{t("dlg.ai.cloud")}</div>
        <div className="ai-presets">
          {PRESETS.filter((p) => !p.local).map((p) => (
            <button key={p.label} className={`btn sm${endpoint === p.endpoint ? " on" : ""}`} aria-pressed={endpoint === p.endpoint} onClick={() => (setEndpoint(p.endpoint), setModel(p.model), setModels([]))}>
              {p.label}
            </button>
          ))}
        </div>
        <label className="ai-field">
          <span>{t("dlg.ai.endpoint")}</span>
          <input className="input mono" value={endpoint} placeholder="http://127.0.0.1:11434/v1" spellCheck={false} onChange={(e) => setEndpoint(e.target.value)} />
        </label>
        <label className="ai-field">
          <span>{t("dlg.ai.model")}</span>
          <input
            className="input mono"
            value={model}
            list="ai-models"
            placeholder={t("dlg.ai.modelPh")}
            spellCheck={false}
            onChange={(e) => setModel(e.target.value)}
          />
          <datalist id="ai-models">
            {models.map((m) => (
              <option key={m} value={m} />
            ))}
          </datalist>
        </label>
        <label className="ai-field">
          <span>{t("dlg.ai.key")} {cur?.hasKey && <em className="muted">{t("dlg.ai.keySaved")}</em>}</span>
          <input
            className="input mono"
            type="password"
            value={key}
            placeholder={cur?.hasKey ? t("dlg.ai.keyKeep") : t("dlg.ai.keyNone")}
            autoComplete="off"
            onChange={(e) => setKey(e.target.value)}
          />
        </label>
        {cur && !cur.encryption && <div className="muted small">{t("dlg.ai.noEncryption")}</div>}
        <div className="ai-presets-head muted small">{t("dlg.ai.privacy")}</div>
        <label className="ai-check">
          <input type="checkbox" checked={redactStrings} onChange={(e) => setRedactStrings(e.target.checked)} />
          <span>
            {t("dlg.ai.redactStrings")} <span className="muted">(<span className="mono">{"<str#N len=L>"}</span>)</span>
          </span>
        </label>
        <label className="ai-check">
          <input type="checkbox" checked={redactIps} onChange={(e) => setRedactIps(e.target.checked)} />
          <span>
            {t("dlg.ai.redactIps")} <span className="muted">(<span className="mono">{"<ip#N>"}</span>)</span>
          </span>
        </label>
        {remote && (
          <div className="ai-warn" role="alert">
            <AlertTriangle size={14} aria-hidden="true" />
            <span>{t("dlg.ai.remoteWarn")}</span>
          </div>
        )}
        {note && <div className="muted small">{note}</div>}
        {err && <div className="search-error">{err}</div>}
        <div className="ai-presets-head muted small">{t("dlg.prefs.agents")}</div>
        <div className="ai-presets">
          <button
            type="button"
            className="btn sm"
            onClick={() => {
              close();
              useStore.getState().set("agentConnectOpen", true);
            }}
          >
            {t("m.aiConnect")}
          </button>
          <button
            type="button"
            className="btn sm"
            onClick={() => {
              close();
              useStore.getState().set("ledgerOpen", true);
            }}
          >
            {t("m.aiLedger")}
          </button>
        </div>
        <div className="modal-actions">
          {cur?.hasKey ? (
            <button className="btn sm" disabled={busy} onClick={() => run(undefined, true)}>
              {t("dlg.ai.removeKey")}
            </button>
          ) : (
            <span className="muted small">{t("dlg.escClose")}</span>
          )}
          <button className="btn sm" disabled={busy || !endpoint.trim()} onClick={loadModels} title={t("dlg.ai.loadModelsTip")}>
            {t("dlg.ai.loadModels")}
          </button>
          <button className="btn sm" disabled={busy || !endpoint.trim() || !model.trim()} onClick={test} title={t("dlg.ai.testTip")}>
            {t("dlg.ai.test")}
          </button>
          <button className="btn sm primary" disabled={busy} onClick={() => run()}>
            {t("dlg.save")}
          </button>
        </div>
      </div>
    </div>
  );
}

/** The assistant's answer for the function under the cursor. */
export function AssistantDialog() {
  const t = useT();
  const a = useStore((s) => s.assistant);
  const [question, setQuestion] = useState("");
  const close = () => {
    desktop?.ai.cancel().catch(() => {});
    useStore.getState().set("assistant", null);
  };
  useEsc(a != null, close);
  const ref = useRef<HTMLDivElement>(null);
  useModal(ref, a != null);
  if (!a) return null;
  const st = useStore.getState;
  return (
    <div className="modal-veil" onMouseDown={close}>
      <div ref={ref} className="modal ai-modal" role="dialog" aria-modal="true" aria-labelledby="ai-title" onMouseDown={(e) => e.stopPropagation()}>
        <h2 className="modal-title" id="ai-title">
          {a.title} <span className="mono muted">{a.fn}</span>
        </h2>
        {a.state === "busy" && <div className="muted">{t("dlg.ai.asking")}</div>}
        {a.state === "error" && <div className="search-error">{a.text}</div>}
        {a.state === "done" && (
          <>
            {a.name ? (
              <div className="ai-name">
                <span className="mono">{a.name.name}</span>
                <span className="muted small">{a.name.reason}</span>
              </div>
            ) : (
              <div className="ai-answer">{a.text}</div>
            )}
            {a.chat && a.chat.length > 2 && (
              <div className="ai-chat">
                {a.chat.slice(2).map((m, i) => (
                  <div key={i} className={`ai-turn ${m.role}`}>
                    <span className="muted small">{m.role === "user" ? t("dlg.ai.you") : t("dlg.ai.assistant")}</span>
                    <div className="ai-answer">{m.content}</div>
                  </div>
                ))}
              </div>
            )}
            {a.asking && <div className="muted small">{t("dlg.ai.asking")}</div>}
            <form
              className="ai-ask"
              onSubmit={(e) => {
                e.preventDefault();
                const q = question.trim();
                if (!q || a.asking) return;
                setQuestion("");
                void st().askFollowUp(q);
              }}
            >
              <input className="input" aria-label={t(a.va == null ? "dlg.ai.followFileLabel" : "dlg.ai.followLabel")} value={question} placeholder={t(a.va == null ? "dlg.ai.followFilePh" : "dlg.ai.followPh")} maxLength={2000} onChange={(e) => setQuestion(e.target.value)} disabled={a.asking} />
              <button className="btn sm" type="submit" disabled={a.asking || !question.trim()}>
                {t("dlg.ai.ask")}
              </button>
            </form>
            <div className="muted small ai-foot">
              {t(a.va == null ? "dlg.ai.footFile" : "dlg.ai.foot", { who: a.local ? t("dlg.ai.thisComputer") : a.host })}
            </div>
          </>
        )}
        <div className="modal-actions">
          <span className="muted small">{t("dlg.escClose")}</span>
          <button className="btn sm" onClick={close}>
            {t("common.close")}
          </button>
          {a.state === "done" && !a.name && a.va != null && (
            <button
              type="button"
              className="btn sm"
              onClick={async () => {
                await st().applyAssistantComment(a.va!, a.text);
              }}
            >
              {t("dlg.ai.applyComment")}
            </button>
          )}
          {a.state === "done" && a.name && a.va != null && (
            <button
              className="btn sm primary"
              onClick={async () => {
                await st().rename(a.va!, a.name!.name);
                st().set("assistant", null);
              }}
            >
              {t("dlg.ai.applyName")}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
