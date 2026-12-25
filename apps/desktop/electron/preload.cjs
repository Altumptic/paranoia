// The only surface the renderer gets: a handful of explicit functions.

const { contextBridge, ipcRenderer, webUtils } = require("electron");

contextBridge.exposeInMainWorld("paranoia", {
  engine: (req) => ipcRenderer.invoke("engine:request", req),
  openDialog: () => ipcRenderer.invoke("dialog:open"),
  pdbDialog: () => ipcRenderer.invoke("dialog:pdb"),
  svdDialog: () => ipcRenderer.invoke("dialog:svd"),
  info: () => ipcRenderer.invoke("app:info"),
  checkForUpdates: () => ipcRenderer.invoke("update:check"),
  // Known before the first paint, so the title bar can reserve room for the traffic lights.
  platform: process.platform,
  reveal: (p) => ipcRenderer.invoke("app:reveal", p),
  saveDialog: (name, filters) => ipcRenderer.invoke("dialog:save", name, filters),
  writeText: (p, text) => ipcRenderer.invoke("file:write-text", p, text),
  setTitleBar: (color, symbolColor) => ipcRenderer.send("app:titlebar", { color, symbolColor }),
  pathForFile: (file) => {
    try {
      const p = webUtils.getPathForFile(file) || null;
      // Only files dropped from disk have a path; let the main process open this one.
      if (p) ipcRenderer.send("path:allow", p);
      return p;
    } catch {
      return null;
    }
  },
  onOpenPath: (cb) => {
    const h = (_e, p) => cb(p);
    ipcRenderer.on("app:open-path", h);
    return () => ipcRenderer.removeListener("app:open-path", h);
  },
  python: {
    status: () => ipcRenderer.invoke("python:status"),
    run: (code, handle, cursor) => ipcRenderer.invoke("python:run", code, handle, cursor),
    stop: () => ipcRenderer.invoke("python:stop"),
    /** Output, exit, goto and refresh events from the running script. */
    on: (cb) => {
      const channels = ["python:output", "python:exit", "python:goto", "python:refresh"];
      const hs = channels.map((ch) => {
        const h = (_e, p) => cb(ch.slice(7), p);
        ipcRenderer.on(ch, h);
        return [ch, h];
      });
      return () => hs.forEach(([ch, h]) => ipcRenderer.removeListener(ch, h));
    },
  },
  ai: {
    get: () => ipcRenderer.invoke("ai:get"),
    set: (s) => ipcRenderer.invoke("ai:set", s),
    ask: (req) => ipcRenderer.invoke("ai:ask", req),
    cancel: () => ipcRenderer.invoke("ai:cancel"),
    models: () => ipcRenderer.invoke("ai:models"),
    test: () => ipcRenderer.invoke("ai:test"),
    ledger: () => ipcRenderer.invoke("ai:ledger"),
    clearLedger: (lang) => ipcRenderer.invoke("ai:ledgerClear", lang),
  },
  agent: {
    status: () => ipcRenderer.invoke("agent:status"),
  },
  plugins: {
    list: () => ipcRenderer.invoke("plugins:list"),
    folder: () => ipcRenderer.invoke("plugins:folder"),
    run: (id, commandId) => ipcRenderer.invoke("plugins:run", id, commandId),
    hook: (id, event, data) => ipcRenderer.invoke("plugins:hook", id, event, data),
  },
  onEngineRestarted: (cb) => {
    const h = (_e, r) => cb(r);
    ipcRenderer.on("engine:restarted", h);
    return () => ipcRenderer.removeListener("engine:restarted", h);
  },
});
