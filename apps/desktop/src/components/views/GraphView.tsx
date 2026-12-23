import dagre from "@dagrejs/dagre";
import { Code2, Maximize, Minus, Plus } from "lucide-react";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";

import type { FunctionGraph, GraphBlock } from "../../engine/types";
import { useT } from "../../i18n";
import { hex, useStore } from "../../store";
import { labelHints } from "./labelHints";
import { InstructionText, rawTarget } from "./Listing";

const CHAR_W = 8.1; // JetBrains Mono at 13.5px: advance 0.6 em
const LINE_H = 24;
const PAD_X = 16;
const MAX_BLOCKS = 2500;
/** Below this zoom the 12 px code is under 6 px on screen: blocks show only their name. */
const LOD_K = 0.5;
/** A graph opens between this zoom (still readable) and 100%. */
const OPEN_MIN_K = 0.6;
/** Height taken by the title and tools above the graph and by the legend below it. */
const HUD_TOP = 48;
const HUD_BOTTOM = 32;

interface Node {
  b: GraphBlock;
  x: number;
  y: number;
  w: number;
  h: number;
}
interface EdgeL {
  from: number;
  to: number;
  kind: string;
  d: string;
  back: boolean;
}
interface Layout {
  nodes: Node[];
  edges: EdgeL[];
  width: number;
  height: number;
}

/** Width of a block in characters, counted the way a line renders (see .gb-addr, .mnem and .cmt in views.css). */
function blockWidth(b: GraphBlock, aw: number): number {
  let max = 0;
  for (const i of b.instructions) {
    const ops = i.operands.reduce((n, t) => n + t.t.length, 0);
    // A mnemonic takes at least 8ch plus a 1ch margin; a comment takes a 3ch margin and its "; " prefix,
    // and two comments on one line are 2ch apart.
    const mnem = Math.max(8, i.mnemonic.length) + 1;
    const user = i.user_comment ? i.user_comment.length + 5 : 0;
    const auto = i.comment ? Math.min(i.comment.length, 60) + 5 : 0;
    const raw = rawTarget(i);
    const rawW = raw ? raw.length + 1 : 0;
    max = Math.max(max, aw + 2 + mnem + ops + rawW + user + auto + (user && auto ? 2 : 0));
  }
  return Math.min(900, Math.max(180, max * CHAR_W + PAD_X * 2));
}

function layoutGraph(g: FunctionGraph, aw: number): Layout {
  const d = new dagre.graphlib.Graph({ multigraph: true });
  d.setGraph({ rankdir: "TB", nodesep: 40, ranksep: 60, edgesep: 14, marginx: 40, marginy: 40 });
  d.setDefaultEdgeLabel(() => ({}));
  for (const b of g.blocks) {
    const labelRows = b.instructions[0]?.label ? 1 : 0;
    d.setNode(String(b.start), { width: blockWidth(b, aw), height: (b.instructions.length + labelRows) * LINE_H + 20 });
  }
  const starts = new Set(g.blocks.map((b) => b.start));
  for (const b of g.blocks)
    for (const e of b.succs) if (starts.has(e.to)) d.setEdge(String(b.start), String(e.to), { kind: e.kind }, `${b.start}-${e.to}-${e.kind}`);
  dagre.layout(d);

  const pos = new Map<number, Node>();
  const nodes: Node[] = g.blocks.map((b) => {
    const n = d.node(String(b.start));
    const node = { b, x: n.x - n.width / 2, y: n.y - n.height / 2, w: n.width, h: n.height };
    pos.set(b.start, node);
    return node;
  });

  const edges: EdgeL[] = d.edges().map((e) => {
    const data = d.edge(e) as { kind: string; points: { x: number; y: number }[] };
    const pts = data.points;
    // Rounded orthogonal-ish path through dagre's control points.
    let path = `M${pts[0].x},${pts[0].y}`;
    for (let i = 1; i < pts.length - 1; i++) {
      const p = pts[i];
      const n = pts[i + 1];
      path += ` Q${p.x},${p.y} ${(p.x + n.x) / 2},${(p.y + n.y) / 2}`;
    }
    const last = pts[pts.length - 1];
    path += ` L${last.x},${last.y}`;
    const from = Number(e.v);
    const to = Number(e.w);
    return { from, to, kind: data.kind, d: path, back: (pos.get(to)?.y ?? 0) <= (pos.get(from)?.y ?? 0) };
  });
  const gr = d.graph();
  return { nodes, edges, width: gr.width ?? 0, height: gr.height ?? 0 };
}

/**
 * The camera a graph opens with: fitted to the panel (never above 100% or below OPEN_MIN_K) and centred on the
 * entry block. An axis on which the whole graph fits keeps it all in view; on an axis it does not, the entry
 * block is centred across and put at the top.
 */
function openView(layout: Layout, entry: Node, w: number, h: number) {
  const free = h - HUD_TOP - HUD_BOTTOM;
  const k = Math.min(1, Math.max(OPEN_MIN_K, Math.min(w / layout.width, free / layout.height) * 0.96));
  const gw = layout.width * k;
  const gh = layout.height * k;
  // A block wider than the panel starts at its left edge, where the code starts.
  let x = entry.w * k > w ? 16 - entry.x * k : w / 2 - (entry.x + entry.w / 2) * k;
  if (gw <= w) x = Math.min(w - gw, Math.max(0, x));
  const y = gh <= free ? HUD_TOP + (free - gh) / 2 : HUD_TOP - entry.y * k;
  return { x, y, k };
}

export function GraphView() {
  const session = useStore((s) => s.session)!;
  const info = useStore((s) => s.info)!;
  const cursor = useStore((s) => s.cursor);
  const revision = useStore((s) => s.revision);
  const breakpoints = useStore((s) => s.breakpoints);
  const debugPc = useStore((s) => (s.debug?.state === "paused" ? s.debug.pc : null));
  const st = useStore.getState;
  const t = useT();

  const [graph, setGraph] = useState<FunctionGraph | null>(null);
  const [state, setState] = useState<"idle" | "loading" | "none" | "big">("idle");
  const [view, setView] = useState({ x: 0, y: 0, k: 1 });
  const box = useRef<HTMLDivElement>(null);
  const drag = useRef<{ x: number; y: number; vx: number; vy: number } | null>(null);

  // Load the function containing the cursor (skip if it is already shown).
  useEffect(() => {
    if (cursor == null) return;
    if (graph && graph.blocks.some((b) => cursor >= b.start && cursor < b.end) && state === "idle") return;
    let live = true;
    setState("loading");
    session.graph(cursor).then((g) => {
      if (!live) return;
      if (!g) {
        setGraph(null);
        setState("none");
      } else if (g.blocks.length > MAX_BLOCKS) {
        setGraph(null);
        setState("big");
      } else {
        setGraph(g);
        setState("idle");
      }
    });
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [cursor, session]);

  // Refresh contents after renames / comments without moving the camera.
  useEffect(() => {
    if (!graph) return;
    let live = true;
    session.graph(graph.address).then((g) => live && g && setGraph(g));
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [revision]);

  // Short addresses: as wide as the largest block end needs (at least four digits).
  const aw = useMemo(() => Math.max(4, ...(graph?.blocks ?? []).map((b) => b.end.toString(16).length)), [graph]);
  const hints = useMemo(() => labelHints((graph?.blocks ?? []).flatMap((b) => b.instructions).sort((a, b) => a.address - b.address)), [graph]);
  const layout = useMemo(() => (graph ? layoutGraph(graph, aw) : null), [graph, aw]);

  const fit = useCallback(() => {
    const el = box.current;
    if (!el || !layout) return;
    const free = el.clientHeight - HUD_TOP - HUD_BOTTOM;
    const k = Math.min(1, Math.max(0.08, Math.min(el.clientWidth / layout.width, free / layout.height) * 0.96));
    setView({ k, x: (el.clientWidth - layout.width * k) / 2, y: HUD_TOP + Math.max(0, (free - layout.height * k) / 2) });
  }, [layout]);

  // A new function opens fitted (see openView), and stays fitted while the panel changes size, until the user
  // moves or zooms it. A refresh of the same function at the same size leaves the camera alone.
  const opened = useRef<{ address: number; size: string; moved: boolean } | null>(null);
  const moved = () => {
    if (opened.current) opened.current.moved = true;
  };
  useLayoutEffect(() => {
    const el = box.current;
    if (!el || !layout || !graph) return;
    if (opened.current?.address !== graph.address) opened.current = { address: graph.address, size: "", moved: false };
    const entry = layout.nodes.find((n) => n.b.start === graph.address) ?? layout.nodes[0];
    const place = () => {
      const o = opened.current!;
      const size = `${el.clientWidth}x${el.clientHeight}`;
      if (o.moved || o.size === size || !el.clientWidth || !el.clientHeight) return;
      o.size = size;
      setView(openView(layout, entry, el.clientWidth, el.clientHeight));
    };
    place();
    const watch = new ResizeObserver(place);
    watch.observe(el);
    return () => watch.disconnect();
  }, [layout, graph]);

  const onWheel = (e: React.WheelEvent) => {
    const el = box.current!;
    const r = el.getBoundingClientRect();
    const mx = e.clientX - r.left;
    const my = e.clientY - r.top;
    moved();
    if (e.ctrlKey || e.metaKey || !e.shiftKey) {
      const f = Math.exp(-e.deltaY * (e.ctrlKey ? 0.01 : 0.0015));
      setView((v) => {
        const k = Math.min(3, Math.max(0.05, v.k * f));
        return { k, x: mx - ((mx - v.x) * k) / v.k, y: my - ((my - v.y) * k) / v.k };
      });
    } else {
      setView((v) => ({ ...v, x: v.x - e.deltaY }));
    }
  };

  const zoomBy = (f: number) => {
    moved();
    const el = box.current!;
    const mx = el.clientWidth / 2;
    const my = el.clientHeight / 2;
    setView((v) => {
      const k = Math.min(3, Math.max(0.05, v.k * f));
      return { k, x: mx - ((mx - v.x) * k) / v.k, y: my - ((my - v.y) * k) / v.k };
    });
  };

  const onKey = (e: React.KeyboardEvent) => {
    if (e.key === " ") {
      e.preventDefault();
      st().set("centerTab", "disasm");
    } else if (e.key === "f" || e.key === "F") (moved(), fit());
    else if (e.key === "+" || e.key === "=") zoomBy(1.2);
    else if (e.key === "-") zoomBy(1 / 1.2);
    else if (e.key === "n" || e.key === "N") {
      if (graph) st().set("dialog", { kind: "rename", va: graph.address, initial: graph.name });
    } else if (e.key === ";" && cursor != null) st().set("dialog", { kind: "comment", va: cursor, initial: "" });
    else if ((e.key === "x" || e.key === "X") && cursor != null) st().set("xrefsFor", cursor);
    else if (e.key === "Tab") {
      e.preventDefault();
      st().set("centerTab", "pseudo");
    }
  };

  if (!info.disassembly_supported) return <div className="empty">{t("view.graph.unsupported")}</div>;
  if (state === "none")
    return (
      <div className="empty">
        <div>
          <p>{t("view.noFunction")}</p>
          <button className="btn sm" onClick={() => st().set("centerTab", "disasm")}>
            <Code2 size={13} /> {t("view.openListing")}
          </button>
        </div>
      </div>
    );
  if (state === "big") return <div className="empty">{t("view.graph.tooBig", { count: MAX_BLOCKS })}</div>;

  return (
    <div
      ref={box}
      className={`graph ${view.k < LOD_K ? "lod" : ""}`}
      tabIndex={0}
      onKeyDown={onKey}
      onWheel={onWheel}
      onPointerDown={(e) => {
        if ((e.target as HTMLElement).closest(".gblock")) return;
        (e.currentTarget as HTMLElement).setPointerCapture(e.pointerId);
        drag.current = { x: e.clientX, y: e.clientY, vx: view.x, vy: view.y };
      }}
      onPointerMove={(e) => {
        const d = drag.current;
        if (!d) return;
        moved();
        setView((v) => ({ ...v, x: d.vx + e.clientX - d.x, y: d.vy + e.clientY - d.y }));
      }}
      onPointerUp={() => (drag.current = null)}
    >
      {layout && graph && (
        <div className="graph-layer" style={{ transform: `translate3d(${view.x}px, ${view.y}px, 0) scale(${view.k})`, width: layout.width, height: layout.height }}>
          <svg className="graph-edges" width={layout.width} height={layout.height}>
            <defs>
              {["true", "false", "uncond", "fall", "case"].map((k) => (
                <marker key={k} id={`arr-${k}`} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
                  {/* Not taken: an open chevron, so the branch direction does not rest on red vs green. */}
                  <path d={k === "false" ? "M1.5,1.5 L9,5 L1.5,8.5" : "M0,0 L10,5 L0,10 z"} className={`arrow-${k}`} />
                </marker>
              ))}
            </defs>
            {layout.edges.map((e, i) => (
              <path key={i} d={e.d} className={`edge edge-${e.kind} ${e.back ? "back" : ""}`} markerEnd={`url(#arr-${e.kind})`} />
            ))}
          </svg>
          {layout.nodes.map((n) => {
            const active = cursor != null && cursor >= n.b.start && cursor < n.b.end;
            const entry = n.b.start === graph.address;
            return (
              <div key={n.b.start} className={`gblock mono ${active ? "active" : ""} ${entry ? "entry" : ""}`} style={{ left: n.x, top: n.y, width: n.w, height: n.h }}>
                {view.k < LOD_K && (
                  <div className="gb-lod" style={{ fontSize: Math.min(n.h - 8, 10 / view.k) }} aria-hidden>
                    {n.b.instructions[0]?.label ?? hex(n.b.start, aw)}
                  </div>
                )}
                {n.b.instructions[0]?.label && (
                  <div className="gb-label">
                    {n.b.instructions[0].label}
                    {hints.get(n.b.start) && <span className="l-hint">{t(hints.get(n.b.start) === "memOk" ? "view.hint.memOk" : "view.hint.memNone")}</span>}
                  </div>
                )}
                {n.b.instructions.map((ins) => (
                  <div
                    key={ins.address}
                    className={`gb-line ${cursor === ins.address ? "sel" : ""} ${debugPc === ins.address ? "pc" : ""} ${breakpoints.has(ins.address) ? "bp" : ""}`}
                    onMouseDown={() => st().setCursor(ins.address)}
                    onDoubleClick={() => ins.target != null && st().goto(ins.target)}
                    onContextMenu={(e) => {
                      e.preventDefault();
                      st().setCursor(ins.address);
                      st().set("contextMenu", { x: e.clientX, y: e.clientY, va: ins.address, ins });
                    }}
                  >
                    <span className="gb-addr">{hex(ins.address, aw)}</span>
                    <InstructionText ins={ins} onFollow={(va) => st().goto(va)} />
                  </div>
                ))}
              </div>
            );
          })}
        </div>
      )}
      {state === "loading" && (
        <div className="view-busy">
          <div className="spinner" /> {t("view.graph.layingOut")}
        </div>
      )}
      {graph && (
        <div className="graph-hud">
          <div className="graph-title mono">
            {graph.name}
            <span className="muted"> · {t("view.graph.blocks", { count: graph.blocks.length })}</span>
          </div>
          <div className="graph-tools">
            <button className="icon-btn" onClick={() => zoomBy(1 / 1.2)} title={t("view.graph.zoomOut")}>
              <Minus size={14} />
            </button>
            <span className="zoom mono">{Math.round(view.k * 100)}%</span>
            <button className="icon-btn" onClick={() => zoomBy(1.2)} title={t("view.graph.zoomIn")}>
              <Plus size={14} />
            </button>
            <button className="icon-btn" onClick={() => (moved(), fit())} title={t("view.graph.fit")}>
              <Maximize size={14} />
            </button>
          </div>
        </div>
      )}
      {graph && <Legend />}
      {layout && box.current && (layout.width * view.k > box.current.clientWidth || layout.height * view.k > box.current.clientHeight) && (
        <Minimap layout={layout} view={view} box={box} cursor={cursor} onMove={(x, y) => (moved(), setView((v) => ({ ...v, x, y })))} />
      )}
    </div>
  );
}

/** Branch legend. Direction never rests on colour alone: taken ends in a filled triangle, not taken is dotted with an open chevron. */
function Legend() {
  const t = useT();
  const items: { kind: string; label: string }[] = [
    { kind: "true", label: t("view.graph.legend.true") },
    { kind: "false", label: t("view.graph.legend.false") },
    { kind: "uncond", label: t("view.graph.legend.uncond") },
    { kind: "case", label: t("view.graph.legend.case") },
  ];
  return (
    <ul className="graph-legend" aria-label={t("view.graph.legend")}>
      {items.map((i) => (
        <li key={i.kind}>
          <svg width="30" height="10" viewBox="0 0 30 10" aria-hidden>
            <path d="M1,5 H22" className={`edge edge-${i.kind}`} />
            <path d={i.kind === "false" ? "M19,1.5 L26,5 L19,8.5" : "M20,1 L28,5 L20,9 z"} className={`arrow-${i.kind}`} />
          </svg>
          {i.label}
        </li>
      ))}
    </ul>
  );
}

function Minimap({
  layout,
  view,
  box,
  cursor,
  onMove,
}: {
  layout: Layout;
  view: { x: number; y: number; k: number };
  box: React.RefObject<HTMLDivElement | null>;
  cursor: number | null;
  onMove(x: number, y: number): void;
}) {
  const W = 180;
  const s = W / Math.max(layout.width, 1);
  const H = Math.min(160, layout.height * s);
  const sc = Math.min(s, H / Math.max(layout.height, 1));
  const el = box.current;
  if (!el) return null;
  const vw = el.clientWidth / view.k;
  const vh = el.clientHeight / view.k;
  const vx = -view.x / view.k;
  const vy = -view.y / view.k;
  const jump = (e: React.PointerEvent) => {
    const r = (e.currentTarget as SVGElement).getBoundingClientRect();
    const gx = (e.clientX - r.left) / sc;
    const gy = (e.clientY - r.top) / sc;
    onMove(el.clientWidth / 2 - gx * view.k, el.clientHeight / 2 - gy * view.k);
  };
  return (
    <svg
      className="minimap"
      width={layout.width * sc}
      height={layout.height * sc}
      onPointerDown={(e) => {
        e.stopPropagation();
        (e.currentTarget as Element).setPointerCapture(e.pointerId);
        jump(e);
      }}
      onPointerMove={(e) => e.buttons === 1 && jump(e)}
    >
      {layout.nodes.map((n) => (
        <rect
          key={n.b.start}
          className={cursor != null && cursor >= n.b.start && cursor < n.b.end ? "mm-active" : undefined}
          x={n.x * sc}
          y={n.y * sc}
          width={Math.max(1, n.w * sc)}
          height={Math.max(1, n.h * sc)}
          rx={1}
        />
      ))}
      <rect className="mm-view" x={vx * sc} y={vy * sc} width={vw * sc} height={vh * sc} />
    </svg>
  );
}
