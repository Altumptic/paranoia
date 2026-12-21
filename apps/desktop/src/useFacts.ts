import { useEffect, useState } from "react";

import type { AddressInfo, Callee, Frame, FunctionSummary, Xref } from "./engine/types";
import { useStore } from "./store";

/** What the engine knows about the address under the cursor and the function around it. */
export interface Facts {
  addr: AddressInfo | null;
  fn: FunctionSummary | null;
  /** What the function calls. */
  callees: Callee[];
  /** Who calls (or jumps to) the function, one entry per call site. */
  callers: Xref[];
  /** References to the cursor address itself. */
  refs: Xref[];
  comment: string | null;
  frame: Frame | null;
}

const EMPTY: Facts = { addr: null, fn: null, callees: [], callers: [], refs: [], comment: null, frame: null };

/**
 * Reads the facts for the cursor once, for the header (breadcrumbs), the title of the centre panel and the
 * right column. Re-reads after an edit (the store revision).
 */
export function useFacts(): Facts {
  const session = useStore((s) => s.session);
  const cursor = useStore((s) => s.cursor);
  const revision = useStore((s) => s.revision);
  const [facts, setFacts] = useState<Facts>(EMPTY);

  useEffect(() => {
    if (!session || cursor == null) {
      setFacts(EMPTY);
      return;
    }
    let live = true;
    (async () => {
      const [addr, fn, refs, ann] = await Promise.all([session.addressInfo(cursor), session.functionAt(cursor), session.xrefs(cursor), session.annotations()]);
      const [callees, callers, frame] = await Promise.all([
        fn ? session.callees(fn.address) : Promise.resolve([] as Callee[]),
        fn ? (fn.address === cursor ? Promise.resolve(refs) : session.xrefs(fn.address)) : Promise.resolve([] as Xref[]),
        fn ? session.frame(fn.address) : Promise.resolve(null),
      ]);
      if (!live) return;
      setFacts({ addr, fn, callees, callers, refs, comment: ann.comments[String(cursor)] ?? null, frame });
    })().catch(() => live && setFacts(EMPTY));
    return () => {
      live = false;
    };
  }, [session, cursor, revision]);

  return facts;
}
