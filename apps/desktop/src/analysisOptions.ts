/** Analysis and decompiler options kept on this machine; the engine's `AnalysisOptions`. */

const KEY = "paranoia.analysis";

export interface AnalysisOptions {
  gapScan: boolean;
  librarySignatures: boolean;
  minStringLength: number;
  ssaVariables: boolean;
  ssaFacts: boolean;
}

export const DEFAULT_ANALYSIS: AnalysisOptions = { gapScan: true, librarySignatures: true, minStringLength: 4, ssaVariables: true, ssaFacts: true };
export const MIN_STRING_LENGTHS = [3, 4, 5, 6, 8, 12] as const;

export function readAnalysisOptions(): AnalysisOptions {
  try {
    const v = JSON.parse(localStorage.getItem(KEY) ?? "{}") as Partial<AnalysisOptions>;
    const flag = (x: unknown, d: boolean) => (typeof x === "boolean" ? x : d);
    const n = v.minStringLength;
    return {
      gapScan: flag(v.gapScan, true),
      librarySignatures: flag(v.librarySignatures, true),
      minStringLength: typeof n === "number" && Number.isInteger(n) && n >= 2 && n <= 64 ? n : DEFAULT_ANALYSIS.minStringLength,
      ssaVariables: flag(v.ssaVariables, true),
      ssaFacts: flag(v.ssaFacts, true),
    };
  } catch {
    return DEFAULT_ANALYSIS;
  }
}

export function saveAnalysisOptions(o: AnalysisOptions) {
  try {
    localStorage.setItem(KEY, JSON.stringify(o));
  } catch {
    /* storage unavailable: the choice lasts until the window closes */
  }
}

export function isDefaultAnalysis(o: AnalysisOptions): boolean {
  return (Object.keys(DEFAULT_ANALYSIS) as (keyof AnalysisOptions)[]).every((k) => o[k] === DEFAULT_ANALYSIS[k]);
}
