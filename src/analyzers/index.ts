import type { Analyzer } from "../core/model.js";
import { agtAnalyzer } from "./agt.js";
import { cfgAnalyzer } from "./cfg.js";
import { flwAnalyzer } from "./flw.js";
import { instructionsAnalyzer } from "./instructions.js";
import { supAnalyzer } from "./sup.js";
import { tmdAnalyzer } from "./tmd.js";

/** Default analyzers for `scan`. Order does not affect output (findings are sorted). */
export const ANALYZERS: Analyzer[] = [
  cfgAnalyzer,
  agtAnalyzer,
  tmdAnalyzer,
  instructionsAnalyzer,
  flwAnalyzer,
  supAnalyzer,
];
