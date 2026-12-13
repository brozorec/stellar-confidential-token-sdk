/**
 * Circuit-artifact loading.
 *
 * The compiled ACIR circuits live in `circuits/<name>.json` (committed,
 * compiled by nargo 1.0.0-beta.11 from the stellar-contracts release recorded
 * in `circuits/manifest.json`, with provenance and sha256s). In the browser,
 * import these JSON files through the bundler and construct a
 * {@link CircuitProver} directly. In Node (scripts, tests) use
 * {@link loadCircuit} below.
 *
 * Every circuit has a builder in `witness/`. `clawback` and `recover` belong
 * to the compliance extension and are proven by the auditor role.
 */

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import type { CompiledCircuit } from "@noir-lang/noir_js";

export type CircuitName =
  | "register"
  | "withdraw"
  | "transfer"
  | "set_spender"
  | "spender_transfer"
  | "clawback"
  | "recover";

const circuitsDir = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "circuits");

/** Synchronously load a compiled circuit by name (Node only). */
export function loadCircuit(name: CircuitName): CompiledCircuit {
  const path = join(circuitsDir, `${name}.json`);
  return JSON.parse(readFileSync(path, "utf8")) as CompiledCircuit;
}
