/**
 * Helpers for assembling Noir circuit inputs. A "witness" here is the full set
 * of `main()` arguments (private + public) keyed by the EXACT parameter names
 * from each circuit's `main.nr`. The same object feeds both `noir_js` (witness
 * solving / parity tests) and `bb.js` (proof generation).
 */

import { type Point, pointCoords } from "../crypto/grumpkin.js";
import { foldedBlindingLimbs, toHex32 } from "../crypto/field.js";

/** A map of circuit parameter name → 0x-prefixed 32-byte field hex. */
export type NoirInputs = Record<string, string>;

/** A single field-valued input. */
export function fieldIn(x: bigint): string {
  return toHex32(x);
}

/**
 * A Grumpkin point expands into two field inputs `${prefix}_x` / `${prefix}_y`,
 * matching every circuit's affine-coordinate parameter naming (e.g. prefix
 * `"c_spend"` → `c_spend_x`, `c_spend_y`).
 */
export function pointIn(prefix: string, p: Point): NoirInputs {
  const { x, y } = pointCoords(p);
  return { [`${prefix}_x`]: toHex32(x), [`${prefix}_y`]: toHex32(y) };
}

/**
 * A folded blinding expands into two limb inputs `${prefix}_lo` /
 * `${prefix}_hi` (`r` → `r_lo`, `r_hi`; `r_s` → `r_s_lo`, `r_s_hi`), the
 * encoding of every opening the circuits take through `commit_folded`: the
 * current `C_spend` of withdraw / transfer / set_spender, and both balance
 * commitments of clawback and recover. Reduces mod `p` first
 * ({@link foldedBlindingLimbs}), so any accumulator value is accepted.
 */
export function foldedIn(prefix: string, r: bigint): NoirInputs {
  const { lo, hi } = foldedBlindingLimbs(r);
  return { [`${prefix}_lo`]: toHex32(lo), [`${prefix}_hi`]: toHex32(hi) };
}
