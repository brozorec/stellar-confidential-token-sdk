// Conformance vector for the limb split of a folded blinding
// (docs/sdk/conformance.md#vectors-this-specification-requires): from an
// integer accumulator to the `r_lo`, `r_hi` that withdraw / transfer /
// set_spender / clawback / recover witness through `commit_folded`.
//
// Circuit-execution parity cannot pin this: the ACVM solver accepts the limbs
// of x + q in place of those of x, and a random accumulator almost never
// reduces into [r, q). So the expected limbs are read from a vector computed
// independently of the SDK (test/vectors/folded_blinding_limbs.json), which
// includes an accumulator in [r, q) and one whose integer sum exceeds q, and
// upstream's own gadget vectors tie the limbs to the commitments they open.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import { FP_MODULUS, FR_MODULUS } from "../src/crypto/constants.ts";
import { foldedBlindingLimbs, fpAdd, toHex32 } from "../src/crypto/field.ts";
import { commit, pointCoords } from "../src/crypto/grumpkin.ts";
import { foldedIn } from "../src/witness/common.ts";

let pass = 0, fail = 0;
const ok = (cond, msg) => { if (cond) { pass++; } else { fail++; console.error("  ✗ " + msg); } };

const V = JSON.parse(
  readFileSync(join(dirname(fileURLToPath(import.meta.url)), "vectors", "folded_blinding_limbs.json"), "utf8"),
);
ok(BigInt(V.r) === FR_MODULUS && BigInt(V.q) === FP_MODULUS, "vector moduli are the SDK's r and p");

const hex128 = (x) => "0x" + x.toString(16).padStart(32, "0");
for (const c of V.limbs) {
  // Fold the addends the way the state engine does, then split.
  const acc = c.addends.map(BigInt).reduce((a, b) => fpAdd(a, b), 0n);
  const { lo, hi } = foldedBlindingLimbs(acc);
  ok(hex128(lo) === c.r_lo && hex128(hi) === c.r_hi, `${c.name}: limbs ${hex128(lo)}, ${hex128(hi)}`);
  // The unreduced integer accumulator must split identically: the reduction
  // point is the split, wherever the fold reduced before it.
  const raw = foldedBlindingLimbs(BigInt(c.accumulator));
  ok(raw.lo === lo && raw.hi === hi, `${c.name}: unreduced accumulator splits the same`);
  ok(lo < 1n << 128n && hi < 1n << 126n, `${c.name}: lo fits 128 bits, hi fits 126`);
  ok((hi << 128n) + lo === BigInt(c.representative), `${c.name}: limbs recompose to the representative`);
  // What the builders pass to the circuit.
  const inputs = foldedIn("r", acc);
  ok(
    inputs.r_lo === toHex32(BigInt(c.r_lo)) && inputs.r_hi === toHex32(BigInt(c.r_hi)),
    `${c.name}: foldedIn emits r_lo / r_hi`,
  );
}
ok(V.limbs.some((c) => BigInt(c.representative) >= FR_MODULUS), "vector covers a representative in [r, q)");
ok(V.limbs.some((c) => BigInt(c.accumulator) > FP_MODULUS), "vector covers an integer sum above q");

// Upstream's commit_folded gadget vectors: the limbs open the commitment, and
// the SDK never emits the non-canonical encoding Barretenberg rejects.
for (const c of V.commitments) {
  const x = BigInt(c.blinding);
  const { x: cx, y: cy } = pointCoords(commit(BigInt(c.v), x));
  ok(cx === BigInt(c.cx) && cy === BigInt(c.cy), `${c.name}: commit(v, blinding) is upstream's (cx, cy)`);
  const { lo, hi } = foldedBlindingLimbs(x);
  const same = lo === BigInt(c.r_lo) && hi === BigInt(c.r_hi);
  if (c.accepted) ok(same, `${c.name}: SDK limbs are the ones bb accepts`);
  else ok(!same && hi === 0n && lo === 1n, `${c.name}: SDK emits the canonical limbs (1, 0), not the rejected pair`);
}

console.log(`\nfolded-limbs: ${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
