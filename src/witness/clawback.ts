/**
 * Clawback-circuit witness (compliance extension, docs/compliance.md#circuit).
 * The target account's AUDITOR proves that a public seize amount `alpha` is
 * bounded by what the frozen account holds, without revealing either balance,
 * and that the prover holds the secret behind the account's `auditor_id`
 * (CB1). The admin, not the auditor, submits the proof.
 *
 * Public-input order (11 fields, matches `compliance/storage.rs::clawback`):
 *   C_spend, C_receive, K_aud, alpha, addr_f, acct_f, dest_f, nonce
 *
 * None of them is prover-supplied: the contract rebuilds all eleven from
 * storage and the call's arguments, so there is no payload and the envelope
 * carries the proof alone (`encodeClawbackData`). `addr_f`, `acct_f`, `dest_f`
 * and `nonce` are referenced by no gate; their presence in the public-input
 * set is the binding. A proof therefore verifies only for the exact
 * `(account, amount, destination)` it was built for, at the account's current
 * clawback nonce, and while both commitments are unchanged, which the freeze
 * guarantees.
 *
 * Both openings are fold sums and enter as limbs (CB2, CB3, `commit_folded`).
 *
 * The on-chain verifier accepts only non-ZK proofs, and this witness holds the
 * auditor's secret key: see the warning on `admin.ts::clawback`.
 */

import { H, commit, scalarMul, type Point } from "../crypto/grumpkin.js";
import { fpAdd } from "../crypto/field.js";
import { addressToField } from "../crypto/address.js";
import { fieldIn, foldedIn, pointIn, type NoirInputs } from "./common.js";

/** Committed values are range-checked to 127 bits (CB4, RV3). */
const VALUE_BOUND = 1n << 127n;

export interface ClawbackParams {
  /** Auditor secret `k` behind the target's `auditor_id` (`K_aud = k·H`). */
  k: bigint;
  /** The token contract (`addr_f` is its address-as-field). */
  token: string;
  /** The frozen target account (`acct_f`). */
  account: string;
  /**
   * Opening of the target's `C_spend`. Take both openings from
   * `AuditorEngine.openingsForProof()`, which checks them against the on-chain
   * commitments; this builder does not.
   */
  spendable: { v: bigint; r: bigint };
  /** Opening of the target's `C_receive` (`(0, 0)` when nothing is pending). */
  receiving: { v: bigint; r: bigint };
  /** Public seize amount `alpha` (`0 < alpha ≤ v_s + v_r`). */
  amount: bigint;
  /**
   * Where the seized underlying is settled, or `null` to leave it in the
   * pool. Bound into the proof (`dest_f`, the zero field for `null`): the
   * operator must pass the same destination to `clawback`.
   */
  destination: string | null;
  /** The target's current `clawback_nonce` (`clawbackNonce` in `admin.ts`). */
  nonce: number;
}

export interface ClawbackWitness {
  inputs: NoirInputs;
  /** `K_aud = k·H`: must equal the registry key under the target's `auditor_id`. */
  kAud: Point;
  /**
   * The target's spendable opening after the seizure: the merge rule, then
   * `− alpha` (`C_spend' = C_spend + C_receive − alpha·G`, `C_receive' = O`).
   */
  next: { v: bigint; r: bigint; cSpend: Point };
}

export function buildClawbackWitness(p: ClawbackParams): ClawbackWitness {
  const { k, spendable, receiving, amount } = p;
  if (amount <= 0n) throw new Error("clawback amount must be strictly positive");
  for (const [name, v] of [["spendable", spendable.v], ["receiving", receiving.v], ["amount", amount]] as const) {
    if (v < 0n || v >= VALUE_BOUND) throw new Error(`clawback ${name} value is outside [0, 2^127)`);
  }
  const vNew = spendable.v + receiving.v - amount;
  if (vNew < 0n) throw new Error("clawback amount exceeds the account's committed total");
  if (!Number.isInteger(p.nonce) || p.nonce < 0) throw new Error("clawback nonce must be a non-negative integer");

  const kAud = scalarMul(k, H);
  const rNew = fpAdd(spendable.r, receiving.r);

  const inputs: NoirInputs = {
    k_aud: fieldIn(k),
    v_s: fieldIn(spendable.v),
    ...foldedIn("r_s", spendable.r),
    v_r: fieldIn(receiving.v),
    ...foldedIn("r_r", receiving.r),
    ...pointIn("c_spend", commit(spendable.v, spendable.r)),
    ...pointIn("c_receive", commit(receiving.v, receiving.r)),
    ...pointIn("k_aud", kAud),
    alpha: fieldIn(amount),
    addr_f: fieldIn(addressToField(p.token)),
    _acct_f: fieldIn(addressToField(p.account)),
    _dest_f: fieldIn(p.destination === null ? 0n : addressToField(p.destination)),
    _nonce: fieldIn(BigInt(p.nonce)),
  };

  return { inputs, kAud, next: { v: vNew, r: rNew, cSpend: commit(vNew, rNew) } };
}
