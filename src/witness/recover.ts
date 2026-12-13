/**
 * Recover-circuit witness (permissioned profile,
 * docs/compliance.md#recovery-circuit). Moves the whole committed balance of a
 * frozen account into another account without revealing it: the recipient is
 * credited with `C_transfer = Com(v_s + v_r, r_transfer)`, which it opens
 * exactly as an incoming transfer. It is the recipient half of the transfer
 * circuit over the openings of both source commitments.
 *
 * Public-input order (17 fields, matches `compliance/storage.rs::recover`):
 *   C_spend, C_receive, PVK_B, addr_f, K_aud_r, C_transfer, R_e, v_tilde,
 *   sigma, v_tilde_aud_r, r_tilde_aud_r
 *
 * The proof authorizes nothing: the witness holds no long-term key, only the
 * openings, which the designated auditor maintains and which for a
 * zero-blinding account anyone can rebuild. The decision rests with the
 * operator and the approver, who both authorize the `recover` call.
 *
 * Both source openings are fold sums and enter as limbs (RV1, RV2,
 * `commit_folded`); `r_transfer` is fresh and stays a single field (RV7).
 */

import { H, commit, scalarMul, ecdh, type Point } from "../crypto/grumpkin.js";
import { randomScalar, frAdd } from "../crypto/field.js";
import { DOMAIN } from "../crypto/constants.js";
import { addressToField } from "../crypto/address.js";
import { deriveTransferBlind, encryptAmount, spongeSqueeze2 } from "../crypto/poseidon2.js";
import { fieldIn, foldedIn, pointIn, type NoirInputs } from "./common.js";

/** Committed values are range-checked to 127 bits (RV3). */
const VALUE_BOUND = 1n << 127n;

export interface RecoverParams {
  /** The token contract (`addr_f` is its address-as-field). */
  token: string;
  /**
   * Opening of the source's `C_spend`. Take both openings from
   * `AuditorEngine.openingsForProof()`, which checks them against the on-chain
   * commitments; this builder does not.
   */
  spendable: { v: bigint; r: bigint };
  /** Opening of the source's `C_receive`. */
  receiving: { v: bigint; r: bigint };
  /** The recipient's public viewing key `PVK_B` (its `viewing_public_key`). */
  pvkB: Point;
  /** The recipient's auditor key `K_aud_r` (registry key under its `auditor_id`). */
  kAudR: Point;
  /** Optional fixed salt (defaults to a fresh random scalar). */
  sigma?: bigint;
  /**
   * Optional fixed ephemeral scalar `r_e ≠ 0` (RV9). Defaults to a fresh
   * random scalar: the prover is the auditor, which has no `vk` to derive it
   * from, and nothing re-derives it later.
   */
  rE?: bigint;
}

export interface RecoverWitness {
  inputs: NoirInputs;
  /** On-chain `RecoverPayload`. `rE` is the POINT `R_e = r_e·H`. */
  payload: {
    cTransfer: Point;
    rE: Point;
    vTilde: bigint;
    sigma: bigint;
    vAudR: bigint;
    rAudR: bigint;
  };
  /**
   * What the recipient recovers from the `Recovered` event and folds into its
   * receiving balance: the moved total and the `C_transfer` blinding.
   */
  recipientView: { vTransfer: bigint; rTransfer: bigint; cTransfer: Point };
  /** The ephemeral SCALAR `r_e`, for inspection and tests. */
  rEScalar: bigint;
}

export function buildRecoverWitness(p: RecoverParams): RecoverWitness {
  const { spendable, receiving, pvkB, kAudR } = p;
  const v = spendable.v + receiving.v;
  for (const [name, x] of [["spendable", spendable.v], ["receiving", receiving.v], ["total", v]] as const) {
    if (x < 0n || x >= VALUE_BOUND) throw new Error(`recover ${name} value is outside [0, 2^127)`);
  }

  const sigma = p.sigma ?? randomScalar();
  const rE = p.rE ?? randomScalar();
  if (rE === 0n) throw new Error("recover ephemeral scalar r_e must be nonzero");
  const rePoint = scalarMul(rE, H);

  // Recipient ECDH → credited commitment + encrypted amount (RV5–RV8).
  const sX = ecdh(rE, pvkB);
  const rTransfer = deriveTransferBlind(sX, sigma);
  const cTransfer = commit(v, rTransfer);
  const vTilde = encryptAmount(v, sX, sigma);

  // Recipient-auditor channel, two-wide (RV_a1–RV_a4), as in a transfer.
  const sArX = ecdh(rE, kAudR);
  const mR = spongeSqueeze2(DOMAIN.AUDITOR_RECIPIENT, sArX, sigma);
  const vAudR = frAdd(v, mR[0]);
  const rAudR = frAdd(rTransfer, mR[1]);

  const inputs: NoirInputs = {
    v_s: fieldIn(spendable.v),
    ...foldedIn("r_s", spendable.r),
    v_r: fieldIn(receiving.v),
    ...foldedIn("r_r", receiving.r),
    r_e: fieldIn(rE),
    ...pointIn("c_spend", commit(spendable.v, spendable.r)),
    ...pointIn("c_receive", commit(receiving.v, receiving.r)),
    ...pointIn("pvk_b", pvkB),
    addr_f: fieldIn(addressToField(p.token)),
    ...pointIn("k_aud_r", kAudR),
    ...pointIn("c_transfer", cTransfer),
    ...pointIn("r_e", rePoint),
    v_tilde: fieldIn(vTilde),
    sigma: fieldIn(sigma),
    v_tilde_aud_r: fieldIn(vAudR),
    r_tilde_aud_r: fieldIn(rAudR),
  };

  return {
    inputs,
    payload: { cTransfer, rE: rePoint, vTilde, sigma, vAudR, rAudR },
    recipientView: { vTransfer: v, rTransfer, cTransfer },
    rEScalar: rE,
  };
}
