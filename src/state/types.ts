/**
 * Local confidential-state types. The protocol keeps only Pedersen commitments
 * on-chain; the *openings* (`v`, `r`) live only in events and must be cached
 * locally to remain spendable. See `engine.ts` for the reconstruction rules and
 * the retention caveat.
 */

import { fpAdd } from "../crypto/field.js";

/** A Pedersen commitment opening: `C = v·G + r·H`. */
export interface Opening {
  /** Plaintext value (an amount for balances). */
  v: bigint;
  /**
   * Blinding factor, in `[0, p)` (the Grumpkin group order): after a
   * proofless fold it is a sum mod p and can exceed the field modulus `r`.
   */
  r: bigint;
}

/**
 * The opening of `C_a + C_b`. Blindings accumulate mod p (the Grumpkin group
 * order), NOT mod r: the contract folds commitments by point addition, so the
 * sum opens to `(v_a + v_b, (r_a + r_b) mod p)`. See fpAdd.
 */
export function addOpening(a: Opening, b: Opening): Opening {
  return { v: a.v + b.v, r: fpAdd(a.r, b.r) };
}

/** Reconstructed local state for one confidential account. */
export interface AccountState {
  /** Owner's Stellar (G-) address. */
  address: string;
  /** Spendable balance opening (`C_spend`). */
  spendable: Opening;
  /** Receiving balance opening (`C_receive`). */
  receiving: Opening;
  /** Whether a register event has been observed for this address. */
  registered: boolean;
  /** RPC paging cursor to resume the next sync from. */
  cursor?: string;
  /** Highest ledger reflected in this state. */
  syncedLedger: number;
}

export function freshState(address: string): AccountState {
  return {
    address,
    spendable: { v: 0n, r: 0n },
    receiving: { v: 0n, r: 0n },
    registered: false,
    syncedLedger: 0,
  };
}
