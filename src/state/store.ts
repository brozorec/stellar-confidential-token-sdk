/**
 * Pluggable persistence for reconstructed account state. Local persistence is
 * load-bearing for correctness, not just performance: once an event ages out of
 * the RPC's ~7-day window, the cached openings are the ONLY way to keep the
 * balance spendable.
 *
 * This module is environment-neutral (no Node built-ins) so it is safe to
 * bundle for the browser. {@link MemoryStore} works everywhere;
 * {@link LocalStorageStore} (browser-store.ts) persists in `localStorage`; the
 * Node-only {@link JsonFileStore} lives in json-store.ts.
 */

import type { AccountState } from "./types.js";

export interface StateStore {
  load(address: string): Promise<AccountState | null>;
  save(state: AccountState): Promise<void>;
}

/**
 * JSON replacer: serialize bigints as `0x…` strings, `-0x…` when negative.
 * A replay that missed a credit can drive `v` below zero (a clawback subtracts
 * its amount from the local total), and that state must still load, so the
 * divergence check rather than the parser is what reports it.
 */
export function bigintReplacer(_key: string, value: unknown): unknown {
  if (typeof value !== "bigint") return value;
  return value < 0n ? `-0x${(-value).toString(16)}` : `0x${value.toString(16)}`;
}

/** Inverse of {@link bigintReplacer} for one value (`BigInt` rejects `-0x…`). */
export function bigintFromJson(s: string): bigint {
  return s.startsWith("-") ? -BigInt(s.slice(1)) : BigInt(s);
}

/** Rebuild an {@link AccountState} from its JSON form ({@link bigintReplacer}). */
export function reviveState(raw: Record<string, unknown>): AccountState {
  const op = (o: { v: string; r: string }): { v: bigint; r: bigint } => ({
    v: bigintFromJson(o.v),
    r: bigintFromJson(o.r),
  });
  return {
    address: raw.address as string,
    spendable: op(raw.spendable as { v: string; r: string }),
    receiving: op(raw.receiving as { v: string; r: string }),
    registered: raw.registered as boolean,
    cursor: raw.cursor as string | undefined,
    syncedLedger: raw.syncedLedger as number,
  };
}

export function cloneState(s: AccountState): AccountState {
  return {
    address: s.address,
    spendable: { ...s.spendable },
    receiving: { ...s.receiving },
    registered: s.registered,
    cursor: s.cursor,
    syncedLedger: s.syncedLedger,
  };
}

/** Ephemeral in-memory store (tests, single-run scripts). */
export class MemoryStore implements StateStore {
  #byAddress = new Map<string, AccountState>();

  async load(address: string): Promise<AccountState | null> {
    const s = this.#byAddress.get(address);
    return s ? cloneState(s) : null;
  }
  async save(state: AccountState): Promise<void> {
    this.#byAddress.set(state.address, cloneState(state));
  }
}
