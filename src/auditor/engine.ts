/**
 * Stateful auditor (docs/sdk/auditor-client.md): the standing openings of the
 * accounts bound to one `auditor_id`, kept from the event stream alone.
 *
 * `decrypt.ts` opens one event. A clawback or recovery proof needs more: the
 * opening of an account's `C_spend` and `C_receive` as they stand on-chain
 * now, which is what the events add up to. This engine replays them
 * (docs/protocol/auditing.md#sender-auditor-opening-capability):
 *
 *   - register(a, my id)       → track `a`, both openings (0, 0).
 *   - withdraw / transfer(a,_) / set_spender(a,_)
 *                              → spendable[a] = the checkpoint the sender
 *                                channel escrows (lanes 1 and 2).
 *   - deposit(_, a)            → receiving[a] += (amount, 0).
 *   - transfer(_, a) / spender_transfer(_,_,a) / recovered(_, a)
 *                              → receiving[a] += (amount, r_transfer), from
 *                                the recipient channel.
 *   - merge(a)                 → spendable[a] += receiving[a]; receiving = (0, 0).
 *   - clawback(a)              → the merge rule, then − amount.
 *   - set_spender(a, s) / spender_transfer(s, a, _)
 *                              → record the delegation's (v_a, r_a).
 *   - revoke_spender(a, s)     → spendable[a] += that record.
 *   - recovered(a, _)          → both openings of `a` back to (0, 0).
 *
 * An opening is `null` while this auditor cannot know it: a checkpoint or a
 * credit that none of its keys decrypts (it predates the key), or a
 * `revoke_spender` of a delegation it holds no record of. It is never carried
 * stale. The spendable side comes back at the account's next checkpoint, the
 * receiving side at its next merge, clawback or recovery.
 *
 * Decryption is by trial over every key the auditor holds for the id. Every
 * decrypted amount and balance is range-checked to 127 bits by the circuits,
 * and under a wrong key each comes out uniform in the field, so a key is
 * accepted iff its values are in range; a false accept has probability about
 * 2^-127. Rotation therefore needs no activation-ledger records: add the new
 * secret and keep the old ones.
 *
 * Nothing is trusted on replay alone. {@link AuditorEngine.openingsForProof}
 * re-commits both openings against the on-chain commitments before a witness
 * is built, so a missed event surfaces there and not as an invalid proof.
 *
 * The state holds no key, but its openings are as sensitive as the balances:
 * what a store persists belongs at rest under the same care as `k`. The
 * replay is not idempotent; ordering and deduplication come from the event
 * source, and the persisted cursor keeps a sync from re-applying events.
 */

import { H, commit, scalarMul } from "../crypto/grumpkin.js";
import type { ChainClient, OnChainAccount } from "../chain/client.js";
import type { ConfidentialEvent } from "../chain/events.js";
import { hybridFetchEvents } from "../chain/event-source.js";
import type { IndexerClient } from "../chain/indexer.js";
import { clawbackNonce, isFrozen } from "../chain/admin.js";
import { addOpening, type Opening } from "../state/types.js";
import { bigintFromJson, bigintReplacer } from "../state/store.js";
import { buildClawbackWitness, type ClawbackWitness } from "../witness/clawback.js";
import { buildRecoverWitness, type RecoverWitness } from "../witness/recover.js";
import {
  auditRecovered,
  auditSetSpender,
  auditSpenderTransferOwnerChannel,
  auditSpenderTransferRecipientChannel,
  auditTransferRecipientChannel,
  auditTransferSenderChannel,
  auditWithdraw,
} from "./decrypt.js";

/** One account bound to this auditor. */
export interface AuditedAccount {
  address: string;
  /** Standing opening of on-chain `C_spend`, or `null` while unavailable. */
  spendable: Opening | null;
  /** Opening of on-chain `C_receive`, or `null` while unavailable. */
  receiving: Opening | null;
}

/** Everything the engine persists. Holds openings, no key. */
export interface AuditorState {
  /** The token contract the state was replayed from. */
  token: string;
  auditorId: number;
  /** Accounts whose `register` named `auditorId`, by address. */
  accounts: Record<string, AuditedAccount>;
  /**
   * `(v_a, r_a)` of each delegation whose last state change this auditor
   * decrypted, by `${owner}:${spender}`.
   */
  delegations: Record<string, Opening>;
  /** RPC paging cursor to resume the next sync from. */
  cursor?: string;
  /** Highest ledger reflected in this state. */
  syncedLedger: number;
}

export interface AuditorStore {
  load(): Promise<AuditorState | null>;
  save(state: AuditorState): Promise<void>;
}

/** JSON form of an {@link AuditorState} ({@link bigintReplacer}), for a store to persist. */
export function serializeAuditorState(state: AuditorState): string {
  return JSON.stringify(state, bigintReplacer);
}

/** Inverse of {@link serializeAuditorState}. */
export function parseAuditorState(json: string): AuditorState {
  type RawOpening = { v: string; r: string } | null;
  const raw = JSON.parse(json) as Omit<AuditorState, "accounts" | "delegations"> & {
    accounts: Record<string, { address: string; spendable: RawOpening; receiving: RawOpening }>;
    delegations: Record<string, NonNullable<RawOpening>>;
  };
  const op = (o: NonNullable<RawOpening>): Opening => ({ v: bigintFromJson(o.v), r: bigintFromJson(o.r) });
  return {
    token: raw.token,
    auditorId: raw.auditorId,
    accounts: Object.fromEntries(
      Object.entries(raw.accounts).map(([a, acct]) => [
        a,
        {
          address: acct.address,
          spendable: acct.spendable && op(acct.spendable),
          receiving: acct.receiving && op(acct.receiving),
        },
      ]),
    ),
    delegations: Object.fromEntries(Object.entries(raw.delegations).map(([key, o]) => [key, op(o)])),
    cursor: raw.cursor,
    syncedLedger: raw.syncedLedger,
  };
}

/** Ephemeral in-memory store (tests, single-run scripts). */
export class MemoryAuditorStore implements AuditorStore {
  #json: string | null = null;

  async load(): Promise<AuditorState | null> {
    return this.#json === null ? null : parseAuditorState(this.#json);
  }
  async save(state: AuditorState): Promise<void> {
    this.#json = serializeAuditorState(state);
  }
}

export interface AuditorEngineConfig {
  /** `client.cfg.contracts.token` is the token audited. */
  client: ChainClient;
  store: AuditorStore;
  /** The registry id this auditor serves; accounts registered under another are not tracked. */
  auditorId: number;
  /**
   * Every secret this auditor has held for `auditorId`, in any order: the
   * current one and, after a rotation, the retired ones, which still open what
   * was encrypted to them.
   */
  keys: bigint[];
  /**
   * Ledger to start the FIRST sync from (the token's deploy ledger). With RPC
   * alone it is clamped to the ~7-day retention window: an account registered
   * before that is not tracked. Pass an {@link indexer} for full history.
   */
  fromLedger: number;
  indexer?: IndexerClient;
}

/**
 * The auditor holds no usable opening of this account: it never saw the
 * account register under its id (`"account"`), or one side is unavailable
 * until the account's next checkpoint (`"spendable"`) or merge
 * (`"receiving"`).
 */
export class AuditorOpeningUnavailableError extends Error {
  constructor(
    readonly address: string,
    readonly which: "account" | "spendable" | "receiving",
  ) {
    super(
      which === "account"
        ? `${address} is not tracked: its registration under this auditor id was not observed`
        : `no ${which} opening of ${address}: an event that changed it could not be decrypted or was not observed`,
    );
    this.name = "AuditorOpeningUnavailableError";
  }
}

/**
 * The auditor's openings do not re-commit to the account's on-chain
 * commitments. If `balanceLedger` is past `syncedLedger`, events may simply
 * not be replayed yet: {@link AuditorEngine.sync} and retry. Otherwise an
 * event was missed. Carries no openings.
 */
export class AuditorStateDivergedError extends Error {
  constructor(
    readonly address: string,
    readonly spendableOk: boolean,
    readonly receivingOk: boolean,
    readonly syncedLedger: number,
    readonly balanceLedger: number,
  ) {
    const which = [!spendableOk && "spendable", !receivingOk && "receiving"].filter(Boolean).join(" and ");
    super(
      `the auditor's ${which} opening of ${address} does not match the on-chain commitment ` +
        `(events synced through ledger ${syncedLedger}, balance read at ${balanceLedger})`,
    );
    this.name = "AuditorStateDivergedError";
  }
}

/** Both openings of one account, checked against its on-chain commitments. */
export interface VerifiedOpenings {
  spendable: Opening;
  receiving: Opening;
  /** The on-chain account the openings were checked against. */
  account: OnChainAccount;
  /** The ledger that read ran at. */
  ledger: number;
}

/** Amounts and balances are range-checked to 127 bits by every circuit. */
const VALUE_BOUND = 1n << 127n;

const zero = (): Opening => ({ v: 0n, r: 0n });
const fold = (a: Opening | null, b: Opening | null): Opening | null => (a && b ? addOpening(a, b) : null);
const delegationKey = (owner: string, spender: string): string => `${owner}:${spender}`;

export class AuditorEngine {
  constructor(private cfg: AuditorEngineConfig) {
    if (cfg.keys.length === 0) throw new Error("AuditorEngine needs at least one auditor secret");
  }

  /**
   * Decrypt with whichever held key yields in-range values, or `null` if none
   * does: the event was not encrypted to any key this auditor holds.
   */
  private open<T>(decrypt: (k: bigint) => T, values: (t: T) => bigint[]): T | null {
    for (const k of this.cfg.keys) {
      const t = decrypt(k);
      if (values(t).every((v) => v < VALUE_BOUND)) return t;
    }
    return null;
  }

  /** Add an inbound credit to `to`'s receiving opening, or lose it if undecryptable. */
  private credit(to: AuditedAccount, d: { amount: bigint; rTransfer: bigint } | null): void {
    to.receiving = fold(to.receiving, d && { v: d.amount, r: d.rTransfer });
  }

  /** Apply one event in-place to `state`. */
  private apply(state: AuditorState, ev: ConfidentialEvent): void {
    const tracked = (a: string): AuditedAccount | undefined => state.accounts[a];
    switch (ev.type) {
      case "register":
        if (ev.auditorId === state.auditorId) {
          state.accounts[ev.account] = { address: ev.account, spendable: zero(), receiving: zero() };
        }
        break;
      case "deposit": {
        const to = tracked(ev.to);
        if (to) to.receiving = fold(to.receiving, { v: ev.amount, r: 0n });
        break;
      }
      case "merge": {
        const a = tracked(ev.account);
        if (a) {
          a.spendable = fold(a.spendable, a.receiving);
          a.receiving = zero();
        }
        break;
      }
      case "withdraw": {
        const a = tracked(ev.from);
        if (a) {
          const d = this.open((k) => auditWithdraw(k, ev), (d) => [d.senderBalance]);
          a.spendable = d && { v: d.senderBalance, r: d.senderBlinding };
        }
        break;
      }
      case "transfer": {
        const from = tracked(ev.from);
        const to = tracked(ev.to);
        const s = from ? this.open((k) => auditTransferSenderChannel(k, ev), (d) => [d.amount, d.senderBalance]) : null;
        const r = to ? this.open((k) => auditTransferRecipientChannel(k, ev), (d) => [d.amount]) : null;
        // The circuit constrains both channels to one amount; a disagreement
        // means neither decryption can be trusted.
        const agree = !s || !r || s.amount === r.amount;
        if (from) from.spendable = s && agree ? { v: s.senderBalance, r: s.senderBlinding } : null;
        // A self-transfer applies in both roles, on different accumulators.
        if (to) this.credit(to, agree ? r : null);
        break;
      }
      case "set_spender": {
        const a = tracked(ev.account);
        if (!a) break;
        const d = this.open((k) => auditSetSpender(k, ev), (d) => [d.amount, d.senderBalance]);
        a.spendable = d && { v: d.senderBalance, r: d.senderBlinding };
        const key = delegationKey(ev.account, ev.spender);
        if (d) state.delegations[key] = { v: d.amount, r: d.allowanceBlinding };
        else delete state.delegations[key];
        break;
      }
      case "spender_transfer": {
        // The owner channel belongs to `from`'s auditor and re-opens C_a; the
        // owner's balances are untouched.
        if (tracked(ev.from)) {
          const d = this.open((k) => auditSpenderTransferOwnerChannel(k, ev), (d) => [d.amount, d.allowance]);
          const key = delegationKey(ev.from, ev.spender);
          if (d) state.delegations[key] = { v: d.allowance, r: d.allowanceBlinding };
          else delete state.delegations[key];
        }
        const to = tracked(ev.to);
        if (to) this.credit(to, this.open((k) => auditSpenderTransferRecipientChannel(k, ev), (d) => [d.amount]));
        break;
      }
      case "revoke_spender": {
        // C_spend += C_a. The event opens no channel: the addend is the
        // delegation's recorded opening, and without one the sum is unknown.
        const a = tracked(ev.account);
        if (!a) break;
        const key = delegationKey(ev.account, ev.spender);
        a.spendable = fold(a.spendable, state.delegations[key] ?? null);
        delete state.delegations[key];
        break;
      }
      case "clawback": {
        const a = tracked(ev.account);
        if (!a) break;
        const merged = fold(a.spendable, a.receiving);
        a.spendable = merged && { v: merged.v - ev.amount, r: merged.r };
        a.receiving = zero();
        break;
      }
      case "recovered": {
        const from = tracked(ev.from);
        if (from) {
          from.spendable = zero();
          from.receiving = zero();
        }
        const to = tracked(ev.to);
        if (to) this.credit(to, this.open((k) => auditRecovered(k, ev), (d) => [d.amount]));
        break;
      }
    }
    state.syncedLedger = Math.max(state.syncedLedger, ev.ledger);
  }

  /** The persisted state, or a fresh one for this token and id. */
  async current(): Promise<AuditorState> {
    const { client, auditorId } = this.cfg;
    const token = client.cfg.contracts.token;
    const state = await this.cfg.store.load();
    if (!state) return { token, auditorId, accounts: {}, delegations: {}, syncedLedger: 0 };
    if (state.token !== token || state.auditorId !== auditorId) {
      throw new Error(
        `the auditor store holds state for token ${state.token} / auditor id ${state.auditorId}, ` +
          `not ${token} / ${auditorId}`,
      );
    }
    return state;
  }

  /**
   * Fetch every event since the last cursor (or `fromLedger`), apply, persist.
   * No chain check here, with one read per tracked account it would not scale:
   * {@link openingsForProof} does it for the account about to be proven
   * against.
   */
  async sync(): Promise<AuditorState> {
    const state = await this.current();
    const { events, cursor, latestLedger } = await hybridFetchEvents(this.cfg.client, this.cfg.indexer, {
      fromLedger: this.cfg.fromLedger,
      startCursor: state.cursor,
    });
    // Without a resume cursor the next sync would re-apply these events.
    if (events.length > 0 && !cursor) {
      throw new Error(
        `event source returned ${events.length} event(s) but no resume cursor; ` +
          "refusing to apply them, since a later sync would apply them again",
      );
    }
    for (const ev of events) this.apply(state, ev);
    if (cursor) state.cursor = cursor;
    state.syncedLedger = Math.max(state.syncedLedger, latestLedger);
    await this.cfg.store.save(state);
    return state;
  }

  /** The tracked account, or `null` if its registration under this id was not observed. */
  async account(address: string): Promise<AuditedAccount | null> {
    return (await this.current()).accounts[address] ?? null;
  }

  /**
   * The allowance `(v_a, r_a)` currently escrowed from `owner` to `spender`,
   * as of the delegation's last state change this auditor decrypted; `null`
   * if it holds none.
   */
  async delegation(owner: string, spender: string): Promise<Opening | null> {
    return (await this.current()).delegations[delegationKey(owner, spender)] ?? null;
  }

  /**
   * Both openings of `address`, re-committed against its on-chain commitments
   * (docs/sdk/auditor-client.md: "MUST verify both openings against the
   * on-chain commitments before proving"). Reads the stored state: call
   * {@link sync} first.
   *
   * @throws {AuditorOpeningUnavailableError} if the account is not tracked or
   *   an opening is unavailable.
   * @throws {AuditorStateDivergedError} if an opening does not match.
   */
  async openingsForProof(address: string): Promise<VerifiedOpenings> {
    const state = await this.current();
    const a = state.accounts[address];
    if (!a) throw new AuditorOpeningUnavailableError(address, "account");
    if (!a.spendable) throw new AuditorOpeningUnavailableError(address, "spendable");
    if (!a.receiving) throw new AuditorOpeningUnavailableError(address, "receiving");

    const { account, latestLedger } = await this.cfg.client.confidentialBalanceAt(address);
    if (!account) throw new Error(`${address} has no on-chain confidential account`);
    const spendableOk = commit(a.spendable.v, a.spendable.r).equals(account.spendableBalance);
    const receivingOk = commit(a.receiving.v, a.receiving.r).equals(account.receivingBalance);
    if (!spendableOk || !receivingOk) {
      throw new AuditorStateDivergedError(address, spendableOk, receivingOk, state.syncedLedger, latestLedger);
    }
    return { spendable: { ...a.spendable }, receiving: { ...a.receiving }, account, ledger: latestLedger };
  }

  /**
   * The clawback witness for seizing `amount` from the frozen `account`
   * (docs/compliance.md#clawback): verified openings, the account's current
   * clawback nonce, and the held secret behind the registry key of the
   * account's `auditor_id`. The token admin submits the resulting proof with
   * the same `amount` and `destination` (`admin.ts::clawback`).
   *
   * @throws {Error} if the account is not frozen (its commitments could move
   *   before the proof lands), or no held key is the registry's current one.
   * @throws {AuditorOpeningUnavailableError | AuditorStateDivergedError} from
   *   {@link openingsForProof}.
   */
  async clawbackWitness(p: {
    account: string;
    amount: bigint;
    /** Where the seized underlying settles; `null` leaves it in the pool. */
    destination: string | null;
  }): Promise<ClawbackWitness> {
    const { client } = this.cfg;
    const token = client.cfg.contracts.token;
    if (!(await isFrozen(client, token, p.account))) {
      throw new Error(`clawback: ${p.account} is not frozen; the proof would not survive a change to its balances`);
    }
    const o = await this.openingsForProof(p.account);
    const kAud = await client.auditorKey(o.account.auditorId);
    const k = this.cfg.keys.find((k) => scalarMul(k, H).equals(kAud));
    if (k === undefined) {
      throw new Error(
        `clawback: none of the held secrets is behind the registry key of auditor id ${o.account.auditorId}`,
      );
    }
    return buildClawbackWitness({
      k,
      token,
      account: p.account,
      spendable: o.spendable,
      receiving: o.receiving,
      amount: p.amount,
      destination: p.destination,
      nonce: await clawbackNonce(client, token, p.account),
    });
  }

  /**
   * The recover witness for moving the whole balance of the frozen `from`
   * into `to` (docs/compliance.md#recovery): verified openings of `from`, and
   * `to`'s viewing key and auditor key read from chain. The operator submits
   * the resulting proof with the approver's authorization
   * (`admin.ts::recover`).
   *
   * @throws {Error} if `from` is not frozen or `to` is not registered.
   * @throws {AuditorOpeningUnavailableError | AuditorStateDivergedError} from
   *   {@link openingsForProof}.
   */
  async recoverWitness(p: { from: string; to: string }): Promise<RecoverWitness> {
    const { client } = this.cfg;
    const token = client.cfg.contracts.token;
    if (!(await isFrozen(client, token, p.from))) {
      throw new Error(`recover: ${p.from} is not frozen; the proof would not survive a change to its balances`);
    }
    const o = await this.openingsForProof(p.from);
    const to = await client.confidentialBalance(p.to);
    if (!to) throw new Error(`recover: ${p.to} is not registered`);
    return buildRecoverWitness({
      token,
      spendable: o.spendable,
      receiving: o.receiving,
      pvkB: to.viewingPublicKey,
      kAudR: await client.auditorKey(to.auditorId),
    });
  }
}
