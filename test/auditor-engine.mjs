// Offline replay test of the stateful auditor (docs/sdk/auditor-client.md),
// through the REAL RPC decoder (XDR) and AuditorEngine.sync().
//
// Every event is built by the real witness builders, so the ciphertexts are
// the ones the circuits constrain, and the expected on-chain commitments are
// tracked the way the CONTRACT moves them, by point arithmetic. The engine
// sees nothing but events and auditor secrets; its openings must re-commit to
// those points. Then the witnesses it builds for clawback and recover are
// solved against the real compiled circuits.
import { deepStrictEqual } from "node:assert";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { xdr, Address, Keypair, StrKey, nativeToScVal } from "@stellar/stellar-sdk";
import { Noir } from "@noir-lang/noir_js";

import { deriveKeys } from "../src/crypto/keys.ts";
import { G, H, IDENTITY, commit, scalarMul, pointToBytes } from "../src/crypto/grumpkin.ts";
import { randomScalar, toBytes32BE } from "../src/crypto/field.ts";
import { addressToField } from "../src/crypto/address.ts";
import { buildWithdrawWitness } from "../src/witness/withdraw.ts";
import { buildTransferWitness } from "../src/witness/transfer.ts";
import { buildSetSpenderWitness } from "../src/witness/set-spender.ts";
import { buildSpenderTransferWitness } from "../src/witness/spender-transfer.ts";
import { buildRecoverWitness } from "../src/witness/recover.ts";
import {
  AuditorEngine,
  AuditorOpeningUnavailableError,
  AuditorStateDivergedError,
  MemoryAuditorStore,
  parseAuditorState,
  serializeAuditorState,
} from "../src/auditor/engine.ts";

let pass = 0, fail = 0;
function check(name, cond, detail) {
  if (cond) { pass++; console.log(`  ✓ ${name}`); }
  else { fail++; console.error(`  ✗ ${name}${detail ? `\n      ${detail}` : ""}`); }
}

const TOKEN = StrKey.encodeContract(Buffer.alloc(32, 9));
const addrF = addressToField(TOKEN);
const AUDITOR_ID = 0;
// The designated auditor's secret, a key it rotated to later, and a foreign
// auditor (id 1) this engine never holds the secret of.
const k = randomScalar(), kNext = randomScalar(), kOther = randomScalar();
const K = scalarMul(k, H), K_NEXT = scalarMul(kNext, H), K_OTHER = scalarMul(kOther, H);

const acct = () => ({ keys: deriveKeys(randomScalar(), addrF), address: Keypair.random().publicKey() });
const alice = acct(), bob = acct(), carol = acct(), spender = acct();
const A = alice.address, B = bob.address, C = carol.address, S = spender.address;
const X = Keypair.random().publicKey(); // a depositor, never registered

// --- XDR event builders (the shape `getEvents` returns) ----------------------
const sym = (s) => xdr.ScVal.scvSymbol(s);
const adr = (a) => new Address(a).toScVal();
const fld = (v) => xdr.ScVal.scvBytes(Buffer.from(toBytes32BE(v)));
const pnt = (p) => xdr.ScVal.scvBytes(Buffer.from(pointToBytes(p)));
const i128 = (v) => nativeToScVal(v, { type: "i128" });
const u32 = (n) => xdr.ScVal.scvU32(n);
const data = (fields) =>
  xdr.ScVal.scvMap(Object.keys(fields).sort().map((key) => new xdr.ScMapEntry({ key: sym(key), val: fields[key] })));

/**
 * A scripted chain: applies each operation to contract-style commitments and
 * records the event the contract would emit. `auditorKey` is the registry key
 * proofs are built against, so rotating it changes who can decrypt.
 */
function chain() {
  let seq = 0;
  const events = [];
  const state = {}; // address → { spend, recv, keys, auditorId }
  const delegations = {}; // `${owner}:${spender}` → { cA, dvk, sigmaA, v, aTilde }
  const registry = { [AUDITOR_ID]: K, 1: K_OTHER };
  const emit = (name, topics, fields) => {
    seq++;
    const ledger = 10 + seq;
    events.push({
      id: `${(BigInt(ledger) << 32n).toString()}-${seq}`,
      ledger,
      txHash: `tx${seq}`,
      topic: [sym(name), ...topics.map(adr)],
      value: data(fields),
    });
  };
  const kAudOf = (a) => registry[state[a].auditorId];
  const transferFields = (p) => ({
    r_e_point: pnt(p.rE), v_tilde: fld(p.vTilde), sigma: fld(p.sigma), b_tilde: fld(p.bTilde),
    v_tilde_aud_r: fld(p.vAudR), r_tilde_aud_r: fld(p.rAudR), v_tilde_aud_s: fld(p.vAudS),
    b_tilde_aud_s: fld(p.bAudS), r_tilde_aud_s: fld(p.rAudS),
  });
  return {
    events,
    state,
    registry,
    head: () => 10 + seq + 1,
    register(who, auditorId = AUDITOR_ID) {
      state[who.address] = { spend: IDENTITY, recv: IDENTITY, keys: who.keys, auditorId };
      emit("register", [who.address], { auditor_id: u32(auditorId) });
    },
    deposit(to, amount) {
      state[to].recv = state[to].recv.add(scalarMul(amount, G));
      emit("deposit", [X, to], { amount: i128(amount) });
    },
    merge(a) {
      state[a].spend = state[a].spend.add(state[a].recv);
      state[a].recv = IDENTITY;
      emit("merge", [a], {});
    },
    /** `opening` is the sender's true current opening (the holder knows it). */
    transfer(from, to, opening, amount) {
      const w = buildTransferWitness({
        keys: state[from].keys, v: opening.v, r: opening.r, amount,
        pvkB: state[to].keys.PVK, kAudR: kAudOf(to), kAudS: kAudOf(from),
      });
      state[from].spend = w.payload.cSpendNew;
      state[to].recv = state[to].recv.add(w.payload.cTransfer);
      emit("transfer", [from, to], transferFields(w.payload));
      return w;
    },
    withdraw(from, opening, amount) {
      const w = buildWithdrawWitness({ keys: state[from].keys, v: opening.v, r: opening.r, amount, kAudS: kAudOf(from) });
      state[from].spend = w.payload.cSpendNew;
      const p = w.payload;
      emit("withdraw", [from, from], {
        amount: i128(amount), r_e_point: pnt(p.rE), sigma: fld(p.sigma), b_tilde: fld(p.bTilde),
        b_tilde_aud_s: fld(p.bAudS), r_tilde_aud_s: fld(p.rAudS),
      });
      return w;
    },
    setSpender(owner, sp, opening, amount) {
      const w = buildSetSpenderWitness({
        keys: state[owner].keys, v: opening.v, r: opening.r, amount,
        spender: sp, yOp: state[sp].keys.Y, kAudS: kAudOf(owner),
      });
      state[owner].spend = w.payload.cSpendNew;
      delegations[`${owner}:${sp}`] = { ...w.allowance };
      const p = w.payload;
      emit("set_spender", [owner, sp], {
        live_until_ledger: u32(9999), r_e_point: pnt(p.rE), sigma: fld(p.sigma), b_tilde: fld(p.bTilde),
        v_tilde_aud_s: fld(p.vAudS), b_tilde_aud_s: fld(p.bAudS), r_tilde_aud_s: fld(p.rAudS),
        r_a_tilde_aud_s: fld(p.raAudS),
      });
      return w;
    },
    spenderTransfer(sp, owner, to, amount) {
      const d = delegations[`${owner}:${sp}`];
      const w = buildSpenderTransferWitness({
        keys: state[sp].keys, allowance: { dvk: d.dvk, sigmaA: d.sigmaA, v: d.v },
        amount, pvkRecipient: state[to].keys.PVK, kAudR: kAudOf(to), kAudS: kAudOf(owner),
      });
      delegations[`${owner}:${sp}`] = { ...d, cA: w.next.cA, sigmaA: w.next.sigmaA, v: w.next.v, aTilde: w.next.aTilde };
      state[to].recv = state[to].recv.add(w.payload.cTransfer);
      const q = w.payload;
      emit("spender_transfer", [sp, owner, to], {
        r_e_point: pnt(q.rE), v_tilde: fld(q.vTilde), sigma_a_new: fld(q.sigmaANew),
        v_tilde_aud_r: fld(q.vAudR), r_tilde_aud_r: fld(q.rAudR), v_tilde_aud_s: fld(q.vAudS),
        a_tilde_aud_s: fld(q.aAudS), r_tilde_aud_s: fld(q.rAudS),
      });
      return w;
    },
    revokeSpender(owner, sp) {
      const d = delegations[`${owner}:${sp}`];
      state[owner].spend = state[owner].spend.add(d.cA);
      delete delegations[`${owner}:${sp}`];
      emit("revoke_spender", [owner, sp], { a_tilde: fld(d.aTilde), allowance_salt: fld(d.sigmaA) });
    },
    clawback(a, amount) {
      state[a].spend = state[a].spend.add(state[a].recv).subtract(scalarMul(amount, G));
      state[a].recv = IDENTITY;
      emit("clawback", [a], { amount: i128(amount) });
    },
    /** `openings` are `from`'s true openings (the auditor's, in a real flow). */
    recover(from, to, openings) {
      const w = buildRecoverWitness({
        token: TOKEN, spendable: openings.spendable, receiving: openings.receiving,
        pvkB: state[to].keys.PVK, kAudR: kAudOf(to),
      });
      state[from].spend = IDENTITY;
      state[from].recv = IDENTITY;
      state[to].recv = state[to].recv.add(w.payload.cTransfer);
      const p = w.payload;
      emit("recovered", [from, to], {
        r_e_point: pnt(p.rE), v_tilde: fld(p.vTilde), sigma: fld(p.sigma),
        v_tilde_aud_r: fld(p.vAudR), r_tilde_aud_r: fld(p.rAudR),
      });
      return w;
    },
  };
}

/** An engine over a scripted chain; `evs` defaults to everything it emitted. */
function engineFor(c, { keys = [k], evs = c.events, store = new MemoryAuditorStore(), frozen = () => true, nonce = 0 } = {}) {
  const head = c.head();
  const onchain = (a) =>
    c.state[a] && {
      spendingKey: c.state[a].keys.Y, viewingPublicKey: c.state[a].keys.PVK,
      spendableBalance: c.state[a].spend, receivingBalance: c.state[a].recv, auditorId: c.state[a].auditorId,
    };
  const client = {
    cfg: { contracts: { token: TOKEN } },
    server: {
      getHealth: async () => ({ oldestLedger: 1 }),
      getEvents: async (req) => ({
        events: req.cursor ? [] : evs,
        cursor: `${(BigInt(head) << 32n).toString()}-0`,
        latestLedger: head,
      }),
    },
    confidentialBalanceAt: async (a) => ({ account: onchain(a) ?? null, latestLedger: head }),
    confidentialBalance: async (a) => onchain(a) ?? null,
    auditorKey: async (id) => c.registry[id],
    // The two reads the witness helpers make: is_frozen and clawback_nonce.
    simulate: async (_id, method, args) => {
      if (method === "is_frozen") return xdr.ScVal.scvBool(frozen(Address.fromScVal(args[0]).toString()));
      if (method === "clawback_nonce") return u32(nonce);
      throw new Error(`unexpected simulate(${method})`);
    },
  };
  return new AuditorEngine({ client, store, auditorId: AUDITOR_ID, keys, fromLedger: 1 });
}
const opens = (o, point) => o !== null && commit(o.v, o.r).equals(point);
/** Both tracked openings of `a` re-commit to the scripted chain's points. */
const matches = (st, c, a) => opens(st.accounts[a].spendable, c.state[a].spend) && opens(st.accounts[a].receiving, c.state[a].recv);

// ---------------------------------------------------------------------------
console.log("full replay under one key:");
const c = chain();
c.register(alice); c.register(bob); c.register(carol, 1); c.register(spender);
c.deposit(A, 1000n);
c.merge(A);
const t1 = c.transfer(A, B, { v: 1000n, r: 0n }, 250n);            // A: 750, B recv 250
const w1 = c.withdraw(A, t1.next, 100n);                            // A: 650
const s1 = c.setSpender(A, S, w1.next, 200n);                       // A: 450, escrow 200
const st1 = c.spenderTransfer(S, A, B, 50n);                        // escrow 150, B recv 300
// A foreign-auditor account pays A: the recipient channel is A's auditor's.
c.deposit(C, 500n); c.merge(C);
const tc = c.transfer(C, A, { v: 500n, r: 0n }, 40n);               // A recv 40
// A pays the foreign-auditor account: only the sender channel is ours.
const t2 = c.transfer(A, C, s1.next, 30n);                          // A: 420
c.revokeSpender(A, S);                                              // A: 420 + 150 = 570
c.merge(B);                                                         // B: 300 spendable
{
  const engine = engineFor(c);
  const st = await engine.sync();
  check("tracks accounts registered under its id only", Object.keys(st.accounts).sort().join() === [A, B, S].sort().join());
  check("alice: both openings re-commit to the chain", matches(st, c, A));
  check("alice: spendable = 420 + the revoked 150", st.accounts[A].spendable?.v === 570n, String(st.accounts[A].spendable?.v));
  check("alice: receiving holds the foreign sender's 40", st.accounts[A].receiving?.v === 40n);
  check("bob: both openings re-commit (transfer + spender transfer, merged)", matches(st, c, B) && st.accounts[B].spendable?.v === 300n);
  check("the revoked delegation's record is gone", (await engine.delegation(A, S)) === null);
  const o = await engine.openingsForProof(A);
  check("openingsForProof returns the verified pair", o.spendable.v === 570n && o.receiving.v === 40n && o.account.auditorId === 0);
  check("an account of another auditor is not tracked", (await engine.account(C)) === null);
  const err = await engine.openingsForProof(C).catch((e) => e);
  check("… and has no opening to prove from", err instanceof AuditorOpeningUnavailableError && err.which === "account");

  // The state survives its store's JSON form.
  const round = parseAuditorState(serializeAuditorState(st));
  let same = true;
  try { deepStrictEqual(round, st); } catch (e) { same = e.message; }
  check("state round-trips through serializeAuditorState / parseAuditorState", same === true, String(same));
  check("… with bigint openings", round.accounts[A].spendable.v === 570n && typeof round.accounts[A].spendable.r === "bigint");
  check("the serialized state carries no key", !serializeAuditorState(st).includes(k.toString(16)));
}
{
  // Mid-delegation view: the record follows the spender's transfers.
  const upTo = c.events.findIndex((e) => e.topic[0].sym().toString() === "revoke_spender");
  const engine = engineFor(c, { evs: c.events.slice(0, upTo) });
  await engine.sync();
  const d = await engine.delegation(A, S);
  check("delegation record = the post-transfer allowance (v_a, r_a)", d?.v === 150n && d.r === st1.next.r);
}

console.log("clawback and recover witnesses from the engine:");
const circuit = (name) =>
  JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "circuits", `${name}.json`), "utf8"));
const DEST = Keypair.random().publicKey();
{
  const engine = engineFor(c, { nonce: 3 });
  await engine.sync();
  const w = await engine.clawbackWitness({ account: A, amount: 600n, destination: DEST });
  let solved = true;
  try { await new Noir(circuit("clawback")).execute(w.inputs); } catch (e) { solved = e; }
  check("clawbackWitness solves the real clawback circuit", solved === true, String(solved));
  check("… bound to the account's current nonce", BigInt(w.inputs._nonce) === 3n);
  check("… and to the destination", BigInt(w.inputs._dest_f) === addressToField(DEST));
  check("… projecting the post-seizure opening", w.next.v === 10n);
  // Apply it the way the contract does; the replay must land on `next`.
  c.clawback(A, 600n);
  const st = await engineFor(c).sync();
  check("replayed clawback = the merge rule, then − amount", matches(st, c, A) && st.accounts[A].spendable.v === 10n);
  check("… on the opening the witness projected", w.next.cSpend.equals(c.state[A].spend));

  const unfrozen = await engineFor(c, { frozen: () => false }).clawbackWitness({ account: A, amount: 1n, destination: null }).catch((e) => e);
  check("clawbackWitness refuses an unfrozen account", unfrozen instanceof Error && /not frozen/.test(unfrozen.message));
}
{
  const engine = engineFor(c);
  await engine.sync();
  const w = await engine.recoverWitness({ from: B, to: A });
  let solved = true;
  try { await new Noir(circuit("recover")).execute(w.inputs); } catch (e) { solved = e; }
  check("recoverWitness solves the real recover circuit", solved === true, String(solved));
  check("… moving bob's whole balance", w.recipientView.vTransfer === 300n);
  const unregistered = await engine.recoverWitness({ from: B, to: X }).catch((e) => e);
  check("recoverWitness refuses an unregistered recipient", unregistered instanceof Error && /not registered/.test(unregistered.message));

  // Settle a recovery of bob into alice, then replay it.
  const before = (await engine.current()).accounts[B];
  c.recover(B, A, { spendable: before.spendable, receiving: before.receiving });
  const st = await engineFor(c).sync();
  check("recovered: the source restarts at (0, 0) on both sides", matches(st, c, B) && st.accounts[B].spendable.v === 0n);
  check("recovered: the recipient is credited as by a transfer", matches(st, c, A) && st.accounts[A].receiving.v === 300n);
}

console.log("a missed event is caught before proving:");
{
  const without = c.events.filter((e) => e.topic[0].sym().toString() !== "clawback");
  const engine = engineFor(c, { evs: without });
  await engine.sync();
  const err = await engine.openingsForProof(A).catch((e) => e);
  check("openingsForProof → AuditorStateDivergedError", err instanceof AuditorStateDivergedError, String(err));
  check("… naming the side and both ledgers", err.spendableOk === false && err.syncedLedger === c.head() && err.balanceLedger === c.head());
  check("… carrying no opening", !JSON.stringify(err).includes('"v"') && !/0x[0-9a-f]{20}/.test(err.message));
  const w = await engine.clawbackWitness({ account: A, amount: 1n, destination: null }).catch((e) => e);
  check("clawbackWitness refuses the diverged opening", w instanceof AuditorStateDivergedError);
}
{
  // Missing carol's 40 leaves alice at 570 locally when 600 of the real 610 is
  // clawed back: the replay lands on −30. The store must still load it, so
  // the chain check, not the JSON parser, is what reports the divergence.
  const party = (e, i) => Address.fromScVal(e.topic[i]).toString();
  const credit = c.events.find((e) => e.topic[0].sym().toString() === "transfer" && party(e, 1) === C && party(e, 2) === A);
  const engine = engineFor(c, { evs: c.events.filter((e) => e !== credit) });
  const st = await engine.sync();
  check("missed credit, then a clawback → a negative local value", st.accounts[A].spendable?.v === -30n, String(st.accounts[A].spendable?.v));
  const err = await engine.openingsForProof(A).catch((e) => e);
  check("… which the store still loads, and openingsForProof reports", err instanceof AuditorStateDivergedError, String(err));
  check("… a negative value round-trips", parseAuditorState(serializeAuditorState(st)).accounts[A].spendable.v === -30n);
}

console.log("openings this auditor cannot know are null, never stale:");
{
  // The engine starts after the set_spender, so it holds no record of the
  // delegation: a revoke leaves the spendable opening unknown until the next
  // checkpoint escrows a fresh one.
  const d = chain();
  d.register(alice); d.register(spender);
  d.deposit(A, 500n); d.merge(A);
  const s = d.setSpender(A, S, { v: 500n, r: 0n }, 100n);
  const cut = d.events.length;
  d.revokeSpender(A, S);
  const late = [...d.events.slice(0, 4), ...d.events.slice(cut)]; // registers, deposit, merge, revoke
  let st = await engineFor(d, { evs: late }).sync();
  check("revoke without a delegation record → spendable unavailable", st.accounts[A].spendable === null);
  const err = await engineFor(d, { evs: late, store: storeOf(st) }).openingsForProof(A).catch((e) => e);
  check("… openingsForProof says which", err instanceof AuditorOpeningUnavailableError && err.which === "spendable");

  // The holder still knows its own folded opening and spends from it.
  d.withdraw(A, { v: 500n, r: s.next.r + s.allowance.r }, 20n);
  st = await engineFor(d, { evs: [...late, d.events.at(-1)] }).sync();
  check("… restored by the next checkpoint", opens(st.accounts[A].spendable, d.state[A].spend) && st.accounts[A].spendable.v === 480n);
}
{
  // Rotation. Events encrypted to the key the registry held when they were
  // proven: before the rotation `k`, after it `kNext`.
  const d = chain();
  d.register(alice); d.register(bob);
  d.deposit(A, 1000n); d.merge(A);
  const ta = d.transfer(A, B, { v: 1000n, r: 0n }, 100n);     // under k
  d.registry[AUDITOR_ID] = K_NEXT;                             // rotate_key
  const tb = d.transfer(A, B, ta.next, 60n);                   // under kNext
  d.merge(B);

  // The retired key alone: it keeps what it opened, loses what came after.
  let st = await engineFor(d, { keys: [k] }).sync();
  check("retired key: the post-rotation checkpoint is unavailable", st.accounts[A].spendable === null);
  check("retired key: an undecryptable credit poisons the merge it feeds", st.accounts[B].spendable === null);
  check("retired key: receiving is exact again after that merge", st.accounts[B].receiving?.v === 0n);

  // The new key alone: it starts with nothing and re-anchors per commitment.
  st = await engineFor(d, { keys: [kNext] }).sync();
  check("new key: re-anchors the sender at its first checkpoint", opens(st.accounts[A].spendable, d.state[A].spend) && st.accounts[A].spendable.v === 840n);
  check("new key: cannot open a balance holding a pre-rotation credit", st.accounts[B].spendable === null);

  // Both keys held, in either order: everything opens, no rotation records.
  for (const keys of [[k, kNext], [kNext, k]]) {
    st = await engineFor(d, { keys }).sync();
    check(`both keys [${keys[0] === k ? "old, new" : "new, old"}]: every opening re-commits`, matches(st, d, A) && matches(st, d, B));
  }
  check("bob's merged balance spans both keys", st.accounts[B].spendable.v === 160n);

  // A clawback needs the secret behind the registry's CURRENT key.
  const onlyOld = await engineFor(d, { keys: [k], store: storeOf(st) })
    .clawbackWitness({ account: B, amount: 1n, destination: null })
    .catch((e) => e);
  check("clawbackWitness refuses when no held secret is the registry key's", onlyOld instanceof Error && /registry key/.test(onlyOld.message));
  const w = await engineFor(d, { keys: [k, kNext], store: storeOf(st) }).clawbackWitness({ account: B, amount: 1n, destination: null });
  check("… and proves with the current one", w.kAud.equals(K_NEXT) && tb.next.v === 840n);
}

console.log("store hygiene:");
{
  const store = new MemoryAuditorStore();
  await engineFor(c, { store }).sync();
  const other = new AuditorEngine({
    client: { cfg: { contracts: { token: StrKey.encodeContract(Buffer.alloc(32, 1)) } } },
    store, auditorId: AUDITOR_ID, keys: [k], fromLedger: 1,
  });
  const err = await other.current().catch((e) => e);
  check("a store holding another token's state is refused", err instanceof Error && /not /.test(err.message));
  let threw = false;
  try { new AuditorEngine({ client: {}, store, auditorId: 0, keys: [], fromLedger: 1 }); } catch { threw = true; }
  check("an engine without a secret is refused", threw);

  // A second sync resumes from the cursor and applies nothing twice.
  const engine = engineFor(c, { store });
  const again = await engine.sync();
  check("a second sync is a no-op on the openings", matches(again, c, A) && matches(again, c, B));
}

/** A store pre-loaded with `state`. */
function storeOf(state) {
  const s = new MemoryAuditorStore();
  s.save(state);
  return s;
}

console.log(`\nauditor-engine: ${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
