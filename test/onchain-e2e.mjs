// On-chain end-to-end test against the upstream `examples/confidential`
// contracts — the only test where the Rust UltraHonk verifier, not bb.js,
// judges the SDK's proofs. It deploys fresh verifier + auditor registries and
// the factory, has the factory deploy an allowlist + compliant token, registers
// the committed VKs, and runs register → deposit → merge → transfer → withdraw
// → transfer back → freeze → clawback ×2, then the delegation lifecycle
// (set_spender → spender_transfer ×2 → revoke_spender, and an expired
// delegation force-revoked by compliance) with real proofs, checking after
// every step that the SDK's openings — the owner's via StateEngine.sync, the
// spender's via SpenderWallet, the auditor's via AuditorEngine — re-commit to
// the on-chain points and that the emitted events decode to exactly what was
// submitted. The clawback proofs are built by the auditor from events alone.
// Along the way it exercises the factory and admin helpers (roles, freeze,
// allowlist, compliance config).
//
// It then deploys the permissioned token (designated auditor + approver) and
// runs the approval gate — the host judging the approver's authorization, both
// signed off the simulated entry and built detached from the operation's
// public data — and a recovery of a frozen account's whole balance into
// another account.
//
// Env-gated (needs a network and the example wasms), SKIPS cleanly when unset:
//
//   # build stellar-contracts v0.9.0-rc.1 examples/confidential/* to wasm, e.g.
//   #   stellar contract build --package confidential-verifier-example --out-dir <dir>
//   #   (likewise -auditor-, -compliant-token-, -permissioned-token-,
//   #   -allowlist-policy-, -factory-example)
//   # and start a local network (testnet limits keep the cost check honest):
//   #   docker run -d --rm -p 8011:8000 stellar/quickstart:latest --local --enable rpc --limits testnet
//   CTD_E2E_RPC_URL=http://localhost:8011/rpc \
//   CTD_E2E_FRIENDBOT_URL=http://localhost:8011/friendbot \
//   CTD_E2E_WASM_DIR=<dir> \
//   tsx test/onchain-e2e.mjs
//
// Every account is fresh and friendbot-funded; the underlying asset is the
// native XLM SAC (no trustlines or minting needed).
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  Address,
  Asset,
  Keypair,
  Operation,
  TransactionBuilder,
  BASE_FEE,
  rpc,
  xdr,
} from "@stellar/stellar-sdk";

import {
  ApprovalEntryError,
  AuditorEngine,
  CIRCUIT_TYPE,
  ChainClient,
  CircuitProver,
  DelegationExpiredError,
  H,
  MANAGER_ROLE,
  MemoryAuditorStore,
  MemoryStore,
  MissingAuthorizationError,
  StateEngine,
  TOKEN_ROLES,
  addressToField,
  SpenderWallet,
  allowUser,
  approvalSigner,
  auditRecovered,
  auditSetSpender,
  auditSpenderTransfer,
  auditTransfer,
  auditTransferRecipientChannel,
  auditWithdraw,
  buildApprovalEntry,
  buildRegisterWitness,
  buildSetSpenderWitness,
  buildSpenderTransferWitness,
  buildTransferWitness,
  buildWithdrawWitness,
  clawback,
  clawbackNonce,
  commit,
  complianceConfigVal,
  creditSequence,
  deployAllowlistAndToken,
  depositApprovalArgs,
  deriveKeys,
  describeApproval,
  disallowUser,
  encodeSetSpenderData,
  fetchEvents,
  forceRevokeSpender,
  freezeAccount,
  grantRole,
  hasRole,
  humanizeContractError,
  isAllowed,
  isFrozen,
  isIdentity,
  keypairSigner,
  optionAddr,
  parseContractErrorCode,
  pointToBytes,
  predictTokenAddress,
  presignedApproval,
  randomScalar,
  readAdmin,
  readComplianceConfig,
  readPermissionedConfig,
  recover,
  scalarMul,
  setComplianceConfig,
  setPermissionedConfig,
  signApprovalEntry,
  submitDeposit,
  submitMerge,
  submitRegister,
  submitRevokeSpender,
  submitSetSpender,
  submitSpenderTransfer,
  submitTransfer,
  submitWithdraw,
  transferApprovalArgs,
  unfreezeAccount,
} from "../src/index.ts";
import { loadCircuit } from "../src/proving/artifacts.ts";

const RPC_URL = process.env.CTD_E2E_RPC_URL;
const WASM_DIR = process.env.CTD_E2E_WASM_DIR;
if (!RPC_URL || !WASM_DIR) {
  console.log("onchain-e2e: SKIPPED (set CTD_E2E_RPC_URL and CTD_E2E_WASM_DIR to run)");
  process.exit(0);
}

let pass = 0,
  fail = 0;
function check(name, cond, detail) {
  if (cond) {
    pass++;
    console.log(`  ✓ ${name}`);
  } else {
    fail++;
    console.error(`  ✗ ${name}${detail ? `\n      ${detail}` : ""}`);
  }
}

const server = new rpc.Server(RPC_URL, { allowHttp: RPC_URL.startsWith("http://") });
const network = await server.getNetwork();
const PASSPHRASE = process.env.CTD_E2E_PASSPHRASE ?? network.passphrase;
const FRIENDBOT = process.env.CTD_E2E_FRIENDBOT_URL ?? network.friendbotUrl;
console.log(`onchain-e2e: ${RPC_URL} (protocol ${network.protocolVersion})\n`);

const wasm = (name) => readFileSync(join(WASM_DIR, `confidential_${name}_example.wasm`));
const addr = (a) => new Address(a).toScVal();

async function fund(kp) {
  const r = await fetch(`${FRIENDBOT}?addr=${kp.publicKey()}`);
  if (!r.ok) throw new Error(`friendbot ${r.status}: ${(await r.text()).slice(0, 200)}`);
}

/** Submit one non-invoke-contract operation (upload / create) as `kp`. */
async function submitOp(kp, op) {
  const source = await server.getAccount(kp.publicKey());
  const tx = new TransactionBuilder(source, { fee: BASE_FEE, networkPassphrase: PASSPHRASE })
    .addOperation(op)
    .setTimeout(180)
    .build();
  const prepared = await server.prepareTransaction(tx);
  prepared.sign(kp);
  const sent = await server.sendTransaction(prepared);
  if (sent.status === "ERROR") throw new Error(`send rejected: ${JSON.stringify(sent.errorResult)}`);
  const res = await server.pollTransaction(sent.hash, { attempts: 60 });
  if (res.status !== "SUCCESS") throw new Error(`tx ${sent.hash} ${res.status}`);
  return res.returnValue;
}

const upload = async (kp, name) =>
  (await submitOp(kp, Operation.uploadContractWasm({ wasm: wasm(name) }))).bytes();

async function create(kp, wasmHash, ctorArgs) {
  const rv = await submitOp(
    kp,
    Operation.createCustomContract({
      address: new Address(kp.publicKey()),
      wasmHash,
      constructorArgs: ctorArgs,
      salt: Buffer.from(Keypair.random().rawPublicKey()),
    }),
  );
  return Address.fromScVal(rv).toString();
}

/** Run `fn`, expecting the contract to reject it with error `code`. */
async function expectContractError(name, code, fn) {
  try {
    await fn();
    check(name, false, "expected a rejection, but it succeeded");
  } catch (e) {
    const raw = String(e?.message ?? e);
    check(name, parseContractErrorCode(raw) === code, `got: ${humanizeContractError(raw) ?? raw.slice(0, 200)}`);
  }
}

// ---------------------------------------------------------------------------
// Deployment
// ---------------------------------------------------------------------------

const admin = Keypair.random();
const alice = Keypair.random();
const bob = Keypair.random();
await Promise.all([fund(admin), fund(alice), fund(bob)]);
const ADMIN = admin.publicKey();
const A = alice.publicKey();
const B = bob.publicKey();

const native = Asset.native().contractId(PASSPHRASE);
try {
  await submitOp(admin, Operation.createStellarAssetContract({ asset: Asset.native() }));
} catch {
  // Already deployed on this network — fine.
}

const verifier = await create(admin, await upload(admin, "verifier"), [addr(ADMIN), addr(ADMIN)]);
const auditorReg = await create(admin, await upload(admin, "auditor"), [addr(ADMIN), addr(ADMIN)]);
const factory = await create(admin, await upload(admin, "factory"), [
  xdr.ScVal.scvBytes(await upload(admin, "compliant_token")),
  xdr.ScVal.scvBytes(await upload(admin, "allowlist_policy")),
]);

const client = new ChainClient({
  rpcUrl: RPC_URL,
  networkPassphrase: PASSPHRASE,
  contracts: { token: "", verifier, auditor: auditorReg },
});
const adminSigner = keypairSigner(admin.secret(), PASSPHRASE);
const aSigner = keypairSigner(alice.secret(), PASSPHRASE);
const bSigner = keypairSigner(bob.secret(), PASSPHRASE);
const fromLedger = await client.latestLedger();

console.log("factory:");
const wiring = { factory, underlying: native, verifier, auditor: auditorReg };
const SALT = 7;
const { policy, token } = await deployAllowlistAndToken(
  client,
  adminSigner,
  wiring,
  { policyAdmin: ADMIN, policyManager: ADMIN, tokenAdmin: ADMIN, sacPassthrough: false },
  SALT,
);
client.cfg.contracts.token = token;
check(
  "predict_token_address matches the deployed token",
  (await predictTokenAddress(client, wiring, ADMIN, { policy, sacPassthrough: false }, SALT)) === token,
);
check("token compliance config points at the allowlist", (await readComplianceConfig(client, token))?.policy === policy);
check("token admin is the deployer", (await readAdmin(client, token)) === ADMIN);
check("allowlist manager role granted by its constructor", await hasRole(client, policy, ADMIN, MANAGER_ROLE));
check("token grants no role at construction", !(await hasRole(client, token, ADMIN, TOKEN_ROLES.freezer)));
console.log(`  token ${token}\n  policy ${policy}`);

for (const [name, circuitType] of [
  ["register", CIRCUIT_TYPE.Register],
  ["withdraw", CIRCUIT_TYPE.Withdraw],
  ["transfer", CIRCUIT_TYPE.Transfer],
  ["spender_transfer", CIRCUIT_TYPE.SpenderTransfer],
  ["set_spender", CIRCUIT_TYPE.SetSpender],
  ["clawback", CIRCUIT_TYPE.Clawback],
  ["recover", CIRCUIT_TYPE.Recover],
]) {
  const vk = readFileSync(new URL(`../circuits/vks/${name}.vk.bin`, import.meta.url));
  await client.invoke(
    verifier,
    "register_verification_key",
    [xdr.ScVal.scvU32(circuitType), xdr.ScVal.scvBytes(vk), addr(ADMIN)],
    adminSigner,
  );
}

const kSecret = randomScalar();
const kAud = scalarMul(kSecret, H);
await client.invoke(
  auditorReg,
  "register_key",
  [xdr.ScVal.scvU32(0), xdr.ScVal.scvBytes(Buffer.from(pointToBytes(kAud))), addr(ADMIN)],
  adminSigner,
);
check("registered seven VKs + auditor key 0", (await client.auditorKey(0)).equals(kAud));

for (const who of [A, B]) await allowUser(client, adminSigner, policy, who, ADMIN);
check("alice and bob allowlisted", (await isAllowed(client, policy, A)) && (await isAllowed(client, policy, B)));

// ---------------------------------------------------------------------------
// Holder flow
// ---------------------------------------------------------------------------

const addrF = addressToField(token);
const aKeys = deriveKeys(randomScalar(), addrF);
const bKeys = deriveKeys(randomScalar(), addrF);
const engineFor = (keys, address) =>
  new StateEngine({ client, store: new MemoryStore(), keys, address, fromLedger });
const aEngine = engineFor(aKeys, A);
const bEngine = engineFor(bKeys, B);

const provers = {
  register: new CircuitProver(loadCircuit("register")),
  withdraw: new CircuitProver(loadCircuit("withdraw")),
  transfer: new CircuitProver(loadCircuit("transfer")),
  set_spender: new CircuitProver(loadCircuit("set_spender")),
  spender_transfer: new CircuitProver(loadCircuit("spender_transfer")),
  clawback: new CircuitProver(loadCircuit("clawback")),
  recover: new CircuitProver(loadCircuit("recover")),
};

// The auditor's view of the same token: events and its secret, nothing else.
const auditor = new AuditorEngine({
  client, store: new MemoryAuditorStore(), auditorId: 0, keys: [kSecret], fromLedger,
});

/** Local openings must re-commit to the on-chain points. */
async function expectOpenings(who, spend, receive) {
  const acct = await client.confidentialBalance(who === "alice" ? A : B);
  check(
    `${who}: spendable opening matches on-chain C_spend`,
    acct && acct.spendableBalance.equals(commit(spend.v, spend.r)),
  );
  check(
    `${who}: receiving opening matches on-chain C_receive`,
    acct && acct.receivingBalance.equals(commit(receive.v, receive.r)),
  );
}

/** StateEngine.sync from real events, which ends in the consistency check. */
async function expectSync(who, engine) {
  const s = await engine.sync().catch((e) => e);
  check(`${who}: StateEngine.sync verifies against chain`, !(s instanceof Error), s?.message);
  return s instanceof Error ? null : s;
}

/** Thrown by step() after it has recorded the failure, so the outer catch doesn't count it twice. */
class StepFailed extends Error {}

async function step(name, fn) {
  try {
    await fn();
    check(`${name} accepted on-chain`, true);
  } catch (e) {
    check(`${name} accepted on-chain`, false, String(e?.message ?? e).split("\n")[0]);
    throw new StepFailed(name, { cause: e });
  }
}

/** A clawback proof from the auditor's own replay of the events. */
async function clawbackProof(account, amount, destination) {
  await auditor.sync();
  const w = await auditor.clawbackWitness({ account, amount, destination });
  return (await provers.clawback.prove(w.inputs)).proof;
}

try {
  console.log("\nregister:");
  for (const [who, keys, signer, account] of [
    ["alice", aKeys, aSigner, A],
    ["bob", bKeys, bSigner, B],
  ]) {
    const w = buildRegisterWitness(keys, account);
    const { proof } = await provers.register.prove(w.inputs);
    await step(`register ${who}`, () => submitRegister(client, signer, account, 0, w, proof));
  }
  await expectOpenings("alice", { v: 0n, r: 0n }, { v: 0n, r: 0n });

  console.log("\ndeposit + merge:");
  const DEPOSIT = 5_000_000n;
  await step("deposit alice→alice", () => submitDeposit(client, aSigner, A, A, DEPOSIT));
  await expectOpenings("alice", { v: 0n, r: 0n }, { v: DEPOSIT, r: 0n });
  await step("merge alice", () => submitMerge(client, aSigner, A));
  await expectOpenings("alice", { v: DEPOSIT, r: 0n }, { v: 0n, r: 0n });

  console.log("\ntransfer alice→bob:");
  const SENT = 1_250_000n;
  const tw = buildTransferWitness({
    keys: aKeys,
    v: DEPOSIT,
    r: 0n,
    amount: SENT,
    pvkB: bKeys.PVK,
    kAudR: kAud,
    kAudS: kAud,
  });
  const tProof = await provers.transfer.prove(tw.inputs);
  await step("transfer (25 public inputs)", () => submitTransfer(client, aSigner, A, B, tw, tProof.proof));
  await expectOpenings("alice", tw.next, { v: 0n, r: 0n });
  await expectOpenings("bob", { v: 0n, r: 0n }, { v: SENT, r: tw.recipientView.rTransfer });

  console.log("\nwithdraw alice→alice:");
  const WITHDRAWN = 1_000_000n;
  const ww = buildWithdrawWitness({ keys: aKeys, v: tw.next.v, r: tw.next.r, amount: WITHDRAWN, kAudS: kAud });
  const wProof = await provers.withdraw.prove(ww.inputs);
  await step("withdraw (16 public inputs)", () =>
    submitWithdraw(client, aSigner, A, A, WITHDRAWN, ww, wProof.proof),
  );
  await expectOpenings("alice", ww.next, { v: 0n, r: 0n });

  console.log("\nstate engine (real events → replay → consistency check):");
  const aState = await expectSync("alice", aEngine);
  check(
    "alice: replayed spendable == post-withdraw opening",
    aState?.spendable.v === ww.next.v && aState?.spendable.r === ww.next.r,
  );
  const bState = await expectSync("bob", bEngine);
  check("bob: replayed receiving == the transfer credit", bState?.receiving.v === SENT);
  await step("merge bob", () => submitMerge(client, bSigner, B));
  const bMerged = await expectSync("bob", bEngine);
  check("bob: merge folded receiving into spendable", bMerged?.spendable.v === SENT && bMerged?.receiving.v === 0n);

  console.log("\nevents:");
  const { events } = await fetchEvents(client, { startLedger: fromLedger });
  const evT = events.find((e) => e.type === "transfer");
  const evW = events.find((e) => e.type === "withdraw");
  check(
    "transfer event carries the submitted r_tilde_aud_s",
    evT?.rAudS === tw.payload.rAudS && evT?.bAudS === tw.payload.bAudS,
  );
  check("withdraw event carries the submitted r_tilde_aud_s", evW?.rAudS === ww.payload.rAudS);

  console.log("\nauditor:");
  const at = auditTransfer(kSecret, evT);
  check("auditor: transfer amount + channel agreement", at.amount === SENT && at.channelsAgree);
  check(
    "auditor: sender channel opens alice's post-transfer C_spend",
    commit(at.senderBalance, at.senderBlinding).equals(tw.next.cSpend),
  );
  const aw = auditWithdraw(kSecret, evW);
  check(
    "auditor: withdraw checkpoint opens alice's post-withdraw C_spend",
    commit(aw.senderBalance, aw.senderBlinding).equals(ww.next.cSpend),
  );

  console.log("\ntransfer bob→alice (from bob's verified post-merge opening):");
  const BACK = 100_000n;
  const bOpening = await bEngine.spendableForProof();
  const tw2 = buildTransferWitness({
    keys: bKeys,
    v: bOpening.v,
    r: bOpening.r,
    amount: BACK,
    pvkB: aKeys.PVK,
    kAudR: kAud,
    kAudS: kAud,
  });
  const t2Proof = await provers.transfer.prove(tw2.inputs);
  await step("transfer bob→alice", () => submitTransfer(client, bSigner, B, A, tw2, t2Proof.proof));
  await expectSync("bob", bEngine);
  const aBeforeClaw = await expectSync("alice", aEngine);
  check("alice: receiving holds bob's credit", aBeforeClaw?.receiving.v === BACK);

  console.log("\nallowlist:");
  await disallowUser(client, adminSigner, policy, B, ADMIN);
  await expectContractError("disallowed bob cannot merge (3602)", 3602, () => submitMerge(client, bSigner, B));
  await allowUser(client, adminSigner, policy, B, ADMIN);
  check("bob re-allowed", await isAllowed(client, policy, B));

  console.log("\nroles + freeze:");
  for (const role of Object.values(TOKEN_ROLES)) {
    await grantRole(client, adminSigner, token, ADMIN, role, ADMIN);
  }
  check("admin holds freezer/config_manager/clawback", (
    await Promise.all(Object.values(TOKEN_ROLES).map((r) => hasRole(client, token, ADMIN, r)))
  ).every(Boolean));
  await expectContractError("clawback of an unfrozen account rejected (3604)", 3604, async () =>
    clawback(client, adminSigner, token, A, 1n, undefined, new Uint8Array(14592), ADMIN),
  );
  await step("freeze alice", () => freezeAccount(client, adminSigner, token, A, ADMIN));
  check("is_frozen(alice)", await isFrozen(client, token, A));
  await expectContractError("frozen alice cannot deposit (3601)", 3601, () => submitDeposit(client, aSigner, A, A, 1n));

  console.log("\nclawback (auditor proof, admin submits):");
  // The auditor reaches alice's openings from the events and k alone; they
  // must be the ones she holds through her viewing key.
  await auditor.sync();
  const audited = await auditor.openingsForProof(A).catch((e) => e);
  check(
    "auditor: openings replayed from events alone == alice's own",
    audited?.spendable?.v === aBeforeClaw.spendable.v && audited.spendable.r === aBeforeClaw.spendable.r &&
      audited.receiving.v === aBeforeClaw.receiving.v && audited.receiving.r === aBeforeClaw.receiving.r,
    String(audited?.message ?? ""),
  );
  const CLAW1 = 300_000n;
  const c1 = await clawbackProof(A, CLAW1, null);
  await step("clawback alice, destination None", () =>
    clawback(client, adminSigner, token, A, CLAW1, undefined, c1, ADMIN),
  );
  const aAfter1 = await expectSync("alice", aEngine);
  check(
    "alice: clawback folded receiving and subtracted the amount",
    aAfter1?.spendable.v === aBeforeClaw.spendable.v + BACK - CLAW1 && aAfter1?.receiving.v === 0n,
  );
  check("clawback nonce advanced to 1", (await clawbackNonce(client, token, A)) === 1);

  // A clawback proof is single-use: the nonce it binds has advanced.
  await expectContractError("replaying the clawback proof rejected (3506)", 3506, () =>
    clawback(client, adminSigner, token, A, CLAW1, undefined, c1, ADMIN),
  );

  const CLAW2 = 1n;
  const c2 = await clawbackProof(A, CLAW2, ADMIN);
  // The destination is bound into the proof: the operator cannot redirect it.
  await expectContractError("clawback to another destination than the proven one rejected (3506)", 3506, () =>
    clawback(client, adminSigner, token, A, CLAW2, B, c2, ADMIN),
  );
  await step("clawback alice, destination Some(admin)", () =>
    clawback(client, adminSigner, token, A, CLAW2, ADMIN, c2, ADMIN),
  );
  const aAfter2 = await expectSync("alice", aEngine);
  check("alice: second clawback replayed", aAfter2?.spendable.v === aAfter1.spendable.v - CLAW2);

  const claws = (await fetchEvents(client, { startLedger: fromLedger })).events.filter((e) => e.type === "clawback");
  check("clawback event with None destination decodes to null", claws[0]?.destination === null && claws[0]?.amount === CLAW1);
  check("clawback event with Some destination decodes to the address", claws[1]?.destination === ADMIN);

  console.log("\ncompliance config + unfreeze:");
  await step("set_compliance_config (policy None)", () =>
    setComplianceConfig(client, adminSigner, token, { policy: null, sacPassthrough: false }, ADMIN),
  );
  const cfg = await readComplianceConfig(client, token);
  check("compliance config read back without a policy", cfg && cfg.policy === null && cfg.sacPassthrough === false);
  // The constructor emits the first one (policy = the allowlist); the
  // rotation above emits the second, with policy None left out of the map.
  const cfgEvs = (await fetchEvents(client, { startLedger: fromLedger })).events.filter(
    (e) => e.type === "compliance_config_changed",
  );
  check("constructor's compliance_config_changed decodes Some(policy)", cfgEvs[0]?.policy === policy);
  check(
    "rotated compliance_config_changed with omitted policy decodes to null",
    cfgEvs.length === 2 && cfgEvs[1]?.policy === null && cfgEvs[1]?.sacPassthrough === false,
    JSON.stringify(cfgEvs.map((e) => ({ policy: e.policy, sac: e.sacPassthrough }))),
  );
  await step("unfreeze alice", () => unfreezeAccount(client, adminSigner, token, A, ADMIN));
  check("alice no longer frozen", !(await isFrozen(client, token, A)));

  // -------------------------------------------------------------------------
  // Delegation: alice owns, bob spends
  // -------------------------------------------------------------------------

  console.log("\nset_spender alice→bob:");
  const bWallet = new SpenderWallet({ client, keys: bKeys, address: B });
  const aAcct = await client.confidentialBalance(A);
  const bAcct = await client.confidentialBalance(B);
  const ESCROW = 300_000n;
  const aOpen = await aEngine.spendableForProof();
  // Past the wallet's default 17 280-ledger warning horizon, so "live".
  const liveUntil = (await client.latestLedger()) + 50_000;
  const ssw = buildSetSpenderWitness({
    keys: aKeys, v: aOpen.v, r: aOpen.r, amount: ESCROW, spender: B, yOp: bAcct.spendingKey, kAudS: kAud,
  });
  const ssProof = await provers.set_spender.prove(ssw.inputs);
  await step("set_spender (26 public inputs)", () =>
    submitSetSpender(client, aSigner, A, B, liveUntil, ssw, ssProof.proof),
  );
  const aAfterSet = await expectSync("alice", aEngine);
  check(
    "alice: set_spender is a checkpoint at v − v_a",
    aAfterSet?.spendable.v === aOpen.v - ESCROW && aAfterSet?.spendable.r === ssw.next.r,
  );
  const bAllow = await bWallet.allowance(A);
  check(
    "bob: allowance read from the on-chain escrow alone",
    bAllow?.v === ESCROW && bAllow?.status === "live" && bAllow?.liveUntilLedger === liveUntil,
    `v=${bAllow?.v} status=${bAllow?.status} liveUntil=${bAllow?.liveUntilLedger}/${liveUntil}`,
  );
  check("bob: dvk recovered from the escrow == alice's", bAllow?.dvk === ssw.allowance.dvk);
  check("is_spender(alice, bob)", await client.isSpender(A, B));
  check("alice: her view of the delegation", (await aEngine.delegation(B))?.v === ESCROW);

  // verify_proof runs before the existence check, so this needs a real proof.
  const aOpen2 = await aEngine.spendableForProof();
  const dup = buildSetSpenderWitness({
    keys: aKeys, v: aOpen2.v, r: aOpen2.r, amount: 1n, spender: B, yOp: bAcct.spendingKey, kAudS: kAud,
  });
  const dupProof = await provers.set_spender.prove(dup.inputs);
  await expectContractError("second set_spender for the pair rejected (3503)", 3503, () =>
    submitSetSpender(client, aSigner, A, B, liveUntil, dup, dupProof.proof),
  );
  // v0.9.0 bounds the expiry before anything else; submitSetSpender would
  // refuse a past ledger itself, so this goes to the contract directly.
  await expectContractError("set_spender with a past expiry ledger rejected (3515)", 3515, () =>
    client.invoke(
      token,
      "set_spender",
      [addr(A), addr(B), xdr.ScVal.scvU32(1), encodeSetSpenderData(dup, dupProof.proof)],
      aSigner,
    ),
  );

  console.log("\nspender_transfer (bob spends alice's allowance):");
  const spend = async (toAcct, amount) => {
    const allowance = await bWallet.allowanceForProof(A);
    const w = buildSpenderTransferWitness({
      keys: bKeys,
      allowance,
      amount,
      pvkRecipient: toAcct.viewingPublicKey,
      kAudR: await client.auditorKey(toAcct.auditorId),
      kAudS: await client.auditorKey(aAcct.auditorId),
    });
    return { w, proof: (await provers.spender_transfer.prove(w.inputs)).proof };
  };
  const SPEND1 = 120_000n;
  const bBefore = await bEngine.current();
  const st1 = await spend(bAcct, SPEND1);
  await step("spender_transfer bob→bob (25 public inputs)", () =>
    submitSpenderTransfer(client, bSigner, B, A, B, st1.w, st1.proof),
  );
  const bAfter1 = await expectSync("bob", bEngine);
  check("bob: receiving credited by the spender transfer", bAfter1?.receiving.v === bBefore.receiving.v + SPEND1);
  const aAfterSt1 = await expectSync("alice", aEngine);
  check("alice: balances untouched by a spender transfer", aAfterSt1?.spendable.v === aAfterSet?.spendable.v);
  const al1 = await bWallet.allowance(A);
  check(
    "bob: allowance re-read = witness.next (value, blinding, rotated salt)",
    al1?.v === ESCROW - SPEND1 && al1?.r === st1.w.next.r && al1?.sigmaA === st1.w.payload.sigmaANew,
  );

  const SPEND2 = 50_000n;
  const aRecvBefore = aAfterSt1?.receiving.v ?? 0n;
  const st2 = await spend(aAcct, SPEND2);
  await step("spender_transfer bob→alice (to the owner)", () =>
    submitSpenderTransfer(client, bSigner, B, A, A, st2.w, st2.proof),
  );
  const aAfterSt2 = await expectSync("alice", aEngine);
  check("alice: credited by her own spender's transfer", aAfterSt2?.receiving.v === aRecvBefore + SPEND2);
  check("alice: her view follows bob's spends", (await aEngine.delegation(B))?.v === ESCROW - SPEND1 - SPEND2);

  console.log("\ndelegation events + auditor:");
  const dEvents = (await fetchEvents(client, { startLedger: fromLedger })).events;
  const evSet = dEvents.find((e) => e.type === "set_spender");
  check(
    "set_spender event carries the submitted fields",
    evSet?.account === A && evSet?.spender === B && evSet?.liveUntilLedger === liveUntil &&
      evSet?.bTilde === ssw.payload.bTilde && evSet?.raAudS === ssw.payload.raAudS,
  );
  const evSts = dEvents.filter((e) => e.type === "spender_transfer");
  check(
    "spender_transfer events carry σ_a' and the owner channel",
    evSts.length === 2 && evSts[0].sigmaANew === st1.w.payload.sigmaANew &&
      evSts[0].aAudS === st1.w.payload.aAudS && evSts[1].from === A && evSts[1].to === A,
  );
  const as = auditSetSpender(kSecret, evSet);
  check(
    "auditor: set_spender opens alice's C_spend' and the new C_a",
    commit(as.senderBalance, as.senderBlinding).equals(ssw.next.cSpend) &&
      commit(as.amount, as.allowanceBlinding).equals(ssw.payload.cA),
  );
  const ast = auditSpenderTransfer(kSecret, evSts[1]);
  const entryNow = await client.spenderDelegation(A, B);
  check(
    "auditor: the last spender_transfer opens the on-chain C_a'",
    ast.channelsAgree && ast.amount === SPEND2 &&
      commit(ast.allowance, ast.allowanceBlinding).equals(entryNow.allowanceCommitment),
  );

  console.log("\nrevoke_spender:");
  const aBeforeRevoke = aAfterSt2;
  await step("revoke_spender alice/bob", () => submitRevokeSpender(client, aSigner, A, B));
  const aAfterRevoke = await expectSync("alice", aEngine);
  check(
    "alice: revoke folded the remaining allowance into spendable",
    aAfterRevoke?.spendable.v === aBeforeRevoke.spendable.v + (ESCROW - SPEND1 - SPEND2),
  );
  check("bob: no delegation after revoke", (await bWallet.allowance(A)) === null);
  // The auditor folds the revoke from the delegation's last recorded opening.
  await auditor.sync();
  const auditedAfterRevoke = await auditor.openingsForProof(A).catch((e) => e);
  check(
    "auditor: standing opening survives set_spender → spender transfers → revoke",
    auditedAfterRevoke?.spendable?.v === aAfterRevoke?.spendable.v &&
      auditedAfterRevoke.spendable.r === aAfterRevoke.spendable.r,
    String(auditedAfterRevoke?.message ?? ""),
  );
  check("is_spender false after revoke", !(await client.isSpender(A, B)));
  await expectContractError("spending a revoked delegation rejected (3504)", 3504, () =>
    submitSpenderTransfer(client, bSigner, B, A, B, st2.w, st2.proof),
  );

  console.log("\nexpired delegation, compliance force-revoke:");
  const ESCROW2 = 40_000n;
  const aOpen3 = await aEngine.spendableForProof();
  const sw2 = buildSetSpenderWitness({
    keys: aKeys, v: aOpen3.v, r: aOpen3.r, amount: ESCROW2, spender: B, yOp: bAcct.spendingKey, kAudS: kAud,
  });
  const sw2Proof = await provers.set_spender.prove(sw2.inputs);
  // submitSetSpender needs liveUntil ≥ latest + 2; +3 leaves a ledger of slack
  // for one to close between this read and its own.
  const shortLive = (await client.latestLedger()) + 3;
  await step("set_spender with a 3-ledger lifetime", () =>
    submitSetSpender(client, aSigner, A, B, shortLive, sw2, sw2Proof.proof),
  );
  await expectSync("alice", aEngine);
  while ((await client.latestLedger()) <= shortLive) await new Promise((r) => setTimeout(r, 1000));
  const expired = await bWallet.allowance(A);
  check(
    "bob: an expired delegation is reported, still holding its value",
    expired?.status === "expired" && expired?.v === ESCROW2 && expired?.ledgersRemaining < 0,
  );
  check("bob: allowanceForProof refuses it", (await bWallet.allowanceForProof(A).catch((e) => e)) instanceof DelegationExpiredError);
  check("is_spender false once expired", !(await client.isSpender(A, B)));
  // The contract agrees: a valid proof against the expired entry is refused.
  const stExp = buildSpenderTransferWitness({
    keys: bKeys, allowance: expired, amount: 1n, pvkRecipient: bAcct.viewingPublicKey, kAudR: kAud, kAudS: kAud,
  });
  const stExpProof = await provers.spender_transfer.prove(stExp.inputs);
  await expectContractError("spending an expired delegation rejected (3505)", 3505, () =>
    submitSpenderTransfer(client, bSigner, B, A, B, stExp, stExpProof.proof),
  );
  await expectContractError("force_revoke_spender of an unfrozen owner rejected (3604)", 3604, () =>
    forceRevokeSpender(client, adminSigner, token, A, B, ADMIN),
  );
  await step("freeze alice", () => freezeAccount(client, adminSigner, token, A, ADMIN));
  const aBeforeForce = await expectSync("alice", aEngine);
  await step("force_revoke_spender (expired delegation)", () =>
    forceRevokeSpender(client, adminSigner, token, A, B, ADMIN),
  );
  const aAfterForce = await expectSync("alice", aEngine);
  check(
    "alice: the force revoke folded the expired allowance back",
    aAfterForce?.spendable.v === aBeforeForce?.spendable.v + ESCROW2,
  );
  check("bob: no delegation after the force revoke", (await bWallet.allowance(A)) === null);
  await step("unfreeze alice", () => unfreezeAccount(client, adminSigner, token, A, ADMIN));

  // -------------------------------------------------------------------------
  // Permissioned token: designated auditor, approval gate, recovery
  // -------------------------------------------------------------------------

  console.log("\npermissioned token:");
  const approverKp = Keypair.random();
  const carol = Keypair.random();
  await Promise.all([fund(approverKp), fund(carol)]);
  const APPROVER = approverKp.publicKey();
  const C = carol.publicKey();
  const cSigner = keypairSigner(carol.secret(), PASSPHRASE);
  await allowUser(client, adminSigner, policy, C, ADMIN);

  // The factory deploys the compliant token only; this one is created directly.
  const pFromLedger = await client.latestLedger();
  const pToken = await create(admin, await upload(admin, "permissioned_token"), [
    addr(ADMIN),
    addr(native),
    addr(verifier),
    addr(auditorReg),
    complianceConfigVal({ policy, sacPassthrough: false }),
    xdr.ScVal.scvU32(0),
    optionAddr(APPROVER),
  ]);
  const pClient = new ChainClient({
    rpcUrl: RPC_URL,
    networkPassphrase: PASSPHRASE,
    contracts: { token: pToken, verifier, auditor: auditorReg },
  });
  const pConfig = await readPermissionedConfig(pClient, pToken);
  check(
    "permissioned_config: designated auditor 0 + the approver",
    pConfig?.auditorId === 0 && pConfig?.approver === APPROVER,
    JSON.stringify(pConfig),
  );
  for (const role of Object.values(TOKEN_ROLES)) {
    await grantRole(pClient, adminSigner, pToken, ADMIN, role, ADMIN);
  }

  const pAddrF = addressToField(pToken);
  const paKeys = deriveKeys(randomScalar(), pAddrF);
  const pbKeys = deriveKeys(randomScalar(), pAddrF);
  const pcKeys = deriveKeys(randomScalar(), pAddrF);
  const pEngine = (keys, address) =>
    new StateEngine({ client: pClient, store: new MemoryStore(), keys, address, fromLedger: pFromLedger });
  const paEngine = pEngine(paKeys, A);
  const pcEngine = pEngine(pcKeys, C);
  const pAuditor = new AuditorEngine({
    client: pClient, store: new MemoryAuditorStore(), auditorId: 0, keys: [kSecret], fromLedger: pFromLedger,
  });

  // A second auditor exists in the shared registry, but this token's accounts
  // may bind to the designated one only.
  await client.invoke(
    auditorReg,
    "register_key",
    [xdr.ScVal.scvU32(1), xdr.ScVal.scvBytes(Buffer.from(pointToBytes(scalarMul(randomScalar(), H)))), addr(ADMIN)],
    adminSigner,
  );
  {
    const w = buildRegisterWitness(paKeys, A);
    const { proof } = await provers.register.prove(w.inputs);
    await expectContractError("register under another auditor rejected (3608)", 3608, () =>
      submitRegister(pClient, aSigner, A, 1, w, proof),
    );
  }
  for (const [who, keys, signer, account] of [
    ["alice", paKeys, aSigner, A],
    ["bob", pbKeys, bSigner, B],
    ["carol", pcKeys, cSigner, C],
  ]) {
    const w = buildRegisterWitness(keys, account);
    const { proof } = await provers.register.prove(w.inputs);
    await step(`register ${who} under the designated auditor`, () => submitRegister(pClient, signer, account, 0, w, proof));
  }

  console.log("\napproval gate:");
  // The approver's rules run on the decoded approval; `asked` records what it saw.
  const asked = [];
  const approver = approvalSigner({
    secret: approverKp.secret(),
    token: pToken,
    approve: (a) => {
      asked.push(a);
      return true;
    },
  });
  const seqOf = (account) => creditSequence(pClient, pToken, account);
  /** A detached approval: built and signed by the approver from public data alone. */
  const issue = async (operation, args) =>
    signApprovalEntry(
      buildApprovalEntry({ approver: APPROVER, token: pToken, operation, args }),
      approverKp.secret(),
      (await pClient.latestLedger()) + 200,
      PASSPHRASE,
    );

  const PDEP = 2_000_000n;
  const unapproved = await submitDeposit(pClient, aSigner, A, A, PDEP).catch((e) => e);
  check(
    "deposit without the approver's authorization is refused before submission",
    unapproved instanceof MissingAuthorizationError && unapproved.address === APPROVER,
    String(unapproved),
  );
  check("credit_sequence(alice) starts at 0", (await seqOf(A)) === 0);
  await step("deposit, approver signs the simulated entry", () =>
    submitDeposit(pClient, aSigner, A, A, PDEP, { auth: [approver] }),
  );
  const sawDeposit = asked.at(-1);
  check(
    "the approver was asked for exactly (from, to, amount, sequence) on this token",
    sawDeposit?.operation === "deposit" && sawDeposit.token === pToken && sawDeposit.from === A &&
      sawDeposit.to === A && sawDeposit.amount === PDEP && sawDeposit.sequence === 0,
  );
  check("the credit advanced credit_sequence(alice) to 1", (await seqOf(A)) === 1);

  const PDEP2 = 500_000n;
  const depApproval = await issue("deposit", depositApprovalArgs(A, A, PDEP2, await seqOf(A)));
  await step("deposit with a detached approval built from depositApprovalArgs", () =>
    submitDeposit(pClient, aSigner, A, A, PDEP2, { auth: [presignedApproval(depApproval)] }),
  );
  const reused = await submitDeposit(pClient, aSigner, A, A, PDEP2, { auth: [presignedApproval(depApproval)] }).catch((e) => e);
  check(
    "a spent approval does not cover a second credit (the sequence moved)",
    reused instanceof ApprovalEntryError,
    String(reused),
  );

  await step("merge needs no approval", () => submitMerge(pClient, aSigner, A));
  const paMerged = await expectSync("alice (permissioned)", paEngine);
  check("alice: spendable holds both deposits", paMerged?.spendable.v === PDEP + PDEP2);

  const PSENT = 700_000n;
  const ptw = buildTransferWitness({
    keys: paKeys, v: paMerged.spendable.v, r: paMerged.spendable.r, amount: PSENT,
    pvkB: pbKeys.PVK, kAudR: kAud, kAudS: kAud,
  });
  const ptProof = await provers.transfer.prove(ptw.inputs);
  const trApproval = await issue("confidential_transfer", transferApprovalArgs(A, B, ptw.payload, await seqOf(B)));
  // What a compliance service checks before signing: the amount, from the
  // recipient-auditor ciphertexts of the payload it is about to approve.
  const trAsked = describeApproval(trApproval);
  check(
    "approver decrypts the transfer amount from the payload it signs",
    trAsked.operation === "confidential_transfer" &&
      auditTransferRecipientChannel(kSecret, trAsked.payload).amount === PSENT,
  );
  await step("confidential_transfer with a detached approval over (from, to, payload, sequence)", () =>
    submitTransfer(pClient, aSigner, A, B, ptw, ptProof.proof, { auth: [presignedApproval(trApproval)] }),
  );
  check("the credit advanced credit_sequence(bob)", (await seqOf(B)) === 1);

  // Delegation: set_spender is ungated by the approver, the spend is not.
  const pbAcct = await pClient.confidentialBalance(B);
  const pcAcct = await pClient.confidentialBalance(C);
  const PESCROW = 300_000n;
  const paOpen = (await expectSync("alice (permissioned)", paEngine)) && (await paEngine.spendableForProof());
  const pssw = buildSetSpenderWitness({
    keys: paKeys, v: paOpen.v, r: paOpen.r, amount: PESCROW, spender: B, yOp: pbAcct.spendingKey, kAudS: kAud,
  });
  const pssProof = await provers.set_spender.prove(pssw.inputs);
  await step("set_spender needs no approval", async () =>
    submitSetSpender(pClient, aSigner, A, B, (await pClient.latestLedger()) + 50_000, pssw, pssProof.proof),
  );
  const PSPEND = 100_000n;
  const pbWallet = new SpenderWallet({ client: pClient, keys: pbKeys, address: B });
  const pstw = buildSpenderTransferWitness({
    keys: pbKeys,
    allowance: await pbWallet.allowanceForProof(A),
    amount: PSPEND,
    pvkRecipient: pcAcct.viewingPublicKey,
    kAudR: kAud,
    kAudS: kAud,
  });
  const pstProof = await provers.spender_transfer.prove(pstw.inputs);
  await step("confidential_transfer_from alice→carol by bob, approver signs", () =>
    submitSpenderTransfer(pClient, bSigner, B, A, C, pstw, pstProof.proof, { auth: [approver] }),
  );
  const sawSpend = asked.at(-1);
  check(
    "the approver was asked for (spender, from, to, payload, sequence)",
    sawSpend?.operation === "confidential_transfer_from" && sawSpend.spender === B && sawSpend.from === A &&
      sawSpend.to === C && sawSpend.sequence === 0 && sawSpend.payload.sigmaANew === pstw.payload.sigmaANew,
  );

  const PWITHDRAW = 50_000n;
  const paOpen2 = (await expectSync("alice (permissioned)", paEngine)) && (await paEngine.spendableForProof());
  const pww = buildWithdrawWitness({ keys: paKeys, v: paOpen2.v, r: paOpen2.r, amount: PWITHDRAW, kAudS: kAud });
  const pwProof = await provers.withdraw.prove(pww.inputs);
  await step("withdraw needs no approval (holders can exit)", () =>
    submitWithdraw(pClient, aSigner, A, A, PWITHDRAW, pww, pwProof.proof),
  );

  console.log("\nrecovery (alice lost her key; her balance moves to carol):");
  // Alice also holds an unmerged credit, so both source commitments are live.
  await step("deposit to alice (stays in receiving)", () =>
    submitDeposit(pClient, aSigner, A, A, 10_000n, { auth: [approver] }),
  );
  await step("freeze alice", () => freezeAccount(pClient, adminSigner, pToken, A, ADMIN));
  // An allowance left in escrow would stay behind with alice's delegation.
  await step("force_revoke_spender alice/bob", () => forceRevokeSpender(pClient, adminSigner, pToken, A, B, ADMIN));
  const paFinal = await expectSync("alice (permissioned)", paEngine);
  const TOTAL = paFinal.spendable.v + paFinal.receiving.v;
  check(
    "alice holds deposits − transfer − spent allowance − withdrawal",
    TOTAL === PDEP + PDEP2 + 10_000n - PSENT - PSPEND - PWITHDRAW,
    String(TOTAL),
  );

  // The designated auditor builds the witness from its own replay.
  await pAuditor.sync();
  const rw = await pAuditor.recoverWitness({ from: A, to: C });
  check("auditor: recover witness moves alice's whole committed balance", rw.recipientView.vTransfer === TOTAL);
  const rProof = await provers.recover.prove(rw.inputs);
  const cSeqBefore = await seqOf(C);
  const noApprover = await recover(pClient, adminSigner, pToken, A, C, rw, rProof.proof, ADMIN).catch((e) => e);
  check("recover without the approver is refused before submission", noApprover instanceof MissingAuthorizationError);
  await step("recover alice → carol (17 public inputs; operator + approver)", () =>
    recover(pClient, adminSigner, pToken, A, C, rw, rProof.proof, ADMIN, { auth: [approver] }),
  );
  const sawRecover = asked.at(-1);
  check(
    "the approver was asked for (from, to, payload, sequence) of the recovery",
    sawRecover?.operation === "recover" && sawRecover.from === A && sawRecover.to === C &&
      sawRecover.sequence === cSeqBefore && sawRecover.payload.cTransfer.equals(rw.payload.cTransfer),
  );

  const paGone = await pClient.confidentialBalance(A);
  check(
    "alice: both commitments reset to the identity",
    paGone && isIdentity(paGone.spendableBalance) && isIdentity(paGone.receivingBalance),
  );
  const paAfter = await expectSync("alice (permissioned)", paEngine);
  check("alice: replay restarts at zero", paAfter?.spendable.v === 0n && paAfter?.receiving.v === 0n);
  check("recover advanced alice's clawback nonce", (await clawbackNonce(pClient, pToken, A)) === 1);
  check("recover advanced carol's credit sequence", (await seqOf(C)) === cSeqBefore + 1);
  const pcState = await expectSync("carol", pcEngine);
  check(
    "carol: credited with the spender transfer + alice's whole balance",
    pcState?.receiving.v === PSPEND + TOTAL,
    String(pcState?.receiving.v),
  );

  const pEvents = (await fetchEvents(pClient, { startLedger: pFromLedger })).events;
  const evRec = pEvents.find((e) => e.type === "recovered");
  check(
    "recovered event carries the submitted payload",
    evRec?.from === A && evRec?.to === C && evRec?.vTilde === rw.payload.vTilde && evRec?.sigma === rw.payload.sigma &&
      evRec?.rAudR === rw.payload.rAudR,
  );
  check("auditor: recovered event decrypts to the moved total", evRec && auditRecovered(kSecret, evRec).amount === TOTAL);
  await pAuditor.sync();
  const audA = await pAuditor.account(A);
  check("auditor: alice's standing openings reset to (0, 0)", audA?.spendable?.v === 0n && audA?.receiving?.v === 0n);
  const audC = await pAuditor.openingsForProof(C).catch((e) => e);
  check(
    "auditor: carol's openings re-commit to chain after the recovery",
    audC?.receiving?.v === PSPEND + TOTAL,
    String(audC?.message ?? ""),
  );

  // The source commitments are gone: the same proof moves nothing twice.
  await expectContractError("replaying the recovery rejected (3506)", 3506, () =>
    recover(pClient, adminSigner, pToken, A, C, rw, rProof.proof, ADMIN, { auth: [approver] }),
  );

  // Carol opens the recovered balance as an incoming transfer and spends it.
  await step("merge carol", () => submitMerge(pClient, cSigner, C));
  const pcOpen = (await expectSync("carol", pcEngine)) && (await pcEngine.spendableForProof());
  const pcw = buildWithdrawWitness({ keys: pcKeys, v: pcOpen.v, r: pcOpen.r, amount: TOTAL, kAudS: kAud });
  const pcwProof = await provers.withdraw.prove(pcw.inputs);
  await step("carol withdraws the recovered balance", () =>
    submitWithdraw(pClient, cSigner, C, C, TOTAL, pcw, pcwProof.proof),
  );

  console.log("\npermissioned config:");
  await expectContractError("changing the designated auditor rejected (3609)", 3609, () =>
    setPermissionedConfig(pClient, adminSigner, pToken, { auditorId: 1, approver: APPROVER }, ADMIN),
  );
  await expectContractError("dropping the eligibility gate rejected (3612)", 3612, () =>
    setComplianceConfig(pClient, adminSigner, pToken, { policy: null, sacPassthrough: false }, ADMIN),
  );
  await step("set_permissioned_config (approver None)", () =>
    setPermissionedConfig(pClient, adminSigner, pToken, { auditorId: 0, approver: null }, ADMIN),
  );
  const pNoGate = await readPermissionedConfig(pClient, pToken);
  check("permissioned_config read back without an approver", pNoGate?.auditorId === 0 && pNoGate?.approver === null);
  const bSeq = await seqOf(B);
  await step("deposit with the gate disabled needs no approval", () => submitDeposit(pClient, bSigner, B, B, 1n));
  check("… and advances no credit sequence", (await seqOf(B)) === bSeq);
  await expectContractError("recover without a configured approver rejected (3613)", 3613, () =>
    recover(pClient, adminSigner, pToken, A, C, rw, rProof.proof, ADMIN),
  );
  const pCfgEvs = (await fetchEvents(pClient, { startLedger: pFromLedger })).events.filter(
    (e) => e.type === "permissioned_config_changed",
  );
  check(
    "permissioned_config_changed: Some(approver) from the constructor, omitted approver → null",
    pCfgEvs.length === 2 && pCfgEvs[0].approver === APPROVER && pCfgEvs[0].auditorId === 0 &&
      pCfgEvs[1].approver === null && pCfgEvs[1].auditorId === 0,
    JSON.stringify(pCfgEvs.map((e) => ({ auditorId: e.auditorId, approver: e.approver }))),
  );
} catch (e) {
  // A failed step already recorded its failure; the rest depends on it.
  // Anything else (witness build, prove, a sync or event read outside a step)
  // is a failure no check() has seen yet.
  if (!(e instanceof StepFailed)) {
    check("scenario ran to completion", false, e?.stack ?? String(e));
  }
} finally {
  for (const p of Object.values(provers)) await p.destroy();
}

console.log(`\nonchain-e2e: ${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
