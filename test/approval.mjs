// Offline test of the permissioned profile's approval gate
// (docs/compliance.md#approval-gate): the argument tuples the approver signs,
// the strict decode of an authorization entry, signing, and how
// ChainClient.invoke attaches a second party's authorization. No network: the
// RPC server is a stub. The on-chain e2e (onchain-e2e.mjs) is where the host
// judges that these entries are the ones `require_auth_for_args` asks for.
import {
  xdr,
  Account,
  Address,
  Keypair,
  Networks,
  SorobanDataBuilder,
  StrKey,
  TransactionBuilder,
  hash,
  nativeToScVal,
} from "@stellar/stellar-sdk";

import { deriveKeys } from "../src/crypto/keys.ts";
import { addressToField } from "../src/crypto/address.ts";
import { H, scalarMul } from "../src/crypto/grumpkin.ts";
import { randomScalar } from "../src/crypto/field.ts";
import { buildTransferWitness } from "../src/witness/transfer.ts";
import { buildSetSpenderWitness } from "../src/witness/set-spender.ts";
import { buildSpenderTransferWitness } from "../src/witness/spender-transfer.ts";
import { buildRecoverWitness } from "../src/witness/recover.ts";
import { auditRecovered, auditTransferRecipientChannel } from "../src/auditor/decrypt.ts";
import { ChainClient, MissingAuthorizationError, keypairSigner } from "../src/chain/client.ts";
import { submitDeposit } from "../src/chain/contract.ts";
import {
  ApprovalEntryError,
  ApprovalRefusedError,
  approvalSigner,
  buildApprovalEntry,
  depositApprovalArgs,
  describeApproval,
  presignedApproval,
  recoverApprovalArgs,
  signApprovalEntry,
  spenderTransferApprovalArgs,
  transferApprovalArgs,
} from "../src/chain/approval.ts";
import { transferPayloadVal } from "../src/chain/payload.ts";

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
const throwsA = async (cls, fn) => {
  try {
    await fn();
    return false;
  } catch (e) {
    return e instanceof cls ? e : false;
  }
};

const PASSPHRASE = Networks.TESTNET;
// A well-formed contract address: it goes into authorization entries.
const TOKEN = StrKey.encodeContract(Buffer.alloc(32, 7));
const addrF = addressToField(TOKEN);
const approver = Keypair.random();
const APPROVER = approver.publicKey();
const FROM = Keypair.random().publicKey();
const TO = Keypair.random().publicKey();
const SPENDER = Keypair.random().publicKey();

// Real payloads, from the witness builders.
const kSecret = randomScalar();
const kAud = scalarMul(kSecret, H);
const sender = deriveKeys(randomScalar(), addrF);
const recipient = deriveKeys(randomScalar(), addrF);
const tw = buildTransferWitness({
  keys: sender, v: 1000n, r: 0n, amount: 250n, pvkB: recipient.PVK, kAudR: kAud, kAudS: kAud,
});
const spenderKeys = deriveKeys(randomScalar(), addrF);
const sw = buildSetSpenderWitness({
  keys: sender, v: 1000n, r: 0n, amount: 300n, spender: SPENDER, yOp: spenderKeys.Y, kAudS: kAud,
});
const stw = buildSpenderTransferWitness({
  keys: spenderKeys,
  allowance: { dvk: sw.allowance.dvk, sigmaA: sw.allowance.sigmaA, v: sw.allowance.v },
  amount: 120n, pvkRecipient: recipient.PVK, kAudR: kAud, kAudS: kAud,
});
const rw = buildRecoverWitness({
  token: TOKEN, spendable: { v: 900n, r: 0n }, receiving: { v: 100n, r: 0n }, pvkB: recipient.PVK, kAudR: kAud,
});

const entryFor = (operation, args, overrides = {}) =>
  buildApprovalEntry({ approver: APPROVER, token: TOKEN, operation, args, ...overrides });

console.log("argument tuples (compliance/storage.rs::*_approval_args):");
{
  const kinds = (args) => args.map((a) => a.switch().name);
  const dep = depositApprovalArgs(FROM, TO, 5_000n, 7);
  check(
    "deposit: (from, to, amount: i128, sequence: u32)",
    JSON.stringify(kinds(dep)) === JSON.stringify(["scvAddress", "scvAddress", "scvI128", "scvU32"]) && dep[3].u32() === 7,
  );
  const tr = transferApprovalArgs(FROM, TO, tw.payload, 0);
  check(
    "confidential_transfer: (from, to, payload, sequence)",
    JSON.stringify(kinds(tr)) === JSON.stringify(["scvAddress", "scvAddress", "scvMap", "scvU32"]),
  );
  // The payload argument is the struct the contract decodes from `data`.
  check("… payload is the TransferPayload contracttype map", tr[2].toXDR().equals(transferPayloadVal(tw.payload).toXDR()));
  check(
    "… with 11 symbol keys, sorted",
    tr[2].map().length === 11 &&
      tr[2].map().every((e, i, all) => e.key().switch().name === "scvSymbol" && (i === 0 || all[i - 1].key().sym() < e.key().sym())),
  );
  const st = spenderTransferApprovalArgs(SPENDER, FROM, TO, stw.payload, 1);
  check(
    "confidential_transfer_from: (spender, from, to, payload, sequence)",
    JSON.stringify(kinds(st)) === JSON.stringify(["scvAddress", "scvAddress", "scvAddress", "scvMap", "scvU32"]) &&
      Address.fromScVal(st[0]).toString() === SPENDER && st[3].map().length === 11,
  );
  const rc = recoverApprovalArgs(FROM, TO, rw.payload, 2);
  check(
    "recover: (from, to, payload, sequence), payload of 6 fields",
    JSON.stringify(kinds(rc)) === JSON.stringify(["scvAddress", "scvAddress", "scvMap", "scvU32"]) && rc[2].map().length === 6,
  );
}

console.log("describeApproval:");
{
  const dep = describeApproval(entryFor("deposit", depositApprovalArgs(FROM, TO, 5_000n, 7)));
  check(
    "deposit round-trips",
    dep.operation === "deposit" && dep.approver === APPROVER && dep.token === TOKEN && dep.from === FROM &&
      dep.to === TO && dep.amount === 5_000n && dep.sequence === 7,
    JSON.stringify(dep, (_k, v) => (typeof v === "bigint" ? v.toString() : v)),
  );

  const tr = describeApproval(entryFor("confidential_transfer", transferApprovalArgs(FROM, TO, tw.payload, 3)));
  check(
    "confidential_transfer round-trips, payload fields intact",
    tr.operation === "confidential_transfer" && tr.from === FROM && tr.to === TO && tr.sequence === 3 &&
      tr.payload.cTransfer.equals(tw.payload.cTransfer) && tr.payload.vAudR === tw.payload.vAudR &&
      tr.payload.sigma === tw.payload.sigma,
  );
  // What the approver does with it: the amount, from the recipient-auditor
  // ciphertexts of the very payload it is asked to sign.
  check(
    "… the designated auditor key decrypts the amount from the described payload",
    auditTransferRecipientChannel(kSecret, tr.payload).amount === 250n,
  );

  const st = describeApproval(
    entryFor("confidential_transfer_from", spenderTransferApprovalArgs(SPENDER, FROM, TO, stw.payload, 4)),
  );
  check(
    "confidential_transfer_from round-trips, spender first",
    st.operation === "confidential_transfer_from" && st.spender === SPENDER && st.from === FROM && st.to === TO &&
      st.sequence === 4 && st.payload.sigmaANew === stw.payload.sigmaANew,
  );

  const rc = describeApproval(entryFor("recover", recoverApprovalArgs(FROM, TO, rw.payload, 5)));
  check(
    "recover round-trips; the moved total decrypts",
    rc.operation === "recover" && rc.from === FROM && rc.to === TO && rc.sequence === 5 &&
      auditRecovered(kSecret, rc.payload).amount === 1000n,
  );

  // Strictness: whatever is signed must be exactly what was described.
  const args = transferApprovalArgs(FROM, TO, tw.payload, 3);
  const withField = (name, val) =>
    xdr.ScVal.scvMap(
      [...args[2].map(), new xdr.ScMapEntry({ key: xdr.ScVal.scvSymbol(name), val })].sort((a, b) =>
        a.key().sym().toString() < b.key().sym().toString() ? -1 : 1,
      ),
    );
  const rejects = async (label, entry) =>
    check(`rejects ${label}`, !!(await throwsA(ApprovalEntryError, () => describeApproval(entry))));
  await rejects(
    "an extra payload field",
    entryFor("confidential_transfer", [args[0], args[1], withField("zzz_extra", xdr.ScVal.scvU32(1)), args[3]]),
  );
  await rejects(
    "a missing payload field",
    entryFor("confidential_transfer", [
      args[0],
      args[1],
      xdr.ScVal.scvMap(args[2].map().filter((e) => e.key().sym().toString() !== "sigma")),
      args[3],
    ]),
  );
  // The approver decrypts the amount with the auditor key before any proof
  // exists, so a payload point off the curve must not get that far.
  await rejects(
    "a payload whose R_e is not on the curve (invalid-curve probe of the auditor key)",
    entryFor("confidential_transfer", [
      args[0],
      args[1],
      xdr.ScVal.scvMap(
        args[2].map().map((e) =>
          e.key().sym().toString() === "r_e_point"
            ? new xdr.ScMapEntry({ key: e.key(), val: xdr.ScVal.scvBytes(Buffer.concat([Buffer.alloc(31), Buffer.from([5]), Buffer.alloc(31), Buffer.from([7])])) })
            : e,
        ),
      ),
      args[3],
    ]),
  );
  await rejects("a wrong arity", entryFor("confidential_transfer", args.slice(0, 3)));
  await rejects("an entry point the gate does not cover", entryFor("withdraw", args));
  await rejects("a transfer's arguments under `recover`", entryFor("recover", args));
  await rejects(
    "an amount that is not an i128",
    entryFor("deposit", [args[0], args[1], nativeToScVal(5n, { type: "u64" }), args[3]]),
  );
  await rejects(
    "a sequence that is not a u32",
    entryFor("deposit", [args[0], args[1], nativeToScVal(5n, { type: "i128" }), nativeToScVal(1n, { type: "u64" })]),
  );
  {
    const nested = entryFor("deposit", depositApprovalArgs(FROM, TO, 1n, 0));
    nested.rootInvocation().subInvocations([nested.rootInvocation()]);
    await rejects("an entry with a sub-invocation", nested);
  }
  await rejects(
    "source-account credentials",
    new xdr.SorobanAuthorizationEntry({
      credentials: xdr.SorobanCredentials.sorobanCredentialsSourceAccount(),
      rootInvocation: entryFor("deposit", depositApprovalArgs(FROM, TO, 1n, 0)).rootInvocation(),
    }),
  );
}

console.log("building and signing:");
const VALID_UNTIL = 123_456;
/** The payload the host verifies an address credential's signature over. */
const signedPayload = (entry) => {
  const c = entry.credentials().address();
  return hash(
    xdr.HashIdPreimage.envelopeTypeSorobanAuthorization(
      new xdr.HashIdPreimageSorobanAuthorization({
        networkId: hash(Buffer.from(PASSPHRASE)),
        nonce: c.nonce(),
        signatureExpirationLedger: c.signatureExpirationLedger(),
        invocation: entry.rootInvocation(),
      }),
    ).toXDR(),
  );
};
const signatureOf = (entry) => {
  const sig = entry.credentials().address().signature().vec()[0].map();
  const get = (name) => sig.find((e) => e.key().sym().toString() === name).val().bytes();
  return { publicKey: get("public_key"), signature: get("signature") };
};
{
  const unsigned = entryFor("deposit", depositApprovalArgs(FROM, TO, 5_000n, 7));
  const other = entryFor("deposit", depositApprovalArgs(FROM, TO, 5_000n, 7));
  check(
    "buildApprovalEntry: unsigned, addressed to the approver, for token.deposit",
    unsigned.credentials().address().signature().switch().name === "scvVoid" &&
      Address.fromScAddress(unsigned.credentials().address().address()).toString() === APPROVER &&
      unsigned.rootInvocation().function().contractFn().functionName().toString() === "deposit",
  );
  check(
    "… with a fresh nonce each time",
    unsigned.credentials().address().nonce().toString() !== other.credentials().address().nonce().toString(),
  );
  check(
    "… or the nonce the approver chose",
    entryFor("deposit", [], { nonce: -42n }).credentials().address().nonce().toString() === "-42",
  );

  const signed = await signApprovalEntry(unsigned, approver.secret(), VALID_UNTIL, PASSPHRASE);
  const { publicKey, signature } = signatureOf(signed);
  check("signApprovalEntry: sets the expiry ledger", signed.credentials().address().signatureExpirationLedger() === VALID_UNTIL);
  check("… signs as the approver's key", Buffer.from(approver.rawPublicKey()).equals(publicKey));
  check("… over (network, nonce, expiry, invocation)", approver.verify(signedPayload(signed), signature));
  check("… leaving the invocation untouched", signed.rootInvocation().toXDR().equals(unsigned.rootInvocation().toXDR()));
}

console.log("approvalSigner:");
{
  const entry = entryFor("confidential_transfer", transferApprovalArgs(FROM, TO, tw.payload, 3));
  const seen = [];
  const signer = approvalSigner({
    secret: approver.secret(),
    token: TOKEN,
    approve: (a) => {
      seen.push(a);
      return auditTransferRecipientChannel(kSecret, a.payload).amount <= 250n;
    },
  });
  check("address is the approver account", signer.address === APPROVER);
  const signed = await signer.authorize(entry, VALID_UNTIL, PASSPHRASE);
  check(
    "approves → a valid signature for the requested expiry",
    approver.verify(signedPayload(signed), signatureOf(signed).signature) &&
      signed.credentials().address().signatureExpirationLedger() === VALID_UNTIL,
  );
  check("the rule saw the decoded approval", seen.length === 1 && seen[0].operation === "confidential_transfer" && seen[0].to === TO);

  const strict = approvalSigner({ secret: approver.secret(), token: TOKEN, approve: () => false });
  const refused = await throwsA(ApprovalRefusedError, () => strict.authorize(entry, VALID_UNTIL, PASSPHRASE));
  check("declines → ApprovalRefusedError, naming the operation", refused && refused.approval.operation === "confidential_transfer");

  const otherToken = StrKey.encodeContract(Buffer.alloc(32, 8));
  const never = approvalSigner({
    secret: approver.secret(),
    token: TOKEN,
    approve: () => {
      throw new Error("must not be consulted");
    },
  });
  check(
    "an entry for another contract is refused before the rule runs",
    !!(await throwsA(ApprovalEntryError, () =>
      never.authorize(
        buildApprovalEntry({ approver: APPROVER, token: otherToken, operation: "deposit", args: depositApprovalArgs(FROM, TO, 1n, 0) }),
        VALID_UNTIL,
        PASSPHRASE,
      ),
    )),
  );
  check(
    "an entry addressed to another approver is refused",
    !!(await throwsA(ApprovalEntryError, () =>
      never.authorize(
        buildApprovalEntry({ approver: FROM, token: TOKEN, operation: "deposit", args: depositApprovalArgs(FROM, TO, 1n, 0) }),
        VALID_UNTIL,
        PASSPHRASE,
      ),
    )),
  );
  check(
    "a malformed entry is refused before the rule runs",
    !!(await throwsA(ApprovalEntryError, () => never.authorize(entryFor("withdraw", []), VALID_UNTIL, PASSPHRASE))),
  );
}

console.log("presignedApproval:");
{
  const args = depositApprovalArgs(FROM, TO, 5_000n, 7);
  const issued = await signApprovalEntry(entryFor("deposit", args), approver.secret(), VALID_UNTIL, PASSPHRASE);
  const signer = presignedApproval(issued);
  check("address read from the signed entry", signer.address === APPROVER);
  // Simulation records the same invocation under its own nonce.
  const recorded = entryFor("deposit", args);
  check("the same invocation → the issued entry, as signed", (await signer.authorize(recorded, 1, PASSPHRASE)) === issued);
  const moved = entryFor("deposit", depositApprovalArgs(FROM, TO, 5_000n, 8));
  const err = await throwsA(ApprovalEntryError, () => signer.authorize(moved, 1, PASSPHRASE));
  check("a credit sequence that moved on → ApprovalEntryError", err && /credit sequence/.test(err.message));
}

console.log("ChainClient.invoke with a second authorizer:");
{
  const source = Keypair.random();
  const SOURCE = source.publicKey();
  const args = depositApprovalArgs(SOURCE, TO, 5_000n, 0);
  const sourceEntry = new xdr.SorobanAuthorizationEntry({
    credentials: xdr.SorobanCredentials.sorobanCredentialsSourceAccount(),
    rootInvocation: entryFor("deposit", args.slice(0, 3)).rootInvocation(),
  });
  const LATEST = 1000;

  /** A stub RPC: `recorded` is what a recording-mode simulation returns as auth. */
  function stubClient(recorded) {
    const calls = { simulated: [], sent: [] };
    const client = new ChainClient({
      rpcUrl: "http://127.0.0.1:1",
      networkPassphrase: PASSPHRASE,
      contracts: { token: TOKEN, verifier: "", auditor: "" },
    });
    client.server = {
      getAccount: async (pk) => new Account(pk, "41"),
      simulateTransaction: async (tx) => {
        calls.simulated.push(tx);
        const attached = tx.operations[0].auth ?? [];
        return {
          _parsed: true,
          id: "1",
          latestLedger: LATEST,
          events: [],
          transactionData: new SorobanDataBuilder(),
          minResourceFee: "100",
          // Recording mode reports the entries; enforcing mode echoes none.
          result: { auth: attached.length ? [] : recorded, retval: xdr.ScVal.scvVoid() },
        };
      },
      sendTransaction: async (tx) => {
        calls.sent.push(tx);
        return { status: "PENDING", hash: "abc" };
      },
      getTransaction: async () => ({ status: "SUCCESS", returnValue: xdr.ScVal.scvVoid() }),
    };
    return { client, calls };
  }
  const signer = keypairSigner(source.secret(), PASSPHRASE);

  {
    const { client, calls } = stubClient([sourceEntry, entryFor("deposit", args)]);
    const err = await throwsA(MissingAuthorizationError, () => submitDeposit(client, signer, SOURCE, TO, 5_000n));
    check("no signer for the approver → MissingAuthorizationError", err && err.address === APPROVER && err.method === "deposit");
    check("… and nothing is submitted", calls.sent.length === 0 && calls.simulated.length === 1);
  }
  {
    const { client, calls } = stubClient([sourceEntry, entryFor("deposit", args)]);
    const res = await submitDeposit(client, signer, SOURCE, TO, 5_000n, {
      auth: [approvalSigner({ secret: approver.secret(), token: TOKEN, approve: (a) => a.amount === 5_000n })],
      authValidLedgers: 25,
    });
    check("with the approver's signer → submitted", res.status === "SUCCESS" && calls.sent.length === 1);
    check("… simulated twice: recording, then enforcing with the entries attached", calls.simulated.length === 2);
    const first = calls.simulated[0];
    const second = calls.simulated[1];
    check("… the second simulation is the same transaction (sequence unchanged)", second.sequence === first.sequence && first.sequence === "42");
    const sentAuth = calls.sent[0].operations[0].auth;
    check(
      "… the sent transaction carries both entries, in the recorded order",
      sentAuth.length === 2 && sentAuth[0].credentials().switch().name === "sorobanCredentialsSourceAccount",
    );
    const approval = sentAuth[1];
    check(
      "… the approver's entry signed, valid for the requested ledgers past the simulation",
      approver.verify(signedPayload(approval), signatureOf(approval).signature) &&
        approval.credentials().address().signatureExpirationLedger() === LATEST + 25,
    );
    check("… and the envelope signed by the source", calls.sent[0].signatures.length === 1);
    const sent = TransactionBuilder.fromXDR(calls.sent[0].toXDR(), PASSPHRASE);
    check("… round-trips through XDR with its auth", sent.operations[0].auth.length === 2);
  }
  {
    // A slow approver: ten minutes pass while it decides. The transaction's
    // 180 s window must start after it signs, not at the first build.
    const { client, calls } = stubClient([sourceEntry, entryFor("deposit", args)]);
    const realNow = Date.now;
    let signedAt = 0;
    try {
      await submitDeposit(client, signer, SOURCE, TO, 5_000n, {
        auth: [approvalSigner({
          secret: approver.secret(), token: TOKEN,
          approve: () => {
            const later = realNow() + 600_000;
            Date.now = () => later;
            signedAt = Math.floor(later / 1000);
            return true;
          },
        })],
      });
    } finally {
      Date.now = realNow;
    }
    const built = Number(calls.simulated[0].timeBounds.maxTime);
    const sent = Number(calls.sent[0].timeBounds.maxTime);
    check(
      "a slow approver: the window restarts once it has signed",
      built < signedAt && sent === signedAt + 180,
      `built ${built}, sent ${sent}, signed at ${signedAt}`,
    );
  }
  {
    const { client, calls } = stubClient([sourceEntry, entryFor("deposit", args)]);
    const err = await throwsA(ApprovalRefusedError, () =>
      submitDeposit(client, signer, SOURCE, TO, 5_000n, {
        auth: [approvalSigner({ secret: approver.secret(), token: TOKEN, approve: () => false })],
      }),
    );
    check("a refusal propagates and nothing is submitted", !!err && calls.sent.length === 0);
  }
  {
    // No approver configured: only the source authorizes, one simulation.
    const { client, calls } = stubClient([sourceEntry]);
    const res = await submitDeposit(client, signer, SOURCE, TO, 5_000n);
    check("source-only auth → a single simulation, as before", res.status === "SUCCESS" && calls.simulated.length === 1);
    check("… with the recorded entry assembled into the transaction", calls.sent[0].operations[0].auth.length === 1);
  }
}

console.log(`\napproval: ${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
