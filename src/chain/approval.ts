/**
 * The approval gate of the permissioned profile
 * (docs/compliance.md#approval-gate).
 *
 * A permissioned deployment may name an approver (`PermissionedConfig.
 * approver`). `deposit`, `confidential_transfer`, `confidential_transfer_from`
 * and `recover` then call `approver.require_auth_for_args(args)` inside the
 * token's own invocation, on top of the operation's own authorizer and proof.
 * The host binds that authorization to the network, the token contract and the
 * entry point; `args` bind the rest:
 *
 *   deposit                     (from, to, amount, sequence)
 *   confidential_transfer       (from, to, payload, sequence)
 *   confidential_transfer_from  (spender, from, to, payload, sequence)
 *   recover                     (from, to, payload, sequence)
 *
 * `payload` is the operation's decoded payload struct and `sequence` is
 * `credit_sequence(to)`, which every operation that carries it advances. So an
 * approval covers one statement, and of two credits approved against the same
 * sequence only the first settles. The tuples are a wire contract with the
 * approver (`compliance/storage.rs::*_approval_args`).
 *
 * Two sides use this module:
 *
 *   - The submitter passes an {@link AuthSigner} for the approver in
 *     `InvokeOptions.auth`. `ChainClient.invoke` hands it the authorization
 *     entry simulation recorded and attaches what it returns. That signer is
 *     {@link approvalSigner} when the approver key is local, a call to the
 *     approver's service otherwise, or {@link presignedApproval} for an entry
 *     obtained beforehand.
 *   - The approver reads the entry it is asked to sign with
 *     {@link describeApproval}, decides, and signs it; or builds the entry
 *     itself from the operation's public data ({@link buildApprovalEntry}).
 *     The amount of a transfer is in its recipient-auditor ciphertexts, which
 *     the approver decrypts with the designated auditor key (`auditor/`).
 *     That happens before any proof exists, on a payload the requester chose:
 *     it must come through {@link describeApproval} (or have its points
 *     decoded by `pointFromBytes`), which rejects a point off the curve
 *     before the auditor key is multiplied by it.
 *
 * The approver must not be a party to the operation it approves
 * (`ApproverIsParty`, 3611), and its key belongs in separate custody from the
 * auditor key and the admin roles.
 */

import { xdr, Address, Keypair, authorizeEntry, nativeToScVal, scValToNative } from "@stellar/stellar-sdk";

import type { TransferWitness } from "../witness/transfer.js";
import type { SpenderTransferWitness } from "../witness/spender-transfer.js";
import type { RecoverWitness } from "../witness/recover.js";
import type { AuthSigner } from "./client.js";
import { dataMap } from "./events.js";
import { recoverPayloadVal, spenderTransferPayloadVal, transferPayloadVal } from "./payload.js";

const addr = (a: string): xdr.ScVal => new Address(a).toScVal();
const u32 = (n: number): xdr.ScVal => xdr.ScVal.scvU32(n);

/** The token entry points that require the approver's authorization. */
export type ApprovedOperation = "deposit" | "confidential_transfer" | "confidential_transfer_from" | "recover";

// ----- the argument tuples -------------------------------------------------

/** `deposit` approval arguments: `(from, to, amount, sequence)`. */
export function depositApprovalArgs(from: string, to: string, amount: bigint, sequence: number): xdr.ScVal[] {
  return [addr(from), addr(to), nativeToScVal(amount, { type: "i128" }), u32(sequence)];
}

/** `confidential_transfer` approval arguments: `(from, to, payload, sequence)`. */
export function transferApprovalArgs(
  from: string,
  to: string,
  payload: TransferWitness["payload"],
  sequence: number,
): xdr.ScVal[] {
  return [addr(from), addr(to), transferPayloadVal(payload), u32(sequence)];
}

/** `confidential_transfer_from` approval arguments: `(spender, from, to, payload, sequence)`. */
export function spenderTransferApprovalArgs(
  spender: string,
  from: string,
  to: string,
  payload: SpenderTransferWitness["payload"],
  sequence: number,
): xdr.ScVal[] {
  return [addr(spender), addr(from), addr(to), spenderTransferPayloadVal(payload), u32(sequence)];
}

/** `recover` approval arguments: `(from, to, payload, sequence)`. */
export function recoverApprovalArgs(
  from: string,
  to: string,
  payload: RecoverWitness["payload"],
  sequence: number,
): xdr.ScVal[] {
  return [addr(from), addr(to), recoverPayloadVal(payload), u32(sequence)];
}

// ----- reading an entry ----------------------------------------------------

/** What an approval authorizes, decoded from its authorization entry. */
export type Approval = {
  /** The address asked to authorize. */
  approver: string;
  /** The contract the authorization is valid for. */
  token: string;
  /** `credit_sequence(to)` the approval is bound to. */
  sequence: number;
  from: string;
  to: string;
} & (
  | { operation: "deposit"; amount: bigint }
  | { operation: "confidential_transfer"; payload: TransferWitness["payload"] }
  | { operation: "confidential_transfer_from"; spender: string; payload: SpenderTransferWitness["payload"] }
  | { operation: "recover"; payload: RecoverWitness["payload"] }
);

/** The entry is not an approval this module knows how to read. */
export class ApprovalEntryError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ApprovalEntryError";
  }
}

/** The approver declined: thrown by {@link approvalSigner}, before anything is signed. */
export class ApprovalRefusedError extends Error {
  constructor(readonly approval: Approval) {
    super(`the approver refused ${approval.operation} ${approval.from} → ${approval.to}`);
    this.name = "ApprovalRefusedError";
  }
}

const eqXdr = (a: xdr.ScVal, b: xdr.ScVal): boolean => a.toXDR().equals(b.toXDR());

/**
 * Decode the approval an authorization entry asks for. Strict: the entry must
 * carry address credentials, authorize a single contract call with no
 * sub-invocation, name one of the four gated entry points, and re-encode to
 * exactly the arguments it carries. So what is returned is the whole of what a
 * signature over the entry authorizes, and an unexpected or malformed entry
 * throws instead of being described loosely.
 *
 * @throws {ApprovalEntryError}
 */
export function describeApproval(entry: xdr.SorobanAuthorizationEntry): Approval {
  const creds = entry.credentials();
  if (creds.switch() !== xdr.SorobanCredentialsType.sorobanCredentialsAddress()) {
    throw new ApprovalEntryError("not an address-credential authorization entry");
  }
  const root = entry.rootInvocation();
  if (root.subInvocations().length !== 0) {
    throw new ApprovalEntryError("an approval authorizes one call and no sub-invocation");
  }
  const fn = root.function();
  if (fn.switch() !== xdr.SorobanAuthorizedFunctionType.sorobanAuthorizedFunctionTypeContractFn()) {
    throw new ApprovalEntryError("an approval authorizes a contract call");
  }
  const call = fn.contractFn();
  const base = {
    approver: Address.fromScAddress(creds.address().address()).toString(),
    token: Address.fromScAddress(call.contractAddress()).toString(),
  };
  const operation = call.functionName().toString();
  const args = call.args();
  const arity = operation === "confidential_transfer_from" ? 5 : 4;
  const bad = (why: string) => new ApprovalEntryError(`${operation} approval: ${why}`);

  let approval: Approval;
  let expected: xdr.ScVal[];
  try {
    if (args.length !== arity) throw bad(`${args.length} arguments, expected ${arity}`);
    const party = (i: number): string => Address.fromScVal(args[i]!).toString();
    const sequence = args[arity - 1]!.u32();
    switch (operation) {
      case "deposit": {
        const amount = scValToNative(args[2]!) as bigint;
        approval = { ...base, operation, from: party(0), to: party(1), amount, sequence };
        expected = depositApprovalArgs(approval.from, approval.to, amount, sequence);
        break;
      }
      case "confidential_transfer": {
        const d = dataMap(args[2]!);
        const payload: TransferWitness["payload"] = {
          cSpendNew: d.point("c_spend_new"),
          cTransfer: d.point("c_transfer"),
          rE: d.point("r_e_point"),
          vTilde: d.field("v_tilde"),
          bTilde: d.field("b_tilde"),
          sigma: d.field("sigma"),
          vAudR: d.field("v_tilde_aud_r"),
          rAudR: d.field("r_tilde_aud_r"),
          vAudS: d.field("v_tilde_aud_s"),
          bAudS: d.field("b_tilde_aud_s"),
          rAudS: d.field("r_tilde_aud_s"),
        };
        approval = { ...base, operation, from: party(0), to: party(1), payload, sequence };
        expected = transferApprovalArgs(approval.from, approval.to, payload, sequence);
        break;
      }
      case "confidential_transfer_from": {
        const d = dataMap(args[3]!);
        const payload: SpenderTransferWitness["payload"] = {
          cANew: d.point("c_a_new"),
          cTransfer: d.point("c_transfer"),
          rE: d.point("r_e_point"),
          vTilde: d.field("v_tilde"),
          aTildeNew: d.field("a_tilde_new"),
          sigmaANew: d.field("sigma_a_new"),
          vAudR: d.field("v_tilde_aud_r"),
          rAudR: d.field("r_tilde_aud_r"),
          vAudS: d.field("v_tilde_aud_s"),
          aAudS: d.field("a_tilde_aud_s"),
          rAudS: d.field("r_tilde_aud_s"),
        };
        approval = { ...base, operation, spender: party(0), from: party(1), to: party(2), payload, sequence };
        expected = spenderTransferApprovalArgs(approval.spender, approval.from, approval.to, payload, sequence);
        break;
      }
      case "recover": {
        const d = dataMap(args[2]!);
        const payload: RecoverWitness["payload"] = {
          cTransfer: d.point("c_transfer"),
          rE: d.point("r_e_point"),
          vTilde: d.field("v_tilde"),
          sigma: d.field("sigma"),
          vAudR: d.field("v_tilde_aud_r"),
          rAudR: d.field("r_tilde_aud_r"),
        };
        approval = { ...base, operation, from: party(0), to: party(1), payload, sequence };
        expected = recoverApprovalArgs(approval.from, approval.to, payload, sequence);
        break;
      }
      default:
        throw new ApprovalEntryError(`"${operation}" is not an entry point the approval gate covers`);
    }
  } catch (e) {
    if (e instanceof ApprovalEntryError) throw e;
    throw bad(`malformed arguments (${e instanceof Error ? e.message : String(e)})`);
  }
  // Nothing beyond what was decoded: an extra payload field, a non-canonical
  // encoding or a wrongly typed argument would otherwise be signed unseen.
  if (!expected.every((v, i) => eqXdr(v, args[i]!))) {
    throw bad("arguments do not re-encode to themselves");
  }
  return approval;
}

// ----- building and signing ------------------------------------------------

/** A uniformly random signed 64-bit nonce. */
function randomNonce(): bigint {
  const b = new BigUint64Array(1);
  crypto.getRandomValues(b);
  return BigInt.asIntN(64, b[0]!);
}

/**
 * The unsigned authorization entry for one approval, built from the
 * operation's public data alone: `args` is one of the `*ApprovalArgs` tuples.
 * An approver service that builds the entry itself, instead of signing one a
 * requester sent, chooses the nonce and signs only arguments it computed.
 */
export function buildApprovalEntry(p: {
  approver: string;
  token: string;
  operation: ApprovedOperation;
  args: xdr.ScVal[];
  /** Defaults to a random 64-bit nonce. */
  nonce?: bigint;
}): xdr.SorobanAuthorizationEntry {
  return new xdr.SorobanAuthorizationEntry({
    credentials: xdr.SorobanCredentials.sorobanCredentialsAddress(
      new xdr.SorobanAddressCredentials({
        address: new Address(p.approver).toScAddress(),
        nonce: xdr.Int64.fromString((p.nonce ?? randomNonce()).toString()),
        signatureExpirationLedger: 0,
        signature: xdr.ScVal.scvVoid(),
      }),
    ),
    rootInvocation: new xdr.SorobanAuthorizedInvocation({
      function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
        new xdr.InvokeContractArgs({
          contractAddress: new Address(p.token).toScAddress(),
          functionName: p.operation,
          args: p.args,
        }),
      ),
      subInvocations: [],
    }),
  });
}

/**
 * Sign an approval entry with the approver's account key, valid while
 * `ledger < validUntilLedger`. For an approver that is a classic account; a
 * contract approver signs in whatever form its `__check_auth` expects.
 */
export function signApprovalEntry(
  entry: xdr.SorobanAuthorizationEntry,
  secret: string,
  validUntilLedger: number,
  networkPassphrase: string,
): Promise<xdr.SorobanAuthorizationEntry> {
  return authorizeEntry(entry, Keypair.fromSecret(secret), validUntilLedger, networkPassphrase);
}

/**
 * An {@link AuthSigner} holding the approver's account key. Each entry is
 * decoded with {@link describeApproval} and signed only if it is for `token`
 * and `approve` returns `true`; `approve` is where the deployment's rules run
 * (limits, lockups, a look at the decrypted amount). It signs for the expiry
 * the submitter asked for: an approver that sets its own uses
 * {@link signApprovalEntry}.
 *
 * @throws {ApprovalEntryError} from `authorize`, for an entry that is not an
 *   approval for `token`.
 * @throws {ApprovalRefusedError} from `authorize`, when `approve` declines.
 */
export function approvalSigner(p: {
  /** The approver's account secret (`S…`). */
  secret: string;
  /** The only token this approver signs for. */
  token: string;
  approve: (approval: Approval) => boolean | Promise<boolean>;
}): AuthSigner {
  const kp = Keypair.fromSecret(p.secret);
  return {
    address: kp.publicKey(),
    async authorize(entry, validUntilLedger, networkPassphrase) {
      const approval = describeApproval(entry);
      if (approval.token !== p.token) {
        throw new ApprovalEntryError(`approval is for contract ${approval.token}, not ${p.token}`);
      }
      if (approval.approver !== kp.publicKey()) {
        throw new ApprovalEntryError(`approval is addressed to ${approval.approver}, not this key`);
      }
      if (!(await p.approve(approval))) throw new ApprovalRefusedError(approval);
      return authorizeEntry(entry, kp, validUntilLedger, networkPassphrase);
    },
  };
}

/**
 * An {@link AuthSigner} that attaches an approval signed beforehand (issued by
 * the approver's service as a detached credential). It must authorize exactly
 * the invocation being submitted: a changed payload, or a recipient whose
 * credit sequence has advanced since the approval was issued, needs a fresh
 * one.
 *
 * @throws {ApprovalEntryError} from `authorize`, when the signed entry does
 *   not match the invocation.
 */
export function presignedApproval(signed: xdr.SorobanAuthorizationEntry): AuthSigner {
  const address = Address.fromScAddress(signed.credentials().address().address()).toString();
  return {
    address,
    async authorize(entry) {
      if (!signed.rootInvocation().toXDR().equals(entry.rootInvocation().toXDR())) {
        throw new ApprovalEntryError(
          "the signed approval does not match this invocation: the payload differs, " +
            "or the recipient's credit sequence has advanced since it was issued",
        );
      }
      return signed;
    },
  };
}
