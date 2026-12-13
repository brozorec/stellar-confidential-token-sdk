/**
 * Token-admin operations (admin persona), for the upstream
 * `examples/confidential/compliant-token`, `permissioned-token` and
 * `allowlist-policy` (stellar-contracts v0.9.0-rc.1).
 *
 * All three use `stellar_access::access_control` roles, not Ownable:
 *
 *   compliant token   freezer         freeze, unfreeze
 *                     config_manager  set_compliance_config
 *                     clawback        clawback, force_revoke_spender
 *   permissioned      the same three roles, where `config_manager` also gates
 *   token             set_permissioned_config and `clawback` also gates
 *                     recover
 *   allowlist policy  manager         allow, disallow
 *
 * A token's constructor grants NONE of its roles: the admin must
 * {@link grantRole} each before the matching call can succeed (until then
 * every one fails with AccessControlError::Unauthorized, 2000). The allowlist
 * constructor grants `manager` to its `manager` argument. Every role-gated
 * entry point takes the authorizing role holder as its trailing `operator`
 * argument, and the signer must be that account.
 *
 * Membership lists (frozen accounts, allowed users) are reconstructed from the
 * contract's events by the dashboard — these helpers cover the point reads
 * and the mutations.
 */

import { xdr, Address, nativeToScVal, scValToNative } from "@stellar/stellar-sdk";

import type { ChainClient, Signer, InvokeOptions, InvokeResult } from "./client.js";
import { decodeComplianceConfig, decodePermissionedConfig } from "./events.js";
import {
  complianceConfigVal,
  optionAddr,
  type ComplianceConfig,
  type PermissionedConfig,
} from "./factory.js";
import { encodeClawbackData, encodeRecoverData } from "./payload.js";
import type { RecoverWitness } from "../witness/recover.js";

const addr = (a: string): xdr.ScVal => new Address(a).toScVal();
const sym = (s: string): xdr.ScVal => xdr.ScVal.scvSymbol(s);
const isVoid = (v: xdr.ScVal): boolean => v.switch().name === "scvVoid";

/** Role symbols of the compliant-token and permissioned-token examples. */
export const TOKEN_ROLES = {
  freezer: "freezer",
  configManager: "config_manager",
  clawback: "clawback",
} as const;

/** Role symbol of the allowlist-policy example (and the verifier/auditor registries). */
export const MANAGER_ROLE = "manager";

// ----- reads ---------------------------------------------------------------

/**
 * `get_admin() -> Option<Address>`: the access-control admin, or `null` when
 * none is set (renounced). Call failures propagate — a contract without
 * AccessControl is an error, not "no admin".
 */
export async function readAdmin(client: ChainClient, contractId: string): Promise<string | null> {
  const rv = await client.simulate(contractId, "get_admin", []);
  return isVoid(rv) ? null : Address.fromScVal(rv).toString();
}

/** `has_role(account, role) -> Option<u32>` (the member index when held). */
export async function hasRole(
  client: ChainClient,
  contractId: string,
  account: string,
  role: string,
): Promise<boolean> {
  return !isVoid(await client.simulate(contractId, "has_role", [addr(account), sym(role)]));
}

/** `is_frozen(account)` on a compliant token (`false` when compliance is unset). */
export async function isFrozen(client: ChainClient, tokenId: string, account: string): Promise<boolean> {
  return scValToNative(await client.simulate(tokenId, "is_frozen", [addr(account)])) === true;
}

/** `compliance_config() -> Option<ComplianceConfig>`, or `null` when unset. */
export async function readComplianceConfig(
  client: ChainClient,
  tokenId: string,
): Promise<ComplianceConfig | null> {
  const rv = await client.simulate(tokenId, "compliance_config", []);
  return isVoid(rv) ? null : decodeComplianceConfig(rv);
}

/**
 * `clawback_nonce(account) -> u32`: seizures and recoveries executed against
 * `account` so far — the value the auditor binds into the next clawback
 * proof.
 */
export async function clawbackNonce(client: ChainClient, tokenId: string, account: string): Promise<number> {
  return (await client.simulate(tokenId, "clawback_nonce", [addr(account)])).u32();
}

/**
 * `permissioned_config() -> Option<PermissionedConfig>` on a permissioned
 * token, or `null` when the profile is not configured (every operation of such
 * a token then fails with 3607). A token without the permissioned profile has
 * no such entry point, and the call fails.
 */
export async function readPermissionedConfig(
  client: ChainClient,
  tokenId: string,
): Promise<PermissionedConfig | null> {
  const rv = await client.simulate(tokenId, "permissioned_config", []);
  return isVoid(rv) ? null : decodePermissionedConfig(rv);
}

/**
 * `credit_sequence(account) -> u32`: credits settled into `account` while an
 * approver was set. The approval of the next deposit, transfer or recovery
 * into `account` carries this value, and that operation advances it
 * (`approval.ts`).
 */
export async function creditSequence(client: ChainClient, tokenId: string, account: string): Promise<number> {
  return (await client.simulate(tokenId, "credit_sequence", [addr(account)])).u32();
}

/** `allowed(account)` on an allowlist policy. */
export async function isAllowed(client: ChainClient, policyId: string, account: string): Promise<boolean> {
  return scValToNative(await client.simulate(policyId, "allowed", [addr(account)])) === true;
}

// ----- writes: roles (admin) -----------------------------------------------

/** `grant_role(account, role, caller)` — `caller` is the admin (or the role's admin). */
export function grantRole(
  client: ChainClient,
  signer: Signer,
  contractId: string,
  account: string,
  role: string,
  caller: string,
): Promise<InvokeResult> {
  return client.invoke(contractId, "grant_role", [addr(account), sym(role), addr(caller)], signer);
}

/** `revoke_role(account, role, caller)`. */
export function revokeRole(
  client: ChainClient,
  signer: Signer,
  contractId: string,
  account: string,
  role: string,
  caller: string,
): Promise<InvokeResult> {
  return client.invoke(contractId, "revoke_role", [addr(account), sym(role), addr(caller)], signer);
}

// ----- writes: compliance (role-gated) -------------------------------------

/** `freeze(account, operator)` — `operator` holds `freezer`. */
export function freezeAccount(
  client: ChainClient,
  signer: Signer,
  tokenId: string,
  account: string,
  operator: string,
): Promise<InvokeResult> {
  return client.invoke(tokenId, "freeze", [addr(account), addr(operator)], signer);
}

/** `unfreeze(account, operator)` — `operator` holds `freezer`. */
export function unfreezeAccount(
  client: ChainClient,
  signer: Signer,
  tokenId: string,
  account: string,
  operator: string,
): Promise<InvokeResult> {
  return client.invoke(tokenId, "unfreeze", [addr(account), addr(operator)], signer);
}

/** `set_compliance_config(config, operator)` — `operator` holds `config_manager`. */
export function setComplianceConfig(
  client: ChainClient,
  signer: Signer,
  tokenId: string,
  config: ComplianceConfig,
  operator: string,
): Promise<InvokeResult> {
  return client.invoke(
    tokenId,
    "set_compliance_config",
    [complianceConfigVal(config), addr(operator)],
    signer,
  );
}

/**
 * `set_permissioned_config(auditor_id, approver, operator)` — `operator` holds
 * `config_manager`. The first call fixes the designated auditor; a later call
 * with another id fails with `AuditorAlreadySet` (3609), so only the approver
 * changes afterwards. `approver: null` disables the approval gate and, with
 * it, recovery. Replacing the approver voids the authorizations the previous
 * one issued. Fails with `EligibilityRequired` (3612) while the compliance
 * configuration has neither a policy nor SAC passthrough.
 */
export function setPermissionedConfig(
  client: ChainClient,
  signer: Signer,
  tokenId: string,
  config: PermissionedConfig,
  operator: string,
): Promise<InvokeResult> {
  return client.invoke(
    tokenId,
    "set_permissioned_config",
    [xdr.ScVal.scvU32(config.auditorId), optionAddr(config.approver), addr(operator)],
    signer,
  );
}

/**
 * `force_revoke_spender(account, spender, operator)` — `operator` holds
 * `clawback`; `account` must be frozen (3604 otherwise). Folds the delegation's
 * escrowed allowance back into `C_spend`, where {@link clawback} can reach it.
 */
export function forceRevokeSpender(
  client: ChainClient,
  signer: Signer,
  tokenId: string,
  account: string,
  spender: string,
  operator: string,
): Promise<InvokeResult> {
  return client.invoke(
    tokenId,
    "force_revoke_spender",
    [addr(account), addr(spender), addr(operator)],
    signer,
  );
}

/**
 * `clawback(account, amount, destination, data, operator)` — `operator` holds
 * `clawback`; `account` must be frozen and `amount > 0`. `proof` is a clawback
 * circuit proof from the account's AUDITOR (`buildClawbackWitness`, from the
 * openings `AuditorEngine` maintains). It binds `account`, `amount`,
 * `destination` and the account's {@link clawbackNonce}, so each must be passed
 * here exactly as it was proven, and a proof executes at most once.
 * `destination` undefined leaves the seized underlying in the pool, for the
 * issuer to extract afterwards.
 *
 * ⚠️ The witness of this proof includes the auditor's secret key, and the
 * on-chain verifier accepts only non-zero-knowledge proofs. The upstream
 * permissioned-token example says not to use `clawback` on a public network
 * before the verifier accepts zero-knowledge proofs (its module docs;
 * `packages/confidential/README.md`, "Zero-knowledge setting").
 */
export function clawback(
  client: ChainClient,
  signer: Signer,
  tokenId: string,
  account: string,
  amount: bigint,
  destination: string | undefined,
  proof: Uint8Array,
  operator: string,
): Promise<InvokeResult> {
  return client.invoke(
    tokenId,
    "clawback",
    [
      addr(account),
      nativeToScVal(amount, { type: "i128" }),
      optionAddr(destination),
      encodeClawbackData(proof),
      addr(operator),
    ],
    signer,
  );
}

/**
 * `recover(from, to, data, operator)` on a permissioned token — `operator`
 * holds `clawback`. Moves the whole committed balance of the frozen `from`
 * into the registered, unfrozen `to` without revealing it; `to` is credited as
 * by an incoming transfer and `from` restarts at zero.
 *
 * `witness` and `proof` come from the designated auditor
 * (`buildRecoverWitness`, from the openings `AuditorEngine` maintains). The
 * proof authorizes nothing by itself: the call needs BOTH the operator and the
 * deployment's approver, who signs `(from, to, payload, credit_sequence(to))`
 * and must be neither party nor the operator (3611). Pass the approver's
 * signer in `opts.auth` (`approval.ts`). Without a configured approver the
 * call fails with `RecoveryRequiresApprover` (3613).
 *
 * Before recovering, `force_revoke_spender` each of `from`'s delegations,
 * expired ones included: an allowance left in escrow stays with `from`.
 */
export function recover(
  client: ChainClient,
  signer: Signer,
  tokenId: string,
  from: string,
  to: string,
  witness: RecoverWitness,
  proof: Uint8Array,
  operator: string,
  opts?: InvokeOptions,
): Promise<InvokeResult> {
  return client.invoke(
    tokenId,
    "recover",
    [addr(from), addr(to), encodeRecoverData(witness, proof), addr(operator)],
    signer,
    opts,
  );
}

// ----- writes: allowlist policy (manager) ----------------------------------

/** `allow(account, operator)` on an allowlist policy — `operator` holds `manager`. */
export function allowUser(
  client: ChainClient,
  signer: Signer,
  policyId: string,
  account: string,
  operator: string,
): Promise<InvokeResult> {
  return client.invoke(policyId, "allow", [addr(account), addr(operator)], signer);
}

/** `disallow(account, operator)` on an allowlist policy — `operator` holds `manager`. */
export function disallowUser(
  client: ChainClient,
  signer: Signer,
  policyId: string,
  account: string,
  operator: string,
): Promise<InvokeResult> {
  return client.invoke(policyId, "disallow", [addr(account), addr(operator)], signer);
}
