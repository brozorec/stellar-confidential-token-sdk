/**
 * Version matrix (stellar-confidential
 * docs/sdk/requirements.md#non-functional-requirements): the values a bug
 * report needs to diagnose an interoperability mismatch. Each is a boundary
 * whose mismatch fails silently or as a bare on-chain rejection — a VK set
 * from another release, a toolchain that derives different keys, a different
 * domain-separator scheme.
 *
 * `test/artifacts.mjs` pins these against `circuits/manifest.json` and
 * `package.json`, so a re-vendor or a version bump cannot leave them stale;
 * `scripts/build-disclosure.mjs` rewrites the two disclosure VK hashes itself.
 */

import { addressToField } from "./crypto/address.js";
import { toHex32 } from "./crypto/field.js";

export const VERSIONS = {
  /** This package. */
  sdk: "0.4.0",
  /**
   * The protocol release (and its documentation set) the SDK implements.
   * `version` is the release the tag names. `v0.9.0-rc.1` is a release
   * candidate: the crate's Cargo version at that commit is still the previous
   * release's (0.8.0), so `tag` and `commit` identify the release, not a
   * crates.io version.
   */
  protocol: {
    crate: "stellar-confidential",
    version: "0.9.0-rc.1",
    repository: "https://github.com/OpenZeppelin/stellar-contracts",
    tag: "v0.9.0-rc.1",
    commit: "1f88887cacd8b4788226db406dbee32527293858",
    docs: "packages/confidential/docs",
  },
  /** Producing toolchain of the circuits and VKs, and the proving stack. */
  toolchain: {
    nargo: "1.0.0-beta.11",
    bb: "0.87.0",
    bbJs: "0.87.0",
    noirJs: "1.0.0-beta.11",
    onChainVerifier: "ultrahonk_soroban_verifier 0.1.0",
  },
  /**
   * sha256 of every verification key the SDK's proofs target, keyed by path
   * under `circuits/`. `vks/` are the on-chain VKs (non-ZK); `disclosure/` are
   * the pinned off-chain disclosure VKs (ZK).
   */
  verificationKeys: {
    "vks/register.vk.bin": "f994f89b761fac6905926971ab43a60928e39449dbabe934c32d3e13540c3f51",
    "vks/withdraw.vk.bin": "274445d04e829fcef7874a8bb9136a7dadc489715b48a66c446ab01693953b6d",
    "vks/transfer.vk.bin": "30c9c5bf3e1cd43883bdfacce7348607a9862205e603d1c0529b0c0ba708cfb3",
    "vks/set_spender.vk.bin": "5de9ed80ead04ec215fe64a9e57b91cbbb55738702a3ebfe51549c889ba85ccd",
    "vks/spender_transfer.vk.bin": "c979e925ba265e207dd0de919dc29577e270bf7f75340a487e0d1b6396394ddc",
    "vks/clawback.vk.bin": "1a97352f46c618e1e01545b593e878166b20cab0ad93bcba441d8e7beb6a01b0",
    "vks/recover.vk.bin": "c72fbe71ddef10000d2a456d86f02bf5e82147f833a644acd1fe15c27bd9719a",
    "disclosure/disclose_recipient.vk.json": "29de28233e88bf1a405a816580b58c052147447d8f4943288819bb7200d3d410",
    "disclosure/disclose_sender.vk.json": "388190c49d458af0c86f857e4d7390690f431c6ec28de262a82165c8e4e991b9",
  },
  /**
   * The sequential `1..17` assignment of docs/protocol/domain-separators.md,
   * not its alternate hashed scheme (`DOMAIN` in `crypto/constants.ts`).
   */
  domainSeparators: "sequential",
} as const;

export interface VersionMatrix {
  versions: typeof VERSIONS;
  /** The deployment the client talks to, when known. */
  deployment: { contract: string; addrF: string } | null;
}

/** The full matrix, including the deployment's `addr_f` when `token` is given. */
export function versionMatrix(token?: string): VersionMatrix {
  return {
    versions: VERSIONS,
    deployment: token ? { contract: token, addrF: toHex32(addressToField(token)) } : null,
  };
}
