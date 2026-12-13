/**
 * stellar-confidential-token-sdk — client SDK for confidential tokens on Stellar.
 *
 * Layers:
 *   - crypto/   Grumpkin + Poseidon2 + key/address derivation (parity-checked
 *               against the circuits)
 *   - witness/  per-circuit witness builders (register, withdraw, transfer,
 *               set_spender, spender_transfer, the compliance circuits
 *               clawback and recover, and the disclosure circuits)
 *   - proving/  UltraHonk proving via bb.js (keccak transcript)
 *   - chain/    RPC client, XDR payload envelopes, op submitters, event
 *               ingest, admin calls, the permissioned profile's approval gate
 *   - state/    balance reconstruction with local persistence; the
 *               spender-side wallet over on-chain delegation entries
 *   - disclosure/  off-chain selective disclosure (prove + verify)
 *   - auditor/  auditor-side event decryption, and the stateful auditor that
 *               keeps the openings a clawback or recovery proof needs
 *   - version   the version matrix (protocol release, toolchain, VK set)
 */

export * from "./crypto/index.js";
export * from "./witness/index.js";
export * from "./proving/index.js";
export * from "./chain/index.js";
export * from "./state/index.js";
export * from "./disclosure/index.js";
export * from "./auditor/index.js";
export * from "./version.js";
