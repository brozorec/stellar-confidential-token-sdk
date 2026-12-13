# Stellar Confidential Token SDK

TypeScript SDK for confidential tokens on Stellar. It builds circuit
witnesses, generates and verifies UltraHonk zero-knowledge proofs in the
client, submits operations to the Soroban contracts, reconstructs
confidential balances from chain events, and implements the compliance side:
auditor decryption, clawback and recovery proofs, the permissioned profile's
approval gate, and off-chain selective disclosure.

The SDK's cryptography is the off-chain mirror of the on-chain Noir circuits —
every generator, domain tag, and derivation matches the circuit library
exactly, validated by executing the real circuits in the test suite.

## Modules (`src/`)

- **crypto** — Grumpkin (`@noble/curves`) and Poseidon2
  (`@zkpassport/poseidon2` raw permutation), with generators, domain tags, and
  derivations matching the Noir circuit library exactly.
- **witness** — per-circuit input builders (register / withdraw / transfer /
  set_spender / spender_transfer, the compliance circuits clawback / recover,
  plus the two disclosure circuits), mirroring each circuit's public-input
  order.
- **proving** — UltraHonk via `bb.js` with a **keccak transcript** (required:
  the on-chain verifier uses keccak256 Fiat–Shamir); non-ZK for the on-chain
  circuits, ZK for the off-chain disclosure circuits.
- **chain** — RPC client, `{payload, proof}` XDR envelopes, operation
  submitters, admin calls, the permissioned profile's approval gate, and event
  ingestion, with an optional indexer as a second event source.
- **state** — balance reconstruction from chain events with local persistence
  and an on-chain consistency check; the spender-side wallet, which reads a
  delegation's allowance from its on-chain entry.
- **auditor** — decrypts the auditor ciphertexts emitted by withdrawals,
  transfers, `set_spender`, spender transfers and recoveries, and keeps each
  account's standing openings across events (`AuditorEngine`), which is what a
  clawback or recovery proof is built from.
- **disclosure** — the off-chain selective-disclosure protocol: witness
  building and proving on the holder side; the full receiver protocol (event
  resolution via RPC, on-chain key lookup, VK pinning, decryption) on the
  receiver side.

## Coverage

Declared per `stellar-confidential`
[docs/sdk/requirements.md#conformance-and-versioning](https://github.com/OpenZeppelin/stellar-contracts/blob/v0.9.0-rc.1/packages/confidential/docs/sdk/requirements.md#conformance-and-versioning):
partial coverage is conformant only if it is stated.

**Implemented**

- **Holder role, for the Register, Withdraw, Transfer and SetSpender
  circuits**: witness assembly, proving, and submission, plus the proofless
  `revoke_spender`. The primitive fixtures and circuit-execution parity (with
  tamper rejection) are tested against the real compiled circuits. The
  spendable blinding is witnessed as two limbs, so a balance whose folded
  blinding lands in `[r, p)` is spendable like any other; the limb split has
  its own vector (`test/vectors/folded_blinding_limbs.json`).
- **Spender role, for the SpenderTransfer circuit**: witness assembly,
  proving, and submission, and the spender-side wallet (`SpenderWallet`). It
  recovers `dvk` from the delegation entry's escrow, opens the allowance, and
  checks the opening against the on-chain `C_a` on every read. It reports
  each delegation's expiry ledger and an `expiring` / `expired` status. An
  expired, unrevoked delegation is still reported with its escrowed value,
  but `allowanceForProof()` will not prove against it. The owner sees the
  same entry through `StateEngine.delegation()`.
- **Holder wallet state**: replay of every event that changes a balance,
  including those a holder cannot prove (merges, `revoke_spender`,
  `set_spender`, `spender_transfer` credits, `clawback`, and `recovered` on
  either side). Every sync ends with an on-chain consistency check. The check
  before a proof is
  `StateEngine.spendableForProof()`: the witness builders take a raw `(v, r)`
  and cannot check it, so an integrator must take the spendable opening from
  `spendableForProof()`.
- **Auditor role, for the Clawback and Recover circuits**: single-event
  decryption of every auditor channel, and the stateful auditor of
  `docs/sdk/auditor-client.md` (`AuditorEngine`). It keeps the standing
  openings of every account registered under its `auditor_id`, folds
  `revoke_spender` from the delegation's recorded opening, and marks an
  opening unavailable instead of carrying a stale one. It builds the clawback
  and recover witnesses only from openings it has just checked against the
  on-chain commitments, with the account's current clawback nonce. After a key
  rotation it takes every secret held for the id and picks the one that
  decrypts each event.
- **Permissioned profile**: the approval gate (the argument tuples the
  approver signs, a strict decode of what an authorization entry covers,
  detached approvals, and submission with the approver's authorization
  attached), `set_permissioned_config`, the `permissioned_config` and
  `credit_sequence` reads, and `recover`.
- **Selective disclosure**: D-recipient and D-sender, on `Transfer` and
  `SpenderTransfer` events. Only the spender can make a D-sender disclosure of
  a SpenderTransfer; the owner cannot. The circuits are built here from
  upstream's specification.

**Not implemented.** The SDK makes no conformance claim for:

- D-auditor, D-balance and aggregate disclosures.
- An approver that is a contract account: `approvalSigner` and
  `signApprovalEntry` sign with a classic account key. A contract approver
  can still be plugged in as a custom `AuthSigner`.
- Deploying the permissioned token: the upstream factory deploys the
  compliant token only.

**Known gaps in the holder, spender and auditor roles.** Each of these
MUST-level requirements is still open:

- No on-chain verification-key identity check before submitting a proof, for
  any circuit (`docs/sdk/proving.md#verification-key-identity`).
- The indexer's completeness signal is not propagated, and the indexer's
  ingested-through point is not checked against the seam
  (`IndexerClient.health()` exists, but nothing calls it).
- Same-ledger event order is not guaranteed: indexer rows carry no
  `tx_application_order`.
- No warning when the client has not synced within the retention window.
- The signer-root obligations of `docs/sdk/key-derivation.md#signer-roots`
  (verify the signature, obtain it twice, never persist it) are left to the
  caller.

## Versions

Exported as `VERSIONS` and `versionMatrix(token)`, which adds the
deployment's contract address and `addr_f`. `test/artifacts.mjs` pins every
value below against `circuits/manifest.json` and `package.json`.

| Component | Version |
|:---|:---|
| Protocol | `stellar-confidential` at stellar-contracts `v0.9.0-rc.1` (`1f88887`), a release candidate: the crate's Cargo version at that commit is still 0.8.0 |
| Circuits / VKs compiled with | nargo `1.0.0-beta.11` |
| Prover (VKs reproduced with) | `bb` / `@aztec/bb.js` `0.87.0` — keep exact; the on-chain verifier is audited against it |
| Witness solver | `@noir-lang/noir_js` `1.0.0-beta.11` |
| On-chain verifier | `ultrahonk_soroban_verifier` 0.1.0 (keccak transcript, non-ZK) |
| Domain separators | sequential `1..17` (not the hashed alternate scheme) |

## Install

Not yet published to npm. Consume as a git dependency:

```bash
pnpm add "github:brozorec/stellar-confidential-token-sdk"
```

The `prepare` script compiles `dist/` on install.

## Build & test

```bash
pnpm install
pnpm build        # tsc → dist/
pnpm test:fast    # full suite minus proof generation (seconds)
pnpm test         # everything, including real UltraHonk proving (slow)
```

Tests are plain `.mjs` scripts run with `tsx` — run one individually with
`pnpm exec tsx test/<name>.mjs`. `test/indexer-parity.mjs` needs a live
indexer and skips itself unless `CTD_INDEXER_URL` and `CTD_TOKEN` are set.

## Circuit artifacts (`circuits/`)

| Path | Contents |
|:---|:---|
| `circuits/<name>.json` | Compiled ACIR for the register / withdraw / transfer / set_spender / spender_transfer / clawback / recover circuits, from `stellar-confidential` (`pnpm exec tsx scripts/vendor-circuits.mjs <tag>` re-vendors them). |
| `circuits/vks/*.vk.bin` | Verification keys, as registered with the on-chain verifier contract. |
| `circuits/disclosure/` | Compiled disclosure circuits and their pinned verification keys. |
| `circuits/disclosure/noir/` | Noir source of the disclosure circuits. Upstream specifies them but ships no implementation, so they are built here (`pnpm exec tsx scripts/build-disclosure.mjs`) against upstream's circuit library. |
| `circuits/manifest.json` | Source tag, toolchain, and sha256 of every artifact above. |

Two properties of these files matter to every consumer:

- **They must match the target deployment.** A proof generated against these
  artifacts verifies only on a verifier contract whose registered VKs were
  built from the same circuits. Code and artifacts version together; a release
  states which deployment its artifacts match.
- **The disclosure artifacts are a shared trust anchor.** The proving party
  and the disclosure receiver must load identical files: the receiver derives
  a VK from the circuit bytecode and requires it to match the pinned
  `*.vk.json` byte-for-byte before trusting any verify result.

All proofs use keccak256 Fiat–Shamir transcripts because the on-chain verifier
is keccak; a default-transcript proof never verifies on-chain. The on-chain
circuits are proven in the non-ZK flavour (`bb.js` `{ keccak: true }`), the
only one the on-chain verifier implements. Disclosure proofs are handed to a
third party and verified by `bb.js`, so they use the ZK flavour
(`{ keccakZK: true }`): construct their provers with
`new CircuitProver(artifact, { zk: true })`. The VK is the same in both
flavours, so the pin cannot catch a flavour mix-up; the disclosure API rejects
a non-ZK prover instead.

## Browser usage

`bb.js` spawns its wasm Web Worker through `import.meta.url`-relative paths,
which break once a bundler chunks the library. Serve its `dest/browser/`
directory intact at a stable public path, load it as native ESM at runtime,
and register it with `setUltraHonkBackendLoader`. A vendored copy must track
the version this package pins (`0.87.0`): updating the SDK updates the pin.

The prover also needs `SharedArrayBuffer`, so the embedding page must be
cross-origin isolated (COOP/COEP headers).

## State reconstruction & retention

The protocol's spendable secrets (`v`, `r`) live **only in events** — the
chain stores commitments, not openings. The Soroban RPC `getEvents` API serves
a bounded window of history (about 7 days on testnet), so it alone cannot
reconstruct older state.

The `chain` layer reads events from a hybrid source (`chain/event-source.ts`):
the RPC serves the recent tail, and an optional indexer serves the portion
older than the RPC window. The RPC always owns the tip; the indexer is queried
only for the pre-window backfill.

The `state` layer's `StateEngine` reconstructs `{v, r}` openings from that
source:

- It persists decrypted openings locally and tracks a sync cursor. With the
  RPC alone, local persistence is load-bearing for correctness; with an
  indexer, a fresh client can also rebuild from full history.
- The spendable balance restarts from the latest **checkpoint** — a withdraw,
  an outgoing transfer, or a `set_spender` — each of which carries `b_tilde`.
  It is not recoverable from that event alone: every merge, `revoke_spender`
  and `clawback` after the checkpoint is folded on top of it.
- The receiving balance is a running sum since the last merge or clawback.
- A `recovered` event (permissioned profile) credits its `to` like an
  incoming transfer and resets its `from` to zero on both sides.
- With the RPC only, any of those accumulating events that ages out before
  you sync takes its opening with it — an incoming credit, or a
  `revoke_spender` whose `a_tilde` and salt survive nowhere else once the
  delegation is deleted. Sync at least once per retention period, or
  configure an indexer.

Every `StateEngine.sync()` ends by re-committing the local openings and
checking them against the on-chain commitments; a mismatch with the balance
read at the ledger the events were fetched through throws a
`StateDivergedError` that names the diverged accumulator, so divergence is
detected, never silently spent. A mismatching read at another ledger is
re-synced or re-read first; if the two never line up, the sync throws
`StateUnverifiedError` (retry — it is not a divergence). `StateEngine.spendableForProof()` repeats the
check against the current chain and returns the verified spendable opening.
Build every withdraw, transfer and set_spender witness from it, not from
`current()` or a cached copy: the witness builders take whatever `(v, r)` they
are given, so this call is the only check before a proof.

### Spender side

A spender keeps no event-derived state. Its allowance is the owner's on-chain
`SpenderDelegation` entry: `SpenderWallet.allowance(owner)` recovers `dvk`
from the entry's `escrowed_dvk` with the spender's own `sk`, opens
`(v_a, r_a)` from `a_tilde` and the stored salt, and checks the opening against
`C_a` before returning it. `escrowed_dvk` stores only `R.x`, so the wallet
tries both `±R` and keeps the one whose opening matches. Build every
spender-transfer witness from `allowanceForProof(owner)`, which also refuses
an expired or absent delegation. An absent entry means it was never set, or
the owner revoked it. `allowances({ fromLedger })` finds delegating owners
from `set_spender` events, so with the RPC alone it sees only the retention
window; pass an indexer to see older ones.

Every spender transfer keys its pads and its ephemeral scalar by a fresh
replacement salt `σ_a'`, which the builder samples per attempt. The circuit
rejects only `σ_a' = σ_a`, so a caller that passes `sigmaANew` explicitly
takes on never repeating it over the delegation's life.

### Auditor side

The auditor of an account holds the secret `k` behind the account's
`auditor_id`. Each event opens one thing to it: a withdraw, transfer or
`set_spender` escrows the sender's new spendable opening, and a transfer
received escrows the credited amount with its blinding. `AuditorEngine`
replays those events for every account registered under its id and adds them
up into the two openings that stand on-chain now, `C_spend` and `C_receive`.

An opening the auditor cannot know is `null`, never a guess. That happens to
the spendable side after a `revoke_spender` of a delegation whose `set_spender`
it never decrypted, and to either side when an event was encrypted to a key it
does not hold. The spendable side comes back at the account's next checkpoint,
the receiving side at its next merge, clawback or recovery.

`openingsForProof(account)` re-commits both openings against the chain and
throws if either does not match. `clawbackWitness` and `recoverWitness` go
through it, so a proof is only ever built from verified openings. The state
holds openings and no key; it is persisted through the `AuditorStore` you
pass, and `serializeAuditorState` gives the JSON to store.

## Permissioned deployments

The permissioned profile is the upstream configuration for regulated assets.
The actors, on one token:

- **Holders** register only under the token's one *designated auditor*.
- The **compliance service** holds that auditor key, so it can decrypt every
  operation. It can also be the **approver**: an address whose signature
  deposits and transfers need on top of the holder's own.
- The **operator** holds the admin roles: freeze, config, clawback, recover.

An example. Alice deposits 2 000 000 into her own account. Her client
simulates `deposit(alice, alice, 2000000)`; the contract asks the approver to
authorize `(alice, alice, 2000000, 0)`, the last value being the number of
credits settled into Alice so far. The approver signs that entry, the client
attaches it, and the deposit settles. Alice's credit sequence is now 1, so
the same signature cannot cover a second deposit.

```ts
const config = await readPermissionedConfig(client, token); // { auditorId, approver }

// Approver key in the same process (tests, a single-operator setup):
const approver = approvalSigner({
  secret: APPROVER_SECRET,
  token,
  approve: (a) => a.operation === "deposit" && a.amount <= LIMIT,
});
await submitDeposit(client, aliceSigner, alice, alice, 2_000_000n, { auth: [approver] });
```

In production the approver is a separate service. The holder's client hands
it the authorization entry simulation recorded, and attaches what comes back:

```ts
// holder
const remoteApprover: AuthSigner = {
  address: config.approver,
  authorize: async (entry, validUntilLedger) =>
    xdr.SorobanAuthorizationEntry.fromXDR(
      await askApprover(entry.toXDR("base64"), validUntilLedger), // your transport
      "base64",
    ),
};
await submitTransfer(client, signer, from, to, witness, proof, { auth: [remoteApprover] });

// approver service, per request
const a = describeApproval(entry); // throws unless it can describe the whole entry
if (a.token !== token || a.operation !== "confidential_transfer") throw new Error("refused");
const { amount } = auditTransferRecipientChannel(k, a.payload); // apply the rules to it
return signApprovalEntry(entry, APPROVER_SECRET, expiryLedger, networkPassphrase);
```

`describeApproval` is the service's trust boundary. It decodes the entry,
re-encodes what it decoded and rejects any difference, so the service never
signs a field it was not shown, and it rejects a payload whose points are not
on the curve before the auditor key touches them. The amount comes from the
payload's recipient-auditor ciphertexts, which the proof will bind: a payload
that lies about it cannot settle. A service can also issue an approval ahead
of time from the operation's public data (`buildApprovalEntry` with one of the
`*ApprovalArgs` tuples), which the holder attaches with `presignedApproval`.

`deposit`, `confidential_transfer`, `confidential_transfer_from` and `recover`
need the approval. Register, merge, withdraw, `set_spender` and
`revoke_spender` do not, so a holder can always exit. Without a signer for the
approver, a gated submitter throws `MissingAuthorizationError` before anything
is sent. The approver must not be a party to the operation it approves, and
its key belongs in separate custody from the auditor key and the admin roles.

**Recovery.** A holder who lost their spending key registers a new account,
and the operator moves the old balance into it without revealing the amount:

1. The operator freezes the old account and runs `forceRevokeSpender` for each
   of its delegations, so no allowance stays behind in escrow.
2. The designated auditor builds the proof from its own replay:
   `auditor.recoverWitness({ from, to })`.
3. The operator submits `recover(...)` with the approver's authorization. The
   approver cannot be the operator, so two parties sign.

The new account is credited as by an incoming transfer and its owner merges
and spends as usual. The old account restarts at zero.

**Clawback** works the same way on any token that enables it:
`auditor.clawbackWitness({ account, amount, destination })`, then the operator
submits `clawback(...)` with the same amount and destination. The proof is
bound to both and to the account's clawback nonce, so it executes once. Its
witness includes the auditor's secret key and the on-chain verifier accepts
only non-zero-knowledge proofs; the upstream permissioned-token example says
not to use `clawback` on a public network before the verifier accepts
zero-knowledge proofs.

## License

[MIT](LICENSE)
