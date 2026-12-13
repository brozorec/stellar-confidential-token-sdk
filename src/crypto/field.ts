/**
 * `F_r` field-element helpers (BN254 scalar field — Noir's `Field`, the Soroban
 * host's `Bn254Fr`). Everything the contract calls a "32-byte canonical
 * representative" lives here.
 */

import { FR_MODULUS, FP_MODULUS } from "./constants.js";

/** Reduce into `[0, r)`. */
export function frMod(x: bigint): bigint {
  const m = x % FR_MODULUS;
  return m < 0n ? m + FR_MODULUS : m;
}

/** Field addition mod `r`. */
export function frAdd(a: bigint, b: bigint): bigint {
  return frMod(a + b);
}

/** Field subtraction mod `r`. */
export function frSub(a: bigint, b: bigint): bigint {
  return frMod(a - b);
}

/**
 * Grumpkin SCALAR addition mod `p` (the group order), for accumulating
 * commitment blinding factors under homomorphic point addition:
 * `C1 + C2 = commit(v1 + v2, (r1 + r2) mod p)`. Reducing mod `r` here instead
 * silently opens the wrong commitment whenever the integer sum crosses `p`
 * (~50% of the time for two full-size blindings) — the resulting opening is
 * off by `p - r` and no longer matches the on-chain point.
 */
export function fpAdd(a: bigint, b: bigint): bigint {
  const s = (a + b) % FP_MODULUS;
  return s < 0n ? s + FP_MODULUS : s;
}

/**
 * The two limbs a circuit witnesses a FOLDED blinding as (lib.nr
 * `commit_folded`; docs/protocol/proof-system.md#folded-openings): the
 * canonical representative `x ∈ [0, p)` of `r` mod `p` (the Grumpkin group
 * order), split as `lo = x mod 2^128`, `hi = x >> 128`.
 *
 * A blinding that went through a proofless fold (merge, `revoke_spender`,
 * `clawback`, a receiving-balance credit) is a sum mod `p` and can land in
 * `[r, p)`, which no single Noir `Field` encodes. This is the one reduction
 * point for a witness: the limbs of `x + p` open the same commitment and the
 * solver accepts them, but Barretenberg rejects the proof, so the reduction
 * must happen here and nowhere later.
 */
export function foldedBlindingLimbs(r: bigint): { lo: bigint; hi: bigint } {
  const x = fpAdd(r, 0n);
  return { lo: x & ((1n << 128n) - 1n), hi: x >> 128n };
}

/** True iff `x` is a canonical representative (`0 <= x < r`). */
export function isCanonicalFr(x: bigint): boolean {
  return x >= 0n && x < FR_MODULUS;
}

/** 32-byte big-endian encoding (the on-chain `BytesN<32>` field layout). */
export function toBytes32BE(x: bigint): Uint8Array {
  if (x < 0n || x >= 1n << 256n) {
    throw new RangeError(`value out of 256-bit range: ${x}`);
  }
  const out = new Uint8Array(32);
  let v = x;
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

/** Decode a big-endian byte slice into a bigint. */
export function fromBytesBE(b: Uint8Array): bigint {
  let v = 0n;
  for (const byte of b) v = (v << 8n) | BigInt(byte);
  return v;
}

/** Decode a little-endian byte slice into a bigint (used by address_to_field). */
export function fromBytesLE(b: Uint8Array): bigint {
  let v = 0n;
  for (let i = b.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(b[i]!);
  return v;
}

/** 0x-prefixed, zero-padded 32-byte hex. */
export function toHex32(x: bigint): string {
  return "0x" + frMod(x).toString(16).padStart(64, "0");
}

/** Parse 0x-prefixed (or bare) hex into a bigint. */
export function fromHex(h: string): bigint {
  return BigInt(h.startsWith("0x") || h.startsWith("0X") ? h : "0x" + h);
}

/** Lowercase hex (no 0x) for an arbitrary byte array. */
export function bytesToHex(b: Uint8Array): string {
  let s = "";
  for (const byte of b) s += byte.toString(16).padStart(2, "0");
  return s;
}

/** Parse hex (with/without 0x) into bytes. */
export function hexToBytes(h: string): Uint8Array {
  const s = h.startsWith("0x") || h.startsWith("0X") ? h.slice(2) : h;
  if (s.length % 2 !== 0) throw new Error("odd-length hex");
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/**
 * One deterministic step of the protocol's rejection-sampling procedure
 * (docs/sdk/crypto-core.md#scalar-sampling / the `RS` of the
 * docs/sdk/key-derivation.md#derivation `sk` derivation): clear the top **2**
 * bits of a 32-byte big-endian candidate and accept iff the 254-bit result is
 * in `[1, r)` (`[0, r)` with `nonzero: false`). Returns `null` on rejection —
 * the CALLER redraws (#scalar-sampling) or increments its counter and
 * re-derives (#derivation).
 *
 * Masking more than 2 bits would still land `< r` — but it would silently
 * shrink the range instead of rejecting, and #derivation feeds this procedure HKDF
 * output rather than CSPRNG bytes, so a client that masks a different number
 * of bits derives a DIFFERENT `sk` from the same root. The bit count is a
 * cross-client contract, not a local bias-reduction choice.
 */
export function rejectionSample(bytes32: Uint8Array, nonzero = true): bigint | null {
  if (bytes32.length !== 32) {
    throw new Error(`rejectionSample expects 32 bytes, got ${bytes32.length}`);
  }
  const masked = new Uint8Array(bytes32);
  masked[0]! &= 0x3f; // clear the top 2 bits -> 254-bit candidate
  const v = fromBytesBE(masked);
  if (v >= FR_MODULUS) return null;
  if (nonzero && v === 0n) return null;
  return v;
}

/**
 * Cryptographically-random nonzero scalar, uniform on `[1, r)`: 32 CSPRNG
 * bytes through {@link rejectionSample}, redrawing on rejection. Since `r` is
 * just over ¾ of `2^254`, the loop redraws ~25% of the time and the output is
 * uniform on the full range.
 */
export function randomScalar(): bigint {
  for (;;) {
    const bytes = new Uint8Array(32);
    crypto.getRandomValues(bytes);
    const v = rejectionSample(bytes);
    if (v !== null) return v;
  }
}
