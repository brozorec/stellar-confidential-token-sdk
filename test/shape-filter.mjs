// Shape-filter parity test — pins the Goldsky JSON encoding that the indexer's
// Goldsky pipeline relies on to select the confidential-token event family by
// SHAPE instead of by a hardcoded contract id (goldsky/pipeline-testnet.yaml).
//
// The pipeline keeps an event when one of these holds (see the YAML WHERE):
//
//   register : symbol = 'register' AND topic[1] address, topic[2] absent,
//              AND data LIKE '%auditor%'
//   transfer : symbol IN ('transfer','withdraw') AND data LIKE '%sigma%'
//   withdraw
//   deposit  : symbol = 'deposit' AND topic[2] is an address AND data LIKE '%amount%'
//   merge    : symbol = 'merge'   AND topic[1] is an address, topic[2] absent,
//              AND data has no fields (empty Map)
//   set_spender      : symbol = 'set_spender' AND topic[2] is an address AND
//              data LIKE '%live_until_ledger%'
//   spender_transfer : symbol = 'spender_transfer' AND topic[3] is an address
//              AND data LIKE '%sigma_a_new%'
//   revoke_spender   : symbol = 'revoke_spender' AND topic[2] is an address
//              AND data LIKE '%allowance_salt%'
//   clawback : symbol = 'clawback' AND topic[1] is an address AND topic[2]
//              ABSENT AND data LIKE '%amount%' — the SAC's own `clawback`
//              carries the asset in topic[2] and a bare i128 as data
//   compliance_config_changed : topic[1] absent AND data LIKE '%sac_passthrough%'
//   recovered : symbol = 'recovered' AND topic[2] is an address AND data LIKE
//              '%v_tilde_aud_r%' — [recovered, from, to], the recipient
//              channel of a transfer
//   permissioned_config_changed : topic[1] absent AND data LIKE '%auditor_id%'
//              (`approver` is omitted from the map when None)
//   compliance/policy : symbol IN ('frozen','unfrozen','user_allowed',
//              'user_disallowed','user_blocked','user_unblocked') AND topic[1]
//              is an address, topic[2] absent, AND data has no fields (same
//              [symbol, account] empty-Map shape as merge)
//
// Every branch identifies the confidential family by a FIELD, not just the
// symbol — so foreign events that reuse these symbols are excluded: the SAC /
// SEP-41 `transfer` firehose (also a Map, {amount, to_muxed_id}), vault /
// budgeting-app `deposit`s, etc. `sigma`/`auditor` (and `amount`/`symbol` as key
// names) cannot occur inside hex bytes / i128 / base32 addresses, so the
// substring tests are unambiguous. If Goldsky changes
// how it serializes ScVals — or the contract stops emitting these fields — the
// predicates silently stop matching and the indexer goes empty; this test makes
// that failure loud and visible.
//
// Env-gated (needs a live, synced indexer), SKIPS cleanly when unset:
//
//   CTD_INDEXER_URL=https://…workers.dev \
//   CTD_TOKEN=CBF6…N3F \
//   [CTD_FROM_LEDGER=<n>] \
//   tsx test/shape-filter.mjs

const INDEXER_URL = process.env.CTD_INDEXER_URL;
const TOKEN = process.env.CTD_TOKEN;

if (!INDEXER_URL || !TOKEN) {
  console.log("shape-filter: SKIPPED (set CTD_INDEXER_URL and CTD_TOKEN to run)");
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

// Compliance (compliant token) + policy (allowlist/blocklist-style) membership
// events: all share the [symbol, account] empty-data shape.
const COMPLIANCE = new Set([
  "frozen",
  "unfrozen",
  "user_allowed",
  "user_disallowed",
  "user_blocked",
  "user_unblocked",
]);
const KNOWN = new Set([
  "register",
  "deposit",
  "merge",
  "transfer",
  "withdraw",
  "set_spender",
  "spender_transfer",
  "revoke_spender",
  "clawback",
  "compliance_config_changed",
  "recovered",
  "permissioned_config_changed",
  ...COMPLIANCE,
]);

const hasKey = (value, name) => (value?.map ?? []).some((e) => e?.key?.symbol === name);
const isEmptyMap = (value) => Array.isArray(value?.map) && value.map.length === 0;
const topicAddr = (topic, i) => topic?.[i]?.address;

// Mirror the pipeline's WHERE predicate in JS, against the RAW Goldsky row, so
// the assertion is the same logic the SQL applies. The pipeline's `data LIKE
// '%x%'` substring tests correspond to the map-key checks below; the topic-arity
// tests correspond to topicAddr().
function pipelineKeeps(topic, value) {
  const sym = topic?.[0]?.symbol;
  switch (sym) {
    case "register":
      return topicAddr(topic, 1) != null && topicAddr(topic, 2) == null && hasKey(value, "auditor_id");
    case "transfer":
    case "withdraw":
      return hasKey(value, "sigma");
    case "deposit":
      return topicAddr(topic, 2) != null && hasKey(value, "amount");
    case "merge":
      return topicAddr(topic, 1) != null && topicAddr(topic, 2) == null && isEmptyMap(value);
    case "set_spender":
      return topicAddr(topic, 2) != null && hasKey(value, "live_until_ledger");
    case "spender_transfer":
      return topicAddr(topic, 3) != null && hasKey(value, "sigma_a_new");
    case "revoke_spender":
      return topicAddr(topic, 2) != null && hasKey(value, "allowance_salt");
    case "clawback":
      return topicAddr(topic, 1) != null && topic?.[2] == null && hasKey(value, "amount");
    case "compliance_config_changed":
      return topic?.[1] == null && hasKey(value, "sac_passthrough");
    case "recovered":
      return topicAddr(topic, 2) != null && hasKey(value, "v_tilde_aud_r");
    case "permissioned_config_changed":
      return topic?.[1] == null && hasKey(value, "auditor_id");
    default:
      // Compliance/policy events: [symbol, account] with no data fields.
      if (COMPLIANCE.has(sym)) {
        return topicAddr(topic, 1) != null && topicAddr(topic, 2) == null && isEmptyMap(value);
      }
      return false;
  }
}

// Fetch RAW rows (not parsed events): we are validating Goldsky's JSON shape,
// which the SDK's parseIndexerEvent deliberately normalizes away.
const base = INDEXER_URL.replace(/\/?$/, "/");
const start = Number(process.env.CTD_FROM_LEDGER ?? 0);
const rows = [];
let cursor;
for (;;) {
  const u = new URL(`contracts/${TOKEN}/events`, base);
  if (cursor) u.searchParams.set("cursor", cursor);
  else if (start) u.searchParams.set("startLedger", String(start));
  u.searchParams.set("limit", "1000");
  const resp = await fetch(u);
  if (!resp.ok) {
    console.error(`shape-filter: indexer ${resp.status}: ${(await resp.text()).slice(0, 200)}`);
    process.exit(1);
  }
  const page = await resp.json();
  rows.push(...(page.events ?? []));
  if (!page.cursor || (page.events ?? []).length === 0) break;
  cursor = page.cursor;
}

console.log(`shape-filter: ${rows.length} rows for token ${TOKEN.slice(0, 6)}…\n`);
check("indexer returned rows", rows.length > 0, "no rows — pipeline empty or wrong token");

const bySymbol = new Map();
for (const r of rows) {
  const sym = r.topic?.[0]?.symbol ?? "<none>";
  if (!bySymbol.has(sym)) bySymbol.set(sym, r);
}

// 1. Every row the indexer holds must satisfy the pipeline's own filter — i.e.
//    the SQL predicate and the real JSON encoding agree.
const violating = rows.filter((r) => !pipelineKeeps(r.topic, r.value));
check(
  "every stored row matches the pipeline shape filter",
  violating.length === 0,
  violating.length ? `${violating.length} row(s) would be dropped by the filter, e.g. ${JSON.stringify(violating[0]?.topic)}` : "",
);

// 2. The encoding invariants each branch leans on, asserted per symbol present.
for (const [sym, r] of bySymbol) {
  if (!KNOWN.has(sym)) continue;
  const t = r.topic, v = r.value;
  const keys = () => (v?.map ?? []).map((e) => e?.key?.symbol).join(",");
  check(`${sym}: topic[0].symbol present`, t?.[0]?.symbol === sym, JSON.stringify(t)?.slice(0, 200));
  if (sym === "register") {
    check(`${sym}: shape [register, account] + 'auditor_id'`, topicAddr(t, 1) != null && topicAddr(t, 2) == null && hasKey(v, "auditor_id"), `topics=${JSON.stringify(t)?.slice(0, 160)} keys=${keys()}`);
  } else if (sym === "transfer" || sym === "withdraw") {
    check(`${sym}: carries the 'sigma' ciphertext key`, hasKey(v, "sigma"), `keys: ${keys()}`);
  } else if (sym === "deposit") {
    check(`${sym}: shape [deposit, from, to] + 'amount'`, topicAddr(t, 2) != null && hasKey(v, "amount"), `topics=${JSON.stringify(t)?.slice(0, 160)} keys=${keys()}`);
  } else if (sym === "merge") {
    check(`${sym}: shape [merge, account] + empty data`, topicAddr(t, 1) != null && topicAddr(t, 2) == null && isEmptyMap(v), `topics=${JSON.stringify(t)?.slice(0, 160)} value=${JSON.stringify(v)?.slice(0, 120)}`);
  } else if (sym === "clawback") {
    check(`${sym}: shape [clawback, account] (no topic[2]) + 'amount'`, topicAddr(t, 1) != null && t?.[2] == null && hasKey(v, "amount"), `topics=${JSON.stringify(t)?.slice(0, 160)} keys=${keys()}`);
  } else if (
    sym === "set_spender" || sym === "spender_transfer" || sym === "revoke_spender" ||
    sym === "compliance_config_changed" || sym === "recovered" || sym === "permissioned_config_changed"
  ) {
    check(`${sym}: matches its pipeline branch`, pipelineKeeps(t, v), `topics=${JSON.stringify(t)?.slice(0, 160)} keys=${keys()}`);
  } else if (COMPLIANCE.has(sym)) {
    check(`${sym}: shape [${sym}, account] + empty data`, topicAddr(t, 1) != null && topicAddr(t, 2) == null && isEmptyMap(v), `topics=${JSON.stringify(t)?.slice(0, 160)} value=${JSON.stringify(v)?.slice(0, 120)}`);
  }
}

console.log(`\nshape-filter: ${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);
