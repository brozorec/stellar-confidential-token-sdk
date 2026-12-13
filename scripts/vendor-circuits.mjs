// Re-vendor the upstream core circuits and their on-chain VKs from a
// stellar-contracts release, and re-pin them:
//
//   circuits/<name>.json        `nargo compile --package circuit_<name>` output,
//                               file_map paths made repo-relative
//   circuits/vks/<name>.vk.bin  copied verbatim from upstream's circuits/vks/
//   circuits/manifest.json      `source` and `sha256`
//
//   pnpm exec tsx scripts/vendor-circuits.mjs <tag> [--repo <url|path>] [--check]
//
// --check recompiles and compares against the committed files instead of
// writing them, so the shipped artifacts provably come from the tagged source.
// --repo defaults to the manifest's `source.repository`; a local clone works
// (`--repo /path/to/stellar-contracts`).
//
// Requires git and nargo at circuits/manifest.json `toolchain.nargo` on PATH.
// The VK bins are not rebuilt here: upstream's CI reproduces them from the same
// sources with bb, and test/prove.mjs checks that the VK bb.js derives from
// each vendored circuit equals its bin.
//
// This script does not touch src/version.ts or the disclosure circuits. After
// a re-vendor to a new tag:
//   1. update VERSIONS.protocol and VERSIONS.verificationKeys in src/version.ts
//      (test/artifacts.mjs fails until they match the manifest);
//   2. point circuits/disclosure/noir/*/Nargo.toml at the tag and run
//      scripts/build-disclosure.mjs;
//   3. run scripts/check-witness-lookups.sh and `pnpm test`.

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

/** Every circuit the on-chain verifier holds a key for (verifier/mod.rs `CircuitType`). */
const CIRCUITS = ["register", "withdraw", "transfer", "set_spender", "spender_transfer", "clawback", "recover"];
const UPSTREAM_CIRCUITS = "packages/confidential/circuits";

const args = process.argv.slice(2);
const CHECK = args.includes("--check");
const repoFlag = args.indexOf("--repo");
const repoArg = repoFlag >= 0 ? args[repoFlag + 1] : undefined;
const tag = args.find((a, i) => !a.startsWith("--") && (repoFlag < 0 || i !== repoFlag + 1));
if (!tag || (repoFlag >= 0 && !repoArg)) {
  console.error("usage: vendor-circuits.mjs <tag> [--repo <url|path>] [--check]");
  process.exit(1);
}

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const outDir = join(root, "circuits");
const manifestPath = join(outDir, "manifest.json");
const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
const repo = repoArg ?? manifest.source.repository;

const nargoVersion = execFileSync("nargo", ["--version"], { encoding: "utf8" });
if (!nargoVersion.includes(`nargo version = ${manifest.toolchain.nargo}`)) {
  console.error(`expected nargo ${manifest.toolchain.nargo}, found:\n${nargoVersion}`);
  process.exit(1);
}

// realpath: nargo records canonical paths, and macOS's tmpdir is a symlink.
const checkout = realpathSync(mkdtempSync(join(tmpdir(), "vendor-circuits-")));
let failed = false;
try {
  console.log(`==> git clone ${repo} @ ${tag}`);
  execFileSync("git", ["clone", "--quiet", "--depth", "1", "--branch", tag, repo, checkout], {
    stdio: "inherit",
  });
  const commit = execFileSync("git", ["-C", checkout, "rev-parse", "HEAD"], { encoding: "utf8" }).trim();

  // Upstream's own pin of the toolchain the VKs were produced with.
  const noirYml = readFileSync(join(checkout, ".github", "workflows", "noir.yml"), "utf8");
  for (const [tool, env] of [["nargo", "NARGO_VERSION"], ["bb", "BB_VERSION"]]) {
    const pinned = new RegExp(`${env}:\\s*(\\S+)`).exec(noirYml)?.[1];
    if (pinned !== manifest.toolchain[tool]) {
      throw new Error(
        `upstream ${tag} pins ${tool} ${pinned}, circuits/manifest.json says ${manifest.toolchain[tool]}: ` +
          "a toolchain bump moves the proving stack too (package.json, src/version.ts)",
      );
    }
  }

  const circuitsDir = join(checkout, UPSTREAM_CIRCUITS);
  const upstreamVks = readdirSync(join(circuitsDir, "vks")).filter((f) => f.endsWith(".vk.bin"));
  const unknown = upstreamVks.filter((f) => !CIRCUITS.includes(f.replace(/\.vk\.bin$/, "")));
  if (unknown.length) {
    throw new Error(`upstream ${tag} ships VKs this script does not vendor: ${unknown.join(", ")}`);
  }

  /** `[path under circuits/, bytes]` of everything vendored. */
  const files = [];
  for (const name of CIRCUITS) {
    console.log(`==> nargo compile --package circuit_${name}`);
    execFileSync("nargo", ["compile", "--package", `circuit_${name}`], { cwd: circuitsDir, stdio: "inherit" });
    const artifact = JSON.parse(readFileSync(join(circuitsDir, "target", `circuit_${name}.json`), "utf8"));
    // file_map is debug-only, but nargo records absolute paths in it.
    for (const f of Object.values(artifact.file_map)) {
      if (f.path.startsWith(checkout + "/")) f.path = f.path.slice(checkout.length + 1);
    }
    const leftover = Object.values(artifact.file_map).filter((f) => f.path.startsWith("/"));
    if (leftover.length) {
      throw new Error(`${name}: unrecognised absolute file_map paths: ${leftover.map((f) => f.path)}`);
    }
    files.push([`${name}.json`, Buffer.from(JSON.stringify(artifact))]);
  }
  for (const name of CIRCUITS) {
    files.push([`vks/${name}.vk.bin`, readFileSync(join(circuitsDir, "vks", `${name}.vk.bin`))]);
  }

  const sha256 = Object.fromEntries(
    files.map(([file, bytes]) => [file, createHash("sha256").update(bytes).digest("hex")]),
  );
  const version = tag.replace(/^v/, "");
  const next = {
    ...manifest,
    source: {
      ...manifest.source,
      crate: `${manifest.source.crate.split(" ")[0]} ${version}`,
      tag,
      commit,
      path: UPSTREAM_CIRCUITS,
    },
    sha256,
  };

  if (CHECK) {
    let stale = 0;
    for (const [file, bytes] of files) {
      let committed = null;
      try {
        committed = readFileSync(join(outDir, file));
      } catch {}
      if (!committed?.equals(bytes)) {
        console.error(`    STALE ${file}: does not match ${tag}`);
        stale++;
      }
    }
    if (JSON.stringify(manifest.source) !== JSON.stringify(next.source)) {
      console.error("    STALE circuits/manifest.json `source`");
      stale++;
    }
    if (JSON.stringify(manifest.sha256) !== JSON.stringify(sha256)) {
      console.error("    STALE circuits/manifest.json `sha256`");
      stale++;
    }
    if (stale) {
      console.error(`${stale} committed file(s) differ from ${tag}; run without --check and commit.`);
      failed = true;
    } else {
      console.log(`ok  circuits/ matches ${tag} (${commit})`);
    }
  } else {
    for (const [file, bytes] of files) {
      writeFileSync(join(outDir, file), bytes);
      console.log(`    wrote circuits/${file}`);
    }
    writeFileSync(manifestPath, JSON.stringify(next, null, 2) + "\n");
    console.log(`    wrote circuits/manifest.json (${tag}, ${commit})`);
    console.log("\nnext: src/version.ts, the disclosure Nargo.toml tags + scripts/build-disclosure.mjs (see header)");
  }
} catch (e) {
  console.error(String(e?.message ?? e));
  failed = true;
} finally {
  rmSync(checkout, { recursive: true, force: true });
}
process.exit(failed ? 1 : 0);
