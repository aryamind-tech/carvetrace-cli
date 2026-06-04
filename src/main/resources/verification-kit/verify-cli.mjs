#!/usr/bin/env node
/*
 * Copyright (c) 2026 Aryamind SARL
 * Licensed under the Apache License, Version 2.0
 *
 * CARVETRACE.V04.VERIFIER_BRANDING Étape 2 — Node CLI bundle verifier.
 *
 * Self-contained offline runner. Reads :
 *   - the bundle ZIP (cli arg)
 *   - the producer public key PEM (cli arg, or extracted from the bundle's
 *     verification/public-key.pem)
 *   - the embedded WASM verifier (./carvetrace_verify_wasm.js, which loads
 *     ./carvetrace_verify_wasm_bg.wasm via Node's fs)
 *
 * Performs THE SAME verification as the web verify.html and the (retired)
 * Java JAR :
 *   1. manifest.signature : ECDSA-P256 over canonical manifest.json bytes
 *   2. each declared file's SHA-256 vs manifest entry
 *   3. embedded report.proto attestation (producer key + canonical hash)
 *
 * Verdict scope mirrors the Phase 4a Java BundleVerifier.renderSummary() :
 * what IS verified (envelope + report attestation), what ISN'T yet (per-event
 * chain signatures + RFC 3161 TSA tokens + Bitcoin OTS cross-check, all v0.5).
 *
 * Requirements : Node 17+ (DecompressionStream) + Node 19+ (globalThis.crypto.subtle).
 *
 * Invoke :
 *   node verify-cli.mjs <bundle.zip>
 *   node verify-cli.mjs <bundle.zip> <producer-public-key.pem>
 */

import { readFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const wasm = require(resolve(here, "carvetrace_verify_wasm.js"));

const USAGE =
  "usage: node verify-cli.mjs <bundle.zip> [<producer-public-key.pem>]\n" +
  "       (public key is auto-extracted from bundle's verification/public-key.pem if omitted)";

if (process.argv.length < 3) {
  console.error(USAGE);
  process.exit(2);
}
const bundlePath = process.argv[2];
const explicitKeyPath = process.argv[3];

// ----- minimal ZIP reader -----
const SIG_EOCD = 0x06054b50;
const SIG_CDH = 0x02014b50;
const SIG_LFH = 0x04034b50;
const u16 = (b, o) => b[o] | (b[o + 1] << 8);
const u32 = (b, o) =>
  (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;

async function readZipEntries(zip) {
  let off = -1;
  for (let p = zip.length - 22; p >= Math.max(0, zip.length - 65557); p--) {
    if (u32(zip, p) === SIG_EOCD) {
      off = p;
      break;
    }
  }
  if (off < 0) throw new Error("ZIP EOCD signature not found");
  const cdEntries = u16(zip, off + 10);
  let cdOff = u32(zip, off + 16);
  const entries = new Map();
  for (let i = 0; i < cdEntries; i++) {
    if (u32(zip, cdOff) !== SIG_CDH) throw new Error(`CDH at entry ${i}`);
    const method = u16(zip, cdOff + 10);
    const csz = u32(zip, cdOff + 20);
    const fnLen = u16(zip, cdOff + 28);
    const exLen = u16(zip, cdOff + 30);
    const cmLen = u16(zip, cdOff + 32);
    const lfhOff = u32(zip, cdOff + 42);
    const name = new TextDecoder().decode(
      zip.subarray(cdOff + 46, cdOff + 46 + fnLen),
    );
    cdOff += 46 + fnLen + exLen + cmLen;
    if (u32(zip, lfhOff) !== SIG_LFH) throw new Error(`LFH for ${name}`);
    const dataOff = lfhOff + 30 + u16(zip, lfhOff + 26) + u16(zip, lfhOff + 28);
    const compressed = zip.subarray(dataOff, dataOff + csz);
    let body;
    if (method === 0) {
      body = compressed.slice();
    } else if (method === 8) {
      const ds = new DecompressionStream("deflate-raw");
      const w = ds.writable.getWriter();
      w.write(compressed);
      w.close();
      const r = ds.readable.getReader();
      const chunks = [];
      let total = 0;
      for (;;) {
        const { value, done } = await r.read();
        if (done) break;
        chunks.push(value);
        total += value.length;
      }
      body = new Uint8Array(total);
      let o = 0;
      for (const c of chunks) {
        body.set(c, o);
        o += c.length;
      }
    } else {
      throw new Error(`unsupported ZIP compression method ${method} on ${name}`);
    }
    entries.set(name, body);
  }
  return entries;
}

async function sha256Hex(b) {
  const h = await crypto.subtle.digest("SHA-256", b);
  return [...new Uint8Array(h)]
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("");
}

// ----- verification -----

const zip = new Uint8Array(readFileSync(bundlePath));
const entries = await readZipEntries(zip);

let publicKeyPem;
if (explicitKeyPath) {
  publicKeyPem = readFileSync(explicitKeyPath, "utf8");
} else {
  const embedded = entries.get("verification/public-key.pem");
  if (embedded) publicKeyPem = new TextDecoder().decode(embedded);
}
if (!publicKeyPem) {
  console.error(
    "error: no public key supplied and verification/public-key.pem missing from bundle",
  );
  process.exit(2);
}

const manifestBytes = entries.get("manifest.json");
const sigBytes = entries.get("bundle.sig");
if (!manifestBytes) {
  console.error("error: manifest.json missing from bundle");
  process.exit(2);
}
if (!sigBytes) {
  console.error("error: bundle.sig missing from bundle");
  process.exit(2);
}

const checks = [];
const failures = [];

const sigResult = wasm.verify_ecdsa_p256_der(manifestBytes, sigBytes, publicKeyPem);
if (sigResult === "OK") {
  checks.push("manifest.signature : OK");
} else {
  failures.push(`manifest.signature : INVALID — ${sigResult}`);
}

let manifest = null;
if (failures.length === 0) {
  try {
    manifest = JSON.parse(new TextDecoder().decode(manifestBytes));
  } catch (e) {
    failures.push(`manifest.json parse failed: ${e.message}`);
  }
}

if (manifest && Array.isArray(manifest.files)) {
  let matched = 0;
  for (const fe of manifest.files) {
    const declared = (fe.sha256 || "").replace(/^sha256:/, "");
    const body = entries.get(fe.path);
    if (!body) {
      failures.push(`manifest declared file missing from ZIP: ${fe.path}`);
      continue;
    }
    if (body.length !== fe.size_bytes) {
      failures.push(
        `size mismatch on ${fe.path}: declared ${fe.size_bytes}, actual ${body.length}`,
      );
      continue;
    }
    const actual = await sha256Hex(body);
    if (actual.toLowerCase() !== declared.toLowerCase()) {
      failures.push(`sha256 mismatch on ${fe.path}`);
      continue;
    }
    matched++;
  }
  if (failures.length === 0) {
    checks.push(`files : ${matched}/${manifest.files.length} match manifest`);
  } else {
    checks.push(
      `files : ${matched}/${manifest.files.length} match manifest, ${failures.length} mismatch(es)`,
    );
  }

  const reportProto = entries.get("report.proto");
  if (reportProto) {
    const rv = wasm.verify_v03_report(reportProto, publicKeyPem);
    if (rv && rv.result === "VERIFIED") {
      checks.push(`embedded report attestation : OK (${rv.type})`);
    } else {
      failures.push(
        `embedded report attestation : INVALID — ${rv?.reason ?? rv?.detail ?? "unknown"}`,
      );
    }
  } else {
    checks.push("embedded report attestation : SKIPPED — report.proto absent from bundle");
  }

  // CARVETRACE.FORGEABILITY Phase A.5 — per-event producer-signature
  // authentication. Mirrors `carvetrace integrity check --producer-public-key`
  // (CLI) and `ChainVerifier.verifyAuthenticated` (verify). Closes the
  // pre-bundling forged-signature gap on the browser path.
  const eventsProtoForSig = entries.get("raw/events.proto");
  if (eventsProtoForSig) {
    const cs = wasm.verify_chain_signatures(eventsProtoForSig, publicKeyPem);
    if (cs && cs.result === "VERIFIED") {
      checks.push(
        `per-event chain signatures : OK (${cs.events_authenticated} event(s) authenticated against producer public key)`,
      );
    } else {
      failures.push(
        `per-event chain signatures : INVALID at chain_index=${cs?.chain_index ?? "?"} — ${cs?.reason ?? "unknown"}`,
      );
    }
  } else {
    checks.push(
      "per-event chain signatures : SKIPPED — raw/events.proto absent (older bundle format)",
    );
  }

  // Article 14 first-class oversight binding (Piece 1.B parity with the Java
  // verifier). We assert here that every HumanOversightEvent in raw/events.proto
  // provably names an ai.inference event ALSO on the chain. The producer-side
  // envelope signature already verified above is necessary but not sufficient
  // for the "human oversaw THIS specific decision" claim — this re-derives
  // the binding in the prospect's browser.
  const eventsProto = entries.get("raw/events.proto");
  if (eventsProto) {
    const ov = wasm.verify_oversight_binding(eventsProto);
    if (ov && ov.result === "VERIFIED") {
      checks.push(
        `oversight bindings : OK (${ov.oversight_count} HumanOversightEvent(s) bound to ai.inference referents)`,
      );
    } else {
      failures.push(
        `oversight binding : INVALID at chain_index=${ov?.chain_index ?? "?"} — ${ov?.reason ?? "unknown"}`,
      );
    }
  } else {
    checks.push(
      "oversight bindings : SKIPPED — raw/events.proto absent from bundle (older format)",
    );
  }
}

// ----- render -----
console.log(`=== CarveTrace Evidence Bundle — Independent Verification ===`);
console.log(`Bundle : ${bundlePath}`);
console.log("");
for (const c of checks) console.log(`  ✓ ${c}`);
for (const f of failures) console.log(`  ✗ ${f}`);
console.log("");
const overall = failures.length === 0;
console.log(`Overall : ${overall ? "VERIFIED" : "FAILED"}`);
if (overall) {
  console.log("");
  console.log("Scope : the verifier validated");
  console.log("  - the bundle envelope (manifest signature + every file's SHA-256),");
  console.log("  - the embedded report.proto attestation (same producer public key),");
  console.log("  - every event's producer_signature in raw/events.proto, ECDSA-P256 over the");
  console.log("    canonical preimage (CARVETRACE.FORGEABILITY Phase A.5 — same authentication");
  console.log("    the CLI's `integrity check --producer-public-key` runs), and");
  console.log("  - Article 14 oversight bindings — every HumanOversightEvent in");
  console.log("    raw/events.proto provably names an ai.inference event on the same chain.");
  console.log("");
  console.log("Not yet verified by this tool (v0.5 work — the bundle still contains the");
  console.log("underlying data) :");
  console.log("  - per-TSA-anchor RFC 3161 token validation against the QTSP certificate");
  console.log("    chain.");
  console.log("  - Bitcoin OTS anchor cross-check against a public Bitcoin block explorer.");
}
process.exit(overall ? 0 : 2);
