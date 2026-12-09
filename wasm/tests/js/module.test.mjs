// Tests of the shipped artifact: dist/atl_verify.wasm and dist/atl_verify.mjs, as a page uses them.
// Run by tests/js.rs after it has built the artifact (module.test.mjs, exact.test.mjs).

import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";

import { corpus, freshModule, input, mjsPath, readyModule, recordedFetch, wasmBytes } from "./support.mjs";

test("the module's imports are the wasm-bindgen glue and nothing that reaches a network", () => {
  const imports = WebAssembly.Module.imports(new WebAssembly.Module(wasmBytes));
  assert.ok(imports.length > 0);
  for (const { module, name, kind } of imports) {
    assert.equal(module, "./atl_verify_wasm_bg.js");
    assert.equal(kind, "function");
    assert.doesNotMatch(name, /fetch|http|xhr|socket|request|network|date|now|random|crypto/i, name);
  }
});

test("the ES module has no eval, no dynamic code and loads nothing from the network by itself", () => {
  const source = readFileSync(mjsPath, "utf8");
  assert.doesNotMatch(source, /\beval\s*\(/);
  assert.doesNotMatch(source, /new\s+Function\s*\(/);
  assert.doesNotMatch(source, /importScripts|XMLHttpRequest|WebSocket|sendBeacon|import\s*\(/);
  // The only `fetch` call is the block-explorer GET; the glue's file-loading initializers are cut.
  const calls = source.split("\n").filter((line) => /\bfetch\(/.test(line));
  assert.equal(calls.length, 1, calls.join("\n"));
});

test("a page without fetch verifies a TSA receipt from embedded bytes, offline", async () => {
  const mod = await freshModule();
  const original = globalThis.fetch;
  globalThis.fetch = undefined;
  try {
    mod.initModule(new Uint8Array(wasmBytes));
    const result = await mod.verifyReceipt(input("rd-tsa", { online: false }));
    assert.equal(result.exitCode, 0);
    assert.equal(result.result.status, "valid");
    const exact = (_key, value) => (typeof value === "bigint" ? JSON.rawJSON(value.toString()) : value);
    assert.equal(result.json, JSON.stringify(result.result, exact, 2) + "\n");
  } finally {
    globalThis.fetch = original;
  }
});

test("before initialization every call is an error, never a verdict", async () => {
  const mod = await freshModule();
  const result = await mod.verifyReceipt(input("rd-tsa"));
  assert.equal(result.exitCode, 2);
  assert.equal(result.result, null);
  assert.match(result.error, /not initialized/);
});

test("bad input is an error result, not an exception, and the module stays usable", async () => {
  const mod = await readyModule();
  for (const bad of [
    { receipt: "text" },
    { fileSha256: new Uint8Array(31) },
    { fileSha256: [1, 2, 3] },
    { sourceName: 7 },
    { receipt: new Uint8Array(0) },
    { tsaRoots: [{ name: "broken.pem", bytes: new TextEncoder().encode("-----BEGIN CERTIFICATE-----\nAAAA\n") }] },
  ]) {
    const result = await mod.verifyReceipt(input("rd-tsa", { ...bad, online: false }));
    assert.equal(result.exitCode, 2, JSON.stringify(Object.keys(bad)));
    assert.equal(result.result, null);
    assert.notEqual(result.error, "");
  }
  assert.equal((await mod.verifyReceipt(input("rd-tsa", { online: false }))).exitCode, 0);
});

test("without trust material a TSA receipt is untrusted, with the package's it is valid", async () => {
  const mod = await readyModule();
  const none = await mod.verifyReceipt(input("rd-tsa", { tsaRoots: undefined, tsaIntermediates: undefined }));
  assert.equal(none.exitCode, 3);
  assert.equal((await mod.verifyReceipt(input("rd-tsa"))).exitCode, 0);
});

test("a Bitcoin anchor is confirmed against two agreeing explorers, online", async () => {
  const mod = await readyModule();
  const { fetchText, seen } = recordedFetch([932897]);
  const result = await mod.verifyReceipt(input("rd-full", { fetchText, nowMs: Date.parse("2026-11-27T00:00:00Z") }));
  assert.equal(result.result.mode, "online");
  assert.ok(seen.length >= 5, "three providers, two of them in two steps");
  const bitcoin = result.result.anchor_verification.results.find((a) => a.type === "bitcoin_ots");
  assert.equal(bitcoin.state, "verified");
  assert.equal(bitcoin.block_sources.length, 3);
  assert.equal(result.exitCode, 0);
  assert.equal(result.result.status, "valid");
});

test("when no explorer answers the result is the offline result", async () => {
  const mod = await readyModule();
  const offline = await mod.verifyReceipt(input("rd-full", { online: false }));
  const refused = await mod.verifyReceipt(
    input("rd-full", { fetchText: async () => { throw new Error("network down"); } }),
  );
  assert.equal(refused.json, offline.json);
  assert.equal(refused.result.mode, "offline");
});

test("one answering explorer is not enough, and it is reported as such", async () => {
  const mod = await readyModule();
  const { fetchText } = recordedFetch([932897], { drop: (url) => !url.includes("mempool.space") });
  const result = await mod.verifyReceipt(input("rd-full", { fetchText, nowMs: Date.parse("2026-11-27T00:00:00Z") }));
  assert.equal(result.result.mode, "online");
  const bitcoin = result.result.anchor_verification.results.find((a) => a.type === "bitcoin_ots");
  assert.equal(bitcoin.reason_code, "bitcoin_single_source_only");
  assert.notEqual(result.exitCode, 0);
});

test("explorers that contradict each other settle nothing", async () => {
  const mod = await readyModule();
  const { fetchText } = recordedFetch([932897], {
    alter: (url, body) => (url.includes("blockchain.info") ? body.replace(/[0-9a-f]{64}/g, "0".repeat(64)) : body),
  });
  const result = await mod.verifyReceipt(input("rd-full", { fetchText, nowMs: Date.parse("2026-11-27T00:00:00Z") }));
  const bitcoin = result.result.anchor_verification.results.find((a) => a.type === "bitcoin_ots");
  assert.notEqual(bitcoin.state, "verified");
  assert.notEqual(result.exitCode, 0);
});

test("a header that is not the proof's is a refuted anchor, never a valid receipt", async () => {
  const mod = await readyModule();
  const { fetchText } = recordedFetch([932897], {
    alter: (_url, body) => body.replace(/"merkle_root":"[0-9a-f]{64}"/, `"merkle_root":"${"1".repeat(64)}"`)
      .replace(/"mrkl_root":"[0-9a-f]{64}"/, `"mrkl_root":"${"1".repeat(64)}"`),
  });
  const result = await mod.verifyReceipt(input("rd-full", { fetchText, nowMs: Date.parse("2026-11-27T00:00:00Z") }));
  assert.notEqual(result.exitCode, 0);
  const bitcoin = result.result.anchor_verification.results.find((a) => a.type === "bitcoin_ots");
  assert.equal(bitcoin.reason_code, "bitcoin_merkle_root_mismatch");
});

test("two verifications in flight at once do not see each other's lookups", async () => {
  const mod = await readyModule();
  const slow = (inner) => async (url, timeout) => {
    await new Promise((resolve) => setTimeout(resolve, 5));
    return inner(url, timeout);
  };
  const a = recordedFetch([932897]);
  const b = recordedFetch([933000]);
  const when = { nowMs: Date.parse("2026-11-27T00:00:00Z") };
  const [first, second] = await Promise.all([
    mod.verifyReceipt(input("rd-full", { fetchText: slow(a.fetchText), ...when })),
    mod.verifyReceipt(input("rd2-full", { fetchText: slow(b.fetchText), ...when })),
  ]);
  const alone = await mod.verifyReceipt(input("rd-full", { fetchText: recordedFetch([932897]).fetchText, ...when }));
  assert.equal(first.json, alone.json);
  assert.equal(second.result.mode, "online");
  assert.ok(a.seen.every((url) => !url.includes("933000")) && b.seen.every((url) => !url.includes("932897")));
});

test("the corpus carries the recorded block responses", () => {
  assert.ok(existsSync(join(corpus, "bitcoin", "932897.json")));
});

