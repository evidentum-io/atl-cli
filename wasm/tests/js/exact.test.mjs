// Tests of the shipped artifact: dist/atl_verify.wasm and dist/atl_verify.mjs, as a page uses them.
// Run by tests/js.rs after it has built the artifact (module.test.mjs, exact.test.mjs).

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";

import { corpus, deliveredModule, freshModule, input, mjsPath, readyModule, recordedFetch, wasmBytes } from "./support.mjs";

/** The receipt of `id` as text with `edit` applied, as bytes. */
function editedReceipt(id, edit) {
  return new TextEncoder().encode(edit(readFileSync(join(corpus, id, "receipt.atl"), "utf8")));
}

test("integers beyond 2^53 reach `result` exactly, as they are in `json`", async () => {
  const mod = await readyModule();
  const receipt = editedReceipt("rd-tsa", (text) =>
    text
      .replace('"timestamp": "2026-01-19T04:45:00+00:00"', '"timestamp": "2026-01-19T04:45:00.000000001+00:00"')
      .replace(/"token_der": "base64:MIIY/, '"token_der": "base64:MIIX'),
  );
  const result = await mod.verifyReceipt(input("rd-tsa", { receipt, online: false }));
  assert.match(result.json, /"claimed_timestamp_nanos": 1768797900000000001/);
  const anchor = result.result.anchor_verification.results[0];
  assert.equal(anchor.claimed_timestamp_nanos, 1768797900000000001n);
  assert.equal(result.result.verification.entry_id, JSON.parse(result.json).verification.entry_id);
});

test("should_fail_every_later_call_after_instance_failure", async () => {
  const mod = await readyModule();
  const { poll, free } = mod.__Verification.prototype;
  let trapped;
  try {
    mod.__Verification.prototype.poll = () => {
      throw new WebAssembly.RuntimeError("unreachable");
    };
    mod.__Verification.prototype.free = () => {
      throw new Error("borrowed value still in use");
    };
    trapped = await mod.verifyReceipt(input("rd-tsa", { online: false }));
    assert.equal(trapped.exitCode, 2);
    assert.match(trapped.error, /^the module failed: .*unreachable.*; reload the page$/);
    assert.equal(trapped.json, "");
    assert.equal(trapped.result, null);
  } finally {
    mod.__Verification.prototype.poll = poll;
    mod.__Verification.prototype.free = free;
  }
  const after = await mod.verifyReceipt(input("rd-tsa", { online: false }));
  assert.equal(after.exitCode, 2, "a failed instance is not used again");
  assert.equal(after.json, "");
  assert.equal(after.error, trapped.error);
  assert.throws(() => mod.initModule(wasmBytes), /reload/, "initializing again does not revive it");
  assert.equal((await mod.verifyReceipt(input("rd-tsa", { online: false }))).exitCode, 2);
});

test("a verification already in flight when another traps ends in an error too", async () => {
  const mod = await readyModule();
  const { poll } = mod.__Verification.prototype;
  let release;
  const gate = new Promise((resolve) => (release = resolve));
  const { fetchText } = recordedFetch([932897]);
  const slow = async (url) => {
    await gate;
    return fetchText(url);
  };
  const pending = mod.verifyReceipt(input("rd-full", { fetchText: slow, nowMs: Date.parse("2026-11-27T00:00:00Z") }));
  try {
    mod.__Verification.prototype.poll = () => {
      throw new WebAssembly.RuntimeError("unreachable");
    };
    assert.equal((await mod.verifyReceipt(input("rd-tsa", { online: false }))).exitCode, 2);
  } finally {
    mod.__Verification.prototype.poll = poll;
  }
  release();
  const result = await pending;
  assert.equal(result.exitCode, 2);
  assert.equal(result.result, null);
});

test("a receipt with 513 Bitcoin anchors and no network still gets its offline verdict", async () => {
  const mod = await readyModule();
  const receipt = editedReceipt("rd-full", (text) => {
    const parsed = JSON.parse(text, (_k, v, c) => (typeof v === "number" ? JSON.rawJSON(c.source) : v));
    const bitcoin = parsed.anchors.find((a) => a.type === "bitcoin_ots");
    parsed.anchors = [...parsed.anchors, ...Array.from({ length: 512 }, () => bitcoin)];
    return JSON.stringify(parsed);
  });
  const refuse = async () => {
    throw new Error("network down");
  };
  const online = await mod.verifyReceipt(input("rd-full", { receipt, fetchText: refuse }));
  const offline = await mod.verifyReceipt(input("rd-full", { receipt, online: false }));
  assert.equal(online.exitCode, offline.exitCode);
  assert.equal(online.json, offline.json);
  assert.notEqual(online.exitCode, 2);
});

test("an explorer's failure reads as it does in atl-cli, byte for byte", async () => {
  const mod = await readyModule();
  const { fetchText } = recordedFetch([932897]);
  const responses = {
    "https://blockstream.info/api/block-height/932897": 429,
    "https://blockchain.info/block-height/932897?format=json": 503,
  };
  const failing = async (url, timeoutMs) => {
    if (url in responses) {
      globalThis.fetch = async () => new Response("", { status: responses[url] });
      try {
        return await mod.defaultFetchText(url, timeoutMs);
      } finally {
        delete globalThis.fetch;
      }
    }
    if (url.includes("mempool.space")) return fetchText(url);
    throw new Error("unreachable host");
  };
  const result = await mod.verifyReceipt(input("rd-full", { fetchText: failing, nowMs: Date.parse("2026-11-27T00:00:00Z") }));
  const bitcoin = result.result.anchor_verification.results.find((a) => a.type === "bitcoin_ots");
  assert.match(bitcoin.error, /blockstream\.info: HTTP status error: HTTP status client error \(429 Too Many Requests\) for url \(https:\/\/blockstream\.info\/api\/block-height\/932897\)/);
  assert.match(bitcoin.error, /blockchain\.info: HTTP status error: HTTP status server error \(503 Service Unavailable\) for url \(https:\/\/blockchain\.info\/block-height\/932897\?format=json\)/);
});

test("a transport failure and an undecodable body read as reqwest's do", async () => {
  const mod = await readyModule();
  const refuse = async (url) => {
    if (url.includes("mempool.space/api/block-height")) return "not a hash";
    throw new Error("socket hang up");
  };
  const result = await mod.verifyReceipt(input("rd-full", { fetchText: refuse, nowMs: Date.parse("2026-11-27T00:00:00Z") }));
  assert.equal(result.result.mode, "offline");
  const unreadable = async (url) => {
    if (url.includes("blockchain.info")) return "<html>";
    throw new Error("socket hang up");
  };
  const second = await mod.verifyReceipt(input("rd-full", { fetchText: unreadable, nowMs: Date.parse("2026-11-27T00:00:00Z") }));
  assert.equal(second.result.mode, "offline");
});

test("the delivered module has no way to load its own file, and nothing but three functions to use", async () => {
  const mod = await deliveredModule();
  assert.equal(mod.default, undefined);
  assert.equal(mod.initSync, undefined);
  const source = readFileSync(mjsPath, "utf8");
  assert.doesNotMatch(source, /import\.meta|instantiateStreaming|__wbg_init|__wbg_load/);
  // The glue's classes drive the instance without the wrapper's failure handling and request
  // order, so they are not exported.
  assert.deepEqual(Object.keys(mod).sort(), ["defaultFetchText", "initModule", "verifyReceipt"]);
  assert.doesNotMatch(source, /^export class /m);
});

test("a verification that finishes after another call retired the instance does not return its verdict", async () => {
  const mod = await readyModule();
  const { poll } = mod.__Verification.prototype;
  let calls = 0;
  mod.__Verification.prototype.poll = function patched(...args) {
    calls += 1;
    if (calls === 2) throw new WebAssembly.RuntimeError("unreachable");
    return poll.apply(this, args);
  };
  try {
    const first = mod.verifyReceipt(input("rd-tsa", { online: false }));
    const second = mod.verifyReceipt(input("rd-tsa", { online: false }));
    const [a, b] = await Promise.all([first, second]);
    assert.equal(b.exitCode, 2);
    assert.equal(a.exitCode, 2, "the first call's verdict is not handed out from a retired instance");
    assert.equal(a.result, null);
  } finally {
    mod.__Verification.prototype.poll = poll;
  }
});

test("a failure to release the verification is this call's error, not a verdict", async () => {
  const mod = await readyModule();
  const { free } = mod.__Verification.prototype;
  mod.__Verification.prototype.free = () => {
    throw new Error("borrowed value still in use");
  };
  try {
    const result = await mod.verifyReceipt(input("rd-tsa", { online: false }));
    assert.equal(result.exitCode, 2);
    assert.match(result.error, /borrowed value/);
    assert.equal(result.json, "");
  } finally {
    mod.__Verification.prototype.free = free;
  }
});

test("should_refuse_init_without_json_source_text", async () => {
  const mod = await freshModule();
  const parse = JSON.parse;
  JSON.parse = (text, reviver) => parse(text, reviver === undefined ? undefined : (key, value) => reviver(key, value));
  try {
    assert.throws(() => mod.initModule(wasmBytes), /Chrome or Edge 114, Firefox 135 or Safari 18\.4/);
  } finally {
    JSON.parse = parse;
  }
  // The refusal does not retire the module for a browser that can.
  mod.initModule(wasmBytes);
  assert.equal((await mod.verifyReceipt(input("rd-tsa", { online: false }))).exitCode, 0);
});

test("through the shipped fetch, explorers that all refuse give the offline result", async () => {
  const mod = await readyModule();
  const offline = await mod.verifyReceipt(input("rd-full", { online: false }));
  const original = globalThis.fetch;
  try {
    for (const stub of [
      async () => {
        throw new TypeError("fetch failed");
      },
      async () => new Response("slow down", { status: 429 }),
      async () => new Response("down", { status: 503 }),
      async () => new Response("<html>", { status: 200 }),
    ]) {
      globalThis.fetch = stub;
      const result = await mod.verifyReceipt(input("rd-full", { nowMs: Date.parse("2026-11-27T00:00:00Z") }));
      assert.equal(result.json, offline.json);
      assert.equal(result.exitCode, offline.exitCode);
    }
  } finally {
    globalThis.fetch = original;
  }
});

test("a JSON body that cannot be read at all reads as reqwest's JSON error", async () => {
  const mod = await readyModule();
  const { fetchText } = recordedFetch([932897]);
  const original = globalThis.fetch;
  globalThis.fetch = async (url) => {
    if (url.startsWith("https://blockchain.info/")) {
      return { ok: true, status: 200, text: async () => { throw new TypeError("terminated"); } };
    }
    if (url.includes("blockstream.info")) return new Response(await fetchText(url), { status: 200 });
    throw new TypeError("fetch failed");
  };
  try {
    const result = await mod.verifyReceipt(input("rd-full", { nowMs: Date.parse("2026-11-27T00:00:00Z") }));
    const error = result.result.anchor_verification.results.find((a) => a.type === "bitcoin_ots").error ?? "";
    assert.match(error, /blockchain\.info: JSON error: error decoding response body/);
  } finally {
    globalThis.fetch = original;
  }
});

test("a body that cannot be read is worded by the phase it was read in, as reqwest's callers word it", async () => {
  const mod = await readyModule();
  const { fetchText } = recordedFetch([932897]);
  const unreadable = { ok: true, status: 200, text: async () => { throw new TypeError("terminated"); } };
  const original = globalThis.fetch;
  globalThis.fetch = async (url) => {
    // The hash step of blockstream and the JSON step of mempool cannot be read; blockchain.info
    // answers, so that the run stays online and says why the others did not answer.
    if (url === "https://blockstream.info/api/block-height/932897") return unreadable;
    if (url.startsWith("https://mempool.space/api/block/")) return unreadable;
    return new Response(await fetchText(url), { status: 200 });
  };
  try {
    const result = await mod.verifyReceipt(input("rd-full", { nowMs: Date.parse("2026-11-27T00:00:00Z") }));
    const error = result.result.anchor_verification.results.find((a) => a.type === "bitcoin_ots").error ?? "";
    assert.match(error, /blockstream\.info: Read error: error decoding response body/);
    assert.match(error, /mempool\.space: JSON error: error decoding response body/);
  } finally {
    globalThis.fetch = original;
  }
});

test("a proof whose chain ends in a digest that is not 32 bytes is rejected, with the explorers agreeing", async () => {
  const mod = await readyModule();
  const receipt = editedReceipt("rd-full", (text) => {
    const parsed = JSON.parse(text, (_k, v, c) => (typeof v === "number" ? JSON.rawJSON(c.source) : v));
    const anchor = parsed.anchors.find((a) => a.type === "bitcoin_ots");
    const bytes = Buffer.from(anchor.ots_proof.replace(/^base64:/, ""), "base64");
    const at = bytes.indexOf(Buffer.from("0588960d73d71901", "hex"));
    const extra = Buffer.concat([bytes.subarray(0, at - 1), Buffer.from([0xf0, 0x01, 0xaa]), bytes.subarray(at - 1)]);
    anchor.ots_proof = `base64:${extra.toString("base64")}`;
    return JSON.stringify(parsed);
  });
  const { fetchText } = recordedFetch([932897]);
  const result = await mod.verifyReceipt(input("rd-full", { receipt, fetchText, nowMs: Date.parse("2026-11-27T00:00:00Z") }));
  const anchor = result.result.anchor_verification.results.find((a) => a.type === "bitcoin_ots");
  assert.equal(anchor.state, "refuted");
  assert.equal(anchor.reason_code, "bitcoin_ots_proof_invalid");
  assert.match(anchor.error, /ends in a digest of 33 bytes, not the 32-byte Merkle root/);
  assert.notEqual(result.exitCode, 0);
  assert.equal(result.result.status === "valid", false);
});

test("mempool.space is started first, then blockchain.info and blockstream.info; nobody waits for anybody", async () => {
  const mod = await readyModule();
  const { fetchText } = recordedFetch([932897]);
  const started = [];
  let releaseBlockchain;
  const held = new Promise((resolve) => (releaseBlockchain = resolve));
  const watched = async (url) => {
    started.push(url);
    // blockchain.info is slow: its answer is held until the test lets it go.
    if (url.startsWith("https://blockchain.info/")) await held;
    else await new Promise((resolve) => setTimeout(resolve, 10));
    return fetchText(url);
  };
  const running = mod.verifyReceipt(input("rd-full", { fetchText: watched, nowMs: Date.parse("2026-11-27T00:00:00Z") }));
  const hosts = () => started.map((url) => new URL(url).hostname);
  // The first three GETs, in a fixed order of explorers.
  assert.deepEqual(hosts().slice(0, 3), ["mempool.space", "blockchain.info", "blockstream.info"]);
  // While blockchain.info is still silent, each of the other two sources goes on to its second
  // step as soon as its own first step has answered.
  for (let waited = 0; waited < 200 && !started.some((url) => url.startsWith("https://mempool.space/api/block/")); waited += 1) {
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  assert.ok(started.some((url) => url.startsWith("https://mempool.space/api/block/")), started.join(" "));
  assert.ok(started.some((url) => url.startsWith("https://blockstream.info/api/block/")), started.join(" "));
  releaseBlockchain();
  const result = await running;
  const anchor = result.result.anchor_verification.results.find((a) => a.type === "bitcoin_ots");
  assert.deepEqual(anchor.block_sources.map((s) => s.source), ["blockstream.info", "mempool.space", "blockchain.info"]);
  assert.equal(result.exitCode, 0);
});


test("a file name that holds a diagnostic's phrase is left as it is, and so is a second anchor's number", async () => {
  const mod = await readyModule();
  const receipt = editedReceipt("rd-full", (text) => {
    const parsed = JSON.parse(text, (_k, v, c) => (typeof v === "number" ? JSON.rawJSON(c.source) : v));
    const anchor = parsed.anchors.find((a) => a.type === "bitcoin_ots");
    const bytes = Buffer.from(anchor.ots_proof.replace(/^base64:/, ""), "base64");
    const withVersion = (version) =>
      `base64:${Buffer.concat([bytes.subarray(0, 31), Buffer.from(version), bytes.subarray(32)]).toString("base64")}`;
    // 4294967297 and 18446744073709551615: two different numbers beyond 32 bits.
    anchor.ots_proof = withVersion([0x81, 0x80, 0x80, 0x80, 0x10]);
    parsed.anchors.push({ ...anchor, ots_proof: withVersion([0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]) });
    return JSON.stringify(parsed);
  });
  const name = "unsupported OTS version: 4294967295 (only 4294967294 (only.bin";
  const result = await mod.verifyReceipt(input("rd-full", { receipt, sourceName: name, online: false }));
  assert.equal(result.result.source_file, name);
  const errors = result.result.anchor_verification.results.filter((a) => a.type === "bitcoin_ots").map((a) => a.error);
  assert.match(errors[0], /unsupported OTS version: 4294967297 \(only/);
  assert.match(errors[1], /unsupported OTS version: 18446744073709551615 \(only/);
});

test("a reason phrase the server sent reads as reqwest prints it; a canonical or empty one reads canonically", async () => {
  const mod = await readyModule();
  const wording = async (init) => {
    const original = globalThis.fetch;
    globalThis.fetch = async () => new Response("", init);
    try {
      await mod.defaultFetchText("https://example.test/x", 1000);
      return "";
    } catch (error) {
      return error.message;
    } finally {
      globalThis.fetch = original;
    }
  };
  const own = await wording({ status: 503, statusText: "Backend Fetch Failed" });
  assert.equal(own, "HTTP status error: HTTP status server error (503 Backend Fetch Failed) for url (https://example.test/x)");
  assert.match(await wording({ status: 503, statusText: "Service Unavailable" }), /\(503 Service Unavailable\)/);
  assert.match(await wording({ status: 503, statusText: "" }), /\(503 Service Unavailable\)/);
  assert.match(await wording({ status: 429 }), /\(429 Too Many Requests\)/);
  assert.match(await wording({ status: 499, statusText: "" }), /\(499 <unknown status code>\)/);
  assert.match(await wording({ status: 499, statusText: 'odd "one"' }), /\(499 odd \\"one\\"\)/);
});

test("a JSON answer with bytes that are not UTF-8 is not counted, as atl-cli does not count it", async () => {
  const mod = await readyModule();
  const { fetchText } = recordedFetch([932897]);
  const original = globalThis.fetch;
  globalThis.fetch = async (url) => {
    const body = await fetchText(url);
    if (!url.startsWith("https://blockchain.info/")) return new Response(body, { status: 200 });
    // The same header, with an extra field whose string holds the byte 0xff.
    const spoiled = Buffer.concat([Buffer.from(body.replace(/}\s*$/, ',"x":"')), Buffer.from([0xff]), Buffer.from('"}')]);
    return new Response(spoiled, { status: 200 });
  };
  try {
    const result = await mod.verifyReceipt(input("rd-full", { nowMs: Date.parse("2026-11-27T00:00:00Z") }));
    const anchor = result.result.anchor_verification.results.find((a) => a.type === "bitcoin_ots");
    assert.deepEqual(anchor.block_sources.map((s) => s.source), ["blockstream.info", "mempool.space"]);
    assert.equal(result.exitCode, 0);
  } finally {
    globalThis.fetch = original;
  }
});

test("a server's reason phrase that looks like a rewritten diagnostic is not rewritten in another anchor", async () => {
  const mod = await readyModule();
  const receipt = editedReceipt("rd-full", (text) => {
    const parsed = JSON.parse(text, (_k, v, c) => (typeof v === "number" ? JSON.rawJSON(c.source) : v));
    const anchor = parsed.anchors.find((a) => a.type === "bitcoin_ots");
    const bytes = Buffer.from(anchor.ots_proof.replace(/^base64:/, ""), "base64");
    const second = { ...anchor };
    // The first Bitcoin anchor needs a rewritten proof (4294967297); the second reads as it is.
    anchor.ots_proof = `base64:${Buffer.concat([bytes.subarray(0, 31), Buffer.from([0x81, 0x80, 0x80, 0x80, 0x10]), bytes.subarray(32)]).toString("base64")}`;
    parsed.anchors.push(second);
    return JSON.stringify(parsed);
  });
  const { fetchText } = recordedFetch([932897]);
  const original = globalThis.fetch;
  globalThis.fetch = async (url) => {
    if (url.includes("mempool.space")) return new Response(await fetchText(url), { status: 200 });
    if (url.includes("blockstream.info")) {
      return new Response("", { status: 503, statusText: "unsupported OTS version: 4294967295 (only" });
    }
    return new Response("", { status: 404 });
  };
  try {
    const result = await mod.verifyReceipt(input("rd-full", { receipt, nowMs: Date.parse("2026-11-27T00:00:00Z") }));
    const [first, second] = result.result.anchor_verification.results.filter((a) => a.type === "bitcoin_ots");
    assert.match(first.error, /unsupported OTS version: 4294967297 \(only/);
    assert.match(second.error, /\(503 unsupported OTS version: 4294967295 \(only\)/);
    assert.match(result.json, /\(503 unsupported OTS version: 4294967295 \(only\)/);
  } finally {
    globalThis.fetch = original;
  }
});

test("a byte order mark in an explorer's JSON answer is a refused answer, as atl-cli's parser refuses it", async () => {
  const mod = await readyModule();
  const { fetchText } = recordedFetch([932897]);
  const original = globalThis.fetch;
  globalThis.fetch = async (url) => {
    const body = await fetchText(url);
    if (!url.startsWith("https://mempool.space/api/block/")) return new Response(body, { status: 200 });
    return new Response(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(body)]), { status: 200 });
  };
  try {
    const result = await mod.verifyReceipt(input("rd-full", { nowMs: Date.parse("2026-11-27T00:00:00Z") }));
    const anchor = result.result.anchor_verification.results.find((a) => a.type === "bitcoin_ots");
    assert.deepEqual(anchor.block_sources.map((s) => s.source), ["blockstream.info", "blockchain.info"]);
  } finally {
    globalThis.fetch = original;
  }
});

test("a byte order mark in the hash answer is part of the text, as reqwest without charset keeps it", async () => {
  const mod = await readyModule();
  const { fetchText } = recordedFetch([932897]);
  const original = globalThis.fetch;
  globalThis.fetch = async (url) => {
    const body = await fetchText(url);
    if (url !== "https://mempool.space/api/block-height/932897") return new Response(body, { status: 200 });
    return new Response(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(body)]), { status: 200 });
  };
  try {
    const result = await mod.verifyReceipt(input("rd-full", { nowMs: Date.parse("2026-11-27T00:00:00Z") }));
    const anchor = result.result.anchor_verification.results.find((a) => a.type === "bitcoin_ots");
    // The hash is no longer 64 hex characters, so mempool.space does not answer.
    assert.deepEqual(anchor.block_sources.map((s) => s.source), ["blockstream.info", "blockchain.info"]);
  } finally {
    globalThis.fetch = original;
  }
});

test("a request that never settles is a transport failure after its deadline, and the run still ends", async (context) => {
  const mod = await readyModule();
  context.mock.timers.enable({ apis: ["setTimeout"] });
  const hang = () => new Promise(() => {});
  const running = mod.verifyReceipt(input("rd-full", { fetchText: hang, nowMs: Date.parse("2026-11-27T00:00:00Z") }));
  await new Promise((resolve) => setImmediate(resolve));
  context.mock.timers.tick(10_000);
  const result = await running;
  context.mock.timers.reset();
  const offline = await mod.verifyReceipt(input("rd-full", { online: false }));
  assert.equal(result.json, offline.json);
});

test("one source failing at its second request leaves the same result as failing at its first, with a different trace", async () => {
  const mod = await readyModule();
  const run = async (failure) => {
    const { fetchText } = recordedFetch([932897]);
    const started = [];
    const watched = async (url) => {
      started.push(url);
      if (failure(url)) throw new Error("socket hang up");
      return fetchText(url);
    };
    const result = await mod.verifyReceipt(input("rd-full", { fetchText: watched, nowMs: Date.parse("2026-11-27T00:00:00Z") }));
    return { result, started };
  };
  const atSecond = await run((url) => url.startsWith("https://blockstream.info/api/block/"));
  const atFirst = await run((url) => url === "https://blockstream.info/api/block-height/932897");
  // The two answering sources decide; what the third did before failing leaves no trace in the result.
  assert.equal(atSecond.result.json, atFirst.result.json);
  assert.deepEqual(
    atSecond.result.result.anchor_verification.results.find((a) => a.type === "bitcoin_ots").block_sources.map((s) => s.source),
    ["mempool.space", "blockchain.info"],
  );
  // The traces differ as the failures do: the second asks for the block, the first never gets that far.
  assert.ok(atSecond.started.some((url) => url.startsWith("https://blockstream.info/api/block/")));
  assert.ok(!atFirst.started.some((url) => url.startsWith("https://blockstream.info/api/block/")));
});
