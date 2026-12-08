// Helpers shared by the tests of the shipped artifact.

import { createHash } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

export const root = new URL("../../", import.meta.url).pathname;
// The artifact directory the preparation step built into (tests/harness passes it).
export const dist = process.env.ATL_DIST_DIR ?? join(root, "dist");
export const wasmPath = join(dist, "atl_verify.wasm");
export const mjsPath = join(dist, "atl_verify.mjs");
export const corpus = join(root, "tests/corpus");
export const wasmBytes = readFileSync(wasmPath);

let instances = 0;
/** The shipped module as delivered, with its own instance state: what a page imports. */
export async function deliveredModule() {
  instances += 1;
  return import(`${mjsPath}?instance=${instances}`);
}

/**
 * A fresh copy of the shipped module's text with one line added that exports the instance's
 * `Verification` class as `__Verification`, so that tests can make the instance fail. The
 * delivered module exports no such thing (the test of its exports uses `deliveredModule`).
 */
export async function freshModule() {
  instances += 1;
  const text = `${readFileSync(mjsPath, "utf8")}\n// instance ${instances}\nexport { Verification as __Verification };\n`;
  return import(`data:text/javascript;base64,${Buffer.from(text).toString("base64")}`);
}

export async function readyModule() {
  const mod = await freshModule();
  mod.initModule(wasmBytes);
  return mod;
}

export function sample(id) {
  return {
    receipt: new Uint8Array(readFileSync(join(corpus, id, "receipt.atl"))),
    source: readFileSync(join(corpus, id, "source.bin")),
  };
}

export function trustFiles(sub) {
  const dir = join(corpus, "trust", sub);
  return readdirSync(dir).sort().map((name) => ({ name, bytes: new Uint8Array(readFileSync(join(dir, name))) }));
}

export function input(id, extra = {}) {
  const { receipt, source } = sample(id);
  return {
    receipt,
    fileSha256: new Uint8Array(createHash("sha256").update(source).digest()),
    sourceName: "source.bin",
    receiptName: "receipt.atl",
    tsaRoots: trustFiles("roots"),
    tsaIntermediates: trustFiles("intermediates"),
    ...extra,
  };
}

/** A fetchText answering from the recorded block-explorer responses of one height. */
export function recordedFetch(heights, { drop = () => false, alter = (_url, body) => body } = {}) {
  const responses = new Map();
  for (const height of heights) {
    const file = join(corpus, "bitcoin", `${height}.json`);
    for (const [url, body] of Object.entries(JSON.parse(readFileSync(file, "utf8")))) responses.set(url, body);
  }
  const seen = [];
  const fetchText = async (url) => {
    seen.push(url);
    if (drop(url) || !responses.has(url)) throw new Error("HTTP status 404");
    return alter(url, responses.get(url));
  };
  return { fetchText, seen };
}


/** The key that signed the corpus case `log-key`, as `--log-key` takes it. */
export const signingKey = readFileSync(join(corpus, "log-key", "key.txt"), "utf8").trim();

/** A well-formed key that signed nothing here. */
export const foreignKey = "base64:11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";

/** The workspace version, which is also the version of the module. */
export const workspaceVersion = /\[workspace\.package\]\s*version = "([^"]+)"/.exec(
  readFileSync(join(root, "..", "Cargo.toml"), "utf8"),
)[1];
