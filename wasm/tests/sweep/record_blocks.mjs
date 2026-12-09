// Records the block-explorer responses the module asks for, per block height, into
// tests/corpus/bitcoin/<height>.json ({ url: body }). The recorded files let the tests run the
// online path without a network. Run: node tests/sweep/record_blocks.mjs

import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const root = new URL("../../", import.meta.url).pathname;
const dist = process.env.ATL_DIST_DIR ?? join(root, "dist");
const { initModule, verifyReceipt, defaultFetchText } = await import(join(dist, "atl_verify.mjs"));
initModule(readFileSync(join(dist, "atl_verify.wasm")));

const corpus = join(root, "tests/corpus");
const out = join(corpus, "bitcoin");
mkdirSync(out, { recursive: true });

// One receipt per distinct block height.
const bases = { 932897: "rd-full", 933000: "rd2-full" };

/** blockchain.info answers with the whole block, transactions included; keep what the lookup reads. */
function trimmed(url, body) {
  if (!url.includes("blockchain.info")) return body;
  const block = JSON.parse(body).blocks[0];
  const keep = { height: block.height, time: block.time, hash: block.hash, mrkl_root: block.mrkl_root };
  return JSON.stringify({ blocks: [keep] });
}

async function record(id) {
  const recorded = {};
  const source = readFileSync(join(corpus, id, "source.bin"));
  const result = await verifyReceipt({
    receipt: new Uint8Array(readFileSync(join(corpus, id, "receipt.atl"))),
    fileSha256: new Uint8Array(createHash("sha256").update(source).digest()),
    sourceName: "source.bin",
    receiptName: "receipt.atl",
    online: true,
    fetchText: async (url, timeoutMs) => {
      const body = await defaultFetchText(url, timeoutMs);
      recorded[url] = trimmed(url, body);
      return body;
    },
  });
  return { recorded, result };
}

for (const [height, id] of Object.entries(bases)) {
  let attempt = { recorded: {} };
  // The three explorers do not always all answer; ask again until they do.
  for (let tries = 0; tries < 5 && Object.keys(attempt.recorded).length < 5; tries += 1) {
    attempt = await record(id);
  }
  writeFileSync(join(out, `${height}.json`), `${JSON.stringify(attempt.recorded, null, 2)}\n`);
  console.log(height, id, Object.keys(attempt.recorded).length, "responses; exit code", attempt.result.exitCode);
}
