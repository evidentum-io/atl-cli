# atl-verify-wasm

The single-receipt check of `atl-cli verify` in the browser: a WebAssembly module that verifies one
ATL receipt against the SHA-256 of one file and returns what `atl-cli verify --json` returns for the
same inputs, including the checkpoint signature under a pinned `--log-key` and the `method` object.
It is a member of the `atl-cli` workspace (`wasm/`, with `wasm/logic/`), built from the sources of
the same commit. `dist/atl_verify.wasm`, `dist/atl_verify.mjs` and `dist/SHA256SUMS` are published
in this repository; a release tag carries the bytes of that release.

- **Identity with `atl-cli`:** the verdict logic is not rewritten. `logic/` compiles `src/error.rs`,
  `src/verify/*` and `src/output/json.rs` of this repository unchanged, by path, on top of the
  `atl-core` that `Cargo.lock` pins. The module reports `method.verifier` as `atl-cli/<version>`,
  the version of the workspace.
- **Scope:** one receipt and one file per call (the single-file mode of the command line). Batch
  mode is not in the module; a page that has two receipts calls it twice.
- **Toolchain:** the module is built with Rust 1.96.0 (`rust-toolchain.toml` of this directory, edition
  2024). That file does not affect the command line, which is built with the toolchain of the
  repository root.

## What differs from the command line

| atl-cli | here | why |
|---|---|---|
| reads the receipt and the file from disk, hashes the file | receipt bytes and the file's SHA-256 are arguments | a page has no file system; `WebCrypto` hashes the file |
| `--tsa-trust-store <dir>`, `--tsa-intermediates <dir>` | the same files, passed by name and content (`TrustMaterial`) | same loading rules (hidden names skipped, name order, PEM/DER detection, an empty role is an error) |
| `reqwest` block-explorer client | `logic/src/net/bitcoin.rs`: same providers, URLs, response validation and agreement rule; the HTTP GET is done by the host | `reqwest`/`tokio`/`Instant` do not run in a browser |
| connectivity probe, then online or offline | the page says whether the network is allowed; if no explorer returned a header for any height, the result is the offline result and says `"mode": "offline"` | without a network the result is that of `--offline` |
| `println!` of the JSON | captured into a string | the JSON is byte for byte what the command prints |
| `--log-key <KEY>` | `logKey`, the same text, parsed by the same `parse_log_key` | the checkpoint signature is checked under it exactly as on the command line |

The module has no clock, no random source and no network access. Its only imports are the
`wasm-bindgen` glue (checked by `tests/js/module.test.mjs`). The block lookup is a state machine
(`src/machine.rs`): the module queues the URLs it needs, the JS wrapper performs the GETs and hands
the bodies back, and the module classifies them. Everything from the page to the module is a
synchronous call, so a failure inside the module is an exception the wrapper turns into an error
result.

## Use

```js
import { initModule, verifyReceipt } from "./atl_verify.mjs";

initModule(wasmBytes);                      // Uint8Array embedded in the page; no fetch of the module
const r = await verifyReceipt({
  receipt,                                   // Uint8Array, the .atl file
  fileSha256,                                // Uint8Array(32), from crypto.subtle.digest
  sourceName: "record.json",                 // shown as source_file
  receiptName: "record.json.atl",            // shown as receipt_file
  logKey: "base64:...",                      // the log operator's key, as --log-key takes it (omit: no signature check)
  tsaRoots:  [{ name: "root.pem", bytes }],  // the files of --tsa-trust-store (omit if there are none)
  tsaIntermediates: [{ name: "i.pem", bytes }],
  online: true,                              // allow the Bitcoin block lookup (default true)
});
// r = { exitCode, json, result, error }; integers in `result` beyond 2^53 are BigInt, exact
```

The input has exactly these fields (`receipt`, `fileSha256`, `sourceName`, `receiptName` are
required); any other field, or a field of the wrong type, ends in exit code 2 with
`invalid input: <field>: <rule>` and the instance is not called. An optional field that is `null` or
`undefined` is not set. `logKey` is checked by the code of the command line (`parse_log_key`): a key
it refuses ends in exit code 2 with its text. A receipt over 10 MiB or not UTF-8 ends in exit code 2
with the command line's own error; any other receipt text goes to the same parse as the command
line's, with the same outcome.

`exitCode` is `atl-cli`'s: 0 valid, 1 invalid, 2 error, 3 untrusted. `json` is the document
`atl-cli verify --json` prints and `result` its parse. On exit code 2 there is no verdict, only
`error`; the promise never rejects and a trap or any other failure is exit code 2, never VALID. After
any failure inside the instance it is retired for good: later and in-flight calls end with an error
(`reload the page`), and `initModule` does not revive it. The module can only be initialized from
bytes; the glue's initializers that fetch a `.wasm` file are removed at build time.

The wrapper's default GET is `fetch` with a timeout, no credentials and no referrer; pass `fetchText`
to replace it (a worker, a proxy). Under a CSP the page needs `'wasm-unsafe-eval'` and, for the lookup,
`connect-src` for `blockstream.info`, `mempool.space` and `blockchain.info`.

## Build

`./build.sh` (from any directory) builds `dist/atl_verify.wasm`, `dist/atl_verify.mjs` and
`dist/SHA256SUMS`, or `$DIST_DIR/...`. Build output goes to `$CARGO_TARGET_DIR` (default: `target` of
the workspace). Pinned: toolchain (`rust-toolchain.toml`), `Cargo.lock`, `wasm-bindgen-cli` and
`wasm-opt` (versions in `pins.env`, installed by the script into `$ATL_WASM_TOOLS_DIR`, default
`.tools/`), and `--remap-path-prefix` for every absolute path. The script stops without writing
anything if the toolchain, `wasm-bindgen` or `wasm-opt` is not the pinned version or the glue is not
shaped as `js/assemble.mjs` expects. It replaces only the three files it produces; anything else in
the output directory stays.

`SHA256SUMS` has two lines, in this order: the SHA-256 of `atl_verify.wasm` and of
`atl_verify.mjs`. Building twice, each time from empty target and output directories, gives the same
bytes (`tests/reproducible.sh`). The reference bytes are those the CI job `wasm` builds; the
committed `dist/` must equal them, or the job fails.

`dist/atl_verify.mjs` (the generated `wasm-bindgen` glue and the wrapper in one file, as one HTML file
embeds it) is build output, pinned by `dist/SHA256SUMS` and by the two-build comparison. The
500-line limit of the project applies to the hand-written sources, tests and scripts; the generated
file is not counted.

## Tests

```sh
cargo fmt -p atl-verify-wasm -p atl-cli-logic --check
cargo clippy -p atl-verify-wasm -p atl-cli-logic --all-targets -- -D warnings
cargo test --workspace --all-targets   # unit, offline/trust tests, artifact tests (node), comparison
```

The tests need Rust 1.96.0 with the `wasm32-unknown-unknown` target and Node 22 or newer.
`tests/sweep.rs` is the comparison with the command line. Its preparation (`tests/harness`) rebuilds
the artifact from the current tree into a directory of its own (not into `dist/`) and builds
`atl-cli` from this workspace (version checked); there is no way to point it at another artifact or
binary. It then runs `tests/sweep/sweep.mjs` over every case under no key, a well-formed foreign key
and a malformed one (the command line refuses that key as an argument, the module ends in exit code 2
with the same text); the case `log-key` also under its own key. The cases are the receipts of
`tests/corpus/` under three trust variants, and corruptions of five of them (changed file, changed
receipt fields, foreign appended anchors, removed or duplicated anchors, other spec versions, broken
JSON, size limits). The module and `atl-cli` must agree on the exit code and on the JSON byte for
byte (for exit code 2, on the error text); the classes of the next section are the expected
exceptions.

The explorer URLs are fixed inside `atl-cli`, so it cannot be handed answers: in the online half
(`tests/sweep_online.rs`, ignored by default, needs the network, about half an hour) the module is
handed `atl-cli`'s own explorer answers (replayed from its JSON, failures included) and must produce
the same bytes. When no explorer returned a header for any height, the module is held to
`atl-cli --offline` instead; the same case is also run through the shipped `fetch` with every
explorer refusing (`tests/js/module.test.mjs`). The explorer-answer handling itself is tested on
recorded, identical responses (`tests/online.rs`, `tests/js/module.test.mjs`;
`tests/corpus/bitcoin/`). Further case directories (`<id>/receipt.atl` + `<id>/source.bin`) can be
added with `node tests/sweep/sweep.mjs --extra <dir>`.

The corpus is public material only (`tests/corpus/README.md`).

## Known ATL issues worked around

Defects of `atl-core` (and so of `atl-cli`) that this module does not reproduce, because reproducing
them would give a corrupted proof a false `VALID`. They are issues 1 to 7 of `KNOWN-ISSUES.md` of
`evidentum-io/atl-core`; ATL itself is not changed. A deviation from `atl-cli` is deliberate, limited
to the input class named, and checked by the sweep (`EXPECTED_DIVERGENCE` and `EXPECTED_ACCEPTS` in
`tests/sweep/cases.mjs`: the module must give the stated result, and `atl-cli` must still differ).
The list is exhaustive for this release; issue 8 of that file (found by reading the code, not
reproduced) is not worked around.

- **Integer width of an OTS proof** (`src/ots_width.rs`). `atl-core` reads the LEB128 integers of a
  proof as `usize`, which truncates beyond 32 bits on WASM and not in `atl-cli`. Here the result is
  `atl-cli`'s: the module reads the integers with 64 bits first. This is not a deviation.
- **Terminal digest of an OTS chain** (`ots_width::terminal_flaw`). `atl-core` keeps only 32-byte
  operation outputs, so a chain that ends in a digest of another length (an operation put before
  the attestation) is compared by an earlier digest, and `atl-cli` returns `VALID`. The module
  rejects the anchor (`refuted`, `bitcoin_ots_proof_invalid`, naming the digest length) when the
  selected attestation, the first that names the receipt's claimed height, ends in a digest of
  other than 32 bytes. It does so only where `atl-core` would get as far as comparing: the proof
  starts from the receipt's own root and an earlier 32-byte output lies on the way to the
  attestation. This **is** a deviation from `atl-cli`, for that input class only.
- **An integer of 2^64 or more in an OTS proof** (`ots_width::Rejection::Overflow`). The integers
  are read with shifts that drop their high bits, in `atl-core` and so in `atl-cli`: a version
  written with a set bit past bit 63 reads as 1 and the proof is accepted. The module rejects the
  anchor (`refuted`, `bitcoin_ots_proof_invalid`, saying the integer is 2^64 or more). A deviation
  from `atl-cli`, for that input class only; `anchor-ots-version-overflow` in the sweep.
- **The height inside a Bitcoin attestation** (`ots_width/walk.rs:is_height`). `atl-core` reads it
  from the payload with no checks: a set bit past bit 63 is lost, a missing last byte is accepted,
  bytes after the first complete integer are ignored. The module rejects the anchor (`refuted`,
  `bitcoin_ots_proof_invalid`, saying the height is not a complete 64-bit integer). A deviation
  from `atl-cli`, for that input class only; `anchor-ots-height-*` in the sweep.
- **A pending attestation's URI with its own length** (`ots_width/walk.rs:pending_uri`). In the
  `OpenTimestamps` format the payload of a pending attestation is the URI with its length in front;
  `atl-core` reads the whole payload as the URI, takes the length for its first character and, for
  a length that is not a URI character (33 is `!`), refuses the proof. So a correct pending branch
  beside the Bitcoin one makes `atl-cli` refuse a sound anchor. The module hands `atl-core` the
  bare URI, and the anchor is judged as if the branch were not there. A deviation from `atl-cli`
  (it accepts what `atl-cli` refuses), for that input class only; `anchor-ots-pending-branch` in
  the sweep (`EXPECTED_ACCEPTS`).
- **Operations that grow a digest without limit** (`ots_width/walk.rs:step`). `atl-core` computes
  every operation's result while it reads the tree, with no limit on the result; a chain of
  `Hexlify` operations doubles the digest each time and asks for more memory than any width has,
  and one of eight doublings of a 32-byte digest already exceeds what the `OpenTimestamps` format
  allows (4096 bytes). The walk follows the length of the digest along every branch and rejects
  the anchor (`refuted`, `bitcoin_ots_proof_invalid`, saying an operation produces a digest of
  more than 4096 bytes) before anything is computed. A deviation from `atl-cli`, for that input
  class only; `anchor-ots-hexlify-large` in the sweep.
- **Capital letters in an explorer's Merkle root** (`logic/src/net/bitcoin.rs:classify`).
  `atl-core` compares the root's text with the lowercase text of the proof's root, so a root an
  explorer writes in capitals refutes a true match. The module hands `atl-core` the lowercase form
  of the agreed root for the comparison; the root the result publishes, and `block_sources`, are as
  the first source wrote it, as in `atl-cli`. A deviation from `atl-cli`, for
  that input class only (`tests/online.rs`).

- **Order of the explorer requests.** The wrapper starts mempool.space first and, right after it,
  blockchain.info and blockstream.info together (started in that order) (blockstream.info answers 429 to most callers,
  blockchain.info answers with whole blocks and often misses the timeout; neither is made to wait
  for the other). This changes the order the requests are started in, nothing else: sources,
  agreement rule and the result's bytes, `block_sources` order (`atl-cli`'s) included, are the
  same, so it is not a deviation. A request that follows an answer (a source's second step) starts
  at once, whatever the other sources are doing; the verdict still waits for every source.
  `tests/js/exact.test.mjs` checks the order, that a slow source holds nobody up, and the result
  order. Response bodies are decoded by the wrapper with the byte order mark kept (JSON strictly,
  the hash text leniently), as `atl-cli` reads them.

## Assumptions & trade-offs

- **No connectivity probe**. `atl-cli` asks
  third-party hosts whether the machine is online before it asks the explorers; the module does
  not. The page's `online` flag allows the lookup, the explorers' answers decide, and when no
  source returns a header for any height the result is the offline result. A page that can reach
  the explorers but not the probe hosts gets the online result; a probe from a page would also
  send traffic to hosts that have nothing to do with the receipt.
- **A custom `fetchText` is bounded by the wrapper**: every request has a deadline of the module's
  `timeout_ms`, and a callback that does not settle in time counts as a transport failure
  (`HTTP error: error sending request for url (...)`). The default transport also cancels the real
  request. A callback that blocks the page synchronously cannot be bounded.
- **Digest type in the OTS header**. `atl-core`
  accepts the SHA-256 and Keccak-256 tags alike and binds the proof to the receipt by comparing the
  32-byte start digest with the receipt's root; ATL v2.0 requires nothing more. The module is the
  same as `atl-cli`. A proof with the Keccak tag may not decode in other `OpenTimestamps` tools.

- **Browsers.** The exact result needs `JSON.parse` to hand revivers the source text of numbers:
  Chrome and Edge 114, Firefox 135, Safari 18.4 or newer (MDN browser-compat-data). `initModule`
  checks this and says so in words if the engine cannot; there is no fallback parser.
- **32 bits.** The module runs on 32-bit `usize`, `atl-cli` on 64. An integer in a Bitcoin proof
  beyond 32 bits is read differently by the two; `src/ots_width.rs` reads every such integer with
  64-bit arithmetic first and gives the result `atl-cli` gives, or an explicit error where that is
  not possible. Only the version and the operand and URI lengths are reproduced exactly.
- **Several heights.** Offline fallback happens only when no source returned a header for any
  height; with a header for one height and none for another the online result stands, per
  anchor, as in `atl-cli --online`.

- Receipts of the `lite` and `tsa` tiers are reported as `atl-cli` reports them.
- **Limits.** A receipt built to be hostile (for instance one with an enormous number of anchors or a
  proof that asks for more memory than a page has) may end the run in an explicit error, in a long
  run, or in a failed instance, never in a verdict that was not computed.
- An explorer failure is worded like `atl-cli`'s (`HTTP status error: HTTP status client error
  (429 Too Many Requests) for url (...)`, `HTTP error: error sending request for url (...)`), but a
  browser does not reveal the cause behind a failed `fetch`, so every transport failure reads as
  "error sending request".
- A failed trust file is reported by its name, not by its path. A run that ends without a result
  is compared by its exit code and by both sides ending in an explicit error (case `trust-broken`
  of the sweep); the wording of that error is outside the byte-for-byte equality.
- What decides which numbers stand for the true ones in a rewritten proof's diagnostics: a number
  that occurs nowhere in the receipt and in no proof, so that text `atl-cli` quotes from the receipt
  can never be taken for it.
- The block lookup keeps its cache for one verification only (`atl-cli` keeps it for ten minutes
  of the process).
