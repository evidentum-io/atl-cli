// Replays the block-explorer answers atl-cli reported into the module's own transport.

/**
 * A `fetch` that answers the way the explorers answered atl-cli, as `cliStdout` records it: each
 * source's report becomes that source's responses, and each recorded failure becomes the failure
 * of its request (a status, a refused connection, a body that cannot be read). atl-cli's explorer
 * URLs are fixed, so it cannot be given answers; the module is given its answers instead, through
 * its own shipped transport (`defaultFetchText`), so the wording of every failure is the
 * transport's and is compared with atl-cli's. This is a reconstruction from atl-cli's output:
 * what a source did that left no trace in that output (a failure beside two agreeing sources) is
 * replayed as a refused connection, which leaves no trace in the module's output either.
 */
/** The reason phrase as reqwest escapes it, back to the phrase the server sent. */
function unescapeReason(text) {
  const named = { n: "\n", r: "\r", t: "\t", "\\": "\\", '"': '"', 0: "\0" };
  return text.replace(/\\(x[0-9a-f]{2}|.)/g, (_m, code) =>
    code.length === 3 ? String.fromCharCode(parseInt(code.slice(1), 16)) : (named[code] ?? `\\${code}`),
  );
}

export function replayFetch(cliStdout) {
  const responses = new Map();
  const unreadable = () => ({ ok: true, status: 200, text: async () => { throw new TypeError("terminated"); } });
  const respond = (body) => () => new Response(body, { status: 200 });
  let document;
  try {
    document = JSON.parse(cliStdout);
  } catch {
    document = {};
  }
  const NOT_A_BLOCK = "0".repeat(64);
  const bases = { "blockstream.info": "https://blockstream.info/api", "mempool.space": "https://mempool.space/api" };
  for (const anchor of document.anchor_verification?.results ?? []) {
    if (anchor.type !== "bitcoin_ots") continue;
    const height = anchor.block_height ?? anchor.proof_block_height;
    if (height === undefined) continue;
    for (const source of anchor.block_sources ?? []) {
      const time = Math.floor(Date.parse(source.block_timestamp) / 1000);
      if (source.source === "blockchain.info") {
        const block = { height, time, hash: source.block_hash, mrkl_root: source.merkle_root };
        responses.set(`https://blockchain.info/block-height/${height}?format=json`, respond(JSON.stringify({ blocks: [block] })));
        continue;
      }
      const base = bases[source.source];
      responses.set(`${base}/block-height/${height}`, respond(source.block_hash));
      const block = { id: source.block_hash, height, timestamp: time, merkle_root: source.merkle_root };
      responses.set(`${base}/block/${source.block_hash}`, respond(JSON.stringify(block)));
    }
    const named = /(blockstream\.info|mempool\.space|blockchain\.info): ((?:HTTP error|HTTP status error|Read error|JSON error): .*?)(?=; (?:blockstream\.info|mempool\.space|blockchain\.info): |$)/g;
    for (const [, name, text] of (anchor.error ?? "").matchAll(named)) {
      const url = /for url \((.*?)\)/.exec(text)?.[1];
      const status = /error \((\d{3}) /.exec(text)?.[1];
      const base = bases[name];
      const stepOne = name === "blockchain.info" ? `https://blockchain.info/block-height/${height}?format=json` : `${base}/block-height/${height}`;
      if (status !== undefined && url !== undefined) {
        const phrase = /error \(\d{3} (.*)\) for url/.exec(text)?.[1];
        const statusText = phrase === undefined || phrase === "<unknown status code>" ? "" : unescapeReason(phrase);
        responses.set(url, () => new Response("", { status: Number(status), statusText }));
      } else if (text.startsWith("HTTP error: ") && url !== undefined) {
        responses.set(url, () => { throw new TypeError("fetch failed"); });
      } else if (text.startsWith("Read error: ")) {
        responses.set(stepOne, unreadable);
      } else if (text.startsWith("JSON error: ")) {
        if (name === "blockchain.info") {
          responses.set(stepOne, unreadable);
        } else {
          responses.set(stepOne, respond(NOT_A_BLOCK));
          responses.set(`${base}/block/${NOT_A_BLOCK}`, unreadable);
        }
      }
    }
  }
  return async (url) => {
    const respond = responses.get(url);
    if (respond === undefined) throw new TypeError("fetch failed");
    return respond();
  };
}
