// The ES-module surface of atl_verify.mjs. js/assemble.mjs appends this file to the wasm-bindgen
// glue after cutting out the glue's file-loading initializers, so `initSync`, `TrustMaterial` and
// `Verification` below are the glue's own bindings. No eval, no dynamic code, no loading of
// anything: the module is instantiated from bytes the page already holds, and the only network
// access is the `fetchText` function, which the caller may replace.

let moduleState = "uninitialized";
let moduleFailure = "";

function retire(reason) {
  moduleState = "broken";
  moduleFailure = `the module failed: ${messageOf(reason)}; reload the page`;
}

/**
 * Every call into the WebAssembly instance goes through here. Any exception from the instance
 * (a trap, an allocation failure, a borrow left over from one) retires it for good: nothing is
 * run on it again, and every verification still in flight ends with an explicit error.
 */
function guarded(call) {
  if (moduleState !== "ready") throw new Error(moduleFailure || "the module is not initialized");
  try {
    return call();
  } catch (error) {
    retire(error);
    throw new Error(moduleFailure);
  }
}

/**
 * Whether this JavaScript engine hands `JSON.parse` revivers the source text of a number (the
 * third argument), which is how integers beyond 2^53 are kept exact. Chrome and Edge 114, Firefox
 * 135 and Safari 18.4 do (MDN browser-compat-data, `JSON.parse` source text access).
 */
function parsesWithSourceText() {
  let seen = false;
  try {
    JSON.parse("[1]", (_key, value, context) => {
      if (context?.source === "1") seen = true;
      return value;
    });
  } catch {
    return false;
  }
  return seen;
}

/** Instantiate the module from its bytes (`Uint8Array` or `ArrayBuffer`). Synchronous. */
export function initModule(wasmBytes) {
  if (moduleState === "ready") return;
  if (moduleState === "broken") throw new Error(moduleFailure);
  if (!parsesWithSourceText()) {
    throw new Error(
      "this browser cannot give JSON.parse the source text of numbers, which the exact result " +
        "needs; use Chrome or Edge 114, Firefox 135 or Safari 18.4 or newer",
    );
  }
  try {
    initSync({ module: wasmBytes });
    moduleState = "ready";
  } catch (error) {
    retire(error);
    throw new Error(moduleFailure);
  }
}

// The standard reason phrases `http::StatusCode` prints after the code.
const REASONS = {
  400: "Bad Request", 401: "Unauthorized", 402: "Payment Required", 403: "Forbidden",
  404: "Not Found", 405: "Method Not Allowed", 406: "Not Acceptable",
  407: "Proxy Authentication Required", 408: "Request Timeout", 409: "Conflict", 410: "Gone",
  411: "Length Required", 412: "Precondition Failed", 413: "Payload Too Large",
  414: "URI Too Long", 415: "Unsupported Media Type", 416: "Range Not Satisfiable",
  417: "Expectation Failed", 418: "I'm a teapot", 421: "Misdirected Request",
  422: "Unprocessable Entity", 423: "Locked", 424: "Failed Dependency", 425: "Too Early",
  426: "Upgrade Required", 428: "Precondition Required", 429: "Too Many Requests",
  431: "Request Header Fields Too Large", 451: "Unavailable For Legal Reasons",
  500: "Internal Server Error", 501: "Not Implemented", 502: "Bad Gateway",
  503: "Service Unavailable", 504: "Gateway Timeout", 505: "HTTP Version Not Supported",
  506: "Variant Also Negotiates", 507: "Insufficient Storage", 508: "Loop Detected",
  510: "Not Extended", 511: "Network Authentication Required",
};

/**
 * How reqwest's error prints a status: the reason phrase the server sent when it is not the
 * canonical one (hyper keeps only those), escaped as reqwest's `Escape` does; otherwise the
 * canonical one, or `<unknown status code>`. A browser gives the phrase as `statusText`, empty
 * for HTTP/2 and later, where the canonical one is what reqwest prints too.
 */
function statusWording(status, statusText) {
  const canonical = REASONS[status];
  const given = typeof statusText === "string" ? statusText : "";
  const reason = given !== "" && given !== canonical ? escapeReason(given) : (canonical ?? "<unknown status code>");
  return `${status} ${reason}`;
}

function escapeReason(text) {
  const bytes = [...text].flatMap((ch) => {
    const code = ch.codePointAt(0);
    return code <= 0xff ? [code] : [...new TextEncoder().encode(ch)];
  });
  const escapes = { 10: "\\n", 13: "\\r", 9: "\\t", 92: "\\\\", 34: '\\"', 0: "\\0" };
  return bytes
    .map((c) => escapes[c] ?? (c >= 0x20 && c < 0x7f ? String.fromCharCode(c) : `\\x${c.toString(16).padStart(2, "0")}`))
    .join("");
}

/** The three wordings of a failed GET that atl-cli records for a block explorer. */
const WORDED = /^(HTTP error|HTTP status error|Read error): /;

/**
 * The GET the block-explorer lookup uses unless the caller supplies another (which should reject
 * with a message worded like these, or is taken to have failed in transport). It resolves with the
 * body of a success response and otherwise rejects with the text atl-cli would have recorded for
 * the same failure: `HTTP status error: ...` for a 4xx/5xx status, `HTTP error: ...` for a
 * transport failure or a timeout.
 */
export async function defaultFetchText(url, timeoutMs, { json = false } = {}) {
  const sending = `HTTP error: error sending request for url (${url})`;
  if (typeof fetch !== "function") throw new Error(sending);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    let response;
    try {
      response = await fetch(url, {
        signal: controller.signal,
        credentials: "omit",
        cache: "no-store",
        referrerPolicy: "no-referrer",
      });
    } catch {
      throw new Error(sending);
    }
    if (response.status >= 400) {
      const kind = response.status >= 500 ? "server" : "client";
      const code = statusWording(response.status, response.statusText);
      throw new Error(`HTTP status error: HTTP status ${kind} error (${code}) for url (${url})`);
    }
    if (!response.ok) throw new Error(sending);
    try {
      // A body read as JSON is decoded strictly, as atl-cli hands its bytes to the JSON parser;
      // the text of the hash step is decoded leniently, as reqwest's `text()` does.
      // The bytes are decoded here, with the byte order mark kept: a browser's `text()` drops it,
      // reqwest (without its charset feature) keeps it, and serde_json refuses it in a JSON body.
      return new TextDecoder("utf-8", { fatal: json, ignoreBOM: true }).decode(await response.arrayBuffer());
    } catch {
      throw new Error("Read error: error decoding response body");
    }
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Verify one receipt against the SHA-256 of one file; the result is what
 * `atl-cli verify <file> <receipt> --json` reports.
 *
 * input:
 *   receipt        Uint8Array   the `.atl` file
 *   fileSha256     Uint8Array   32 bytes
 *   sourceName     string       shown as `source_file`
 *   receiptName    string       shown as `receipt_file`
 *   logKey         string       the log operator's key as `--log-key` takes it: `base64:` and 44
 *                               characters (omit, null or undefined: no signature check)
 *   tsaRoots       [{name, bytes}]  files of trust/tsa-roots (omit when there is none)
 *   tsaIntermediates [{name, bytes}] files of trust/tsa-intermediates (omit when there is none)
 *   online         boolean      allow the block-explorer lookup (default true)
 *   fetchText      (url, timeoutMs) => Promise<string>   replaces the default GET
 *   nowMs          number       current time in ms, finite (default Date.now())
 *
 * Any field other than these, or one of the wrong type, ends in exitCode 2 with
 * `invalid input: <field>: <rule>`; an optional field that is null or undefined is not set.
 *
 * Resolves, never rejects, to { exitCode, json, result, error }: exitCode 0 valid, 1 invalid,
 * 2 error, 3 untrusted; `json` is the document atl-cli prints and `result` its parse; on exitCode 2
 * `error` says why and there is no verdict.
 */
export async function verifyReceipt(input) {
  if (moduleState !== "ready") {
    return failure(moduleFailure || "the module is not initialized");
  }
  let started;
  try {
    started = prepare(input);
  } catch (error) {
    return failure(messageOf(error));
  }
  let verification;
  try {
    verification = guarded(() => start(started));
  } catch (error) {
    return failure(messageOf(error));
  }
  let outcome;
  try {
    outcome = await drive(verification, started.fetchText);
  } catch (error) {
    outcome = failure(messageOf(error));
  }
  return issue(verification, outcome);
}

/**
 * The one place a result leaves the module. The object is released first, and the result is
 * handed out only if the instance is still sound afterwards: a verification that finished while
 * another call retired the instance does not return its verdict, and a failure to release is
 * this call's error. A retired instance is not touched again, not even to release the object.
 */
function issue(verification, outcome) {
  if (moduleState !== "ready") return failure(moduleFailure);
  try {
    guarded(() => verification.free());
  } catch (error) {
    return failure(messageOf(error));
  }
  return outcome;
}

/** Run `verification` to its end, performing the GETs it asks for. */
async function drive(verification, fetchText) {
  const inflight = new Set();
  // Start whatever the machine has queued, in the explorers' order; a request is never held back
  // for another one that is still on its way.
  const startQueued = () => {
    const requests = JSON.parse(guarded(() => verification.take_requests()));
    for (const request of inOrder(requests)) {
      const running = perform(verification, fetchText, request).finally(() => inflight.delete(running));
      // A failure surfaces through the race below; one that settles later must not go unhandled.
      running.catch(() => {});
      inflight.add(running);
    }
  };
  let finished = guarded(() => verification.poll());
  startQueued();
  while (!finished) {
    if (inflight.size === 0) throw new Error("the verification is waiting for nothing");
    // One answer in, one poll: a source's second step starts when its own first step has answered.
    await Promise.race(inflight);
    finished = guarded(() => verification.poll());
    if (!finished) startQueued();
  }
  return finish(verification);
}

// Which explorer is asked when. mempool.space is started first. blockstream.info (which answers
// 429 to most callers) and blockchain.info (which answers with whole blocks and often misses the
// timeout) are started right after it, together: neither waits for the other, and neither waits
// for mempool.space to answer. A request that follows an answer (a source's second step) starts at
// once, whatever the other sources are doing; the verdict waits for every source in any case. The start order is mempool.space, blockchain.info, blockstream.info.
// The order is all this decides; what is asked, what is accepted and how the answers are judged and
// listed is the module's, and the result's bytes do not depend on it (the lookup waits for every
// answer of a round in any case).
const EXPLORER_ORDER = ["//mempool.space/", "//blockchain.info/", "//blockstream.info/"];

function inOrder(requests) {
  const rank = (request) => {
    const found = EXPLORER_ORDER.findIndex((host) => request.url.includes(host));
    return found < 0 ? EXPLORER_ORDER.length : found;
  };
  // `perform` runs up to its first await at once, so the GETs are started in this order.
  return [...requests].sort((a, b) => rank(a) - rank(b));
}

const FIELDS = [
  "receipt", "fileSha256", "sourceName", "receiptName", "logKey", "online",
  "tsaRoots", "tsaIntermediates", "fetchText", "nowMs",
];

function invalid(field, rule) {
  return new Error(`invalid input: ${field}: ${rule}`);
}

/** An optional field is not set when it is absent, `undefined` or `null`. */
const isSet = (value) => value !== undefined && value !== null;

/**
 * Whether `value` is a `Uint8Array`, whichever realm (frame, worker) made it: `instanceof` is false
 * for one from another realm. The one test every byte field goes through.
 */
const typedArrayTag = Object.getOwnPropertyDescriptor(
  Object.getPrototypeOf(Uint8Array.prototype),
  Symbol.toStringTag,
).get;

function isBytes(value) {
  // The getter reads the internal type of the object, which no property can fake.
  return ArrayBuffer.isView(value) && typedArrayTag.call(value) === "Uint8Array";
}

/** A name or text the module is given: a string with no lone surrogate, which UTF-8 cannot carry. */
function isText(value) {
  return typeof value === "string" && value.isWellFormed();
}

/** Every own key of `object`, enumerable or not, string or symbol, must be one of `allowed`. */
function rejectUnknownKeys(object, allowed, where) {
  for (const key of Reflect.ownKeys(object)) {
    if (!allowed.includes(key)) throw invalid(where === "" ? String(key) : `${where}.${String(key)}`, "unknown field");
  }
}

/** The checked files of one trust role, each file read once: `undefined` when the role is not set. */
function trustFilesOf(field, files) {
  if (!isSet(files)) return undefined;
  if (!Array.isArray(files)) throw invalid(field, "must be a list of {name, bytes}");
  const checked = [];
  // By index: a hole in the list is an element that is not a file.
  for (let at = 0; at < files.length; at += 1) {
    const file = files[at];
    if (typeof file === "object" && file !== null) rejectUnknownKeys(file, ["name", "bytes"], field);
    const name = file?.name;
    const bytes = file?.bytes;
    if (!isText(name) || !isBytes(bytes)) {
      throw invalid(field, "every file must be {name: string, bytes: Uint8Array}");
    }
    checked.push({ name, bytes });
  }
  return checked;
}

/**
 * Check the input, in plain JavaScript, before anything reaches the instance: an object with
 * exactly the fields of `verifyReceipt`, each of its type. What the receipt text is, and whether
 * `logKey` is a key, is the instance's to decide (the same code as the command line).
 */
function prepare(input) {
  if (typeof input !== "object" || input === null || Array.isArray(input)) {
    throw invalid("input", "must be an object");
  }
  rejectUnknownKeys(input, FIELDS, "");
  // Each property is read once; what is checked is what is passed on.
  const { receipt, fileSha256, sourceName, receiptName, logKey, online, fetchText, nowMs } = input;
  const roots = input.tsaRoots;
  const intermediates = input.tsaIntermediates;
  if (!isBytes(receipt)) throw invalid("receipt", "must be a Uint8Array");
  if (!isBytes(fileSha256) || fileSha256.length !== 32) {
    throw invalid("fileSha256", "must be a Uint8Array of 32 bytes");
  }
  if (!isText(sourceName)) throw invalid("sourceName", "must be a string without lone surrogates");
  if (!isText(receiptName)) throw invalid("receiptName", "must be a string without lone surrogates");
  if (isSet(logKey) && typeof logKey !== "string") throw invalid("logKey", "must be a string");
  if (isSet(online) && typeof online !== "boolean") throw invalid("online", "must be a boolean");
  if (isSet(fetchText) && typeof fetchText !== "function") throw invalid("fetchText", "must be a function");
  if (isSet(nowMs) && !(typeof nowMs === "number" && Number.isFinite(nowMs))) {
    throw invalid("nowMs", "must be a finite number");
  }
  return {
    receipt,
    fileSha256,
    sourceName,
    receiptName,
    logKey: logKey ?? undefined,
    tsaRoots: trustFilesOf("tsaRoots", roots),
    tsaIntermediates: trustFilesOf("tsaIntermediates", intermediates),
    online: online ?? true,
    fetchText: fetchText ?? defaultFetchText,
    nowMs: nowMs ?? Date.now(),
  };
}

function start(p) {
  return new Verification(
    p.receipt,
    p.fileSha256,
    p.sourceName,
    p.receiptName,
    p.logKey,
    trustMaterial(p),
    p.online,
    p.nowMs,
  );
}

function trustMaterial({ tsaRoots, tsaIntermediates }) {
  if (tsaRoots === undefined && tsaIntermediates === undefined) return undefined;
  const trust = new TrustMaterial();
  if (tsaRoots !== undefined) {
    trust.begin_roots();
    for (const file of tsaRoots) trust.add_root(file.name, file.bytes);
  }
  if (tsaIntermediates !== undefined) {
    trust.begin_intermediates();
    for (const file of tsaIntermediates) trust.add_intermediate(file.name, file.bytes);
  }
  return trust;
}

async function perform(verification, fetchText, request) {
  let ok = true;
  let body;
  let timer;
  try {
    // Every request has a deadline, whatever the callback does: one that never settles is a
    // transport failure like any other, so a run cannot hang on it and the other sources' answers,
    // or the offline result, still come out.
    const deadline = new Promise((_resolve, reject) => {
      timer = setTimeout(
        () => reject(new Error(`HTTP error: error sending request for url (${request.url})`)),
        request.timeout_ms,
      );
    });
    const answer = Promise.resolve(fetchText(request.url, request.timeout_ms, { json: request.json }));
    // Whichever loses the race must not surface later as an unhandled rejection.
    answer.catch(() => {});
    body = await Promise.race([answer, deadline]);
    if (typeof body !== "string") throw new Error("not text");
  } catch (error) {
    ok = false;
    // A rejection already worded as atl-cli words a failure is kept; any other is a transport
    // failure, which is how atl-cli words a request that did not complete.
    body = WORDED.test(messageOf(error))
      ? messageOf(error)
      : `HTTP error: error sending request for url (${request.url})`;
  } finally {
    clearTimeout(timer);
  }
  guarded(() => verification.deliver(request.id, ok, body));
}

/**
 * Parse the document, keeping every integer beyond 2^53 exact (as a BigInt): `JSON.parse` alone
 * would round them, and `result` must say what `json` says.
 */
function parseExactly(json) {
  return JSON.parse(json, (_key, value, context) =>
    typeof value === "number" && /^-?\d+$/.test(context.source) && !Number.isSafeInteger(value)
      ? BigInt(context.source)
      : value,
  );
}

function finish(verification) {
  const exitCode = guarded(() => verification.exit_code);
  const json = guarded(() => verification.json);
  const error = guarded(() => verification.error);
  if (exitCode === 2 || json === "") {
    return { exitCode: 2, json: "", result: null, error: error || "no result" };
  }
  let result;
  try {
    result = parseExactly(json);
  } catch (parseError) {
    return failure(`the result is not valid JSON: ${messageOf(parseError)}`);
  }
  return { exitCode, json, result, error: "" };
}

/** The one place a failure's text is formed: always a non-empty string, whatever was thrown. */
function messageOf(error) {
  let text = "";
  try {
    text = error instanceof Error ? error.message : String(error);
  } catch {
    // A thrown value that cannot be turned into text.
  }
  return typeof text === "string" && text !== "" ? text : "the module failed for an unknown reason";
}

function failure(message) {
  return { exitCode: 2, json: "", result: null, error: messageOf(new Error(message)) };
}
