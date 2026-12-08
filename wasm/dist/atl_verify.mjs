/**
 * TSA trust material: the files of `trust/tsa-roots` and `trust/tsa-intermediates`.
 */
class TrustMaterial {
    __destroy_into_raw() {
        const ptr = this.__wbg_ptr;
        this.__wbg_ptr = 0;
        TrustMaterialFinalization.unregister(this);
        return ptr;
    }
    free() {
        const ptr = this.__destroy_into_raw();
        wasm.__wbg_trustmaterial_free(ptr, 0);
    }
    /**
     * Add one intermediate-certificate file.
     * @param {string} name
     * @param {Uint8Array | number[]} bytes
     */
    add_intermediate(name, bytes) {
        let ptr0, len0, ptr1, len1;
        try {
            ptr0 = passStringToWasm0(name, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len0 = WASM_VECTOR_LEN;
            ptr1 = passArray8ToWasm0(bytes, wasm.__wbindgen_malloc);
            len1 = WASM_VECTOR_LEN;
        } catch (e) {
            if (ptr1) { wasm.__wbindgen_free(ptr1, len1 * 1, 1); }
            if (ptr0) { wasm.__wbindgen_free(ptr0, len0 * 1, 1); }
            throw e;
        }
        wasm.trustmaterial_add_intermediate(this.__wbg_ptr, ptr0, len0, ptr1, len1);
    }
    /**
     * Add one trust-anchor file (PEM bundle or one DER certificate).
     * @param {string} name
     * @param {Uint8Array | number[]} bytes
     */
    add_root(name, bytes) {
        let ptr0, len0, ptr1, len1;
        try {
            ptr0 = passStringToWasm0(name, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len0 = WASM_VECTOR_LEN;
            ptr1 = passArray8ToWasm0(bytes, wasm.__wbindgen_malloc);
            len1 = WASM_VECTOR_LEN;
        } catch (e) {
            if (ptr1) { wasm.__wbindgen_free(ptr1, len1 * 1, 1); }
            if (ptr0) { wasm.__wbindgen_free(ptr0, len0 * 1, 1); }
            throw e;
        }
        wasm.trustmaterial_add_root(this.__wbg_ptr, ptr0, len0, ptr1, len1);
    }
    /**
     * Declare that intermediates are supplied.
     */
    begin_intermediates() {
        wasm.trustmaterial_begin_intermediates(this.__wbg_ptr);
    }
    /**
     * Declare that trust anchors are supplied (the directory exists, even if it has no files).
     */
    begin_roots() {
        wasm.trustmaterial_begin_roots(this.__wbg_ptr);
    }
    /**
     * Empty trust material.
     */
    constructor() {
        const ret = wasm.trustmaterial_new();
        this.__wbg_ptr = ret;
        TrustMaterialFinalization.register(this, this.__wbg_ptr, this);
        return this;
    }
}
if (Symbol.dispose) TrustMaterial.prototype[Symbol.dispose] = TrustMaterial.prototype.free;

/**
 * One verification of a receipt against the SHA-256 of a file, as
 * `atl-cli verify <file> <receipt> --json`.
 *
 * Drive it with `poll()`: while it returns `false`, perform the requests from `take_requests()`,
 * hand each response to `deliver()` and poll again. When it returns `true`, `exit_code`, `json`
 * and `error` hold the result. A run that cannot finish ends with exit code 2 and a reason,
 * never with a verdict.
 */
class Verification {
    __destroy_into_raw() {
        const ptr = this.__wbg_ptr;
        this.__wbg_ptr = 0;
        VerificationFinalization.unregister(this);
        return ptr;
    }
    free() {
        const ptr = this.__destroy_into_raw();
        wasm.__wbg_verification_free(ptr, 0);
    }
    /**
     * Hand over the response of request `id`: its body when `ok`, otherwise the failure text.
     * @param {number} id
     * @param {boolean} ok
     * @param {string} body
     */
    deliver(id, ok, body) {
        const val2 = +id;
        const val3 = +ok;
        const ptr0 = passStringToWasm0(body, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
        const len0 = WASM_VECTOR_LEN;
        wasm.verification_deliver(this.__wbg_ptr, val2, val3, ptr0, len0);
    }
    /**
     * The reason the run ended in an error; empty otherwise.
     * @returns {string}
     */
    get error() {
        let deferred1_0;
        let deferred1_1;
        try {
            const ret = wasm.verification_error(this.__wbg_ptr);
            deferred1_0 = ret[0];
            deferred1_1 = ret[1];
            return getStringFromWasm0(ret[0], ret[1]);
        } finally {
            wasm.__wbindgen_free(deferred1_0, deferred1_1, 1);
        }
    }
    /**
     * 0 valid, 1 invalid, 2 error, 3 untrusted; 2 until the run has finished.
     * @returns {number}
     */
    get exit_code() {
        const ret = wasm.verification_exit_code(this.__wbg_ptr);
        return ret;
    }
    /**
     * The JSON document `atl-cli verify --json` prints; empty when the run ended in an error.
     * @returns {string}
     */
    get json() {
        let deferred1_0;
        let deferred1_1;
        try {
            const ret = wasm.verification_json(this.__wbg_ptr);
            deferred1_0 = ret[0];
            deferred1_1 = ret[1];
            return getStringFromWasm0(ret[0], ret[1]);
        } finally {
            wasm.__wbindgen_free(deferred1_0, deferred1_1, 1);
        }
    }
    /**
     * Start a verification.
     *
     * - `receipt`: the bytes of the `.atl` file.
     * - `file_sha256`: the 32-byte SHA-256 of the file the receipt belongs to.
     * - `source_name`, `receipt_name`: shown as `source_file` and `receipt_file`.
     * - `log_key`: the `--log-key` value (`base64:` and the key), if the signature is to be
     *   checked.
     * - `trust`: the TSA trust material (consumed), if any.
     * - `online`: allow the block-explorer pass for Bitcoin anchors; `now_ms` is the current time
     *   in milliseconds since the epoch, used only then.
     * @param {Uint8Array | number[]} receipt
     * @param {Uint8Array | number[]} file_sha256
     * @param {string} source_name
     * @param {string} receipt_name
     * @param {string | null | undefined} log_key
     * @param {TrustMaterial | null | undefined} trust
     * @param {boolean} online
     * @param {number} now_ms
     */
    constructor(receipt, file_sha256, source_name, receipt_name, log_key, trust, online, now_ms) {
        const val7 = +online;
        const val8 = +now_ms;
        let ptr0, len0, ptr1, len1, ptr2, len2, ptr3, len3, ptr4, len4, ptr5 = 0;
        try {
            ptr0 = passArray8ToWasm0(receipt, wasm.__wbindgen_malloc);
            len0 = WASM_VECTOR_LEN;
            ptr1 = passArray8ToWasm0(file_sha256, wasm.__wbindgen_malloc);
            len1 = WASM_VECTOR_LEN;
            ptr2 = passStringToWasm0(source_name, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len2 = WASM_VECTOR_LEN;
            ptr3 = passStringToWasm0(receipt_name, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len3 = WASM_VECTOR_LEN;
            ptr4 = isLikeNone(log_key) ? 0 : passStringToWasm0(log_key, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len4 = WASM_VECTOR_LEN;
            if (!isLikeNone(trust)) {
                _assertClass(trust, TrustMaterial);
                ptr5 = trust.__destroy_into_raw();
            }
        } catch (e) {
            if (ptr5) wasm.__wbg_trustmaterial_free(ptr5, 1);
            if (ptr4) { wasm.__wbindgen_free(ptr4, len4 * 1, 1); }
            if (ptr3) { wasm.__wbindgen_free(ptr3, len3 * 1, 1); }
            if (ptr2) { wasm.__wbindgen_free(ptr2, len2 * 1, 1); }
            if (ptr1) { wasm.__wbindgen_free(ptr1, len1 * 1, 1); }
            if (ptr0) { wasm.__wbindgen_free(ptr0, len0 * 1, 1); }
            throw e;
        }
        const ret = wasm.verification_new(ptr0, len0, ptr1, len1, ptr2, len2, ptr3, len3, ptr4, len4, ptr5, val7, val8);
        this.__wbg_ptr = ret;
        VerificationFinalization.register(this, this.__wbg_ptr, this);
        return this;
    }
    /**
     * Advance as far as possible without responses; `true` when finished.
     * @returns {boolean}
     */
    poll() {
        const ret = wasm.verification_poll(this.__wbg_ptr);
        return ret !== 0;
    }
    /**
     * The HTTP GETs queued since the last call, as JSON: `[{"id":0,"url":"...","timeout_ms":10000}]`.
     * @returns {string}
     */
    take_requests() {
        let deferred1_0;
        let deferred1_1;
        try {
            const ret = wasm.verification_take_requests(this.__wbg_ptr);
            deferred1_0 = ret[0];
            deferred1_1 = ret[1];
            return getStringFromWasm0(ret[0], ret[1]);
        } finally {
            wasm.__wbindgen_free(deferred1_0, deferred1_1, 1);
        }
    }
}
if (Symbol.dispose) Verification.prototype[Symbol.dispose] = Verification.prototype.free;
function __wbg_get_imports() {
    const import0 = {
        __proto__: null,
        __wbg___wbindgen_throw_4c88d8bf264fd984: function(arg0, arg1) {
            throw new Error(getStringFromWasm0(arg0, arg1));
        },
        __wbindgen_init_externref_table: function() {
            const table = wasm.__wbindgen_externrefs;
            table.set(0, undefined);
            table.set(1024, undefined);
            table.set(1025, null);
            table.set(1026, true);
            table.set(1027, false);
        },
    };
    return {
        __proto__: null,
        "./atl_verify_wasm_bg.js": import0,
    };
}

const TrustMaterialFinalization = (typeof FinalizationRegistry === 'undefined')
    ? { register: () => {}, unregister: () => {} }
    : new FinalizationRegistry(ptr => { if (moduleState === "ready") wasm.__wbg_trustmaterial_free(ptr, 1); });
const VerificationFinalization = (typeof FinalizationRegistry === 'undefined')
    ? { register: () => {}, unregister: () => {} }
    : new FinalizationRegistry(ptr => { if (moduleState === "ready") wasm.__wbg_verification_free(ptr, 1); });

function _assertClass(instance, klass) {
    if (!(instance instanceof klass)) {
        throw new Error(`expected instance of ${klass.name}`);
    }
}

function getStringFromWasm0(ptr, len) {
    ptr = ptr >>> 0;
    return decodeText(getUint8ArrayMemory0().subarray(ptr, ptr + len));
}

let cachedUint8ArrayMemory0 = null;
function getUint8ArrayMemory0() {
    if (cachedUint8ArrayMemory0 === null || cachedUint8ArrayMemory0.byteLength === 0) {
        cachedUint8ArrayMemory0 = new Uint8Array(wasm.memory.buffer);
    }
    return cachedUint8ArrayMemory0;
}

function isLikeNone(x) {
    return x === undefined || x === null;
}

function passArray8ToWasm0(arg, malloc) {
    const ptr = malloc(arg.length * 1, 1) >>> 0;
    getUint8ArrayMemory0().set(arg, ptr / 1);
    WASM_VECTOR_LEN = arg.length;
    return ptr;
}

function passStringToWasm0(arg, malloc, realloc) {
    if (realloc === undefined) {
        const buf = cachedTextEncoder.encode(arg);
        const ptr = malloc(buf.length, 1) >>> 0;
        getUint8ArrayMemory0().subarray(ptr, ptr + buf.length).set(buf);
        WASM_VECTOR_LEN = buf.length;
        return ptr;
    }

    let len = arg.length;
    let ptr = malloc(len, 1) >>> 0;

    const mem = getUint8ArrayMemory0();

    let offset = 0;

    for (; offset < len; offset++) {
        const code = arg.charCodeAt(offset);
        if (code > 0x7F) break;
        mem[ptr + offset] = code;
    }
    if (offset !== len) {
        if (offset !== 0) {
            arg = arg.slice(offset);
        }
        ptr = realloc(ptr, len, len = offset + arg.length * 3, 1) >>> 0;
        const view = getUint8ArrayMemory0().subarray(ptr + offset, ptr + len);
        const ret = cachedTextEncoder.encodeInto(arg, view);

        offset += ret.written;
        ptr = realloc(ptr, len, offset, 1) >>> 0;
    }

    WASM_VECTOR_LEN = offset;
    return ptr;
}

let cachedTextDecoder = new TextDecoder('utf-8', { ignoreBOM: true });
cachedTextDecoder.decode();
const MAX_SAFARI_DECODE_BYTES = 2146435072;
let numBytesDecoded = 0;
function decodeText(bytes) {
    numBytesDecoded += bytes.length;
    if (numBytesDecoded >= MAX_SAFARI_DECODE_BYTES) {
        cachedTextDecoder = new TextDecoder('utf-8', { ignoreBOM: true });
        cachedTextDecoder.decode();
        numBytesDecoded = bytes.length;
    }
    return cachedTextDecoder.decode(bytes);
}

const cachedTextEncoder = new TextEncoder();

if (!('encodeInto' in cachedTextEncoder)) {
    cachedTextEncoder.encodeInto = function (arg, view) {
        const buf = cachedTextEncoder.encode(arg);
        view.set(buf);
        return {
            read: arg.length,
            written: buf.length
        };
    };
}

let WASM_VECTOR_LEN = 0;

let wasmModule, wasmInstance, wasm;
function __wbg_finalize_init(instance, module) {
    wasmInstance = instance;
    wasm = instance.exports;
    wasmModule = module;
    cachedUint8ArrayMemory0 = null;
    wasm.__wbindgen_start();
    return wasm;
}

function initSync(module) {
    if (wasm !== undefined) return wasm;


    if (module !== undefined) {
        if (Object.getPrototypeOf(module) === Object.prototype) {
            ({module} = module)
        } else {
            console.warn('using deprecated parameters for `initSync()`; pass a single object instead')
        }
    }

    const imports = __wbg_get_imports();
    if (!(module instanceof WebAssembly.Module)) {
        module = new WebAssembly.Module(module);
    }
    const instance = new WebAssembly.Instance(module, imports);
    return __wbg_finalize_init(instance, module);
}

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
