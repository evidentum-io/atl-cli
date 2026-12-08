// The sample set of the comparison: real receipts with their files, and corrupted variants made
// from them. A case is { id, receipt: Buffer, source: Buffer, trust, network }.

import { readdirSync, readFileSync, existsSync } from "node:fs";
import { join } from "node:path";

const CORPUS = new URL("../corpus/", import.meta.url).pathname;

/** Bases the corrupted variants are made from: one per receipt tier and shape. */
const MUTATED_BASES = ["rd-full", "rd2-full", "rd-tsa", "rd-lite", "td-document", "log-key"];

/** Trust material variants a case runs under. */
export const TRUST = {
  none: undefined,
  full: { roots: "roots", intermediates: "intermediates" },
  rootsOnly: { roots: "roots" },
  // A trust file that is not a certificate: the run ends in an explicit error, without a result.
  broken: { broken: true },
};

const readKey = () => readFileSync(join(CORPUS, "log-key", "key.txt"), "utf8").trim();

/**
 * The `--log-key` values a case runs under. `foreign` is a well-formed key that signed nothing here,
 * `malformed` one the command line refuses as an argument; `right` signed the `log-key` case.
 */
export const KEYS = {
  none: undefined,
  foreign: "base64:11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=",
  malformed: "base64:AAAA",
  right: undefined, // read from the case: corpus/log-key/key.txt
};

/** The key text a case runs under; `undefined` for no key. */
export function keyText(kind) {
  return kind === "right" ? readKey() : KEYS[kind];
}

function parseKeepingNumbers(text) {
  return JSON.parse(text, (_key, value, context) =>
    typeof value === "number" ? JSON.rawJSON(context.source) : value,
  );
}

const show = (receipt) => Buffer.from(JSON.stringify(receipt), "utf8");

function flipHex(value) {
  const at = value.length - 3;
  return value.slice(0, at) + (value[at] === "0" ? "1" : "0") + value.slice(at + 1);
}

function flipBase64(value) {
  const at = Math.floor(value.length / 2);
  return value.slice(0, at) + (value[at] === "A" ? "B" : "A") + value.slice(at + 1);
}

/** The header of an OTS proof: magic (31 bytes), version, digest type, 32-byte start digest. */
const OTS_HEADER = 31;
const FIRST_STEP = OTS_HEADER + 1 + 1 + 32;

/**
 * Rewrites the Bitcoin proof of a receipt: `edit(bytes)` returns the new bytes, or null when the
 * proof has not the shape the edit needs. Integers beyond 32 bits are what atl-core reads
 * differently on 32 and 64 bits.
 */
function editProof(r, edit) {
  const anchor = r.anchors?.find((a) => a.type === "bitcoin_ots");
  if (!anchor) return false;
  const bytes = Buffer.from(anchor.ots_proof.replace(/^base64:/, ""), "base64");
  const edited = edit(bytes);
  if (edited === null) return false;
  anchor.ots_proof = `base64:${Buffer.from(edited).toString("base64")}`;
  return true;
}

const WIDE_ONE = [0x81, 0x80, 0x80, 0x80, 0x10]; // 4294967297: 1 once the high bit is lost
const WIDE_MAX = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]; // 2^64 - 1

const BITCOIN_TAG = Buffer.from("0588960d73d71901", "hex");

/** The proof with the length after the Bitcoin attestation tag replaced by a wide integer. */
function widenPayload(b) {
  const at = b.indexOf(BITCOIN_TAG);
  if (at < 0 || (b[at + 8] & 0x80) !== 0) return null;
  return Buffer.concat([b.subarray(0, at + 8), Buffer.from(WIDE_ONE), b.subarray(at + 9)]);
}

/**
 * The proof with an operation put in front of the Bitcoin attestation, so that the chain ends in
 * a digest that is not 32 bytes. atl-core compares the digest before it with the block's Merkle
 * root and atl-cli accepts such a proof; this module rejects it (a documented divergence).
 */
function withExtraOp(b, op) {
  const at = b.indexOf(BITCOIN_TAG);
  if (at < 1 || b[at - 1] !== 0x00) return null;
  return Buffer.concat([b.subarray(0, at - 1), Buffer.from(op), b.subarray(at - 1)]);
}

/** Variants whose result is deliberately not atl-cli's (see README, "Known ATL issues worked around"). */
export const EXPECTED_DIVERGENCE = [
  "anchor-ots-extra-append",
  "anchor-ots-extra-hexlify",
  "anchor-ots-version-overflow",
  "anchor-ots-height-overflow",
  "anchor-ots-height-unterminated",
  "anchor-ots-height-trailing",
  "anchor-ots-hexlify-large",
];

/**
 * The proof with the payload of its Bitcoin attestation (the height, as a LEB128 integer)
 * replaced by `edit(payload)`; the length in front of it follows.
 */
function withHeightPayload(b, edit) {
  const at = b.indexOf(BITCOIN_TAG);
  if (at < 0 || (b[at + 8] & 0x80) !== 0) return null;
  const length = b[at + 8];
  const payload = edit(b.subarray(at + 9, at + 9 + length));
  if (payload.length > 127) return null;
  return Buffer.concat([b.subarray(0, at + 8), Buffer.from([payload.length]), payload, b.subarray(at + 9 + length)]);
}

/**
 * Variants where the module accepts what atl-cli wrongly refuses: a correct pending
 * attestation, with its URI carrying its own length as the OpenTimestamps format has it, beside
 * the Bitcoin one. atl-core reads that length as the URI's first character.
 */
export const EXPECTED_ACCEPTS = ["anchor-ots-pending-branch", "anchor-ots-pending-branch-long"];

const PENDING_TAG = Buffer.from("83dfe30d2ef90c8e", "hex");

const leb128 = (n) => {
  const out = [];
  let rest = n;
  do {
    const low = rest & 0x7f;
    rest >>= 7;
    out.push(rest === 0 ? low : low | 0x80);
  } while (rest !== 0);
  return Buffer.from(out);
};

/** A fork whose first branch is a pending attestation: the URI of `uriLength` bytes, its length in front. */
const withPendingBranch = (b, uriLength) => {
  const uri = Buffer.from("https://alice.btc.calendar.test/".padEnd(uriLength, "x"), "ascii").subarray(0, uriLength);
  const inner = Buffer.concat([leb128(uriLength), uri]);
  return Buffer.concat([
    b.subarray(0, FIRST_STEP),
    Buffer.from([0xff, 0x00]),
    PENDING_TAG,
    leb128(inner.length),
    inner,
    b.subarray(FIRST_STEP),
  ]);
};

const withVersion = (b, version) =>
  Buffer.concat([b.subarray(0, OTS_HEADER), Buffer.from(version), b.subarray(OTS_HEADER + 1)]);

/** Receipt mutations: name -> (receipt object, foreign anchors) => void; returns false if n/a. */
const MUTATIONS = {
  "payload-hash": (r) => ((r.entry.payload_hash = flipHex(r.entry.payload_hash)), true),
  "metadata-hash": (r) => ((r.entry.metadata_hash = flipHex(r.entry.metadata_hash)), true),
  "metadata-value": (r) => {
    r.entry.metadata = { ...(r.entry.metadata ?? {}), sweep_added: "x" };
    return true;
  },
  "proof-root": (r) => ((r.proof.root_hash = flipHex(r.proof.root_hash)), true),
  "proof-path": (r) => {
    if (!r.proof.inclusion_path?.length) return false;
    r.proof.inclusion_path[0] = flipHex(r.proof.inclusion_path[0]);
    return true;
  },
  "proof-leaf-index": (r) => ((r.proof.leaf_index = JSON.rawJSON("0")), true),
  "checkpoint-root": (r) => (
    (r.proof.checkpoint.root_hash = flipHex(r.proof.checkpoint.root_hash)), true
  ),
  "checkpoint-signature": (r) => (
    (r.proof.checkpoint.signature = flipBase64(r.proof.checkpoint.signature)), true
  ),
  "super-root": (r) => {
    if (!r.super_proof) return false;
    r.super_proof.super_root = flipHex(r.super_proof.super_root);
    return true;
  },
  "super-inclusion": (r) => {
    if (!r.super_proof?.inclusion?.length) return false;
    r.super_proof.inclusion[0] = flipHex(r.super_proof.inclusion[0]);
    return true;
  },
  "super-consistency": (r) => {
    if (!r.super_proof?.consistency_to_origin?.length) return false;
    r.super_proof.consistency_to_origin[0] = flipHex(r.super_proof.consistency_to_origin[0]);
    return true;
  },
  "anchor-target-hash": (r) => {
    if (!r.anchors?.length) return false;
    r.anchors[0].target_hash = flipHex(r.anchors[0].target_hash);
    return true;
  },
  "anchor-token": (r) => {
    const anchor = r.anchors?.find((a) => a.type === "rfc3161");
    if (!anchor) return false;
    anchor.token_der = flipBase64(anchor.token_der);
    return true;
  },
  "anchor-ots-proof": (r) => {
    const anchor = r.anchors?.find((a) => a.type === "bitcoin_ots");
    if (!anchor) return false;
    anchor.ots_proof = flipBase64(anchor.ots_proof);
    return true;
  },
  "anchor-ots-height": (r) => {
    const anchor = r.anchors?.find((a) => a.type === "bitcoin_ots");
    if (!anchor) return false;
    anchor.bitcoin_block_height = JSON.rawJSON("1");
    return true;
  },
  "anchor-ots-time": (r) => {
    const anchor = r.anchors?.find((a) => a.type === "bitcoin_ots");
    if (!anchor) return false;
    anchor.bitcoin_block_time = "2009-01-09T02:54:25+00:00";
    return true;
  },
  "anchor-ots-version-wide": (r) =>
    editProof(r, (b) => Buffer.concat([b.subarray(0, OTS_HEADER), Buffer.from(WIDE_ONE), b.subarray(OTS_HEADER + 1)])),
  "anchor-ots-version-max": (r) =>
    editProof(r, (b) => Buffer.concat([b.subarray(0, OTS_HEADER), Buffer.from(WIDE_MAX), b.subarray(OTS_HEADER + 1)])),
  "anchor-ots-operand-wide": (r) =>
    editProof(r, (b) =>
      b[FIRST_STEP] === 0xf0 || b[FIRST_STEP] === 0xf1
        ? Buffer.concat([b.subarray(0, FIRST_STEP + 1), Buffer.from(WIDE_ONE.map((x, i) => (i === 0 ? 0x81 : x))), b.subarray(FIRST_STEP + 2)])
        : null,
    ),
  "anchor-ots-extra-append": (r) => editProof(r, (b) => withExtraOp(b, [0xf0, 0x01, 0xaa])),
  "anchor-ots-extra-hexlify": (r) => editProof(r, (b) => withExtraOp(b, [0xf3])),
  // 1, then eight zero groups, then 2 at bit 63: the 2 is lost and the integer reads as 1.
  "anchor-ots-version-overflow": (r) =>
    editProof(r, (b) => withVersion(b, [0x81, ...Array(8).fill(0x80), 0x02])),
  // A payload length that fits 32 bits and is far more than the proof holds (2^31 + 5).
  "anchor-ots-payload-huge": (r) =>
    editProof(r, (b) => {
      const at = b.indexOf(BITCOIN_TAG);
      if (at < 0 || (b[at + 8] & 0x80) !== 0) return null;
      return Buffer.concat([b.subarray(0, at + 8), Buffer.from([0x85, 0x80, 0x80, 0x80, 0x08]), b.subarray(at + 9)]);
    }),
  "foreign-anchor-payload-huge": (r) => {
    const anchor = r.anchors?.find((a) => a.type === "bitcoin_ots");
    if (!anchor) return false;
    const bytes = Buffer.from(anchor.ots_proof.replace(/^base64:/, ""), "base64");
    const at = bytes.indexOf(BITCOIN_TAG);
    if (at < 0 || (bytes[at + 8] & 0x80) !== 0) return false;
    const huge = Buffer.concat([bytes.subarray(0, at + 8), Buffer.from([0x85, 0x80, 0x80, 0x80, 0x08]), bytes.subarray(at + 9)]);
    r.anchors.push({ ...anchor, target_hash: flipHex(anchor.target_hash), ots_proof: `base64:${huge.toString("base64")}` });
    return true;
  },
  // A proof that starts from another root and also has an operation put before the attestation:
  // atl-core stops at the start digest, before it compares anything.
  "anchor-ots-wrong-start-extra-op": (r) =>
    editProof(r, (b) => {
      const flipped = Buffer.from(b);
      flipped[OTS_HEADER + 2] ^= 0x01;
      return withExtraOp(flipped, [0xf0, 0x01, 0xaa]);
    }),
  // The same height with a set bit past bit 63 (it is lost, the height reads as before).
  "anchor-ots-height-overflow": (r) =>
    editProof(r, (b) =>
      withHeightPayload(b, (p) => Buffer.concat([p.subarray(0, p.length - 1), Buffer.from([p[p.length - 1] | 0x80]), Buffer.alloc(6, 0x80), Buffer.from([0x02])]) ),
    ),
  // The height without its last byte: the continuation bit stays set.
  "anchor-ots-height-unterminated": (r) =>
    editProof(r, (b) => withHeightPayload(b, (p) => Buffer.concat([p.subarray(0, p.length - 1), Buffer.from([p[p.length - 1] | 0x80])]))),
  // The height followed by a byte nobody reads.
  "anchor-ots-height-trailing": (r) =>
    editProof(r, (b) => withHeightPayload(b, (p) => Buffer.concat([p, Buffer.from([0x00])]))),
  // A foreign anchor whose proof would make a digest no memory holds (forty Hexlify operations).
  "foreign-anchor-hexlify-bomb": (r) => {
    const anchor = r.anchors?.find((a) => a.type === "bitcoin_ots");
    if (!anchor) return false;
    const bytes = Buffer.from(anchor.ots_proof.replace(/^base64:/, ""), "base64");
    const bomb = withExtraOp(bytes, Array(40).fill(0xf3));
    if (bomb === null) return false;
    r.anchors.push({ ...anchor, target_hash: flipHex(anchor.target_hash), ots_proof: `base64:${bomb.toString("base64")}` });
    return true;
  },
  // A foreign anchor whose target quotes the placeholder text, beside an anchor that needs one.
  "foreign-anchor-quotes-placeholder": (r) => {
    const anchor = r.anchors?.find((a) => a.type === "bitcoin_ots");
    if (!anchor) return false;
    const bytes = Buffer.from(anchor.ots_proof.replace(/^base64:/, ""), "base64");
    anchor.ots_proof = `base64:${withVersion(bytes, WIDE_ONE).toString("base64")}`;
    r.anchors.push({ ...anchor, target: "unsupported OTS version: 4294967295 (only" });
    return true;
  },
  // The first fault a reader meets is a pending URI that is not a URI; an overflow lies behind it.
  "anchor-ots-uri-before-overflow": (r) =>
    editProof(r, (b) => {
      const pending = Buffer.from("83dfe30d2ef90c8e", "hex");
      const head = b.subarray(0, FIRST_STEP);
      return Buffer.concat([
        head,
        Buffer.from([0xff, 0x00]),
        pending,
        Buffer.from([0x01, 0x21]),
        Buffer.from([0xf0, 0x81, ...Array(8).fill(0x80), 0x02]),
      ]);
    }),
  "anchor-ots-pending-branch": (r) => editProof(r, (b) => withPendingBranch(b, 33)),
  // The longest URI the format allows (1000 bytes); its payload is 1002 bytes with the length.
  "anchor-ots-pending-branch-long": (r) => editProof(r, (b) => withPendingBranch(b, 1000)),
  // Eight doublings of a 32-byte digest: 8192 bytes, more than the format allows.
  "anchor-ots-hexlify-large": (r) =>
    editProof(r, (b) => {
      const at = b.indexOf(BITCOIN_TAG);
      if (at < 1 || b[at - 1] !== 0x00) return null;
      // The proof's own operations first end in a 32-byte digest, then the doublings follow.
      return Buffer.concat([b.subarray(0, at - 1), Buffer.from(Array(8).fill(0xf3)), b.subarray(at - 1)]);
    }),
  "anchor-ots-payload-wide": (r) => editProof(r, widenPayload),
  // The same anchor twice, with two different integers beyond (and at) the 32-bit limit.
  "anchors-two-versions": (r) => {
    const anchor = r.anchors?.find((a) => a.type === "bitcoin_ots");
    if (!anchor) return false;
    const bytes = Buffer.from(anchor.ots_proof.replace(/^base64:/, ""), "base64");
    const second = { ...anchor };
    anchor.ots_proof = `base64:${withVersion(bytes, [0xff, 0xff, 0xff, 0xff, 0x0f]).toString("base64")}`;
    second.ots_proof = `base64:${withVersion(bytes, WIDE_ONE).toString("base64")}`;
    r.anchors.push(second);
    return true;
  },
  // A foreign anchor (it names another root) whose proof has a payload length beyond 32 bits: it
  // is refuted at binding, and the rest of the receipt is judged as usual.
  "foreign-anchor-payload-wide": (r) => {
    const anchor = r.anchors?.find((a) => a.type === "bitcoin_ots");
    if (!anchor) return false;
    const bytes = Buffer.from(anchor.ots_proof.replace(/^base64:/, ""), "base64");
    const widened = widenPayload(bytes);
    if (widened === null) return false;
    r.anchors.push({ ...anchor, target_hash: flipHex(anchor.target_hash), ots_proof: `base64:${widened.toString("base64")}` });
    return true;
  },
  "anchors-removed": (r) => ((r.anchors = []), true),
  "anchors-without-bitcoin": (r) => {
    if (!r.anchors?.some((a) => a.type === "bitcoin_ots")) return false;
    r.anchors = r.anchors.filter((a) => a.type !== "bitcoin_ots");
    return true;
  },
  "anchors-without-rfc3161": (r) => {
    if (!r.anchors?.some((a) => a.type === "rfc3161")) return false;
    r.anchors = r.anchors.filter((a) => a.type !== "rfc3161");
    return true;
  },
  "anchor-duplicated": (r) => {
    if (!r.anchors?.length) return false;
    r.anchors.push(structuredClone(r.anchors[0]));
    return true;
  },
  "foreign-bitcoin-anchor": (r, foreign) => ((r.anchors = [...(r.anchors ?? []), foreign.bitcoin]), true),
  "foreign-rfc3161-anchor": (r, foreign) => ((r.anchors = [...(r.anchors ?? []), foreign.rfc3161]), true),
  "spec-version-patch": (r) => ((r.spec_version = "2.0.1"), true),
  "spec-version-major": (r) => ((r.spec_version = "1.0.0"), true),
};

/**
 * The receipt text with the Bitcoin proof's version made wide, and the proof written another way:
 * one base64 character as a JSON escape, or without the `base64:` prefix (atl-core accepts both).
 */
function widenVersionInText(text, { escape, prefix }) {
  return text.replace(/"ots_proof"\s*:\s*"base64:([^"]+)"/, (_whole, encoded) => {
    const bytes = Buffer.from(encoded, "base64");
    const widened = withVersion(bytes, WIDE_ONE).toString("base64");
    const written = escape ? `\\u${widened.charCodeAt(0).toString(16).padStart(4, "0")}${widened.slice(1)}` : widened;
    return `"ots_proof": "${prefix ? "base64:" : ""}${written}"`;
  });
}

/** Byte-level corruptions of the receipt file. */
const RAW = {
  "raw-ots-version-wide-escaped": (b) => Buffer.from(widenVersionInText(b.toString("utf8"), { escape: true, prefix: true })),
  "raw-ots-version-wide-unprefixed": (b) => Buffer.from(widenVersionInText(b.toString("utf8"), { escape: false, prefix: false })),
  "raw-bom": (b) => Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), b]),
  "raw-padded": (b) => Buffer.concat([Buffer.from(" \n\t"), b, Buffer.from("\n\n")]),
  "raw-key-case": (b) => Buffer.from(b.toString("utf8").replace(/"entry"/, '"Entry"')),
  "raw-unknown-field": (b) => Buffer.from(b.toString("utf8").replace(/^\s*\{/, '{"extra": 1,')),
  "raw-truncated": (b) => b.subarray(0, Math.floor(b.length / 2)),
  "raw-empty": () => Buffer.alloc(0),
  "raw-empty-object": () => Buffer.from("{}"),
  "raw-not-json": () => Buffer.from("this is not a receipt"),
  "raw-invalid-utf8": (b) => Buffer.concat([b, Buffer.from([0xff, 0xfe])]),
  "raw-duplicate-key": (b) => Buffer.from(b.toString("utf8").replace(/^\s*\{/, '{"spec_version":"2.0.0",')),
  "raw-too-large": () => Buffer.alloc(10 * 1024 * 1024 + 1, 0x20),
  "raw-exactly-limit": (b) => Buffer.concat([b, Buffer.alloc(10 * 1024 * 1024 - b.length, 0x20)]),
};

function loadBase(id, root = CORPUS) {
  const dir = join(root, id);
  const receipt = readFileSync(join(dir, "receipt.atl"));
  return { id, receipt, baseReceipt: receipt, source: readFileSync(join(dir, "source.bin")) };
}

function foreignAnchors() {
  const bitcoin = parseKeepingNumbers(loadBase("rd2-full").receipt.toString("utf8"));
  const rfc3161 = parseKeepingNumbers(loadBase("rd-tsa").receipt.toString("utf8"));
  return {
    bitcoin: bitcoin.anchors.find((a) => a.type === "bitcoin_ots"),
    rfc3161: rfc3161.anchors.find((a) => a.type === "rfc3161"),
  };
}

/** Case directories (`<id>/receipt.atl`, `<id>/source.bin`) under `root`, as [root, id] pairs. */
function caseDirs(root) {
  return readdirSync(root, { withFileTypes: true })
    .filter((entry) => entry.isDirectory() && existsSync(join(root, entry.name, "receipt.atl")))
    .map((entry) => [root, entry.name])
    .sort((a, b) => a[1].localeCompare(b[1]));
}

/**
 * The sample set: the bundled corpus, plus every case directory under `extraRoots` (receipts of
 * real record packages, for instance), which get all corruptions.
 */
export function loadCases(extraRoots = []) {
  const bundled = caseDirs(CORPUS);
  const extra = extraRoots.flatMap((root) => caseDirs(root));
  const foreign = foreignAnchors();
  const cases = [];
  const made = new Set();
  // The one place the matrix is made: every case, under each of the three trust variants it is
  // given for and under every key: none, a well-formed foreign one and a malformed one; the case
  // the corpus signed also under its own key.
  const add = (base, id, fields, trusts = ["none", "full", "rootsOnly"]) => {
    const keys = ["none", "foreign", "malformed", ...(base.id === "log-key" ? ["right"] : [])];
    for (const trust of trusts) {
      for (const key of keys) {
        const named = trusts.length > 1 ? `${id}/${trust}` : id;
        cases.push({ ...base, ...fields, trust, id: key === "none" ? named : `${named}+${key}-key`, key });
      }
    }
  };
  for (const [root, id] of [...bundled, ...extra]) {
    const base = loadBase(id, root);
    add(base, id, { variant: "base" });
    cases.push({ ...base, id: `${id}/trust-broken`, trust: "broken", variant: "trust-broken", explicitErrorOnly: true, key: "none" });
    // The receipt named as the service names its first receipt of a file.
    add(base, `${id}/original-name`, { receiptName: "source.bin.original.atl", variant: "original-name" });
    if (root === CORPUS && !MUTATED_BASES.includes(id)) continue;

    const changedFile = Buffer.from(base.source);
    changedFile[0] ^= 0x01;
    add(base, `${id}/file-changed`, { source: changedFile, variant: "file-changed" });
    add(base, `${id}/file-empty`, { source: Buffer.alloc(0), variant: "file-empty" });

    for (const [name, mutate] of Object.entries(MUTATIONS)) {
      const receipt = parseKeepingNumbers(base.receipt.toString("utf8"));
      if (mutate(receipt, foreign) === false) continue;
      made.add(name);
      add(base, `${id}/${name}`, { receipt: show(receipt), variant: name });
    }
    for (const [name, corrupt] of Object.entries(RAW)) {
      add(base, `${id}/${name}`, { receipt: corrupt(base.receipt), variant: name });
    }
  }
  // A class of corruption that no base could carry would leave the comparison silently thinner.
  const missing = Object.keys(MUTATIONS).filter((name) => !made.has(name));
  if (missing.length > 0) throw new Error(`no case carries the corruption: ${missing.join(", ")}`);
  return cases;
}

export function trustFiles(kind) {
  const spec = TRUST[kind];
  if (!spec) return undefined;
  if (spec.broken) {
    const bytes = new TextEncoder().encode("-----BEGIN CERTIFICATE-----\nAAAA\n");
    return { roots: [{ name: "broken.pem", bytes }], intermediates: undefined };
  }
  const read = (sub) => {
    const dir = join(CORPUS, "trust", sub);
    return readdirSync(dir)
      .sort()
      .map((name) => ({ name, bytes: new Uint8Array(readFileSync(join(dir, name))) }));
  };
  return {
    roots: spec.roots ? read(spec.roots) : undefined,
    intermediates: spec.intermediates ? read(spec.intermediates) : undefined,
  };
}

export const corpusDir = CORPUS;
export const hasCorpus = existsSync(CORPUS);
