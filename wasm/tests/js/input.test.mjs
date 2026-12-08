// The input of `verifyReceipt` and the signature check, through the shipped artifact.

import assert from "node:assert/strict";
import test from "node:test";
import vm from "node:vm";

import { foreignKey, freshModule, input, readyModule, sample, signingKey, workspaceVersion } from "./support.mjs";

const key = (extra = {}) => input("log-key", { online: false, ...extra });
const without = (object, ...names) => Object.fromEntries(Object.entries(object).filter(([k]) => !names.includes(k)));

/** The module refused the input before any verdict: exit code 2, `invalid input: <field>: ...`. */
function assertRefused(result, field) {
  assert.equal(result.exitCode, 2);
  assert.equal(result.json, "");
  assert.equal(result.result, null);
  assert.match(result.error, new RegExp(`^invalid input: ${field}: `), result.error);
}

test("should_report_not_checked_signature_without_log_key", async () => {
  const mod = await readyModule();
  for (const given of [{}, { logKey: undefined }, { logKey: null }]) {
    const result = await mod.verifyReceipt(key(given));
    assert.equal(result.result.verification.checkpoint_signature, "not_checked");
    assert.equal(result.result.verification.method.log_key_id, null);
  }
});

test("should_report_verified_signature_with_log_key", async () => {
  const mod = await readyModule();
  const result = await mod.verifyReceipt(key({ logKey: signingKey }));
  assert.equal(result.result.verification.checkpoint_signature, "verified");
  assert.match(result.result.verification.method.log_key_id, /^sha256:[0-9a-f]{64}$/);
});

test("should_report_failed_signature_with_foreign_key", async () => {
  const mod = await readyModule();
  const result = await mod.verifyReceipt(key({ logKey: foreignKey }));
  assert.equal(result.result.verification.checkpoint_signature, "failed");
  assert.equal(result.exitCode, 1);
  assert.equal(result.result.reason_code, "checkpoint_signature_invalid");
});

test("should_report_no_signature_check_for_a_file_that_does_not_match", async () => {
  const mod = await readyModule();
  const other = new Uint8Array(32).fill(7);
  const result = await mod.verifyReceipt(key({ logKey: signingKey, fileSha256: other }));
  assert.equal(result.exitCode, 1);
  assert.equal(result.result.reason_code, "file_hash_mismatch");
});

test("should_report_atl_cli_version_as_verifier", async () => {
  const mod = await readyModule();
  const result = await mod.verifyReceipt(key());
  assert.equal(result.result.verification.method.verifier, `atl-cli/${workspaceVersion}`);
});

const REFUSED_KEYS = {
  case: signingKey.replace("base64:", "BASE64:"),
  whitespace_leading: ` ${signingKey}`,
  whitespace_trailing: `${signingKey}\n`,
  whitespace_inside: signingKey.replace("base64:", "base64: "),
  without_prefix: signingKey.slice("base64:".length),
  url_safe: "base64:GX9rI-FshTLGq8g4-s1ep4m-DHaykgM0A5v6iz02jWE=",
  without_padding: signingKey.slice(0, -1),
  hex: `base64:${"ab".repeat(32)}`,
  empty: "",
  trailing_bits: `base64:${signingKey.slice(7, 50)}F=`,
  not_a_point: `base64:${Buffer.from([2, ...Array(31).fill(0)]).toString("base64")}`,
  non_ascii: signingKey.replace("base64:G", "base64:Г"),
  short: signingKey.replace("=", "").slice(0, -1),
  long: `${signingKey}A`,
};

for (const [name, logKey] of Object.entries(REFUSED_KEYS)) {
  test(`should_reject_log_key_${name}`, async () => {
    const mod = await readyModule();
    const result = await mod.verifyReceipt(key({ logKey }));
    assert.equal(result.exitCode, 2);
    assert.equal(result.json, "");
    assert.match(result.error, /^log key /, result.error);
    assert.doesNotMatch(result.error, /^invalid input/);
  });
}

test("should_reject_log_key_of_another_type", async () => {
  const mod = await readyModule();
  for (const logKey of [7, new Uint8Array(32), {}, true]) {
    assertRefused(await mod.verifyReceipt(key({ logKey })), "logKey");
  }
});

test("should_accept_the_canonical_input_and_any_field_order", async () => {
  const mod = await readyModule();
  const { receipt, fileSha256, sourceName, receiptName } = key({ logKey: signingKey });
  const reordered = { receiptName, logKey: signingKey, sourceName, fileSha256, receipt, online: false };
  const result = await mod.verifyReceipt(reordered);
  assert.equal(result.error, "");
  assert.equal(result.result.verification.checkpoint_signature, "verified");
  assert.equal(result.result.source_file, "source.bin");
});

test("should_reject_input_unknown_fields", async () => {
  const mod = await readyModule();
  for (const field of ["extra", "LogKey", " logKey", "log_key", "file_sha256", "logkey", "tsa_roots"]) {
    assertRefused(await mod.verifyReceipt(key({ [field]: field === "LogKey" ? signingKey : 1 })), field);
  }
});

test("should_reject_input_that_is_empty_or_not_an_object", async () => {
  const mod = await readyModule();
  assertRefused(await mod.verifyReceipt({}), "receipt");
  for (const bad of [undefined, null, "text", 7, [], () => {}]) {
    assertRefused(await mod.verifyReceipt(bad), "input");
  }
});

test("should_reject_input_required_field_null_or_missing", async () => {
  const mod = await readyModule();
  for (const field of ["receipt", "fileSha256", "sourceName", "receiptName"]) {
    assertRefused(await mod.verifyReceipt(key({ [field]: null })), field);
    assertRefused(await mod.verifyReceipt(without(key(), field)), field);
  }
});

test("should_accept_optional_fields_that_are_null_undefined_or_absent", async () => {
  const mod = await readyModule();
  const unset = { logKey: null, online: null, tsaRoots: null, tsaIntermediates: null, fetchText: null, nowMs: null };
  for (const given of [unset, Object.fromEntries(Object.keys(unset).map((k) => [k, undefined]))]) {
    const result = await mod.verifyReceipt({ ...without(key(), "tsaRoots", "tsaIntermediates"), ...given });
    assert.equal(result.error, "");
    assert.equal(result.result.mode, "offline");
  }
});

test("should_reject_input_wrong_type", async () => {
  const mod = await readyModule();
  const cases = {
    receipt: ["text", new ArrayBuffer(4), [1, 2], 7],
    fileSha256: ["ab".repeat(32), new ArrayBuffer(32), Array(32).fill(0), 7],
    sourceName: [7, null, {}],
    receiptName: [7, null, {}],
    online: ["yes", 1, 0],
    fetchText: ["fetch", {}, 7],
    nowMs: ["1", {}, true],
    tsaRoots: ["root.pem", [{ name: 1, bytes: new Uint8Array(1) }], [{ name: "a", bytes: [1] }], {}],
    tsaIntermediates: [[null], [{}]],
  };
  for (const [field, values] of Object.entries(cases)) {
    for (const value of values) assertRefused(await mod.verifyReceipt(key({ [field]: value })), field);
  }
});

test("should_reject_input_length_of_file_hash", async () => {
  const mod = await readyModule();
  for (const length of [0, 31, 33, 64]) {
    assertRefused(await mod.verifyReceipt(key({ fileSha256: new Uint8Array(length) })), "fileSha256");
  }
});

test("should_reject_input_range_of_now", async () => {
  const mod = await readyModule();
  for (const nowMs of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY]) {
    assertRefused(await mod.verifyReceipt(key({ nowMs })), "nowMs");
  }
});

test("should_accept_fractional_now_and_names_of_any_kind", async () => {
  const mod = await readyModule();
  for (const given of [
    { nowMs: 1_795_000_000_123.75 },
    { sourceName: "отчёт.pdf", receiptName: "отчёт.pdf.original.atl" },
    { sourceName: "", receiptName: "" },
    { sourceName: "x".repeat(100_000) },
  ]) {
    const result = await mod.verifyReceipt(key(given));
    assert.equal(result.error, "", JSON.stringify(Object.keys(given)));
    if (given.sourceName !== undefined) assert.equal(result.result.source_file, given.sourceName);
  }
});

test("should_reject_receipt_over_the_size_limit_and_receipt_that_is_not_utf8", async () => {
  const mod = await readyModule();
  const large = await mod.verifyReceipt(key({ receipt: new Uint8Array(10 * 1024 * 1024 + 1).fill(0x20) }));
  assert.equal(large.exitCode, 2);
  assert.equal(large.json, "");
  assert.match(large.error, /^File too large: receipt\.atl/);

  const { receipt } = sample("log-key");
  const text = await mod.verifyReceipt(key({ receipt: Buffer.concat([receipt, Buffer.from([0xff, 0xfe])]) }));
  assert.equal(text.exitCode, 2);
  assert.equal(text.json, "");
  assert.match(text.error, /stream did not contain valid UTF-8/);
  assert.doesNotMatch(text.error, /^invalid input/);
});

test("should_pass_receipt_text_of_any_kind_to_the_parse_of_atl_cli", async () => {
  const mod = await readyModule();
  const { receipt } = sample("log-key");
  const bom = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), receipt]);
  const padded = Buffer.concat([Buffer.from("  \n\t"), receipt, Buffer.from("\n\n")]);
  for (const bytes of [new Uint8Array(0), bom, padded, Buffer.from("{}"), Buffer.from("[]"), Buffer.from("null")]) {
    const result = await mod.verifyReceipt(key({ receipt: new Uint8Array(bytes), logKey: signingKey }));
    assert.doesNotMatch(result.error, /^invalid input/);
    if (result.exitCode === 2) assert.equal(result.json, "");
    else assert.equal(result.result.verification.checkpoint_signature, "verified");
  }
});

test("should_reject_input_unknown_fields_that_are_not_enumerable_or_are_symbols", async () => {
  const mod = await readyModule();
  const hidden = key();
  Object.defineProperty(hidden, "hidden", { value: 1, enumerable: false });
  assertRefused(await mod.verifyReceipt(hidden), "hidden");
  const symbol = key();
  symbol[Symbol("extra")] = 1;
  assertRefused(await mod.verifyReceipt(symbol), "Symbol\\(extra\\)");
});

test("should_accept_bytes_made_in_another_realm", async () => {
  const mod = await readyModule();
  const foreignBytes = (bytes) => vm.runInNewContext("new Uint8Array(bytes)", { bytes: [...bytes] });
  const given = key({ logKey: signingKey });
  const other = await mod.verifyReceipt({
    ...given,
    receipt: foreignBytes(given.receipt),
    fileSha256: foreignBytes(given.fileSha256),
    tsaRoots: given.tsaRoots.map((file) => ({ name: file.name, bytes: foreignBytes(file.bytes) })),
  });
  const same = await mod.verifyReceipt(given);
  assert.equal(other.error, "");
  assert.equal(other.json, same.json);
  assertRefused(await mod.verifyReceipt({ ...given, receipt: vm.runInNewContext("new Uint16Array(4)") }), "receipt");
});

test("should_report_a_failure_of_the_input_with_a_message_whatever_was_thrown", async () => {
  const mod = await readyModule();
  const throwing = (thrown) => ({
    ...key(),
    get online() {
      throw thrown;
    },
  });
  const hostile = { toString() { throw new Error("no text"); } };
  for (const thrown of [new Error(""), "", undefined, null, Object.create(null), hostile]) {
    const result = await mod.verifyReceipt(throwing(thrown));
    assert.equal(result.exitCode, 2);
    assert.equal(result.json, "");
    assert.equal(typeof result.error, "string");
    assert.notEqual(result.error, "");
  }
});

test("should_reject_a_trust_list_with_a_hole_or_a_non_file_and_stay_usable", async () => {
  const mod = await readyModule();
  const good = input("rd-tsa", { online: false });
  for (const list of [new Array(1), [undefined], [null], [7], [{ name: "a" }]]) {
    assertRefused(await mod.verifyReceipt({ ...good, tsaRoots: list }), "tsaRoots");
    assertRefused(await mod.verifyReceipt({ ...good, tsaIntermediates: list }), "tsaIntermediates");
  }
  assert.equal((await mod.verifyReceipt(good)).exitCode, 0);
});

test("should_retire_the_instance_when_it_cannot_be_started", async () => {
  const mod = await freshModule();
  assert.throws(() => mod.initModule(new Uint8Array(8)), /^Error: the module failed: .*; reload the page$/);
  const result = await mod.verifyReceipt(input("rd-tsa", { online: false }));
  assert.equal(result.exitCode, 2);
  assert.match(result.error, /^the module failed: .*; reload the page$/);
});

test("should_reject_input_unknown_fields_of_a_trust_file", async () => {
  const mod = await readyModule();
  const good = input("rd-tsa", { online: false });
  const [file] = good.tsaRoots;
  assertRefused(await mod.verifyReceipt({ ...good, tsaRoots: [{ ...file, extra: 1 }] }), "tsaRoots\\.extra");
  const hidden = { ...file };
  Object.defineProperty(hidden, "hidden", { value: 1, enumerable: false });
  assertRefused(await mod.verifyReceipt({ ...good, tsaIntermediates: [hidden] }), "tsaIntermediates\\.hidden");
  assert.equal((await mod.verifyReceipt(good)).exitCode, 0);
});

test("should_reject_input_names_with_lone_surrogates", async () => {
  const mod = await readyModule();
  const good = input("rd-tsa", { online: false });
  assertRefused(await mod.verifyReceipt({ ...good, sourceName: "a\ud800.pdf" }), "sourceName");
  assertRefused(await mod.verifyReceipt({ ...good, receiptName: "a\udc00.atl" }), "receiptName");
  const [file] = good.tsaRoots;
  assertRefused(await mod.verifyReceipt({ ...good, tsaRoots: [{ ...file, name: "\ud800" }] }), "tsaRoots");
  assert.equal((await mod.verifyReceipt({ ...good, sourceName: "a\ud83d\ude00.pdf" })).exitCode, 0);
});

test("should_recognise_bytes_by_their_internal_type_only", async () => {
  const mod = await readyModule();
  const good = input("rd-tsa", { online: false });
  const fake = new Uint16Array(4);
  Object.defineProperty(fake, Symbol.toStringTag, { value: "Uint8Array" });
  assertRefused(await mod.verifyReceipt({ ...good, receipt: fake }), "receipt");
  assert.equal((await mod.verifyReceipt(good)).exitCode, 0);
});
