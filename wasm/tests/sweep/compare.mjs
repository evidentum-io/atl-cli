// How the module's result is compared with `atl-cli verify --json`, case by case.

import { EXPECTED_ACCEPTS, EXPECTED_DIVERGENCE } from "./cases.mjs";

/** What the module says of a proof it rejects although atl-cli reads it. */
const REJECTION =
  /selected Bitcoin attestation ends in a digest of \d+ bytes, not the 32-byte|an integer of the proof is 2\^64 or more|height of a Bitcoin attestation of the proof is not a complete|produces a digest of more than \d+ bytes/;

/**
 * The module's rejection of a proof whose chain ends in a digest that is not 32 bytes: the anchor
 * is refuted as an invalid proof, naming the digest, and the receipt is not valid. atl-cli
 * does not reject it, so the two must differ; if they stop differing the workaround is obsolete.
 */
export function expectedAcceptance(cli, mod, base) {
  try {
    const bitcoin = (d) => d.anchor_verification.results.find((a) => a.type === "bitcoin_ots");
    // atl-cli refuses the proof; the module reads it, and gives the result atl-cli gives for the
    // same receipt without the branch it cannot read: byte for byte, with the same exit code.
    if (bitcoin(parseExact(cli.stdout)).reason_code !== "bitcoin_ots_proof_invalid") return "atl-cli did not refuse the proof";
    if (mod.code !== base.code || mod.stdout !== base.stdout) return "the module's result is not the result of the receipt without the branch";
    return null;
  } catch {
    return "the module or atl-cli gave no result";
  }
}

/** Parses a document keeping every number as written, so integers beyond 2^53 compare exactly. */
const parseExact = (text) =>
  JSON.parse(text, (_key, value, context) => (typeof value === "number" ? JSON.rawJSON(context.source) : value));

export function expectedDivergence(cli, mod) {
  if (cli.stdout === mod.stdout) return "atl-cli now gives the module's result: the workaround is obsolete";
  try {
    const theirs = parseExact(cli.stdout);
    const ours = parseExact(mod.stdout);
    // What may differ is the rejected anchor and what follows from it (the verdict, the anchor and
    // trust summaries, the error list, and the mode: a rejected proof asks no explorer, so the
    // module reports offline where atl-cli went online). Everything else must be the same, byte for
    // byte.
    const rest = (d) => JSON.stringify({ source_file: d.source_file, receipt_file: d.receipt_file, file_hash: d.file_hash, verification: d.verification });
    if (rest(theirs) !== rest(ours)) return "the module changed something besides the rejected anchor and its consequences";
    const rejected = ours.anchor_verification.results.findIndex(
      (a) => a.type === "bitcoin_ots" && a.state === "refuted" && a.reason_code === "bitcoin_ots_proof_invalid" && REJECTION.test(a.error ?? ""),
    );
    if (rejected < 0) return "the module did not reject the proof as specified";
    // The verdict that follows. A receipt that atl-cli already refutes (another file, a foreign
    // key) stays as atl-cli has it. Otherwise the refuted anchor refutes the anchor, not the
    // receipt: it is untrusted, exit code 3, and what is missing is the quorum when another
    // anchor was verified, and any anchor when none was.
    const others0 = ours.anchor_verification.results.filter((_a, i) => i !== rejected);
    const expected =
      theirs.status === "invalid"
        ? { code: 1, status: "invalid", reason: theirs.reason_code }
        : {
            code: 3,
            status: "untrusted",
            reason: others0.some((a) => a.state === "verified") ? "anchor_quorum_unmet" : "receipt_unanchored",
          };
    // A rejected proof asks no explorer: the module reports offline where atl-cli may have gone
    // online.
    if (ours.mode !== "offline") return `the mode is ${ours.mode}; expected offline`;
    if (mod.code !== expected.code || ours.status !== expected.status || ours.reason_code !== expected.reason) {
      return `the verdict is exit code ${mod.code}, ${ours.status}, ${ours.reason_code}; expected ${expected.code}, ${expected.status}, ${expected.reason}`;
    }
    const others = (d) => JSON.stringify(d.anchor_verification.results.filter((_a, i) => i !== rejected));
    if (others(theirs) !== others(ours)) return "the module changed the result of an anchor that was not rejected";
    return null;
  } catch {
    return "the module or atl-cli gave no result";
  }
}

export function disagreement(cli, mod, testCase) {
  if (cli.code !== mod.code) return `exit code: atl-cli ${cli.code}, module ${mod.code}`;
  if (testCase.explicitErrorOnly) {
    // No JSON on either side: the exit code and an explicit error on both are what is compared;
    // the text names a path for atl-cli and a file name for the module.
    const ok = cli.stdout === "" && mod.stdout === "" && cli.stderr !== "" && mod.stderr !== "";
    return ok ? null : "a run without a result must end in an explicit error on both sides";
  }
  if (cli.stdout !== "" || mod.stdout !== "") {
    return cli.stdout === mod.stdout ? null : "the JSON documents differ";
  }
  return cli.stderr === mod.stderr ? null : `error text: atl-cli ${JSON.stringify(cli.stderr)}, module ${JSON.stringify(mod.stderr)}`;
}

/**
 * atl-cli was asked to go online for a sample that needs a header and printed its offline result
 * (its connectivity probe failed): the sample was not compared online, whatever the module did.
 */
export function stayedOffline(stdout) {
  try {
    const document = JSON.parse(stdout);
    return (
      document.mode === "offline" &&
      document.anchor_verification.results.some(
        (a) => a.type === "bitcoin_ots" && a.reason_code === "bitcoin_block_not_checked",
      )
    );
  } catch {
    return false;
  }
}

/** atl-cli asked the explorers and not one of them returned a header for any height. */
export function nothingAnswered(stdout) {
  try {
    const bitcoin = JSON.parse(stdout).anchor_verification.results.filter((a) => a.type === "bitcoin_ots");
    return (
      bitcoin.some((a) => a.reason_code === "bitcoin_block_unavailable") &&
      bitcoin.every((a) => (a.block_sources ?? []).length === 0)
    );
  } catch {
    return false;
  }
}


/**
 * A key the command line refuses as an argument: both end in exit code 2 with no result, and the
 * module's error is the text the command line gives for the key.
 */
function keyRefusal(cli, mod) {
  if (cli.code !== 2 || mod.code !== 2) return `exit code: atl-cli ${cli.code}, module ${mod.code}`;
  if (cli.stdout !== "" || mod.stdout !== "") return "a refused key must give no result";
  const reason = mod.stderr.trim();
  return reason !== "" && cli.stderr.includes(`: ${reason}`)
    ? null
    : `error text: atl-cli ${JSON.stringify(cli.stderr)}, module ${JSON.stringify(mod.stderr)}`;
}

/**
 * The one comparison of the module with atl-cli. An input the command line refuses is settled
 * first; the expected differences apply only to a check that took place.
 */
export function compare(testCase, cli, mod, base) {
  if (testCase.key === "malformed") return { problem: keyRefusal(cli, mod), diverged: false };
  if (EXPECTED_ACCEPTS.includes(testCase.variant)) {
    return { problem: expectedAcceptance(cli, mod, base), diverged: true };
  }
  if (EXPECTED_DIVERGENCE.includes(testCase.variant)) {
    return { problem: expectedDivergence(cli, mod), diverged: true };
  }
  return { problem: disagreement(cli, mod, testCase), diverged: false };
}
