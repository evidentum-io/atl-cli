// Compares the module with `atl-cli verify --json` over the sample set, in offline and online mode.
//
//   node tests/sweep/sweep.mjs --atl-cli <atl-cli binary> [--dist <dir>] [--mode offline|online|both]
//                              [--filter <substring>] [--extra <dir>]... [--report <file>]
//
// Each case runs under no key, a well-formed foreign key and a malformed one (the command line
// refuses that as an argument, the module ends in exit code 2); the corpus case the test seed
// signed also runs under its own key. The online half runs the cases without a key and the signed
// case under its key.
//
// For every case the module and the command line get the same receipt bytes, the same file and the
// same trust files. They must agree on the exit code and, when the command line printed a JSON
// document, on that document byte for byte; when it ended in an error, on the error text.
// `--extra <dir>` adds case directories (`<id>/receipt.atl` + `<id>/source.bin`) such as copies of
// real record-package receipts; each gets every variant and corruption.
// Exit status 0 only when every case agrees.

import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseArgs } from "node:util";
import { pathToFileURL } from "node:url";

import { compare, nothingAnswered, stayedOffline } from "./compare.mjs";
import { EXPECTED_ACCEPTS, keyText, loadCases, trustFiles } from "./cases.mjs";
import { replayFetch } from "./replay.mjs";

const { values: options } = parseArgs({
  options: {
    "atl-cli": { type: "string" },
    dist: { type: "string", default: process.env.ATL_DIST_DIR ?? new URL("../../dist/", import.meta.url).pathname },
    mode: { type: "string", default: "both" },
    filter: { type: "string", default: "" },
    report: { type: "string" },
    extra: { type: "string", multiple: true, default: [] },
    "pause-ms": { type: "string", default: "1500" },
    retries: { type: "string", default: "0" },
  },
});
if (!options["atl-cli"]) throw new Error("--atl-cli <binary> is required");

const { initModule, verifyReceipt } = await import(pathToFileURL(join(options.dist, "atl_verify.mjs")));
initModule(readFileSync(join(options.dist, "atl_verify.wasm")));

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const sha256 = (bytes) => new Uint8Array(createHash("sha256").update(bytes).digest());

function writeTrustDirs(work, kind) {
  const files = trustFiles(kind);
  const flags = [];
  if (files?.roots) {
    const dir = join(work, "roots");
    mkdirSync(dir);
    for (const f of files.roots) writeFileSync(join(dir, f.name), f.bytes);
    flags.push("--tsa-trust-store", dir);
  }
  if (files?.intermediates) {
    const dir = join(work, "intermediates");
    mkdirSync(dir);
    for (const f of files.intermediates) writeFileSync(join(dir, f.name), f.bytes);
    flags.push("--tsa-intermediates", dir);
  }
  return flags;
}

const receiptNameOf = (testCase) => testCase.receiptName ?? "receipt.atl";

const keyFlags = (testCase) => {
  const key = keyText(testCase.key);
  return key === undefined ? [] : ["--log-key", key];
};

function runCli(testCase, mode) {
  const work = mkdtempSync(join(tmpdir(), "atl-sweep-"));
  try {
    writeFileSync(join(work, "source.bin"), testCase.source);
    writeFileSync(join(work, receiptNameOf(testCase)), testCase.receipt);
    const flags = writeTrustDirs(work, testCase.trust);
    const run = spawnSync(
      options["atl-cli"],
      ["verify", "source.bin", receiptNameOf(testCase), "--json", "--no-color", `--${mode}`, ...flags, ...keyFlags(testCase)],
      { cwd: work, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 },
    );
    return { code: run.status, stdout: run.stdout, stderr: run.stderr };
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

async function runModule(testCase, mode, cli) {
  const realFetch = globalThis.fetch;
  if (mode === "online") globalThis.fetch = replayFetch(cli.stdout);
  try {
    return await runModuleWith(testCase, mode);
  } finally {
    globalThis.fetch = realFetch;
  }
}

async function runModuleWith(testCase, mode) {
  const files = trustFiles(testCase.trust);
  const result = await verifyReceipt({
    receipt: new Uint8Array(testCase.receipt),
    fileSha256: sha256(testCase.source),
    sourceName: "source.bin",
    receiptName: receiptNameOf(testCase),
    tsaRoots: files?.roots,
    tsaIntermediates: files?.intermediates,
    logKey: keyText(testCase.key),
    online: mode === "online",
  });
  return { code: result.exitCode, stdout: result.json, stderr: result.error === "" ? "" : `${result.error}\n` };
}

const modes = options.mode === "both" ? ["offline", "online"] : [options.mode];
const retries = Number(options.retries);
const pause = Number(options["pause-ms"]);
const onlineKeys = new Set(["none", "right"]);
const cases = loadCases(options.extra).filter((c) => c.id.includes(options.filter));
const report = { cases: 0, runs: 0, agree: 0, disagree: 0, wentOnline: 0, refusedEverywhere: [], notCompared: [], expectedDivergences: [], byExitCode: {}, failures: [] };

for (const testCase of cases) {
  report.cases += 1;
  for (const mode of modes) {
    // The online half runs the cases that need no key and the one that has its own.
    if (mode === "online" && !onlineKeys.has(testCase.key)) continue;
    let attempt = 0;
    for (;;) {
      let cli = runCli(testCase, mode);
      // A failed connectivity probe makes atl-cli print the offline result; ask again, and if it
      // still will not go online the sample counts as not compared (and the run fails).
      for (let again = 0; again < 3 && mode === "online" && stayedOffline(cli.stdout); again += 1) {
        await sleep(pause);
        cli = runCli(testCase, mode);
      }
      if (mode === "online" && stayedOffline(cli.stdout)) report.notCompared.push(testCase.id);
      const accepts = EXPECTED_ACCEPTS.includes(testCase.variant) && testCase.key !== "malformed";
      // What the module must give for an accepted variant is atl-cli's result for the receipt as
      // it was before the variant was made; the explorers' answers are those of that run.
      const base = accepts ? runCli({ ...testCase, receipt: testCase.baseReceipt }, mode) : null;
      if (accepts && mode === "online" && stayedOffline(base.stdout)) report.notCompared.push(testCase.id);
      const mod = await runModule(testCase, mode, accepts ? base : cli);
      const online = (accepts ? base : cli).stdout.includes('"mode": "online"');
      if (online) {
        console.error(`online ${testCase.id}`);
        await sleep(pause);
      }
      // When no explorer returned any header, atl-cli's online result says so; the expected answer
      // for that case is the result of `atl-cli --offline`, so that is what the module is held to.
      let reference = cli;
      if (mode === "online" && nothingAnswered(cli.stdout)) {
        reference = runCli(testCase, "offline");
        report.refusedEverywhere.push(testCase.id);
      }
      const { problem, diverged } = compare(testCase, reference, mod, base);
      if (diverged && problem === null) report.expectedDivergences.push(`${testCase.id} (${mode})`);
      // The module is replayed atl-cli's own explorer answers (see `replayFetch`), so a difference is
      // never an explorer's doing; `--retries` is for a run of atl-cli that failed on its own.
      if (problem !== null && online && attempt < retries) {
        attempt += 1;
        continue;
      }
      report.runs += 1;
      if (online) report.wentOnline += 1;
      report.byExitCode[`${mode}:${reference.code}`] = (report.byExitCode[`${mode}:${reference.code}`] ?? 0) + 1;
      if (problem === null) {
        report.agree += 1;
      } else {
        report.disagree += 1;
        report.failures.push({ case: testCase.id, mode, problem, cli: reference.stdout || reference.stderr, module: mod.stdout || mod.stderr });
      }
      break;
    }
  }
}

console.log(JSON.stringify({ ...report, failures: report.failures.map((f) => ({ case: f.case, mode: f.mode, problem: f.problem })) }, null, 2));
if (options.report) writeFileSync(options.report, JSON.stringify(report, null, 2));
// An online comparison counts only if the explorers were reached: with none answering anywhere, the
// Bitcoin samples were compared offline, which the other half already does.
const notCompared =
  modes.includes("online") &&
  (report.wentOnline === 0 || report.refusedEverywhere.length > 0 || report.notCompared.length > 0);
if (notCompared) {
  const which = [...report.refusedEverywhere, ...report.notCompared].join(", ") || "any case";
  console.error(`the online comparison was not performed: no explorer answered, or atl-cli stayed offline, for ${which}`);
}
process.exit(report.disagree === 0 && report.runs > 0 && !notCompared ? 0 : 1);
