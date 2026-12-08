// Builds the delivered ES module: the wasm-bindgen glue without its file-loading initializers,
// followed by js/wrapper.js. Usage: node js/assemble.mjs <glue.js> <wrapper.js> <out.mjs>
//
// The glue's `__wbg_load`, `__wbg_init` and the default export locate and fetch a `.wasm` file by
// URL; the delivered module takes bytes only (`initModule`). They are cut out by their markers,
// and the build fails if the glue is not shaped as expected or anything of them is left.

import { readFileSync, writeFileSync } from "node:fs";

const [glueFile, wrapperFile, outFile] = process.argv.slice(2);
const glue = readFileSync(glueFile, "utf8");

const loadStart = glue.indexOf("async function __wbg_load(");
const syncStart = glue.indexOf("function initSync(");
const initStart = glue.indexOf("let __wbg_init_promise;");
if (!(loadStart > 0 && loadStart < syncStart && syncStart < initStart)) {
  throw new Error("the wasm-bindgen glue is not shaped as expected; update js/assemble.mjs");
}
const kept = glue.slice(0, loadStart) + glue.slice(syncStart, initStart);

// The glue releases objects from a FinalizationRegistry, straight into the instance. Once the
// wrapper has retired the instance (`moduleState`), nothing may call into it any more.
const hiddenOf = (text) => text.replace(/^export class (TrustMaterial|Verification) /gm, "class $1 ");
const finalizer = /ptr => wasm\.(__wbg_\w+_free)\(ptr, 1\)/g;
const guardedGlue = hiddenOf(kept).replace(finalizer, 'ptr => { if (moduleState === "ready") wasm.$1(ptr, 1); }');
if ((kept.match(finalizer) ?? []).length !== 2) {
  throw new Error("the glue's finalizers are not shaped as expected; update js/assemble.mjs");
}

// The classes are the glue's own and are used by the wrapper only: a consumer that held them
// could drive the instance past the wrapper's failure handling and request order. Nothing of the
// glue is exported; the wrapper adds its own exports.
if (/^export\s/m.test(guardedGlue)) throw new Error("the glue still exports something");
const forbidden = /__wbg_init|__wbg_load|import\.meta|instantiateStreaming|\bfetch\s*\(|export\s+default|export\s*\{/;
const left = forbidden.exec(guardedGlue);
if (left) throw new Error(`the glue still contains ${left[0]}`);

writeFileSync(outFile, `${guardedGlue.trimEnd()}\n\n${readFileSync(wrapperFile, "utf8")}`);
