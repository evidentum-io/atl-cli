# atl-cli-logic

Compiles the verification logic of `atl-cli` (`src/error.rs`, `src/verify/*`, `src/output/json.rs`) for
`wasm32-unknown-unknown` **from the unchanged sources of the same commit**, included by path
(`#[path = "../../../src/..."]`). Nothing is copied. The version is the workspace version, so the
`method.verifier` the module reports is the `atl-cli/<version>` the command line reports.

Only three places differ from the command line, because the original cannot run in a browser:

- `src/cli.rs` carries `VerificationMode` (the one type of `cli/args.rs` the JSON renderer needs;
  the rest of that file is `clap`).
- `src/net/bitcoin.rs` replaces the `reqwest`-based block-explorer client. Sources, URLs, response
  validation and the agreement rule are the same; the HTTP GET itself is a callback.
- `println!` inside the included files is redirected into a buffer (`src/capture.rs`) so the JSON
  the command line would print is returned as a string, byte for byte.
