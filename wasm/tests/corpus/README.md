# Sample set of the comparison

Public material only. Every case is a directory `<id>/receipt.atl` + `<id>/source.bin`.

| directory | tier | origin |
|---|---|---|
| `rd-full`, `rd-tsa`, `rd-lite` | full (RFC 3161 + Bitcoin, Super-Tree), tsa, lite | `real-data/receipt-*.atl` with `real-data/testfile.txt` |
| `rd2-full`, `rd2-tsa`, `rd2-lite` | the same three tiers of a second payload | `real-data/receipt2-*.atl` with `real-data/testfile2.txt` |
| `td-document`, `td-contract` | lite, Super-Tree, placeholder signature | `test_data/receipts/valid/` with `test_data/files/` |
| `td-bad-*` | one defect each: broken proofs, hostile times, a later minor version, an unsupported version, missing fields, broken JSON | `test_data/receipts/invalid/` with the file whose hash the receipt names (`test_data/files/document.pdf` where it names none) |
| `log-key` | the receipt of `td-document` re-signed under a fixed test seed (`0x2a` repeated 32 times), with its source file and the public key as `--log-key` takes it (`key.txt`) | derived from `test_data/` |

`trust/roots` and `trust/intermediates` are public TSA root and intermediate certificates.

`bitcoin/<height>.json` holds the block-explorer responses (`{url: body}`) recorded for the heights
the full-tier receipts name (`node tests/sweep/record_blocks.mjs`), so the online path is tested
without a network.

The corrupted variants (`tests/sweep/cases.mjs`, `MUTATED_BASES`) are made from `rd-full`, `rd2-full`, `rd-tsa`,
`rd-lite`, `td-document` and `log-key`.

Shapes of receipt for which there is no public base, and so no case: RFC 3161 with a Super-Tree proof
and without a Bitcoin anchor; Bitcoin and RFC 3161 without a Super-Tree proof.
