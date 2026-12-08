# Batch Mode Pairs a File with Its Original Receipt

**Initiative**: in batch mode, `atl-cli` treats `X.original.atl` as a receipt for `X`,
exactly as it treats `X.atl`.

**Why**: the Evidentum web app names the original receipt (the one issued when the file
was ingested) `<name>.original.atl` and the current receipt `<name>.atl`. Batch mode
pairs only `X` with `X.atl`, so a directory holding `X` and `X.original.atl` verifies
nothing: both land in `unmatched`, the batch is `untrusted` with
`batch_items_unmatched`, exit 3.

**Release**: fix, version 0.13.0 → 0.13.1.

---

## Execution Order

1. BATCH-1 — one task, one repository (`atl-cli`), no dependencies.

## Blockers

| Task | Blocked by | Reason |
|------|------------|--------|
| BATCH-1 | — | — |

---

## Specs Index

| Status | Spec File | Task Summary |
|--------|-----------|--------------|
| [ ] | [BATCH-1.md](specs/BATCH-1.md) | Pair `X` with `X.original.atl` in batch mode; one naming rule; receipt name in report rows |

---

## Review budget

Spec review and code review budgets follow the project's review policy; the numbers are
not copied here. Counters are kept in the tables below.

### Spec review

| Round | Verdict | Findings | Notes |
|-------|---------|----------|-------|

### Code review

| Round | Verdict | Findings | Notes |
|-------|---------|----------|-------|

---

## Definition of Done

1. [ ] Every acceptance criterion of BATCH-1 holds
2. [ ] `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --no-fail-fast` clean for the crate
3. [ ] Code review: APPROVE
4. [ ] CI green on the PR, merged, tag `v0.13.1`

---

## Revision History

| Date | Change |
|------|--------|
| 2026-12-08 | Initial draft |
