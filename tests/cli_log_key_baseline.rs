//! Without `--log-key` the verdict is what it was before the flag existed.
//!
//! `tests/golden/no_flag/*.json` holds, per case, the arguments, the exit code
//! and the whole `--offline --json` output captured from the build that predates
//! `--log-key` (an absent stdout document is `null`; empty stdout and unparsable
//! stdout are told apart). The only difference the
//! current build may show is the new `checkpoint_signature` field, which must
//! read `not_checked` (`null` where the item has no verification result),
//! plus the report-method fields `method` and (batch items) `proofs_valid`,
//! which are `null` exactly where the item has no verification result.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use assert_cmd::Command;
use serde_json::Value;

const ROOT: &str = env!("CARGO_MANIFEST_DIR");
const FIELD: &str = "checkpoint_signature";

fn golden_cases() -> Vec<(String, Value)> {
    let dir = Path::new(ROOT).join("tests/golden/no_flag");
    let mut cases: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let path = entry.unwrap().path();
            let name = path.file_stem().unwrap().to_string_lossy().into_owned();
            let case = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            (name, case)
        })
        .collect();
    cases.sort_by(|a, b| a.0.cmp(&b.0));
    cases
}

/// What the build printed on stdout: nothing, or one JSON document.
/// Text that is neither is a failure, not an absent document.
fn run(args: &[String]) -> (i32, Option<Value>) {
    let data = format!("{ROOT}/test_data");
    let out = Command::cargo_bin("atl-cli")
        .unwrap()
        .arg(&args[0])
        .args(args[1..].iter().map(|a| format!("{data}/{a}")))
        .args(["--offline", "--json"])
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout)
        .unwrap()
        .replace(&data, "<test_data>");
    let json = if text.trim().is_empty() {
        None
    } else {
        Some(
            serde_json::from_str(&text)
                .unwrap_or_else(|e| panic!("stdout is neither empty nor JSON ({e}):\n{text}")),
        )
    };
    (out.status.code().unwrap(), json)
}

/// Remove the new field and return what it held, paired with whether the
/// object carries a verification result (a single result's `verification`
/// object, a batch item's `assessment`). One entry per single result with a
/// `verification` object, one per batch item otherwise.
fn take_signature_fields(json: &mut Value) -> Vec<(bool, Value)> {
    let mut taken = Vec::new();
    if let Some(items) = json.get_mut("items").and_then(Value::as_array_mut) {
        for item in items {
            let object = item.as_object_mut().unwrap();
            let has_result = object.contains_key("assessment");
            let value = object
                .remove(FIELD)
                .expect("every batch item carries the field");
            taken.push((has_result, value));
            for extra in ["method", "proofs_valid"] {
                let added = object
                    .remove(extra)
                    .unwrap_or_else(|| panic!("every batch item carries `{extra}`"));
                assert_eq!(added.is_null(), !has_result, "`{extra}` vs result");
            }
        }
    } else if let Some(object) = json.get_mut("verification").and_then(Value::as_object_mut) {
        let value = object
            .remove(FIELD)
            .expect("verification carries the field");
        taken.push((true, value));
        let method = object
            .remove("method")
            .expect("verification carries `method`");
        assert!(method.is_object(), "`method` is an object");
    }
    taken
}

/// Put the order-dependent parts of a batch document into a canonical form.
///
/// The directory listing order is not specified, so `items` is sorted by file
/// and receipt name. `cross_checks` follow that listing order too: they must
/// still form one chain (each check starts at the file the previous one ended
/// at, indices consecutive), and are then compared as the set of files they
/// cover plus their order-free fields.
///
/// Returns the exact `(from_index, to_index)` sequence of `cross_checks`,
/// read before the indices are dropped from the comparison.
fn normalize(json: &mut Value) -> Vec<(Value, Value)> {
    if let Some(items) = json.get_mut("items").and_then(Value::as_array_mut) {
        items.sort_by_key(|i| (i["file"].to_string(), i["receipt"].to_string()));
    }
    let Some(checks) = json
        .pointer_mut("/consistency/cross_checks")
        .and_then(Value::as_array_mut)
    else {
        return Vec::new();
    };
    let indices: Vec<(Value, Value)> = checks
        .iter()
        .map(|c| (c["from_index"].clone(), c["to_index"].clone()))
        .collect();
    for (n, pair) in checks.windows(2).enumerate() {
        assert_eq!(pair[0]["to_file"], pair[1]["from_file"], "chain at {n}");
        assert_eq!(pair[0]["to_index"], pair[1]["from_index"], "chain at {n}");
    }
    let mut files: Vec<Value> = checks
        .iter()
        .flat_map(|c| [c["from_file"].clone(), c["to_file"].clone()])
        .collect();
    files.sort_by_key(ToString::to_string);
    files.dedup();
    let mut rest: Vec<Value> = checks
        .iter()
        .map(|c| {
            let mut c = c.clone();
            for key in ["from_index", "to_index", "from_file", "to_file"] {
                c.as_object_mut().unwrap().remove(key);
            }
            c
        })
        .collect();
    rest.sort_by_key(ToString::to_string);
    *json.pointer_mut("/consistency/cross_checks").unwrap() =
        serde_json::json!({ "files": files, "checks": rest });
    indices
}

#[test]
fn should_leave_every_bundled_receipt_unchanged_without_flag() {
    let cases = golden_cases();
    assert!(cases.len() >= 20);
    for (name, case) in &cases {
        let args: Vec<String> = serde_json::from_value(case["args"].clone()).unwrap();
        let (code, json) = run(&args);
        assert_eq!(
            i64::from(code),
            case["code"].as_i64().unwrap(),
            "{name}: exit code"
        );
        // A golden `null` means the earlier build printed no document.
        let Some(mut json) = json else {
            assert!(case["json"].is_null(), "{name}: no JSON document printed");
            continue;
        };
        assert!(
            !case["json"].is_null(),
            "{name}: a document was printed where the earlier build printed none"
        );
        let signature = take_signature_fields(&mut json);
        let mut expected = case["json"].clone();
        let indices = normalize(&mut json);
        let expected_indices = normalize(&mut expected);
        assert_eq!(indices, expected_indices, "{name}: cross_checks indices");
        assert_eq!(json, expected, "{name}: JSON apart from `{FIELD}`");
        for (has_result, value) in &signature {
            if *has_result {
                assert_eq!(*value, "not_checked", "{name}: {FIELD}");
            } else {
                assert!(
                    value.is_null(),
                    "{name}: {FIELD} without a result = {value}"
                );
            }
        }
    }
}

#[test]
fn should_cover_every_bundled_receipt_in_the_baseline_table() {
    let mut covered = BTreeSet::new();
    for (_, case) in golden_cases() {
        let args: Vec<String> = serde_json::from_value(case["args"].clone()).unwrap();
        covered.insert(args[2].trim_end_matches('/').to_string());
    }
    let data = PathBuf::from(ROOT).join("test_data");
    let mut receipts = Vec::new();
    for dir in ["receipts/valid", "receipts/invalid"] {
        receipts.push(dir.to_string());
    }
    for set in ["consistent", "inconsistent", "partial"] {
        receipts.push(format!("batch/{set}/receipts"));
    }
    for dir in receipts {
        for entry in std::fs::read_dir(data.join(&dir)).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            let rel = format!("{dir}/{name}");
            assert!(
                covered.contains(&rel) || covered.contains(&dir) || name == "missing-file.atl",
                "{rel} is not in tests/golden/no_flag",
            );
        }
    }
}

#[test]
fn should_compare_cross_check_indices_exactly() {
    let doc = |from: u64, to: u64, ff: &str, tf: &str| serde_json::json!({"from_index": from, "to_index": to, "from_file": ff, "to_file": tf});
    let mut a = serde_json::json!({"consistency": {"cross_checks": [doc(1, 2, "x", "y")]}});
    let mut b = serde_json::json!({"consistency": {"cross_checks": [doc(5, 6, "x", "y")]}});
    assert_ne!(normalize(&mut a), normalize(&mut b));
    assert_eq!(a, b, "everything but the indices is canonical");
}
