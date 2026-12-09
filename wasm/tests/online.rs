//! The block-explorer pass, driven through the machine with recorded explorer responses.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code"
)]

mod common;

use std::collections::HashMap;

use atl_verify_wasm::{Machine, Outcome, Start};
use serde_json::Value;

const NOW_SECS: u64 = 1_795_000_000;

/// The recorded `{url: body}` responses of one height.
fn recorded(height: u32) -> HashMap<String, String> {
    let path = common::corpus().join(format!("bitcoin/{height}.json"));
    serde_json::from_str(&std::fs::read_to_string(path).expect("recording")).expect("json")
}

struct Run {
    outcome: Outcome,
    requested: Vec<String>,
}

/// Run `id` online, answering each queued request from `answer` (`None` is a failed request).
fn run_online(id: &str, answer: impl Fn(&str) -> Option<String>) -> Run {
    let sample = common::sample(id);
    let mut machine = Machine::new(Start {
        file_sha256: common::sha256(&sample.source),
        receipt: sample.receipt,
        source_name: "source.bin".to_string(),
        receipt_name: "receipt.atl".to_string(),
        log_key: None,
        trust: Some(common::trust()),
        online_now_secs: Some(NOW_SECS),
    });
    let mut requested = Vec::new();
    for _round in 0..16 {
        if machine.poll() {
            let outcome = machine.outcome().expect("finished").clone();
            return Run { outcome, requested };
        }
        let queued = machine.take_requests();
        assert!(!queued.is_empty(), "stalled with nothing to ask");
        for request in queued {
            assert_eq!(request.timeout_ms, 10_000);
            requested.push(request.url.clone());
            let response = answer(&request.url).ok_or_else(|| "HTTP status 404".to_string());
            machine.deliver(request.id, response);
        }
    }
    panic!("the lookup did not converge");
}

fn from_recording(height: u32) -> impl Fn(&str) -> Option<String> {
    let responses = recorded(height);
    move |url| responses.get(url).cloned()
}

fn document(run: &Run) -> Value {
    serde_json::from_str(&run.outcome.json).expect("a JSON document")
}

fn bitcoin_anchor(document: &Value) -> &Value {
    document["anchor_verification"]["results"]
        .as_array()
        .expect("results")
        .iter()
        .find(|anchor| anchor["type"] == "bitcoin_ots")
        .expect("a bitcoin anchor")
}

#[test]
fn two_agreeing_explorers_confirm_the_anchor() {
    let run = run_online("rd-full", from_recording(932_897));
    let document = document(&run);
    assert_eq!(document["mode"], "online");
    let anchor = bitcoin_anchor(&document);
    assert_eq!(anchor["state"], "verified", "{anchor}");
    assert_eq!(run.outcome.exit_code, 0);
    assert_eq!(document["status"], "valid");
    assert_eq!(anchor["block_sources"].as_array().expect("sources").len(), 3);
    // Three providers, the two block-explorer ones in two steps.
    assert_eq!(run.requested.len(), 5);
}

#[test]
fn the_lookup_asks_for_the_height_the_proof_names() {
    let run = run_online("rd-full", from_recording(932_897));
    assert!(
        run.requested.iter().any(|url| url == "https://blockstream.info/api/block-height/932897")
    );
    assert!(run.requested.iter().any(|url| url == "https://mempool.space/api/block-height/932897"));
    assert!(
        run.requested
            .iter()
            .any(|url| url == "https://blockchain.info/block-height/932897?format=json")
    );
}

#[test]
fn no_answer_from_anybody_gives_the_offline_result() {
    let online = run_online("rd-full", |_| None);
    let offline = {
        let sample = common::sample("rd-full");
        let mut machine = Machine::new(Start {
            file_sha256: common::sha256(&sample.source),
            receipt: sample.receipt,
            source_name: "source.bin".to_string(),
            receipt_name: "receipt.atl".to_string(),
            log_key: None,
            trust: Some(common::trust()),
            online_now_secs: None,
        });
        assert!(machine.poll());
        machine.outcome().expect("finished").clone()
    };
    assert_eq!(online.outcome, offline);
    assert_eq!(document(&online)["mode"], "offline");
}

#[test]
fn one_answering_explorer_cannot_settle_the_anchor() {
    let responses = recorded(932_897);
    let run = run_online("rd-full", |url| {
        url.contains("mempool.space").then(|| responses.get(url).cloned()).flatten()
    });
    let document = document(&run);
    assert_eq!(document["mode"], "online");
    let anchor = bitcoin_anchor(&document);
    assert_eq!(anchor["reason_code"], "bitcoin_single_source_only", "{anchor}");
    assert_ne!(run.outcome.exit_code, 0);
}

#[test]
fn contradicting_explorers_settle_nothing() {
    let responses = recorded(932_897);
    let run = run_online("rd-full", |url| {
        let body = responses.get(url)?.clone();
        Some(if url.contains("blockchain.info") {
            let mut changed = body;
            let at = changed.find("\"mrkl_root\":\"").expect("field") + "\"mrkl_root\":\"".len();
            changed.replace_range(at..at + 64, &"0".repeat(64));
            changed
        } else {
            body
        })
    });
    let anchor_state = bitcoin_anchor(&document(&run))["reason_code"].clone();
    assert_eq!(anchor_state, "bitcoin_providers_disagree");
    assert_ne!(run.outcome.exit_code, 0);
}

#[test]
fn a_header_that_is_not_the_proofs_refutes_the_anchor() {
    let responses = recorded(932_897);
    let run = run_online("rd-full", |url| {
        let mut body = responses.get(url)?.clone();
        for field in ["\"merkle_root\":\"", "\"mrkl_root\":\""] {
            if let Some(at) = body.find(field) {
                let start = at + field.len();
                body.replace_range(start..start + 64, &"1".repeat(64));
            }
        }
        Some(body)
    });
    let document = document(&run);
    // Three explorers agree on a header whose Merkle root is not the proof's.
    assert_eq!(document["mode"], "online");
    assert_eq!(bitcoin_anchor(&document)["reason_code"], "bitcoin_merkle_root_mismatch");
    assert_ne!(run.outcome.exit_code, 0);
}

#[test]
fn a_response_for_another_block_is_discarded_at_intake() {
    let responses = recorded(932_897);
    let run = run_online("rd-full", |url| {
        let body = responses.get(url)?.clone();
        Some(
            body.replace("\"height\":932897", "\"height\":1")
                .replace("\"height\": 932897", "\"height\": 1"),
        )
    });
    assert_eq!(document(&run)["mode"], "offline");
}

#[test]
fn a_block_time_in_the_future_is_discarded_at_intake() {
    let responses = recorded(932_897);
    let run = run_online("rd-full", |url| {
        let body = responses.get(url)?.clone();
        let mut value: Value = serde_json::from_str(&body).ok().unwrap_or(Value::Null);
        if value.is_null() {
            return Some(body);
        }
        let future = NOW_SECS + 10 * 3600;
        if let Some(object) = value.as_object_mut() {
            if object.contains_key("timestamp") {
                object.insert("timestamp".to_string(), future.into());
            }
            if let Some(block) = object.get_mut("blocks").and_then(|b| b.get_mut(0)) {
                block["time"] = future.into();
            }
        }
        Some(value.to_string())
    });
    assert_eq!(document(&run)["mode"], "offline");
}

#[test]
fn a_height_asked_twice_is_asked_once() {
    let run = run_online("rd-full", from_recording(932_897));
    let mut seen = run.requested.clone();
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), run.requested.len());
}

#[test]
fn a_tsa_only_receipt_never_queues_a_request() {
    let run = run_online("rd-tsa", |_| panic!("no request expected"));
    assert!(run.requested.is_empty());
    assert_eq!(run.outcome.exit_code, 0);
}

#[test]
fn several_machines_can_be_in_flight_together() {
    let mk = |id: &str| {
        let sample = common::sample(id);
        Machine::new(Start {
            file_sha256: common::sha256(&sample.source),
            receipt: sample.receipt,
            source_name: "source.bin".to_string(),
            receipt_name: "receipt.atl".to_string(),
            log_key: None,
            trust: Some(common::trust()),
            online_now_secs: Some(NOW_SECS),
        })
    };
    let (mut a, mut b) = (mk("rd-full"), mk("rd2-full"));
    let (first, second) = (recorded(932_897), recorded(933_000));
    let mut done = (false, false);
    for _ in 0..16 {
        if !done.0 {
            done.0 = a.poll();
        }
        if !done.1 {
            done.1 = b.poll();
        }
        for request in a.take_requests() {
            a.deliver(
                request.id,
                first.get(&request.url).cloned().ok_or_else(|| "404".to_string()),
            );
        }
        for request in b.take_requests() {
            b.deliver(
                request.id,
                second.get(&request.url).cloned().ok_or_else(|| "404".to_string()),
            );
        }
    }
    assert!(done.0 && done.1);
    for machine in [&a, &b] {
        let value: Value =
            serde_json::from_str(&machine.outcome().expect("outcome").json).expect("json");
        assert_eq!(value["mode"], "online");
    }
}

#[test]
fn the_offline_fallback_needs_every_height_to_have_failed() {
    use atl_cli_logic::net::bitcoin::LookupStats;
    // Nothing asked: nothing to fall back from.
    assert!(!LookupStats { asked: 0, answered: 0 }.nothing_answered());
    // Two heights, a header for one of them: the online result stands, per anchor.
    assert!(!LookupStats { asked: 2, answered: 1 }.nothing_answered());
    assert!(!LookupStats { asked: 2, answered: 2 }.nothing_answered());
    // No height got a header from any source.
    assert!(LookupStats { asked: 1, answered: 0 }.nothing_answered());
    assert!(LookupStats { asked: 2, answered: 0 }.nothing_answered());
}

#[test]
fn an_explorer_that_writes_the_root_in_capitals_does_not_refute_a_true_match() {
    let responses = recorded(932_897);
    // blockstream.info is the first source: the root the proof is compared with is its text.
    let run = run_online("rd-full", |url| {
        let body = responses.get(url)?.clone();
        if !url.starts_with("https://blockstream.info/api/block/") {
            return Some(body);
        }
        let field = "\"merkle_root\":\"";
        let at = body.find(field)? + field.len();
        let upper = body[at..at + 64].to_ascii_uppercase();
        Some(format!("{}{}{}", &body[..at], upper, &body[at + 64..]))
    });
    let document = document(&run);
    let anchor = bitcoin_anchor(&document);
    assert_eq!(anchor["state"], "verified", "{anchor}");
    assert_eq!(run.outcome.exit_code, 0);
    // What the source said is shown as it said it, and so is the root the lookup settled on.
    let said = anchor["block_sources"][0]["merkle_root"].as_str().unwrap();
    assert!(said.chars().any(char::is_uppercase));
    assert_eq!(anchor["block_merkle_root"], format!("sha256:{said}"));
}

#[test]
fn a_true_mismatch_publishes_the_root_as_the_first_source_wrote_it() {
    let responses = recorded(932_897);
    // Every source tells the same capitals, but the proof's root is not the block's: a refutation,
    // in which the published root is still what the first source wrote.
    let sample = common::sample("rd-full");
    let mut machine = Machine::new(Start {
        file_sha256: common::sha256(&sample.source),
        receipt: wrong_root_receipt(&sample.receipt),
        source_name: "source.bin".to_string(),
        receipt_name: "receipt.atl".to_string(),
        log_key: None,
        trust: Some(common::trust()),
        online_now_secs: Some(NOW_SECS),
    });
    for _ in 0..16 {
        if machine.poll() {
            break;
        }
        for request in machine.take_requests() {
            let answer = responses.get(&request.url).map(|body| shout_root(&request.url, body));
            machine.deliver(request.id, answer.ok_or_else(|| "HTTP status 404".to_string()));
        }
    }
    let document: Value = serde_json::from_str(&machine.outcome().expect("finished").json).unwrap();
    let anchor = bitcoin_anchor(&document);
    assert_eq!(anchor["reason_code"], "bitcoin_merkle_root_mismatch", "{anchor}");
    let said = anchor["block_sources"][0]["merkle_root"].as_str().unwrap();
    assert!(said.chars().any(char::is_uppercase));
    assert_eq!(anchor["block_merkle_root"], format!("sha256:{said}"));
}

/// The body with the first source's merkle root in capitals (blockstream's block detail only).
fn shout_root(url: &str, body: &str) -> String {
    let field = "\"merkle_root\":\"";
    match body.find(field) {
        Some(at) if url.starts_with("https://blockstream.info/api/block/") => {
            let start = at + field.len();
            format!(
                "{}{}{}",
                &body[..start],
                body[start..start + 64].to_ascii_uppercase(),
                &body[start + 64..]
            )
        }
        _ => body.to_string(),
    }
}

/// `receipt` with a hash operation put before the Bitcoin attestation: the chain still ends in 32
/// bytes, but not in the block's root.
fn wrong_root_receipt(receipt: &[u8]) -> Vec<u8> {
    use base64::Engine as _;
    let mut value: Value = serde_json::from_slice(receipt).unwrap();
    let anchors = value["anchors"].as_array_mut().unwrap();
    let anchor = anchors.iter_mut().find(|a| a["type"] == "bitcoin_ots").unwrap();
    let engine = base64::engine::general_purpose::STANDARD;
    let text = anchor["ots_proof"].as_str().unwrap().strip_prefix("base64:").unwrap().to_string();
    let mut proof = engine.decode(text).unwrap();
    let tag = [0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01];
    let at = proof.windows(8).position(|window| window == tag).unwrap();
    proof.insert(at - 1, 0x08);
    anchor["ots_proof"] = Value::String(format!("base64:{}", engine.encode(proof)));
    serde_json::to_vec(&value).unwrap()
}
