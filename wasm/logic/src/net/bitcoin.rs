//! Block-explorer client for the Bitcoin block-header lookup, with the HTTP GET supplied by the
//! caller.
//!
//! This is the counterpart of `atl-cli`'s `net/bitcoin.rs`, which is built on `reqwest` and
//! `tokio` and cannot run in a browser. What it keeps: the same three providers and URLs, the same
//! intake validation of every response (block hash, height, block time, 64-hex fields), the same
//! sorting of the answers into the four [`BlockLookup`] outcomes through the same agreement rule
//! (`verify::anchor::sources_agree`), and the same rule that only a corroborated header is reused.
//! What it replaces: the transport (a callback, [`HttpGet`]), the system clock (passed in) and the
//! ten-minute process cache (a cache that lives for one verification).

#![allow(
    clippy::future_not_send,
    reason = "the module runs on one thread; the lookup session is an `Rc`"
)]

use std::cell::RefCell;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::time::Duration;

use subtle::ConstantTimeEq;

use crate::verify::anchor::{sources_agree, BlockSourceReport};

/// The future an [`HttpGet`] returns.
///
/// It resolves with the response body of a successful request, or the text `atl-cli` records for
/// the failure: `HTTP error: ...` for a transport failure,
/// `HTTP status error: ...` for a 4xx/5xx status, `Read error: ...` for a body that cannot be read.
/// The host words it, so that the same failure reads the same in the result of either tool.
pub type FetchFuture<'a> = Pin<Box<dyn Future<Output = Result<String, String>> + 'a>>;

/// One HTTP GET, performed by whoever hosts the module.
pub trait HttpGet {
    /// Fetch `url` and return the body of a success response.
    ///
    /// `json` says the body is to be read as JSON: it is then decoded strictly as UTF-8 (as
    /// `atl-cli` hands the bytes to its JSON parser), where a text body is decoded leniently (as
    /// `atl-cli` reads the text of the hash step).
    fn get(&self, url: String, timeout: Duration, json: bool) -> FetchFuture<'_>;
}

/// Bitcoin API provider configuration
struct ApiProvider {
    name: &'static str,
    base_url: &'static str,
    two_step: bool,
}

const PROVIDERS: &[ApiProvider] = &[
    ApiProvider {
        name: "blockstream.info",
        base_url: "https://blockstream.info/api",
        two_step: true,
    },
    ApiProvider { name: "mempool.space", base_url: "https://mempool.space/api", two_step: true },
    ApiProvider { name: "blockchain.info", base_url: "https://blockchain.info", two_step: false },
];

/// Time of Bitcoin's genesis block, in seconds since the epoch.
pub const GENESIS_BLOCK_TIME: u64 = 1_231_006_505;

/// A header further ahead than this is not a block time.
pub const MAX_FUTURE_BLOCK_TIME: u64 = 2 * 60 * 60;

/// Reject a block time that cannot be one, against the supplied clock.
///
/// # Errors
///
/// Returns a description of why the value cannot be a block time.
pub fn validate_block_time_against(secs: u64, now: Option<u64>) -> Result<u64, String> {
    if secs < GENESIS_BLOCK_TIME {
        return Err(format!(
            "implausible block time {secs}: earlier than Bitcoin's genesis block \
             ({GENESIS_BLOCK_TIME})"
        ));
    }
    let Some(now) = now else {
        return Err(format!(
            "cannot validate block time {secs}: the system clock is unreadable, so it cannot be \
             bounded from above"
        ));
    };
    if secs > now.saturating_add(MAX_FUTURE_BLOCK_TIME) {
        return Err(format!(
            "implausible block time {secs}: more than {MAX_FUTURE_BLOCK_TIME}s in the future"
        ));
    }
    Ok(secs)
}

/// A block header as one named provider reported it.
#[derive(Debug, Clone)]
pub struct BitcoinBlockInfo {
    /// The block height that was asked about.
    pub height: u64,
    /// The block time, in seconds since the epoch.
    pub timestamp_secs: u64,
    /// Block hash (hex string, 64 chars)
    pub block_hash: String,
    /// Merkle root from block header (hex string, 64 chars)
    pub merkle_root: String,
}

impl BitcoinBlockInfo {
    /// This report, in the shape the anchor fact set publishes.
    #[must_use]
    pub fn to_source_report(&self, source: &str) -> BlockSourceReport {
        BlockSourceReport {
            source: source.to_string(),
            block_hash: self.block_hash.clone(),
            merkle_root: self.merkle_root.clone(),
            block_timestamp_secs: self.timestamp_secs,
        }
    }
}

/// One provider's answer.
#[derive(Debug, Clone)]
pub struct BlockReport {
    /// The provider's name.
    pub source: &'static str,
    /// The header it reported.
    pub info: BitcoinBlockInfo,
}

/// What asking every provider about one block height produced.
#[derive(Debug, Clone)]
pub enum BlockLookup {
    /// Two or more providers reported the same header.
    Corroborated {
        /// The header they agree on.
        info: BitcoinBlockInfo,
        /// What each of them reported.
        reports: Vec<BlockSourceReport>,
    },
    /// Exactly one provider answered; it may neither accept nor refute.
    Uncorroborated {
        /// What the one provider reported.
        reports: Vec<BlockSourceReport>,
        /// Why the others did not answer.
        failures: Vec<String>,
    },
    /// Providers answered and contradicted each other.
    Disagreement {
        /// What each of them reported.
        reports: Vec<BlockSourceReport>,
    },
    /// Nobody answered.
    Unavailable {
        /// Why each provider did not answer.
        failures: Vec<String>,
    },
}

/// Sort the providers' answers into one of the four outcomes. Agreement is unanimity among those
/// who answered, as in `atl-cli`.
#[must_use]
pub fn classify(reports: &[BlockReport], failures: Vec<String>) -> BlockLookup {
    let source_reports: Vec<BlockSourceReport> =
        reports.iter().map(|r| r.info.to_source_report(r.source)).collect();

    match reports.split_first() {
        None => BlockLookup::Unavailable { failures },
        Some((_only, [])) => BlockLookup::Uncorroborated { reports: source_reports, failures },
        Some((first, _rest)) => {
            if sources_agree(&source_reports) {
                // The sources agree on the bytes of the root, whatever the case they wrote them in;
                // `atl-core` later compares the root's text with `hex::encode`'s lowercase, so the
                // root of the header it is handed is lowercase. The reports keep what was said.
                let mut info = first.info.clone();
                info.merkle_root.make_ascii_lowercase();
                BlockLookup::Corroborated { info, reports: source_reports }
            } else {
                BlockLookup::Disagreement { reports: source_reports }
            }
        }
    }
}

/// What the lookups of one verification did, for the caller's decision to fall back to the
/// offline result.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LookupStats {
    /// Heights asked about (cache hits not counted).
    pub asked: usize,
    /// Heights for which at least one provider returned a usable header.
    pub answered: usize,
}

impl LookupStats {
    /// No provider returned a usable header for any height that was asked about.
    #[must_use]
    pub const fn nothing_answered(self) -> bool {
        self.asked > 0 && self.answered == 0
    }
}

struct SessionState {
    http: Rc<dyn HttpGet>,
    now_secs: Option<u64>,
    cache: HashMap<u64, BlockLookup>,
    stats: LookupStats,
}

/// The transport, the clock and the header cache of one verification.
///
/// The lookups find their session through [`Session::enter`]; whoever drives the verification's
/// future enters the session around every poll, so several verifications may be in flight on one
/// thread without seeing each other's state.
#[derive(Clone)]
pub struct Session {
    state: Rc<RefCell<SessionState>>,
}

thread_local! {
    static CURRENT: RefCell<Option<Session>> = const { RefCell::new(None) };
}

/// Restores the previously entered session when dropped.
pub struct EnterGuard {
    previous: Option<Session>,
}

impl Drop for EnterGuard {
    fn drop(&mut self) {
        let previous = self.previous.take();
        CURRENT.with(|slot| *slot.borrow_mut() = previous);
    }
}

impl Session {
    /// A session over the given transport; `now_secs` bounds how far in the future a block time
    /// may lie.
    #[must_use]
    pub fn new(http: Rc<dyn HttpGet>, now_secs: Option<u64>) -> Self {
        Self {
            state: Rc::new(RefCell::new(SessionState {
                http,
                now_secs,
                cache: HashMap::new(),
                stats: LookupStats::default(),
            })),
        }
    }

    /// Make this the session the lookups use until the guard is dropped.
    #[must_use]
    pub fn enter(&self) -> EnterGuard {
        let previous = CURRENT.with(|slot| slot.borrow_mut().replace(self.clone()));
        EnterGuard { previous }
    }

    /// What this session's lookups did so far.
    #[must_use]
    pub fn stats(&self) -> LookupStats {
        self.state.borrow().stats
    }
}

/// Ask every provider about `height` and classify their answers.
///
/// Every provider is queried concurrently on every lookup the session cache cannot serve; only a
/// corroborated header is cached. Outside an entered [`Session`] nobody can be asked and the
/// lookup is [`BlockLookup::Unavailable`].
pub async fn lookup_block(height: u64, timeout: Duration) -> BlockLookup {
    let current = CURRENT.with(|slot| slot.borrow().clone());
    let Some(session) = current else {
        return BlockLookup::Unavailable {
            failures: vec!["no HTTP access configured".to_string()],
        };
    };
    let (cached, http, now_secs) = {
        let state = session.state.borrow();
        (state.cache.get(&height).cloned(), Rc::clone(&state.http), state.now_secs)
    };
    if let Some(hit) = cached {
        return hit;
    }

    let answers = futures::future::join_all(PROVIDERS.iter().map(|p| {
        let http = Rc::clone(&http);
        async move {
            (
                p.name,
                fetch_block_info_from_provider(http.as_ref(), p, height, timeout, now_secs).await,
            )
        }
    }))
    .await;

    let mut reports = Vec::new();
    let mut failures = Vec::new();
    for (name, answer) in answers {
        match answer {
            Ok(info) => reports.push(BlockReport { source: name, info }),
            Err(e) => failures.push(format!("{name}: {e}")),
        }
    }

    let answered = !reports.is_empty();
    let lookup = classify(&reports, failures);
    {
        let mut state = session.state.borrow_mut();
        state.stats.asked = state.stats.asked.saturating_add(1);
        if answered {
            state.stats.answered = state.stats.answered.saturating_add(1);
        }
        if matches!(lookup, BlockLookup::Corroborated { .. }) {
            state.cache.insert(height, lookup.clone());
        }
    }
    lookup
}

async fn fetch_block_info_from_provider(
    http: &dyn HttpGet,
    provider: &ApiProvider,
    height: u64,
    timeout: Duration,
    now_secs: Option<u64>,
) -> Result<BitcoinBlockInfo, String> {
    if provider.two_step {
        fetch_block_info_two_step(http, provider.base_url, height, timeout, now_secs).await
    } else {
        fetch_block_info_single_step(http, provider.base_url, height, timeout, now_secs).await
    }
}

async fn get_text(http: &dyn HttpGet, url: String, timeout: Duration) -> Result<String, String> {
    http.get(url, timeout, false).await
}

/// What `atl-cli` records when the body of a JSON request cannot be decoded, whether it could not be
/// read or could not be parsed.
const JSON_FAILURE: &str = "JSON error: error decoding response body";

async fn get_json(
    http: &dyn HttpGet,
    url: String,
    timeout: Duration,
) -> Result<serde_json::Value, String> {
    // The host words a body it could not read as a read error; read as JSON it is a JSON error.
    let body = http.get(url, timeout, true).await.map_err(|failure| {
        if failure.starts_with("Read error: ") {
            JSON_FAILURE.to_string()
        } else {
            failure
        }
    })?;
    // reqwest's `json()` reports any undecodable body as this, whatever serde said.
    serde_json::from_str(&body).map_err(|_| JSON_FAILURE.to_string())
}

async fn fetch_block_info_two_step(
    http: &dyn HttpGet,
    base_url: &str,
    height: u64,
    timeout: Duration,
    now_secs: Option<u64>,
) -> Result<BitcoinBlockInfo, String> {
    // Step 1: Get block hash by height
    let block_hash = get_text(http, format!("{base_url}/block-height/{height}"), timeout)
        .await?
        .trim()
        .to_string();

    // Validate block hash format (64 hex chars)
    if block_hash.len() != 64 || !block_hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("Invalid block hash format: {block_hash}"));
    }

    // Step 2: Get block details
    let response = get_json(http, format!("{base_url}/block/{block_hash}"), timeout).await?;

    // The detail response must describe the block step 1 named, at the height that was asked for.
    check_reported_hash(field(&response, "id"), &block_hash)?;
    check_reported_height(field(&response, "height"), height)?;

    let timestamp = validate_block_time_against(
        field(&response, "timestamp").as_u64().ok_or("Missing 'timestamp' field")?,
        now_secs,
    )?;
    let merkle_root = hex64(field(&response, "merkle_root"), "merkle_root")?;

    Ok(BitcoinBlockInfo { height, timestamp_secs: timestamp, block_hash, merkle_root })
}

async fn fetch_block_info_single_step(
    http: &dyn HttpGet,
    base_url: &str,
    height: u64,
    timeout: Duration,
    now_secs: Option<u64>,
) -> Result<BitcoinBlockInfo, String> {
    let response =
        get_json(http, format!("{base_url}/block-height/{height}?format=json"), timeout).await?;

    let block = field(&response, "blocks").get(0).ok_or("Missing 'blocks[0]'")?;

    check_reported_height(field(block, "height"), height)?;

    let timestamp = validate_block_time_against(
        field(block, "time").as_u64().ok_or("Missing 'blocks[0].time'")?,
        now_secs,
    )?;
    let block_hash = hex64(field(block, "hash"), "blocks[0].hash")?;
    let merkle_root = hex64(field(block, "mrkl_root"), "blocks[0].mrkl_root")?;

    Ok(BitcoinBlockInfo { height, timestamp_secs: timestamp, block_hash, merkle_root })
}

static NULL: serde_json::Value = serde_json::Value::Null;

/// `value[key]` without indexing: JSON `null` when the key is absent.
fn field<'a>(value: &'a serde_json::Value, key: &str) -> &'a serde_json::Value {
    value.get(key).unwrap_or(&NULL)
}

/// Read a 64-character hex field, or say which field was wrong.
fn hex64(value: &serde_json::Value, field: &str) -> Result<String, String> {
    let text = value.as_str().ok_or_else(|| format!("Missing '{field}' field"))?;
    if text.len() != 64 || !text.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("Invalid {field} format: {text}"));
    }
    Ok(text.to_string())
}

/// The block a response describes must be the block that was asked about.
///
/// # Errors
///
/// Returns a description when the field is absent or names another height.
pub fn check_reported_height(value: &serde_json::Value, requested: u64) -> Result<(), String> {
    let reported = value
        .as_u64()
        .ok_or("Missing 'height' field: the response is not bound to any block height")?;
    if reported != requested {
        return Err(format!(
            "response describes block {reported}, not the requested block {requested}"
        ));
    }
    Ok(())
}

/// The detail response must name the same block the hash lookup returned.
///
/// # Errors
///
/// Returns a description when the field is absent or names another block.
pub fn check_reported_hash(value: &serde_json::Value, expected: &str) -> Result<(), String> {
    let reported = hex64(value, "id")?;
    let same = match (hex::decode(&reported), hex::decode(expected)) {
        (Ok(a), Ok(b)) if a.len() == b.len() => bool::from(a.ct_eq(&b)),
        _ => false,
    };
    if !same {
        return Err(format!(
            "response describes block {reported}, not the block {expected} returned for this \
             height"
        ));
    }
    Ok(())
}
