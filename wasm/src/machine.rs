//! A verification as a state machine the host drives, so the module itself never waits.
//!
//! The block lookups of an online run need HTTP responses. Instead of calling out to the host and
//! suspending inside the module, the verification's future is polled by hand: when it asks for a
//! URL the request is queued and the poll returns "not finished"; the host performs the queued
//! requests, delivers the responses, and polls again. Every call into the module is synchronous,
//! so a failure inside it surfaces to the host as an ordinary exception.

use std::cell::RefCell;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll};
use std::time::Duration;

use atl_cli_logic::net::bitcoin::{FetchFuture, HttpGet, Session};
use atl_cli_logic::verify::log_key::parse_log_key;
use futures::task::noop_waker;
use serde::Serialize;

use crate::pipeline::{OnlineAccess, Outcome, Request, verify};
use crate::trust::TrustFiles;

/// One HTTP GET the host is asked to perform.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PendingRequest {
    /// Handle to deliver the response under.
    pub id: u32,
    /// The URL to GET.
    pub url: String,
    /// How long the host should wait for it, in milliseconds.
    pub timeout_ms: u32,
    /// The body is read as JSON: decode it strictly as UTF-8.
    pub json: bool,
}

#[derive(Default)]
struct Queue {
    next_id: u32,
    outgoing: Vec<PendingRequest>,
    responses: HashMap<u32, Result<String, String>>,
}

struct QueueHttp(Rc<RefCell<Queue>>);

impl HttpGet for QueueHttp {
    fn get(&self, url: String, timeout: Duration, json: bool) -> FetchFuture<'_> {
        Box::pin(QueuedRequest {
            queue: Rc::clone(&self.0),
            id: None,
            url,
            timeout_ms: u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX),
            json,
        })
    }
}

/// A GET that registers itself on first poll and completes when its response is delivered.
struct QueuedRequest {
    queue: Rc<RefCell<Queue>>,
    id: Option<u32>,
    url: String,
    timeout_ms: u32,
    json: bool,
}

impl Future for QueuedRequest {
    type Output = Result<String, String>;

    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = &mut *self;
        let mut queue = this.queue.borrow_mut();
        let id = if let Some(id) = this.id {
            id
        } else {
            let id = queue.next_id;
            queue.next_id = queue.next_id.wrapping_add(1);
            queue.outgoing.push(PendingRequest {
                id,
                url: std::mem::take(&mut this.url),
                timeout_ms: this.timeout_ms,
                json: this.json,
            });
            this.id = Some(id);
            id
        };
        queue.responses.remove(&id).map_or(Poll::Pending, Poll::Ready)
    }
}

/// The verification in progress, boxed because it is polled by hand.
type VerificationFuture = Pin<Box<dyn Future<Output = Outcome>>>;

/// How a verification is started.
pub struct Start {
    /// The bytes of the `.atl` receipt.
    pub receipt: Vec<u8>,
    /// The file's SHA-256; any length other than 32 bytes ends the run with an error.
    pub file_sha256: Vec<u8>,
    /// The name shown as `source_file`.
    pub source_name: String,
    /// The name shown as `receipt_name`.
    pub receipt_name: String,
    /// The `--log-key` value as written; `None` checks no signature. Parsed by `parse_log_key`.
    pub log_key: Option<String>,
    /// TSA trust material, if any.
    pub trust: Option<TrustFiles>,
    /// `Some(now in seconds)` allows the block-explorer pass; `None` verifies offline.
    pub online_now_secs: Option<u64>,
}

/// One verification in progress.
pub struct Machine {
    future: Option<VerificationFuture>,
    session: Option<Session>,
    queue: Rc<RefCell<Queue>>,
    outcome: Option<Outcome>,
}

impl Machine {
    /// Start a verification. Nothing runs until the first [`Machine::poll`].
    #[must_use]
    pub fn new(start: Start) -> Self {
        let queue = Rc::new(RefCell::new(Queue::default()));
        let refused = |message: String| Self {
            future: None,
            session: None,
            queue: Rc::new(RefCell::new(Queue::default())),
            outcome: Some(Outcome { exit_code: 2, json: String::new(), error: message }),
        };

        // The command line refuses a bad key as an argument, before anything else is looked at.
        let log_key = match start.log_key.as_deref().map(parse_log_key).transpose() {
            Ok(key) => key,
            Err(error) => return refused(error.to_string()),
        };
        let Ok(file_sha256) = <[u8; 32]>::try_from(start.file_sha256) else {
            return refused("the file hash must be 32 bytes (SHA-256)".to_string());
        };
        let trust = match start.trust.as_ref().map(TrustFiles::build).transpose() {
            Ok(store) => store.flatten(),
            Err(error) => return refused(error.to_string()),
        };
        let session = start
            .online_now_secs
            .map(|now_secs| Session::new(Rc::new(QueueHttp(Rc::clone(&queue))), Some(now_secs)));
        let request = Request {
            receipt: start.receipt,
            file_sha256,
            source_name: start.source_name,
            receipt_name: start.receipt_name,
            log_key,
            trust,
            online: session.clone().map(|session| OnlineAccess { session }),
        };
        Self { future: Some(Box::pin(verify(request))), session, queue, outcome: None }
    }

    /// Advance the verification as far as it can go without responses; `true` when it finished.
    pub fn poll(&mut self) -> bool {
        let Some(future) = self.future.as_mut() else { return true };
        let _entered = self.session.as_ref().map(Session::enter);
        let waker = noop_waker();
        let mut context = Context::from_waker(&waker);
        match future.as_mut().poll(&mut context) {
            Poll::Ready(outcome) => {
                self.outcome = Some(outcome);
                self.future = None;
                true
            }
            Poll::Pending => false,
        }
    }

    /// The requests queued since the last call.
    pub fn take_requests(&mut self) -> Vec<PendingRequest> {
        std::mem::take(&mut self.queue.borrow_mut().outgoing)
    }

    /// Hand over the response (or the failure) of a queued request.
    pub fn deliver(&mut self, id: u32, response: Result<String, String>) {
        self.queue.borrow_mut().responses.insert(id, response);
    }

    /// The finished verification's outcome; `None` while it is still running.
    #[must_use]
    pub const fn outcome(&self) -> Option<&Outcome> {
        self.outcome.as_ref()
    }
}
