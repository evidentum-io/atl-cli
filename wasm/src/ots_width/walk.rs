//! Reading an `OpenTimestamps` proof along the grammar `atl-core` decodes, with the integers read
//! once as 64 bits (`atl-cli`) and once as 32 (this module), to find where the two differ.

use atl_core::ots::{BITCOIN_TAG, MAGIC, MAX_OP_LENGTH, MAX_URI_LEN, PENDING_TAG, RECURSION_LIMIT};

use super::{NARROW_MAX, Rejection};

/// One LEB128 integer as the two widths read it.
pub(super) struct Leb {
    pub(super) end: usize,
    pub(super) wide: u64,
    pub(super) narrow: u32,
    /// The integer is 2^64 or more: bits are lost on every width, `atl-core` reads it as if they
    /// were not there and `atl-cli` 0.11.1 accepts what that reading says.
    pub(super) overflow: bool,
}

/// `atl-core`'s `read_uint`, with the integer once as 64 bits (`atl-cli`) and once as 32 (here).
pub(super) fn leb(bytes: &[u8], start: usize) -> Option<Leb> {
    let (mut wide, mut narrow, mut shift, mut overflow) = (0_u64, 0_u32, 0_u32, false);
    let mut at = start;
    loop {
        let byte = *bytes.get(at)?;
        at = at.checked_add(1)?;
        let low = byte & 0x7f;
        // The integer's true value needs more than 64 bits when a set bit sits past bit 63.
        overflow |= low != 0 && (shift >= 64 || (u128::from(low) << shift) > u128::from(u64::MAX));
        wide |= u64::from(low).wrapping_shl(shift);
        narrow |= u32::from(low).wrapping_shl(shift);
        if byte & 0x80 == 0 {
            return Some(Leb { end: at, wide, narrow, overflow });
        }
        shift = shift.saturating_add(7);
    }
}

pub(super) fn canonical(mut value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let low = u8::try_from(value & 0x7f).unwrap_or(0);
        value >>= 7;
        if value == 0 {
            out.push(low);
            return out;
        }
        out.push(low | 0x80);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Site {
    Version,
    OperandLength,
    UriLength,
    PayloadLength,
}

/// What replaces a byte range of the proof.
pub(super) enum Change {
    /// The integer's canonical spelling.
    Spelling(u64),
    /// A number of this anchor's own, standing for `truth` at `site`.
    Placeholder(Site, u64),
    /// A length just past the end of the proof.
    PastTheEnd,
    /// The integer is 2^64 or more; the anchor is rejected.
    Overflow,
    /// The height inside a Bitcoin attestation is not a complete 64-bit integer; the anchor is
    /// rejected.
    BadHeight,
    /// An operation of the proof produces a digest longer than the format allows; the anchor is
    /// rejected.
    Oversize,
    /// A pending attestation's payload is the URI with its own length in front of it, as the
    /// `OpenTimestamps` format has it; it is rewritten as the bare URI `atl-core` reads.
    PendingVarbytes,
}

pub(super) struct Edit {
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) change: Change,
}

struct Walker<'a> {
    bytes: &'a [u8],
    at: usize,
    pub(super) edits: Vec<Edit>,
    /// Every integer read before the walk ended, as the 64-bit reading has it.
    pub(super) seen: Vec<u64>,
    /// Where the integer read last begins.
    last_start: usize,
}

impl Walker<'_> {
    fn byte(&mut self) -> Option<u8> {
        let byte = *self.bytes.get(self.at)?;
        self.at = self.at.checked_add(1)?;
        Some(byte)
    }

    fn skip(&mut self, n: u64) -> Option<()> {
        let end = self.at.checked_add(usize::try_from(n).ok()?)?;
        (end <= self.bytes.len()).then(|| self.at = end)
    }

    /// Read an integer at the cursor; `None` stops the walk (it ends where `atl-core` fails, on
    /// both widths alike), `Some` is the value both widths agree on after any rewriting.
    fn integer(&mut self, site: Site) -> Option<u64> {
        let start = self.at;
        let read = leb(self.bytes, start)?;
        self.at = read.end;
        self.last_start = start;
        self.seen.push(read.wide);
        if read.overflow {
            self.edits.push(Edit { start, end: read.end, change: Change::Overflow });
            return None;
        }
        if read.wide > NARROW_MAX {
            let change = if site == Site::PayloadLength {
                Change::PastTheEnd
            } else {
                Change::Placeholder(site, read.wide)
            };
            self.edits.push(Edit { start, end: read.end, change });
            return None;
        }
        if read.wide != u64::from(read.narrow) {
            self.edits.push(Edit { start, end: read.end, change: Change::Spelling(read.wide) });
        }
        Some(read.wide)
    }

    /// `deserialize_step` of `atl-core`; `size` is the length of the digest the step starts from.
    fn step(&mut self, tag: Option<u8>, depth: usize, size: u64) -> Option<()> {
        if depth >= RECURSION_LIMIT {
            return None;
        }
        let tag = match tag {
            Some(tag) => tag,
            None => self.byte()?,
        };
        let deeper = depth.checked_add(1)?;
        let next_size = match tag {
            0x00 => return self.attestation(),
            0xff => {
                self.step(None, deeper, size)?;
                loop {
                    let next = self.byte()?;
                    if next == 0xff {
                        self.step(None, deeper, size)?;
                    } else {
                        return self.step(Some(next), deeper, size);
                    }
                }
            }
            0x02 | 0x03 => 20,
            0x08 => 32,
            0xf2 => size,
            0xf3 => size.saturating_mul(2),
            0xf0 | 0xf1 => {
                let len = self.integer(Site::OperandLength)?;
                if len == 0 || len > u64::try_from(MAX_OP_LENGTH).unwrap_or(u64::MAX) {
                    return None;
                }
                self.skip(len)?;
                size.saturating_add(len)
            }
            _ => return None,
        };
        // `atl-core` computes every operation's result as it reads the tree, so a chain that
        // doubles a digest again and again would ask for more memory than any width has. The
        // `OpenTimestamps` format limits a result to the same length as an operand.
        if next_size > u64::try_from(MAX_OP_LENGTH).unwrap_or(u64::MAX) {
            self.edits.push(Edit { start: self.at, end: self.at, change: Change::Oversize });
            return None;
        }
        self.step(None, deeper, next_size)
    }

    fn attestation(&mut self) -> Option<()> {
        let tag_end = self.at.checked_add(8)?;
        let tag = self.bytes.get(self.at..tag_end)?;
        let pending = tag == PENDING_TAG;
        let bitcoin = tag == BITCOIN_TAG;
        self.at = tag_end;
        let len = self.integer(if pending { Site::UriLength } else { Site::PayloadLength })?;
        // The URI is at most `MAX_URI_LEN` bytes; in the format's own form the payload also holds
        // the length of the URI, at most two bytes of it.
        if pending && len > u64::try_from(MAX_URI_LEN.saturating_add(2)).unwrap_or(u64::MAX) {
            return None;
        }
        // A payload that claims more than the proof holds is read into memory sized by the claim
        // before the end of data is noticed: no 32-bit instance can do that for a large claim.
        // The claim is replaced by one just past the end, which ends in the same error.
        let rest = self.bytes.len().saturating_sub(self.at);
        if !pending && len > u64::try_from(rest).unwrap_or(u64::MAX) {
            self.edits.push(Edit {
                start: self.last_start,
                end: self.at,
                change: Change::PastTheEnd,
            });
            return None;
        }
        let outer_start = self.last_start;
        let payload_start = self.at;
        self.skip(len)?;
        let payload = self.bytes.get(payload_start..self.at)?;
        if pending {
            match pending_uri(payload) {
                // The format's own: the URI with its length in front. `atl-core` reads all of the
                // payload as the URI and takes the length for its first character.
                PendingPayload::Varbytes => self.edits.push(Edit {
                    start: outer_start,
                    end: self.at,
                    change: Change::PendingVarbytes,
                }),
                PendingPayload::Bare => {}
                // `atl-core` refuses the text before it reads another branch.
                PendingPayload::Refused => return None,
            }
        }
        if bitcoin && !is_height(payload) {
            self.edits.push(Edit { start: payload_start, end: self.at, change: Change::BadHeight });
            return None;
        }
        Some(())
    }
}

/// What a pending attestation's payload is.
enum PendingPayload {
    /// A length and then exactly that many characters of a URI.
    Varbytes,
    /// Characters of a URI and nothing else.
    Bare,
    /// Neither.
    Refused,
}

fn pending_uri(payload: &[u8]) -> PendingPayload {
    if let Some(read) = leb(payload, 0).filter(|read| !read.overflow) {
        let uri = payload.get(read.end..).unwrap_or_default();
        if u64::try_from(uri.len()).is_ok_and(|len| len == read.wide)
            && !uri.is_empty()
            && uri.len() <= MAX_URI_LEN
            && is_uri(uri)
        {
            return PendingPayload::Varbytes;
        }
    }
    // `atl-core` refuses a bare URI longer than `MAX_URI_LEN` itself.
    if payload.len() <= MAX_URI_LEN && is_uri(payload) {
        PendingPayload::Bare
    } else {
        PendingPayload::Refused
    }
}

/// A pending attestation's payload as `atl-core` accepts it: UTF-8 of the allowed URI characters.
fn is_uri(payload: &[u8]) -> bool {
    std::str::from_utf8(payload).is_ok_and(|uri| {
        uri.chars().all(|c| {
            matches!(c, 'a'..='z' | 'A'..='Z' | '0'..='9' | '.' | '-' | '_' | '/' | ':' | '+' | '=' | '&' | '?')
        })
    })
}

/// A Bitcoin attestation's payload as a complete 64-bit LEB128 integer: it ends with a byte that
/// has no continuation bit, nothing follows that byte, and no set bit lies past bit 63. `atl-core`
/// reads the payload without any of these checks, with the high bits of an overlong integer lost.
pub(super) fn is_height(payload: &[u8]) -> bool {
    let mut shift = 0_u32;
    for (index, byte) in payload.iter().enumerate() {
        let low = byte & 0x7f;
        if low != 0 && (shift >= 64 || (u128::from(low) << shift) > u128::from(u64::MAX)) {
            return false;
        }
        if byte & 0x80 == 0 {
            return index.saturating_add(1) == payload.len();
        }
        shift = shift.saturating_add(7);
    }
    false
}

fn walk(walker: &mut Walker<'_>) -> Option<()> {
    let version = walker.integer(Site::Version)?;
    if version != 1 {
        return None;
    }
    let digest_len = match walker.byte()? {
        0x02 | 0x03 => 20,
        0x08 | 0x67 => 32,
        _ => return None,
    };
    walker.skip(digest_len)?;
    walker.step(None, 0, digest_len)
}

/// What the walk of one proof found.
pub(super) struct Plan {
    pub(super) edits: Vec<Edit>,
    pub(super) seen: Vec<u64>,
    /// The whole proof is well formed, so that `atl-core` reads all of it without surprises.
    pub(super) complete: bool,
}

impl Plan {
    pub(super) fn rejects(&self) -> Option<Rejection> {
        self.edits.iter().find_map(|edit| match edit.change {
            Change::Overflow => Some(Rejection::Overflow),
            Change::BadHeight => Some(Rejection::Height),
            Change::Oversize => Some(Rejection::Oversize),
            _ => None,
        })
    }
}

/// Read a proof with both widths; anything that does not start as a proof has nothing to repair.
pub(super) fn inspect(proof: &[u8]) -> Plan {
    let mut walker =
        Walker { bytes: proof, at: 0, edits: Vec::new(), seen: Vec::new(), last_start: 0 };
    let complete = proof.starts_with(MAGIC) && {
        walker.at = MAGIC.len();
        walk(&mut walker).is_some() && walker.at == proof.len()
    };
    Plan { edits: walker.edits, seen: walker.seen, complete }
}
