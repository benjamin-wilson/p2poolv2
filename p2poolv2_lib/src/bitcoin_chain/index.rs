// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! In-memory index of locally verified, immutable Bitcoin branches.

use super::rules::{HeaderError, check_header};
use super::{AncestryError, Result};
use crate::config::Chain;
use bitcoin::BlockHash;
use bitcoin::block::Header;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

const REJECTED_LIMIT: usize = 1024;
const DROP_LIFETIME: Duration = Duration::from_secs(10);
const VIEW_LIMIT: usize = 2;

pub(super) struct HeaderIndex {
    pub(super) known: HashMap<BlockHash, (u32, Header)>,
    /// Local ancestry is only a relay optimization. It cannot decide payouts.
    pub(super) active: HashSet<BlockHash>,
    pub(super) tip: Option<BlockHash>,
    /// Reused by consecutive shares, invalidated even on a new side branch.
    cached: VecDeque<(BlockHash, Arc<Eligibility>)>,
    /// A hint for descendants only. A complete copy is always retried.
    dropped: HashMap<BlockHash, (Instant, BlockHash)>,
    dropped_order: VecDeque<BlockHash>,
    rejected: VecDeque<(BlockHash, HeaderError)>,
}

/// One immutable view for a complete payout calculation, without a lock
/// acquisition or a database lookup for each of the 120,960 slots.
pub(super) struct Eligibility {
    pub(super) flags: HashMap<BlockHash, bool>,
}

impl HeaderIndex {
    /// Start with the retarget and median-time context fixed by share genesis.
    pub(super) fn new(context: Vec<(u32, Header)>) -> Self {
        let mut index = Self {
            known: HashMap::with_capacity(context.len()),
            active: HashSet::with_capacity(context.len()),
            tip: None,
            cached: VecDeque::with_capacity(VIEW_LIMIT),
            dropped: HashMap::with_capacity(REJECTED_LIMIT),
            dropped_order: VecDeque::with_capacity(REJECTED_LIMIT),
            rejected: VecDeque::new(),
        };
        index.extend(context);
        index
    }

    pub(super) fn contains(&self, hash: &BlockHash) -> bool {
        self.known.contains_key(hash)
    }

    pub(super) fn extend(&mut self, entries: Vec<(u32, Header)>) {
        self.cached.clear();
        self.known.extend(
            entries
                .into_iter()
                .map(|(height, header)| (header.block_hash(), (height, header))),
        );
    }

    /// Bound repeated requests for a missing share. Forget the hint as
    /// soon as the missing Bitcoin header arrives, even on a different peer.
    pub(super) fn remember_drop(&mut self, share: BlockHash, missing: BlockHash, now: Instant) {
        if let Some(record) = self.dropped.get_mut(&share) {
            *record = (now, missing);
            return;
        }
        if self.dropped.len() >= REJECTED_LIMIT
            && let Some(oldest) = self.dropped_order.pop_front()
        {
            self.dropped.remove(&oldest);
        }
        self.dropped.insert(share, (now, missing));
        self.dropped_order.push_back(share);
    }

    pub(super) fn recently_dropped(&self, share: &BlockHash, now: Instant) -> bool {
        self.dropped.get(share).is_some_and(|(when, missing)| {
            now.saturating_duration_since(*when) < DROP_LIFETIME && !self.contains(missing)
        })
    }

    /// Recheck stored branches in ascending height order. The key's height
    /// must agree with the height computed from the verified parent.
    pub(super) fn restore(
        &mut self,
        chain: Chain,
        entries: Vec<(u32, Header)>,
        now: u64,
    ) -> Result<()> {
        self.known.reserve(entries.len());
        for (height, header) in entries {
            let hash = header.block_hash();
            let derived = match self.known.get(&hash) {
                Some((known_height, _)) => *known_height,
                None => check_header(chain, &header, now, |key| self.known.get(key).copied())?,
            };
            if derived != height {
                return Err(AncestryError::HeightMismatch);
            }
            self.known.insert(hash, (height, header));
        }
        Ok(())
    }

    /// Only remember failures independent of local history and the clock.
    pub(super) fn verify(
        &mut self,
        chain: Chain,
        headers: &[Header],
        now: u64,
    ) -> Result<Vec<(u32, Header)>> {
        let mut staged = HashMap::with_capacity(headers.len());
        let mut entries = Vec::with_capacity(headers.len());
        for header in headers {
            let hash = header.block_hash();
            if !self.contains(&hash) && !staged.contains_key(&hash) {
                if let Some((_, error)) = self.rejected.iter().find(|(key, _)| *key == hash) {
                    return Err((*error).into());
                }
                let result = check_header(chain, header, now, |key| {
                    self.known.get(key).or_else(|| staged.get(key)).copied()
                });
                let height = match result {
                    Ok(height) => height,
                    Err(error) => {
                        if !error.is_retryable() {
                            if self.rejected.len() == REJECTED_LIMIT {
                                self.rejected.pop_front();
                            }
                            self.rejected.push_back((hash, error));
                        }
                        return Err(error.into());
                    }
                };
                staged.insert(hash, (height, *header));
                entries.push((height, *header));
            }
        }
        Ok(entries)
    }

    fn ancestors(&self, tip: BlockHash) -> Result<HashSet<BlockHash>> {
        if !self.contains(&tip) {
            return Err(AncestryError::Unknown(tip));
        }
        let mut path = HashSet::with_capacity(self.known.len());
        let mut cursor = tip;
        while let Some((_, header)) = self.known.get(&cursor) {
            if !path.insert(cursor) {
                return Err(HeaderError::InconsistentHistory.into());
            }
            cursor = header.prev_blockhash;
        }
        Ok(path)
    }

    /// Mark a locally observed GBT parent without forgetting any siblings.
    pub(super) fn set_tip(&mut self, tip: BlockHash, height: u32) -> Result<()> {
        let (verified, _) = self.known.get(&tip).ok_or(AncestryError::Unknown(tip))?;
        if *verified != height {
            return Err(AncestryError::HeightMismatch);
        }
        if self.tip != Some(tip) {
            self.active = self.ancestors(tip)?;
            self.tip = Some(tip);
        }
        Ok(())
    }

    /// The Bitcoin chain of the paying share is the sole reference. Another
    /// branch qualifies only at a child of a block on that reference path.
    pub(super) fn eligibility(&mut self, tip: BlockHash) -> Result<Arc<Eligibility>> {
        if let Some((_, cached)) = self.cached.iter().find(|(previous, _)| *previous == tip) {
            return Ok(Arc::clone(cached));
        }
        let path = self.ancestors(tip)?;
        let mut flags = HashMap::with_capacity(self.known.len());
        for (hash, (_, header)) in &self.known {
            flags.insert(
                *hash,
                path.contains(hash) || path.contains(&header.prev_blockhash),
            );
        }
        let snapshot = Arc::new(Eligibility { flags });
        if self.cached.len() == VIEW_LIMIT {
            self.cached.pop_front();
        }
        self.cached.push_back((tip, Arc::clone(&snapshot)));
        Ok(snapshot)
    }
}
