// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Relay proof selection. Carried headers authenticate Bitcoin parents
//! already committed by shares and are never included in a share hash.

use super::index::HeaderIndex;
use super::{AncestryError, BitcoinChain, HeaderError, Result};
use crate::shares::share_block::ShareHeader;
use bitcoin::BlockHash;
use bitcoin::block::Header;
use bitcoin::hashes::Hash;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::iter::once;
use std::time::Instant;

/// At most 8,000 header bytes, even in a batch containing many shares.
pub(crate) const MAX_CARRIED_HEADERS: usize = 100;

/// A short page resumes at its last share, using the existing DAG locator.
/// A single share is never cut in the middle of a required proof.
pub(crate) struct Proof {
    pub(crate) share_count: usize,
    pub(crate) headers: Vec<Header>,
}

impl BitcoinChain {
    /// Called off the swarm loop. Read external share parents in one batch.
    /// Both full shares and paged header sync use exactly the same paths.
    pub(crate) fn proof_for(&self, shares: &[ShareHeader], page: bool) -> Result<Proof> {
        let mut parents = HashMap::with_capacity(shares.len() + 1);
        let mut external = Vec::new();
        for share in shares {
            if !parents.contains_key(&share.prev_share_blockhash)
                && share.prev_share_blockhash != BlockHash::all_zeros()
            {
                external.push(share.prev_share_blockhash);
            }
            parents.insert(share.block_hash(), relay_parent(share));
        }
        if !external.is_empty() {
            for (hash, parent) in self.store.get_share_headers(&external)? {
                parents.insert(hash, relay_parent(&parent));
            }
        }
        let legacy = match self.legacy_page(shares)? {
            Some(page) => page.resolve()?,
            None => HashSet::with_capacity(0),
        };
        let index = self.read()?;
        let mut selected = BTreeMap::new();
        let mut share_count = 0;
        for share in shares {
            let hash = share.block_hash();
            let tip = share.bitcoin_header.prev_blockhash;
            if hash != self.genesis_share && !index.contains(&tip) && !legacy.contains(&hash) {
                return Err(AncestryError::Unknown(tip));
            }
            if hash != self.genesis_share && index.contains(&tip) {
                let previous = parents
                    .get(&share.prev_share_blockhash)
                    .ok_or(AncestryError::MissingDependency(share.prev_share_blockhash))?;
                let first = page && share_count == 0;
                if first || tip != *previous {
                    let path = if index.contains(previous) {
                        index.path(tip, *previous, first)?
                    } else {
                        // Start anew after an archived, unplaceable parent.
                        index.path(tip, tip, true)?
                    };
                    let additional = path
                        .iter()
                        .filter(|(key, _)| !selected.contains_key(key))
                        .count();
                    if selected.len() + additional > MAX_CARRIED_HEADERS {
                        break;
                    }
                    selected.extend(path);
                }
            }
            share_count += 1;
        }
        Ok(Proof {
            share_count,
            headers: selected.into_values().collect(),
        })
    }

    /// Reject excess and unrelated headers before touching storage. A missing
    /// parent fails this copy only. Retain the verified prefix of a page.
    pub(crate) async fn receive_proof(
        &self,
        shares: &[ShareHeader],
        headers: &[Header],
    ) -> Result<usize> {
        if headers.len() > MAX_CARRIED_HEADERS {
            return Err(AncestryError::Malformed("too many carried Bitcoin headers"));
        }
        if !headers.is_empty() {
            check_references(shares, headers)?;
            match self.import(headers).await {
                Ok(()) | Err(AncestryError::Header(HeaderError::MissingHistory(_))) => {}
                Err(error) => return Err(error),
            }
        }
        let legacy = match self.legacy_page(shares)? {
            Some(page) => tokio::task::spawn_blocking(move || page.resolve())
                .await
                .map_err(|_| AncestryError::Unavailable)??,
            None => HashSet::with_capacity(0),
        };
        let index = self.read()?;
        let now = Instant::now();
        for (position, share) in shares.iter().enumerate() {
            let mut dependencies = once(&share.prev_share_blockhash).chain(&share.uncles);
            if let Some(hash) = dependencies.find(|hash| index.recently_dropped(hash, now)) {
                return if position == 0 {
                    Err(AncestryError::MissingDependency(*hash))
                } else {
                    Ok(position)
                };
            }
            let parent = share.bitcoin_header.prev_blockhash;
            if !index.contains(&parent)
                && share.block_hash() != self.genesis_share
                && !legacy.contains(&share.block_hash())
            {
                drop(index);
                self.write()?.remember_drop(share.block_hash(), parent, now);
                return if position == 0 {
                    Err(AncestryError::Unknown(parent))
                } else {
                    Ok(position)
                };
            }
        }
        Ok(shares.len())
    }
}

/// The height-zero genesis block names the zero hash. Link its first
/// successor to the real Bitcoin genesis already seeded on every node.
fn relay_parent(share: &ShareHeader) -> BlockHash {
    if share.bitcoin_height == 0 && share.bitcoin_header.prev_blockhash == BlockHash::all_zeros() {
        share.bitcoin_header.block_hash()
    } else {
        share.bitcoin_header.prev_blockhash
    }
}

/// Walk backwards from the referenced parents. Every carried header must
/// prove a link used by the message and must precede its children.
fn check_references(shares: &[ShareHeader], headers: &[Header]) -> Result<()> {
    let mut required = HashSet::with_capacity(shares.len() + headers.len());
    required.extend(
        shares
            .iter()
            .map(|share| share.bitcoin_header.prev_blockhash),
    );
    let mut seen = HashSet::with_capacity(headers.len());
    for header in headers.iter().rev() {
        let hash = header.block_hash();
        if !required.remove(&hash) || !seen.insert(hash) || seen.contains(&header.prev_blockhash) {
            return Err(AncestryError::Malformed(
                "unrelated, repeated or unordered Bitcoin header",
            ));
        }
        required.insert(header.prev_blockhash);
    }
    Ok(())
}

type PathEntry = ((u32, BlockHash), Header);

impl HeaderIndex {
    /// Continue to the common ancestor with the previous share's Bitcoin
    /// parent. The first entry of a page must also reach the local chain.
    /// Both walks share a cursor so a shorter path cannot mask a longer one.
    fn path(
        &self,
        mut current: BlockHash,
        previous: BlockHash,
        mut reach_active: bool,
    ) -> Result<Vec<PathEntry>> {
        let mut other = Some(previous);
        let mut path = Vec::new();
        loop {
            let &(height, header) = self
                .known
                .get(&current)
                .ok_or(AncestryError::Unknown(current))?;
            let active = self.active.contains(&current);
            reach_active &= !active;
            while let Some(hash) = other {
                let &(level, peer) = self.known.get(&hash).ok_or(AncestryError::Unknown(hash))?;
                if hash == current || (level >= height && active && self.active.contains(&hash)) {
                    other = None;
                } else if level <= height {
                    break;
                } else {
                    other = Some(peer.prev_blockhash);
                }
            }
            if !reach_active && other.is_none() {
                return Ok(path);
            }
            if path.len() == MAX_CARRIED_HEADERS {
                // Peers bootstrap their local active history from Core.
                // Never leave an orphan proof without a known anchor.
                return if active {
                    Ok(path)
                } else {
                    Err(AncestryError::ProofLimit)
                };
            }
            path.push(((height, current), header));
            current = header.prev_blockhash;
        }
    }
}
