// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! One-time check before adopting a schedule on a pre-ancestry store.
//! Old shares have no carried headers. Inspect the confirmed and candidate
//! chains and their uncles in bounded reads, without requesting peer data
//! from Core or admitting new work.

use super::{AncestryError, BitcoinChain, Result};
use crate::accounting::payout::sharechain_pplns::pplns_window::PAYOUT_DEPTH;
use crate::shares::share_block::ShareHeader;
use crate::store::dag_store::MAX_UNCLES_DEPTH;
use crate::store::writer::{StoreError, StoreHandle};
use bitcoin::BlockHash;
use bitcoin::block::Header;
use std::collections::{HashMap, HashSet};

const PAGE: u32 = 512;

/// A payment at N can reach as far back as N - (maturity - 1) - window.
/// Its oldest paying nephew can reference an uncle another three shares
/// back. The boundary is inclusive. Height zero is the fixed share genesis.
pub(super) fn first_required(activation: u32) -> u32 {
    first_paying_slot(activation)
        .saturating_sub(u32::from(MAX_UNCLES_DEPTH))
        .max(1)
}

fn first_paying_slot(activation: u32) -> u32 {
    activation.saturating_sub((PAYOUT_DEPTH - 1) as u32)
}

/// Only a missing Bitcoin parent in an archival range needs this check.
/// Heights come from the local share index and parent links within this
/// page. No claimed Bitcoin height or peer-supplied share height is used.
pub(super) struct LegacyPage {
    reader: StoreHandle,
    genesis: BlockHash,
    first_required: u32,
    links: Vec<(BlockHash, BlockHash)>,
}

impl BitcoinChain {
    pub(super) fn legacy_page(&self, shares: &[ShareHeader]) -> Result<Option<LegacyPage>> {
        let first_required = first_required(self.activation);
        if first_required <= 1 {
            return Ok(None);
        }
        {
            let index = self.read()?;
            if shares
                .iter()
                .all(|share| index.contains(&share.bitcoin_header.prev_blockhash))
            {
                return Ok(None);
            }
        }
        Ok(Some(LegacyPage {
            reader: self.store.clone(),
            genesis: self.genesis_share,
            first_required,
            links: shares
                .iter()
                .map(|share| (share.block_hash(), share.prev_share_blockhash))
                .collect(),
        }))
    }
}

impl LegacyPage {
    /// Only parent-first paths back to a local anchor can qualify. The
    /// insertion gate checks each height again after its parent is stored.
    pub(super) fn resolve(self) -> Result<HashSet<BlockHash>> {
        let mut heights = HashMap::with_capacity(self.links.len() + 1);
        heights.insert(self.genesis, 0u32);
        let mut external = Vec::with_capacity(self.links.len());
        let mut included = HashSet::with_capacity(self.links.len());
        for &(share, parent) in &self.links {
            if parent != self.genesis && !included.contains(&parent) {
                external.push(parent);
            }
            included.insert(share);
        }
        if !external.is_empty() {
            for (hash, metadata) in self.reader.store().get_block_metadata_batch(&external)? {
                if let Some(height) = metadata.expected_height {
                    heights.insert(hash, height);
                }
            }
        }
        let mut legacy = HashSet::with_capacity(self.links.len());
        for (share, parent) in self.links {
            if let Some(height) = heights
                .get(&parent)
                .and_then(|previous| previous.checked_add(1))
                && height < self.first_required
            {
                heights.insert(share, height);
                legacy.insert(share);
            }
        }
        Ok(legacy)
    }
}

fn tip(height: std::result::Result<u32, StoreError>) -> Result<u32> {
    match height {
        Ok(u32::MAX) => Err(AncestryError::HeightMismatch),
        Ok(height) => Ok(height),
        Err(StoreError::NotFound(_)) => Ok(0),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn check_legacy_parents(
    reader: &StoreHandle,
    bitcoin_headers: &[(u32, Header)],
    activation: u32,
) -> Result<()> {
    let store = reader.store();
    let confirmed = tip(store.get_top_confirmed_height())?;
    let candidate = tip(store.get_top_candidate_height())?;
    let highest = confirmed.max(candidate);
    let first = first_required(activation);
    if highest < first {
        return Ok(());
    }
    let known: HashSet<_> = bitcoin_headers
        .iter()
        .map(|(_, header)| header.block_hash())
        .collect();
    for start in (first..=highest).step_by(PAGE as usize) {
        let end = start.saturating_add(PAGE - 1).min(highest);
        let confirmed_rows = store.get_confirmed(start, end.min(confirmed))?;
        let candidate_rows = store.get_candidates(start, end.min(candidate))?;
        if confirmed_rows.len() != (end.min(confirmed) + 1).saturating_sub(start) as usize
            || candidate_rows.len() != (end.min(candidate) + 1).saturating_sub(start) as usize
        {
            return Err(AncestryError::Malformed("gap in existing share history"));
        }
        let mut rows = confirmed_rows;
        rows.extend(candidate_rows);
        rows.sort_unstable();
        rows.dedup();
        let hashes: Vec<_> = rows.iter().map(|(_, hash)| *hash).collect();
        let headers = check_page(reader, &hashes, &known)?;
        let mut uncles = Vec::with_capacity(rows.len());
        for ((height, _), (_, header)) in rows.into_iter().zip(headers) {
            if height >= first_paying_slot(activation) {
                uncles.extend(header.uncles);
            }
        }
        if !uncles.is_empty() {
            check_page(reader, &uncles, &known)?;
        }
    }
    Ok(())
}

fn check_page(
    reader: &StoreHandle,
    hashes: &[BlockHash],
    known: &HashSet<BlockHash>,
) -> Result<Vec<(BlockHash, ShareHeader)>> {
    let shares = reader.get_share_headers(hashes)?;
    if shares.len() != hashes.len() {
        return Err(AncestryError::Malformed(
            "incomplete existing share history",
        ));
    }
    for (_, header) in &shares {
        let parent = header.bitcoin_header.prev_blockhash;
        if !known.contains(&parent) {
            return Err(AncestryError::LegacyParent(parent));
        }
    }
    Ok(shares)
}
