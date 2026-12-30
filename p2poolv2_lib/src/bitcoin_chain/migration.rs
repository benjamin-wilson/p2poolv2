// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! One-time check before adopting a schedule on a pre-ancestry store.
//! Old shares have no carried headers. Inspect the confirmed and candidate
//! chains and their uncles in bounded reads, without requesting peer data
//! from Core or admitting new work.

use super::{AncestryError, Result};
use crate::store::writer::{StoreError, StoreHandle};
use bitcoin::BlockHash;
use bitcoin::block::Header;
use std::collections::HashSet;

const PAGE: u32 = 512;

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
) -> Result<()> {
    let store = reader.store();
    let confirmed = tip(store.get_top_confirmed_height())?;
    let candidate = tip(store.get_top_candidate_height())?;
    let highest = confirmed.max(candidate);
    if highest == 0 {
        return Ok(());
    }
    let known: HashSet<_> = bitcoin_headers
        .iter()
        .map(|(_, header)| header.block_hash())
        .collect();
    for start in (1..=highest).step_by(PAGE as usize) {
        let end = start.saturating_add(PAGE - 1).min(highest);
        let confirmed_rows = store.get_confirmed(start, end.min(confirmed))?;
        let candidate_rows = store.get_candidates(start, end.min(candidate))?;
        if confirmed_rows.len() != (end.min(confirmed) + 1).saturating_sub(start) as usize
            || candidate_rows.len() != (end.min(candidate) + 1).saturating_sub(start) as usize
        {
            return Err(AncestryError::Malformed("gap in existing share history"));
        }
        let mut shares: Vec<_> = confirmed_rows
            .into_iter()
            .chain(candidate_rows)
            .map(|(_, hash)| hash)
            .collect();
        shares.sort_unstable();
        shares.dedup();
        let mut uncles = Vec::new();
        check_page(reader, &shares, &known, Some(&mut uncles))?;
        if !uncles.is_empty() {
            check_page(reader, &uncles, &known, None)?;
        }
    }
    Ok(())
}

fn check_page(
    reader: &StoreHandle,
    hashes: &[BlockHash],
    known: &HashSet<BlockHash>,
    mut uncles: Option<&mut Vec<BlockHash>>,
) -> Result<()> {
    let shares = reader.get_share_headers(hashes)?;
    if shares.len() != hashes.len() {
        return Err(AncestryError::Malformed(
            "incomplete existing share history",
        ));
    }
    for (_, header) in shares {
        let parent = header.bitcoin_header.prev_blockhash;
        if !known.contains(&parent) {
            return Err(AncestryError::LegacyParent(parent));
        }
        if let Some(required) = &mut uncles {
            required.extend_from_slice(&header.uncles);
        }
    }
    Ok(())
}
