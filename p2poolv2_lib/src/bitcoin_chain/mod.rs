// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bitcoin parents for the share-chain payout rule.
//!
//! The template poller alone talks to Core. Peers supply short, independently
//! verifiable branches. New headers are committed by StoreWriter before any
//! receiver can use them. No share hash or coinbase commitment changes.

mod core;
mod index;
mod migration;
mod relay;
pub(crate) use relay::MAX_CARRIED_HEADERS;
pub mod rules;
#[cfg(test)]
mod tests;

use crate::accounting::payout::sharechain_pplns::pplns_window::{
    BitcoinAncestry, BitcoinEligibility,
};
use crate::config::Chain;
use crate::shares::share_block::ShareHeader;
use crate::store::writer::{StoreError, StoreHandle};
use bitcoin::BlockHash;
use bitcoin::block::Header;
use index::Eligibility;
use index::HeaderIndex;
use rules::HeaderError;
use std::error::Error;
use std::fmt;
use std::slice;
use std::sync::Arc;
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

type Result<T> = std::result::Result<T, AncestryError>;

/// Missing evidence leaves a share unclassified. No peer message can mark a
/// share permanently invalid just by omitting its Bitcoin headers.
#[derive(Debug, thiserror::Error)]
pub enum AncestryError {
    #[error(transparent)]
    Header(#[from] HeaderError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("Bitcoin parent {0} is unknown")]
    Unknown(BlockHash),
    #[error(
        "missing Bitcoin parent in existing share history: {0}. Sync Core or start a new store with a peer that knows this branch"
    )]
    LegacyParent(BlockHash),
    #[error("Bitcoin height differs from the verified parent")]
    HeightMismatch,
    #[error("Bitcoin ancestry store unavailable")]
    Unavailable,
    #[error("Bitcoin ancestry RPC failed: {0}")]
    Core(String),
    #[error("Bitcoin ancestry path exceeds the proof limit")]
    ProofLimit,
    #[error("missing or unplaced share dependency {0}")]
    MissingDependency(BlockHash),
    #[error("bad Bitcoin ancestry data: {0}")]
    Malformed(&'static str),
}

/// Shared by the peer codec, GBT poller, share admission and PPLNS window.
/// Writers take the async permit before the index. No index lock spans an
/// await, a store operation, or a call into the payout window.
pub struct BitcoinChain {
    network: Chain,
    activation: u32,
    genesis_share: BlockHash,
    store: StoreHandle,
    index: RwLock<HeaderIndex>,
    writer: Mutex<()>,
}

impl fmt::Debug for BitcoinChain {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BitcoinChain")
            .field("network", &self.network)
            .field("activation", &self.activation)
            .finish_non_exhaustive()
    }
}

fn unix_time() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|_| AncestryError::Unavailable)
}

impl BitcoinChain {
    pub fn activation_height(&self) -> u32 {
        self.activation
    }

    fn read(&self) -> Result<RwLockReadGuard<'_, HeaderIndex>> {
        self.index.read().map_err(|_| AncestryError::Unavailable)
    }

    fn write(&self) -> Result<RwLockWriteGuard<'_, HeaderIndex>> {
        self.index.write().map_err(|_| AncestryError::Unavailable)
    }

    /// Guard every store path, including local emissions and header-only sync.
    pub fn require_parent(&self, share: &ShareHeader) -> Result<()> {
        if self.read()?.contains(&share.bitcoin_header.prev_blockhash)
            || share.block_hash() == self.genesis_share
        {
            return Ok(());
        }
        if let Some(page) = self.legacy_page(slice::from_ref(share))?
            && page.resolve()?.contains(&share.block_hash())
        {
            return Ok(());
        }
        Err(AncestryError::Unknown(share.bitcoin_header.prev_blockhash))
    }

    /// Validate the whole run in memory first. Failed and incomplete batches
    /// never publish a partial branch. Repeated imports are idempotent, even
    /// when a caller was cancelled after the write but before publication.
    async fn import(&self, headers: &[Header]) -> Result<()> {
        if headers.is_empty() {
            return Ok(());
        }
        let _permit = self.writer.lock().await;
        let entries = self.write()?.verify(self.network, headers, unix_time()?)?;
        if !entries.is_empty() {
            self.store
                .add_bitcoin_headers(self.activation, entries.clone())
                .await?;
            self.write()?.extend(entries);
        }
        Ok(())
    }
}

impl BitcoinAncestry for BitcoinChain {
    fn eligible_parents(
        &self,
        paying_parent: BlockHash,
    ) -> std::result::Result<Arc<dyn BitcoinEligibility>, Box<dyn Error + Send + Sync>> {
        Ok(self.write()?.eligibility(paying_parent)?)
    }
}

impl BitcoinEligibility for Eligibility {
    fn is_eligible(&self, parent: &BlockHash) -> Option<bool> {
        self.flags.get(parent).copied()
    }
}
