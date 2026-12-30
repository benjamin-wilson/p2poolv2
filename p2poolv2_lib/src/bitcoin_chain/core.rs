// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Bootstrap from the Bitcoin block embedded in share genesis. The poller
//! fills gaps by following a template's exact parent hashes backwards, so
//! a concurrent Core reorg cannot splice unrelated branches.

use super::index::HeaderIndex;
use super::migration::check_legacy_parents;
use super::{AncestryError, BitcoinChain, Result, unix_time};
use crate::config::Chain;
use crate::shares::genesis::genesis_data;
use crate::shares::share_block::ShareHeader;
use crate::store::writer::StoreHandle;
use bitcoin::block::Header;
use bitcoin::blockdata::constants::genesis_block;
use bitcoin::consensus::encode;
use bitcoin::{Block, BlockHash, hashes::Hash};
use bitcoindrpc::BitcoindRpcClient;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::sync::Mutex;
use tokio::time::timeout;
use tracing::info;

const RPC_TIMEOUT: Duration = Duration::from_secs(10);
const IMPORT_BATCH: usize = 512;
const RETARGET_INTERVAL: u32 = 2016;
const MEDIAN_PREDECESSORS: u32 = 10;
const TESTNET5_GENESIS: &str = "00000000000008c1637e7d3252dc1c333d4546fd6fff6a474b200d674a91d497";

async fn request<T: DeserializeOwned>(
    rpc: &BitcoindRpcClient,
    method: &str,
    params: Vec<Value>,
) -> Result<T> {
    timeout(RPC_TIMEOUT, rpc.request(method, params))
        .await
        .map_err(|_| AncestryError::Core(format!("{method} timed out")))?
        .map_err(|error| AncestryError::Core(format!("{method}: {error}")))
}

async fn read_header(rpc: &BitcoindRpcClient, hash: BlockHash) -> Result<Header> {
    let encoded: String = request(rpc, "getblockheader", vec![json!(hash), json!(false)]).await?;
    let mut bytes = [0; 80];
    hex::decode_to_slice(encoded, &mut bytes)
        .map_err(|_| AncestryError::Malformed("invalid Core header hex or length"))?;
    let header: Header =
        encode::deserialize(&bytes).map_err(|_| AncestryError::Malformed("invalid Core header"))?;
    if header.block_hash() != hash {
        return Err(AncestryError::Malformed(
            "Core returned the wrong Bitcoin header",
        ));
    }
    Ok(header)
}

/// The height serialized into the mainnet genesis share differs from the
/// Bitcoin block's BIP34 height. Changing it would change the share hash.
/// Read the actual height from the fixed block after checking its coinbase
/// commitment. Signet and regtest start at Bitcoin height zero.
pub(super) fn anchor_height(network: Chain, header: &Header) -> Result<u32> {
    let data =
        genesis_data(network).map_err(|_| AncestryError::Malformed("missing Bitcoin anchor"))?;
    let block: Block = encode::deserialize(data.bitcoin_block)
        .map_err(|_| AncestryError::Malformed("invalid Bitcoin anchor"))?;
    if block.header != *header || !block.check_merkle_root() {
        return Err(AncestryError::Malformed("Bitcoin anchor mismatch"));
    }
    if header.prev_blockhash == BlockHash::all_zeros() {
        return Ok(0);
    }
    let height = block
        .bip34_block_height()
        .map_err(|_| AncestryError::Malformed("invalid Bitcoin anchor height"))?;
    u32::try_from(height).map_err(|_| AncestryError::HeightMismatch)
}

/// Only the fixed history behind the share genesis anchor is trusted. Fetch
/// back through the start of its retarget period plus median-time context.
/// Every hash is pinned by its successor, including after a cold restart.
async fn context(
    rpc: &BitcoindRpcClient,
    genesis: &ShareHeader,
    height: u32,
    stored: &[(u32, Header)],
) -> Result<Vec<(u32, Header)>> {
    if height == 0 {
        return Ok(vec![(0, genesis.bitcoin_header)]);
    }
    let parent = height - 1;
    let first = (parent - parent % RETARGET_INTERVAL).saturating_sub(MEDIAN_PREDECESSORS);
    let cached: HashMap<_, _> = stored
        .iter()
        .take_while(|(height, _)| *height <= parent)
        .map(|(height, header)| (header.block_hash(), (*height, *header)))
        .collect();
    let mut cursor = genesis.bitcoin_header.prev_blockhash;
    let mut entries = Vec::with_capacity((height - first) as usize);
    for position in (first..height).rev() {
        let header = match cached.get(&cursor) {
            Some((stored_height, header)) if *stored_height == position => *header,
            Some(_) => return Err(AncestryError::HeightMismatch),
            None => read_header(rpc, cursor).await?,
        };
        entries.push((position, header));
        cursor = header.prev_blockhash;
    }
    if first == 0 && cursor != BlockHash::all_zeros() {
        return Err(AncestryError::Malformed("anchor does not link to genesis"));
    }
    entries.reverse();
    Ok(entries)
}

impl BitcoinChain {
    /// Recover known side branches and prime the active branch before any
    /// listener, header sync or payout validation runs.
    pub async fn open(
        network: Chain,
        activation: u32,
        genesis: &ShareHeader,
        store: StoreHandle,
        rpc: &BitcoindRpcClient,
    ) -> Result<Arc<Self>> {
        let expected = if network == Chain::Testnet5 {
            TESTNET5_GENESIS
                .parse()
                .map_err(|_| AncestryError::Malformed("testnet5 genesis"))?
        } else {
            genesis_block(network.bitcoin_network()).block_hash()
        };
        let anchor = anchor_height(network, &genesis.bitcoin_header)?;
        let actual: BlockHash = request(rpc, "getblockhash", vec![json!(0)]).await?;
        if actual != expected || (anchor == 0 && genesis.bitcoin_header.block_hash() != expected) {
            return Err(AncestryError::Malformed("unexpected Core network"));
        }
        let reader = store.clone();
        let stored = tokio::task::spawn_blocking(move || {
            let pin = reader.store().bitcoin_ancestry_height()?;
            let entries = reader.store().bitcoin_headers()?;
            match pin {
                None if entries.is_empty() => Ok(entries),
                Some(height) if height == activation && !entries.is_empty() => Ok(entries),
                _ => Err(AncestryError::Malformed(
                    "inconsistent Bitcoin ancestry schedule",
                )),
            }
        })
        .await
        .map_err(|_| AncestryError::Unavailable)??;
        let seed = context(rpc, genesis, anchor, &stored).await?;
        let new_store = stored.is_empty();
        let mut index = HeaderIndex::new(seed.clone());
        let restored = tokio::task::spawn_blocking(move || {
            index.restore(network, stored, unix_time()?)?;
            Ok::<_, AncestryError>(index)
        })
        .await
        .map_err(|_| AncestryError::Unavailable)??;
        let height: u32 = request(rpc, "getblockcount", Vec::new()).await?;
        if height < anchor.saturating_sub(1) {
            return Err(AncestryError::HeightMismatch);
        }
        let tip: BlockHash = request(rpc, "getblockhash", vec![json!(height)]).await?;
        let service = Arc::new(Self {
            network,
            activation,
            genesis_share: genesis.block_hash(),
            store,
            index: RwLock::new(restored),
            writer: Mutex::new(()),
        });
        if new_store {
            let missing = service.missing_headers(rpc, tip, height).await?;
            service.initialise_history(seed, missing).await?;
            service.write()?.set_tip(tip, height)?;
        } else {
            service.sync_parent(rpc, tip, height).await?;
        }
        info!("Bitcoin ancestry ready at {tip} height {height}, share activation {activation}");
        Ok(service)
    }

    /// A legacy store may contain an orphan the local node never saw.
    /// Verify every required parent before committing the first schedule.
    /// No peer-provided hash can trigger an RPC, including on migration.
    pub(super) async fn initialise_history(
        self: &Arc<Self>,
        mut seed: Vec<(u32, Header)>,
        missing: Vec<Header>,
    ) -> Result<()> {
        let service = Arc::clone(self);
        let (history, entries) = tokio::task::spawn_blocking(move || {
            let entries = service
                .write()?
                .verify(service.network, &missing, unix_time()?)?;
            seed.extend_from_slice(&entries);
            check_legacy_parents(&service.store, &seed, service.activation)?;
            Ok::<_, AncestryError>((seed, entries))
        })
        .await
        .map_err(|_| AncestryError::Unavailable)??;
        self.store
            .add_bitcoin_headers(self.activation, history)
            .await?;
        self.write()?.extend(entries);
        Ok(())
    }

    /// Only called for local Core work. Peer-supplied hashes never trigger
    /// an RPC. An unchanged parent is a local read on the common path.
    pub async fn sync_parent(
        &self,
        rpc: &BitcoindRpcClient,
        tip: BlockHash,
        height: u32,
    ) -> Result<()> {
        {
            let index = self.read()?;
            if index.tip == Some(tip) {
                return match index.known.get(&tip) {
                    Some((known, _)) if *known == height => Ok(()),
                    _ => Err(AncestryError::HeightMismatch),
                };
            }
        }
        let missing = self.missing_headers(rpc, tip, height).await?;
        for segment in missing.chunks(IMPORT_BATCH) {
            self.import(segment).await?;
        }
        self.write()?.set_tip(tip, height)
    }

    async fn missing_headers(
        &self,
        rpc: &BitcoindRpcClient,
        tip: BlockHash,
        height: u32,
    ) -> Result<Vec<Header>> {
        let mut cursor = tip;
        let mut position = height;
        let mut missing = Vec::new();
        while !self.read()?.contains(&cursor) {
            position = position
                .checked_sub(1)
                .ok_or(AncestryError::HeightMismatch)?;
            let header = read_header(rpc, cursor).await?;
            cursor = header.prev_blockhash;
            missing.push(header);
        }
        if !matches!(self.read()?.known.get(&cursor), Some((anchor, _)) if *anchor == position) {
            return Err(AncestryError::HeightMismatch);
        }
        missing.reverse();
        Ok(missing)
    }
}
