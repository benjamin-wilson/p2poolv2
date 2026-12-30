// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Real regtest headers for two branches with a common Bitcoin genesis.
//! Core 32.1, setmocktime 1700000000, generatetodescriptor with raw(51)
//! and raw(52) after invalidating the first branch.

use super::*;
use crate::shares::share_block::ShareBlock;
use crate::test_utils::setup_test_chain_store_handle;
use bitcoin::Network;
use bitcoin::blockdata::constants::genesis_block;
use bitcoin::consensus::encode::deserialize_hex;
use bitcoindrpc::BitcoindRpcClient;
use bitcoindrpc::test_utils::{mock_method, setup_mock_bitcoin_rpc};
use serde_json::json;
const FIRST: &str = concat!(
    "0000002006226e46111a0b59caaf126043eb5bbf28c34f3a5e332a1fc7b2b73cf188910ff90344dd",
    "d9a16af4f07ed7af45a2e9aec7b443ae92f7bf6560bbaea78cb122b900f15365ffff7f2000000000"
);
const SECOND: &str = concat!(
    "000000209add596e2caa2f811db361331121c8f724740c37067c491b64dedf9d220a935622ea6542",
    "f9b592e9cc0b8d6e02eeac9212efd6eda177ed157d9321680975d67801f15365ffff7f2002000000"
);
const SIBLING: &str = concat!(
    "0000002006226e46111a0b59caaf126043eb5bbf28c34f3a5e332a1fc7b2b73cf188910f7f433e41",
    "579795ca4ca506bd7afbb629b6f46c32be36c4d5a20e2e2befd9fdc800f15365ffff7f2000000000"
);
const NEPHEW: &str = concat!(
    "00000020495b5bd4cb9ece4d8b07534e47565b76da509312cb5c9201ba76d535b758e60d84ff1596",
    "2ef047cf62ff45a8e0ee95df8595581cb4c56b41ddd984caa75e8ebd01f15365ffff7f2000000000"
);

#[test]
fn side_paths_follow_the_paying_parent_even_after_a_local_reorg() {
    let genesis = genesis_block(Network::Regtest).header;
    let first: Header = deserialize_hex(FIRST).unwrap();
    let second: Header = deserialize_hex(SECOND).unwrap();
    let sibling: Header = deserialize_hex(SIBLING).unwrap();
    let nephew: Header = deserialize_hex(NEPHEW).unwrap();
    let mut index = HeaderIndex::new(vec![(0, genesis)]);
    let entries = index
        .verify(Chain::Regtest, &[first, second, sibling], u64::MAX)
        .unwrap();
    index.extend(entries);
    index.set_tip(second.block_hash(), 2).unwrap();
    let payment = index.eligibility(second.block_hash()).unwrap();
    assert_eq!(payment.is_eligible(&sibling.block_hash()), Some(true));
    assert_eq!(payment.is_eligible(&nephew.block_hash()), None);
    let extra = index.verify(Chain::Regtest, &[nephew], u64::MAX).unwrap();
    index.extend(extra);
    let updated = index.eligibility(second.block_hash()).unwrap();
    assert_eq!(payment.is_eligible(&nephew.block_hash()), None);
    assert_eq!(updated.is_eligible(&nephew.block_hash()), Some(false));
    let other = index.eligibility(nephew.block_hash()).unwrap();
    assert_eq!(other.is_eligible(&first.block_hash()), Some(true));
    assert_eq!(other.is_eligible(&second.block_hash()), Some(false));
    assert_eq!(other.is_eligible(&nephew.block_hash()), Some(true));
    index.set_tip(nephew.block_hash(), 2).unwrap();
    assert!(Arc::ptr_eq(
        &updated,
        &index.eligibility(second.block_hash()).unwrap()
    ));
}

#[test]
fn time_and_history_failures_can_be_retried_without_partial_writes() {
    let genesis = genesis_block(Network::Regtest).header;
    let first: Header = deserialize_hex(FIRST).unwrap();
    let second: Header = deserialize_hex(SECOND).unwrap();
    let mut index = HeaderIndex::new(vec![(0, genesis)]);
    assert!(matches!(
        index.verify(Chain::Regtest, &[second], u64::MAX),
        Err(AncestryError::Header(HeaderError::MissingHistory(_)))
    ));
    let now = u64::from(first.time) - 7200;
    assert!(matches!(
        index.verify(Chain::Regtest, &[first, second], now),
        Err(AncestryError::Header(HeaderError::FutureTime))
    ));
    assert!(!index.contains(&first.block_hash()));
    let accepted = index
        .verify(Chain::Regtest, &[first, second], now + 1)
        .unwrap();
    assert_eq!(&accepted, &[(1, first), (2, second)]);
    index.extend(accepted);
    assert!(
        index
            .verify(Chain::Regtest, &[first, second], now + 1)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn restart_checks_height_and_proof_before_serving_a_recovered_branch() {
    let genesis = genesis_block(Network::Regtest).header;
    let mut first: Header = deserialize_hex(FIRST).unwrap();
    let mut index = HeaderIndex::new(vec![(0, genesis)]);
    assert!(matches!(
        index.restore(Chain::Regtest, vec![(2, first)], u64::MAX),
        Err(AncestryError::HeightMismatch)
    ));
    first.bits = genesis.bits;
    first.time = genesis.time;
    assert!(matches!(
        index.restore(Chain::Regtest, vec![(1, first)], u64::MAX),
        Err(AncestryError::Header(_))
    ));
    assert!(!index.contains(&first.block_hash()));
    assert!(matches!(
        index.set_tip(genesis.block_hash(), 1),
        Err(AncestryError::HeightMismatch)
    ));
}

#[tokio::test]
async fn local_core_link_is_checked_and_restored_without_peer_rpc() {
    let (server, config) = setup_mock_bitcoin_rpc().await;
    let genesis = ShareBlock::build_genesis_for_network(Chain::Regtest).unwrap();
    let root = genesis.header.bitcoin_header;
    let first: Header = deserialize_hex(FIRST).unwrap();
    let second: Header = deserialize_hex(SECOND).unwrap();
    let sibling: Header = deserialize_hex(SIBLING).unwrap();
    mock_method(
        &server,
        "getblockhash",
        json!([0]),
        json!(root.block_hash()).to_string(),
    )
    .await;
    mock_method(&server, "getblockcount", json!([]), "2".to_string()).await;
    mock_method(
        &server,
        "getblockhash",
        json!([2]),
        json!(second.block_hash()).to_string(),
    )
    .await;
    mock_method(
        &server,
        "getblockheader",
        json!([second.block_hash(), false]),
        json!(SECOND).to_string(),
    )
    .await;
    mock_method(
        &server,
        "getblockheader",
        json!([first.block_hash(), false]),
        json!(FIRST).to_string(),
    )
    .await;
    let rpc = BitcoindRpcClient::new(&config.url, &config.username, &config.password).unwrap();
    let (store, _directory) = setup_test_chain_store_handle(true).await;
    let history = BitcoinChain::open(
        Chain::Regtest,
        8,
        &genesis.header,
        store.store_handle().clone(),
        &rpc,
    )
    .await
    .unwrap();
    assert_eq!(server.received_requests().await.unwrap().len(), 5);
    history
        .sync_parent(&rpc, second.block_hash(), 2)
        .await
        .unwrap();
    history.import(&[sibling]).await.unwrap();
    assert_eq!(server.received_requests().await.unwrap().len(), 5);
    assert_eq!(
        store
            .store_handle()
            .store()
            .bitcoin_ancestry_height()
            .unwrap(),
        Some(8)
    );
    drop(history);
    let recovered = BitcoinChain::open(
        Chain::Regtest,
        8,
        &genesis.header,
        store.store_handle().clone(),
        &rpc,
    )
    .await
    .unwrap();
    assert_eq!(server.received_requests().await.unwrap().len(), 8);
    let eligible = recovered.eligible_parents(second.block_hash()).unwrap();
    assert_eq!(eligible.is_eligible(&sibling.block_hash()), Some(true));
    let wrong_schedule = BitcoinChain::open(
        Chain::Regtest,
        9,
        &genesis.header,
        store.store_handle().clone(),
        &rpc,
    )
    .await;
    assert!(matches!(wrong_schedule, Err(AncestryError::Malformed(_))));
    assert_eq!(
        store
            .store_handle()
            .store()
            .bitcoin_ancestry_height()
            .unwrap(),
        Some(8)
    );
}

#[tokio::test]
async fn wrong_core_network_does_not_pin_a_new_store() {
    let (server, config) = setup_mock_bitcoin_rpc().await;
    let genesis = ShareBlock::build_genesis_for_network(Chain::Regtest).unwrap();
    let wrong = genesis_block(Network::Bitcoin).block_hash();
    mock_method(
        &server,
        "getblockhash",
        json!([0]),
        json!(wrong).to_string(),
    )
    .await;
    let rpc = BitcoindRpcClient::new(&config.url, &config.username, &config.password).unwrap();
    let (store, _directory) = setup_test_chain_store_handle(true).await;
    let result = BitcoinChain::open(
        Chain::Regtest,
        8,
        &genesis.header,
        store.store_handle().clone(),
        &rpc,
    )
    .await;
    assert!(matches!(result, Err(AncestryError::Malformed(_))));
    assert_eq!(
        store
            .store_handle()
            .store()
            .bitcoin_ancestry_height()
            .unwrap(),
        None
    );
}
