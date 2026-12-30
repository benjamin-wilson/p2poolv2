// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Real regtest headers for two branches with a common Bitcoin genesis.
//! Core 32.1, setmocktime 1700000000, generatetodescriptor with raw(51)
//! and raw(52) after invalidating the first branch.

use super::core::anchor_height;
use super::*;
use crate::accounting::payout::sharechain_pplns::pplns_window::PAYOUT_DEPTH;
use crate::node::behaviour::request_response::{
    ConsensusCodec, P2PoolRequestResponseProtocol, ProtocolVersion,
};
use crate::node::messages::{Message, ShareHeaderBatch};
use crate::shares::share_block::ShareBlock;
use crate::store::Store;
use crate::store::dag_store::MAX_UNCLES_DEPTH;
use crate::test_utils::{TestShareBlockBuilder, setup_test_chain_store_handle};
use bitcoin::Network;
use bitcoin::blockdata::constants::genesis_block;
use bitcoin::consensus::encode::deserialize_hex;
use bitcoindrpc::BitcoindRpcClient;
use bitcoindrpc::test_utils::{mock_method, setup_mock_bitcoin_rpc};
use libp2p::futures::io::Cursor;
use libp2p::request_response::Codec;
use serde_json::json;
use std::array;
use std::slice;
use std::time::{Duration, Instant};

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
fn bitcoin_context_starts_at_the_embedded_blocks_actual_height() {
    for (network, expected) in [
        (Chain::Main, 949_196),
        (Chain::Testnet4, 157_012),
        (Chain::Testnet5, 35),
        (Chain::Signet, 0),
        (Chain::Regtest, 0),
    ] {
        let share = ShareBlock::build_genesis_for_network(network).unwrap();
        assert_eq!(
            anchor_height(network, &share.header.bitcoin_header).unwrap(),
            expected
        );
    }
}

#[test]
fn context_refuses_another_networks_bitcoin_anchor() {
    let share = ShareBlock::build_genesis_for_network(Chain::Regtest).unwrap();
    assert!(matches!(
        anchor_height(Chain::Signet, &share.header.bitcoin_header),
        Err(AncestryError::Malformed(_))
    ));
}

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

#[test]
fn missing_share_hints_expire_and_complete_evidence_clears_them_immediately() {
    let genesis = genesis_block(Network::Regtest).header;
    let first: Header = deserialize_hex(FIRST).unwrap();
    let mut index = HeaderIndex::new(vec![(0, genesis)]);
    let now = Instant::now();
    let share = TestShareBlockBuilder::new().build().block_hash();
    index.remember_drop(share, first.block_hash(), now);
    assert!(index.recently_dropped(&share, now));
    assert!(!index.recently_dropped(&share, now + Duration::from_secs(11)));
    index.extend(vec![(1, first)]);
    assert!(!index.recently_dropped(&share, now));
}

#[tokio::test]
async fn missing_path_is_retryable_and_valid_page_prefix_survives() {
    let genesis = ShareBlock::build_genesis_for_network(Chain::Regtest).unwrap();
    let first: Header = deserialize_hex(FIRST).unwrap();
    let second: Header = deserialize_hex(SECOND).unwrap();
    let sibling: Header = deserialize_hex(SIBLING).unwrap();
    let (store, _directory) = setup_test_chain_store_handle(true).await;
    store.init_or_setup_genesis(genesis.clone()).await.unwrap();
    let mut index = HeaderIndex::new(vec![(0, genesis.header.bitcoin_header)]);
    index
        .set_tip(genesis.header.bitcoin_header.block_hash(), 0)
        .unwrap();
    let chain = Arc::new(BitcoinChain {
        network: Chain::Regtest,
        activation: 1,
        genesis_share: genesis.block_hash(),
        store: store.store_handle().clone(),
        index: RwLock::new(index),
        writer: Mutex::new(()),
    });
    let store = store.with_bitcoin_chain(Arc::clone(&chain));
    let mut share = TestShareBlockBuilder::new()
        .prev_share_blockhash(genesis.block_hash().to_string())
        .build()
        .header;
    share.bitcoin_header.prev_blockhash = first.block_hash();
    let mut next = share.clone();
    next.prev_share_blockhash = share.block_hash();
    next.bitcoin_header.prev_blockhash = second.block_hash();
    let page = [share.clone(), next.clone()];
    assert!(!store.can_buffer_share(&share).unwrap());
    assert!(store.organise_header(share.clone()).await.is_err());
    assert!(chain.receive_proof(&page, &[sibling]).await.is_err());
    assert!(chain.receive_proof(&page, &[second, first]).await.is_err());
    assert!(chain.receive_proof(&page, &[first, first]).await.is_err());
    assert!(
        chain
            .receive_proof(&page, &[first; MAX_CARRIED_HEADERS + 1])
            .await
            .is_err()
    );
    assert!(chain.store.store().bitcoin_headers().unwrap().is_empty());
    // The parent of the carried header can itself be missing. A full
    // announcement still needs the missing-share request path.
    assert!(matches!(
        chain.receive_proof(slice::from_ref(&next), &[second]).await,
        Err(AncestryError::Unknown(hash)) if hash == second.block_hash()
    ));
    assert!(chain.store.store().bitcoin_headers().unwrap().is_empty());
    assert_eq!(chain.receive_proof(&page, &[first]).await.unwrap(), 1);
    assert!(store.can_buffer_share(&share).unwrap());
    assert!(!store.can_buffer_share(&next).unwrap());
    let mut child = next.clone();
    child.prev_share_blockhash = next.block_hash();
    assert!(matches!(
        chain.receive_proof(slice::from_ref(&child), &[]).await,
        Err(AncestryError::MissingDependency(_))
    ));
    assert_eq!(
        chain.receive_proof(&page, &[first, second]).await.unwrap(),
        2
    );
    assert_eq!(
        chain
            .receive_proof(slice::from_ref(&child), &[])
            .await
            .unwrap(),
        1
    );
    assert!(!store.can_buffer_share(&next).unwrap());
    let proof = chain.proof_for(&page, true).unwrap();
    assert_eq!(proof.headers, [first, second]);
    assert_eq!(
        chain.store.store().bitcoin_headers().unwrap(),
        [(1, first), (2, second)]
    );
    share.uncles = vec![next.block_hash()];
    assert!(!store.can_buffer_share(&share).unwrap());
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
async fn historical_exemption_ends_at_the_oldest_potentially_payable_uncle() {
    let genesis = ShareBlock::build_genesis_for_network(Chain::Regtest).unwrap();
    let first: Header = deserialize_hex(FIRST).unwrap();
    let root = genesis.header.bitcoin_header;
    let (store, _directory) = setup_test_chain_store_handle(true).await;
    store.init_or_setup_genesis(genesis.clone()).await.unwrap();
    let activation = PAYOUT_DEPTH as u32 + u32::from(MAX_UNCLES_DEPTH) + 2;
    assert_eq!(migration::first_required(activation), 3);
    let chain = Arc::new(BitcoinChain {
        network: Chain::Regtest,
        activation,
        genesis_share: genesis.block_hash(),
        store: store.store_handle().clone(),
        index: RwLock::new(HeaderIndex::new(vec![(0, root)])),
        writer: Mutex::new(()),
    });
    let mut oldest = TestShareBlockBuilder::new()
        .prev_share_blockhash(genesis.block_hash().to_string())
        .build()
        .header;
    oldest.bitcoin_header.prev_blockhash = first.block_hash();
    oldest.bitcoin_height = u64::MAX;
    let mut older = oldest.clone();
    older.prev_share_blockhash = oldest.block_hash();
    let mut protected = older.clone();
    protected.prev_share_blockhash = older.block_hash();
    protected.bitcoin_height = 0;
    let page = [oldest.clone(), older.clone(), protected.clone()];
    assert!(chain.require_parent(&older).is_err());
    assert_eq!(chain.receive_proof(&page, &[]).await.unwrap(), 2);
    assert!(chain.proof_for(&page, true).is_err());
    assert!(
        chain
            .proof_for(&page[..2], true)
            .unwrap()
            .headers
            .is_empty()
    );
    let store = store.with_bitcoin_chain(Arc::clone(&chain));
    store.organise_header(oldest).await.unwrap();
    store.organise_header(older).await.unwrap();
    assert!(store.organise_header(protected.clone()).await.is_err());
    assert_eq!(chain.receive_proof(&page, &[first]).await.unwrap(), 3);
    store.organise_header(protected).await.unwrap();
}

#[tokio::test]
async fn upgrade_requires_both_legacy_share_and_uncle_parents_before_pinning() {
    let genesis = ShareBlock::build_genesis_for_network(Chain::Regtest).unwrap();
    let root = genesis.header.bitcoin_header;
    let first: Header = deserialize_hex(FIRST).unwrap();
    let second: Header = deserialize_hex(SECOND).unwrap();
    let (store, _directory) = setup_test_chain_store_handle(true).await;
    store.init_or_setup_genesis(genesis.clone()).await.unwrap();
    let reader = store.store_handle();
    let database = reader.store();
    let mut uncle = TestShareBlockBuilder::new()
        .prev_share_blockhash(genesis.block_hash().to_string())
        .build();
    uncle.header.bitcoin_header.prev_blockhash = second.block_hash();
    let mut share = TestShareBlockBuilder::new()
        .prev_share_blockhash(genesis.block_hash().to_string())
        .uncles(vec![uncle.block_hash()])
        .build();
    share.header.bitcoin_header.prev_blockhash = first.block_hash();
    let mut batch = Store::get_write_batch();
    database
        .add_share_header(&uncle.header, &mut batch)
        .unwrap();
    database.commit_batch(batch).unwrap();
    database.push_to_candidate_chain(&share).unwrap();
    let chain = Arc::new(BitcoinChain {
        network: Chain::Regtest,
        activation: 12,
        genesis_share: genesis.block_hash(),
        store: reader.clone(),
        index: RwLock::new(HeaderIndex::new(vec![(0, root)])),
        writer: Mutex::new(()),
    });
    assert!(matches!(
        chain.initialise_history(vec![(0, root)], Vec::new()).await,
        Err(AncestryError::LegacyParent(hash)) if hash == first.block_hash()
    ));
    assert!(matches!(
        chain.initialise_history(vec![(0, root)], vec![first]).await,
        Err(AncestryError::LegacyParent(hash)) if hash == second.block_hash()
    ));
    assert_eq!(database.bitcoin_ancestry_height().unwrap(), None);
    assert!(database.bitcoin_headers().unwrap().is_empty());
    assert!(!chain.read().unwrap().contains(&first.block_hash()));
    chain
        .initialise_history(vec![(0, root)], vec![first, second])
        .await
        .unwrap();
    assert_eq!(database.bitcoin_ancestry_height().unwrap(), Some(12));
    assert_eq!(database.bitcoin_headers().unwrap().len(), 3);
    chain.require_parent(&share.header).unwrap();
    chain.require_parent(&uncle.header).unwrap();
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

#[tokio::test]
async fn both_wire_paths_recover_the_same_bitcoin_branch_without_changing_share_hashes() {
    let genesis = ShareBlock::build_genesis_for_network(Chain::Regtest).unwrap();
    let first: Header = deserialize_hex(FIRST).unwrap();
    let second: Header = deserialize_hex(SECOND).unwrap();
    let (sender, _sender_directory) = setup_test_chain_store_handle(true).await;
    let (receiver, _receiver_directory) = setup_test_chain_store_handle(true).await;
    sender.init_or_setup_genesis(genesis.clone()).await.unwrap();
    let root = genesis.header.bitcoin_header;
    let mut source = HeaderIndex::new(vec![(0, root), (1, first), (2, second)]);
    source.set_tip(second.block_hash(), 2).unwrap();
    let mut writer = ConsensusCodec::new(Some(Arc::new(BitcoinChain {
        network: Chain::Regtest,
        activation: 9,
        genesis_share: genesis.block_hash(),
        store: sender.store_handle().clone(),
        index: RwLock::new(source),
        writer: Mutex::new(()),
    })));
    let destination = Arc::new(BitcoinChain {
        network: Chain::Regtest,
        activation: 9,
        genesis_share: genesis.block_hash(),
        store: receiver.store_handle().clone(),
        index: RwLock::new(HeaderIndex::new(vec![(0, root)])),
        writer: Mutex::new(()),
    });
    let mut reader = ConsensusCodec::new(Some(Arc::clone(&destination)));
    let mut block = TestShareBlockBuilder::new()
        .prev_share_blockhash(genesis.block_hash().to_string())
        .build();
    block.header.bitcoin_header.prev_blockhash = second.block_hash();
    let protocol = P2PoolRequestResponseProtocol::new(
        Chain::Regtest,
        genesis.block_hash(),
        ProtocolVersion::V1_2,
    )
    .scoped(Some(9));
    let legacy = P2PoolRequestResponseProtocol::new(
        Chain::Regtest,
        genesis.block_hash(),
        ProtocolVersion::V1_1,
    );
    let mut stream = Cursor::new(Vec::new());
    let page = Message::ShareHeaders(ShareHeaderBatch::from_headers_with_branches(vec![(
        block.header.clone(),
        Vec::new(),
    )]));
    writer
        .write_response(&protocol, &mut stream, page.clone())
        .await
        .unwrap();
    let encoded = stream.into_inner();
    assert_eq!(encoded[encoded.len() - 161], 2);
    let mut old = ConsensusCodec::default();
    let mut old_page = Cursor::new(Vec::new());
    old.write_response(&legacy, &mut old_page, page.clone())
        .await
        .unwrap();
    let old_page = old_page.into_inner();
    let mut expected_trailer = vec![2];
    expected_trailer.extend(hex::decode(FIRST).unwrap());
    expected_trailer.extend(hex::decode(SECOND).unwrap());
    assert_eq!(&encoded[8..old_page.len()], &old_page[8..]);
    assert_eq!(&encoded[old_page.len()..], &expected_trailer);
    assert!(
        old.read_response(&legacy, &mut Cursor::new(&encoded))
            .await
            .is_err()
    );
    assert!(
        reader
            .read_response(&legacy, &mut Cursor::new(&encoded))
            .await
            .is_err()
    );
    let mut changed = encoded.clone();
    *changed.last_mut().unwrap() ^= 1;
    assert!(
        reader
            .read_response(&protocol, &mut Cursor::new(changed))
            .await
            .is_err()
    );
    assert!(destination.require_parent(&block.header).is_err());
    let received = reader
        .read_response(&protocol, &mut Cursor::new(encoded))
        .await
        .unwrap();
    assert_eq!(page, received);
    destination.require_parent(&block.header).unwrap();
    let mut stream = Cursor::new(Vec::new());
    writer
        .write_request(&protocol, &mut stream, Message::ShareBlock(block.clone()))
        .await
        .unwrap();
    let mut old_block = Cursor::new(Vec::new());
    old.write_request(&legacy, &mut old_block, Message::ShareBlock(block.clone()))
        .await
        .unwrap();
    let old_block = old_block.into_inner();
    assert_eq!(&stream.get_ref()[8..old_block.len()], &old_block[8..]);
    assert_eq!(&stream.get_ref()[old_block.len()..], &expected_trailer);
    let (fresh, _fresh_directory) = setup_test_chain_store_handle(true).await;
    let mut block_reader = ConsensusCodec::new(Some(Arc::new(BitcoinChain {
        network: Chain::Regtest,
        activation: 9,
        genesis_share: genesis.block_hash(),
        store: fresh.store_handle().clone(),
        index: RwLock::new(HeaderIndex::new(vec![(0, root)])),
        writer: Mutex::new(()),
    })));
    stream.set_position(0);
    let Message::ShareBlock(received) = block_reader
        .read_request(&protocol, &mut stream)
        .await
        .unwrap()
    else {
        panic!("expected a share block");
    };
    assert_eq!(received.block_hash(), block.block_hash());
    assert_eq!(
        receiver.store_handle().store().bitcoin_headers().unwrap(),
        [(1, first), (2, second)]
    );
    assert_eq!(
        fresh.store_handle().store().bitcoin_headers().unwrap(),
        [(1, first), (2, second)]
    );
}

#[tokio::test]
async fn dense_bitcoin_history_resumes_at_the_last_fully_proven_share() {
    let genesis = ShareBlock::build_genesis_for_network(Chain::Regtest).unwrap();
    let (store, _directory) = setup_test_chain_store_handle(true).await;
    store.init_or_setup_genesis(genesis.clone()).await.unwrap();
    let mut header = genesis.header.bitcoin_header;
    let history: [_; 122] = array::from_fn(|height| {
        let entry = (height as u32, header);
        header.prev_blockhash = header.block_hash();
        header.time += 1;
        entry
    });
    let mut index = HeaderIndex::new(history.to_vec());
    index.set_tip(history[121].1.block_hash(), 121).unwrap();
    let chain = Arc::new(BitcoinChain {
        network: Chain::Regtest,
        activation: 1,
        genesis_share: genesis.block_hash(),
        store: store.store_handle().clone(),
        index: RwLock::new(index),
        writer: Mutex::new(()),
    });
    let mut first = TestShareBlockBuilder::new()
        .prev_share_blockhash(genesis.block_hash().to_string())
        .build()
        .header;
    first.bitcoin_header.prev_blockhash = history[60].1.block_hash();
    let mut second = first.clone();
    second.prev_share_blockhash = first.block_hash();
    second.bitcoin_header.prev_blockhash = history[121].1.block_hash();
    let page = Message::ShareHeaders(ShareHeaderBatch::from_headers_with_branches(vec![
        (first.clone(), Vec::new()),
        (second, Vec::new()),
    ]));
    let protocol = P2PoolRequestResponseProtocol::new(
        Chain::Regtest,
        genesis.block_hash(),
        ProtocolVersion::V1_2,
    )
    .scoped(Some(1));
    let mut codec = ConsensusCodec::new(Some(chain));
    let mut stream = Cursor::new(Vec::new());
    codec
        .write_response(&protocol, &mut stream, page)
        .await
        .unwrap();
    stream.set_position(0);
    let Message::ShareHeaders(result) = codec.read_response(&protocol, &mut stream).await.unwrap()
    else {
        panic!("expected a header batch");
    };
    assert_eq!(result.headers(), &[first]);
    assert!(result.continues);
}

#[tokio::test]
async fn empty_page_wire_vectors_require_exactly_one_empty_trailer() {
    let genesis = ShareBlock::build_genesis_for_network(Chain::Regtest).unwrap();
    let (store, _directory) = setup_test_chain_store_handle(true).await;
    let root = genesis.header.bitcoin_header;
    let mut codec = ConsensusCodec::new(Some(Arc::new(BitcoinChain {
        network: Chain::Regtest,
        activation: 9,
        genesis_share: genesis.block_hash(),
        store: store.store_handle().clone(),
        index: RwLock::new(HeaderIndex::new(vec![(0, root)])),
        writer: Mutex::new(()),
    })));
    let protocol = P2PoolRequestResponseProtocol::new(
        Chain::Regtest,
        genesis.block_hash(),
        ProtocolVersion::V1_2,
    )
    .scoped(Some(9));
    let empty = Message::ShareHeaders(ShareHeaderBatch::default());
    let mut encoded = Cursor::new(Vec::new());
    codec
        .write_response(&protocol, &mut encoded, empty.clone())
        .await
        .unwrap();
    let reference = hex::decode("04000000a14e289504000000").unwrap();
    assert_eq!(encoded.into_inner(), reference);
    assert_eq!(
        codec
            .read_response(&protocol, &mut Cursor::new(reference))
            .await
            .unwrap(),
        empty
    );
    let legacy = hex::decode("03000000c9d30567040000").unwrap();
    assert!(
        codec
            .read_response(&protocol, &mut Cursor::new(legacy))
            .await
            .is_err()
    );
    let no_progress = hex::decode("04000000f8b0413b04000080").unwrap();
    assert!(
        codec
            .read_response(&protocol, &mut Cursor::new(no_progress))
            .await
            .is_err()
    );
}
