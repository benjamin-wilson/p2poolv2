// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Verified Bitcoin ancestry, kept independently of prunable share bodies.
//!
//! The height prefix orders a restart scan parent-first. The block hash
//! distinguishes both sides of a race at the same height. The writer commits
//! each verified run before the first share referencing it can reach storage.

use super::{ColumnFamily, Store, StoreError};
use bitcoin::block::Header;
use bitcoin::consensus::encode;
use bitcoin::hashes::Hash;
use rocksdb::{Direction, IteratorMode};

const ACTIVATION: &[u8] = b"bitcoin-ancestry/height";
const HEADERS: &[u8] = b"bitcoin-ancestry/headers/";

fn decode_height(bytes: &[u8]) -> Result<u32, StoreError> {
    bytes
        .try_into()
        .map(u32::from_be_bytes)
        .map_err(|_| StoreError::Serialization("Malformed Bitcoin ancestry height".to_string()))
}

impl Store {
    /// The share height this store uses for the Bitcoin ancestry fork.
    /// A different schedule would reuse validation decisions under other rules.
    pub fn bitcoin_ancestry_height(&self) -> Result<Option<u32>, StoreError> {
        let family = self.db.cf_handle(&ColumnFamily::Metadata).unwrap();
        self.db
            .get_cf(&family, ACTIVATION)?
            .as_deref()
            .map(decode_height)
            .transpose()
    }

    /// Load headers for contextual verification before accepting any shares.
    pub(crate) fn bitcoin_headers(&self) -> Result<Vec<(u32, Header)>, StoreError> {
        let family = self.db.cf_handle(&ColumnFamily::Metadata).unwrap();
        let mut entries = Vec::new();
        let cursor = IteratorMode::From(HEADERS, Direction::Forward);
        for row in self.db.iterator_cf(&family, cursor) {
            let (key, value) = row?;
            let Some(suffix) = key.strip_prefix(HEADERS) else {
                break;
            };
            if suffix.len() != 36 {
                return Err(StoreError::Serialization(
                    "Malformed Bitcoin header key".to_string(),
                ));
            }
            let height = decode_height(&suffix[..4])?;
            let header: Header = encode::deserialize(&value)?;
            if header.block_hash().as_byte_array() != &suffix[4..] {
                return Err(StoreError::Serialization(
                    "Bitcoin header hash mismatch".to_string(),
                ));
            }
            entries.push((height, header));
        }
        Ok(entries)
    }

    /// Only the serialized writer calls this after a run is verified.
    pub(super) fn add_bitcoin_headers(
        &self,
        activation: u32,
        entries: &[(u32, Header)],
    ) -> Result<(), StoreError> {
        let mut batch = Store::get_write_batch();
        let family = self.db.cf_handle(&ColumnFamily::Metadata).unwrap();
        match self.bitcoin_ancestry_height()? {
            Some(previous) if previous != activation => {
                return Err(StoreError::InvalidStatusTransition(format!(
                    "Bitcoin ancestry already pinned at share height {previous}"
                )));
            }
            None => batch.put_cf(&family, ACTIVATION, activation.to_be_bytes()),
            Some(_) => {}
        }
        let mut key = Vec::with_capacity(HEADERS.len() + 36);
        key.extend_from_slice(HEADERS);
        for (height, header) in entries {
            key.truncate(HEADERS.len());
            key.extend_from_slice(&height.to_be_bytes());
            key.extend_from_slice(header.block_hash().as_byte_array());
            batch.put_cf(&family, &key, encode::serialize(header));
        }
        self.commit_batch(batch)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::Network;
    use bitcoin::blockdata::constants::genesis_block;
    use tempfile::tempdir;

    #[test]
    fn reopens_with_both_siblings_in_parent_first_order() {
        let directory = tempdir().unwrap();
        let path = directory.path().to_str().unwrap().to_owned();
        let store = Store::new(path.clone(), false).unwrap();
        let first = genesis_block(Network::Regtest).header;
        let mut child = first;
        child.prev_blockhash = first.block_hash();
        let mut sibling = child;
        sibling.nonce += 1;
        assert_eq!(store.bitcoin_ancestry_height().unwrap(), None);
        store
            .add_bitcoin_headers(10, &[(1, child), (0, first), (1, sibling)])
            .unwrap();
        store.add_bitcoin_headers(10, &[(1, sibling)]).unwrap();
        assert!(store.add_bitcoin_headers(11, &[]).is_err());
        drop(store);
        let store = Store::new(path, false).unwrap();
        assert_eq!(store.bitcoin_ancestry_height().unwrap(), Some(10));
        let loaded = store.bitcoin_headers().unwrap();
        assert_eq!(loaded.len(), 3);
        assert_eq!(loaded[0], (0, first));
        assert!(loaded[1..].contains(&(1, child)));
        assert!(loaded[1..].contains(&(1, sibling)));
    }

    #[test]
    fn refuses_damaged_header_and_activation_records() {
        let directory = tempdir().unwrap();
        let store = Store::new(directory.path().to_str().unwrap().to_owned(), false).unwrap();
        let family = store.db.cf_handle(&ColumnFamily::Metadata).unwrap();
        store.db.put_cf(&family, ACTIVATION, [1]).unwrap();
        assert!(store.bitcoin_ancestry_height().is_err());
        let key = [HEADERS, &[0; 36]].concat();
        store
            .db
            .put_cf(
                &family,
                key,
                encode::serialize(&genesis_block(Network::Regtest).header),
            )
            .unwrap();
        assert!(store.bitcoin_headers().is_err());
    }
}
