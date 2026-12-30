// SPDX-FileCopyrightText: 2024-2026 P2Poolv2 Developers (see AUTHORS)
//
// SPDX-License-Identifier: MIT OR Apache-2.0

use bitcoin::consensus::Encodable;
use bitcoin::hashes::{Hash, sha256d};
use libp2p::futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::request_response::{Codec, OutboundFailure};
use std::io;

use crate::bitcoin_chain::{AncestryError, BitcoinChain, MAX_CARRIED_HEADERS};
use crate::config::Chain;
use crate::node::messages::{MAX_P2P_MESSAGE_SIZE, Message, RawMessage};
use crate::shares::share_block::ShareHeader;
use bitcoin::BlockHash;
use bitcoin::block::Header;
use bitcoin::consensus::Decodable;
use std::slice;
use std::sync::Arc;

/// Hex characters of the share chain genesis hash carried in the protocol
/// string. Eight is ample: this separates share chains that were never meant
/// to meet, it is not a security boundary, and the Noise handshake the string
/// feeds provides the cryptographic part.
const GENESIS_TAG_LEN: usize = 8;

/// Short, stable tag identifying the share chain a node is built for.
///
/// A share chain is reset by re-anchoring its genesis, which changes this tag
/// without anyone having to remember to bump a version. Two nodes built for
/// different chains therefore cannot derive the same protocol string.
fn genesis_tag(genesis_hash: BlockHash) -> String {
    let mut tag = genesis_hash.to_string();
    tag.truncate(GENESIS_TAG_LEN);
    tag
}

/// Version of the request-response protocol negotiated on a stream.
///
/// The version selects how version-dependent messages are serialized and how
/// a request is served, so a node can keep talking to peers that only know an
/// older version.
///
/// The version is independent of share chain isolation. A chain reset
/// re-anchors genesis, which changes the genesis tag in every protocol string
/// (see [`network_prologue`]); it does not need, and must not rely on, a
/// version bump.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolVersion {
    /// Original protocol. Header responses truncate each height to
    /// `MAX_BLOCKS_PER_HEIGHT` blocks.
    V1_0,
    /// Header responses serve every block at a height and page with a resume
    /// point inside a height.
    V1_1,
    /// Bitcoin ancestry proof trailer for full shares and header pages.
    V1_2,
}

impl ProtocolVersion {
    /// Version segment of the protocol string.
    fn as_str(self) -> &'static str {
        match self {
            ProtocolVersion::V1_0 => "1.0.0",
            ProtocolVersion::V1_1 => "1.1.0",
            ProtocolVersion::V1_2 => "1.2.0",
        }
    }
}

/// Request-response versions this node supports, most preferred first.
///
/// Outbound streams offer the versions in this order and multistream-select
/// takes the first one the remote accepts, so two current nodes negotiate the
/// newest version and a current node falls back to 1.0.0 with an older peer.
pub const SUPPORTED_PROTOCOL_VERSIONS: [ProtocolVersion; 2] =
    [ProtocolVersion::V1_1, ProtocolVersion::V1_0];

/// Build the network identifier for a bitcoin chain and share chain.
///
/// Used as the Noise prologue and the Identify protocol version. Network
/// isolation is enforced through the chain and genesis segments: nodes on
/// different networks, or on share chains with different genesis blocks,
/// derive different prologues and therefore fail the Noise handshake. The
/// same two segments are carried by [`request_response_protocol_string`] and
/// [`kad_protocol_string`], so such nodes also fail to negotiate any shared
/// protocol. Centralizing construction here keeps the segments consistent
/// across the Noise prologue, Identify, request-response and Kademlia.
///
/// The string is frozen at the one v0.18 nodes use, including its `1.0.0`
/// suffix, and does not follow the request-response protocol version. Noise
/// requires byte-identical prologues, so changing it would stop old and new
/// nodes from connecting at all and leave nothing to negotiate a version over.
pub fn network_prologue(chain: Chain, genesis_hash: BlockHash) -> String {
    format!(
        "/p2pool/{}/{}/1.0.0",
        chain.as_str(),
        genesis_tag(genesis_hash)
    )
}

/// The activation is part of the negotiated network even before the first
/// affected share. Legacy defaults keep the original identifier byte-for-byte.
pub(crate) fn scoped_name(name: String, activation: Option<u32>) -> String {
    match activation {
        None => name,
        Some(height) => format!("{name}/bitcoin-ancestry/{height}"),
    }
}

/// Build the request-response protocol string for a chain, share chain and
/// protocol version.
///
/// Carries the same network and genesis segments as [`network_prologue`], so
/// nodes on different networks, or on share chains with different genesis
/// blocks, fail to negotiate a stream whatever version they support. Only the
/// last segment varies with `version`. The 1.0.0 string equals the one v0.18
/// nodes offer.
///
/// The chain and genesis segments are not strictly required for 1.1.0, since
/// the Noise prologue already isolates chains, but 1.0.0 needs them for
/// compatibility and keeping them helps debugging.
pub fn request_response_protocol_string(
    chain: Chain,
    genesis_hash: BlockHash,
    version: ProtocolVersion,
) -> String {
    format!(
        "/p2pool/{}/{}/{}",
        chain.as_str(),
        genesis_tag(genesis_hash),
        version.as_str()
    )
}

/// Build the Kademlia protocol string for a bitcoin chain and share chain.
///
/// Kademlia uses a distinct protocol name from [`network_prologue`] but shares
/// the same network and genesis segments, so it is derived here to keep both
/// in step.
pub fn kad_protocol_string(chain: Chain, genesis_hash: BlockHash) -> String {
    format!(
        "/p2pool/{}/{}/kad/1.0.0",
        chain.as_str(),
        genesis_tag(genesis_hash)
    )
}

// Protocol name for our request-response protocol
#[derive(Debug, Clone)]
pub struct P2PoolRequestResponseProtocol {
    name: String,
    version: ProtocolVersion,
}

impl P2PoolRequestResponseProtocol {
    /// Protocol for `version` on the given chain and share chain.
    pub fn new(chain: Chain, genesis_hash: BlockHash, version: ProtocolVersion) -> Self {
        Self {
            name: request_response_protocol_string(chain, genesis_hash, version),
            version,
        }
    }

    pub(crate) fn scoped(mut self, activation: Option<u32>) -> Self {
        self.name = scoped_name(self.name, activation);
        self
    }

    /// Version this protocol negotiates.
    pub fn version(&self) -> ProtocolVersion {
        self.version
    }
}

impl AsRef<str> for P2PoolRequestResponseProtocol {
    fn as_ref(&self) -> &str {
        &self.name
    }
}

// Consensus codec implementation using RawMessage for request-response protocols
#[derive(Clone, Default)]
pub struct ConsensusCodec {
    ancestry: Option<Arc<BitcoinChain>>,
}

/// Resume from the last complete share when the proof budget cut a page short.
const MORE_HEADERS: u8 = 0x80;

/// Only the two share-bearing messages have the trailer. Its count is a
/// single byte. Bound the count and exact byte length before allocating.
fn carried_headers(mut input: &[u8]) -> io::Result<(bool, Vec<Header>)> {
    let flags = u8::consensus_decode(&mut input).map_err(invalid_data)?;
    let count = usize::from(flags & !MORE_HEADERS);
    if count > MAX_CARRIED_HEADERS || input.len() != count * Header::SIZE {
        return Err(invalid_data("invalid carried Bitcoin header count"));
    }
    let headers = (0..count)
        .map(|_| Header::consensus_decode(&mut input).map_err(invalid_data))
        .collect::<io::Result<Vec<_>>>()?;
    Ok((flags & MORE_HEADERS != 0, headers))
}

fn share_headers(message: &Message) -> Option<&[ShareHeader]> {
    match message {
        Message::ShareBlock(block) => Some(slice::from_ref(&block.header)),
        Message::ShareHeaders(batch) => Some(batch.headers()),
        _ => None,
    }
}

fn invalid_data(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

/// The trailer is inside the existing checksum and frame size limit, but
/// outside the canonical share encoding and the stored share hash.
fn ancestry_frame(chain: &BitcoinChain, mut message: Message) -> io::Result<Vec<u8>> {
    let shares = share_headers(&message).ok_or_else(|| invalid_data("expected a share message"))?;
    let proof = chain
        .proof_for(shares, matches!(message, Message::ShareHeaders(_)))
        .map_err(invalid_data)?;
    let mut flags = u8::try_from(proof.headers.len()).map_err(invalid_data)?;
    if proof.share_count < shares.len() {
        let Message::ShareHeaders(batch) = &mut message else {
            return Err(invalid_data("incomplete single-share proof"));
        };
        batch.keep_prefix(proof.share_count);
        flags |= MORE_HEADERS;
    }
    let mut bytes = vec![0; 8];
    message
        .consensus_encode_with_version(ProtocolVersion::V1_2, &mut bytes)
        .map_err(invalid_data)?;
    bytes.push(flags);
    for header in proof.headers {
        header.consensus_encode(&mut bytes).map_err(invalid_data)?;
    }
    let payload = &bytes[8..];
    if payload.len() > MAX_P2P_MESSAGE_SIZE {
        return Err(invalid_data(
            "Bitcoin ancestry payload exceeds maximum size",
        ));
    }
    let length = u32::try_from(payload.len()).map_err(invalid_data)?;
    let checksum = sha256d::Hash::hash(payload);
    bytes[..4].copy_from_slice(&length.to_le_bytes());
    bytes[4..8].copy_from_slice(&checksum[..4]);
    Ok(bytes)
}

impl ConsensusCodec {
    pub(crate) fn new(ancestry: Option<Arc<BitcoinChain>>) -> Self {
        Self { ancestry }
    }

    fn check_version(&self, version: ProtocolVersion) -> io::Result<()> {
        if self.ancestry.is_some() != (version == ProtocolVersion::V1_2) {
            return Err(invalid_data("inconsistent Bitcoin ancestry protocol"));
        }
        Ok(())
    }

    /// Read one framed message, decoding the payload in the layout of the
    /// stream's protocol `version`. A payload with bytes left over after the
    /// message is rejected as `InvalidData`, so each message has exactly one
    /// accepted wire encoding.
    async fn read_message<T>(&self, version: ProtocolVersion, io: &mut T) -> io::Result<Message>
    where
        T: AsyncRead + Unpin + Send,
    {
        self.check_version(version)?;
        // Read header: payload_len (4) + checksum (4) = 8 bytes
        let mut header_bytes = [0u8; 8];
        io.read_exact(&mut header_bytes).await?;

        // Parse payload length and checksum from header
        let payload_len = u32::from_le_bytes([
            header_bytes[0],
            header_bytes[1],
            header_bytes[2],
            header_bytes[3],
        ]);
        let expected_checksum = [
            header_bytes[4],
            header_bytes[5],
            header_bytes[6],
            header_bytes[7],
        ];

        // Reject an oversized advertised length before allocating, so a
        // malicious peer cannot trigger a multi-gigabyte allocation / OOM.
        let payload_len = payload_len as usize;
        if payload_len > MAX_P2P_MESSAGE_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Payload length exceeds maximum message size",
            ));
        }

        // Read exactly payload_len bytes
        let mut payload_bytes = vec![0u8; payload_len];
        io.read_exact(&mut payload_bytes).await?;

        // Verify the payload checksum before decoding
        let hash = sha256d::Hash::hash(&payload_bytes);
        let actual_checksum = [hash[0], hash[1], hash[2], hash[3]];
        if actual_checksum != expected_checksum {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Checksum mismatch",
            ));
        }

        let mut payload = &payload_bytes[..];
        let mut message = Message::consensus_decode_with_version(version, &mut payload)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        if version == ProtocolVersion::V1_2
            && let Some(shares) = share_headers(&message)
        {
            let ancestry = self
                .ancestry
                .as_ref()
                .ok_or_else(|| invalid_data("Bitcoin ancestry unavailable"))?;
            let (continues, headers) = carried_headers(payload)?;
            if continues && !matches!(&message, Message::ShareHeaders(batch) if !batch.is_empty()) {
                return Err(invalid_data("unexpected Bitcoin proof continuation"));
            }
            let count = match ancestry.receive_proof(shares, &headers).await {
                Ok(count) => count,
                // A block can announce a lost parent. Let the arrival gates
                // request that header without buffering the unplaced block.
                Err(AncestryError::Unknown(_)) if matches!(message, Message::ShareBlock(_)) => 0,
                Err(error) => return Err(invalid_data(error)),
            };
            if let Message::ShareHeaders(batch) = &mut message {
                batch.continues = continues && count == batch.len();
                batch.keep_prefix(count);
            }
            return Ok(message);
        }
        if !payload.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Trailing bytes after P2P message",
            ));
        }

        Ok(message)
    }

    /// Write one framed message, encoding the payload in the layout of the
    /// stream's protocol `version`.
    async fn write_message<T>(
        &self,
        version: ProtocolVersion,
        io: &mut T,
        msg: Message,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        self.check_version(version)?;
        if version == ProtocolVersion::V1_2 && share_headers(&msg).is_some() {
            let chain = self
                .ancestry
                .clone()
                .ok_or_else(|| invalid_data("Bitcoin ancestry unavailable"))?;
            let bytes = tokio::task::spawn_blocking(move || ancestry_frame(&chain, msg))
                .await
                .map_err(io::Error::other)??;
            return io.write_all(&bytes).await;
        }
        let raw_msg = RawMessage::new_with_version(version, msg);
        let mut bytes = Vec::new();
        raw_msg
            .consensus_encode(&mut bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        io.write_all(&bytes).await
    }
}

impl Codec for ConsensusCodec {
    type Protocol = P2PoolRequestResponseProtocol;
    type Request = Message;
    type Response = Message;

    async fn read_request<T>(
        &mut self,
        protocol: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        self.read_message(protocol.version(), io).await
    }

    async fn read_response<T>(
        &mut self,
        protocol: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        self.read_message(protocol.version(), io).await
    }

    async fn write_request<T>(
        &mut self,
        protocol: &Self::Protocol,
        io: &mut T,
        req: Self::Request,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        self.write_message(protocol.version(), io, req).await
    }

    async fn write_response<T>(
        &mut self,
        protocol: &Self::Protocol,
        io: &mut T,
        res: Self::Response,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        self.write_message(protocol.version(), io, res).await
    }
}

// Helper type aliases for the request-response behavior
pub type RequestResponseBehaviour = libp2p::request_response::Behaviour<ConsensusCodec>;
pub type RequestResponseEvent = libp2p::request_response::Event<Message, Message>;

// Error type for request-response failures
#[derive(Debug, thiserror::Error)]
pub enum RequestResponseError {
    #[error("Outbound request failed: {0}")]
    OutboundFailure(#[from] OutboundFailure),

    #[error("IO error: {0}")]
    Io(#[from] io::Error),
}

#[cfg(test)]
mod tests {
    use super::{
        ConsensusCodec, GENESIS_TAG_LEN, MAX_CARRIED_HEADERS, MORE_HEADERS,
        P2PoolRequestResponseProtocol, ProtocolVersion, carried_headers, kad_protocol_string,
        network_prologue, request_response_protocol_string, scoped_name,
    };
    use crate::config::Chain;
    use crate::node::messages::{GetShareHeaders, Message, RawMessage, ShareHeaderBatch};
    use crate::shares::share_block::ShareBlock;
    use crate::test_utils::TestShareBlockBuilder;
    use bitcoin::consensus::{Decodable, Encodable};
    use bitcoin::hashes::{Hash, sha256d};
    use bitcoin::{BlockHash, TxMerkleNode};
    use libp2p::futures::io::Cursor;
    use libp2p::request_response::Codec;
    use std::io::ErrorKind;
    use std::str::FromStr;

    #[test]
    fn ancestry_height_separates_networks_before_activation() {
        let genesis = ShareBlock::build_genesis_for_network(Chain::Regtest)
            .unwrap()
            .block_hash();
        let name = network_prologue(Chain::Regtest, genesis);
        assert_eq!(scoped_name(name.clone(), None), name);
        assert_ne!(
            scoped_name(name.clone(), Some(5)),
            scoped_name(name.clone(), Some(6))
        );
        let protocol =
            P2PoolRequestResponseProtocol::new(Chain::Regtest, genesis, ProtocolVersion::V1_2)
                .scoped(Some(5));
        assert!(protocol.as_ref().ends_with("/1.2.0/bitcoin-ancestry/5"));
        assert!(
            scoped_name(kad_protocol_string(Chain::Regtest, genesis), Some(5))
                .ends_with("/bitcoin-ancestry/5")
        );
    }

    #[test]
    fn ancestry_trailer_bounds_count_and_consumes_the_exact_frame() {
        assert_eq!(carried_headers(&[0]).unwrap(), (false, Vec::new()));
        assert_eq!(
            carried_headers(&[MORE_HEADERS]).unwrap(),
            (true, Vec::new())
        );
        assert!(carried_headers(&[]).is_err());
        assert!(carried_headers(&[1]).is_err());
        assert!(carried_headers(&[0, 0]).is_err());
        let count = MAX_CARRIED_HEADERS + 1;
        let mut input = vec![0; 1 + count * 80];
        input[0] = count as u8;
        assert!(carried_headers(&input).is_err());
    }

    #[tokio::test]
    async fn unconfigured_codec_cannot_send_or_receive_a_scheduled_stream() {
        let codec = ConsensusCodec::default();
        let mut stream = Cursor::new(Vec::new());
        let result = codec
            .write_message(ProtocolVersion::V1_2, &mut stream, Message::Ack)
            .await;
        assert_eq!(result.unwrap_err().kind(), ErrorKind::InvalidData);
        assert!(stream.get_ref().is_empty());
        let error = codec
            .read_message(ProtocolVersion::V1_2, &mut stream)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
    }

    /// The prologue must stay byte-identical to the string v0.18 nodes use,
    /// or the Noise handshake between old and new nodes fails.
    #[test]
    fn test_network_prologue_carries_network_and_genesis_tag() {
        let genesis_hash = ShareBlock::build_genesis_for_network(Chain::Signet)
            .unwrap()
            .block_hash();
        let expected_tag = &genesis_hash.to_string()[..GENESIS_TAG_LEN];

        assert_eq!(
            network_prologue(Chain::Signet, genesis_hash),
            format!("/p2pool/signet/{expected_tag}/1.0.0")
        );
    }

    /// The isolation property a chain reset relies on: re-anchoring genesis
    /// changes the prologue even though the bitcoin network is unchanged, so
    /// nodes on the old chain cannot connect to new ones.
    #[test]
    fn test_network_prologue_differs_when_genesis_differs_on_same_network() {
        let genesis_hash = ShareBlock::build_genesis_for_network(Chain::Testnet4)
            .unwrap()
            .block_hash();
        let other_genesis_hash = ShareBlock::build_genesis_for_network(Chain::Signet)
            .unwrap()
            .block_hash();
        assert_ne!(genesis_hash, other_genesis_hash);

        assert_ne!(
            network_prologue(Chain::Testnet4, genesis_hash),
            network_prologue(Chain::Testnet4, other_genesis_hash)
        );
    }

    /// Kademlia negotiates a distinct protocol name, but must isolate on the
    /// same genesis so a peer cannot join the DHT of a chain it is not on.
    #[test]
    fn test_kad_protocol_string_is_distinct_but_carries_same_genesis_tag() {
        let genesis_hash = ShareBlock::build_genesis_for_network(Chain::Signet)
            .unwrap()
            .block_hash();
        let expected_tag = &genesis_hash.to_string()[..GENESIS_TAG_LEN];

        let kad = kad_protocol_string(Chain::Signet, genesis_hash);
        assert_eq!(kad, format!("/p2pool/signet/{expected_tag}/kad/1.0.0"));
        assert_ne!(kad, network_prologue(Chain::Signet, genesis_hash));
    }

    /// Testnet5 maps to testnet4 for addresses, but its share chain must not
    /// connect to testnet4 nodes.
    #[test]
    fn test_testnet5_network_prologue_differs_from_testnet4() {
        let testnet4_genesis = ShareBlock::build_genesis_for_network(Chain::Testnet4)
            .unwrap()
            .block_hash();
        let testnet5_genesis = ShareBlock::build_genesis_for_network(Chain::Testnet5)
            .unwrap()
            .block_hash();
        let testnet5_tag = &testnet5_genesis.to_string()[..GENESIS_TAG_LEN];

        assert_eq!(
            network_prologue(Chain::Testnet5, testnet5_genesis),
            format!("/p2pool/testnet5/{testnet5_tag}/1.0.0")
        );
        assert_ne!(
            network_prologue(Chain::Testnet5, testnet5_genesis),
            network_prologue(Chain::Testnet4, testnet4_genesis)
        );
    }

    /// A v0.18 node offers exactly this string for request-response, so the
    /// 1.0.0 protocol must keep it for the two to negotiate a stream.
    #[test]
    fn test_v1_0_request_response_protocol_matches_legacy_string() {
        let genesis_hash = ShareBlock::build_genesis_for_network(Chain::Signet)
            .unwrap()
            .block_hash();
        let expected_tag = &genesis_hash.to_string()[..GENESIS_TAG_LEN];

        assert_eq!(
            request_response_protocol_string(Chain::Signet, genesis_hash, ProtocolVersion::V1_0),
            format!("/p2pool/signet/{expected_tag}/1.0.0")
        );
    }

    #[test]
    fn test_v1_1_request_response_protocol_carries_version() {
        let genesis_hash = ShareBlock::build_genesis_for_network(Chain::Signet)
            .unwrap()
            .block_hash();
        let expected_tag = &genesis_hash.to_string()[..GENESIS_TAG_LEN];

        assert_eq!(
            request_response_protocol_string(Chain::Signet, genesis_hash, ProtocolVersion::V1_1),
            format!("/p2pool/signet/{expected_tag}/1.1.0")
        );
    }

    /// On a 1.0.0 stream the codec writes the legacy request layout, so the
    /// resume point is not carried, and the reading side records the 1.0.0
    /// stream on the decoded request.
    #[tokio::test]
    async fn test_codec_v1_0_stream_drops_resume_point_and_records_version() {
        let genesis_hash = ShareBlock::build_genesis_for_network(Chain::Signet)
            .unwrap()
            .block_hash();
        let protocol =
            P2PoolRequestResponseProtocol::new(Chain::Signet, genesis_hash, ProtocolVersion::V1_0);
        let locator_hash =
            BlockHash::from_str("0000000086704a35f17580d06f76d4c02d2b1f68774800675fb45f0411205bb5")
                .unwrap();
        let request = GetShareHeaders::new(
            vec![locator_hash],
            BlockHash::all_zeros(),
            Some(
                BlockHash::from_str(
                    "a3fbd2a0e62c42446e4e6d18dab3a479ebc84c279757450e019eafc89dfc1a62",
                )
                .unwrap(),
            ),
        );
        let mut codec = ConsensusCodec::default();
        let mut stream = Cursor::new(Vec::new());

        codec
            .write_request(&protocol, &mut stream, Message::GetShareHeaders(request))
            .await
            .unwrap();
        stream.set_position(0);
        let decoded = codec.read_request(&protocol, &mut stream).await.unwrap();

        assert_eq!(
            decoded,
            Message::GetShareHeaders(GetShareHeaders {
                locator: vec![locator_hash],
                stop: BlockHash::all_zeros(),
                resume_after: None,
                protocol_version: ProtocolVersion::V1_0,
            })
        );
    }

    /// On a 1.1.0 stream the resume point survives the round trip.
    #[tokio::test]
    async fn test_codec_v1_1_stream_carries_resume_point() {
        let genesis_hash = ShareBlock::build_genesis_for_network(Chain::Signet)
            .unwrap()
            .block_hash();
        let protocol =
            P2PoolRequestResponseProtocol::new(Chain::Signet, genesis_hash, ProtocolVersion::V1_1);
        let locator_hash =
            BlockHash::from_str("0000000086704a35f17580d06f76d4c02d2b1f68774800675fb45f0411205bb5")
                .unwrap();
        let request = GetShareHeaders::new(
            vec![locator_hash],
            BlockHash::all_zeros(),
            Some(
                BlockHash::from_str(
                    "a3fbd2a0e62c42446e4e6d18dab3a479ebc84c279757450e019eafc89dfc1a62",
                )
                .unwrap(),
            ),
        );
        let message = Message::GetShareHeaders(request);
        let mut codec = ConsensusCodec::default();
        let mut stream = Cursor::new(Vec::new());

        codec
            .write_request(&protocol, &mut stream, message.clone())
            .await
            .unwrap();
        stream.set_position(0);
        let decoded = codec.read_request(&protocol, &mut stream).await.unwrap();

        assert_eq!(decoded, message);
    }

    #[tokio::test]
    async fn test_valid_message_decodes_on_both_framed_paths() {
        let genesis_hash = ShareBlock::build_genesis_for_network(Chain::Signet)
            .unwrap()
            .block_hash();
        let protocol =
            P2PoolRequestResponseProtocol::new(Chain::Signet, genesis_hash, ProtocolVersion::V1_1);
        let message = Message::Ack;
        let mut codec = ConsensusCodec::default();
        let mut stream = Cursor::new(Vec::new());

        codec
            .write_request(&protocol, &mut stream, message.clone())
            .await
            .unwrap();
        stream.set_position(0);
        let decoded = codec.read_request(&protocol, &mut stream).await.unwrap();
        assert_eq!(decoded, message);

        let raw = RawMessage::new(message.clone());
        let mut encoded = Vec::new();
        raw.consensus_encode(&mut encoded).unwrap();
        let decoded = RawMessage::consensus_decode(&mut &encoded[..]).unwrap();
        assert_eq!(decoded.into_payload(), message);
    }

    /// A frame whose checksum covers a valid message plus an extra byte is
    /// rejected instead of decoding the message and ignoring the byte.
    #[tokio::test]
    async fn test_codec_rejects_trailing_payload_bytes() {
        let genesis_hash = ShareBlock::build_genesis_for_network(Chain::Signet)
            .unwrap()
            .block_hash();
        let protocol =
            P2PoolRequestResponseProtocol::new(Chain::Signet, genesis_hash, ProtocolVersion::V1_1);
        let mut codec = ConsensusCodec::default();
        let mut stream = Cursor::new(Vec::new());

        codec
            .write_request(&protocol, &mut stream, Message::Ack)
            .await
            .unwrap();

        let mut frame = stream.into_inner();
        frame.push(0xff);
        let payload_len = (frame.len() - 8) as u32;
        frame[..4].copy_from_slice(&payload_len.to_le_bytes());
        let checksum = sha256d::Hash::hash(&frame[8..]);
        frame[4..8].copy_from_slice(&checksum[..4]);

        let error = codec
            .read_request(&protocol, &mut Cursor::new(frame))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "Trailing bytes after P2P message");
    }

    /// A `ShareHeaders` response, decoded through a size-limited reader,
    /// consumes its whole payload, so the trailing-byte check accepts it.
    #[tokio::test]
    async fn test_codec_share_headers_response_round_trips() {
        let genesis_hash = ShareBlock::build_genesis_for_network(Chain::Signet)
            .unwrap()
            .block_hash();
        let protocol =
            P2PoolRequestResponseProtocol::new(Chain::Signet, genesis_hash, ProtocolVersion::V1_1);
        let first = TestShareBlockBuilder::new().nonce(1).build().header;
        let second = TestShareBlockBuilder::new().nonce(2).build().header;
        let branch = vec![
            TxMerkleNode::from_byte_array([0x42; 32]),
            TxMerkleNode::from_byte_array([0x43; 32]),
        ];
        let message = Message::ShareHeaders(ShareHeaderBatch::from_headers_with_branches(vec![
            (first, branch),
            (second, Vec::new()),
        ]));
        let mut codec = ConsensusCodec::default();
        let mut stream = Cursor::new(Vec::new());

        codec
            .write_response(&protocol, &mut stream, message.clone())
            .await
            .unwrap();
        stream.set_position(0);
        let decoded = codec.read_response(&protocol, &mut stream).await.unwrap();

        assert_eq!(decoded, message);
    }

    /// A `ShareBlock` response consumes its whole payload, so the
    /// trailing-byte check accepts it.
    #[tokio::test]
    async fn test_codec_share_block_response_round_trips() {
        let genesis_hash = ShareBlock::build_genesis_for_network(Chain::Signet)
            .unwrap()
            .block_hash();
        let protocol =
            P2PoolRequestResponseProtocol::new(Chain::Signet, genesis_hash, ProtocolVersion::V1_1);
        let message = Message::ShareBlock(TestShareBlockBuilder::new().build());
        let mut codec = ConsensusCodec::default();
        let mut stream = Cursor::new(Vec::new());

        codec
            .write_response(&protocol, &mut stream, message.clone())
            .await
            .unwrap();
        stream.set_position(0);
        let decoded = codec.read_response(&protocol, &mut stream).await.unwrap();

        assert_eq!(decoded, message);
    }
}
