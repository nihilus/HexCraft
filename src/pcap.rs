//! Packet capture parsing (pcap and pcapng) and protocol dissection.
//!
//! [`Capture::parse`] reads both capture formats: classic pcap in either byte
//! order with microsecond or nanosecond timestamps, and pcapng with its
//! section headers, interface description blocks, enhanced and simple packet
//! blocks, interface statistics, and any number of interfaces per section.
//! Unknown pcapng blocks are skipped by their declared length.
//!
//! Captured frames are dissected from the link layer down: Ethernet with
//! 802.1Q/802.1ad VLAN tags, raw IP, and Linux cooked captures (SLL and
//! SLL2); IPv4 and IPv6 including extension headers; TCP with its flags, UDP
//! and an ICMP summary. [`Capture::flows`] groups packets into conversations,
//! [`Capture::streams`] reassembles TCP payloads per direction, and the
//! application data of a stream is labelled and decoded as HTTP, DNS or a TLS
//! ClientHello (server name, ALPN, cipher suites).
//!
//! Every length read from the input is bounds-checked and the work is capped
//! ([`MAX_PACKETS`], [`MAX_CAPTURE_BYTES`], [`MAX_REASSEMBLY_BYTES`],
//! [`MAX_EXTRACTED_TOTAL`], ...), so a truncated or hostile capture yields a
//! warning or a [`PcapError`], never a panic or an unbounded allocation.

use crate::encoding::format_hex;
use crate::inspector::format_unix_time;
use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

/// The most packets one capture yields.
pub const MAX_PACKETS: usize = 1_000_000;

/// The most bytes kept from one packet: jumbo frames fit, a hostile
/// `incl_len` cannot force a larger allocation.
pub const MAX_PACKET_BYTES: usize = 16 * 1024 * 1024;

/// The most packet bytes kept across a whole capture.
pub const MAX_CAPTURE_BYTES: usize = 256 * 1024 * 1024;

/// The most pcapng interfaces accepted.
pub const MAX_INTERFACES: usize = 4096;

/// The most flows [`Capture::flows`] groups.
pub const MAX_FLOWS: usize = 65_536;

/// The most TCP streams [`Capture::streams`] reassembles.
pub const MAX_STREAMS: usize = 65_536;

/// The most reassembled bytes kept for one TCP stream.
pub const MAX_REASSEMBLY_BYTES: usize = 16 * 1024 * 1024;

/// The most reassembled bytes kept across all TCP streams.
pub const MAX_REASSEMBLY_TOTAL: usize = 128 * 1024 * 1024;

/// The most received ranges tracked for one TCP stream.
pub const MAX_REASSEMBLY_RANGES: usize = 65_536;

/// The most times a stream's sequence base is moved backwards.
pub const MAX_REBASES: usize = 64;

/// The most payload bytes [`Capture::extract_payloads`] returns in total.
pub const MAX_EXTRACTED_TOTAL: usize = 64 * 1024 * 1024;

/// The most HTTP headers kept per message.
pub const MAX_HTTP_HEADERS: usize = 256;

/// The most HTTP messages decoded per stream.
pub const MAX_HTTP_MESSAGES: usize = 64;

/// The most body bytes kept per HTTP message.
pub const MAX_HTTP_BODY: usize = 8 * 1024 * 1024;

/// The most bytes kept from one HTTP start or header line.
pub const MAX_HTTP_LINE: usize = 8 * 1024;

/// The most DNS records kept per section.
pub const MAX_DNS_RECORDS: usize = 256;

/// The most labels in one DNS name.
pub const MAX_DNS_LABELS: usize = 128;

/// The most compression pointers followed for one DNS name.
pub const MAX_DNS_POINTERS: usize = 32;

/// The most cipher suites kept from a TLS ClientHello.
pub const MAX_TLS_SUITES: usize = 1024;

/// The most ALPN protocols kept from a TLS ClientHello.
pub const MAX_TLS_ALPN: usize = 32;

/// The most bytes kept from a TLS server name.
pub const MAX_SERVER_NAME: usize = 1024;

/// The most VLAN tags peeled from one frame.
pub const MAX_VLAN_TAGS: usize = 8;

/// The most warnings kept per capture.
pub const MAX_WARNINGS: usize = 1024;

/// The most pcapng options read from one block.
pub const MAX_OPTIONS: usize = 1024;

/// The most application messages collected across a capture.
pub const MAX_APPLICATION_MESSAGES: usize = 4096;

/// The most bytes kept from a text field such as an interface name.
pub const MAX_TEXT: usize = 4096;

const PCAP_HEADER_LEN: usize = 24;
const PCAP_RECORD_HEADER_LEN: usize = 16;
const PCAPNG_BLOCK_HEADER_LEN: usize = 8;
const PCAPNG_BLOCK_TRAILER_LEN: usize = 4;
const PCAPNG_MIN_BLOCK_LEN: usize = 12;

const PCAPNG_SECTION_HEADER: u32 = 0x0A0D_0D0A;
const PCAPNG_INTERFACE_DESCRIPTION: u32 = 0x0000_0001;
const PCAPNG_PACKET: u32 = 0x0000_0002;
const PCAPNG_SIMPLE_PACKET: u32 = 0x0000_0003;
const PCAPNG_NAME_RESOLUTION: u32 = 0x0000_0004;
const PCAPNG_INTERFACE_STATISTICS: u32 = 0x0000_0005;
const PCAPNG_ENHANCED_PACKET: u32 = 0x0000_0006;
const PCAPNG_DECRYPTION_SECRETS: u32 = 0x0000_000A;

const OPT_END: u16 = 0;
const IDB_IF_NAME: u16 = 2;
const IDB_IF_DESCRIPTION: u16 = 3;
const IDB_IF_TSRESOL: u16 = 9;
const IDB_IF_TSOFFSET: u16 = 14;
const ISB_START_TIME: u16 = 4;
const ISB_END_TIME: u16 = 5;
const ISB_IF_RECEIVED: u16 = 6;
const ISB_IF_DROPPED: u16 = 7;
const ISB_FILTER_ACCEPTED: u16 = 8;
const ISB_OS_DROPPED: u16 = 9;
const ISB_DELIVERED: u16 = 10;

const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86DD;
const ETHERNET_HEADER_LEN: usize = 14;
const LINUX_SLL_HEADER_LEN: usize = 16;
const LINUX_SLL2_HEADER_LEN: usize = 20;

/// Why a capture could not be parsed at all.
///
/// Damage inside a capture that already has a valid header is reported as a
/// [`PcapWarning`] on [`Capture::warnings`] instead, so the readable packets
/// are still returned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PcapError {
    /// The input ends before the structure it should contain.
    TooShort { needed: usize, available: usize },
    /// The first four bytes are neither a pcap nor the pcapng magic.
    BadMagic([u8; 4]),
    /// A file or section header field is structurally invalid.
    BadHeader(&'static str),
    /// Offset arithmetic overflowed on a hostile value.
    Overflow,
}

impl fmt::Display for PcapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PcapError::TooShort { needed, available } => write!(
                f,
                "unexpected end of data: need {needed} bytes, have {available}"
            ),
            PcapError::BadMagic(magic) => write!(
                f,
                "not a pcap or pcapng capture (magic {:02X} {:02X} {:02X} {:02X})",
                magic[0], magic[1], magic[2], magic[3]
            ),
            PcapError::BadHeader(reason) => write!(f, "bad capture header: {reason}"),
            PcapError::Overflow => write!(f, "offset arithmetic overflowed"),
        }
    }
}

impl std::error::Error for PcapError {}

/// A recoverable problem found while reading a capture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PcapWarning {
    /// A record or block declares more bytes than the input holds.
    TruncatedRecord {
        offset: usize,
        declared: usize,
        available: usize,
    },
    /// A packet was kept but only part of its captured bytes fit.
    TruncatedPacket {
        index: usize,
        declared: u64,
        captured: usize,
    },
    /// A pcapng block is malformed; it was skipped or the tail ignored.
    BadBlock {
        offset: usize,
        block_type: u32,
        reason: &'static str,
    },
    /// A timestamp field was out of range and has been normalized.
    BadTimestamp { index: usize, reason: &'static str },
    /// The packet cap was reached; later records were not read.
    PacketLimit,
    /// A size cap was reached; the named data is incomplete.
    SizeLimit(&'static str),
}

impl fmt::Display for PcapWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PcapWarning::TruncatedRecord {
                offset,
                declared,
                available,
            } => write!(
                f,
                "at offset {offset}: record declares {declared} bytes, {available} available"
            ),
            PcapWarning::TruncatedPacket {
                index,
                declared,
                captured,
            } => write!(
                f,
                "packet {index}: captured {captured} of {declared} declared bytes"
            ),
            PcapWarning::BadBlock {
                offset,
                block_type,
                reason,
            } => write!(f, "at offset {offset}: block 0x{block_type:08X}: {reason}"),
            PcapWarning::BadTimestamp { index, reason } => {
                write!(f, "packet {index}: bad timestamp: {reason}")
            }
            PcapWarning::PacketLimit => {
                write!(f, "packet limit ({MAX_PACKETS}) reached; capture truncated")
            }
            PcapWarning::SizeLimit(what) => write!(f, "size limit reached for {what}"),
        }
    }
}

/// A capture timestamp: whole seconds since the Unix epoch and a nanosecond
/// fraction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp {
    pub seconds: u64,
    pub nanoseconds: u32,
}

impl Timestamp {
    /// Builds a timestamp, carrying whole seconds out of an oversized
    /// nanosecond fraction.
    pub fn new(seconds: u64, nanoseconds: u32) -> Timestamp {
        Timestamp {
            seconds: seconds.saturating_add(u64::from(nanoseconds / 1_000_000_000)),
            nanoseconds: nanoseconds % 1_000_000_000,
        }
    }

    /// The timestamp as floating-point seconds since the Unix epoch.
    pub fn as_secs_f64(self) -> f64 {
        self.seconds as f64 + f64::from(self.nanoseconds) / 1e9
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let seconds = self.seconds.min(i64::MAX as u64) as i64;
        let text = format_unix_time(seconds);
        let text = text.strip_suffix(" UTC").unwrap_or(&text);
        write!(f, "{text}.{:09} UTC", self.nanoseconds)
    }
}

/// The byte order of a classic pcap file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ByteOrder {
    Big,
    Little,
}

impl ByteOrder {
    pub fn label(self) -> &'static str {
        match self {
            ByteOrder::Big => "big-endian",
            ByteOrder::Little => "little-endian",
        }
    }

    fn u16(self, bytes: [u8; 2]) -> u16 {
        match self {
            ByteOrder::Big => u16::from_be_bytes(bytes),
            ByteOrder::Little => u16::from_le_bytes(bytes),
        }
    }

    fn u32(self, bytes: [u8; 4]) -> u32 {
        match self {
            ByteOrder::Big => u32::from_be_bytes(bytes),
            ByteOrder::Little => u32::from_le_bytes(bytes),
        }
    }
}

/// The format of a parsed capture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureFormat {
    Pcap {
        byte_order: ByteOrder,
        /// Nanosecond record timestamps (`magic 0xA1B23C4D`) rather than
        /// microsecond ones.
        nanosecond: bool,
    },
    PcapNg,
}

impl CaptureFormat {
    pub fn label(self) -> &'static str {
        match self {
            CaptureFormat::Pcap { .. } => "pcap",
            CaptureFormat::PcapNg => "pcapng",
        }
    }
}

/// The resolution of pcapng interface timestamps (`if_tsresol`): `10^-exponent`
/// seconds, or `2^-exponent` when `binary`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TsResolution {
    pub exponent: u8,
    pub binary: bool,
}

impl Default for TsResolution {
    fn default() -> Self {
        TsResolution {
            exponent: 6,
            binary: false,
        }
    }
}

impl TsResolution {
    /// Decodes an `if_tsresol` byte: the high bit selects binary units.
    pub fn from_byte(byte: u8) -> TsResolution {
        if byte & 0x80 != 0 {
            TsResolution {
                exponent: (byte & 0x7F).min(63),
                binary: true,
            }
        } else {
            TsResolution {
                exponent: byte.min(38),
                binary: false,
            }
        }
    }

    pub fn label(self) -> String {
        if self.binary {
            format!("2^-{} s", self.exponent)
        } else {
            format!("10^-{} s", self.exponent)
        }
    }

    fn ticks_to_nanos(self, ticks: u64) -> u128 {
        if self.binary {
            let shift = u32::from(self.exponent.min(63));
            (u128::from(ticks) * 1_000_000_000) >> shift
        } else {
            let exponent = u32::from(self.exponent.min(38));
            if exponent <= 9 {
                u128::from(ticks) * 10u128.pow(9 - exponent)
            } else {
                u128::from(ticks) / 10u128.pow(exponent - 9)
            }
        }
    }
}

/// A link-layer type (`LINKTYPE_*` in pcap files and pcapng IDBs).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LinkType {
    Ethernet,
    RawIp,
    LinuxSll,
    LinuxSll2,
    Unknown(u32),
}

impl LinkType {
    pub fn from_u32(value: u32) -> LinkType {
        match value {
            1 => LinkType::Ethernet,
            101 => LinkType::RawIp,
            113 => LinkType::LinuxSll,
            276 => LinkType::LinuxSll2,
            other => LinkType::Unknown(other),
        }
    }

    pub fn value(self) -> u32 {
        match self {
            LinkType::Ethernet => 1,
            LinkType::RawIp => 101,
            LinkType::LinuxSll => 113,
            LinkType::LinuxSll2 => 276,
            LinkType::Unknown(value) => value,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            LinkType::Ethernet => "Ethernet",
            LinkType::RawIp => "raw IP",
            LinkType::LinuxSll => "Linux cooked (SLL)",
            LinkType::LinuxSll2 => "Linux cooked v2 (SLL2)",
            LinkType::Unknown(_) => "unknown",
        }
    }
}

impl fmt::Display for LinkType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LinkType::Unknown(value) => write!(f, "unknown ({value})"),
            other => f.write_str(other.label()),
        }
    }
}

/// Interface counters from a pcapng Interface Statistics Block.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InterfaceStats {
    pub received: Option<u64>,
    pub dropped: Option<u64>,
    pub filter_accepted: Option<u64>,
    pub os_dropped: Option<u64>,
    pub delivered: Option<u64>,
    pub start_time: Option<Timestamp>,
    pub end_time: Option<Timestamp>,
}

/// One capture interface: the single pcap data link, or one pcapng IDB.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interface {
    pub id: usize,
    pub link_type: LinkType,
    pub snap_len: u32,
    pub name: Option<String>,
    pub description: Option<String>,
    pub timestamp_resolution: TsResolution,
    /// `if_tsoffset`: seconds added to every timestamp of this interface.
    pub timestamp_offset: i64,
    pub stats: Option<InterfaceStats>,
}

impl Interface {
    fn new(id: usize, link_type: LinkType, snap_len: u32) -> Interface {
        Interface {
            id,
            link_type,
            snap_len,
            name: None,
            description: None,
            timestamp_resolution: TsResolution::default(),
            timestamp_offset: 0,
            stats: None,
        }
    }
}

/// One captured packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    /// Position in the capture, from zero.
    pub index: usize,
    /// The [`Interface::id`] the packet was captured on.
    pub interface: usize,
    pub timestamp: Option<Timestamp>,
    /// The length on the wire, as declared by the record.
    pub original_len: u32,
    /// The captured bytes kept (at most [`MAX_PACKET_BYTES`]).
    pub data: Vec<u8>,
    /// The record declared more captured bytes than were kept.
    pub truncated: bool,
}

impl Packet {
    pub fn captured_len(&self) -> usize {
        self.data.len()
    }

    /// Dissects this packet's link layer and, where the frame carries a
    /// complete one, its network and transport headers.
    pub fn dissect(&self, link_type: LinkType) -> Dissection {
        let link = dissect_link(link_type, &self.data);
        let network = link.as_ref().and_then(|frame| {
            let payload = self.data.get(frame.payload_offset..)?;
            dissect_network(frame.ethertype, payload)
        });
        let transport = match (&link, &network) {
            (Some(frame), Some(network)) if !network.fragmented => self
                .data
                .get(frame.payload_offset..)
                .and_then(|ip| {
                    ip.get(
                        network.payload_offset
                            ..network.payload_offset.checked_add(network.payload_len)?,
                    )
                })
                .and_then(|payload| dissect_transport(network.protocol, payload)),
            _ => None,
        };
        Dissection {
            link,
            network,
            transport,
        }
    }
}

/// A parsed packet capture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capture {
    format: CaptureFormat,
    interfaces: Vec<Interface>,
    packets: Vec<Packet>,
    warnings: Vec<PcapWarning>,
    captured_bytes: usize,
}

impl Capture {
    /// Parses a classic pcap or pcapng capture.
    ///
    /// Only an unusable header is an error; packet-level damage is recorded
    /// as a warning and the packets before it are returned.
    pub fn parse(bytes: &[u8]) -> Result<Capture, PcapError> {
        let magic: [u8; 4] = bytes
            .get(0..4)
            .and_then(|slice| slice.try_into().ok())
            .ok_or(PcapError::TooShort {
                needed: 4,
                available: bytes.len(),
            })?;
        if magic == [0x0A, 0x0D, 0x0D, 0x0A] {
            parse_pcapng(bytes)
        } else if pcap_magic(magic).is_some() {
            parse_pcap(bytes)
        } else {
            Err(PcapError::BadMagic(magic))
        }
    }

    pub fn format(&self) -> CaptureFormat {
        self.format
    }

    pub fn interfaces(&self) -> &[Interface] {
        &self.interfaces
    }

    pub fn packets(&self) -> &[Packet] {
        &self.packets
    }

    pub fn warnings(&self) -> &[PcapWarning] {
        &self.warnings
    }

    /// The link type of an interface.
    pub fn link_type(&self, interface: usize) -> Option<LinkType> {
        self.interfaces.get(interface).map(|iface| iface.link_type)
    }

    /// The link type a packet was captured with.
    pub fn packet_link_type(&self, packet: &Packet) -> LinkType {
        self.link_type(packet.interface)
            .unwrap_or(LinkType::Unknown(0))
    }

    /// Groups packets into directional conversations keyed by source,
    /// destination and IP protocol. `bytes` is the sum of the packets'
    /// original lengths.
    pub fn flows(&self) -> Vec<Flow> {
        let mut flows: Vec<Flow> = Vec::new();
        let mut index: BTreeMap<(IpAddr, IpAddr, u8), usize> = BTreeMap::new();
        for packet in &self.packets {
            let dissection = packet.dissect(self.packet_link_type(packet));
            let Some(network) = dissection.network else {
                continue;
            };
            let key = (network.source, network.destination, network.protocol);
            let position = match index.get(&key) {
                Some(&position) => position,
                None => {
                    if flows.len() >= MAX_FLOWS {
                        continue;
                    }
                    flows.push(Flow {
                        src: network.source,
                        dst: network.destination,
                        protocol: network.protocol,
                        packets: 0,
                        bytes: 0,
                        first_time: None,
                        last_time: None,
                    });
                    index.insert(key, flows.len() - 1);
                    flows.len() - 1
                }
            };
            let flow = &mut flows[position];
            flow.packets += 1;
            flow.bytes = flow.bytes.saturating_add(u64::from(packet.original_len));
            update_time(&mut flow.first_time, &mut flow.last_time, packet.timestamp);
        }
        flows
    }

    /// Reassembles every TCP direction into its own stream, capped by
    /// [`MAX_STREAMS`] and the reassembly limits.
    pub fn streams(&self) -> Vec<Stream> {
        self.streams_with_budget(MAX_REASSEMBLY_TOTAL)
    }

    fn streams_with_budget(&self, budget: usize) -> Vec<Stream> {
        let mut builders: BTreeMap<StreamKey, StreamBuilder> = BTreeMap::new();
        let mut budget = ReassemblyBudget { remaining: budget };
        for packet in &self.packets {
            let dissection = packet.dissect(self.packet_link_type(packet));
            let (Some(network), Some(TransportInfo::Tcp(tcp))) =
                (&dissection.network, &dissection.transport)
            else {
                continue;
            };
            let key = StreamKey {
                src: network.source,
                src_port: tcp.src_port,
                dst: network.destination,
                dst_port: tcp.dst_port,
            };
            if !builders.contains_key(&key) && builders.len() >= MAX_STREAMS {
                continue;
            }
            let builder = builders.entry(key).or_insert_with(|| StreamBuilder {
                stream: Stream {
                    id: 0,
                    first_packet: packet.index,
                    src: SocketAddr::new(network.source, tcp.src_port),
                    dst: SocketAddr::new(network.destination, tcp.dst_port),
                    packets: 0,
                    bytes: 0,
                    first_time: None,
                    last_time: None,
                    gaps: 0,
                    missing_bytes: 0,
                    truncated: false,
                    payload: Vec::new(),
                    application: Application::Unknown,
                },
                reassembly: Reassembly::new(),
            });
            builder.stream.packets += 1;
            builder.stream.bytes = builder.stream.bytes.saturating_add(tcp.payload_len as u64);
            update_time(
                &mut builder.stream.first_time,
                &mut builder.stream.last_time,
                packet.timestamp,
            );
            if tcp.flags.syn() {
                builder.reassembly.begin(tcp.sequence);
            }
            if tcp.payload_len > 0
                && let Some(payload) = dissection.transport_payload(&packet.data)
            {
                let sequence = if tcp.flags.syn() {
                    tcp.sequence.wrapping_add(1)
                } else {
                    tcp.sequence
                };
                builder.reassembly.insert(sequence, payload, &mut budget);
            }
        }
        builders
            .into_values()
            .enumerate()
            .map(|(id, builder)| {
                let reassembled = builder.reassembly.finish();
                let application = classify_application(
                    &reassembled.payload,
                    builder.stream.src,
                    builder.stream.dst,
                );
                Stream {
                    id,
                    gaps: reassembled.gaps,
                    missing_bytes: reassembled.missing_bytes,
                    truncated: reassembled.truncated,
                    payload: reassembled.payload,
                    application,
                    ..builder.stream
                }
            })
            .collect()
    }

    /// Extracts TCP stream payloads and UDP datagram payloads into memory,
    /// capped by [`MAX_EXTRACTED_TOTAL`].
    pub fn extract_payloads(&self) -> Vec<ExtractedPayload> {
        self.extract_payloads_with_limit(MAX_EXTRACTED_TOTAL)
    }

    /// Like [`Capture::extract_payloads`] with a caller-chosen total byte cap.
    pub fn extract_payloads_with_limit(&self, limit: usize) -> Vec<ExtractedPayload> {
        let mut entries = Vec::new();
        let mut total = 0usize;
        for stream in self.streams() {
            if stream.payload.is_empty() {
                continue;
            }
            let remaining = limit.saturating_sub(total);
            if remaining == 0 {
                return entries;
            }
            let take = stream.payload.len().min(remaining);
            entries.push(ExtractedPayload {
                stream: Some(stream.id),
                packet: stream.first_packet,
                src: stream.src,
                dst: stream.dst,
                protocol: 6,
                label: stream.protocol_label(),
                truncated: stream.truncated || take < stream.payload.len(),
                data: stream.payload[..take].to_vec(),
            });
            total += take;
            if take < stream.payload.len() {
                return entries;
            }
        }
        for packet in &self.packets {
            let dissection = packet.dissect(self.packet_link_type(packet));
            let Some(TransportInfo::Udp(udp)) = &dissection.transport else {
                continue;
            };
            let Some(payload) = dissection.transport_payload(&packet.data) else {
                continue;
            };
            if payload.is_empty() {
                continue;
            }
            let remaining = limit.saturating_sub(total);
            if remaining == 0 {
                break;
            }
            let take = payload.len().min(remaining);
            let label = if is_dns_port(udp.src_port, udp.dst_port) && parse_dns(payload).is_some() {
                "DNS"
            } else {
                "UDP"
            };
            entries.push(ExtractedPayload {
                stream: None,
                packet: packet.index,
                src: SocketAddr::new(
                    dissection
                        .network
                        .as_ref()
                        .map(|network| network.source)
                        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                    udp.src_port,
                ),
                dst: SocketAddr::new(
                    dissection
                        .network
                        .as_ref()
                        .map(|network| network.destination)
                        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                    udp.dst_port,
                ),
                protocol: 17,
                label,
                truncated: take < payload.len(),
                data: payload[..take].to_vec(),
            });
            total += take;
            if take < payload.len() {
                break;
            }
        }
        entries
    }

    /// Writes [`Capture::extract_payloads`] into files under `directory`,
    /// creating it when missing, and returns the paths written.
    pub fn extract_payloads_to_dir(&self, directory: &Path) -> std::io::Result<Vec<PathBuf>> {
        std::fs::create_dir_all(directory)?;
        let mut paths = Vec::new();
        for payload in self.extract_payloads() {
            let path = directory.join(payload.file_name());
            std::fs::write(&path, &payload.data)?;
            paths.push(path);
        }
        Ok(paths)
    }

    /// All HTTP messages decoded from TCP streams.
    pub fn http_messages(&self) -> Vec<HttpMessage> {
        let mut messages = Vec::new();
        for stream in self.streams() {
            if let Application::Http(found) = stream.application {
                messages.extend(found);
                if messages.len() >= MAX_APPLICATION_MESSAGES {
                    messages.truncate(MAX_APPLICATION_MESSAGES);
                    break;
                }
            }
        }
        messages
    }

    /// All TLS ClientHellos decoded from TCP streams.
    pub fn tls_client_hellos(&self) -> Vec<TlsClientHello> {
        let mut hellos = Vec::new();
        for stream in self.streams() {
            if let Application::Tls(found) = stream.application {
                hellos.extend(found);
                if hellos.len() >= MAX_APPLICATION_MESSAGES {
                    hellos.truncate(MAX_APPLICATION_MESSAGES);
                    break;
                }
            }
        }
        hellos
    }

    /// All DNS messages decoded from UDP port 53/5353 datagrams and DNS over
    /// TCP streams.
    pub fn dns_messages(&self) -> Vec<DnsMessage> {
        let mut messages = Vec::new();
        for packet in &self.packets {
            let dissection = packet.dissect(self.packet_link_type(packet));
            let Some(TransportInfo::Udp(udp)) = &dissection.transport else {
                continue;
            };
            if !is_dns_port(udp.src_port, udp.dst_port) {
                continue;
            }
            let Some(payload) = dissection.transport_payload(&packet.data) else {
                continue;
            };
            if let Some(message) = parse_dns(payload) {
                messages.push(message);
            }
            if messages.len() >= MAX_APPLICATION_MESSAGES {
                return messages;
            }
        }
        for stream in self.streams() {
            if let Application::Dns(found) = stream.application {
                messages.extend(found);
                if messages.len() >= MAX_APPLICATION_MESSAGES {
                    messages.truncate(MAX_APPLICATION_MESSAGES);
                    break;
                }
            }
        }
        messages
    }

    /// A short human-readable description of the capture.
    pub fn summary(&self) -> String {
        let mut lines = Vec::new();
        match self.format {
            CaptureFormat::Pcap {
                byte_order,
                nanosecond,
            } => lines.push(format!(
                "pcap: {}, {} timestamps",
                byte_order.label(),
                if nanosecond {
                    "nanosecond"
                } else {
                    "microsecond"
                }
            )),
            CaptureFormat::PcapNg => lines.push("pcapng".to_string()),
        }
        lines.push(format!("interfaces: {}", self.interfaces.len()));
        for interface in &self.interfaces {
            let mut line = format!(
                "  #{} {}, snaplen {}",
                interface.id, interface.link_type, interface.snap_len
            );
            if let Some(name) = &interface.name {
                line.push_str(&format!(", name {name:?}"));
            }
            if interface.timestamp_offset != 0 {
                line.push_str(&format!(
                    ", timestamp offset {} s",
                    interface.timestamp_offset
                ));
            }
            if let Some(stats) = &interface.stats {
                let mut counters = Vec::new();
                if let Some(received) = stats.received {
                    counters.push(format!("received {received}"));
                }
                if let Some(dropped) = stats.dropped {
                    counters.push(format!("dropped {dropped}"));
                }
                if !counters.is_empty() {
                    line.push_str(&format!(" ({})", counters.join(", ")));
                }
            }
            lines.push(line);
        }
        lines.push(format!(
            "packets: {}, captured {} bytes, warnings {}",
            self.packets.len(),
            self.captured_bytes,
            self.warnings.len()
        ));
        let mut ipv4 = 0;
        let mut ipv6 = 0;
        let mut unparsed = 0;
        let mut tcp = 0;
        let mut udp = 0;
        let mut icmp = 0;
        let mut other_transport = 0;
        for packet in &self.packets {
            let dissection = packet.dissect(self.packet_link_type(packet));
            match dissection.network {
                Some(network) => match network.version {
                    4 => ipv4 += 1,
                    6 => ipv6 += 1,
                    _ => unparsed += 1,
                },
                None => unparsed += 1,
            }
            match dissection.transport {
                Some(TransportInfo::Tcp(_)) => tcp += 1,
                Some(TransportInfo::Udp(_)) => udp += 1,
                Some(TransportInfo::Icmp(_)) => icmp += 1,
                Some(TransportInfo::Other(_)) => other_transport += 1,
                None => {}
            }
        }
        lines.push(format!(
            "network: IPv4 {ipv4}, IPv6 {ipv6}, unparsed {unparsed}"
        ));
        lines.push(format!(
            "transport: TCP {tcp}, UDP {udp}, ICMP {icmp}, other {other_transport}"
        ));
        lines.push(format!(
            "flows: {}, streams: {}",
            self.flows().len(),
            self.streams().len()
        ));
        let first = self
            .packets
            .iter()
            .filter_map(|packet| packet.timestamp)
            .min();
        let last = self
            .packets
            .iter()
            .filter_map(|packet| packet.timestamp)
            .max();
        if let (Some(first), Some(last)) = (first, last) {
            lines.push(format!("time: {first} .. {last}"));
        }
        lines.join("\n")
    }

    fn warn(&mut self, warning: PcapWarning) {
        if self.warnings.len() < MAX_WARNINGS {
            self.warnings.push(warning);
        }
    }

    fn add_packet(
        &mut self,
        interface: usize,
        timestamp: Option<Timestamp>,
        original_len: u32,
        data: Vec<u8>,
        truncated: bool,
    ) -> bool {
        if self.packets.len() >= MAX_PACKETS {
            self.warn(PcapWarning::PacketLimit);
            return false;
        }
        if self.captured_bytes.saturating_add(data.len()) > MAX_CAPTURE_BYTES {
            self.warn(PcapWarning::SizeLimit("captured packet data"));
            return false;
        }
        self.captured_bytes += data.len();
        self.packets.push(Packet {
            index: self.packets.len(),
            interface,
            timestamp,
            original_len,
            data,
            truncated,
        });
        true
    }
}

/// A directional conversation: packets sharing source, destination and IP
/// protocol.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Flow {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub protocol: u8,
    pub packets: usize,
    /// Sum of the packets' original lengths.
    pub bytes: u64,
    pub first_time: Option<Timestamp>,
    pub last_time: Option<Timestamp>,
}

impl Flow {
    pub fn protocol_label(&self) -> &'static str {
        ip_protocol_label(self.protocol)
    }
}

/// One direction of a TCP conversation with its reassembled payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stream {
    pub id: usize,
    /// The packet the stream was first seen in.
    pub first_packet: usize,
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub packets: usize,
    /// TCP payload bytes seen (before reassembly deduplication).
    pub bytes: u64,
    pub first_time: Option<Timestamp>,
    pub last_time: Option<Timestamp>,
    /// Holes in the reassembled sequence space.
    pub gaps: usize,
    /// Bytes missing from those holes.
    pub missing_bytes: usize,
    /// A reassembly cap was hit; the payload is incomplete.
    pub truncated: bool,
    /// The payload in sequence order; missing ranges are zero-filled.
    pub payload: Vec<u8>,
    pub application: Application,
}

impl Stream {
    /// The application label of the stream: `HTTP`, `DNS`, `TLS` or `TCP`.
    pub fn protocol_label(&self) -> &'static str {
        self.application.label()
    }
}

/// A payload pulled out of a capture.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractedPayload {
    /// The stream it belongs to, for TCP; `None` for a UDP datagram.
    pub stream: Option<usize>,
    /// The packet it starts in.
    pub packet: usize,
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub protocol: u8,
    /// The application label (`HTTP`, `DNS`, `TLS` or the transport name).
    pub label: &'static str,
    pub data: Vec<u8>,
    pub truncated: bool,
}

impl ExtractedPayload {
    /// A filesystem-safe name, unique within one capture.
    pub fn file_name(&self) -> String {
        let src = self.src.ip().to_string().replace(':', "-");
        let dst = self.dst.ip().to_string().replace(':', "-");
        match self.stream {
            Some(id) => format!(
                "stream-{id:04}-{}-{}-{}-{}.bin",
                src,
                self.src.port(),
                dst,
                self.dst.port()
            ),
            None => format!(
                "packet-{:06}-{}-{}-{}.bin",
                self.packet,
                src,
                self.src.port(),
                self.dst.port()
            ),
        }
    }
}

// --- Classic pcap -----------------------------------------------------------

fn pcap_magic(magic: [u8; 4]) -> Option<(ByteOrder, bool)> {
    match magic {
        [0xD4, 0xC3, 0xB2, 0xA1] => Some((ByteOrder::Little, false)),
        [0xA1, 0xB2, 0xC3, 0xD4] => Some((ByteOrder::Big, false)),
        [0x4D, 0x3C, 0xB2, 0xA1] => Some((ByteOrder::Little, true)),
        [0xA1, 0xB2, 0x3C, 0x4D] => Some((ByteOrder::Big, true)),
        _ => None,
    }
}

fn parse_pcap(bytes: &[u8]) -> Result<Capture, PcapError> {
    if bytes.len() < PCAP_HEADER_LEN {
        return Err(PcapError::TooShort {
            needed: PCAP_HEADER_LEN,
            available: bytes.len(),
        });
    }
    let magic: [u8; 4] = bytes[0..4]
        .try_into()
        .map_err(|_| PcapError::BadHeader("short magic"))?;
    let (byte_order, nanosecond) = pcap_magic(magic).ok_or(PcapError::BadMagic(magic))?;
    let snap_len = read_u32(bytes, 16, byte_order).ok_or(PcapError::Overflow)?;
    let link_type = LinkType::from_u32(read_u32(bytes, 20, byte_order).ok_or(PcapError::Overflow)?);
    let mut capture = Capture {
        format: CaptureFormat::Pcap {
            byte_order,
            nanosecond,
        },
        interfaces: vec![Interface::new(0, link_type, snap_len)],
        packets: Vec::new(),
        warnings: Vec::new(),
        captured_bytes: 0,
    };
    if nanosecond {
        capture.interfaces[0].timestamp_resolution = TsResolution {
            exponent: 9,
            binary: false,
        };
    }
    let mut offset = PCAP_HEADER_LEN;
    while offset < bytes.len() {
        let remaining = bytes.len() - offset;
        if remaining < PCAP_RECORD_HEADER_LEN {
            capture.warn(PcapWarning::TruncatedRecord {
                offset,
                declared: PCAP_RECORD_HEADER_LEN,
                available: remaining,
            });
            break;
        }
        let (Some(seconds), Some(fraction), Some(included), Some(original)) = (
            read_u32(bytes, offset, byte_order),
            read_u32(bytes, offset + 4, byte_order),
            read_u32(bytes, offset + 8, byte_order),
            read_u32(bytes, offset + 12, byte_order),
        ) else {
            break;
        };
        let declared = included as usize;
        let data_start = offset + PCAP_RECORD_HEADER_LEN;
        let available = bytes.len() - data_start;
        let take = declared.min(available);
        let stored = take.min(MAX_PACKET_BYTES);
        let data = bytes[data_start..data_start + stored].to_vec();
        let index = capture.packets.len();
        let nanos = if nanosecond {
            fraction
        } else {
            fraction.saturating_mul(1000)
        };
        if (nanosecond && fraction >= 1_000_000_000) || (!nanosecond && fraction >= 1_000_000) {
            capture.warn(PcapWarning::BadTimestamp {
                index,
                reason: "fraction of a second out of range",
            });
        }
        let timestamp = Timestamp::new(u64::from(seconds), nanos);
        if !capture.add_packet(0, Some(timestamp), original, data, stored < declared) {
            break;
        }
        if stored < declared {
            capture.warn(PcapWarning::TruncatedPacket {
                index,
                declared: u64::from(included),
                captured: stored,
            });
        }
        if take < declared {
            capture.warn(PcapWarning::TruncatedRecord {
                offset: data_start,
                declared,
                available,
            });
            break;
        }
        offset = data_start.saturating_add(declared);
    }
    Ok(capture)
}

// --- pcapng ----------------------------------------------------------------

fn parse_pcapng(bytes: &[u8]) -> Result<Capture, PcapError> {
    let mut capture = Capture {
        format: CaptureFormat::PcapNg,
        interfaces: Vec::new(),
        packets: Vec::new(),
        warnings: Vec::new(),
        captured_bytes: 0,
    };
    let mut order: Option<ByteOrder> = None;
    let mut section_interfaces: Vec<usize> = Vec::new();
    let mut offset = 0usize;
    let mut blocks = 0usize;
    while offset < bytes.len() {
        let remaining = bytes.len() - offset;
        if remaining < PCAPNG_BLOCK_HEADER_LEN {
            capture.warn(PcapWarning::TruncatedRecord {
                offset,
                declared: PCAPNG_BLOCK_HEADER_LEN,
                available: remaining,
            });
            break;
        }
        let raw_type: [u8; 4] = match bytes
            .get(offset..offset + 4)
            .and_then(|s| s.try_into().ok())
        {
            Some(value) => value,
            None => break,
        };
        let is_section = raw_type == [0x0A, 0x0D, 0x0D, 0x0A];
        if is_section {
            let bom = match bytes.get(offset + 8..offset + 12) {
                Some(bom) => bom,
                None => {
                    if blocks == 0 {
                        return Err(PcapError::TooShort {
                            needed: offset + 12,
                            available: bytes.len(),
                        });
                    }
                    capture.warn(PcapWarning::TruncatedRecord {
                        offset,
                        declared: 12,
                        available: remaining,
                    });
                    break;
                }
            };
            let detected = match bom {
                [0x1A, 0x2B, 0x3C, 0x4D] => ByteOrder::Big,
                [0x4D, 0x3C, 0x2B, 0x1A] => ByteOrder::Little,
                _ => {
                    if blocks == 0 {
                        return Err(PcapError::BadHeader(
                            "pcapng section header without a byte-order magic",
                        ));
                    }
                    capture.warn(PcapWarning::BadBlock {
                        offset,
                        block_type: PCAPNG_SECTION_HEADER,
                        reason: "bad byte-order magic",
                    });
                    break;
                }
            };
            order = Some(detected);
            section_interfaces.clear();
        }
        let byte_order = match order {
            Some(order) => order,
            None => {
                return Err(PcapError::BadHeader(
                    "pcapng data before the first section header",
                ));
            }
        };
        let block_type = byte_order.u32(raw_type);
        let total_len = match read_u32(bytes, offset + 4, byte_order) {
            Some(value) => value as usize,
            None => break,
        };
        if total_len < PCAPNG_MIN_BLOCK_LEN {
            if blocks == 0 {
                return Err(PcapError::BadHeader(
                    "pcapng block length below the minimum",
                ));
            }
            capture.warn(PcapWarning::BadBlock {
                offset,
                block_type,
                reason: "block length below the minimum",
            });
            break;
        }
        if total_len % 4 != 0 {
            capture.warn(PcapWarning::BadBlock {
                offset,
                block_type,
                reason: "block length is not a multiple of four",
            });
        }
        let end = match offset.checked_add(total_len) {
            Some(end) if end <= bytes.len() => end,
            _ => {
                if blocks == 0 {
                    return Err(PcapError::TooShort {
                        needed: offset.saturating_add(total_len),
                        available: bytes.len(),
                    });
                }
                capture.warn(PcapWarning::TruncatedRecord {
                    offset,
                    declared: total_len,
                    available: remaining,
                });
                break;
            }
        };
        if let Some(trailing) = read_u32(bytes, end - 4, byte_order)
            && trailing as usize != total_len
        {
            capture.warn(PcapWarning::BadBlock {
                offset,
                block_type,
                reason: "trailing block length does not match",
            });
        }
        let body = match bytes.get(offset + PCAPNG_BLOCK_HEADER_LEN..end - PCAPNG_BLOCK_TRAILER_LEN)
        {
            Some(body) => body,
            None => break,
        };
        let mut stop = false;
        match block_type {
            PCAPNG_SECTION_HEADER => handle_section(body, &mut capture, offset),
            PCAPNG_INTERFACE_DESCRIPTION => handle_interface(
                body,
                byte_order,
                &mut capture,
                &mut section_interfaces,
                offset,
            ),
            PCAPNG_ENHANCED_PACKET => {
                stop = handle_enhanced_packet(
                    body,
                    byte_order,
                    &mut capture,
                    &section_interfaces,
                    offset,
                )
            }
            PCAPNG_SIMPLE_PACKET => {
                stop = handle_simple_packet(
                    body,
                    byte_order,
                    &mut capture,
                    &section_interfaces,
                    offset,
                )
            }
            PCAPNG_INTERFACE_STATISTICS => handle_interface_statistics(
                body,
                byte_order,
                &mut capture,
                &section_interfaces,
                offset,
            ),
            PCAPNG_PACKET | PCAPNG_NAME_RESOLUTION | PCAPNG_DECRYPTION_SECRETS => {}
            _ => {}
        }
        blocks += 1;
        offset = end;
        if stop {
            break;
        }
    }
    Ok(capture)
}

fn handle_section(body: &[u8], capture: &mut Capture, offset: usize) {
    if body.len() < 16 {
        capture.warn(PcapWarning::BadBlock {
            offset,
            block_type: PCAPNG_SECTION_HEADER,
            reason: "section header shorter than its fixed fields",
        });
    }
}

fn handle_interface(
    body: &[u8],
    order: ByteOrder,
    capture: &mut Capture,
    section_interfaces: &mut Vec<usize>,
    offset: usize,
) {
    if body.len() < 8 {
        capture.warn(PcapWarning::BadBlock {
            offset,
            block_type: PCAPNG_INTERFACE_DESCRIPTION,
            reason: "interface description shorter than its fixed fields",
        });
        return;
    }
    let link_type = LinkType::from_u32(u32::from(read_u16(body, 0, order).unwrap_or(0)));
    let snap_len = read_u32(body, 4, order).unwrap_or(0);
    if capture.interfaces.len() >= MAX_INTERFACES {
        capture.warn(PcapWarning::SizeLimit("pcapng interfaces"));
        section_interfaces.push(usize::MAX);
        return;
    }
    let id = capture.interfaces.len();
    let mut interface = Interface::new(id, link_type, snap_len);
    for (code, value) in parse_options(body.get(8..).unwrap_or(&[]), order) {
        match code {
            IDB_IF_NAME => interface.name = Some(lossy_string(value, MAX_TEXT)),
            IDB_IF_DESCRIPTION => interface.description = Some(lossy_string(value, MAX_TEXT)),
            IDB_IF_TSRESOL => {
                if let Some(&byte) = value.first() {
                    interface.timestamp_resolution = TsResolution::from_byte(byte);
                }
            }
            IDB_IF_TSOFFSET => {
                if let Some(value) = read_u64(value, 0, order) {
                    interface.timestamp_offset = value as i64;
                }
            }
            _ => {}
        }
    }
    section_interfaces.push(id);
    capture.interfaces.push(interface);
}

fn handle_enhanced_packet(
    body: &[u8],
    order: ByteOrder,
    capture: &mut Capture,
    section_interfaces: &[usize],
    offset: usize,
) -> bool {
    if body.len() < 20 {
        capture.warn(PcapWarning::BadBlock {
            offset,
            block_type: PCAPNG_ENHANCED_PACKET,
            reason: "enhanced packet shorter than its fixed fields",
        });
        return false;
    }
    let interface_id = read_u32(body, 0, order).unwrap_or(0) as usize;
    let Some(&global) = section_interfaces.get(interface_id) else {
        capture.warn(PcapWarning::BadBlock {
            offset,
            block_type: PCAPNG_ENHANCED_PACKET,
            reason: "packet references an unknown interface",
        });
        return false;
    };
    if global == usize::MAX {
        return false;
    }
    let ticks = (u64::from(read_u32(body, 4, order).unwrap_or(0)) << 32)
        | u64::from(read_u32(body, 8, order).unwrap_or(0));
    let captured = read_u32(body, 12, order).unwrap_or(0) as usize;
    let original = read_u32(body, 16, order).unwrap_or(0);
    let available = body.len() - 20;
    let take = captured.min(available);
    let stored = take.min(MAX_PACKET_BYTES);
    let data = body[20..20 + stored].to_vec();
    let timestamp = capture
        .interfaces
        .get(global)
        .and_then(|interface| timestamp_from(interface, ticks));
    let index = capture.packets.len();
    if !capture.add_packet(global, timestamp, original, data, stored < captured) {
        return true;
    }
    if stored < captured {
        capture.warn(PcapWarning::TruncatedPacket {
            index,
            declared: captured as u64,
            captured: stored,
        });
    }
    false
}

fn handle_simple_packet(
    body: &[u8],
    order: ByteOrder,
    capture: &mut Capture,
    section_interfaces: &[usize],
    offset: usize,
) -> bool {
    if body.len() < 4 {
        capture.warn(PcapWarning::BadBlock {
            offset,
            block_type: PCAPNG_SIMPLE_PACKET,
            reason: "simple packet shorter than its fixed fields",
        });
        return false;
    }
    let Some(&global) = section_interfaces.first() else {
        capture.warn(PcapWarning::BadBlock {
            offset,
            block_type: PCAPNG_SIMPLE_PACKET,
            reason: "simple packet before any interface description",
        });
        return false;
    };
    if global == usize::MAX {
        return false;
    }
    let original = read_u32(body, 0, order).unwrap_or(0);
    let snap_len = capture
        .interfaces
        .get(global)
        .map(|interface| interface.snap_len as usize)
        .unwrap_or(0);
    let declared = if snap_len == 0 {
        original as usize
    } else {
        (original as usize).min(snap_len)
    };
    let available = body.len() - 4;
    let take = declared.min(available);
    let stored = take.min(MAX_PACKET_BYTES);
    let data = body[4..4 + stored].to_vec();
    let index = capture.packets.len();
    if !capture.add_packet(global, None, original, data, stored < declared) {
        return true;
    }
    if stored < declared {
        capture.warn(PcapWarning::TruncatedPacket {
            index,
            declared: declared as u64,
            captured: stored,
        });
    }
    false
}

fn handle_interface_statistics(
    body: &[u8],
    order: ByteOrder,
    capture: &mut Capture,
    section_interfaces: &[usize],
    offset: usize,
) {
    if body.len() < 12 {
        capture.warn(PcapWarning::BadBlock {
            offset,
            block_type: PCAPNG_INTERFACE_STATISTICS,
            reason: "interface statistics shorter than its fixed fields",
        });
        return;
    }
    let interface_id = read_u32(body, 0, order).unwrap_or(0) as usize;
    let Some(&global) = section_interfaces.get(interface_id) else {
        capture.warn(PcapWarning::BadBlock {
            offset,
            block_type: PCAPNG_INTERFACE_STATISTICS,
            reason: "statistics reference an unknown interface",
        });
        return;
    };
    if global == usize::MAX {
        return;
    }
    let mut stats = capture
        .interfaces
        .get(global)
        .and_then(|interface| interface.stats.clone())
        .unwrap_or_default();
    for (code, value) in parse_options(body.get(12..).unwrap_or(&[]), order) {
        let counter = read_u64(value, 0, order);
        match code {
            ISB_START_TIME => {
                stats.start_time =
                    counter.and_then(|ticks| timestamp_for_interface(capture, global, ticks))
            }
            ISB_END_TIME => {
                stats.end_time =
                    counter.and_then(|ticks| timestamp_for_interface(capture, global, ticks))
            }
            ISB_IF_RECEIVED => stats.received = counter,
            ISB_IF_DROPPED => stats.dropped = counter,
            ISB_FILTER_ACCEPTED => stats.filter_accepted = counter,
            ISB_OS_DROPPED => stats.os_dropped = counter,
            ISB_DELIVERED => stats.delivered = counter,
            _ => {}
        }
    }
    if let Some(interface) = capture.interfaces.get_mut(global) {
        interface.stats = Some(stats);
    }
}

fn timestamp_for_interface(capture: &Capture, interface: usize, ticks: u64) -> Option<Timestamp> {
    capture
        .interfaces
        .get(interface)
        .and_then(|interface| timestamp_from(interface, ticks))
}

fn timestamp_from(interface: &Interface, ticks: u64) -> Option<Timestamp> {
    let nanos = interface.timestamp_resolution.ticks_to_nanos(ticks);
    let seconds = u64::try_from(nanos / 1_000_000_000).unwrap_or(u64::MAX);
    let nanoseconds = (nanos % 1_000_000_000) as u32;
    let offset = interface.timestamp_offset;
    let seconds = if offset >= 0 {
        seconds.saturating_add(offset as u64)
    } else {
        seconds.saturating_sub(offset.unsigned_abs())
    };
    Some(Timestamp {
        seconds,
        nanoseconds,
    })
}

fn parse_options(data: &[u8], order: ByteOrder) -> Vec<(u16, &[u8])> {
    let mut options = Vec::new();
    let mut offset = 0usize;
    while offset + 4 <= data.len() && options.len() < MAX_OPTIONS {
        let (Some(code), Some(length)) = (
            read_u16(data, offset, order),
            read_u16(data, offset + 2, order),
        ) else {
            break;
        };
        if code == OPT_END {
            break;
        }
        let start = offset + 4;
        let length = usize::from(length);
        let end = match start.checked_add(length) {
            Some(end) if end <= data.len() => end,
            _ => break,
        };
        options.push((code, &data[start..end]));
        let padding = (4 - length % 4) % 4;
        offset = match end.checked_add(padding) {
            Some(next) if next > offset => next,
            _ => break,
        };
    }
    options
}

// --- Link layer -------------------------------------------------------------

/// The link-layer information of one frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkFrame {
    /// The effective EtherType after VLAN tags.
    pub ethertype: u16,
    pub source: Option<[u8; 6]>,
    pub destination: Option<[u8; 6]>,
    /// 802.1Q/802.1ad tag control information, outermost first.
    pub vlan_tags: Vec<u16>,
    /// Where the network-layer payload starts, relative to the frame.
    pub payload_offset: usize,
}

impl LinkFrame {
    /// The network-layer payload of a frame.
    pub fn payload<'a>(&self, frame: &'a [u8]) -> &'a [u8] {
        frame.get(self.payload_offset..).unwrap_or(&[])
    }

    pub fn has_vlan(&self) -> bool {
        !self.vlan_tags.is_empty()
    }

    /// The outermost VLAN identifier (VID), when tagged.
    pub fn vlan_id(&self) -> Option<u16> {
        self.vlan_tags.first().map(|tci| tci & 0x0FFF)
    }
}

fn is_vlan(ethertype: u16) -> bool {
    matches!(ethertype, 0x8100 | 0x88A8 | 0x9100)
}

fn peel_vlan(data: &[u8], mut offset: usize, mut ethertype: u16) -> Option<(usize, u16, Vec<u16>)> {
    let mut tags = Vec::new();
    while is_vlan(ethertype) {
        if tags.len() >= MAX_VLAN_TAGS {
            break;
        }
        tags.push(be16(data, offset)?);
        ethertype = be16(data, offset.checked_add(2)?)?;
        offset = offset.checked_add(4)?;
    }
    Some((offset, ethertype, tags))
}

/// Peels the link-layer header of a frame.
pub fn dissect_link(link_type: LinkType, data: &[u8]) -> Option<LinkFrame> {
    match link_type {
        LinkType::Ethernet => {
            let destination: [u8; 6] = data.get(0..6)?.try_into().ok()?;
            let source: [u8; 6] = data.get(6..12)?.try_into().ok()?;
            let ethertype = be16(data, 12)?;
            let (payload_offset, ethertype, vlan_tags) =
                peel_vlan(data, ETHERNET_HEADER_LEN, ethertype)?;
            Some(LinkFrame {
                ethertype,
                source: Some(source),
                destination: Some(destination),
                vlan_tags,
                payload_offset,
            })
        }
        LinkType::RawIp => {
            let version = data.first()? >> 4;
            let ethertype = match version {
                4 => ETHERTYPE_IPV4,
                6 => ETHERTYPE_IPV6,
                _ => return None,
            };
            Some(LinkFrame {
                ethertype,
                source: None,
                destination: None,
                vlan_tags: Vec::new(),
                payload_offset: 0,
            })
        }
        LinkType::LinuxSll => {
            if data.len() < LINUX_SLL_HEADER_LEN {
                return None;
            }
            let protocol = be16(data, 14)?;
            let (payload_offset, ethertype, vlan_tags) =
                peel_vlan(data, LINUX_SLL_HEADER_LEN, protocol)?;
            Some(LinkFrame {
                ethertype,
                source: None,
                destination: None,
                vlan_tags,
                payload_offset,
            })
        }
        LinkType::LinuxSll2 => {
            if data.len() < LINUX_SLL2_HEADER_LEN {
                return None;
            }
            let protocol = be16(data, 0)?;
            let (payload_offset, ethertype, vlan_tags) =
                peel_vlan(data, LINUX_SLL2_HEADER_LEN, protocol)?;
            Some(LinkFrame {
                ethertype,
                source: None,
                destination: None,
                vlan_tags,
                payload_offset,
            })
        }
        LinkType::Unknown(_) => None,
    }
}

// --- Network layer ----------------------------------------------------------

/// The network-layer information of one packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkPacket {
    /// 4 or 6.
    pub version: u8,
    pub source: IpAddr,
    pub destination: IpAddr,
    /// The transport protocol after IPv6 extension headers.
    pub protocol: u8,
    /// TTL (IPv4) or hop limit (IPv6).
    pub hop_limit: u8,
    /// Where the transport payload starts, relative to the IP packet.
    pub payload_offset: usize,
    pub payload_len: usize,
    /// This is a non-initial fragment: the transport header is absent.
    pub fragmented: bool,
    /// More fragments follow this one.
    pub more_fragments: bool,
}

impl NetworkPacket {
    /// The transport payload of an IP packet.
    pub fn payload<'a>(&self, packet: &'a [u8]) -> &'a [u8] {
        packet
            .get(self.payload_offset..self.payload_offset.saturating_add(self.payload_len))
            .unwrap_or(&[])
    }
}

/// Dissects an IPv4 or IPv6 packet from a link-layer payload.
pub fn dissect_network(ethertype: u16, data: &[u8]) -> Option<NetworkPacket> {
    match ethertype {
        ETHERTYPE_IPV4 => dissect_ipv4(data),
        ETHERTYPE_IPV6 => dissect_ipv6(data),
        _ => None,
    }
}

fn dissect_ipv4(data: &[u8]) -> Option<NetworkPacket> {
    let first = *data.first()?;
    if first >> 4 != 4 {
        return None;
    }
    let header_len = usize::from(first & 0x0F) * 4;
    if header_len < 20 || header_len > data.len() {
        return None;
    }
    let total_len = usize::from(be16(data, 2)?);
    let end = if total_len == 0 {
        data.len()
    } else {
        total_len.min(data.len())
    };
    if end < header_len {
        return None;
    }
    let flags_fragment = be16(data, 6)?;
    let source = Ipv4Addr::from(<[u8; 4]>::try_from(data.get(12..16)?).ok()?);
    let destination = Ipv4Addr::from(<[u8; 4]>::try_from(data.get(16..20)?).ok()?);
    Some(NetworkPacket {
        version: 4,
        source: IpAddr::V4(source),
        destination: IpAddr::V4(destination),
        protocol: *data.get(9)?,
        hop_limit: *data.get(8)?,
        payload_offset: header_len,
        payload_len: end - header_len,
        fragmented: flags_fragment & 0x1FFF != 0,
        more_fragments: flags_fragment & 0x2000 != 0,
    })
}

fn dissect_ipv6(data: &[u8]) -> Option<NetworkPacket> {
    if data.len() < 40 || data.first()? >> 4 != 6 {
        return None;
    }
    let payload_length = usize::from(be16(data, 4)?);
    let end = if payload_length == 0 {
        data.len()
    } else {
        (40 + payload_length).min(data.len())
    };
    let mut next = *data.get(6)?;
    let hop_limit = *data.get(7)?;
    let mut offset = 40usize;
    let mut fragmented = false;
    let mut more_fragments = false;
    let mut walked = 0;
    while matches!(next, 0 | 43 | 44 | 51 | 60 | 135) {
        walked += 1;
        if walked > 16 || offset >= end {
            break;
        }
        match next {
            44 => {
                if offset.checked_add(8)? > end {
                    return None;
                }
                next = *data.get(offset)?;
                let raw = be16(data, offset + 2)?;
                fragmented = raw & 0xFFF8 != 0;
                more_fragments = raw & 0x1 != 0;
                offset += 8;
                if fragmented {
                    break;
                }
            }
            51 => {
                let next_header = *data.get(offset)?;
                let length = usize::from(*data.get(offset + 1)?);
                next = next_header;
                offset = offset.checked_add((length + 2) * 4)?;
            }
            _ => {
                let next_header = *data.get(offset)?;
                let length = usize::from(*data.get(offset + 1)?);
                next = next_header;
                offset = offset.checked_add(length * 8 + 8)?;
            }
        }
    }
    if offset > end {
        return None;
    }
    let source = Ipv6Addr::from(<[u8; 16]>::try_from(data.get(8..24)?).ok()?);
    let destination = Ipv6Addr::from(<[u8; 16]>::try_from(data.get(24..40)?).ok()?);
    Some(NetworkPacket {
        version: 6,
        source: IpAddr::V6(source),
        destination: IpAddr::V6(destination),
        protocol: next,
        hop_limit,
        payload_offset: offset,
        payload_len: end - offset,
        fragmented,
        more_fragments,
    })
}

// --- Transport layer --------------------------------------------------------

/// TCP control flags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct TcpFlags(u8);

impl TcpFlags {
    pub const FIN: TcpFlags = TcpFlags(0x01);
    pub const SYN: TcpFlags = TcpFlags(0x02);
    pub const RST: TcpFlags = TcpFlags(0x04);
    pub const PSH: TcpFlags = TcpFlags(0x08);
    pub const ACK: TcpFlags = TcpFlags(0x10);
    pub const URG: TcpFlags = TcpFlags(0x20);
    pub const ECE: TcpFlags = TcpFlags(0x40);
    pub const CWR: TcpFlags = TcpFlags(0x80);

    pub fn from_bits(bits: u8) -> TcpFlags {
        TcpFlags(bits)
    }

    pub fn bits(self) -> u8 {
        self.0
    }

    pub fn contains(self, flag: TcpFlags) -> bool {
        self.0 & flag.0 == flag.0
    }

    pub fn fin(self) -> bool {
        self.contains(TcpFlags::FIN)
    }

    pub fn syn(self) -> bool {
        self.contains(TcpFlags::SYN)
    }

    pub fn rst(self) -> bool {
        self.contains(TcpFlags::RST)
    }

    pub fn psh(self) -> bool {
        self.contains(TcpFlags::PSH)
    }

    pub fn ack(self) -> bool {
        self.contains(TcpFlags::ACK)
    }
}

impl fmt::Display for TcpFlags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const NAMES: [(TcpFlags, &str); 8] = [
            (TcpFlags::CWR, "CWR"),
            (TcpFlags::ECE, "ECE"),
            (TcpFlags::URG, "URG"),
            (TcpFlags::ACK, "ACK"),
            (TcpFlags::PSH, "PSH"),
            (TcpFlags::RST, "RST"),
            (TcpFlags::SYN, "SYN"),
            (TcpFlags::FIN, "FIN"),
        ];
        let mut first = true;
        for (flag, name) in NAMES {
            if self.contains(flag) {
                if !first {
                    f.write_str(",")?;
                }
                f.write_str(name)?;
                first = false;
            }
        }
        if first {
            f.write_str("none")?;
        }
        Ok(())
    }
}

/// A TCP segment header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcpSegment {
    pub src_port: u16,
    pub dst_port: u16,
    pub sequence: u32,
    pub acknowledgement: u32,
    pub flags: TcpFlags,
    pub window: u16,
    /// Where the payload starts, relative to the TCP segment.
    pub payload_offset: usize,
    pub payload_len: usize,
}

/// A UDP datagram header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UdpDatagram {
    pub src_port: u16,
    pub dst_port: u16,
    /// The length field as declared (header included).
    pub length: u16,
    /// Where the payload starts, relative to the datagram.
    pub payload_offset: usize,
    pub payload_len: usize,
}

/// A short ICMP or ICMPv6 summary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IcmpSummary {
    /// 4 for ICMP, 6 for ICMPv6.
    pub version: u8,
    pub kind: u8,
    pub code: u8,
    pub description: &'static str,
    /// Echo identifier, when the message is an echo request or reply.
    pub identifier: Option<u16>,
    /// Echo sequence number, when the message is an echo request or reply.
    pub sequence: Option<u16>,
}

/// The transport-layer information of one packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportInfo {
    Tcp(TcpSegment),
    Udp(UdpDatagram),
    Icmp(IcmpSummary),
    Other(u8),
}

impl TransportInfo {
    pub fn protocol(&self) -> u8 {
        match self {
            TransportInfo::Tcp(_) => 6,
            TransportInfo::Udp(_) => 17,
            TransportInfo::Icmp(summary) => {
                if summary.version == 6 {
                    58
                } else {
                    1
                }
            }
            TransportInfo::Other(protocol) => *protocol,
        }
    }
}

/// Dissects TCP, UDP or ICMP from an IP payload; other protocols come back as
/// [`TransportInfo::Other`].
pub fn dissect_transport(protocol: u8, data: &[u8]) -> Option<TransportInfo> {
    match protocol {
        6 => dissect_tcp(data),
        17 => dissect_udp(data),
        1 => dissect_icmp(4, data),
        58 => dissect_icmp(6, data),
        other => Some(TransportInfo::Other(other)),
    }
}

fn dissect_tcp(data: &[u8]) -> Option<TransportInfo> {
    let offset_flags = be16(data, 12)?;
    let header_len = usize::from(offset_flags >> 12) * 4;
    if header_len < 20 || header_len > data.len() {
        return None;
    }
    Some(TransportInfo::Tcp(TcpSegment {
        src_port: be16(data, 0)?,
        dst_port: be16(data, 2)?,
        sequence: be32(data, 4)?,
        acknowledgement: be32(data, 8)?,
        flags: TcpFlags::from_bits((offset_flags & 0x01FF) as u8),
        window: be16(data, 14)?,
        payload_offset: header_len,
        payload_len: data.len() - header_len,
    }))
}

fn dissect_udp(data: &[u8]) -> Option<TransportInfo> {
    let length = be16(data, 4)?;
    let available = data.len().saturating_sub(8);
    let payload_len = if length == 0 {
        available
    } else {
        usize::from(length).saturating_sub(8).min(available)
    };
    Some(TransportInfo::Udp(UdpDatagram {
        src_port: be16(data, 0)?,
        dst_port: be16(data, 2)?,
        length,
        payload_offset: 8,
        payload_len,
    }))
}

fn dissect_icmp(version: u8, data: &[u8]) -> Option<TransportInfo> {
    let kind = *data.first()?;
    let code = *data.get(1)?;
    let echo = matches!((version, kind), (4, 0) | (4, 8) | (6, 128) | (6, 129));
    let (identifier, sequence) = if echo {
        (be16(data, 4), be16(data, 6))
    } else {
        (None, None)
    };
    Some(TransportInfo::Icmp(IcmpSummary {
        version,
        kind,
        code,
        description: icmp_description(version, kind),
        identifier,
        sequence,
    }))
}

fn icmp_description(version: u8, kind: u8) -> &'static str {
    match version {
        4 => match kind {
            0 => "echo reply",
            3 => "destination unreachable",
            4 => "source quench",
            5 => "redirect",
            8 => "echo request",
            9 => "router advertisement",
            10 => "router solicitation",
            11 => "time exceeded",
            12 => "parameter problem",
            13 => "timestamp request",
            14 => "timestamp reply",
            17 => "address mask request",
            18 => "address mask reply",
            _ => "ICMP",
        },
        6 => match kind {
            1 => "destination unreachable",
            2 => "packet too big",
            3 => "time exceeded",
            4 => "parameter problem",
            128 => "echo request",
            129 => "echo reply",
            133 => "router solicitation",
            134 => "router advertisement",
            135 => "neighbor solicitation",
            136 => "neighbor advertisement",
            137 => "redirect",
            _ => "ICMPv6",
        },
        _ => "ICMP",
    }
}

/// The dissection of one packet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Dissection {
    pub link: Option<LinkFrame>,
    pub network: Option<NetworkPacket>,
    pub transport: Option<TransportInfo>,
}

impl Dissection {
    /// The TCP or UDP payload, composing the link, network and transport
    /// offsets over the whole packet.
    pub fn transport_payload<'a>(&self, packet: &'a [u8]) -> Option<&'a [u8]> {
        let link = self.link.as_ref()?;
        let network = self.network.as_ref()?;
        let ip = packet.get(link.payload_offset..)?;
        let payload = ip.get(
            network.payload_offset..network.payload_offset.checked_add(network.payload_len)?,
        )?;
        match self.transport.as_ref()? {
            TransportInfo::Tcp(tcp) => {
                payload.get(tcp.payload_offset..tcp.payload_offset.checked_add(tcp.payload_len)?)
            }
            TransportInfo::Udp(udp) => {
                payload.get(udp.payload_offset..udp.payload_offset.checked_add(udp.payload_len)?)
            }
            TransportInfo::Icmp(_) | TransportInfo::Other(_) => None,
        }
    }
}

/// A readable name for an IP protocol number.
pub fn ip_protocol_label(protocol: u8) -> &'static str {
    match protocol {
        1 => "ICMP",
        2 => "IGMP",
        6 => "TCP",
        17 => "UDP",
        41 => "IPv6",
        47 => "GRE",
        50 => "ESP",
        51 => "AH",
        58 => "ICMPv6",
        89 => "OSPF",
        132 => "SCTP",
        _ => "IP",
    }
}

// --- TCP reassembly ---------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct StreamKey {
    src: IpAddr,
    src_port: u16,
    dst: IpAddr,
    dst_port: u16,
}

struct StreamBuilder {
    stream: Stream,
    reassembly: Reassembly,
}

struct ReassemblyBudget {
    remaining: usize,
}

impl ReassemblyBudget {
    fn take(&mut self, bytes: usize) -> usize {
        let taken = bytes.min(self.remaining);
        self.remaining -= taken;
        taken
    }
}

struct Reassembly {
    base: Option<u32>,
    data: Vec<u8>,
    /// Byte ranges received so far, merged: start -> end (exclusive).
    ranges: BTreeMap<usize, usize>,
    truncated: bool,
    rebases: usize,
}

struct Reassembled {
    payload: Vec<u8>,
    gaps: usize,
    missing_bytes: usize,
    truncated: bool,
}

impl Reassembly {
    fn new() -> Reassembly {
        Reassembly {
            base: None,
            data: Vec::new(),
            ranges: BTreeMap::new(),
            truncated: false,
            rebases: 0,
        }
    }

    fn begin(&mut self, sequence: u32) {
        if self.base.is_none() {
            self.base = Some(sequence.wrapping_add(1));
        }
    }

    fn insert(&mut self, sequence: u32, payload: &[u8], budget: &mut ReassemblyBudget) {
        if payload.is_empty() {
            return;
        }
        let base = match self.base {
            Some(base) => base,
            None => {
                self.base = Some(sequence);
                sequence
            }
        };
        let relative = sequence.wrapping_sub(base) as i32;
        let mut payload = payload;
        if relative < 0 {
            let behind = relative.unsigned_abs() as usize;
            if !self.rebase(sequence, behind, budget) {
                return;
            }
        }
        let offset = if relative < 0 { 0 } else { relative as usize };
        if offset >= MAX_REASSEMBLY_BYTES {
            self.truncated = true;
            return;
        }
        let end = offset
            .saturating_add(payload.len())
            .min(MAX_REASSEMBLY_BYTES);
        if end < offset.saturating_add(payload.len()) {
            self.truncated = true;
        }
        if end <= offset {
            return;
        }
        payload = &payload[..end - offset];
        if end > self.data.len() {
            let grow = end - self.data.len();
            let granted = budget.take(grow);
            if granted < grow {
                self.truncated = true;
            }
            if granted == 0 {
                return;
            }
            self.data.resize(self.data.len() + granted, 0);
        }
        let end = end.min(self.data.len());
        if end <= offset {
            return;
        }
        let payload = &payload[..end - offset];
        let mut position = offset;
        while position < end {
            let covered = self
                .ranges
                .range(..=position)
                .next_back()
                .and_then(|(_, &stop)| (stop > position).then_some(stop));
            if let Some(stop) = covered {
                position = stop.min(end);
                continue;
            }
            let gap_end = self
                .ranges
                .range(position..)
                .next()
                .map(|(&start, _)| start)
                .unwrap_or(end)
                .min(end);
            if gap_end <= position {
                break;
            }
            let source = &payload[position - offset..gap_end - offset];
            if let Some(target) = self.data.get_mut(position..gap_end) {
                target.copy_from_slice(source);
            }
            position = gap_end;
        }
        self.add_range(offset, end);
    }

    fn rebase(&mut self, sequence: u32, behind: usize, budget: &mut ReassemblyBudget) -> bool {
        if self.rebases >= MAX_REBASES {
            self.truncated = true;
            return false;
        }
        if budget.take(behind) < behind {
            self.truncated = true;
            return false;
        }
        let old_len = self.data.len();
        self.data.resize(old_len + behind, 0);
        self.data.copy_within(0..old_len, behind);
        self.ranges = self
            .ranges
            .iter()
            .map(|(&start, &stop)| (start + behind, stop + behind))
            .collect();
        self.base = Some(sequence);
        self.rebases += 1;
        true
    }

    fn add_range(&mut self, start: usize, end: usize) {
        let mut merged_start = start;
        let mut merged_end = end;
        let keys: Vec<usize> = self
            .ranges
            .range(..=end)
            .filter(|&(_, &stop)| stop >= start)
            .map(|(&key, _)| key)
            .collect();
        if keys.is_empty() && self.ranges.len() >= MAX_REASSEMBLY_RANGES {
            self.truncated = true;
            return;
        }
        for key in keys {
            if let Some(stop) = self.ranges.remove(&key) {
                merged_start = merged_start.min(key);
                merged_end = merged_end.max(stop);
            }
        }
        self.ranges.insert(merged_start, merged_end);
    }

    fn finish(self) -> Reassembled {
        let end = self
            .ranges
            .values()
            .copied()
            .max()
            .unwrap_or(0)
            .min(self.data.len());
        let mut payload = self.data;
        payload.truncate(end);
        let mut gaps = 0;
        let mut missing_bytes = 0;
        let mut cursor = 0;
        for (&start, &stop) in &self.ranges {
            if start > cursor {
                gaps += 1;
                missing_bytes += start - cursor;
            }
            cursor = cursor.max(stop);
        }
        Reassembled {
            payload,
            gaps,
            missing_bytes,
            truncated: self.truncated,
        }
    }
}

fn update_time(
    first: &mut Option<Timestamp>,
    last: &mut Option<Timestamp>,
    timestamp: Option<Timestamp>,
) {
    let Some(timestamp) = timestamp else {
        return;
    };
    if first.is_none_or(|current| timestamp < current) {
        *first = Some(timestamp);
    }
    if last.is_none_or(|current| timestamp > current) {
        *last = Some(timestamp);
    }
}

// --- Application layer ------------------------------------------------------

/// The application data decoded from a stream.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Application {
    Http(Vec<HttpMessage>),
    Dns(Vec<DnsMessage>),
    Tls(Vec<TlsClientHello>),
    #[default]
    Unknown,
}

impl Application {
    pub fn label(&self) -> &'static str {
        match self {
            Application::Http(_) => "HTTP",
            Application::Dns(_) => "DNS",
            Application::Tls(_) => "TLS",
            Application::Unknown => "TCP",
        }
    }

    pub fn http(&self) -> &[HttpMessage] {
        match self {
            Application::Http(messages) => messages,
            _ => &[],
        }
    }

    pub fn dns(&self) -> &[DnsMessage] {
        match self {
            Application::Dns(messages) => messages,
            _ => &[],
        }
    }

    pub fn tls(&self) -> &[TlsClientHello] {
        match self {
            Application::Tls(hellos) => hellos,
            _ => &[],
        }
    }
}

/// The start line of an HTTP request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpRequestLine {
    pub method: String,
    pub target: String,
    pub version: String,
}

/// The start line of an HTTP response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpStatusLine {
    pub version: String,
    pub code: u16,
    pub reason: String,
}

/// One decoded HTTP message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpMessage {
    pub start_line: String,
    pub request: Option<HttpRequestLine>,
    pub status: Option<HttpStatusLine>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub body_truncated: bool,
}

impl HttpMessage {
    /// The value of a header, matched case-insensitively.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(header, _)| header.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// The `Host` header.
    pub fn host(&self) -> Option<&str> {
        self.header("Host")
    }

    pub fn is_request(&self) -> bool {
        self.request.is_some()
    }

    pub fn method(&self) -> Option<&str> {
        self.request.as_ref().map(|line| line.method.as_str())
    }

    pub fn status_code(&self) -> Option<u16> {
        self.status.as_ref().map(|line| line.code)
    }
}

/// One DNS question.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsQuestion {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

/// One DNS resource record, with its data summarized as text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsRecord {
    pub name: String,
    pub record_type: u16,
    pub class: u16,
    pub ttl: u32,
    pub data: String,
}

/// One decoded DNS message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsMessage {
    pub id: u16,
    pub response: bool,
    pub opcode: u8,
    pub rcode: u8,
    pub questions: Vec<DnsQuestion>,
    pub answers: Vec<DnsRecord>,
    /// A section count exceeded [`MAX_DNS_RECORDS`] and was cut.
    pub truncated: bool,
}

/// One decoded TLS ClientHello.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsClientHello {
    /// The ClientHello legacy version (`0x0303` for TLS 1.2 and 1.3).
    pub version: u16,
    pub server_name: Option<String>,
    pub alpn: Vec<String>,
    pub cipher_suites: Vec<u16>,
}

fn is_dns_port(src: u16, dst: u16) -> bool {
    matches!(src, 53 | 5353) || matches!(dst, 53 | 5353)
}

fn classify_application(payload: &[u8], src: SocketAddr, dst: SocketAddr) -> Application {
    if payload.is_empty() {
        return Application::Unknown;
    }
    if looks_like_http(payload) {
        let messages = parse_http(payload);
        if !messages.is_empty() {
            return Application::Http(messages);
        }
    }
    if looks_like_tls(payload)
        && let Some(hello) = parse_tls_client_hello(payload)
    {
        return Application::Tls(vec![hello]);
    }
    if is_dns_port(src.port(), dst.port()) {
        let messages = parse_dns_stream(payload);
        if !messages.is_empty() {
            return Application::Dns(messages);
        }
    }
    Application::Unknown
}

fn looks_like_http(data: &[u8]) -> bool {
    const METHODS: [&str; 9] = [
        "GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE ",
    ];
    data.starts_with(b"HTTP/")
        || METHODS
            .iter()
            .any(|method| data.starts_with(method.as_bytes()))
}

fn looks_like_tls(data: &[u8]) -> bool {
    matches!(data, [0x16, 0x03, _, _, ..])
}

fn parse_http(payload: &[u8]) -> Vec<HttpMessage> {
    let mut messages = Vec::new();
    let mut offset = 0usize;
    while offset < payload.len() && messages.len() < MAX_HTTP_MESSAGES {
        let rest = &payload[offset..];
        if !messages.is_empty() && !looks_like_http(rest) {
            break;
        }
        let (header_block, body_start) = match find_bytes(rest, b"\r\n\r\n") {
            Some(position) => (&rest[..position], position + 4),
            None => match find_bytes(rest, b"\n\n") {
                Some(position) => (&rest[..position], position + 2),
                None => (rest, rest.len()),
            },
        };
        let (start_line, header_rest) = split_line(header_block);
        let start_line = capped_string(start_line, MAX_HTTP_LINE);
        if start_line.is_empty() {
            break;
        }
        let mut headers = Vec::new();
        let mut lines = header_rest;
        while !lines.is_empty() && headers.len() < MAX_HTTP_HEADERS {
            let (line, rest) = split_line(lines);
            lines = rest;
            if line.is_empty() {
                continue;
            }
            let Some(colon) = line.iter().position(|&byte| byte == b':') else {
                continue;
            };
            let name = capped_string(&line[..colon], MAX_HTTP_LINE);
            let value = capped_string(&line[colon + 1..], MAX_HTTP_LINE);
            if !name.is_empty() {
                headers.push((name, value));
            }
        }
        let body_available = rest.len().saturating_sub(body_start);
        let content_length = header_value(&headers, "Content-Length")
            .and_then(|value| value.trim().parse::<usize>().ok());
        let chunked = header_value(&headers, "Transfer-Encoding")
            .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"));
        let mut body = Vec::new();
        let mut body_truncated = false;
        let mut consumed_body = 0usize;
        if let Some(declared) = content_length {
            let take = declared.min(body_available).min(MAX_HTTP_BODY);
            body = rest[body_start..body_start + take].to_vec();
            body_truncated = declared > take;
            consumed_body = declared.min(body_available);
        } else if chunked {
            let (decoded, consumed, truncated) = decode_chunked(&rest[body_start..], MAX_HTTP_BODY);
            body = decoded;
            body_truncated = truncated;
            consumed_body = consumed;
        }
        let (request, status) = parse_http_start_line(&start_line);
        let framed = content_length.is_some() || chunked;
        messages.push(HttpMessage {
            start_line,
            request,
            status,
            headers,
            body,
            body_truncated,
        });
        let next = body_start.saturating_add(consumed_body);
        if next == 0 || offset.saturating_add(next) >= payload.len() {
            break;
        }
        offset += next;
        if !framed && !looks_like_http(&payload[offset..]) {
            break;
        }
    }
    messages
}

fn parse_http_start_line(line: &str) -> (Option<HttpRequestLine>, Option<HttpStatusLine>) {
    if let Some(rest) = line.strip_prefix("HTTP/") {
        let mut parts = rest.splitn(3, ' ');
        let version = format!("HTTP/{}", parts.next().unwrap_or(""));
        let code = parts.next().and_then(|code| code.parse().ok()).unwrap_or(0);
        let reason = parts.next().unwrap_or("").to_string();
        (
            None,
            Some(HttpStatusLine {
                version,
                code,
                reason,
            }),
        )
    } else {
        let mut parts = line.splitn(3, ' ');
        let method = parts.next().unwrap_or("").to_string();
        let target = parts.next().unwrap_or("").to_string();
        let version = parts.next().unwrap_or("").to_string();
        if method.is_empty() {
            (None, None)
        } else {
            (
                Some(HttpRequestLine {
                    method,
                    target,
                    version,
                }),
                None,
            )
        }
    }
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(header, _)| header.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn decode_chunked(data: &[u8], limit: usize) -> (Vec<u8>, usize, bool) {
    let mut body = Vec::new();
    let mut offset = 0usize;
    let mut truncated = false;
    while offset < data.len() {
        let (line, rest_offset) = match find_bytes(&data[offset..], b"\r\n") {
            Some(position) => (&data[offset..offset + position], offset + position + 2),
            None => (&data[offset..], data.len()),
        };
        let size_text = line.split(|&byte| byte == b';').next().unwrap_or(line);
        let size = match std::str::from_utf8(size_text)
            .ok()
            .and_then(|text| usize::from_str_radix(text.trim(), 16).ok())
        {
            Some(size) => size,
            None => break,
        };
        offset = rest_offset;
        if size == 0 {
            break;
        }
        let take = size.min(data.len().saturating_sub(offset));
        let room = limit.saturating_sub(body.len());
        let keep = take.min(room);
        body.extend_from_slice(&data[offset..offset + keep]);
        if keep < size {
            truncated = true;
        }
        offset = offset.saturating_add(take);
        if data.get(offset..offset + 2) == Some(b"\r\n") {
            offset += 2;
        }
        if truncated {
            break;
        }
    }
    (body, offset, truncated)
}

/// Parses one DNS message.
pub fn parse_dns(data: &[u8]) -> Option<DnsMessage> {
    let id = be16(data, 0)?;
    let flags = be16(data, 2)?;
    let question_count = usize::from(be16(data, 4)?);
    let answer_count = usize::from(be16(data, 6)?);
    let mut offset = 12usize;
    let mut questions = Vec::new();
    for _ in 0..question_count.min(MAX_DNS_RECORDS) {
        let name = dns_name(data, &mut offset)?;
        let qtype = be16(data, offset)?;
        let qclass = be16(data, offset.checked_add(2)?)?;
        offset = offset.checked_add(4)?;
        questions.push(DnsQuestion {
            name,
            qtype,
            qclass,
        });
    }
    let mut answers = Vec::new();
    for _ in 0..answer_count.min(MAX_DNS_RECORDS) {
        let name = dns_name(data, &mut offset)?;
        let record_type = be16(data, offset)?;
        let class = be16(data, offset.checked_add(2)?)?;
        let ttl = be32(data, offset.checked_add(4)?)?;
        let length = usize::from(be16(data, offset.checked_add(8)?)?);
        offset = offset.checked_add(10)?;
        let rdata = data.get(offset..offset.checked_add(length)?)?;
        answers.push(DnsRecord {
            name,
            record_type,
            class,
            ttl,
            data: dns_rdata(data, offset, rdata, record_type),
        });
        offset = offset.checked_add(length)?;
    }
    Some(DnsMessage {
        id,
        response: flags & 0x8000 != 0,
        opcode: ((flags >> 11) & 0x0F) as u8,
        rcode: (flags & 0x0F) as u8,
        questions,
        answers,
        truncated: question_count > MAX_DNS_RECORDS || answer_count > MAX_DNS_RECORDS,
    })
}

fn dns_name(data: &[u8], offset: &mut usize) -> Option<String> {
    let mut labels: Vec<String> = Vec::new();
    let mut position = *offset;
    let mut next: Option<usize> = None;
    let mut total = 0usize;
    let mut pointers = 0usize;
    loop {
        let length = *data.get(position)?;
        match length & 0xC0 {
            0xC0 => {
                pointers += 1;
                if pointers > MAX_DNS_POINTERS {
                    return None;
                }
                let low = *data.get(position.checked_add(1)?)?;
                let pointer = (usize::from(length & 0x3F) << 8) | usize::from(low);
                if next.is_none() {
                    next = Some(position + 2);
                }
                if pointer >= position {
                    return None;
                }
                position = pointer;
            }
            0 => {
                position = position.checked_add(1)?;
                if length == 0 {
                    break;
                }
                let length = usize::from(length);
                let label = data.get(position..position.checked_add(length)?)?;
                if labels.len() >= MAX_DNS_LABELS {
                    return None;
                }
                total = total.checked_add(length + 1)?;
                if total > 255 {
                    return None;
                }
                labels.push(lossy_string(label, MAX_TEXT));
                position = position.checked_add(length)?;
            }
            _ => return None,
        }
    }
    *offset = next.unwrap_or(position);
    let name = labels.join(".");
    Some(if name.is_empty() {
        ".".to_string()
    } else {
        name
    })
}

fn dns_rdata(data: &[u8], offset: usize, rdata: &[u8], record_type: u16) -> String {
    match record_type {
        1 if rdata.len() >= 4 => Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]).to_string(),
        28 if rdata.len() >= 16 => match <[u8; 16]>::try_from(&rdata[..16]) {
            Ok(bytes) => Ipv6Addr::from(bytes).to_string(),
            Err(_) => hex_prefix(rdata),
        },
        2 | 5 | 12 => {
            let mut position = offset;
            dns_name(data, &mut position).unwrap_or_else(|| hex_prefix(rdata))
        }
        15 if rdata.len() >= 2 => {
            let preference = u16::from_be_bytes([rdata[0], rdata[1]]);
            let mut position = offset + 2;
            match dns_name(data, &mut position) {
                Some(name) => format!("{preference} {name}"),
                None => hex_prefix(rdata),
            }
        }
        16 => {
            let mut text = String::new();
            let mut index = 0usize;
            while index < rdata.len() && text.len() < MAX_TEXT {
                let length = usize::from(rdata[index]);
                index += 1;
                let end = (index + length).min(rdata.len());
                text.push_str(&lossy_string(&rdata[index..end], MAX_TEXT));
                index = end;
            }
            text
        }
        6 => {
            let mut position = offset;
            let mname = dns_name(data, &mut position);
            let rname = dns_name(data, &mut position);
            match (mname, rname) {
                (Some(mname), Some(rname)) => format!("{mname} {rname}"),
                _ => hex_prefix(rdata),
            }
        }
        33 if rdata.len() >= 6 => {
            let priority = u16::from_be_bytes([rdata[0], rdata[1]]);
            let weight = u16::from_be_bytes([rdata[2], rdata[3]]);
            let port = u16::from_be_bytes([rdata[4], rdata[5]]);
            let mut position = offset + 6;
            match dns_name(data, &mut position) {
                Some(target) => format!("{priority} {weight} {port} {target}"),
                None => hex_prefix(rdata),
            }
        }
        _ => hex_prefix(rdata),
    }
}

fn hex_prefix(data: &[u8]) -> String {
    let end = data.len().min(32);
    let mut text = format_hex(&data[..end], false, " ");
    if data.len() > end {
        text.push_str(" ...");
    }
    text
}

fn parse_dns_stream(payload: &[u8]) -> Vec<DnsMessage> {
    let mut messages = Vec::new();
    let mut offset = 0usize;
    while offset + 2 <= payload.len() && messages.len() < MAX_APPLICATION_MESSAGES {
        let length = usize::from(be16(payload, offset).unwrap_or(0));
        let start = offset + 2;
        let end = match start.checked_add(length) {
            Some(end) if end <= payload.len() => end,
            _ => break,
        };
        if let Some(message) = parse_dns(&payload[start..end]) {
            messages.push(message);
        }
        offset = end;
    }
    messages
}

/// Parses a TLS ClientHello from the start of a payload.
pub fn parse_tls_client_hello(data: &[u8]) -> Option<TlsClientHello> {
    if data.first()? != &22 {
        return None;
    }
    let record_len = usize::from(be16(data, 3)?);
    let record_end = 5usize.checked_add(record_len)?.min(data.len());
    let record = data.get(5..record_end)?;
    if *record.first()? != 1 {
        return None;
    }
    let hello_len = be24(record, 1)? as usize;
    let hello_end = 4usize.checked_add(hello_len)?.min(record.len());
    let hello = record.get(4..hello_end)?;
    let version = be16(hello, 0)?;
    let mut offset = 2usize + 32;
    let session_len = usize::from(*hello.get(offset)?);
    offset = offset.checked_add(1 + session_len)?;
    let suites_len = usize::from(be16(hello, offset)?);
    offset = offset.checked_add(2)?;
    let suites_end = offset.checked_add(suites_len)?.min(hello.len());
    let mut cipher_suites = Vec::new();
    while offset + 2 <= suites_end && cipher_suites.len() < MAX_TLS_SUITES {
        cipher_suites.push(be16(hello, offset)?);
        offset += 2;
    }
    offset = suites_end;
    let compression_len = usize::from(*hello.get(offset)?);
    offset = offset.checked_add(1 + compression_len)?;
    let mut server_name = None;
    let mut alpn = Vec::new();
    if let Some(extensions_len) = be16(hello, offset) {
        offset = offset.checked_add(2)?;
        let extensions_end = offset
            .saturating_add(usize::from(extensions_len))
            .min(hello.len());
        while offset + 4 <= extensions_end {
            let extension_type = be16(hello, offset)?;
            let extension_len = usize::from(be16(hello, offset + 2)?);
            let start = offset + 4;
            let end = start.checked_add(extension_len)?.min(extensions_end);
            let extension = hello.get(start..end)?;
            match extension_type {
                0 => server_name = parse_sni(extension),
                16 => alpn = parse_alpn(extension),
                _ => {}
            }
            offset = end;
        }
    }
    Some(TlsClientHello {
        version,
        server_name,
        alpn,
        cipher_suites,
    })
}

fn parse_sni(extension: &[u8]) -> Option<String> {
    let list_len = usize::from(be16(extension, 0)?);
    let list = extension.get(2..2usize.checked_add(list_len)?.min(extension.len()))?;
    let mut offset = 0usize;
    while offset + 3 <= list.len() {
        let name_type = list[offset];
        let length = usize::from(be16(list, offset + 1)?);
        let start = offset + 3;
        let end = start.checked_add(length)?;
        let name = list.get(start..end)?;
        if name_type == 0 {
            return Some(lossy_string(name, MAX_SERVER_NAME));
        }
        offset = end;
    }
    None
}

fn parse_alpn(extension: &[u8]) -> Vec<String> {
    let mut protocols = Vec::new();
    let Some(list_len) = be16(extension, 0) else {
        return protocols;
    };
    let list = extension
        .get(2..2usize.saturating_add(usize::from(list_len)))
        .unwrap_or(&[]);
    let mut offset = 0usize;
    while offset < list.len() && protocols.len() < MAX_TLS_ALPN {
        let length = usize::from(list[offset]);
        offset += 1;
        let Some(protocol) = list.get(offset..offset.saturating_add(length)) else {
            break;
        };
        protocols.push(lossy_string(protocol, MAX_TEXT));
        offset += length;
    }
    protocols
}

// --- Small helpers ----------------------------------------------------------

fn read_u16(data: &[u8], offset: usize, order: ByteOrder) -> Option<u16> {
    let bytes = data.get(offset..offset.checked_add(2)?)?;
    Some(order.u16([bytes[0], bytes[1]]))
}

fn read_u32(data: &[u8], offset: usize, order: ByteOrder) -> Option<u32> {
    let bytes = data.get(offset..offset.checked_add(4)?)?;
    Some(order.u32([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_u64(data: &[u8], offset: usize, order: ByteOrder) -> Option<u64> {
    let bytes = data.get(offset..offset.checked_add(8)?)?;
    let array: [u8; 8] = bytes.try_into().ok()?;
    Some(match order {
        ByteOrder::Big => u64::from_be_bytes(array),
        ByteOrder::Little => u64::from_le_bytes(array),
    })
}

fn be16(data: &[u8], offset: usize) -> Option<u16> {
    read_u16(data, offset, ByteOrder::Big)
}

fn be24(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset.checked_add(3)?)?;
    Some(u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]))
}

fn be32(data: &[u8], offset: usize) -> Option<u32> {
    read_u32(data, offset, ByteOrder::Big)
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn split_line(data: &[u8]) -> (&[u8], &[u8]) {
    match find_bytes(data, b"\r\n") {
        Some(position) => (&data[..position], &data[position + 2..]),
        None => match find_bytes(data, b"\n") {
            Some(position) => (&data[..position], &data[position + 1..]),
            None => (data, &[]),
        },
    }
}

fn capped_string(data: &[u8], max: usize) -> String {
    let end = data.len().min(max);
    String::from_utf8_lossy(&data[..end]).trim().to_string()
}

fn lossy_string(data: &[u8], max: usize) -> String {
    let end = data.len().min(max);
    let mut text = String::from_utf8_lossy(&data[..end]).into_owned();
    if data.len() > max {
        text.push('…');
    }
    text
}
