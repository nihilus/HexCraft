//! Tests for the pcap/pcapng capture parser, dissection and extraction, on
//! synthetic captures.

use hexcraft::pcap::{
    Application, ByteOrder, Capture, CaptureFormat, LinkType, MAX_REASSEMBLY_BYTES, PcapError,
    PcapWarning, TcpFlags, TransportInfo, dissect_link, dissect_network, dissect_transport,
    ip_protocol_label,
};

const PCAP_LE_USEC: [u8; 4] = [0xD4, 0xC3, 0xB2, 0xA1];
const PCAP_BE_USEC: [u8; 4] = [0xA1, 0xB2, 0xC3, 0xD4];
const PCAP_LE_NSEC: [u8; 4] = [0x4D, 0x3C, 0xB2, 0xA1];
const PCAP_BE_NSEC: [u8; 4] = [0xA1, 0xB2, 0x3C, 0x4D];

fn put_u16(out: &mut Vec<u8>, value: u16, big: bool) {
    if big {
        out.extend_from_slice(&value.to_be_bytes());
    } else {
        out.extend_from_slice(&value.to_le_bytes());
    }
}

fn put_u32(out: &mut Vec<u8>, value: u32, big: bool) {
    if big {
        out.extend_from_slice(&value.to_be_bytes());
    } else {
        out.extend_from_slice(&value.to_le_bytes());
    }
}

fn put_u64(out: &mut Vec<u8>, value: u64, big: bool) {
    if big {
        out.extend_from_slice(&value.to_be_bytes());
    } else {
        out.extend_from_slice(&value.to_le_bytes());
    }
}

/// A classic pcap file; records are (seconds, fraction, data, original length).
fn pcap(
    magic: [u8; 4],
    big: bool,
    link_type: u32,
    snaplen: u32,
    records: &[(u32, u32, &[u8], u32)],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&magic);
    put_u16(&mut out, 2, big);
    put_u16(&mut out, 4, big);
    put_u32(&mut out, 0, big);
    put_u32(&mut out, 0, big);
    put_u32(&mut out, snaplen, big);
    put_u32(&mut out, link_type, big);
    for (seconds, fraction, data, original) in records {
        put_u32(&mut out, *seconds, big);
        put_u32(&mut out, *fraction, big);
        put_u32(&mut out, data.len() as u32, big);
        put_u32(&mut out, *original, big);
        out.extend_from_slice(data);
    }
    out
}

fn pcapng_block(block_type: u32, body: &[u8], big: bool) -> Vec<u8> {
    let mut padded = body.to_vec();
    while !padded.len().is_multiple_of(4) {
        padded.push(0);
    }
    let total = 12 + padded.len() as u32;
    let mut out = Vec::new();
    put_u32(&mut out, block_type, big);
    put_u32(&mut out, total, big);
    out.extend_from_slice(&padded);
    put_u32(&mut out, total, big);
    out
}

fn pcapng_option(body: &mut Vec<u8>, code: u16, value: &[u8], big: bool) {
    put_u16(body, code, big);
    put_u16(body, value.len() as u16, big);
    body.extend_from_slice(value);
    while !body.len().is_multiple_of(4) {
        body.push(0);
    }
}

fn pcapng_section(big: bool) -> Vec<u8> {
    let mut body = Vec::new();
    put_u32(&mut body, 0x1A2B_3C4D, big);
    put_u16(&mut body, 1, big);
    put_u16(&mut body, 0, big);
    put_u64(&mut body, u64::MAX, big);
    pcapng_block(0x0A0D_0D0A, &body, big)
}

fn pcapng_idb(big: bool, link_type: u16, snaplen: u32, name: Option<&str>) -> Vec<u8> {
    let mut body = Vec::new();
    put_u16(&mut body, link_type, big);
    put_u16(&mut body, 0, big);
    put_u32(&mut body, snaplen, big);
    if let Some(name) = name {
        pcapng_option(&mut body, 2, name.as_bytes(), big);
    }
    pcapng_option(&mut body, 0, &[], big);
    pcapng_block(1, &body, big)
}

fn pcapng_idb_timestamp(big: bool, resolution: u8, offset: i64) -> Vec<u8> {
    let mut body = Vec::new();
    put_u16(&mut body, 1, big);
    put_u16(&mut body, 0, big);
    put_u32(&mut body, 65535, big);
    pcapng_option(&mut body, 9, &[resolution], big);
    let mut seconds = Vec::new();
    put_u64(&mut seconds, offset as u64, big);
    pcapng_option(&mut body, 14, &seconds, big);
    pcapng_option(&mut body, 0, &[], big);
    pcapng_block(1, &body, big)
}

fn pcapng_epb(big: bool, interface: u32, ticks: u64, data: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    put_u32(&mut body, interface, big);
    put_u32(&mut body, (ticks >> 32) as u32, big);
    put_u32(&mut body, ticks as u32, big);
    put_u32(&mut body, data.len() as u32, big);
    put_u32(&mut body, data.len() as u32, big);
    body.extend_from_slice(data);
    while body.len() % 4 != 0 {
        body.push(0);
    }
    pcapng_block(6, &body, big)
}

fn pcapng_spb(big: bool, data: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    put_u32(&mut body, data.len() as u32, big);
    body.extend_from_slice(data);
    while body.len() % 4 != 0 {
        body.push(0);
    }
    pcapng_block(3, &body, big)
}

fn pcapng_isb(big: bool, interface: u32, ticks: u64, received: u64, dropped: u64) -> Vec<u8> {
    let mut body = Vec::new();
    put_u32(&mut body, interface, big);
    put_u32(&mut body, (ticks >> 32) as u32, big);
    put_u32(&mut body, ticks as u32, big);
    let mut counter = Vec::new();
    put_u64(&mut counter, received, big);
    pcapng_option(&mut body, 6, &counter, big);
    counter.clear();
    put_u64(&mut counter, dropped, big);
    pcapng_option(&mut body, 7, &counter, big);
    pcapng_option(&mut body, 0, &[], big);
    pcapng_block(5, &body, big)
}

fn ethernet(ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x02, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 2];
    out.extend_from_slice(&ethertype.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn vlan_ethernet(vlan: u16, ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x02, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 2];
    out.extend_from_slice(&0x8100u16.to_be_bytes());
    out.extend_from_slice(&vlan.to_be_bytes());
    out.extend_from_slice(&ethertype.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn ipv4(src: [u8; 4], dst: [u8; 4], protocol: u8, payload: &[u8]) -> Vec<u8> {
    ipv4_fragment(src, dst, protocol, 0x4000, payload)
}

fn ipv4_fragment(
    src: [u8; 4],
    dst: [u8; 4],
    protocol: u8,
    flags_fragment: u16,
    payload: &[u8],
) -> Vec<u8> {
    let total = 20 + payload.len();
    let mut out = vec![0u8; 20];
    out[0] = 0x45;
    out[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    out[4..6].copy_from_slice(&1u16.to_be_bytes());
    out[6..8].copy_from_slice(&flags_fragment.to_be_bytes());
    out[8] = 64;
    out[9] = protocol;
    out[12..16].copy_from_slice(&src);
    out[16..20].copy_from_slice(&dst);
    out.extend_from_slice(payload);
    out
}

fn ipv6(src: [u8; 16], dst: [u8; 16], next_header: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 40];
    out[0] = 0x60;
    out[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    out[6] = next_header;
    out[7] = 64;
    out[8..24].copy_from_slice(&src);
    out[24..40].copy_from_slice(&dst);
    out.extend_from_slice(payload);
    out
}

fn tcp(src_port: u16, dst_port: u16, sequence: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 20];
    out[0..2].copy_from_slice(&src_port.to_be_bytes());
    out[2..4].copy_from_slice(&dst_port.to_be_bytes());
    out[4..8].copy_from_slice(&sequence.to_be_bytes());
    out[8..12].copy_from_slice(&1u32.to_be_bytes());
    out[12] = 5 << 4;
    out[13] = flags;
    out[14..16].copy_from_slice(&8192u16.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn udp(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 8];
    out[0..2].copy_from_slice(&src_port.to_be_bytes());
    out[2..4].copy_from_slice(&dst_port.to_be_bytes());
    out[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn icmp_echo(kind: u8, identifier: u16, sequence: u16) -> Vec<u8> {
    let mut out = vec![kind, 0, 0, 0];
    out.extend_from_slice(&identifier.to_be_bytes());
    out.extend_from_slice(&sequence.to_be_bytes());
    out.extend_from_slice(b"ping");
    out
}

fn tcp_frame(
    src: [u8; 4],
    dst: [u8; 4],
    src_port: u16,
    dst_port: u16,
    sequence: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    ethernet(
        0x0800,
        &ipv4(
            src,
            dst,
            6,
            &tcp(src_port, dst_port, sequence, flags, payload),
        ),
    )
}

fn udp_frame(src: [u8; 4], dst: [u8; 4], src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    ethernet(
        0x0800,
        &ipv4(src, dst, 17, &udp(src_port, dst_port, payload)),
    )
}

fn dns_name_bytes(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

fn dns_query(id: u16, name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&dns_name_bytes(name));
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out
}

fn dns_response(id: u16, name: &str, address: [u8; 4]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x8180u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&dns_name_bytes(name));
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&[0xC0, 0x0C]);
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&300u32.to_be_bytes());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&address);
    out
}

fn tls_client_hello(server_name: &str, alpn: &str) -> Vec<u8> {
    let mut hello = Vec::new();
    hello.extend_from_slice(&[0x03, 0x03]);
    hello.extend_from_slice(&[0x11; 32]);
    hello.push(0);
    hello.extend_from_slice(&2u16.to_be_bytes());
    hello.extend_from_slice(&0x1301u16.to_be_bytes());
    hello.push(1);
    hello.push(0);
    let mut extensions = Vec::new();
    let name = server_name.as_bytes();
    let mut sni = Vec::new();
    sni.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
    sni.push(0);
    sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
    sni.extend_from_slice(name);
    extensions.extend_from_slice(&0u16.to_be_bytes());
    extensions.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&sni);
    let protocol = alpn.as_bytes();
    let mut alpn_extension = Vec::new();
    alpn_extension.extend_from_slice(&((protocol.len() + 1) as u16).to_be_bytes());
    alpn_extension.push(protocol.len() as u8);
    alpn_extension.extend_from_slice(protocol);
    extensions.extend_from_slice(&16u16.to_be_bytes());
    extensions.extend_from_slice(&(alpn_extension.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&alpn_extension);
    hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    hello.extend_from_slice(&extensions);
    let mut handshake = Vec::new();
    handshake.push(1);
    handshake.extend_from_slice(&(hello.len() as u32).to_be_bytes()[1..]);
    handshake.extend_from_slice(&hello);
    let mut record = Vec::new();
    record.push(0x16);
    record.extend_from_slice(&[0x03, 0x01]);
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

fn sample_capture() -> Vec<u8> {
    let http = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let dns = dns_query(7, "example.com");
    let frame1 = tcp_frame([192, 0, 2, 1], [192, 0, 2, 2], 40000, 80, 1000, 0x18, http);
    let frame2 = udp_frame([192, 0, 2, 1], [192, 0, 2, 2], 40001, 53, &dns);
    pcap(
        PCAP_LE_USEC,
        false,
        1,
        65535,
        &[
            (100, 1, &frame1, frame1.len() as u32),
            (100, 2, &frame2, frame2.len() as u32),
        ],
    )
}

fn exercise(capture: &Capture) {
    let _ = capture.summary();
    let _ = capture.flows();
    let _ = capture.streams();
    let _ = capture.extract_payloads();
    let _ = capture.dns_messages();
    let _ = capture.http_messages();
    let _ = capture.tls_client_hellos();
    for packet in capture.packets() {
        let _ = packet.dissect(capture.packet_link_type(packet));
    }
}

#[test]
fn pcap_reads_both_byte_orders_and_magics() {
    let frame = ethernet(
        0x0800,
        &ipv4([10, 0, 0, 1], [10, 0, 0, 2], 6, &tcp(1, 2, 3, 0x02, &[])),
    );
    for (magic, big, nanosecond) in [
        (PCAP_LE_USEC, false, false),
        (PCAP_BE_USEC, true, false),
        (PCAP_LE_NSEC, false, true),
        (PCAP_BE_NSEC, true, true),
    ] {
        let fraction = if nanosecond { 123_456_789 } else { 123_456 };
        let bytes = pcap(
            magic,
            big,
            1,
            65535,
            &[(1_700_000_000, fraction, &frame, frame.len() as u32)],
        );
        let capture = Capture::parse(&bytes).unwrap();
        assert_eq!(
            capture.format(),
            CaptureFormat::Pcap {
                byte_order: if big {
                    ByteOrder::Big
                } else {
                    ByteOrder::Little
                },
                nanosecond,
            }
        );
        assert_eq!(capture.packets().len(), 1);
        let timestamp = capture.packets()[0].timestamp.unwrap();
        assert_eq!(timestamp.seconds, 1_700_000_000);
        assert_eq!(
            timestamp.nanoseconds,
            if nanosecond { 123_456_789 } else { 123_456_000 }
        );
        assert_eq!(capture.interfaces()[0].link_type, LinkType::Ethernet);
        assert_eq!(capture.interfaces()[0].snap_len, 65535);
        assert!(capture.warnings().is_empty());
    }
}

#[test]
fn pcap_truncated_record_is_reported() {
    let mut bytes = pcap(PCAP_LE_USEC, false, 1, 65535, &[]);
    // A record header declaring 100 captured bytes, with only 10 present.
    put_u32(&mut bytes, 5, false);
    put_u32(&mut bytes, 6, false);
    put_u32(&mut bytes, 100, false);
    put_u32(&mut bytes, 100, false);
    bytes.extend_from_slice(&[0xAA; 10]);
    let capture = Capture::parse(&bytes).unwrap();
    assert_eq!(capture.packets().len(), 1);
    assert_eq!(capture.packets()[0].data.len(), 10);
    assert!(capture.packets()[0].truncated);
    assert!(
        capture
            .warnings()
            .iter()
            .any(|warning| matches!(warning, PcapWarning::TruncatedRecord { .. }))
    );
}

#[test]
fn pcap_rejects_short_and_unknown_headers() {
    assert!(matches!(
        Capture::parse(&[]),
        Err(PcapError::TooShort { .. })
    ));
    assert!(matches!(
        Capture::parse(&[0xD4, 0xC3, 0xB2, 0xA1, 0, 0]),
        Err(PcapError::TooShort { .. })
    ));
    let mut bytes = pcap(PCAP_LE_USEC, false, 1, 65535, &[]);
    bytes[0] = 0x00;
    assert!(matches!(
        Capture::parse(&bytes),
        Err(PcapError::BadMagic(_))
    ));
}

#[test]
fn pcapng_reads_interfaces_packets_statistics_and_unknown_blocks() {
    let frame = ethernet(
        0x0800,
        &ipv4([10, 0, 0, 1], [10, 0, 0, 2], 17, &udp(1, 2, b"x")),
    );
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&pcapng_section(false));
    bytes.extend_from_slice(&pcapng_idb(false, 1, 262_144, Some("eth0")));
    // 2.5 seconds at the default 10^-6 resolution.
    bytes.extend_from_slice(&pcapng_epb(false, 0, 2_500_000, &frame));
    bytes.extend_from_slice(&pcapng_spb(false, &frame));
    bytes.extend_from_slice(&pcapng_isb(false, 0, 0, 17, 3));
    // An unknown block is skipped by its length.
    bytes.extend_from_slice(&pcapng_block(0x0000_0BAD, &[1, 2, 3, 4], false));
    let capture = Capture::parse(&bytes).unwrap();
    assert_eq!(capture.format(), CaptureFormat::PcapNg);
    assert_eq!(capture.interfaces().len(), 1);
    assert_eq!(capture.interfaces()[0].link_type, LinkType::Ethernet);
    assert_eq!(capture.interfaces()[0].name.as_deref(), Some("eth0"));
    assert_eq!(capture.interfaces()[0].snap_len, 262_144);
    let stats = capture.interfaces()[0].stats.as_ref().unwrap();
    assert_eq!(stats.received, Some(17));
    assert_eq!(stats.dropped, Some(3));
    assert_eq!(capture.packets().len(), 2);
    let timestamp = capture.packets()[0].timestamp.unwrap();
    assert_eq!(timestamp.seconds, 2);
    assert_eq!(timestamp.nanoseconds, 500_000_000);
    assert_eq!(capture.packets()[1].timestamp, None);
    assert!(capture.warnings().is_empty());
}

#[test]
fn pcapng_multiple_sections_and_interfaces() {
    let ethernet_frame = ethernet(
        0x0800,
        &ipv4([1, 1, 1, 1], [2, 2, 2, 2], 6, &tcp(1, 2, 0, 0x02, &[])),
    );
    let raw_frame = ipv4([9, 9, 9, 9], [8, 8, 8, 8], 17, &udp(3, 4, b"y"));
    let mut bytes = Vec::new();
    // First section, big-endian, one Ethernet interface.
    bytes.extend_from_slice(&pcapng_section(true));
    bytes.extend_from_slice(&pcapng_idb(true, 1, 65535, None));
    bytes.extend_from_slice(&pcapng_epb(true, 0, 1_000_000, &ethernet_frame));
    // Second section, little-endian, one raw-IP interface.
    bytes.extend_from_slice(&pcapng_section(false));
    bytes.extend_from_slice(&pcapng_idb(false, 101, 65535, Some("tun0")));
    bytes.extend_from_slice(&pcapng_epb(false, 0, 1_000_000, &raw_frame));
    let capture = Capture::parse(&bytes).unwrap();
    assert_eq!(capture.interfaces().len(), 2);
    assert_eq!(capture.interfaces()[0].link_type, LinkType::Ethernet);
    assert_eq!(capture.interfaces()[1].link_type, LinkType::RawIp);
    assert_eq!(capture.packets().len(), 2);
    assert_eq!(capture.packets()[0].interface, 0);
    assert_eq!(capture.packets()[1].interface, 1);
    let raw = capture.packets()[1].dissect(LinkType::RawIp);
    assert_eq!(raw.network.unwrap().protocol, 17);
}

#[test]
fn pcapng_timestamp_resolution_and_offset() {
    let frame = ethernet(
        0x0800,
        &ipv4([10, 0, 0, 1], [10, 0, 0, 2], 17, &udp(1, 2, b"x")),
    );
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&pcapng_section(false));
    // Nanosecond resolution (if_tsresol = 9) and a ten-second offset.
    bytes.extend_from_slice(&pcapng_idb_timestamp(false, 9, 10));
    bytes.extend_from_slice(&pcapng_epb(false, 0, 1_500_000_000, &frame));
    let capture = Capture::parse(&bytes).unwrap();
    assert_eq!(
        capture.interfaces()[0].timestamp_resolution.label(),
        "10^-9 s"
    );
    assert_eq!(capture.interfaces()[0].timestamp_offset, 10);
    let timestamp = capture.packets()[0].timestamp.unwrap();
    assert_eq!(timestamp.seconds, 11);
    assert_eq!(timestamp.nanoseconds, 500_000_000);
}

#[test]
fn pcapng_statistics_start_and_end_times() {
    let mut body = Vec::new();
    put_u32(&mut body, 0, false);
    put_u32(&mut body, 0, false);
    put_u32(&mut body, 0, false);
    let mut start = Vec::new();
    put_u64(&mut start, 1_000_000, false);
    pcapng_option(&mut body, 4, &start, false);
    let mut end = Vec::new();
    put_u64(&mut end, 2_500_000, false);
    pcapng_option(&mut body, 5, &end, false);
    pcapng_option(&mut body, 0, &[], false);
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&pcapng_section(false));
    bytes.extend_from_slice(&pcapng_idb(false, 1, 65535, None));
    bytes.extend_from_slice(&pcapng_block(5, &body, false));
    let capture = Capture::parse(&bytes).unwrap();
    let stats = capture.interfaces()[0].stats.as_ref().unwrap();
    assert_eq!(stats.start_time.unwrap().seconds, 1);
    assert_eq!(stats.end_time.unwrap().seconds, 2);
    assert_eq!(stats.end_time.unwrap().nanoseconds, 500_000_000);
}

#[test]
fn pcapng_truncated_packet_data_is_reported() {
    let mut body = Vec::new();
    put_u32(&mut body, 0, false);
    put_u32(&mut body, 0, false);
    put_u32(&mut body, 0, false);
    // Declares 64 captured bytes but carries only four.
    put_u32(&mut body, 64, false);
    put_u32(&mut body, 64, false);
    body.extend_from_slice(&[1, 2, 3, 4]);
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&pcapng_section(false));
    bytes.extend_from_slice(&pcapng_idb(false, 1, 65535, None));
    bytes.extend_from_slice(&pcapng_block(6, &body, false));
    let capture = Capture::parse(&bytes).unwrap();
    assert_eq!(capture.packets().len(), 1);
    assert_eq!(capture.packets()[0].data, vec![1, 2, 3, 4]);
    assert!(capture.packets()[0].truncated);
    assert!(
        capture
            .warnings()
            .iter()
            .any(|warning| matches!(warning, PcapWarning::TruncatedPacket { .. }))
    );
}

#[test]
fn ipv4_fragments_are_flagged() {
    let first = ipv4_fragment(
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        6,
        0x2000,
        &tcp(1, 2, 3, 0x02, &[]),
    );
    let network = dissect_network(0x0800, &first).unwrap();
    assert!(!network.fragmented);
    assert!(network.more_fragments);
    let later = ipv4_fragment([10, 0, 0, 1], [10, 0, 0, 2], 6, 0x0008, b"payload");
    let network = dissect_network(0x0800, &later).unwrap();
    assert!(network.fragmented);
    assert!(!network.more_fragments);
}

#[test]
fn pcapng_bad_blocks_are_reported_not_fatal() {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&pcapng_section(false));
    bytes.extend_from_slice(&pcapng_idb(false, 1, 65535, None));
    // A block whose trailing length is wrong.
    let mut bad = pcapng_block(0x0000_0BAD, &[1, 2, 3, 4], false);
    let end = bad.len();
    bad[end - 1] ^= 0xFF;
    bytes.extend_from_slice(&bad);
    // A block that claims more bytes than the input holds.
    let mut truncated = Vec::new();
    put_u32(&mut truncated, 0x0000_0BAD, false);
    put_u32(&mut truncated, 64, false);
    truncated.extend_from_slice(&[0; 8]);
    bytes.extend_from_slice(&truncated);
    let capture = Capture::parse(&bytes).unwrap();
    assert!(capture.packets().is_empty());
    assert!(
        capture
            .warnings()
            .iter()
            .any(|warning| matches!(warning, PcapWarning::BadBlock { .. }))
    );
    assert!(
        capture
            .warnings()
            .iter()
            .any(|warning| matches!(warning, PcapWarning::TruncatedRecord { .. }))
    );
}

#[test]
fn ethernet_vlan_is_peeled() {
    let frame = vlan_ethernet(
        42,
        0x0800,
        &ipv4([10, 0, 0, 1], [10, 0, 0, 2], 6, &tcp(1, 2, 3, 0, &[])),
    );
    let link = dissect_link(LinkType::Ethernet, &frame).unwrap();
    assert_eq!(link.ethertype, 0x0800);
    assert!(link.has_vlan());
    assert_eq!(link.vlan_id(), Some(42));
    assert_eq!(link.payload_offset, 18);
    assert_eq!(link.source, Some([0x02, 0, 0, 0, 0, 2]));
    assert_eq!(link.destination, Some([0x02, 0, 0, 0, 0, 1]));
    let network = dissect_network(link.ethertype, link.payload(&frame)).unwrap();
    assert_eq!(network.version, 4);
}

#[test]
fn linux_cooked_and_raw_ip_frames() {
    let ip = ipv4([10, 0, 0, 1], [10, 0, 0, 2], 17, &udp(5, 6, b"z"));
    let mut sll = vec![0u8; 16];
    sll[0..2].copy_from_slice(&0u16.to_be_bytes());
    sll[2..4].copy_from_slice(&1u16.to_be_bytes());
    sll[4..6].copy_from_slice(&6u16.to_be_bytes());
    sll[14..16].copy_from_slice(&0x0800u16.to_be_bytes());
    sll.extend_from_slice(&ip);
    let link = dissect_link(LinkType::LinuxSll, &sll).unwrap();
    assert_eq!(link.ethertype, 0x0800);
    assert_eq!(link.payload_offset, 16);

    let mut sll2 = vec![0u8; 20];
    sll2[0..2].copy_from_slice(&0x0800u16.to_be_bytes());
    sll2[4..8].copy_from_slice(&3u32.to_be_bytes());
    sll2.extend_from_slice(&ip);
    let link = dissect_link(LinkType::LinuxSll2, &sll2).unwrap();
    assert_eq!(link.ethertype, 0x0800);
    assert_eq!(link.payload_offset, 20);

    let link = dissect_link(LinkType::RawIp, &ip).unwrap();
    assert_eq!(link.ethertype, 0x0800);
    assert_eq!(link.payload_offset, 0);
    assert!(dissect_link(LinkType::RawIp, &[0x00, 1, 2]).is_none());
    assert!(dissect_link(LinkType::Unknown(999), &ip).is_none());
}

#[test]
fn ipv4_tcp_flags_and_payload() {
    let segment = tcp(1234, 80, 555, 0x12, b"abc");
    let packet = ethernet(0x0800, &ipv4([10, 0, 0, 1], [10, 0, 0, 2], 6, &segment));
    let dissection = dissect_link(LinkType::Ethernet, &packet)
        .and_then(|link| dissect_network(link.ethertype, link.payload(&packet)));
    let network = dissection.unwrap();
    assert_eq!(network.protocol, 6);
    assert_eq!(network.hop_limit, 64);
    let transport = dissect_transport(network.protocol, network.payload(&packet[14..])).unwrap();
    match transport {
        TransportInfo::Tcp(tcp) => {
            assert_eq!(tcp.src_port, 1234);
            assert_eq!(tcp.dst_port, 80);
            assert_eq!(tcp.sequence, 555);
            assert!(tcp.flags.syn());
            assert!(tcp.flags.ack());
            assert!(!tcp.flags.fin());
            assert_eq!(tcp.flags.to_string(), "ACK,SYN");
            assert_eq!(tcp.payload_len, 3);
        }
        other => panic!("expected TCP, got {other:?}"),
    }
    assert_eq!(ip_protocol_label(6), "TCP");
    assert_eq!(TcpFlags::from_bits(0x02).to_string(), "SYN");
    assert_eq!(TcpFlags::from_bits(0).to_string(), "none");
}

#[test]
fn ipv6_extension_headers_are_walked() {
    let segment = tcp(7, 8, 9, 0x02, b"hi");
    // Hop-by-hop header: next header TCP, length 0, six bytes of padding.
    let mut extension = vec![6u8, 0, 0, 0, 0, 0, 0, 0];
    extension.extend_from_slice(&segment);
    let packet = ipv6(
        [0x20, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        [0x20, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
        0,
        &extension,
    );
    let network = dissect_network(0x86DD, &packet).unwrap();
    assert_eq!(network.version, 6);
    assert_eq!(network.protocol, 6);
    assert_eq!(network.payload_offset, 48);
    assert!(!network.fragmented);
    let transport = dissect_transport(network.protocol, network.payload(&packet)).unwrap();
    assert!(matches!(transport, TransportInfo::Tcp(_)));

    // A non-initial fragment has no transport header to parse.
    let mut fragment = vec![6u8, 0, 0x00, 0x08];
    fragment.extend_from_slice(b"fragment-data");
    let packet = ipv6([0; 16], [0; 16], 44, &fragment);
    let network = dissect_network(0x86DD, &packet).unwrap();
    assert!(network.fragmented);
    assert_eq!(network.protocol, 6);
}

#[test]
fn udp_and_icmp_are_summarized() {
    let datagram = udp(53, 4444, b"query");
    let transport = dissect_transport(17, &datagram).unwrap();
    match transport {
        TransportInfo::Udp(udp) => {
            assert_eq!(udp.src_port, 53);
            assert_eq!(udp.payload_len, 5);
        }
        other => panic!("expected UDP, got {other:?}"),
    }
    let echo = icmp_echo(8, 0x1234, 7);
    let transport = dissect_transport(1, &echo).unwrap();
    match transport {
        TransportInfo::Icmp(summary) => {
            assert_eq!(summary.description, "echo request");
            assert_eq!(summary.identifier, Some(0x1234));
            assert_eq!(summary.sequence, Some(7));
        }
        other => panic!("expected ICMP, got {other:?}"),
    }
    assert!(matches!(
        dissect_transport(47, b"gre"),
        Some(TransportInfo::Other(47))
    ));
}

#[test]
fn flows_group_packets() {
    let first = tcp_frame([10, 0, 0, 1], [10, 0, 0, 2], 1, 80, 100, 0x02, &[]);
    let second = tcp_frame([10, 0, 0, 1], [10, 0, 0, 2], 1, 80, 101, 0x10, &[]);
    let reverse = tcp_frame([10, 0, 0, 2], [10, 0, 0, 1], 80, 1, 500, 0x12, &[]);
    let bytes = pcap(
        PCAP_LE_USEC,
        false,
        1,
        65535,
        &[
            (10, 0, &first, first.len() as u32),
            (11, 0, &second, second.len() as u32),
            (12, 0, &reverse, reverse.len() as u32),
        ],
    );
    let capture = Capture::parse(&bytes).unwrap();
    let flows = capture.flows();
    assert_eq!(flows.len(), 2);
    let forward = flows
        .iter()
        .find(|flow| flow.src.to_string() == "10.0.0.1")
        .unwrap();
    assert_eq!(forward.packets, 2);
    assert_eq!(forward.bytes, (first.len() + second.len()) as u64);
    assert_eq!(forward.first_time.unwrap().seconds, 10);
    assert_eq!(forward.last_time.unwrap().seconds, 11);
    assert_eq!(forward.protocol_label(), "TCP");
}

#[test]
fn tcp_reassembly_handles_out_of_order_and_retransmission() {
    let syn = tcp_frame([10, 0, 0, 1], [10, 0, 0, 2], 1000, 80, 100, 0x02, &[]);
    let later = tcp_frame([10, 0, 0, 1], [10, 0, 0, 2], 1000, 80, 107, 0x18, b"world");
    let earlier = tcp_frame([10, 0, 0, 1], [10, 0, 0, 2], 1000, 80, 101, 0x18, b"hello ");
    let retransmission = tcp_frame([10, 0, 0, 1], [10, 0, 0, 2], 1000, 80, 101, 0x18, b"hello");
    let bytes = pcap(
        PCAP_LE_USEC,
        false,
        1,
        65535,
        &[
            (1, 0, &syn, syn.len() as u32),
            (2, 0, &later, later.len() as u32),
            (3, 0, &earlier, earlier.len() as u32),
            (4, 0, &retransmission, retransmission.len() as u32),
        ],
    );
    let capture = Capture::parse(&bytes).unwrap();
    let streams = capture.streams();
    assert_eq!(streams.len(), 1);
    assert_eq!(streams[0].payload, b"hello world");
    assert_eq!(streams[0].gaps, 0);
    assert_eq!(streams[0].missing_bytes, 0);
    assert_eq!(streams[0].packets, 4);
    assert_eq!(streams[0].src.port(), 1000);
}

#[test]
fn tcp_reassembly_reports_gaps() {
    let first = tcp_frame([10, 0, 0, 1], [10, 0, 0, 2], 1000, 80, 1001, 0x18, b"abc");
    let second = tcp_frame([10, 0, 0, 1], [10, 0, 0, 2], 1000, 80, 1010, 0x18, b"def");
    let bytes = pcap(
        PCAP_LE_USEC,
        false,
        1,
        65535,
        &[
            (1, 0, &first, first.len() as u32),
            (2, 0, &second, second.len() as u32),
        ],
    );
    let capture = Capture::parse(&bytes).unwrap();
    let streams = capture.streams();
    assert_eq!(streams.len(), 1);
    assert_eq!(streams[0].payload.len(), 12);
    assert_eq!(&streams[0].payload[..3], b"abc");
    assert_eq!(&streams[0].payload[9..], b"def");
    assert_eq!(streams[0].gaps, 1);
    assert_eq!(streams[0].missing_bytes, 6);
    assert!(!streams[0].truncated);
}

#[test]
fn tcp_reassembly_cap_is_reported() {
    let syn = tcp_frame([10, 0, 0, 1], [10, 0, 0, 2], 1000, 80, 100, 0x02, &[]);
    let start = tcp_frame(
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        1000,
        80,
        101,
        0x18,
        b"0123456789",
    );
    let far = tcp_frame(
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        1000,
        80,
        (101 + MAX_REASSEMBLY_BYTES as u32) + 10,
        0x18,
        b"late",
    );
    let bytes = pcap(
        PCAP_LE_USEC,
        false,
        1,
        65535,
        &[
            (1, 0, &syn, syn.len() as u32),
            (2, 0, &start, start.len() as u32),
            (3, 0, &far, far.len() as u32),
        ],
    );
    let capture = Capture::parse(&bytes).unwrap();
    let streams = capture.streams();
    assert_eq!(streams.len(), 1);
    assert!(streams[0].truncated);
    assert_eq!(&streams[0].payload[..10], b"0123456789");
}

#[test]
fn http_messages_are_extracted() {
    let request = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: hexcraft\r\n\r\n";
    let response = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello";
    let frame1 = tcp_frame([10, 0, 0, 1], [10, 0, 0, 2], 40000, 80, 1000, 0x18, request);
    let frame2 = tcp_frame(
        [10, 0, 0, 2],
        [10, 0, 0, 1],
        80,
        40000,
        5000,
        0x18,
        response,
    );
    let bytes = pcap(
        PCAP_LE_USEC,
        false,
        1,
        65535,
        &[
            (1, 0, &frame1, frame1.len() as u32),
            (2, 0, &frame2, frame2.len() as u32),
        ],
    );
    let capture = Capture::parse(&bytes).unwrap();
    let streams = capture.streams();
    assert_eq!(streams.len(), 2);
    assert_eq!(streams[0].protocol_label(), "HTTP");
    let messages = capture.http_messages();
    assert_eq!(messages.len(), 2);
    let request = messages
        .iter()
        .find(|message| message.is_request())
        .unwrap();
    assert_eq!(request.method(), Some("GET"));
    assert_eq!(request.host(), Some("example.com"));
    assert_eq!(request.header("user-agent"), Some("hexcraft"));
    let response = messages
        .iter()
        .find(|message| !message.is_request())
        .unwrap();
    assert_eq!(response.status_code(), Some(200));
    assert_eq!(response.body, b"hello");
}

#[test]
fn http_multiple_messages_and_chunked_body() {
    let keep_alive =
        b"GET /a HTTP/1.1\r\nHost: a.example\r\n\r\nGET /b HTTP/1.1\r\nHost: b.example\r\n\r\n";
    let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    let frame1 = tcp_frame(
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        40000,
        80,
        1000,
        0x18,
        keep_alive,
    );
    let frame2 = tcp_frame([10, 0, 0, 2], [10, 0, 0, 1], 80, 40000, 5000, 0x18, chunked);
    let bytes = pcap(
        PCAP_LE_USEC,
        false,
        1,
        65535,
        &[
            (1, 0, &frame1, frame1.len() as u32),
            (2, 0, &frame2, frame2.len() as u32),
        ],
    );
    let capture = Capture::parse(&bytes).unwrap();
    let messages = capture.http_messages();
    assert_eq!(messages.len(), 3);
    let requests: Vec<_> = messages
        .iter()
        .filter(|message| message.is_request())
        .collect();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].host(), Some("a.example"));
    assert_eq!(requests[1].host(), Some("b.example"));
    let response = messages
        .iter()
        .find(|message| !message.is_request())
        .unwrap();
    assert_eq!(response.status_code(), Some(200));
    assert_eq!(response.body, b"hello");
}

#[test]
fn dns_queries_and_answers_are_extracted() {
    let query = dns_query(0x1234, "example.com");
    let answer = dns_response(0x1234, "example.com", [93, 184, 216, 34]);
    let frame1 = udp_frame([10, 0, 0, 1], [8, 8, 8, 8], 40000, 53, &query);
    let frame2 = udp_frame([8, 8, 8, 8], [10, 0, 0, 1], 53, 40000, &answer);
    let bytes = pcap(
        PCAP_LE_USEC,
        false,
        1,
        65535,
        &[
            (1, 0, &frame1, frame1.len() as u32),
            (2, 0, &frame2, frame2.len() as u32),
        ],
    );
    let capture = Capture::parse(&bytes).unwrap();
    let messages = capture.dns_messages();
    assert_eq!(messages.len(), 2);
    assert!(!messages[0].response);
    assert_eq!(messages[0].questions[0].name, "example.com");
    assert_eq!(messages[0].questions[0].qtype, 1);
    assert!(messages[1].response);
    assert_eq!(messages[1].answers[0].name, "example.com");
    assert_eq!(messages[1].answers[0].data, "93.184.216.34");
}

#[test]
fn tls_client_hello_yields_sni_and_alpn() {
    let hello = tls_client_hello("example.com", "h2");
    let frame = tcp_frame([10, 0, 0, 1], [10, 0, 0, 2], 40000, 443, 1000, 0x18, &hello);
    let bytes = pcap(
        PCAP_LE_USEC,
        false,
        1,
        65535,
        &[(1, 0, &frame, frame.len() as u32)],
    );
    let capture = Capture::parse(&bytes).unwrap();
    let streams = capture.streams();
    assert_eq!(streams[0].protocol_label(), "TLS");
    match &streams[0].application {
        Application::Tls(hellos) => assert_eq!(hellos.len(), 1),
        other => panic!("expected TLS, got {other:?}"),
    }
    let hellos = capture.tls_client_hellos();
    assert_eq!(hellos.len(), 1);
    assert_eq!(hellos[0].server_name.as_deref(), Some("example.com"));
    assert_eq!(hellos[0].alpn, vec!["h2".to_string()]);
    assert_eq!(hellos[0].cipher_suites, vec![0x1301]);
}

#[test]
fn payloads_extract_to_memory_and_files() {
    let http = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let dns = dns_query(1, "example.org");
    let frame1 = tcp_frame([10, 0, 0, 1], [10, 0, 0, 2], 40000, 80, 1000, 0x18, http);
    let frame2 = udp_frame([10, 0, 0, 1], [8, 8, 8, 8], 40000, 53, &dns);
    let bytes = pcap(
        PCAP_LE_USEC,
        false,
        1,
        65535,
        &[
            (1, 0, &frame1, frame1.len() as u32),
            (2, 0, &frame2, frame2.len() as u32),
        ],
    );
    let capture = Capture::parse(&bytes).unwrap();
    let payloads = capture.extract_payloads();
    assert_eq!(payloads.len(), 2);
    assert_eq!(payloads[0].stream, Some(0));
    assert_eq!(payloads[0].data, http);
    assert_eq!(payloads[0].label, "HTTP");
    assert_eq!(payloads[1].stream, None);
    assert_eq!(payloads[1].data, dns);
    assert_eq!(payloads[1].label, "DNS");

    let limited = capture.extract_payloads_with_limit(4);
    assert_eq!(limited.len(), 1);
    assert_eq!(limited[0].data, &http[..4]);
    assert!(limited[0].truncated);

    let directory = std::env::temp_dir().join(format!("hexcraft-pcap-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    let paths = capture.extract_payloads_to_dir(&directory).unwrap();
    assert_eq!(paths.len(), 2);
    assert_eq!(std::fs::read(&paths[0]).unwrap(), http);
    assert_eq!(std::fs::read(&paths[1]).unwrap(), dns);
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn summary_describes_the_capture() {
    let frame1 = ethernet(
        0x0800,
        &ipv4([10, 0, 0, 1], [10, 0, 0, 2], 6, &tcp(1, 2, 3, 0x02, &[])),
    );
    let frame2 = ipv4([10, 0, 0, 3], [10, 0, 0, 4], 17, &udp(3, 4, b"x"));
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&pcapng_section(false));
    bytes.extend_from_slice(&pcapng_idb(false, 1, 65535, Some("eth0")));
    bytes.extend_from_slice(&pcapng_idb(false, 101, 65535, None));
    bytes.extend_from_slice(&pcapng_epb(false, 0, 0, &frame1));
    bytes.extend_from_slice(&pcapng_epb(false, 1, 1_000_000, &frame2));
    let capture = Capture::parse(&bytes).unwrap();
    let summary = capture.summary();
    assert!(summary.contains("pcapng"));
    assert!(summary.contains("interfaces: 2"));
    assert!(summary.contains("#0 Ethernet"));
    assert!(summary.contains("#1 raw IP"));
    assert!(summary.contains("packets: 2"));
    assert!(summary.contains("network: IPv4 2, IPv6 0"));
    assert!(summary.contains("transport: TCP 1, UDP 1"));
    assert!(summary.contains("flows: 2"));
    assert!(summary.contains("time:"));
}

fn exercise_hostile(capture: &[u8]) {
    for end in 0..=capture.len() {
        if let Ok(parsed) = Capture::parse(&capture[..end]) {
            exercise(&parsed);
        }
    }
    for index in 0..capture.len() {
        let mut mutated = capture.to_vec();
        mutated[index] ^= 0xFF;
        if let Ok(parsed) = Capture::parse(&mutated) {
            exercise(&parsed);
        }
    }
}

#[test]
fn hostile_input_never_panics() {
    exercise_hostile(&sample_capture());
    let frame = tcp_frame(
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        40000,
        80,
        1000,
        0x18,
        b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
    );
    let mut sample = Vec::new();
    sample.extend_from_slice(&pcapng_section(false));
    sample.extend_from_slice(&pcapng_idb(false, 1, 65535, Some("eth0")));
    sample.extend_from_slice(&pcapng_epb(false, 0, 1_000_000, &frame));
    sample.extend_from_slice(&pcapng_isb(false, 0, 0, 1, 0));
    exercise_hostile(&sample);
    // Garbage behind a valid pcap header.
    let mut noise = pcap(PCAP_BE_USEC, true, 1, 65535, &[]);
    noise.extend((0..512).map(|value| (value * 37 % 251) as u8));
    if let Ok(parsed) = Capture::parse(&noise) {
        exercise(&parsed);
    }
}
