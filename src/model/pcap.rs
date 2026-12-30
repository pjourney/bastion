//! Offline PCAP / PCAPNG packet forensics.
//!
//! Pure, bounded, and side-effect free: parses classic `.pcap` and `.pcapng` captures,
//! dissects L2–L7 headers, aggregates 5-tuple flows, extracts IOCs, and evaluates a
//! Wireshark-style display filter. Never opens sockets, never captures live traffic,
//! never shells out to `tshark` / `tcpdump`, and never panics on untrusted bytes.
//! Callers persist selected IOCs separately with [`Provenance::External`].

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::batch::{EvidenceBatch, NewSource};
use super::common::Provenance;
use super::entity::{Entity, EntityKind};
use super::marking::{Marking, OBJECT_MARKING_FIELD};
use super::source::SourceKind;
use super::workspace::InvestigationData;

/// Hard cap on capture bytes accepted from untrusted input (32 MiB).
pub const MAX_PCAP_BYTES: usize = 32 * 1024 * 1024;
/// Hard cap on packets parsed from one capture.
pub const MAX_PCAP_PACKETS: usize = 50_000;
/// HTTP body cap for PCAP analyze/promote (base64 of 32 MiB plus JSON overhead).
pub const MAX_PCAP_HTTP_BODY_BYTES: usize = 48 * 1024 * 1024;
/// Maximum packets returned in an analysis report (studio list).
pub const MAX_PCAP_RETURNED_PACKETS: usize = 5_000;
/// Hex/ASCII dump slice per packet.
pub const MAX_PCAP_HEX_BYTES: usize = 256;
/// Display-filter source cap.
pub const MAX_PCAP_FILTER_CHARS: usize = 512;
/// Display-filter AST depth cap.
const MAX_FILTER_DEPTH: usize = 16;
/// DNS pointer-follow cap.
const MAX_DNS_JUMPS: usize = 16;
/// DNS label / name caps.
const MAX_DNS_LABEL: usize = 63;
const MAX_DNS_NAME: usize = 255;
/// TLS vector caps.
const MAX_TLS_CIPHERS: usize = 256;
const MAX_TLS_EXTENSIONS: usize = 64;
/// Hard cap on PCAPNG Interface Description Blocks kept from one capture.
pub const MAX_PCAPNG_INTERFACES: usize = 256;
/// Ethernet / VLAN.
const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_ARP: u16 = 0x0806;
const ETHERTYPE_VLAN: u16 = 0x8100;
const ETHERTYPE_IPV6: u16 = 0x86DD;
const ETHERTYPE_QINQ: u16 = 0x88A8;
/// Link types.
const LINKTYPE_NULL: u32 = 0;
const LINKTYPE_ETHERNET: u32 = 1;
const LINKTYPE_RAW: u32 = 101;
const LINKTYPE_LOOP: u32 = 108;
const LINKTYPE_LINUX_SLL: u32 = 113;
/// IP protocols.
const IPPROTO_ICMP: u8 = 1;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_ICMPV6: u8 = 58;
/// DNS tunneling heuristic thresholds.
const DNS_TUNNEL_LABEL_LEN: usize = 40;
const DNS_TUNNEL_ENTROPY: f64 = 3.5;
/// Beaconing requires this many packets on a flow.
const BEACON_MIN_PACKETS: usize = 5;
/// GREASE values (RFC 8701) ignored by JA3.
const GREASE: [u16; 16] = [
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
    0xcaca, 0xdada, 0xeaea, 0xfafa,
];

/// Fatal capture error (oversized, unrecognized magic, invalid filter).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PcapError {
    pub message: String,
}

impl PcapError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl std::fmt::Display for PcapError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for PcapError {}

/// One decoded protocol layer for the inspector tree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcapLayer {
    pub name: String,
    pub fields: Vec<PcapField>,
}

/// One inspector field.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcapField {
    pub name: String,
    pub value: String,
}

/// One dissected packet for the 3-pane studio.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PcapPacket {
    pub number: u32,
    pub timestamp_ms: i64,
    pub time_label: String,
    pub src: String,
    pub dst: String,
    pub protocol: String,
    pub length: u32,
    pub captured_length: u32,
    pub info: String,
    pub layers: Vec<PcapLayer>,
    pub hex: String,
    pub ascii: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_qname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_sni: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_ja3: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_user_agent: Option<String>,
    pub l7_protocols: Vec<String>,
}

/// 5-tuple conversation with beaconing score.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PcapFlow {
    pub src_ip: String,
    pub src_port: u16,
    pub dst_ip: String,
    pub dst_port: u16,
    pub protocol: String,
    pub packets: u64,
    pub bytes: u64,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
    pub duration_ms: i64,
    pub l7_protocols: Vec<String>,
    pub beaconing_score: f64,
}

/// Protocol hierarchy row.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PcapProtocolRow {
    pub protocol: String,
    pub packets: u64,
    pub bytes: u64,
    pub pct: f64,
}

/// Extracted indicators, deterministically ordered.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcapIocs {
    pub ips: Vec<String>,
    pub domains: Vec<String>,
    pub tls_snis: Vec<String>,
    pub ja3_hashes: Vec<String>,
    pub http_hosts: Vec<String>,
    pub user_agents: Vec<String>,
}

/// Full offline analysis report.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PcapAnalysisReport {
    pub filename: String,
    pub format: String,
    pub sha256: String,
    pub byte_length: u64,
    pub packet_count: u64,
    pub parsed_packets: u64,
    pub returned_packets: u64,
    pub truncated: bool,
    pub warnings: Vec<String>,
    pub filter: Option<String>,
    pub filter_valid: bool,
    pub packets: Vec<PcapPacket>,
    pub flows: Vec<PcapFlow>,
    pub protocol_hierarchy: Vec<PcapProtocolRow>,
    pub iocs: PcapIocs,
    pub passive_only: bool,
    pub live_capture: bool,
}

/// Selected IOCs to promote into a case.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcapPromoteSelection {
    #[serde(default)]
    pub ips: Vec<String>,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub tls_snis: Vec<String>,
    #[serde(default)]
    pub ja3_hashes: Vec<String>,
    #[serde(default)]
    pub http_hosts: Vec<String>,
}

/// Planned promotion (pure; storage applies the batch).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PcapPromotePlan {
    pub sha256: String,
    pub filename: String,
    pub marking: String,
    pub provenance: String,
    pub entity_count: usize,
    pub iocs: PcapIocs,
}

/// Analyze an untrusted capture. Optional display filter is applied after dissection.
pub fn analyze_pcap(
    bytes: &[u8],
    filename: &str,
    filter: Option<&str>,
) -> Result<PcapAnalysisReport, PcapError> {
    if bytes.len() > MAX_PCAP_BYTES {
        return Err(PcapError::new(format!(
            "capture is {} bytes; maximum is {MAX_PCAP_BYTES} bytes",
            bytes.len()
        )));
    }
    if bytes.len() < 4 {
        return Err(PcapError::new(
            "capture is too short to identify PCAP or PCAPNG",
        ));
    }
    let sha256 = hex_sha256(bytes);
    let parsed = parse_capture(bytes)?;
    let mut packets = parsed.packets;
    let filter_text = filter.map(str::trim).filter(|value| !value.is_empty());
    if let Some(expr) = filter_text {
        let ast = parse_display_filter(expr)?;
        packets.retain(|packet| eval_filter(&ast, packet));
    }
    let flows = build_flows(&packets);
    let protocol_hierarchy = build_hierarchy(&packets);
    let iocs = extract_iocs(&packets);
    let parsed_packets = packets.len() as u64;
    let truncated_return = packets.len() > MAX_PCAP_RETURNED_PACKETS;
    if truncated_return {
        packets.truncate(MAX_PCAP_RETURNED_PACKETS);
    }
    let mut warnings = parsed.warnings;
    if parsed.truncated {
        warnings.push(format!(
            "packet cap reached at {MAX_PCAP_PACKETS}; remaining frames were not parsed"
        ));
    }
    if truncated_return {
        warnings.push(format!(
            "studio packet list capped at {MAX_PCAP_RETURNED_PACKETS} rows"
        ));
    }
    Ok(PcapAnalysisReport {
        filename: sanitize_filename(filename),
        format: parsed.format,
        sha256,
        byte_length: bytes.len() as u64,
        packet_count: parsed.packet_count,
        parsed_packets,
        returned_packets: packets.len() as u64,
        truncated: parsed.truncated || truncated_return,
        warnings,
        filter: filter_text.map(ToOwned::to_owned),
        filter_valid: true,
        packets,
        flows,
        protocol_hierarchy,
        iocs,
        passive_only: true,
        live_capture: false,
    })
}

/// Deterministic built-in sample capture (classic PCAP, Ethernet).
pub fn sample_pcap_bytes() -> Vec<u8> {
    synthesize_sample_pcap()
}

/// Deterministic built-in sample capture (PCAPNG).
pub fn sample_pcapng_bytes() -> Vec<u8> {
    synthesize_sample_pcapng()
}

/// Validate a display filter without analyzing a capture.
pub fn validate_display_filter(expr: &str) -> Result<(), PcapError> {
    parse_display_filter(expr).map(|_| ())
}

/// Plan EXT promotion of selected IOCs. Empty selection promotes every extracted IOC.
pub fn promote_pcap_iocs_to_case(
    data: &InvestigationData,
    bytes: &[u8],
    filename: &str,
    selection: &PcapPromoteSelection,
    marking: Marking,
) -> Result<(EvidenceBatch, PcapPromotePlan), PcapError> {
    let report = analyze_pcap(bytes, filename, None)?;
    let chosen = select_iocs(&report.iocs, selection);
    if chosen.ips.is_empty()
        && chosen.domains.is_empty()
        && chosen.tls_snis.is_empty()
        && chosen.ja3_hashes.is_empty()
        && chosen.http_hosts.is_empty()
    {
        return Err(PcapError::new(
            "no matching IOCs to promote; analyze the capture and select extracted indicators",
        ));
    }
    let mut batch = EvidenceBatch::new();
    let mut source = NewSource::external(
        SourceKind::File,
        "pcap-forensics",
        format!("PCAP {}", report.filename),
    );
    source.provenance = Provenance::External;
    source.content_hash = Some(report.sha256.clone());
    source.content = format!(
        "Offline PCAP analysis of {} ({} bytes, {} packets)",
        report.filename, report.byte_length, report.packet_count
    );
    source.fields.push("pcap_sha256", report.sha256.as_str());
    source.fields.push("filename", report.filename.as_str());
    source
        .fields
        .push("provenance", Provenance::External.as_str());
    source.fields.push("marking", marking.as_str());
    let source_key = batch.add_source(source);
    for ip in &chosen.ips {
        push_promoted_entity(
            &mut batch,
            data,
            PromoteEntityArgs {
                kind: EntityKind::Ip,
                value: ip,
                source_key,
                marking,
                ioc_kind: "ip",
                sha256: &report.sha256,
            },
        );
    }
    for domain in chosen
        .domains
        .iter()
        .chain(chosen.tls_snis.iter())
        .chain(chosen.http_hosts.iter())
    {
        push_promoted_entity(
            &mut batch,
            data,
            PromoteEntityArgs {
                kind: EntityKind::Domain,
                value: domain,
                source_key,
                marking,
                ioc_kind: "domain",
                sha256: &report.sha256,
            },
        );
    }
    for ja3 in &chosen.ja3_hashes {
        let ja3_value = format!("ja3:{ja3}");
        push_promoted_entity(
            &mut batch,
            data,
            PromoteEntityArgs {
                kind: EntityKind::Unknown,
                value: &ja3_value,
                source_key,
                marking,
                ioc_kind: "ja3",
                sha256: &report.sha256,
            },
        );
    }
    // Deduplicate entities that were added through overlapping domain/SNI/host lists.
    dedupe_batch_entities(&mut batch);
    let entity_count = batch.entities.len();
    let plan = PcapPromotePlan {
        sha256: report.sha256,
        filename: report.filename,
        marking: marking.as_str().to_string(),
        provenance: Provenance::External.as_str().to_string(),
        entity_count,
        iocs: chosen,
    };
    Ok((batch, plan))
}

struct PromoteEntityArgs<'a> {
    kind: EntityKind,
    value: &'a str,
    source_key: usize,
    marking: Marking,
    ioc_kind: &'a str,
    sha256: &'a str,
}

fn push_promoted_entity(
    batch: &mut EvidenceBatch,
    data: &InvestigationData,
    args: PromoteEntityArgs<'_>,
) {
    let key = batch.entity(args.kind.clone(), args.value, Some(args.source_key));
    batch.set_field(&key, "ioc_kind", args.ioc_kind);
    batch.set_field(&key, "pcap_sha256", args.sha256);
    batch.set_field(&key, "extracted_from", "pcap");
    if args.marking != Marking::Unmarked {
        batch.set_field(&key, OBJECT_MARKING_FIELD, args.marking.as_str());
    }
    if data.entities.iter().any(|entity| {
        entity.kind == args.kind && entity.value == args.kind.normalize_value(args.value)
    }) {
        batch.set_field(&key, "already_present", "true");
    }
}

fn dedupe_batch_entities(batch: &mut EvidenceBatch) {
    let mut seen = HashSet::new();
    batch
        .entities
        .retain(|entity| seen.insert(entity.key.clone()));
}

fn select_iocs(extracted: &PcapIocs, selection: &PcapPromoteSelection) -> PcapIocs {
    let empty = selection.ips.is_empty()
        && selection.domains.is_empty()
        && selection.tls_snis.is_empty()
        && selection.ja3_hashes.is_empty()
        && selection.http_hosts.is_empty();
    if empty {
        return extracted.clone();
    }
    PcapIocs {
        ips: intersect_sorted(&extracted.ips, &selection.ips),
        domains: intersect_sorted(&extracted.domains, &selection.domains),
        tls_snis: intersect_sorted(&extracted.tls_snis, &selection.tls_snis),
        ja3_hashes: intersect_sorted(&extracted.ja3_hashes, &selection.ja3_hashes),
        http_hosts: intersect_sorted(&extracted.http_hosts, &selection.http_hosts),
        user_agents: Vec::new(),
    }
}

fn intersect_sorted(extracted: &[String], selected: &[String]) -> Vec<String> {
    let want: BTreeSet<String> = selected
        .iter()
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| !value.is_empty())
        .collect();
    extracted
        .iter()
        .filter(|value| want.contains(&value.to_ascii_lowercase()))
        .cloned()
        .collect()
}

struct ParsedCapture {
    format: String,
    packets: Vec<PcapPacket>,
    packet_count: u64,
    truncated: bool,
    warnings: Vec<String>,
}

struct RawFrame<'a> {
    timestamp_ms: i64,
    captured: &'a [u8],
    original_len: u32,
    linktype: u32,
}

fn parse_capture(bytes: &[u8]) -> Result<ParsedCapture, PcapError> {
    if bytes.len() >= 4
        && bytes[0] == 0x0a
        && bytes[1] == 0x0d
        && bytes[2] == 0x0d
        && bytes[3] == 0x0a
    {
        parse_pcapng(bytes)
    } else {
        parse_classic_pcap(bytes)
    }
}

fn parse_classic_pcap(bytes: &[u8]) -> Result<ParsedCapture, PcapError> {
    if bytes.len() < 24 {
        return Err(PcapError::new("classic PCAP global header is truncated"));
    }
    let magic = read_u32_le(bytes, 0).unwrap_or(0);
    let (endian, nanos) = match magic {
        0xa1b2_c3d4 => (Endian::Little, false),
        0xd4c3_b2a1 => (Endian::Big, false),
        0xa1b2_3c4d => (Endian::Little, true),
        0x4d3c_b2a1 => (Endian::Big, true),
        _ => {
            return Err(PcapError::new(
                "unrecognized capture magic; expected PCAP or PCAPNG",
            ));
        }
    };
    let linktype = read_u32(bytes, 20, endian).unwrap_or(LINKTYPE_ETHERNET);
    let mut offset = 24usize;
    let mut frames = Vec::new();
    let mut warnings = Vec::new();
    let mut truncated = false;
    let mut packet_count = 0u64;
    while offset.saturating_add(16) <= bytes.len() {
        if frames.len() >= MAX_PCAP_PACKETS {
            truncated = true;
            break;
        }
        let ts_sec = read_u32(bytes, offset, endian).unwrap_or(0);
        let ts_frac = read_u32(bytes, offset.saturating_add(4), endian).unwrap_or(0);
        let incl_len = read_u32(bytes, offset.saturating_add(8), endian).unwrap_or(0) as usize;
        let orig_len = read_u32(bytes, offset.saturating_add(12), endian).unwrap_or(0);
        offset = offset.saturating_add(16);
        packet_count = packet_count.saturating_add(1);
        let payload_end = offset.checked_add(incl_len);
        if incl_len > MAX_PCAP_BYTES || payload_end.is_none_or(|end| end > bytes.len()) {
            warnings.push(format!(
                "packet {packet_count} is truncated or has an impossible length"
            ));
            let available = bytes.len().saturating_sub(offset);
            let take = available.min(incl_len);
            let captured = slice_bytes(bytes, offset, take).unwrap_or(&[]);
            frames.push(RawFrame {
                timestamp_ms: timestamp_ms(ts_sec, ts_frac, nanos),
                captured,
                original_len: orig_len,
                linktype,
            });
            break;
        }
        let captured = slice_bytes(bytes, offset, incl_len).unwrap_or(&[]);
        frames.push(RawFrame {
            timestamp_ms: timestamp_ms(ts_sec, ts_frac, nanos),
            captured,
            original_len: orig_len,
            linktype,
        });
        offset = offset.saturating_add(incl_len);
    }
    if offset < bytes.len() && !truncated && frames.len() < MAX_PCAP_PACKETS {
        warnings.push("trailing bytes after the last complete packet header".to_string());
    }
    let packets = dissect_frames(&frames);
    Ok(ParsedCapture {
        format: if nanos {
            "pcap-ns".to_string()
        } else {
            "pcap".to_string()
        },
        packets,
        packet_count,
        truncated,
        warnings,
    })
}

fn parse_pcapng(bytes: &[u8]) -> Result<ParsedCapture, PcapError> {
    let mut offset = 0usize;
    let mut endian = Endian::Little;
    let mut interfaces: Vec<PcapngIface> = Vec::new();
    let mut frames = Vec::new();
    let mut warnings = Vec::new();
    let mut truncated = false;
    let mut packet_count = 0u64;
    let mut saw_shb = false;
    let mut interface_cap_warned = false;
    while offset.saturating_add(12) <= bytes.len() {
        if frames.len() >= MAX_PCAP_PACKETS {
            truncated = true;
            break;
        }
        let block_type_le = read_u32_le(bytes, offset).unwrap_or(0);
        if block_type_le == 0x0a0d_0d0a {
            // Section Header Block: byte-order magic sits at offset+8.
            let bom_le = read_u32_le(bytes, offset.saturating_add(8)).unwrap_or(0);
            endian = if bom_le == 0x1a2b_3c4d {
                Endian::Little
            } else if bom_le == 0x4d3c_2b1a {
                Endian::Big
            } else {
                return Err(PcapError::new(
                    "PCAPNG section header has an invalid byte-order magic",
                ));
            };
            saw_shb = true;
            interfaces.clear();
        }
        if !saw_shb {
            return Err(PcapError::new(
                "PCAPNG capture is missing a Section Header Block",
            ));
        }
        let block_type = read_u32(bytes, offset, endian).unwrap_or(0);
        let block_len = read_u32(bytes, offset.saturating_add(4), endian).unwrap_or(0) as usize;
        if block_len < 12 || block_len % 4 != 0 {
            warnings.push(format!(
                "PCAPNG block at offset {offset} has an invalid length"
            ));
            break;
        }
        let Some(block_end) = offset.checked_add(block_len) else {
            warnings.push("PCAPNG block length overflowed".to_string());
            break;
        };
        if block_end > bytes.len() {
            warnings.push("PCAPNG block is truncated".to_string());
            break;
        }
        let body_start = offset.saturating_add(8);
        let body_end = block_end.saturating_sub(4);
        let body = bytes.get(body_start..body_end).unwrap_or(&[]);
        match block_type {
            0x0a0d_0d0a => {}
            0x0000_0001 => {
                if interfaces.len() >= MAX_PCAPNG_INTERFACES {
                    if !interface_cap_warned {
                        warnings.push(format!(
                            "PCAPNG interface cap reached at {MAX_PCAPNG_INTERFACES}; remaining Interface Description Blocks were ignored"
                        ));
                        interface_cap_warned = true;
                    }
                } else if let Some(iface) = parse_idb(body, endian) {
                    interfaces.push(iface);
                } else {
                    warnings.push("Interface Description Block is truncated".to_string());
                    interfaces.push(PcapngIface {
                        linktype: LINKTYPE_ETHERNET,
                        ts_resol: 6,
                    });
                }
            }
            0x0000_0006 => {
                packet_count += 1;
                if let Some(frame) = parse_epb(body, endian, &interfaces, bytes, offset) {
                    frames.push(frame);
                } else {
                    warnings.push(format!("Enhanced Packet Block {packet_count} is malformed"));
                }
            }
            0x0000_0003 => {
                packet_count += 1;
                if let Some(frame) = parse_spb(body, endian, &interfaces) {
                    frames.push(frame);
                } else {
                    warnings.push(format!("Simple Packet Block {packet_count} is malformed"));
                }
            }
            _ => {}
        }
        offset = block_end;
    }
    if !saw_shb {
        return Err(PcapError::new(
            "PCAPNG capture is missing a Section Header Block",
        ));
    }
    let packets = dissect_frames_owned(&frames);
    Ok(ParsedCapture {
        format: "pcapng".to_string(),
        packets,
        packet_count,
        truncated,
        warnings,
    })
}

#[derive(Clone, Copy)]
struct PcapngIface {
    linktype: u32,
    ts_resol: u8,
}

struct OwnedFrame {
    timestamp_ms: i64,
    captured: Vec<u8>,
    original_len: u32,
    linktype: u32,
}

fn parse_idb(body: &[u8], endian: Endian) -> Option<PcapngIface> {
    let linktype = u32::from(read_u16(body, 0, endian)?);
    let mut ts_resol = 6u8;
    let mut opt = 8usize;
    while opt.saturating_add(4) <= body.len() {
        let code = read_u16(body, opt, endian)?;
        let len = read_u16(body, opt.saturating_add(2), endian)? as usize;
        if code == 0 {
            break;
        }
        if code == 9
            && let Some(value) = body.get(opt.saturating_add(4))
        {
            ts_resol = *value;
        }
        let padded = len.div_ceil(4) * 4;
        opt = opt.checked_add(4 + padded)?;
    }
    Some(PcapngIface { linktype, ts_resol })
}

fn parse_epb(
    body: &[u8],
    endian: Endian,
    interfaces: &[PcapngIface],
    _file: &[u8],
    _block_off: usize,
) -> Option<OwnedFrame> {
    let iface_id = read_u32(body, 0, endian)? as usize;
    let ts_high = read_u32(body, 4, endian)?;
    let ts_low = read_u32(body, 8, endian)?;
    let cap_len = read_u32(body, 12, endian)? as usize;
    let orig_len = read_u32(body, 16, endian)?;
    let data = slice_bytes(body, 20, cap_len)?;
    let iface = interfaces.get(iface_id).copied().unwrap_or(PcapngIface {
        linktype: LINKTYPE_ETHERNET,
        ts_resol: 6,
    });
    let ticks = (u64::from(ts_high) << 32) | u64::from(ts_low);
    Some(OwnedFrame {
        timestamp_ms: pcapng_timestamp_ms(ticks, iface.ts_resol),
        captured: data.to_vec(),
        original_len: orig_len,
        linktype: iface.linktype,
    })
}

fn parse_spb(body: &[u8], endian: Endian, interfaces: &[PcapngIface]) -> Option<OwnedFrame> {
    let orig_len = read_u32(body, 0, endian)?;
    let data = body.get(4..)?;
    let iface = interfaces.first().copied().unwrap_or(PcapngIface {
        linktype: LINKTYPE_ETHERNET,
        ts_resol: 6,
    });
    Some(OwnedFrame {
        timestamp_ms: 0,
        captured: data.to_vec(),
        original_len: orig_len,
        linktype: iface.linktype,
    })
}

fn dissect_frames(frames: &[RawFrame<'_>]) -> Vec<PcapPacket> {
    frames
        .iter()
        .enumerate()
        .map(|(index, frame)| {
            dissect_packet(
                (index as u32) + 1,
                frame.timestamp_ms,
                frame.captured,
                frame.original_len,
                frame.linktype,
            )
        })
        .collect()
}

fn dissect_frames_owned(frames: &[OwnedFrame]) -> Vec<PcapPacket> {
    frames
        .iter()
        .enumerate()
        .map(|(index, frame)| {
            dissect_packet(
                (index as u32) + 1,
                frame.timestamp_ms,
                &frame.captured,
                frame.original_len,
                frame.linktype,
            )
        })
        .collect()
}

fn dissect_packet(
    number: u32,
    timestamp_ms: i64,
    captured: &[u8],
    original_len: u32,
    linktype: u32,
) -> PcapPacket {
    let mut ctx = DissectCtx::new(number, timestamp_ms, captured, original_len);
    match linktype {
        LINKTYPE_ETHERNET => decode_ethernet(&mut ctx, captured),
        LINKTYPE_LINUX_SLL => decode_linux_sll(&mut ctx, captured),
        LINKTYPE_RAW => decode_raw_ip(&mut ctx, captured),
        LINKTYPE_NULL | LINKTYPE_LOOP => decode_loopback(&mut ctx, captured),
        other => {
            ctx.warn(format!("unsupported link type {other}"));
            ctx.protocol = "DATA".to_string();
            ctx.info = format!("Unsupported link type {other}");
            ctx.push_layer(
                "Frame",
                vec![
                    field("linktype", other.to_string()),
                    field("len", captured.len().to_string()),
                ],
            );
        }
    }
    ctx.finish()
}

struct DissectCtx<'a> {
    number: u32,
    timestamp_ms: i64,
    captured: &'a [u8],
    original_len: u32,
    layers: Vec<PcapLayer>,
    protocol: String,
    info: String,
    src: String,
    dst: String,
    src_ip: Option<String>,
    dst_ip: Option<String>,
    src_port: Option<u16>,
    dst_port: Option<u16>,
    dns_qname: Option<String>,
    tls_sni: Option<String>,
    tls_ja3: Option<String>,
    http_host: Option<String>,
    http_user_agent: Option<String>,
    l7_protocols: Vec<String>,
    warning: Option<String>,
}

impl<'a> DissectCtx<'a> {
    fn new(number: u32, timestamp_ms: i64, captured: &'a [u8], original_len: u32) -> Self {
        Self {
            number,
            timestamp_ms,
            captured,
            original_len,
            layers: Vec::new(),
            protocol: "FRAME".to_string(),
            info: String::new(),
            src: String::new(),
            dst: String::new(),
            src_ip: None,
            dst_ip: None,
            src_port: None,
            dst_port: None,
            dns_qname: None,
            tls_sni: None,
            tls_ja3: None,
            http_host: None,
            http_user_agent: None,
            l7_protocols: Vec::new(),
            warning: None,
        }
    }

    fn warn(&mut self, message: impl Into<String>) {
        if self.warning.is_none() {
            self.warning = Some(message.into());
        }
    }

    fn push_layer(&mut self, name: &str, fields: Vec<PcapField>) {
        self.layers.push(PcapLayer {
            name: name.to_string(),
            fields,
        });
    }

    fn finish(self) -> PcapPacket {
        let hex_len = self.captured.len().min(MAX_PCAP_HEX_BYTES);
        let hex_slice = self.captured.get(..hex_len).unwrap_or(self.captured);
        PcapPacket {
            number: self.number,
            timestamp_ms: self.timestamp_ms,
            time_label: format_time_label(self.timestamp_ms),
            src: if self.src.is_empty() {
                "—".to_string()
            } else {
                self.src
            },
            dst: if self.dst.is_empty() {
                "—".to_string()
            } else {
                self.dst
            },
            protocol: self.protocol,
            length: if self.original_len == 0 {
                self.captured.len() as u32
            } else {
                self.original_len
            },
            captured_length: self.captured.len() as u32,
            info: if self.info.is_empty() {
                format!("{} bytes", self.captured.len())
            } else {
                self.info
            },
            layers: self.layers,
            hex: hex_encode(hex_slice),
            ascii: ascii_encode(hex_slice),
            warning: self.warning,
            src_ip: self.src_ip,
            dst_ip: self.dst_ip,
            src_port: self.src_port,
            dst_port: self.dst_port,
            dns_qname: self.dns_qname,
            tls_sni: self.tls_sni,
            tls_ja3: self.tls_ja3,
            http_host: self.http_host,
            http_user_agent: self.http_user_agent,
            l7_protocols: self.l7_protocols,
        }
    }
}

fn decode_ethernet(ctx: &mut DissectCtx<'_>, data: &[u8]) {
    if data.len() < 14 {
        ctx.warn("Ethernet header truncated");
        ctx.protocol = "ETH".to_string();
        ctx.info = "Truncated Ethernet frame".to_string();
        ctx.push_layer("Ethernet", vec![field("truncated", "true")]);
        return;
    }
    let dst = mac_str(data.get(0..6).unwrap_or(&[]));
    let src = mac_str(data.get(6..12).unwrap_or(&[]));
    let mut ethertype = read_u16_be(data, 12).unwrap_or(0);
    let mut payload_off = 14usize;
    ctx.src = src.clone();
    ctx.dst = dst.clone();
    ctx.push_layer(
        "Ethernet II",
        vec![
            field("dst", dst),
            field("src", src),
            field("ethertype", format!("0x{ethertype:04x}")),
        ],
    );
    ctx.protocol = "ETH".to_string();
    if ethertype == ETHERTYPE_VLAN || ethertype == ETHERTYPE_QINQ {
        if data.len() < payload_off + 4 {
            ctx.warn("VLAN tag truncated");
            return;
        }
        let tci = read_u16_be(data, payload_off).unwrap_or(0);
        ethertype = read_u16_be(data, payload_off + 2).unwrap_or(0);
        payload_off += 4;
        ctx.push_layer(
            "802.1Q VLAN",
            vec![
                field("id", (tci & 0x0fff).to_string()),
                field("ethertype", format!("0x{ethertype:04x}")),
            ],
        );
        ctx.protocol = "VLAN".to_string();
    }
    let payload = data.get(payload_off..).unwrap_or(&[]);
    decode_ethertype(ctx, ethertype, payload);
}

fn decode_linux_sll(ctx: &mut DissectCtx<'_>, data: &[u8]) {
    if data.len() < 16 {
        ctx.warn("Linux SLL header truncated");
        ctx.protocol = "SLL".to_string();
        return;
    }
    let ethertype = read_u16_be(data, 14).unwrap_or(0);
    ctx.push_layer(
        "Linux cooked",
        vec![field("ethertype", format!("0x{ethertype:04x}"))],
    );
    ctx.protocol = "SLL".to_string();
    decode_ethertype(ctx, ethertype, data.get(16..).unwrap_or(&[]));
}

fn decode_raw_ip(ctx: &mut DissectCtx<'_>, data: &[u8]) {
    ctx.push_layer("Raw IP", vec![field("len", data.len().to_string())]);
    decode_ip(ctx, data);
}

fn decode_loopback(ctx: &mut DissectCtx<'_>, data: &[u8]) {
    if data.len() < 4 {
        ctx.warn("loopback header truncated");
        return;
    }
    let family = read_u32_le(data, 0).unwrap_or(0);
    ctx.push_layer("Loopback", vec![field("family", family.to_string())]);
    let payload = data.get(4..).unwrap_or(&[]);
    match family {
        2 => decode_ipv4(ctx, payload),
        24 | 28 | 30 => decode_ipv6(ctx, payload),
        _ => decode_ip(ctx, payload),
    }
}

fn decode_ethertype(ctx: &mut DissectCtx<'_>, ethertype: u16, payload: &[u8]) {
    match ethertype {
        ETHERTYPE_IPV4 => decode_ipv4(ctx, payload),
        ETHERTYPE_IPV6 => decode_ipv6(ctx, payload),
        ETHERTYPE_ARP => decode_arp(ctx, payload),
        _ => {
            ctx.info = format!("Ethertype 0x{ethertype:04x}");
        }
    }
}

fn decode_ip(ctx: &mut DissectCtx<'_>, data: &[u8]) {
    let version = data.first().copied().unwrap_or(0) >> 4;
    match version {
        4 => decode_ipv4(ctx, data),
        6 => decode_ipv6(ctx, data),
        _ => ctx.warn("raw IP version is not 4 or 6"),
    }
}

fn decode_ipv4(ctx: &mut DissectCtx<'_>, data: &[u8]) {
    if data.len() < 20 {
        ctx.warn("IPv4 header truncated");
        ctx.protocol = "IPv4".to_string();
        ctx.info = "Truncated IPv4".to_string();
        return;
    }
    let ihl = usize::from(data[0] & 0x0f) * 4;
    if ihl < 20 || data.len() < ihl {
        ctx.warn("IPv4 IHL is invalid");
        ctx.protocol = "IPv4".to_string();
        return;
    }
    let proto = data[9];
    let src = Ipv4Addr::new(data[12], data[13], data[14], data[15]).to_string();
    let dst = Ipv4Addr::new(data[16], data[17], data[18], data[19]).to_string();
    ctx.src_ip = Some(src.clone());
    ctx.dst_ip = Some(dst.clone());
    ctx.src = src.clone();
    ctx.dst = dst.clone();
    ctx.protocol = "IPv4".to_string();
    ctx.push_layer(
        "IPv4",
        vec![
            field("src", src),
            field("dst", dst),
            field("proto", proto.to_string()),
            field("ttl", data[8].to_string()),
            field("len", read_u16_be(data, 2).unwrap_or(0).to_string()),
        ],
    );
    decode_l4(ctx, proto, data.get(ihl..).unwrap_or(&[]));
}

fn decode_ipv6(ctx: &mut DissectCtx<'_>, data: &[u8]) {
    if data.len() < 40 {
        ctx.warn("IPv6 header truncated");
        ctx.protocol = "IPv6".to_string();
        ctx.info = "Truncated IPv6".to_string();
        return;
    }
    let mut src_octets = [0u8; 16];
    let mut dst_octets = [0u8; 16];
    src_octets.copy_from_slice(data.get(8..24).unwrap_or(&[0; 16]));
    dst_octets.copy_from_slice(data.get(24..40).unwrap_or(&[0; 16]));
    let src = Ipv6Addr::from(src_octets).to_string();
    let dst = Ipv6Addr::from(dst_octets).to_string();
    let next = data[6];
    ctx.src_ip = Some(src.clone());
    ctx.dst_ip = Some(dst.clone());
    ctx.src = src.clone();
    ctx.dst = dst.clone();
    ctx.protocol = "IPv6".to_string();
    ctx.push_layer(
        "IPv6",
        vec![
            field("src", src),
            field("dst", dst),
            field("next", next.to_string()),
            field("hop_limit", data[7].to_string()),
        ],
    );
    decode_l4(ctx, next, data.get(40..).unwrap_or(&[]));
}

fn decode_arp(ctx: &mut DissectCtx<'_>, data: &[u8]) {
    ctx.protocol = "ARP".to_string();
    if data.len() < 28 {
        ctx.warn("ARP packet truncated");
        ctx.info = "Truncated ARP".to_string();
        ctx.push_layer("ARP", vec![field("truncated", "true")]);
        return;
    }
    let oper = read_u16_be(data, 6).unwrap_or(0);
    let sha = mac_str(data.get(8..14).unwrap_or(&[]));
    let spa = Ipv4Addr::new(data[14], data[15], data[16], data[17]).to_string();
    let tha = mac_str(data.get(18..24).unwrap_or(&[]));
    let tpa = Ipv4Addr::new(data[24], data[25], data[26], data[27]).to_string();
    ctx.src = spa.clone();
    ctx.dst = tpa.clone();
    ctx.src_ip = Some(spa.clone());
    ctx.dst_ip = Some(tpa.clone());
    ctx.info = if oper == 1 {
        format!("Who has {tpa}? Tell {spa}")
    } else {
        format!("{spa} is at {sha}")
    };
    ctx.push_layer(
        "ARP",
        vec![
            field("opcode", oper.to_string()),
            field("sender_mac", sha),
            field("sender_ip", spa),
            field("target_mac", tha),
            field("target_ip", tpa),
        ],
    );
}

fn decode_l4(ctx: &mut DissectCtx<'_>, proto: u8, data: &[u8]) {
    match proto {
        IPPROTO_TCP => decode_tcp(ctx, data),
        IPPROTO_UDP => decode_udp(ctx, data),
        IPPROTO_ICMP => decode_icmp(ctx, data, false),
        IPPROTO_ICMPV6 => decode_icmp(ctx, data, true),
        _ => {
            ctx.info = format!("IP proto {proto}");
        }
    }
}

fn decode_tcp(ctx: &mut DissectCtx<'_>, data: &[u8]) {
    if data.len() < 20 {
        ctx.warn("TCP header truncated");
        ctx.protocol = "TCP".to_string();
        ctx.info = "Truncated TCP".to_string();
        return;
    }
    let src_port = read_u16_be(data, 0).unwrap_or(0);
    let dst_port = read_u16_be(data, 2).unwrap_or(0);
    let seq = read_u32_be(data, 4).unwrap_or(0);
    let ack = read_u32_be(data, 8).unwrap_or(0);
    let data_off = usize::from(data[12] >> 4) * 4;
    let flags = data[13];
    ctx.src_port = Some(src_port);
    ctx.dst_port = Some(dst_port);
    ctx.src = format!("{}:{src_port}", ctx.src_ip.clone().unwrap_or_default());
    ctx.dst = format!("{}:{dst_port}", ctx.dst_ip.clone().unwrap_or_default());
    ctx.protocol = "TCP".to_string();
    let flag_str = tcp_flags(flags);
    ctx.info = format!("{src_port} → {dst_port} [{flag_str}] Seq={seq} Ack={ack}");
    ctx.push_layer(
        "TCP",
        vec![
            field("src_port", src_port.to_string()),
            field("dst_port", dst_port.to_string()),
            field("seq", seq.to_string()),
            field("ack", ack.to_string()),
            field("flags", flag_str),
        ],
    );
    if data_off < 20 || data.len() < data_off {
        ctx.warn("TCP data offset is invalid");
        return;
    }
    decode_l7(ctx, src_port, dst_port, data.get(data_off..).unwrap_or(&[]));
}

fn decode_udp(ctx: &mut DissectCtx<'_>, data: &[u8]) {
    if data.len() < 8 {
        ctx.warn("UDP header truncated");
        ctx.protocol = "UDP".to_string();
        ctx.info = "Truncated UDP".to_string();
        return;
    }
    let src_port = read_u16_be(data, 0).unwrap_or(0);
    let dst_port = read_u16_be(data, 2).unwrap_or(0);
    let len = read_u16_be(data, 4).unwrap_or(0);
    ctx.src_port = Some(src_port);
    ctx.dst_port = Some(dst_port);
    ctx.src = format!("{}:{src_port}", ctx.src_ip.clone().unwrap_or_default());
    ctx.dst = format!("{}:{dst_port}", ctx.dst_ip.clone().unwrap_or_default());
    ctx.protocol = "UDP".to_string();
    ctx.info = format!("{src_port} → {dst_port} Len={len}");
    ctx.push_layer(
        "UDP",
        vec![
            field("src_port", src_port.to_string()),
            field("dst_port", dst_port.to_string()),
            field("len", len.to_string()),
        ],
    );
    decode_l7(ctx, src_port, dst_port, data.get(8..).unwrap_or(&[]));
}

fn decode_icmp(ctx: &mut DissectCtx<'_>, data: &[u8], v6: bool) {
    ctx.protocol = if v6 {
        "ICMPv6".to_string()
    } else {
        "ICMP".to_string()
    };
    if data.len() < 4 {
        ctx.warn("ICMP header truncated");
        ctx.info = "Truncated ICMP".to_string();
        return;
    }
    let icmp_type = data[0];
    let code = data[1];
    ctx.info = format!("Type={icmp_type} Code={code}");
    ctx.push_layer(
        if v6 { "ICMPv6" } else { "ICMP" },
        vec![
            field("type", icmp_type.to_string()),
            field("code", code.to_string()),
        ],
    );
}

fn decode_l7(ctx: &mut DissectCtx<'_>, src_port: u16, dst_port: u16, payload: &[u8]) {
    if payload.is_empty() {
        return;
    }
    if src_port == 53 || dst_port == 53 {
        decode_dns(ctx, payload);
        return;
    }
    if looks_like_tls(payload) {
        decode_tls(ctx, payload);
        return;
    }
    if looks_like_http(payload) {
        decode_http(ctx, payload);
    }
}

fn decode_dns(ctx: &mut DissectCtx<'_>, payload: &[u8]) {
    if payload.len() < 12 {
        ctx.warn("DNS header truncated");
        return;
    }
    let txid = read_u16_be(payload, 0).unwrap_or(0);
    let flags = read_u16_be(payload, 2).unwrap_or(0);
    let qr = flags & 0x8000 != 0;
    let rcode = flags & 0x000f;
    let qd = read_u16_be(payload, 4).unwrap_or(0);
    let an = read_u16_be(payload, 6).unwrap_or(0);
    let mut offset = 12usize;
    let mut qname = String::new();
    let mut qtype = 0u16;
    if qd > 0 {
        match parse_dns_name(payload, &mut offset) {
            Ok(name) => qname = name,
            Err(message) => ctx.warn(message),
        }
        qtype = read_u16_be(payload, offset).unwrap_or(0);
        offset = offset.saturating_add(4);
    }
    let mut answers = Vec::new();
    for _ in 0..an.min(32) {
        if offset >= payload.len() {
            break;
        }
        let name = parse_dns_name(payload, &mut offset).unwrap_or_default();
        let atype = read_u16_be(payload, offset).unwrap_or(0);
        let rdlen = read_u16_be(payload, offset.saturating_add(8)).unwrap_or(0) as usize;
        offset = offset.saturating_add(10);
        let rdata = slice_bytes(payload, offset, rdlen).unwrap_or(&[]);
        answers.push(format_dns_answer(&name, atype, rdata));
        offset = offset.saturating_add(rdlen);
    }
    let tunnel = dns_tunnel_flag(&qname);
    ctx.protocol = "DNS".to_string();
    ctx.dns_qname = if qname.is_empty() {
        None
    } else {
        Some(qname.clone())
    };
    ctx.l7_protocols.push("dns".to_string());
    let qtype_name = dns_qtype_name(qtype);
    let rcode_name = dns_rcode_name(rcode);
    ctx.info = if qr {
        format!("DNS response {rcode_name} {qname} {qtype_name}")
    } else {
        format!("DNS query {qname} {qtype_name}")
    };
    if tunnel {
        ctx.info.push_str(" [tunnel?]");
    }
    let mut fields = vec![
        field("txid", format!("0x{txid:04x}")),
        field("qr", if qr { "response" } else { "query" }),
        field("qname", qname),
        field("qtype", qtype_name),
        field("rcode", rcode_name),
        field("answers", answers.join("; ")),
        field("tunnel_heuristic", if tunnel { "flagged" } else { "clear" }),
    ];
    if tunnel {
        fields.push(field("entropy_flag", "true"));
    }
    ctx.push_layer("DNS", fields);
}

fn decode_tls(ctx: &mut DissectCtx<'_>, payload: &[u8]) {
    if payload.len() < 5 {
        ctx.warn("TLS record truncated");
        return;
    }
    let content_type = payload[0];
    let version = read_u16_be(payload, 1).unwrap_or(0);
    let rec_len = read_u16_be(payload, 3).unwrap_or(0) as usize;
    let body = payload
        .get(5..5 + rec_len.min(payload.len().saturating_sub(5)))
        .unwrap_or(&[]);
    ctx.protocol = "TLS".to_string();
    ctx.l7_protocols.push("tls".to_string());
    if content_type != 22 || body.is_empty() {
        ctx.info = format!(
            "TLS record type={content_type} ver={}",
            tls_version_name(version)
        );
        ctx.push_layer(
            "TLS",
            vec![
                field("content_type", content_type.to_string()),
                field("version", tls_version_name(version)),
            ],
        );
        return;
    }
    let hs_type = body[0];
    if hs_type == 1 {
        decode_client_hello(ctx, version, body);
    } else if hs_type == 2 {
        decode_server_hello(ctx, version, body);
    } else {
        ctx.info = format!("TLS handshake type={hs_type}");
        ctx.push_layer(
            "TLS",
            vec![
                field("handshake", hs_type.to_string()),
                field("version", tls_version_name(version)),
            ],
        );
    }
}

fn decode_client_hello(ctx: &mut DissectCtx<'_>, record_version: u16, body: &[u8]) {
    if body.len() < 38 {
        ctx.warn("TLS ClientHello truncated");
        ctx.info = "Truncated TLS ClientHello".to_string();
        return;
    }
    let hello_version = read_u16_be(body, 4).unwrap_or(record_version);
    let mut offset = 38usize; // type(1)+len(3)+ver(2)+random(32)
    let session_len = body.get(offset).copied().unwrap_or(0) as usize;
    offset = offset.saturating_add(1 + session_len);
    let cipher_len = read_u16_be(body, offset).unwrap_or(0) as usize;
    offset = offset.saturating_add(2);
    let cipher_bytes = slice_bytes(body, offset, cipher_len).unwrap_or(&[]);
    let mut ciphers = Vec::new();
    let mut i = 0usize;
    while i + 1 < cipher_bytes.len() && ciphers.len() < MAX_TLS_CIPHERS {
        if let Some(cs) = read_u16_be(cipher_bytes, i) {
            ciphers.push(cs);
        }
        i += 2;
    }
    offset = offset.saturating_add(cipher_len);
    let comp_len = body.get(offset).copied().unwrap_or(0) as usize;
    offset = offset.saturating_add(1 + comp_len);
    let ext_len = read_u16_be(body, offset).unwrap_or(0) as usize;
    offset = offset.saturating_add(2);
    let ext_bytes = slice_bytes(body, offset, ext_len).unwrap_or(&[]);
    let parsed = parse_tls_extensions(ext_bytes);
    let ja3 = ja3_fingerprint(hello_version, &ciphers, &parsed);
    ctx.tls_sni = parsed.sni.clone();
    ctx.tls_ja3 = Some(ja3.clone());
    let sni_label = parsed.sni.clone().unwrap_or_else(|| "—".to_string());
    ctx.info = format!("Client Hello SNI={sni_label} JA3={ja3}");
    ctx.push_layer(
        "TLS ClientHello",
        vec![
            field("version", tls_version_name(hello_version)),
            field("sni", sni_label),
            field(
                "cipher_suites",
                ciphers
                    .iter()
                    .map(|cs| format!("0x{cs:04x}"))
                    .collect::<Vec<_>>()
                    .join(","),
            ),
            field("alpn", parsed.alpn.join(",")),
            field("ja3", ja3),
        ],
    );
}

fn decode_server_hello(ctx: &mut DissectCtx<'_>, record_version: u16, body: &[u8]) {
    if body.len() < 38 {
        ctx.warn("TLS ServerHello truncated");
        return;
    }
    let hello_version = read_u16_be(body, 4).unwrap_or(record_version);
    let mut offset = 38usize;
    let session_len = body.get(offset).copied().unwrap_or(0) as usize;
    offset = offset.saturating_add(1 + session_len);
    let cipher = read_u16_be(body, offset).unwrap_or(0);
    ctx.info = format!(
        "Server Hello {} cipher=0x{cipher:04x}",
        tls_version_name(hello_version)
    );
    ctx.push_layer(
        "TLS ServerHello",
        vec![
            field("version", tls_version_name(hello_version)),
            field("cipher", format!("0x{cipher:04x}")),
        ],
    );
}

struct TlsExtensions {
    sni: Option<String>,
    alpn: Vec<String>,
    types: Vec<u16>,
    groups: Vec<u16>,
    formats: Vec<u8>,
}

fn parse_tls_extensions(data: &[u8]) -> TlsExtensions {
    let mut parsed = TlsExtensions {
        sni: None,
        alpn: Vec::new(),
        types: Vec::new(),
        groups: Vec::new(),
        formats: Vec::new(),
    };
    let mut offset = 0usize;
    while offset.saturating_add(4) <= data.len() && parsed.types.len() < MAX_TLS_EXTENSIONS {
        let ext_type = match read_u16_be(data, offset) {
            Some(value) => value,
            None => break,
        };
        let ext_len = match read_u16_be(data, offset.saturating_add(2)) {
            Some(value) => value as usize,
            None => break,
        };
        offset = offset.saturating_add(4);
        let body = slice_bytes(data, offset, ext_len).unwrap_or(&[]);
        parsed.types.push(ext_type);
        match ext_type {
            0 => parsed.sni = parse_sni(body),
            10 => parsed.groups = parse_u16_list(body),
            11 => parsed.formats = body.get(1..).unwrap_or(&[]).to_vec(),
            16 => parsed.alpn = parse_alpn(body),
            _ => {}
        }
        offset = offset.saturating_add(ext_len);
    }
    parsed
}

fn parse_sni(body: &[u8]) -> Option<String> {
    if body.len() < 5 {
        return None;
    }
    let name_type = body[2];
    let name_len = read_u16_be(body, 3)? as usize;
    if name_type != 0 {
        return None;
    }
    let name = slice_bytes(body, 5, name_len)?;
    std::str::from_utf8(name)
        .ok()
        .map(|value| value.trim().trim_end_matches('.').to_ascii_lowercase())
}

fn parse_alpn(body: &[u8]) -> Vec<String> {
    let mut names = Vec::new();
    let mut offset = 2usize;
    while offset < body.len() && names.len() < 16 {
        let len = body.get(offset).copied().unwrap_or(0) as usize;
        offset += 1;
        if let Some(slice) = slice_bytes(body, offset, len)
            && let Ok(text) = std::str::from_utf8(slice)
        {
            names.push(text.to_string());
        }
        offset = offset.saturating_add(len);
    }
    names
}

fn parse_u16_list(body: &[u8]) -> Vec<u16> {
    let mut values = Vec::new();
    let list = if body.len() >= 2 {
        body.get(2..).unwrap_or(&[])
    } else {
        body
    };
    let mut i = 0usize;
    while i + 1 < list.len() && values.len() < 64 {
        if let Some(value) = read_u16_be(list, i) {
            values.push(value);
        }
        i += 2;
    }
    values
}

fn ja3_fingerprint(version: u16, ciphers: &[u16], ext: &TlsExtensions) -> String {
    let cipher_part = join_u16(ciphers.iter().copied().filter(|value| !is_grease(*value)));
    let ext_part = join_u16(ext.types.iter().copied().filter(|value| !is_grease(*value)));
    let group_part = join_u16(
        ext.groups
            .iter()
            .copied()
            .filter(|value| !is_grease(*value)),
    );
    let format_part = ext
        .formats
        .iter()
        .map(|value| value.to_string())
        .collect::<Vec<_>>()
        .join("-");
    let ja3 = format!("{version},{cipher_part},{ext_part},{group_part},{format_part}");
    md5_hex(ja3.as_bytes())
}

fn decode_http(ctx: &mut DissectCtx<'_>, payload: &[u8]) {
    let text = match std::str::from_utf8(payload) {
        Ok(value) => value,
        Err(_) => {
            let lossy = String::from_utf8_lossy(payload);
            decode_http_text(ctx, &lossy);
            return;
        }
    };
    decode_http_text(ctx, text);
}

fn decode_http_text(ctx: &mut DissectCtx<'_>, text: &str) {
    let mut lines = text.split("\r\n");
    let start = lines.next().unwrap_or("");
    let mut headers = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    ctx.protocol = "HTTP".to_string();
    ctx.l7_protocols.push("http".to_string());
    if let Some(rest) = start.strip_prefix("HTTP/1.") {
        let status = rest.split_whitespace().nth(1).unwrap_or("");
        let ctype = headers.get("content-type").cloned().unwrap_or_default();
        ctx.info = format!("HTTP/1.{} {status}", rest.chars().next().unwrap_or('1'));
        ctx.push_layer(
            "HTTP",
            vec![
                field("status", status.to_string()),
                field("content_type", ctype),
            ],
        );
        return;
    }
    let mut parts = start.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    let host = headers.get("host").cloned().unwrap_or_default();
    let ua = headers.get("user-agent").cloned().unwrap_or_default();
    ctx.http_host = if host.is_empty() {
        None
    } else {
        Some(host.to_ascii_lowercase())
    };
    ctx.http_user_agent = if ua.is_empty() {
        None
    } else {
        Some(ua.clone())
    };
    ctx.info = format!("{method} {path} Host={host}");
    ctx.push_layer(
        "HTTP",
        vec![
            field("method", method.to_string()),
            field("path", path.to_string()),
            field("host", host),
            field("user_agent", ua),
        ],
    );
}

fn looks_like_tls(payload: &[u8]) -> bool {
    payload.len() >= 3 && matches!(payload[0], 20..=23) && payload[1] == 0x03
}

fn looks_like_http(payload: &[u8]) -> bool {
    const METHODS: [&[u8]; 8] = [
        b"GET ",
        b"POST ",
        b"PUT ",
        b"HEAD ",
        b"DELETE ",
        b"PATCH ",
        b"OPTIONS ",
        b"HTTP/1.",
    ];
    METHODS.iter().any(|method| payload.starts_with(method))
}

fn parse_dns_name(payload: &[u8], offset: &mut usize) -> Result<String, String> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut cursor = *offset;
    let mut jumps = 0usize;
    let mut consumed = 0usize;
    loop {
        if jumps > MAX_DNS_JUMPS {
            return Err("DNS name compression loop".to_string());
        }
        let len = *payload
            .get(cursor)
            .ok_or_else(|| "DNS name truncated".to_string())?;
        if len == 0 {
            if !jumped {
                consumed += 1;
            }
            break;
        }
        if len & 0xc0 == 0xc0 {
            let next = *payload
                .get(cursor.saturating_add(1))
                .ok_or_else(|| "DNS pointer truncated".to_string())?;
            let pointer = (usize::from(len & 0x3f) << 8) | usize::from(next);
            if !jumped {
                consumed += 2;
            }
            jumped = true;
            cursor = pointer;
            jumps += 1;
            continue;
        }
        let label_len = usize::from(len);
        if label_len > MAX_DNS_LABEL {
            return Err("DNS label exceeds 63 bytes".to_string());
        }
        let start = cursor.saturating_add(1);
        let label = slice_bytes(payload, start, label_len)
            .ok_or_else(|| "DNS label truncated".to_string())?;
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        cursor = start.saturating_add(label_len);
        if !jumped {
            consumed += 1 + label_len;
        }
        if labels.iter().map(String::len).sum::<usize>() > MAX_DNS_NAME {
            return Err("DNS name exceeds 255 bytes".to_string());
        }
    }
    *offset = offset.saturating_add(consumed);
    Ok(labels.join("."))
}

fn format_dns_answer(name: &str, atype: u16, rdata: &[u8]) -> String {
    let rendered = match atype {
        1 if rdata.len() == 4 => Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]).to_string(),
        28 if rdata.len() == 16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(rdata);
            Ipv6Addr::from(octets).to_string()
        }
        5 | 2 | 12 => {
            let mut offset = 0usize;
            parse_dns_name(rdata, &mut offset).unwrap_or_else(|_| hex_encode(rdata))
        }
        16 => String::from_utf8_lossy(rdata.get(1..).unwrap_or(rdata)).to_string(),
        15 if rdata.len() > 2 => {
            let pref = read_u16_be(rdata, 0).unwrap_or(0);
            let mut offset = 2usize;
            let exchange = parse_dns_name(rdata, &mut offset).unwrap_or_default();
            format!("{pref} {exchange}")
        }
        _ => hex_encode(rdata),
    };
    format!("{name} {} {rendered}", dns_qtype_name(atype))
}

fn dns_tunnel_flag(qname: &str) -> bool {
    qname.split('.').any(|label| {
        label.len() >= DNS_TUNNEL_LABEL_LEN
            && shannon_entropy(label.as_bytes()) >= DNS_TUNNEL_ENTROPY
    })
}

fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for byte in bytes {
        counts[usize::from(*byte)] += 1;
    }
    let len = bytes.len() as f64;
    counts.iter().fold(0.0, |acc, count| {
        if *count == 0 {
            acc
        } else {
            let p = f64::from(*count) / len;
            acc - p * p.log2()
        }
    })
}

fn build_flows(packets: &[PcapPacket]) -> Vec<PcapFlow> {
    let mut map: BTreeMap<(String, u16, String, u16, String), FlowAcc> = BTreeMap::new();
    for packet in packets {
        let (Some(src_ip), Some(dst_ip), Some(src_port), Some(dst_port)) = (
            packet.src_ip.clone(),
            packet.dst_ip.clone(),
            packet.src_port,
            packet.dst_port,
        ) else {
            continue;
        };
        let dns_l7 = packet.l7_protocols.iter().any(|protocol| protocol == "dns");
        let port_53 = packet.src_port == Some(53) || packet.dst_port == Some(53);
        let proto = if packet.protocol == "UDP" || (dns_l7 && port_53) {
            "UDP".to_string()
        } else {
            "TCP".to_string()
        };
        let key = (src_ip, src_port, dst_ip, dst_port, proto);
        let entry = map.entry(key).or_insert_with(|| FlowAcc {
            packets: 0,
            bytes: 0,
            first_seen_ms: packet.timestamp_ms,
            last_seen_ms: packet.timestamp_ms,
            times: Vec::new(),
            l7: BTreeSet::new(),
        });
        entry.packets += 1;
        entry.bytes += u64::from(packet.length);
        entry.first_seen_ms = entry.first_seen_ms.min(packet.timestamp_ms);
        entry.last_seen_ms = entry.last_seen_ms.max(packet.timestamp_ms);
        entry.times.push(packet.timestamp_ms);
        for proto in &packet.l7_protocols {
            entry.l7.insert(proto.clone());
        }
    }
    let mut flows: Vec<PcapFlow> = map
        .into_iter()
        .map(|((src_ip, src_port, dst_ip, dst_port, protocol), acc)| {
            let duration_ms = acc.last_seen_ms.saturating_sub(acc.first_seen_ms);
            PcapFlow {
                src_ip,
                src_port,
                dst_ip,
                dst_port,
                protocol,
                packets: acc.packets,
                bytes: acc.bytes,
                first_seen_ms: acc.first_seen_ms,
                last_seen_ms: acc.last_seen_ms,
                duration_ms,
                l7_protocols: acc.l7.into_iter().collect(),
                beaconing_score: beaconing_score(&acc.times),
            }
        })
        .collect();
    flows.sort_by(|left, right| {
        right
            .packets
            .cmp(&left.packets)
            .then_with(|| left.src_ip.cmp(&right.src_ip))
            .then_with(|| left.dst_ip.cmp(&right.dst_ip))
            .then_with(|| left.src_port.cmp(&right.src_port))
    });
    flows
}

struct FlowAcc {
    packets: u64,
    bytes: u64,
    first_seen_ms: i64,
    last_seen_ms: i64,
    times: Vec<i64>,
    l7: BTreeSet<String>,
}

fn beaconing_score(times: &[i64]) -> f64 {
    if times.len() < BEACON_MIN_PACKETS {
        return 0.0;
    }
    let mut ordered = times.to_vec();
    ordered.sort_unstable();
    let mut intervals = Vec::new();
    for window in ordered.windows(2) {
        intervals.push((window[1] - window[0]) as f64);
    }
    if intervals.is_empty() {
        return 0.0;
    }
    let mean = intervals.iter().sum::<f64>() / intervals.len() as f64;
    if mean <= 0.0 {
        return 0.0;
    }
    let variance = intervals
        .iter()
        .map(|value| {
            let delta = value - mean;
            delta * delta
        })
        .sum::<f64>()
        / intervals.len() as f64;
    let cv = variance.sqrt() / mean;
    (1.0 - cv).clamp(0.0, 1.0)
}

fn build_hierarchy(packets: &[PcapPacket]) -> Vec<PcapProtocolRow> {
    let mut counts: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let total = packets.len().max(1) as f64;
    for packet in packets {
        let mut names = BTreeSet::new();
        for layer in &packet.layers {
            names.insert(layer.name.clone());
        }
        names.insert(packet.protocol.clone());
        for name in names {
            let entry = counts.entry(name).or_insert((0, 0));
            entry.0 += 1;
            entry.1 += u64::from(packet.length);
        }
    }
    let mut rows: Vec<PcapProtocolRow> = counts
        .into_iter()
        .map(|(protocol, (packets, bytes))| PcapProtocolRow {
            protocol,
            packets,
            bytes,
            pct: ((packets as f64) * 1000.0 / total).round() / 10.0,
        })
        .collect();
    rows.sort_by(|left, right| {
        right
            .packets
            .cmp(&left.packets)
            .then_with(|| left.protocol.cmp(&right.protocol))
    });
    rows
}

fn extract_iocs(packets: &[PcapPacket]) -> PcapIocs {
    let mut ips = BTreeSet::new();
    let mut domains = BTreeSet::new();
    let mut tls_snis = BTreeSet::new();
    let mut ja3_hashes = BTreeSet::new();
    let mut http_hosts = BTreeSet::new();
    let mut user_agents = BTreeSet::new();
    for packet in packets {
        if let Some(ip) = &packet.src_ip {
            ips.insert(ip.clone());
        }
        if let Some(ip) = &packet.dst_ip {
            ips.insert(ip.clone());
        }
        if let Some(name) = &packet.dns_qname
            && !name.is_empty()
        {
            domains.insert(name.clone());
        }
        if let Some(sni) = &packet.tls_sni {
            tls_snis.insert(sni.clone());
            domains.insert(sni.clone());
        }
        if let Some(ja3) = &packet.tls_ja3 {
            ja3_hashes.insert(ja3.clone());
        }
        if let Some(host) = &packet.http_host {
            http_hosts.insert(host.clone());
            domains.insert(host.clone());
        }
        if let Some(ua) = &packet.http_user_agent {
            user_agents.insert(ua.clone());
        }
    }
    let mut iocs = PcapIocs {
        ips: ips.into_iter().collect(),
        domains: domains.into_iter().collect(),
        tls_snis: tls_snis.into_iter().collect(),
        ja3_hashes: ja3_hashes.into_iter().collect(),
        http_hosts: http_hosts.into_iter().collect(),
        user_agents: user_agents.into_iter().collect(),
    };
    iocs.ips.sort_by_key(|value| value.clone());
    iocs.domains.sort_by_key(|value| value.clone());
    iocs.tls_snis.sort_by_key(|value| value.clone());
    iocs.ja3_hashes.sort_by_key(|value| value.clone());
    iocs.http_hosts.sort_by_key(|value| value.clone());
    iocs.user_agents.sort_by_key(|value| value.clone());
    iocs
}

#[derive(Clone, Debug)]
enum FilterExpr {
    And(Box<FilterExpr>, Box<FilterExpr>),
    Or(Box<FilterExpr>, Box<FilterExpr>),
    Not(Box<FilterExpr>),
    Protocol(String),
    Cmp {
        field: String,
        op: FilterOp,
        value: String,
    },
}

#[derive(Clone, Copy, Debug)]
enum FilterOp {
    Eq,
    Contains,
}

fn parse_display_filter(expr: &str) -> Result<FilterExpr, PcapError> {
    if expr.chars().count() > MAX_PCAP_FILTER_CHARS {
        return Err(PcapError::new(format!(
            "display filter exceeds {MAX_PCAP_FILTER_CHARS} characters"
        )));
    }
    let tokens = tokenize_filter(expr)?;
    let mut parser = FilterParser {
        tokens,
        index: 0,
        depth: 0,
    };
    let ast = parser.parse_or()?;
    if parser.index != parser.tokens.len() {
        return Err(PcapError::new("display filter has trailing tokens"));
    }
    Ok(ast)
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum FilterToken {
    Ident(String),
    String(String),
    EqEq,
    And,
    Or,
    Not,
    LParen,
    RParen,
    Contains,
}

fn tokenize_filter(expr: &str) -> Result<Vec<FilterToken>, PcapError> {
    let chars: Vec<char> = expr.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if ch.is_whitespace() {
            i += 1;
            continue;
        }
        if ch == '(' {
            tokens.push(FilterToken::LParen);
            i += 1;
            continue;
        }
        if ch == ')' {
            tokens.push(FilterToken::RParen);
            i += 1;
            continue;
        }
        if ch == '!' {
            tokens.push(FilterToken::Not);
            i += 1;
            continue;
        }
        if ch == '&' && chars.get(i + 1) == Some(&'&') {
            tokens.push(FilterToken::And);
            i += 2;
            continue;
        }
        if ch == '|' && chars.get(i + 1) == Some(&'|') {
            tokens.push(FilterToken::Or);
            i += 2;
            continue;
        }
        if ch == '=' && chars.get(i + 1) == Some(&'=') {
            tokens.push(FilterToken::EqEq);
            i += 2;
            continue;
        }
        if ch == '"' {
            i += 1;
            let mut value = String::new();
            while i < chars.len() && chars[i] != '"' {
                value.push(chars[i]);
                i += 1;
            }
            if i >= chars.len() {
                return Err(PcapError::new("unterminated string in display filter"));
            }
            i += 1;
            tokens.push(FilterToken::String(value));
            continue;
        }
        if ch.is_ascii_alphanumeric() || ch == '.' || ch == '_' || ch == ':' {
            let start = i;
            i += 1;
            while i < chars.len()
                && (chars[i].is_ascii_alphanumeric()
                    || chars[i] == '.'
                    || chars[i] == '_'
                    || chars[i] == ':'
                    || chars[i] == '-')
            {
                i += 1;
            }
            let ident: String = chars[start..i].iter().collect();
            if ident.eq_ignore_ascii_case("contains") {
                tokens.push(FilterToken::Contains);
            } else if ident == "and" {
                tokens.push(FilterToken::And);
            } else if ident == "or" {
                tokens.push(FilterToken::Or);
            } else if ident == "not" {
                tokens.push(FilterToken::Not);
            } else {
                tokens.push(FilterToken::Ident(ident));
            }
            continue;
        }
        return Err(PcapError::new(format!(
            "unexpected character {ch:?} in display filter"
        )));
    }
    Ok(tokens)
}

struct FilterParser {
    tokens: Vec<FilterToken>,
    index: usize,
    depth: usize,
}

impl FilterParser {
    fn parse_or(&mut self) -> Result<FilterExpr, PcapError> {
        let mut left = self.parse_and()?;
        while self.peek() == Some(&FilterToken::Or) {
            self.index += 1;
            let right = self.parse_and()?;
            left = FilterExpr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<FilterExpr, PcapError> {
        let mut left = self.parse_unary()?;
        while self.peek() == Some(&FilterToken::And) {
            self.index += 1;
            let right = self.parse_unary()?;
            left = FilterExpr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<FilterExpr, PcapError> {
        if self.peek() == Some(&FilterToken::Not) {
            self.index += 1;
            self.depth += 1;
            if self.depth > MAX_FILTER_DEPTH {
                return Err(PcapError::new("display filter is nested too deeply"));
            }
            let inner = self.parse_unary()?;
            self.depth = self.depth.saturating_sub(1);
            return Ok(FilterExpr::Not(Box::new(inner)));
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Result<FilterExpr, PcapError> {
        match self.peek().cloned() {
            Some(FilterToken::LParen) => {
                self.index += 1;
                self.depth += 1;
                if self.depth > MAX_FILTER_DEPTH {
                    return Err(PcapError::new("display filter is nested too deeply"));
                }
                let inner = self.parse_or()?;
                self.depth = self.depth.saturating_sub(1);
                match self.peek() {
                    Some(FilterToken::RParen) => {
                        self.index += 1;
                        Ok(inner)
                    }
                    _ => Err(PcapError::new("display filter is missing ')'")),
                }
            }
            Some(FilterToken::Ident(name)) => {
                self.index += 1;
                match self.peek() {
                    Some(FilterToken::EqEq) => {
                        self.index += 1;
                        let value = self.parse_value()?;
                        Ok(FilterExpr::Cmp {
                            field: name.to_ascii_lowercase(),
                            op: FilterOp::Eq,
                            value,
                        })
                    }
                    Some(FilterToken::Contains) => {
                        self.index += 1;
                        let value = self.parse_value()?;
                        Ok(FilterExpr::Cmp {
                            field: name.to_ascii_lowercase(),
                            op: FilterOp::Contains,
                            value,
                        })
                    }
                    _ => Ok(FilterExpr::Protocol(name.to_ascii_lowercase())),
                }
            }
            _ => Err(PcapError::new(
                "display filter expected a protocol or field",
            )),
        }
    }

    fn parse_value(&mut self) -> Result<String, PcapError> {
        match self.peek().cloned() {
            Some(FilterToken::Ident(value)) => {
                self.index += 1;
                Ok(value)
            }
            Some(FilterToken::String(value)) => {
                self.index += 1;
                Ok(value)
            }
            _ => Err(PcapError::new("display filter expected a value")),
        }
    }

    fn peek(&self) -> Option<&FilterToken> {
        self.tokens.get(self.index)
    }
}

fn eval_filter(expr: &FilterExpr, packet: &PcapPacket) -> bool {
    match expr {
        FilterExpr::And(left, right) => eval_filter(left, packet) && eval_filter(right, packet),
        FilterExpr::Or(left, right) => eval_filter(left, packet) || eval_filter(right, packet),
        FilterExpr::Not(inner) => !eval_filter(inner, packet),
        FilterExpr::Protocol(name) => packet_has_protocol(packet, name),
        FilterExpr::Cmp { field, op, value } => match_field(packet, field, *op, value),
    }
}

fn packet_has_protocol(packet: &PcapPacket, name: &str) -> bool {
    let needle = name.to_ascii_lowercase();
    if packet.protocol.eq_ignore_ascii_case(&needle) {
        return true;
    }
    if packet
        .l7_protocols
        .iter()
        .any(|proto| proto.eq_ignore_ascii_case(&needle))
    {
        return true;
    }
    packet.layers.iter().any(|layer| {
        let layer_name = layer.name.to_ascii_lowercase();
        layer_name == needle
            || layer_name.starts_with(&needle)
            || (needle == "ip" && (layer_name.contains("ipv4") || layer_name.contains("ipv6")))
            || (needle == "tls" && layer_name.contains("tls"))
            || (needle == "http" && layer_name.contains("http"))
            || (needle == "dns" && layer_name.contains("dns"))
    })
}

fn match_field(packet: &PcapPacket, field: &str, op: FilterOp, value: &str) -> bool {
    let haystacks: Vec<String> = match field {
        "ip" | "ip.addr" => packet
            .src_ip
            .iter()
            .chain(packet.dst_ip.iter())
            .cloned()
            .collect(),
        "ip.src" => packet.src_ip.clone().into_iter().collect(),
        "ip.dst" => packet.dst_ip.clone().into_iter().collect(),
        "port" | "tcp.port" | "udp.port" => packet
            .src_port
            .iter()
            .chain(packet.dst_port.iter())
            .map(ToString::to_string)
            .collect(),
        "tcp.srcport" | "udp.srcport" => {
            packet.src_port.map(|p| p.to_string()).into_iter().collect()
        }
        "tcp.dstport" | "udp.dstport" => {
            packet.dst_port.map(|p| p.to_string()).into_iter().collect()
        }
        "tls.sni" | "tls.handshake.extensions_server_name" => {
            packet.tls_sni.clone().into_iter().collect()
        }
        "dns.qname" | "dns.qry.name" => packet.dns_qname.clone().into_iter().collect(),
        "http.host" => packet.http_host.clone().into_iter().collect(),
        "http.user_agent" => packet.http_user_agent.clone().into_iter().collect(),
        "tls.ja3" => packet.tls_ja3.clone().into_iter().collect(),
        other => packet
            .layers
            .iter()
            .flat_map(|layer| layer.fields.iter())
            .filter(|item| item.name.eq_ignore_ascii_case(other))
            .map(|item| item.value.clone())
            .collect(),
    };
    haystacks.iter().any(|candidate| match op {
        FilterOp::Eq => candidate.eq_ignore_ascii_case(value),
        FilterOp::Contains => candidate
            .to_ascii_lowercase()
            .contains(&value.to_ascii_lowercase()),
    })
}

fn synthesize_sample_pcap() -> Vec<u8> {
    let packets = sample_frames();
    let mut out = Vec::new();
    // Little-endian microsecond PCAP.
    out.extend_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&65535u32.to_le_bytes());
    out.extend_from_slice(&LINKTYPE_ETHERNET.to_le_bytes());
    for (ts_sec, ts_usec, frame) in packets {
        out.extend_from_slice(&ts_sec.to_le_bytes());
        out.extend_from_slice(&ts_usec.to_le_bytes());
        out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        out.extend_from_slice(&frame);
    }
    out
}

fn synthesize_sample_pcapng() -> Vec<u8> {
    let packets = sample_frames();
    let mut out = Vec::new();
    // SHB
    let mut shb = Vec::new();
    shb.extend_from_slice(&0x0a0d_0d0au32.to_le_bytes());
    shb.extend_from_slice(&28u32.to_le_bytes());
    shb.extend_from_slice(&0x1a2b_3c4du32.to_le_bytes());
    shb.extend_from_slice(&1u16.to_le_bytes());
    shb.extend_from_slice(&0u16.to_le_bytes());
    shb.extend_from_slice(&(-1i64).to_le_bytes());
    shb.extend_from_slice(&28u32.to_le_bytes());
    out.extend_from_slice(&shb);
    // IDB
    let mut idb = Vec::new();
    idb.extend_from_slice(&1u32.to_le_bytes());
    idb.extend_from_slice(&20u32.to_le_bytes());
    idb.extend_from_slice(&(LINKTYPE_ETHERNET as u16).to_le_bytes());
    idb.extend_from_slice(&0u16.to_le_bytes());
    idb.extend_from_slice(&65535u32.to_le_bytes());
    idb.extend_from_slice(&20u32.to_le_bytes());
    out.extend_from_slice(&idb);
    for (ts_sec, ts_usec, frame) in packets {
        let padded = frame.len().div_ceil(4) * 4;
        let block_len = 32 + padded;
        let ticks = u64::from(ts_sec) * 1_000_000 + u64::from(ts_usec);
        out.extend_from_slice(&6u32.to_le_bytes());
        out.extend_from_slice(&(block_len as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&((ticks >> 32) as u32).to_le_bytes());
        out.extend_from_slice(&(ticks as u32).to_le_bytes());
        out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
        out.extend_from_slice(&frame);
        out.resize(out.len() + (padded - frame.len()), 0);
        out.extend_from_slice(&(block_len as u32).to_le_bytes());
    }
    out
}

fn sample_frames() -> Vec<(u32, u32, Vec<u8>)> {
    let mut frames = Vec::new();
    let base = 1_704_067_200u32;
    frames.push((
        base,
        0,
        eth_ipv4_udp(
            [192, 0, 2, 10],
            [192, 0, 2, 53],
            53000,
            53,
            &dns_query(0x1111, "beacon.example.com", 1),
        ),
    ));
    frames.push((
        base,
        20_000,
        eth_ipv4_udp(
            [192, 0, 2, 53],
            [192, 0, 2, 10],
            53,
            53000,
            &dns_response(0x1111, "beacon.example.com", 1, [198, 51, 100, 20]),
        ),
    ));
    frames.push((
        base + 1,
        0,
        eth_ipv4_tcp(TcpFrameSpec {
            src: [192, 0, 2, 10],
            dst: [198, 51, 100, 20],
            sport: 49152,
            dport: 443,
            seq: 1,
            ack: 0,
            flags: 0x18,
            payload: &tls_client_hello("example.com"),
        }),
    ));
    frames.push((
        base + 1,
        40_000,
        eth_ipv4_tcp(TcpFrameSpec {
            src: [192, 0, 2, 10],
            dst: [198, 51, 100, 80],
            sport: 49153,
            dport: 80,
            seq: 10,
            ack: 0,
            flags: 0x18,
            payload: b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: BastionSample/1.0\r\n\r\n",
        }),
    ));
    frames.push((
        base + 1,
        80_000,
        eth_ipv4_tcp(TcpFrameSpec {
            src: [198, 51, 100, 80],
            dst: [192, 0, 2, 10],
            sport: 80,
            dport: 49153,
            seq: 20,
            ack: 11,
            flags: 0x18,
            payload: b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nhello",
        }),
    ));
    for i in 0..6u32 {
        frames.push((
            base + 10 + i,
            0,
            eth_ipv4_tcp(TcpFrameSpec {
                src: [192, 0, 2, 10],
                dst: [203, 0, 113, 50],
                sport: 50000,
                dport: 443,
                seq: 100 + i,
                ack: 1,
                flags: 0x18,
                payload: b"beacon",
            }),
        ));
    }
    frames.push((base + 20, 0, arp_request()));
    frames.push((base + 21, 0, eth_ipv4_icmp([192, 0, 2, 10], [192, 0, 2, 1])));
    frames.push((base + 22, 0, vec![0x00, 0x11, 0x22])); // truncated Ethernet
    frames
}

fn eth_header(ethertype: u16) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    frame.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame
}

fn ipv4_header(src: [u8; 4], dst: [u8; 4], proto: u8, payload_len: usize) -> Vec<u8> {
    let total = 20 + payload_len;
    let mut hdr = vec![0x45, 0x00];
    hdr.extend_from_slice(&(total as u16).to_be_bytes());
    hdr.extend_from_slice(&0u16.to_be_bytes());
    hdr.extend_from_slice(&0u16.to_be_bytes());
    hdr.push(64);
    hdr.push(proto);
    hdr.extend_from_slice(&0u16.to_be_bytes());
    hdr.extend_from_slice(&src);
    hdr.extend_from_slice(&dst);
    hdr
}

fn eth_ipv4_udp(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut udp = Vec::new();
    udp.extend_from_slice(&sport.to_be_bytes());
    udp.extend_from_slice(&dport.to_be_bytes());
    udp.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    udp.extend_from_slice(&0u16.to_be_bytes());
    udp.extend_from_slice(payload);
    let mut frame = eth_header(ETHERTYPE_IPV4);
    frame.extend_from_slice(&ipv4_header(src, dst, IPPROTO_UDP, udp.len()));
    frame.extend_from_slice(&udp);
    frame
}

struct TcpFrameSpec<'a> {
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &'a [u8],
}

fn eth_ipv4_tcp(spec: TcpFrameSpec<'_>) -> Vec<u8> {
    let mut tcp = Vec::new();
    tcp.extend_from_slice(&spec.sport.to_be_bytes());
    tcp.extend_from_slice(&spec.dport.to_be_bytes());
    tcp.extend_from_slice(&spec.seq.to_be_bytes());
    tcp.extend_from_slice(&spec.ack.to_be_bytes());
    tcp.push(0x50);
    tcp.push(spec.flags);
    tcp.extend_from_slice(&8192u16.to_be_bytes());
    tcp.extend_from_slice(&0u16.to_be_bytes());
    tcp.extend_from_slice(&0u16.to_be_bytes());
    tcp.extend_from_slice(spec.payload);
    let mut frame = eth_header(ETHERTYPE_IPV4);
    frame.extend_from_slice(&ipv4_header(spec.src, spec.dst, IPPROTO_TCP, tcp.len()));
    frame.extend_from_slice(&tcp);
    frame
}

fn eth_ipv4_icmp(src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
    let icmp = [8u8, 0, 0, 0, 0, 1, 0, 1];
    let mut frame = eth_header(ETHERTYPE_IPV4);
    frame.extend_from_slice(&ipv4_header(src, dst, IPPROTO_ICMP, icmp.len()));
    frame.extend_from_slice(&icmp);
    frame
}

fn arp_request() -> Vec<u8> {
    let mut frame = eth_header(ETHERTYPE_ARP);
    frame.extend_from_slice(&1u16.to_be_bytes());
    frame.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    frame.extend_from_slice(&[6, 4]);
    frame.extend_from_slice(&1u16.to_be_bytes());
    frame.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
    frame.extend_from_slice(&[192, 0, 2, 10]);
    frame.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    frame.extend_from_slice(&[192, 0, 2, 1]);
    frame
}

fn dns_query(txid: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    encode_dns_name(&mut out, name);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out
}

fn dns_response(txid: u16, name: &str, qtype: u16, addr: [u8; 4]) -> Vec<u8> {
    let mut out = dns_query(txid, name, qtype);
    out[2] = 0x81;
    out[3] = 0x80;
    out[7] = 1; // ANCOUNT
    encode_dns_name(&mut out, name);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&60u32.to_be_bytes());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&addr);
    out
}

fn encode_dns_name(out: &mut Vec<u8>, name: &str) {
    for label in name.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
}

fn tls_client_hello(sni: &str) -> Vec<u8> {
    let mut hello = Vec::new();
    hello.extend_from_slice(&0x0303u16.to_be_bytes());
    hello.extend_from_slice(&[0u8; 32]);
    hello.push(0); // session id
    hello.extend_from_slice(&4u16.to_be_bytes());
    hello.extend_from_slice(&0x1301u16.to_be_bytes());
    hello.extend_from_slice(&0xc02fu16.to_be_bytes());
    hello.push(1);
    hello.push(0);
    let mut extensions = Vec::new();
    // SNI
    let mut sni_ext = Vec::new();
    let name = sni.as_bytes();
    sni_ext.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
    sni_ext.push(0);
    sni_ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(name);
    extensions.extend_from_slice(&0u16.to_be_bytes());
    extensions.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&sni_ext);
    // supported groups
    extensions.extend_from_slice(&10u16.to_be_bytes());
    extensions.extend_from_slice(&6u16.to_be_bytes());
    extensions.extend_from_slice(&4u16.to_be_bytes());
    extensions.extend_from_slice(&0x001du16.to_be_bytes());
    extensions.extend_from_slice(&0x0017u16.to_be_bytes());
    // ec point formats
    extensions.extend_from_slice(&11u16.to_be_bytes());
    extensions.extend_from_slice(&2u16.to_be_bytes());
    extensions.push(1);
    extensions.push(0);
    // ALPN h2
    extensions.extend_from_slice(&16u16.to_be_bytes());
    extensions.extend_from_slice(&5u16.to_be_bytes());
    extensions.extend_from_slice(&3u16.to_be_bytes());
    extensions.push(2);
    extensions.extend_from_slice(b"h2");
    hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    hello.extend_from_slice(&extensions);
    let mut handshake = Vec::new();
    handshake.push(1);
    let len = hello.len();
    handshake.push(((len >> 16) & 0xff) as u8);
    handshake.push(((len >> 8) & 0xff) as u8);
    handshake.push((len & 0xff) as u8);
    handshake.extend_from_slice(&hello);
    let mut record = Vec::new();
    record.push(22);
    record.extend_from_slice(&0x0301u16.to_be_bytes());
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

#[derive(Clone, Copy)]
enum Endian {
    Little,
    Big,
}

fn read_u16(bytes: &[u8], offset: usize, endian: Endian) -> Option<u16> {
    match endian {
        Endian::Little => read_u16_le(bytes, offset),
        Endian::Big => read_u16_be(bytes, offset),
    }
}

fn read_u32(bytes: &[u8], offset: usize, endian: Endian) -> Option<u32> {
    match endian {
        Endian::Little => read_u32_le(bytes, offset),
        Endian::Big => read_u32_be(bytes, offset),
    }
}

fn slice_bytes(bytes: &[u8], offset: usize, len: usize) -> Option<&[u8]> {
    let end = offset.checked_add(len)?;
    bytes.get(offset..end)
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = slice_bytes(bytes, offset, 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u16_be(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = slice_bytes(bytes, offset, 2)?;
    Some(u16::from_be_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = slice_bytes(bytes, offset, 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u32_be(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = slice_bytes(bytes, offset, 4)?;
    Some(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn timestamp_ms(sec: u32, frac: u32, nanos: bool) -> i64 {
    let millis = if nanos {
        frac / 1_000_000
    } else {
        frac / 1_000
    };
    i64::from(sec) * 1000 + i64::from(millis)
}

fn pcapng_timestamp_ms(ticks: u64, resol: u8) -> i64 {
    if resol & 0x80 != 0 {
        let power = u32::from(resol & 0x7f);
        if power >= 63 {
            return 0;
        }
        let denom = 1u64 << power;
        ((ticks as u128 * 1000) / u128::from(denom.max(1))) as i64
    } else {
        let power = u32::from(resol);
        if power > 18 {
            return (ticks / 1_000_000) as i64;
        }
        let denom = 10u64.saturating_pow(power);
        ((ticks as u128 * 1000) / u128::from(denom.max(1))) as i64
    }
}

fn format_time_label(timestamp_ms: i64) -> String {
    let secs = timestamp_ms.div_euclid(1000);
    let millis = timestamp_ms.rem_euclid(1000);
    format!("{secs}.{millis:03}")
}

fn mac_str(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn tcp_flags(flags: u8) -> String {
    let mut parts = Vec::new();
    if flags & 0x02 != 0 {
        parts.push("SYN");
    }
    if flags & 0x10 != 0 {
        parts.push("ACK");
    }
    if flags & 0x01 != 0 {
        parts.push("FIN");
    }
    if flags & 0x04 != 0 {
        parts.push("RST");
    }
    if flags & 0x08 != 0 {
        parts.push("PSH");
    }
    if flags & 0x20 != 0 {
        parts.push("URG");
    }
    if parts.is_empty() {
        "·".to_string()
    } else {
        parts.join(",")
    }
}

fn dns_qtype_name(qtype: u16) -> String {
    match qtype {
        1 => "A".to_string(),
        2 => "NS".to_string(),
        5 => "CNAME".to_string(),
        12 => "PTR".to_string(),
        15 => "MX".to_string(),
        16 => "TXT".to_string(),
        28 => "AAAA".to_string(),
        other => other.to_string(),
    }
}

fn dns_rcode_name(rcode: u16) -> String {
    match rcode {
        0 => "NOERROR".to_string(),
        2 => "SERVFAIL".to_string(),
        3 => "NXDOMAIN".to_string(),
        other => other.to_string(),
    }
}

fn tls_version_name(version: u16) -> String {
    match version {
        0x0301 => "TLS 1.0".to_string(),
        0x0302 => "TLS 1.1".to_string(),
        0x0303 => "TLS 1.2".to_string(),
        0x0304 => "TLS 1.3".to_string(),
        other => format!("0x{other:04x}"),
    }
}

fn is_grease(value: u16) -> bool {
    GREASE.contains(&value)
}

fn join_u16(values: impl Iterator<Item = u16>) -> String {
    values
        .map(|value| value.to_string())
        .collect::<Vec<_>>()
        .join("-")
}

fn field(name: &str, value: impl Into<String>) -> PcapField {
    PcapField {
        name: name.to_string(),
        value: value.into(),
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn ascii_encode(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| {
            if byte.is_ascii_graphic() || *byte == b' ' {
                char::from(*byte)
            } else {
                '.'
            }
        })
        .collect()
}

fn hex_sha256(bytes: &[u8]) -> String {
    hex_encode(&Sha256::digest(bytes))
}

fn sanitize_filename(name: &str) -> String {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        "capture.pcap".to_string()
    } else {
        trimmed.chars().take(180).collect()
    }
}

/// Decode standard base64 without panicking.
pub fn decode_pcap_base64(input: &str) -> Result<Vec<u8>, PcapError> {
    let cleaned: String = input.chars().filter(|ch| !ch.is_whitespace()).collect();
    if cleaned.len() % 4 != 0 {
        return Err(PcapError::new(
            "base64 payload length is not a multiple of 4",
        ));
    }
    let mut out = Vec::with_capacity(cleaned.len() / 4 * 3);
    let bytes = cleaned.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let a = b64_val(bytes[i])?;
        let b = b64_val(bytes[i + 1])?;
        let c_pad = bytes[i + 2] == b'=';
        let d_pad = bytes[i + 3] == b'=';
        let c = if c_pad { 0 } else { b64_val(bytes[i + 2])? };
        let d = if d_pad { 0 } else { b64_val(bytes[i + 3])? };
        out.push((a << 2) | (b >> 4));
        if !c_pad {
            out.push((b << 4) | (c >> 2));
        }
        if !d_pad {
            out.push((c << 6) | d);
        }
        i += 4;
        if out.len() > MAX_PCAP_BYTES {
            return Err(PcapError::new(format!(
                "decoded capture exceeds {MAX_PCAP_BYTES} bytes"
            )));
        }
    }
    Ok(out)
}

fn b64_val(byte: u8) -> Result<u8, PcapError> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(PcapError::new("invalid base64 character")),
    }
}

/// Encode bytes as standard base64.
pub fn encode_pcap_base64(bytes: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b0 = bytes[i];
        let b1 = bytes.get(i + 1).copied();
        let b2 = bytes.get(i + 2).copied();
        out.push(TABLE[(b0 >> 2) as usize] as char);
        match (b1, b2) {
            (Some(b1), Some(b2)) => {
                out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
                out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
                out.push(TABLE[(b2 & 0x3f) as usize] as char);
            }
            (Some(b1), None) => {
                out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
                out.push(TABLE[((b1 & 0x0f) << 2) as usize] as char);
                out.push('=');
            }
            _ => {
                out.push(TABLE[((b0 & 0x03) << 4) as usize] as char);
                out.push('=');
                out.push('=');
            }
        }
        i += 3;
    }
    out
}

fn md5_hex(input: &[u8]) -> String {
    hex_encode(&md5(input))
}

fn md5(input: &[u8]) -> [u8; 16] {
    let mut state = [0x6745_2301u32, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    let bit_len = (input.len() as u64).saturating_mul(8);
    let mut padded = input.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_le_bytes());
    for chunk in padded.as_chunks::<64>().0 {
        let mut words = [0u32; 16];
        for (index, word) in words.iter_mut().enumerate() {
            let start = index * 4;
            *word = u32::from_le_bytes([
                chunk[start],
                chunk[start + 1],
                chunk[start + 2],
                chunk[start + 3],
            ]);
        }
        let mut a = state[0];
        let mut b = state[1];
        let mut c = state[2];
        let mut d = state[3];
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let tmp = d;
            d = c;
            c = b;
            let sum = a
                .wrapping_add(f)
                .wrapping_add(MD5_K[i])
                .wrapping_add(words[g]);
            b = b.wrapping_add(sum.rotate_left(MD5_S[i]));
            a = tmp;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
    }
    let mut out = [0u8; 16];
    for (index, word) in state.iter().enumerate() {
        out[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

const MD5_S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const MD5_K: [u32; 64] = [
    0xd76a_a478,
    0xe8c7_b756,
    0x2420_70db,
    0xc1bd_ceee,
    0xf57c_0faf,
    0x4787_c62a,
    0xa830_4613,
    0xfd46_9501,
    0x6980_98d8,
    0x8b44_f7af,
    0xffff_5bb1,
    0x895c_d7be,
    0x6b90_1122,
    0xfd98_7193,
    0xa679_438e,
    0x49b4_0821,
    0xf61e_2562,
    0xc040_b340,
    0x265e_5a51,
    0xe9b6_c7aa,
    0xd62f_105d,
    0x0244_1453,
    0xd8a1_e681,
    0xe7d3_fbc8,
    0x21e1_cde6,
    0xc337_07d6,
    0xf4d5_0d87,
    0x455a_14ed,
    0xa9e3_e905,
    0xfcef_a3f8,
    0x676f_02d9,
    0x8d2a_4c8a,
    0xfffa_3942,
    0x8771_f681,
    0x6d9d_6122,
    0xfde5_380c,
    0xa4be_ea44,
    0x4bde_cfa9,
    0xf6bb_4b60,
    0xbebf_bc70,
    0x289b_7ec6,
    0xeaa1_27fa,
    0xd4ef_3085,
    0x0488_1d05,
    0xd9d4_d039,
    0xe6db_99e5,
    0x1fa2_7cf8,
    0xc4ac_5665,
    0xf429_2244,
    0x432a_ff97,
    0xab94_23a7,
    0xfc93_a039,
    0x655b_59c3,
    0x8f0c_cc92,
    0xffef_f47d,
    0x8584_5dd1,
    0x6fa8_7e4f,
    0xfe2c_e6e0,
    0xa301_4314,
    0x4e08_11a1,
    0xf753_7e82,
    0xbd3a_f235,
    0x2ad7_d2bb,
    0xeb86_d391,
];

/// Existing entity lookup used by tests.
pub fn entity_already_present(entities: &[Entity], kind: &EntityKind, value: &str) -> bool {
    let canonical = kind.normalize_value(value);
    entities
        .iter()
        .any(|entity| entity.kind == *kind && entity.value == canonical)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_pcap_dissects_dns_tls_http_and_survives_truncated_frame() {
        let bytes = sample_pcap_bytes();
        let report = analyze_pcap(&bytes, "sample.pcap", None).expect("analyze");
        assert_eq!(report.format, "pcap");
        assert!(report.passive_only);
        assert!(!report.live_capture);
        assert!(report.packets.iter().any(|packet| packet.protocol == "DNS"));
        assert!(report.packets.iter().any(|packet| packet.protocol == "TLS"));
        assert!(
            report
                .packets
                .iter()
                .any(|packet| packet.protocol == "HTTP")
        );
        assert!(
            report
                .iocs
                .domains
                .iter()
                .any(|name| name == "beacon.example.com")
        );
        assert!(
            report
                .iocs
                .tls_snis
                .iter()
                .any(|name| name == "example.com")
        );
        assert!(
            report
                .iocs
                .http_hosts
                .iter()
                .any(|name| name == "example.com")
        );
        assert!(!report.iocs.ja3_hashes.is_empty());
        assert!(report.packets.iter().any(|packet| packet.warning.is_some()));
        let beacon = report
            .flows
            .iter()
            .find(|flow| flow.dst_ip == "203.0.113.50" && flow.dst_port == 443)
            .expect("beacon flow");
        assert!(beacon.packets >= 5);
        assert!(beacon.beaconing_score > 0.8);
    }

    #[test]
    fn sample_pcapng_round_trip() {
        let bytes = sample_pcapng_bytes();
        let report = analyze_pcap(&bytes, "sample.pcapng", None).expect("pcapng");
        assert_eq!(report.format, "pcapng");
        assert!(report.packet_count >= 8);
        assert!(
            report
                .packets
                .iter()
                .any(|packet| packet.tls_sni.as_deref() == Some("example.com"))
        );
    }

    #[test]
    fn display_filter_dns_or_sni() {
        let bytes = sample_pcap_bytes();
        let report = analyze_pcap(
            &bytes,
            "sample.pcap",
            Some("dns || tls.sni contains \"example\""),
        )
        .expect("filter");
        assert!(report.filter_valid);
        assert!(report.packets.iter().all(|packet| {
            packet.protocol == "DNS" || packet.tls_sni.as_deref() == Some("example.com")
        }));
        let http = analyze_pcap(&bytes, "sample.pcap", Some("http.host == \"example.com\""))
            .expect("http");
        assert!(http.packets.iter().all(|packet| packet.protocol == "HTTP"));
        let ip = analyze_pcap(&bytes, "sample.pcap", Some("ip == 192.0.2.10")).expect("ip");
        assert!(!ip.packets.is_empty());
        let port = analyze_pcap(&bytes, "sample.pcap", Some("port == 443")).expect("port");
        assert!(
            port.packets
                .iter()
                .all(|packet| { packet.src_port == Some(443) || packet.dst_port == Some(443) })
        );
    }

    #[test]
    fn rejects_oversized_and_invalid_filter() {
        let huge = vec![0u8; MAX_PCAP_BYTES + 1];
        let err = analyze_pcap(&huge, "huge.pcap", None).expect_err("cap");
        assert!(err.message.contains("maximum"));
        let bytes = sample_pcap_bytes();
        let err = analyze_pcap(&bytes, "sample.pcap", Some("dns &&")).expect_err("filter");
        assert!(!err.message.is_empty());
    }

    #[test]
    fn md5_matches_known_vector() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
    }

    #[test]
    fn base64_round_trip() {
        let bytes = sample_pcap_bytes();
        let encoded = encode_pcap_base64(&bytes);
        let decoded = decode_pcap_base64(&encoded).expect("b64");
        assert_eq!(decoded, bytes);
    }
}
