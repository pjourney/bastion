//! Offline YARA-style signature hunting.
//!
//! Pure, bounded, and side-effect free: parses a subset of YARA rule syntax, compiles
//! text / hex / regex strings, evaluates boolean conditions, and reports deterministic
//! match offsets. Never shells out, never invokes an external `yara` binary, never opens
//! sockets, and never panics on untrusted artifacts or rule text.
//! Callers persist selected IOCs separately with [`Provenance::External`].

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use regex::bytes::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::batch::{EvidenceBatch, NewSource};
use super::common::Provenance;
use super::entity::EntityKind;
use super::marking::{Marking, OBJECT_MARKING_FIELD};
use super::source::SourceKind;
use super::workspace::InvestigationData;

/// Hard cap on artifact bytes accepted from untrusted input (16 MiB).
pub const MAX_YARA_BYTES: usize = 16 * 1024 * 1024;
/// Hard cap on concatenated rule source (256 KiB).
pub const MAX_YARA_RULE_SOURCE_BYTES: usize = 256 * 1024;
/// Hard cap on compiled rules in one scan.
pub const MAX_YARA_RULES: usize = 256;
/// Hard cap on strings declared in one rule.
pub const MAX_YARA_STRINGS_PER_RULE: usize = 64;
/// Hard cap on a single regex pattern.
pub const MAX_YARA_REGEX_CHARS: usize = 512;
/// Hard cap on matches recorded for one string identifier.
pub const MAX_YARA_MATCHES_PER_STRING: usize = 64;
/// Hard cap on matches recorded across one scan.
pub const MAX_YARA_TOTAL_MATCHES: usize = 4_096;
/// Hard cap on a hex jump (`[n-m]`).
pub const MAX_YARA_HEX_JUMP: usize = 1_024;
/// Hard cap on hex-matcher search steps per string.
const MAX_YARA_HEX_STEPS: usize = 2_000_000;
/// Hard cap on condition AST depth.
const MAX_YARA_CONDITION_DEPTH: usize = 32;
/// Context bytes shown around a match.
const MAX_YARA_CONTEXT_BYTES: usize = 48;
/// HTTP body cap for scan/promote (base64 of 16 MiB plus JSON overhead).
pub const MAX_YARA_HTTP_BODY_BYTES: usize = 24 * 1024 * 1024;
/// Compiled regex size limit (bytes) passed to the regex crate.
const REGEX_SIZE_LIMIT: usize = 1 << 20;
/// Filename used for the built-in synthetic demo artifact.
pub const SAMPLE_YARA_FILENAME: &str = "bastion-yara-sample.bin";

/// Fatal scan / parse error (oversized input, invalid rule, ReDoS bound).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YaraError {
    pub message: String,
}

impl YaraError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl std::fmt::Display for YaraError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for YaraError {}

/// Built-in rule pack plus sample artifact metadata for the studio.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct YaraBuiltinPack {
    pub rules_source: String,
    pub rule_count: usize,
    pub rules: Vec<YaraRuleSummary>,
    pub sample_filename: String,
    pub sample_sha256: String,
    pub sample_byte_length: u64,
    pub passive_only: bool,
    pub external_yara_binary: bool,
}

/// Compact rule listing for CLI / studio toggles.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct YaraRuleSummary {
    pub name: String,
    pub tags: Vec<String>,
    pub severity: String,
    pub meta: BTreeMap<String, String>,
    pub string_ids: Vec<String>,
}

/// One matched string occurrence with a safe context snippet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct YaraStringHit {
    pub identifier: String,
    pub offset: u64,
    pub length: u64,
    pub hex: String,
    pub ascii: String,
}

/// One rule that evaluated true against the artifact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct YaraMatchedRule {
    pub name: String,
    pub tags: Vec<String>,
    pub severity: String,
    pub meta: BTreeMap<String, String>,
    pub strings: Vec<YaraStringHit>,
}

/// Promotable indicator extracted from a match or the artifact.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct YaraIoc {
    pub kind: String,
    pub value: String,
    pub source_rule: String,
}

/// Deterministic scan report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct YaraScanReport {
    pub filename: String,
    pub sha256: String,
    pub byte_length: u64,
    pub rule_count: usize,
    pub matched_rule_count: usize,
    pub matches: Vec<YaraMatchedRule>,
    pub iocs: Vec<YaraIoc>,
    pub warnings: Vec<String>,
    pub truncated: bool,
    pub passive_only: bool,
    pub live_scan: bool,
}

/// Analyst-selected promotion set. Empty selection is refused.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct YaraPromoteSelection {
    pub signatures: Vec<String>,
    pub iocs: Vec<YaraIoc>,
}

/// Result of planning an EXT promotion (no SQLite writes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct YaraPromotePlan {
    pub sha256: String,
    pub filename: String,
    pub marking: String,
    pub provenance: String,
    pub entity_count: usize,
    pub signatures: Vec<String>,
    pub iocs: Vec<YaraIoc>,
}

/// Parse rule source into summaries without scanning an artifact.
pub fn list_rules(source: &str) -> Result<Vec<YaraRuleSummary>, YaraError> {
    let compiled = compile_rules(source)?;
    Ok(compiled.iter().map(rule_summary).collect())
}

/// Built-in passive signature pack (YARA-style source).
pub fn builtin_rules() -> &'static str {
    BUILTIN_RULES
}

/// Deterministic synthetic demo artifact that trips several built-in rules.
pub fn sample_yara_bytes() -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&[0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00]);
    bytes.extend_from_slice(b"PE demo\n");
    bytes.extend_from_slice(&[0x7F, 0x45, 0x4C, 0x46, 0x02, 0x01, 0x01, b'\n']);
    bytes.extend_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]);
    bytes.extend_from_slice(b"MachO\n");
    bytes.extend_from_slice(
        b"-----BEGIN PRIVATE KEY-----\n\
MIIBVAIBADANBgkqhkiG9w0BAQEFAASCAT4wggE6AgEAAkEA0SAMPLEONLY\n\
-----END PRIVATE KEY-----\n\
-----BEGIN CERTIFICATE-----\n\
MIIBsampleCERT\n\
-----END CERTIFICATE-----\n\
UPX!\n\
powershell -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=\n\
cmd.exe /c whoami\n\
/bin/sh -c id\n\
http://c2.example.test/beacon\n\
203.0.113.77\n\
analyst@example.test\n\
abcdefghijklmnopqrstuvwxyz234567.onion\n\
AKIAIOSFODNN7EXAMPLE\n",
    );
    bytes.extend_from_slice(&[b'P', b'E', 0x00, 0x00]);
    bytes.extend_from_slice(b" trailer\n");
    bytes
}

/// Built-in pack metadata for `GET /v1/yara/builtin-rules`.
pub fn builtin_pack() -> Result<YaraBuiltinPack, YaraError> {
    let rules = list_rules(builtin_rules())?;
    let sample = sample_yara_bytes();
    Ok(YaraBuiltinPack {
        rules_source: builtin_rules().to_string(),
        rule_count: rules.len(),
        rules,
        sample_filename: SAMPLE_YARA_FILENAME.to_string(),
        sample_sha256: hex_sha256(&sample),
        sample_byte_length: sample.len() as u64,
        passive_only: true,
        external_yara_binary: false,
    })
}

/// Scan `bytes` with `rules_source`. Empty `rules_source` uses [`builtin_rules`].
pub fn scan_yara_bytes(
    bytes: &[u8],
    filename: &str,
    rules_source: Option<&str>,
) -> Result<YaraScanReport, YaraError> {
    if bytes.len() > MAX_YARA_BYTES {
        return Err(YaraError::new(format!(
            "artifact is {} bytes; maximum is {MAX_YARA_BYTES} bytes",
            bytes.len()
        )));
    }
    let source = match rules_source
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(custom) => custom,
        None => builtin_rules(),
    };
    if source.len() > MAX_YARA_RULE_SOURCE_BYTES {
        return Err(YaraError::new(format!(
            "rule source is {} bytes; maximum is {MAX_YARA_RULE_SOURCE_BYTES} bytes",
            source.len()
        )));
    }
    let compiled = compile_rules(source)?;
    let mut warnings = Vec::new();
    let mut matches = Vec::new();
    let mut total_hits = 0usize;
    let mut truncated = false;
    for rule in &compiled {
        match match_rule(rule, bytes, &mut total_hits) {
            Ok(Some(matched)) => matches.push(matched),
            Ok(None) => {}
            Err(error) => {
                warnings.push(format!("{}: {}", rule.name, error.message));
            }
        }
        if total_hits >= MAX_YARA_TOTAL_MATCHES {
            truncated = true;
            warnings.push(format!(
                "match cap reached at {MAX_YARA_TOTAL_MATCHES}; remaining hits were not recorded"
            ));
            break;
        }
    }
    matches.sort_by_key(|item| item.name.clone());
    let mut iocs = extract_iocs(bytes, &matches);
    iocs.sort_by_key(|item| {
        (
            item.kind.clone(),
            item.value.clone(),
            item.source_rule.clone(),
        )
    });
    iocs.dedup();
    Ok(YaraScanReport {
        filename: sanitize_filename(filename),
        sha256: hex_sha256(bytes),
        byte_length: bytes.len() as u64,
        rule_count: compiled.len(),
        matched_rule_count: matches.len(),
        matches,
        iocs,
        warnings,
        truncated,
        passive_only: true,
        live_scan: false,
    })
}

/// Plan EXT promotion of selected signatures and IOCs. Empty selection is refused.
pub fn promote_yara_iocs_to_case(
    data: &InvestigationData,
    bytes: &[u8],
    filename: &str,
    rules_source: Option<&str>,
    selection: &YaraPromoteSelection,
    marking: Marking,
) -> Result<(EvidenceBatch, YaraPromotePlan), YaraError> {
    let report = scan_yara_bytes(bytes, filename, rules_source)?;
    let chosen_signatures = select_signatures(&report, selection)?;
    let chosen_iocs = select_iocs(&report, selection)?;
    if chosen_signatures.is_empty() && chosen_iocs.is_empty() {
        return Err(YaraError::new(
            "no matching signatures or IOCs to promote; scan the artifact and select indicators",
        ));
    }
    let mut batch = EvidenceBatch::new();
    let mut source = NewSource::external(
        SourceKind::File,
        "yara-signatures",
        format!("YARA {}", report.filename),
    );
    source.provenance = Provenance::External;
    source.content_hash = Some(report.sha256.clone());
    source.content = format!(
        "Offline YARA-style scan of {} ({} bytes, {} matched rules)",
        report.filename, report.byte_length, report.matched_rule_count
    );
    source.fields.push("yara_sha256", report.sha256.as_str());
    source.fields.push("filename", report.filename.as_str());
    source
        .fields
        .push("provenance", Provenance::External.as_str());
    source.fields.push("marking", marking.as_str());
    let source_key = batch.add_source(source);
    for name in &chosen_signatures {
        push_promoted_entity(
            &mut batch,
            data,
            PromoteEntityArgs {
                kind: EntityKind::Unknown,
                value: &format!("signature:{name}"),
                source_key,
                marking,
                ioc_kind: "signature",
                sha256: &report.sha256,
            },
        );
    }
    for ioc in &chosen_iocs {
        let kind = entity_kind_for_ioc(&ioc.kind);
        push_promoted_entity(
            &mut batch,
            data,
            PromoteEntityArgs {
                kind,
                value: &ioc.value,
                source_key,
                marking,
                ioc_kind: &ioc.kind,
                sha256: &report.sha256,
            },
        );
    }
    let entity_count = batch.entities.len();
    let plan = YaraPromotePlan {
        sha256: report.sha256,
        filename: report.filename,
        marking: marking.as_str().to_string(),
        provenance: Provenance::External.as_str().to_string(),
        entity_count,
        signatures: chosen_signatures,
        iocs: chosen_iocs,
    };
    Ok((batch, plan))
}

/// Decode standard base64 without panicking.
pub fn decode_yara_base64(input: &str) -> Result<Vec<u8>, YaraError> {
    let cleaned: String = input.chars().filter(|ch| !ch.is_whitespace()).collect();
    if cleaned.len() % 4 != 0 {
        return Err(YaraError::new(
            "base64 payload length is not a multiple of 4",
        ));
    }
    let mut out = Vec::with_capacity(cleaned.len() / 4 * 3);
    let bytes = cleaned.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        let first = b64_val(bytes[index])?;
        let second = b64_val(bytes[index + 1])?;
        let third_pad = bytes[index + 2] == b'=';
        let fourth_pad = bytes[index + 3] == b'=';
        let third = if third_pad {
            0
        } else {
            b64_val(bytes[index + 2])?
        };
        let fourth = if fourth_pad {
            0
        } else {
            b64_val(bytes[index + 3])?
        };
        out.push((first << 2) | (second >> 4));
        if !third_pad {
            out.push((second << 4) | (third >> 2));
        }
        if !fourth_pad {
            out.push((third << 6) | fourth);
        }
        index += 4;
        if out.len() > MAX_YARA_BYTES {
            return Err(YaraError::new(format!(
                "decoded artifact exceeds {MAX_YARA_BYTES} bytes"
            )));
        }
    }
    Ok(out)
}

/// Encode bytes as standard base64.
pub fn encode_yara_base64(bytes: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut index = 0usize;
    while index < bytes.len() {
        let first = bytes[index];
        let second = bytes.get(index + 1).copied();
        let third = bytes.get(index + 2).copied();
        out.push(TABLE[(first >> 2) as usize] as char);
        match (second, third) {
            (Some(second), Some(third)) => {
                out.push(TABLE[(((first & 0x03) << 4) | (second >> 4)) as usize] as char);
                out.push(TABLE[(((second & 0x0f) << 2) | (third >> 6)) as usize] as char);
                out.push(TABLE[(third & 0x3f) as usize] as char);
            }
            (Some(second), None) => {
                out.push(TABLE[(((first & 0x03) << 4) | (second >> 4)) as usize] as char);
                out.push(TABLE[((second & 0x0f) << 2) as usize] as char);
                out.push('=');
            }
            _ => {
                out.push(TABLE[((first & 0x03) << 4) as usize] as char);
                out.push('=');
                out.push('=');
            }
        }
        index += 3;
    }
    out
}

/// Concatenate built-in rules with optional custom source.
pub fn merge_rule_sources(custom: Option<&str>, include_builtin: bool) -> String {
    let custom = custom.map(str::trim).filter(|value| !value.is_empty());
    match (include_builtin, custom) {
        (true, Some(custom)) => format!("{}\n{custom}", builtin_rules()),
        (true, None) => builtin_rules().to_string(),
        (false, Some(custom)) => custom.to_string(),
        (false, None) => builtin_rules().to_string(),
    }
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
    batch.set_field(&key, "yara_sha256", args.sha256);
    batch.set_field(&key, "extracted_from", "yara");
    if args.marking != Marking::Unmarked {
        batch.set_field(&key, OBJECT_MARKING_FIELD, args.marking.as_str());
    }
    if data.entities.iter().any(|entity| {
        entity.kind == args.kind && entity.value == args.kind.normalize_value(args.value)
    }) {
        batch.set_field(&key, "already_present", "true");
    }
}

fn select_signatures(
    report: &YaraScanReport,
    selection: &YaraPromoteSelection,
) -> Result<Vec<String>, YaraError> {
    if selection.signatures.is_empty() {
        return Ok(Vec::new());
    }
    let available: BTreeSet<&str> = report
        .matches
        .iter()
        .map(|item| item.name.as_str())
        .collect();
    let mut chosen = Vec::new();
    for name in &selection.signatures {
        if !available.contains(name.as_str()) {
            return Err(YaraError::new(format!(
                "signature {name:?} did not match this artifact"
            )));
        }
        chosen.push(name.clone());
    }
    chosen.sort_by_key(|name| name.clone());
    chosen.dedup();
    Ok(chosen)
}

fn select_iocs(
    report: &YaraScanReport,
    selection: &YaraPromoteSelection,
) -> Result<Vec<YaraIoc>, YaraError> {
    if selection.iocs.is_empty() {
        return Ok(Vec::new());
    }
    let available: BTreeSet<(String, String)> = report
        .iocs
        .iter()
        .map(|item| (item.kind.clone(), item.value.clone()))
        .collect();
    let mut chosen = Vec::new();
    for ioc in &selection.iocs {
        if !available.contains(&(ioc.kind.clone(), ioc.value.clone())) {
            return Err(YaraError::new(format!(
                "IOC {}:{} was not extracted from this artifact",
                ioc.kind, ioc.value
            )));
        }
        chosen.push(ioc.clone());
    }
    chosen.sort_by_key(|item| (item.kind.clone(), item.value.clone()));
    chosen.dedup();
    Ok(chosen)
}

fn entity_kind_for_ioc(kind: &str) -> EntityKind {
    match kind {
        "ip" => EntityKind::Ip,
        "domain" | "onion" => EntityKind::Domain,
        "url" => EntityKind::Url,
        "email" => EntityKind::Email,
        "certificate" => EntityKind::Certificate,
        _ => EntityKind::Unknown,
    }
}

fn rule_summary(rule: &CompiledRule) -> YaraRuleSummary {
    YaraRuleSummary {
        name: rule.name.clone(),
        tags: rule.tags.clone(),
        severity: rule.severity.clone(),
        meta: rule.meta.clone(),
        string_ids: rule
            .strings
            .iter()
            .map(|item| item.identifier.clone())
            .collect(),
    }
}

// --- compiled model -------------------------------------------------------

#[derive(Clone, Debug)]
struct CompiledRule {
    name: String,
    tags: Vec<String>,
    meta: BTreeMap<String, String>,
    severity: String,
    strings: Vec<CompiledString>,
    condition: Condition,
}

#[derive(Clone, Debug)]
struct CompiledString {
    identifier: String,
    pattern: Pattern,
}

#[derive(Clone, Debug)]
enum Pattern {
    Text {
        needle_ascii: Vec<u8>,
        needle_wide: Vec<u8>,
        nocase: bool,
        ascii: bool,
        wide: bool,
        fullword: bool,
    },
    Hex {
        tokens: Vec<HexToken>,
    },
    Regex {
        regex: Regex,
    },
}

#[derive(Clone, Debug)]
enum HexToken {
    Byte { value: u8, mask: u8 },
    Jump { min: usize, max: usize },
}

#[derive(Clone, Debug)]
enum Condition {
    True,
    StringMatch(String),
    Not(Box<Condition>),
    And(Box<Condition>, Box<Condition>),
    Or(Box<Condition>, Box<Condition>),
    Of { count: OfCount, set: StringSet },
    Filesize { op: CmpOp, value: u64 },
}

#[derive(Clone, Debug)]
enum OfCount {
    All,
    Any,
    AtLeast(usize),
}

#[derive(Clone, Debug)]
enum StringSet {
    Them,
    Prefix(String),
    List(Vec<String>),
}

#[derive(Clone, Copy, Debug)]
enum CmpOp {
    Lt,
    Gt,
    Le,
    Ge,
    Eq,
}

fn compile_rules(source: &str) -> Result<Vec<CompiledRule>, YaraError> {
    let tokens = tokenize(source)?;
    let mut parser = Parser { tokens, index: 0 };
    let mut rules = Vec::new();
    while !parser.is_eof() {
        rules.push(parser.parse_rule()?);
        if rules.len() > MAX_YARA_RULES {
            return Err(YaraError::new(format!(
                "rule count exceeds {MAX_YARA_RULES}"
            )));
        }
    }
    if rules.is_empty() {
        return Err(YaraError::new("no rules found in source"));
    }
    let mut names = HashSet::new();
    for rule in &rules {
        if !names.insert(rule.name.clone()) {
            return Err(YaraError::new(format!("duplicate rule name {}", rule.name)));
        }
    }
    rules.sort_by_key(|rule| rule.name.clone());
    Ok(rules)
}

fn match_rule(
    rule: &CompiledRule,
    bytes: &[u8],
    total_hits: &mut usize,
) -> Result<Option<YaraMatchedRule>, YaraError> {
    let mut hits_by_id: HashMap<String, Vec<YaraStringHit>> = HashMap::new();
    for string in &rule.strings {
        let hits = find_pattern_hits(string, bytes, total_hits)?;
        hits_by_id.insert(string.identifier.clone(), hits);
    }
    let matched_ids: BTreeSet<String> = hits_by_id
        .iter()
        .filter(|(_, hits)| !hits.is_empty())
        .map(|(id, _)| id.clone())
        .collect();
    if !eval_condition(
        &rule.condition,
        &matched_ids,
        &rule.strings,
        bytes.len() as u64,
    )? {
        return Ok(None);
    }
    let mut strings = Vec::new();
    for string in &rule.strings {
        if let Some(hits) = hits_by_id.get(&string.identifier) {
            strings.extend(hits.iter().cloned());
        }
    }
    strings.sort_by_key(|hit| (hit.offset, hit.identifier.clone()));
    Ok(Some(YaraMatchedRule {
        name: rule.name.clone(),
        tags: rule.tags.clone(),
        severity: rule.severity.clone(),
        meta: rule.meta.clone(),
        strings,
    }))
}

fn find_pattern_hits(
    string: &CompiledString,
    bytes: &[u8],
    total_hits: &mut usize,
) -> Result<Vec<YaraStringHit>, YaraError> {
    let mut offsets = match &string.pattern {
        Pattern::Text {
            needle_ascii,
            needle_wide,
            nocase,
            ascii,
            wide,
            fullword,
        } => find_text_offsets(
            bytes,
            needle_ascii,
            needle_wide,
            *nocase,
            *ascii,
            *wide,
            *fullword,
        ),
        Pattern::Hex { tokens } => find_hex_offsets(bytes, tokens)?,
        Pattern::Regex { regex } => find_regex_offsets(bytes, regex),
    };
    offsets.sort_by_key(|item| item.0);
    offsets.dedup();
    if offsets.len() > MAX_YARA_MATCHES_PER_STRING {
        offsets.truncate(MAX_YARA_MATCHES_PER_STRING);
    }
    let mut hits = Vec::new();
    for (offset, length) in offsets {
        if *total_hits >= MAX_YARA_TOTAL_MATCHES {
            break;
        }
        hits.push(hit_at(bytes, &string.identifier, offset, length));
        *total_hits += 1;
    }
    Ok(hits)
}

fn find_text_offsets(
    bytes: &[u8],
    needle_ascii: &[u8],
    needle_wide: &[u8],
    nocase: bool,
    ascii: bool,
    wide: bool,
    fullword: bool,
) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    if ascii && !needle_ascii.is_empty() {
        collect_text_hits(bytes, needle_ascii, nocase, fullword, false, &mut out);
    }
    if wide && !needle_wide.is_empty() {
        collect_text_hits(bytes, needle_wide, nocase, fullword, true, &mut out);
    }
    out
}

fn collect_text_hits(
    bytes: &[u8],
    needle: &[u8],
    nocase: bool,
    fullword: bool,
    wide: bool,
    out: &mut Vec<(usize, usize)>,
) {
    if needle.len() > bytes.len() {
        return;
    }
    let last = bytes.len() - needle.len();
    let mut index = 0usize;
    while index <= last {
        if slice_eq(&bytes[index..index + needle.len()], needle, nocase, wide)
            && (!fullword || is_fullword(bytes, index, needle.len(), wide))
        {
            out.push((index, needle.len()));
            if out.len() >= MAX_YARA_MATCHES_PER_STRING {
                return;
            }
            index += 1;
        } else {
            index += 1;
        }
    }
}

fn slice_eq(hay: &[u8], needle: &[u8], nocase: bool, wide: bool) -> bool {
    if hay.len() != needle.len() {
        return false;
    }
    if !nocase {
        return hay == needle;
    }
    if wide {
        hay.iter()
            .zip(needle.iter())
            .enumerate()
            .all(|(index, (left, right))| {
                if index % 2 == 0 {
                    left.eq_ignore_ascii_case(right)
                } else {
                    left == right
                }
            })
    } else {
        hay.iter()
            .zip(needle.iter())
            .all(|(left, right)| left.eq_ignore_ascii_case(right))
    }
}

fn is_fullword(bytes: &[u8], offset: usize, length: usize, wide: bool) -> bool {
    let before_ok = if offset == 0 {
        true
    } else if wide {
        offset < 2 || !is_wide_word_char(bytes, offset - 2)
    } else {
        !is_ascii_word_char(bytes[offset - 1])
    };
    let end = offset + length;
    let after_ok = if end >= bytes.len() {
        true
    } else if wide {
        end + 1 >= bytes.len() || !is_wide_word_char(bytes, end)
    } else {
        !is_ascii_word_char(bytes[end])
    };
    before_ok && after_ok
}

fn is_ascii_word_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn is_wide_word_char(bytes: &[u8], offset: usize) -> bool {
    if offset + 1 >= bytes.len() {
        return false;
    }
    bytes[offset + 1] == 0 && is_ascii_word_char(bytes[offset])
}

fn find_hex_offsets(bytes: &[u8], tokens: &[HexToken]) -> Result<Vec<(usize, usize)>, YaraError> {
    if tokens.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut steps = 0usize;
    for start in 0..bytes.len() {
        if let Some(length) = match_hex_at(bytes, start, tokens, &mut steps)? {
            out.push((start, length));
            if out.len() >= MAX_YARA_MATCHES_PER_STRING {
                break;
            }
        }
        if steps >= MAX_YARA_HEX_STEPS {
            return Err(YaraError::new(
                "hex matcher exceeded the step budget on this artifact",
            ));
        }
    }
    Ok(out)
}

fn match_hex_at(
    bytes: &[u8],
    start: usize,
    tokens: &[HexToken],
    steps: &mut usize,
) -> Result<Option<usize>, YaraError> {
    match_hex_from(bytes, start, tokens, 0, steps)
}

fn match_hex_from(
    bytes: &[u8],
    pos: usize,
    tokens: &[HexToken],
    token_index: usize,
    steps: &mut usize,
) -> Result<Option<usize>, YaraError> {
    *steps = steps.saturating_add(1);
    if *steps >= MAX_YARA_HEX_STEPS {
        return Err(YaraError::new(
            "hex matcher exceeded the step budget on this artifact",
        ));
    }
    if token_index >= tokens.len() {
        return Ok(Some(pos));
    }
    match &tokens[token_index] {
        HexToken::Byte { value, mask } => {
            if pos >= bytes.len() {
                return Ok(None);
            }
            if (bytes[pos] & mask) != (*value & mask) {
                return Ok(None);
            }
            match_hex_from(bytes, pos + 1, tokens, token_index + 1, steps)
        }
        HexToken::Jump { min, max } => {
            let max_possible = bytes.len().saturating_sub(pos);
            let upper = (*max).min(max_possible);
            if *min > upper {
                return Ok(None);
            }
            let mut best: Option<usize> = None;
            for skip in *min..=upper {
                if let Some(end) =
                    match_hex_from(bytes, pos + skip, tokens, token_index + 1, steps)?
                {
                    best = Some(end);
                    break;
                }
            }
            Ok(best)
        }
    }
}

fn find_regex_offsets(bytes: &[u8], regex: &Regex) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for found in regex.find_iter(bytes) {
        let length = found.end().saturating_sub(found.start());
        if length == 0 {
            continue;
        }
        out.push((found.start(), length));
        if out.len() >= MAX_YARA_MATCHES_PER_STRING {
            break;
        }
    }
    out
}

fn hit_at(bytes: &[u8], identifier: &str, offset: usize, length: usize) -> YaraStringHit {
    let end = offset.saturating_add(length).min(bytes.len());
    let start = offset.min(bytes.len());
    let context_start = start.saturating_sub(8);
    let context_end = (end + 8)
        .min(bytes.len())
        .min(context_start + MAX_YARA_CONTEXT_BYTES);
    let slice = &bytes[context_start..context_end];
    YaraStringHit {
        identifier: identifier.to_string(),
        offset: start as u64,
        length: length as u64,
        hex: hex_encode(slice),
        ascii: ascii_encode(slice),
    }
}

fn eval_condition(
    condition: &Condition,
    matched: &BTreeSet<String>,
    strings: &[CompiledString],
    filesize: u64,
) -> Result<bool, YaraError> {
    eval_condition_depth(condition, matched, strings, filesize, 0)
}

fn eval_condition_depth(
    condition: &Condition,
    matched: &BTreeSet<String>,
    strings: &[CompiledString],
    filesize: u64,
    depth: usize,
) -> Result<bool, YaraError> {
    if depth > MAX_YARA_CONDITION_DEPTH {
        return Err(YaraError::new("condition nesting exceeds the depth cap"));
    }
    match condition {
        Condition::True => Ok(true),
        Condition::StringMatch(identifier) => Ok(matched.contains(identifier)),
        Condition::Not(inner) => Ok(!eval_condition_depth(
            inner,
            matched,
            strings,
            filesize,
            depth + 1,
        )?),
        Condition::And(left, right) => {
            Ok(
                eval_condition_depth(left, matched, strings, filesize, depth + 1)?
                    && eval_condition_depth(right, matched, strings, filesize, depth + 1)?,
            )
        }
        Condition::Or(left, right) => {
            Ok(
                eval_condition_depth(left, matched, strings, filesize, depth + 1)?
                    || eval_condition_depth(right, matched, strings, filesize, depth + 1)?,
            )
        }
        Condition::Of { count, set } => {
            let ids = resolve_set(set, strings)?;
            if ids.is_empty() {
                return Ok(false);
            }
            let hit_count = ids.iter().filter(|id| matched.contains(**id)).count();
            Ok(match count {
                OfCount::All => hit_count == ids.len(),
                OfCount::Any => hit_count > 0,
                OfCount::AtLeast(needed) => hit_count >= *needed,
            })
        }
        Condition::Filesize { op, value } => Ok(match op {
            CmpOp::Lt => filesize < *value,
            CmpOp::Gt => filesize > *value,
            CmpOp::Le => filesize <= *value,
            CmpOp::Ge => filesize >= *value,
            CmpOp::Eq => filesize == *value,
        }),
    }
}

fn resolve_set<'a>(
    set: &'a StringSet,
    strings: &'a [CompiledString],
) -> Result<Vec<&'a str>, YaraError> {
    match set {
        StringSet::Them => Ok(strings
            .iter()
            .map(|item| item.identifier.as_str())
            .collect()),
        StringSet::Prefix(prefix) => Ok(strings
            .iter()
            .filter(|item| item.identifier.starts_with(prefix))
            .map(|item| item.identifier.as_str())
            .collect()),
        StringSet::List(ids) => {
            let known: HashSet<&str> = strings
                .iter()
                .map(|item| item.identifier.as_str())
                .collect();
            for id in ids {
                if !known.contains(id.as_str()) {
                    return Err(YaraError::new(format!(
                        "condition references unknown string {id}"
                    )));
                }
            }
            Ok(ids.iter().map(String::as_str).collect())
        }
    }
}

fn extract_iocs(bytes: &[u8], matches: &[YaraMatchedRule]) -> Vec<YaraIoc> {
    let mut iocs = Vec::new();
    let text = ascii_lossy(bytes);
    collect_regex_iocs(
        &text,
        "url",
        r#"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,180}"#,
        "",
        &mut iocs,
    );
    collect_regex_iocs(
        &text,
        "ip",
        r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b",
        "",
        &mut iocs,
    );
    collect_regex_iocs(
        &text,
        "email",
        r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,64}\.[A-Za-z]{2,24}\b",
        "",
        &mut iocs,
    );
    collect_regex_iocs(&text, "onion", r"\b[a-z2-7]{16,56}\.onion\b", "", &mut iocs);
    collect_regex_iocs(
        &text,
        "hash",
        r"\b[A-Fa-f0-9]{32}\b|\b[A-Fa-f0-9]{40}\b|\b[A-Fa-f0-9]{64}\b",
        "",
        &mut iocs,
    );
    for matched in matches {
        iocs.push(YaraIoc {
            kind: "signature".to_string(),
            value: matched.name.clone(),
            source_rule: matched.name.clone(),
        });
        for hit in &matched.strings {
            collect_regex_iocs(
                &hit.ascii,
                "url",
                r#"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,180}"#,
                &matched.name,
                &mut iocs,
            );
        }
    }
    iocs
}

fn collect_regex_iocs(
    text: &str,
    kind: &str,
    pattern: &str,
    source_rule: &str,
    out: &mut Vec<YaraIoc>,
) {
    let compiled = RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_SIZE_LIMIT)
        .build();
    let Ok(regex) = compiled else {
        return;
    };
    for found in regex.find_iter(text.as_bytes()) {
        if out.len() >= 256 {
            return;
        }
        if let Ok(value) = std::str::from_utf8(found.as_bytes()) {
            out.push(YaraIoc {
                kind: kind.to_string(),
                value: value.to_string(),
                source_rule: source_rule.to_string(),
            });
        }
    }
}

fn ascii_lossy(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| {
            if byte.is_ascii_graphic() || *byte == b' ' || *byte == b'\n' || *byte == b'\t' {
                char::from(*byte)
            } else {
                ' '
            }
        })
        .collect()
}

// --- lexer / parser -------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum Token {
    Ident(String),
    StringId(String),
    Number(u64),
    Text(Vec<u8>),
    Hex(String),
    Regex { pattern: String, flags: String },
    LBrace,
    RBrace,
    LParen,
    RParen,
    Colon,
    Comma,
    Equal,
    Lt,
    Gt,
    Le,
    Ge,
    EqEq,
    Star,
}

struct Parser {
    tokens: Vec<Token>,
    index: usize,
}

impl Parser {
    fn is_eof(&self) -> bool {
        self.index >= self.tokens.len()
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.index)
    }

    fn bump(&mut self) -> Result<Token, YaraError> {
        let token = self
            .tokens
            .get(self.index)
            .cloned()
            .ok_or_else(|| YaraError::new("unexpected end of rule source"))?;
        self.index += 1;
        Ok(token)
    }

    fn expect_ident(&mut self) -> Result<String, YaraError> {
        match self.bump()? {
            Token::Ident(value) => Ok(value),
            other => Err(YaraError::new(format!(
                "expected identifier, found {other:?}"
            ))),
        }
    }

    fn eat_ident(&mut self, expected: &str) -> bool {
        match self.peek() {
            Some(Token::Ident(value)) if value.eq_ignore_ascii_case(expected) => {
                self.index += 1;
                true
            }
            _ => false,
        }
    }

    fn parse_rule(&mut self) -> Result<CompiledRule, YaraError> {
        while self.eat_ident("private") || self.eat_ident("global") {}
        if !self.eat_ident("rule") {
            return Err(YaraError::new("expected `rule`"));
        }
        let name = self.expect_ident()?;
        if !is_rule_name(&name) {
            return Err(YaraError::new(format!("invalid rule name {name:?}")));
        }
        let mut tags = Vec::new();
        if matches!(self.peek(), Some(Token::Colon)) {
            self.bump()?;
            loop {
                match self.peek() {
                    Some(Token::Ident(_)) => tags.push(self.expect_ident()?),
                    Some(Token::LBrace) => break,
                    _ => {
                        return Err(YaraError::new("expected tag or `{` after rule name"));
                    }
                }
            }
        }
        match self.bump()? {
            Token::LBrace => {}
            _ => return Err(YaraError::new("expected `{` to open rule body")),
        }
        let mut meta = BTreeMap::new();
        let mut strings = Vec::new();
        let mut condition = None;
        loop {
            if matches!(self.peek(), Some(Token::RBrace)) {
                self.bump()?;
                break;
            }
            if self.eat_ident("meta") {
                self.expect_colon()?;
                self.parse_meta(&mut meta)?;
                continue;
            }
            if self.eat_ident("strings") {
                self.expect_colon()?;
                self.parse_strings(&mut strings)?;
                continue;
            }
            if self.eat_ident("condition") {
                self.expect_colon()?;
                condition = Some(self.parse_condition(0)?);
                continue;
            }
            return Err(YaraError::new(
                "expected meta, strings, condition, or `}` in rule body",
            ));
        }
        let condition = condition.ok_or_else(|| YaraError::new("rule is missing a condition"))?;
        if strings.len() > MAX_YARA_STRINGS_PER_RULE {
            return Err(YaraError::new(format!(
                "rule {name} declares more than {MAX_YARA_STRINGS_PER_RULE} strings"
            )));
        }
        let severity = meta
            .get("severity")
            .cloned()
            .or_else(|| tags.iter().find(|tag| is_severity(tag)).cloned())
            .unwrap_or_else(|| "medium".to_string());
        Ok(CompiledRule {
            name,
            tags,
            meta,
            severity,
            strings,
            condition,
        })
    }

    fn expect_colon(&mut self) -> Result<(), YaraError> {
        match self.bump()? {
            Token::Colon => Ok(()),
            _ => Err(YaraError::new("expected `:`")),
        }
    }

    fn parse_meta(&mut self, meta: &mut BTreeMap<String, String>) -> Result<(), YaraError> {
        loop {
            match self.peek() {
                Some(Token::Ident(value))
                    if matches!(
                        value.to_ascii_lowercase().as_str(),
                        "strings" | "condition" | "meta"
                    ) =>
                {
                    break;
                }
                Some(Token::RBrace) => break,
                Some(Token::Ident(_)) => {
                    let key = self.expect_ident()?;
                    match self.bump()? {
                        Token::Equal => {}
                        _ => return Err(YaraError::new("expected `=` in meta")),
                    }
                    let value = match self.bump()? {
                        Token::Text(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
                        Token::Ident(text) => text,
                        Token::Number(number) => number.to_string(),
                        _ => return Err(YaraError::new("expected meta value")),
                    };
                    meta.insert(key, value);
                }
                _ => break,
            }
        }
        Ok(())
    }

    fn parse_strings(&mut self, strings: &mut Vec<CompiledString>) -> Result<(), YaraError> {
        loop {
            match self.peek() {
                Some(Token::Ident(value))
                    if matches!(
                        value.to_ascii_lowercase().as_str(),
                        "strings" | "condition" | "meta"
                    ) =>
                {
                    break;
                }
                Some(Token::RBrace) => break,
                Some(Token::StringId(_)) => {
                    strings.push(self.parse_string_decl()?);
                }
                _ => break,
            }
        }
        Ok(())
    }

    fn parse_string_decl(&mut self) -> Result<CompiledString, YaraError> {
        let identifier = match self.bump()? {
            Token::StringId(value) => value,
            _ => return Err(YaraError::new("expected string identifier")),
        };
        match self.bump()? {
            Token::Equal => {}
            _ => return Err(YaraError::new("expected `=` after string identifier")),
        }
        let mut nocase = false;
        let mut ascii = false;
        let mut wide = false;
        let mut fullword = false;
        let pattern = match self.bump()? {
            Token::Text(bytes) => {
                self.parse_string_modifiers(&mut nocase, &mut ascii, &mut wide, &mut fullword);
                if !ascii && !wide {
                    ascii = true;
                }
                Pattern::Text {
                    needle_wide: utf16le(&bytes),
                    needle_ascii: bytes,
                    nocase,
                    ascii,
                    wide,
                    fullword,
                }
            }
            Token::Hex(body) => Pattern::Hex {
                tokens: parse_hex_pattern(&body)?,
            },
            Token::Regex { pattern, flags } => {
                if pattern.len() > MAX_YARA_REGEX_CHARS {
                    return Err(YaraError::new(format!(
                        "regex exceeds {MAX_YARA_REGEX_CHARS} characters"
                    )));
                }
                Pattern::Regex {
                    regex: compile_regex(&pattern, &flags)?,
                }
            }
            _ => {
                return Err(YaraError::new(
                    "expected text, hex, or regex string pattern",
                ));
            }
        };
        Ok(CompiledString {
            identifier,
            pattern,
        })
    }

    fn parse_string_modifiers(
        &mut self,
        nocase: &mut bool,
        ascii: &mut bool,
        wide: &mut bool,
        fullword: &mut bool,
    ) {
        loop {
            if self.eat_ident("nocase") {
                *nocase = true;
            } else if self.eat_ident("ascii") {
                *ascii = true;
            } else if self.eat_ident("wide") {
                *wide = true;
            } else if self.eat_ident("fullword") {
                *fullword = true;
            } else {
                break;
            }
        }
    }

    fn parse_condition(&mut self, depth: usize) -> Result<Condition, YaraError> {
        if depth > MAX_YARA_CONDITION_DEPTH {
            return Err(YaraError::new("condition nesting exceeds the depth cap"));
        }
        self.parse_or(depth)
    }

    fn parse_or(&mut self, depth: usize) -> Result<Condition, YaraError> {
        let mut left = self.parse_and(depth)?;
        while self.eat_ident("or") {
            let right = self.parse_and(depth)?;
            left = Condition::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self, depth: usize) -> Result<Condition, YaraError> {
        let mut left = self.parse_not(depth)?;
        while self.eat_ident("and") {
            let right = self.parse_not(depth)?;
            left = Condition::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_not(&mut self, depth: usize) -> Result<Condition, YaraError> {
        if self.eat_ident("not") {
            let inner = self.parse_not(depth + 1)?;
            return Ok(Condition::Not(Box::new(inner)));
        }
        self.parse_primary(depth)
    }

    fn parse_primary(&mut self, depth: usize) -> Result<Condition, YaraError> {
        if matches!(self.peek(), Some(Token::LParen)) {
            self.bump()?;
            let inner = self.parse_condition(depth + 1)?;
            match self.bump()? {
                Token::RParen => return Ok(inner),
                _ => return Err(YaraError::new("expected `)` in condition")),
            }
        }
        if self.eat_ident("true") {
            return Ok(Condition::True);
        }
        if self.eat_ident("filesize") {
            let op = self.parse_cmp_op()?;
            let value = match self.bump()? {
                Token::Number(number) => number,
                _ => return Err(YaraError::new("expected integer after filesize comparison")),
            };
            return Ok(Condition::Filesize { op, value });
        }
        if let Some(count) = self.parse_of_count()? {
            if !self.eat_ident("of") {
                return Err(YaraError::new("expected `of` after quantifier"));
            }
            let set = self.parse_string_set()?;
            return Ok(Condition::Of { count, set });
        }
        match self.peek() {
            Some(Token::StringId(_)) => {
                let identifier = match self.bump()? {
                    Token::StringId(value) => value,
                    _ => return Err(YaraError::new("expected string identifier")),
                };
                Ok(Condition::StringMatch(identifier))
            }
            _ => Err(YaraError::new("expected condition expression")),
        }
    }

    fn parse_of_count(&mut self) -> Result<Option<OfCount>, YaraError> {
        if self.eat_ident("all") {
            return Ok(Some(OfCount::All));
        }
        if self.eat_ident("any") {
            return Ok(Some(OfCount::Any));
        }
        match self.peek() {
            Some(Token::Number(number)) => {
                let value = *number as usize;
                self.bump()?;
                Ok(Some(OfCount::AtLeast(value)))
            }
            _ => Ok(None),
        }
    }

    fn parse_string_set(&mut self) -> Result<StringSet, YaraError> {
        if self.eat_ident("them") {
            return Ok(StringSet::Them);
        }
        match self.bump()? {
            Token::LParen => {}
            _ => return Err(YaraError::new("expected `them` or `(` after `of`")),
        }
        if let Some(Token::StringId(prefix)) = self.peek().cloned()
            && matches!(self.tokens.get(self.index + 1), Some(Token::Star))
        {
            self.bump()?;
            self.bump()?;
            match self.bump()? {
                Token::RParen => {
                    let trimmed = prefix.trim_end_matches('*').to_string();
                    return Ok(StringSet::Prefix(trimmed));
                }
                _ => return Err(YaraError::new("expected `)` after string prefix")),
            }
        }
        let mut ids = Vec::new();
        loop {
            match self.bump()? {
                Token::StringId(value) => ids.push(value),
                _ => return Err(YaraError::new("expected string identifier in set")),
            }
            match self.peek() {
                Some(Token::Comma) => {
                    self.bump()?;
                }
                Some(Token::RParen) => {
                    self.bump()?;
                    break;
                }
                _ => return Err(YaraError::new("expected `,` or `)` in string set")),
            }
        }
        Ok(StringSet::List(ids))
    }

    fn parse_cmp_op(&mut self) -> Result<CmpOp, YaraError> {
        match self.bump()? {
            Token::Lt => Ok(CmpOp::Lt),
            Token::Gt => Ok(CmpOp::Gt),
            Token::Le => Ok(CmpOp::Le),
            Token::Ge => Ok(CmpOp::Ge),
            Token::EqEq => Ok(CmpOp::Eq),
            _ => Err(YaraError::new("expected filesize comparison operator")),
        }
    }
}

fn tokenize(source: &str) -> Result<Vec<Token>, YaraError> {
    let chars: Vec<char> = source.chars().collect();
    let mut tokens = Vec::new();
    let mut index = 0usize;
    while index < chars.len() {
        let ch = chars[index];
        if ch.is_whitespace() {
            index += 1;
            continue;
        }
        if ch == '/' && chars.get(index + 1) == Some(&'/') {
            index += 2;
            while index < chars.len() && chars[index] != '\n' {
                index += 1;
            }
            continue;
        }
        if ch == '/' && chars.get(index + 1) == Some(&'*') {
            index += 2;
            let mut closed = false;
            while index + 1 < chars.len() {
                if chars[index] == '*' && chars[index + 1] == '/' {
                    index += 2;
                    closed = true;
                    break;
                }
                index += 1;
            }
            if !closed {
                return Err(YaraError::new("unterminated block comment"));
            }
            continue;
        }
        if ch == '"' {
            let (bytes, next) = read_text_literal(&chars, index)?;
            tokens.push(Token::Text(bytes));
            index = next;
            continue;
        }
        if ch == '{' && looks_like_hex_block(&chars, index) {
            let (body, next) = read_hex_literal(&chars, index)?;
            tokens.push(Token::Hex(body));
            index = next;
            continue;
        }
        if ch == '/' {
            let (pattern, flags, next) = read_regex_literal(&chars, index)?;
            tokens.push(Token::Regex { pattern, flags });
            index = next;
            continue;
        }
        if ch == '$' {
            let (ident, next) = read_string_id(&chars, index)?;
            tokens.push(Token::StringId(ident));
            index = next;
            continue;
        }
        if ch.is_ascii_digit() {
            let (number, next) = read_number(&chars, index)?;
            tokens.push(Token::Number(number));
            index = next;
            continue;
        }
        if is_ident_start(ch) {
            let (ident, next) = read_ident(&chars, index);
            tokens.push(Token::Ident(ident));
            index = next;
            continue;
        }
        let (token, next) = read_punct(&chars, index)?;
        tokens.push(token);
        index = next;
    }
    Ok(tokens)
}

fn looks_like_hex_block(chars: &[char], start: usize) -> bool {
    let mut index = start + 1;
    while index < chars.len() && chars[index].is_whitespace() {
        index += 1;
    }
    matches!(
        chars.get(index),
        Some(ch) if ch.is_ascii_hexdigit() || *ch == '?' || *ch == '['
    )
}

fn read_text_literal(chars: &[char], start: usize) -> Result<(Vec<u8>, usize), YaraError> {
    let mut index = start + 1;
    let mut out = Vec::new();
    while index < chars.len() {
        let ch = chars[index];
        if ch == '"' {
            return Ok((out, index + 1));
        }
        if ch == '\\' {
            index += 1;
            let escaped = chars
                .get(index)
                .copied()
                .ok_or_else(|| YaraError::new("unterminated string escape"))?;
            match escaped {
                'n' => out.push(b'\n'),
                't' => out.push(b'\t'),
                'r' => out.push(b'\r'),
                '\\' => out.push(b'\\'),
                '"' => out.push(b'"'),
                'x' => {
                    let hi = chars.get(index + 1).copied();
                    let lo = chars.get(index + 2).copied();
                    match (hi, lo) {
                        (Some(hi), Some(lo)) => {
                            let value = parse_hex_byte(hi, lo)?;
                            out.push(value);
                            index += 2;
                        }
                        _ => return Err(YaraError::new("truncated \\x escape")),
                    }
                }
                other => {
                    if other.is_ascii() {
                        out.push(other as u8);
                    } else {
                        return Err(YaraError::new("non-ascii escape in string"));
                    }
                }
            }
            index += 1;
            continue;
        }
        if ch.is_ascii() {
            out.push(ch as u8);
        } else {
            let mut buf = [0u8; 4];
            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
        }
        index += 1;
    }
    Err(YaraError::new("unterminated text string"))
}

fn read_hex_literal(chars: &[char], start: usize) -> Result<(String, usize), YaraError> {
    let mut index = start + 1;
    let mut body = String::new();
    while index < chars.len() {
        if chars[index] == '}' {
            return Ok((body, index + 1));
        }
        body.push(chars[index]);
        index += 1;
    }
    Err(YaraError::new("unterminated hex string"))
}

fn read_regex_literal(chars: &[char], start: usize) -> Result<(String, String, usize), YaraError> {
    let mut index = start + 1;
    let mut pattern = String::new();
    while index < chars.len() {
        let ch = chars[index];
        if ch == '\\' {
            pattern.push(ch);
            index += 1;
            if index >= chars.len() {
                return Err(YaraError::new("unterminated regex escape"));
            }
            pattern.push(chars[index]);
            index += 1;
            continue;
        }
        if ch == '/' {
            index += 1;
            let mut flags = String::new();
            while index < chars.len() && chars[index].is_ascii_alphabetic() {
                flags.push(chars[index]);
                index += 1;
            }
            return Ok((pattern, flags, index));
        }
        pattern.push(ch);
        index += 1;
    }
    Err(YaraError::new("unterminated regex"))
}

fn read_string_id(chars: &[char], start: usize) -> Result<(String, usize), YaraError> {
    let mut index = start + 1;
    if index >= chars.len() || !is_ident_start(chars[index]) {
        return Err(YaraError::new("invalid string identifier"));
    }
    let begin = index;
    index += 1;
    while index < chars.len() && is_ident_continue(chars[index]) {
        index += 1;
    }
    let ident: String = chars[begin..index].iter().collect();
    Ok((format!("${ident}"), index))
}

fn read_number(chars: &[char], start: usize) -> Result<(u64, usize), YaraError> {
    let mut index = start;
    while index < chars.len() && chars[index].is_ascii_digit() {
        index += 1;
    }
    let text: String = chars[start..index].iter().collect();
    let number = text
        .parse::<u64>()
        .map_err(|_| YaraError::new("invalid integer"))?;
    Ok((number, index))
}

fn read_ident(chars: &[char], start: usize) -> (String, usize) {
    let mut index = start + 1;
    while index < chars.len() && is_ident_continue(chars[index]) {
        index += 1;
    }
    (chars[start..index].iter().collect(), index)
}

fn read_punct(chars: &[char], start: usize) -> Result<(Token, usize), YaraError> {
    let ch = chars[start];
    let next = chars.get(start + 1).copied();
    match (ch, next) {
        ('<', Some('=')) => Ok((Token::Le, start + 2)),
        ('>', Some('=')) => Ok((Token::Ge, start + 2)),
        ('=', Some('=')) => Ok((Token::EqEq, start + 2)),
        ('{', _) => Ok((Token::LBrace, start + 1)),
        ('}', _) => Ok((Token::RBrace, start + 1)),
        ('(', _) => Ok((Token::LParen, start + 1)),
        (')', _) => Ok((Token::RParen, start + 1)),
        (':', _) => Ok((Token::Colon, start + 1)),
        (',', _) => Ok((Token::Comma, start + 1)),
        ('=', _) => Ok((Token::Equal, start + 1)),
        ('<', _) => Ok((Token::Lt, start + 1)),
        ('>', _) => Ok((Token::Gt, start + 1)),
        ('*', _) => Ok((Token::Star, start + 1)),
        _ => Err(YaraError::new(format!("unexpected character {ch:?}"))),
    }
}

fn parse_hex_pattern(body: &str) -> Result<Vec<HexToken>, YaraError> {
    let chars: Vec<char> = body.chars().collect();
    let mut tokens = Vec::new();
    let mut index = 0usize;
    while index < chars.len() {
        if chars[index].is_whitespace() {
            index += 1;
            continue;
        }
        if chars[index] == '[' {
            let (jump, next) = parse_hex_jump(&chars, index)?;
            tokens.push(jump);
            index = next;
            continue;
        }
        let (byte, next) = parse_hex_byte_token(&chars, index)?;
        tokens.push(byte);
        index = next;
    }
    if tokens.is_empty() {
        return Err(YaraError::new("empty hex string"));
    }
    Ok(tokens)
}

fn parse_hex_jump(chars: &[char], start: usize) -> Result<(HexToken, usize), YaraError> {
    let mut index = start + 1;
    let min_text = read_jump_number(chars, &mut index)?;
    let mut max_text = min_text.clone();
    if chars.get(index) == Some(&'-') {
        index += 1;
        if chars.get(index) == Some(&']') {
            return Err(YaraError::new("unbounded hex jumps are refused"));
        }
        max_text = read_jump_number(chars, &mut index)?;
    }
    if chars.get(index) != Some(&']') {
        return Err(YaraError::new("unterminated hex jump"));
    }
    let min = min_text
        .parse::<usize>()
        .map_err(|_| YaraError::new("invalid hex jump"))?;
    let max = max_text
        .parse::<usize>()
        .map_err(|_| YaraError::new("invalid hex jump"))?;
    if min > max {
        return Err(YaraError::new("hex jump min exceeds max"));
    }
    if max > MAX_YARA_HEX_JUMP {
        return Err(YaraError::new(format!(
            "hex jump exceeds {MAX_YARA_HEX_JUMP}"
        )));
    }
    Ok((HexToken::Jump { min, max }, index + 1))
}

fn read_jump_number(chars: &[char], index: &mut usize) -> Result<String, YaraError> {
    while chars.get(*index).is_some_and(|ch| ch.is_whitespace()) {
        *index += 1;
    }
    let start = *index;
    while chars.get(*index).is_some_and(|ch| ch.is_ascii_digit()) {
        *index += 1;
    }
    if start == *index {
        return Err(YaraError::new("expected jump length"));
    }
    Ok(chars[start..*index].iter().collect())
}

fn parse_hex_byte_token(chars: &[char], start: usize) -> Result<(HexToken, usize), YaraError> {
    let first = chars
        .get(start)
        .copied()
        .ok_or_else(|| YaraError::new("truncated hex byte"))?;
    let second = chars
        .get(start + 1)
        .copied()
        .ok_or_else(|| YaraError::new("truncated hex byte"))?;
    let (hi_mask, hi_val) = hex_nibble(first)?;
    let (lo_mask, lo_val) = hex_nibble(second)?;
    Ok((
        HexToken::Byte {
            value: (hi_val << 4) | lo_val,
            mask: (hi_mask << 4) | lo_mask,
        },
        start + 2,
    ))
}

fn hex_nibble(ch: char) -> Result<(u8, u8), YaraError> {
    if ch == '?' {
        return Ok((0, 0));
    }
    let value = ch
        .to_digit(16)
        .ok_or_else(|| YaraError::new(format!("invalid hex nibble {ch:?}")))?;
    Ok((0x0f, value as u8))
}

fn parse_hex_byte(hi: char, lo: char) -> Result<u8, YaraError> {
    let high = hi
        .to_digit(16)
        .ok_or_else(|| YaraError::new("invalid \\x escape"))?;
    let low = lo
        .to_digit(16)
        .ok_or_else(|| YaraError::new("invalid \\x escape"))?;
    Ok(((high << 4) | low) as u8)
}

fn compile_regex(pattern: &str, flags: &str) -> Result<Regex, YaraError> {
    let mut builder = RegexBuilder::new(pattern);
    builder.size_limit(REGEX_SIZE_LIMIT);
    builder.dfa_size_limit(REGEX_SIZE_LIMIT);
    for flag in flags.chars() {
        match flag {
            'i' => {
                builder.case_insensitive(true);
            }
            's' => {
                builder.dot_matches_new_line(true);
            }
            other => {
                return Err(YaraError::new(format!("unsupported regex flag {other:?}")));
            }
        }
    }
    builder
        .build()
        .map_err(|error| YaraError::new(format!("invalid regex: {error}")))
}

fn utf16le(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(*byte);
        out.push(0);
    }
    out
}

fn is_ident_start(ch: char) -> bool {
    ch.is_ascii_alphabetic() || ch == '_'
}

fn is_ident_continue(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

fn is_rule_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if is_ident_start(first) => chars.all(is_ident_continue),
        _ => false,
    }
}

fn is_severity(tag: &str) -> bool {
    matches!(
        tag.to_ascii_lowercase().as_str(),
        "critical" | "high" | "medium" | "low" | "info"
    )
}

fn sanitize_filename(name: &str) -> String {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        "artifact.bin".to_string()
    } else {
        trimmed.chars().take(180).collect()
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

fn b64_val(byte: u8) -> Result<u8, YaraError> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(YaraError::new("invalid base64 character")),
    }
}

const BUILTIN_RULES: &str = r#"
rule pe_mz_header : high executable {
  meta:
    description = "DOS MZ header typical of PE files"
    severity = "high"
  strings:
    $mz = { 4D 5A }
  condition:
    $mz and filesize > 2
}

rule elf_header : high executable {
  meta:
    description = "ELF magic"
    severity = "high"
  strings:
    $elf = { 7F 45 4C 46 }
  condition:
    $elf
}

rule macho_header : high executable {
  meta:
    description = "Mach-O 64-bit magic"
    severity = "high"
  strings:
    $macho = { CF FA ED FE }
  condition:
    $macho
}

rule pe_header_jump : medium executable {
  meta:
    description = "MZ header with a bounded jump to the PE signature"
    severity = "medium"
  strings:
    $pe = { 4D 5A ?? ?? [2-64] 50 45 }
  condition:
    $pe
}

rule pem_private_key : critical credential {
  meta:
    description = "PEM private key block"
    severity = "critical"
  strings:
    $rsa = "BEGIN RSA PRIVATE KEY"
    $ec = "BEGIN EC PRIVATE KEY"
    $pkcs8 = "BEGIN PRIVATE KEY"
    $openssh = "BEGIN OPENSSH PRIVATE KEY"
  condition:
    any of them
}

rule pem_certificate : medium certificate {
  meta:
    description = "PEM certificate block"
    severity = "medium"
  strings:
    $cert = "BEGIN CERTIFICATE"
  condition:
    $cert
}

rule upx_packer : medium packer {
  meta:
    description = "UPX packer marker"
    severity = "medium"
  strings:
    $upx = "UPX!"
  condition:
    $upx
}

rule powershell_encoded : high loader {
  meta:
    description = "PowerShell encoded command or base64 loader"
    severity = "high"
  strings:
    $enc = "EncodedCommand" nocase
    $b64 = "FromBase64String" nocase
    $iex = "Invoke-Expression" nocase
  condition:
    any of them
}

rule windows_shell_loader : medium loader {
  meta:
    description = "Windows command shell invocation"
    severity = "medium"
  strings:
    $cmd = "cmd.exe" nocase
    $ps = "powershell" nocase
  condition:
    any of them
}

rule unix_shell_loader : medium loader {
  meta:
    description = "Unix shell invocation"
    severity = "medium"
  strings:
    $sh = "/bin/sh"
    $bash = "/bin/bash"
  condition:
    any of them
}

rule embedded_http_url : medium c2 {
  meta:
    description = "Embedded HTTP or HTTPS URL"
    severity = "medium"
  strings:
    $url = /https?:\/\/[A-Za-z0-9._~:\/?#\[\]@!$&'()*+,;=%-]{4,180}/i
  condition:
    $url
}

rule embedded_ipv4 : low network {
  meta:
    description = "Dotted IPv4 address"
    severity = "low"
  strings:
    $ip = /\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b/
  condition:
    $ip
}

rule tor_onion : high network {
  meta:
    description = "Tor .onion hostname"
    severity = "high"
  strings:
    $onion = /[a-z2-7]{16,56}\.onion/i
  condition:
    $onion
}

rule aws_access_key : high credential {
  meta:
    description = "AWS-style access key identifier"
    severity = "high"
  strings:
    $akia = /AKIA[0-9A-Z]{16}/
  condition:
    $akia
}

rule wide_powershell : high loader {
  meta:
    description = "UTF-16LE PowerShell marker"
    severity = "high"
  strings:
    $wide = "powershell" wide nocase
  condition:
    $wide
}

rule mz_and_url : high c2 {
  meta:
    description = "PE header combined with an embedded URL"
    severity = "high"
  strings:
    $mz = { 4D 5A }
    $url = /https?:\/\//
  condition:
    $mz and $url
}
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_text_hex_regex_and_tags() {
        let source = r#"
            rule demo_rule : high demo {
              meta:
                author = "bastion"
                severity = "high"
              strings:
                $a = "Hello" nocase
                $b = { 4D 5A ?? 00 }
                $c = /c2\.example/i
              condition:
                $a and ($b or not $c)
            }
        "#;
        let rules = list_rules(source).expect("parse");
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].name, "demo_rule");
        assert_eq!(rules[0].tags, vec!["high".to_string(), "demo".to_string()]);
        assert_eq!(rules[0].string_ids.len(), 3);
    }

    #[test]
    fn hex_wildcards_and_jumps_match() {
        let source = r#"
            rule hex_jump {
              strings:
                $a = { 4D 5A ?? 00 [2-4] 50 45 }
              condition:
                $a
            }
        "#;
        let mut artifact = vec![0x4D, 0x5A, 0x90, 0x00, 0x11, 0x22, 0x50, 0x45];
        artifact.extend_from_slice(b"tail");
        let report = scan_yara_bytes(&artifact, "jump.bin", Some(source)).expect("scan");
        assert_eq!(report.matched_rule_count, 1);
        assert_eq!(report.matches[0].strings[0].offset, 0);
    }

    #[test]
    fn wide_utf16le_strings_match() {
        let source = r#"
            rule wide_text {
              strings:
                $a = "MZ" wide
              condition:
                $a
            }
        "#;
        let artifact = b"xxM\x00Z\x00yy";
        let report = scan_yara_bytes(artifact, "wide.bin", Some(source)).expect("scan");
        assert_eq!(report.matched_rule_count, 1);
        assert_eq!(report.matches[0].strings[0].offset, 2);
    }

    #[test]
    fn boolean_condition_and_filesize() {
        let source = r#"
            rule cond {
              strings:
                $a = "alpha"
                $b = "bravo"
                $c = "charlie"
              condition:
                $a and ($b or not $c) and filesize > 4
            }
        "#;
        let hit = scan_yara_bytes(b"alpha bravo", "ok.bin", Some(source)).expect("hit");
        assert_eq!(hit.matched_rule_count, 1);
        let miss = scan_yara_bytes(b"alpha charlie", "miss.bin", Some(source)).expect("miss");
        assert_eq!(miss.matched_rule_count, 0);
        let small = scan_yara_bytes(b"a", "small.bin", Some(source)).expect("small");
        assert_eq!(small.matched_rule_count, 0);
    }

    #[test]
    fn quantifiers_of_them_and_prefix() {
        let source = r#"
            rule quant {
              strings:
                $c2_url = "http://"
                $c2_ip = "203.0.113.10"
                $other = "noop"
              condition:
                2 of ($c2*) and any of them
            }
        "#;
        let report =
            scan_yara_bytes(b"http://x 203.0.113.10", "q.bin", Some(source)).expect("scan");
        assert_eq!(report.matched_rule_count, 1);
        let miss = scan_yara_bytes(b"http://x", "q2.bin", Some(source)).expect("scan");
        assert_eq!(miss.matched_rule_count, 0);
    }

    #[test]
    fn oversized_artifact_and_regex_are_refused() {
        let huge = vec![0u8; MAX_YARA_BYTES + 1];
        let error = scan_yara_bytes(&huge, "huge.bin", None).expect_err("size");
        assert!(error.message.contains("maximum"));
        let long_regex = format!(
            "rule r {{ strings: $a = /{}/ condition: $a }}",
            "a".repeat(MAX_YARA_REGEX_CHARS + 1)
        );
        let error = scan_yara_bytes(b"abc", "x.bin", Some(&long_regex)).expect_err("regex");
        assert!(error.message.contains("regex"));
    }

    #[test]
    fn too_many_rules_are_refused() {
        let mut source = String::new();
        for index in 0..(MAX_YARA_RULES + 1) {
            source.push_str(&format!(
                "rule r{index} {{ strings: $a = \"x\" condition: $a }}\n"
            ));
        }
        let error = compile_rules(&source).expect_err("count");
        assert!(error.message.contains("rule count"));
    }

    #[test]
    fn builtin_sample_matches_high_signal_rules() {
        let report =
            scan_yara_bytes(&sample_yara_bytes(), SAMPLE_YARA_FILENAME, None).expect("scan");
        assert!(report.matched_rule_count >= 8);
        let names: BTreeSet<_> = report
            .matches
            .iter()
            .map(|item| item.name.as_str())
            .collect();
        assert!(names.contains("pe_mz_header"));
        assert!(names.contains("pem_private_key"));
        assert!(names.contains("tor_onion"));
        assert!(names.contains("embedded_http_url"));
        assert!(report.iocs.iter().any(|item| item.kind == "url"));
        assert!(report.passive_only);
        assert!(!report.live_scan);
        let again =
            scan_yara_bytes(&sample_yara_bytes(), SAMPLE_YARA_FILENAME, None).expect("scan2");
        assert_eq!(report.sha256, again.sha256);
        assert_eq!(report.matches, again.matches);
    }

    #[test]
    fn nocase_ascii_match() {
        let source = r#"
            rule nc {
              strings:
                $a = "PowerShell" nocase
              condition:
                $a
            }
        "#;
        let report = scan_yara_bytes(b"xx powershell yy", "n.bin", Some(source)).expect("scan");
        assert_eq!(report.matched_rule_count, 1);
    }

    #[test]
    fn unbounded_hex_jump_is_refused() {
        let source = r#"
            rule bad {
              strings:
                $a = { 4D 5A [4-] 50 45 }
              condition:
                $a
            }
        "#;
        let error = compile_rules(source).expect_err("jump");
        assert!(error.message.contains("unbounded") || error.message.contains("jump"));
    }
}
