//! Passive offline static binary analysis.
//!
//! Inspection is byte-oriented and never executes, emulates, or loads the
//! artifact. Parsers and the x86 decoder are pure Rust. Untrusted input is
//! size-capped and every parse failure returns an error instead of panicking.

use std::collections::{BTreeMap, BTreeSet};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use goblin::elf::header::{EM_386, EM_AARCH64, EM_X86_64, ET_DYN};
use goblin::elf::program_header::{PF_X, PT_GNU_RELRO, PT_GNU_STACK};
use goblin::elf::section_header::{SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHT_NOBITS};
use goblin::mach::constants::cputype::{
    CPU_TYPE_ARM, CPU_TYPE_ARM64, CPU_TYPE_X86, CPU_TYPE_X86_64,
};
use goblin::mach::constants::{VM_PROT_EXECUTE, VM_PROT_READ, VM_PROT_WRITE};
use goblin::mach::header::{MH_ALLOW_STACK_EXECUTION, MH_PIE};
use goblin::mach::load_command::CommandVariant;
use goblin::pe::dll_characteristic::{
    IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE, IMAGE_DLLCHARACTERISTICS_NX_COMPAT,
};
use goblin::pe::header::{COFF_MACHINE_ARM64, COFF_MACHINE_X86, COFF_MACHINE_X86_64};
use goblin::pe::section_table::{IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE};
use goblin::{Object, mach::Mach};
use iced_x86::{Decoder, DecoderOptions, FlowControl, Formatter, Instruction, NasmFormatter};
use md5::{Digest as Md5Digest, Md5};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use super::entity::EntityKind;

/// Maximum accepted binary size (16 MiB).
pub const MAX_BINARY_BYTES: usize = 16 * 1024 * 1024;
/// Maximum extracted strings.
pub const MAX_BINARY_STRINGS: usize = 2_000;
/// Maximum recovered functions.
pub const MAX_BINARY_FUNCTIONS: usize = 256;
/// Maximum disassembled instructions per function.
pub const MAX_INSTRUCTIONS_PER_FUNCTION: usize = 512;
/// Maximum sections retained in a report.
pub const MAX_BINARY_SECTIONS: usize = 256;
/// Maximum imports or exports retained.
pub const MAX_BINARY_SYMBOLS: usize = 2_000;
/// Minimum printable string length.
pub const MIN_STRING_LEN: usize = 4;
/// Maximum characters kept for one string.
pub const MAX_STRING_CHARS: usize = 256;
/// Bytes included in the hex preview.
pub const HEX_PREVIEW_BYTES: usize = 4_096;
/// Entropy at or above this value flags a packed section.
pub const PACKED_ENTROPY_THRESHOLD: f64 = 7.0;
/// Virtual/raw size ratio at or above this value flags a packed section.
pub const PACKED_SIZE_RATIO: f64 = 8.0;
/// Maximum IOCs accepted by one promotion.
pub const MAX_PROMOTE_IOCS: usize = 64;
/// Maximum characters in one promoted IOC value.
pub const MAX_PROMOTE_VALUE_CHARS: usize = 2_048;

const SAMPLE_FILENAME: &str = "bastion-sample-elf64";
const LOAD_BASE: u64 = 0x0040_0000;

/// Capability categories applied by the static triage rule table.
pub const CAPABILITY_ORDER: [&str; 6] = [
    "network",
    "process_memory",
    "crypto",
    "persistence",
    "filesystem",
    "anti_analysis",
];

/// One analyzed binary.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BinaryAnalysisReport {
    pub filename: String,
    pub size_bytes: u64,
    pub truncated: bool,
    pub format: String,
    pub architecture: String,
    pub bits: u32,
    pub entry_point_va: Option<u64>,
    pub sha256: String,
    pub md5: String,
    pub mitigations: SecurityMitigations,
    pub sections: Vec<BinarySection>,
    pub imports: Vec<BinaryImport>,
    pub exports: Vec<BinaryExport>,
    pub strings: Vec<BinaryString>,
    pub functions: Vec<BinaryFunction>,
    pub xrefs: Vec<BinaryXref>,
    pub hex_preview: String,
    pub notes: Vec<String>,
}

/// Security posture flags recovered from headers and symbols.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityMitigations {
    pub nx_dep: bool,
    pub pie_aslr: bool,
    pub relro: bool,
    pub stack_canary: bool,
    pub signed_or_cert_table: bool,
}

/// One section with entropy and packing suspicion.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BinarySection {
    pub name: String,
    pub virtual_address: u64,
    pub raw_size: u64,
    pub virtual_size: u64,
    pub permissions: String,
    pub writable_executable: bool,
    pub entropy: f64,
    pub packed_suspect: bool,
}

/// One imported symbol with defensive capability tags.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryImport {
    pub library: String,
    pub symbol: String,
    pub capabilities: Vec<String>,
    pub virtual_address: Option<u64>,
}

/// One exported symbol.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryExport {
    pub symbol: String,
    pub virtual_address: Option<u64>,
    pub capabilities: Vec<String>,
}

/// One extracted string and optional IOC class.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryString {
    pub offset: u64,
    pub encoding: String,
    pub value: String,
    pub ioc_kind: Option<String>,
    pub virtual_address: Option<u64>,
}

/// One recovered function with disassembly and CFG blocks.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BinaryFunction {
    pub name: String,
    pub start_va: u64,
    pub size: u64,
    pub xref_count: u32,
    pub instructions: Vec<BinaryInstruction>,
    pub basic_blocks: Vec<BasicBlock>,
}

/// One disassembled instruction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryInstruction {
    pub va: u64,
    pub hex_bytes: String,
    pub mnemonic: String,
    pub operands: String,
    pub comment: String,
    pub branch_target_va: Option<u64>,
}

/// One basic block in a function CFG.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BasicBlock {
    pub id: String,
    pub start_va: u64,
    pub end_va: u64,
    pub instructions: Vec<BinaryInstruction>,
    pub successors: Vec<CfgEdge>,
}

/// One CFG successor edge.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CfgEdge {
    pub target_block_id: String,
    pub target_va: u64,
    pub kind: String,
}

/// One cross-reference.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryXref {
    pub from_va: u64,
    pub to_va: Option<u64>,
    pub to_name: String,
    pub kind: String,
}

/// Promotion request for selected IOCs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryPromoteRequest {
    pub binary_sha256: String,
    pub iocs: Vec<BinaryPromoteIoc>,
}

/// One selected IOC.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryPromoteIoc {
    pub kind: String,
    pub value: String,
}

/// Validated entity write for one promoted IOC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BinaryPromoteItem {
    pub entity_kind: EntityKind,
    pub value: String,
    pub kind: String,
}

/// Result of promoting IOCs into a case.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryPromoteReport {
    pub binary_sha256: String,
    pub provenance: String,
    pub marking: String,
    pub promoted: Vec<BinaryPromotedEntity>,
    pub audit_hash: String,
}

/// One entity created or reused during promotion.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryPromotedEntity {
    pub entity_id: String,
    pub kind: String,
    pub value: String,
    pub provenance: String,
    pub created: bool,
}

#[derive(Clone, Debug)]
struct MappedSection {
    name: String,
    virtual_address: u64,
    file_offset: u64,
    raw_size: u64,
    virtual_size: u64,
    read: bool,
    write: bool,
    execute: bool,
}

#[derive(Clone, Debug)]
struct RecoveredSymbol {
    name: String,
    va: u64,
    size: u64,
}

#[derive(Clone, Debug)]
struct DecodedInsn {
    va: u64,
    len: usize,
    hex_bytes: String,
    mnemonic: String,
    operands: String,
    flow: FlowControl,
    branch_target_va: Option<u64>,
    memory_va: Option<u64>,
}

/// Decodes standard base64, rejecting oversized payloads before analysis.
pub fn decode_binary_base64(input: &str) -> Result<Vec<u8>, String> {
    let compact: String = input
        .chars()
        .filter(|ch| !ch.is_ascii_whitespace())
        .collect();
    if compact.is_empty() {
        return Err("binary payload is empty".to_string());
    }
    let max_encoded = MAX_BINARY_BYTES.saturating_mul(4) / 3 + 8;
    if compact.len() > max_encoded {
        return Err(format!(
            "binary payload exceeds the {MAX_BINARY_BYTES} byte cap"
        ));
    }
    let bytes = STANDARD
        .decode(compact.as_bytes())
        .map_err(|_| "binary payload is not valid base64".to_string())?;
    if bytes.len() > MAX_BINARY_BYTES {
        return Err(format!(
            "binary payload exceeds the {MAX_BINARY_BYTES} byte cap"
        ));
    }
    Ok(bytes)
}

/// Analyzes an offline binary. Never executes or maps the artifact for running.
pub fn analyze_binary(bytes: &[u8], filename: &str) -> Result<BinaryAnalysisReport, String> {
    if bytes.is_empty() {
        return Err("binary is empty".to_string());
    }
    if bytes.len() > MAX_BINARY_BYTES {
        return Err(format!("binary exceeds the {MAX_BINARY_BYTES} byte cap"));
    }
    let sha256 = hex::encode(Sha256::digest(bytes));
    let md5 = hex::encode(Md5::digest(bytes));
    let parsed = Object::parse(bytes)
        .map_err(|error| format!("unrecognized or malformed binary: {error}"))?;
    let mut truncated = false;
    let mut notes = Vec::new();
    let mut report = match parsed {
        Object::Elf(elf) => analyze_elf(bytes, &elf, &mut truncated, &mut notes)?,
        Object::PE(pe) => analyze_pe(bytes, &pe, &mut truncated, &mut notes)?,
        Object::Mach(Mach::Binary(mach)) => analyze_mach(bytes, &mach, &mut truncated, &mut notes)?,
        Object::Mach(Mach::Fat(fat)) => {
            notes.push("fat Mach-O: analyzing the first architecture slice".to_string());
            let slice = first_fat_slice(bytes, &fat)?;
            let inner = Object::parse(slice)
                .map_err(|error| format!("fat Mach-O slice is malformed: {error}"))?;
            match inner {
                Object::Mach(Mach::Binary(mach)) => {
                    analyze_mach(slice, &mach, &mut truncated, &mut notes)?
                }
                _ => return Err("fat Mach-O slice is not a Mach-O binary".to_string()),
            }
        }
        Object::TE(_) | Object::COFF(_) | Object::Archive(_) | Object::Unknown(_) => {
            return Err("unsupported binary format; expected ELF, PE, or Mach-O".to_string());
        }
        _ => {
            return Err("unsupported binary format; expected ELF, PE, or Mach-O".to_string());
        }
    };
    report.filename = sanitize_filename(filename);
    report.size_bytes = bytes.len() as u64;
    report.sha256 = sha256;
    report.md5 = md5;
    report.hex_preview = hex_preview(bytes);
    report.truncated = truncated || report.truncated;
    report.notes = notes;
    if report.architecture != "x86_64" && report.architecture != "x86" {
        report
            .notes
            .push("disassembly is available for x86 and x86-64 only".to_string());
    }
    Ok(report)
}

/// Built-in safe ELF64 sample used by the studio and CLI.
pub fn sample_elf64_bytes() -> Vec<u8> {
    build_sample_elf(SampleFlavor::Clean)
}

/// Sample filename advertised to analysts.
pub fn sample_binary_filename() -> &'static str {
    SAMPLE_FILENAME
}

/// Minimal PE32+ used by integration tests.
pub fn sample_pe64_bytes() -> Vec<u8> {
    build_sample_pe()
}

/// ELF64 with a high-entropy section for packing detection tests.
pub fn sample_high_entropy_elf64() -> Vec<u8> {
    build_sample_elf(SampleFlavor::HighEntropy)
}

/// ELF64 with a writable and executable section for WX detection tests.
pub fn sample_wx_elf64() -> Vec<u8> {
    build_sample_elf(SampleFlavor::WritableExecutable)
}

/// Validates a promotion request and maps IOC kinds onto entity kinds.
pub fn validate_binary_promote(
    request: &BinaryPromoteRequest,
) -> Result<Vec<BinaryPromoteItem>, String> {
    let sha = normalize_sha256(&request.binary_sha256)?;
    if request.iocs.is_empty() {
        return Err("select at least one IOC to promote".to_string());
    }
    if request.iocs.len() > MAX_PROMOTE_IOCS {
        return Err(format!("at most {MAX_PROMOTE_IOCS} IOCs can be promoted"));
    }
    let mut items = Vec::new();
    let mut seen = BTreeSet::new();
    for ioc in &request.iocs {
        let kind = ioc.kind.trim().to_ascii_lowercase();
        let value = ioc.value.trim();
        if value.is_empty() {
            return Err("promoted IOC value is empty".to_string());
        }
        if value.chars().count() > MAX_PROMOTE_VALUE_CHARS {
            return Err("promoted IOC value is too long".to_string());
        }
        let (entity_kind, normalized) = match kind.as_str() {
            "domain" => (EntityKind::Domain, value.to_ascii_lowercase()),
            "ip" => (EntityKind::Ip, value.to_string()),
            "url" => (EntityKind::Url, value.to_string()),
            "sha256" => {
                let hash = normalize_sha256(value)?;
                if hash != sha {
                    return Err("sha256 IOC must match the analyzed binary hash".to_string());
                }
                (EntityKind::File, hash)
            }
            _ => {
                return Err("promoted IOC kind must be domain, ip, url, or sha256".to_string());
            }
        };
        let key = format!("{}:{normalized}", entity_kind.as_str());
        if seen.insert(key) {
            items.push(BinaryPromoteItem {
                entity_kind,
                value: normalized,
                kind,
            });
        }
    }
    items.sort_by(|left, right| {
        left.kind
            .cmp(&right.kind)
            .then_with(|| left.value.cmp(&right.value))
    });
    Ok(items)
}

fn normalize_sha256(value: &str) -> Result<String, String> {
    let trimmed = value.trim().to_ascii_lowercase();
    if trimmed.len() != 64 || !trimmed.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err("binary sha256 must be 64 hexadecimal characters".to_string());
    }
    Ok(trimmed)
}

fn sanitize_filename(filename: &str) -> String {
    let trimmed = filename.trim();
    if trimmed.is_empty() {
        return "unnamed.bin".to_string();
    }
    trimmed.chars().take(180).collect()
}

fn hex_preview(bytes: &[u8]) -> String {
    let take = bytes.len().min(HEX_PREVIEW_BYTES);
    hex::encode(&bytes[..take])
}

fn first_fat_slice<'a>(
    bytes: &'a [u8],
    fat: &goblin::mach::MultiArch<'_>,
) -> Result<&'a [u8], String> {
    let arches = fat
        .arches()
        .map_err(|error| format!("fat Mach-O header is malformed: {error}"))?;
    let Some(arch) = arches.first() else {
        return Err("fat Mach-O contains no architecture slices".to_string());
    };
    let start = arch.offset as usize;
    let size = arch.size as usize;
    let end = start
        .checked_add(size)
        .ok_or_else(|| "fat Mach-O slice range overflowed".to_string())?;
    bytes
        .get(start..end)
        .ok_or_else(|| "fat Mach-O slice is truncated".to_string())
}

fn analyze_elf(
    bytes: &[u8],
    elf: &goblin::elf::Elf<'_>,
    truncated: &mut bool,
    notes: &mut Vec<String>,
) -> Result<BinaryAnalysisReport, String> {
    let architecture = elf_architecture(elf.header.e_machine);
    let bits = if elf.is_64 { 64 } else { 32 };
    let sections = elf_sections(bytes, elf, truncated);
    let imports = elf_imports(elf, truncated);
    let exports = elf_exports(elf, truncated);
    let mitigations = elf_mitigations(elf, &imports, &exports);
    let strings = extract_strings(bytes, &sections, truncated);
    let mut symbols = elf_function_symbols(elf);
    if elf.entry != 0 {
        symbols.push(RecoveredSymbol {
            name: "_start".to_string(),
            va: elf.entry,
            size: 0,
        });
    }
    let functions = recover_and_disassemble(
        bytes,
        &architecture,
        bits,
        elf.entry,
        &sections,
        &symbols,
        &strings,
        &imports,
        truncated,
        notes,
    );
    let xrefs = build_xrefs(&functions, &strings, &imports);
    report_from_parts(
        bytes,
        &sections,
        functions,
        xrefs,
        imports,
        exports,
        strings,
        mitigations,
        architecture,
        bits,
        Some(elf.entry),
        "ELF",
    )
}

fn analyze_pe(
    bytes: &[u8],
    pe: &goblin::pe::PE<'_>,
    truncated: &mut bool,
    notes: &mut Vec<String>,
) -> Result<BinaryAnalysisReport, String> {
    let machine = pe.header.coff_header.machine;
    let architecture = pe_architecture(machine);
    let bits = if pe.is_64 { 64 } else { 32 };
    let sections = pe_sections(bytes, pe, truncated);
    let imports = pe_imports(pe, truncated);
    let exports = pe_exports(pe, truncated);
    let mitigations = pe_mitigations(pe, &imports);
    let strings = extract_strings(bytes, &sections, truncated);
    let entry = pe.image_base.saturating_add(u64::from(pe.entry));
    let mut symbols = Vec::new();
    for export in &pe.exports {
        if let Some(name) = export.name {
            symbols.push(RecoveredSymbol {
                name: name.to_string(),
                va: pe.image_base.saturating_add(export.rva as u64),
                size: 0,
            });
        }
    }
    if pe.entry != 0 {
        symbols.push(RecoveredSymbol {
            name: "entry".to_string(),
            va: entry,
            size: 0,
        });
    }
    let functions = recover_and_disassemble(
        bytes,
        &architecture,
        bits,
        entry,
        &sections,
        &symbols,
        &strings,
        &imports,
        truncated,
        notes,
    );
    let xrefs = build_xrefs(&functions, &strings, &imports);
    report_from_parts(
        bytes,
        &sections,
        functions,
        xrefs,
        imports,
        exports,
        strings,
        mitigations,
        architecture,
        bits,
        Some(entry),
        "PE",
    )
}

fn analyze_mach(
    bytes: &[u8],
    mach: &goblin::mach::MachO<'_>,
    truncated: &mut bool,
    notes: &mut Vec<String>,
) -> Result<BinaryAnalysisReport, String> {
    let architecture = mach_architecture(mach.header.cputype);
    let bits = if mach.is_64 { 64 } else { 32 };
    let sections = mach_sections(mach, truncated, notes);
    let imports = mach_imports(mach, truncated, notes);
    let exports = mach_exports(mach, truncated, notes);
    let mitigations = mach_mitigations(mach, &imports, &exports);
    let strings = extract_strings(bytes, &sections, truncated);
    let mut symbols = Vec::new();
    for symbol in mach.symbols() {
        let Ok((name, nlist)) = symbol else {
            continue;
        };
        if nlist.is_undefined() || name.is_empty() {
            continue;
        }
        symbols.push(RecoveredSymbol {
            name: name.to_string(),
            va: nlist.n_value,
            size: 0,
        });
    }
    if mach.entry != 0 {
        symbols.push(RecoveredSymbol {
            name: "entry".to_string(),
            va: mach.entry,
            size: 0,
        });
    }
    let functions = recover_and_disassemble(
        bytes,
        &architecture,
        bits,
        mach.entry,
        &sections,
        &symbols,
        &strings,
        &imports,
        truncated,
        notes,
    );
    let xrefs = build_xrefs(&functions, &strings, &imports);
    report_from_parts(
        bytes,
        &sections,
        functions,
        xrefs,
        imports,
        exports,
        strings,
        mitigations,
        architecture,
        bits,
        Some(mach.entry),
        "Mach-O",
    )
}

fn elf_architecture(machine: u16) -> String {
    match machine {
        EM_X86_64 => "x86_64".to_string(),
        EM_386 => "x86".to_string(),
        EM_AARCH64 => "aarch64".to_string(),
        40 => "arm".to_string(),
        other => format!("elf-machine-{other}"),
    }
}

fn pe_architecture(machine: u16) -> String {
    match machine {
        COFF_MACHINE_X86_64 => "x86_64".to_string(),
        COFF_MACHINE_X86 => "x86".to_string(),
        COFF_MACHINE_ARM64 => "aarch64".to_string(),
        other => format!("pe-machine-{other}"),
    }
}

fn mach_architecture(cputype: u32) -> String {
    match cputype {
        CPU_TYPE_X86_64 => "x86_64".to_string(),
        CPU_TYPE_X86 => "x86".to_string(),
        CPU_TYPE_ARM64 => "aarch64".to_string(),
        CPU_TYPE_ARM => "arm".to_string(),
        other => format!("mach-cpu-{other}"),
    }
}

fn elf_sections(
    bytes: &[u8],
    elf: &goblin::elf::Elf<'_>,
    truncated: &mut bool,
) -> Vec<MappedSection> {
    let mut sections = Vec::new();
    for header in &elf.section_headers {
        if sections.len() >= MAX_BINARY_SECTIONS {
            *truncated = true;
            break;
        }
        let name = elf
            .shdr_strtab
            .get_at(header.sh_name)
            .unwrap_or("")
            .to_string();
        if name.is_empty() && header.sh_size == 0 {
            continue;
        }
        let raw_size = if header.sh_type == SHT_NOBITS {
            0
        } else {
            header.sh_size
        };
        sections.push(MappedSection {
            name,
            virtual_address: header.sh_addr,
            file_offset: header.sh_offset,
            raw_size,
            virtual_size: header.sh_size,
            read: header.sh_flags & u64::from(SHF_ALLOC) != 0 || header.sh_addr != 0,
            write: header.sh_flags & u64::from(SHF_WRITE) != 0,
            execute: header.sh_flags & u64::from(SHF_EXECINSTR) != 0,
        });
    }
    let _ = bytes;
    sections
}

fn pe_sections(bytes: &[u8], pe: &goblin::pe::PE<'_>, truncated: &mut bool) -> Vec<MappedSection> {
    let mut sections = Vec::new();
    for section in &pe.sections {
        if sections.len() >= MAX_BINARY_SECTIONS {
            *truncated = true;
            break;
        }
        let name = pe_section_name(&section.name);
        sections.push(MappedSection {
            name,
            virtual_address: pe
                .image_base
                .saturating_add(u64::from(section.virtual_address)),
            file_offset: u64::from(section.pointer_to_raw_data),
            raw_size: u64::from(section.size_of_raw_data),
            virtual_size: u64::from(section.virtual_size),
            read: section.characteristics & IMAGE_SCN_MEM_READ != 0,
            write: section.characteristics & IMAGE_SCN_MEM_WRITE != 0,
            execute: section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0,
        });
    }
    let _ = bytes;
    sections
}

fn mach_sections(
    mach: &goblin::mach::MachO<'_>,
    truncated: &mut bool,
    notes: &mut Vec<String>,
) -> Vec<MappedSection> {
    let mut sections = Vec::new();
    for segment in &mach.segments {
        let sections_iter = match segment.sections() {
            Ok(items) => items,
            Err(_) => {
                notes.push("a Mach-O segment section table could not be read".to_string());
                continue;
            }
        };
        for (section, _data) in sections_iter {
            if sections.len() >= MAX_BINARY_SECTIONS {
                *truncated = true;
                return sections;
            }
            let name = section.name().unwrap_or("").to_string();
            sections.push(MappedSection {
                name,
                virtual_address: section.addr,
                file_offset: u64::from(section.offset),
                raw_size: section.size,
                virtual_size: section.size,
                read: segment.initprot & VM_PROT_READ != 0,
                write: segment.initprot & VM_PROT_WRITE != 0,
                execute: segment.initprot & VM_PROT_EXECUTE != 0,
            });
        }
    }
    sections
}

fn pe_section_name(name: &[u8; 8]) -> String {
    let end = name
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(name.len());
    String::from_utf8_lossy(&name[..end]).into_owned()
}

fn section_reports(bytes: &[u8], sections: &[MappedSection]) -> Vec<BinarySection> {
    sections
        .iter()
        .map(|section| {
            let raw = slice_bytes(bytes, section.file_offset, section.raw_size);
            let entropy = shannon_entropy(raw);
            let ratio = if section.raw_size == 0 {
                0.0
            } else {
                section.virtual_size as f64 / section.raw_size as f64
            };
            let packed = entropy >= PACKED_ENTROPY_THRESHOLD || ratio >= PACKED_SIZE_RATIO;
            BinarySection {
                name: section.name.clone(),
                virtual_address: section.virtual_address,
                raw_size: section.raw_size,
                virtual_size: section.virtual_size,
                permissions: permission_string(section.read, section.write, section.execute),
                writable_executable: section.write && section.execute,
                entropy,
                packed_suspect: packed && section.raw_size > 0,
            }
        })
        .collect()
}

fn permission_string(read: bool, write: bool, execute: bool) -> String {
    let mut text = String::new();
    if read {
        text.push('R');
    }
    if write {
        text.push('W');
    }
    if execute {
        text.push('X');
    }
    text
}

fn slice_bytes(bytes: &[u8], offset: u64, size: u64) -> &[u8] {
    let Ok(start) = usize::try_from(offset) else {
        return &[];
    };
    let Ok(len) = usize::try_from(size) else {
        return &[];
    };
    let Some(end) = start.checked_add(len) else {
        return &[];
    };
    bytes.get(start..end).unwrap_or(&[])
}

/// Shannon entropy of a byte slice, scaled to 0.0–8.0.
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for byte in bytes {
        counts[*byte as usize] = counts[*byte as usize].saturating_add(1);
    }
    let total = bytes.len() as f64;
    let mut entropy = 0.0;
    for count in counts {
        if count == 0 {
            continue;
        }
        let probability = count as f64 / total;
        entropy -= probability * probability.log2();
    }
    entropy
}

fn elf_imports(elf: &goblin::elf::Elf<'_>, truncated: &mut bool) -> Vec<BinaryImport> {
    let library = elf.libraries.first().copied().unwrap_or("").to_string();
    let mut imports = Vec::new();
    let mut seen = BTreeSet::new();
    for sym in elf.dynsyms.iter().chain(elf.syms.iter()) {
        if imports.len() >= MAX_BINARY_SYMBOLS {
            *truncated = true;
            break;
        }
        if !sym.is_import() {
            continue;
        }
        let Some(name) = elf
            .dynstrtab
            .get_at(sym.st_name)
            .or_else(|| elf.strtab.get_at(sym.st_name))
        else {
            continue;
        };
        if name.is_empty() || !seen.insert(name.to_string()) {
            continue;
        }
        imports.push(BinaryImport {
            library: library.clone(),
            symbol: name.to_string(),
            capabilities: tag_capabilities(&library, name),
            virtual_address: None,
        });
    }
    imports.sort_by(|left, right| {
        left.library
            .cmp(&right.library)
            .then_with(|| left.symbol.cmp(&right.symbol))
    });
    imports
}

fn elf_exports(elf: &goblin::elf::Elf<'_>, truncated: &mut bool) -> Vec<BinaryExport> {
    let mut exports = Vec::new();
    for sym in elf.dynsyms.iter().chain(elf.syms.iter()) {
        if exports.len() >= MAX_BINARY_SYMBOLS {
            *truncated = true;
            break;
        }
        if sym.is_import() || sym.st_value == 0 || !sym.is_function() {
            continue;
        }
        let Some(name) = elf
            .strtab
            .get_at(sym.st_name)
            .or_else(|| elf.dynstrtab.get_at(sym.st_name))
        else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        exports.push(BinaryExport {
            symbol: name.to_string(),
            virtual_address: Some(sym.st_value),
            capabilities: tag_capabilities("", name),
        });
    }
    exports.sort_by(|left, right| left.symbol.cmp(&right.symbol));
    exports.dedup_by(|left, right| left.symbol == right.symbol);
    exports
}

fn pe_imports(pe: &goblin::pe::PE<'_>, truncated: &mut bool) -> Vec<BinaryImport> {
    let mut imports = Vec::new();
    for import in &pe.imports {
        if imports.len() >= MAX_BINARY_SYMBOLS {
            *truncated = true;
            break;
        }
        let symbol = import.name.to_string();
        let library = import.dll.to_string();
        let va = pe.image_base.saturating_add(import.rva as u64);
        imports.push(BinaryImport {
            capabilities: tag_capabilities(&library, &symbol),
            library,
            symbol,
            virtual_address: Some(va),
        });
    }
    imports.sort_by(|left, right| {
        left.library
            .cmp(&right.library)
            .then_with(|| left.symbol.cmp(&right.symbol))
    });
    imports
}

fn pe_exports(pe: &goblin::pe::PE<'_>, truncated: &mut bool) -> Vec<BinaryExport> {
    let mut exports = Vec::new();
    for export in &pe.exports {
        if exports.len() >= MAX_BINARY_SYMBOLS {
            *truncated = true;
            break;
        }
        let Some(name) = export.name else {
            continue;
        };
        exports.push(BinaryExport {
            symbol: name.to_string(),
            virtual_address: Some(pe.image_base.saturating_add(export.rva as u64)),
            capabilities: tag_capabilities("", name),
        });
    }
    exports.sort_by(|left, right| left.symbol.cmp(&right.symbol));
    exports
}

fn mach_imports(
    mach: &goblin::mach::MachO<'_>,
    truncated: &mut bool,
    notes: &mut Vec<String>,
) -> Vec<BinaryImport> {
    let mut imports = Vec::new();
    match mach.imports() {
        Ok(items) => {
            for import in items {
                if imports.len() >= MAX_BINARY_SYMBOLS {
                    *truncated = true;
                    break;
                }
                imports.push(BinaryImport {
                    library: import.dylib.to_string(),
                    symbol: import.name.to_string(),
                    capabilities: tag_capabilities(import.dylib, import.name),
                    virtual_address: None,
                });
            }
        }
        Err(_) => notes.push("Mach-O imports could not be read".to_string()),
    }
    imports.sort_by(|left, right| {
        left.library
            .cmp(&right.library)
            .then_with(|| left.symbol.cmp(&right.symbol))
    });
    imports
}

fn mach_exports(
    mach: &goblin::mach::MachO<'_>,
    truncated: &mut bool,
    notes: &mut Vec<String>,
) -> Vec<BinaryExport> {
    let mut exports = Vec::new();
    match mach.exports() {
        Ok(items) => {
            for export in items {
                if exports.len() >= MAX_BINARY_SYMBOLS {
                    *truncated = true;
                    break;
                }
                exports.push(BinaryExport {
                    symbol: export.name.to_string(),
                    virtual_address: Some(export.offset),
                    capabilities: tag_capabilities("", &export.name),
                });
            }
        }
        Err(_) => notes.push("Mach-O exports could not be read".to_string()),
    }
    exports.sort_by(|left, right| left.symbol.cmp(&right.symbol));
    exports
}

fn elf_function_symbols(elf: &goblin::elf::Elf<'_>) -> Vec<RecoveredSymbol> {
    let mut symbols = Vec::new();
    for sym in elf.syms.iter().chain(elf.dynsyms.iter()) {
        if !sym.is_function() || sym.st_value == 0 || sym.is_import() {
            continue;
        }
        let name = elf
            .strtab
            .get_at(sym.st_name)
            .or_else(|| elf.dynstrtab.get_at(sym.st_name))
            .unwrap_or("");
        if name.is_empty() {
            continue;
        }
        symbols.push(RecoveredSymbol {
            name: name.to_string(),
            va: sym.st_value,
            size: sym.st_size,
        });
    }
    symbols
}

fn elf_mitigations(
    elf: &goblin::elf::Elf<'_>,
    imports: &[BinaryImport],
    exports: &[BinaryExport],
) -> SecurityMitigations {
    let mut nx = false;
    let mut relro = false;
    for header in &elf.program_headers {
        if header.p_type == PT_GNU_STACK {
            nx = header.p_flags & PF_X == 0;
        }
        if header.p_type == PT_GNU_RELRO {
            relro = true;
        }
    }
    SecurityMitigations {
        nx_dep: nx,
        pie_aslr: elf.header.e_type == ET_DYN,
        relro,
        stack_canary: has_canary_symbol(imports, exports, elf),
        signed_or_cert_table: false,
    }
}

fn has_canary_symbol(
    imports: &[BinaryImport],
    exports: &[BinaryExport],
    elf: &goblin::elf::Elf<'_>,
) -> bool {
    let named = |name: &str| {
        let lowered = name.to_ascii_lowercase();
        lowered.contains("stack_chk_fail") || lowered.contains("stack_chk_guard")
    };
    if imports.iter().any(|item| named(&item.symbol))
        || exports.iter().any(|item| named(&item.symbol))
    {
        return true;
    }
    elf.syms.iter().chain(elf.dynsyms.iter()).any(|sym| {
        elf.strtab
            .get_at(sym.st_name)
            .or_else(|| elf.dynstrtab.get_at(sym.st_name))
            .is_some_and(named)
    })
}

fn pe_mitigations(pe: &goblin::pe::PE<'_>, imports: &[BinaryImport]) -> SecurityMitigations {
    let characteristics = pe
        .header
        .optional_header
        .map(|header| header.windows_fields.dll_characteristics)
        .unwrap_or(0);
    let cert = pe
        .header
        .optional_header
        .and_then(|header| header.data_directories.get_certificate_table().cloned())
        .is_some_and(|directory| directory.size > 0);
    let canary = imports.iter().any(|item| {
        let name = item.symbol.to_ascii_lowercase();
        name.contains("security_check_cookie") || name.contains("security_cookie")
    });
    SecurityMitigations {
        nx_dep: characteristics & IMAGE_DLLCHARACTERISTICS_NX_COMPAT != 0,
        pie_aslr: characteristics & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE != 0,
        relro: false,
        stack_canary: canary,
        signed_or_cert_table: cert || !pe.certificates.is_empty(),
    }
}

fn mach_mitigations(
    mach: &goblin::mach::MachO<'_>,
    imports: &[BinaryImport],
    exports: &[BinaryExport],
) -> SecurityMitigations {
    let signed = mach
        .load_commands
        .iter()
        .any(|command| matches!(command.command, CommandVariant::CodeSignature(_)));
    let canary = imports.iter().any(|item| item.symbol.contains("stack_chk"))
        || exports.iter().any(|item| item.symbol.contains("stack_chk"));
    SecurityMitigations {
        nx_dep: mach.header.flags & MH_ALLOW_STACK_EXECUTION == 0,
        pie_aslr: mach.header.flags & MH_PIE != 0,
        relro: false,
        stack_canary: canary,
        signed_or_cert_table: signed,
    }
}

fn tag_capabilities(library: &str, symbol: &str) -> Vec<String> {
    let haystack = format!(
        "{} {}",
        library.to_ascii_lowercase(),
        normalize_symbol(symbol)
    );
    let mut tags = BTreeSet::new();
    for (needle, category) in CAPABILITY_RULES {
        if haystack.contains(needle) {
            tags.insert((*category).to_string());
        }
    }
    CAPABILITY_ORDER
        .iter()
        .filter(|category| tags.contains(**category))
        .map(|category| (*category).to_string())
        .collect()
}

fn normalize_symbol(symbol: &str) -> String {
    symbol
        .trim_start_matches('_')
        .split('@')
        .next()
        .unwrap_or(symbol)
        .to_ascii_lowercase()
}

const CAPABILITY_RULES: &[(&str, &str)] = &[
    ("ws2_32", "network"),
    ("wininet", "network"),
    ("winhttp", "network"),
    ("urlmon", "network"),
    ("dnsapi", "network"),
    ("socket", "network"),
    ("connect", "network"),
    ("send", "network"),
    ("recv", "network"),
    ("internetopen", "network"),
    ("internetconnect", "network"),
    ("httpopen", "network"),
    ("getaddrinfo", "network"),
    ("virtualalloc", "process_memory"),
    ("virtualprotect", "process_memory"),
    ("writeprocessmemory", "process_memory"),
    ("readprocessmemory", "process_memory"),
    ("createremotethread", "process_memory"),
    ("ntallocatevirtualmemory", "process_memory"),
    ("openprocess", "process_memory"),
    ("mmap", "process_memory"),
    ("mprotect", "process_memory"),
    ("crypt32", "crypto"),
    ("bcrypt", "crypto"),
    ("ncrypt", "crypto"),
    ("cryptencrypt", "crypto"),
    ("cryptdecrypt", "crypto"),
    ("crypthash", "crypto"),
    ("advapi32", "crypto"),
    ("regsetvalue", "persistence"),
    ("regcreatekey", "persistence"),
    ("createservice", "persistence"),
    ("startservice", "persistence"),
    ("schtasks", "persistence"),
    ("createfile", "filesystem"),
    ("writefile", "filesystem"),
    ("deletefile", "filesystem"),
    ("readfile", "filesystem"),
    ("fopen", "filesystem"),
    ("open", "filesystem"),
    ("isdebuggerpresent", "anti_analysis"),
    ("checkremotedebugger", "anti_analysis"),
    ("ntqueryinformationprocess", "anti_analysis"),
    ("outputdebugstring", "anti_analysis"),
    ("ptrace", "anti_analysis"),
    ("gettickcount", "anti_analysis"),
];

fn extract_strings(
    bytes: &[u8],
    sections: &[MappedSection],
    truncated: &mut bool,
) -> Vec<BinaryString> {
    let mut strings = Vec::new();
    extract_ascii(bytes, sections, &mut strings, truncated);
    extract_utf16(bytes, sections, &mut strings, truncated);
    strings.sort_by_key(|item| (item.offset, item.encoding.clone(), item.value.clone()));
    if strings.len() > MAX_BINARY_STRINGS {
        strings.truncate(MAX_BINARY_STRINGS);
        *truncated = true;
    }
    strings
}

fn extract_ascii(
    bytes: &[u8],
    sections: &[MappedSection],
    strings: &mut Vec<BinaryString>,
    truncated: &mut bool,
) {
    let mut index = 0usize;
    while index < bytes.len() {
        if strings.len() >= MAX_BINARY_STRINGS {
            *truncated = true;
            return;
        }
        if !is_ascii_printable(bytes[index]) {
            index += 1;
            continue;
        }
        let start = index;
        while index < bytes.len()
            && is_ascii_printable(bytes[index])
            && index - start < MAX_STRING_CHARS
        {
            index += 1;
        }
        let len = index - start;
        if len >= MIN_STRING_LEN {
            let value = String::from_utf8_lossy(&bytes[start..index]).into_owned();
            strings.push(BinaryString {
                offset: start as u64,
                encoding: "ascii".to_string(),
                ioc_kind: classify_ioc(&value),
                virtual_address: file_offset_to_va(sections, start as u64),
                value,
            });
        }
        if index < bytes.len() && is_ascii_printable(bytes[index]) {
            while index < bytes.len() && is_ascii_printable(bytes[index]) {
                index += 1;
            }
            *truncated = true;
        }
    }
}

fn extract_utf16(
    bytes: &[u8],
    sections: &[MappedSection],
    strings: &mut Vec<BinaryString>,
    truncated: &mut bool,
) {
    let mut index = 0usize;
    while index + 1 < bytes.len() {
        if strings.len() >= MAX_BINARY_STRINGS {
            *truncated = true;
            return;
        }
        if !(is_ascii_printable(bytes[index]) && bytes[index + 1] == 0) {
            index += 1;
            continue;
        }
        let start = index;
        let mut chars = String::new();
        while index + 1 < bytes.len()
            && is_ascii_printable(bytes[index])
            && bytes[index + 1] == 0
            && chars.len() < MAX_STRING_CHARS
        {
            chars.push(bytes[index] as char);
            index += 2;
        }
        if chars.len() >= MIN_STRING_LEN {
            strings.push(BinaryString {
                offset: start as u64,
                encoding: "utf16le".to_string(),
                ioc_kind: classify_ioc(&chars),
                virtual_address: file_offset_to_va(sections, start as u64),
                value: chars,
            });
        }
    }
}

fn is_ascii_printable(byte: u8) -> bool {
    (0x20..=0x7e).contains(&byte)
}

fn file_offset_to_va(sections: &[MappedSection], offset: u64) -> Option<u64> {
    for section in sections {
        if section.raw_size == 0 {
            continue;
        }
        let end = section.file_offset.saturating_add(section.raw_size);
        if offset >= section.file_offset && offset < end {
            return Some(
                section
                    .virtual_address
                    .saturating_add(offset - section.file_offset),
            );
        }
    }
    None
}

fn classify_ioc(value: &str) -> Option<String> {
    let trimmed = value.trim();
    let lowered = trimmed.to_ascii_lowercase();
    if lowered.starts_with("http://") || lowered.starts_with("https://") {
        return Some("url".to_string());
    }
    if looks_like_email(trimmed) {
        return Some("email".to_string());
    }
    if looks_like_ip(trimmed) {
        return Some("ip".to_string());
    }
    if looks_like_registry(trimmed) {
        return Some("registry_key".to_string());
    }
    if looks_like_filepath(trimmed) {
        return Some("filepath".to_string());
    }
    if looks_like_domain(trimmed) {
        return Some("domain".to_string());
    }
    None
}

fn looks_like_email(value: &str) -> bool {
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && domain
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '.' || ch == '-')
}

fn looks_like_ip(value: &str) -> bool {
    value.parse::<std::net::IpAddr>().is_ok()
}

fn looks_like_registry(value: &str) -> bool {
    let upper = value.to_ascii_uppercase();
    upper.starts_with("HKLM\\")
        || upper.starts_with("HKCU\\")
        || upper.starts_with("HKCR\\")
        || upper.starts_with("HKU\\")
        || upper.starts_with("HKEY_")
}

fn looks_like_filepath(value: &str) -> bool {
    if value.len() >= 3 {
        let bytes = value.as_bytes();
        if bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/')
        {
            return true;
        }
    }
    value.starts_with('/') && value[1..].contains('/')
        || value.contains('\\') && value.len() >= MIN_STRING_LEN
}

fn looks_like_domain(value: &str) -> bool {
    if !value.contains('.') || value.contains(' ') || value.contains('/') || value.contains('\\') {
        return false;
    }
    let labels: Vec<&str> = value.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    let Some(tld) = labels.last() else {
        return false;
    };
    if tld.len() < 2 || !tld.chars().all(|ch| ch.is_ascii_alphabetic()) {
        return false;
    }
    labels.iter().all(|label| {
        !label.is_empty()
            && label
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '-')
    })
}

#[allow(clippy::too_many_arguments)]
fn recover_and_disassemble(
    bytes: &[u8],
    architecture: &str,
    bits: u32,
    entry: u64,
    sections: &[MappedSection],
    symbols: &[RecoveredSymbol],
    strings: &[BinaryString],
    imports: &[BinaryImport],
    truncated: &mut bool,
    notes: &mut Vec<String>,
) -> Vec<BinaryFunction> {
    let mut functions_by_va: BTreeMap<u64, RecoveredSymbol> = BTreeMap::new();
    for symbol in symbols {
        if symbol.va == 0 {
            continue;
        }
        functions_by_va
            .entry(symbol.va)
            .or_insert_with(|| symbol.clone());
    }
    if entry != 0 {
        functions_by_va.entry(entry).or_insert(RecoveredSymbol {
            name: "entry".to_string(),
            va: entry,
            size: 0,
        });
    }
    let can_decode = architecture == "x86_64" || architecture == "x86";
    if can_decode {
        discover_call_targets(bytes, bits, sections, &mut functions_by_va, truncated);
    } else if !functions_by_va.is_empty() {
        notes.push("function bytes were not disassembled for this architecture".to_string());
    }
    if functions_by_va.len() > MAX_BINARY_FUNCTIONS {
        *truncated = true;
    }
    let ordered: Vec<RecoveredSymbol> = functions_by_va
        .into_values()
        .take(MAX_BINARY_FUNCTIONS)
        .collect();
    let starts: Vec<u64> = ordered.iter().map(|item| item.va).collect();
    let mut functions = Vec::new();
    for symbol in ordered {
        let limit_va = next_function_limit(symbol.va, &starts, sections);
        let decoded = if can_decode {
            disassemble_function(bytes, bits, symbol.va, limit_va, sections, truncated)
        } else {
            Vec::new()
        };
        let instructions = decorate_instructions(&decoded, strings, imports, &starts);
        let size = if symbol.size > 0 {
            symbol.size
        } else {
            instructions
                .last()
                .map(|insn| {
                    insn.va
                        .saturating_add(insn.hex_bytes.len() as u64 / 2)
                        .saturating_sub(symbol.va)
                })
                .unwrap_or(0)
        };
        let basic_blocks = build_basic_blocks(&decoded, &instructions);
        functions.push(BinaryFunction {
            name: symbol.name,
            start_va: symbol.va,
            size,
            xref_count: 0,
            instructions,
            basic_blocks,
        });
    }
    functions.sort_by_key(|function| function.start_va);
    functions
}

fn discover_call_targets(
    bytes: &[u8],
    bits: u32,
    sections: &[MappedSection],
    functions: &mut BTreeMap<u64, RecoveredSymbol>,
    truncated: &mut bool,
) {
    let mut pending: Vec<u64> = functions.keys().copied().collect();
    let mut seen = BTreeSet::new();
    while let Some(start) = pending.pop() {
        if !seen.insert(start) {
            continue;
        }
        if functions.len() >= MAX_BINARY_FUNCTIONS {
            *truncated = true;
            return;
        }
        let decoded = disassemble_function(
            bytes,
            bits,
            start,
            start.saturating_add(0x2000),
            sections,
            truncated,
        );
        for insn in decoded {
            if insn.flow != FlowControl::Call && insn.flow != FlowControl::UnconditionalBranch {
                continue;
            }
            let Some(target) = insn.branch_target_va else {
                continue;
            };
            if !va_is_executable(sections, target) || functions.contains_key(&target) {
                continue;
            }
            if functions.len() >= MAX_BINARY_FUNCTIONS {
                *truncated = true;
                return;
            }
            functions.insert(
                target,
                RecoveredSymbol {
                    name: format!("sub_{target:x}"),
                    va: target,
                    size: 0,
                },
            );
            pending.push(target);
        }
    }
}

fn next_function_limit(start: u64, starts: &[u64], sections: &[MappedSection]) -> u64 {
    let section_end = sections
        .iter()
        .find(|section| {
            section.execute
                && start >= section.virtual_address
                && start
                    < section
                        .virtual_address
                        .saturating_add(section.virtual_size.max(section.raw_size))
        })
        .map(|section| {
            section
                .virtual_address
                .saturating_add(section.raw_size.max(1))
        })
        .unwrap_or(start.saturating_add(0x1000));
    starts
        .iter()
        .copied()
        .filter(|candidate| *candidate > start)
        .min()
        .unwrap_or(section_end)
        .min(section_end)
}

fn va_is_executable(sections: &[MappedSection], va: u64) -> bool {
    sections.iter().any(|section| {
        section.execute
            && va >= section.virtual_address
            && va
                < section
                    .virtual_address
                    .saturating_add(section.raw_size.max(section.virtual_size))
    })
}

fn disassemble_function(
    bytes: &[u8],
    bits: u32,
    start: u64,
    limit_va: u64,
    sections: &[MappedSection],
    truncated: &mut bool,
) -> Vec<DecodedInsn> {
    let Some((code, code_va)) = executable_bytes_at(bytes, sections, start) else {
        return Vec::new();
    };
    let bitness = if bits == 32 { 32 } else { 64 };
    let mut decoder = Decoder::with_ip(bitness, code, code_va, DecoderOptions::NONE);
    let mut formatter = NasmFormatter::new();
    let mut decoded = Vec::new();
    while decoder.can_decode() && decoded.len() < MAX_INSTRUCTIONS_PER_FUNCTION {
        let mut instruction = Instruction::default();
        decoder.decode_out(&mut instruction);
        if instruction.is_invalid() || instruction.len() == 0 {
            break;
        }
        let va = instruction.ip();
        if va >= limit_va && va != start {
            break;
        }
        let offset = match va.checked_sub(code_va) {
            Some(value) => value as usize,
            None => break,
        };
        let end = offset.saturating_add(instruction.len());
        let raw = code.get(offset..end).unwrap_or(&[]);
        let mut text = String::new();
        formatter.format(&instruction, &mut text);
        let (mnemonic, operands) = split_mnemonic(&text);
        let branch = match instruction.flow_control() {
            FlowControl::UnconditionalBranch
            | FlowControl::ConditionalBranch
            | FlowControl::Call => {
                Some(instruction.near_branch_target()).filter(|target| *target != 0)
            }
            _ => None,
        };
        let memory_va = if instruction.is_ip_rel_memory_operand() {
            Some(instruction.ip_rel_memory_address())
        } else {
            None
        };
        decoded.push(DecodedInsn {
            va,
            len: instruction.len(),
            hex_bytes: hex::encode(raw),
            mnemonic,
            operands,
            flow: instruction.flow_control(),
            branch_target_va: branch,
            memory_va,
        });
        if matches!(
            instruction.flow_control(),
            FlowControl::Return | FlowControl::Exception | FlowControl::Interrupt
        ) {
            break;
        }
    }
    if decoded.len() >= MAX_INSTRUCTIONS_PER_FUNCTION && decoder.can_decode() {
        *truncated = true;
    }
    decoded
}

fn executable_bytes_at<'a>(
    bytes: &'a [u8],
    sections: &[MappedSection],
    va: u64,
) -> Option<(&'a [u8], u64)> {
    for section in sections {
        if !section.execute || section.raw_size == 0 {
            continue;
        }
        let end_va = section.virtual_address.saturating_add(section.raw_size);
        if va < section.virtual_address || va >= end_va {
            continue;
        }
        let delta = va - section.virtual_address;
        let file_off = section.file_offset.saturating_add(delta);
        let remain = section.raw_size.saturating_sub(delta);
        let slice = slice_bytes(bytes, file_off, remain);
        if slice.is_empty() {
            return None;
        }
        return Some((slice, va));
    }
    None
}

fn split_mnemonic(text: &str) -> (String, String) {
    let trimmed = text.trim();
    match trimmed.split_once(char::is_whitespace) {
        Some((mnemonic, operands)) => (mnemonic.to_string(), operands.trim().to_string()),
        None => (trimmed.to_string(), String::new()),
    }
}

fn decorate_instructions(
    decoded: &[DecodedInsn],
    strings: &[BinaryString],
    imports: &[BinaryImport],
    function_starts: &[u64],
) -> Vec<BinaryInstruction> {
    decoded
        .iter()
        .map(|insn| {
            let mut comment = String::new();
            if let Some(target) = insn.branch_target_va {
                if function_starts.contains(&target) {
                    if insn.flow == FlowControl::Call {
                        comment = format!("-> {target:#x}");
                    } else {
                        comment = format!("branch {target:#x}");
                    }
                } else {
                    comment = format!("target {target:#x}");
                }
            }
            if let Some(memory) = insn.memory_va {
                if let Some(found) = strings
                    .iter()
                    .find(|item| item.virtual_address == Some(memory))
                {
                    comment = format!("string \"{}\"", found.value);
                }
                if let Some(found) = imports
                    .iter()
                    .find(|item| item.virtual_address == Some(memory))
                {
                    comment = format!("import {}!{}", found.library, found.symbol);
                }
            }
            BinaryInstruction {
                va: insn.va,
                hex_bytes: insn.hex_bytes.clone(),
                mnemonic: insn.mnemonic.clone(),
                operands: insn.operands.clone(),
                comment,
                branch_target_va: insn.branch_target_va,
            }
        })
        .collect()
}

fn build_basic_blocks(
    decoded: &[DecodedInsn],
    instructions: &[BinaryInstruction],
) -> Vec<BasicBlock> {
    if decoded.is_empty() {
        return Vec::new();
    }
    let mut leaders = BTreeSet::new();
    leaders.insert(decoded[0].va);
    let va_set: BTreeSet<u64> = decoded.iter().map(|insn| insn.va).collect();
    for (index, insn) in decoded.iter().enumerate() {
        let ends_block = matches!(
            insn.flow,
            FlowControl::UnconditionalBranch
                | FlowControl::ConditionalBranch
                | FlowControl::Call
                | FlowControl::IndirectCall
                | FlowControl::IndirectBranch
                | FlowControl::Return
        );
        if ends_block && let Some(next) = decoded.get(index + 1) {
            leaders.insert(next.va);
        }
        if let Some(target) = insn.branch_target_va
            && va_set.contains(&target)
        {
            leaders.insert(target);
        }
    }
    let leader_list: Vec<u64> = leaders.into_iter().collect();
    let mut blocks = Vec::new();
    for (leader_index, start) in leader_list.iter().copied().enumerate() {
        let end_limit = leader_list.get(leader_index + 1).copied();
        let block_insns: Vec<BinaryInstruction> = instructions
            .iter()
            .filter(|insn| insn.va >= start && end_limit.is_none_or(|limit| insn.va < limit))
            .cloned()
            .collect();
        let Some(last_public) = block_insns.last() else {
            continue;
        };
        let Some(last) = decoded.iter().find(|insn| insn.va == last_public.va) else {
            continue;
        };
        let end_va = last.va.saturating_add(last.len as u64);
        let id = format!("bb_{start:x}");
        let successors = block_successors(last, end_va, &leader_list);
        blocks.push(BasicBlock {
            id,
            start_va: start,
            end_va,
            instructions: block_insns,
            successors,
        });
    }
    blocks
}

fn block_successors(last: &DecodedInsn, fallthrough: u64, leaders: &[u64]) -> Vec<CfgEdge> {
    let mut edges = Vec::new();
    match last.flow {
        FlowControl::ConditionalBranch => {
            if let Some(target) = last.branch_target_va {
                edges.push(edge_for(target, "conditional_true", leaders));
            }
            edges.push(edge_for(fallthrough, "conditional_false", leaders));
        }
        FlowControl::UnconditionalBranch | FlowControl::IndirectBranch => {
            if let Some(target) = last.branch_target_va {
                edges.push(edge_for(target, "unconditional", leaders));
            }
        }
        FlowControl::Call | FlowControl::IndirectCall => {
            if let Some(target) = last.branch_target_va {
                edges.push(edge_for(target, "call", leaders));
            }
            edges.push(edge_for(fallthrough, "fallthrough", leaders));
        }
        FlowControl::Return | FlowControl::Exception | FlowControl::Interrupt => {}
        _ => {
            if leaders.contains(&fallthrough) {
                edges.push(edge_for(fallthrough, "fallthrough", leaders));
            }
        }
    }
    edges
}

fn edge_for(target: u64, kind: &str, leaders: &[u64]) -> CfgEdge {
    let target_block_id = if leaders.contains(&target) {
        format!("bb_{target:x}")
    } else {
        String::new()
    };
    CfgEdge {
        target_block_id,
        target_va: target,
        kind: kind.to_string(),
    }
}

fn build_xrefs(
    functions: &[BinaryFunction],
    strings: &[BinaryString],
    imports: &[BinaryImport],
) -> Vec<BinaryXref> {
    let mut xrefs = Vec::new();
    let names: BTreeMap<u64, String> = functions
        .iter()
        .map(|function| (function.start_va, function.name.clone()))
        .collect();
    for function in functions {
        for insn in &function.instructions {
            if insn.mnemonic.starts_with("call")
                && let Some(target) = insn.branch_target_va
            {
                xrefs.push(BinaryXref {
                    from_va: insn.va,
                    to_va: Some(target),
                    to_name: names
                        .get(&target)
                        .cloned()
                        .unwrap_or_else(|| format!("sub_{target:x}")),
                    kind: "call".to_string(),
                });
            }
            if let Some(found) = strings.iter().find(|item| {
                insn.comment.starts_with("string ")
                    && item.virtual_address.is_some()
                    && insn.comment.contains(&item.value)
            }) {
                xrefs.push(BinaryXref {
                    from_va: insn.va,
                    to_va: found.virtual_address,
                    to_name: found.value.clone(),
                    kind: "string".to_string(),
                });
            }
            if insn.comment.starts_with("import ")
                && let Some(found) = imports
                    .iter()
                    .find(|item| insn.comment.contains(&item.symbol))
            {
                xrefs.push(BinaryXref {
                    from_va: insn.va,
                    to_va: found.virtual_address,
                    to_name: format!("{}!{}", found.library, found.symbol),
                    kind: "import".to_string(),
                });
            }
        }
    }
    xrefs.sort_by(|left, right| {
        left.from_va
            .cmp(&right.from_va)
            .then_with(|| left.kind.cmp(&right.kind))
            .then_with(|| left.to_name.cmp(&right.to_name))
    });
    xrefs
}

// The section report conversion happens after parse so entropy uses raw bytes.
fn finalize_sections(bytes: &[u8], mapped: &[MappedSection]) -> Vec<BinarySection> {
    let mut sections = section_reports(bytes, mapped);
    sections.sort_by(|left, right| {
        left.virtual_address
            .cmp(&right.virtual_address)
            .then_with(|| left.name.cmp(&right.name))
    });
    sections
}

// Patch analyze_* to store mapped sections then convert. The current analyze
// functions pass MappedSection into recovery and also need BinarySection in the
// report. apply_xref_counts currently expects BinarySection. Rebuild that path
// by converting inside each analyzer before the call.
//
// The functions above still compile only after analyze_* convert sections.
// This is done by replacing the mapped vector with reports at the end of each
// analyzer via the helper below, called from a thin wrapper.

#[allow(clippy::too_many_arguments)]
fn report_from_parts(
    bytes: &[u8],
    mapped: &[MappedSection],
    functions: Vec<BinaryFunction>,
    xrefs: Vec<BinaryXref>,
    imports: Vec<BinaryImport>,
    exports: Vec<BinaryExport>,
    strings: Vec<BinaryString>,
    mitigations: SecurityMitigations,
    architecture: String,
    bits: u32,
    entry: Option<u64>,
    format: &str,
) -> Result<BinaryAnalysisReport, String> {
    let sections = finalize_sections(bytes, mapped);
    let mut counts: BTreeMap<u64, u32> = BTreeMap::new();
    for xref in &xrefs {
        if xref.kind == "call"
            && let Some(target) = xref.to_va
        {
            let slot = counts.entry(target).or_insert(0);
            *slot = slot.saturating_add(1);
        }
    }
    let mut functions = functions;
    for function in &mut functions {
        function.xref_count = counts.get(&function.start_va).copied().unwrap_or(0);
    }
    Ok(BinaryAnalysisReport {
        filename: String::new(),
        size_bytes: 0,
        truncated: false,
        format: format.to_string(),
        architecture,
        bits,
        entry_point_va: entry.filter(|va| *va != 0),
        sha256: String::new(),
        md5: String::new(),
        mitigations,
        sections,
        imports,
        exports,
        strings,
        functions,
        xrefs,
        hex_preview: String::new(),
        notes: Vec::new(),
    })
}

#[derive(Clone, Copy)]
enum SampleFlavor {
    Clean,
    HighEntropy,
    WritableExecutable,
}

fn build_sample_elf(flavor: SampleFlavor) -> Vec<u8> {
    let text = sample_text_placeholder();
    let rodata = sample_rodata();
    let mut image = ElfBuilder::new();
    image.add_section(".text", &text, u64::from(SHF_ALLOC | SHF_EXECINSTR), true);
    image.add_section(".rodata", &rodata, u64::from(SHF_ALLOC), false);
    match flavor {
        SampleFlavor::Clean => {}
        SampleFlavor::HighEntropy => {
            let packed: Vec<u8> = (0..1024).map(|index| (index % 256) as u8).collect();
            image.add_section(".packed", &packed, u64::from(SHF_ALLOC), false);
        }
        SampleFlavor::WritableExecutable => {
            image.add_section(
                ".wx",
                &[0x90, 0xc3],
                u64::from(SHF_ALLOC | SHF_WRITE | SHF_EXECINSTR),
                true,
            );
        }
    }
    image.finish()
}

fn sample_text_placeholder() -> Vec<u8> {
    // Patched with real displacements once virtual addresses are known.
    vec![0u8; 0x28]
}

fn sample_rodata() -> Vec<u8> {
    let mut data = Vec::new();
    for text in [
        "https://telemetry.example.invalid/beacon",
        "198.51.100.42",
        "telemetry.example.invalid",
        "analyst@example.invalid",
        "/var/log/beacon.log",
        "HKLM\\Software\\Example\\Beacon",
    ] {
        data.extend_from_slice(text.as_bytes());
        data.push(0);
    }
    data
}

struct ElfBuilder {
    sections: Vec<PendingSection>,
}

struct PendingSection {
    name: String,
    data: Vec<u8>,
    flags: u64,
    executable: bool,
}

impl ElfBuilder {
    fn new() -> Self {
        Self {
            sections: Vec::new(),
        }
    }

    fn add_section(&mut self, name: &str, data: &[u8], flags: u64, executable: bool) {
        self.sections.push(PendingSection {
            name: name.to_string(),
            data: data.to_vec(),
            flags,
            executable,
        });
    }

    fn finish(mut self) -> Vec<u8> {
        let header_size = 64usize;
        let phnum = 4usize;
        let phentsize = 56usize;
        let phoff = header_size;
        let mut cursor = phoff + phnum * phentsize;
        cursor = align_up(cursor, 16);
        let text_off = cursor;
        let text_va = LOAD_BASE + text_off as u64;
        let text = sample_machine_code(text_va, LOAD_BASE);
        if let Some(section) = self
            .sections
            .iter_mut()
            .find(|section| section.name == ".text")
        {
            section.data = text;
        }
        let mut placed = Vec::new();
        for section in &self.sections {
            cursor = align_up(cursor, 16);
            placed.push((
                section.name.clone(),
                cursor,
                section.data.clone(),
                section.flags,
                section.executable,
            ));
            cursor += section.data.len();
        }
        let rodata_va = placed
            .iter()
            .find(|item| item.0 == ".rodata")
            .map(|item| LOAD_BASE + item.1 as u64)
            .unwrap_or(LOAD_BASE);
        let text_va = placed
            .iter()
            .find(|item| item.0 == ".text")
            .map(|item| LOAD_BASE + item.1 as u64)
            .unwrap_or(LOAD_BASE);
        let patched = sample_machine_code(text_va, rodata_va);
        if let Some(item) = placed.iter_mut().find(|item| item.0 == ".text") {
            item.2 = patched;
        }

        let dynstr = build_strtab(&[
            "libc.so.6",
            "socket",
            "connect",
            "__stack_chk_fail",
            "ptrace",
        ]);
        let strtab = build_strtab(&[
            "_start",
            "beacon",
            "log_event",
            "notify",
            "socket",
            "connect",
            "__stack_chk_fail",
            "ptrace",
        ]);
        let shstrtab = build_strtab(&[
            ".text",
            ".rodata",
            ".packed",
            ".wx",
            ".dynsym",
            ".dynstr",
            ".dynamic",
            ".symtab",
            ".strtab",
            ".shstrtab",
        ]);

        cursor = align_up(cursor, 8);
        let dynstr_off = cursor;
        cursor += dynstr.len();
        cursor = align_up(cursor, 8);
        let dynsym_off = cursor;
        let dynsym = sample_dynsym(&dynstr);
        cursor += dynsym.len();
        cursor = align_up(cursor, 8);
        let dynamic_off = cursor;
        let dynamic_placeholder = [0u8; 16 * 6];
        cursor += dynamic_placeholder.len();
        cursor = align_up(cursor, 8);
        let strtab_off = cursor;
        cursor += strtab.len();
        cursor = align_up(cursor, 8);
        let symtab_off = cursor;
        let symtab = sample_symtab(&strtab, text_va, &placed);
        cursor += symtab.len();
        cursor = align_up(cursor, 8);
        let shstr_off = cursor;
        cursor += shstrtab.len();
        cursor = align_up(cursor, 8);
        let shoff = cursor;

        let mut file = vec![0u8; shoff + 64 * (placed.len() + 7)];
        write_elf_header(
            &mut file,
            text_va,
            phoff as u64,
            shoff as u64,
            (placed.len() + 7) as u16,
            (placed.len() + 6) as u16,
        );
        let file_len = file.len() as u64;
        write_program_headers(
            &mut file,
            phoff,
            file_len,
            LOAD_BASE + dynamic_off as u64,
            dynamic_placeholder.len() as u64,
            rodata_va,
            placed
                .iter()
                .find(|item| item.0 == ".rodata")
                .map(|item| item.2.len() as u64)
                .unwrap_or(0),
        );
        for item in &placed {
            write_at(&mut file, item.1, &item.2);
        }
        write_at(&mut file, dynstr_off, &dynstr);
        write_at(&mut file, dynsym_off, &dynsym);
        let dynamic = sample_dynamic(
            LOAD_BASE + dynsym_off as u64,
            LOAD_BASE + dynstr_off as u64,
            dynstr.len() as u64,
            str_offset(&dynstr, "libc.so.6"),
        );
        write_at(&mut file, dynamic_off, &dynamic);
        write_at(&mut file, strtab_off, &strtab);
        write_at(&mut file, symtab_off, &symtab);
        write_at(&mut file, shstr_off, &shstrtab);

        let mut sh_index = 1u16;
        let mut headers = Vec::new();
        headers.push(section_header(0, 0, 0, 0, 0, 0, 0, 0, 0));
        for item in &placed {
            let sh_type = 1u32;
            headers.push(section_header(
                str_offset(&shstrtab, &item.0) as u32,
                sh_type,
                item.3,
                LOAD_BASE + item.1 as u64,
                item.1 as u64,
                item.2.len() as u64,
                0,
                0,
                16,
            ));
            sh_index = sh_index.saturating_add(1);
        }
        let dynstr_index = sh_index + 1;
        let _ = dynstr_index;
        let dynsym_index = placed.len() as u16 + 1;
        let dynstr_index = dynsym_index + 1;
        let dynamic_index = dynstr_index + 1;
        let symtab_index = dynamic_index + 1;
        let strtab_index = symtab_index + 1;
        let shstr_index = strtab_index + 1;
        headers.push(section_header(
            str_offset(&shstrtab, ".dynsym") as u32,
            11,
            u64::from(SHF_ALLOC),
            LOAD_BASE + dynsym_off as u64,
            dynsym_off as u64,
            dynsym.len() as u64,
            u32::from(dynstr_index),
            1,
            24,
        ));
        headers.push(section_header(
            str_offset(&shstrtab, ".dynstr") as u32,
            3,
            u64::from(SHF_ALLOC),
            LOAD_BASE + dynstr_off as u64,
            dynstr_off as u64,
            dynstr.len() as u64,
            0,
            0,
            1,
        ));
        headers.push(section_header(
            str_offset(&shstrtab, ".dynamic") as u32,
            6,
            u64::from(SHF_ALLOC | SHF_WRITE),
            LOAD_BASE + dynamic_off as u64,
            dynamic_off as u64,
            dynamic.len() as u64,
            u32::from(dynstr_index),
            0,
            16,
        ));
        headers.push(section_header(
            str_offset(&shstrtab, ".symtab") as u32,
            2,
            0,
            0,
            symtab_off as u64,
            symtab.len() as u64,
            u32::from(strtab_index),
            1,
            24,
        ));
        headers.push(section_header(
            str_offset(&shstrtab, ".strtab") as u32,
            3,
            0,
            0,
            strtab_off as u64,
            strtab.len() as u64,
            0,
            0,
            1,
        ));
        headers.push(section_header(
            str_offset(&shstrtab, ".shstrtab") as u32,
            3,
            0,
            0,
            shstr_off as u64,
            shstrtab.len() as u64,
            0,
            0,
            1,
        ));
        let _ = (sh_index, dynamic_index, symtab_index, shstr_index);
        for (index, header) in headers.iter().enumerate() {
            write_at(&mut file, shoff + index * 64, header);
        }
        // File length was reserved for the maximum section count; trim unused tail.
        let used = shoff + headers.len() * 64;
        file.truncate(used);
        // Program header filesz/memsz must cover the final file.
        let final_len = file.len() as u64;
        patch_load_size(&mut file, phoff, final_len);
        file
    }
}

fn sample_machine_code(text_va: u64, rodata_va: u64) -> Vec<u8> {
    // Layout relative to text_va:
    // 0x00 cmp rax, 1
    // 0x04 je beacon
    // 0x06 call log_event
    // 0x0b jmp done
    // 0x0d beacon: call notify
    // 0x12 done: xor eax, eax; ret
    // 0x15 log_event: lea rdi, [rip+url]; ret
    // 0x1d notify: lea rsi, [rip+ip]; ret
    let beacon = text_va + 0x0d;
    let done = text_va + 0x12;
    let log_event = text_va + 0x15;
    let notify = text_va + 0x1d;
    let url = rodata_va;
    let ip = rodata_va + 41;
    let mut code = Vec::new();
    code.extend_from_slice(&[0x48, 0x83, 0xf8, 0x01]);
    code.push(0x74);
    code.push(rel8(text_va + 0x06, beacon));
    code.push(0xe8);
    code.extend_from_slice(&rel32(text_va + 0x0b, log_event));
    code.push(0xeb);
    code.push(rel8(text_va + 0x0d, done));
    code.push(0xe8);
    code.extend_from_slice(&rel32(text_va + 0x12, notify));
    code.extend_from_slice(&[0x31, 0xc0, 0xc3]);
    code.extend_from_slice(&[0x48, 0x8d, 0x3d]);
    code.extend_from_slice(&rel32(text_va + 0x1c, url));
    code.push(0xc3);
    code.extend_from_slice(&[0x48, 0x8d, 0x35]);
    code.extend_from_slice(&rel32(text_va + 0x24, ip));
    code.push(0xc3);
    code
}

fn rel8(next: u64, target: u64) -> u8 {
    let delta = target as i64 - next as i64;
    delta as u8
}

fn rel32(next: u64, target: u64) -> [u8; 4] {
    let delta = target as i64 - next as i64;
    (delta as i32).to_le_bytes()
}

fn build_strtab(names: &[&str]) -> Vec<u8> {
    let mut table = vec![0u8];
    for name in names {
        table.extend_from_slice(name.as_bytes());
        table.push(0);
    }
    table
}

fn str_offset(table: &[u8], name: &str) -> usize {
    let needle = name.as_bytes();
    table
        .windows(needle.len() + 1)
        .position(|window| window.starts_with(needle) && window.get(needle.len()) == Some(&0))
        .unwrap_or(0)
}

fn sample_dynsym(dynstr: &[u8]) -> Vec<u8> {
    let mut table = vec![0u8; 24];
    for name in ["socket", "connect", "__stack_chk_fail", "ptrace"] {
        table.extend_from_slice(&sym_entry(str_offset(dynstr, name) as u32, 0x12, 0, 0, 0));
    }
    table
}

fn sample_symtab(
    strtab: &[u8],
    text_va: u64,
    placed: &[(String, usize, Vec<u8>, u64, bool)],
) -> Vec<u8> {
    let text_index = placed
        .iter()
        .position(|item| item.0 == ".text")
        .map(|index| (index + 1) as u16)
        .unwrap_or(1);
    let mut table = vec![0u8; 24];
    let entries = [
        ("_start", text_va, 0x15u64),
        ("beacon", text_va + 0x0d, 5),
        ("log_event", text_va + 0x15, 8),
        ("notify", text_va + 0x1d, 8),
    ];
    for (name, va, size) in entries {
        table.extend_from_slice(&sym_entry(
            str_offset(strtab, name) as u32,
            0x12,
            text_index,
            va,
            size,
        ));
    }
    for name in ["socket", "connect", "__stack_chk_fail", "ptrace"] {
        table.extend_from_slice(&sym_entry(str_offset(strtab, name) as u32, 0x12, 0, 0, 0));
    }
    table
}

fn sym_entry(name: u32, info: u8, shndx: u16, value: u64, size: u64) -> [u8; 24] {
    let mut entry = [0u8; 24];
    entry[0..4].copy_from_slice(&name.to_le_bytes());
    entry[4] = info;
    entry[6..8].copy_from_slice(&shndx.to_le_bytes());
    entry[8..16].copy_from_slice(&value.to_le_bytes());
    entry[16..24].copy_from_slice(&size.to_le_bytes());
    entry
}

fn sample_dynamic(symtab: u64, strtab: u64, strsz: u64, needed: usize) -> Vec<u8> {
    let mut data = Vec::new();
    for (tag, value) in [
        (1u64, needed as u64),
        (6, symtab),
        (5, strtab),
        (10, strsz),
        (11, 24),
        (0, 0),
    ] {
        data.extend_from_slice(&tag.to_le_bytes());
        data.extend_from_slice(&value.to_le_bytes());
    }
    data
}

fn write_elf_header(
    file: &mut [u8],
    entry: u64,
    phoff: u64,
    shoff: u64,
    shnum: u16,
    shstrndx: u16,
) {
    file[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    file[4] = 2;
    file[5] = 1;
    file[6] = 1;
    file[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
    file[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
    file[20..24].copy_from_slice(&1u32.to_le_bytes());
    file[24..32].copy_from_slice(&entry.to_le_bytes());
    file[32..40].copy_from_slice(&phoff.to_le_bytes());
    file[40..48].copy_from_slice(&shoff.to_le_bytes());
    file[52..54].copy_from_slice(&64u16.to_le_bytes());
    file[54..56].copy_from_slice(&56u16.to_le_bytes());
    file[56..58].copy_from_slice(&4u16.to_le_bytes());
    file[58..60].copy_from_slice(&64u16.to_le_bytes());
    file[60..62].copy_from_slice(&shnum.to_le_bytes());
    file[62..64].copy_from_slice(&shstrndx.to_le_bytes());
}

fn write_program_headers(
    file: &mut [u8],
    phoff: usize,
    filesz: u64,
    dynamic_va: u64,
    dynamic_size: u64,
    relro_va: u64,
    relro_size: u64,
) {
    write_phdr(file, phoff, 1, 5, 0, LOAD_BASE, filesz, filesz, 0x1000);
    write_phdr(
        file,
        phoff + 56,
        2,
        6,
        dynamic_va - LOAD_BASE,
        dynamic_va,
        dynamic_size,
        dynamic_size,
        8,
    );
    write_phdr(file, phoff + 112, PT_GNU_STACK, 6, 0, 0, 0, 0, 0x10);
    write_phdr(
        file,
        phoff + 168,
        PT_GNU_RELRO,
        4,
        relro_va - LOAD_BASE,
        relro_va,
        relro_size,
        relro_size,
        1,
    );
}

fn patch_load_size(file: &mut [u8], phoff: usize, size: u64) {
    let filesz_at = phoff + 32;
    let memsz_at = phoff + 40;
    if let Some(slot) = file.get_mut(filesz_at..filesz_at + 8) {
        slot.copy_from_slice(&size.to_le_bytes());
    }
    if let Some(slot) = file.get_mut(memsz_at..memsz_at + 8) {
        slot.copy_from_slice(&size.to_le_bytes());
    }
}

#[allow(clippy::too_many_arguments)]
fn write_phdr(
    file: &mut [u8],
    offset: usize,
    p_type: u32,
    flags: u32,
    file_off: u64,
    va: u64,
    filesz: u64,
    memsz: u64,
    align: u64,
) {
    let mut header = [0u8; 56];
    header[0..4].copy_from_slice(&p_type.to_le_bytes());
    header[4..8].copy_from_slice(&flags.to_le_bytes());
    header[8..16].copy_from_slice(&file_off.to_le_bytes());
    header[16..24].copy_from_slice(&va.to_le_bytes());
    header[24..32].copy_from_slice(&va.to_le_bytes());
    header[32..40].copy_from_slice(&filesz.to_le_bytes());
    header[40..48].copy_from_slice(&memsz.to_le_bytes());
    header[48..56].copy_from_slice(&align.to_le_bytes());
    write_at(file, offset, &header);
}

#[allow(clippy::too_many_arguments)]
fn section_header(
    name: u32,
    sh_type: u32,
    flags: u64,
    addr: u64,
    offset: u64,
    size: u64,
    link: u32,
    info: u32,
    align: u64,
) -> Vec<u8> {
    let mut header = vec![0u8; 64];
    header[0..4].copy_from_slice(&name.to_le_bytes());
    header[4..8].copy_from_slice(&sh_type.to_le_bytes());
    header[8..16].copy_from_slice(&flags.to_le_bytes());
    header[16..24].copy_from_slice(&addr.to_le_bytes());
    header[24..32].copy_from_slice(&offset.to_le_bytes());
    header[32..40].copy_from_slice(&size.to_le_bytes());
    header[40..44].copy_from_slice(&link.to_le_bytes());
    header[44..48].copy_from_slice(&info.to_le_bytes());
    header[48..56].copy_from_slice(&align.to_le_bytes());
    header[56..64].copy_from_slice(&24u64.to_le_bytes());
    if sh_type != 2 && sh_type != 11 {
        header[56..64].copy_from_slice(&0u64.to_le_bytes());
    }
    header
}

fn write_at(file: &mut [u8], offset: usize, data: &[u8]) {
    if let Some(slot) = file.get_mut(offset..offset.saturating_add(data.len())) {
        slot.copy_from_slice(data);
    }
}

fn align_up(value: usize, align: usize) -> usize {
    if align == 0 {
        return value;
    }
    let mask = align - 1;
    (value + mask) & !mask
}

fn build_sample_pe() -> Vec<u8> {
    let mut file = vec![0u8; 0x600];
    file[0] = b'M';
    file[1] = b'Z';
    file[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    let pe = 0x80usize;
    file[pe..pe + 4].copy_from_slice(b"PE\0\0");
    file[pe + 4..pe + 6].copy_from_slice(&COFF_MACHINE_X86_64.to_le_bytes());
    file[pe + 6..pe + 8].copy_from_slice(&2u16.to_le_bytes());
    file[pe + 20..pe + 22].copy_from_slice(&0xf0u16.to_le_bytes());
    file[pe + 22..pe + 24].copy_from_slice(&0x0022u16.to_le_bytes());
    let opt = pe + 24;
    file[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    file[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    file[opt + 20..opt + 24].copy_from_slice(&0x1000u32.to_le_bytes());
    file[opt + 24..opt + 32].copy_from_slice(&0x0000_0001_4000_0000u64.to_le_bytes());
    file[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    file[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
    file[opt + 40..opt + 42].copy_from_slice(&6u16.to_le_bytes());
    file[opt + 48..opt + 50].copy_from_slice(&6u16.to_le_bytes());
    file[opt + 56..opt + 60].copy_from_slice(&0x3000u32.to_le_bytes());
    file[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes());
    file[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes());
    file[opt + 70..opt + 72].copy_from_slice(&0x0160u16.to_le_bytes());
    file[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    // Import directory is data directory index 1, at optional header offset 112 + 8.
    let dirs = opt + 112;
    file[dirs + 8..dirs + 12].copy_from_slice(&0x2000u32.to_le_bytes());
    file[dirs + 12..dirs + 16].copy_from_slice(&40u32.to_le_bytes());

    let sections = opt + 0xf0;
    write_pe_section(
        &mut file,
        sections,
        b".text\0\0\0",
        0x100,
        0x1000,
        0x200,
        0x200,
        0x6000_0020,
    );
    write_pe_section(
        &mut file,
        sections + 40,
        b".idata\0\0",
        0x180,
        0x2000,
        0x200,
        0x400,
        0x4000_0040,
    );

    let text_va = 0x0000_0001_4000_1000u64;
    let code = sample_machine_code(text_va, 0x0000_0001_4000_1800);
    write_at(&mut file, 0x200, &code);
    let rodata = sample_rodata();
    write_at(&mut file, 0x280, &rodata);

    // Import tables live in .idata at file offset 0x400, RVA 0x2000.
    let idata = 0x400usize;
    // descriptor
    write_u32(&mut file, idata, 0x2028);
    write_u32(&mut file, idata + 12, 0x2058);
    write_u32(&mut file, idata + 16, 0x2040);
    // ILT
    write_u64(&mut file, idata + 0x28, 0x2068);
    write_u64(&mut file, idata + 0x30, 0x2078);
    write_u64(&mut file, idata + 0x38, 0x2090);
    // IAT
    write_u64(&mut file, idata + 0x40, 0x2068);
    write_u64(&mut file, idata + 0x48, 0x2078);
    write_u64(&mut file, idata + 0x50, 0x2090);
    write_at(&mut file, idata + 0x58, b"KERNEL32.dll\0");
    write_at(&mut file, idata + 0x68, b"\0\0CreateFileA\0");
    write_at(&mut file, idata + 0x78, b"\0\0IsDebuggerPresent\0");
    write_at(&mut file, idata + 0x90, b"\0\0__security_check_cookie\0");
    file
}

#[allow(clippy::too_many_arguments)]
fn write_pe_section(
    file: &mut [u8],
    offset: usize,
    name: &[u8; 8],
    virtual_size: u32,
    virtual_address: u32,
    raw_size: u32,
    raw_ptr: u32,
    characteristics: u32,
) {
    write_at(file, offset, name);
    write_u32(file, offset + 8, virtual_size);
    write_u32(file, offset + 12, virtual_address);
    write_u32(file, offset + 16, raw_size);
    write_u32(file, offset + 20, raw_ptr);
    write_u32(file, offset + 36, characteristics);
}

fn write_u32(file: &mut [u8], offset: usize, value: u32) {
    write_at(file, offset, &value.to_le_bytes());
}

fn write_u64(file: &mut [u8], offset: usize, value: u64) {
    write_at(file, offset, &value.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_elf_parses_with_cfg_strings_and_mitigations() {
        let bytes = sample_elf64_bytes();
        let report = analyze_binary(&bytes, sample_binary_filename()).expect("sample elf");
        assert_eq!(report.format, "ELF");
        assert_eq!(report.architecture, "x86_64");
        assert!(report.mitigations.nx_dep);
        assert!(report.mitigations.pie_aslr);
        assert!(report.mitigations.relro);
        assert!(report.mitigations.stack_canary);
        assert!(
            report
                .strings
                .iter()
                .any(|item| item.value.contains("telemetry.example.invalid"))
        );
        assert!(
            report
                .strings
                .iter()
                .any(|item| item.ioc_kind.as_deref() == Some("url"))
        );
        assert!(
            report
                .strings
                .iter()
                .any(|item| item.ioc_kind.as_deref() == Some("ip"))
        );
        let start = report
            .functions
            .iter()
            .find(|function| {
                function.name == "_start" || function.start_va == report.entry_point_va.unwrap_or(0)
            })
            .expect("entry function");
        assert!(
            start.basic_blocks.len() >= 3,
            "blocks: {}",
            start.basic_blocks.len()
        );
        assert!(
            start
                .instructions
                .iter()
                .any(|insn| insn.mnemonic.starts_with("call"))
        );
        assert!(report.xrefs.iter().any(|xref| xref.kind == "call"));
        assert!(!report.sha256.is_empty());
        assert_eq!(report.md5.len(), 32);
    }

    #[test]
    fn sample_pe_parses_imports_and_mitigations() {
        let bytes = sample_pe64_bytes();
        let report = analyze_binary(&bytes, "sample.exe").expect("sample pe");
        assert_eq!(report.format, "PE");
        assert_eq!(report.architecture, "x86_64");
        assert!(report.mitigations.nx_dep);
        assert!(report.mitigations.pie_aslr);
        assert!(report.mitigations.stack_canary);
        assert!(
            report
                .imports
                .iter()
                .any(|item| item.symbol.contains("CreateFile"))
        );
        assert!(
            report
                .imports
                .iter()
                .any(|item| item.capabilities.iter().any(|cap| cap == "anti_analysis"))
        );
    }

    #[test]
    fn malformed_binary_returns_error() {
        let error = analyze_binary(b"MZ truncated", "bad.exe").expect_err("malformed");
        assert!(error.contains("malformed") || error.contains("unrecognized"));
        let empty = analyze_binary(b"", "empty").expect_err("empty");
        assert!(empty.contains("empty"));
    }

    #[test]
    fn high_entropy_section_is_packed_suspect() {
        let report = analyze_binary(&sample_high_entropy_elf64(), "packed.elf").expect("packed");
        assert!(report.sections.iter().any(|section| section.packed_suspect));
    }

    #[test]
    fn writable_executable_section_is_flagged() {
        let report = analyze_binary(&sample_wx_elf64(), "wx.elf").expect("wx");
        assert!(
            report
                .sections
                .iter()
                .any(|section| section.writable_executable)
        );
    }

    #[test]
    fn promote_validation_accepts_documentation_iocs() {
        let sha = "a".repeat(64);
        let request = BinaryPromoteRequest {
            binary_sha256: sha.clone(),
            iocs: vec![
                BinaryPromoteIoc {
                    kind: "url".to_string(),
                    value: "https://telemetry.example.invalid/beacon".to_string(),
                },
                BinaryPromoteIoc {
                    kind: "sha256".to_string(),
                    value: sha,
                },
            ],
        };
        let items = validate_binary_promote(&request).expect("valid");
        assert_eq!(items.len(), 2);
    }
}
