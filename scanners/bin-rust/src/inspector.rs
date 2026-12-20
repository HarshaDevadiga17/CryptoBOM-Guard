use crate::constants::scan_crypto_constants;
use crate::finding::RawFinding;
use crate::oid::{scan_oids_and_strings, NamedSection};
use crate::symbols::scan_object_symbols;
use goblin::Object;
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::Path;
use walkdir::{DirEntry, WalkDir};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BinaryFormat {
    Elf,
    Pe,
    MachO,
    Archive,
}

impl BinaryFormat {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Elf => "ELF",
            Self::Pe => "PE",
            Self::MachO => "Mach-O",
            Self::Archive => "Archive",
        }
    }
}

pub fn detect_binary_format(bytes: &[u8]) -> Option<BinaryFormat> {
    match Object::parse(bytes).ok()? {
        Object::Elf(_) => Some(BinaryFormat::Elf),
        Object::PE(_) => Some(BinaryFormat::Pe),
        Object::Mach(_) => Some(BinaryFormat::MachO),
        Object::Archive(_) => Some(BinaryFormat::Archive),
        _ => None,
    }
}

fn collect_sections<'a>(object: &Object<'a>, bytes: &'a [u8]) -> Vec<NamedSection<'a>> {
    let mut sections = Vec::new();
    match object {
        Object::Elf(elf) => {
            for sh in &elf.section_headers {
                // Skip SHT_NOBITS (8) and empty sections.
                if sh.sh_type == 8 || sh.sh_size == 0 {
                    continue;
                }
                let name = elf.shdr_strtab.get_at(sh.sh_name).unwrap_or("").to_string();
                if let Some(range) = sh.file_range() {
                    if let Some(slice) = bytes.get(range) {
                        sections.push(NamedSection { name, bytes: slice });
                    }
                }
            }
        }
        Object::PE(pe) => {
            for sec in &pe.sections {
                let start = sec.pointer_to_raw_data as usize;
                let size = sec.size_of_raw_data as usize;
                if size == 0 {
                    continue;
                }
                if let Some(slice) = bytes.get(start..start.saturating_add(size)) {
                    let name = sec.name().unwrap_or(".unknown").to_string();
                    sections.push(NamedSection { name, bytes: slice });
                }
            }
        }
        Object::Mach(goblin::mach::Mach::Binary(mach)) => {
            for seg in &mach.segments {
                if let Ok(secs) = seg.sections() {
                    for (sec, data) in secs {
                        if !data.is_empty() {
                            let name = sec.name().unwrap_or("__unknown").to_string();
                            sections.push(NamedSection { name, bytes: data });
                        }
                    }
                }
            }
        }
        _ => {}
    }

    if sections.is_empty() && !bytes.is_empty() {
        sections.push(NamedSection {
            name: "<raw>".to_string(),
            bytes,
        });
    }
    sections
}

pub fn scan_bytes(location: &str, bytes: &[u8]) -> Vec<RawFinding> {
    scan_bytes_with_meta(location, bytes, None)
}

pub fn scan_bytes_with_meta(
    location: &str,
    bytes: &[u8],
    container_layer: Option<&str>,
) -> Vec<RawFinding> {
    let Ok(object) = Object::parse(bytes) else {
        return Vec::new();
    };
    let format = match &object {
        Object::Elf(_) => BinaryFormat::Elf,
        Object::PE(_) => BinaryFormat::Pe,
        Object::Mach(_) => BinaryFormat::MachO,
        Object::Archive(_) => BinaryFormat::Archive,
        _ => return Vec::new(),
    };

    let fmt_str = format.as_str();
    let sections = collect_sections(&object, bytes);

    let mut findings = Vec::new();
    findings.extend(scan_object_symbols(location, &object, fmt_str));
    findings.extend(scan_oids_and_strings(location, &sections, fmt_str));
    findings.extend(scan_crypto_constants(location, &sections, fmt_str));

    annotate_corroboration(&mut findings);

    if let Some(layer) = container_layer {
        for f in &mut findings {
            f.metadata.insert(
                "container_layer".to_string(),
                Value::String(layer.to_string()),
            );
        }
    }

    findings.sort_by(|a, b| {
        a.asset
            .location
            .cmp(&b.asset.location)
            .then_with(|| a.crypto.algorithm.cmp(&b.crypto.algorithm))
            .then_with(|| a.finding_id.cmp(&b.finding_id))
    });

    findings
}

/// Cross-references distinct detection kinds (e.g., symbol table + OID + constant)
/// confirming the same algorithm within a single binary.
fn annotate_corroboration(findings: &mut [RawFinding]) {
    let mut kinds_by_alg: HashMap<String, BTreeSet<String>> = HashMap::new();
    for f in findings.iter() {
        if let Some(kind) = f.metadata.get("detection_kind").and_then(Value::as_str) {
            kinds_by_alg
                .entry(f.crypto.algorithm.clone())
                .or_default()
                .insert(kind.to_string());
        }
    }

    for f in findings.iter_mut() {
        let Some(kinds) = kinds_by_alg.get(&f.crypto.algorithm) else {
            continue;
        };
        if kinds.len() > 1 {
            f.metadata.insert(
                "corroborated_by".to_string(),
                Value::Array(kinds.iter().cloned().map(Value::String).collect()),
            );
        }
    }
}

fn is_ignored_dir(entry: &DirEntry) -> bool {
    if !entry.file_type().is_dir() {
        return false;
    }
    let Some(name) = entry.file_name().to_str() else {
        return false;
    };
    matches!(name, ".git" | "node_modules" | "__pycache__" | ".venv")
}

pub fn scan_path(root: &Path) -> Vec<RawFinding> {
    let mut findings = Vec::new();
    let mut inspected = 0usize;
    let root_is_file = root.is_file();

    let walker = WalkDir::new(root)
        .into_iter()
        .filter_entry(|e| !is_ignored_dir(e));

    for entry in walker.filter_map(Result::ok) {
        if !entry.file_type().is_file() {
            continue;
        }
        let Ok(bytes) = fs::read(entry.path()) else {
            continue;
        };
        if detect_binary_format(&bytes).is_none() {
            continue;
        }
        inspected += 1;
        let rel = if root_is_file {
            entry
                .path()
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| entry.path().to_string_lossy().replace('\\', "/"))
        } else {
            entry
                .path()
                .strip_prefix(root)
                .unwrap_or_else(|_| entry.path())
                .to_string_lossy()
                .replace('\\', "/")
        };
        findings.extend(scan_bytes(&rel, &bytes));
    }

    eprintln!(
        "cryptobom-bin: inspected {inspected} compiled binaries under {}, found {} findings",
        root.display(),
        findings.len()
    );

    findings
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{detect_binary_format, scan_bytes, BinaryFormat};

    fn push_elf64_shdr(
        buf: &mut Vec<u8>,
        sh_name: u32,
        sh_type: u32,
        sh_offset: u64,
        sh_size: u64,
        sh_link: u32,
        sh_entsize: u64,
    ) {
        buf.extend_from_slice(&sh_name.to_le_bytes()); // sh_name
        buf.extend_from_slice(&sh_type.to_le_bytes()); // sh_type
        buf.extend_from_slice(&0u64.to_le_bytes()); // sh_flags
        buf.extend_from_slice(&0u64.to_le_bytes()); // sh_addr
        buf.extend_from_slice(&sh_offset.to_le_bytes()); // sh_offset
        buf.extend_from_slice(&sh_size.to_le_bytes()); // sh_size
        buf.extend_from_slice(&sh_link.to_le_bytes()); // sh_link
        buf.extend_from_slice(&0u32.to_le_bytes()); // sh_info
        buf.extend_from_slice(&8u64.to_le_bytes()); // sh_addralign
        buf.extend_from_slice(&sh_entsize.to_le_bytes()); // sh_entsize
    }

    fn push_elf64_sym(buf: &mut Vec<u8>, st_name: u32) {
        buf.extend_from_slice(&st_name.to_le_bytes()); // st_name
        buf.push(0x12); // st_info: STB_GLOBAL | STT_FUNC
        buf.push(0); // st_other
        buf.extend_from_slice(&0u16.to_le_bytes()); // st_shndx
        buf.extend_from_slice(&0u64.to_le_bytes()); // st_value
        buf.extend_from_slice(&0u64.to_le_bytes()); // st_size
    }

    fn pad_to_8(buf: &mut Vec<u8>) {
        let rem = buf.len() & 7;
        if rem != 0 {
            buf.resize(buf.len() + (8 - rem), 0);
        }
    }

    /// Synthesizes a valid ELF64 binary with .shstrtab, .strtab, .symtab, and .rodata
    /// containing OpenSSL symbols, ASN.1 OIDs, weak cipher strings, and crypto constants.
    pub fn build_test_elf64_binary() -> Vec<u8> {
        let mut elf = vec![0u8; 64];

        // 1. .shstrtab (index 1)
        let shstrtab_off = elf.len() as u64;
        let shstrtab = b"\0.shstrtab\0.strtab\0.symtab\0.rodata\0";
        elf.extend_from_slice(shstrtab);
        let shstrtab_size = shstrtab.len() as u64;

        // 2. .strtab (index 2)
        let strtab_off = elf.len() as u64;
        let mut strtab = vec![0u8];
        let off_md5 = strtab.len() as u32;
        strtab.extend_from_slice(b"EVP_md5\0");
        let off_des = strtab.len() as u32;
        strtab.extend_from_slice(b"EVP_des_cbc\0");
        let off_rsa = strtab.len() as u32;
        strtab.extend_from_slice(b"RSA_generate_key\0");
        elf.extend_from_slice(&strtab);
        let strtab_size = strtab.len() as u64;

        // 3. .symtab (index 3, sh_type = 2 SHT_SYMTAB, sh_link = 2)
        pad_to_8(&mut elf);
        let symtab_off = elf.len() as u64;
        push_elf64_sym(&mut elf, 0); // STN_UNDEF
        push_elf64_sym(&mut elf, off_md5);
        push_elf64_sym(&mut elf, off_des);
        push_elf64_sym(&mut elf, off_rsa);
        let symtab_size = (elf.len() as u64) - symtab_off;

        // 4. .rodata (index 4): AES forward S-box prefix, ChaCha20 sigma, RSA & SHA1 OIDs, "DES-CBC-SHA"
        let rodata_off = elf.len() as u64;
        elf.extend_from_slice(&[
            0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7,
            0xab, 0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf,
            0x9c, 0xa4, 0x72, 0xc0,
        ]);
        elf.extend_from_slice(b"expand 32-byte k");
        // rsaEncryption OID (1.2.840.113549.1.1.1)
        elf.extend_from_slice(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]);
        // SHA-1 OID (1.3.14.3.2.26)
        elf.extend_from_slice(&[0x2b, 0x0e, 0x03, 0x02, 0x1a]);
        elf.extend_from_slice(b"\0DES-CBC-SHA\0");
        let rodata_size = (elf.len() as u64) - rodata_off;

        // 5. Section headers (5 entries x 64 bytes)
        pad_to_8(&mut elf);
        let shoff = elf.len() as u64;
        push_elf64_shdr(&mut elf, 0, 0, 0, 0, 0, 0); // SHT_NULL
        push_elf64_shdr(&mut elf, 1, 3, shstrtab_off, shstrtab_size, 0, 0); // .shstrtab (SHT_STRTAB=3)
        push_elf64_shdr(&mut elf, 11, 3, strtab_off, strtab_size, 0, 0); // .strtab (SHT_STRTAB=3)
        push_elf64_shdr(&mut elf, 19, 2, symtab_off, symtab_size, 2, 24); // .symtab (SHT_SYMTAB=2)
        push_elf64_shdr(&mut elf, 27, 1, rodata_off, rodata_size, 0, 0); // .rodata (SHT_PROGBITS=1)

        // Fill ELF64 header
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELFCLASS64
        elf[5] = 1; // ELFDATA2LSB
        elf[6] = 1; // EV_CURRENT
        elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
        elf[40..48].copy_from_slice(&shoff.to_le_bytes()); // e_shoff
        elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        elf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        elf[60..62].copy_from_slice(&5u16.to_le_bytes()); // e_shnum
        elf[62..64].copy_from_slice(&1u16.to_le_bytes()); // e_shstrndx

        elf
    }

    #[test]
    fn detects_minimal_elf64_header_and_ignores_text() {
        let elf = build_test_elf64_binary();
        assert_eq!(detect_binary_format(&elf), Some(BinaryFormat::Elf));
        assert_eq!(detect_binary_format(b"just plain text"), None);
    }

    #[test]
    fn scans_elf64_symbols_oids_strings_and_constants() {
        let elf = build_test_elf64_binary();
        let findings = scan_bytes("usr/bin/payment-svc", &elf);

        assert!(findings.iter().any(|f| {
            f.crypto.algorithm == "MD5" && f.asset.symbol.as_deref() == Some("EVP_md5")
        }));
        assert!(findings.iter().any(|f| {
            f.crypto.algorithm == "DES"
                && f.crypto.mode.as_deref() == Some("CBC")
                && f.asset.symbol.as_deref() == Some("EVP_des_cbc")
        }));
        assert!(findings.iter().any(|f| {
            f.crypto.algorithm == "RSA" && f.asset.symbol.as_deref() == Some("RSA_generate_key")
        }));
        assert!(findings.iter().any(|f| {
            f.crypto.algorithm == "AES"
                && f.metadata
                    .get("constant_signature")
                    .and_then(|v| v.as_str())
                    == Some("aes-sbox-fwd")
        }));
        assert!(findings.iter().any(|f| {
            f.crypto.algorithm == "CHACHA20"
                && f.metadata
                    .get("constant_signature")
                    .and_then(|v| v.as_str())
                    == Some("chacha20-sigma")
        }));
        assert!(findings.iter().any(|f| {
            f.crypto.algorithm == "SHA-1"
                && f.metadata.get("oid").and_then(|v| v.as_str()) == Some("1.3.14.3.2.26")
        }));
        assert!(findings.iter().any(|f| f.crypto.algorithm == "DES-CBC-SHA"));
    }
}
