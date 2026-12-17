use crate::finding::RawFinding;
use goblin::Object;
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

pub fn scan_bytes(location: &str, bytes: &[u8]) -> Vec<RawFinding> {
    let Some(format) = detect_binary_format(bytes) else {
        return Vec::new();
    };
    eprintln!(
        "cryptobom-bin: parsed {} binary {} ({} bytes; symbol & constant scanners arrive on Days 9-10)",
        format.as_str(),
        location,
        bytes.len()
    );
    Vec::new()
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
mod tests {
    use super::{detect_binary_format, BinaryFormat};

    #[test]
    fn detects_minimal_elf64_header_and_ignores_text() {
        // Minimal 64-byte ELF64 little-endian header (ET_DYN, EM_X86_64).
        let mut elf = vec![0u8; 64];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELFCLASS64
        elf[5] = 1; // ELFDATA2LSB
        elf[6] = 1; // EV_CURRENT
        elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
        elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize

        assert_eq!(detect_binary_format(&elf), Some(BinaryFormat::Elf));
        assert_eq!(detect_binary_format(b"just plain text"), None);
    }
}
