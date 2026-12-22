use crate::finding::RawFinding;
use crate::inspector::{detect_binary_format, scan_bytes_with_meta};
use flate2::read::GzDecoder;
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{Cursor, Read};
use std::path::Path;
use tar::Archive;

const MAX_BINARY_ENTRY_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DockerManifestEntry {
    #[serde(default)]
    repo_tags: Vec<String>,
    #[serde(default)]
    layers: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct OciIndex {
    #[serde(default)]
    manifests: Vec<OciDescriptor>,
}

#[derive(Debug, Deserialize)]
struct OciManifest {
    #[serde(default)]
    layers: Vec<OciDescriptor>,
}

#[derive(Debug, Deserialize)]
struct OciDescriptor {
    digest: String,
}

struct SurvivingBinary {
    layer_id: String,
    bytes: Vec<u8>,
}

pub fn scan_image_tar(path: &Path) -> Result<Vec<RawFinding>, String> {
    let raw = fs::read(path)
        .map_err(|err| format!("failed to read image tar {}: {err}", path.display()))?;
    scan_image_tar_bytes(&raw)
}

pub fn scan_image_tar_bytes(raw: &[u8]) -> Result<Vec<RawFinding>, String> {
    let tar_bytes = maybe_decompress_gzip(raw)?;
    let entries = read_outer_tar_entries(&tar_bytes)?;

    let (image_tag, ordered_layers) = resolve_layer_order(&entries)?;
    let mut filesystem: BTreeMap<String, SurvivingBinary> = BTreeMap::new();

    for layer_path in ordered_layers {
        let Some(layer_raw) = entries.get(&layer_path) else {
            eprintln!("cryptobom-bin: warning: missing layer blob {layer_path}");
            continue;
        };
        apply_layer(&layer_path, layer_raw, &mut filesystem)?;
    }

    let mut findings = Vec::new();
    for (file_path, bin) in &filesystem {
        let mut layer_findings = scan_bytes_with_meta(file_path, &bin.bytes, Some(&bin.layer_id));
        if let Some(ref tag) = image_tag {
            for f in &mut layer_findings {
                f.metadata
                    .insert("image_tag".to_string(), Value::String(tag.clone()));
            }
        }
        findings.extend(layer_findings);
    }

    findings.sort_by(|a, b| {
        a.asset
            .location
            .cmp(&b.asset.location)
            .then_with(|| a.crypto.algorithm.cmp(&b.crypto.algorithm))
            .then_with(|| a.finding_id.cmp(&b.finding_id))
    });

    eprintln!(
        "cryptobom-bin: scanned {} surviving binaries across container image layers, found {} findings",
        filesystem.len(),
        findings.len()
    );

    Ok(findings)
}

fn normalize_archive_path(raw: &str) -> String {
    let replaced = raw.replace('\\', "/");
    replaced
        .trim_start_matches("./")
        .trim_start_matches('/')
        .to_string()
}

fn is_gzip(bytes: &[u8]) -> bool {
    bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b
}

fn maybe_decompress_gzip(bytes: &[u8]) -> Result<Vec<u8>, String> {
    if !is_gzip(bytes) {
        return Ok(bytes.to_vec());
    }
    let mut decoder = GzDecoder::new(Cursor::new(bytes));
    let mut out = Vec::new();
    decoder
        .read_to_end(&mut out)
        .map_err(|err| format!("failed to gunzip archive: {err}"))?;
    Ok(out)
}

fn read_outer_tar_entries(tar_bytes: &[u8]) -> Result<HashMap<String, Vec<u8>>, String> {
    let mut archive = Archive::new(Cursor::new(tar_bytes));
    let mut map = HashMap::new();

    let entries = archive
        .entries()
        .map_err(|err| format!("invalid tar archive: {err}"))?;
    for entry_res in entries {
        let mut entry = entry_res.map_err(|err| format!("read tar entry: {err}"))?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path = entry
            .path()
            .map(|p| normalize_archive_path(&p.to_string_lossy()))
            .map_err(|err| format!("invalid tar path: {err}"))?;
        let mut buf = Vec::new();
        entry
            .read_to_end(&mut buf)
            .map_err(|err| format!("read tar entry {path}: {err}"))?;
        map.insert(path, buf);
    }

    Ok(map)
}

fn resolve_layer_order(
    entries: &HashMap<String, Vec<u8>>,
) -> Result<(Option<String>, Vec<String>), String> {
    if let Some(manifest_bytes) = entries.get("manifest.json") {
        let manifests: Vec<DockerManifestEntry> = serde_json::from_slice(manifest_bytes)
            .map_err(|err| format!("parse docker manifest.json: {err}"))?;
        if let Some(first) = manifests.into_iter().next() {
            let tag = first.repo_tags.into_iter().next();
            let layers = first
                .layers
                .into_iter()
                .map(|l| normalize_archive_path(&l))
                .collect();
            return Ok((tag, layers));
        }
    }

    if let Some(index_bytes) = entries.get("index.json") {
        let index: OciIndex = serde_json::from_slice(index_bytes)
            .map_err(|err| format!("parse OCI index.json: {err}"))?;
        if let Some(desc) = index.manifests.first() {
            if let Some(blob_path) = digest_to_blob_path(&desc.digest) {
                if let Some(manifest_bytes) = entries.get(&blob_path) {
                    let oci_manifest: OciManifest = serde_json::from_slice(manifest_bytes)
                        .map_err(|err| format!("parse OCI manifest {blob_path}: {err}"))?;
                    let layers = oci_manifest
                        .layers
                        .into_iter()
                        .filter_map(|l| digest_to_blob_path(&l.digest))
                        .collect();
                    return Ok((None, layers));
                }
            }
        }
    }

    // Fallback: scan any layer.tar / *.tar.gz entries in deterministic sorted order.
    let mut fallback: Vec<String> = entries
        .keys()
        .filter(|k| k.ends_with(".tar") || k.ends_with(".tar.gz") || k.ends_with(".tgz"))
        .cloned()
        .collect();
    fallback.sort();
    Ok((None, fallback))
}

fn digest_to_blob_path(digest: &str) -> Option<String> {
    let (algo, hex) = digest.split_once(':')?;
    Some(format!("blobs/{algo}/{hex}"))
}

fn apply_layer(
    layer_id: &str,
    layer_raw: &[u8],
    filesystem: &mut BTreeMap<String, SurvivingBinary>,
) -> Result<(), String> {
    let layer_tar = maybe_decompress_gzip(layer_raw)?;
    let mut archive = Archive::new(Cursor::new(layer_tar));
    let entries = archive
        .entries()
        .map_err(|err| format!("invalid layer tar {layer_id}: {err}"))?;

    for entry_res in entries {
        let mut entry = entry_res.map_err(|err| format!("read layer {layer_id} entry: {err}"))?;
        let path = entry
            .path()
            .map(|p| normalize_archive_path(&p.to_string_lossy()))
            .map_err(|err| format!("invalid path in layer {layer_id}: {err}"))?;
        if path.is_empty() {
            continue;
        }

        if let Some(whiteout_target) = resolve_whiteout(&path) {
            match whiteout_target {
                Whiteout::OpaqueDir(dir_prefix) => {
                    filesystem.retain(|k, _| {
                        if dir_prefix.is_empty() {
                            false
                        } else {
                            !k.starts_with(&dir_prefix)
                        }
                    });
                }
                Whiteout::FileOrDir(target) => {
                    let dir_prefix = format!("{target}/");
                    filesystem.retain(|k, _| k != &target && !k.starts_with(&dir_prefix));
                }
            }
            continue;
        }

        if !entry.header().entry_type().is_file() {
            continue;
        }
        if entry.header().size().unwrap_or(0) > MAX_BINARY_ENTRY_BYTES {
            continue;
        }

        let mut buf = Vec::new();
        entry
            .read_to_end(&mut buf)
            .map_err(|err| format!("read file {path} in layer {layer_id}: {err}"))?;

        if detect_binary_format(&buf).is_some() {
            filesystem.insert(
                path,
                SurvivingBinary {
                    layer_id: layer_id.to_string(),
                    bytes: buf,
                },
            );
        } else {
            // An upper non-binary regular file overwrites any earlier binary at the same path.
            filesystem.remove(&path);
        }
    }

    Ok(())
}

enum Whiteout {
    OpaqueDir(String),
    FileOrDir(String),
}

fn resolve_whiteout(path: &str) -> Option<Whiteout> {
    let (dir, name) = match path.rsplit_once('/') {
        Some((d, n)) => (d, n),
        None => ("", path),
    };

    if name == ".wh..wh..opq" {
        let prefix = if dir.is_empty() {
            String::new()
        } else {
            format!("{dir}/")
        };
        return Some(Whiteout::OpaqueDir(prefix));
    }

    if let Some(deleted_name) = name.strip_prefix(".wh.") {
        let target = if dir.is_empty() {
            deleted_name.to_string()
        } else {
            format!("{dir}/{deleted_name}")
        };
        return Some(Whiteout::FileOrDir(target));
    }

    None
}

#[cfg(test)]
mod tests {
    use super::scan_image_tar_bytes;
    use crate::inspector::tests::build_test_elf64_binary;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use serde_json::json;
    use std::io::Write;
    use tar::{Builder, Header};

    fn append_bytes(builder: &mut Builder<Vec<u8>>, path: &str, data: &[u8]) {
        let mut header = Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        builder
            .append_data(&mut header, path, data)
            .expect("append tar entry");
    }

    fn build_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = Builder::new(Vec::new());
        for (path, data) in entries {
            append_bytes(&mut builder, path, data);
        }
        builder.into_inner().expect("finalize tar")
    }

    fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(raw).expect("write gzip");
        enc.finish().expect("finish gzip")
    }

    #[test]
    fn scans_docker_layers_with_gzip_and_whiteouts() {
        let elf = build_test_elf64_binary();

        // Layer 1 (gzip): contains legacy-pay (survives) and removed-app (whited out in layer 2).
        let layer1_tar = build_tar(&[
            ("usr/bin/legacy-pay", &elf),
            ("usr/bin/removed-app", &elf),
            ("etc/readme.txt", b"plain text config"),
        ]);
        let layer1_gz = gzip_bytes(&layer1_tar);

        // Layer 2 (uncompressed tar): deletes removed-app via whiteout and adds libcustom.so.
        let layer2_tar = build_tar(&[
            ("usr/bin/.wh.removed-app", b""),
            ("usr/lib/libcustom.so", &elf),
        ]);

        let manifest = serde_json::to_vec(&json!([
            {
                "Config": "config.json",
                "RepoTags": ["cryptobom/payment-svc:1.0.0"],
                "Layers": ["layer1/layer.tar.gz", "layer2/layer.tar"]
            }
        ]))
        .expect("serialize manifest");

        let image_tar = build_tar(&[
            ("manifest.json", &manifest),
            ("layer1/layer.tar.gz", &layer1_gz),
            ("layer2/layer.tar", &layer2_tar),
        ]);

        let findings = scan_image_tar_bytes(&image_tar).expect("scan docker image tar");
        assert!(
            !findings.is_empty(),
            "expected findings from container layers"
        );

        // Legacy-pay from layer 1 is scanned and tagged.
        assert!(findings.iter().any(|f| {
            f.asset.location == "usr/bin/legacy-pay"
                && f.crypto.algorithm == "DES"
                && f.metadata.get("container_layer").and_then(|v| v.as_str())
                    == Some("layer1/layer.tar.gz")
                && f.metadata.get("image_tag").and_then(|v| v.as_str())
                    == Some("cryptobom/payment-svc:1.0.0")
        }));

        // Libcustom.so from layer 2 is scanned and tagged.
        assert!(findings.iter().any(|f| {
            f.asset.location == "usr/lib/libcustom.so"
                && f.crypto.algorithm == "MD5"
                && f.metadata.get("container_layer").and_then(|v| v.as_str())
                    == Some("layer2/layer.tar")
        }));

        // Whited-out removed-app must not appear in surviving findings.
        assert!(
            !findings
                .iter()
                .any(|f| f.asset.location == "usr/bin/removed-app"),
            "whited-out binary should not be reported"
        );
    }
}
