//! Deterministic Deflated ZIP `.licopkg` archive builder conforming to
//! `licoup.extension-package.v1` and `ArtifactLimits`.

use std::fs;
use std::io::Write;
use std::path::Path;

use anyhow::{bail, Context, Result};
use flate2::write::DeflateEncoder;
use flate2::Compression;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const PLUGIN_ID: &str = "io.meshrix.entry";
pub const PLUGIN_DISPLAY_NAME: &str = "Meshrix Plugin for Lico";
pub const ENTRY_BINARY_REL: &str = "bin/licoup-ext-meshrix-entry";

pub const MAX_ARCHIVE_BYTES: u64 = 8 * 1024 * 1024;
pub const MAX_EXPANDED_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;
pub const MAX_ENTRIES: usize = 512;
pub const MAX_COMPRESSION_RATIO: u64 = 64;

#[derive(Debug, Clone)]
pub struct PackReport {
    pub output_path: String,
    pub compressed_bytes: u64,
    pub expanded_bytes: u64,
    pub entries: usize,
    pub sha256_digest: String,
}

pub fn build_manifest_json(version: &str) -> Value {
    json!({
        "schema": "licoup.extension-package.v1",
        "id": PLUGIN_ID,
        "version": version,
        "displayName": PLUGIN_DISPLAY_NAME,
        "hostProtocol": {
            "major": 1,
            "minimumMinor": 0
        },
        "compatibility": {
            "clientVersions": [">=0.1.0, <2.0.0"]
        },
        "profiles": [
            {
                "id": "host-bridge",
                "major": 1,
                "capabilities": ["io.meshrix.entry/bridge"]
            },
            {
                "id": "declarative-ui",
                "major": 1,
                "capabilities": []
            }
        ],
        "runtime": {
            "mode": "process",
            "entry": ENTRY_BINARY_REL
        },
        "activation": "startup",
        "requires": [],
        "optionalRequires": [],
        "permissions": [
            {"capability":"licoup.host/carrier.background","scope":"plugin:io.meshrix.entry"},
            {"capability":"licoup.host/network.outbound","scope":"plugin:io.meshrix.entry"},
            {"capability":"licoup.host/custody.access","scope":"plugin:io.meshrix.entry"},
            {"capability":"licoup.host/project.write","scope":"plugin:io.meshrix.entry"},
            {"capability":"licoup.host/ui.publish","scope":"plugin:io.meshrix.entry"},
            {"capability":"licoup.host/notify.post","scope":"plugin:io.meshrix.entry"},
            {"capability":"licoup.host/collaboration.write","scope":"plugin:io.meshrix.entry"},
            {"capability":"licoup.host/agent.execute","scope":"workspace:governed"}
        ],
        "contributions": [
            {
                "kind": "navigation",
                "id": "io.meshrix.entry/nav",
                "definition": "ui/navigation.json"
            },
            {
                "kind": "resource-view",
                "id": "io.meshrix.entry/page",
                "definition": "ui/page.json"
            }
        ]
    })
}

pub fn build_navigation_contribution() -> Value {
    json!({
        "schema": "licoup.ui-contribution.v1",
        "id": "io.meshrix.entry/nav",
        "kind": "navigation",
        "title": PLUGIN_DISPLAY_NAME,
        "requiredProfile": "declarative-ui",
        "resourceRef": "resource.meshrix/entry-page",
        "actionRef": "action.meshrix/entry-action"
    })
}

pub fn build_page_contribution() -> Value {
    json!({
        "schema": "licoup.ui-contribution.v1",
        "id": "io.meshrix.entry/page",
        "kind": "resource-view",
        "title": PLUGIN_DISPLAY_NAME,
        "requiredProfile": "host-bridge",
        "resourceRef": "resource.meshrix/entry-page",
        "actionRef": "action.meshrix/entry-action",
        "resourceFormat": "licoup.ui.page-resource.v1"
    })
}

struct ZipEntrySpec {
    name: String,
    data: Vec<u8>,
    unix_mode: u32,
}

pub fn package_licopkg(bin_path: &Path, output_path: &Path, version: &str) -> Result<PackReport> {
    let bin_meta = fs::symlink_metadata(bin_path)
        .with_context(|| format!("failed inspecting binary at '{}'", bin_path.display()))?;
    if bin_meta.file_type().is_symlink() || !bin_meta.is_file() {
        bail!("--bin must refer to a regular non-symlink executable file");
    }
    let bin_bytes = fs::read(bin_path)
        .with_context(|| format!("failed reading binary at '{}'", bin_path.display()))?;

    let manifest_bytes = serde_json::to_vec_pretty(&build_manifest_json(version))?;
    let nav_bytes = serde_json::to_vec_pretty(&build_navigation_contribution())?;
    let page_bytes = serde_json::to_vec_pretty(&build_page_contribution())?;

    let entries = vec![
        ZipEntrySpec {
            name: ENTRY_BINARY_REL.to_string(),
            data: bin_bytes,
            unix_mode: 0o100755,
        },
        ZipEntrySpec {
            name: "manifest.json".to_string(),
            data: manifest_bytes,
            unix_mode: 0o100644,
        },
        ZipEntrySpec {
            name: "ui/navigation.json".to_string(),
            data: nav_bytes,
            unix_mode: 0o100644,
        },
        ZipEntrySpec {
            name: "ui/page.json".to_string(),
            data: page_bytes,
            unix_mode: 0o100644,
        },
    ];

    let archive_bytes = build_deterministic_deflated_zip(&entries)?;
    let expanded_bytes: u64 = entries.iter().map(|e| e.data.len() as u64).sum();
    let compressed_bytes = archive_bytes.len() as u64;

    if compressed_bytes > MAX_ARCHIVE_BYTES {
        bail!(
            ".licopkg archive size {compressed_bytes} bytes exceeds 8 MiB limit ({MAX_ARCHIVE_BYTES})"
        );
    }
    if expanded_bytes > MAX_EXPANDED_BYTES {
        bail!(".licopkg expanded size {expanded_bytes} bytes exceeds 64 MiB limit");
    }
    let ratio = expanded_bytes / compressed_bytes.max(1);
    if ratio > MAX_COMPRESSION_RATIO {
        bail!(".licopkg compression ratio {ratio}x exceeds {MAX_COMPRESSION_RATIO}x limit");
    }

    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(output_path, &archive_bytes)
        .with_context(|| format!("failed writing .licopkg to '{}'", output_path.display()))?;

    let mut hasher = Sha256::new();
    hasher.update(&archive_bytes);
    let digest = format!(
        "sha256:{}",
        hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );

    Ok(PackReport {
        output_path: output_path.display().to_string(),
        compressed_bytes,
        expanded_bytes,
        entries: entries.len(),
        sha256_digest: digest,
    })
}

fn build_deterministic_deflated_zip(entries: &[ZipEntrySpec]) -> Result<Vec<u8>> {
    if entries.len() > MAX_ENTRIES {
        bail!(
            "archive entry count {} exceeds limit {MAX_ENTRIES}",
            entries.len()
        );
    }
    let mut out = Vec::new();
    let mut central_records = Vec::new();

    // Fixed DOS timestamp: 2026-01-01 00:00:00 for bit-for-bit determinism.
    const DOS_TIME: u16 = 0;
    const DOS_DATE: u16 = ((2026 - 1980) << 9) | (1 << 5) | 1;

    for entry in entries {
        let uncompressed_size = entry.data.len() as u64;
        if uncompressed_size > MAX_FILE_BYTES {
            bail!(
                "entry '{}' size {} exceeds 8 MiB single-file limit",
                entry.name,
                uncompressed_size
            );
        }

        let crc = crc32fast::hash(&entry.data);
        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&entry.data)?;
        let compressed = encoder.finish()?;

        let (method, payload): (u16, &[u8]) = if compressed.len() < entry.data.len() {
            (8, &compressed)
        } else {
            (0, &entry.data)
        };

        let local_offset =
            u32::try_from(out.len()).context("archive exceeds 4 GiB ZIP32 offset limit")?;
        let name_bytes = entry.name.as_bytes();
        let name_len = u16::try_from(name_bytes.len())?;
        let comp_len = u32::try_from(payload.len())?;
        let uncomp_len = u32::try_from(uncompressed_size)?;

        // Local file header (30 bytes + filename)
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed: 2.0
        out.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 filename flag
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&DOS_TIME.to_le_bytes());
        out.extend_from_slice(&DOS_DATE.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&comp_len.to_le_bytes());
        out.extend_from_slice(&uncomp_len.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(payload);

        // Central directory file header (46 bytes + filename)
        let mut cd = Vec::with_capacity(46 + name_bytes.len());
        let version_made_by: u16 = (3 << 8) | 20; // Unix (3), ZIP 2.0
        let ext_attrs: u32 = entry.unix_mode << 16;
        cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        cd.extend_from_slice(&version_made_by.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&0x0800u16.to_le_bytes());
        cd.extend_from_slice(&method.to_le_bytes());
        cd.extend_from_slice(&DOS_TIME.to_le_bytes());
        cd.extend_from_slice(&DOS_DATE.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&comp_len.to_le_bytes());
        cd.extend_from_slice(&uncomp_len.to_le_bytes());
        cd.extend_from_slice(&name_len.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes()); // extra len
        cd.extend_from_slice(&0u16.to_le_bytes()); // comment len
        cd.extend_from_slice(&0u16.to_le_bytes()); // disk number
        cd.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        cd.extend_from_slice(&ext_attrs.to_le_bytes());
        cd.extend_from_slice(&local_offset.to_le_bytes());
        cd.extend_from_slice(name_bytes);
        central_records.push(cd);
    }

    let cd_offset = u32::try_from(out.len())?;
    for cd in &central_records {
        out.extend_from_slice(cd);
    }
    let cd_size = u32::try_from(out.len() - cd_offset as usize)?;
    let total_entries = u16::try_from(entries.len())?;

    // End of central directory record (22 bytes)
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // disk
    out.extend_from_slice(&0u16.to_le_bytes()); // cd start disk
    out.extend_from_slice(&total_entries.to_le_bytes());
    out.extend_from_slice(&total_entries.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len

    Ok(out)
}
