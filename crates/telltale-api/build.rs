//! Compresses the committed OpenAPI document for the binary (REQ: NFR-001, API-001; ADR-290).
//!
//! `docs/api/openapi.json` stays the source of truth (the drift test, `UPDATE_OPENAPI=1` and the
//! release script all work on that file). This script writes `$OUT_DIR/openapi.json.zst`, which
//! `src/lib.rs` embeds and decodes on demand. The frame records its content size and a checksum,
//! and the script decompresses its own output and compares it with the input, so a bad frame
//! fails the build and never reaches a binary.

use std::error::Error;
use std::path::PathBuf;

/// The most effort zstd makes without the ultra levels: the document is one repetitive 1 MB text
/// and a stronger setting only costs build time here, never run time (decoding speed is the same).
const LEVEL: i32 = 19;

fn main() -> Result<(), Box<dyn Error>> {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?);
    let source = manifest.join("../../docs/api/openapi.json");
    println!("cargo:rerun-if-changed={}", source.display());
    println!("cargo:rerun-if-changed=build.rs");

    let raw =
        std::fs::read(&source).map_err(|e| format!("cannot read {}: {e}", source.display()))?;
    let mut compressor = zstd::bulk::Compressor::new(LEVEL)?;
    compressor.include_checksum(true)?;
    compressor.include_contentsize(true)?;
    let packed = compressor.compress(&raw)?;

    let back = zstd::bulk::decompress(&packed, raw.len())?;
    if back != raw {
        return Err("the compressed OpenAPI document does not decompress to its source".into());
    }
    let size = zstd::zstd_safe::get_frame_content_size(&packed)
        .map_err(|_| "the compressed OpenAPI document has no readable frame header")?;
    if size != Some(raw.len() as u64) {
        return Err("the compressed OpenAPI document does not record its content size".into());
    }

    let out = PathBuf::from(std::env::var("OUT_DIR")?).join("openapi.json.zst");
    std::fs::write(out, packed)?;
    Ok(())
}
