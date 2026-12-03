use crate::codec::{CodecId, MAX_DECODE_MEM_BYTES, decompress_block};
use anyhow::{Context, Result, bail};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};

pub const ZSTD_MAGIC: u32 = 0xFD2F_B528;
pub const ZSTD_SKIPPABLE_MAGIC: u32 = 0x184D_2A5E;
pub const ZSTD_SEEKABLE_FOOTER_MAGIC: u32 = 0x8F92_EAB1;

/// `.sqz` / `.hsq` container header & footer constants.
/// Supports v1 (legacy `.hsq`), v2 (`.sqz`), and v3 (per-slab multi-codec + BLAKE3 dedup + raw bypass + directory manifest).
pub const HSQ_HEADER_MAGIC: [u8; 4] = *b"HSQZ";
pub const SQZ_HEADER_MAGIC: [u8; 4] = *b"SQZA";
pub const HSQ_FOOTER_MAGIC: [u8; 8] = *b"ZQSH_V01";
pub const SQZ_FOOTER_MAGIC: [u8; 8] = *b"AZQS_V02";

pub const HSQ_HEADER_LEN: usize = 64;
pub const SQZ_HEADER_LEN: usize = 80;
pub const HSQ_ENTRY_LEN: usize = 32;
pub const SQZ_ENTRY_LEN: usize = 36;
pub const HSQ_TRAILER_LEN: usize = 24;

pub const CHUNK_FLAG_COMPRESSED: u8 = 0;
pub const CHUNK_FLAG_RAW_STORED: u8 = 1;
pub const CHUNK_FLAG_DEDUP_REF: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainerFormat {
    /// Standard Zstd multi-frame + Zstd Seekable skippable footer (100% compatible with `zstd -d`)
    ZstdSeekable,
    /// Universal Squiz Archive v3 container (`.sqz`: multi-codec, BLAKE3 dedup, raw bypass, directory manifest)
    Sqz,
}

#[derive(Debug, Clone)]
pub struct ChunkIndexEntry {
    pub chunk_id: u64,
    pub comp_offset: u64,
    pub comp_len: u32,
    pub orig_offset: u64,
    pub orig_len: u32,
    pub xxh3_64: u64,
    pub chunk_flags: u8,
    /// Per-slab codec (v3 `.sqz` multi-codec support; 0xFF = use archive header default codec)
    pub slab_codec: CodecId,
}

/// File metadata inside a multi-file / whole-directory `.sqz` archive.
#[derive(Debug, Clone)]
pub struct PackedFileEntry {
    pub rel_path: String,
    pub stream_offset: u64,
    pub size: u64,
    pub mtime_secs: u64,
    pub is_dir: bool,
}

#[derive(Debug, Clone)]
pub struct ArchiveManifest {
    pub format: ContainerFormat,
    pub codec: CodecId,
    pub total_orig_size: u64,
    pub whole_file_blake3: Option<[u8; 32]>,
    pub entries: Vec<ChunkIndexEntry>,
    pub files: Vec<PackedFileEntry>,
    /// Optional Zstd Seekable per-frame XXH64 low-32 checksums (present iff footer descriptor bit 7 is set).
    pub zst_seek_checksums: Option<Vec<u32>>,
}

pub const MAX_MANIFEST_UNCOMPRESSED_BYTES: usize = 256 * 1024 * 1024; // 256 MiB raw manifest cap
pub const MAX_MANIFEST_STORED_BYTES: usize = 257 * 1024 * 1024; // 256 MiB + framing/length prefix headroom
pub const MAX_MANIFEST_AGGREGATE_MEM_BYTES: usize = 256 * 1024 * 1024; // Stored + decoded + parsed Vec<PackedFileEntry> + path Strings
pub const MAX_SEEK_TABLE_MEM_BYTES: usize = 256 * 1024 * 1024; // Combined raw + parsed seek-table cap
pub const MAX_STORED_SLAB_BYTES: usize = 72 * 1024 * 1024; // Bound above MAX_DECODE_MEM_BYTES (64 MiB)
pub const MAX_ZST_SEEKABLE_DECODE_BYTES: usize = 128 * 1024 * 1024; // Reference Seekable frames reach 128 MiB
pub const MAX_ZST_SEEKABLE_STORED_BYTES: usize = 136 * 1024 * 1024; // Bound above 128 MiB Seekable frame

/// Per-format `(max_orig_slab_bytes, max_stored_slab_bytes)` enforced by both manifest reader and decoder.
pub(crate) fn slab_size_caps(format: ContainerFormat) -> (usize, usize) {
    match format {
        ContainerFormat::Sqz => (MAX_DECODE_MEM_BYTES, MAX_STORED_SLAB_BYTES),
        ContainerFormat::ZstdSeekable => {
            (MAX_ZST_SEEKABLE_DECODE_BYTES, MAX_ZST_SEEKABLE_STORED_BYTES)
        }
    }
}

/// Bound aggregate manifest memory (already-retained index entries + stored buffer + decoded buffer +
/// `Vec<PackedFileEntry>` + heap path strings) consistently across encode and decode.
pub(crate) fn check_manifest_memory_budget_with_retained_cap(
    retained_bytes: usize,
    stored_bytes: usize,
    decoded_bytes: usize,
    entry_count: usize,
    total_path_bytes: usize,
    max_manifest_mem_bytes: usize,
) -> Result<()> {
    let entries_vec_bytes = entry_count
        .checked_mul(std::mem::size_of::<PackedFileEntry>())
        .context("manifest parsed entry allocation overflow")?;
    let total_mem = retained_bytes
        .checked_add(stored_bytes)
        .and_then(|v| v.checked_add(decoded_bytes))
        .and_then(|v| v.checked_add(entries_vec_bytes))
        .and_then(|v| v.checked_add(total_path_bytes))
        .context("manifest aggregate memory calculation overflow")?;
    if total_mem > max_manifest_mem_bytes {
        bail!(
            "file manifest aggregate memory {} bytes ({} entries, {} retained index bytes) exceeds safety cap {} bytes",
            total_mem,
            entry_count,
            retained_bytes,
            max_manifest_mem_bytes
        );
    }
    Ok(())
}

pub(crate) fn check_manifest_memory_budget_with_retained(
    retained_bytes: usize,
    stored_bytes: usize,
    decoded_bytes: usize,
    entry_count: usize,
    total_path_bytes: usize,
) -> Result<()> {
    check_manifest_memory_budget_with_retained_cap(
        retained_bytes,
        stored_bytes,
        decoded_bytes,
        entry_count,
        total_path_bytes,
        MAX_MANIFEST_AGGREGATE_MEM_BYTES,
    )
}

pub(crate) fn check_manifest_memory_budget(
    stored_bytes: usize,
    decoded_bytes: usize,
    entry_count: usize,
    total_path_bytes: usize,
) -> Result<()> {
    check_manifest_memory_budget_with_retained(
        0,
        stored_bytes,
        decoded_bytes,
        entry_count,
        total_path_bytes,
    )
}

fn measure_file_manifest(files: &[PackedFileEntry]) -> Result<(usize, usize)> {
    let mut raw_bytes: usize = 8;
    let mut total_path_bytes: usize = 0;
    for f in files {
        let plen = u32::try_from(f.rel_path.len()).context("manifest path exceeds 4 GiB")? as usize;
        let entry_bytes = 29usize
            .checked_add(plen)
            .context("manifest entry length overflow")?;
        raw_bytes = raw_bytes
            .checked_add(entry_bytes)
            .context("manifest total size overflow")?;
        total_path_bytes = total_path_bytes
            .checked_add(plen)
            .context("manifest path bytes overflow")?;
        if raw_bytes > MAX_MANIFEST_UNCOMPRESSED_BYTES {
            bail!(
                "file manifest uncompressed size exceeds safety cap {} bytes",
                MAX_MANIFEST_UNCOMPRESSED_BYTES
            );
        }
    }
    Ok((raw_bytes, total_path_bytes))
}

pub fn validate_file_manifest_size(files: &[PackedFileEntry]) -> Result<()> {
    let (raw_bytes, total_path_bytes) = measure_file_manifest(files)?;
    let out_cap = 8usize
        .checked_add(zstd_safe::compress_bound(raw_bytes))
        .context("manifest compressed bound overflow")?;
    check_manifest_memory_budget(out_cap, raw_bytes, files.len(), total_path_bytes)?;
    Ok(())
}

pub(crate) fn encode_file_manifest_with_retained_cap(
    files: &[PackedFileEntry],
    retained_bytes: usize,
    max_manifest_mem_bytes: usize,
) -> Result<Vec<u8>> {
    let (raw_bytes, total_path_bytes) = measure_file_manifest(files)?;
    let comp_bound = zstd_safe::compress_bound(raw_bytes);
    let out_cap = 8usize
        .checked_add(comp_bound)
        .context("manifest compressed bound overflow")?;
    let zstd_work_mem = crate::codec::zstd_encode_working_mem(6, raw_bytes);
    let peak_retained = retained_bytes
        .checked_add(zstd_work_mem)
        .context("manifest encoder workspace overflow")?;
    // Preflight the combined retained-index + level-6 Zstd encoder workspace + writer manifest budget
    // BEFORE allocating `raw` or compressing.
    check_manifest_memory_budget_with_retained_cap(
        peak_retained,
        out_cap,
        raw_bytes,
        files.len(),
        total_path_bytes,
        max_manifest_mem_bytes,
    )?;

    let mut raw = Vec::with_capacity(raw_bytes);
    raw.extend_from_slice(&(files.len() as u64).to_le_bytes());
    for f in files {
        let p = f.rel_path.as_bytes();
        let plen = u32::try_from(p.len()).context("manifest path exceeds 4 GiB")?;
        raw.extend_from_slice(&plen.to_le_bytes());
        raw.extend_from_slice(p);
        raw.extend_from_slice(&f.stream_offset.to_le_bytes());
        raw.extend_from_slice(&f.size.to_le_bytes());
        raw.extend_from_slice(&f.mtime_secs.to_le_bytes());
        raw.push(if f.is_dir { 1 } else { 0 });
    }
    // Re-check using actual retained `raw.capacity()` plus level-6 Zstd workspace before allocating `out`.
    check_manifest_memory_budget_with_retained_cap(
        peak_retained,
        out_cap,
        raw.capacity(),
        files.len(),
        total_path_bytes,
        max_manifest_mem_bytes,
    )?;

    // Compress manifest directly into the single output buffer (no second compressed copy).
    let mut out = vec![0u8; out_cap];
    out[0..8].copy_from_slice(&(raw.len() as u64).to_le_bytes());
    let written = crate::codec::compress_zstd_into(6, &raw, &mut out[8..])?;
    let raw_len = raw.len();
    drop(raw);
    out.truncate(8 + written);
    out.shrink_to_fit();
    if out.len() > MAX_MANIFEST_STORED_BYTES {
        bail!(
            "file manifest stored size {} exceeds safety cap {}",
            out.len(),
            MAX_MANIFEST_STORED_BYTES
        );
    }
    // Enforce the exact same aggregate reader memory cap (including retained seek-table entries)
    // so `pack` never finalizes an archive that `read_manifest` will reject.
    check_manifest_memory_budget_with_retained_cap(
        retained_bytes,
        out.len(),
        raw_len,
        files.len(),
        total_path_bytes,
        max_manifest_mem_bytes,
    )?;
    Ok(out)
}

fn utf8_lossy_expanded_len(bytes: &[u8]) -> usize {
    let mut len = 0usize;
    for chunk in bytes.utf8_chunks() {
        len = len.saturating_add(chunk.valid().len());
        if !chunk.invalid().is_empty() {
            len = len.saturating_add(3);
        }
    }
    len
}

#[cfg(test)]
pub fn decode_file_manifest(blob: &[u8]) -> Result<Vec<PackedFileEntry>> {
    decode_file_manifest_with_retained(blob, 0)
}

pub(crate) fn decode_file_manifest_with_retained(
    blob: &[u8],
    retained_bytes: usize,
) -> Result<Vec<PackedFileEntry>> {
    if blob.is_empty() {
        return Ok(Vec::new());
    }
    if blob.len() < 8 {
        bail!("truncated .sqz file manifest");
    }
    let orig_len_u64 = u64::from_le_bytes(blob[0..8].try_into().unwrap());
    if orig_len_u64 > MAX_MANIFEST_UNCOMPRESSED_BYTES as u64 {
        bail!(
            "corrupted .sqz manifest: uncompressed size {} exceeds safety cap {}",
            orig_len_u64,
            MAX_MANIFEST_UNCOMPRESSED_BYTES
        );
    }
    let orig_len = usize::try_from(orig_len_u64).context("manifest size exceeds address space")?;
    // Pre-check retained index + stored + decoded buffers before decompressing
    check_manifest_memory_budget_with_retained(retained_bytes, blob.len(), orig_len, 0, 0)?;
    let raw = decompress_block(CodecId::Zstd, &blob[8..], orig_len)?;
    if raw.len() < 8 {
        bail!("corrupted .sqz file manifest payload");
    }
    let count_u64 = u64::from_le_bytes(raw[0..8].try_into().unwrap());
    let mut cur = &raw[8..];
    // Minimum encoded manifest entry size is 29 bytes (4B plen + 25B fixed fields)
    let max_entries = (cur.len() / 29) as u64;
    if count_u64 > max_entries {
        bail!(
            "corrupted .sqz manifest entry count {} exceeds payload capacity {}",
            count_u64,
            max_entries
        );
    }
    let count = count_u64 as usize;
    let encoded_path_bytes = cur.len().saturating_sub(count.saturating_mul(29));
    // Bound aggregate memory (retained index + stored + decoded + Vec<PackedFileEntry> + path storage) BEFORE reserving `out`.
    check_manifest_memory_budget_with_retained(
        retained_bytes,
        blob.len(),
        raw.len(),
        count,
        encoded_path_bytes,
    )?;
    let mut out = Vec::with_capacity(count);
    let mut extra_utf8_bytes: usize = 0;
    for _ in 0..count {
        if cur.len() < 4 {
            bail!("truncated manifest path length");
        }
        let plen = u32::from_le_bytes(cur[0..4].try_into().unwrap()) as usize;
        cur = &cur[4..];
        let need = plen
            .checked_add(25)
            .context("manifest entry length overflow")?;
        if cur.len() < need {
            bail!("truncated manifest entry");
        }
        let path_bytes = &cur[..plen];
        let rel_path = match std::str::from_utf8(path_bytes) {
            Ok(valid) => valid.to_owned(),
            Err(_) => {
                // Measure and budget exact lossy UTF-8 expansion BEFORE allocating the owned String.
                let expanded_len = utf8_lossy_expanded_len(path_bytes);
                if expanded_len > plen {
                    extra_utf8_bytes = extra_utf8_bytes.saturating_add(expanded_len - plen);
                    check_manifest_memory_budget_with_retained(
                        retained_bytes,
                        blob.len(),
                        raw.len(),
                        count,
                        encoded_path_bytes.saturating_add(extra_utf8_bytes),
                    )?;
                }
                let mut lossy = String::with_capacity(expanded_len);
                for chunk in path_bytes.utf8_chunks() {
                    lossy.push_str(chunk.valid());
                    if !chunk.invalid().is_empty() {
                        lossy.push('\u{FFFD}');
                    }
                }
                lossy
            }
        };
        cur = &cur[plen..];
        let stream_offset = u64::from_le_bytes(cur[0..8].try_into().unwrap());
        let size = u64::from_le_bytes(cur[8..16].try_into().unwrap());
        let mtime_secs = u64::from_le_bytes(cur[16..24].try_into().unwrap());
        let is_dir = cur[24] != 0;
        cur = &cur[25..];
        out.push(PackedFileEntry {
            rel_path,
            stream_offset,
            size,
            mtime_secs,
            is_dir,
        });
    }
    Ok(out)
}

/// Write placeholder 80-byte SQZ v2 header at offset 0.
pub fn write_sqz_header_placeholder<W: Write>(writer: &mut W) -> Result<()> {
    writer.write_all(&[0u8; SQZ_HEADER_LEN])?;
    Ok(())
}

/// Finalize SQZ v2 archive: writes compressed file manifest (if any), seek/dedup table + trailer, then header at 0.
#[allow(clippy::too_many_arguments)]
pub fn finalize_sqz(
    file: &mut File,
    codec: CodecId,
    level: i32,
    block_size: u32,
    total_orig_size: u64,
    whole_blake3: [u8; 32],
    entries: &[ChunkIndexEntry],
    files: &[PackedFileEntry],
) -> Result<()> {
    finalize_sqz_with_cap(
        file,
        codec,
        level,
        block_size,
        total_orig_size,
        whole_blake3,
        entries,
        files,
        MAX_SEEK_TABLE_MEM_BYTES,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn finalize_sqz_with_cap(
    file: &mut File,
    codec: CodecId,
    level: i32,
    block_size: u32,
    total_orig_size: u64,
    whole_blake3: [u8; 32],
    entries: &[ChunkIndexEntry],
    files: &[PackedFileEntry],
    max_seek_table_mem_bytes: usize,
) -> Result<()> {
    finalize_sqz_with_caps(
        file,
        codec,
        level,
        block_size,
        total_orig_size,
        whole_blake3,
        entries,
        files,
        max_seek_table_mem_bytes,
        MAX_MANIFEST_AGGREGATE_MEM_BYTES,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn finalize_sqz_with_caps(
    file: &mut File,
    codec: CodecId,
    level: i32,
    block_size: u32,
    total_orig_size: u64,
    whole_blake3: [u8; 32],
    entries: &[ChunkIndexEntry],
    files: &[PackedFileEntry],
    max_seek_table_mem_bytes: usize,
    max_manifest_mem_bytes: usize,
) -> Result<()> {
    let _ = check_seek_table_budget_cap(
        entries.len(),
        SQZ_ENTRY_LEN,
        ".sqz",
        max_seek_table_mem_bytes,
    )?;
    let retained_index_bytes = entries
        .len()
        .checked_mul(std::mem::size_of::<ChunkIndexEntry>())
        .context("overflow computing retained seek-table memory")?;
    let (manifest_offset, manifest_len) = if !files.is_empty() {
        let blob = encode_file_manifest_with_retained_cap(
            files,
            retained_index_bytes,
            max_manifest_mem_bytes,
        )?;
        let m_off = file.stream_position()?;
        file.write_all(&blob)?;
        (m_off, blob.len() as u64)
    } else {
        (0u64, 0u64)
    };

    let table_offset = file.stream_position()?;
    let mut table_buf = Vec::with_capacity(entries.len() * SQZ_ENTRY_LEN + HSQ_TRAILER_LEN);
    for e in entries {
        table_buf.extend_from_slice(&e.comp_offset.to_le_bytes());
        table_buf.extend_from_slice(&e.comp_len.to_le_bytes());
        table_buf.extend_from_slice(&e.orig_offset.to_le_bytes());
        table_buf.extend_from_slice(&e.orig_len.to_le_bytes());
        table_buf.extend_from_slice(&e.xxh3_64.to_le_bytes());
        table_buf.push(e.chunk_flags);
        table_buf.push(e.slab_codec as u8); // v3 per-slab codec (zero extra bytes!)
        table_buf.extend_from_slice(&[0u8; 2]);
    }
    table_buf.extend_from_slice(&table_offset.to_le_bytes());
    table_buf.extend_from_slice(&(entries.len() as u64).to_le_bytes());
    table_buf.extend_from_slice(&SQZ_FOOTER_MAGIC);
    file.write_all(&table_buf)?;

    // Seek back to 0 and write 80-byte SQZ v3 header (backwards-compatible layout with v2!)
    let mut hdr = [0u8; SQZ_HEADER_LEN];
    hdr[0..4].copy_from_slice(&SQZ_HEADER_MAGIC);
    hdr[4] = 3; // version 3 (per-slab multi-codec)
    hdr[5] = codec as u8;
    hdr[6] = level as i8 as u8;
    hdr[7] = if files.is_empty() { 0 } else { 1 };
    hdr[8..12].copy_from_slice(&block_size.to_le_bytes());
    hdr[12..20].copy_from_slice(&total_orig_size.to_le_bytes());
    hdr[20..28].copy_from_slice(&(entries.len() as u64).to_le_bytes());
    hdr[28..60].copy_from_slice(&whole_blake3);
    hdr[60..68].copy_from_slice(&manifest_offset.to_le_bytes());
    hdr[68..76].copy_from_slice(&manifest_len.to_le_bytes());
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&hdr)?;
    file.flush()?;
    Ok(())
}

/// Append official Zstd Seekable Format skippable frame at EOF (`0x184D2A5E` + `0x8F92EAB1`).
pub fn write_zstd_seekable_footer<W: Write>(
    writer: &mut W,
    entries: &[ChunkIndexEntry],
) -> Result<()> {
    let _ = check_seek_table_budget(entries.len(), 8, ".zst")?;
    let num_frames =
        u32::try_from(entries.len()).context("too many frames for zstd seekable footer")?;
    let payload_size = num_frames
        .checked_mul(8)
        .and_then(|v| v.checked_add(9))
        .context("too many frames for zstd seekable footer")?;

    let mut buf = Vec::with_capacity(8 + payload_size as usize);
    buf.extend_from_slice(&ZSTD_SKIPPABLE_MAGIC.to_le_bytes());
    buf.extend_from_slice(&payload_size.to_le_bytes());
    for e in entries {
        buf.extend_from_slice(&e.comp_len.to_le_bytes());
        buf.extend_from_slice(&e.orig_len.to_le_bytes());
    }
    buf.extend_from_slice(&num_frames.to_le_bytes());
    buf.push(0x00);
    buf.extend_from_slice(&ZSTD_SEEKABLE_FOOTER_MAGIC.to_le_bytes());
    writer.write_all(&buf)?;
    writer.flush()?;
    Ok(())
}

/// Inspect an archive (`.sqz` v2, legacy `.hsq` v1, or standard Seekable `.zst`) in O(1).
pub fn read_manifest(file: &mut File) -> Result<ArchiveManifest> {
    let file_len = file.metadata()?.len();
    if file_len < 12 {
        bail!("input archive too small ({} bytes)", file_len);
    }

    let mut magic4 = [0u8; 4];
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut magic4)?;

    if magic4 == SQZ_HEADER_MAGIC {
        return read_sqz_v2_manifest(file, file_len);
    }
    if magic4 == HSQ_HEADER_MAGIC {
        return read_hsq_v1_manifest(file, file_len);
    }

    let zmagic = u32::from_le_bytes(magic4);
    if zmagic == ZSTD_MAGIC || zmagic == ZSTD_SKIPPABLE_MAGIC {
        return read_zstd_seekable_manifest(file, file_len);
    }

    bail!(
        "unrecognized archive format (magic {:02x?}): expected .sqz, .hsq, or seekable .zst",
        magic4
    );
}

/// Enforce total metadata memory ceiling across both raw seek table bytes and parsed `ChunkIndexEntry` vector.
fn check_seek_table_budget(num_chunks: usize, entry_len: usize, label: &str) -> Result<usize> {
    check_seek_table_budget_cap(num_chunks, entry_len, label, MAX_SEEK_TABLE_MEM_BYTES)
}

fn check_seek_table_budget_cap(
    num_chunks: usize,
    entry_len: usize,
    label: &str,
    max_mem_bytes: usize,
) -> Result<usize> {
    check_seek_table_budget_cap_with_extra(num_chunks, entry_len, 0, label, max_mem_bytes)
}

fn check_seek_table_budget_cap_with_extra(
    num_chunks: usize,
    entry_len: usize,
    extra_retained_per_entry: usize,
    label: &str,
    max_mem_bytes: usize,
) -> Result<usize> {
    let table_bytes = num_chunks
        .checked_mul(entry_len)
        .with_context(|| format!("overflow reading {} seek table", label))?;
    let parsed_bytes = num_chunks
        .checked_mul(
            std::mem::size_of::<ChunkIndexEntry>()
                .checked_add(extra_retained_per_entry)
                .with_context(|| format!("overflow sizing {} seek table entry", label))?,
        )
        .with_context(|| format!("overflow sizing {} seek table entries", label))?;
    let range_bytes = num_chunks
        .checked_mul(std::mem::size_of::<(u64, u64)>())
        .with_context(|| format!("overflow sizing {} range validation", label))?;
    // Raw seek-table bytes are dropped before `validate_slab_ranges`, so peak RAM is
    // `parsed_bytes + max(table_bytes, range_bytes)`.
    let combined = parsed_bytes
        .checked_add(table_bytes.max(range_bytes))
        .with_context(|| format!("overflow sizing {} seek table total RAM", label))?;
    if combined > max_mem_bytes {
        bail!(
            "corrupted {} seek table metadata ({} bytes) exceeds {} MiB cap",
            label,
            combined,
            max_mem_bytes / (1024 * 1024)
        );
    }
    Ok(table_bytes)
}

/// Validate planned chunk count against format seek-table memory and index limits before opening output.
pub(crate) fn validate_compress_chunk_budget(
    format: ContainerFormat,
    total_chunks: u64,
) -> Result<()> {
    let n = usize::try_from(total_chunks).context("archive chunk count exceeds address space")?;
    match format {
        ContainerFormat::Sqz => {
            let _ = check_seek_table_budget(n, SQZ_ENTRY_LEN, ".sqz")?;
        }
        ContainerFormat::ZstdSeekable => {
            let _ = check_seek_table_budget(n, 8, ".zst")?;
            let frames = u32::try_from(n).context("too many frames for zstd seekable footer")?;
            let _ = frames
                .checked_mul(8)
                .and_then(|v| v.checked_add(9))
                .context("too many frames for zstd seekable footer")?;
        }
    }
    Ok(())
}

/// Validate per-slab decoded size, stored size, and archive data-section bounds before allocation.
fn validate_slab_ranges(
    entries: &[ChunkIndexEntry],
    data_start: u64,
    data_end: u64,
    total_orig_size: u64,
    label: &str,
) -> Result<()> {
    if data_end < data_start {
        bail!(
            "corrupted {} data section bounds ({}..{})",
            label,
            data_start,
            data_end
        );
    }
    let fmt = if label == ".zst" {
        ContainerFormat::ZstdSeekable
    } else {
        ContainerFormat::Sqz
    };
    let (max_orig_cap, max_stored_cap) = slab_size_caps(fmt);
    let mut in_order = true;
    let mut prev_start = 0u64;
    let mut seq_covered = 0u64;
    for e in entries {
        if label != ".zst" && total_orig_size > 0 && e.orig_len == 0 {
            bail!(
                "corrupted {} slab {}: empty orig_len in non-empty archive",
                label,
                e.chunk_id
            );
        }
        let orig_end = e
            .orig_offset
            .checked_add(e.orig_len as u64)
            .with_context(|| format!("overflow in {} slab {} orig offset", label, e.chunk_id))?;
        if orig_end > total_orig_size {
            bail!(
                "corrupted {} slab {}: orig range {}..{} exceeds declared output size {}",
                label,
                e.chunk_id,
                e.orig_offset,
                orig_end,
                total_orig_size
            );
        }
        let comp_end = e
            .comp_offset
            .checked_add(e.comp_len as u64)
            .with_context(|| format!("overflow in {} slab {} offset", label, e.chunk_id))?;
        if e.comp_offset < data_start || comp_end > data_end {
            bail!(
                "corrupted {} slab {}: range {}..{} outside data section {}..{}",
                label,
                e.chunk_id,
                e.comp_offset,
                comp_end,
                data_start,
                data_end
            );
        }
        if (e.orig_len as usize) > max_orig_cap {
            if fmt == ContainerFormat::ZstdSeekable {
                bail!(
                    "unsupported .zst seekable frame {}: decoded size {} bytes exceeds maximum supported frame size ({} MiB)",
                    e.chunk_id,
                    e.orig_len,
                    max_orig_cap / (1024 * 1024)
                );
            }
            bail!(
                "corrupted {} slab {}: orig_len {} exceeds {} MiB cap",
                label,
                e.chunk_id,
                e.orig_len,
                max_orig_cap / (1024 * 1024)
            );
        }
        if (e.comp_len as usize) > max_stored_cap {
            if fmt == ContainerFormat::ZstdSeekable {
                bail!(
                    "unsupported .zst seekable frame {}: compressed size {} bytes exceeds maximum supported frame size ({} MiB)",
                    e.chunk_id,
                    e.comp_len,
                    max_stored_cap / (1024 * 1024)
                );
            }
            bail!(
                "corrupted {} slab {}: comp_len {} exceeds {} MiB cap",
                label,
                e.chunk_id,
                e.comp_len,
                max_stored_cap / (1024 * 1024)
            );
        }
        if e.orig_offset < prev_start {
            in_order = false;
        }
        prev_start = e.orig_offset;
        if in_order {
            if e.orig_offset < seq_covered {
                bail!(
                    "corrupted {} slab orig range {}..{} overlaps previous end {}",
                    label,
                    e.orig_offset,
                    orig_end,
                    seq_covered
                );
            }
            if e.orig_offset > seq_covered {
                // Defer gap error until we know whether later entries fill it out-of-order.
                in_order = false;
            } else {
                seq_covered = orig_end;
            }
        }
    }
    if in_order {
        if seq_covered != total_orig_size {
            bail!(
                "corrupted {} slab orig ranges cover {} bytes, expected {}",
                label,
                seq_covered,
                total_orig_size
            );
        }
        return Ok(());
    }
    let mut orig_ranges: Vec<(u64, u64)> = Vec::with_capacity(entries.len());
    for e in entries {
        orig_ranges.push((e.orig_offset, e.orig_offset + e.orig_len as u64));
    }
    orig_ranges.sort_unstable();
    let mut covered = 0u64;
    for (start, end) in orig_ranges {
        if start < covered {
            bail!(
                "corrupted {} slab orig range {}..{} overlaps previous end {}",
                label,
                start,
                end,
                covered
            );
        }
        if start > covered {
            bail!(
                "corrupted {} slab orig range gap {}..{}",
                label,
                covered,
                start
            );
        }
        covered = end;
    }
    if covered != total_orig_size {
        bail!(
            "corrupted {} slab orig ranges cover {} bytes, expected {}",
            label,
            covered,
            total_orig_size
        );
    }
    Ok(())
}

fn read_validated_seek_table(
    file: &mut File,
    table_offset: u64,
    min_offset: u64,
    num_chunks: u64,
    entry_len: usize,
    file_len: u64,
    label: &str,
) -> Result<(usize, Vec<u8>)> {
    if table_offset < min_offset {
        bail!("corrupted {} table_offset {}", label, table_offset);
    }
    let n = usize::try_from(num_chunks)
        .with_context(|| format!("overflow reading {} seek table", label))?;
    let table_bytes = check_seek_table_budget(n, entry_len, label)?;
    let table_bytes_u64 = u64::try_from(table_bytes)
        .with_context(|| format!("overflow reading {} seek table", label))?;
    let table_end = table_offset
        .checked_add(table_bytes_u64)
        .with_context(|| format!("overflow computing {} seek table end", label))?;
    if table_end > file_len.saturating_sub(HSQ_TRAILER_LEN as u64) {
        bail!(
            "corrupted {} seek table bounds (exceeds file length)",
            label
        );
    }
    file.seek(SeekFrom::Start(table_offset))?;
    let mut raw = vec![0u8; table_bytes];
    file.read_exact(&mut raw)?;
    Ok((n, raw))
}

fn read_sqz_v2_manifest(file: &mut File, file_len: u64) -> Result<ArchiveManifest> {
    if file_len < (SQZ_HEADER_LEN + HSQ_TRAILER_LEN) as u64 {
        bail!("corrupted .sqz archive (truncated)");
    }
    let mut hdr = [0u8; SQZ_HEADER_LEN];
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut hdr)?;
    let version = hdr[4];
    if version != 2 && version != 3 {
        bail!("unsupported .sqz version: {}", version);
    }
    let codec = CodecId::from_u8(hdr[5])?;
    let total_orig_size = u64::from_le_bytes(hdr[12..20].try_into().unwrap());
    let hdr_chunks = u64::from_le_bytes(hdr[20..28].try_into().unwrap());
    let mut blake3_hash = [0u8; 32];
    blake3_hash.copy_from_slice(&hdr[28..60]);
    let manifest_offset = u64::from_le_bytes(hdr[60..68].try_into().unwrap());
    let manifest_len = u64::from_le_bytes(hdr[68..76].try_into().unwrap());

    let mut trailer = [0u8; HSQ_TRAILER_LEN];
    file.seek(SeekFrom::End(-(HSQ_TRAILER_LEN as i64)))?;
    file.read_exact(&mut trailer)?;
    if trailer[16..24] != SQZ_FOOTER_MAGIC {
        bail!("corrupted .sqz footer magic");
    }
    let table_offset = u64::from_le_bytes(trailer[0..8].try_into().unwrap());
    let num_chunks = u64::from_le_bytes(trailer[8..16].try_into().unwrap());
    if num_chunks != hdr_chunks {
        bail!(
            "corrupted .sqz chunk count mismatch ({} vs {})",
            hdr_chunks,
            num_chunks
        );
    }

    let (num_chunks_usize, raw) = read_validated_seek_table(
        file,
        table_offset,
        SQZ_HEADER_LEN as u64,
        num_chunks,
        SQZ_ENTRY_LEN,
        file_len,
        ".sqz",
    )?;

    let mut entries = Vec::with_capacity(num_chunks_usize);
    for i in 0..num_chunks_usize {
        let base = i * SQZ_ENTRY_LEN;
        let flags = raw[base + 32];
        let slab_codec = if version >= 3 {
            let cid = raw[base + 33];
            if cid == 0xFF {
                codec
            } else {
                CodecId::from_u8(cid)?
            }
        } else if (flags & CHUNK_FLAG_RAW_STORED) != 0 {
            CodecId::Raw
        } else {
            codec
        };
        entries.push(ChunkIndexEntry {
            chunk_id: i as u64,
            comp_offset: u64::from_le_bytes(raw[base..base + 8].try_into().unwrap()),
            comp_len: u32::from_le_bytes(raw[base + 8..base + 12].try_into().unwrap()),
            orig_offset: u64::from_le_bytes(raw[base + 12..base + 20].try_into().unwrap()),
            orig_len: u32::from_le_bytes(raw[base + 20..base + 24].try_into().unwrap()),
            xxh3_64: u64::from_le_bytes(raw[base + 24..base + 32].try_into().unwrap()),
            chunk_flags: flags,
            slab_codec,
        });
    }
    drop(raw);

    let retained_index_bytes = entries
        .len()
        .checked_mul(std::mem::size_of::<ChunkIndexEntry>())
        .context("overflow computing retained seek-table memory")?;
    let data_end = if manifest_len > 0 {
        let m_end = manifest_offset
            .checked_add(manifest_len)
            .context("overflow computing .sqz manifest end")?;
        if manifest_offset < SQZ_HEADER_LEN as u64
            || m_end > table_offset
            || manifest_len > MAX_MANIFEST_STORED_BYTES.min(MAX_MANIFEST_AGGREGATE_MEM_BYTES) as u64
        {
            bail!(
                "corrupted .sqz manifest bounds (offset={}, len={}, file={})",
                manifest_offset,
                manifest_len,
                file_len
            );
        }
        let manifest_len_usize =
            usize::try_from(manifest_len).context("manifest length exceeds address space")?;
        check_manifest_memory_budget_with_retained(
            retained_index_bytes,
            manifest_len_usize,
            0,
            0,
            0,
        )?;
        manifest_offset
    } else {
        table_offset
    };
    validate_slab_ranges(
        &entries,
        SQZ_HEADER_LEN as u64,
        data_end,
        total_orig_size,
        ".sqz",
    )?;

    let files = if manifest_len > 0 {
        file.seek(SeekFrom::Start(manifest_offset))?;
        let mut mblob = vec![0u8; manifest_len as usize];
        file.read_exact(&mut mblob)?;
        decode_file_manifest_with_retained(&mblob, retained_index_bytes)?
    } else {
        Vec::new()
    };

    Ok(ArchiveManifest {
        format: ContainerFormat::Sqz,
        codec,
        total_orig_size,
        whole_file_blake3: Some(blake3_hash),
        entries,
        files,
        zst_seek_checksums: None,
    })
}

fn read_hsq_v1_manifest(file: &mut File, file_len: u64) -> Result<ArchiveManifest> {
    if file_len < (HSQ_HEADER_LEN + HSQ_TRAILER_LEN) as u64 {
        bail!("corrupted .hsq archive (truncated)");
    }
    let mut hdr = [0u8; HSQ_HEADER_LEN];
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut hdr)?;
    let codec = CodecId::from_u8(hdr[5])?;
    let total_orig_size = u64::from_le_bytes(hdr[12..20].try_into().unwrap());
    let hdr_chunks = u64::from_le_bytes(hdr[20..28].try_into().unwrap());
    let mut blake3_hash = [0u8; 32];
    blake3_hash.copy_from_slice(&hdr[28..60]);

    let mut trailer = [0u8; HSQ_TRAILER_LEN];
    file.seek(SeekFrom::End(-(HSQ_TRAILER_LEN as i64)))?;
    file.read_exact(&mut trailer)?;
    if trailer[16..24] != HSQ_FOOTER_MAGIC {
        bail!("corrupted .hsq footer magic");
    }
    let table_offset = u64::from_le_bytes(trailer[0..8].try_into().unwrap());
    let num_chunks = u64::from_le_bytes(trailer[8..16].try_into().unwrap());
    if num_chunks != hdr_chunks {
        bail!("corrupted .hsq chunk count mismatch");
    }

    let (num_chunks_usize, raw) = read_validated_seek_table(
        file,
        table_offset,
        HSQ_HEADER_LEN as u64,
        num_chunks,
        HSQ_ENTRY_LEN,
        file_len,
        ".hsq",
    )?;

    let mut entries = Vec::with_capacity(num_chunks_usize);
    for i in 0..num_chunks_usize {
        let base = i * HSQ_ENTRY_LEN;
        entries.push(ChunkIndexEntry {
            chunk_id: i as u64,
            comp_offset: u64::from_le_bytes(raw[base..base + 8].try_into().unwrap()),
            comp_len: u32::from_le_bytes(raw[base + 8..base + 12].try_into().unwrap()),
            orig_offset: u64::from_le_bytes(raw[base + 12..base + 20].try_into().unwrap()),
            orig_len: u32::from_le_bytes(raw[base + 20..base + 24].try_into().unwrap()),
            xxh3_64: u64::from_le_bytes(raw[base + 24..base + 32].try_into().unwrap()),
            chunk_flags: CHUNK_FLAG_COMPRESSED,
            slab_codec: codec,
        });
    }
    drop(raw);
    validate_slab_ranges(
        &entries,
        HSQ_HEADER_LEN as u64,
        table_offset,
        total_orig_size,
        ".hsq",
    )?;

    Ok(ArchiveManifest {
        format: ContainerFormat::Sqz,
        codec,
        total_orig_size,
        whole_file_blake3: Some(blake3_hash),
        entries,
        files: Vec::new(),
        zst_seek_checksums: None,
    })
}

fn read_zstd_seekable_manifest(file: &mut File, file_len: u64) -> Result<ArchiveManifest> {
    if file_len < 17 {
        bail!("truncated zstd seekable archive");
    }
    let mut footer = [0u8; 9];
    file.seek(SeekFrom::End(-9))?;
    file.read_exact(&mut footer)?;
    let num_frames = u32::from_le_bytes(footer[0..4].try_into().unwrap()) as usize;
    let desc = footer[4];
    let magic = u32::from_le_bytes(footer[5..9].try_into().unwrap());
    if magic != ZSTD_SEEKABLE_FOOTER_MAGIC {
        bail!("standard .zst file lacks a Zstd Seekable footer");
    }
    // Zstd Seekable Format descriptor byte:
    // bit 7 = Checksum_Flag, bits 6..=2 = Reserved_Bits (must be 0), bits 1..=0 = Unused_Bits (ignored).
    if (desc & 0x7c) != 0 {
        bail!(
            "unsupported zstd seekable footer descriptor reserved bits set (0x{:02x})",
            desc
        );
    }
    let has_checksum = (desc & 0x80) != 0;
    let entry_size = if has_checksum { 12usize } else { 8usize };
    let table_bytes = check_seek_table_budget_cap_with_extra(
        num_frames,
        entry_size,
        if has_checksum {
            std::mem::size_of::<u32>()
        } else {
            0
        },
        ".zst",
        MAX_SEEK_TABLE_MEM_BYTES,
    )?;
    let expected_frame_size = table_bytes
        .checked_add(9)
        .and_then(|v| u32::try_from(v).ok())
        .context("overflow computing zstd skippable frame size")?;
    let total_skippable = 8usize
        .checked_add(table_bytes)
        .and_then(|v| v.checked_add(9))
        .context("overflow reading zstd seekable footer")?;
    if (total_skippable as u64) > file_len {
        bail!("corrupted zstd seekable table length");
    }

    file.seek(SeekFrom::End(-(total_skippable as i64)))?;
    let mut skippable_hdr = [0u8; 8];
    file.read_exact(&mut skippable_hdr)?;
    if u32::from_le_bytes(skippable_hdr[0..4].try_into().unwrap()) != ZSTD_SKIPPABLE_MAGIC {
        bail!("invalid zstd skippable frame magic");
    }
    let stored_frame_size = u32::from_le_bytes(skippable_hdr[4..8].try_into().unwrap());
    if stored_frame_size != expected_frame_size {
        bail!(
            "corrupted zstd skippable frame size (stored {}, expected {})",
            stored_frame_size,
            expected_frame_size
        );
    }

    let mut raw = vec![0u8; table_bytes];
    file.read_exact(&mut raw)?;

    let mut entries = Vec::with_capacity(num_frames);
    let mut zst_checksums = if has_checksum {
        Some(Vec::with_capacity(num_frames))
    } else {
        None
    };
    let mut comp_off = 0u64;
    let mut orig_off = 0u64;
    for i in 0..num_frames {
        let base = i * entry_size;
        let comp_len = u32::from_le_bytes(raw[base..base + 4].try_into().unwrap());
        let orig_len = u32::from_le_bytes(raw[base + 4..base + 8].try_into().unwrap());
        if let Some(ref mut cks) = zst_checksums {
            let ck = u32::from_le_bytes(raw[base + 8..base + 12].try_into().unwrap());
            cks.push(ck);
        }
        entries.push(ChunkIndexEntry {
            chunk_id: i as u64,
            comp_offset: comp_off,
            comp_len,
            orig_offset: orig_off,
            orig_len,
            xxh3_64: 0,
            chunk_flags: CHUNK_FLAG_COMPRESSED,
            slab_codec: CodecId::Zstd,
        });
        comp_off = comp_off
            .checked_add(comp_len as u64)
            .context("zstd seekable compressed offset overflow")?;
        orig_off = orig_off
            .checked_add(orig_len as u64)
            .context("zstd seekable original offset overflow")?;
    }
    drop(raw);
    let data_end = file_len - (total_skippable as u64);
    validate_slab_ranges(&entries, 0, data_end, orig_off, ".zst")?;
    if comp_off != data_end {
        bail!(
            "corrupted .zst seek table covers {} bytes before footer, expected {}",
            comp_off,
            data_end
        );
    }

    Ok(ArchiveManifest {
        format: ContainerFormat::ZstdSeekable,
        codec: CodecId::Zstd,
        total_orig_size: orig_off,
        whole_file_blake3: None,
        entries,
        files: Vec::new(),
        zst_seek_checksums: zst_checksums,
    })
}
