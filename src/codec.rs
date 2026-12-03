use anyhow::{Context, Result, bail};
use std::cell::RefCell;
use std::io::{Read, Write};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CodecId {
    Raw = 0,
    Zstd = 1,
    Lzma2 = 2,
    Lz4 = 3,
    Lzma2Bcj = 4,
    Bzip3 = 5,
    Ppmd = 6,
}

impl CodecId {
    pub fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Raw),
            1 => Ok(Self::Zstd),
            2 => Ok(Self::Lzma2),
            3 => Ok(Self::Lz4),
            4 => Ok(Self::Lzma2Bcj),
            5 => Ok(Self::Bzip3),
            6 => Ok(Self::Ppmd),
            _ => bail!("unknown codec id: {}", v),
        }
    }

    pub fn from_name(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "zstd" | "zst" => Ok(Self::Zstd),
            "lzma2" | "xz" | "lzma" => Ok(Self::Lzma2),
            "lzma2-bcj" | "xz-bcj" | "bcj" => Ok(Self::Lzma2Bcj),
            "bzip3" | "bz3" => Ok(Self::Bzip3),
            "ppmd" | "ppmd7" => Ok(Self::Ppmd),
            "lz4" => Ok(Self::Lz4),
            "raw" | "store" => Ok(Self::Raw),
            _ => bail!(
                "unsupported codec '{}': use auto, zstd, bzip3, ppmd, lzma2, lzma2-bcj, or lz4",
                s
            ),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Zstd => "zstd",
            Self::Lzma2 => "lzma2",
            Self::Lz4 => "lz4",
            Self::Lzma2Bcj => "lzma2-bcj",
            Self::Bzip3 => "bzip3",
            Self::Ppmd => "ppmd",
        }
    }

    pub fn default_level(self) -> i32 {
        match self {
            Self::Raw => 0,
            Self::Zstd => 9,
            Self::Lzma2 => 6,
            Self::Lzma2Bcj => 6,
            Self::Bzip3 => 8, // block size in MiB (1..=16)
            Self::Ppmd => 8,  // model order (4..=12)
            Self::Lz4 => 1,
        }
    }

    pub fn clamp_level(self, level: i32) -> i32 {
        match self {
            Self::Raw => 0,
            Self::Zstd => level.clamp(1, 22),
            Self::Lzma2 | Self::Lzma2Bcj => level.clamp(0, 9),
            Self::Bzip3 => level.clamp(1, 16),
            Self::Ppmd => level.clamp(4, 12),
            Self::Lz4 => level.clamp(1, 12),
        }
    }
}

/// High-level human-friendly compression presets so users don't need to know algorithm internals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Preset {
    /// Maximum speed (LZ4 / Zstd L3)
    Fast,
    /// Everyday speed and ratio (Zstd L9 + LDM)
    Balanced,
    /// High compression with fast throughput (per-slab auto: bzip3 on text/CSV, lzma2-bcj on binaries, lzma2 L6 on mixed)
    Small,
    /// Smallest possible archive (per-slab auto: bzip3 on text/code, lzma2-bcj L9 on binaries, lzma2 L9 on mixed, 16M blocks)
    Max,
}

impl Preset {
    pub fn from_str(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "fast" | "speed" | "quick" => Ok(Self::Fast),
            "balanced" | "default" | "normal" | "auto" => Ok(Self::Balanced),
            "small" | "compact" | "high" | "smart" => Ok(Self::Small),
            "max" | "ultra" | "best" | "extreme" => Ok(Self::Max),
            _ => bail!("invalid preset '{}': use fast, balanced, small, or max", s),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Fast => "fast",
            Self::Balanced => "balanced",
            Self::Small => "small",
            Self::Max => "max",
        }
    }

    /// Default primary codec and level for this preset (when `--codec` is not manually forced).
    pub fn default_codec_and_level(self) -> (CodecId, i32, bool) {
        // Returns (fallback_codec, level, enable_per_slab_auto)
        match self {
            Self::Fast => (CodecId::Zstd, 3, false),
            Self::Balanced => (CodecId::Zstd, 9, false),
            Self::Small => (CodecId::Lzma2, 6, true),
            Self::Max => (CodecId::Lzma2, 9, true),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlabKind {
    Text,
    Executable,
    Binary,
}

pub const MAX_DECODE_MEM_BYTES: usize = 64 * 1024 * 1024; // 64 MiB hard cap per decoder instance
pub const MAX_BZIP3_BLOCK_MIB: u32 = 16;
#[cfg_attr(not(test), allow(dead_code))]
pub const MAX_BZIP3_WORKING_MEM_BYTES: usize = 128 * 1024 * 1024; // 128 MiB cap for new <=16 MiB encodes
pub const MAX_BZIP3_DECODE_WORKING_MEM_BYTES: usize = 205_000_000; // Exact SAIS + swap + C state budget for legacy <=32 MiB blocks (~204.8 MB)

/// Compute total Bzip3 working memory (`libbzip3` C state + `bound` swap + Rust I/O buffer).
pub fn bzip3_working_mem_bytes(block_size: usize) -> usize {
    let bound = bzip3::bound(block_size);
    let sais = block_size.saturating_add(128).saturating_mul(4);
    let lzp_and_cm = 2 * 1024 * 1024usize;
    bound
        .saturating_mul(2)
        .saturating_add(sais)
        .saturating_add(lzp_and_cm)
}

/// Single-threaded liblzma (xz presets 0..=9) encoder working memory estimates from xz(1) CompMem.
const XZ_ENCODE_MEM_TABLE: [usize; 10] = [
    3 * 1024 * 1024,   // -0
    9 * 1024 * 1024,   // -1
    17 * 1024 * 1024,  // -2
    32 * 1024 * 1024,  // -3
    48 * 1024 * 1024,  // -4
    94 * 1024 * 1024,  // -5
    94 * 1024 * 1024,  // -6 (--preset small)
    186 * 1024 * 1024, // -7
    370 * 1024 * 1024, // -8
    674 * 1024 * 1024, // -9 (--preset max)
];
/// Hard liblzma stream decoder memory limit enforced during decompression (128 MiB).
pub const XZ_DECODE_MEM_BYTES: usize = 128 * 1024 * 1024;

/// Conservative `lz4_flex` 0.11.x block-encoder match-table working memory (4096 * u32 = 16 KiB).
pub const LZ4_ENCODE_WORKING_MEM_BYTES: usize = 16 * 1024;

/// Conservative working-memory estimate for compressing one slab with `(codec, level)`.
pub fn codec_encode_working_mem(codec: CodecId, level: i32, input_len: usize) -> usize {
    match codec {
        CodecId::Bzip3 => {
            let bs_mib = (codec.clamp_level(level) as u32).clamp(1, MAX_BZIP3_BLOCK_MIB);
            let slab_mib = input_len.div_ceil(1_048_576).max(1) as u32;
            let eff_mib = bs_mib.min(slab_mib).max(1) as usize;
            bzip3_working_mem_bytes(eff_mib * 1_048_576)
        }
        CodecId::Ppmd => 32 * 1024 * 1024,
        CodecId::Lzma2 | CodecId::Lzma2Bcj => XZ_ENCODE_MEM_TABLE[level.clamp(0, 9) as usize],
        CodecId::Zstd => zstd_encode_working_mem(level, input_len),
        CodecId::Lz4 => LZ4_ENCODE_WORKING_MEM_BYTES,
        CodecId::Raw => 0,
    }
}

/// Conservative worst-case output buffer allocation bound for `compress_block(codec, _, input)`.
pub fn codec_compress_output_bound(codec: CodecId, input_len: usize) -> usize {
    match codec {
        CodecId::Raw => input_len,
        CodecId::Zstd => zstd_safe::compress_bound(input_len),
        CodecId::Lz4 => lz4_flex::block::get_maximum_output_size(input_len).saturating_add(4),
        CodecId::Bzip3 => {
            // `compress_block` can split slabs into blocks as small as 1 MiB (each with an 8-byte
            // frame header plus `bz3_bound` per-block overhead), plus the 9-byte stream header.
            let max_blocks = input_len.div_ceil(1_048_576).max(1);
            bzip3::bound(input_len.max(1))
                .saturating_add(max_blocks.saturating_mul(64))
                .saturating_add(64)
        }
        CodecId::Lzma2 | CodecId::Lzma2Bcj => input_len
            .saturating_add(input_len / 512)
            .saturating_add(4096),
        CodecId::Ppmd => input_len
            .saturating_add(input_len / 16)
            .saturating_add(4096),
    }
}

/// Conservative Zstd one-shot encoder workspace estimate for `(level, input_len)` matching
/// `compress_block`'s LDM and WindowLog(25) settings.
pub fn zstd_encode_working_mem(level: i32, input_len: usize) -> usize {
    let level = CodecId::Zstd.clamp_level(level);
    let est = unsafe {
        let params = zstd_sys::ZSTD_createCCtxParams();
        if params.is_null() {
            0usize
        } else {
            struct ParamsGuard(*mut zstd_sys::ZSTD_CCtx_params);
            impl Drop for ParamsGuard {
                fn drop(&mut self) {
                    unsafe {
                        zstd_sys::ZSTD_freeCCtxParams(self.0);
                    }
                }
            }
            let _guard = ParamsGuard(params);
            let _ = zstd_sys::ZSTD_CCtxParams_init(params, level as core::ffi::c_int);
            if input_len > 0 {
                let hint = input_len.min(i32::MAX as usize) as core::ffi::c_int;
                let _ = zstd_sys::ZSTD_CCtxParams_setParameter(
                    params,
                    zstd_sys::ZSTD_cParameter::ZSTD_c_experimentalParam7,
                    hint,
                );
            }
            let _ = zstd_sys::ZSTD_CCtxParams_setParameter(
                params,
                zstd_sys::ZSTD_cParameter::ZSTD_c_checksumFlag,
                1,
            );
            let _ = zstd_sys::ZSTD_CCtxParams_setParameter(
                params,
                zstd_sys::ZSTD_cParameter::ZSTD_c_contentSizeFlag,
                1,
            );
            if input_len >= 1024 * 1024 {
                // `ZSTD_estimateCCtxSize_usingCCtxParams` inspects `params->ldmParams` directly
                // without running `ZSTD_ldm_adjustParameters` first (dividing by zero if
                // `minMatchLength == 0`). Derive the exact adjusted LDM parameters that
                // `compress_zstd_into`'s `compress2` computes at runtime for `WindowLog(25)`.
                let mut cp =
                    zstd_sys::ZSTD_getCParams(level as core::ffi::c_int, input_len as u64, 0);
                cp.windowLog = 25;
                let adj = zstd_sys::ZSTD_adjustCParams(cp, input_len as u64, 0);
                let strategy = adj.strategy as u32;
                let hash_rate_log = 7u32.saturating_sub(strategy / 3);
                let hash_log = adj.windowLog.saturating_sub(hash_rate_log).clamp(6, 30);
                let min_match = if strategy >= 8 { 32u32 } else { 64u32 };
                let bucket_size_log = strategy.clamp(4, 8).min(hash_log);

                let _ = zstd_sys::ZSTD_CCtxParams_setParameter(
                    params,
                    zstd_sys::ZSTD_cParameter::ZSTD_c_enableLongDistanceMatching,
                    1,
                );
                let _ = zstd_sys::ZSTD_CCtxParams_setParameter(
                    params,
                    zstd_sys::ZSTD_cParameter::ZSTD_c_windowLog,
                    adj.windowLog as core::ffi::c_int,
                );
                let _ = zstd_sys::ZSTD_CCtxParams_setParameter(
                    params,
                    zstd_sys::ZSTD_cParameter::ZSTD_c_ldmMinMatch,
                    min_match as core::ffi::c_int,
                );
                let _ = zstd_sys::ZSTD_CCtxParams_setParameter(
                    params,
                    zstd_sys::ZSTD_cParameter::ZSTD_c_ldmBucketSizeLog,
                    bucket_size_log as core::ffi::c_int,
                );
                let _ = zstd_sys::ZSTD_CCtxParams_setParameter(
                    params,
                    zstd_sys::ZSTD_cParameter::ZSTD_c_ldmHashRateLog,
                    hash_rate_log as core::ffi::c_int,
                );
                let _ = zstd_sys::ZSTD_CCtxParams_setParameter(
                    params,
                    zstd_sys::ZSTD_cParameter::ZSTD_c_ldmHashLog,
                    hash_log as core::ffi::c_int,
                );
            }
            let sz = zstd_sys::ZSTD_estimateCCtxSize_usingCCtxParams(params);
            if zstd_sys::ZSTD_isError(sz) != 0 {
                0usize
            } else {
                sz
            }
        }
    };
    if est > 0 {
        est
    } else if level >= 19 {
        128 * 1024 * 1024
    } else if input_len >= 1024 * 1024 {
        48 * 1024 * 1024
    } else {
        8 * 1024 * 1024
    }
}

/// Conservative working-memory estimate parsed from a compressed slab header before decoding.
pub fn codec_decode_working_mem(codec: CodecId, payload: &[u8]) -> usize {
    match codec {
        CodecId::Bzip3 => {
            if payload.len() >= 9 && &payload[0..5] == b"BZ3v1" {
                let declared_blk = i32::from_le_bytes(payload[5..9].try_into().unwrap());
                if declared_blk > 0 {
                    let wm = bzip3_working_mem_bytes(declared_blk as usize);
                    return wm.min(MAX_BZIP3_DECODE_WORKING_MEM_BYTES);
                }
            }
            0
        }
        CodecId::Ppmd => {
            if payload.len() >= 5 {
                let mem_size = u32::from_le_bytes(payload[1..5].try_into().unwrap()) as usize;
                mem_size.min(MAX_DECODE_MEM_BYTES)
            } else {
                0
            }
        }
        CodecId::Lzma2 | CodecId::Lzma2Bcj => XZ_DECODE_MEM_BYTES,
        CodecId::Zstd | CodecId::Lz4 | CodecId::Raw => 0,
    }
}

/// Fast (<0.05 ms) general-purpose content classifier for per-slab codec selection.
/// Inspects up to 8 KiB across the slab to distinguish ASCII/UTF-8 text, x86 executables, and general binary.
pub fn classify_slab_content(data: &[u8]) -> SlabKind {
    if data.is_empty() {
        return SlabKind::Binary;
    }
    if data.len() >= 4 && (&data[0..4] == b"\x7fELF" || (&data[0..2] == b"MZ" && data.len() > 64)) {
        return SlabKind::Executable;
    }

    let sample = &data[..data.len().min(8192)];
    // Check valid UTF-8 text (trimming at most 3 trailing incomplete UTF-8 bytes at the 8 KiB slice boundary)
    let mut text_bytes = 0usize;
    let mut i = 0usize;
    let mut x86_opcodes = 0usize;
    while i < sample.len() {
        let b = sample[i];
        if b == 0xE8 || b == 0xE9 {
            x86_opcodes += 1;
        }
        if (0x20..=0x7E).contains(&b) || b == b'\n' || b == b'\r' || b == b'\t' {
            text_bytes += 1;
            i += 1;
        } else if b >= 0xC2 {
            let seq_len = if b < 0xE0 {
                2
            } else if b < 0xF0 {
                3
            } else if b <= 0xF4 {
                4
            } else {
                0
            };
            if seq_len >= 2
                && i + seq_len <= sample.len()
                && std::str::from_utf8(&sample[i..i + seq_len]).is_ok()
            {
                text_bytes += seq_len;
                i += seq_len;
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }
    }

    if text_bytes * 100 >= sample.len() * 88 {
        return SlabKind::Text;
    }
    if x86_opcodes * 1000 >= sample.len() * 14 && text_bytes * 100 < sample.len() * 55 {
        return SlabKind::Executable;
    }
    SlabKind::Binary
}

/// Choose the optimal `(CodecId, level)` for a single slab when per-slab auto-codec is active.
pub fn pick_auto_slab_codec(
    data: &[u8],
    preset: Preset,
    explicit_level: Option<i32>,
) -> (CodecId, i32) {
    let kind = classify_slab_content(data);
    let (chosen, def_level) = match preset {
        Preset::Fast => (CodecId::Zstd, 3),
        Preset::Balanced => match kind {
            SlabKind::Text => (CodecId::Bzip3, 8),
            SlabKind::Executable => (CodecId::Zstd, 9),
            SlabKind::Binary => (CodecId::Zstd, 9),
        },
        Preset::Small => match kind {
            SlabKind::Text => (CodecId::Bzip3, 8),
            SlabKind::Executable => (CodecId::Lzma2Bcj, 6),
            SlabKind::Binary => (CodecId::Lzma2, 6),
        },
        Preset::Max => match kind {
            SlabKind::Text => (CodecId::Bzip3, 16),
            SlabKind::Executable => (CodecId::Lzma2Bcj, 9),
            SlabKind::Binary => (CodecId::Lzma2, 9),
        },
    };
    let lvl = match explicit_level {
        Some(l) => chosen.clamp_level(l),
        None => def_level,
    };
    (chosen, lvl)
}

thread_local! {
    static ZSTD_CCTX: RefCell<zstd_safe::CCtx<'static>> = RefCell::new(zstd_safe::CCtx::create());
    static ZSTD_DCTX: RefCell<zstd_safe::DCtx<'static>> = RefCell::new(zstd_safe::DCtx::create());
    static ZSTD_WIRE_DCTX: RefCell<zstd_safe::DCtx<'static>> = RefCell::new(zstd_safe::DCtx::create());
}

#[cfg(test)]
pub(crate) fn tls_zstd_cctx_sizeof() -> usize {
    ZSTD_CCTX.with(|cell| cell.borrow().sizeof())
}

/// Ultra-fast (<0.05 ms) entropy/pre-compressed slab detector.
pub fn is_likely_incompressible(data: &[u8]) -> bool {
    if data.len() < 65_536 {
        return false;
    }
    let sample_len = 16_384usize;
    let step = (data.len() - sample_len) / 3;
    let mut total_in = 0usize;
    let mut total_out = 0usize;
    for i in 0..4 {
        let start = (i * step).min(data.len() - sample_len);
        let slice = &data[start..start + sample_len];
        let comp = lz4_flex::block::compress(slice);
        total_in += sample_len;
        total_out += comp.len();
    }
    total_out * 1000 >= total_in * 985
}

/// Estimate the exact Zstd level-1 encoder workspace used by `wire_shrink_zstd1` for `input_len`.
pub fn wire_shrink_zstd1_working_mem(input_len: usize) -> usize {
    let est = unsafe {
        let cp = zstd_sys::ZSTD_getCParams(1, input_len as u64, 0);
        let sz = zstd_sys::ZSTD_estimateCCtxSize_usingCParams(cp);
        if zstd_sys::ZSTD_isError(sz) != 0 {
            0usize
        } else {
            sz
        }
    };
    if est > 0 { est } else { 4 * 1024 * 1024 }
}

/// Ultra-fast wire pre-shrink using a scoped Zstd Level 1 context (dropped immediately on return so
/// zero encoder workspace remains retained outside the active job's memory reservation).
pub fn wire_shrink_zstd1(input: &[u8]) -> Result<Vec<u8>> {
    let mut cctx = zstd_safe::CCtx::create();
    cctx.set_parameter(zstd_safe::CParameter::CompressionLevel(1))
        .map_err(|e| anyhow::anyhow!("wire zstd1 level: {}", zstd_safe::get_error_name(e)))?;
    cctx.set_parameter(zstd_safe::CParameter::ChecksumFlag(false))
        .map_err(|e| anyhow::anyhow!("wire zstd1 csum: {}", zstd_safe::get_error_name(e)))?;
    cctx.set_parameter(zstd_safe::CParameter::ContentSizeFlag(true))
        .map_err(|e| anyhow::anyhow!("wire zstd1 size: {}", zstd_safe::get_error_name(e)))?;

    let bound = zstd_safe::compress_bound(input.len());
    let mut out = vec![0u8; bound];
    let written = cctx
        .compress2(&mut out, input)
        .map_err(|e| anyhow::anyhow!("wire zstd1 compress: {}", zstd_safe::get_error_name(e)))?;
    out.truncate(written);
    Ok(out)
}

pub fn wire_shrink_max_bytes(allow_zstd1: bool, allow_lz4: bool, len: usize) -> usize {
    if allow_zstd1 {
        zstd_safe::compress_bound(len).saturating_add(wire_shrink_zstd1_working_mem(len))
    } else if allow_lz4 {
        lz4_flex::block::get_maximum_output_size(len)
            .saturating_add(4)
            .saturating_add(LZ4_ENCODE_WORKING_MEM_BYTES)
    } else {
        0
    }
}

pub fn wire_expand_lz4(input: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    wire_expand_lz4_bounded(input, expected_len, MAX_DECODE_MEM_BYTES)
}

pub fn wire_expand_lz4_upto(input: &[u8], max_len: usize) -> Result<Vec<u8>> {
    if input.len() < 4 {
        bail!("truncated lz4 block");
    }
    let declared = u32::from_le_bytes(input[0..4].try_into().unwrap()) as usize;
    if declared > max_len {
        bail!("lz4 declared size {} exceeds cap {}", declared, max_len);
    }
    let out = lz4_flex::block::decompress_size_prepended(input)
        .map_err(|e| anyhow::anyhow!("lz4 decompress failed: {}", e))?;
    if out.len() != declared {
        bail!(
            "lz4 decompressed length mismatch: got {} bytes, declared {}",
            out.len(),
            declared
        );
    }
    Ok(out)
}

pub fn wire_expand_lz4_bounded(
    input: &[u8],
    expected_len: usize,
    max_len: usize,
) -> Result<Vec<u8>> {
    if input.len() < 4 {
        bail!("truncated lz4 block");
    }
    let declared = u32::from_le_bytes(input[0..4].try_into().unwrap()) as usize;
    if declared > max_len || declared != expected_len {
        bail!(
            "lz4 declared size {} invalid (expected {}, cap {})",
            declared,
            expected_len,
            max_len
        );
    }
    let out = lz4_flex::block::decompress_size_prepended(input)
        .map_err(|e| anyhow::anyhow!("lz4 decompress failed: {}", e))?;
    if out.len() != expected_len {
        bail!(
            "lz4 decompressed length mismatch: got {} bytes, expected {}",
            out.len(),
            expected_len
        );
    }
    Ok(out)
}

pub fn wire_expand_zstd1_upto(input: &[u8], max_len: usize) -> Result<Vec<u8>> {
    let declared_u64 = zstd_safe::get_frame_content_size(input)
        .map_err(|_| anyhow::anyhow!("wire zstd1 invalid frame header"))?
        .ok_or_else(|| anyhow::anyhow!("wire zstd1 frame missing content size"))?;
    let declared = usize::try_from(declared_u64)
        .map_err(|_| anyhow::anyhow!("wire zstd1 content size {} overflows usize", declared_u64))?;
    if declared > max_len {
        bail!(
            "wire zstd1 content size {} exceeds cap {}",
            declared,
            max_len
        );
    }
    ZSTD_WIRE_DCTX.with(|cell| {
        let mut dctx = cell.borrow_mut();
        let mut out = vec![0u8; declared];
        let written = dctx
            .decompress(&mut out, input)
            .map_err(|e| anyhow::anyhow!("wire zstd1 expand: {}", zstd_safe::get_error_name(e)))?;
        if written != declared {
            bail!(
                "wire zstd1 decompressed length mismatch: got {} bytes, declared {}",
                written,
                declared
            );
        }
        Ok(out)
    })
}

pub fn wire_expand_zstd1_bounded(
    input: &[u8],
    expected_len: usize,
    max_len: usize,
) -> Result<Vec<u8>> {
    if expected_len > max_len {
        bail!(
            "wire zstd1 expected size {} exceeds cap {}",
            expected_len,
            max_len
        );
    }
    ZSTD_WIRE_DCTX.with(|cell| {
        let mut dctx = cell.borrow_mut();
        let mut out = vec![0u8; expected_len];
        let written = dctx
            .decompress(&mut out, input)
            .map_err(|e| anyhow::anyhow!("wire zstd1 expand: {}", zstd_safe::get_error_name(e)))?;
        if written != expected_len {
            bail!(
                "wire zstd1 decompressed length mismatch: got {} bytes, expected {}",
                written,
                expected_len
            );
        }
        Ok(out)
    })
}

/// Compress a single independent slab with any of the 6 supported codecs.
pub(crate) fn validate_bzip3_stream(input: &[u8], expected_orig_len: usize) -> Result<()> {
    // BZ3v1: 5B magic + 4B LE block_size, followed by [new_size: i32, read_size: i32, compressed bytes].
    // bzip3 0.13.1 slices its decode buffer directly with new_size without checking bounds, so pre-validate every block.
    if input.len() < 9 || &input[0..5] != b"BZ3v1" {
        bail!("invalid bzip3 frame header");
    }
    let declared_blk = i32::from_le_bytes(input[5..9].try_into().unwrap());
    let min_blk = bzip3::BLOCK_SIZE_MIN as i32;
    if declared_blk < min_blk {
        bail!(
            "bzip3 declared block size {} below minimum {}",
            declared_blk,
            min_blk
        );
    }
    if (declared_blk as usize) > MAX_DECODE_MEM_BYTES {
        bail!(
            "bzip3 declared block size {} exceeds hard safety limit {}",
            declared_blk,
            MAX_DECODE_MEM_BYTES
        );
    }
    let blk_usize = declared_blk as usize;
    let work_mem = bzip3_working_mem_bytes(blk_usize);
    if work_mem > MAX_BZIP3_DECODE_WORKING_MEM_BYTES {
        bail!(
            "bzip3 declared block size {} requires {} bytes working memory (exceeds decode limit {})",
            declared_blk,
            work_mem,
            MAX_BZIP3_DECODE_WORKING_MEM_BYTES
        );
    }
    let bound_len = bzip3::bound(blk_usize);
    let mut cur = &input[9..];
    let mut cum_orig: usize = 0;
    while !cur.is_empty() {
        if cur.len() < 8 {
            bail!("truncated bzip3 block header");
        }
        let new_size = i32::from_le_bytes(cur[0..4].try_into().unwrap());
        let read_size = i32::from_le_bytes(cur[4..8].try_into().unwrap());
        if new_size < 0 || (new_size as usize) > bound_len {
            bail!(
                "corrupted bzip3 block compressed length {} exceeds buffer bound {}",
                new_size,
                bound_len
            );
        }
        if read_size < 0 || (read_size as usize) > blk_usize || (read_size as usize) > bound_len {
            bail!(
                "corrupted bzip3 block original length {} exceeds block size {}",
                read_size,
                blk_usize
            );
        }
        let frame_end = 8usize
            .checked_add(new_size as usize)
            .context("bzip3 block frame length overflow")?;
        if cur.len() < frame_end {
            bail!("truncated bzip3 block payload");
        }
        cum_orig = cum_orig.saturating_add(read_size as usize);
        if cum_orig > expected_orig_len {
            bail!(
                "decompressed bzip3 size mismatch: cumulative block length {} exceeds expected {}",
                cum_orig,
                expected_orig_len
            );
        }
        cur = &cur[frame_end..];
    }
    if cum_orig != expected_orig_len {
        bail!(
            "decompressed bzip3 size mismatch: cumulative block length {} != expected {}",
            cum_orig,
            expected_orig_len
        );
    }
    Ok(())
}

pub(crate) fn compress_zstd_into(level: i32, input: &[u8], dst: &mut [u8]) -> Result<usize> {
    let level = CodecId::Zstd.clamp_level(level);
    ZSTD_CCTX.with(|cell| {
        let mut cctx = cell.borrow_mut();
        let est_budget = zstd_encode_working_mem(level, input.len());
        cctx.reset(zstd_safe::ResetDirective::SessionAndParameters)
            .map_err(|e| anyhow::anyhow!("zstd reset failed: {}", zstd_safe::get_error_name(e)))?;
        cctx.set_parameter(zstd_safe::CParameter::CompressionLevel(level))
            .map_err(|e| anyhow::anyhow!("zstd level failed: {}", zstd_safe::get_error_name(e)))?;
        cctx.set_parameter(zstd_safe::CParameter::ChecksumFlag(true))
            .map_err(|e| {
                anyhow::anyhow!(
                    "zstd checksum flag failed: {}",
                    zstd_safe::get_error_name(e)
                )
            })?;
        cctx.set_parameter(zstd_safe::CParameter::ContentSizeFlag(true))
            .map_err(|e| {
                anyhow::anyhow!(
                    "zstd content size flag failed: {}",
                    zstd_safe::get_error_name(e)
                )
            })?;
        if input.len() >= 1024 * 1024 {
            let _ = cctx.set_parameter(zstd_safe::CParameter::EnableLongDistanceMatching(true));
            let _ = cctx.set_parameter(zstd_safe::CParameter::WindowLog(25));
        }
        let written = cctx.compress2(dst, input).map_err(|e| {
            anyhow::anyhow!("zstd compress2 failed: {}", zstd_safe::get_error_name(e))
        })?;
        if cctx.sizeof() > est_budget.min(4 * 1024 * 1024) {
            *cctx = zstd_safe::CCtx::create();
        }
        Ok(written)
    })
}

#[cfg(test)]
pub(crate) fn measure_zstd_encode_cctx_sizeof(level: i32, input: &[u8]) -> Result<usize> {
    let level = CodecId::Zstd.clamp_level(level);
    let mut dst = vec![0u8; zstd_safe::compress_bound(input.len())];
    let mut cctx = zstd_safe::CCtx::create();
    cctx.reset(zstd_safe::ResetDirective::SessionAndParameters)
        .map_err(|e| anyhow::anyhow!("zstd reset failed: {}", zstd_safe::get_error_name(e)))?;
    cctx.set_parameter(zstd_safe::CParameter::CompressionLevel(level))
        .map_err(|e| anyhow::anyhow!("zstd level failed: {}", zstd_safe::get_error_name(e)))?;
    cctx.set_parameter(zstd_safe::CParameter::ChecksumFlag(true))
        .map_err(|e| {
            anyhow::anyhow!(
                "zstd checksum flag failed: {}",
                zstd_safe::get_error_name(e)
            )
        })?;
    cctx.set_parameter(zstd_safe::CParameter::ContentSizeFlag(true))
        .map_err(|e| {
            anyhow::anyhow!(
                "zstd content size flag failed: {}",
                zstd_safe::get_error_name(e)
            )
        })?;
    if input.len() >= 1024 * 1024 {
        let _ = cctx.set_parameter(zstd_safe::CParameter::EnableLongDistanceMatching(true));
        let _ = cctx.set_parameter(zstd_safe::CParameter::WindowLog(25));
    }
    let _ = cctx
        .compress2(&mut dst, input)
        .map_err(|e| anyhow::anyhow!("zstd compress2 failed: {}", zstd_safe::get_error_name(e)))?;
    Ok(cctx.sizeof())
}

fn read_encoded_within_bound<R: Read>(reader: &mut R, max_bound: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut scratch = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut scratch)?;
        if n == 0 {
            break;
        }
        let new_len = out.len().saturating_add(n);
        if new_len > max_bound {
            bail!(
                "compressed output exceeded reserved bound ({} > {} bytes)",
                new_len,
                max_bound
            );
        }
        if new_len > out.capacity() {
            // Grow within the reserved `max_bound` without geometric doubling past the budget ceiling.
            let target_cap = out
                .capacity()
                .saturating_mul(2)
                .max(new_len)
                .max(4096)
                .min(max_bound);
            out.reserve_exact(target_cap - out.len());
        }
        out.extend_from_slice(&scratch[..n]);
    }
    Ok(out)
}

pub fn compress_block(codec: CodecId, level: i32, input: &[u8]) -> Result<Vec<u8>> {
    let level = codec.clamp_level(level);
    match codec {
        CodecId::Raw => Ok(input.to_vec()),
        CodecId::Zstd => {
            let bound = zstd_safe::compress_bound(input.len());
            let mut out = vec![0u8; bound];
            let written = compress_zstd_into(level, input, &mut out)?;
            out.truncate(written);
            Ok(out)
        }
        CodecId::Lzma2 => {
            let mut encoder = xz2::bufread::XzEncoder::new(input, level as u32);
            let bound = codec_compress_output_bound(CodecId::Lzma2, input.len());
            read_encoded_within_bound(&mut encoder, bound)
        }
        CodecId::Lzma2Bcj => {
            let mut filters = xz2::stream::Filters::new();
            filters.x86();
            let opts = xz2::stream::LzmaOptions::new_preset(level as u32)
                .map_err(|e| anyhow::anyhow!("lzma2-bcj preset failed: {}", e))?;
            filters.lzma2(&opts);
            let stream =
                xz2::stream::Stream::new_stream_encoder(&filters, xz2::stream::Check::Crc64)
                    .map_err(|e| anyhow::anyhow!("lzma2-bcj encoder init failed: {}", e))?;
            let mut encoder = xz2::bufread::XzEncoder::new_stream(input, stream);
            let bound = codec_compress_output_bound(CodecId::Lzma2Bcj, input.len());
            read_encoded_within_bound(&mut encoder, bound)
        }
        CodecId::Bzip3 => {
            let bs_mib = (level as u32).clamp(1, MAX_BZIP3_BLOCK_MIB);
            // Match block size cleanly to slab length to avoid wasting RAM on small tail slabs
            let slab_mib = input.len().div_ceil(1_048_576).max(1) as u32;
            let eff_mib = bs_mib.min(slab_mib).max(1);
            let block_size =
                bzip3::BlockSize::mib(eff_mib).unwrap_or_else(|| bzip3::BlockSize::mib(8).unwrap());
            let mut encoder = bzip3::read::Bz3Encoder::new(input, block_size)
                .map_err(|e| anyhow::anyhow!("bzip3 encoder init failed: {}", e))?;
            let bound = codec_compress_output_bound(CodecId::Bzip3, input.len());
            read_encoded_within_bound(&mut encoder, bound)
        }
        CodecId::Ppmd => {
            struct BoundedVecWriter {
                buf: Vec<u8>,
                max_len: usize,
            }
            impl std::io::Write for BoundedVecWriter {
                fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                    let new_len = self.buf.len().saturating_add(data.len());
                    if new_len > self.max_len {
                        return Err(std::io::Error::other(format!(
                            "ppmd compressed output exceeded reserved bound {} bytes",
                            self.max_len
                        )));
                    }
                    self.buf.extend_from_slice(data);
                    Ok(data.len())
                }
                fn flush(&mut self) -> std::io::Result<()> {
                    Ok(())
                }
            }

            let order = (level as u32).clamp(4, 12);
            let mem_size: u32 = 32 * 1024 * 1024;
            let max_bound = codec_compress_output_bound(CodecId::Ppmd, input.len());
            let mut writer = BoundedVecWriter {
                buf: Vec::with_capacity(max_bound),
                max_len: max_bound,
            };
            // Prepend 5-byte PPMd7 header: [order:1][mem_size:4 LE]
            writer.write_all(&[order as u8])?;
            writer.write_all(&mem_size.to_le_bytes())?;
            {
                let mut enc = ppmd_rust::Ppmd7Encoder::new(&mut writer, order, mem_size)
                    .map_err(|e| anyhow::anyhow!("ppmd7 encoder init failed: {}", e))?;
                enc.write_all(input)?;
                enc.finish(true)?;
            }
            Ok(writer.buf)
        }
        CodecId::Lz4 => Ok(lz4_flex::block::compress_prepend_size(input)),
    }
}

fn read_bounded_decode<R: Read>(
    reader: &mut R,
    expected_orig_len: usize,
    codec_name: &str,
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(expected_orig_len);
    reader
        .take(expected_orig_len as u64)
        .read_to_end(&mut out)?;
    if out.len() != expected_orig_len {
        bail!(
            "{} decompressed size mismatch: got {}, expected {}",
            codec_name,
            out.len(),
            expected_orig_len
        );
    }
    // Probe one byte past `expected_orig_len` without growing `out` capacity.
    let mut extra = [0u8; 1];
    loop {
        match reader.read(&mut extra) {
            Ok(0) => break,
            Ok(_) => bail!(
                "{} decompressed size mismatch: exceeded expected {}",
                codec_name,
                expected_orig_len
            ),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(out)
}

/// Decompress a single independent slab into an exact-sized output buffer.
pub fn decompress_block(codec: CodecId, input: &[u8], expected_orig_len: usize) -> Result<Vec<u8>> {
    match codec {
        CodecId::Raw => {
            if input.len() != expected_orig_len {
                bail!(
                    "raw block size mismatch: got {}, expected {}",
                    input.len(),
                    expected_orig_len
                );
            }
            Ok(input.to_vec())
        }
        CodecId::Zstd => ZSTD_DCTX.with(|cell| {
            let mut dctx = cell.borrow_mut();
            let _ = dctx.set_parameter(zstd_safe::DParameter::WindowLogMax(27));
            let mut out = vec![0u8; expected_orig_len];
            let written = dctx.decompress(&mut out, input).map_err(|e| {
                anyhow::anyhow!("zstd decompress failed: {}", zstd_safe::get_error_name(e))
            })?;
            if written != expected_orig_len {
                bail!(
                    "zstd decompressed size mismatch: got {}, expected {}",
                    written,
                    expected_orig_len
                );
            }
            Ok(out)
        }),
        CodecId::Lzma2 | CodecId::Lzma2Bcj => {
            // Standard XZ stream header self-describes BCJ + LZMA2 filter chain; cap both dictionary RAM and decoded bytes.
            let stream = xz2::stream::Stream::new_stream_decoder(XZ_DECODE_MEM_BYTES as u64, 0)
                .map_err(|e| anyhow::anyhow!("lzma2 decoder init failed: {}", e))?;
            let mut decoder = xz2::bufread::XzDecoder::new_stream(input, stream);
            read_bounded_decode(&mut decoder, expected_orig_len, "lzma2")
        }
        CodecId::Bzip3 => {
            validate_bzip3_stream(input, expected_orig_len)?;
            let mut decoder = bzip3::read::Bz3Decoder::new(input)
                .map_err(|e| anyhow::anyhow!("bzip3 decoder init failed: {}", e))?;
            read_bounded_decode(&mut decoder, expected_orig_len, "bzip3")
        }
        CodecId::Ppmd => {
            if input.len() < 5 {
                bail!("truncated ppmd7 block");
            }
            let order = input[0] as u32;
            let mem_size = u32::from_le_bytes(input[1..5].try_into().unwrap());
            if !(2..=16).contains(&order) {
                bail!("ppmd7 order {} outside safe range 2..=16", order);
            }
            if (mem_size as usize) < 1024 || (mem_size as usize) > MAX_DECODE_MEM_BYTES {
                bail!(
                    "ppmd7 declared memory {} outside safe limit 1 KiB..={} MiB",
                    mem_size,
                    MAX_DECODE_MEM_BYTES / (1024 * 1024)
                );
            }
            let mut dec = ppmd_rust::Ppmd7Decoder::new(&input[5..], order, mem_size)
                .map_err(|e| anyhow::anyhow!("ppmd7 decoder init failed: {}", e))?;
            read_bounded_decode(&mut dec, expected_orig_len, "ppmd")
        }
        CodecId::Lz4 => {
            let out = wire_expand_lz4(input, expected_orig_len)?;
            if out.len() != expected_orig_len {
                bail!(
                    "lz4 decompressed size mismatch: got {}, expected {}",
                    out.len(),
                    expected_orig_len
                );
            }
            Ok(out)
        }
    }
}
