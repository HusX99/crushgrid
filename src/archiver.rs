use crate::container::PackedFileEntry;
use anyhow::{Context, Result, bail};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::UNIX_EPOCH;
use walkdir::WalkDir;

struct TrackedDirNode {
    parent: Option<usize>,
    name: std::ffi::OsString,
    dir_id: (u64, u64),
    created: bool,
}

#[derive(Default)]
struct TrackedDirs {
    nodes: Vec<TrackedDirNode>,
    by_id: std::collections::HashMap<(u64, u64), usize>,
}

impl TrackedDirs {
    fn record(
        &mut self,
        parent: Option<usize>,
        name: &std::ffi::OsStr,
        dir_id: (u64, u64),
        created: bool,
    ) -> usize {
        if let Some(&idx) = self.by_id.get(&dir_id) {
            if created {
                self.nodes[idx].created = true;
            }
            return idx;
        }
        let idx = self.nodes.len();
        self.nodes.push(TrackedDirNode {
            parent,
            name: name.to_os_string(),
            dir_id,
            created,
        });
        self.by_id.insert(dir_id, idx);
        idx
    }

    fn fill_comps(&self, mut idx: usize, out: &mut Vec<std::ffi::OsString>) {
        out.clear();
        loop {
            let node = &self.nodes[idx];
            out.push(node.name.clone());
            match node.parent {
                Some(p) => idx = p,
                None => break,
            }
        }
        out.reverse();
    }

    fn remove_created_dirs_checked(&self, root_dir: &File) {
        let mut scratch = Vec::new();
        for idx in (0..self.nodes.len()).rev() {
            if self.nodes[idx].created {
                let did = self.nodes[idx].dir_id;
                self.fill_comps(idx, &mut scratch);
                remove_created_empty_dir_rel_checked(root_dir, &scratch, did);
            }
        }
    }
}

pub(crate) const MAX_MANIFEST_PATH_DEPTH: usize = 256;
pub(crate) const MAX_MANIFEST_TOTAL_COMPONENTS: usize = 2_000_000;
pub(crate) const MAX_MANIFEST_TRIE_NODES: usize = 1_000_000;
/// Shared metadata byte budget across manifest validation (decoded paths, component lists,
/// trie nodes/keys) and unpack staging structures so adversarial manifests stay bounded well under 256 MiB.
pub(crate) const MAX_MANIFEST_METADATA_BYTES: usize = 64 * 1024 * 1024;

/// Compressibility grouping class for solid-block ordering.
/// Grouping same-class & same-extension files into contiguous slabs yields +15-35% higher
/// compression ratio with LESS CPU because similar structures share long-range dictionaries!
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum FileClass {
    TextAndCode = 0,
    StructuredDocs = 1,
    ExecutablesAndBins = 2,
    Other = 3,
    AlreadyCompressed = 4,
}

fn classify_extension(ext: &str) -> FileClass {
    match ext {
        // Class 0: Text, source code, configs, logs, CSV, JSON, SQL, HTML, XML (huge solid gains!)
        "txt" | "log" | "csv" | "tsv" | "json" | "jsonl" | "xml" | "html" | "htm" | "css"
        | "js" | "ts" | "jsx" | "tsx" | "rs" | "c" | "h" | "cpp" | "hpp" | "py" | "go" | "java"
        | "kt" | "cs" | "rb" | "php" | "sh" | "ps1" | "bat" | "md" | "yaml" | "yml" | "toml"
        | "ini" | "cfg" | "conf" | "sql" | "svg" | "tex" | "asm" | "s" => FileClass::TextAndCode,

        // Class 1: Office / structured documents & uncompressed images/audio/VMs
        "pdf" | "doc" | "xls" | "ppt" | "bmp" | "tif" | "tiff" | "wav" | "raw" | "iso" | "vmdk"
        | "vdi" | "vhdx" | "qcow2" | "img" | "tar" | "db" | "sqlite" | "sqlite3" | "pcap"
        | "pcapng" | "pkt" => FileClass::StructuredDocs,

        // Class 2: Binaries, executables, libraries, object files
        "exe" | "dll" | "so" | "dylib" | "bin" | "elf" | "sys" | "o" | "a" | "lib" | "pdb"
        | "wasm" | "class" | "dex" => FileClass::ExecutablesAndBins,

        // Class 4: Already compressed media & archives (stored zero-CPU via entropy bypass, still BLAKE3-deduped!)
        "7z" | "zip" | "rar" | "gz" | "tgz" | "bz2" | "xz" | "zst" | "lz4" | "sqz" | "hsq"
        | "ipsw" | "ipa" | "apk" | "jar" | "docx" | "xlsx" | "pptx" | "epub" | "mp4" | "mkv"
        | "avi" | "mov" | "webm" | "m4v" | "mp3" | "aac" | "m4a" | "ogg" | "opus" | "flac"
        | "jpg" | "jpeg" | "png" | "webp" | "heic" | "heif" | "gif" | "avif" | "cab" | "msi"
        | "deb" | "rpm" | "dmg" => FileClass::AlreadyCompressed,

        _ => FileClass::Other,
    }
}

pub struct FileScanPlan {
    pub files: Vec<PackedFileEntry>,
    pub abs_paths: Vec<PathBuf>,
    pub total_bytes: u64,
    pub skipped_count: u64,
}

/// Recursively scan a directory or file, skip protected OS system directories & excluded paths,
/// and sort by `(FileClass, extension, size)` for maximum solid-block compression density!
pub fn build_pack_plan(
    root: &Path,
    exclude_abs: &[PathBuf],
    excludes_names: &[String],
) -> Result<FileScanPlan> {
    let root_canon = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut items: Vec<(FileClass, String, u64, String, PathBuf, u64, bool)> = Vec::new();
    let mut skipped_count = 0u64;

    if root.is_file() {
        let meta = fs::metadata(root)?;
        let name = match root.file_name() {
            Some(os) => os
                .to_str()
                .with_context(|| {
                    format!(
                        "archive path '{}' contains non-UTF-8 bytes that cannot be represented losslessly",
                        root.display()
                    )
                })?
                .to_owned(),
            None => "file".into(),
        };
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        return Ok(FileScanPlan {
            files: vec![PackedFileEntry {
                rel_path: name,
                stream_offset: 0,
                size: meta.len(),
                mtime_secs: mtime,
                is_dir: false,
            }],
            abs_paths: vec![root.to_path_buf()],
            total_bytes: meta.len(),
            skipped_count: 0,
        });
    }

    let walker = WalkDir::new(root).follow_links(false).into_iter();
    for entry_res in walker {
        let entry = match entry_res {
            Ok(e) => e,
            Err(_) => {
                skipped_count += 1;
                continue;
            }
        };
        let path = entry.path();
        if path == root {
            continue;
        }
        let rel = match path.strip_prefix(root) {
            Ok(r) => r,
            Err(_) => continue,
        };
        // Check canonical absolute exclusions BEFORE UTF-8 path normalization so excluded
        // non-UTF-8 entries (e.g. output archive path or explicit exclude_abs) are skipped cleanly,
        // while non-UTF-8 entries that would be packed are still rejected below.
        if !exclude_abs.is_empty()
            && let Ok(canon) = fs::canonicalize(path)
            && exclude_abs.contains(&canon)
        {
            skipped_count += 1;
            continue;
        }
        // Check OS system folders and named exclusions against raw leading path components
        // BEFORE UTF-8 normalization so an excluded subtree containing non-UTF-8 descendants
        // is skipped cleanly, while non-UTF-8 paths selected for archiving are still rejected.
        {
            let mut raw_norm_comps = rel.components().filter_map(|c| match c {
                std::path::Component::Normal(os) => Some(os),
                _ => None,
            });
            if let Some(first_os) = raw_norm_comps.next()
                && let Some(first_utf8) = first_os.to_str()
            {
                let first_lower = first_utf8.to_ascii_lowercase();
                let is_os_skip = matches!(
                    first_lower.as_str(),
                    "$recycle.bin" | "system volume information" | "recovery" | "windowsapps"
                );
                let is_named_skip = !is_os_skip
                    && excludes_names.iter().any(|ex| {
                        #[cfg(windows)]
                        let ex_parts: Vec<&str> =
                            ex.split(['/', '\\']).filter(|s| !s.is_empty()).collect();
                        #[cfg(not(windows))]
                        let ex_parts: Vec<&str> = ex.split('/').filter(|s| !s.is_empty()).collect();
                        if ex_parts.is_empty() {
                            return false;
                        }
                        if ex_parts.len() == 1 {
                            return first_lower == ex_parts[0].to_ascii_lowercase();
                        }
                        if first_lower != ex_parts[0].to_ascii_lowercase() {
                            return false;
                        }
                        let mut rest = rel
                            .components()
                            .filter_map(|c| match c {
                                std::path::Component::Normal(os) => Some(os),
                                _ => None,
                            })
                            .skip(1);
                        for want in &ex_parts[1..] {
                            match rest.next().and_then(|os| os.to_str()) {
                                Some(got) if got.eq_ignore_ascii_case(want) => {}
                                _ => return false,
                            }
                        }
                        true
                    });
                if is_os_skip || is_named_skip {
                    skipped_count += 1;
                    continue;
                }
            }
        }
        // Check member eligibility via metadata BEFORE requiring UTF-8 names so non-UTF-8 symlinks
        // (and special files like FIFOs/sockets) on Unix are skipped without failing pack, while
        // regular files and directories selected for storage still reject non-UTF-8 names.
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(_) => {
                skipped_count += 1;
                continue;
            }
        };
        if !meta.is_dir() && !meta.is_file() {
            continue;
        }
        let rel_str = normalize_rel_path(rel)?;
        if rel_str.is_empty() {
            continue;
        }

        // Skip Windows/OS unarchivable system folders + user exclusions + output archive itself
        let first_comp = rel_str.split('/').next().unwrap_or("");
        let first_lower = first_comp.to_ascii_lowercase();
        if matches!(
            first_lower.as_str(),
            "$recycle.bin" | "system volume information" | "recovery" | "windowsapps"
        ) {
            skipped_count += 1;
            continue;
        }
        if excludes_names
            .iter()
            .any(|ex| rel_str.eq_ignore_ascii_case(ex) || first_lower == ex.to_ascii_lowercase())
        {
            skipped_count += 1;
            continue;
        }
        let _ = &root_canon;

        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);

        if meta.is_dir() {
            items.push((
                FileClass::TextAndCode,
                String::new(),
                0,
                rel_str,
                path.to_path_buf(),
                mtime,
                true,
            ));
        } else if meta.is_file() {
            // Verify readability upfront so locked Windows OS files never abort a huge pack!
            if File::open(path).is_err() {
                skipped_count += 1;
                continue;
            }
            let ext = path
                .extension()
                .map(|e| e.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            let class = classify_extension(&ext);
            items.push((
                class,
                ext,
                meta.len(),
                rel_str,
                path.to_path_buf(),
                mtime,
                false,
            ));
        }
    }

    // Sort: directories first, then by (FileClass, extension, size, path) for peak solid compression!
    items.sort_by(|a, b| {
        b.6.cmp(&a.6)
            .then_with(|| a.0.cmp(&b.0))
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
            .then_with(|| a.3.cmp(&b.3))
    });

    let mut files = Vec::with_capacity(items.len());
    let mut abs_paths = Vec::with_capacity(items.len());
    let mut stream_cursor = 0u64;

    for (_cls, _ext, size, rel_path, abs_path, mtime_secs, is_dir) in items {
        files.push(PackedFileEntry {
            rel_path,
            stream_offset: stream_cursor,
            size: if is_dir { 0 } else { size },
            mtime_secs,
            is_dir,
        });
        abs_paths.push(abs_path);
        if !is_dir {
            stream_cursor += size;
        }
    }

    Ok(FileScanPlan {
        files,
        abs_paths,
        total_bytes: stream_cursor,
        skipped_count,
    })
}

fn normalize_rel_path(p: &Path) -> Result<String> {
    let mut parts = Vec::new();
    for c in p.components() {
        if let Component::Normal(os) = c {
            let s = os.to_str().with_context(|| {
                format!(
                    "archive path '{}' contains non-UTF-8 bytes that cannot be represented losslessly",
                    p.display()
                )
            })?;
            parts.push(s);
        }
    }
    Ok(parts.join("/"))
}

pub(crate) fn charge_manifest_metadata_bytes(used: &mut usize, add: usize) -> Result<()> {
    *used = used.saturating_add(add);
    if *used > MAX_MANIFEST_METADATA_BYTES {
        bail!(
            "security: archive manifest metadata exceeds maximum memory budget ({} bytes)",
            MAX_MANIFEST_METADATA_BYTES
        );
    }
    Ok(())
}

fn validate_manifest_entries_for_case<'a>(
    files: &'a [PackedFileEntry],
    total_orig_size: u64,
    case_insensitive: bool,
    metadata_bytes: &mut usize,
) -> Result<Vec<(Vec<std::ffi::OsString>, &'a PackedFileEntry)>> {
    use std::borrow::Cow;
    fn key_for(s: &str, case_insensitive: bool) -> Cow<'_, str> {
        if case_insensitive {
            Cow::Owned(s.to_lowercase())
        } else {
            Cow::Borrowed(s)
        }
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum ManifestEntryState {
        ImplicitDir,
        ExplicitDir,
        ExplicitFile,
    }
    struct ManifestTrieNode {
        state: ManifestEntryState,
        children: std::collections::HashMap<String, usize>,
    }
    charge_manifest_metadata_bytes(
        metadata_bytes,
        files
            .len()
            .saturating_mul(std::mem::size_of::<PackedFileEntry>()),
    )?;
    let mut parsed_entries = Vec::with_capacity(files.len().min(65_536));
    let mut trie: Vec<ManifestTrieNode> = Vec::with_capacity(files.len().min(65_536) + 1);
    trie.push(ManifestTrieNode {
        state: ManifestEntryState::ImplicitDir,
        children: std::collections::HashMap::new(),
    });
    let mut raw_spans: Vec<(u64, u64, &str)> = Vec::new();
    let mut total_components: usize = 0;
    for f in files {
        charge_manifest_metadata_bytes(metadata_bytes, f.rel_path.len())?;
        let comps =
            validate_rel_components_budgeted(&f.rel_path, &mut total_components, metadata_bytes)?;
        if !f.is_dir && comps.is_empty() {
            bail!(
                "security: rejected empty archive file path '{}'",
                f.rel_path
            );
        }
        if !comps.is_empty() {
            let mut cur = 0usize;
            for (idx, comp) in comps.iter().enumerate() {
                let is_last = idx + 1 == comps.len();
                let comp_lossy = comp.to_string_lossy();
                let ckey = key_for(comp_lossy.as_ref(), case_insensitive);
                if let Some(&child_idx) = trie[cur].children.get(ckey.as_ref()) {
                    match (trie[child_idx].state, is_last, f.is_dir) {
                        (ManifestEntryState::ExplicitFile, true, false) => {
                            bail!(
                                "corrupted archive manifest: duplicate path '{}'",
                                f.rel_path
                            );
                        }
                        (ManifestEntryState::ExplicitFile, true, true) => {
                            bail!(
                                "corrupted archive manifest: conflicting file and directory path '{}'",
                                f.rel_path
                            );
                        }
                        (ManifestEntryState::ExplicitFile, false, _) => {
                            bail!(
                                "corrupted archive manifest: conflicting file and parent directory '{}'",
                                f.rel_path
                            );
                        }
                        (ManifestEntryState::ExplicitDir, true, true) => {
                            bail!(
                                "corrupted archive manifest: duplicate path '{}'",
                                f.rel_path
                            );
                        }
                        (ManifestEntryState::ExplicitDir, true, false)
                        | (ManifestEntryState::ImplicitDir, true, false) => {
                            bail!(
                                "corrupted archive manifest: conflicting file and directory path '{}'",
                                f.rel_path
                            );
                        }
                        (ManifestEntryState::ImplicitDir, true, true) => {
                            trie[child_idx].state = ManifestEntryState::ExplicitDir;
                        }
                        (
                            ManifestEntryState::ExplicitDir | ManifestEntryState::ImplicitDir,
                            false,
                            _,
                        ) => {}
                    }
                    cur = child_idx;
                } else {
                    if trie.len() >= MAX_MANIFEST_TRIE_NODES {
                        bail!(
                            "security: archive manifest exceeds maximum unique directory/file nodes ({})",
                            MAX_MANIFEST_TRIE_NODES
                        );
                    }
                    let node_mem = std::mem::size_of::<ManifestTrieNode>()
                        .saturating_add(ckey.len())
                        .saturating_add(std::mem::size_of::<String>())
                        .saturating_add(32);
                    charge_manifest_metadata_bytes(metadata_bytes, node_mem)?;
                    let state = if !is_last {
                        ManifestEntryState::ImplicitDir
                    } else if f.is_dir {
                        ManifestEntryState::ExplicitDir
                    } else {
                        ManifestEntryState::ExplicitFile
                    };
                    let child_idx = trie.len();
                    trie.push(ManifestTrieNode {
                        state,
                        children: std::collections::HashMap::new(),
                    });
                    trie[cur].children.insert(ckey.into_owned(), child_idx);
                    cur = child_idx;
                }
            }
        }
        if !f.is_dir {
            let span_end = f
                .stream_offset
                .checked_add(f.size)
                .context("corrupted archive manifest: file span overflow")?;
            if span_end > total_orig_size {
                bail!(
                    "corrupted archive manifest: file '{}' span ({}..{}) exceeds total archive size {}",
                    f.rel_path,
                    f.stream_offset,
                    span_end,
                    total_orig_size
                );
            }
            // Empty files own no stream bytes; keep their bounds check above but omit from coverage checks.
            if f.size > 0 {
                raw_spans.push((f.stream_offset, f.size, &f.rel_path));
            }
        }
        parsed_entries.push((comps, f));
    }

    // Verify sorted nonempty file stream spans never overlap AND cover 0..total_orig_size with zero gaps.
    raw_spans.sort_by_key(|&(off, sz, _)| (off, sz));
    let mut covered_end: u64 = 0;
    for &(off, sz, path) in &raw_spans {
        if off < covered_end {
            bail!(
                "corrupted archive manifest: overlapping file spans ending at {} and '{}' ({}..{})",
                covered_end,
                path,
                off,
                off.saturating_add(sz)
            );
        }
        if off > covered_end {
            bail!(
                "corrupted archive manifest: uncovered stream gap ({}..{}) before file '{}'",
                covered_end,
                off,
                path
            );
        }
        covered_end = off
            .checked_add(sz)
            .context("corrupted archive manifest: file span overflow")?;
    }
    if covered_end != total_orig_size {
        bail!(
            "corrupted archive manifest: file spans cover {} bytes, expected total stream size {} (uncovered trailing gap)",
            covered_end,
            total_orig_size
        );
    }
    Ok(parsed_entries)
}

/// Shared per-file unpack staging metadata estimate (worst-case temp name & reopen span) so `pack`
/// preflight never accepts a manifest that fresh `unpack` would reject under `MAX_MANIFEST_METADATA_BYTES`.
const MAX_STAGED_TMP_NAME_BYTES: usize = 48;

fn staged_file_metadata_bytes(
    target_comps: &[std::ffi::OsString],
    tmp_comps_len_bytes: usize,
    rel_len: usize,
    acl_cap: usize,
) -> usize {
    target_comps.iter().fold(
        std::mem::size_of::<StagedReplacement>()
            .saturating_add(rel_len)
            .saturating_add(tmp_comps_len_bytes)
            .saturating_add(acl_cap),
        |acc, c| {
            acc.saturating_add(c.len())
                .saturating_add(std::mem::size_of::<std::ffi::OsString>())
        },
    )
}

fn comps_metadata_bytes(comps: &[std::ffi::OsString]) -> usize {
    comps.iter().fold(0usize, |acc, c| {
        acc.saturating_add(c.len())
            .saturating_add(std::mem::size_of::<std::ffi::OsString>())
    })
}

/// Destination-independent manifest preflight shared by both `pack` and `unpack`.
pub(crate) fn validate_manifest_preflight(
    files: &[PackedFileEntry],
    total_orig_size: u64,
) -> Result<()> {
    let mut metadata_bytes = 0usize;
    let parsed =
        validate_manifest_entries_for_case(files, total_orig_size, false, &mut metadata_bytes)?;
    for (comps, f) in parsed {
        if !f.is_dir {
            let parent_bytes = if comps.len() > 1 {
                comps_metadata_bytes(&comps[..comps.len() - 1])
            } else {
                0
            };
            let tmp_comps_bytes = parent_bytes
                .saturating_add(MAX_STAGED_TMP_NAME_BYTES)
                .saturating_add(std::mem::size_of::<std::ffi::OsString>());
            let staged_mem =
                staged_file_metadata_bytes(&comps, tmp_comps_bytes, f.rel_path.len(), 0);
            let span_mem = if f.size > 0 {
                std::mem::size_of::<(u64, u64, UnpackTarget)>().saturating_add(tmp_comps_bytes)
            } else {
                0
            };
            charge_manifest_metadata_bytes(
                &mut metadata_bytes,
                staged_mem.saturating_add(span_mem),
            )?;
        }
    }
    Ok(())
}

fn validate_rel_components_scan(rel_path: &str) -> Result<(usize, usize)> {
    if rel_path.contains('\0')
        || (cfg!(windows) && (rel_path.contains('\\') || rel_path.contains(':')))
    {
        bail!("security: rejected unsafe archive path '{}'", rel_path);
    }
    let mut count = 0usize;
    let mut mem = std::mem::size_of::<(Vec<std::ffi::OsString>, &PackedFileEntry)>();
    for comp in Path::new(rel_path).components() {
        match comp {
            Component::Normal(c) => {
                if count >= MAX_MANIFEST_PATH_DEPTH {
                    bail!(
                        "security: archive path '{}' exceeds maximum directory depth {}",
                        rel_path,
                        MAX_MANIFEST_PATH_DEPTH
                    );
                }
                // Guard against platform prefixes embedded inside a single component (e.g., Windows `C:evil`).
                let mut single_it = Path::new(c).components();
                if !matches!(
                    (single_it.next(), single_it.next()),
                    (Some(Component::Normal(_)), None)
                ) {
                    bail!("security: rejected unsafe archive path '{}'", rel_path);
                }
                count += 1;
                mem = mem
                    .saturating_add(c.len())
                    .saturating_add(std::mem::size_of::<std::ffi::OsString>());
            }
            Component::CurDir => {}
            _ => bail!("security: rejected unsafe archive path '{}'", rel_path),
        }
    }
    Ok((count, mem))
}

fn validate_rel_components_budgeted(
    rel_path: &str,
    total_components: &mut usize,
    metadata_bytes: &mut usize,
) -> Result<Vec<std::ffi::OsString>> {
    let (count, comps_mem) = validate_rel_components_scan(rel_path)?;
    let next_total = total_components.saturating_add(count);
    if next_total > MAX_MANIFEST_TOTAL_COMPONENTS {
        bail!(
            "security: archive manifest exceeds maximum total path components ({})",
            MAX_MANIFEST_TOTAL_COMPONENTS
        );
    }
    charge_manifest_metadata_bytes(metadata_bytes, comps_mem)?;
    *total_components = next_total;
    let mut comps = Vec::with_capacity(count);
    for comp in Path::new(rel_path).components() {
        if let Component::Normal(c) = comp {
            comps.push(c.to_os_string());
        }
    }
    Ok(comps)
}

pub(crate) fn validate_rel_components(rel_path: &str) -> Result<Vec<std::ffi::OsString>> {
    let (count, _) = validate_rel_components_scan(rel_path)?;
    let mut comps = Vec::with_capacity(count);
    for comp in Path::new(rel_path).components() {
        if let Component::Normal(c) = comp {
            comps.push(c.to_os_string());
        }
    }
    Ok(comps)
}

/// Safe relative path join that strictly prevents path traversal (`..` / Windows backslash / absolute / NUL) during unpack!
#[cfg_attr(not(test), allow(dead_code))]
pub fn safe_join_unpack(dest_root: &Path, rel_path: &str) -> Result<PathBuf> {
    let mut out = dest_root.to_path_buf();
    for c in validate_rel_components(rel_path)? {
        out.push(c);
    }
    Ok(out)
}

/// Continuous multi-file reader presenting all planned files as one seamless solid byte stream.
pub struct MultiFileStreamReader {
    abs_paths: Vec<PathBuf>,
    sizes: Vec<u64>,
    idx: usize,
    cur_file: Option<File>,
    cur_remaining: u64,
}

impl MultiFileStreamReader {
    pub fn new(plan: &FileScanPlan) -> Self {
        let mut abs_paths = Vec::new();
        let mut sizes = Vec::new();
        for (f, p) in plan.files.iter().zip(plan.abs_paths.iter()) {
            if !f.is_dir && f.size > 0 {
                abs_paths.push(p.clone());
                sizes.push(f.size);
            }
        }
        Self {
            abs_paths,
            sizes,
            idx: 0,
            cur_file: None,
            cur_remaining: 0,
        }
    }

    /// Read exact `target` bytes (filling across file boundaries cleanly!).
    pub fn read_slab(&mut self, buf: &mut [u8]) -> Result<usize> {
        let mut filled = 0usize;
        while filled < buf.len() {
            if self.cur_file.is_none() {
                if self.idx >= self.abs_paths.len() {
                    break;
                }
                let p = &self.abs_paths[self.idx];
                self.cur_file =
                    Some(File::open(p).with_context(|| format!("failed reading {}", p.display()))?);
                self.cur_remaining = self.sizes[self.idx];
                self.idx += 1;
            }
            let want = ((buf.len() - filled) as u64).min(self.cur_remaining) as usize;
            if want == 0 {
                self.cur_file = None;
                continue;
            }
            let f = self.cur_file.as_mut().unwrap();
            let n = loop {
                match f.read(&mut buf[filled..filled + want]) {
                    Ok(n) => break n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        let cur_path = &self.abs_paths[self.idx - 1];
                        return Err(e)
                            .with_context(|| format!("failed reading {}", cur_path.display()));
                    }
                }
            };
            if n == 0 {
                let cur_path = &self.abs_paths[self.idx - 1];
                bail!(
                    "input file '{}' shrank while archiving ({} bytes unread)",
                    cur_path.display(),
                    self.cur_remaining
                );
            }
            filled += n;
            self.cur_remaining -= n as u64;
            if self.cur_remaining == 0 {
                self.cur_file = None;
            }
        }
        Ok(filled)
    }
}

#[derive(Clone)]
enum UnpackTarget {
    Handle(Arc<File>),
    ReopenComps {
        comps: Vec<std::ffi::OsString>,
        file_id: (u64, u64),
    },
}

#[cfg(unix)]
pub(crate) struct UnixDestRestrictions {
    pub(crate) uid: libc::uid_t,
    pub(crate) gid: libc::gid_t,
    pub(crate) mode: libc::mode_t,
    pub(crate) acl: Option<Vec<u8>>,
}

enum StagedKind {
    NewMember {
        #[cfg(target_os = "macos")]
        inherited_acl: Option<Vec<u8>>,
    },
    Overwrite {
        expected_dest_id: (u64, u64),
        #[cfg(unix)]
        dest_restrictions: UnixDestRestrictions,
    },
}

struct StagedReplacement {
    target_comps: Vec<std::ffi::OsString>,
    tmp_comps: Vec<std::ffi::OsString>,
    rel_display: String,
    kind: StagedKind,
    staged_file_id: (u64, u64),
    published: bool,
    #[cfg(unix)]
    unresolved_published_target: bool,
}

struct OpenedUnpackFile {
    file: File,
    file_id: (u64, u64),
    staged: Option<StagedReplacement>,
}

#[cfg(unix)]
struct PendingUnixSync {
    parent_comps: Vec<std::ffi::OsString>,
    expected_dir_id: Option<(u64, u64)>,
    backup_cstr: Option<std::ffi::CString>,
    expected_dest_id: Option<(u64, u64)>,
    /// Verified leftover source hard-link alias (from `linkat` + failed `unlinkat`) awaiting cleanup retry.
    extra_src_link: Option<(std::ffi::CString, (u64, u64))>,
    rel_display: String,
    dir_synced: bool,
}

/// Write a decompressed slab directly into the exact files spanning `[slab_offset .. slab_offset + data.len())`
/// using positional writes (`pwrite`/`seek_write`) — enabling out-of-order parallel multi-file extraction!
/// Both new members and overwrite targets remain privately staged until `commit()` is called after extraction
/// and validation succeed. Publication is atomic per member (not one archive-wide transaction): mid-commit
/// failures perform best-effort rollback of earlier members, and directory fsync / backup cleanup / final
/// directory permission restoration run in a separate retryable post-publication phase.
pub struct MultiFileUnpacker {
    /// Sorted list of `(stream_offset, size, target)` for non-empty regular files
    file_spans: Vec<(u64, u64, UnpackTarget)>,
    dest_root_path: PathBuf,
    root_dir_id: (u64, u64),
    root_dir: Option<File>,
    staged_replacements: Vec<StagedReplacement>,
    #[cfg(unix)]
    pending_unix_sync: Vec<PendingUnixSync>,
    #[cfg(unix)]
    pending_created_dir_parent_sync: Vec<Option<usize>>,
    #[cfg(unix)]
    members_published: bool,
    #[cfg(unix)]
    pending_dest_root_parent_sync: bool,
    #[cfg(unix)]
    pending_created_dir_chmods: Vec<usize>,
    #[cfg(unix)]
    pending_root_chmod: bool,
    #[cfg(target_os = "linux")]
    created_root_parent_default_acl: Option<Vec<u8>>,
    #[cfg(unix)]
    last_commit_peak_parent_dirs: usize,
    #[cfg(windows)]
    pending_win_backups: Vec<win_rel::PendingWinBackup>,
    #[cfg(windows)]
    win_members_published: bool,
    created_dirs: TrackedDirs,
    created_dest_root: Option<(PathBuf, (u64, u64))>,
    created_output_ancestors: Vec<(PathBuf, (u64, u64))>,
    fd_budget: usize,
    committed: bool,
}

#[cfg(unix)]
fn unix_fd_handle_budget() -> usize {
    let mut rlim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) };
    if rc == 0 {
        // Reserve descriptors for stdio, root handle, traversal FDs, and concurrent reopens.
        ((rlim.rlim_cur as usize).saturating_sub(8) / 2).min(4096)
    } else {
        256
    }
}

fn dest_is_case_insensitive(dest_root: &Path) -> bool {
    if cfg!(windows) {
        return true;
    }
    #[cfg(target_os = "macos")]
    {
        let mut anc = Some(dest_root);
        while let Some(p) = anc {
            let target = if p.as_os_str().is_empty() {
                Path::new(".")
            } else {
                p
            };
            if target.exists() {
                use std::ffi::CString;
                use std::os::unix::ffi::OsStrExt;
                if let Ok(c) = CString::new(target.as_os_str().as_bytes()) {
                    let val = unsafe { libc::pathconf(c.as_ptr(), libc::_PC_CASE_SENSITIVE) };
                    if val == 1 {
                        return false;
                    }
                    if val == 0 {
                        return true;
                    }
                }
                break;
            }
            anc = p.parent();
        }
        true
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = dest_root;
        false
    }
}

#[cfg(windows)]
mod win_rel {
    use anyhow::{Context, Result, bail};
    use std::ffi::OsStr;
    use std::fs::File;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
    use std::path::Path;

    const FILE_LIST_DIRECTORY: u32 = 0x0001;
    const FILE_WRITE_DATA: u32 = 0x0002;
    const FILE_ADD_FILE: u32 = 0x0002;
    const FILE_ADD_SUBDIRECTORY: u32 = 0x0004;
    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const FILE_TRAVERSE: u32 = 0x0020;
    const DELETE: u32 = 0x0001_0000;
    const READ_CONTROL: u32 = 0x0002_0000;
    const WRITE_DAC: u32 = 0x0004_0000;
    const WRITE_OWNER: u32 = 0x0008_0000;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const FILE_GENERIC_WRITE: u32 = 0x0012_0116;

    const SE_FILE_OBJECT: u32 = 1;
    const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
    const UNPROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x2000_0000;
    const SE_DACL_PROTECTED: u16 = 0x1000;
    const ACL_SIZE_INFORMATION_CLASS: u32 = 2;
    const ACL_REVISION: u32 = 2;
    const INHERITED_ACE: u8 = 0x10;

    const FILE_SHARE_READ: u32 = 0x0001;
    const FILE_SHARE_WRITE: u32 = 0x0002;
    const FILE_SHARE_DELETE: u32 = 0x0004;

    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x0080;
    const FILE_ATTRIBUTE_TEMPORARY: u32 = 0x0100;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

    const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0040;
    const FILE_OPEN: u32 = 1;
    const FILE_CREATE: u32 = 2;

    const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
    const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x0000_0020;
    const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
    const FILE_DELETE_ON_CLOSE: u32 = 0x0000_1000;
    const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

    const FILE_RENAME_INFORMATION_CLASS: u32 = 10;
    const FILE_DISPOSITION_INFO_CLASS: i32 = 4;

    const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034u32 as i32;
    const STATUS_OBJECT_NAME_COLLISION: i32 = 0xC000_0035u32 as i32;

    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *mut u16,
    }

    #[repr(C)]
    struct ObjectAttributes {
        length: u32,
        root_directory: RawHandle,
        object_name: *const UnicodeString,
        attributes: u32,
        security_descriptor: *const core::ffi::c_void,
        security_quality_of_service: *const core::ffi::c_void,
    }

    #[repr(C)]
    struct IoStatusBlock {
        status_or_ptr: usize,
        information: usize,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct FileTime {
        dw_low_date_time: u32,
        dw_high_date_time: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ByHandleFileInformation {
        dw_file_attributes: u32,
        ft_creation_time: FileTime,
        ft_last_access_time: FileTime,
        ft_last_write_time: FileTime,
        dw_volume_serial_number: u32,
        n_file_size_high: u32,
        n_file_size_low: u32,
        n_number_of_links: u32,
        n_file_index_high: u32,
        n_file_index_low: u32,
    }

    #[repr(C)]
    struct FileDispositionInfo {
        delete_file: u8,
    }

    #[repr(C)]
    struct FileRenameInfoLayout {
        replace_if_exists_or_flags: u32,
        root_directory: RawHandle,
        file_name_length: u32,
        file_name: [u16; 1],
    }

    #[repr(C)]
    struct Acl {
        acl_revision: u8,
        sbz1: u8,
        acl_size: u16,
        ace_count: u16,
        sbz2: u16,
    }

    #[repr(C)]
    struct AclSizeInformation {
        ace_count: u32,
        acl_bytes_in_use: u32,
        acl_bytes_free: u32,
    }

    #[repr(C)]
    struct AceHeader {
        ace_type: u8,
        ace_flags: u8,
        ace_size: u16,
    }

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtCreateFile(
            file_handle: *mut RawHandle,
            desired_access: u32,
            object_attributes: *const ObjectAttributes,
            io_status_block: *mut IoStatusBlock,
            allocation_size: *const i64,
            file_attributes: u32,
            share_access: u32,
            create_disposition: u32,
            create_options: u32,
            ea_buffer: *const core::ffi::c_void,
            ea_length: u32,
        ) -> i32;
        fn NtSetInformationFile(
            file_handle: RawHandle,
            io_status_block: *mut IoStatusBlock,
            file_information: *const core::ffi::c_void,
            length: u32,
            file_information_class: u32,
        ) -> i32;
        fn RtlNtStatusToDosError(status: i32) -> u32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> RawHandle;
        fn CloseHandle(h_object: RawHandle) -> i32;
        fn FlushFileBuffers(h_file: RawHandle) -> i32;
        fn GetFileInformationByHandle(
            h_file: RawHandle,
            lp_file_information: *mut ByHandleFileInformation,
        ) -> i32;
        fn SetFileInformationByHandle(
            h_file: RawHandle,
            file_information_class: i32,
            lp_file_information: *const core::ffi::c_void,
            dw_buffer_size: u32,
        ) -> i32;
        fn LocalFree(h_mem: *mut core::ffi::c_void) -> *mut core::ffi::c_void;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(
            process_handle: RawHandle,
            desired_access: u32,
            token_handle: *mut RawHandle,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: RawHandle,
            token_information_class: u32,
            token_information: *mut core::ffi::c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut core::ffi::c_void, string_sid: *mut *mut u16) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut core::ffi::c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
        fn GetSecurityInfo(
            handle: RawHandle,
            object_type: u32,
            security_info: u32,
            ppsid_owner: *mut *mut core::ffi::c_void,
            ppsid_group: *mut *mut core::ffi::c_void,
            pp_dacl: *mut *mut core::ffi::c_void,
            pp_sacl: *mut *mut core::ffi::c_void,
            pp_security_descriptor: *mut *mut core::ffi::c_void,
        ) -> u32;
        fn SetSecurityInfo(
            handle: RawHandle,
            object_type: u32,
            security_info: u32,
            psid_owner: *mut core::ffi::c_void,
            psid_group: *mut core::ffi::c_void,
            p_dacl: *mut core::ffi::c_void,
            p_sacl: *mut core::ffi::c_void,
        ) -> u32;
        fn GetSecurityDescriptorControl(
            p_security_descriptor: *const core::ffi::c_void,
            p_control: *mut u16,
            lpdw_revision: *mut u32,
        ) -> i32;
        fn GetAclInformation(
            p_acl: *mut core::ffi::c_void,
            p_acl_information: *mut core::ffi::c_void,
            n_acl_information_length: u32,
            dw_acl_information_class: u32,
        ) -> i32;
        fn GetAce(
            p_acl: *mut core::ffi::c_void,
            dw_ace_index: u32,
            p_ace: *mut *mut core::ffi::c_void,
        ) -> i32;
        fn InitializeAcl(
            p_acl: *mut core::ffi::c_void,
            n_acl_length: u32,
            dw_acl_revision: u32,
        ) -> i32;
    }

    struct LocalFreeGuard(*mut core::ffi::c_void);
    impl Drop for LocalFreeGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    struct RawHandleGuard(RawHandle);
    impl Drop for RawHandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut core::ffi::c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct TokenUser {
        user: SidAndAttributes,
    }

    /// Build a protected private Windows `SECURITY_DESCRIPTOR` granting full access only to
    /// SYSTEM, Administrators, and the current process user SID (blocks inheritance from parent dirs).
    fn build_private_security_descriptor(rel_display: &str) -> Result<LocalFreeGuard> {
        const TOKEN_QUERY: u32 = 0x0008;
        const TOKEN_USER_CLASS: u32 = 1;
        const SDDL_REVISION_1: u32 = 1;

        let mut token_h: RawHandle = std::ptr::null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token_h) } == 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed opening process token for private staging DACL of '{}'",
                    rel_display
                )
            });
        }
        let _tok_guard = RawHandleGuard(token_h);

        let mut needed: u32 = 0;
        let _ = unsafe {
            GetTokenInformation(
                token_h,
                TOKEN_USER_CLASS,
                std::ptr::null_mut(),
                0,
                &mut needed,
            )
        };
        if needed == 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed querying token user size for private staging DACL of '{}'",
                    rel_display
                )
            });
        }
        if (needed as usize) < std::mem::size_of::<TokenUser>() {
            bail!(
                "token user buffer ({} bytes) smaller than TokenUser for '{}'",
                needed,
                rel_display
            );
        }
        let mut buf = vec![0u8; needed as usize];
        if unsafe {
            GetTokenInformation(
                token_h,
                TOKEN_USER_CLASS,
                buf.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        } == 0
        {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed reading token user SID for private staging DACL of '{}'",
                    rel_display
                )
            });
        }
        let user_sid_ptr = unsafe {
            std::ptr::read_unaligned(buf.as_ptr().cast::<TokenUser>())
                .user
                .sid
        };
        let mut sid_wstr: *mut u16 = std::ptr::null_mut();
        let conv_ok = unsafe { ConvertSidToStringSidW(user_sid_ptr, &mut sid_wstr) };
        let _keep_token_buf_alive = &buf;
        if conv_ok == 0 || sid_wstr.is_null() {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed formatting user SID for private staging DACL of '{}'",
                    rel_display
                )
            });
        }
        let _sid_guard = LocalFreeGuard(sid_wstr.cast());
        let mut sid_len = 0usize;
        unsafe {
            while *sid_wstr.add(sid_len) != 0 {
                sid_len += 1;
            }
        }
        let sid_str =
            String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(sid_wstr, sid_len) });
        let sddl = format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{})", sid_str);
        let mut sddl_w: Vec<u16> = sddl.encode_utf16().collect();
        sddl_w.push(0);

        let mut sd_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd_ptr,
                std::ptr::null_mut(),
            )
        } == 0
            || sd_ptr.is_null()
        {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed building protected staging DACL for '{}'",
                    rel_display
                )
            });
        }
        Ok(LocalFreeGuard(sd_ptr))
    }

    fn sid_to_string(sid_ptr: *mut core::ffi::c_void, rel_display: &str) -> Result<String> {
        if sid_ptr.is_null() {
            bail!(
                "refusing overwrite of '{}': missing Windows owner SID",
                rel_display
            );
        }
        let mut sid_wstr: *mut u16 = std::ptr::null_mut();
        if unsafe { ConvertSidToStringSidW(sid_ptr, &mut sid_wstr) } == 0 || sid_wstr.is_null() {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!("failed formatting Windows owner SID for '{}'", rel_display)
            });
        }
        let _sid_guard = LocalFreeGuard(sid_wstr.cast());
        let mut sid_len = 0usize;
        unsafe {
            while *sid_wstr.add(sid_len) != 0 {
                sid_len += 1;
            }
        }
        Ok(String::from_utf16_lossy(unsafe {
            std::slice::from_raw_parts(sid_wstr, sid_len)
        }))
    }

    struct DaclSnapshot {
        _sd_guard: LocalFreeGuard,
        owner_sid_ptr: *mut core::ffi::c_void,
        owner_sid_str: String,
        dacl_ptr: *mut core::ffi::c_void,
        protected: bool,
        aces: Option<Vec<Vec<u8>>>,
    }

    fn extract_dacl_aces(
        dacl: *mut core::ffi::c_void,
        rel_display: &str,
    ) -> Result<Option<Vec<Vec<u8>>>> {
        if dacl.is_null() {
            return Ok(None);
        }
        let mut info = AclSizeInformation {
            ace_count: 0,
            acl_bytes_in_use: 0,
            acl_bytes_free: 0,
        };
        let ok = unsafe {
            GetAclInformation(
                dacl,
                (&mut info as *mut AclSizeInformation).cast(),
                std::mem::size_of::<AclSizeInformation>() as u32,
                ACL_SIZE_INFORMATION_CLASS,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("failed reading DACL info on '{}'", rel_display));
        }
        let mut aces = Vec::with_capacity(info.ace_count as usize);
        for idx in 0..info.ace_count {
            let mut ace_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
            let got = unsafe { GetAce(dacl, idx, &mut ace_ptr) };
            if got == 0 || ace_ptr.is_null() {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("failed reading ACE {} on '{}'", idx, rel_display));
            }
            let hdr = unsafe { std::ptr::read_unaligned(ace_ptr.cast::<AceHeader>()) };
            let sz = hdr.ace_size as usize;
            if sz < std::mem::size_of::<AceHeader>() {
                bail!("invalid ACE size {} on '{}'", sz, rel_display);
            }
            let mut bytes =
                unsafe { std::slice::from_raw_parts(ace_ptr.cast::<u8>(), sz) }.to_vec();
            // Normalize INHERITED_ACE flag so effective access entries compare identically across canonicalization.
            bytes[1] &= !INHERITED_ACE;
            aces.push(bytes);
        }
        aces.sort();
        Ok(Some(aces))
    }

    fn capture_handle_dacl(file: &File, rel_display: &str) -> Result<DaclSnapshot> {
        let mut owner_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut dacl_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut sd_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
        let rc = unsafe {
            GetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner_ptr,
                std::ptr::null_mut(),
                &mut dacl_ptr,
                std::ptr::null_mut(),
                &mut sd_ptr,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::from_raw_os_error(rc as i32)).with_context(|| {
                format!(
                    "refusing overwrite of '{}': failed reading destination owner/DACL",
                    rel_display
                )
            });
        }
        let sd_guard = LocalFreeGuard(sd_ptr);
        if sd_ptr.is_null() {
            bail!(
                "refusing overwrite of '{}': empty destination security descriptor",
                rel_display
            );
        }
        let owner_sid_str = sid_to_string(owner_ptr, rel_display)?;
        let mut ctrl: u16 = 0;
        let mut rev: u32 = 0;
        if unsafe { GetSecurityDescriptorControl(sd_ptr, &mut ctrl, &mut rev) } == 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "refusing overwrite of '{}': failed reading destination security control flags",
                    rel_display
                )
            });
        }
        let aces = extract_dacl_aces(dacl_ptr, rel_display)?;
        Ok(DaclSnapshot {
            _sd_guard: sd_guard,
            owner_sid_ptr: owner_ptr,
            owner_sid_str,
            dacl_ptr,
            protected: (ctrl & SE_DACL_PROTECTED) != 0,
            aces,
        })
    }

    fn apply_and_verify_dacl(
        tmp_f: &File,
        dest_dacl: &DaclSnapshot,
        rel_display: &str,
        preserve_owner: bool,
    ) -> Result<()> {
        let cur_tmp = capture_handle_dacl(tmp_f, rel_display)?;
        let need_owner = preserve_owner && cur_tmp.owner_sid_str != dest_dacl.owner_sid_str;
        let mut sec_flags = DACL_SECURITY_INFORMATION
            | if dest_dacl.protected {
                PROTECTED_DACL_SECURITY_INFORMATION
            } else {
                UNPROTECTED_DACL_SECURITY_INFORMATION
            };
        let owner_arg = if need_owner {
            sec_flags |= OWNER_SECURITY_INFORMATION;
            dest_dacl.owner_sid_ptr
        } else {
            std::ptr::null_mut()
        };
        let rc = unsafe {
            SetSecurityInfo(
                tmp_f.as_raw_handle(),
                SE_FILE_OBJECT,
                sec_flags,
                owner_arg,
                std::ptr::null_mut(),
                dest_dacl.dacl_ptr,
                std::ptr::null_mut(),
            )
        };
        if rc != 0 {
            return Err(std::io::Error::from_raw_os_error(rc as i32)).with_context(|| {
                if need_owner {
                    format!(
                        "refusing overwrite of '{}': failed preserving destination owner ({}) and DACL",
                        rel_display, dest_dacl.owner_sid_str
                    )
                } else {
                    format!(
                        "refusing overwrite of '{}': failed preserving destination DACL",
                        rel_display
                    )
                }
            });
        }
        let verified = capture_handle_dacl(tmp_f, rel_display)?;
        if preserve_owner && verified.owner_sid_str != dest_dacl.owner_sid_str {
            bail!(
                "refusing overwrite of '{}': staged owner SID verification mismatch (expected {}, got {})",
                rel_display,
                dest_dacl.owner_sid_str,
                verified.owner_sid_str
            );
        }
        if verified.protected != dest_dacl.protected || verified.aces != dest_dacl.aces {
            bail!(
                "refusing overwrite of '{}': staged DACL verification mismatch (protected {} vs {})",
                rel_display,
                verified.protected,
                dest_dacl.protected
            );
        }
        Ok(())
    }

    /// Compute the exact parent-inherited DACL for a new file in `parent_handle` using a 0-byte
    /// exclusive delete-on-close sibling probe (kernel-exact handling of OBJECT_INHERIT_ACE,
    /// CREATOR_OWNER, and generic right mapping), install a non-null inherited DACL onto `tmp_f`
    /// while `tmp_f` remains exclusively locked, and verify the installed DACL matches before publish.
    pub(super) fn install_and_verify_inherited_dacl(
        parent_handle: &File,
        tmp_f: &File,
        rel_display: &str,
    ) -> Result<()> {
        static PROBE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let probe_opts = FILE_NON_DIRECTORY_FILE
            | FILE_OPEN_REPARSE_POINT
            | FILE_SYNCHRONOUS_IO_NONALERT
            | FILE_DELETE_ON_CLOSE;
        let mut probe_opt = None;
        for _ in 0..32 {
            let seq = PROBE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let cand =
                std::ffi::OsString::from(format!(".cg_dacl_probe_{}_{}", std::process::id(), seq));
            match nt_create_rel_full(
                parent_handle,
                &cand,
                READ_CONTROL | DELETE | SYNCHRONIZE,
                FILE_ATTRIBUTE_TEMPORARY,
                0,
                FILE_CREATE,
                probe_opts,
                std::ptr::null(),
            ) {
                Ok(f) => {
                    probe_opt = Some(f);
                    break;
                }
                Err((status, _)) if status == STATUS_OBJECT_NAME_COLLISION => continue,
                Err((_, e)) => {
                    return Err(e).with_context(|| {
                        format!(
                            "failed probing inherited DACL in parent directory for '{}'",
                            rel_display
                        )
                    });
                }
            }
        }
        let probe_f = probe_opt.with_context(|| {
            format!(
                "failed allocating DACL inheritance probe for '{}'",
                rel_display
            )
        })?;
        let expected_dacl = capture_handle_dacl(&probe_f, rel_display)?;
        drop(probe_f);
        if expected_dacl.dacl_ptr.is_null() || expected_dacl.aces.is_none() {
            bail!(
                "refusing to publish '{}': parent directory yielded a null DACL",
                rel_display
            );
        }

        // First install a valid non-null empty ACL with UNPROTECTED_DACL_SECURITY_INFORMATION so
        // Windows propagates authentic INHERITED_ACE entries from the parent directory.
        let mut empty_acl = Acl {
            acl_revision: 0,
            sbz1: 0,
            acl_size: 0,
            ace_count: 0,
            sbz2: 0,
        };
        if unsafe {
            InitializeAcl(
                (&mut empty_acl as *mut Acl).cast(),
                std::mem::size_of::<Acl>() as u32,
                ACL_REVISION,
            )
        } == 0
        {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("failed initializing empty ACL for '{}'", rel_display));
        }
        let rc = unsafe {
            SetSecurityInfo(
                tmp_f.as_raw_handle(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                (&mut empty_acl as *mut Acl).cast(),
                std::ptr::null_mut(),
            )
        };
        if rc == 0 {
            let verified = capture_handle_dacl(tmp_f, rel_display)?;
            if !verified.protected
                && !verified.dacl_ptr.is_null()
                && verified.aces == expected_dacl.aces
            {
                return Ok(());
            }
        }
        // Fallback: explicitly install and verify the exact kernel-computed inherited DACL.
        apply_and_verify_dacl(tmp_f, &expected_dacl, rel_display, false)
    }

    fn component_utf16(name: &OsStr) -> Result<Vec<u16>> {
        use std::os::windows::ffi::OsStrExt;
        let units: Vec<u16> = name.encode_wide().collect();
        if units.is_empty()
            || units
                .iter()
                .any(|&u| u == 0 || u == b'\\' as u16 || u == b'/' as u16 || u == b':' as u16)
        {
            bail!(
                "security: rejected invalid Windows path component '{}'",
                name.to_string_lossy()
            );
        }
        if units.len() * 2 > u16::MAX as usize {
            bail!(
                "path component '{}' exceeds Windows limit",
                name.to_string_lossy()
            );
        }
        Ok(units)
    }

    pub fn handle_info(file: &File) -> Result<(u32, (u64, u64))> {
        let mut info = std::mem::MaybeUninit::<ByHandleFileInformation>::zeroed();
        let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error())
                .context("GetFileInformationByHandle failed");
        }
        let info = unsafe { info.assume_init() };
        let file_id = (
            info.dw_volume_serial_number as u64,
            ((info.n_file_index_high as u64) << 32) | (info.n_file_index_low as u64),
        );
        Ok((info.dw_file_attributes, file_id))
    }

    pub fn handle_identity_parts(file: &File) -> std::io::Result<(u32, u32, u32, u32)> {
        let mut info = std::mem::MaybeUninit::<ByHandleFileInformation>::zeroed();
        let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let info = unsafe { info.assume_init() };
        Ok((
            info.dw_file_attributes,
            info.dw_volume_serial_number,
            info.n_file_index_high,
            info.n_file_index_low,
        ))
    }

    pub fn open_root_dir(dest_root: &Path) -> Result<File> {
        use std::os::windows::ffi::{OsStrExt, OsStringExt};

        let target_path: std::path::PathBuf = if matches!(
            dest_root.components().next_back(),
            Some(std::path::Component::Normal(_))
        ) {
            let mut wide: Vec<u16> = dest_root.as_os_str().encode_wide().collect();
            while wide.len() > 1
                && (wide[wide.len() - 1] == b'\\' as u16 || wide[wide.len() - 1] == b'/' as u16)
            {
                if wide.len() == 3 && wide[1] == b':' as u16 {
                    break;
                }
                wide.pop();
            }
            std::ffi::OsString::from_wide(&wide).into()
        } else {
            dest_root.to_path_buf()
        };
        let f = std::fs::OpenOptions::new()
            .access_mode(
                FILE_LIST_DIRECTORY
                    | FILE_TRAVERSE
                    | FILE_ADD_FILE
                    | FILE_ADD_SUBDIRECTORY
                    | SYNCHRONIZE,
            )
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&target_path)
            .with_context(|| format!("failed opening extract root {}", dest_root.display()))?;
        let (attrs, _) = handle_info(&f)?;
        if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            bail!(
                "security: refused reparse point root '{}'",
                dest_root.display()
            );
        }
        if (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 {
            bail!("extract root '{}' is not a directory", dest_root.display());
        }
        Ok(f)
    }

    #[allow(clippy::too_many_arguments)]
    fn nt_create_rel_full(
        parent: &File,
        name: &OsStr,
        desired_access: u32,
        file_attributes: u32,
        share_access: u32,
        create_disposition: u32,
        create_options: u32,
        security_descriptor: *const core::ffi::c_void,
    ) -> std::result::Result<File, (i32, std::io::Error)> {
        let mut units = component_utf16(name).map_err(|e| (0, std::io::Error::other(e)))?;
        let byte_len = (units.len() * 2) as u16;
        let unicode = UnicodeString {
            length: byte_len,
            maximum_length: byte_len,
            buffer: units.as_mut_ptr(),
        };
        let obj = ObjectAttributes {
            length: std::mem::size_of::<ObjectAttributes>() as u32,
            root_directory: parent.as_raw_handle(),
            object_name: &unicode,
            attributes: OBJ_CASE_INSENSITIVE,
            security_descriptor,
            security_quality_of_service: std::ptr::null(),
        };
        let mut iosb = IoStatusBlock {
            status_or_ptr: 0,
            information: 0,
        };
        let mut out_handle: RawHandle = std::ptr::null_mut();
        let status = unsafe {
            NtCreateFile(
                &mut out_handle,
                desired_access,
                &obj,
                &mut iosb,
                std::ptr::null(),
                file_attributes,
                share_access,
                create_disposition,
                create_options,
                std::ptr::null(),
                0,
            )
        };
        if status < 0 {
            let win_err = unsafe { RtlNtStatusToDosError(status) };
            return Err((status, std::io::Error::from_raw_os_error(win_err as i32)));
        }
        Ok(unsafe { File::from_raw_handle(out_handle) })
    }

    fn nt_create_rel(
        parent: &File,
        name: &OsStr,
        desired_access: u32,
        file_attributes: u32,
        create_disposition: u32,
        create_options: u32,
    ) -> std::result::Result<File, (i32, std::io::Error)> {
        nt_create_rel_full(
            parent,
            name,
            desired_access,
            file_attributes,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            create_disposition,
            create_options,
            std::ptr::null(),
        )
    }

    pub fn open_dir_comp_nofollow(parent: &File, name: &OsStr, create: bool) -> Result<File> {
        open_dir_comp_nofollow_track(parent, name, create).map(|(f, _)| f)
    }

    pub fn open_dir_comp_nofollow_track(
        parent: &File,
        name: &OsStr,
        create: bool,
    ) -> Result<(File, bool)> {
        let access = FILE_LIST_DIRECTORY
            | FILE_TRAVERSE
            | FILE_ADD_FILE
            | FILE_ADD_SUBDIRECTORY
            | FILE_READ_ATTRIBUTES
            | SYNCHRONIZE;
        let opts = FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT;
        let (f, created_new) = if create {
            match nt_create_rel(
                parent,
                name,
                access,
                FILE_ATTRIBUTE_DIRECTORY,
                FILE_CREATE,
                opts,
            ) {
                Ok(f) => (f, true),
                Err((status, _)) if status == STATUS_OBJECT_NAME_COLLISION => {
                    let f = nt_create_rel(
                        parent,
                        name,
                        access,
                        FILE_ATTRIBUTE_DIRECTORY,
                        FILE_OPEN,
                        opts,
                    )
                    .map_err(|(_, e)| e)
                    .with_context(|| {
                        format!("failed opening directory '{}'", name.to_string_lossy())
                    })?;
                    (f, false)
                }
                Err((_, e)) => {
                    return Err(e).with_context(|| {
                        format!("failed creating directory '{}'", name.to_string_lossy())
                    });
                }
            }
        } else {
            let f = nt_create_rel(
                parent,
                name,
                access,
                FILE_ATTRIBUTE_DIRECTORY,
                FILE_OPEN,
                opts,
            )
            .map_err(|(_, e)| e)
            .with_context(|| format!("failed opening directory '{}'", name.to_string_lossy()))?;
            (f, false)
        };
        let (attrs, _) = handle_info(&f)?;
        if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            if created_new {
                let _ = mark_delete_on_close(f.as_raw_handle());
            }
            bail!(
                "security: refused reparse point directory component '{}' during unpack",
                name.to_string_lossy()
            );
        }
        if (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 {
            bail!(
                "expected directory at '{}' during unpack",
                name.to_string_lossy()
            );
        }
        Ok((f, created_new))
    }

    pub fn remove_empty_dir_rel_checked(
        root: &File,
        comps: &[std::ffi::OsString],
        expected_id: (u64, u64),
    ) {
        let Some((last, parents)) = comps.split_last() else {
            return;
        };
        let mut cur: Option<File> = None;
        for dir_comp in parents {
            let parent_ref = cur.as_ref().unwrap_or(root);
            let Ok(next) = open_dir_comp_nofollow(parent_ref, dir_comp, false) else {
                return;
            };
            cur = Some(next);
        }
        let parent_ref = cur.as_ref().unwrap_or(root);
        let access = DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
        let opts = FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT;
        if let Ok(d) = nt_create_rel_full(
            parent_ref,
            last,
            access,
            FILE_ATTRIBUTE_DIRECTORY,
            0,
            FILE_OPEN,
            opts,
            std::ptr::null(),
        ) && let Ok((attrs, fid)) = handle_info(&d)
            && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0
            && (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0
            && fid == expected_id
        {
            let _ = mark_delete_on_close(d.as_raw_handle());
        }
    }

    pub fn remove_dest_root_checked(dest_root: &Path, expected_id: (u64, u64)) {
        if let Ok(d) = std::fs::OpenOptions::new()
            .access_mode(DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE)
            .share_mode(0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(dest_root)
            && let Ok((attrs, fid)) = handle_info(&d)
            && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0
            && (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0
            && fid == expected_id
        {
            let _ = mark_delete_on_close(d.as_raw_handle());
        }
    }

    pub fn unlink_file_rel_checked(
        root: &File,
        comps: &[std::ffi::OsString],
        expected_id: (u64, u64),
    ) {
        let Some((last, parents)) = comps.split_last() else {
            return;
        };
        let mut cur: Option<File> = None;
        for dir_comp in parents {
            let parent_ref = cur.as_ref().unwrap_or(root);
            let Ok(next) = open_dir_comp_nofollow(parent_ref, dir_comp, false) else {
                return;
            };
            cur = Some(next);
        }
        let parent_ref = cur.as_ref().unwrap_or(root);
        let access = DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
        let opts = FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT;
        if let Ok(f) = nt_create_rel_full(
            parent_ref,
            last,
            access,
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_READ,
            FILE_OPEN,
            opts,
            std::ptr::null(),
        ) && let Ok((attrs, fid)) = handle_info(&f)
            && (attrs & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) == 0
            && fid == expected_id
        {
            let _ = mark_delete_on_close(f.as_raw_handle());
        }
    }

    fn verify_regular_handle(f: &File, rel_display: &str) -> Result<(u64, u64)> {
        let (attrs, fid) = handle_info(f)?;
        if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            bail!(
                "security: refused reparse point target '{}' during unpack",
                rel_display
            );
        }
        if (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
            bail!("security: target '{}' is not a regular file", rel_display);
        }
        Ok(fid)
    }

    fn mark_delete_on_close(handle: RawHandle) -> Result<()> {
        let info = FileDispositionInfo { delete_file: 1 };
        let ok = unsafe {
            SetFileInformationByHandle(
                handle,
                FILE_DISPOSITION_INFO_CLASS,
                (&info as *const FileDispositionInfo).cast(),
                std::mem::size_of::<FileDispositionInfo>() as u32,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error())
                .context("SetFileInformationByHandle(FileDispositionInfo) failed");
        }
        Ok(())
    }

    fn rename_handle_relative(
        file: &File,
        parent_dir: &File,
        target_name: &OsStr,
        replace_if_exists: bool,
    ) -> Result<()> {
        let units = component_utf16(target_name)?;
        let name_bytes = units.len() * 2;
        let header_off = std::mem::offset_of!(FileRenameInfoLayout, file_name);
        let total_bytes = header_off + name_bytes;
        let alloc_bytes = total_bytes.max(std::mem::size_of::<FileRenameInfoLayout>());
        let mut buf = vec![0u64; alloc_bytes.div_ceil(8)];
        let raw_ptr = buf.as_mut_ptr().cast::<u8>();
        unsafe {
            let hdr_ptr = raw_ptr.cast::<FileRenameInfoLayout>();
            std::ptr::addr_of_mut!((*hdr_ptr).replace_if_exists_or_flags)
                .write(if replace_if_exists { 1 } else { 0 });
            std::ptr::addr_of_mut!((*hdr_ptr).root_directory).write(parent_dir.as_raw_handle());
            std::ptr::addr_of_mut!((*hdr_ptr).file_name_length).write(name_bytes as u32);
            std::ptr::copy_nonoverlapping(
                units.as_ptr().cast::<u8>(),
                raw_ptr.add(header_off),
                name_bytes,
            );
        }
        let mut iosb = IoStatusBlock {
            status_or_ptr: 0,
            information: 0,
        };
        let status = unsafe {
            NtSetInformationFile(
                file.as_raw_handle(),
                &mut iosb,
                raw_ptr.cast(),
                alloc_bytes as u32,
                FILE_RENAME_INFORMATION_CLASS,
            )
        };
        if status < 0 {
            let win_err = unsafe { RtlNtStatusToDosError(status) };
            return Err(std::io::Error::from_raw_os_error(win_err as i32)).with_context(|| {
                format!(
                    "failed replacing target '{}'",
                    target_name.to_string_lossy()
                )
            });
        }
        Ok(())
    }

    fn create_private_staged_file(
        parent_dir: &File,
        rel_display: &str,
    ) -> Result<(File, std::ffi::OsString)> {
        // Create staging file with an explicit protected private DACL (SYSTEM + Administrators + current user)
        // so bytes written before commit cannot inherit broader read permissions from the parent directory.
        let priv_sd = build_private_security_descriptor(rel_display)?;
        static WIN_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let opts = FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT;
        for _ in 0..32 {
            let seq = WIN_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let cand = format!(".cg_unpack_tmp_{}_{}", std::process::id(), seq);
            match nt_create_rel_full(
                parent_dir,
                OsStr::new(&cand),
                FILE_GENERIC_WRITE
                    | FILE_READ_ATTRIBUTES
                    | READ_CONTROL
                    | WRITE_DAC
                    | DELETE
                    | SYNCHRONIZE,
                FILE_ATTRIBUTE_NORMAL,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                FILE_CREATE,
                opts,
                priv_sd.0.cast_const(),
            ) {
                Ok(tmp_f) => {
                    return Ok((tmp_f, std::ffi::OsString::from(cand)));
                }
                Err((status, _)) if status == STATUS_OBJECT_NAME_COLLISION => continue,
                Err((_, e)) => {
                    return Err(e)
                        .with_context(|| format!("failed staging file for {}", rel_display));
                }
            }
        }
        bail!("failed allocating staging file for {}", rel_display)
    }

    fn stage_fresh_file_anchored(
        parent_dir: &File,
        target_name: &OsStr,
        rel_display: &str,
        seen_inodes: Option<&std::collections::HashSet<(u64, u64)>>,
    ) -> Result<(File, std::ffi::OsString, (u64, u64))> {
        let existing_id = {
            let existing = nt_create_rel(
                parent_dir,
                target_name,
                FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
                FILE_ATTRIBUTE_NORMAL,
                FILE_OPEN,
                FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            )
            .map_err(|(_, e)| e)
            .with_context(|| format!("failed inspecting existing target '{}'", rel_display))?;
            let existing_id = verify_regular_handle(&existing, rel_display)?;
            if let Some(seen) = seen_inodes
                && seen.contains(&existing_id)
            {
                bail!(
                    "security: duplicate destination alias '{}' during unpack",
                    rel_display
                );
            }
            // Verify upfront that we can inspect destination DACL; keep staged file writable during
            // decoding (including ReopenComps) and apply & verify the destination DACL right before commit.
            let _ = capture_handle_dacl(&existing, rel_display)?;
            existing_id
        };
        let (tmp_f, tmp_name) = create_private_staged_file(parent_dir, rel_display)?;
        Ok((tmp_f, tmp_name, existing_id))
    }

    pub struct PendingWinBackup {
        pub parent_comps: Vec<std::ffi::OsString>,
        pub expected_dir_id: Option<(u64, u64)>,
        pub bak_name: String,
        pub expected_dest_id: (u64, u64),
        pub rel_display: String,
    }

    pub fn commit_staged_replacements(
        root: &File,
        staged_list: &mut [super::StagedReplacement],
        pending_backups: &mut Vec<PendingWinBackup>,
        members_published: &mut bool,
        fd_budget: usize,
    ) -> Result<()> {
        use std::collections::HashMap;
        use std::sync::Arc;

        enum WinCommitParentDir {
            Root,
            Cached {
                file: Arc<File>,
                parent_comps: Vec<std::ffi::OsString>,
                dir_id: (u64, u64),
            },
            Reopen {
                parent_comps: Vec<std::ffi::OsString>,
                expected_dir_id: (u64, u64),
            },
        }

        impl WinCommitParentDir {
            fn into_backup_target(self) -> (Vec<std::ffi::OsString>, Option<(u64, u64)>) {
                match self {
                    Self::Root => (Vec::new(), None),
                    Self::Cached {
                        parent_comps,
                        dir_id,
                        ..
                    } => (parent_comps, Some(dir_id)),
                    Self::Reopen {
                        parent_comps,
                        expected_dir_id,
                    } => (parent_comps, Some(expected_dir_id)),
                }
            }
        }

        enum WinResolvedDir<'a> {
            Borrowed(&'a File),
            Owned(File),
        }

        impl WinResolvedDir<'_> {
            fn as_file(&self) -> &File {
                match self {
                    Self::Borrowed(f) => f,
                    Self::Owned(f) => f,
                }
            }
        }

        fn resolve_win_parent_comps<'a>(
            root: &'a File,
            parent_comps: &[std::ffi::OsString],
            expected_dir_id: (u64, u64),
            rel_display: &str,
        ) -> Result<WinResolvedDir<'a>> {
            if parent_comps.is_empty() {
                return Ok(WinResolvedDir::Borrowed(root));
            }
            let mut cur_dir: Option<File> = None;
            for dir_comp in parent_comps {
                let parent_ref = cur_dir.as_ref().unwrap_or(root);
                let (d, _) = open_dir_comp_nofollow_track(parent_ref, dir_comp, false)?;
                cur_dir = Some(d);
            }
            let dir_f = cur_dir.unwrap();
            let (_, cur_id) = handle_info(&dir_f)?;
            if cur_id != expected_dir_id {
                bail!(
                    "security: parent directory for '{}' changed during commit",
                    rel_display
                );
            }
            Ok(WinResolvedDir::Owned(dir_f))
        }

        fn resolve_win_commit_dir<'a>(
            root: &'a File,
            parent: &'a WinCommitParentDir,
            rel_display: &str,
        ) -> Result<WinResolvedDir<'a>> {
            match parent {
                WinCommitParentDir::Root => Ok(WinResolvedDir::Borrowed(root)),
                WinCommitParentDir::Cached { file, .. } => {
                    Ok(WinResolvedDir::Borrowed(file.as_ref()))
                }
                WinCommitParentDir::Reopen {
                    parent_comps,
                    expected_dir_id,
                } => resolve_win_parent_comps(root, parent_comps, *expected_dir_id, rel_display),
            }
        }

        struct WinPublishedEntry {
            parent_dir: WinCommitParentDir,
            target_name: std::ffi::OsString,
            tmp_name: std::ffi::OsString,
            staged_file_id: (u64, u64),
            orig_backup: Option<(String, (u64, u64))>,
            rel_display: String,
        }

        static WIN_BAK_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let opts = FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT;
        if !*members_published {
            // Reserve slots for on-demand Reopen parent + active file handles so retained handles stay strictly within fd_budget.
            let dir_cache_cap = fd_budget.max(4).saturating_sub(3);
            type WinDirHandleCache = HashMap<Vec<std::ffi::OsString>, (Arc<File>, (u64, u64))>;
            let mut dir_cache: WinDirHandleCache = HashMap::new();
            let mut published: Vec<WinPublishedEntry> = Vec::with_capacity(staged_list.len());

            let commit_res: Result<()> = (|| {
                for staged in staged_list.iter() {
                    if staged.published {
                        continue;
                    }
                    let (target_name, parents) = staged
                        .target_comps
                        .split_last()
                        .context("invalid staged target path")?;
                    let (tmp_name, _) = staged
                        .tmp_comps
                        .split_last()
                        .context("invalid staged temp path")?;
                    let (parent_dir, active_parent) = if parents.is_empty() {
                        (WinCommitParentDir::Root, WinResolvedDir::Borrowed(root))
                    } else {
                        let parent_key = parents.to_vec();
                        if let Some((cached, dir_id)) = dir_cache.get(&parent_key) {
                            let pd = WinCommitParentDir::Cached {
                                file: cached.clone(),
                                parent_comps: parent_key,
                                dir_id: *dir_id,
                            };
                            let active = WinResolvedDir::Borrowed(cached.as_ref());
                            (pd, active)
                        } else {
                            let mut cur_dir: Option<File> = None;
                            for dir_comp in parents {
                                let parent_ref = cur_dir.as_ref().unwrap_or(root);
                                let (d, _) =
                                    open_dir_comp_nofollow_track(parent_ref, dir_comp, false)?;
                                cur_dir = Some(d);
                            }
                            let dir_f = cur_dir.unwrap();
                            let (_, dir_id) = handle_info(&dir_f)?;
                            if dir_cache.len() < dir_cache_cap {
                                let arc_dir = Arc::new(dir_f);
                                dir_cache.insert(parent_key.clone(), (arc_dir.clone(), dir_id));
                                let pd = WinCommitParentDir::Cached {
                                    file: arc_dir,
                                    parent_comps: parent_key.clone(),
                                    dir_id,
                                };
                                let active = WinResolvedDir::Borrowed(
                                    dir_cache.get(&parent_key).unwrap().0.as_ref(),
                                );
                                (pd, active)
                            } else {
                                let pd = WinCommitParentDir::Reopen {
                                    parent_comps: parent_key,
                                    expected_dir_id: dir_id,
                                };
                                (pd, WinResolvedDir::Owned(dir_f))
                            }
                        }
                    };
                    let parent_handle = active_parent.as_file();

                    match staged.kind {
                        super::StagedKind::NewMember { .. } => {
                            let tmp_f = nt_create_rel_full(
                                parent_handle,
                                tmp_name,
                                DELETE
                                    | FILE_WRITE_DATA
                                    | FILE_READ_ATTRIBUTES
                                    | READ_CONTROL
                                    | WRITE_DAC
                                    | SYNCHRONIZE,
                                FILE_ATTRIBUTE_NORMAL,
                                0,
                                FILE_OPEN,
                                opts,
                                std::ptr::null(),
                            )
                            .map_err(|(_, e)| e)
                            .with_context(|| {
                                format!(
                                    "failed opening staged new file for '{}'",
                                    staged.rel_display
                                )
                            })?;
                            let tmp_id = verify_regular_handle(&tmp_f, &staged.rel_display)?;
                            if tmp_id != staged.staged_file_id {
                                bail!(
                                    "security: staged file for '{}' changed before commit",
                                    staged.rel_display
                                );
                            }
                            // Install and verify the actual parent-inherited DACL (never a null DACL!)
                            // while the exclusive handle still protects `tmp_f`, before durable flush and publication.
                            install_and_verify_inherited_dacl(
                                parent_handle,
                                &tmp_f,
                                &staged.rel_display,
                            )?;
                            if unsafe { FlushFileBuffers(tmp_f.as_raw_handle()) } == 0 {
                                return Err(std::io::Error::last_os_error()).with_context(|| {
                                    format!("failed flushing staged file '{}'", staged.rel_display)
                                });
                            }
                            // Atomic no-replace rename: fails if an entry appeared at `target_name`.
                            rename_handle_relative(&tmp_f, parent_handle, target_name, false).with_context(|| {
                            format!("failed publishing new member '{}' without replacing existing entry", staged.rel_display)
                        })?;
                            drop(tmp_f);
                            drop(active_parent);
                            published.push(WinPublishedEntry {
                                parent_dir,
                                target_name: target_name.clone(),
                                tmp_name: tmp_name.clone(),
                                staged_file_id: staged.staged_file_id,
                                orig_backup: None,
                                rel_display: staged.rel_display.clone(),
                            });
                        }
                        super::StagedKind::Overwrite {
                            expected_dest_id, ..
                        } => {
                            // Open destination WITHOUT FILE_SHARE_DELETE or FILE_SHARE_WRITE so no other process
                            // can rename, replace, or unlink the verified target while we verify and swap it.
                            let cur_dest = nt_create_rel_full(
                                parent_handle,
                                target_name,
                                DELETE | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
                                FILE_ATTRIBUTE_NORMAL,
                                FILE_SHARE_READ,
                                FILE_OPEN,
                                opts,
                                std::ptr::null(),
                            )
                            .map_err(|(_, e)| e)
                            .with_context(|| {
                                format!("failed locking target '{}' for commit", staged.rel_display)
                            })?;
                            let cur_id = verify_regular_handle(&cur_dest, &staged.rel_display)?;
                            if cur_id != expected_dest_id {
                                bail!(
                                    "security: destination '{}' changed before overwrite commit",
                                    staged.rel_display
                                );
                            }
                            let dest_dacl = capture_handle_dacl(&cur_dest, &staged.rel_display)?;

                            // Open staged file exclusively, verify identity, preserve & verify destination owner SID + DACL,
                            // and flush staged file buffers durably before moving original aside and publishing.
                            let tmp_f = nt_create_rel_full(
                                parent_handle,
                                tmp_name,
                                DELETE
                                    | FILE_WRITE_DATA
                                    | FILE_READ_ATTRIBUTES
                                    | READ_CONTROL
                                    | WRITE_DAC
                                    | WRITE_OWNER
                                    | SYNCHRONIZE,
                                FILE_ATTRIBUTE_NORMAL,
                                0,
                                FILE_OPEN,
                                opts,
                                std::ptr::null(),
                            )
                            .map_err(|(_, e)| e)
                            .with_context(|| {
                                format!(
                                    "failed opening staged replacement for '{}'",
                                    staged.rel_display
                                )
                            })?;
                            let tmp_id = verify_regular_handle(&tmp_f, &staged.rel_display)?;
                            if tmp_id != staged.staged_file_id {
                                bail!(
                                    "security: staged file for '{}' changed before overwrite commit",
                                    staged.rel_display
                                );
                            }
                            apply_and_verify_dacl(&tmp_f, &dest_dacl, &staged.rel_display, true)?;
                            if unsafe { FlushFileBuffers(tmp_f.as_raw_handle()) } == 0 {
                                return Err(std::io::Error::last_os_error()).with_context(|| {
                                    format!(
                                        "failed flushing staged replacement for '{}'",
                                        staged.rel_display
                                    )
                                });
                            }

                            // Move the verified original aside via its locked handle to a unique sibling backup name.
                            let mut moved_bak_name: Option<String> = None;
                            for _ in 0..32 {
                                let seq =
                                    WIN_BAK_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                let cand = format!(".cg_unpack_bak_{}_{}", std::process::id(), seq);
                                if rename_handle_relative(
                                    &cur_dest,
                                    parent_handle,
                                    OsStr::new(&cand),
                                    false,
                                )
                                .is_ok()
                                {
                                    moved_bak_name = Some(cand);
                                    break;
                                }
                            }
                            let Some(bak_name) = moved_bak_name else {
                                bail!(
                                    "failed preserving original '{}' aside for atomic commit",
                                    staged.rel_display
                                );
                            };

                            // Conditional non-replacing publication: fails atomically if another entry appeared at target_name!
                            if let Err(e) =
                                rename_handle_relative(&tmp_f, parent_handle, target_name, false)
                            {
                                if let Err(restore_err) = rename_handle_relative(
                                    &cur_dest,
                                    parent_handle,
                                    target_name,
                                    false,
                                ) {
                                    return Err(e).with_context(|| {
                                    format!(
                                        "security: destination '{}' changed during conditional publish; non-replacing restore failed ({:#}); original file remains preserved under sibling backup '{}'",
                                        staged.rel_display, restore_err, bak_name
                                    )
                                });
                                }
                                return Err(e).with_context(|| {
                                format!(
                                    "security: destination '{}' changed during conditional publish",
                                    staged.rel_display
                                )
                            });
                            }

                            drop(tmp_f);
                            drop(cur_dest);
                            drop(active_parent);
                            published.push(WinPublishedEntry {
                                parent_dir,
                                target_name: target_name.clone(),
                                tmp_name: tmp_name.clone(),
                                staged_file_id: staged.staged_file_id,
                                orig_backup: Some((bak_name, expected_dest_id)),
                                rel_display: staged.rel_display.clone(),
                            });
                        }
                    }
                }
                Ok(())
            })();

            if let Err(e) = commit_res {
                let mut rollback_issues = Vec::new();
                for bak in published.into_iter().rev() {
                    let parent_res =
                        resolve_win_commit_dir(root, &bak.parent_dir, &bak.rel_display);
                    match parent_res {
                        Err(dir_err) => {
                            if let Some((ref bak_name, _)) = bak.orig_backup {
                                rollback_issues.push(format!(
                                "'{}' parent dir unavailable for rollback ({:#}); original preserved at sibling backup '{}'",
                                bak.rel_display, dir_err, bak_name
                            ));
                            } else {
                                rollback_issues.push(format!(
                                "new member '{}' remains published at its final path (parent dir unavailable for rollback: {:#})",
                                bak.rel_display, dir_err
                            ));
                            }
                            continue;
                        }
                        Ok(parent_resolved) => {
                            let parent_h = parent_resolved.as_file();
                            let return_res: Result<()> = (|| {
                                let pub_f = nt_create_rel_full(
                                    parent_h,
                                    &bak.target_name,
                                    DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                                    FILE_ATTRIBUTE_NORMAL,
                                    FILE_SHARE_READ,
                                    FILE_OPEN,
                                    opts,
                                    std::ptr::null(),
                                )
                                .map_err(|(_, oe)| oe)
                                .with_context(|| {
                                    format!("failed reopening published '{}'", bak.rel_display)
                                })?;
                                let pub_id = verify_regular_handle(&pub_f, &bak.rel_display)?;
                                if pub_id != bak.staged_file_id {
                                    bail!(
                                        "published target '{}' identity changed before rollback",
                                        bak.rel_display
                                    );
                                }
                                rename_handle_relative(&pub_f, parent_h, &bak.tmp_name, false)
                                    .with_context(|| {
                                        format!(
                                            "failed moving '{}' back to staging name",
                                            bak.rel_display
                                        )
                                    })
                            })();

                            if let Some((bak_name, expected_dest_id)) = bak.orig_backup {
                                let restore_res: Result<()> = (|| {
                                    let orig_f = nt_create_rel_full(
                                        parent_h,
                                        OsStr::new(&bak_name),
                                        DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                                        FILE_ATTRIBUTE_NORMAL,
                                        FILE_SHARE_READ,
                                        FILE_OPEN,
                                        opts,
                                        std::ptr::null(),
                                    )
                                    .map_err(|(_, oe)| oe)
                                    .with_context(|| {
                                        format!("failed reopening backup '{}'", bak_name)
                                    })?;
                                    let orig_id = verify_regular_handle(&orig_f, &bak.rel_display)?;
                                    if orig_id != expected_dest_id {
                                        bail!("backup '{}' identity mismatch", bak_name);
                                    }
                                    rename_handle_relative(
                                        &orig_f,
                                        parent_h,
                                        &bak.target_name,
                                        false,
                                    )
                                })();
                                if let Err(restore_err) = restore_res {
                                    rollback_issues.push(format!(
                                        "'{}' preserved at sibling backup '{}' ({:#})",
                                        bak.rel_display, bak_name, restore_err
                                    ));
                                }
                            } else if let Err(ret_err) = return_res {
                                rollback_issues.push(format!(
                                    "new member '{}' remains published at its final path ({:#})",
                                    bak.rel_display, ret_err
                                ));
                            }
                        }
                    }
                }
                if !rollback_issues.is_empty() {
                    return Err(e).with_context(|| {
                        format!(
                            "rollback left unresolved entry state: {}",
                            rollback_issues.join("; ")
                        )
                    });
                }
                return Err(e);
            }

            for staged in staged_list.iter_mut() {
                staged.published = true;
            }
            *members_published = true;
            for bak in published {
                if let Some((bak_name, expected_dest_id)) = bak.orig_backup {
                    let (parent_comps, expected_dir_id) = bak.parent_dir.into_backup_target();
                    pending_backups.push(PendingWinBackup {
                        parent_comps,
                        expected_dir_id,
                        bak_name,
                        expected_dest_id,
                        rel_display: bak.rel_display,
                    });
                }
            }
        } // end if !*members_published

        let mut remaining: Vec<PendingWinBackup> = Vec::new();
        let mut cleanup_errors: Vec<String> = Vec::new();
        for item in std::mem::take(pending_backups) {
            let parent_res = if let Some(exp_id) = item.expected_dir_id {
                resolve_win_parent_comps(root, &item.parent_comps, exp_id, &item.rel_display)
            } else {
                Ok(WinResolvedDir::Borrowed(root))
            };
            let parent_resolved = match parent_res {
                Ok(p) => p,
                Err(err) => {
                    cleanup_errors.push(format!(
                        "retained Windows backup '{}' for '{}' (parent dir unavailable: {:#})",
                        item.bak_name, item.rel_display, err
                    ));
                    remaining.push(item);
                    continue;
                }
            };
            let orig_f = match nt_create_rel_full(
                parent_resolved.as_file(),
                OsStr::new(&item.bak_name),
                DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                FILE_ATTRIBUTE_NORMAL,
                FILE_SHARE_READ,
                FILE_OPEN,
                opts,
                std::ptr::null(),
            ) {
                Ok(f) => f,
                Err((status, _)) if status == STATUS_OBJECT_NAME_NOT_FOUND => continue,
                Err((_, e)) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err((_, e)) => {
                    cleanup_errors.push(format!(
                        "retained Windows backup '{}' for '{}' (failed reopening for delete: {})",
                        item.bak_name, item.rel_display, e
                    ));
                    remaining.push(item);
                    continue;
                }
            };
            match verify_regular_handle(&orig_f, &item.rel_display) {
                Ok(id) if id == item.expected_dest_id => {
                    if let Err(del_err) = mark_delete_on_close(orig_f.as_raw_handle()) {
                        cleanup_errors.push(format!(
                            "retained Windows backup '{}' for '{}' ({:#})",
                            item.bak_name, item.rel_display, del_err
                        ));
                        remaining.push(item);
                    }
                }
                Ok(_) => {
                    cleanup_errors.push(format!(
                        "retained Windows backup '{}' for '{}' (identity mismatch; refused unverified deletion)",
                        item.bak_name, item.rel_display
                    ));
                    remaining.push(item);
                }
                Err(ver_err) => {
                    cleanup_errors.push(format!(
                        "retained Windows backup '{}' for '{}' (verification failed: {:#})",
                        item.bak_name, item.rel_display, ver_err
                    ));
                    remaining.push(item);
                }
            }
        }
        *pending_backups = remaining;
        if !cleanup_errors.is_empty() {
            bail!(
                "Windows post-publication backup cleanup incomplete (replacements remain published): {}",
                cleanup_errors.join("; ")
            );
        }
        Ok(())
    }

    pub fn open_file_nofollow_rel_checked(
        root: &File,
        comps: &[std::ffi::OsString],
        rel_display: &str,
        create: bool,
        allow_overwrite: bool,
        seen_inodes: Option<&mut std::collections::HashSet<(u64, u64)>>,
        mut created_new_dirs: Option<&mut super::TrackedDirs>,
    ) -> Result<super::OpenedUnpackFile> {
        if comps.is_empty() {
            bail!(
                "security: rejected empty archive file path '{}'",
                rel_display
            );
        }
        let mut cur_dir: Option<File> = None;
        let mut parent_node_idx: Option<usize> = None;
        for dir_comp in &comps[..comps.len() - 1] {
            let parent_ref = cur_dir.as_ref().unwrap_or(root);
            let (d, dir_created) = open_dir_comp_nofollow_track(parent_ref, dir_comp, create)?;
            if let Some(ref mut dirs) = created_new_dirs {
                let (_, did) = handle_info(&d)?;
                parent_node_idx = Some(dirs.record(parent_node_idx, dir_comp, did, dir_created));
            }
            cur_dir = Some(d);
        }
        let parent_ref = cur_dir.as_ref().unwrap_or(root);
        let file_name = &comps[comps.len() - 1];
        let opts = FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT;

        let (f, staged_meta) = if !create {
            let f = nt_create_rel(
                parent_ref,
                file_name,
                FILE_GENERIC_WRITE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                FILE_ATTRIBUTE_NORMAL,
                FILE_OPEN,
                opts,
            )
            .map_err(|(_, e)| e)
            .with_context(|| format!("failed opening {}", rel_display))?;
            (f, None)
        } else {
            // Probe target without following reparse points so new members are staged under a private
            // temp name (never visible at their final path before `commit()`), while existing entries
            // either fail (!allow_overwrite) or stage an overwrite replacement (allow_overwrite).
            match nt_create_rel(
                parent_ref,
                file_name,
                FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                FILE_ATTRIBUTE_NORMAL,
                FILE_OPEN,
                FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            ) {
                Err((status, _)) if status == STATUS_OBJECT_NAME_NOT_FOUND => {
                    let (tmp_f, tmp_name) = create_private_staged_file(parent_ref, rel_display)?;
                    (tmp_f, Some((tmp_name, super::StagedKind::NewMember {})))
                }
                Ok(existing) => {
                    let (attrs, _) = handle_info(&existing)?;
                    drop(existing);
                    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                        bail!(
                            "security: refused reparse point target '{}' during unpack",
                            rel_display
                        );
                    }
                    if !allow_overwrite {
                        bail!(
                            "refusing to overwrite existing '{}' during implicit unpack; pass -o to extract to an existing destination",
                            rel_display
                        );
                    }
                    let (tmp_f, tmp_name, existing_id) = stage_fresh_file_anchored(
                        parent_ref,
                        file_name,
                        rel_display,
                        seen_inodes.as_deref(),
                    )?;
                    (
                        tmp_f,
                        Some((
                            tmp_name,
                            super::StagedKind::Overwrite {
                                expected_dest_id: existing_id,
                            },
                        )),
                    )
                }
                Err((_, e)) => {
                    return Err(e).with_context(|| format!("failed inspecting {}", rel_display));
                }
            }
        };

        let fid = match verify_regular_handle(&f, rel_display) {
            Ok(id) => id,
            Err(e) => {
                if staged_meta.is_some() {
                    let _ = mark_delete_on_close(f.as_raw_handle());
                }
                return Err(e);
            }
        };
        if create && let Some(seen) = seen_inodes {
            if let Some((_, super::StagedKind::Overwrite { expected_dest_id })) = staged_meta
                && !seen.insert(expected_dest_id)
            {
                let _ = mark_delete_on_close(f.as_raw_handle());
                bail!(
                    "security: duplicate destination alias '{}' during unpack",
                    rel_display
                );
            }
            if !seen.insert(fid) {
                if staged_meta.is_some() {
                    let _ = mark_delete_on_close(f.as_raw_handle());
                }
                bail!(
                    "security: duplicate destination alias '{}' during unpack",
                    rel_display
                );
            }
        }
        let staged = staged_meta.map(|(tmp_name, kind)| {
            let mut tmp_comps = comps[..comps.len() - 1].to_vec();
            tmp_comps.push(tmp_name);
            super::StagedReplacement {
                target_comps: comps.to_vec(),
                tmp_comps,
                rel_display: rel_display.to_string(),
                kind,
                staged_file_id: fid,
                published: false,
            }
        });
        Ok(super::OpenedUnpackFile {
            file: f,
            file_id: fid,
            staged,
        })
    }

    pub(super) fn unlink_named_file_in_dir(
        dir_handle: &File,
        name: &OsStr,
        expected_id: Option<(u32, u32, u32)>,
    ) -> std::io::Result<()> {
        let f = match nt_create_rel(
            dir_handle,
            name,
            DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_ATTRIBUTE_NORMAL,
            FILE_OPEN,
            FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
        ) {
            Ok(f) => f,
            Err((_, e)) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err((_, e)) => return Err(e),
        };
        let (attrs, vol, hi, lo) = handle_identity_parts(&f)?;
        if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
            return Ok(());
        }
        if let Some(exp) = expected_id
            && (vol, hi, lo) != exp
        {
            return Ok(());
        }
        mark_delete_on_close(f.as_raw_handle()).map_err(std::io::Error::other)
    }

    pub(super) fn rename_verified_file_to_dir(
        dst_path: &Path,
        expected_id: (u32, u32, u32),
        target_dir: &File,
        target_name: &OsStr,
        rel_display: &str,
    ) -> Result<()> {
        use std::os::windows::fs::OpenOptionsExt;
        const WIN_FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        let f = std::fs::OpenOptions::new()
            .access_mode(DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT)
            .open(dst_path)
            .with_context(|| {
                format!(
                    "failed opening '{}' for identity-verified rollback",
                    rel_display
                )
            })?;
        let (attrs, vol, hi, lo) = handle_identity_parts(&f).with_context(|| {
            format!(
                "failed querying identity of '{}' during rollback",
                rel_display
            )
        })?;
        if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0
            || (vol, hi, lo) != expected_id
        {
            bail!(
                "refusing rollback of '{}': file identity changed or is no longer our staged regular file",
                rel_display
            );
        }
        rename_handle_relative(&f, target_dir, target_name, false)
    }
}

#[cfg(windows)]
pub(crate) fn win_handle_identity(file: &File) -> std::io::Result<(u32, u32, u32, u32)> {
    win_rel::handle_identity_parts(file)
}

#[cfg(windows)]
pub(crate) fn win_unlink_named_file_in_dir(
    dir_handle: &File,
    name: &std::ffi::OsStr,
    expected_id: Option<(u32, u32, u32)>,
) -> std::io::Result<()> {
    win_rel::unlink_named_file_in_dir(dir_handle, name, expected_id)
}

#[cfg(windows)]
pub(crate) fn win_rename_verified_file_to_dir(
    dst_path: &Path,
    expected_id: (u32, u32, u32),
    target_dir: &File,
    target_name: &std::ffi::OsStr,
    rel_display: &str,
) -> Result<()> {
    win_rel::rename_verified_file_to_dir(
        dst_path,
        expected_id,
        target_dir,
        target_name,
        rel_display,
    )
}

#[cfg(windows)]
pub(crate) fn win_install_inherited_dacl_from_parent(
    parent_dir: &File,
    file: &File,
    rel_display: &str,
) -> Result<()> {
    win_rel::install_and_verify_inherited_dacl(parent_dir, file, rel_display)
}

fn open_root_dir_nofollow(dest_root: &Path) -> Result<File> {
    #[cfg(unix)]
    {
        unix_open_root_dir_nofollow(dest_root)
    }
    #[cfg(windows)]
    {
        win_rel::open_root_dir(dest_root)
    }
}

fn open_dir_comp_nofollow_track(
    parent: &File,
    name: &std::ffi::OsStr,
    create: bool,
) -> Result<(File, bool)> {
    #[cfg(unix)]
    {
        unix_open_dir_comp_nofollow_track(parent, name, create)
    }
    #[cfg(windows)]
    {
        win_rel::open_dir_comp_nofollow_track(parent, name, create)
    }
}

fn open_file_nofollow_rel_checked(
    root: &File,
    comps: &[std::ffi::OsString],
    rel_display: &str,
    create: bool,
    allow_overwrite: bool,
    seen_inodes: Option<&mut std::collections::HashSet<(u64, u64)>>,
) -> Result<File> {
    open_file_nofollow_rel_checked_track(
        root,
        comps,
        rel_display,
        create,
        allow_overwrite,
        seen_inodes,
        None,
    )
    .map(|opened| opened.file)
}

#[allow(clippy::too_many_arguments)]
fn open_file_nofollow_rel_checked_track(
    root: &File,
    comps: &[std::ffi::OsString],
    rel_display: &str,
    create: bool,
    allow_overwrite: bool,
    seen_inodes: Option<&mut std::collections::HashSet<(u64, u64)>>,
    created_new_dirs: Option<&mut TrackedDirs>,
) -> Result<OpenedUnpackFile> {
    #[cfg(unix)]
    {
        unix_open_file_nofollow_rel_checked_track(
            root,
            comps,
            rel_display,
            create,
            allow_overwrite,
            seen_inodes,
            created_new_dirs,
        )
    }
    #[cfg(windows)]
    {
        win_rel::open_file_nofollow_rel_checked(
            root,
            comps,
            rel_display,
            create,
            allow_overwrite,
            seen_inodes,
            created_new_dirs,
        )
    }
}

fn unlink_created_file_rel_checked(
    root: &File,
    comps: &[std::ffi::OsString],
    expected_id: (u64, u64),
) {
    #[cfg(unix)]
    unix_unlink_file_rel_checked(root, comps, expected_id);
    #[cfg(windows)]
    win_rel::unlink_file_rel_checked(root, comps, expected_id);
}

fn remove_created_empty_dir_rel_checked(
    root: &File,
    comps: &[std::ffi::OsString],
    expected_id: (u64, u64),
) {
    #[cfg(unix)]
    unix_remove_empty_dir_rel_checked(root, comps, expected_id);
    #[cfg(windows)]
    win_rel::remove_empty_dir_rel_checked(root, comps, expected_id);
}

fn remove_created_dest_root_checked(dest_root: &Path, expected_id: (u64, u64)) {
    #[cfg(unix)]
    unix_remove_dest_root_checked(dest_root, expected_id);
    #[cfg(windows)]
    win_rel::remove_dest_root_checked(dest_root, expected_id);
}

fn remove_created_ancestors_checked(ancestors: &[(PathBuf, (u64, u64))]) {
    for (dir_path, dir_id) in ancestors.iter().rev() {
        remove_created_dest_root_checked(dir_path, *dir_id);
    }
}

fn create_dir_all_tracked(path: &Path, created: &mut Vec<(PathBuf, (u64, u64))>) -> Result<()> {
    if path.as_os_str().is_empty() {
        return Ok(());
    }
    match fs::create_dir(path) {
        Ok(()) => {
            let id = match open_root_dir_nofollow(path).and_then(|d| file_identity(&d)) {
                Ok(id) => id,
                Err(err) => {
                    let _ = fs::remove_dir(path);
                    return Err(err);
                }
            };
            created.push((path.to_path_buf(), id));
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            if path.is_dir() {
                Ok(())
            } else {
                Err(e)
                    .with_context(|| format!("failed creating parent directory {}", path.display()))
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let Some(p) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
                return Err(e).with_context(|| {
                    format!("failed creating parent directory {}", path.display())
                });
            };
            create_dir_all_tracked(p, created)?;
            match fs::create_dir(path) {
                Ok(()) => {
                    let id = match open_root_dir_nofollow(path).and_then(|d| file_identity(&d)) {
                        Ok(id) => id,
                        Err(err) => {
                            let _ = fs::remove_dir(path);
                            return Err(err);
                        }
                    };
                    created.push((path.to_path_buf(), id));
                    Ok(())
                }
                Err(e2) if e2.kind() == std::io::ErrorKind::AlreadyExists && path.is_dir() => {
                    Ok(())
                }
                Err(e2) => Err(e2).with_context(|| {
                    format!("failed creating parent directory {}", path.display())
                }),
            }
        }
        Err(e) => {
            Err(e).with_context(|| format!("failed creating parent directory {}", path.display()))
        }
    }
}

fn open_file_nofollow_rel(
    root: &File,
    comps: &[std::ffi::OsString],
    rel_display: &str,
    create: bool,
    allow_overwrite: bool,
) -> Result<File> {
    open_file_nofollow_rel_checked(root, comps, rel_display, create, allow_overwrite, None)
}

fn file_identity(f: &File) -> Result<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = f.metadata()?;
        Ok((meta.dev(), meta.ino()))
    }
    #[cfg(windows)]
    {
        let (_, fid) = win_rel::handle_info(f)?;
        Ok(fid)
    }
}

/// Revalidate that the configured output root pathname still resolves (without following a
/// final-component symlink/reparse point) to the exact pinned directory handle identity before
/// publishing staged members. The probe handle is immediately dropped; publication continues to
/// use the original pinned `root_dir` handle exclusively.
fn verify_output_root_matches_pinned(dest_root: &Path, expected_id: (u64, u64)) -> Result<()> {
    #[cfg(unix)]
    let current_dir = unix_open_dir_pin_nofollow(dest_root).with_context(|| {
        format!(
            "security: configured extract root '{}' is no longer accessible before publication",
            dest_root.display()
        )
    })?;
    #[cfg(not(unix))]
    let current_dir = open_root_dir_nofollow(dest_root).with_context(|| {
        format!(
            "security: configured extract root '{}' is no longer accessible before publication",
            dest_root.display()
        )
    })?;
    let current_id = file_identity(&current_dir).with_context(|| {
        format!(
            "security: failed inspecting configured extract root '{}' before publication",
            dest_root.display()
        )
    })?;
    if current_id != expected_id {
        bail!(
            "security: configured extract root '{}' changed identity before publication (expected {:?}, found {:?}); refusing to publish into replaced or relocated root",
            dest_root.display(),
            expected_id,
            current_id
        );
    }
    Ok(())
}

#[cfg(unix)]
fn unix_open_dir_pin_nofollow(dir_path: &Path) -> Result<File> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::FromRawFd;

    let raw_bytes = dir_path.as_os_str().as_bytes();
    let mut end = raw_bytes.len();
    while end > 1 && raw_bytes[end - 1] == b'/' {
        end -= 1;
    }
    let c_path = CString::new(&raw_bytes[..end]).context("directory path contains NUL byte")?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd >= 0 {
        return Ok(unsafe { File::from_raw_fd(fd) });
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ELOOP) {
        bail!(
            "security: refused symlink directory '{}'",
            dir_path.display()
        );
    }
    #[cfg(target_os = "linux")]
    if err.raw_os_error() == Some(libc::EACCES) {
        let opath_fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if opath_fd >= 0 {
            return Ok(unsafe { File::from_raw_fd(opath_fd) });
        }
        let opath_err = std::io::Error::last_os_error();
        if opath_err.raw_os_error() == Some(libc::ELOOP) {
            bail!(
                "security: refused symlink directory '{}'",
                dir_path.display()
            );
        }
        return Err(opath_err)
            .with_context(|| format!("failed pinning directory {}", dir_path.display()));
    }
    Err(err).with_context(|| format!("failed opening directory {}", dir_path.display()))
}

#[cfg(unix)]
fn unix_open_root_dir_nofollow(dest_root: &Path) -> Result<File> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::FromRawFd;

    let raw_bytes = dest_root.as_os_str().as_bytes();
    let mut end = raw_bytes.len();
    while end > 1 && raw_bytes[end - 1] == b'/' {
        end -= 1;
    }
    let c_path = CString::new(&raw_bytes[..end]).context("destination root contains NUL byte")?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ELOOP) {
            bail!(
                "security: refused symlink extract root '{}'",
                dest_root.display()
            );
        }
        return Err(err)
            .with_context(|| format!("failed opening extract root {}", dest_root.display()));
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(unix)]
pub(crate) fn unix_open_newly_created_dir_0700(
    parent_fd: libc::c_int,
    c_name: &std::ffi::CString,
    display: &str,
) -> Result<File> {
    #[allow(unused_imports)]
    use std::ffi::CString;
    use std::os::unix::io::{AsRawFd, FromRawFd};

    let caller_uid = unsafe { libc::geteuid() };

    #[cfg(target_os = "linux")]
    {
        let opath_fd = unsafe {
            libc::openat(
                parent_fd,
                c_name.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if opath_fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ELOOP) {
                bail!("security: refused symlink directory '{}'", display);
            }
            return Err(err)
                .with_context(|| format!("failed pinning newly created directory '{}'", display));
        }
        let opath_f = unsafe { File::from_raw_fd(opath_fd) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(opath_f.as_raw_fd(), &mut st) } != 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!("failed inspecting newly created directory '{}'", display)
            });
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR || st.st_uid != caller_uid {
            bail!(
                "security: newly created directory '{}' has unexpected type/owner",
                display
            );
        }
        let expected_id = (st.st_dev as u64, st.st_ino as u64);
        // Preserve any kernel-inherited S_ISGID bit from a setgid destination parent while keeping
        // staging access permissions restricted to 0700 so created children inherit the destination group.
        let stage_mode = 0o700 | (st.st_mode & libc::S_ISGID);
        let proc_path = CString::new(format!("/proc/self/fd/{}", opath_f.as_raw_fd())).unwrap();
        let chmod_rc = unsafe { libc::chmod(proc_path.as_ptr(), stage_mode) };
        let used_proc_fd = if chmod_rc == 0 {
            true
        } else {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                let mut cur_st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe {
                    libc::fstatat(
                        parent_fd,
                        c_name.as_ptr(),
                        &mut cur_st,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                } != 0
                    || (cur_st.st_mode & libc::S_IFMT) != libc::S_IFDIR
                    || (cur_st.st_dev as u64, cur_st.st_ino as u64) != expected_id
                {
                    bail!(
                        "security: newly created directory '{}' changed before chmod",
                        display
                    );
                }
                if unsafe { libc::fchmodat(parent_fd, c_name.as_ptr(), stage_mode, 0) } != 0 {
                    return Err(std::io::Error::last_os_error()).with_context(|| {
                        format!(
                            "failed enforcing private 0700 permissions on newly created directory '{}'",
                            display
                        )
                    });
                }
                false
            } else {
                return Err(err).with_context(|| {
                    format!(
                        "failed enforcing private 0700 permissions on newly created directory '{}'",
                        display
                    )
                });
            }
        };
        let rd_fd = if used_proc_fd {
            unsafe {
                libc::open(
                    proc_path.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            }
        } else {
            unsafe {
                libc::openat(
                    parent_fd,
                    c_name.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            }
        };
        if rd_fd < 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("failed opening newly created directory '{}'", display));
        }
        let dir_f = unsafe { File::from_raw_fd(rd_fd) };
        let mut rd_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(dir_f.as_raw_fd(), &mut rd_st) } != 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!("failed verifying newly created directory '{}'", display)
            });
        }
        if (rd_st.st_mode & libc::S_IFMT) != libc::S_IFDIR
            || (rd_st.st_dev as u64, rd_st.st_ino as u64) != expected_id
            || rd_st.st_uid != caller_uid
        {
            bail!(
                "security: newly created directory '{}' changed during open",
                display
            );
        }
        if (rd_st.st_mode & 0o777) != 0o700 {
            bail!(
                "failed verifying private 0700 permissions on newly created directory '{}' (got {:04o})",
                display,
                rd_st.st_mode & 0o777
            );
        }
        Ok(dir_f)
    }

    #[cfg(not(target_os = "linux"))]
    {
        if unsafe { libc::fchmodat(parent_fd, c_name.as_ptr(), 0o700, libc::AT_SYMLINK_NOFOLLOW) }
            != 0
        {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ELOOP) {
                bail!("security: refused symlink directory '{}'", display);
            }
            return Err(err).with_context(|| {
                format!(
                    "failed enforcing private 0700 permissions on newly created directory '{}'",
                    display
                )
            });
        }
        let rd_fd = unsafe {
            libc::openat(
                parent_fd,
                c_name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if rd_fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ELOOP) {
                bail!("security: refused symlink directory '{}'", display);
            }
            return Err(err)
                .with_context(|| format!("failed opening newly created directory '{}'", display));
        }
        let dir_f = unsafe { File::from_raw_fd(rd_fd) };
        let mut rd_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(dir_f.as_raw_fd(), &mut rd_st) } != 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!("failed verifying newly created directory '{}'", display)
            });
        }
        if (rd_st.st_mode & libc::S_IFMT) != libc::S_IFDIR || rd_st.st_uid != caller_uid {
            bail!(
                "security: newly created directory '{}' has unexpected type/owner",
                display
            );
        }
        if (rd_st.st_mode & 0o777) != 0o700 {
            bail!(
                "failed verifying private 0700 permissions on newly created directory '{}' (got {:04o})",
                display,
                rd_st.st_mode & 0o777
            );
        }
        Ok(dir_f)
    }
}

#[cfg(unix)]
fn unix_restore_staging_0600_verified(
    dir_fd: libc::c_int,
    tmp_cstr: &std::ffi::CString,
    expected_id: (u64, u64),
    rel_display: &str,
) -> Result<()> {
    #[allow(unused_imports)]
    use std::ffi::CString;
    use std::os::unix::io::{AsRawFd, FromRawFd};

    #[cfg(target_os = "linux")]
    {
        let opath_fd = unsafe {
            libc::openat(
                dir_fd,
                tmp_cstr.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if opath_fd < 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed pinning rolled-back staged file for '{}'",
                    rel_display
                )
            });
        }
        let opath_f = unsafe { File::from_raw_fd(opath_fd) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(opath_f.as_raw_fd(), &mut st) } != 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed inspecting rolled-back staged file for '{}'",
                    rel_display
                )
            });
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG
            || (st.st_dev as u64, st.st_ino as u64) != expected_id
        {
            bail!(
                "security: rolled-back staged file for '{}' changed before restoring 0600 mode",
                rel_display
            );
        }
        let proc_path = CString::new(format!("/proc/self/fd/{}", opath_f.as_raw_fd())).unwrap();
        let chmod_rc = unsafe { libc::chmod(proc_path.as_ptr(), 0o600) };
        let used_proc = if chmod_rc == 0 {
            true
        } else {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                let mut cur_st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe {
                    libc::fstatat(
                        dir_fd,
                        tmp_cstr.as_ptr(),
                        &mut cur_st,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                } != 0
                    || (cur_st.st_mode & libc::S_IFMT) != libc::S_IFREG
                    || (cur_st.st_dev as u64, cur_st.st_ino as u64) != expected_id
                {
                    bail!(
                        "security: rolled-back staged file for '{}' changed before fchmodat",
                        rel_display
                    );
                }
                if unsafe { libc::fchmodat(dir_fd, tmp_cstr.as_ptr(), 0o600, 0) } != 0 {
                    return Err(std::io::Error::last_os_error()).with_context(|| {
                        format!(
                            "failed restoring 0600 mode on rolled-back '{}'",
                            rel_display
                        )
                    });
                }
                false
            } else {
                return Err(err).with_context(|| {
                    format!(
                        "failed restoring 0600 mode on rolled-back '{}'",
                        rel_display
                    )
                });
            }
        };
        let rd_fd = if used_proc {
            unsafe {
                libc::open(
                    proc_path.as_ptr(),
                    libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK,
                )
            }
        } else {
            unsafe {
                libc::openat(
                    dir_fd,
                    tmp_cstr.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                )
            }
        };
        if rd_fd < 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed reopening rolled-back staged file for '{}'",
                    rel_display
                )
            });
        }
        let rd_f = unsafe { File::from_raw_fd(rd_fd) };
        let key = c"system.posix_acl_access";
        let rm_rc = unsafe { libc::fremovexattr(rd_f.as_raw_fd(), key.as_ptr()) };
        if rm_rc != 0 {
            let err = std::io::Error::last_os_error();
            if !matches!(
                err.raw_os_error(),
                Some(libc::ENODATA | libc::EOPNOTSUPP | libc::ENOSYS)
            ) {
                return Err(err).with_context(|| {
                    format!("failed clearing POSIX ACL on rolled-back '{}'", rel_display)
                });
            }
        }
        let mut rd_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(rd_f.as_raw_fd(), &mut rd_st) } != 0
            || (rd_st.st_mode & libc::S_IFMT) != libc::S_IFREG
            || (rd_st.st_dev as u64, rd_st.st_ino as u64) != expected_id
            || (rd_st.st_mode & 0o777) != 0o600
        {
            bail!(
                "failed verifying restored 0600 staging mode on rolled-back '{}'",
                rel_display
            );
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    {
        let mut cur_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                dir_fd,
                tmp_cstr.as_ptr(),
                &mut cur_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
            || (cur_st.st_mode & libc::S_IFMT) != libc::S_IFREG
            || (cur_st.st_dev as u64, cur_st.st_ino as u64) != expected_id
        {
            bail!(
                "security: rolled-back staged file for '{}' changed before restoring 0600 mode",
                rel_display
            );
        }
        if unsafe { libc::fchmodat(dir_fd, tmp_cstr.as_ptr(), 0o600, libc::AT_SYMLINK_NOFOLLOW) }
            != 0
        {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed restoring 0600 mode on rolled-back '{}'",
                    rel_display
                )
            });
        }
        let rd_fd = unsafe {
            libc::openat(
                dir_fd,
                tmp_cstr.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if rd_fd < 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed reopening rolled-back staged file for '{}'",
                    rel_display
                )
            });
        }
        let rd_f = unsafe { File::from_raw_fd(rd_fd) };
        let mut rd_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(rd_f.as_raw_fd(), &mut rd_st) } != 0
            || (rd_st.st_mode & libc::S_IFMT) != libc::S_IFREG
            || (rd_st.st_dev as u64, rd_st.st_ino as u64) != expected_id
            || (rd_st.st_mode & 0o777) != 0o600
        {
            bail!(
                "failed verifying restored 0600 staging mode on rolled-back '{}'",
                rel_display
            );
        }
        Ok(())
    }
}

#[cfg(unix)]
fn unix_open_dir_comp_nofollow_track(
    parent: &File,
    name: &std::ffi::OsStr,
    create: bool,
) -> Result<(File, bool)> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};

    let c_name = CString::new(name.as_bytes()).context("path component contains NUL byte")?;
    let mut created_dir = false;
    if create {
        // Verify parent control before creating any archive member directory (matching file staging),
        // so an uncontrolled/world-writable destination fails closed without leaving directories behind.
        unix_verify_dir_controlled_by_caller(parent.as_raw_fd(), &name.to_string_lossy())?;
        // Create newly extracted subdirectories with private 0700 working permissions so restrictive
        // process umasks (e.g. 0222 or 0477) cannot block staging files before `commit()` restores
        // their final permissions. Existing directories (EEXIST) are left completely untouched.
        let mr = unsafe { libc::mkdirat(parent.as_raw_fd(), c_name.as_ptr(), 0o700) };
        if mr == 0 {
            created_dir = true;
        } else {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EEXIST) {
                return Err(err).with_context(|| {
                    format!("failed creating directory '{}'", name.to_string_lossy())
                });
            }
        }
    }
    if created_dir {
        let name_lossy = name.to_string_lossy();
        match unix_open_newly_created_dir_0700(parent.as_raw_fd(), &c_name, &name_lossy) {
            Ok(dir_f) => return Ok((dir_f, true)),
            Err(err) => {
                unsafe {
                    libc::unlinkat(parent.as_raw_fd(), c_name.as_ptr(), libc::AT_REMOVEDIR);
                }
                return Err(err);
            }
        }
    }
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ELOOP) {
            bail!(
                "security: refused symlink directory component '{}' during unpack",
                name.to_string_lossy()
            );
        }
        return Err(err)
            .with_context(|| format!("failed opening directory '{}'", name.to_string_lossy()));
    }
    Ok((unsafe { File::from_raw_fd(fd) }, false))
}

#[cfg(unix)]
pub(crate) fn unix_process_umask() -> libc::mode_t {
    #[cfg(target_os = "linux")]
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Umask:")
                && let Ok(val) = u32::from_str_radix(rest.trim(), 8)
            {
                return (val & 0o777) as libc::mode_t;
            }
        }
    }
    static UMASK_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = UMASK_LOCK.lock().unwrap();
    unsafe {
        let cur = libc::umask(0o077);
        libc::umask(cur);
        cur & 0o777
    }
}

#[cfg(unix)]
pub(crate) fn unix_capture_file_restrictions(
    file: &File,
    rel_display: &str,
) -> Result<UnixDestRestrictions> {
    use std::os::unix::io::AsRawFd;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(file.as_raw_fd(), &mut st) } != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("failed inspecting destination '{}'", rel_display));
    }
    #[cfg(target_os = "linux")]
    let acl = linux_read_posix_acl(file.as_raw_fd(), rel_display)?;
    #[cfg(target_os = "macos")]
    let acl = macos_acl::read_extended_acl(file.as_raw_fd(), rel_display)?;
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let acl: Option<Vec<u8>> = None;
    Ok(UnixDestRestrictions {
        uid: st.st_uid,
        gid: st.st_gid,
        mode: (st.st_mode & 0o777) as libc::mode_t,
        acl,
    })
}

#[cfg(unix)]
fn unix_group_is_private_to_caller(gid: libc::gid_t, euid: libc::uid_t) -> bool {
    let egid = unsafe { libc::getegid() };
    if gid != egid {
        return false;
    }
    let mut pwd = unsafe { std::mem::zeroed::<libc::passwd>() };
    let mut pw_buf = vec![0u8; 4096];
    let mut pw_res: *mut libc::passwd = std::ptr::null_mut();
    let pw_rc = unsafe {
        libc::getpwuid_r(
            euid,
            &mut pwd,
            pw_buf.as_mut_ptr().cast::<libc::c_char>(),
            pw_buf.len(),
            &mut pw_res,
        )
    };
    if pw_rc != 0 || pw_res.is_null() || pwd.pw_name.is_null() {
        return false;
    }
    let caller_name = unsafe { std::ffi::CStr::from_ptr(pwd.pw_name).to_bytes().to_vec() };

    let mut grp = unsafe { std::mem::zeroed::<libc::group>() };
    let mut gr_buf = vec![0u8; 8192];
    let mut gr_res: *mut libc::group = std::ptr::null_mut();
    let gr_rc = unsafe {
        libc::getgrgid_r(
            gid,
            &mut grp,
            gr_buf.as_mut_ptr().cast::<libc::c_char>(),
            gr_buf.len(),
            &mut gr_res,
        )
    };
    if gr_rc != 0 || gr_res.is_null() || grp.gr_name.is_null() {
        return false;
    }
    // Require a user-private group whose name matches the caller's username (rejects shared groups like `users`/`staff`).
    let grp_name = unsafe { std::ffi::CStr::from_ptr(grp.gr_name).to_bytes() };
    if grp_name != caller_name.as_slice() {
        return false;
    }
    if !grp.gr_mem.is_null() {
        let mut idx = 0usize;
        loop {
            let member_ptr = unsafe { *grp.gr_mem.add(idx) };
            if member_ptr.is_null() {
                break;
            }
            let member = unsafe { std::ffi::CStr::from_ptr(member_ptr).to_bytes() };
            if member != caller_name.as_slice() {
                return false;
            }
            idx += 1;
        }
    }

    // Also verify no other account in the passwd database uses `gid` as its primary group (`pw_gid`).
    // `getgrgid_r` omits primary-group members from `gr_mem`.
    struct EndPwEntGuard;
    impl Drop for EndPwEntGuard {
        fn drop(&mut self) {
            unsafe {
                libc::endpwent();
            }
        }
    }
    static PWENT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _pw_lock = PWENT_LOCK.lock().unwrap();
    unsafe {
        libc::setpwent();
    }
    let _end_guard = EndPwEntGuard;
    const MAX_PWENT_SCAN: usize = 65_536;
    let mut scanned = 0usize;
    let mut saw_caller = false;
    loop {
        let ent = unsafe { libc::getpwent() };
        if ent.is_null() {
            break;
        }
        scanned += 1;
        if scanned > MAX_PWENT_SCAN {
            return false;
        }
        let ent_ref = unsafe { &*ent };
        if ent_ref.pw_uid == euid {
            saw_caller = true;
        } else if ent_ref.pw_gid == gid {
            return false;
        }
    }
    saw_caller
}

/// Ensure a Unix extraction parent directory cannot be modified by other unprivileged principals
/// (closes CWE-367 races across overwrite verification/publication and rollback cleanup).
#[cfg(unix)]
pub(crate) fn unix_verify_dir_controlled_by_caller(dir_fd: libc::c_int, label: &str) -> Result<()> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(dir_fd, &mut st) } != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("failed inspecting directory for '{}'", label));
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        bail!("security: parent for '{}' is not a directory", label);
    }
    let mode = st.st_mode & 0o777;
    if (mode & 0o002) != 0 {
        bail!(
            "security: refusing unpack/overwrite in world-writable directory for '{}' (mode {:04o}); extract into a private directory",
            label,
            mode
        );
    }
    let euid = unsafe { libc::geteuid() };
    if st.st_uid != euid {
        bail!(
            "security: refusing unpack/overwrite in directory owned by uid {} (caller uid {}) for '{}'",
            st.st_uid,
            euid,
            label
        );
    }
    if (mode & 0o020) != 0 && !unix_group_is_private_to_caller(st.st_gid, euid) {
        bail!(
            "security: refusing unpack/overwrite in shared group-writable directory for '{}' (gid {}, mode {:04o}); extract into a private directory",
            label,
            st.st_gid,
            mode
        );
    }
    #[cfg(target_os = "linux")]
    linux_verify_dir_posix_acl_private_to_caller(dir_fd, st.st_gid, euid, label)?;
    #[cfg(target_os = "macos")]
    macos_acl::verify_dir_acl_private_to_caller(dir_fd, label)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn linux_verify_dir_posix_acl_private_to_caller(
    dir_fd: libc::c_int,
    dir_gid: libc::gid_t,
    euid: libc::uid_t,
    label: &str,
) -> Result<()> {
    const POSIX_ACL_XATTR_VERSION: u32 = 2;
    const ACL_USER_OBJ: u16 = 0x01;
    const ACL_USER: u16 = 0x02;
    const ACL_GROUP_OBJ: u16 = 0x04;
    const ACL_GROUP: u16 = 0x08;
    const ACL_MASK: u16 = 0x10;
    const ACL_OTHER: u16 = 0x20;

    let Some(acl) = linux_read_posix_acl(dir_fd, label)? else {
        return Ok(());
    };
    if acl.len() < 4 || !(acl.len() - 4).is_multiple_of(8) {
        bail!(
            "security: corrupted Linux POSIX ACL on directory for '{}' (len={})",
            label,
            acl.len()
        );
    }
    let version = u32::from_le_bytes([acl[0], acl[1], acl[2], acl[3]]);
    if version != POSIX_ACL_XATTR_VERSION {
        bail!(
            "security: unsupported Linux POSIX ACL version {} on directory for '{}'",
            version,
            label
        );
    }
    let count = (acl.len() - 4) / 8;
    let mut entries = Vec::with_capacity(count);
    let mut mask_perm: Option<u16> = None;
    for i in 0..count {
        let base = 4 + i * 8;
        let tag = u16::from_le_bytes([acl[base], acl[base + 1]]);
        let perm = u16::from_le_bytes([acl[base + 2], acl[base + 3]]);
        let id = u32::from_le_bytes([acl[base + 4], acl[base + 5], acl[base + 6], acl[base + 7]]);
        if tag == ACL_MASK {
            mask_perm = Some(perm);
        }
        entries.push((tag, perm, id));
    }
    let eff_mask = mask_perm.unwrap_or(0o7);
    for (tag, perm, id) in entries {
        match tag {
            ACL_USER_OBJ | ACL_MASK => {}
            ACL_USER => {
                if id != euid && (perm & eff_mask & 0o2) != 0 {
                    bail!(
                        "security: refusing unpack/overwrite in directory with POSIX ACL granting write access to uid {} (caller uid {}) for '{}'",
                        id,
                        euid,
                        label
                    );
                }
            }
            ACL_GROUP_OBJ => {
                if (perm & eff_mask & 0o2) != 0 && !unix_group_is_private_to_caller(dir_gid, euid) {
                    bail!(
                        "security: refusing unpack/overwrite in directory with POSIX ACL granting write access to shared group {} for '{}'",
                        dir_gid,
                        label
                    );
                }
            }
            ACL_GROUP => {
                if (perm & eff_mask & 0o2) != 0 && !unix_group_is_private_to_caller(id, euid) {
                    bail!(
                        "security: refusing unpack/overwrite in directory with POSIX ACL granting write access to shared group {} for '{}'",
                        id,
                        label
                    );
                }
            }
            ACL_OTHER => {
                if (perm & 0o2) != 0 {
                    bail!(
                        "security: refusing unpack/overwrite in directory with POSIX ACL granting world write access for '{}'",
                        label
                    );
                }
            }
            other => {
                bail!(
                    "security: refusing unpack/overwrite in directory with unrecognized POSIX ACL tag 0x{:04x} for '{}'",
                    other,
                    label
                );
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn unix_unlink_file_rel_checked(
    root: &File,
    comps: &[std::ffi::OsString],
    expected_id: (u64, u64),
) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::AsRawFd;

    let Some((last, parents)) = comps.split_last() else {
        return;
    };
    let mut cur: Option<File> = None;
    for dir_comp in parents {
        let parent_ref = cur.as_ref().unwrap_or(root);
        let Ok((next, _)) = unix_open_dir_comp_nofollow_track(parent_ref, dir_comp, false) else {
            return;
        };
        cur = Some(next);
    }
    let parent_ref = cur.as_ref().unwrap_or(root);
    if unix_verify_dir_controlled_by_caller(parent_ref.as_raw_fd(), "rollback").is_err() {
        return;
    }
    if let Ok(c_name) = CString::new(last.as_bytes()) {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                parent_ref.as_raw_fd(),
                c_name.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } == 0
            && (st.st_mode & libc::S_IFMT) == libc::S_IFREG
            && (st.st_dev as u64, st.st_ino as u64) == expected_id
        {
            unsafe {
                libc::unlinkat(parent_ref.as_raw_fd(), c_name.as_ptr(), 0);
            }
        }
    }
}

#[cfg(unix)]
fn unix_remove_empty_dir_rel_checked(
    root: &File,
    comps: &[std::ffi::OsString],
    expected_id: (u64, u64),
) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::AsRawFd;

    let Some((last, parents)) = comps.split_last() else {
        return;
    };
    let mut cur: Option<File> = None;
    for dir_comp in parents {
        let parent_ref = cur.as_ref().unwrap_or(root);
        let Ok((next, _)) = unix_open_dir_comp_nofollow_track(parent_ref, dir_comp, false) else {
            return;
        };
        cur = Some(next);
    }
    let parent_ref = cur.as_ref().unwrap_or(root);
    if unix_verify_dir_controlled_by_caller(parent_ref.as_raw_fd(), "rollback").is_err() {
        return;
    }
    let Ok(c_name) = CString::new(last.as_bytes()) else {
        return;
    };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            parent_ref.as_raw_fd(),
            c_name.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } == 0
        && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
        && (st.st_dev as u64, st.st_ino as u64) == expected_id
    {
        unsafe {
            libc::unlinkat(parent_ref.as_raw_fd(), c_name.as_ptr(), libc::AT_REMOVEDIR);
        }
    }
}

#[cfg(unix)]
fn unix_remove_dest_root_checked(dest_root: &Path, expected_id: (u64, u64)) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};

    let Some(name) = dest_root.file_name() else {
        return;
    };
    let parent_path = dest_root
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let Ok(c_parent) = CString::new(parent_path.as_os_str().as_bytes()) else {
        return;
    };
    let Ok(c_name) = CString::new(name.as_bytes()) else {
        return;
    };
    let pfd = unsafe {
        libc::open(
            c_parent.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if pfd < 0 {
        return;
    }
    let parent_f = unsafe { File::from_raw_fd(pfd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            parent_f.as_raw_fd(),
            c_name.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } == 0
        && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
        && (st.st_dev as u64, st.st_ino as u64) == expected_id
    {
        unsafe {
            libc::unlinkat(parent_f.as_raw_fd(), c_name.as_ptr(), libc::AT_REMOVEDIR);
        }
    }
}

#[cfg(target_os = "linux")]
fn linux_read_posix_acl_xattr(
    fd: std::os::unix::io::RawFd,
    key: &std::ffi::CStr,
    rel_display: &str,
) -> Result<Option<Vec<u8>>> {
    let mut stack_buf = [0u8; 4096];
    let rc = unsafe {
        libc::fgetxattr(
            fd,
            key.as_ptr(),
            stack_buf.as_mut_ptr().cast::<libc::c_void>(),
            stack_buf.len(),
        )
    };
    if rc >= 0 {
        // Copy only the actual ACL length so staged overwrites do not retain 4 KiB per small ACL.
        return Ok(Some(stack_buf[..rc as usize].to_vec()));
    }
    let err = std::io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::EBADF) => {
            // `O_PATH` directory handles (e.g. `0300` directories opened without `O_RDONLY`)
            // do not support `fgetxattr`, but `/proc/self/fd/{fd}` resolves the pinned inode safely.
            let proc_path = std::ffi::CString::new(format!("/proc/self/fd/{}", fd))
                .context("invalid proc fd path")?;
            linux_read_posix_acl_xattr_by_path(&proc_path, key, rel_display)
        }
        Some(libc::ENODATA | libc::EOPNOTSUPP | libc::ENOSYS) => Ok(None),
        Some(libc::ERANGE) => {
            let need = unsafe { libc::fgetxattr(fd, key.as_ptr(), std::ptr::null_mut(), 0) };
            if need < 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("failed reading ACL on {}", rel_display));
            }
            let mut large = vec![0u8; need as usize];
            let rc2 = unsafe {
                libc::fgetxattr(
                    fd,
                    key.as_ptr(),
                    large.as_mut_ptr().cast::<libc::c_void>(),
                    large.len(),
                )
            };
            if rc2 < 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("failed reading ACL on {}", rel_display));
            }
            large.truncate(rc2 as usize);
            large.shrink_to_fit();
            Ok(Some(large))
        }
        _ => Err(err).with_context(|| format!("failed inspecting ACL on {}", rel_display)),
    }
}

#[cfg(target_os = "linux")]
fn linux_read_posix_acl(
    fd: std::os::unix::io::RawFd,
    rel_display: &str,
) -> Result<Option<Vec<u8>>> {
    linux_read_posix_acl_xattr(fd, c"system.posix_acl_access", rel_display)
}

#[cfg(target_os = "linux")]
fn linux_read_posix_default_acl(
    dir_fd: std::os::unix::io::RawFd,
    rel_display: &str,
) -> Result<Option<Vec<u8>>> {
    linux_read_posix_acl_xattr(dir_fd, c"system.posix_acl_default", rel_display)
}

/// Derive the Linux POSIX.1e access ACL and resulting permission bits that direct file creation
/// (`open(..., O_CREAT, create_mode)`) would inherit from `default_acl` (per `acl(5)` and
/// `fs/posix_acl.c:__posix_acl_create_masq`). Umask is ignored when a default ACL is present.
#[cfg(target_os = "linux")]
fn linux_derive_access_acl_from_default(
    default_acl: &[u8],
    create_mode: u16,
    rel_display: &str,
) -> Result<(Vec<u8>, libc::mode_t, bool)> {
    const POSIX_ACL_XATTR_VERSION: u32 = 2;
    const ACL_USER_OBJ: u16 = 0x01;
    const ACL_USER: u16 = 0x02;
    const ACL_GROUP_OBJ: u16 = 0x04;
    const ACL_GROUP: u16 = 0x08;
    const ACL_MASK: u16 = 0x10;
    const ACL_OTHER: u16 = 0x20;

    if default_acl.len() < 4 || !(default_acl.len() - 4).is_multiple_of(8) {
        bail!(
            "corrupted Linux default POSIX ACL on parent of '{}' (len={})",
            rel_display,
            default_acl.len()
        );
    }
    let version = u32::from_le_bytes([
        default_acl[0],
        default_acl[1],
        default_acl[2],
        default_acl[3],
    ]);
    if version != POSIX_ACL_XATTR_VERSION {
        bail!(
            "unsupported Linux default POSIX ACL version {} on parent of '{}'",
            version,
            rel_display
        );
    }
    let count = (default_acl.len() - 4) / 8;
    if count == 0 {
        bail!(
            "empty Linux default POSIX ACL on parent of '{}'",
            rel_display
        );
    }
    let mut entries: Vec<(u16, u16, u32)> = Vec::with_capacity(count);
    let mut has_mask = false;
    let mut has_named = false;
    for i in 0..count {
        let base = 4 + i * 8;
        let tag = u16::from_le_bytes([default_acl[base], default_acl[base + 1]]);
        let perm = u16::from_le_bytes([default_acl[base + 2], default_acl[base + 3]]);
        let id = u32::from_le_bytes([
            default_acl[base + 4],
            default_acl[base + 5],
            default_acl[base + 6],
            default_acl[base + 7],
        ]);
        if tag == ACL_MASK {
            has_mask = true;
        }
        if tag == ACL_USER || tag == ACL_GROUP {
            has_named = true;
        }
        entries.push((tag, perm, id));
    }

    let owner_mask = (create_mode >> 6) & 0o7;
    let group_mask = (create_mode >> 3) & 0o7;
    let other_mask = create_mode & 0o7;
    let mut owner_perm: Option<u16> = None;
    let mut group_bits: Option<u16> = None;
    let mut other_perm: Option<u16> = None;

    let mut out = Vec::with_capacity(default_acl.len());
    out.extend_from_slice(&POSIX_ACL_XATTR_VERSION.to_le_bytes());
    for (tag, perm, id) in entries {
        let new_perm = match tag {
            ACL_USER_OBJ => {
                let p = perm & owner_mask;
                owner_perm = Some(p);
                p
            }
            ACL_MASK => {
                let p = perm & group_mask;
                group_bits = Some(p);
                p
            }
            ACL_GROUP_OBJ => {
                if has_mask {
                    perm
                } else {
                    let p = perm & group_mask;
                    group_bits = Some(p);
                    p
                }
            }
            ACL_OTHER => {
                let p = perm & other_mask;
                other_perm = Some(p);
                p
            }
            ACL_USER | ACL_GROUP => perm,
            _ => bail!(
                "unsupported Linux POSIX ACL entry tag 0x{:04x} on parent of '{}'",
                tag,
                rel_display
            ),
        };
        out.extend_from_slice(&tag.to_le_bytes());
        out.extend_from_slice(&new_perm.to_le_bytes());
        out.extend_from_slice(&id.to_le_bytes());
    }

    let (u, g, o) = match (owner_perm, group_bits, other_perm) {
        (Some(u), Some(g), Some(o)) => (u, g, o),
        _ => bail!(
            "incomplete Linux default POSIX ACL on parent of '{}' (missing base entries)",
            rel_display
        ),
    };
    let expected_mode = (((u as u32) << 6) | ((g as u32) << 3) | (o as u32)) as libc::mode_t;
    let is_extended = has_mask || has_named;
    Ok((out, expected_mode, is_extended))
}

#[cfg(target_os = "linux")]
fn linux_read_posix_acl_xattr_by_path(
    proc_path: &std::ffi::CStr,
    key: &std::ffi::CStr,
    rel_display: &str,
) -> Result<Option<Vec<u8>>> {
    let mut stack_buf = [0u8; 4096];
    let rc = unsafe {
        libc::getxattr(
            proc_path.as_ptr(),
            key.as_ptr(),
            stack_buf.as_mut_ptr().cast::<libc::c_void>(),
            stack_buf.len(),
        )
    };
    if rc >= 0 {
        return Ok(Some(stack_buf[..rc as usize].to_vec()));
    }
    let err = std::io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::ENODATA | libc::EOPNOTSUPP | libc::ENOSYS) => Ok(None),
        Some(libc::ERANGE) => {
            let need = unsafe {
                libc::getxattr(proc_path.as_ptr(), key.as_ptr(), std::ptr::null_mut(), 0)
            };
            if need < 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("failed reading ACL on {}", rel_display));
            }
            let mut large = vec![0u8; need as usize];
            let rc2 = unsafe {
                libc::getxattr(
                    proc_path.as_ptr(),
                    key.as_ptr(),
                    large.as_mut_ptr().cast::<libc::c_void>(),
                    large.len(),
                )
            };
            if rc2 < 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("failed reading ACL on {}", rel_display));
            }
            large.truncate(rc2 as usize);
            large.shrink_to_fit();
            Ok(Some(large))
        }
        _ => Err(err).with_context(|| format!("failed inspecting ACL on {}", rel_display)),
    }
}

/// Apply and verify final directory permissions on Linux using an optional parent default POSIX ACL
/// (mirroring kernel `mkdir(..., 0o777)` inheritance); falls back to umask-derived `0o777 & !umask`
/// ONLY when no parent default ACL applies. Supports both normal `O_RDONLY` handles (`is_opath == false`)
/// and `O_PATH` handles (`is_opath == true`, operating via `/proc/self/fd/{fd}`) so retries keep working
/// even after a restrictive ACL removes owner-read permission.
#[cfg(target_os = "linux")]
pub(crate) fn linux_apply_and_verify_new_dir_permissions(
    parent_default_acl: Option<&[u8]>,
    target_dir: &File,
    is_opath: bool,
    rel_display: &str,
) -> Result<()> {
    use std::ffi::CString;
    use std::os::unix::io::AsRawFd;

    let fd = target_dir.as_raw_fd();
    let proc_path = if is_opath {
        Some(CString::new(format!("/proc/self/fd/{}", fd)).context("invalid proc fd path")?)
    } else {
        None
    };
    if let Some(default_acl) = parent_default_acl {
        let (derived_acl, expected_mode, is_extended) =
            linux_derive_access_acl_from_default(default_acl, 0o777, rel_display)?;
        let key = c"system.posix_acl_access";
        let set_rc = if let Some(ref pp) = proc_path {
            unsafe {
                libc::setxattr(
                    pp.as_ptr(),
                    key.as_ptr(),
                    derived_acl.as_ptr().cast::<libc::c_void>(),
                    derived_acl.len(),
                    0,
                )
            }
        } else {
            unsafe {
                libc::fsetxattr(
                    fd,
                    key.as_ptr(),
                    derived_acl.as_ptr().cast::<libc::c_void>(),
                    derived_acl.len(),
                    0,
                )
            }
        };
        if set_rc != 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed applying inherited Linux default POSIX ACL on directory '{}'",
                    rel_display
                )
            });
        }
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut st) } != 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!("failed verifying final directory mode on '{}'", rel_display)
            });
        }
        if (st.st_mode & 0o777) != expected_mode {
            bail!(
                "refusing final directory mode on '{}': inherited mode mismatch (expected {:04o}, got {:04o})",
                rel_display,
                expected_mode,
                st.st_mode & 0o777
            );
        }
        let actual_acl = if let Some(ref pp) = proc_path {
            linux_read_posix_acl_xattr_by_path(pp, key, rel_display)?
        } else {
            linux_read_posix_acl(fd, rel_display)?
        };
        let acl_ok = if is_extended {
            actual_acl.as_deref() == Some(derived_acl.as_slice())
        } else {
            actual_acl.is_none() || actual_acl.as_deref() == Some(derived_acl.as_slice())
        };
        if !acl_ok {
            bail!(
                "refusing final directory mode on '{}': inherited Linux POSIX ACL verification mismatch",
                rel_display
            );
        }
        return Ok(());
    }

    let key = c"system.posix_acl_access";
    let rm_rc = if let Some(ref pp) = proc_path {
        unsafe { libc::removexattr(pp.as_ptr(), key.as_ptr()) }
    } else {
        unsafe { libc::fremovexattr(fd, key.as_ptr()) }
    };
    if rm_rc != 0 {
        let err = std::io::Error::last_os_error();
        if !matches!(
            err.raw_os_error(),
            Some(libc::ENODATA | libc::EOPNOTSUPP | libc::ENOSYS)
        ) {
            return Err(err).with_context(|| {
                format!(
                    "failed clearing stale POSIX ACL on directory '{}'",
                    rel_display
                )
            });
        }
    }
    let mut cur_st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut cur_st) } != 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| {
            format!(
                "failed inspecting directory '{}' before applying final mode",
                rel_display
            )
        });
    }
    let inherited_setgid = cur_st.st_mode & libc::S_ISGID;
    let final_mode = (0o777 & !unix_process_umask()) | inherited_setgid;
    let chmod_rc = if let Some(ref pp) = proc_path {
        unsafe { libc::chmod(pp.as_ptr(), final_mode) }
    } else {
        unsafe { libc::fchmod(fd, final_mode) }
    };
    if chmod_rc != 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| {
            format!(
                "failed restoring final permissions on newly created extract root '{}'",
                rel_display
            )
        });
    }
    Ok(())
}

/// Apply and verify the exact permissions (including any inherited Linux default POSIX ACL)
/// that a newly created regular file (`0o666`) would receive in `parent_dir_fd`.
#[cfg(target_os = "linux")]
pub(crate) fn linux_apply_and_verify_new_file_permissions(
    parent_dir_fd: std::os::unix::io::RawFd,
    target_file: &File,
    rel_display: &str,
) -> Result<()> {
    use std::os::unix::io::AsRawFd;

    let fd = target_file.as_raw_fd();
    if let Some(default_acl) = linux_read_posix_default_acl(parent_dir_fd, rel_display)? {
        let (derived_acl, expected_mode, is_extended) =
            linux_derive_access_acl_from_default(&default_acl, 0o666, rel_display)?;
        let key = c"system.posix_acl_access";
        if unsafe {
            libc::fsetxattr(
                fd,
                key.as_ptr(),
                derived_acl.as_ptr().cast::<libc::c_void>(),
                derived_acl.len(),
                0,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed applying inherited Linux default POSIX ACL on '{}'",
                    rel_display
                )
            });
        }
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut st) } != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("failed verifying final mode on '{}'", rel_display));
        }
        if (st.st_mode & 0o777) != expected_mode {
            bail!(
                "refusing to publish '{}': inherited mode verification mismatch (expected {:04o}, got {:04o})",
                rel_display,
                expected_mode,
                st.st_mode & 0o777
            );
        }
        let actual_acl = linux_read_posix_acl(fd, rel_display)?;
        let acl_ok = if is_extended {
            actual_acl.as_deref() == Some(derived_acl.as_slice())
        } else {
            actual_acl.is_none() || actual_acl.as_deref() == Some(derived_acl.as_slice())
        };
        if !acl_ok {
            bail!(
                "refusing to publish '{}': inherited Linux POSIX ACL verification mismatch",
                rel_display
            );
        }
        return Ok(());
    }

    // No parent default ACL: clear any stale access ACL and apply ordinary umask-derived mode.
    let key = c"system.posix_acl_access";
    let rm_rc = unsafe { libc::fremovexattr(fd, key.as_ptr()) };
    if rm_rc != 0 {
        let err = std::io::Error::last_os_error();
        if !matches!(
            err.raw_os_error(),
            Some(libc::ENODATA | libc::EOPNOTSUPP | libc::ENOSYS)
        ) {
            return Err(err)
                .with_context(|| format!("failed clearing stale POSIX ACL on '{}'", rel_display));
        }
    }
    let final_mode = 0o666 & !unix_process_umask();
    if unsafe { libc::fchmod(fd, final_mode) } != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("failed setting final mode on '{}'", rel_display));
    }
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("failed verifying final mode on '{}'", rel_display));
    }
    if (st.st_mode & 0o777) != final_mode {
        bail!(
            "refusing to publish '{}': final mode verification mismatch (expected {:04o}, got {:04o})",
            rel_display,
            final_mode,
            st.st_mode & 0o777
        );
    }
    if linux_read_posix_acl(fd, rel_display)?.is_some() {
        bail!(
            "refusing to publish '{}': unexpected POSIX ACL remained on new file",
            rel_display
        );
    }
    Ok(())
}

#[cfg(target_os = "macos")]
mod macos_acl {
    use anyhow::{Context, Result, bail};
    use std::ffi::CString;

    const ACL_TYPE_EXTENDED: libc::c_int = 0x0000_0100;
    const ACL_FIRST_ENTRY: libc::c_int = 0;
    const ACL_NEXT_ENTRY: libc::c_int = -1;
    const ACL_EXTENDED_ALLOW: libc::c_uint = 1;
    const ACL_EXTENDED_DENY: libc::c_uint = 2;
    const ACL_ENTRY_INHERITED: libc::c_uint = 1 << 4;
    const ACL_ENTRY_FILE_INHERIT: libc::c_uint = 1 << 5;
    const ACL_ENTRY_DIRECTORY_INHERIT: libc::c_uint = 1 << 6;
    const ACL_ENTRY_LIMIT_INHERIT: libc::c_uint = 1 << 7;
    const ACL_ENTRY_ONLY_INHERIT: libc::c_uint = 1 << 8;
    const ACL_ADD_FILE: libc::c_uint = 1 << 2;
    const ACL_DELETE: libc::c_uint = 1 << 4;
    const ACL_ADD_SUBDIRECTORY: libc::c_uint = 1 << 5;
    const ACL_DELETE_CHILD: libc::c_uint = 1 << 6;
    const ACL_WRITE_ATTRIBUTES: libc::c_uint = 1 << 8;
    const ACL_WRITE_EXTATTRIBUTES: libc::c_uint = 1 << 10;
    const ACL_WRITE_SECURITY: libc::c_uint = 1 << 12;
    const ACL_CHANGE_OWNER: libc::c_uint = 1 << 13;

    unsafe extern "C" {
        fn acl_get_fd_np(fd: libc::c_int, acl_type: libc::c_int) -> *mut libc::c_void;
        fn acl_set_fd_np(
            fd: libc::c_int,
            acl: *mut libc::c_void,
            acl_type: libc::c_int,
        ) -> libc::c_int;
        fn acl_to_text(acl: *mut libc::c_void, len_p: *mut libc::ssize_t) -> *mut libc::c_char;
        fn acl_from_text(buf_p: *const libc::c_char) -> *mut libc::c_void;
        fn acl_init(count: libc::c_int) -> *mut libc::c_void;
        fn acl_free(obj_p: *mut libc::c_void) -> libc::c_int;
        fn acl_get_entry(
            acl: *mut libc::c_void,
            entry_id: libc::c_int,
            entry_p: *mut *mut libc::c_void,
        ) -> libc::c_int;
        fn acl_get_tag_type(
            entry_d: *mut libc::c_void,
            tag_type_p: *mut libc::c_uint,
        ) -> libc::c_int;
        fn acl_get_permset(
            entry_d: *mut libc::c_void,
            permset_p: *mut *mut libc::c_void,
        ) -> libc::c_int;
        fn acl_get_perm_np(permset_d: *mut libc::c_void, perm: libc::c_uint) -> libc::c_int;
        fn acl_create_entry(
            acl_p: *mut *mut libc::c_void,
            entry_p: *mut *mut libc::c_void,
        ) -> libc::c_int;
        fn acl_copy_entry(dest_d: *mut libc::c_void, src_d: *mut libc::c_void) -> libc::c_int;
        fn acl_get_flagset_np(
            obj_p: *mut libc::c_void,
            flagset_p: *mut *mut libc::c_void,
        ) -> libc::c_int;
        fn acl_get_flag_np(flagset_d: *mut libc::c_void, flag: libc::c_uint) -> libc::c_int;
        fn acl_add_flag_np(flagset_d: *mut libc::c_void, flag: libc::c_uint) -> libc::c_int;
        fn acl_delete_flag_np(flagset_d: *mut libc::c_void, flag: libc::c_uint) -> libc::c_int;
    }

    /// Reject macOS extended ACL entries on `dir_fd` that could allow another principal to mutate
    /// directory entries or security metadata (CWE-863 / CWE-367). Pure `deny` ACEs (such as
    /// macOS default `group:everyone deny delete`), `only_inherit` ACEs, and read-only allow ACEs
    /// remain permitted.
    pub fn verify_dir_acl_private_to_caller(dir_fd: libc::c_int, label: &str) -> Result<()> {
        let dir_acl = unsafe { acl_get_fd_np(dir_fd, ACL_TYPE_EXTENDED) };
        if dir_acl.is_null() {
            let err = std::io::Error::last_os_error();
            return match err.raw_os_error() {
                Some(libc::ENOENT | libc::ENOTSUP | libc::EOPNOTSUPP | libc::EINVAL) => Ok(()),
                _ => Err(err).with_context(|| {
                    format!(
                        "security: failed inspecting macOS extended ACL on directory for '{}'",
                        label
                    )
                }),
            };
        }
        let _dir_acl_guard = AclGuard(dir_acl);
        let unsafe_perms = [
            ACL_ADD_FILE,
            ACL_ADD_SUBDIRECTORY,
            ACL_DELETE,
            ACL_DELETE_CHILD,
            ACL_WRITE_ATTRIBUTES,
            ACL_WRITE_EXTATTRIBUTES,
            ACL_WRITE_SECURITY,
            ACL_CHANGE_OWNER,
        ];
        let mut entry_id = ACL_FIRST_ENTRY;
        let mut entry: *mut libc::c_void = std::ptr::null_mut();
        while unsafe { acl_get_entry(dir_acl, entry_id, &mut entry) } == 0 {
            entry_id = ACL_NEXT_ENTRY;
            let mut tag: libc::c_uint = 0;
            if unsafe { acl_get_tag_type(entry, &mut tag) } != 0 {
                return Err(std::io::Error::last_os_error()).with_context(|| {
                    format!(
                        "security: failed reading macOS ACL entry tag on directory for '{}'",
                        label
                    )
                });
            }
            if tag == ACL_EXTENDED_DENY {
                continue;
            }
            if tag != ACL_EXTENDED_ALLOW {
                bail!(
                    "security: refusing unpack/overwrite in directory with unrecognized macOS ACL tag {} for '{}'",
                    tag,
                    label
                );
            }
            let mut flags: *mut libc::c_void = std::ptr::null_mut();
            if unsafe { acl_get_flagset_np(entry, &mut flags) } != 0 {
                return Err(std::io::Error::last_os_error()).with_context(|| {
                    format!(
                        "security: failed reading macOS ACL entry flags on directory for '{}'",
                        label
                    )
                });
            }
            let only_inherit = unsafe { acl_get_flag_np(flags, ACL_ENTRY_ONLY_INHERIT) };
            if only_inherit < 0 {
                return Err(std::io::Error::last_os_error()).with_context(|| {
                    format!(
                        "security: failed inspecting macOS ACL inheritance flags on directory for '{}'",
                        label
                    )
                });
            }
            if only_inherit == 1 {
                continue;
            }
            let mut permset: *mut libc::c_void = std::ptr::null_mut();
            if unsafe { acl_get_permset(entry, &mut permset) } != 0 {
                return Err(std::io::Error::last_os_error()).with_context(|| {
                    format!(
                        "security: failed reading macOS ACL permissions on directory for '{}'",
                        label
                    )
                });
            }
            for &perm in &unsafe_perms {
                let has_perm = unsafe { acl_get_perm_np(permset, perm) };
                if has_perm < 0 {
                    return Err(std::io::Error::last_os_error()).with_context(|| {
                        format!(
                            "security: failed checking macOS ACL permission bit on directory for '{}'",
                            label
                        )
                    });
                }
                if has_perm == 1 {
                    bail!(
                        "security: refusing unpack/overwrite in directory with macOS extended ACL granting directory-modification permission for '{}'; extract into a private directory",
                        label
                    );
                }
            }
        }
        Ok(())
    }

    /// Derive the exact extended ACL a newly created regular file would inherit from `dir_fd`.
    pub fn derive_inherited_file_acl(
        dir_fd: libc::c_int,
        rel_display: &str,
    ) -> Result<Option<Vec<u8>>> {
        let dir_acl = unsafe { acl_get_fd_np(dir_fd, ACL_TYPE_EXTENDED) };
        if dir_acl.is_null() {
            let err = std::io::Error::last_os_error();
            return match err.raw_os_error() {
                Some(libc::ENOENT | libc::ENOTSUP | libc::EOPNOTSUPP | libc::EINVAL) => Ok(None),
                _ => Err(err).with_context(|| {
                    format!("failed inspecting parent macOS ACL for '{}'", rel_display)
                }),
            };
        }
        let _dir_acl_guard = AclGuard(dir_acl);

        let mut out_acl = unsafe { acl_init(0) };
        if out_acl.is_null() {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed initializing inherited macOS ACL for '{}'",
                    rel_display
                )
            });
        }
        let mut inherited_count = 0usize;
        let mut entry_id = ACL_FIRST_ENTRY;
        let mut src_entry: *mut libc::c_void = std::ptr::null_mut();
        while unsafe { acl_get_entry(dir_acl, entry_id, &mut src_entry) } == 0 {
            entry_id = ACL_NEXT_ENTRY;
            let mut src_flags: *mut libc::c_void = std::ptr::null_mut();
            if unsafe { acl_get_flagset_np(src_entry, &mut src_flags) } != 0 {
                unsafe { acl_free(out_acl) };
                return Err(std::io::Error::last_os_error()).with_context(|| {
                    format!(
                        "failed reading parent macOS ACL entry flags for '{}'",
                        rel_display
                    )
                });
            }
            if unsafe { acl_get_flag_np(src_flags, ACL_ENTRY_FILE_INHERIT) } != 1 {
                continue;
            }
            let mut dst_entry: *mut libc::c_void = std::ptr::null_mut();
            if unsafe { acl_create_entry(&mut out_acl, &mut dst_entry) } != 0
                || unsafe { acl_copy_entry(dst_entry, src_entry) } != 0
            {
                unsafe { acl_free(out_acl) };
                return Err(std::io::Error::last_os_error()).with_context(|| {
                    format!(
                        "failed copying inherited macOS ACL entry for '{}'",
                        rel_display
                    )
                });
            }
            let mut dst_flags: *mut libc::c_void = std::ptr::null_mut();
            if unsafe { acl_get_flagset_np(dst_entry, &mut dst_flags) } != 0 {
                unsafe { acl_free(out_acl) };
                return Err(std::io::Error::last_os_error()).with_context(|| {
                    format!(
                        "failed modifying inherited macOS ACL flags for '{}'",
                        rel_display
                    )
                });
            }
            for clear_flag in [
                ACL_ENTRY_FILE_INHERIT,
                ACL_ENTRY_DIRECTORY_INHERIT,
                ACL_ENTRY_LIMIT_INHERIT,
                ACL_ENTRY_ONLY_INHERIT,
            ] {
                let _ = unsafe { acl_delete_flag_np(dst_flags, clear_flag) };
            }
            if unsafe { acl_add_flag_np(dst_flags, ACL_ENTRY_INHERITED) } != 0 {
                unsafe { acl_free(out_acl) };
                return Err(std::io::Error::last_os_error()).with_context(|| {
                    format!(
                        "failed marking inherited macOS ACL entry for '{}'",
                        rel_display
                    )
                });
            }
            inherited_count += 1;
        }
        let _out_guard = AclGuard(out_acl);
        if inherited_count == 0 {
            return Ok(None);
        }
        let mut text_len: libc::ssize_t = 0;
        let text_ptr = unsafe { acl_to_text(out_acl, &mut text_len) };
        if text_ptr.is_null() || text_len < 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed serializing inherited macOS ACL for '{}'",
                    rel_display
                )
            });
        }
        let _text_guard = AclGuard(text_ptr.cast());
        let bytes = unsafe { std::slice::from_raw_parts(text_ptr.cast::<u8>(), text_len as usize) };
        if bytes.is_empty() {
            Ok(None)
        } else {
            Ok(Some(bytes.to_vec()))
        }
    }

    struct AclGuard(*mut libc::c_void);
    impl Drop for AclGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    acl_free(self.0);
                }
            }
        }
    }

    pub fn read_extended_acl(fd: libc::c_int, rel_display: &str) -> Result<Option<Vec<u8>>> {
        let acl = unsafe { acl_get_fd_np(fd, ACL_TYPE_EXTENDED) };
        if acl.is_null() {
            let err = std::io::Error::last_os_error();
            return match err.raw_os_error() {
                Some(libc::ENOENT | libc::ENOTSUP | libc::EOPNOTSUPP | libc::EINVAL) => Ok(None),
                _ => Err(err).with_context(|| {
                    format!(
                        "refusing overwrite of '{}': failed inspecting macOS ACL",
                        rel_display
                    )
                }),
            };
        }
        let _acl_guard = AclGuard(acl);
        let mut text_len: libc::ssize_t = 0;
        let text_ptr = unsafe { acl_to_text(acl, &mut text_len) };
        if text_ptr.is_null() || text_len < 0 {
            return Err(std::io::Error::last_os_error()).with_context(|| {
                format!(
                    "refusing overwrite of '{}': failed serializing macOS ACL",
                    rel_display
                )
            });
        }
        let _text_guard = AclGuard(text_ptr.cast());
        let bytes = unsafe { std::slice::from_raw_parts(text_ptr.cast::<u8>(), text_len as usize) };
        if bytes.is_empty() {
            Ok(None)
        } else {
            Ok(Some(bytes.to_vec()))
        }
    }

    pub fn apply_and_verify_extended_acl(
        fd: libc::c_int,
        dest_acl: Option<&[u8]>,
        rel_display: &str,
    ) -> Result<()> {
        match dest_acl {
            Some(acl_bytes) => {
                let c_acl = CString::new(acl_bytes).with_context(|| {
                    format!(
                        "refusing overwrite of '{}': macOS ACL contains NUL byte",
                        rel_display
                    )
                })?;
                let parsed = unsafe { acl_from_text(c_acl.as_ptr()) };
                if parsed.is_null() {
                    return Err(std::io::Error::last_os_error()).with_context(|| {
                        format!(
                            "refusing overwrite of '{}': failed parsing macOS ACL",
                            rel_display
                        )
                    });
                }
                let _parsed_guard = AclGuard(parsed);
                if unsafe { acl_set_fd_np(fd, parsed, ACL_TYPE_EXTENDED) } != 0 {
                    return Err(std::io::Error::last_os_error()).with_context(|| {
                        format!(
                            "refusing overwrite of '{}': failed applying macOS ACL",
                            rel_display
                        )
                    });
                }
                let actual = read_extended_acl(fd, rel_display)?;
                if actual.as_deref() != Some(acl_bytes) {
                    bail!(
                        "refusing overwrite of '{}': macOS ACL verification mismatch",
                        rel_display
                    );
                }
                Ok(())
            }
            None => {
                if read_extended_acl(fd, rel_display)?.is_some() {
                    let empty = unsafe { acl_init(0) };
                    if empty.is_null() {
                        return Err(std::io::Error::last_os_error()).with_context(|| {
                            format!(
                                "refusing overwrite of '{}': failed clearing inherited macOS ACL",
                                rel_display
                            )
                        });
                    }
                    let _empty_guard = AclGuard(empty);
                    if unsafe { acl_set_fd_np(fd, empty, ACL_TYPE_EXTENDED) } != 0 {
                        return Err(std::io::Error::last_os_error()).with_context(|| {
                            format!(
                                "refusing overwrite of '{}': failed clearing inherited macOS ACL",
                                rel_display
                            )
                        });
                    }
                    if read_extended_acl(fd, rel_display)?.is_some() {
                        bail!(
                            "refusing overwrite of '{}': inherited macOS ACL remained after clearing",
                            rel_display
                        );
                    }
                }
                Ok(())
            }
        }
    }
}

#[cfg(unix)]
pub(crate) fn unix_verify_dest_restrictions(
    file: &File,
    dest_uid: libc::uid_t,
    dest_gid: libc::gid_t,
    dest_mode: libc::mode_t,
    dest_acl: Option<&[u8]>,
    rel_display: &str,
) -> Result<()> {
    use std::os::unix::io::AsRawFd;

    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(file.as_raw_fd(), &mut st) } != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("failed inspecting file restrictions for {}", rel_display));
    }
    if st.st_uid != dest_uid || st.st_gid != dest_gid {
        bail!(
            "refusing overwrite of '{}': ownership verification mismatch (expected {}:{}, got {}:{})",
            rel_display,
            dest_uid,
            dest_gid,
            st.st_uid,
            st.st_gid
        );
    }
    if (st.st_mode & 0o777) != (dest_mode & 0o777) {
        bail!(
            "refusing overwrite of '{}': mode verification mismatch (expected {:04o}, got {:04o})",
            rel_display,
            dest_mode & 0o777,
            st.st_mode & 0o777
        );
    }
    #[cfg(target_os = "linux")]
    {
        let actual_acl = linux_read_posix_acl(file.as_raw_fd(), rel_display)?;
        if actual_acl.as_deref() != dest_acl {
            bail!(
                "refusing overwrite of '{}': POSIX ACL verification mismatch",
                rel_display
            );
        }
    }
    #[cfg(target_os = "macos")]
    {
        let actual_acl = macos_acl::read_extended_acl(file.as_raw_fd(), rel_display)?;
        if actual_acl.as_deref() != dest_acl {
            bail!(
                "refusing overwrite of '{}': macOS ACL verification mismatch",
                rel_display
            );
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let _ = dest_acl;
    Ok(())
}

#[cfg(unix)]
pub(crate) fn unix_preserve_dest_restrictions(
    tmp_f: &File,
    dest_uid: libc::uid_t,
    dest_gid: libc::gid_t,
    dest_mode: libc::mode_t,
    dest_acl: Option<&[u8]>,
    rel_display: &str,
) -> Result<()> {
    use std::os::unix::io::AsRawFd;

    let fstat_fd = |fd: libc::c_int| -> Result<libc::stat> {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut st) } != 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("failed inspecting staged file for {}", rel_display));
        }
        Ok(st)
    };

    let cur_st = fstat_fd(tmp_f.as_raw_fd())?;
    if (cur_st.st_uid != dest_uid || cur_st.st_gid != dest_gid)
        && unsafe { libc::fchown(tmp_f.as_raw_fd(), dest_uid, dest_gid) } != 0
    {
        return Err(std::io::Error::last_os_error()).with_context(|| {
            format!(
                "refusing overwrite of '{}': failed preserving ownership ({}:{})",
                rel_display, dest_uid, dest_gid
            )
        });
    }
    let owned_st = fstat_fd(tmp_f.as_raw_fd())?;
    if owned_st.st_uid != dest_uid || owned_st.st_gid != dest_gid {
        bail!(
            "refusing overwrite of '{}': ownership verification mismatch (expected {}:{}, got {}:{})",
            rel_display,
            dest_uid,
            dest_gid,
            owned_st.st_uid,
            owned_st.st_gid
        );
    }

    // Apply (or clear) the destination ACL BEFORE setting mode bits while the staged file is still
    // private: on Linux, when a POSIX ACL is present, group mode bits map to ACL_MASK (not
    // ACL_GROUP_OBJ), so setting the ACL first prevents any window where `fchmod` widens owning
    // group access before the ACL restricts it.
    #[cfg(target_os = "linux")]
    match dest_acl {
        Some(acl) => {
            let key = c"system.posix_acl_access";
            if unsafe {
                libc::fsetxattr(
                    tmp_f.as_raw_fd(),
                    key.as_ptr(),
                    acl.as_ptr().cast::<libc::c_void>(),
                    acl.len(),
                    0,
                )
            } != 0
            {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("failed preserving POSIX ACL on {}", rel_display));
            }
        }
        None => {
            let key = c"system.posix_acl_access";
            let rc = unsafe { libc::fremovexattr(tmp_f.as_raw_fd(), key.as_ptr()) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if !matches!(
                    err.raw_os_error(),
                    Some(libc::ENODATA | libc::EOPNOTSUPP | libc::ENOSYS)
                ) {
                    return Err(err).with_context(|| {
                        format!("failed clearing inherited ACL on {}", rel_display)
                    });
                }
            }
        }
    }
    #[cfg(target_os = "macos")]
    macos_acl::apply_and_verify_extended_acl(tmp_f.as_raw_fd(), dest_acl, rel_display)?;

    if unsafe { libc::fchmod(tmp_f.as_raw_fd(), dest_mode) } != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("failed preserving permissions on {}", rel_display));
    }

    unix_verify_dest_restrictions(tmp_f, dest_uid, dest_gid, dest_mode, dest_acl, rel_display)
}

#[cfg(unix)]
pub(crate) fn unix_renameat_exchange_between(
    a_dir_fd: libc::c_int,
    a: &std::ffi::CString,
    b_dir_fd: libc::c_int,
    b: &std::ffi::CString,
) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        const RENAME_EXCHANGE: libc::c_uint = 2;
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                a_dir_fd,
                a.as_ptr(),
                b_dir_fd,
                b.as_ptr(),
                RENAME_EXCHANGE,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
    #[cfg(target_os = "macos")]
    {
        const RENAME_SWAP: libc::c_uint = 0x0000_0002;
        unsafe extern "C" {
            fn renameatx_np(
                fromfd: libc::c_int,
                from: *const libc::c_char,
                tofd: libc::c_int,
                to: *const libc::c_char,
                flags: libc::c_uint,
            ) -> libc::c_int;
        }
        let rc = unsafe { renameatx_np(a_dir_fd, a.as_ptr(), b_dir_fd, b.as_ptr(), RENAME_SWAP) };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (a_dir_fd, a, b_dir_fd, b);
        Err(std::io::Error::from_raw_os_error(libc::ENOSYS))
    }
}

#[cfg(unix)]
fn unix_renameat_exchange(
    dir_fd: libc::c_int,
    a: &std::ffi::CString,
    b: &std::ffi::CString,
) -> std::io::Result<()> {
    unix_renameat_exchange_between(dir_fd, a, dir_fd, b)
}

#[cfg(target_os = "macos")]
pub(crate) fn unix_clear_inherited_macos_acl(fd: libc::c_int, rel_display: &str) -> Result<()> {
    macos_acl::apply_and_verify_extended_acl(fd, None, rel_display)
}

#[cfg(target_os = "macos")]
pub(crate) fn unix_capture_macos_inherited_file_acl(
    dest_dir_fd: libc::c_int,
    rel_display: &str,
) -> Result<Option<Vec<u8>>> {
    macos_acl::derive_inherited_file_acl(dest_dir_fd, rel_display)
}

#[cfg(target_os = "macos")]
pub(crate) fn unix_apply_and_verify_macos_acl(
    fd: libc::c_int,
    acl: Option<&[u8]>,
    rel_display: &str,
) -> Result<()> {
    macos_acl::apply_and_verify_extended_acl(fd, acl, rel_display)
}

#[cfg(unix)]
pub(crate) fn unix_renameat_noreplace_between(
    src_dir_fd: libc::c_int,
    src: &std::ffi::CString,
    dst_dir_fd: libc::c_int,
    dst: &std::ffi::CString,
) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        const RENAME_NOREPLACE: libc::c_uint = 1;
        let rc = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                src_dir_fd,
                src.as_ptr(),
                dst_dir_fd,
                dst.as_ptr(),
                RENAME_NOREPLACE,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
    #[cfg(target_os = "macos")]
    {
        const RENAME_EXCL: libc::c_uint = 0x0000_0004;
        unsafe extern "C" {
            fn renameatx_np(
                fromfd: libc::c_int,
                from: *const libc::c_char,
                tofd: libc::c_int,
                to: *const libc::c_char,
                flags: libc::c_uint,
            ) -> libc::c_int;
        }
        let rc = unsafe {
            renameatx_np(
                src_dir_fd,
                src.as_ptr(),
                dst_dir_fd,
                dst.as_ptr(),
                RENAME_EXCL,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (src_dir_fd, src, dst_dir_fd, dst);
        Err(std::io::Error::from_raw_os_error(libc::ENOSYS))
    }
}

#[cfg(unix)]
pub(crate) fn unix_sync_dir_best_effort(dir: &File, label: &str) -> Result<()> {
    match dir.sync_all() {
        Ok(()) => Ok(()),
        #[allow(unreachable_patterns)]
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::EINVAL | libc::EBADF | libc::EROFS | libc::EOPNOTSUPP | libc::ENOTSUP)
            ) =>
        {
            Ok(())
        }
        Err(e) => {
            Err(e).with_context(|| format!("failed syncing parent directory for '{}'", label))
        }
    }
}

#[cfg(unix)]
#[derive(Debug)]
pub(crate) enum UnixNoReplaceOutcome {
    Moved,
    /// Fallback `linkat` created `dst`, but `unlinkat(src)` failed so both directory entries exist.
    LinkedSourceRemains(std::io::Error),
}

#[cfg(unix)]
pub(crate) fn unix_publish_noreplace_between(
    src_dir_fd: libc::c_int,
    src: &std::ffi::CString,
    dst_dir_fd: libc::c_int,
    dst: &std::ffi::CString,
) -> std::io::Result<UnixNoReplaceOutcome> {
    match unix_renameat_noreplace_between(src_dir_fd, src, dst_dir_fd, dst) {
        Ok(()) => Ok(UnixNoReplaceOutcome::Moved),
        #[allow(unreachable_patterns)]
        Err(re)
            if matches!(
                re.raw_os_error(),
                Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP | libc::ENOTSUP)
            ) =>
        {
            if unsafe { libc::linkat(src_dir_fd, src.as_ptr(), dst_dir_fd, dst.as_ptr(), 0) } == 0 {
                if unsafe { libc::unlinkat(src_dir_fd, src.as_ptr(), 0) } == 0 {
                    return Ok(UnixNoReplaceOutcome::Moved);
                }
                let unlink_err = std::io::Error::last_os_error();
                if unlink_err.raw_os_error() == Some(libc::ENOENT) {
                    return Ok(UnixNoReplaceOutcome::Moved);
                }
                return Ok(UnixNoReplaceOutcome::LinkedSourceRemains(unlink_err));
            }
            let link_err = std::io::Error::last_os_error();
            // Fail closed when neither atomic no-replace rename nor hard links are available:
            // never fall back to a racy fstatat + renameat that could silently replace `dst`.
            Err(link_err)
        }
        Err(re) => Err(re),
    }
}

#[cfg(unix)]
fn unix_publish_noreplace_in_dir(
    dir_fd: libc::c_int,
    src: &std::ffi::CString,
    dst: &std::ffi::CString,
) -> std::io::Result<UnixNoReplaceOutcome> {
    unix_publish_noreplace_between(dir_fd, src, dir_fd, dst)
}

#[cfg(unix)]
pub(crate) fn unix_unlink_verified_regular_in_dir(
    dir_fd: libc::c_int,
    name: &std::ffi::CString,
    expected_id: (u64, u64),
) -> std::io::Result<()> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let stat_rc =
        unsafe { libc::fstatat(dir_fd, name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
    if stat_rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(());
        }
        return Err(err);
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG
        || (st.st_dev as u64, st.st_ino as u64) != expected_id
    {
        return Err(std::io::Error::other(
            "directory entry identity mismatch while cleaning verified alias",
        ));
    }
    if unsafe { libc::unlinkat(dir_fd, name.as_ptr(), 0) } != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ENOENT) {
            return Err(err);
        }
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn unix_restore_backup_noreplace(
    dir_fd: libc::c_int,
    bak: &std::ffi::CString,
    dst: &std::ffi::CString,
) -> std::io::Result<()> {
    match unix_publish_noreplace_in_dir(dir_fd, bak, dst)? {
        UnixNoReplaceOutcome::Moved => Ok(()),
        UnixNoReplaceOutcome::LinkedSourceRemains(unlink_err) => {
            // Destination was restored via hard link; attempt one identity-verified unlink of `bak`.
            let mut dst_st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe {
                libc::fstatat(dir_fd, dst.as_ptr(), &mut dst_st, libc::AT_SYMLINK_NOFOLLOW)
            } == 0
                && (dst_st.st_mode & libc::S_IFMT) == libc::S_IFREG
                && unix_unlink_verified_regular_in_dir(
                    dir_fd,
                    bak,
                    (dst_st.st_dev as u64, dst_st.st_ino as u64),
                )
                .is_ok()
            {
                return Ok(());
            }
            Err(unlink_err)
        }
    }
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn unix_commit_staged_replacements_inner(
    root: &File,
    staged_list: &mut [StagedReplacement],
    created_dirs: &TrackedDirs,
    enqueue_created_dir_parents: bool,
    pending_sync: &mut Vec<PendingUnixSync>,
    pending_created_dir_parent_sync: &mut Vec<Option<usize>>,
    fd_budget: usize,
    fail_publish_idx: Option<usize>,
    fail_dir_sync: bool,
    peak_parent_dirs_out: &mut usize,
) -> Result<()> {
    use std::cell::Cell;
    use std::collections::HashMap;
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};

    struct DirHandleTracker {
        cur: Cell<usize>,
        peak: Cell<usize>,
    }

    impl DirHandleTracker {
        fn new() -> Self {
            Self {
                cur: Cell::new(0),
                peak: Cell::new(0),
            }
        }
        fn acquire(&self) {
            let n = self.cur.get().saturating_add(1);
            self.cur.set(n);
            if n > self.peak.get() {
                self.peak.set(n);
            }
        }
        fn release(&self) {
            self.cur.set(self.cur.get().saturating_sub(1));
        }
        fn peak(&self) -> usize {
            self.peak.get()
        }
    }

    enum CommitParentDir {
        Root,
        Cached {
            file: Arc<File>,
            parent_comps: Vec<std::ffi::OsString>,
            dir_id: (u64, u64),
        },
        Reopen {
            parent_comps: Vec<std::ffi::OsString>,
            expected_dir_id: (u64, u64),
        },
    }

    impl CommitParentDir {
        fn into_sync_target(self) -> (Vec<std::ffi::OsString>, Option<(u64, u64)>) {
            match self {
                Self::Root => (Vec::new(), None),
                Self::Cached {
                    parent_comps,
                    dir_id,
                    ..
                } => (parent_comps, Some(dir_id)),
                Self::Reopen {
                    parent_comps,
                    expected_dir_id,
                } => (parent_comps, Some(expected_dir_id)),
            }
        }
    }

    enum ResolvedDir<'a> {
        Borrowed(&'a File),
        Owned {
            file: File,
            tracker: &'a DirHandleTracker,
        },
    }

    impl ResolvedDir<'_> {
        fn as_file(&self) -> &File {
            match self {
                Self::Borrowed(f) => f,
                Self::Owned { file, .. } => file,
            }
        }
    }

    impl Drop for ResolvedDir<'_> {
        fn drop(&mut self) {
            if let Self::Owned { tracker, .. } = self {
                tracker.release();
            }
        }
    }

    fn resolve_parent_comps<'a>(
        root: &'a File,
        parent_comps: &[std::ffi::OsString],
        expected_dir_id: Option<(u64, u64)>,
        rel_display: &str,
        tracker: &'a DirHandleTracker,
    ) -> Result<ResolvedDir<'a>> {
        if parent_comps.is_empty() {
            return Ok(ResolvedDir::Borrowed(root));
        }
        let mut cur_dir: Option<File> = None;
        for dir_comp in parent_comps {
            let parent_ref = cur_dir.as_ref().unwrap_or(root);
            let (d, _) = unix_open_dir_comp_nofollow_track(parent_ref, dir_comp, false)?;
            cur_dir = Some(d);
        }
        let dir_f = cur_dir.context("invalid empty reopen parent path")?;
        if let Some(exp_id) = expected_dir_id
            && file_identity(&dir_f)? != exp_id
        {
            bail!(
                "security: parent directory for '{}' changed before commit",
                rel_display
            );
        }
        tracker.acquire();
        Ok(ResolvedDir::Owned {
            file: dir_f,
            tracker,
        })
    }

    fn resolve_commit_dir<'a>(
        root: &'a File,
        parent: &'a CommitParentDir,
        rel_display: &str,
        tracker: &'a DirHandleTracker,
    ) -> Result<ResolvedDir<'a>> {
        match parent {
            CommitParentDir::Root => Ok(ResolvedDir::Borrowed(root)),
            CommitParentDir::Cached { file, .. } => Ok(ResolvedDir::Borrowed(file.as_ref())),
            CommitParentDir::Reopen {
                parent_comps,
                expected_dir_id,
            } => resolve_parent_comps(
                root,
                parent_comps,
                Some(*expected_dir_id),
                rel_display,
                tracker,
            ),
        }
    }

    struct PreparedUnixEntry<'a> {
        staged_idx: usize,
        parent_dir: CommitParentDir,
        target_cstr: CString,
        tmp_cstr: CString,
        staged: &'a StagedReplacement,
    }

    enum PublishedUnixEntry {
        NewMember {
            staged_idx: usize,
            parent_dir: CommitParentDir,
            target_cstr: CString,
            tmp_cstr: CString,
            staged_file_id: (u64, u64),
            extra_src_link: Option<(CString, (u64, u64))>,
            rel_display: String,
        },
        Overwrite {
            parent_dir: CommitParentDir,
            target_cstr: CString,
            backup_cstr: CString,
            tmp_cstr: CString,
            expected_dest_id: (u64, u64),
            staged_file_id: (u64, u64),
            extra_src_link: Option<(CString, (u64, u64))>,
            rel_display: String,
            used_exchange: bool,
        },
    }

    impl PublishedUnixEntry {
        fn parent_dir(&self) -> &CommitParentDir {
            match self {
                Self::NewMember { parent_dir, .. } | Self::Overwrite { parent_dir, .. } => {
                    parent_dir
                }
            }
        }
        fn into_pending_sync(self) -> PendingUnixSync {
            match self {
                Self::NewMember {
                    parent_dir,
                    extra_src_link,
                    rel_display,
                    ..
                } => {
                    let (parent_comps, expected_dir_id) = parent_dir.into_sync_target();
                    PendingUnixSync {
                        parent_comps,
                        expected_dir_id,
                        backup_cstr: None,
                        expected_dest_id: None,
                        extra_src_link,
                        rel_display,
                        dir_synced: false,
                    }
                }
                Self::Overwrite {
                    parent_dir,
                    backup_cstr,
                    expected_dest_id,
                    extra_src_link,
                    rel_display,
                    ..
                } => {
                    let (parent_comps, expected_dir_id) = parent_dir.into_sync_target();
                    PendingUnixSync {
                        parent_comps,
                        expected_dir_id,
                        backup_cstr: Some(backup_cstr),
                        expected_dest_id: Some(expected_dest_id),
                        extra_src_link,
                        rel_display,
                        dir_synced: false,
                    }
                }
            }
        }
    }

    fn restrictions_match(cur: &UnixDestRestrictions, expected: &UnixDestRestrictions) -> bool {
        cur.uid == expected.uid
            && cur.gid == expected.gid
            && cur.mode == expected.mode
            && cur.acl == expected.acl
    }

    static UNIX_BAK_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    let tracker = DirHandleTracker::new();
    // Reserve one slot for on-demand Reopen parent handles so cached + active parent dir handles
    // never exceed `fd_budget.max(1)` (e.g. fd_budget == 1 => dir_cache_cap == 0, peak <= 1).
    let dir_cache_cap = fd_budget.max(1).saturating_sub(1);
    type CachedDirEntry = (Arc<File>, (u64, u64));
    let mut dir_cache: HashMap<Vec<std::ffi::OsString>, CachedDirEntry> = HashMap::new();

    // Phase 1 & Phase 2: Publish any unpublished entries in `staged_list`.
    // Previously published entries are skipped so retries resume only pending Phase 3 sync/cleanup.
    let mut prepared: Vec<PreparedUnixEntry<'_>> = Vec::new();
    let mut unresolved_new_members: Vec<usize> = Vec::new();
    let publish_stage_res: Result<Vec<PublishedUnixEntry>> = (|| {
        for (staged_idx, staged) in staged_list.iter().enumerate() {
            if staged.published {
                continue;
            }
            let (target_name, parents) = staged
                .target_comps
                .split_last()
                .context("invalid staged target path")?;
            let (tmp_name, _) = staged
                .tmp_comps
                .split_last()
                .context("invalid staged temp path")?;
            let (parent_dir, active_parent) = if parents.is_empty() {
                (CommitParentDir::Root, ResolvedDir::Borrowed(root))
            } else {
                let parent_key = parents.to_vec();
                if let Some((cached, dir_id)) = dir_cache.get(&parent_key) {
                    let pd = CommitParentDir::Cached {
                        file: cached.clone(),
                        parent_comps: parent_key,
                        dir_id: *dir_id,
                    };
                    let active = ResolvedDir::Borrowed(cached.as_ref());
                    (pd, active)
                } else {
                    let mut cur_dir: Option<File> = None;
                    for dir_comp in parents {
                        let parent_ref = cur_dir.as_ref().unwrap_or(root);
                        let (d, _) =
                            unix_open_dir_comp_nofollow_track(parent_ref, dir_comp, false)?;
                        cur_dir = Some(d);
                    }
                    let dir_f = cur_dir.unwrap();
                    let dir_id = file_identity(&dir_f)?;
                    if dir_cache.len() < dir_cache_cap {
                        tracker.acquire();
                        let arc_dir = Arc::new(dir_f);
                        dir_cache.insert(parent_key.clone(), (arc_dir.clone(), dir_id));
                        let pd = CommitParentDir::Cached {
                            file: arc_dir,
                            parent_comps: parent_key.clone(),
                            dir_id,
                        };
                        let active =
                            ResolvedDir::Borrowed(dir_cache.get(&parent_key).unwrap().0.as_ref());
                        (pd, active)
                    } else {
                        tracker.acquire();
                        let pd = CommitParentDir::Reopen {
                            parent_comps: parent_key,
                            expected_dir_id: dir_id,
                        };
                        let active = ResolvedDir::Owned {
                            file: dir_f,
                            tracker: &tracker,
                        };
                        (pd, active)
                    }
                }
            };
            let parent_fd = active_parent.as_file().as_raw_fd();
            unix_verify_dir_controlled_by_caller(parent_fd, &staged.rel_display)?;

            let c_target =
                CString::new(target_name.as_bytes()).context("file name contains NUL byte")?;
            let c_tmp =
                CString::new(tmp_name.as_bytes()).context("temp file name contains NUL byte")?;

            match &staged.kind {
                StagedKind::NewMember { .. } => {
                    let mut dst_st: libc::stat = unsafe { std::mem::zeroed() };
                    if unsafe {
                        libc::fstatat(
                            parent_fd,
                            c_target.as_ptr(),
                            &mut dst_st,
                            libc::AT_SYMLINK_NOFOLLOW,
                        )
                    } == 0
                    {
                        bail!(
                            "security: destination '{}' appeared before new-member commit",
                            staged.rel_display
                        );
                    }
                    let probe_err = std::io::Error::last_os_error();
                    if probe_err.raw_os_error() != Some(libc::ENOENT) {
                        return Err(probe_err).with_context(|| {
                            format!(
                                "failed checking new-member destination '{}'",
                                staged.rel_display
                            )
                        });
                    }
                }
                StagedKind::Overwrite {
                    expected_dest_id,
                    dest_restrictions,
                } => {
                    let ro_fd = unsafe {
                        crate::scheduler::unix_openat_inspect_no_read(parent_fd, &c_target)
                    };
                    if ro_fd < 0 {
                        let err = std::io::Error::last_os_error();
                        if err.raw_os_error() == Some(libc::ELOOP) {
                            bail!(
                                "security: refused symlink target '{}' during commit",
                                staged.rel_display
                            );
                        }
                        return Err(err).with_context(|| {
                            format!(
                                "refusing overwrite of '{}': cannot revalidate destination access restrictions at commit",
                                staged.rel_display
                            )
                        });
                    }
                    let ro_f = unsafe { File::from_raw_fd(ro_fd) };
                    let mut dst_st: libc::stat = unsafe { std::mem::zeroed() };
                    if unsafe { libc::fstat(ro_f.as_raw_fd(), &mut dst_st) } != 0 {
                        return Err(std::io::Error::last_os_error()).with_context(|| {
                            format!("failed re-verifying target {}", staged.rel_display)
                        });
                    }
                    if (dst_st.st_mode & libc::S_IFMT) != libc::S_IFREG {
                        bail!(
                            "security: target '{}' is not a regular file during commit",
                            staged.rel_display
                        );
                    }
                    if (dst_st.st_dev as u64, dst_st.st_ino as u64) != *expected_dest_id {
                        bail!(
                            "security: destination '{}' changed before overwrite commit",
                            staged.rel_display
                        );
                    }
                    let cur_restr = unix_capture_file_restrictions(&ro_f, &staged.rel_display)?;
                    if !restrictions_match(&cur_restr, dest_restrictions) {
                        bail!(
                            "security: destination '{}' access restrictions changed before overwrite commit",
                            staged.rel_display
                        );
                    }
                }
            }

            // Open staged file read-only to verify exact identity and flush data durably while STILL 0600.
            let tmp_fd = unsafe {
                libc::openat(
                    parent_fd,
                    c_tmp.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                    0,
                )
            };
            if tmp_fd < 0 {
                return Err(std::io::Error::last_os_error()).with_context(|| {
                    format!("failed opening staged file for {}", staged.rel_display)
                });
            }
            let tmp_f = unsafe { File::from_raw_fd(tmp_fd) };
            let mut tmp_st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(tmp_f.as_raw_fd(), &mut tmp_st) } != 0 {
                return Err(std::io::Error::last_os_error()).with_context(|| {
                    format!("failed inspecting staged file for {}", staged.rel_display)
                });
            }
            if (tmp_st.st_mode & libc::S_IFMT) != libc::S_IFREG
                || (tmp_st.st_dev as u64, tmp_st.st_ino as u64) != staged.staged_file_id
            {
                bail!(
                    "security: staged file for '{}' changed before commit",
                    staged.rel_display
                );
            }
            tmp_f.sync_all().with_context(|| {
                format!("failed syncing staged file for {}", staged.rel_display)
            })?;
            drop(tmp_f);
            drop(active_parent);

            prepared.push(PreparedUnixEntry {
                staged_idx,
                parent_dir,
                target_cstr: c_target,
                tmp_cstr: c_tmp,
                staged,
            });
        }

        // Phase 2: For overwrites, apply destination ACL + mode onto the still-private staged file
        // BEFORE making it visible under the target name, then publish and verify both displaced
        // original restrictions and published file ownership/mode/ACL; roll back cleanly on failure.
        let mut published: Vec<PublishedUnixEntry> = Vec::with_capacity(prepared.len());
        let publish_res: Result<()> = (|| {
            for (idx, item) in prepared.into_iter().enumerate() {
                if fail_publish_idx == Some(idx) {
                    bail!(
                        "injected publish failure for '{}' after {} replacement(s)",
                        item.staged.rel_display,
                        published.len()
                    );
                }
                let parent_resolved =
                    resolve_commit_dir(root, &item.parent_dir, &item.staged.rel_display, &tracker)?;
                let dir_fd = parent_resolved.as_file().as_raw_fd();
                unix_verify_dir_controlled_by_caller(dir_fd, &item.staged.rel_display)?;

                match &item.staged.kind {
                    StagedKind::NewMember {
                        #[cfg(target_os = "macos")]
                        inherited_acl,
                    } => {
                        // Derive, apply, and verify final permissions (including any inherited
                        // parent default ACL on Linux/macOS) on the staged file BEFORE publishing,
                        // keeping `tmp_f` open so post-publish verification + sync never require
                        // reopening with `O_RDONLY` (which fails under restrictive umask like `0400`).
                        let tmp_fd = unsafe {
                            libc::openat(
                                dir_fd,
                                item.tmp_cstr.as_ptr(),
                                libc::O_RDONLY
                                    | libc::O_NOFOLLOW
                                    | libc::O_CLOEXEC
                                    | libc::O_NONBLOCK,
                                0,
                            )
                        };
                        if tmp_fd < 0 {
                            return Err(std::io::Error::last_os_error()).with_context(|| {
                                format!(
                                    "failed opening staged new member '{}' before publish",
                                    item.staged.rel_display
                                )
                            });
                        }
                        let tmp_f = unsafe { File::from_raw_fd(tmp_fd) };
                        let mut tmp_st: libc::stat = unsafe { std::mem::zeroed() };
                        if unsafe { libc::fstat(tmp_f.as_raw_fd(), &mut tmp_st) } != 0
                            || (tmp_st.st_mode & libc::S_IFMT) != libc::S_IFREG
                            || (tmp_st.st_dev as u64, tmp_st.st_ino as u64)
                                != item.staged.staged_file_id
                        {
                            bail!(
                                "security: staged new member '{}' changed before publish",
                                item.staged.rel_display
                            );
                        }
                        let restore_staging_0600 = || {
                            #[cfg(target_os = "macos")]
                            {
                                let _ = macos_acl::apply_and_verify_extended_acl(
                                    tmp_f.as_raw_fd(),
                                    None,
                                    &item.staged.rel_display,
                                );
                            }
                            #[cfg(target_os = "linux")]
                            unsafe {
                                let key = c"system.posix_acl_access";
                                let _ = libc::fremovexattr(tmp_f.as_raw_fd(), key.as_ptr());
                            }
                            unsafe {
                                let _ = libc::fchmod(tmp_f.as_raw_fd(), 0o600);
                            }
                        };
                        let pub_outcome = match (|| -> Result<UnixNoReplaceOutcome> {
                            #[cfg(target_os = "macos")]
                            {
                                if let Some(acl_bytes) = inherited_acl {
                                    macos_acl::apply_and_verify_extended_acl(
                                        tmp_f.as_raw_fd(),
                                        Some(acl_bytes.as_slice()),
                                        &item.staged.rel_display,
                                    )
                                    .with_context(|| {
                                        format!(
                                            "failed restoring inherited macOS ACL on new member '{}'",
                                            item.staged.rel_display
                                        )
                                    })?;
                                }
                                let final_mode = 0o666 & !unix_process_umask();
                                if unsafe { libc::fchmod(tmp_f.as_raw_fd(), final_mode) } != 0 {
                                    return Err(std::io::Error::last_os_error()).with_context(
                                        || {
                                            format!(
                                                "failed setting final mode on '{}'",
                                                item.staged.rel_display
                                            )
                                        },
                                    );
                                }
                            }
                            #[cfg(target_os = "linux")]
                            linux_apply_and_verify_new_file_permissions(
                                dir_fd,
                                &tmp_f,
                                &item.staged.rel_display,
                            )?;
                            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                            {
                                let final_mode = 0o666 & !unix_process_umask();
                                if unsafe { libc::fchmod(tmp_f.as_raw_fd(), final_mode) } != 0 {
                                    return Err(std::io::Error::last_os_error()).with_context(
                                        || {
                                            format!(
                                                "failed setting final mode on '{}'",
                                                item.staged.rel_display
                                            )
                                        },
                                    );
                                }
                            }
                            tmp_f.sync_all().with_context(|| {
                                format!(
                                    "failed syncing staged metadata on '{}'",
                                    item.staged.rel_display
                                )
                            })?;
                            unix_publish_noreplace_in_dir(dir_fd, &item.tmp_cstr, &item.target_cstr)
                                .with_context(|| {
                                    format!(
                                        "failed publishing new member '{}' without replacing existing entry",
                                        item.staged.rel_display
                                    )
                                })
                        })() {
                            Ok(outcome) => outcome,
                            Err(err) => {
                                // Restore private 0600 staging mode through the verified handle so a
                                // later commit() retry can still reopen the staged file under umask 0400.
                                restore_staging_0600();
                                return Err(err);
                            }
                        };
                        let extra_src_link = match pub_outcome {
                            UnixNoReplaceOutcome::Moved => None,
                            UnixNoReplaceOutcome::LinkedSourceRemains(_) => {
                                if unix_unlink_verified_regular_in_dir(
                                    dir_fd,
                                    &item.tmp_cstr,
                                    item.staged.staged_file_id,
                                )
                                .is_ok()
                                {
                                    None
                                } else {
                                    Some((item.tmp_cstr.clone(), item.staged.staged_file_id))
                                }
                            }
                        };
                        let verify_pub_res: Result<()> = (|| {
                            let mut pub_st: libc::stat = unsafe { std::mem::zeroed() };
                            if unsafe {
                                libc::fstatat(
                                    dir_fd,
                                    item.target_cstr.as_ptr(),
                                    &mut pub_st,
                                    libc::AT_SYMLINK_NOFOLLOW,
                                )
                            } != 0
                            {
                                return Err(std::io::Error::last_os_error()).with_context(|| {
                                    format!(
                                        "failed inspecting published member '{}'",
                                        item.staged.rel_display
                                    )
                                });
                            }
                            if (pub_st.st_mode & libc::S_IFMT) != libc::S_IFREG
                                || (pub_st.st_dev as u64, pub_st.st_ino as u64)
                                    != item.staged.staged_file_id
                            {
                                bail!(
                                    "security: published member '{}' changed during commit",
                                    item.staged.rel_display
                                );
                            }
                            tmp_f.sync_all().with_context(|| {
                                format!(
                                    "failed syncing final metadata on '{}'",
                                    item.staged.rel_display
                                )
                            })?;
                            Ok(())
                        })();
                        drop(tmp_f);
                        drop(parent_resolved);
                        // Record immediately after rename/link succeeds (even if post-rename verify/sync
                        // failed) so rollback attempts removal and reports any unresolved target.
                        published.push(PublishedUnixEntry::NewMember {
                            staged_idx: item.staged_idx,
                            parent_dir: item.parent_dir,
                            target_cstr: item.target_cstr,
                            tmp_cstr: item.tmp_cstr,
                            staged_file_id: item.staged.staged_file_id,
                            extra_src_link,
                            rel_display: item.staged.rel_display.clone(),
                        });
                        verify_pub_res?;
                    }
                    StagedKind::Overwrite {
                        expected_dest_id,
                        dest_restrictions,
                    } => {
                        // Keep the staged file strictly private (0600) until the displaced original /
                        // backup restrictions are verified so a tightened target never exposes wider
                        // staged permissions before rollback (CWE-367).
                        {
                            let tmp_fd = unsafe {
                                libc::openat(
                                    dir_fd,
                                    item.tmp_cstr.as_ptr(),
                                    libc::O_RDONLY
                                        | libc::O_NOFOLLOW
                                        | libc::O_CLOEXEC
                                        | libc::O_NONBLOCK,
                                    0,
                                )
                            };
                            if tmp_fd < 0 {
                                return Err(std::io::Error::last_os_error()).with_context(|| {
                                    format!(
                                        "failed opening private staged file '{}' before publish",
                                        item.staged.rel_display
                                    )
                                });
                            }
                            let tmp_f = unsafe { File::from_raw_fd(tmp_fd) };
                            let mut tmp_st: libc::stat = unsafe { std::mem::zeroed() };
                            if unsafe { libc::fstat(tmp_f.as_raw_fd(), &mut tmp_st) } != 0
                                || (tmp_st.st_mode & libc::S_IFMT) != libc::S_IFREG
                                || (tmp_st.st_dev as u64, tmp_st.st_ino as u64)
                                    != item.staged.staged_file_id
                            {
                                bail!(
                                    "security: staged replacement '{}' changed before publish",
                                    item.staged.rel_display
                                );
                            }
                            if (tmp_st.st_mode & 0o777) != 0o600
                                && unsafe { libc::fchmod(tmp_f.as_raw_fd(), 0o600) } != 0
                            {
                                return Err(std::io::Error::last_os_error()).with_context(|| {
                                    format!(
                                        "failed keeping staged replacement '{}' private before publish",
                                        item.staged.rel_display
                                    )
                                });
                            }
                            tmp_f.sync_all().with_context(|| {
                                format!(
                                    "failed syncing private staged file '{}' before publish",
                                    item.staged.rel_display
                                )
                            })?;
                        }

                        match unix_renameat_exchange(dir_fd, &item.tmp_cstr, &item.target_cstr) {
                            Ok(()) => {
                                // `tmp_cstr` now holds the displaced original while `target_cstr` still
                                // holds the private 0600 replacement; verify BOTH the displaced original's
                                // identity and restrictions match `dest_restrictions` BEFORE applying those
                                // restrictions to the published replacement and revalidating them.
                                let verify_displaced_and_published: Result<()> = (|| {
                                    let old_fd = unsafe {
                                        crate::scheduler::unix_openat_inspect_no_read(
                                            dir_fd,
                                            &item.tmp_cstr,
                                        )
                                    };
                                    if old_fd < 0 {
                                        return Err(std::io::Error::last_os_error()).with_context(|| {
                                            format!(
                                                "security: cannot inspect displaced original '{}' during atomic commit",
                                                item.staged.rel_display
                                            )
                                        });
                                    }
                                    let old_f = unsafe { File::from_raw_fd(old_fd) };
                                    let mut old_st: libc::stat = unsafe { std::mem::zeroed() };
                                    if unsafe { libc::fstat(old_f.as_raw_fd(), &mut old_st) } != 0
                                        || (old_st.st_mode & libc::S_IFMT) != libc::S_IFREG
                                        || (old_st.st_dev as u64, old_st.st_ino as u64)
                                            != *expected_dest_id
                                    {
                                        bail!(
                                            "security: destination '{}' changed during atomic overwrite commit",
                                            item.staged.rel_display
                                        );
                                    }
                                    let displaced_restr = unix_capture_file_restrictions(
                                        &old_f,
                                        &item.staged.rel_display,
                                    )?;
                                    if !restrictions_match(&displaced_restr, dest_restrictions) {
                                        bail!(
                                            "security: destination '{}' access restrictions changed during atomic overwrite commit",
                                            item.staged.rel_display
                                        );
                                    }
                                    drop(old_f);

                                    let pub_fd = unsafe {
                                        libc::openat(
                                            dir_fd,
                                            item.target_cstr.as_ptr(),
                                            libc::O_RDONLY
                                                | libc::O_NOFOLLOW
                                                | libc::O_CLOEXEC
                                                | libc::O_NONBLOCK,
                                            0,
                                        )
                                    };
                                    if pub_fd < 0 {
                                        return Err(std::io::Error::last_os_error()).with_context(
                                            || {
                                                format!(
                                                    "failed opening published replacement '{}'",
                                                    item.staged.rel_display
                                                )
                                            },
                                        );
                                    }
                                    let pub_f = unsafe { File::from_raw_fd(pub_fd) };
                                    let mut pub_st: libc::stat = unsafe { std::mem::zeroed() };
                                    if unsafe { libc::fstat(pub_f.as_raw_fd(), &mut pub_st) } != 0
                                        || (pub_st.st_mode & libc::S_IFMT) != libc::S_IFREG
                                        || (pub_st.st_dev as u64, pub_st.st_ino as u64)
                                            != item.staged.staged_file_id
                                    {
                                        bail!(
                                            "security: published replacement '{}' changed after atomic swap",
                                            item.staged.rel_display
                                        );
                                    }
                                    unix_preserve_dest_restrictions(
                                        &pub_f,
                                        dest_restrictions.uid,
                                        dest_restrictions.gid,
                                        dest_restrictions.mode,
                                        dest_restrictions.acl.as_deref(),
                                        &item.staged.rel_display,
                                    )?;
                                    pub_f.sync_all().with_context(|| {
                                        format!(
                                            "failed syncing verified restrictions for '{}'",
                                            item.staged.rel_display
                                        )
                                    })?;
                                    unix_verify_dest_restrictions(
                                        &pub_f,
                                        dest_restrictions.uid,
                                        dest_restrictions.gid,
                                        dest_restrictions.mode,
                                        dest_restrictions.acl.as_deref(),
                                        &item.staged.rel_display,
                                    )?;
                                    Ok(())
                                })(
                                );
                                if let Err(err) = verify_displaced_and_published {
                                    let mut cur_t_st: libc::stat = unsafe { std::mem::zeroed() };
                                    let target_is_staged = unsafe {
                                        libc::fstatat(
                                            dir_fd,
                                            item.target_cstr.as_ptr(),
                                            &mut cur_t_st,
                                            libc::AT_SYMLINK_NOFOLLOW,
                                        )
                                    } == 0
                                        && (cur_t_st.st_mode & libc::S_IFMT) == libc::S_IFREG
                                        && (cur_t_st.st_dev as u64, cur_t_st.st_ino as u64)
                                            == item.staged.staged_file_id;
                                    if !target_is_staged {
                                        return Err(err).with_context(|| {
                                            format!(
                                                "exchange rollback of '{}' skipped because target was concurrently replaced; displaced original backup remains at staging path '{}'",
                                                item.staged.rel_display,
                                                item.tmp_cstr.to_string_lossy()
                                            )
                                        });
                                    }
                                    if let Err(rb_err) = unix_renameat_exchange(
                                        dir_fd,
                                        &item.tmp_cstr,
                                        &item.target_cstr,
                                    ) {
                                        return Err(err).with_context(|| {
                                            format!(
                                                "exchange rollback of '{}' failed ({}); unrestored original backup remains at staging path '{}'",
                                                item.staged.rel_display,
                                                rb_err,
                                                item.tmp_cstr.to_string_lossy()
                                            )
                                        });
                                    }
                                    if let Err(perm_err) = unix_restore_staging_0600_verified(
                                        dir_fd,
                                        &item.tmp_cstr,
                                        item.staged.staged_file_id,
                                        &item.staged.rel_display,
                                    ) {
                                        return Err(err).with_context(|| {
                                            format!(
                                                "exchange rollback of '{}' restored original but failed restoring private 0600 staging permissions on replacement '{}' ({:#})",
                                                item.staged.rel_display,
                                                item.tmp_cstr.to_string_lossy(),
                                                perm_err
                                            )
                                        });
                                    }
                                    return Err(err);
                                }
                                drop(parent_resolved);
                                published.push(PublishedUnixEntry::Overwrite {
                                    parent_dir: item.parent_dir,
                                    target_cstr: item.target_cstr,
                                    backup_cstr: item.tmp_cstr.clone(),
                                    tmp_cstr: item.tmp_cstr,
                                    expected_dest_id: *expected_dest_id,
                                    staged_file_id: item.staged.staged_file_id,
                                    extra_src_link: None,
                                    rel_display: item.staged.rel_display.clone(),
                                    used_exchange: true,
                                });
                            }
                            #[allow(unreachable_patterns)]
                            Err(e)
                                if matches!(
                                    e.raw_os_error(),
                                    Some(
                                        libc::EINVAL
                                            | libc::ENOSYS
                                            | libc::EOPNOTSUPP
                                            | libc::ENOTSUP
                                    )
                                ) =>
                            {
                                // Fallback on filesystems without RENAME_EXCHANGE (dir is caller-controlled):
                                // move target aside to a unique sibling backup, verify identity & restrictions,
                                // publish staged file (which ALREADY carries verified destination ACL & mode),
                                // then revalidate published ownership/mode/ACL.
                                let mut bak_cstr_opt = None;
                                for _ in 0..32 {
                                    let seq = UNIX_BAK_SEQ
                                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                    let cand =
                                        format!(".cg_unpack_bak_{}_{}", std::process::id(), seq);
                                    let c_bak = CString::new(cand.as_str()).unwrap();
                                    match unix_publish_noreplace_in_dir(
                                        dir_fd,
                                        &item.target_cstr,
                                        &c_bak,
                                    ) {
                                        Ok(UnixNoReplaceOutcome::Moved) => {
                                            bak_cstr_opt = Some(c_bak);
                                            break;
                                        }
                                        Ok(UnixNoReplaceOutcome::LinkedSourceRemains(
                                            unlink_err,
                                        )) => {
                                            // Original target still exists at `target_cstr` AND `c_bak` now aliases it;
                                            // clean up the verified extra backup link and abort before publishing.
                                            let cleanup_res = unix_unlink_verified_regular_in_dir(
                                                dir_fd,
                                                &c_bak,
                                                *expected_dest_id,
                                            );
                                            if let Err(cl_err) = cleanup_res {
                                                return Err(unlink_err).with_context(|| {
                                                    format!(
                                                        "failed unlinking original '{}' after creating backup link '{}' (backup cleanup also failed: {})",
                                                        item.staged.rel_display,
                                                        c_bak.to_string_lossy(),
                                                        cl_err
                                                    )
                                                });
                                            }
                                            return Err(unlink_err).with_context(|| {
                                                format!(
                                                    "failed moving original '{}' to backup (fallback link succeeded but unlink of target failed)",
                                                    item.staged.rel_display
                                                )
                                            });
                                        }
                                        Err(re) if re.raw_os_error() == Some(libc::EEXIST) => {
                                            continue;
                                        }
                                        Err(re) => {
                                            return Err(re).with_context(|| {
                                                format!(
                                                    "failed preserving original '{}'",
                                                    item.staged.rel_display
                                                )
                                            });
                                        }
                                    }
                                }
                                let bak_cstr = bak_cstr_opt.with_context(|| {
                                    format!(
                                        "failed allocating backup name for '{}'",
                                        item.staged.rel_display
                                    )
                                })?;
                                let mut pinned_tmp_f: Option<File> = None;
                                let restore_staged_private_0600 =
                                    |tmp_opt: &mut Option<File>, expected_id: (u64, u64)| {
                                        if let Some(f) = tmp_opt.take() {
                                            let mut st: libc::stat = unsafe { std::mem::zeroed() };
                                            if unsafe { libc::fstat(f.as_raw_fd(), &mut st) } == 0
                                                && (st.st_mode & libc::S_IFMT) == libc::S_IFREG
                                                && (st.st_dev as u64, st.st_ino as u64)
                                                    == expected_id
                                            {
                                                let euid = unsafe { libc::geteuid() };
                                                let egid = unsafe { libc::getegid() };
                                                if st.st_uid != euid || st.st_gid != egid {
                                                    let _ = unsafe {
                                                        libc::fchown(f.as_raw_fd(), euid, egid)
                                                    };
                                                }
                                                #[cfg(target_os = "linux")]
                                                unsafe {
                                                    let _ = libc::fremovexattr(
                                                        f.as_raw_fd(),
                                                        c"system.posix_acl_access".as_ptr(),
                                                    );
                                                }
                                                #[cfg(target_os = "macos")]
                                                let _ = macos_acl::apply_and_verify_extended_acl(
                                                    f.as_raw_fd(),
                                                    None,
                                                    "",
                                                );
                                                let _ =
                                                    unsafe { libc::fchmod(f.as_raw_fd(), 0o600) };
                                            }
                                        }
                                    };
                                let verify_bak_res: Result<()> = (|| {
                                    let bak_fd = unsafe {
                                        crate::scheduler::unix_openat_inspect_no_read(
                                            dir_fd, &bak_cstr,
                                        )
                                    };
                                    if bak_fd < 0 {
                                        return Err(std::io::Error::last_os_error()).with_context(
                                            || {
                                                format!(
                                                    "failed inspecting displaced backup for '{}'",
                                                    item.staged.rel_display
                                                )
                                            },
                                        );
                                    }
                                    let bak_f = unsafe { File::from_raw_fd(bak_fd) };
                                    let mut bak_st: libc::stat = unsafe { std::mem::zeroed() };
                                    if unsafe { libc::fstat(bak_f.as_raw_fd(), &mut bak_st) } != 0
                                        || (bak_st.st_mode & libc::S_IFMT) != libc::S_IFREG
                                        || (bak_st.st_dev as u64, bak_st.st_ino as u64)
                                            != *expected_dest_id
                                    {
                                        bail!(
                                            "security: destination '{}' changed during overwrite commit",
                                            item.staged.rel_display
                                        );
                                    }
                                    let displaced_restr = unix_capture_file_restrictions(
                                        &bak_f,
                                        &item.staged.rel_display,
                                    )?;
                                    if !restrictions_match(&displaced_restr, dest_restrictions) {
                                        bail!(
                                            "security: destination '{}' access restrictions changed during overwrite commit",
                                            item.staged.rel_display
                                        );
                                    }
                                    drop(bak_f);
                                    // Displaced backup verified: NOW apply captured destination restrictions
                                    // to the private staged file before publishing it at `target_cstr`.
                                    let tmp_fd = unsafe {
                                        libc::openat(
                                            dir_fd,
                                            item.tmp_cstr.as_ptr(),
                                            libc::O_RDONLY
                                                | libc::O_NOFOLLOW
                                                | libc::O_CLOEXEC
                                                | libc::O_NONBLOCK,
                                            0,
                                        )
                                    };
                                    if tmp_fd < 0 {
                                        return Err(std::io::Error::last_os_error()).with_context(|| {
                                            format!(
                                                "failed opening private staged file '{}' before publish",
                                                item.staged.rel_display
                                            )
                                        });
                                    }
                                    let tmp_f = unsafe { File::from_raw_fd(tmp_fd) };
                                    let mut tmp_st: libc::stat = unsafe { std::mem::zeroed() };
                                    if unsafe { libc::fstat(tmp_f.as_raw_fd(), &mut tmp_st) } != 0
                                        || (tmp_st.st_mode & libc::S_IFMT) != libc::S_IFREG
                                        || (tmp_st.st_dev as u64, tmp_st.st_ino as u64)
                                            != item.staged.staged_file_id
                                    {
                                        bail!(
                                            "security: staged replacement '{}' changed before applying verified restrictions",
                                            item.staged.rel_display
                                        );
                                    }
                                    pinned_tmp_f = Some(tmp_f);
                                    let tmp_ref = pinned_tmp_f.as_ref().unwrap();
                                    unix_preserve_dest_restrictions(
                                        tmp_ref,
                                        dest_restrictions.uid,
                                        dest_restrictions.gid,
                                        dest_restrictions.mode,
                                        dest_restrictions.acl.as_deref(),
                                        &item.staged.rel_display,
                                    )?;
                                    tmp_ref.sync_all().with_context(|| {
                                        format!(
                                            "failed syncing verified restrictions for '{}'",
                                            item.staged.rel_display
                                        )
                                    })?;
                                    Ok(())
                                })(
                                );
                                if let Err(err) = verify_bak_res {
                                    restore_staged_private_0600(
                                        &mut pinned_tmp_f,
                                        item.staged.staged_file_id,
                                    );
                                    if let Err(restore_err) = unix_restore_backup_noreplace(
                                        dir_fd,
                                        &bak_cstr,
                                        &item.target_cstr,
                                    ) {
                                        return Err(err).with_context(|| {
                                            format!(
                                                "non-replacing restore of '{}' failed ({}); original preserved at sibling backup '{}'",
                                                item.staged.rel_display,
                                                restore_err,
                                                bak_cstr.to_string_lossy()
                                            )
                                        });
                                    }
                                    return Err(err);
                                }
                                let ow_pub_outcome = match unix_publish_noreplace_in_dir(
                                    dir_fd,
                                    &item.tmp_cstr,
                                    &item.target_cstr,
                                ) {
                                    Ok(out) => {
                                        drop(pinned_tmp_f.take());
                                        out
                                    }
                                    Err(err) => {
                                        restore_staged_private_0600(
                                            &mut pinned_tmp_f,
                                            item.staged.staged_file_id,
                                        );
                                        if let Err(restore_err) = unix_restore_backup_noreplace(
                                            dir_fd,
                                            &bak_cstr,
                                            &item.target_cstr,
                                        ) {
                                            return Err(err).with_context(|| {
                                                format!(
                                                    "failed publishing replacement '{}'; non-replacing restore failed ({}); original preserved at sibling backup '{}'",
                                                    item.staged.rel_display,
                                                    restore_err,
                                                    bak_cstr.to_string_lossy()
                                                )
                                            });
                                        }
                                        return Err(err).with_context(|| {
                                            format!(
                                                "failed publishing replacement '{}'",
                                                item.staged.rel_display
                                            )
                                        });
                                    }
                                };
                                let ow_extra_src_link = match ow_pub_outcome {
                                    UnixNoReplaceOutcome::Moved => None,
                                    UnixNoReplaceOutcome::LinkedSourceRemains(_) => {
                                        if unix_unlink_verified_regular_in_dir(
                                            dir_fd,
                                            &item.tmp_cstr,
                                            item.staged.staged_file_id,
                                        )
                                        .is_ok()
                                        {
                                            None
                                        } else {
                                            Some((
                                                item.tmp_cstr.clone(),
                                                item.staged.staged_file_id,
                                            ))
                                        }
                                    }
                                };
                                let verify_pub_res: Result<()> = (|| {
                                    let pub_fd = unsafe {
                                        crate::scheduler::unix_openat_inspect_no_read(
                                            dir_fd,
                                            &item.target_cstr,
                                        )
                                    };
                                    if pub_fd < 0 {
                                        return Err(std::io::Error::last_os_error()).with_context(
                                            || {
                                                format!(
                                                    "failed opening published replacement '{}'",
                                                    item.staged.rel_display
                                                )
                                            },
                                        );
                                    }
                                    let pub_f = unsafe { File::from_raw_fd(pub_fd) };
                                    let mut pub_st: libc::stat = unsafe { std::mem::zeroed() };
                                    if unsafe { libc::fstat(pub_f.as_raw_fd(), &mut pub_st) } != 0
                                        || (pub_st.st_mode & libc::S_IFMT) != libc::S_IFREG
                                        || (pub_st.st_dev as u64, pub_st.st_ino as u64)
                                            != item.staged.staged_file_id
                                    {
                                        bail!(
                                            "security: published replacement '{}' changed after publication",
                                            item.staged.rel_display
                                        );
                                    }
                                    unix_verify_dest_restrictions(
                                        &pub_f,
                                        dest_restrictions.uid,
                                        dest_restrictions.gid,
                                        dest_restrictions.mode,
                                        dest_restrictions.acl.as_deref(),
                                        &item.staged.rel_display,
                                    )?;
                                    Ok(())
                                })(
                                );
                                if let Err(err) = verify_pub_res {
                                    let restored_staged = unix_restore_backup_noreplace(
                                        dir_fd,
                                        &item.target_cstr,
                                        &item.tmp_cstr,
                                    )
                                    .is_ok();
                                    let perm_restore_err = if restored_staged {
                                        unix_restore_staging_0600_verified(
                                            dir_fd,
                                            &item.tmp_cstr,
                                            item.staged.staged_file_id,
                                            &item.staged.rel_display,
                                        )
                                        .err()
                                    } else {
                                        None
                                    };
                                    if let Err(restore_err) = unix_restore_backup_noreplace(
                                        dir_fd,
                                        &bak_cstr,
                                        &item.target_cstr,
                                    ) {
                                        return Err(err).with_context(|| {
                                            format!(
                                                "non-replacing restore of '{}' failed ({}); original preserved at sibling backup '{}'",
                                                item.staged.rel_display,
                                                restore_err,
                                                bak_cstr.to_string_lossy()
                                            )
                                        });
                                    }
                                    if let Some(perm_err) = perm_restore_err {
                                        return Err(err).with_context(|| {
                                            format!(
                                                "non-replacing rollback of '{}' restored original but failed restoring private 0600 staging permissions on replacement '{}' ({:#})",
                                                item.staged.rel_display,
                                                item.tmp_cstr.to_string_lossy(),
                                                perm_err
                                            )
                                        });
                                    }
                                    return Err(err);
                                }
                                drop(parent_resolved);
                                published.push(PublishedUnixEntry::Overwrite {
                                    parent_dir: item.parent_dir,
                                    target_cstr: item.target_cstr,
                                    backup_cstr: bak_cstr,
                                    tmp_cstr: item.tmp_cstr,
                                    expected_dest_id: *expected_dest_id,
                                    staged_file_id: item.staged.staged_file_id,
                                    extra_src_link: ow_extra_src_link,
                                    rel_display: item.staged.rel_display.clone(),
                                    used_exchange: false,
                                });
                            }
                            Err(e) => {
                                return Err(e).with_context(|| {
                                    format!("failed replacing target {}", item.staged.rel_display)
                                });
                            }
                        }
                    }
                }
            }
            Ok(())
        })();

        if let Err(e) = publish_res {
            let mut unrestored: Vec<String> = Vec::new();
            for entry in published.iter().rev() {
                match resolve_commit_dir(root, entry.parent_dir(), "rollback", &tracker) {
                    Ok(parent_resolved) => {
                        let dir_fd = parent_resolved.as_file().as_raw_fd();
                        match entry {
                            PublishedUnixEntry::NewMember {
                                staged_idx,
                                target_cstr,
                                tmp_cstr,
                                staged_file_id,
                                extra_src_link,
                                rel_display,
                                ..
                            } => {
                                let mut cur_st: libc::stat = unsafe { std::mem::zeroed() };
                                let stat_rc = unsafe {
                                    libc::fstatat(
                                        dir_fd,
                                        target_cstr.as_ptr(),
                                        &mut cur_st,
                                        libc::AT_SYMLINK_NOFOLLOW,
                                    )
                                };
                                if stat_rc == 0
                                    && (cur_st.st_mode & libc::S_IFMT) == libc::S_IFREG
                                    && (cur_st.st_dev as u64, cur_st.st_ino as u64)
                                        == *staged_file_id
                                {
                                    let mut moved_back_to_tmp = false;
                                    if extra_src_link.is_some() {
                                        // `tmp_cstr` already aliases `staged_file_id`; unlink `target_cstr`.
                                        let unlink_rc = unsafe {
                                            libc::unlinkat(dir_fd, target_cstr.as_ptr(), 0)
                                        };
                                        if unlink_rc == 0 {
                                            moved_back_to_tmp = true;
                                        } else {
                                            let unlink_err = std::io::Error::last_os_error();
                                            if unlink_err.raw_os_error() == Some(libc::ENOENT) {
                                                moved_back_to_tmp = true;
                                            } else {
                                                unresolved_new_members.push(*staged_idx);
                                                unrestored.push(format!(
                                                    "new member '{}' could not be removed during rollback (unlink: {}); final file remains on disk",
                                                    rel_display, unlink_err
                                                ));
                                            }
                                        }
                                    } else {
                                        match unix_restore_backup_noreplace(
                                            dir_fd,
                                            target_cstr,
                                            tmp_cstr,
                                        ) {
                                            Ok(()) => {
                                                moved_back_to_tmp = true;
                                            }
                                            Err(move_err) => {
                                                let unlink_rc = unsafe {
                                                    libc::unlinkat(dir_fd, target_cstr.as_ptr(), 0)
                                                };
                                                if unlink_rc != 0 {
                                                    let unlink_err =
                                                        std::io::Error::last_os_error();
                                                    if unlink_err.raw_os_error()
                                                        != Some(libc::ENOENT)
                                                    {
                                                        unresolved_new_members.push(*staged_idx);
                                                        unrestored.push(format!(
                                                            "new member '{}' could not be removed during rollback (move-back: {}; unlink: {}); final file remains on disk",
                                                            rel_display, move_err, unlink_err
                                                        ));
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    if moved_back_to_tmp
                                        && let Err(chmod_err) = unix_restore_staging_0600_verified(
                                            dir_fd,
                                            tmp_cstr,
                                            *staged_file_id,
                                            rel_display,
                                        )
                                    {
                                        unrestored.push(format!(
                                            "new member '{}' moved back to staging but failed restoring 0600 staging permissions ({:#})",
                                            rel_display, chmod_err
                                        ));
                                    }
                                } else if stat_rc != 0 {
                                    let stat_err = std::io::Error::last_os_error();
                                    if stat_err.raw_os_error() != Some(libc::ENOENT) {
                                        unresolved_new_members.push(*staged_idx);
                                        unrestored.push(format!(
                                            "new member '{}' could not be verified for rollback removal ({}); final file may remain on disk",
                                            rel_display, stat_err
                                        ));
                                    }
                                }
                            }
                            PublishedUnixEntry::Overwrite {
                                target_cstr,
                                backup_cstr,
                                tmp_cstr,
                                expected_dest_id,
                                staged_file_id,
                                rel_display,
                                used_exchange,
                                ..
                            } => {
                                if *used_exchange {
                                    // Verify BOTH target (still staged inode) AND backup (still original inode)
                                    // before exchanging back so an intervening replacement is never overwritten or deleted.
                                    let mut cur_t_st: libc::stat = unsafe { std::mem::zeroed() };
                                    let mut cur_b_st: libc::stat = unsafe { std::mem::zeroed() };
                                    let target_ok = unsafe {
                                        libc::fstatat(
                                            dir_fd,
                                            target_cstr.as_ptr(),
                                            &mut cur_t_st,
                                            libc::AT_SYMLINK_NOFOLLOW,
                                        )
                                    } == 0
                                        && (cur_t_st.st_mode & libc::S_IFMT) == libc::S_IFREG
                                        && (cur_t_st.st_dev as u64, cur_t_st.st_ino as u64)
                                            == *staged_file_id;
                                    let backup_ok = unsafe {
                                        libc::fstatat(
                                            dir_fd,
                                            backup_cstr.as_ptr(),
                                            &mut cur_b_st,
                                            libc::AT_SYMLINK_NOFOLLOW,
                                        )
                                    } == 0
                                        && (cur_b_st.st_mode & libc::S_IFMT) == libc::S_IFREG
                                        && (cur_b_st.st_dev as u64, cur_b_st.st_ino as u64)
                                            == *expected_dest_id;
                                    if !target_ok || !backup_ok {
                                        unrestored.push(format!(
                                            "'{}' exchange rollback skipped (target_ok={}, backup_ok={}); both '{}' and backup '{}' preserved untouched",
                                            rel_display,
                                            target_ok,
                                            backup_ok,
                                            target_cstr.to_string_lossy(),
                                            backup_cstr.to_string_lossy()
                                        ));
                                    } else if let Err(rb_err) =
                                        unix_renameat_exchange(dir_fd, backup_cstr, target_cstr)
                                    {
                                        unrestored.push(format!(
                                            "'{}' exchange rollback failed ({}); unrestored original backup remains at staging path '{}'",
                                            rel_display,
                                            rb_err,
                                            backup_cstr.to_string_lossy()
                                        ));
                                    } else if let Err(perm_err) = unix_restore_staging_0600_verified(
                                        dir_fd,
                                        backup_cstr,
                                        *staged_file_id,
                                        rel_display,
                                    ) {
                                        unrestored.push(format!(
                                            "'{}' rolled back original but failed restoring 0600 staging permissions on replacement '{}' ({:#})",
                                            rel_display,
                                            backup_cstr.to_string_lossy(),
                                            perm_err
                                        ));
                                    }
                                } else {
                                    let mut cur_st: libc::stat = unsafe { std::mem::zeroed() };
                                    if unsafe {
                                        libc::fstatat(
                                            dir_fd,
                                            target_cstr.as_ptr(),
                                            &mut cur_st,
                                            libc::AT_SYMLINK_NOFOLLOW,
                                        )
                                    } == 0
                                        && (cur_st.st_mode & libc::S_IFMT) == libc::S_IFREG
                                        && (cur_st.st_dev as u64, cur_st.st_ino as u64)
                                            == *staged_file_id
                                        && unix_restore_backup_noreplace(
                                            dir_fd,
                                            target_cstr,
                                            tmp_cstr,
                                        )
                                        .is_ok()
                                        && let Err(perm_err) = unix_restore_staging_0600_verified(
                                            dir_fd,
                                            tmp_cstr,
                                            *staged_file_id,
                                            rel_display,
                                        )
                                    {
                                        unrestored.push(format!(
                                            "'{}' failed restoring 0600 staging permissions on replacement '{}' ({:#})",
                                            rel_display,
                                            tmp_cstr.to_string_lossy(),
                                            perm_err
                                        ));
                                    }
                                    if let Err(restore_err) = unix_restore_backup_noreplace(
                                        dir_fd,
                                        backup_cstr,
                                        target_cstr,
                                    ) {
                                        unrestored.push(format!(
                                            "'{}' preserved at sibling backup '{}' ({})",
                                            rel_display,
                                            backup_cstr.to_string_lossy(),
                                            restore_err
                                        ));
                                    }
                                }
                            }
                        }
                    }
                    Err(dir_err) => match entry {
                        PublishedUnixEntry::Overwrite {
                            backup_cstr,
                            rel_display,
                            ..
                        } => {
                            unrestored.push(format!(
                                    "'{}' parent dir unavailable for rollback ({:#}); unrestored original backup remains at '{}'",
                                    rel_display,
                                    dir_err,
                                    backup_cstr.to_string_lossy()
                                ));
                        }
                        PublishedUnixEntry::NewMember {
                            staged_idx,
                            rel_display,
                            ..
                        } => {
                            unresolved_new_members.push(*staged_idx);
                            unrestored.push(format!(
                                    "new member '{}' parent dir unavailable for rollback ({:#}); final file may remain on disk",
                                    rel_display, dir_err
                                ));
                        }
                    },
                }
            }
            if !unrestored.is_empty() {
                return Err(e).with_context(|| {
                    format!(
                        "rollback could not restore original target(s): {}",
                        unrestored.join("; ")
                    )
                });
            }
            return Err(e);
        }

        Ok(published)
    })();

    // Release cached parent dir handles before Phase 3 so Phase 3 stays strictly within fd_budget.
    let cached_count = dir_cache.len();
    dir_cache.clear();
    for _ in 0..cached_count {
        tracker.release();
    }

    let newly_published = match publish_stage_res {
        Ok(p) => p,
        Err(e) => {
            for idx in unresolved_new_members {
                if let Some(staged) = staged_list.get_mut(idx) {
                    staged.unresolved_published_target = true;
                }
            }
            *peak_parent_dirs_out = (*peak_parent_dirs_out).max(tracker.peak());
            return Err(e);
        }
    };

    // Mark published entries separately from pending Phase 3 sync & backup cleanup so that
    // a retry after a directory sync error resumes only the unsynced work without re-publishing.
    if !newly_published.is_empty() {
        for staged in staged_list.iter_mut() {
            staged.published = true;
        }
        for entry in newly_published {
            pending_sync.push(entry.into_pending_sync());
        }
    }
    // Also enqueue the compact parent directory index of every newly created subdirectory
    // (None = extract root, Some(idx) = index into `created_dirs.nodes`) so ancestor directory
    // entries are durably fsynced without retaining duplicated full-path copies past the unpack budget.
    if enqueue_created_dir_parents {
        let mut seen_parent_idxs: std::collections::HashSet<Option<usize>> =
            pending_created_dir_parent_sync.iter().copied().collect();
        for node in &created_dirs.nodes {
            if !node.created {
                continue;
            }
            if seen_parent_idxs.insert(node.parent) {
                pending_created_dir_parent_sync.push(node.parent);
            }
        }
    }

    // Phase 3: Sync parent directories BEFORE unlinking preserved backups; keep any failed entries
    // (including failed backup unlinks) in `pending_sync` so a subsequent `commit()` retry completes them.
    let mut dir_sync_state: HashMap<(u64, u64), std::result::Result<(), String>> = HashMap::new();
    let mut sync_failures: Vec<String> = Vec::new();
    let mut had_dir_sync_failure = false;
    let mut remaining_pending: Vec<PendingUnixSync> = Vec::new();
    for mut item in std::mem::take(pending_sync) {
        let parent_resolved = match resolve_parent_comps(
            root,
            &item.parent_comps,
            item.expected_dir_id,
            &item.rel_display,
            &tracker,
        ) {
            Ok(p) => p,
            Err(err) => {
                had_dir_sync_failure = true;
                sync_failures.push(format!(
                    "'{}' parent dir unavailable for sync ({:#})",
                    item.rel_display, err
                ));
                remaining_pending.push(item);
                continue;
            }
        };
        let dir_file = parent_resolved.as_file();
        let sync_ok = if item.dir_synced {
            true
        } else {
            match file_identity(dir_file) {
                Ok(dir_id) => {
                    let res = dir_sync_state.entry(dir_id).or_insert_with(|| {
                        if fail_dir_sync {
                            Err("injected parent directory sync failure".to_string())
                        } else {
                            unix_sync_dir_best_effort(dir_file, "commit cleanup")
                                .map_err(|e| format!("{:#}", e))
                        }
                    });
                    match res {
                        Ok(()) => true,
                        Err(msg) => {
                            had_dir_sync_failure = true;
                            if let Some(ref backup_cstr) = item.backup_cstr {
                                sync_failures.push(format!(
                                    "retained backup '{}' for '{}' because parent directory sync failed: {}",
                                    backup_cstr.to_string_lossy(),
                                    item.rel_display,
                                    msg
                                ));
                            } else {
                                sync_failures.push(format!(
                                    "parent directory sync failed for '{}': {}",
                                    item.rel_display, msg
                                ));
                            }
                            false
                        }
                    }
                }
                Err(err) => {
                    had_dir_sync_failure = true;
                    sync_failures.push(format!(
                        "failed inspecting parent dir for '{}' sync: {:#}",
                        item.rel_display, err
                    ));
                    false
                }
            }
        };
        if !sync_ok {
            drop(parent_resolved);
            remaining_pending.push(item);
            continue;
        }
        item.dir_synced = true;
        let dir_fd = dir_file.as_raw_fd();
        let mut keep_item = false;
        if let (Some(backup_cstr), Some(expected_dest_id)) =
            (&item.backup_cstr, item.expected_dest_id)
        {
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            let stat_rc = unsafe {
                libc::fstatat(
                    dir_fd,
                    backup_cstr.as_ptr(),
                    &mut st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if stat_rc == 0 {
                if (st.st_mode & libc::S_IFMT) == libc::S_IFREG
                    && (st.st_dev as u64, st.st_ino as u64) == expected_dest_id
                {
                    let unlink_rc = unsafe { libc::unlinkat(dir_fd, backup_cstr.as_ptr(), 0) };
                    if unlink_rc != 0 {
                        let unlink_err = std::io::Error::last_os_error();
                        if unlink_err.raw_os_error() != Some(libc::ENOENT) {
                            sync_failures.push(format!(
                                "failed removing retained backup '{}' for '{}': {}",
                                backup_cstr.to_string_lossy(),
                                item.rel_display,
                                unlink_err
                            ));
                            keep_item = true;
                        } else {
                            item.backup_cstr = None;
                            item.expected_dest_id = None;
                        }
                    } else {
                        item.backup_cstr = None;
                        item.expected_dest_id = None;
                    }
                } else {
                    item.backup_cstr = None;
                    item.expected_dest_id = None;
                }
            } else {
                let stat_err = std::io::Error::last_os_error();
                if stat_err.raw_os_error() != Some(libc::ENOENT) {
                    sync_failures.push(format!(
                        "failed inspecting retained backup '{}' for '{}': {}",
                        backup_cstr.to_string_lossy(),
                        item.rel_display,
                        stat_err
                    ));
                    keep_item = true;
                } else {
                    item.backup_cstr = None;
                    item.expected_dest_id = None;
                }
            }
        }
        if let Some((ref extra_cstr, extra_id)) = item.extra_src_link {
            if let Err(extra_err) =
                unix_unlink_verified_regular_in_dir(dir_fd, extra_cstr, extra_id)
            {
                sync_failures.push(format!(
                    "failed removing leftover source alias '{}' for '{}': {}",
                    extra_cstr.to_string_lossy(),
                    item.rel_display,
                    extra_err
                ));
                keep_item = true;
            } else {
                item.extra_src_link = None;
            }
        }
        drop(parent_resolved);
        if keep_item {
            remaining_pending.push(item);
        }
    }
    *pending_sync = remaining_pending;
    let mut remaining_dir_parent_sync: Vec<Option<usize>> = Vec::new();
    let mut scratch: Vec<std::ffi::OsString> = Vec::new();
    for opt_parent_idx in std::mem::take(pending_created_dir_parent_sync) {
        let (expected_dir_id, rel_display) = match opt_parent_idx {
            Some(p_idx) => {
                created_dirs.fill_comps(p_idx, &mut scratch);
                let label = scratch
                    .iter()
                    .map(|c| c.to_string_lossy())
                    .collect::<Vec<_>>()
                    .join("/");
                (Some(created_dirs.nodes[p_idx].dir_id), label)
            }
            None => {
                scratch.clear();
                (None, "<extract_root>".to_string())
            }
        };
        let parent_resolved =
            match resolve_parent_comps(root, &scratch, expected_dir_id, &rel_display, &tracker) {
                Ok(p) => p,
                Err(err) => {
                    had_dir_sync_failure = true;
                    sync_failures.push(format!(
                        "'{}' parent dir unavailable for sync ({:#})",
                        rel_display, err
                    ));
                    remaining_dir_parent_sync.push(opt_parent_idx);
                    continue;
                }
            };
        let dir_file = parent_resolved.as_file();
        let sync_ok = match file_identity(dir_file) {
            Ok(dir_id) => {
                let res = dir_sync_state.entry(dir_id).or_insert_with(|| {
                    if fail_dir_sync {
                        Err("injected parent directory sync failure".to_string())
                    } else {
                        unix_sync_dir_best_effort(dir_file, "commit cleanup")
                            .map_err(|e| format!("{:#}", e))
                    }
                });
                match res {
                    Ok(()) => true,
                    Err(msg) => {
                        had_dir_sync_failure = true;
                        sync_failures.push(format!(
                            "parent directory sync failed for '{}': {}",
                            rel_display, msg
                        ));
                        false
                    }
                }
            }
            Err(err) => {
                had_dir_sync_failure = true;
                sync_failures.push(format!(
                    "failed inspecting parent dir for '{}' sync: {:#}",
                    rel_display, err
                ));
                false
            }
        };
        drop(parent_resolved);
        if !sync_ok {
            remaining_dir_parent_sync.push(opt_parent_idx);
        }
    }
    *pending_created_dir_parent_sync = remaining_dir_parent_sync;
    *peak_parent_dirs_out = (*peak_parent_dirs_out).max(tracker.peak());
    if !sync_failures.is_empty() {
        let prefix = if had_dir_sync_failure {
            "commit directory sync failed; backup(s) retained where applicable"
        } else {
            "commit backup cleanup failed; backup(s) retained where applicable"
        };
        bail!("{}: {}", prefix, sync_failures.join("; "));
    }
    Ok(())
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn unix_open_file_nofollow_rel_checked_track(
    root: &File,
    comps: &[std::ffi::OsString],
    rel_display: &str,
    create: bool,
    allow_overwrite: bool,
    seen_inodes: Option<&mut std::collections::HashSet<(u64, u64)>>,
    mut created_new_dirs: Option<&mut TrackedDirs>,
) -> Result<OpenedUnpackFile> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};

    if comps.is_empty() {
        bail!(
            "security: rejected empty archive file path '{}'",
            rel_display
        );
    }
    let mut cur_dir: Option<File> = None;
    let mut parent_node_idx: Option<usize> = None;
    for dir_comp in &comps[..comps.len() - 1] {
        let parent_ref = cur_dir.as_ref().unwrap_or(root);
        let (d, dir_created) = unix_open_dir_comp_nofollow_track(parent_ref, dir_comp, create)?;
        if let Some(ref mut dirs) = created_new_dirs {
            let did = file_identity(&d)?;
            parent_node_idx = Some(dirs.record(parent_node_idx, dir_comp, did, dir_created));
        }
        cur_dir = Some(d);
    }
    let parent_ref = cur_dir.as_ref().unwrap_or(root);
    if create {
        unix_verify_dir_controlled_by_caller(parent_ref.as_raw_fd(), rel_display)?;
    }
    let file_name = &comps[comps.len() - 1];
    let c_file = CString::new(file_name.as_bytes()).context("file name contains NUL byte")?;

    let create_staged_tmp = |parent_fd: libc::c_int,
                             rel_display: &str|
     -> Result<(File, std::ffi::OsString, CString, Option<Vec<u8>>)> {
        static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        for _ in 0..32 {
            let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let cand = format!(".cg_unpack_tmp_{}_{}", std::process::id(), seq);
            let c_tmp = CString::new(cand.as_str()).unwrap();
            let tfd = unsafe {
                libc::openat(
                    parent_fd,
                    c_tmp.as_ptr(),
                    libc::O_WRONLY
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC
                        | libc::O_NONBLOCK
                        | libc::O_CREAT
                        | libc::O_EXCL,
                    0o600 as libc::c_uint,
                )
            };
            if tfd >= 0 {
                let f = unsafe { File::from_raw_fd(tfd) };
                // Capture any macOS inherited ACL before clearing it so new members restore it at publication
                // while remaining strictly private during decoding.
                #[cfg(target_os = "macos")]
                let captured_inherited_acl =
                    match macos_acl::read_extended_acl(f.as_raw_fd(), rel_display) {
                        Ok(acl) => acl,
                        Err(err) => {
                            drop(f);
                            unsafe {
                                let _ = libc::unlinkat(parent_fd, c_tmp.as_ptr(), 0);
                            }
                            return Err(err).with_context(|| {
                                format!(
                                    "failed capturing inherited macOS ACL on staging file for {}",
                                    rel_display
                                )
                            });
                        }
                    };
                #[cfg(not(target_os = "macos"))]
                let captured_inherited_acl: Option<Vec<u8>> = None;

                #[cfg(target_os = "macos")]
                if let Err(err) =
                    macos_acl::apply_and_verify_extended_acl(f.as_raw_fd(), None, rel_display)
                {
                    drop(f);
                    unsafe {
                        let _ = libc::unlinkat(parent_fd, c_tmp.as_ptr(), 0);
                    }
                    return Err(err).with_context(|| {
                        format!(
                            "failed clearing inherited macOS ACL on staging file for {}",
                            rel_display
                        )
                    });
                }

                // Set and verify mode 0600 on the creation handle independently of the process umask
                // (e.g. `umask 0400` would otherwise leave mode 0200 and break non-root read-only reopen).
                if unsafe { libc::fchmod(f.as_raw_fd(), 0o600) } != 0 {
                    let err = std::io::Error::last_os_error();
                    drop(f);
                    unsafe {
                        let _ = libc::unlinkat(parent_fd, c_tmp.as_ptr(), 0);
                    }
                    return Err(err).with_context(|| {
                        format!(
                            "failed setting 0600 mode on staging file for {}",
                            rel_display
                        )
                    });
                }
                let mut tmp_st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstat(f.as_raw_fd(), &mut tmp_st) } != 0 {
                    let err = std::io::Error::last_os_error();
                    drop(f);
                    unsafe {
                        let _ = libc::unlinkat(parent_fd, c_tmp.as_ptr(), 0);
                    }
                    return Err(err).with_context(|| {
                        format!(
                            "failed verifying 0600 mode on staging file for {}",
                            rel_display
                        )
                    });
                }
                if (u32::from(tmp_st.st_mode as u16) & 0o7777) != 0o600 {
                    let got_mode = u32::from(tmp_st.st_mode as u16) & 0o7777;
                    drop(f);
                    unsafe {
                        let _ = libc::unlinkat(parent_fd, c_tmp.as_ptr(), 0);
                    }
                    bail!(
                        "unexpected mode {:o} on staging file for {} (expected 0600)",
                        got_mode,
                        rel_display
                    );
                }

                return Ok((
                    f,
                    std::ffi::OsString::from(cand),
                    c_tmp,
                    captured_inherited_acl,
                ));
            }
            let e2 = std::io::Error::last_os_error();
            if e2.raw_os_error() != Some(libc::EEXIST) {
                return Err(e2).with_context(|| format!("failed staging file for {}", rel_display));
            }
        }
        bail!("failed allocating unique staging file for {}", rel_display)
    };

    let (f, staged_meta) = if !create {
        let flags = libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
        let fd = unsafe { libc::openat(parent_ref.as_raw_fd(), c_file.as_ptr(), flags, 0) };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ELOOP) {
                bail!(
                    "security: refused symlink target '{}' during unpack",
                    rel_display
                );
            }
            return Err(err).with_context(|| format!("failed opening {}", rel_display));
        }
        (unsafe { File::from_raw_fd(fd) }, None)
    } else {
        // Stage EVERY member (both new members and overwrites) under a private 0600 temporary name
        // so unvalidated/partial contents are never visible at the final path before `commit()`.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let stat_rc = unsafe {
            libc::fstatat(
                parent_ref.as_raw_fd(),
                c_file.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if stat_rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ENOENT) {
                return Err(err).with_context(|| format!("failed inspecting {}", rel_display));
            }
            let (tmp_f, tmp_os, tmp_cstr, _inherited_acl) =
                create_staged_tmp(parent_ref.as_raw_fd(), rel_display)?;
            (
                tmp_f,
                Some((
                    tmp_os,
                    tmp_cstr,
                    StagedKind::NewMember {
                        #[cfg(target_os = "macos")]
                        inherited_acl: _inherited_acl,
                    },
                )),
            )
        } else {
            let ftype = st.st_mode & libc::S_IFMT;
            if ftype == libc::S_IFLNK {
                bail!(
                    "security: refused symlink target '{}' during unpack",
                    rel_display
                );
            }
            if !allow_overwrite {
                bail!(
                    "refusing to overwrite existing '{}' during implicit unpack; pass -o to extract to an existing destination",
                    rel_display
                );
            }
            if ftype != libc::S_IFREG {
                bail!("security: target '{}' is not a regular file", rel_display);
            }
            let existing_id = (st.st_dev as u64, st.st_ino as u64);
            if let Some(ref seen) = seen_inodes
                && seen.contains(&existing_id)
            {
                bail!(
                    "security: duplicate destination alias '{}' during unpack",
                    rel_display
                );
            }
            let ro_fd = unsafe {
                crate::scheduler::unix_openat_inspect_no_read(parent_ref.as_raw_fd(), &c_file)
            };
            if ro_fd < 0 {
                let e_ro = std::io::Error::last_os_error();
                return Err(e_ro).with_context(|| {
                    format!(
                        "refusing overwrite of '{}': cannot verify destination access restrictions",
                        rel_display
                    )
                });
            }
            let ro_f = unsafe { File::from_raw_fd(ro_fd) };
            let ro_meta = ro_f.metadata()?;
            if ro_meta.dev() != st.st_dev as u64 || ro_meta.ino() != st.st_ino as u64 {
                bail!(
                    "security: destination '{}' changed before overwrite staging",
                    rel_display
                );
            }
            let restrictions = unix_capture_file_restrictions(&ro_f, rel_display)?;
            drop(ro_f);
            let (tmp_f, tmp_os, tmp_cstr, _) =
                create_staged_tmp(parent_ref.as_raw_fd(), rel_display)?;
            (
                tmp_f,
                Some((
                    tmp_os,
                    tmp_cstr,
                    StagedKind::Overwrite {
                        expected_dest_id: existing_id,
                        dest_restrictions: restrictions,
                    },
                )),
            )
        }
    };

    let cleanup_staged = |parent_fd: libc::c_int, staged_c: Option<&CString>| {
        if let Some(ct) = staged_c {
            unsafe {
                libc::unlinkat(parent_fd, ct.as_ptr(), 0);
            }
        }
    };

    let staged_c_ref = staged_meta.as_ref().map(|(_, c, _)| c);
    let meta = match f.metadata() {
        Ok(m) => m,
        Err(e) => {
            cleanup_staged(parent_ref.as_raw_fd(), staged_c_ref);
            return Err(e.into());
        }
    };
    if !meta.is_file() {
        cleanup_staged(parent_ref.as_raw_fd(), staged_c_ref);
        bail!("security: target '{}' is not a regular file", rel_display);
    }
    let fid = (meta.dev(), meta.ino());
    if let Some(seen) = seen_inodes {
        if let Some((
            _,
            _,
            StagedKind::Overwrite {
                expected_dest_id, ..
            },
        )) = &staged_meta
            && !seen.insert(*expected_dest_id)
        {
            cleanup_staged(parent_ref.as_raw_fd(), staged_c_ref);
            bail!(
                "security: duplicate destination alias '{}' during unpack",
                rel_display
            );
        }
        if !seen.insert(fid) {
            cleanup_staged(parent_ref.as_raw_fd(), staged_c_ref);
            bail!(
                "security: duplicate destination alias '{}' during unpack",
                rel_display
            );
        }
    }
    let staged = staged_meta.map(|(tmp_os, _, kind)| {
        let mut tmp_comps = comps[..comps.len() - 1].to_vec();
        tmp_comps.push(tmp_os);
        StagedReplacement {
            target_comps: comps.to_vec(),
            tmp_comps,
            rel_display: rel_display.to_string(),
            kind,
            staged_file_id: fid,
            published: false,
            #[cfg(unix)]
            unresolved_published_target: false,
        }
    });
    Ok(OpenedUnpackFile {
        file: f,
        file_id: fid,
        staged,
    })
}

impl MultiFileUnpacker {
    pub fn prepare(
        dest_root: &Path,
        files: &[PackedFileEntry],
        total_orig_size: u64,
        allow_overwrite: bool,
    ) -> Result<Self> {
        #[cfg(unix)]
        let fd_budget = unix_fd_handle_budget();
        #[cfg(not(unix))]
        let fd_budget = 256usize;
        Self::prepare_with_fd_budget(
            dest_root,
            files,
            total_orig_size,
            allow_overwrite,
            fd_budget,
        )
    }

    pub(crate) fn prepare_with_fd_budget(
        dest_root: &Path,
        files: &[PackedFileEntry],
        total_orig_size: u64,
        allow_overwrite: bool,
        fd_budget: usize,
    ) -> Result<Self> {
        // Phase 1: Complete pure-memory validation BEFORE creating or modifying any files/directories!
        let case_insensitive = dest_is_case_insensitive(dest_root);
        let mut metadata_bytes = 0usize;
        let parsed_entries = validate_manifest_entries_for_case(
            files,
            total_orig_size,
            case_insensitive,
            &mut metadata_bytes,
        )?;

        // Phase 2: Filesystem creation & handle-anchored staged overwrite
        // (atomically track newly created destination root and any newly created parent ancestors,
        // while preserving pre-existing directories).
        let mut created_output_ancestors: Vec<(PathBuf, (u64, u64))> = Vec::new();
        if let Some(parent) = dest_root.parent()
            && !parent.as_os_str().is_empty()
            && let Err(e) = create_dir_all_tracked(parent, &mut created_output_ancestors)
        {
            remove_created_ancestors_checked(&created_output_ancestors);
            return Err(e);
        }
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut dir_builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            dir_builder.mode(0o700);
        }
        let created_dest_root_path = match dir_builder.create(dest_root) {
            Ok(()) => Some(dest_root.to_path_buf()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if !allow_overwrite {
                    remove_created_ancestors_checked(&created_output_ancestors);
                    bail!(
                        "refusing to extract into existing '{}' with implicit output path; pass {} to use an existing destination",
                        dest_root.display(),
                        crate::nl::format_output_arg_for_shell(dest_root)
                    );
                }
                None
            }
            Err(e) => {
                remove_created_ancestors_checked(&created_output_ancestors);
                return Err(e).with_context(|| {
                    format!(
                        "failed creating extract destination {}",
                        dest_root.display()
                    )
                });
            }
        };
        // Only read the parent's default POSIX ACL when creating a new extraction root so extraction
        // into an existing destination succeeds even if the parent grants search (--x) without read.
        #[cfg(target_os = "linux")]
        let created_root_parent_default_acl: Option<Vec<u8>> = if let Some(ref root_path) =
            created_dest_root_path
        {
            use std::os::unix::io::AsRawFd;
            let parent_path = match dest_root.parent() {
                Some(p) if !p.as_os_str().is_empty() => p,
                _ => Path::new("."),
            };
            let acl_res: Result<Option<Vec<u8>>> = (|| {
                let p_dir = unix_open_dir_pin_nofollow(parent_path)?;
                linux_read_posix_default_acl(p_dir.as_raw_fd(), &parent_path.display().to_string())
            })();
            match acl_res {
                Ok(acl) => acl,
                Err(err) => {
                    let _ = fs::remove_dir(root_path);
                    remove_created_ancestors_checked(&created_output_ancestors);
                    return Err(err);
                }
            }
        } else {
            None
        };
        let root_dir = if let Some(ref root_path) = created_dest_root_path {
            #[cfg(unix)]
            {
                use std::ffi::CString;
                use std::os::unix::ffi::OsStrExt;
                let raw_bytes = root_path.as_os_str().as_bytes();
                let mut end = raw_bytes.len();
                while end > 1 && raw_bytes[end - 1] == b'/' {
                    end -= 1;
                }
                let open_res: Result<File> = (|| {
                    let c_root = CString::new(&raw_bytes[..end])
                        .context("destination root contains NUL byte")?;
                    unix_open_newly_created_dir_0700(
                        libc::AT_FDCWD,
                        &c_root,
                        &root_path.display().to_string(),
                    )
                })();
                match open_res {
                    Ok(d) => d,
                    Err(e) => {
                        let _ = fs::remove_dir(root_path);
                        remove_created_ancestors_checked(&created_output_ancestors);
                        return Err(e);
                    }
                }
            }
            #[cfg(not(unix))]
            {
                match open_root_dir_nofollow(root_path) {
                    Ok(d) => d,
                    Err(e) => {
                        let _ = fs::remove_dir(root_path);
                        remove_created_ancestors_checked(&created_output_ancestors);
                        return Err(e);
                    }
                }
            }
        } else {
            match open_root_dir_nofollow(dest_root) {
                Ok(d) => d,
                Err(e) => {
                    remove_created_ancestors_checked(&created_output_ancestors);
                    return Err(e);
                }
            }
        };
        let root_dir_id = match file_identity(&root_dir) {
            Ok(id) => id,
            Err(e) => {
                drop(root_dir);
                if let Some(ref root_path) = created_dest_root_path {
                    let _ = fs::remove_dir(root_path);
                }
                remove_created_ancestors_checked(&created_output_ancestors);
                return Err(e);
            }
        };
        let dest_root_path = if dest_root.is_absolute() {
            dest_root.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(dest_root))
                .unwrap_or_else(|_| dest_root.to_path_buf())
        };
        let created_dest_root = created_dest_root_path.map(|root_path| (root_path, root_dir_id));
        let mut seen_inodes = std::collections::HashSet::with_capacity(files.len());

        let mut file_spans = Vec::new();
        let mut staged_replacements: Vec<StagedReplacement> = Vec::new();
        let mut created_dirs = TrackedDirs::default();
        let phase2_res: Result<()> = (|| {
            for (comps, f) in parsed_entries {
                if f.is_dir {
                    let mut cur_dir: Option<File> = None;
                    let mut parent_node_idx: Option<usize> = None;
                    for comp in &comps {
                        let parent_ref = cur_dir.as_ref().unwrap_or(&root_dir);
                        let (d, dir_created) =
                            open_dir_comp_nofollow_track(parent_ref, comp, true)?;
                        let did = file_identity(&d)?;
                        parent_node_idx =
                            Some(created_dirs.record(parent_node_idx, comp, did, dir_created));
                        cur_dir = Some(d);
                    }
                } else {
                    let opened = open_file_nofollow_rel_checked_track(
                        &root_dir,
                        &comps,
                        &f.rel_path,
                        true,
                        allow_overwrite,
                        Some(&mut seen_inodes),
                        Some(&mut created_dirs),
                    )?;
                    let write_comps = if let Some(staged) = opened.staged {
                        let acl_cap: usize = match &staged.kind {
                            #[cfg(unix)]
                            StagedKind::Overwrite {
                                dest_restrictions, ..
                            } => dest_restrictions.acl.as_ref().map_or(0, Vec::capacity),
                            #[cfg(target_os = "macos")]
                            StagedKind::NewMember { inherited_acl } => {
                                inherited_acl.as_ref().map_or(0, Vec::capacity)
                            }
                            #[allow(unreachable_patterns)]
                            _ => 0,
                        };
                        let tmp_comps_bytes = comps_metadata_bytes(&staged.tmp_comps);
                        let staged_mem = staged_file_metadata_bytes(
                            &staged.target_comps,
                            tmp_comps_bytes,
                            staged.rel_display.len(),
                            acl_cap,
                        );
                        let tmp_comps = staged.tmp_comps.clone();
                        // Register BEFORE charging metadata bytes so a budget error still unlinks the staged file.
                        staged_replacements.push(staged);
                        charge_manifest_metadata_bytes(&mut metadata_bytes, staged_mem)?;
                        tmp_comps
                    } else {
                        comps.clone()
                    };
                    if f.size > 0 {
                        opened.file.set_len(f.size)?;
                        let target = if file_spans.len() < fd_budget {
                            UnpackTarget::Handle(Arc::new(opened.file))
                        } else {
                            let span_mem = write_comps.iter().fold(
                                std::mem::size_of::<(u64, u64, UnpackTarget)>(),
                                |acc, c| {
                                    acc.saturating_add(c.len())
                                        .saturating_add(std::mem::size_of::<std::ffi::OsString>())
                                },
                            );
                            charge_manifest_metadata_bytes(&mut metadata_bytes, span_mem)?;
                            UnpackTarget::ReopenComps {
                                comps: write_comps,
                                file_id: opened.file_id,
                            }
                        };
                        file_spans.push((f.stream_offset, f.size, target));
                    }
                }
            }
            Ok(())
        })();
        if let Err(e) = phase2_res {
            drop(file_spans);
            for staged in staged_replacements.iter().rev() {
                unlink_created_file_rel_checked(
                    &root_dir,
                    &staged.tmp_comps,
                    staged.staged_file_id,
                );
            }
            created_dirs.remove_created_dirs_checked(&root_dir);
            drop(root_dir);
            if let Some((ref root_path, root_id)) = created_dest_root {
                remove_created_dest_root_checked(root_path, root_id);
            }
            remove_created_ancestors_checked(&created_output_ancestors);
            return Err(e);
        }
        file_spans.sort_by_key(|&(off, _, _)| off);
        Ok(Self {
            file_spans,
            dest_root_path,
            root_dir_id,
            root_dir: Some(root_dir),
            staged_replacements,
            #[cfg(unix)]
            pending_unix_sync: Vec::new(),
            #[cfg(unix)]
            pending_created_dir_parent_sync: Vec::new(),
            #[cfg(unix)]
            members_published: false,
            #[cfg(unix)]
            pending_dest_root_parent_sync: false,
            #[cfg(unix)]
            pending_created_dir_chmods: Vec::new(),
            #[cfg(unix)]
            pending_root_chmod: false,
            #[cfg(target_os = "linux")]
            created_root_parent_default_acl,
            #[cfg(unix)]
            last_commit_peak_parent_dirs: 0,
            #[cfg(windows)]
            pending_win_backups: Vec::new(),
            #[cfg(windows)]
            win_members_published: false,
            created_dirs,
            created_dest_root,
            created_output_ancestors,
            fd_budget,
            committed: false,
        })
    }

    #[cfg(unix)]
    fn commit_unix_inner(
        &mut self,
        fail_idx: Option<usize>,
        fail_dir_sync: bool,
        fail_root_chmod: bool,
    ) -> Result<()> {
        if self.committed {
            return Ok(());
        }
        // Close open write handles before restoring restrictions and publishing renames.
        self.file_spans.clear();
        let root_dir = self
            .root_dir
            .as_ref()
            .context("unpacker root handle closed")?;
        if !self.members_published {
            verify_output_root_matches_pinned(&self.dest_root_path, self.root_dir_id)?;
        }
        if !self.members_published
            || !self.pending_unix_sync.is_empty()
            || !self.pending_created_dir_parent_sync.is_empty()
        {
            let enqueue_created_dir_parents = !self.members_published;
            let commit_res = unix_commit_staged_replacements_inner(
                root_dir,
                &mut self.staged_replacements,
                &self.created_dirs,
                enqueue_created_dir_parents,
                &mut self.pending_unix_sync,
                &mut self.pending_created_dir_parent_sync,
                self.fd_budget,
                fail_idx,
                fail_dir_sync,
                &mut self.last_commit_peak_parent_dirs,
            );
            if enqueue_created_dir_parents
                && (commit_res.is_ok()
                    || !self.pending_unix_sync.is_empty()
                    || !self.pending_created_dir_parent_sync.is_empty())
            {
                self.members_published = true;
                if self.created_dest_root.is_some() {
                    self.pending_dest_root_parent_sync = true;
                    self.pending_root_chmod = true;
                }
                self.pending_created_dir_chmods = self
                    .created_dirs
                    .nodes
                    .iter()
                    .enumerate()
                    .filter_map(|(i, n)| n.created.then_some(i))
                    .collect();
            }
            commit_res?;
        }
        if self.pending_dest_root_parent_sync {
            if fail_dir_sync {
                bail!("injected extract root parent directory sync failure");
            }
            if let Some((ref root_path, _)) = self.created_dest_root {
                let parent_path = match root_path.parent() {
                    Some(p) if !p.as_os_str().is_empty() => p,
                    _ => Path::new("."),
                };
                let parent_f = unix_open_dir_pin_nofollow(parent_path)?;
                unix_sync_dir_best_effort(&parent_f, "extract root parent sync")?;
            }
            self.pending_dest_root_parent_sync = false;
        }
        // Restore final permissions on newly created subdirectories deepest-first while all
        // ancestors (including the newly created root) still retain 0700 working permissions.
        while let Some(&node_idx) = self.pending_created_dir_chmods.last() {
            let node = &self.created_dirs.nodes[node_idx];
            let mut comps = Vec::new();
            self.created_dirs.fill_comps(node_idx, &mut comps);
            let label = comps
                .iter()
                .map(|c| c.to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            let (leaf, parents) = comps
                .split_last()
                .context("invalid created directory path during permission restore")?;
            let mut cur_dir: Option<File> = None;
            for dir_comp in parents {
                let parent_ref = cur_dir.as_ref().unwrap_or(root_dir);
                let (d, _) = unix_open_dir_comp_nofollow_track(parent_ref, dir_comp, false)?;
                cur_dir = Some(d);
            }
            let parent_ref = cur_dir.as_ref().unwrap_or(root_dir);
            #[cfg(target_os = "linux")]
            let (target_dir, is_opath) = match unix_open_dir_comp_nofollow_track(
                parent_ref, leaf, false,
            ) {
                Ok((d, _)) => (d, false),
                Err(open_err)
                    if open_err.chain().any(|c| {
                        c.downcast_ref::<std::io::Error>().is_some_and(|io_e| {
                            matches!(io_e.raw_os_error(), Some(libc::EACCES | libc::EPERM))
                        })
                    }) =>
                {
                    use std::ffi::CString;
                    use std::os::unix::ffi::OsStrExt;
                    use std::os::unix::io::{AsRawFd, FromRawFd};
                    let c_leaf = CString::new(leaf.as_bytes())
                        .context("directory name contains NUL byte")?;
                    let opath_fd = unsafe {
                        libc::openat(
                            parent_ref.as_raw_fd(),
                            c_leaf.as_ptr(),
                            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                            0,
                        )
                    };
                    if opath_fd < 0 {
                        return Err(open_err);
                    }
                    let opath_f = unsafe { File::from_raw_fd(opath_fd) };
                    let mut st: libc::stat = unsafe { std::mem::zeroed() };
                    if unsafe { libc::fstat(opath_f.as_raw_fd(), &mut st) } != 0
                        || (st.st_mode & libc::S_IFMT) != libc::S_IFDIR
                    {
                        bail!(
                            "security: newly created directory '{}' is no longer a directory before final permission restoration",
                            label
                        );
                    }
                    (opath_f, true)
                }
                Err(open_err) => return Err(open_err),
            };
            #[cfg(not(target_os = "linux"))]
            let (target_dir, _) = unix_open_dir_comp_nofollow_track(parent_ref, leaf, false)?;
            if file_identity(&target_dir)? != node.dir_id {
                bail!(
                    "security: newly created directory '{}' changed before final permission restoration",
                    label
                );
            }
            #[cfg(target_os = "linux")]
            {
                use std::os::unix::io::AsRawFd;
                let parent_default_acl =
                    linux_read_posix_default_acl(parent_ref.as_raw_fd(), &label)?;
                linux_apply_and_verify_new_dir_permissions(
                    parent_default_acl.as_deref(),
                    &target_dir,
                    is_opath,
                    &label,
                )?;
            }
            #[cfg(not(target_os = "linux"))]
            {
                use std::os::unix::io::AsRawFd;
                let final_mode = 0o777 & !unix_process_umask();
                if unsafe { libc::fchmod(target_dir.as_raw_fd(), final_mode) } != 0 {
                    return Err(std::io::Error::last_os_error()).with_context(|| {
                        format!(
                            "failed restoring final permissions on newly created directory '{}'",
                            label
                        )
                    });
                }
            }
            self.pending_created_dir_chmods.pop();
        }
        if self.pending_root_chmod {
            if fail_root_chmod {
                bail!("injected root permission restoration failure");
            }
            #[cfg(target_os = "linux")]
            {
                let root_label = self
                    .created_dest_root
                    .as_ref()
                    .map(|(p, _)| p.display().to_string())
                    .unwrap_or_else(|| "<extract_root>".to_string());
                linux_apply_and_verify_new_dir_permissions(
                    self.created_root_parent_default_acl.as_deref(),
                    root_dir,
                    false,
                    &root_label,
                )?;
            }
            #[cfg(not(target_os = "linux"))]
            {
                use std::os::unix::io::AsRawFd;
                let final_mode = 0o777 & !unix_process_umask();
                if unsafe { libc::fchmod(root_dir.as_raw_fd(), final_mode) } != 0 {
                    return Err(std::io::Error::last_os_error()).context(
                        "failed restoring final permissions on newly created extract root",
                    );
                }
            }
            self.pending_root_chmod = false;
        }
        self.committed = true;
        Ok(())
    }

    /// Publish all staged files (new members and overwrites) atomically per member after extraction
    /// and validation succeed (not as a single archive-wide transaction). Mid-commit failures perform
    /// best-effort rollback of earlier members; directory fsync, backup cleanup, and final directory
    /// permission restoration run in a separate retryable post-publication phase.
    pub fn commit(&mut self) -> Result<()> {
        #[cfg(unix)]
        {
            self.commit_unix_inner(None, false, false)
        }
        #[cfg(not(unix))]
        {
            if self.committed {
                return Ok(());
            }
            // Close open write handles before restoring restrictions and publishing renames.
            self.file_spans.clear();
            let root_dir = self
                .root_dir
                .as_ref()
                .context("unpacker root handle closed")?;
            #[cfg(windows)]
            {
                if !self.win_members_published {
                    verify_output_root_matches_pinned(&self.dest_root_path, self.root_dir_id)?;
                }
                win_rel::commit_staged_replacements(
                    root_dir,
                    &mut self.staged_replacements,
                    &mut self.pending_win_backups,
                    &mut self.win_members_published,
                    self.fd_budget,
                )?;
            }
            self.committed = true;
            Ok(())
        }
    }

    pub(crate) fn has_pending_post_publish_work(&self) -> bool {
        #[cfg(unix)]
        {
            !self.pending_unix_sync.is_empty()
                || !self.pending_created_dir_parent_sync.is_empty()
                || self.pending_dest_root_parent_sync
                || !self.pending_created_dir_chmods.is_empty()
                || self.pending_root_chmod
        }
        #[cfg(windows)]
        {
            self.win_members_published || !self.pending_win_backups.is_empty()
        }
        #[cfg(not(any(unix, windows)))]
        {
            false
        }
    }

    pub(crate) fn pending_post_publish_report(&self) -> Option<String> {
        #[cfg(unix)]
        {
            if !self.has_pending_post_publish_work() {
                return None;
            }
            let pub_owned: Vec<String> = self
                .staged_replacements
                .iter()
                .filter(|s| s.published)
                .map(|s| s.rel_display.clone())
                .collect();
            let backups: Vec<String> = self
                .pending_unix_sync
                .iter()
                .flat_map(|p| {
                    let parent_rel = p
                        .parent_comps
                        .iter()
                        .map(|c| c.to_string_lossy())
                        .collect::<Vec<_>>()
                        .join("/");
                    let fmt = |name: &std::ffi::CString| {
                        if parent_rel.is_empty() {
                            format!("{} -> {}", p.rel_display, name.to_string_lossy())
                        } else {
                            format!(
                                "{} -> {}/{}",
                                p.rel_display,
                                parent_rel,
                                name.to_string_lossy()
                            )
                        }
                    };
                    p.backup_cstr
                        .as_ref()
                        .map(&fmt)
                        .into_iter()
                        .chain(p.extra_src_link.as_ref().map(|(c, _)| fmt(c)))
                })
                .collect();
            let preview = |items: &[String]| -> String {
                if items.len() <= 8 {
                    items.join(", ")
                } else {
                    format!("{} (+{} more)", items[..8].join(", "), items.len() - 8)
                }
            };
            let mut msg = format!(
                "{} output(s) already published [{}]",
                pub_owned.len(),
                preview(&pub_owned)
            );
            if !backups.is_empty() {
                msg.push_str(&format!(
                    "; {} retained backup/alias(es) [{}]",
                    backups.len(),
                    preview(&backups)
                ));
            }
            if !self.pending_created_dir_parent_sync.is_empty() {
                msg.push_str(&format!(
                    "; {} created directory parent sync(s) pending",
                    self.pending_created_dir_parent_sync.len()
                ));
            }
            if self.pending_dest_root_parent_sync {
                msg.push_str("; extract root parent directory sync pending");
            }
            if !self.pending_created_dir_chmods.is_empty() {
                msg.push_str(&format!(
                    "; {} created subdirectory permission restoration(s) pending",
                    self.pending_created_dir_chmods.len()
                ));
            }
            if self.pending_root_chmod {
                msg.push_str("; extract root final permission restoration pending");
            }
            Some(msg)
        }
        #[cfg(windows)]
        {
            if !self.win_members_published && self.pending_win_backups.is_empty() {
                return None;
            }
            let pub_owned: Vec<String> = self
                .staged_replacements
                .iter()
                .filter(|s| s.published)
                .map(|s| s.rel_display.clone())
                .collect();
            let backups: Vec<String> = self
                .pending_win_backups
                .iter()
                .map(|b| {
                    let parent_rel = b
                        .parent_comps
                        .iter()
                        .map(|c| c.to_string_lossy())
                        .collect::<Vec<_>>()
                        .join("/");
                    if parent_rel.is_empty() {
                        format!("{} -> {}", b.rel_display, b.bak_name)
                    } else {
                        format!("{} -> {}/{}", b.rel_display, parent_rel, b.bak_name)
                    }
                })
                .collect();
            let preview = |items: &[String]| -> String {
                if items.len() <= 8 {
                    items.join(", ")
                } else {
                    format!("{} (+{} more)", items[..8].join(", "), items.len() - 8)
                }
            };
            let mut msg = format!(
                "{} output(s) already published [{}]",
                pub_owned.len(),
                preview(&pub_owned)
            );
            if !backups.is_empty() {
                msg.push_str(&format!(
                    "; {} retained Windows backup(s) [{}]",
                    backups.len(),
                    preview(&backups)
                ));
            }
            Some(msg)
        }
        #[cfg(not(any(unix, windows)))]
        {
            None
        }
    }

    #[cfg(all(test, unix))]
    pub(crate) fn last_commit_peak_parent_dirs(&self) -> usize {
        self.last_commit_peak_parent_dirs
    }

    #[cfg(all(test, unix))]
    pub(crate) fn commit_with_fail_on_publish_index(
        &mut self,
        fail_idx: Option<usize>,
    ) -> Result<()> {
        self.commit_unix_inner(fail_idx, false, false)
    }

    #[cfg(all(test, unix))]
    pub(crate) fn commit_with_test_hooks(
        &mut self,
        fail_idx: Option<usize>,
        fail_dir_sync: bool,
    ) -> Result<()> {
        self.commit_unix_inner(fail_idx, fail_dir_sync, false)
    }

    #[cfg(all(test, unix))]
    pub(crate) fn commit_with_root_chmod_failure(&mut self, fail_root_chmod: bool) -> Result<()> {
        self.commit_unix_inner(None, false, fail_root_chmod)
    }

    pub fn write_slab(&self, slab_offset: u64, data: &[u8]) -> Result<()> {
        if data.is_empty() || self.file_spans.is_empty() {
            return Ok(());
        }
        let root_dir = self
            .root_dir
            .as_ref()
            .context("unpacker root handle closed")?;
        let slab_end = slab_offset
            .checked_add(data.len() as u64)
            .context("slab write offset overflow")?;
        // Binary search for the first file whose end > slab_offset
        let start_idx = self
            .file_spans
            .partition_point(|&(off, sz, _)| off.saturating_add(sz) <= slab_offset);
        for &(f_off, f_sz, ref target) in &self.file_spans[start_idx..] {
            if f_off >= slab_end {
                break;
            }
            let overlap_start = slab_offset.max(f_off);
            let overlap_end = slab_end.min(f_off.saturating_add(f_sz));
            if overlap_end <= overlap_start {
                continue;
            }
            let data_start = (overlap_start - slab_offset) as usize;
            let data_end = (overlap_end - slab_offset) as usize;
            let file_pos = overlap_start - f_off;

            match target {
                UnpackTarget::Handle(f) => {
                    crate::io_engine::write_all_at(f, &data[data_start..data_end], file_pos)?;
                }
                UnpackTarget::ReopenComps { comps, file_id } => {
                    let f = open_file_nofollow_rel(root_dir, comps, "unpacked entry", false, true)?;
                    if file_identity(&f)? != *file_id {
                        bail!("security: destination file identity changed before slab write");
                    }
                    crate::io_engine::write_all_at(&f, &data[data_start..data_end], file_pos)?;
                }
            }
        }
        Ok(())
    }
}

impl Drop for MultiFileUnpacker {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        // Release open file handles before removing staged/created entries (required on Windows).
        self.file_spans.clear();
        if let Some(root_dir) = self.root_dir.take() {
            for staged in self.staged_replacements.iter().rev() {
                if !staged.published {
                    unlink_created_file_rel_checked(
                        &root_dir,
                        &staged.tmp_comps,
                        staged.staged_file_id,
                    );
                    #[cfg(unix)]
                    if staged.unresolved_published_target {
                        unlink_created_file_rel_checked(
                            &root_dir,
                            &staged.target_comps,
                            staged.staged_file_id,
                        );
                    }
                }
            }
            #[cfg(unix)]
            let keep_published_dirs = self.members_published
                || !self.pending_created_dir_parent_sync.is_empty()
                || self.pending_dest_root_parent_sync
                || !self.pending_created_dir_chmods.is_empty()
                || self.pending_root_chmod;
            #[cfg(windows)]
            let keep_published_dirs =
                self.win_members_published || !self.pending_win_backups.is_empty();
            #[cfg(not(any(unix, windows)))]
            let keep_published_dirs = false;
            if !keep_published_dirs {
                self.created_dirs.remove_created_dirs_checked(&root_dir);
            }
            // Close the root directory handle BEFORE attempting identity-checked root removal
            // so Windows `.share_mode(0)` reopen in `remove_created_dest_root_checked` succeeds!
            drop(root_dir);
            if !keep_published_dirs {
                if let Some((ref root_path, root_id)) = self.created_dest_root {
                    remove_created_dest_root_checked(root_path, root_id);
                }
                remove_created_ancestors_checked(&self.created_output_ancestors);
            }
        }
    }
}
