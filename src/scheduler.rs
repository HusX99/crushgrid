use crate::archiver::{MultiFileStreamReader, MultiFileUnpacker, build_pack_plan};
use crate::codec::{
    CodecId, Preset, codec_compress_output_bound, codec_decode_working_mem,
    codec_encode_working_mem, compress_block, decompress_block, is_likely_incompressible,
    pick_auto_slab_codec, wire_expand_lz4_bounded, wire_expand_zstd1_bounded, wire_shrink_zstd1,
};
use crate::container::{
    CHUNK_FLAG_COMPRESSED, CHUNK_FLAG_DEDUP_REF, CHUNK_FLAG_RAW_STORED, ChunkIndexEntry,
    ContainerFormat, PackedFileEntry, finalize_sqz, read_manifest, slab_size_caps,
    write_sqz_header_placeholder, write_zstd_seekable_footer,
};
use crate::io_engine::{read_exact_at, write_all_at};
use crate::pool::{BudgetGuard, ByteBudget};
use crate::protocol::{
    DeadlineBufReader, DeadlineTcp, FLAG_ADMISSION_ERR, FLAG_ALLOW_RESP_LZ4, FLAG_ALLOW_RESP_ZSTD1,
    FLAG_DECOMPRESS, FLAG_RETRY_BUSY, FLAG_WIRE_LZ4, FLAG_WIRE_ZSTD1, FrameHeader, MsgType,
    OwnedDeadlineTcp, SecurityMode, WireCodec, WorkerCaps, arm_quickack, client_handshake,
    tune_tcp_stream,
};
use crate::resource::{NodeSpec, ProbedNode, local_worker_caps, resolve_target_addrs};
use anyhow::{Context, Result, bail};
use crossbeam_channel::{RecvTimeoutError, bounded, unbounded};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
#[cfg(not(unix))]
use std::fs::OpenOptions;
use std::io::{BufReader, BufWriter, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use xxhash_rust::xxh3::xxh3_64;

type PendingStreamEntry = (
    Arc<WorkTask>,
    TaskAttemptGuard,
    Instant,
    u64,
    Option<BudgetGuard>,
);

const DEFAULT_SCHEDULER_FRAME_IO_TIMEOUT_MS: u64 = 20_000;

#[cfg(test)]
thread_local! {
    static TEST_SCHEDULER_FRAME_IO_TIMEOUT_MS: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn scheduler_frame_io_timeout() -> Duration {
    #[cfg(test)]
    {
        let ms = TEST_SCHEDULER_FRAME_IO_TIMEOUT_MS
            .with(|c| c.get())
            .unwrap_or(DEFAULT_SCHEDULER_FRAME_IO_TIMEOUT_MS);
        Duration::from_millis(ms.max(50))
    }
    #[cfg(not(test))]
    {
        Duration::from_millis(DEFAULT_SCHEDULER_FRAME_IO_TIMEOUT_MS)
    }
}

#[cfg(test)]
pub(crate) fn set_scheduler_frame_io_timeout_ms_for_test(ms: Option<u64>) -> Option<u64> {
    TEST_SCHEDULER_FRAME_IO_TIMEOUT_MS.with(|c| c.replace(ms.map(|v| v.max(50))))
}

struct PendingStreamState {
    closed: bool,
    entries: HashMap<u64, PendingStreamEntry>,
    last_activity_at: Instant,
    min_response_start_deadline: Option<Instant>,
}

/// Compute a monotonic response-start deadline across pending stream entries so completing
/// an earlier heavy job never moves a queued/pending job's deadline earlier or ignores time
/// spent waiting behind earlier work on the worker.
pub(crate) fn compute_monotonic_response_start_deadline(
    earliest_dispatch: Instant,
    last_activity_at: Instant,
    prev_deadline: Option<Instant>,
    start_budget: Duration,
) -> Instant {
    let effective_start = earliest_dispatch.max(last_activity_at);
    let candidate = effective_start + start_budget;
    prev_deadline.map_or(candidate, |prev| prev.max(candidate))
}

/// Normalize lexical `.` and `..` segments in a Windows path tail (in native UTF-16 code units)
/// so verbatim `\\?\` / `\\?\UNC\` paths never retain unnormalized parent-directory segments.
#[cfg_attr(not(windows), allow(dead_code))]
fn normalize_win_abs_tail_wide(tail: &[u16]) -> Vec<u16> {
    const SLASH: u16 = b'\\' as u16;
    const DOT: u16 = b'.' as u16;
    let mut parts: Vec<&[u16]> = Vec::new();
    for seg in tail.split(|&c| c == SLASH) {
        if seg.is_empty() || seg == [DOT] {
            continue;
        }
        if seg == [DOT, DOT] {
            parts.pop();
        } else {
            parts.push(seg);
        }
    }
    let mut out = Vec::new();
    for (i, seg) in parts.iter().enumerate() {
        if i > 0 {
            out.push(SLASH);
        }
        out.extend_from_slice(seg);
    }
    out
}

/// Convert an absolute Windows filesystem path (as native UTF-16 code units, preserving isolated
/// surrogates verbatim without lossy UTF-8 conversion) into `\\?\` or `\\?\UNC\` form so
/// Win32 APIs such as `ReplaceFileW` and `MoveFileExW` accept paths longer than `MAX_PATH` (260 chars).
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn format_win_verbatim_abs_path_wide(raw: &[u16]) -> Vec<u16> {
    const BSLASH: u16 = b'\\' as u16;
    const FSLASH: u16 = b'/' as u16;
    const QMARK: u16 = b'?' as u16;
    const DOT: u16 = b'.' as u16;
    const COLON: u16 = b':' as u16;

    if raw.len() >= 4
        && raw[0] == BSLASH
        && raw[1] == BSLASH
        && (raw[2] == QMARK || raw[2] == DOT)
        && raw[3] == BSLASH
    {
        return raw.to_vec();
    }
    let normalized: Vec<u16> = raw
        .iter()
        .map(|&c| if c == FSLASH { BSLASH } else { c })
        .collect();
    if normalized.len() >= 2 && normalized[0] == BSLASH && normalized[1] == BSLASH {
        let unc_rest = &normalized[2..];
        if !unc_rest.is_empty() {
            let mut segs = unc_rest.splitn(3, |&c| c == BSLASH);
            if let (Some(server), Some(share)) = (segs.next(), segs.next())
                && !server.is_empty()
                && !share.is_empty()
            {
                let tail = normalize_win_abs_tail_wide(segs.next().unwrap_or(&[]));
                let mut out: Vec<u16> = r"\\?\UNC\".encode_utf16().collect();
                out.extend_from_slice(server);
                out.push(BSLASH);
                out.extend_from_slice(share);
                if !tail.is_empty() {
                    out.push(BSLASH);
                    out.extend_from_slice(&tail);
                }
                return out;
            }
            let mut out: Vec<u16> = r"\\?\UNC\".encode_utf16().collect();
            out.extend_from_slice(unc_rest);
            return out;
        }
        return raw.to_vec();
    }
    if normalized.len() >= 3
        && normalized[0] <= 0x7F
        && (normalized[0] as u8).is_ascii_alphabetic()
        && normalized[1] == COLON
        && normalized[2] == BSLASH
    {
        let tail = normalize_win_abs_tail_wide(&normalized[3..]);
        let mut out: Vec<u16> = r"\\?\".encode_utf16().collect();
        out.extend_from_slice(&normalized[..3]);
        out.extend_from_slice(&tail);
        return out;
    }
    raw.to_vec()
}

/// Convert an absolute Windows filesystem path into verbatim `\\?\` or `\\?\UNC\` form so
/// Win32 APIs such as `ReplaceFileW` accept paths longer than `MAX_PATH` (260 chars).
/// Resolves lexical `.` and `..` segments before prepending the verbatim prefix; leaves
/// relative paths and already-prefixed paths unchanged.
#[cfg(test)]
pub(crate) fn format_win_verbatim_abs_path(raw: &str) -> String {
    let wide: Vec<u16> = raw.encode_utf16().collect();
    String::from_utf16_lossy(&format_win_verbatim_abs_path_wide(&wide))
}

/// Join a resolved parent directory path and file name in native UTF-16 code units without lossy
/// UTF-8 conversion, preserving isolated UTF-16 surrogates verbatim.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn build_win_pinned_dest_path_wide(
    resolved_parent: &[u16],
    file_name: &[u16],
) -> Vec<u16> {
    const BSLASH: u16 = b'\\' as u16;
    const FSLASH: u16 = b'/' as u16;
    let mut end = resolved_parent.len();
    while end > 0 && (resolved_parent[end - 1] == BSLASH || resolved_parent[end - 1] == FSLASH) {
        end -= 1;
    }
    let mut joined = Vec::with_capacity(end + 1 + file_name.len());
    joined.extend_from_slice(&resolved_parent[..end]);
    joined.push(BSLASH);
    joined.extend_from_slice(file_name);
    format_win_verbatim_abs_path_wide(&joined)
}

/// Build a verbatim Windows destination path from the pinned parent directory's resolved path
/// (e.g. from `GetFinalPathNameByHandleW`) and the original file name so `..` components in the
/// user-supplied path cannot fail `ReplaceFileW` after adding `\\?\`.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn build_win_pinned_dest_path(
    resolved_parent: &Path,
    final_path: &Path,
) -> Result<PathBuf> {
    let file_name = final_path
        .file_name()
        .filter(|n| !n.is_empty())
        .with_context(|| {
            format!(
                "Windows destination path '{}' has no file name",
                final_path.display()
            )
        })?;
    #[cfg(windows)]
    {
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        let parent_w: Vec<u16> = resolved_parent.as_os_str().encode_wide().collect();
        let name_w: Vec<u16> = file_name.encode_wide().collect();
        let verbatim_w = build_win_pinned_dest_path_wide(&parent_w, &name_w);
        Ok(PathBuf::from(std::ffi::OsString::from_wide(&verbatim_w)))
    }
    #[cfg(not(windows))]
    {
        let parent_w: Vec<u16> = resolved_parent.to_string_lossy().encode_utf16().collect();
        let name_w: Vec<u16> = file_name.to_string_lossy().encode_utf16().collect();
        let verbatim_w = build_win_pinned_dest_path_wide(&parent_w, &name_w);
        Ok(PathBuf::from(String::from_utf16_lossy(&verbatim_w)))
    }
}

struct LocalActiveChunks {
    set: Mutex<HashSet<u64>>,
    cv: Condvar,
}

impl LocalActiveChunks {
    fn new() -> Self {
        Self {
            set: Mutex::new(HashSet::new()),
            cv: Condvar::new(),
        }
    }

    fn wake_all(&self) {
        let _g = self.set.lock().unwrap();
        self.cv.notify_all();
    }
}

struct LocalActiveChunkGuard {
    inner: Arc<LocalActiveChunks>,
    chunk_id: u64,
}

impl Drop for LocalActiveChunkGuard {
    fn drop(&mut self) {
        let mut g = self.inner.set.lock().unwrap();
        g.remove(&self.chunk_id);
        self.inner.cv.notify_all();
    }
}

type ActiveSockets = Arc<Mutex<Vec<(u64, TcpStream)>>>;

struct RegisteredSocketGuard {
    id: u64,
    sockets: ActiveSockets,
}

impl RegisteredSocketGuard {
    fn register(sockets: &ActiveSockets, stream: &TcpStream) -> Option<Self> {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        let dup = stream.try_clone().ok()?;
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        sockets.lock().unwrap().push((id, dup));
        Some(Self {
            id,
            sockets: sockets.clone(),
        })
    }
}

impl Drop for RegisteredSocketGuard {
    fn drop(&mut self) {
        let mut g = self.sockets.lock().unwrap();
        if let Some(pos) = g.iter().position(|(sid, _)| *sid == self.id) {
            g.swap_remove(pos);
        }
    }
}

struct JobCancelCtrl {
    job_done: Arc<AtomicBool>,
    mem_budget: ByteBudget,
    active_sockets: ActiveSockets,
    completed_set: Arc<Mutex<HashSet<u64>>>,
    produced_set: Arc<Mutex<HashSet<u64>>>,
    local_active_chunks: Arc<LocalActiveChunks>,
    admittable_nodes: Arc<Mutex<HashSet<usize>>>,
    fatal_err: Arc<Mutex<Option<String>>>,
    remote_required_tasks: Arc<AtomicUsize>,
}

impl JobCancelCtrl {
    fn is_chunk_won(&self, cid: u64) -> bool {
        self.completed_set.lock().unwrap().contains(&cid)
            || self.produced_set.lock().unwrap().contains(&cid)
    }

    fn record_fatal_error(&self, msg: String) {
        let mut g = self.fatal_err.lock().unwrap();
        if g.is_none() {
            *g = Some(msg);
        }
    }

    fn has_eligible_node(&self, rejected: &HashSet<usize>) -> bool {
        self.admittable_nodes
            .lock()
            .unwrap()
            .iter()
            .any(|id| !rejected.contains(id))
    }

    fn mark_node_exited(&self, node_idx: usize) {
        self.admittable_nodes.lock().unwrap().remove(&node_idx);
    }

    #[allow(deprecated)]
    fn mark_remote_task_done(&self) {
        let _ = self
            .remote_required_tasks
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                Some(n.saturating_sub(1))
            });
    }

    fn cancel(&self) {
        cancel_job(&self.job_done, &self.mem_budget, &self.active_sockets);
        self.local_active_chunks.wake_all();
    }
}

struct RemoteStreamExitGuard {
    active_remote_streams: Arc<AtomicUsize>,
    remote_required_tasks: Arc<AtomicUsize>,
    no_local_workers: bool,
    job_done: Arc<AtomicBool>,
    mem_budget: ByteBudget,
    active_sockets: ActiveSockets,
}

impl Drop for RemoteStreamExitGuard {
    fn drop(&mut self) {
        let prev = self.active_remote_streams.fetch_sub(1, Ordering::SeqCst);
        if self.no_local_workers
            && prev == 1
            && !self.job_done.load(Ordering::Acquire)
            && self.remote_required_tasks.load(Ordering::SeqCst) > 0
        {
            cancel_job(&self.job_done, &self.mem_budget, &self.active_sockets);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScheduleMode {
    Auto,
    ForceAll,
    LocalOnly,
}

impl ScheduleMode {
    pub fn from_str(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "force-all" | "force" | "all" => Ok(Self::ForceAll),
            "local-only" | "local" => Ok(Self::LocalOnly),
            _ => bail!(
                "invalid schedule mode '{}': use auto, force-all, or local-only",
                s
            ),
        }
    }
}

#[derive(Debug, Clone)]
pub struct JobSummary {
    pub elapsed_secs: f64,
    pub orig_bytes: u64,
    pub comp_bytes: u64,
    pub chunks: u64,
    pub block_size: usize,
    pub throughput_mbps: f64,
    pub ratio: f64,
    pub hedged_wins: u64,
    pub wire_saved_bytes: u64,
    pub dedup_saved_bytes: u64,
    pub raw_bypass_bytes: u64,
    pub blake3_hex: Option<String>,
    pub node_stats: Vec<NodeRunReport>,
}

#[derive(Debug, Clone)]
pub struct NodeRunReport {
    pub name: String,
    pub threads: usize,
    pub chunks_won: u64,
    pub orig_bytes: u64,
    pub wire_bytes: u64,
}

struct NodeStatsAtomic {
    name: String,
    threads: usize,
    chunks_won: AtomicU64,
    orig_bytes: AtomicU64,
    wire_bytes: AtomicU64,
}

impl NodeStatsAtomic {
    fn new(name: String, threads: usize) -> Self {
        Self {
            name,
            threads,
            chunks_won: AtomicU64::new(0),
            orig_bytes: AtomicU64::new(0),
            wire_bytes: AtomicU64::new(0),
        }
    }

    fn report(&self) -> NodeRunReport {
        NodeRunReport {
            name: self.name.clone(),
            threads: self.threads,
            chunks_won: self.chunks_won.load(Ordering::Relaxed),
            orig_bytes: self.orig_bytes.load(Ordering::Relaxed),
            wire_bytes: self.wire_bytes.load(Ordering::Relaxed),
        }
    }
}

/// Airtime-Weighted AIMD Credit Controller (v6 Wi-Fi-Native):
/// - Separates pure network latency from worker `compute_us`
/// - Tracks live delivery rate (`delivery_rate_mbs`) and respects airtime-weighted credit ceiling
///   so slower Wi-Fi stations never hog shared AP airtime starving faster peers!
#[derive(Clone)]
struct AdaptiveCreditGate {
    inner: Arc<(Mutex<CreditState>, Condvar)>,
}

struct CreditState {
    inflight: usize,
    limit: usize,
    min_limit: usize,
    max_limit: usize,
    min_net_ms: f64,
    ema_total_ms: f64,
    ema_delivery_mbs: f64,
    samples: u64,
}

impl AdaptiveCreditGate {
    fn new(initial: usize, min_limit: usize, max_limit: usize) -> Self {
        let min_l = min_limit.max(1);
        let max_l = max_limit.max(min_l);
        let init = initial.clamp(min_l, max_l);
        Self {
            inner: Arc::new((
                Mutex::new(CreditState {
                    inflight: 0,
                    limit: init,
                    min_limit: min_l,
                    max_limit: max_l,
                    min_net_ms: f64::MAX,
                    ema_total_ms: 0.0,
                    ema_delivery_mbs: 10.0,
                    samples: 0,
                }),
                Condvar::new(),
            )),
        }
    }

    fn acquire(&self, shutdown: &AtomicBool) -> bool {
        let (lock, cvar) = &*self.inner;
        let mut st = lock.lock().unwrap();
        while st.inflight >= st.limit {
            if shutdown.load(Ordering::Relaxed) {
                return false;
            }
            let (guard, _) = cvar.wait_timeout(st, Duration::from_millis(15)).unwrap();
            st = guard;
        }
        st.inflight += 1;
        true
    }

    fn release_only(&self) {
        let (lock, cvar) = &*self.inner;
        let mut st = lock.lock().unwrap();
        st.inflight = st.inflight.saturating_sub(1);
        cvar.notify_all();
    }

    fn complete_with_timing(&self, pure_net_ms: f64, total_rtt_ms: f64, orig_bytes: usize) {
        let (lock, cvar) = &*self.inner;
        let mut st = lock.lock().unwrap();
        st.inflight = st.inflight.saturating_sub(1);
        st.samples += 1;
        let net = pure_net_ms.max(1.0);
        if net < st.min_net_ms {
            st.min_net_ms = net;
        }
        let sample_mbs = (orig_bytes as f64 / 1_048_576.0) / (net / 1000.0);
        if st.samples == 1 {
            st.ema_total_ms = total_rtt_ms;
            st.ema_delivery_mbs = sample_mbs;
        } else {
            st.ema_total_ms = st.ema_total_ms * 0.75 + total_rtt_ms * 0.25;
            st.ema_delivery_mbs = st.ema_delivery_mbs * 0.75 + sample_mbs * 0.25;
        }
        let bloat_threshold = st.min_net_ms * 2.5 + 180.0;
        let healthy_threshold = st.min_net_ms * 1.6 + 80.0;
        if net > bloat_threshold {
            st.limit = ((st.limit * 3) / 4).max(st.min_limit);
        } else if net <= healthy_threshold && st.limit < st.max_limit {
            st.limit = (st.limit + 2).min(st.max_limit);
        }
        cvar.notify_all();
    }

    fn ema_total_and_samples(&self) -> (f64, u64) {
        let st = self.inner.0.lock().unwrap();
        (st.ema_total_ms, st.samples)
    }
}

struct LocalPace {
    total_chunk_us: AtomicU64,
    samples: AtomicU64,
    threads: usize,
}

impl LocalPace {
    fn new(threads: usize) -> Self {
        Self {
            total_chunk_us: AtomicU64::new(0),
            samples: AtomicU64::new(0),
            threads: threads.max(1),
        }
    }

    fn record(&self, micros: u64) {
        self.total_chunk_us
            .fetch_add(micros.max(1), Ordering::Relaxed);
        self.samples.fetch_add(1, Ordering::Relaxed);
    }

    fn drain_eta_ms(&self, remaining_chunks: u64) -> Option<f64> {
        let n = self.samples.load(Ordering::Relaxed);
        if n < 4 {
            return None;
        }
        let avg_chunk_ms = (self.total_chunk_us.load(Ordering::Relaxed) as f64 / n as f64) / 1000.0;
        Some((remaining_chunks as f64 * avg_chunk_ms) / self.threads as f64)
    }
}

pub(crate) struct BandwidthPacer {
    bps: f64,
    start: Instant,
    sent_bytes: u64,
}

impl BandwidthPacer {
    pub(crate) fn new(bps: usize) -> Self {
        Self {
            bps: bps.max(1024) as f64,
            start: Instant::now(),
            sent_bytes: 0,
        }
    }

    /// Sleep in `<= 25 ms` slices until `(self.sent_bytes + bytes) / self.bps` has elapsed
    /// without mutating `self.sent_bytes` yet; returns `false` if `should_abort()` fires.
    pub(crate) fn wait_until_ready<F: Fn() -> bool>(&self, bytes: usize, should_abort: F) -> bool {
        let projected_bytes = self.sent_bytes.saturating_add(bytes as u64);
        let expected_secs = projected_bytes as f64 / self.bps;
        loop {
            if should_abort() {
                return false;
            }
            let elapsed = self.start.elapsed().as_secs_f64();
            if expected_secs <= elapsed {
                return true;
            }
            let sleep_dur = Duration::from_secs_f64((expected_secs - elapsed).min(0.025));
            thread::sleep(sleep_dur);
        }
    }

    #[inline]
    pub(crate) fn commit(&mut self, bytes: usize) {
        self.sent_bytes = self.sent_bytes.saturating_add(bytes as u64);
    }

    #[cfg(test)]
    pub(crate) fn sent_bytes(&self) -> u64 {
        self.sent_bytes
    }

    #[cfg(test)]
    pub(crate) fn pace<F: Fn() -> bool>(&mut self, bytes: usize, should_abort: F) -> bool {
        if self.wait_until_ready(bytes, should_abort) {
            self.commit(bytes);
            true
        } else {
            false
        }
    }
}

const MAX_CHUNK_RETRIES: u32 = 3;
const MAX_BUSY_RETRIES: u32 = 64;

struct WorkTask {
    chunk_id: u64,
    orig_offset: u64,
    orig_len: usize,
    expected_xxh3: u64,
    expected_zst_xxh64: Option<u32>,
    chunk_flags: u8,
    codec: CodecId,
    level: i32,
    retries: AtomicU32,
    busy_retries: AtomicU32,
    retry_not_before: Mutex<Option<Instant>>,
    outstanding_attempts: AtomicUsize,
    rejected_nodes: Mutex<HashSet<usize>>,
    last_admission_err: Mutex<Option<String>>,
    input: Arc<Vec<u8>>,
    ctrl: Arc<JobCancelCtrl>,
    _budget: Arc<BudgetGuard>,
    output_budget: Mutex<Option<BudgetGuard>>,
    _work_budget: Option<BudgetGuard>,
    tx_aead_budget: Mutex<Option<BudgetGuard>>,
}

/// RAII attempt tracker keeping `WorkTask::outstanding_attempts` accurate across requeues, hedges, and disconnects.
struct TaskAttemptGuard {
    task: Arc<WorkTask>,
    armed: bool,
}

impl TaskAttemptGuard {
    fn from_existing(task: Arc<WorkTask>) -> Self {
        Self { task, armed: true }
    }

    fn spawn_extra(task: &Arc<WorkTask>) -> Self {
        task.outstanding_attempts.fetch_add(1, Ordering::AcqRel);
        Self {
            task: task.clone(),
            armed: true,
        }
    }

    fn disarm(mut self) {
        self.armed = false;
    }

    #[allow(deprecated)]
    fn dec_outstanding(&self) -> usize {
        self.task
            .outstanding_attempts
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |c| {
                Some(c.saturating_sub(1))
            })
            .unwrap_or(0)
            .saturating_sub(1)
    }

    fn finish_and_remaining(mut self) -> usize {
        self.armed = false;
        self.dec_outstanding()
    }
}

impl Drop for TaskAttemptGuard {
    fn drop(&mut self) {
        if self.armed {
            let remaining = self.dec_outstanding();
            if remaining == 0
                && !self.task.ctrl.is_chunk_won(self.task.chunk_id)
                && !self.task.ctrl.job_done.load(Ordering::Acquire)
            {
                self.task.ctrl.cancel();
            }
        }
    }
}

struct InFlightEntry {
    task: Arc<WorkTask>,
    dispatched_at: Instant,
    hedged: bool,
}

struct CancelJobOnDrop {
    job_done: Arc<AtomicBool>,
    budget: ByteBudget,
    sockets: ActiveSockets,
}

impl Drop for CancelJobOnDrop {
    fn drop(&mut self) {
        cancel_job(&self.job_done, &self.budget, &self.sockets);
    }
}

fn cancel_job(job_done: &AtomicBool, budget: &ByteBudget, sockets: &Mutex<Vec<(u64, TcpStream)>>) {
    job_done.store(true, Ordering::Release);
    budget.cancel();
    shutdown_all_sockets(sockets);
}

fn claim_task_output_budget(
    task: &WorkTask,
    mem_budget: &ByteBudget,
    output: &mut Vec<u8>,
) -> Arc<BudgetGuard> {
    if output.capacity() > output.len().saturating_add(64 * 1024) {
        output.shrink_to_fit();
    }
    let needed = output.capacity().max(output.len());
    if let Some(mut pre) = task.output_budget.lock().unwrap().take() {
        if needed <= pre.bytes() {
            pre.shrink_to(needed);
            return Arc::new(pre);
        }
        drop(pre);
    }
    Arc::new(mem_budget.reserve_unblocking(needed))
}

fn connect_first_timeout(target: &str, timeout: Duration) -> Result<TcpStream> {
    connect_first_timeout_until(target, timeout, None)
}

fn connect_first_timeout_until(
    target: &str,
    timeout: Duration,
    cancel: Option<&AtomicBool>,
) -> Result<TcpStream> {
    let addrs = resolve_target_addrs(target)?;
    let mut last_err = None;
    for addr in addrs {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            bail!("connection to {} cancelled", target);
        }
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => return Ok(s),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap()).with_context(|| format!("connect {}", target))
}

struct CompletedChunk {
    chunk_id: u64,
    orig_offset: u64,
    orig_len: usize,
    orig_xxh3: u64,
    orig_zst_xxh64: Option<u32>,
    chunk_flags: u8,
    slab_codec: CodecId,
    dedup_ref_chunk_id: Option<u64>,
    output: Vec<u8>,
    node_idx: usize,
    was_hedged: bool,
    wire_bytes: u64,
    _output_budget: Option<Arc<BudgetGuard>>,
}

fn validate_probe_resp(
    context_label: &str,
    hdr: &FrameHeader,
    buf: &[u8],
    expected_chunk_id: u64,
    expected_len: usize,
) -> Result<()> {
    if hdr.msg_type != MsgType::ProbeResp {
        let detail = if hdr.msg_type == MsgType::Error && !buf.is_empty() {
            format!(" ({})", String::from_utf8_lossy(buf))
        } else {
            String::new()
        };
        bail!(
            "{} protocol error: expected ProbeResp for chunk {}, got {:?}{}",
            context_label,
            expected_chunk_id,
            hdr.msg_type,
            detail
        );
    }
    if hdr.chunk_id != expected_chunk_id {
        bail!(
            "{} protocol error: expected ProbeResp chunk_id {}, got {}",
            context_label,
            expected_chunk_id,
            hdr.chunk_id
        );
    }
    if hdr.payload_len as usize != expected_len || buf.len() != expected_len {
        bail!(
            "{} protocol error: expected {} echo bytes for chunk {}, got hdr={} buf={}",
            context_label,
            expected_len,
            expected_chunk_id,
            hdr.payload_len,
            buf.len()
        );
    }
    Ok(())
}

/// Probe all candidate nodes using a bounded worker pool (BLAKE3 mutual auth + RTT + 2 MiB burst link speed).
pub fn probe_nodes(specs: &[NodeSpec], token: &str, security: SecurityMode) -> Vec<ProbedNode> {
    if specs.is_empty() {
        return Vec::new();
    }
    let next_idx = Arc::new(AtomicUsize::new(0));
    let slots: Arc<Vec<Mutex<Option<ProbedNode>>>> =
        Arc::new((0..specs.len()).map(|_| Mutex::new(None)).collect());
    let worker_count = specs.len().min(16);
    let specs_arc = Arc::new(specs.to_vec());
    let tok_arc = Arc::new(token.to_string());
    let mut handles = Vec::with_capacity(worker_count);
    for _ in 0..worker_count {
        let next_c = next_idx.clone();
        let slots_c = slots.clone();
        let specs_c = specs_arc.clone();
        let tok_c = tok_arc.clone();
        handles.push(thread::spawn(move || {
            loop {
                let idx = next_c.fetch_add(1, Ordering::Relaxed);
                if idx >= specs_c.len() {
                    break;
                }
                let res = probe_single_node(specs_c[idx].clone(), &tok_c, security);
                *slots_c[idx].lock().unwrap() = Some(res);
            }
        }));
    }
    for h in handles {
        let _ = h.join();
    }
    slots
        .iter()
        .map(|m| {
            m.lock()
                .unwrap()
                .take()
                .expect("probed node slot populated")
        })
        .collect()
}

fn probe_single_node(spec: NodeSpec, token: &str, security: SecurityMode) -> ProbedNode {
    probe_single_node_with_timeout(spec, token, security, Duration::from_secs(5))
}

pub(crate) fn probe_single_node_with_timeout(
    spec: NodeSpec,
    token: &str,
    security: SecurityMode,
    io_timeout: Duration,
) -> ProbedNode {
    if spec.is_local {
        let caps = local_worker_caps(None, spec.mem_bytes);
        return ProbedNode {
            spec,
            caps,
            rtt_ms: 0.0,
            probe_bw_mbps: 9999.0,
            reachable: true,
            error: None,
        };
    }

    let res: Result<(WorkerCaps, f64, f64)> = (|| {
        let mut stream = connect_first_timeout(
            &spec.target,
            Duration::from_secs(3).min(io_timeout.max(Duration::from_millis(50))),
        )?;
        tune_tcp_stream(&stream)?;
        let (mut cipher, caps) = client_handshake(&mut stream, token, security, 0, 0, 0)?;

        // Handshake clears socket timeouts; wrap stream in absolute-deadline I/O adapter so every
        // header/payload/tag read and frame write is strictly bounded by `probe_deadline`.
        let probe_deadline = Instant::now() + io_timeout;
        let mut d_stream = DeadlineTcp::new(&mut stream, probe_deadline, "probe timed out");
        d_stream.check_and_arm()?;

        let ping_t = Instant::now();
        let mut ping_buf = vec![0xA5u8; 64];
        cipher.write_frame(
            &mut d_stream,
            FrameHeader {
                msg_type: MsgType::ProbeReq,
                codec: 0,
                level: 0,
                flags: 0,
                chunk_id: 0,
                orig_len: 64,
                payload_len: 64,
                xxh3: 0,
            },
            &mut ping_buf,
        )?;
        let mut resp = Vec::new();
        let ping_hdr = cipher.read_frame_into(&mut d_stream, &mut resp, 4 * 1024 * 1024)?;
        d_stream.verify_not_expired()?;
        validate_probe_resp("probe", &ping_hdr, &resp, 0, 64)?;
        let rtt_ms = ping_t.elapsed().as_secs_f64() * 1000.0;

        let bw_t = Instant::now();
        let mut bw_buf = vec![0x5Au8; 1024 * 1024];
        cipher.write_frame(
            &mut d_stream,
            FrameHeader {
                msg_type: MsgType::ProbeReq,
                codec: 0,
                level: 0,
                flags: 0,
                chunk_id: 1,
                orig_len: bw_buf.len() as u32,
                payload_len: bw_buf.len() as u32,
                xxh3: 0,
            },
            &mut bw_buf,
        )?;
        let bw_hdr = cipher.read_frame_into(&mut d_stream, &mut resp, 4 * 1024 * 1024)?;
        validate_probe_resp("probe", &bw_hdr, &resp, 1, 1024 * 1024)?;
        d_stream.verify_not_expired()?;
        let bw_secs = bw_t.elapsed().as_secs_f64().max(1e-6);
        let probe_bw_mbps = (2.0 / bw_secs).min(9999.0);

        let _ = cipher.write_frame(
            &mut d_stream,
            FrameHeader {
                msg_type: MsgType::Shutdown,
                codec: 0,
                level: 0,
                flags: 0,
                chunk_id: 0,
                orig_len: 0,
                payload_len: 0,
                xxh3: 0,
            },
            &mut [],
        );
        Ok((caps, rtt_ms, probe_bw_mbps))
    })();

    match res {
        Ok((caps, rtt_ms, probe_bw_mbps)) => ProbedNode {
            spec,
            caps,
            rtt_ms,
            probe_bw_mbps,
            reachable: true,
            error: None,
        },
        Err(e) => ProbedNode {
            spec,
            caps: WorkerCaps {
                hostname: "-".into(),
                os_arch: "-".into(),
                cpu_brand: "-".into(),
                total_threads: 0,
                max_threads: 0,
                avail_mem_mb: 0,
                max_mem_mb: 0,
            },
            rtt_ms: 0.0,
            probe_bw_mbps: 0.0,
            reachable: false,
            error: Some(format!("{:#}", e)),
        },
    }
}

pub fn choose_block_size(
    explicit: Option<usize>,
    file_size: u64,
    codec: CodecId,
    level: i32,
    total_cluster_threads: usize,
    mem_limit_bytes: usize,
) -> usize {
    if let Some(b) = explicit {
        return b.clamp(64 * 1024, 32 * 1024 * 1024);
    }

    let threads = total_cluster_threads.max(1);
    let target_chunks = (threads * 3).max(8) as u64;
    let ideal = (file_size / target_chunks).max(1024 * 1024) as usize;

    let (min_b, max_b) = match codec {
        CodecId::Raw => (4 * 1024 * 1024, 16 * 1024 * 1024),
        CodecId::Lzma2 | CodecId::Lzma2Bcj => {
            if level >= 9 {
                (2 * 1024 * 1024, 16 * 1024 * 1024)
            } else {
                (1024 * 1024, 8 * 1024 * 1024)
            }
        }
        CodecId::Bzip3 => (2 * 1024 * 1024, 16 * 1024 * 1024),
        CodecId::Ppmd => (2 * 1024 * 1024, 8 * 1024 * 1024),
        CodecId::Zstd => {
            if level >= 15 {
                (2 * 1024 * 1024, 8 * 1024 * 1024)
            } else {
                (2 * 1024 * 1024, 16 * 1024 * 1024)
            }
        }
        CodecId::Lz4 => (2 * 1024 * 1024, 16 * 1024 * 1024),
    };

    let mem_cap = (mem_limit_bytes / (threads.max(4) * 2)).max(1024 * 1024);
    let chosen = ideal.clamp(min_b, max_b.min(mem_cap).max(min_b));
    chosen.div_ceil(262_144) * 262_144
}

pub struct CompressParams<'a> {
    pub input_path: &'a Path,
    pub output_path: &'a Path,
    pub allow_overwrite: bool,
    pub codec: CodecId,
    pub level: i32,
    pub explicit_level: Option<i32>,
    pub preset: Preset,
    pub auto_codec: bool,
    pub format: ContainerFormat,
    pub block_size: Option<usize>,
    pub mem_limit_bytes: usize,
    pub security: SecurityMode,
    pub schedule: ScheduleMode,
    pub wire_codec: WireCodec,
    pub hedge: bool,
    pub dedup: bool,
    pub entropy_bypass: bool,
    pub token: &'a str,
    pub nodes: &'a [ProbedNode],
    pub quiet: bool,
}

enum InputSource {
    SingleFile(File),
    MultiFile(MultiFileStreamReader),
}

impl InputSource {
    fn read_slab(&mut self, buf: &mut [u8]) -> Result<usize> {
        match self {
            Self::SingleFile(f) => {
                let mut total = 0usize;
                while total < buf.len() {
                    let n = f.read(&mut buf[total..])?;
                    if n == 0 {
                        break;
                    }
                    total += n;
                }
                Ok(total)
            }
            Self::MultiFile(r) => r.read_slab(buf),
        }
    }
}

pub fn run_compress(params: CompressParams<'_>) -> Result<JobSummary> {
    run_compress_with_expected_parent(params, None)
}

pub(crate) fn run_compress_in_pinned_dir(
    params: CompressParams<'_>,
    expected_parent_id: crate::resource::PinnedDirId,
) -> Result<JobSummary> {
    run_compress_with_expected_parent(params, Some(expected_parent_id))
}

fn run_compress_with_expected_parent(
    params: CompressParams<'_>,
    expected_parent_id: Option<crate::resource::PinnedDirId>,
) -> Result<JobSummary> {
    let label = params.input_path.display().to_string();
    let in_file =
        File::open(params.input_path).with_context(|| format!("failed opening input {}", label))?;
    let total_orig_size = in_file.metadata()?.len();
    if total_orig_size == 0 {
        bail!("input file is empty");
    }
    run_compress_stream(
        params,
        InputSource::SingleFile(in_file),
        total_orig_size,
        Vec::new(),
        &label,
        expected_parent_id,
    )
}

pub struct PackParams<'a> {
    pub source_dir: &'a Path,
    pub output_path: &'a Path,
    pub allow_overwrite: bool,
    pub excludes: &'a [String],
    pub codec: CodecId,
    pub level: i32,
    pub explicit_level: Option<i32>,
    pub preset: Preset,
    pub auto_codec: bool,
    pub block_size: Option<usize>,
    pub mem_limit_bytes: usize,
    pub security: SecurityMode,
    pub schedule: ScheduleMode,
    pub wire_codec: WireCodec,
    pub hedge: bool,
    pub dedup: bool,
    pub entropy_bypass: bool,
    pub token: &'a str,
    pub nodes: &'a [ProbedNode],
    pub quiet: bool,
}

pub fn run_pack(params: PackParams<'_>) -> Result<JobSummary> {
    let mut exclude_abs: Vec<PathBuf> = Vec::new();
    if let Ok(canon) = std::fs::canonicalize(params.output_path) {
        exclude_abs.push(canon);
    } else if let Some(parent) = params.output_path.parent()
        && let Ok(p_canon) = std::fs::canonicalize(parent)
        && let Some(name) = params.output_path.file_name()
    {
        exclude_abs.push(p_canon.join(name));
    }

    if !params.quiet {
        println!(
            "[crushgrid] Scanning {} (extension-class solid grouping + dedup)...",
            params.source_dir.display()
        );
    }
    let plan = build_pack_plan(params.source_dir, &exclude_abs, params.excludes)?;
    crate::archiver::validate_manifest_preflight(&plan.files, plan.total_bytes)?;
    crate::container::validate_file_manifest_size(&plan.files)?;
    let regular_files = plan.files.iter().filter(|f| !f.is_dir).count();
    let dirs = plan.files.len() - regular_files;
    if plan.total_bytes == 0 {
        bail!(
            "no readable non-empty files found in {}",
            params.source_dir.display()
        );
    }
    if !params.quiet {
        println!(
            "[crushgrid] Plan: {} files, {} dirs, {:.2} GiB ({:.2} MiB) | skipped/protected: {}",
            regular_files,
            dirs,
            plan.total_bytes as f64 / 1073741824.0,
            plan.total_bytes as f64 / 1048576.0,
            plan.skipped_count
        );
    }

    let reader = MultiFileStreamReader::new(&plan);
    let cp = CompressParams {
        input_path: params.source_dir,
        output_path: params.output_path,
        allow_overwrite: params.allow_overwrite,
        codec: params.codec,
        level: params.level,
        explicit_level: params.explicit_level,
        preset: params.preset,
        auto_codec: params.auto_codec,
        format: ContainerFormat::Sqz,
        block_size: params.block_size,
        mem_limit_bytes: params.mem_limit_bytes,
        security: params.security,
        schedule: params.schedule,
        wire_codec: params.wire_codec,
        hedge: params.hedge,
        dedup: params.dedup,
        entropy_bypass: params.entropy_bypass,
        token: params.token,
        nodes: params.nodes,
        quiet: params.quiet,
    };
    run_compress_stream(
        cp,
        InputSource::MultiFile(reader),
        plan.total_bytes,
        plan.files,
        &params.source_dir.display().to_string(),
        None,
    )
}

#[cfg(test)]
pub(crate) fn test_run_compress_with_declared_size(
    params: CompressParams<'_>,
    file: File,
    declared_size: u64,
) -> Result<JobSummary> {
    let label = params.input_path.display().to_string();
    run_compress_stream(
        params,
        InputSource::SingleFile(file),
        declared_size,
        Vec::new(),
        &label,
        None,
    )
}

fn run_compress_stream(
    params: CompressParams<'_>,
    mut source: InputSource,
    total_orig_size: u64,
    packed_files: Vec<PackedFileEntry>,
    source_label: &str,
    expected_parent_id: Option<crate::resource::PinnedDirId>,
) -> Result<JobSummary> {
    let start = Instant::now();
    let active_nodes = select_active_nodes(params.nodes, params.schedule, params.codec, false)?;
    let has_remotes = active_nodes.iter().any(|n| !n.spec.is_local);
    let total_threads: usize = active_nodes
        .iter()
        .map(|n| effective_node_threads(n, has_remotes))
        .sum();
    let local_threads: usize = active_nodes
        .iter()
        .filter(|n| n.spec.is_local)
        .map(|n| effective_node_threads(n, has_remotes))
        .sum();

    let block_size = choose_block_size(
        params.block_size,
        total_orig_size,
        params.codec,
        params.level,
        total_threads,
        params.mem_limit_bytes,
    );
    let total_chunks = total_orig_size.div_ceil(block_size as u64);
    crate::container::validate_compress_chunk_budget(params.format, total_chunks)?;

    // Dedup, zero-CPU raw slab bypass, and per-slab auto-codec require .sqz v3 container
    let allow_sqz_smart = params.format == ContainerFormat::Sqz;
    let use_dedup = allow_sqz_smart && params.dedup;
    let use_entropy_bypass = allow_sqz_smart && params.entropy_bypass;
    let use_auto_codec = allow_sqz_smart && params.auto_codec;

    if !params.quiet {
        let codec_label = if use_auto_codec {
            format!("auto (preset={})", params.preset.name())
        } else if params.codec == CodecId::Zstd {
            format!("zstd L{} (LDM)", params.level)
        } else {
            format!("{} L{}", params.codec.name(), params.level)
        };
        println!(
            "[crushgrid] Compress {} ({:.2} MiB) -> {} | codec={} | fmt={:?} | blk={:.2} MiB ({} chunks) | nodes={} ({}T) | sec={:?} | wire={:?} | dedup={} | raw-bypass={}",
            source_label,
            total_orig_size as f64 / 1048576.0,
            params.output_path.display(),
            codec_label,
            params.format,
            block_size as f64 / 1048576.0,
            total_chunks,
            active_nodes.len(),
            total_threads,
            params.security,
            params.wire_codec,
            use_dedup,
            use_entropy_bypass
        );
    }

    let mem_budget = ByteBudget::new(params.mem_limit_bytes);
    let (work_tx, work_rx) = unbounded::<Arc<WorkTask>>();
    let (res_tx, res_rx) = bounded::<CompletedChunk>(total_threads * 2 + 32);

    let reader_done = Arc::new(AtomicBool::new(false));
    let job_done = Arc::new(AtomicBool::new(false));
    let hedged_wins = Arc::new(AtomicU64::new(0));
    let wire_saved_bytes = Arc::new(AtomicU64::new(0));
    let dedup_saved_bytes = Arc::new(AtomicU64::new(0));
    let raw_bypass_bytes = Arc::new(AtomicU64::new(0));
    let chunks_completed_counter = Arc::new(AtomicU64::new(0));
    let local_pace = Arc::new(LocalPace::new(local_threads));
    let active_sockets: ActiveSockets = Arc::new(Mutex::new(Vec::new()));
    let completed_set: Arc<Mutex<HashSet<u64>>> = Arc::new(Mutex::new(HashSet::with_capacity(
        (total_chunks as usize).min(262_144),
    )));
    let produced_set: Arc<Mutex<HashSet<u64>>> = Arc::new(Mutex::new(HashSet::with_capacity(
        (total_chunks as usize).min(262_144),
    )));
    let in_flight_remote: Arc<Mutex<HashMap<u64, InFlightEntry>>> =
        Arc::new(Mutex::new(HashMap::new()));

    // Airtime-Weighted Credit Ceilings (v6 Wi-Fi-Native):
    // Compute each remote node's airtime efficiency score = probe_bw_mbps * eff_threads
    let remote_scores: Vec<f64> = active_nodes
        .iter()
        .map(|n| {
            if n.spec.is_local {
                0.0
            } else {
                let t = effective_node_threads(n, has_remotes) as f64;
                n.probe_bw_mbps.max(1.0) * t
            }
        })
        .collect();
    let max_remote_score = remote_scores.iter().copied().fold(1.0_f64, f64::max);

    let mut stats_vec: Vec<Arc<NodeStatsAtomic>> = Vec::with_capacity(active_nodes.len());
    for n in &active_nodes {
        let t = effective_node_threads(n, has_remotes);
        let label = if n.spec.is_local {
            format!("local ({})", n.caps.hostname)
        } else {
            format!("{} ({})", n.spec.target, n.caps.hostname)
        };
        stats_vec.push(Arc::new(NodeStatsAtomic::new(label, t)));
    }
    // Virtual stat index for instant dedup/raw bypass
    let local_node_idx = active_nodes
        .iter()
        .position(|n| n.spec.is_local)
        .unwrap_or(0);

    // Create and take the staged output file BEFORE spawning any workers so setup failures
    // (missing parent directory, existing file with !allow_overwrite, permissions) return cleanly
    // without leaving worker threads spinning on a disconnected channel.
    let out_path = params.output_path.to_path_buf();
    let allow_overwrite = params.allow_overwrite;
    let mut staged_out = StagedSingleFile::create_with_expected_parent(
        &out_path,
        allow_overwrite,
        expected_parent_id,
    )?;
    let out_file_for_writer = staged_out.take_file()?;

    let mut worker_handles = Vec::new();
    let local_active_chunks = Arc::new(LocalActiveChunks::new());
    let admittable_nodes: Arc<Mutex<HashSet<usize>>> =
        Arc::new(Mutex::new((0..active_nodes.len()).collect()));
    let fatal_err: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let remote_required_tasks = Arc::new(AtomicUsize::new(0));
    let job_ctrl = Arc::new(JobCancelCtrl {
        job_done: job_done.clone(),
        mem_budget: mem_budget.clone(),
        active_sockets: active_sockets.clone(),
        completed_set: completed_set.clone(),
        produced_set: produced_set.clone(),
        local_active_chunks: local_active_chunks.clone(),
        admittable_nodes: admittable_nodes.clone(),
        fatal_err: fatal_err.clone(),
        remote_required_tasks: remote_required_tasks.clone(),
    });
    let total_remote_streams: usize = active_nodes
        .iter()
        .filter(|n| !n.spec.is_local)
        .map(|n| n.spec.streams.clamp(1, 8))
        .sum();
    let active_remote_streams = Arc::new(AtomicUsize::new(total_remote_streams));
    for (node_idx, node) in active_nodes.iter().enumerate() {
        let eff_threads = effective_node_threads(node, has_remotes);
        let eff_mem_mb = node
            .spec
            .mem_bytes
            .map(|b| ((b / (1024 * 1024)).min(u32::MAX as usize) as u32).max(64))
            .unwrap_or(node.caps.max_mem_mb)
            .min(node.caps.max_mem_mb.max(64));

        if node.spec.is_local {
            worker_handles.push(spawn_local_workers(
                node_idx,
                eff_threads,
                false,
                params.hedge,
                work_rx.clone(),
                res_tx.clone(),
                reader_done.clone(),
                job_done.clone(),
                mem_budget.clone(),
                completed_set.clone(),
                produced_set.clone(),
                local_active_chunks.clone(),
                in_flight_remote.clone(),
                local_pace.clone(),
            ));
        } else {
            let resolved_wire = params.wire_codec.resolve(node.probe_bw_mbps);
            // Airtime weight in [0.35, 1.0]: faster high-core peers get full credit ceilings,
            // slower peers get proportionally moderated ceilings so they don't starve faster links.
            let airtime_weight = (remote_scores[node_idx] / max_remote_score).clamp(0.35, 1.0);
            let frame_io_timeout = scheduler_frame_io_timeout();
            worker_handles.push(spawn_remote_worker_node(
                node_idx,
                node.spec.clone(),
                eff_threads,
                eff_mem_mb,
                block_size,
                total_chunks,
                local_threads > 0,
                airtime_weight,
                false,
                resolved_wire,
                params.security,
                params.token.to_string(),
                work_tx.clone(),
                work_rx.clone(),
                res_tx.clone(),
                job_done.clone(),
                mem_budget.clone(),
                completed_set.clone(),
                produced_set.clone(),
                in_flight_remote.clone(),
                chunks_completed_counter.clone(),
                local_pace.clone(),
                wire_saved_bytes.clone(),
                active_sockets.clone(),
                active_remote_streams.clone(),
                job_ctrl.clone(),
                frame_io_timeout,
            ));
        }
    }

    let format = params.format;
    let codec = params.codec;
    let level = params.level;
    let stats_writer = stats_vec.clone();
    let completed_writer = completed_set.clone();
    let inflight_writer = in_flight_remote.clone();
    let hedged_writer = hedged_wins.clone();
    let job_done_writer = job_done.clone();
    let mem_budget_writer = mem_budget.clone();
    let chunks_done_writer = chunks_completed_counter.clone();
    let sockets_writer = active_sockets.clone();
    let fatal_err_writer = fatal_err.clone();
    let quiet_w = params.quiet;
    let dedup_w = dedup_saved_bytes.clone();
    let raw_w = raw_bypass_bytes.clone();

    let (b3_tx, b3_rx) = bounded::<[u8; 32]>(1);

    let writer_handle = thread::spawn(move || -> Result<u64> {
        let _cancel_guard = CancelJobOnDrop {
            job_done: job_done_writer.clone(),
            budget: mem_budget_writer,
            sockets: sockets_writer.clone(),
        };
        let mut out_file = out_file_for_writer;

        if format == ContainerFormat::Sqz {
            write_sqz_header_placeholder(&mut out_file)?;
        }

        let mut writer = BufWriter::with_capacity(4 * 1024 * 1024, out_file);
        let mut comp_cursor: u64 = if format == ContainerFormat::Sqz {
            80
        } else {
            0
        };
        let mut pending: BTreeMap<u64, CompletedChunk> = BTreeMap::new();
        let mut entries: Vec<ChunkIndexEntry> = Vec::with_capacity(total_chunks as usize);
        let mut next_id = 0u64;
        let mut last_progress = Instant::now();
        let mut written_orig = 0u64;

        while next_id < total_chunks {
            let chunk = match res_rx.recv() {
                Ok(c) => c,
                Err(_) => {
                    if let Some(err_msg) = fatal_err_writer.lock().unwrap().clone() {
                        bail!("{}", err_msg);
                    }
                    bail!(
                        "all workers exited before completing chunk {}/{}",
                        next_id,
                        total_chunks
                    )
                }
            };

            let won = {
                let mut done = completed_writer.lock().unwrap();
                done.insert(chunk.chunk_id)
            };
            if !won {
                continue;
            }
            chunks_done_writer.fetch_add(1, Ordering::Relaxed);
            {
                let mut inf = inflight_writer.lock().unwrap();
                inf.remove(&chunk.chunk_id);
            }
            if chunk.was_hedged {
                hedged_writer.fetch_add(1, Ordering::Relaxed);
            }

            let st = &stats_writer[chunk.node_idx];
            st.chunks_won.fetch_add(1, Ordering::Relaxed);
            st.orig_bytes
                .fetch_add(chunk.orig_len as u64, Ordering::Relaxed);
            st.wire_bytes.fetch_add(chunk.wire_bytes, Ordering::Relaxed);

            pending.insert(chunk.chunk_id, chunk);
            while let Some(ready) = pending.remove(&next_id) {
                if let Some(ref_id) = ready.dedup_ref_chunk_id {
                    let target = &entries[ref_id as usize];
                    entries.push(ChunkIndexEntry {
                        chunk_id: ready.chunk_id,
                        comp_offset: target.comp_offset,
                        comp_len: target.comp_len,
                        orig_offset: ready.orig_offset,
                        orig_len: ready.orig_len as u32,
                        xxh3_64: ready.orig_xxh3,
                        chunk_flags: target.chunk_flags | CHUNK_FLAG_DEDUP_REF,
                        slab_codec: target.slab_codec,
                    });
                } else {
                    writer.write_all(&ready.output)?;
                    let comp_len = ready.output.len() as u32;
                    entries.push(ChunkIndexEntry {
                        chunk_id: ready.chunk_id,
                        comp_offset: comp_cursor,
                        comp_len,
                        orig_offset: ready.orig_offset,
                        orig_len: ready.orig_len as u32,
                        xxh3_64: ready.orig_xxh3,
                        chunk_flags: ready.chunk_flags,
                        slab_codec: ready.slab_codec,
                    });
                    comp_cursor += comp_len as u64;
                }
                written_orig += ready.orig_len as u64;
                next_id += 1;

                if !quiet_w
                    && total_orig_size >= 512 * 1024 * 1024
                    && last_progress.elapsed() >= Duration::from_secs(3)
                {
                    let secs = start.elapsed().as_secs_f64().max(0.1);
                    let pct = (written_orig as f64 * 100.0) / total_orig_size as f64;
                    let mibs = (written_orig as f64 / 1048576.0) / secs;
                    let ratio = written_orig as f64 / comp_cursor.max(1) as f64;
                    let eta = ((total_orig_size.saturating_sub(written_orig)) as f64 / 1048576.0)
                        / mibs.max(0.1);
                    println!(
                        "  [progress] {:5.1}% | {:.2}/{:.2} GiB -> {:.2} GiB ({:.2}x) | {:.1} MiB/s | dedup={:.1} MiB | raw-skip={:.1} MiB | ETA {:.0}s",
                        pct,
                        written_orig as f64 / 1073741824.0,
                        total_orig_size as f64 / 1073741824.0,
                        comp_cursor as f64 / 1073741824.0,
                        ratio,
                        mibs,
                        dedup_w.load(Ordering::Relaxed) as f64 / 1048576.0,
                        raw_w.load(Ordering::Relaxed) as f64 / 1048576.0,
                        eta
                    );
                    last_progress = Instant::now();
                }
            }
        }

        job_done_writer.store(true, Ordering::Release);
        shutdown_all_sockets(&sockets_writer);

        writer.flush()?;
        let mut out_file = writer.into_inner()?;

        match format {
            ContainerFormat::ZstdSeekable => {
                write_zstd_seekable_footer(&mut out_file, &entries)?;
            }
            ContainerFormat::Sqz => {
                let hash = b3_rx.recv().unwrap_or([0u8; 32]);
                finalize_sqz(
                    &mut out_file,
                    codec,
                    level,
                    block_size as u32,
                    total_orig_size,
                    hash,
                    &entries,
                    &packed_files,
                )?;
            }
        }

        let final_len = out_file.metadata()?.len();
        Ok(final_len)
    });

    // Reader loop: sequential slab read + streaming BLAKE3 + exact BLAKE3 dedup + zero-CPU incompressible bypass!
    let mut blake3_hasher = blake3::Hasher::new();
    let mut dedup_index: HashMap<[u8; 32], u64> = HashMap::new();
    let mut offset = 0u64;
    let mut chunk_id = 0u64;

    let reader_res: Result<()> = (|| -> Result<()> {
        while offset < total_orig_size && !job_done.load(Ordering::Acquire) {
            let to_read = (total_orig_size - offset).min(block_size as u64) as usize;
            let Some(guard) = mem_budget.acquire(to_read).map(Arc::new) else {
                break;
            };
            let mut buf = vec![0u8; to_read];
            let got = source.read_slab(&mut buf)?;
            if got != to_read {
                bail!(
                    "input changed while reading (expected {} bytes at offset {}, got {})",
                    to_read,
                    offset,
                    got
                );
            }
            let actual_len = buf.len();
            blake3_hasher.update(&buf);
            let xxh = xxh3_64(&buf);

            // 1. Exact Chunk-Level BLAKE3 Deduplication (0 CPU, 0 Wi-Fi, 0 Disk!)
            if use_dedup {
                let slab_digest = *blake3::hash(&buf).as_bytes();
                if let Some(&prev_chunk_id) = dedup_index.get(&slab_digest) {
                    dedup_saved_bytes.fetch_add(actual_len as u64, Ordering::Relaxed);
                    drop(buf);
                    drop(guard);
                    if res_tx
                        .send(CompletedChunk {
                            chunk_id,
                            orig_offset: offset,
                            orig_len: actual_len,
                            orig_xxh3: xxh,
                            orig_zst_xxh64: None,
                            chunk_flags: CHUNK_FLAG_DEDUP_REF,
                            slab_codec: CodecId::Raw,
                            dedup_ref_chunk_id: Some(prev_chunk_id),
                            output: Vec::new(),
                            node_idx: local_node_idx,
                            was_hedged: false,
                            wire_bytes: 0,
                            _output_budget: None,
                        })
                        .is_err()
                    {
                        break;
                    }
                    offset += actual_len as u64;
                    chunk_id += 1;
                    continue;
                }
                dedup_index.insert(slab_digest, chunk_id);
            }

            // 2. Zero-CPU Incompressible Slab Bypass (<0.05 ms entropy probe)
            if use_entropy_bypass && is_likely_incompressible(&buf) {
                raw_bypass_bytes.fetch_add(actual_len as u64, Ordering::Relaxed);
                if res_tx
                    .send(CompletedChunk {
                        chunk_id,
                        orig_offset: offset,
                        orig_len: actual_len,
                        orig_xxh3: xxh,
                        orig_zst_xxh64: None,
                        chunk_flags: CHUNK_FLAG_RAW_STORED,
                        slab_codec: CodecId::Raw,
                        dedup_ref_chunk_id: None,
                        output: buf,
                        node_idx: local_node_idx,
                        was_hedged: false,
                        wire_bytes: 0,
                        _output_budget: Some(guard),
                    })
                    .is_err()
                {
                    break;
                }
                offset += actual_len as u64;
                chunk_id += 1;
                continue;
            }

            // 3. Per-Slab Auto-Codec Selection (bzip3 for text/CSV, lzma2-bcj for binaries, lzma2/zstd for mixed)
            let (slab_codec, slab_level) = if use_auto_codec {
                pick_auto_slab_codec(&buf, params.preset, params.explicit_level)
            } else {
                (params.codec, params.level)
            };
            let out_bound = codec_compress_output_bound(slab_codec, actual_len);
            let Some(out_guard) = mem_budget.acquire_additional(out_bound, to_read) else {
                break;
            };
            let work_mem = codec_encode_working_mem(slab_codec, slab_level, actual_len);
            let work_guard = if work_mem > 0 {
                let Some(wg) =
                    mem_budget.acquire_additional(work_mem, to_read.saturating_add(out_bound))
                else {
                    break;
                };
                Some(wg)
            } else {
                None
            };
            let tx_aead_guard = if has_remotes && params.security == SecurityMode::Aead {
                let aead_tx_mem = crate::protocol::HEADER_LEN
                    .saturating_add(actual_len)
                    .saturating_add(crate::protocol::AEAD_TAG_LEN);
                let held_now = to_read.saturating_add(out_bound).saturating_add(work_mem);
                let Some(tg) = mem_budget.acquire_additional(aead_tx_mem, held_now) else {
                    break;
                };
                Some(tg)
            } else {
                None
            };

            remote_required_tasks.fetch_add(1, Ordering::SeqCst);
            if local_threads == 0 && active_remote_streams.load(Ordering::SeqCst) == 0 {
                bail!("all remote workers disconnected before completing compression");
            }
            let task = Arc::new(WorkTask {
                chunk_id,
                orig_offset: offset,
                orig_len: actual_len,
                expected_xxh3: xxh,
                expected_zst_xxh64: None,
                chunk_flags: CHUNK_FLAG_COMPRESSED,
                codec: slab_codec,
                level: slab_level,
                retries: AtomicU32::new(0),
                busy_retries: AtomicU32::new(0),
                retry_not_before: Mutex::new(None),
                outstanding_attempts: AtomicUsize::new(1),
                rejected_nodes: Mutex::new(HashSet::new()),
                last_admission_err: Mutex::new(None),
                input: Arc::new(buf),
                ctrl: job_ctrl.clone(),
                _budget: guard,
                output_budget: Mutex::new(Some(out_guard)),
                _work_budget: work_guard,
                tx_aead_budget: Mutex::new(tx_aead_guard),
            });
            if work_tx.send(task).is_err() {
                break;
            }
            offset += actual_len as u64;
            chunk_id += 1;
        }
        Ok(())
    })();

    let final_b3 = *blake3_hasher.finalize().as_bytes();
    let _ = b3_tx.send(final_b3);
    reader_done.store(true, Ordering::Release);
    drop(work_tx);
    drop(res_tx);

    if let Err(e) = reader_res {
        cancel_job(&job_done, &mem_budget, &active_sockets);
        let _ = writer_handle.join();
        for h in worker_handles {
            let _ = h.join();
        }
        return Err(e);
    }

    let writer_res = writer_handle.join().unwrap();
    let elapsed = start.elapsed().as_secs_f64().max(1e-6);

    job_done.store(true, Ordering::Release);
    shutdown_all_sockets(&active_sockets);
    for h in worker_handles {
        let _ = h.join();
    }

    let comp_bytes = writer_res?;
    staged_out.publish()?;

    let throughput_mbps = (total_orig_size as f64 / 1048576.0) / elapsed;
    let ratio = total_orig_size as f64 / comp_bytes.max(1) as f64;
    let b3_hex = hex_encode(&final_b3);

    let summary = JobSummary {
        elapsed_secs: elapsed,
        orig_bytes: total_orig_size,
        comp_bytes,
        chunks: total_chunks,
        block_size,
        throughput_mbps,
        ratio,
        hedged_wins: hedged_wins.load(Ordering::Relaxed),
        wire_saved_bytes: wire_saved_bytes.load(Ordering::Relaxed),
        dedup_saved_bytes: dedup_saved_bytes.load(Ordering::Relaxed),
        raw_bypass_bytes: raw_bypass_bytes.load(Ordering::Relaxed),
        blake3_hex: Some(b3_hex),
        node_stats: stats_vec.iter().map(|s| s.report()).collect(),
    };

    if !params.quiet {
        print_job_summary("COMPRESS", &summary);
    }
    Ok(summary)
}

pub struct DecompressParams<'a> {
    pub input_path: &'a Path,
    pub output_path: &'a Path,
    pub allow_overwrite: bool,
    pub mem_limit_bytes: usize,
    pub security: SecurityMode,
    pub schedule: ScheduleMode,
    pub wire_codec: WireCodec,
    pub hedge: bool,
    pub verify: bool,
    pub token: &'a str,
    pub nodes: &'a [ProbedNode],
    pub quiet: bool,
}

pub(crate) fn compute_response_start_timeout(
    frame_io_timeout: Duration,
    max_orig_len: usize,
    has_heavy_encode: bool,
) -> Duration {
    // Separate response-start budget from the fixed per-frame I/O deadline so legitimate remote
    // worker compute time (plus request TX) never trips the partial-frame stall timeout, while
    // still bounding unresponsive streams proportionally to `frame_io_timeout`.
    let base_mult: u32 = if has_heavy_encode { 15 } else { 5 };
    let mib = max_orig_len.div_ceil(1024 * 1024) as u32;
    let per_mib_extra = if has_heavy_encode {
        frame_io_timeout.saturating_mul(mib) / 5
    } else {
        frame_io_timeout.saturating_mul(mib) / 20
    };
    frame_io_timeout
        .saturating_mul(base_mult)
        .saturating_add(per_mib_extra)
        .min(frame_io_timeout.saturating_mul(30))
}

pub(crate) fn compute_remote_resp_frame_cap(
    codec: CodecId,
    is_decompress: bool,
    orig_len: usize,
) -> usize {
    if is_decompress {
        let max_dec = if codec == CodecId::Zstd {
            crate::container::MAX_ZST_SEEKABLE_DECODE_BYTES
        } else {
            crate::codec::MAX_DECODE_MEM_BYTES
        };
        orig_len.min(max_dec)
    } else {
        crate::codec::codec_compress_output_bound(codec, orig_len)
            .min(crate::container::MAX_STORED_SLAB_BYTES)
    }
}

/// Single-file atomic staging helper.
///
/// Output permission policy:
/// - **Overwrites:** preserve the existing destination file's access restrictions (Unix UID/GID/mode/ACL;
///   Windows DACL via `ReplaceFileW`).
/// - **New files:** receive the permissions/inheritable ACL that direct file creation in the destination
///   parent folder would grant (Unix umask + parent default POSIX/macOS ACL; Windows destination folder
///   inheritable DACL reapplied after `MoveFileExW` publishes out of the private staging directory).
pub(crate) struct StagedSingleFile {
    final_path: PathBuf,
    stage_dir: PathBuf,
    #[cfg(not(unix))]
    tmp_path: PathBuf,
    #[cfg(unix)]
    dest_parent_fd: Option<File>,
    #[cfg(unix)]
    dest_parent_id: (u64, u64),
    #[cfg(unix)]
    stage_dir_name: std::ffi::CString,
    #[cfg(unix)]
    stage_dir_fd: Option<File>,
    #[cfg(unix)]
    staged_file_id: (u64, u64),
    #[cfg(unix)]
    extra_stage_alias: Option<(std::ffi::CString, (u64, u64))>,
    #[cfg(windows)]
    dest_parent_handle: Option<File>,
    #[cfg(windows)]
    dest_parent_id: (u32, u32, u32),
    #[cfg(windows)]
    share_delete_parent_pin: bool,
    #[cfg(windows)]
    stage_dir_handle: Option<File>,
    #[cfg(windows)]
    file_id: (u32, u32, u32),
    #[cfg(windows)]
    retain_stage_dir: bool,
    allow_overwrite: bool,
    file: Option<File>,
    verify_file: Option<File>,
    published: bool,
}

#[cfg(windows)]
fn windows_move_noreplace(src: &Path, dst: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn MoveFileExW(
            lp_existing_file_name: *const u16,
            lp_new_file_name: *const u16,
            dw_flags: u32,
        ) -> i32;
    }
    let to_verbatim_wide = |p: &Path| -> Vec<u16> {
        let raw_w: Vec<u16> = p.as_os_str().encode_wide().collect();
        let mut verbatim_w = format_win_verbatim_abs_path_wide(&raw_w);
        verbatim_w.push(0);
        verbatim_w
    };
    let src_w = to_verbatim_wide(src);
    let dst_w = to_verbatim_wide(dst);
    if unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), 0) } != 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(windows)]
struct WinReplaceFailure {
    err: anyhow::Error,
    retain_stage_dir: bool,
}

#[cfg(windows)]
fn windows_reapply_inherited_dacl_verified(
    dst: &Path,
    dest_parent_handle: &File,
    expected_file_id: (u32, u32, u32),
    rel_display: &str,
) -> Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const FILE_SHARE_DELETE: u32 = 0x0000_0004;
    const READ_CONTROL: u32 = 0x0002_0000;
    const WRITE_DAC: u32 = 0x0004_0000;
    const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
    const SYNCHRONIZE: u32 = 0x0010_0000;

    let pub_f = OpenOptions::new()
        .access_mode(READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES | SYNCHRONIZE)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(dst)
        .with_context(|| {
            format!(
                "failed opening newly published '{}' to reapply destination folder inheritable DACL",
                rel_display
            )
        })?;
    let (attrs, vol, hi, lo) = crate::resource::win_handle_identity(&pub_f).with_context(|| {
        format!(
            "failed verifying identity of newly published '{}' before DACL inheritance update",
            rel_display
        )
    })?;
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || (vol, hi, lo) != expected_file_id {
        bail!(
            "newly published '{}' was concurrently replaced before destination DACL could be reapplied",
            rel_display
        );
    }
    crate::archiver::win_install_inherited_dacl_from_parent(dest_parent_handle, &pub_f, rel_display)
}

#[cfg(windows)]
fn windows_cleanup_pinned_stage_dir(
    stage_dir_handle: File,
    unlink_output_id: Option<(u32, u32, u32)>,
) {
    if let Some(fid) = unlink_output_id {
        let _ = crate::archiver::win_unlink_named_file_in_dir(
            &stage_dir_handle,
            std::ffi::OsStr::new("output"),
            Some(fid),
        );
    }
    let _ = crate::archiver::win_unlink_named_file_in_dir(
        &stage_dir_handle,
        std::ffi::OsStr::new("orig_backup"),
        None,
    );
    let _ = crate::resource::win_set_delete_disposition(&stage_dir_handle);
    drop(stage_dir_handle);
}

#[cfg(windows)]
fn windows_reapply_dacl_or_rollback(
    dst: &Path,
    dest_parent_handle: &File,
    stage_dir_handle: &File,
    expected_file_id: (u32, u32, u32),
    dst_display: &str,
) -> std::result::Result<(), WinReplaceFailure> {
    if let Err(acl_err) = windows_reapply_inherited_dacl_verified(
        dst,
        dest_parent_handle,
        expected_file_id,
        dst_display,
    ) {
        match crate::archiver::win_rename_verified_file_to_dir(
            dst,
            expected_file_id,
            stage_dir_handle,
            std::ffi::OsStr::new("output"),
            dst_display,
        ) {
            Ok(()) => {
                return Err(WinReplaceFailure {
                    err: acl_err,
                    retain_stage_dir: false,
                });
            }
            Err(rb_err) => {
                return Err(WinReplaceFailure {
                    err: acl_err.context(format!(
                        "failed rolling back newly published '{}' after ACL error ({}); published path '{}' remains on disk",
                        dst_display, rb_err, dst_display
                    )),
                    retain_stage_dir: true,
                });
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
fn windows_replace_preserving_acl(
    src: &Path,
    dst: &Path,
    backup_path: &Path,
    dest_parent_handle: &File,
    stage_dir_handle: &File,
    expected_file_id: (u32, u32, u32),
) -> std::result::Result<(), WinReplaceFailure> {
    use std::os::windows::ffi::OsStrExt;
    const ERROR_FILE_NOT_FOUND: i32 = 2;
    const ERROR_FILE_EXISTS: i32 = 80;
    const ERROR_ALREADY_EXISTS: i32 = 183;
    const ERROR_UNABLE_TO_REMOVE_REPLACED: i32 = 1175;
    const ERROR_UNABLE_TO_MOVE_REPLACEMENT: i32 = 1176;
    const ERROR_UNABLE_TO_MOVE_REPLACEMENT_2: i32 = 1177;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn ReplaceFileW(
            lp_replaced_file_name: *const u16,
            lp_replacement_file_name: *const u16,
            lp_backup_file_name: *const u16,
            dw_replace_flags: u32,
            lp_exclude: *mut core::ffi::c_void,
            lp_reserved: *mut core::ffi::c_void,
        ) -> i32;
    }
    let to_verbatim_wide = |p: &Path| -> Vec<u16> {
        let raw_w: Vec<u16> = p.as_os_str().encode_wide().collect();
        let mut verbatim_w = format_win_verbatim_abs_path_wide(&raw_w);
        verbatim_w.push(0);
        verbatim_w
    };
    let src_w: Vec<u16> = to_verbatim_wide(src);
    let dst_w: Vec<u16> = to_verbatim_wide(dst);
    let bak_w: Vec<u16> = to_verbatim_wide(backup_path);
    for _ in 0..4 {
        // Supply an explicit backup path inside the private staging directory and dw_replace_flags = 0
        // so destination ACL preservation fails closed and partial failures never lose both copies.
        let ok = unsafe {
            ReplaceFileW(
                dst_w.as_ptr(),
                src_w.as_ptr(),
                bak_w.as_ptr(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if ok != 0 {
            let _ = crate::archiver::win_unlink_named_file_in_dir(
                stage_dir_handle,
                std::ffi::OsStr::new("orig_backup"),
                None,
            );
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        let raw = err.raw_os_error();
        if raw == Some(ERROR_FILE_NOT_FOUND) {
            // Destination does not exist yet: publish via atomic no-replace move and reapply the
            // destination folder's inheritable DACL (matching direct creation in `dst`'s parent);
            // retry ReplaceFileW if another process created the destination concurrently.
            match windows_move_noreplace(src, dst) {
                Ok(()) => {
                    let dst_display = dst.display().to_string();
                    windows_reapply_dacl_or_rollback(
                        dst,
                        dest_parent_handle,
                        stage_dir_handle,
                        expected_file_id,
                        &dst_display,
                    )?;
                    return Ok(());
                }
                Err(mv_err)
                    if matches!(
                        mv_err.raw_os_error(),
                        Some(ERROR_FILE_EXISTS | ERROR_ALREADY_EXISTS)
                    ) || mv_err.kind() == std::io::ErrorKind::AlreadyExists =>
                {
                    continue;
                }
                Err(mv_err) => {
                    return Err(WinReplaceFailure {
                        err: anyhow::Error::from(mv_err),
                        retain_stage_dir: false,
                    });
                }
            }
        }
        let is_partial_replace = matches!(
            raw,
            Some(
                ERROR_UNABLE_TO_REMOVE_REPLACED
                    | ERROR_UNABLE_TO_MOVE_REPLACEMENT
                    | ERROR_UNABLE_TO_MOVE_REPLACEMENT_2
            )
        );
        let bak_exists = backup_path.exists();
        if is_partial_replace || bak_exists {
            if bak_exists {
                // Attempt non-replacing restore of the original backup without clobbering any intervening file.
                match windows_move_noreplace(backup_path, dst) {
                    Ok(()) => {
                        return Err(WinReplaceFailure {
                            err: anyhow::Error::from(err).context(
                                "ReplaceFileW partial failure; original destination restored from backup",
                            ),
                            retain_stage_dir: false,
                        });
                    }
                    Err(restore_err) => {
                        return Err(WinReplaceFailure {
                            err: anyhow::Error::from(err).context(format!(
                                "ReplaceFileW partial failure; non-replacing restore failed ({}); original backup preserved at '{}' (staged replacement at '{}')",
                                restore_err,
                                backup_path.display(),
                                src.display()
                            )),
                            retain_stage_dir: true,
                        });
                    }
                }
            }
            if !dst.exists() && src.exists() {
                return Err(WinReplaceFailure {
                    err: anyhow::Error::from(err).context(format!(
                        "ReplaceFileW partial failure left destination missing; retained staged replacement at '{}'",
                        src.display()
                    )),
                    retain_stage_dir: true,
                });
            }
        }
        return Err(WinReplaceFailure {
            err: anyhow::Error::from(err),
            retain_stage_dir: false,
        });
    }
    Err(WinReplaceFailure {
        err: anyhow::anyhow!(
            "concurrent destination changes prevented atomic ACL-preserving replacement"
        ),
        retain_stage_dir: false,
    })
}

pub(crate) fn hash_open_file_blake3(file: &mut File) -> Result<[u8; 32]> {
    use std::io::{Seek, SeekFrom};
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 128 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(*hasher.finalize().as_bytes())
}

fn path_ends_with_separator(p: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        p.as_os_str().as_bytes().last() == Some(&b'/')
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        matches!(
            p.as_os_str().encode_wide().last(),
            Some(u) if u == b'/' as u16 || u == b'\\' as u16
        )
    }
    #[cfg(not(any(unix, windows)))]
    {
        p.to_string_lossy().ends_with(std::path::is_separator)
    }
}

fn path_has_terminal_dot(p: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let b = p.as_os_str().as_bytes();
        b == b"." || b.ends_with(b"/.")
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        let w: Vec<u16> = p.as_os_str().encode_wide().collect();
        w == [b'.' as u16]
            || (w.len() >= 2
                && w[w.len() - 1] == b'.' as u16
                && (w[w.len() - 2] == b'/' as u16 || w[w.len() - 2] == b'\\' as u16))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let s = p.to_string_lossy();
        s == "." || s.ends_with("/.") || s.ends_with("\\.")
    }
}

/// Pin a Unix directory descriptor for relative `*at` operations without requiring `O_RDONLY`
/// directory-listing permission (allowing single-file output inside `0300` directories on Linux).
#[cfg(unix)]
fn unix_open_dir_pin(c_path: &std::ffi::CStr) -> std::io::Result<File> {
    use std::os::unix::io::FromRawFd;
    #[cfg(target_os = "linux")]
    let flags = libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
    let fd = unsafe { libc::open(c_path.as_ptr(), flags, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// Opens a regular-file path relative to a pinned directory descriptor for metadata/ACL
/// inspection without requiring read permission on the file contents (so explicit overwrite
/// of write-only mode-0200 files works cleanly without failing on `O_RDONLY`).
#[cfg(unix)]
pub(crate) unsafe fn unix_openat_inspect_no_read(
    dir_fd: std::os::unix::io::RawFd,
    name: &std::ffi::CStr,
) -> libc::c_int {
    #[cfg(target_os = "linux")]
    {
        unsafe {
            libc::openat(
                dir_fd,
                name.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0,
            )
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let rd = unsafe {
            libc::openat(
                dir_fd,
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                0,
            )
        };
        if rd < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EACCES) {
            unsafe {
                libc::openat(
                    dir_fd,
                    name.as_ptr(),
                    libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                    0,
                )
            }
        } else {
            rd
        }
    }
}

/// Sync a pinned Unix directory descriptor using a separate `O_RDONLY` handle.
/// Contract: when the directory forbids listing (`EACCES`/`EPERM`, e.g. mode `0300`), directory
/// `fsync` is skipped rather than failing publication (file `sync_all` still ran); any other open
/// failure or real `fsync` I/O error is propagated.
#[cfg(unix)]
fn unix_sync_pinned_dir(dest_dir_f: &File, context: &str) -> Result<()> {
    use std::os::unix::io::{AsRawFd, FromRawFd};
    let sfd = unsafe {
        libc::openat(
            dest_dir_f.as_raw_fd(),
            c".".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            0,
        )
    };
    if sfd < 0 {
        let err = std::io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::EACCES | libc::EPERM)) {
            return Ok(());
        }
        return Err(err)
            .with_context(|| format!("failed opening directory for sync ({})", context));
    }
    let sync_f = unsafe { File::from_raw_fd(sfd) };
    crate::archiver::unix_sync_dir_best_effort(&sync_f, context)
}

impl StagedSingleFile {
    pub(crate) fn create_with_expected_parent(
        final_path: &Path,
        allow_overwrite: bool,
        expected_parent_id: Option<crate::resource::PinnedDirId>,
    ) -> Result<Self> {
        if path_ends_with_separator(final_path) || path_has_terminal_dot(final_path) {
            bail!(
                "output path '{}' names a directory or ends with a path separator; specify a file path",
                final_path.display()
            );
        }
        if final_path.file_name().is_none() {
            bail!("output path '{}' has no file name", final_path.display());
        }
        let parent = final_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));

        // Pin the destination parent directory when staging starts so a later directory rotation
        // at the same path cannot redirect publication or overwrites into a replacement directory.
        // When `expected_parent_id` is supplied (e.g. `bench` pinned scratch directory), verify the
        // opened parent matches that exact directory identity BEFORE checking or creating any file.
        #[cfg(unix)]
        let (dest_parent_f, dest_parent_id) = {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            use std::os::unix::io::AsRawFd;
            let c_parent = CString::new(parent.as_os_str().as_bytes())
                .context("output parent path contains NUL byte")?;
            let pf = unix_open_dir_pin(&c_parent).with_context(|| {
                format!(
                    "failed creating staged output for {}: cannot open output parent directory {}",
                    final_path.display(),
                    parent.display()
                )
            })?;
            let mut pst: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(pf.as_raw_fd(), &mut pst) } != 0 {
                return Err(std::io::Error::last_os_error()).with_context(|| {
                    format!(
                        "failed inspecting output parent directory {}",
                        parent.display()
                    )
                });
            }
            let pid = (pst.st_dev as u64, pst.st_ino as u64);
            if let Some(expected_id) = expected_parent_id
                && pid != expected_id
            {
                bail!(
                    "security: output parent directory '{}' identity {:?} does not match pinned directory {:?}; refusing to stage {}",
                    parent.display(),
                    pid,
                    expected_id,
                    final_path.display()
                );
            }
            (pf, pid)
        };
        #[cfg(windows)]
        let share_delete_parent_pin = expected_parent_id.is_some();
        #[cfg(windows)]
        let (dest_parent_handle, dest_parent_id) = {
            const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
            let ph = if share_delete_parent_pin {
                crate::resource::open_win_dir_pinned_share_delete(parent)
            } else {
                crate::resource::open_win_dir_pinned(parent)
            }
            .with_context(|| {
                format!(
                    "failed creating staged output for {}: cannot pin output parent directory {}",
                    final_path.display(),
                    parent.display()
                )
            })?;
            let (p_attrs, p_vol, p_hi, p_lo) = crate::resource::win_handle_identity(&ph)
                .with_context(|| {
                    format!(
                        "failed querying output parent directory identity {}",
                        parent.display()
                    )
                })?;
            if (p_attrs & FILE_ATTRIBUTE_DIRECTORY) == 0
                || (p_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            {
                bail!(
                    "output parent directory {} is not a real directory",
                    parent.display()
                );
            }
            let pid = (p_vol, p_hi, p_lo);
            if let Some(expected_id) = expected_parent_id
                && pid != expected_id
            {
                bail!(
                    "security: output parent directory '{}' identity {:?} does not match pinned directory {:?}; refusing to stage {}",
                    parent.display(),
                    pid,
                    expected_id,
                    final_path.display()
                );
            }
            (ph, pid)
        };
        #[cfg(not(any(unix, windows)))]
        let _ = expected_parent_id;

        if !allow_overwrite && final_path.exists() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("output file already exists: {}", final_path.display()),
            ))
            .with_context(|| format!("failed creating output {}", final_path.display()));
        }

        static STAGE_SEQ: AtomicU64 = AtomicU64::new(0);
        for _ in 0..64 {
            let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
            let mut rnd = [0u8; 4];
            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut rnd);
            let stage_name = format!(
                ".cg_stage_{}_{}_{:08x}",
                std::process::id(),
                seq,
                u32::from_le_bytes(rnd)
            );
            let stage_dir = parent.join(&stage_name);

            #[cfg(unix)]
            {
                use std::ffi::CString;
                use std::os::unix::io::{AsRawFd, FromRawFd};

                let c_stage_name = CString::new(stage_name.as_str()).unwrap();
                let mr = unsafe {
                    libc::mkdirat(dest_parent_f.as_raw_fd(), c_stage_name.as_ptr(), 0o700)
                };
                if mr != 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EEXIST) {
                        continue;
                    }
                    return Err(err).with_context(|| {
                        format!(
                            "failed creating staged output dir for {}",
                            final_path.display()
                        )
                    });
                }
                let dir_file = match crate::archiver::unix_open_newly_created_dir_0700(
                    dest_parent_f.as_raw_fd(),
                    &c_stage_name,
                    &stage_dir.display().to_string(),
                ) {
                    Ok(d) => d,
                    Err(err) => {
                        unsafe {
                            let _ = libc::unlinkat(
                                dest_parent_f.as_raw_fd(),
                                c_stage_name.as_ptr(),
                                libc::AT_REMOVEDIR,
                            );
                        }
                        return Err(err);
                    }
                };
                let c_out = CString::new("output").unwrap();
                let ofd = unsafe {
                    libc::openat(
                        dir_file.as_raw_fd(),
                        c_out.as_ptr(),
                        libc::O_RDWR
                            | libc::O_CREAT
                            | libc::O_EXCL
                            | libc::O_NOFOLLOW
                            | libc::O_CLOEXEC,
                        0o600,
                    )
                };
                if ofd < 0 {
                    let err = std::io::Error::last_os_error();
                    drop(dir_file);
                    unsafe {
                        let _ = libc::unlinkat(
                            dest_parent_f.as_raw_fd(),
                            c_stage_name.as_ptr(),
                            libc::AT_REMOVEDIR,
                        );
                    }
                    return Err(err).with_context(|| {
                        format!("failed creating staged output for {}", final_path.display())
                    });
                }
                let f = unsafe { File::from_raw_fd(ofd) };
                let mut f_st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstat(f.as_raw_fd(), &mut f_st) } != 0 {
                    let err = std::io::Error::last_os_error();
                    drop(f);
                    unsafe {
                        let _ = libc::unlinkat(dir_file.as_raw_fd(), c_out.as_ptr(), 0);
                    }
                    drop(dir_file);
                    unsafe {
                        let _ = libc::unlinkat(
                            dest_parent_f.as_raw_fd(),
                            c_stage_name.as_ptr(),
                            libc::AT_REMOVEDIR,
                        );
                    }
                    return Err(err).with_context(|| {
                        format!(
                            "failed inspecting staged output for {}",
                            final_path.display()
                        )
                    });
                }
                let staged_file_id = (f_st.st_dev as u64, f_st.st_ino as u64);
                #[cfg(target_os = "macos")]
                if let Err(err) = crate::archiver::unix_clear_inherited_macos_acl(
                    f.as_raw_fd(),
                    &final_path.display().to_string(),
                ) {
                    drop(f);
                    unsafe {
                        let _ = libc::unlinkat(dir_file.as_raw_fd(), c_out.as_ptr(), 0);
                    }
                    drop(dir_file);
                    unsafe {
                        let _ = libc::unlinkat(
                            dest_parent_f.as_raw_fd(),
                            c_stage_name.as_ptr(),
                            libc::AT_REMOVEDIR,
                        );
                    }
                    return Err(err).with_context(|| {
                        format!(
                            "failed clearing inherited macOS ACL on staged output for {}",
                            final_path.display()
                        )
                    });
                }
                let mut staged = Self {
                    final_path: final_path.to_path_buf(),
                    stage_dir,
                    dest_parent_fd: Some(dest_parent_f),
                    dest_parent_id,
                    stage_dir_name: c_stage_name,
                    stage_dir_fd: Some(dir_file),
                    staged_file_id,
                    extra_stage_alias: None,
                    allow_overwrite,
                    file: Some(f),
                    verify_file: None,
                    published: false,
                };
                let verify_f = match staged.file.as_ref() {
                    Some(fh) => fh.try_clone().with_context(|| {
                        format!(
                            "failed retaining verification handle for {}",
                            final_path.display()
                        )
                    })?,
                    None => bail!("staged output handle missing"),
                };
                staged.verify_file = Some(verify_f);
                return Ok(staged);
            }

            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
                const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
                const FILE_SHARE_READ: u32 = 0x0000_0001;
                const FILE_SHARE_WRITE: u32 = 0x0000_0002;

                let user_sid = crate::resource::current_windows_user_sid()
                    .context("failed resolving current Windows user SID for staging dir")?;
                match crate::resource::create_win_private_dir(&stage_dir, &user_sid) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => {
                        return Err(e).with_context(|| {
                            format!(
                                "failed creating staged output dir for {}",
                                final_path.display()
                            )
                        });
                    }
                }
                let dir_handle = crate::resource::open_win_dir_pinned_for_delete(&stage_dir)
                    .context("failed pinning Windows staging dir")?;
                let (d_attrs, d_vol, d_hi, d_lo) =
                    match crate::resource::win_handle_identity(&dir_handle) {
                        Ok(v) => v,
                        Err(e) => {
                            drop(dir_handle);
                            return Err(e).context("failed querying Windows staging dir identity");
                        }
                    };
                if (d_attrs & FILE_ATTRIBUTE_DIRECTORY) == 0
                    || (d_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                {
                    drop(dir_handle);
                    bail!(
                        "staging dir {} is not a real directory",
                        stage_dir.display()
                    );
                }
                let stage_label = format!("Windows staging dir {}", stage_dir.display());
                if let Err(e) = crate::resource::verify_win_handle_private_dacl(
                    &dir_handle,
                    &user_sid,
                    &stage_label,
                ) {
                    drop(dir_handle);
                    return Err(e);
                }
                let verified_dir = match crate::resource::win_final_path_by_handle(&dir_handle) {
                    Ok(p) => p,
                    Err(e) => {
                        windows_cleanup_pinned_stage_dir(dir_handle, None);
                        return Err(e);
                    }
                };
                if let Err(e) = crate::resource::restrict_windows_private_dir(&verified_dir) {
                    windows_cleanup_pinned_stage_dir(dir_handle, None);
                    return Err(e);
                }
                let chk_ok = crate::resource::open_win_dir_pinned_share_delete(&verified_dir)
                    .and_then(|h| crate::resource::win_handle_identity(&h))
                    .map(|(a, v, hi, lo)| {
                        (a & FILE_ATTRIBUTE_REPARSE_POINT) == 0
                            && (v, hi, lo) == (d_vol, d_hi, d_lo)
                    })
                    .unwrap_or(false);
                if !chk_ok {
                    windows_cleanup_pinned_stage_dir(dir_handle, None);
                    bail!("Windows staging dir identity changed while restricting ACL");
                }
                if let Err(e) = crate::resource::verify_win_handle_private_dacl(
                    &dir_handle,
                    &user_sid,
                    &stage_label,
                ) {
                    windows_cleanup_pinned_stage_dir(dir_handle, None);
                    return Err(e);
                }
                let tmp_path = verified_dir.join("output");
                let f = match OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                    .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                    .open(&tmp_path)
                {
                    Ok(f) => f,
                    Err(e) => {
                        windows_cleanup_pinned_stage_dir(dir_handle, None);
                        return Err(e).with_context(|| {
                            format!("failed creating staged output for {}", final_path.display())
                        });
                    }
                };
                let (f_attrs, f_vol, f_hi, f_lo) = match crate::resource::win_handle_identity(&f) {
                    Ok(v) => v,
                    Err(e) => {
                        drop(f);
                        windows_cleanup_pinned_stage_dir(dir_handle, None);
                        return Err(e).context("failed querying staged file identity");
                    }
                };
                let file_final = match crate::resource::win_final_path_by_handle(&f) {
                    Ok(p) => p,
                    Err(e) => {
                        drop(f);
                        windows_cleanup_pinned_stage_dir(dir_handle, Some((f_vol, f_hi, f_lo)));
                        return Err(e);
                    }
                };
                if (f_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                    || file_final.parent() != Some(verified_dir.as_path())
                {
                    drop(f);
                    windows_cleanup_pinned_stage_dir(dir_handle, Some((f_vol, f_hi, f_lo)));
                    bail!("staged file parent does not match restricted Windows staging dir");
                }
                let mut staged = Self {
                    final_path: final_path.to_path_buf(),
                    stage_dir,
                    tmp_path: file_final,
                    dest_parent_handle: Some(dest_parent_handle),
                    dest_parent_id,
                    share_delete_parent_pin,
                    stage_dir_handle: Some(dir_handle),
                    file_id: (f_vol, f_hi, f_lo),
                    retain_stage_dir: false,
                    allow_overwrite,
                    file: Some(f),
                    verify_file: None,
                    published: false,
                };
                let verify_f = match staged.file.as_ref() {
                    Some(fh) => fh.try_clone().with_context(|| {
                        format!(
                            "failed retaining verification handle for {}",
                            final_path.display()
                        )
                    })?,
                    None => bail!("staged output handle missing"),
                };
                staged.verify_file = Some(verify_f);
                return Ok(staged);
            }

            #[cfg(not(any(unix, windows)))]
            {
                match std::fs::create_dir(&stage_dir) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => return Err(e).context("failed creating staging dir"),
                }
                let tmp_path = stage_dir.join("output");
                let f = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .open(&tmp_path)?;
                let mut staged = Self {
                    final_path: final_path.to_path_buf(),
                    stage_dir,
                    tmp_path,
                    allow_overwrite,
                    file: Some(f),
                    verify_file: None,
                    published: false,
                };
                let verify_f = match staged.file.as_ref() {
                    Some(fh) => fh.try_clone().with_context(|| {
                        format!(
                            "failed retaining verification handle for {}",
                            final_path.display()
                        )
                    })?,
                    None => bail!("staged output handle missing"),
                };
                staged.verify_file = Some(verify_f);
                return Ok(staged);
            }
        }
        bail!(
            "failed allocating unique staging file for {}",
            final_path.display()
        )
    }

    fn take_file(&mut self) -> Result<File> {
        self.file
            .take()
            .context("staged output file handle already taken")
    }

    fn hash_blake3(&mut self) -> Result<[u8; 32]> {
        let vf = self
            .verify_file
            .as_mut()
            .context("staged verification file handle unavailable")?;
        hash_open_file_blake3(vf)
    }

    pub(crate) fn publish(&mut self) -> Result<()> {
        self.publish_with_after_sync_hook(None)
    }

    #[cfg(all(test, unix))]
    pub(crate) fn create_for_test(final_path: &Path, allow_overwrite: bool) -> Result<Self> {
        Self::create_with_expected_parent(final_path, allow_overwrite, None)
    }

    #[cfg(all(test, unix))]
    pub(crate) fn write_bytes_for_test(&mut self, data: &[u8]) -> Result<()> {
        let f = self.file.as_mut().context("staged test file closed")?;
        f.write_all(data)?;
        Ok(())
    }

    #[cfg_attr(not(all(test, unix)), allow(dead_code))]
    pub(crate) fn publish_with_after_sync_hook(
        &mut self,
        #[cfg_attr(not(unix), allow(unused_variables))] after_sync_hook: Option<&dyn Fn(&Path)>,
    ) -> Result<()> {
        if self.published {
            return Ok(());
        }
        drop(self.file.take());

        #[cfg(unix)]
        {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            use std::os::unix::io::{AsRawFd, FromRawFd};

            let tmp_f = self
                .verify_file
                .take()
                .context("staged output handle already released")?;
            let stage_dir_f = self
                .stage_dir_fd
                .as_ref()
                .context("private staging dir handle missing")?;

            let c_out = CString::new("output").unwrap();
            let mut st_fd: libc::stat = unsafe { std::mem::zeroed() };
            let mut st_entry: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(tmp_f.as_raw_fd(), &mut st_fd) } != 0
                || unsafe {
                    libc::fstatat(
                        stage_dir_f.as_raw_fd(),
                        c_out.as_ptr(),
                        &mut st_entry,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                } != 0
            {
                return Err(std::io::Error::last_os_error()).with_context(|| {
                    format!(
                        "failed verifying staged output identity for {}",
                        self.final_path.display()
                    )
                });
            }
            if st_fd.st_dev != st_entry.st_dev || st_fd.st_ino != st_entry.st_ino {
                bail!(
                    "refusing to publish {}: staged output identity changed",
                    self.final_path.display()
                );
            }
            let staged_file_id = (st_fd.st_dev as u64, st_fd.st_ino as u64);
            if staged_file_id != self.staged_file_id {
                bail!(
                    "refusing to publish {}: staged output identity changed",
                    self.final_path.display()
                );
            }

            let parent = self
                .final_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let final_name = self
                .final_path
                .file_name()
                .context("output path has no file name")?;
            let c_parent = CString::new(parent.as_os_str().as_bytes())
                .context("output parent path contains NUL byte")?;
            let c_final = CString::new(final_name.as_bytes())
                .context("output file name contains NUL byte")?;
            let dest_dir_f = self
                .dest_parent_fd
                .as_ref()
                .context("pinned output parent directory handle missing")?;
            // Verify that the configured output parent path still resolves to the exact directory
            // pinned at setup; refuse to modify a rotated or replaced directory.
            let verify_parent_unchanged = || -> Result<()> {
                let cur_pf = unix_open_dir_pin(&c_parent).with_context(|| {
                    format!(
                        "output parent directory {} is no longer accessible",
                        parent.display()
                    )
                })?;
                let mut cur_pst: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstat(cur_pf.as_raw_fd(), &mut cur_pst) } != 0
                    || (cur_pst.st_dev as u64, cur_pst.st_ino as u64) != self.dest_parent_id
                {
                    bail!(
                        "security: output parent directory '{}' was rotated or replaced during staging; refusing to modify replacement directory",
                        parent.display()
                    );
                }
                Ok(())
            };
            verify_parent_unchanged()?;
            let final_display = self.final_path.display().to_string();

            let mut captured_dest: Option<((u64, u64), crate::archiver::UnixDestRestrictions)> =
                None;
            if self.allow_overwrite {
                let dst_fd =
                    unsafe { unix_openat_inspect_no_read(dest_dir_f.as_raw_fd(), &c_final) };
                if dst_fd >= 0 {
                    let dst_f = unsafe { File::from_raw_fd(dst_fd) };
                    let mut dst_st: libc::stat = unsafe { std::mem::zeroed() };
                    if unsafe { libc::fstat(dst_f.as_raw_fd(), &mut dst_st) } != 0 {
                        return Err(std::io::Error::last_os_error()).with_context(|| {
                            format!("failed inspecting existing destination {}", final_display)
                        });
                    }
                    if (dst_st.st_mode & libc::S_IFMT) != libc::S_IFREG {
                        bail!(
                            "refusing overwrite of '{}': existing destination is not a regular file",
                            final_display
                        );
                    }
                    let expected_dest_id = (dst_st.st_dev as u64, dst_st.st_ino as u64);
                    let restrictions =
                        crate::archiver::unix_capture_file_restrictions(&dst_f, &final_display)?;
                    // Keep `tmp_f` strictly private (0600) through exchange and displaced-destination validation;
                    // apply verified final restrictions only AFTER current destination restrictions match.
                    captured_dest = Some((expected_dest_id, restrictions));
                } else {
                    let open_err = std::io::Error::last_os_error();
                    if open_err.raw_os_error() != Some(libc::ENOENT) {
                        return Err(open_err).with_context(|| {
                            format!(
                                "refusing overwrite of '{}': cannot inspect existing destination restrictions",
                                final_display
                            )
                        });
                    }
                }
            }
            if captured_dest.is_none() {
                // On macOS, restore the extended ACL the file would have inherited if created directly
                // in `dest_dir_f` BEFORE widening permissions from 0600 and publishing.
                #[cfg(target_os = "macos")]
                {
                    if let Some(ref inherited_acl) =
                        crate::archiver::unix_capture_macos_inherited_file_acl(
                            dest_dir_f.as_raw_fd(),
                            &final_display,
                        )?
                    {
                        crate::archiver::unix_apply_and_verify_macos_acl(
                            tmp_f.as_raw_fd(),
                            Some(inherited_acl.as_slice()),
                            &final_display,
                        )
                        .with_context(|| {
                            format!(
                                "failed applying inherited macOS ACL on staged output for {}",
                                final_display
                            )
                        })?;
                    }
                    let final_mode = 0o666 & !crate::archiver::unix_process_umask();
                    if unsafe { libc::fchmod(tmp_f.as_raw_fd(), final_mode) } != 0 {
                        return Err(std::io::Error::last_os_error()).with_context(|| {
                            format!(
                                "failed applying final permissions on staged output for {}",
                                final_display
                            )
                        });
                    }
                }
                // On Linux, apply and verify the exact permissions (including any inherited
                // parent default POSIX ACL) that direct creation in `dest_dir_f` would yield.
                #[cfg(target_os = "linux")]
                crate::archiver::linux_apply_and_verify_new_file_permissions(
                    dest_dir_f.as_raw_fd(),
                    &tmp_f,
                    &final_display,
                )?;
                #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                {
                    let final_mode = 0o666 & !crate::archiver::unix_process_umask();
                    if unsafe { libc::fchmod(tmp_f.as_raw_fd(), final_mode) } != 0 {
                        return Err(std::io::Error::last_os_error()).with_context(|| {
                            format!(
                                "failed applying final permissions on staged output for {}",
                                final_display
                            )
                        });
                    }
                }
            }
            tmp_f
                .sync_all()
                .with_context(|| format!("failed syncing staged output for {}", final_display))?;

            if let Some(hook) = after_sync_hook {
                hook(&self.final_path);
            }

            // Revalidate the configured output parent immediately before publication so a directory
            // rotation/replacement during sync_all fails closed without publishing into a renamed dir;
            // keep using pinned `dest_dir_f` for all mutations.
            verify_parent_unchanged()?;

            if let Some((expected_dest_id, captured_restr)) = captured_dest {
                let restrictions_equal =
                    |a: &crate::archiver::UnixDestRestrictions,
                     b: &crate::archiver::UnixDestRestrictions| {
                        a.uid == b.uid && a.gid == b.gid && a.mode == b.mode && a.acl == b.acl
                    };
                // Re-verify the destination identity and access restrictions BEFORE initiating
                // RENAME_EXCHANGE so any change during sync_all fails closed without displacing
                // or risking an unsafe exchange rollback.
                {
                    let pre_fd =
                        unsafe { unix_openat_inspect_no_read(dest_dir_f.as_raw_fd(), &c_final) };
                    if pre_fd < 0 {
                        return Err(std::io::Error::last_os_error()).with_context(|| {
                            format!(
                                "security: destination '{}' disappeared or became unreadable before overwrite publish",
                                final_display
                            )
                        });
                    }
                    let pre_f = unsafe { File::from_raw_fd(pre_fd) };
                    let mut pre_st: libc::stat = unsafe { std::mem::zeroed() };
                    if unsafe { libc::fstat(pre_f.as_raw_fd(), &mut pre_st) } != 0
                        || (pre_st.st_mode & libc::S_IFMT) != libc::S_IFREG
                        || (pre_st.st_dev as u64, pre_st.st_ino as u64) != expected_dest_id
                    {
                        bail!(
                            "security: destination '{}' identity changed before overwrite publish",
                            final_display
                        );
                    }
                    let pre_restr =
                        crate::archiver::unix_capture_file_restrictions(&pre_f, &final_display)?;
                    if !restrictions_equal(&pre_restr, &captured_restr) {
                        bail!(
                            "security: destination '{}' access restrictions changed before overwrite publish",
                            final_display
                        );
                    }
                }
                match crate::archiver::unix_renameat_exchange_between(
                    stage_dir_f.as_raw_fd(),
                    &c_out,
                    dest_dir_f.as_raw_fd(),
                    &c_final,
                ) {
                    Ok(()) => {
                        // `stage_dir/output` now holds the displaced original inside our private 0700 dir,
                        // while `dest_dir/final` still holds our private 0600 staged inode (`tmp_f`).
                        // Revalidate destination identity + restrictions and published identity BEFORE widening permissions.
                        let verify_and_apply_res: Result<()> = (|| {
                            let old_fd = unsafe {
                                unix_openat_inspect_no_read(stage_dir_f.as_raw_fd(), &c_out)
                            };
                            if old_fd < 0 {
                                return Err(std::io::Error::last_os_error()).with_context(|| {
                                    format!(
                                        "security: cannot inspect displaced destination '{}' at commit",
                                        final_display
                                    )
                                });
                            }
                            let old_f = unsafe { File::from_raw_fd(old_fd) };
                            let mut old_st: libc::stat = unsafe { std::mem::zeroed() };
                            if unsafe { libc::fstat(old_f.as_raw_fd(), &mut old_st) } != 0
                                || (old_st.st_mode & libc::S_IFMT) != libc::S_IFREG
                                || (old_st.st_dev as u64, old_st.st_ino as u64) != expected_dest_id
                            {
                                bail!(
                                    "security: destination '{}' identity changed before overwrite publish",
                                    final_display
                                );
                            }
                            let displaced_restr = crate::archiver::unix_capture_file_restrictions(
                                &old_f,
                                &final_display,
                            )?;
                            if !restrictions_equal(&displaced_restr, &captured_restr) {
                                bail!(
                                    "security: destination '{}' access restrictions changed before overwrite publish",
                                    final_display
                                );
                            }
                            drop(old_f);

                            let mut pub_st: libc::stat = unsafe { std::mem::zeroed() };
                            if unsafe {
                                libc::fstatat(
                                    dest_dir_f.as_raw_fd(),
                                    c_final.as_ptr(),
                                    &mut pub_st,
                                    libc::AT_SYMLINK_NOFOLLOW,
                                )
                            } != 0
                                || (pub_st.st_mode & libc::S_IFMT) != libc::S_IFREG
                                || (pub_st.st_dev as u64, pub_st.st_ino as u64) != staged_file_id
                            {
                                bail!(
                                    "security: published output '{}' identity changed during commit",
                                    final_display
                                );
                            }
                            crate::archiver::unix_preserve_dest_restrictions(
                                &tmp_f,
                                captured_restr.uid,
                                captured_restr.gid,
                                captured_restr.mode,
                                captured_restr.acl.as_deref(),
                                &final_display,
                            )?;
                            tmp_f.sync_all().with_context(|| {
                                format!(
                                    "failed syncing preserved metadata on published output '{}'",
                                    final_display
                                )
                            })?;
                            Ok(())
                        })();
                        drop(tmp_f);
                        if let Err(err) = verify_and_apply_res {
                            // Never execute a blind second RENAME_EXCHANGE back to `c_final`: because
                            // RENAME_EXCHANGE cannot atomically assert `c_final` still names our
                            // `staged_file_id`, a concurrent writer's file could be moved into
                            // `stage_dir/output` and overwritten/deleted. Retain the displaced original
                            // untouched inside `stage_dir` and report its exact path instead.
                            self.published = true;
                            return Err(err).with_context(|| {
                                format!(
                                    "post-exchange verification of '{}' failed; refusing non-atomic exchange rollback to avoid displacing any intervening file (displaced original retained at '{}')",
                                    final_display,
                                    self.stage_dir.join("output").display()
                                )
                            });
                        }
                        if let Err(sync_err) =
                            unix_sync_pinned_dir(dest_dir_f, "single-file overwrite publication")
                        {
                            self.published = true;
                            return Err(sync_err).with_context(|| {
                                format!(
                                    "published '{}' but failed syncing destination directory before removing displaced original (retained at '{}')",
                                    final_display,
                                    self.stage_dir.join("output").display()
                                )
                            });
                        }
                        let _ = crate::archiver::unix_unlink_verified_regular_in_dir(
                            stage_dir_f.as_raw_fd(),
                            &c_out,
                            expected_dest_id,
                        );
                        self.published = true;
                        drop(self.stage_dir_fd.take());
                        if let Some(ref p_f) = self.dest_parent_fd {
                            unsafe {
                                let _ = libc::unlinkat(
                                    p_f.as_raw_fd(),
                                    self.stage_dir_name.as_ptr(),
                                    libc::AT_REMOVEDIR,
                                );
                            }
                        }
                        return Ok(());
                    }
                    #[allow(unreachable_patterns)]
                    Err(e)
                        if matches!(
                            e.raw_os_error(),
                            Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP | libc::ENOTSUP)
                        ) =>
                    {
                        // Filesystem without RENAME_EXCHANGE: move existing destination into private
                        // `stage_dir/orig_backup` without replacing anything, revalidate identity + restrictions,
                        // apply verified destination restrictions while staged file is still private, then publish via atomic no-replace.
                        let c_bak = CString::new("orig_backup").unwrap();
                        match crate::archiver::unix_publish_noreplace_between(
                            dest_dir_f.as_raw_fd(),
                            &c_final,
                            stage_dir_f.as_raw_fd(),
                            &c_bak,
                        ) {
                            Ok(crate::archiver::UnixNoReplaceOutcome::Moved) => {}
                            Ok(crate::archiver::UnixNoReplaceOutcome::LinkedSourceRemains(
                                unlink_err,
                            )) => {
                                // Original still exists at `dest_dir/c_final` AND `stage_dir/c_bak` aliases it;
                                // remove the verified backup alias (recording for Drop retry if unlink fails)
                                // and abort BEFORE publishing the replacement.
                                if let Err(cl_err) =
                                    crate::archiver::unix_unlink_verified_regular_in_dir(
                                        stage_dir_f.as_raw_fd(),
                                        &c_bak,
                                        expected_dest_id,
                                    )
                                {
                                    self.extra_stage_alias = Some((c_bak, expected_dest_id));
                                    return Err(unlink_err).with_context(|| {
                                        format!(
                                            "failed unlinking original destination '{}' after creating backup link (backup cleanup also failed: {})",
                                            final_display, cl_err
                                        )
                                    });
                                }
                                return Err(unlink_err).with_context(|| {
                                    format!(
                                        "failed moving original destination '{}' to backup (fallback link succeeded but unlink of target failed)",
                                        final_display
                                    )
                                });
                            }
                            Err(re) => {
                                return Err(re).with_context(|| {
                                    format!(
                                        "failed preserving original destination '{}'",
                                        final_display
                                    )
                                });
                            }
                        }
                        let verify_bak: Result<()> = (|| {
                            let bak_fd = unsafe {
                                unix_openat_inspect_no_read(stage_dir_f.as_raw_fd(), &c_bak)
                            };
                            if bak_fd < 0 {
                                return Err(std::io::Error::last_os_error()).with_context(|| {
                                    format!(
                                        "failed inspecting displaced backup for '{}'",
                                        final_display
                                    )
                                });
                            }
                            let bak_f = unsafe { File::from_raw_fd(bak_fd) };
                            let mut bak_st: libc::stat = unsafe { std::mem::zeroed() };
                            if unsafe { libc::fstat(bak_f.as_raw_fd(), &mut bak_st) } != 0
                                || (bak_st.st_mode & libc::S_IFMT) != libc::S_IFREG
                                || (bak_st.st_dev as u64, bak_st.st_ino as u64) != expected_dest_id
                            {
                                bail!(
                                    "security: destination '{}' identity changed before overwrite publish",
                                    final_display
                                );
                            }
                            let displaced_restr = crate::archiver::unix_capture_file_restrictions(
                                &bak_f,
                                &final_display,
                            )?;
                            if !restrictions_equal(&displaced_restr, &captured_restr) {
                                bail!(
                                    "security: destination '{}' access restrictions changed before overwrite publish",
                                    final_display
                                );
                            }
                            crate::archiver::unix_preserve_dest_restrictions(
                                &tmp_f,
                                captured_restr.uid,
                                captured_restr.gid,
                                captured_restr.mode,
                                captured_restr.acl.as_deref(),
                                &final_display,
                            )?;
                            tmp_f.sync_all().with_context(|| {
                                format!(
                                    "failed syncing preserved metadata on staged output '{}'",
                                    final_display
                                )
                            })?;
                            Ok(())
                        })();
                        drop(tmp_f);
                        let restore_bak = |stage_dfd: libc::c_int,
                                           dest_dfd: libc::c_int,
                                           extra_alias: &mut Option<(CString, (u64, u64))>|
                         -> std::io::Result<()> {
                            match crate::archiver::unix_publish_noreplace_between(
                                stage_dfd, &c_bak, dest_dfd, &c_final,
                            )? {
                                crate::archiver::UnixNoReplaceOutcome::Moved => Ok(()),
                                crate::archiver::UnixNoReplaceOutcome::LinkedSourceRemains(_) => {
                                    if crate::archiver::unix_unlink_verified_regular_in_dir(
                                        stage_dfd,
                                        &c_bak,
                                        expected_dest_id,
                                    )
                                    .is_err()
                                    {
                                        *extra_alias = Some((c_bak.clone(), expected_dest_id));
                                    }
                                    Ok(())
                                }
                            }
                        };
                        if let Err(err) = verify_bak {
                            if let Err(rb_err) = restore_bak(
                                stage_dir_f.as_raw_fd(),
                                dest_dir_f.as_raw_fd(),
                                &mut self.extra_stage_alias,
                            ) {
                                self.published = true;
                                return Err(err).with_context(|| {
                                    format!(
                                        "restore of '{}' failed ({}); unrestored original backup remains at '{}'",
                                        final_display,
                                        rb_err,
                                        self.stage_dir.join("orig_backup").display()
                                    )
                                });
                            }
                            return Err(err);
                        }
                        let pub_outcome = match crate::archiver::unix_publish_noreplace_between(
                            stage_dir_f.as_raw_fd(),
                            &c_out,
                            dest_dir_f.as_raw_fd(),
                            &c_final,
                        ) {
                            Ok(out) => out,
                            Err(pub_err) => {
                                if let Err(rb_err) = restore_bak(
                                    stage_dir_f.as_raw_fd(),
                                    dest_dir_f.as_raw_fd(),
                                    &mut self.extra_stage_alias,
                                ) {
                                    self.published = true;
                                    return Err(pub_err).with_context(|| {
                                        format!(
                                            "failed publishing '{}'; restore failed ({}); original backup remains at '{}'",
                                            final_display,
                                            rb_err,
                                            self.stage_dir.join("orig_backup").display()
                                        )
                                    });
                                }
                                return Err(pub_err).with_context(|| {
                                    format!("failed publishing staged output to {}", final_display)
                                });
                            }
                        };
                        if let Err(sync_err) =
                            unix_sync_pinned_dir(dest_dir_f, "single-file overwrite publication")
                        {
                            self.published = true;
                            return Err(sync_err).with_context(|| {
                                format!(
                                    "published '{}' but failed syncing destination directory before removing displaced original (retained at '{}')",
                                    final_display,
                                    self.stage_dir.join("orig_backup").display()
                                )
                            });
                        }
                        let _ = crate::archiver::unix_unlink_verified_regular_in_dir(
                            stage_dir_f.as_raw_fd(),
                            &c_bak,
                            expected_dest_id,
                        );
                        if let crate::archiver::UnixNoReplaceOutcome::LinkedSourceRemains(
                            unlink_err,
                        ) = pub_outcome
                            && crate::archiver::unix_unlink_verified_regular_in_dir(
                                stage_dir_f.as_raw_fd(),
                                &c_out,
                                staged_file_id,
                            )
                            .is_err()
                        {
                            self.published = true;
                            self.extra_stage_alias = Some((c_out, staged_file_id));
                            return Err(unlink_err).with_context(|| {
                                format!(
                                    "published '{}' but failed removing staging alias '{}'; retained verified cleanup record",
                                    final_display,
                                    self.stage_dir.join("output").display()
                                )
                            });
                        }
                        self.published = true;
                        drop(self.stage_dir_fd.take());
                        if let Some(ref p_f) = self.dest_parent_fd {
                            unsafe {
                                let _ = libc::unlinkat(
                                    p_f.as_raw_fd(),
                                    self.stage_dir_name.as_ptr(),
                                    libc::AT_REMOVEDIR,
                                );
                            }
                        }
                        return Ok(());
                    }
                    Err(e) => {
                        drop(tmp_f);
                        return Err(e).with_context(|| {
                            format!("failed publishing staged output to {}", final_display)
                        });
                    }
                }
            }
            drop(tmp_f);

            // No pre-existing destination was observed: publish with atomic no-replace so an intervening
            // file created after our check is never overwritten without verifying its restrictions.
            match crate::archiver::unix_publish_noreplace_between(
                stage_dir_f.as_raw_fd(),
                &c_out,
                dest_dir_f.as_raw_fd(),
                &c_final,
            ) {
                Ok(crate::archiver::UnixNoReplaceOutcome::Moved) => {
                    self.published = true;
                    unix_sync_pinned_dir(
                        dest_dir_f,
                        "single-file publication",
                    )
                    .with_context(|| {
                        format!(
                            "published '{}' but failed syncing destination directory",
                            final_display
                        )
                    })?;
                    drop(self.stage_dir_fd.take());
                    if let Some(ref p_f) = self.dest_parent_fd {
                        unsafe {
                            let _ = libc::unlinkat(
                                p_f.as_raw_fd(),
                                self.stage_dir_name.as_ptr(),
                                libc::AT_REMOVEDIR,
                            );
                        }
                    }
                    Ok(())
                }
                Ok(crate::archiver::UnixNoReplaceOutcome::LinkedSourceRemains(unlink_err)) => {
                    self.published = true;
                    if let Err(sync_err) = unix_sync_pinned_dir(
                        dest_dir_f,
                        "single-file publication",
                    ) {
                        self.extra_stage_alias = Some((c_out, staged_file_id));
                        return Err(sync_err).with_context(|| {
                            format!(
                                "published '{}' but failed syncing destination directory",
                                final_display
                            )
                        });
                    }
                    if crate::archiver::unix_unlink_verified_regular_in_dir(
                        stage_dir_f.as_raw_fd(),
                        &c_out,
                        staged_file_id,
                    )
                    .is_ok()
                    {
                        drop(self.stage_dir_fd.take());
                        if let Some(ref p_f) = self.dest_parent_fd {
                            unsafe {
                                let _ = libc::unlinkat(
                                    p_f.as_raw_fd(),
                                    self.stage_dir_name.as_ptr(),
                                    libc::AT_REMOVEDIR,
                                );
                            }
                        }
                        Ok(())
                    } else {
                        self.extra_stage_alias = Some((c_out, staged_file_id));
                        Err(unlink_err).with_context(|| {
                            format!(
                                "published '{}' but failed removing staging alias '{}'; retained verified cleanup record",
                                final_display,
                                self.stage_dir.join("output").display()
                            )
                        })
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(e).with_context(|| {
                    if self.allow_overwrite {
                        format!(
                            "security: destination '{}' appeared during staging sync; refusing overwrite without verified access restrictions",
                            final_display
                        )
                    } else {
                        format!("output already exists: {}", final_display)
                    }
                }),
                Err(nr_err) => Err(nr_err).with_context(|| {
                    format!(
                        "cannot atomically publish '{}' without overwriting (pass -o to allow overwrite)",
                        final_display
                    )
                }),
            }
        }

        #[cfg(windows)]
        {
            let tmp_f = self
                .verify_file
                .take()
                .context("staged output handle already released")?;
            let (_, v, hi, lo) = crate::resource::win_handle_identity(&tmp_f)
                .context("failed verifying Windows staged file identity before publish")?;
            if (v, hi, lo) != self.file_id {
                bail!("staged output identity changed before publish");
            }
            tmp_f.sync_all().with_context(|| {
                format!(
                    "failed syncing staged output for {}",
                    self.final_path.display()
                )
            })?;
            drop(tmp_f);

            let dest_parent_handle = self
                .dest_parent_handle
                .as_ref()
                .context("pinned Windows output parent directory handle missing")?;
            let stage_dir_handle = self
                .stage_dir_handle
                .as_ref()
                .context("pinned Windows staging directory handle missing")?;
            let parent = self
                .final_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let cur_parent_h = if self.share_delete_parent_pin {
                crate::resource::open_win_dir_pinned_share_delete(parent)
            } else {
                crate::resource::open_win_dir_pinned(parent)
            }
            .with_context(|| {
                format!(
                    "output parent directory {} is no longer accessible",
                    parent.display()
                )
            })?;
            let (_, cp_vol, cp_hi, cp_lo) = crate::resource::win_handle_identity(&cur_parent_h)
                .with_context(|| {
                    format!(
                        "failed verifying output parent directory {}",
                        parent.display()
                    )
                })?;
            drop(cur_parent_h);
            if (cp_vol, cp_hi, cp_lo) != self.dest_parent_id {
                bail!(
                    "security: output parent directory '{}' was rotated or replaced during staging; refusing to modify replacement directory",
                    parent.display()
                );
            }
            let final_display = self.final_path.display().to_string();
            let resolved_parent_path = crate::resource::win_final_path_by_handle(
                dest_parent_handle,
            )
            .with_context(|| {
                format!(
                    "failed resolving pinned output parent directory for '{}'",
                    final_display
                )
            })?;
            let resolved_dst_path =
                build_win_pinned_dest_path(&resolved_parent_path, &self.final_path)?;

            let res = if self.allow_overwrite {
                let backup_path = self.stage_dir.join("orig_backup");
                match windows_replace_preserving_acl(
                    &self.tmp_path,
                    &resolved_dst_path,
                    &backup_path,
                    dest_parent_handle,
                    stage_dir_handle,
                    self.file_id,
                ) {
                    Ok(()) => Ok(()),
                    Err(fail) => {
                        if fail.retain_stage_dir {
                            self.retain_stage_dir = true;
                        }
                        Err(fail.err).with_context(|| {
                            format!(
                                "failed replacing staged output '{}' while preserving destination ACL",
                                final_display
                            )
                        })
                    }
                }
            } else {
                // Newly published outputs inherit the destination folder's inheritable DACL
                // (reapplied onto the identity-verified moved file after leaving the private
                // `/inheritance:r` staging directory).
                match windows_move_noreplace(&self.tmp_path, &resolved_dst_path) {
                    Ok(()) => match windows_reapply_dacl_or_rollback(
                        &resolved_dst_path,
                        dest_parent_handle,
                        stage_dir_handle,
                        self.file_id,
                        &final_display,
                    ) {
                        Ok(()) => Ok(()),
                        Err(fail) => {
                            if fail.retain_stage_dir {
                                self.retain_stage_dir = true;
                            }
                            Err(fail.err)
                        }
                    },
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(e)
                        .with_context(|| format!("output already exists: {}", final_display)),
                    Err(mv_err) => Err(mv_err).with_context(|| {
                        format!(
                            "cannot atomically publish '{}' without overwriting (pass -o to allow overwrite)",
                            final_display
                        )
                    }),
                }
            };
            if res.is_ok() {
                self.published = true;
                if let Some(stage_h) = self.stage_dir_handle.take() {
                    windows_cleanup_pinned_stage_dir(stage_h, None);
                }
            }
            res
        }

        #[cfg(not(any(unix, windows)))]
        {
            if let Some(tmp_f) = self.verify_file.take() {
                tmp_f.sync_all()?;
            }
            if self.allow_overwrite {
                std::fs::rename(&self.tmp_path, &self.final_path)?;
            } else {
                std::fs::hard_link(&self.tmp_path, &self.final_path)?;
                let _ = std::fs::remove_file(&self.tmp_path);
            }
            self.published = true;
            let _ = std::fs::remove_dir_all(&self.stage_dir);
            Ok(())
        }
    }
}

impl Drop for StagedSingleFile {
    fn drop(&mut self) {
        drop(self.file.take());
        drop(self.verify_file.take());
        #[cfg(unix)]
        {
            use std::ffi::CString;
            use std::os::unix::io::AsRawFd;
            if let Some(dir_f) = self.stage_dir_fd.take() {
                if let Some((alias_cstr, alias_id)) = self.extra_stage_alias.take() {
                    let _ = crate::archiver::unix_unlink_verified_regular_in_dir(
                        dir_f.as_raw_fd(),
                        &alias_cstr,
                        alias_id,
                    );
                }
                if !self.published {
                    let c_out = CString::new("output").unwrap();
                    let _ = crate::archiver::unix_unlink_verified_regular_in_dir(
                        dir_f.as_raw_fd(),
                        &c_out,
                        self.staged_file_id,
                    );
                }
                drop(dir_f);
            }
            if let Some(p_f) = self.dest_parent_fd.take() {
                unsafe {
                    let _ = libc::unlinkat(
                        p_f.as_raw_fd(),
                        self.stage_dir_name.as_ptr(),
                        libc::AT_REMOVEDIR,
                    );
                }
            }
        }
        #[cfg(windows)]
        {
            if let Some(stage_h) = self.stage_dir_handle.take() {
                if !self.retain_stage_dir {
                    let output_id = (!self.published).then_some(self.file_id);
                    windows_cleanup_pinned_stage_dir(stage_h, output_id);
                } else {
                    drop(stage_h);
                }
            }
            drop(self.dest_parent_handle.take());
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = std::fs::remove_dir_all(&self.stage_dir);
        }
    }
}

enum ExtractSink {
    SingleFile(Arc<File>),
    MultiFile(Box<MultiFileUnpacker>),
}

impl ExtractSink {
    fn write_slab(&self, orig_offset: u64, data: &[u8]) -> Result<()> {
        match self {
            Self::SingleFile(f) => write_all_at(f, data, orig_offset),
            Self::MultiFile(u) => u.write_slab(orig_offset, data),
        }
    }

    fn commit(&mut self) -> Result<()> {
        match self {
            Self::SingleFile(_) => Ok(()),
            Self::MultiFile(u) => {
                let mut last_err = match u.commit() {
                    Ok(()) => return Ok(()),
                    Err(e) => e,
                };
                if !u.has_pending_post_publish_work() {
                    return Err(last_err);
                }
                // Retain the same `MultiFileUnpacker` sink through bounded sync-recovery retries
                // so pending Phase 3 directory sync and backup cleanup can complete without re-publishing.
                for delay_ms in [25u64, 50, 100] {
                    thread::sleep(Duration::from_millis(delay_ms));
                    match u.commit() {
                        Ok(()) => return Ok(()),
                        Err(e) => {
                            last_err = e;
                            if !u.has_pending_post_publish_work() {
                                break;
                            }
                        }
                    }
                }
                if let Some(summary) = u.pending_post_publish_report() {
                    return Err(last_err).with_context(|| {
                        format!(
                            "directory commit post-publish sync recovery failed after retries: {}",
                            summary
                        )
                    });
                }
                Err(last_err)
            }
        }
    }
}

pub fn run_decompress(params: DecompressParams<'_>) -> Result<JobSummary> {
    run_extract_internal(params, false, None)
}

pub(crate) fn run_decompress_in_pinned_dir(
    params: DecompressParams<'_>,
    expected_parent_id: crate::resource::PinnedDirId,
) -> Result<JobSummary> {
    run_extract_internal(params, false, Some(expected_parent_id))
}

pub fn run_unpack(params: DecompressParams<'_>) -> Result<JobSummary> {
    run_extract_internal(params, true, None)
}

fn run_extract_internal(
    params: DecompressParams<'_>,
    is_dir_unpack: bool,
    expected_parent_id: Option<crate::resource::PinnedDirId>,
) -> Result<JobSummary> {
    let start = Instant::now();
    let mut in_file = File::open(params.input_path)
        .with_context(|| format!("failed opening archive {}", params.input_path.display()))?;
    let comp_bytes = in_file.metadata()?.len();
    let manifest = read_manifest(&mut in_file)?;
    let total_chunks = manifest.entries.len() as u64;
    let total_orig_size = manifest.total_orig_size;

    // Determine the slowest slab codec actually present in this archive for accurate cost-aware decompress routing
    let effective_decode_codec = manifest
        .entries
        .iter()
        .map(|e| e.slab_codec)
        .min_by_key(|c| match c {
            CodecId::Ppmd => 20u32,
            CodecId::Bzip3 => 25,
            CodecId::Lzma2 | CodecId::Lzma2Bcj => 65,
            CodecId::Zstd => 220,
            CodecId::Lz4 => 650,
            CodecId::Raw => 2000,
        })
        .unwrap_or(manifest.codec);

    let active_nodes =
        select_active_nodes(params.nodes, params.schedule, effective_decode_codec, true)?;
    let has_remotes = active_nodes.iter().any(|n| !n.spec.is_local);
    let total_threads: usize = active_nodes
        .iter()
        .map(|n| effective_node_threads(n, has_remotes))
        .sum();
    let local_threads: usize = active_nodes
        .iter()
        .filter(|n| n.spec.is_local)
        .map(|n| effective_node_threads(n, has_remotes))
        .sum();
    let max_block = manifest
        .entries
        .iter()
        .map(|e| e.orig_len as usize)
        .max()
        .unwrap_or(1024 * 1024);

    if !params.quiet {
        println!(
            "[crushgrid] {} {} ({:.2} MiB -> {:.2} MiB) | codec={} | fmt={:?} | chunks={} | files={} | nodes={} ({}T) | sched={:?}",
            if is_dir_unpack {
                "Unpack"
            } else {
                "Decompress"
            },
            params.input_path.display(),
            comp_bytes as f64 / 1048576.0,
            total_orig_size as f64 / 1048576.0,
            manifest.codec.name(),
            manifest.format,
            total_chunks,
            manifest.files.len(),
            active_nodes.len(),
            total_threads,
            params.schedule
        );
    }

    let mut staged_extract: Option<StagedSingleFile> = None;
    let mut sink = if is_dir_unpack || !manifest.files.is_empty() {
        if expected_parent_id.is_some() {
            bail!("pinned scratch directory decompress requires a single-file archive");
        }
        if manifest.files.is_empty() {
            bail!(
                "archive does not contain a directory file manifest; use `decompress` for single-file archives"
            );
        }
        ExtractSink::MultiFile(Box::new(MultiFileUnpacker::prepare(
            params.output_path,
            &manifest.files,
            total_orig_size,
            params.allow_overwrite,
        )?))
    } else {
        let mut staged = StagedSingleFile::create_with_expected_parent(
            params.output_path,
            params.allow_overwrite,
            expected_parent_id,
        )?;
        let out_file = staged.take_file()?;
        out_file.set_len(total_orig_size)?;
        staged_extract = Some(staged);
        ExtractSink::SingleFile(Arc::new(out_file))
    };
    let is_single_file_sink = matches!(sink, ExtractSink::SingleFile(_));

    let mem_budget = ByteBudget::new(params.mem_limit_bytes);
    let (work_tx, work_rx) = unbounded::<Arc<WorkTask>>();
    let (res_tx, res_rx) = bounded::<CompletedChunk>(total_threads * 2 + 16);

    let reader_done = Arc::new(AtomicBool::new(false));
    let job_done = Arc::new(AtomicBool::new(false));
    let hedged_wins = Arc::new(AtomicU64::new(0));
    let wire_saved_bytes = Arc::new(AtomicU64::new(0));
    let chunks_completed_counter = Arc::new(AtomicU64::new(0));
    let local_pace = Arc::new(LocalPace::new(local_threads));
    let active_sockets: ActiveSockets = Arc::new(Mutex::new(Vec::new()));
    let completed_set: Arc<Mutex<HashSet<u64>>> = Arc::new(Mutex::new(HashSet::with_capacity(
        (total_chunks as usize).min(262_144),
    )));
    let produced_set: Arc<Mutex<HashSet<u64>>> = Arc::new(Mutex::new(HashSet::with_capacity(
        (total_chunks as usize).min(262_144),
    )));
    let in_flight_remote: Arc<Mutex<HashMap<u64, InFlightEntry>>> =
        Arc::new(Mutex::new(HashMap::new()));

    let mut stats_vec: Vec<Arc<NodeStatsAtomic>> = Vec::with_capacity(active_nodes.len());
    for n in &active_nodes {
        let t = effective_node_threads(n, has_remotes);
        let label = if n.spec.is_local {
            format!("local ({})", n.caps.hostname)
        } else {
            format!("{} ({})", n.spec.target, n.caps.hostname)
        };
        stats_vec.push(Arc::new(NodeStatsAtomic::new(label, t)));
    }
    let local_node_idx = active_nodes
        .iter()
        .position(|n| n.spec.is_local)
        .unwrap_or(0);

    let mut worker_handles = Vec::new();
    let local_active_chunks = Arc::new(LocalActiveChunks::new());
    let admittable_nodes: Arc<Mutex<HashSet<usize>>> =
        Arc::new(Mutex::new((0..active_nodes.len()).collect()));
    let fatal_err: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let non_raw_slabs = manifest
        .entries
        .iter()
        .filter(|e| (e.chunk_flags & CHUNK_FLAG_RAW_STORED) == 0 && e.slab_codec != CodecId::Raw)
        .count();
    let job_ctrl = Arc::new(JobCancelCtrl {
        job_done: job_done.clone(),
        mem_budget: mem_budget.clone(),
        active_sockets: active_sockets.clone(),
        completed_set: completed_set.clone(),
        produced_set: produced_set.clone(),
        local_active_chunks: local_active_chunks.clone(),
        admittable_nodes: admittable_nodes.clone(),
        fatal_err: fatal_err.clone(),
        remote_required_tasks: Arc::new(AtomicUsize::new(non_raw_slabs)),
    });
    let total_remote_streams: usize = active_nodes
        .iter()
        .filter(|n| !n.spec.is_local)
        .map(|n| n.spec.streams.clamp(1, 8))
        .sum();
    let active_remote_streams = Arc::new(AtomicUsize::new(total_remote_streams));
    for (node_idx, node) in active_nodes.iter().enumerate() {
        let eff_threads = effective_node_threads(node, has_remotes);
        let eff_mem_mb = node
            .spec
            .mem_bytes
            .map(|b| ((b / (1024 * 1024)).min(u32::MAX as usize) as u32).max(64))
            .unwrap_or(node.caps.max_mem_mb)
            .min(node.caps.max_mem_mb.max(64));

        if node.spec.is_local {
            worker_handles.push(spawn_local_workers(
                node_idx,
                eff_threads,
                true,
                params.hedge,
                work_rx.clone(),
                res_tx.clone(),
                reader_done.clone(),
                job_done.clone(),
                mem_budget.clone(),
                completed_set.clone(),
                produced_set.clone(),
                local_active_chunks.clone(),
                in_flight_remote.clone(),
                local_pace.clone(),
            ));
        } else {
            let resolved_wire = params.wire_codec.resolve(node.probe_bw_mbps);
            let frame_io_timeout = scheduler_frame_io_timeout();
            worker_handles.push(spawn_remote_worker_node(
                node_idx,
                node.spec.clone(),
                eff_threads,
                eff_mem_mb,
                max_block,
                total_chunks,
                local_threads > 0,
                1.0,
                true,
                resolved_wire,
                params.security,
                params.token.to_string(),
                work_tx.clone(),
                work_rx.clone(),
                res_tx.clone(),
                job_done.clone(),
                mem_budget.clone(),
                completed_set.clone(),
                produced_set.clone(),
                in_flight_remote.clone(),
                chunks_completed_counter.clone(),
                local_pace.clone(),
                wire_saved_bytes.clone(),
                active_sockets.clone(),
                active_remote_streams.clone(),
                job_ctrl.clone(),
                frame_io_timeout,
            ));
        }
    }

    let stats_w = stats_vec.clone();
    let completed_w = completed_set.clone();
    let inflight_w = in_flight_remote.clone();
    let hedged_w = hedged_wins.clone();
    let job_done_w = job_done.clone();
    let mem_budget_w = mem_budget.clone();
    let chunks_done_w = chunks_completed_counter.clone();
    let sockets_w = active_sockets.clone();
    let fatal_err_w = fatal_err.clone();

    let writer_handle = thread::spawn(move || -> Result<()> {
        let _cancel_guard = CancelJobOnDrop {
            job_done: job_done_w.clone(),
            budget: mem_budget_w,
            sockets: sockets_w.clone(),
        };
        let mut written_chunks = 0u64;
        while written_chunks < total_chunks {
            let chunk = match res_rx.recv() {
                Ok(c) => c,
                Err(_) => {
                    if let Some(err_msg) = fatal_err_w.lock().unwrap().clone() {
                        bail!("{}", err_msg);
                    }
                    bail!(
                        "workers stopped before finishing extraction ({}/{})",
                        written_chunks,
                        total_chunks
                    );
                }
            };
            let won = {
                let mut done = completed_w.lock().unwrap();
                done.insert(chunk.chunk_id)
            };
            if !won {
                continue;
            }
            chunks_done_w.fetch_add(1, Ordering::Relaxed);
            {
                let mut inf = inflight_w.lock().unwrap();
                inf.remove(&chunk.chunk_id);
            }
            if chunk.orig_xxh3 != 0 {
                let actual = xxh3_64(&chunk.output);
                if actual != chunk.orig_xxh3 {
                    bail!(
                        "extracted chunk {} integrity check FAILED (expected {:016x}, got {:016x})",
                        chunk.chunk_id,
                        chunk.orig_xxh3,
                        actual
                    );
                }
            }
            if let Some(expected_zst) = chunk.orig_zst_xxh64 {
                let actual_zst = (xxhash_rust::xxh64::xxh64(&chunk.output, 0) & 0xFFFF_FFFF) as u32;
                if actual_zst != expected_zst {
                    bail!(
                        "extracted chunk {} Zstd seekable checksum FAILED (expected {:08x}, got {:08x})",
                        chunk.chunk_id,
                        expected_zst,
                        actual_zst
                    );
                }
            }
            if chunk.was_hedged {
                hedged_w.fetch_add(1, Ordering::Relaxed);
            }
            if chunk.output.len() != chunk.orig_len {
                bail!(
                    "extracted chunk {} length {} does not match expected {}",
                    chunk.chunk_id,
                    chunk.output.len(),
                    chunk.orig_len
                );
            }

            sink.write_slab(chunk.orig_offset, &chunk.output)?;

            let st = &stats_w[chunk.node_idx];
            st.chunks_won.fetch_add(1, Ordering::Relaxed);
            st.orig_bytes
                .fetch_add(chunk.orig_len as u64, Ordering::Relaxed);
            st.wire_bytes.fetch_add(chunk.wire_bytes, Ordering::Relaxed);
            written_chunks += 1;
        }
        sink.commit()?;
        job_done_w.store(true, Ordering::Release);
        shutdown_all_sockets(&sockets_w);
        Ok(())
    });

    let reader_res: Result<()> = (|| -> Result<()> {
        let (max_slab_orig, max_slab_comp) = slab_size_caps(manifest.format);
        for (entry_idx, entry) in manifest.entries.iter().enumerate() {
            if job_done.load(Ordering::Acquire) {
                break;
            }
            let expected_zst_xxh64 = manifest
                .zst_seek_checksums
                .as_ref()
                .and_then(|v| v.get(entry_idx).copied());
            let is_raw_stored = (entry.chunk_flags & CHUNK_FLAG_RAW_STORED) != 0;
            if entry
                .orig_offset
                .checked_add(entry.orig_len as u64)
                .is_none_or(|end| end > total_orig_size)
                || entry
                    .comp_offset
                    .checked_add(entry.comp_len as u64)
                    .is_none_or(|end| end > comp_bytes)
            {
                bail!(
                    "corrupted slab {}: invalid length/bounds (comp_offset={}, comp_len={}, orig_len={}, archive_len={})",
                    entry.chunk_id,
                    entry.comp_offset,
                    entry.comp_len,
                    entry.orig_len,
                    comp_bytes
                );
            }
            if (entry.orig_len as usize) > max_slab_orig
                || (entry.comp_len as usize) > max_slab_comp
            {
                if manifest.format == ContainerFormat::ZstdSeekable {
                    bail!(
                        "unsupported .zst seekable frame {}: size (orig={} B, comp={} B) exceeds maximum supported frame size ({} MiB / {} MiB)",
                        entry.chunk_id,
                        entry.orig_len,
                        entry.comp_len,
                        max_slab_orig / (1024 * 1024),
                        max_slab_comp / (1024 * 1024)
                    );
                }
                bail!(
                    "corrupted slab {}: invalid length/bounds (comp_offset={}, comp_len={}, orig_len={}, archive_len={})",
                    entry.chunk_id,
                    entry.comp_offset,
                    entry.comp_len,
                    entry.orig_len,
                    comp_bytes
                );
            }
            let comp_len_sz = entry.comp_len as usize;
            let orig_len_sz = entry.orig_len as usize;
            let Some(in_guard) = mem_budget.acquire(comp_len_sz).map(Arc::new) else {
                break;
            };
            let mut comp_buf = vec![0u8; comp_len_sz];
            read_exact_at(&in_file, &mut comp_buf, entry.comp_offset)?;

            if is_raw_stored || entry.slab_codec == CodecId::Raw {
                if comp_buf.len() != orig_len_sz {
                    bail!(
                        "corrupted raw slab {}: stored length {} does not match orig_len {}",
                        entry.chunk_id,
                        comp_buf.len(),
                        entry.orig_len
                    );
                }
                produced_set.lock().unwrap().insert(entry.chunk_id);
                if res_tx
                    .send(CompletedChunk {
                        chunk_id: entry.chunk_id,
                        orig_offset: entry.orig_offset,
                        orig_len: orig_len_sz,
                        orig_xxh3: entry.xxh3_64,
                        orig_zst_xxh64: expected_zst_xxh64,
                        chunk_flags: entry.chunk_flags,
                        slab_codec: CodecId::Raw,
                        dedup_ref_chunk_id: None,
                        output: comp_buf,
                        node_idx: local_node_idx,
                        was_hedged: false,
                        wire_bytes: 0,
                        _output_budget: Some(in_guard),
                    })
                    .is_err()
                {
                    break;
                }
                continue;
            }

            let Some(out_guard) = mem_budget.acquire_additional(orig_len_sz, comp_len_sz) else {
                break;
            };
            let work_mem = codec_decode_working_mem(entry.slab_codec, &comp_buf);
            let work_guard = if work_mem > 0 {
                let Some(wg) = mem_budget
                    .acquire_additional(work_mem, comp_len_sz.saturating_add(orig_len_sz))
                else {
                    break;
                };
                Some(wg)
            } else {
                None
            };
            let tx_aead_guard = if has_remotes && params.security == SecurityMode::Aead {
                let aead_tx_mem = crate::protocol::HEADER_LEN
                    .saturating_add(comp_len_sz)
                    .saturating_add(crate::protocol::AEAD_TAG_LEN);
                let held_now = comp_len_sz
                    .saturating_add(orig_len_sz)
                    .saturating_add(work_mem);
                let Some(tg) = mem_budget.acquire_additional(aead_tx_mem, held_now) else {
                    break;
                };
                Some(tg)
            } else {
                None
            };
            let task = Arc::new(WorkTask {
                chunk_id: entry.chunk_id,
                orig_offset: entry.orig_offset,
                orig_len: orig_len_sz,
                expected_xxh3: entry.xxh3_64,
                expected_zst_xxh64,
                chunk_flags: entry.chunk_flags,
                codec: entry.slab_codec,
                level: 0,
                retries: AtomicU32::new(0),
                busy_retries: AtomicU32::new(0),
                retry_not_before: Mutex::new(None),
                outstanding_attempts: AtomicUsize::new(1),
                rejected_nodes: Mutex::new(HashSet::new()),
                last_admission_err: Mutex::new(None),
                input: Arc::new(comp_buf),
                ctrl: job_ctrl.clone(),
                _budget: in_guard,
                output_budget: Mutex::new(Some(out_guard)),
                _work_budget: work_guard,
                tx_aead_budget: Mutex::new(tx_aead_guard),
            });
            if work_tx.send(task).is_err() {
                break;
            }
        }
        Ok(())
    })();

    reader_done.store(true, Ordering::Release);
    drop(work_tx);
    drop(res_tx);

    if let Err(e) = reader_res {
        cancel_job(&job_done, &mem_budget, &active_sockets);
        let _ = writer_handle.join();
        for h in worker_handles {
            let _ = h.join();
        }
        return Err(e);
    }

    let writer_res = writer_handle.join().unwrap();
    let elapsed = start.elapsed().as_secs_f64().max(1e-6);

    job_done.store(true, Ordering::Release);
    shutdown_all_sockets(&active_sockets);
    for h in worker_handles {
        let _ = h.join();
    }
    writer_res?;

    let mut blake3_hex = None;
    if params.verify
        && is_single_file_sink
        && let Some(expected_b3) = manifest.whole_file_blake3
    {
        let actual_b3 = if let Some(ref mut staged) = staged_extract {
            staged.hash_blake3()?
        } else {
            hash_file_blake3(params.output_path)?
        };
        if actual_b3 != expected_b3 {
            bail!(
                "whole-file BLAKE3 mismatch! expected {}, got {}",
                hex_encode(&expected_b3),
                hex_encode(&actual_b3)
            );
        }
        blake3_hex = Some(hex_encode(&actual_b3));
    }
    if let Some(ref mut staged) = staged_extract {
        staged.publish()?;
    }

    let throughput_mbps = (total_orig_size as f64 / 1048576.0) / elapsed;
    let ratio = total_orig_size as f64 / comp_bytes.max(1) as f64;

    let summary = JobSummary {
        elapsed_secs: elapsed,
        orig_bytes: total_orig_size,
        comp_bytes,
        chunks: total_chunks,
        block_size: max_block,
        throughput_mbps,
        ratio,
        hedged_wins: hedged_wins.load(Ordering::Relaxed),
        wire_saved_bytes: wire_saved_bytes.load(Ordering::Relaxed),
        dedup_saved_bytes: 0,
        raw_bypass_bytes: 0,
        blake3_hex,
        node_stats: stats_vec.iter().map(|s| s.report()).collect(),
    };

    if !params.quiet {
        print_job_summary(
            if is_dir_unpack {
                "UNPACK"
            } else {
                "DECOMPRESS"
            },
            &summary,
        );
    }
    Ok(summary)
}

pub fn run_inspect(path: &Path, list_files: bool) -> Result<()> {
    let mut f = File::open(path)?;
    let comp_len = f.metadata()?.len();
    let m = read_manifest(&mut f)?;
    let dedup_chunks = m
        .entries
        .iter()
        .filter(|e| (e.chunk_flags & CHUNK_FLAG_DEDUP_REF) != 0)
        .count();
    let dedup_bytes: u64 = m
        .entries
        .iter()
        .filter(|e| (e.chunk_flags & CHUNK_FLAG_DEDUP_REF) != 0)
        .map(|e| e.orig_len as u64)
        .sum();
    let raw_chunks = m
        .entries
        .iter()
        .filter(|e| {
            (e.chunk_flags & CHUNK_FLAG_RAW_STORED) != 0
                && (e.chunk_flags & CHUNK_FLAG_DEDUP_REF) == 0
        })
        .count();
    let raw_bytes: u64 = m
        .entries
        .iter()
        .filter(|e| {
            (e.chunk_flags & CHUNK_FLAG_RAW_STORED) != 0
                && (e.chunk_flags & CHUNK_FLAG_DEDUP_REF) == 0
        })
        .map(|e| e.orig_len as u64)
        .sum();

    let mut codec_counts: BTreeMap<&'static str, (usize, u64)> = BTreeMap::new();
    for e in &m.entries {
        if (e.chunk_flags & CHUNK_FLAG_DEDUP_REF) == 0 {
            let entry = codec_counts.entry(e.slab_codec.name()).or_insert((0, 0));
            entry.0 += 1;
            entry.1 += e.orig_len as u64;
        }
    }
    let codec_summary: Vec<String> = codec_counts
        .iter()
        .map(|(k, (cnt, bytes))| format!("{}:{} ({:.1} MiB)", k, cnt, *bytes as f64 / 1048576.0))
        .collect();

    println!("\n=== crushgrid Inspect: {} ===", path.display());
    println!(
        "  Format          : {:?} | Primary Codec: {} | Slabs: [{}]",
        m.format,
        m.codec.name(),
        codec_summary.join(", ")
    );
    println!(
        "  Original Size   : {:.2} MiB ({:.2} GiB)",
        m.total_orig_size as f64 / 1048576.0,
        m.total_orig_size as f64 / 1073741824.0
    );
    println!(
        "  Archive Size    : {:.2} MiB ({:.2} GiB) | Ratio: {:.3}x ({:.1}% saved)",
        comp_len as f64 / 1048576.0,
        comp_len as f64 / 1073741824.0,
        m.total_orig_size as f64 / comp_len.max(1) as f64,
        (1.0 - (comp_len as f64 / m.total_orig_size.max(1) as f64)) * 100.0
    );
    println!(
        "  Chunks          : {} total | {} dedup ({:.2} MiB saved) | {} raw-bypass ({:.2} MiB)",
        m.entries.len(),
        dedup_chunks,
        dedup_bytes as f64 / 1048576.0,
        raw_chunks,
        raw_bytes as f64 / 1048576.0
    );
    if let Some(b3) = m.whole_file_blake3 {
        println!("  BLAKE3 Digest   : {}", hex_encode(&b3));
    }
    if !m.files.is_empty() {
        let regular = m.files.iter().filter(|x| !x.is_dir).count();
        println!(
            "  Packed Entries  : {} files, {} dirs",
            regular,
            m.files.len() - regular
        );
        if list_files {
            println!("\n  {:<12} PATH", "SIZE (KiB)");
            println!("  {}", "-".repeat(64));
            for entry in m.files.iter().filter(|x| !x.is_dir).take(100) {
                println!("  {:<12.1} {}", entry.size as f64 / 1024.0, entry.rel_path);
            }
            if regular > 100 {
                println!("  ... and {} more files", regular - 100);
            }
        }
    }
    println!();
    Ok(())
}

fn effective_node_threads(node: &ProbedNode, has_remotes: bool) -> usize {
    let max_t = node.caps.max_threads as usize;
    if node.spec.is_local
        && has_remotes
        && matches!(node.spec.threads, crate::resource::ThreadAlloc::Auto)
    {
        if max_t >= 8 {
            return max_t - 2;
        } else if max_t >= 4 {
            return max_t - 1;
        }
    }
    node.spec.threads.resolve(max_t)
}

fn shutdown_all_sockets(sockets: &Mutex<Vec<(u64, TcpStream)>>) {
    let guard = sockets.lock().unwrap();
    for (_, s) in guard.iter() {
        let _ = s.shutdown(Shutdown::Both);
    }
}

fn select_active_nodes(
    nodes: &[ProbedNode],
    schedule: ScheduleMode,
    codec: CodecId,
    is_decompress: bool,
) -> Result<Vec<ProbedNode>> {
    let enabled: Vec<ProbedNode> = nodes
        .iter()
        .filter(|n| n.spec.enabled && n.reachable)
        .cloned()
        .collect();
    if enabled.is_empty() {
        bail!("no reachable enabled nodes available");
    }

    match schedule {
        ScheduleMode::LocalOnly => {
            let locals: Vec<ProbedNode> = enabled.into_iter().filter(|n| n.spec.is_local).collect();
            if locals.is_empty() {
                bail!("--schedule local-only requested, but local node is disabled");
            }
            Ok(locals)
        }
        ScheduleMode::ForceAll => Ok(enabled),
        ScheduleMode::Auto => {
            let local_threads: usize = enabled
                .iter()
                .filter(|n| n.spec.is_local)
                .map(|n| n.spec.threads.resolve(n.caps.max_threads as usize))
                .sum();
            if local_threads == 0 {
                return Ok(enabled);
            }
            if is_decompress {
                let per_thread_mbps = match codec {
                    CodecId::Raw => 2000.0,
                    CodecId::Zstd => 220.0,
                    CodecId::Lz4 => 650.0,
                    CodecId::Lzma2 | CodecId::Lzma2Bcj => 65.0,
                    CodecId::Bzip3 => 25.0,
                    CodecId::Ppmd => 20.0,
                };
                let local_est_mbps = local_threads as f64 * per_thread_mbps;
                let mut filtered = Vec::new();
                for n in enabled {
                    if n.spec.is_local || (n.probe_bw_mbps * 3.0) >= (local_est_mbps * 0.25) {
                        filtered.push(n);
                    }
                }
                return Ok(filtered);
            }
            if codec == CodecId::Lz4 {
                let mut filtered = Vec::new();
                for n in enabled {
                    if n.spec.is_local || n.probe_bw_mbps >= 400.0 {
                        filtered.push(n);
                    }
                }
                return Ok(filtered);
            }
            Ok(enabled)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_local_workers(
    node_idx: usize,
    threads: usize,
    is_decompress: bool,
    hedge: bool,
    work_rx: crossbeam_channel::Receiver<Arc<WorkTask>>,
    res_tx: crossbeam_channel::Sender<CompletedChunk>,
    reader_done: Arc<AtomicBool>,
    job_done: Arc<AtomicBool>,
    mem_budget: ByteBudget,
    completed_set: Arc<Mutex<HashSet<u64>>>,
    produced_set: Arc<Mutex<HashSet<u64>>>,
    local_active_chunks: Arc<LocalActiveChunks>,
    in_flight_remote: Arc<Mutex<HashMap<u64, InFlightEntry>>>,
    local_pace: Arc<LocalPace>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut handles = Vec::with_capacity(threads);
        for _ in 0..threads {
            let work_rx_c = work_rx.clone();
            let res_tx_c = res_tx.clone();
            let reader_done_c = reader_done.clone();
            let job_done_c = job_done.clone();
            let mem_budget_c = mem_budget.clone();
            let completed_c = completed_set.clone();
            let produced_c = produced_set.clone();
            let local_active_c = local_active_chunks.clone();
            let inflight_c = in_flight_remote.clone();
            let pace_c = local_pace.clone();

            handles.push(thread::spawn(move || {
                loop {
                    if job_done_c.load(Ordering::Relaxed) {
                        break;
                    }

                    let mut was_hedged = false;
                    let task_opt = match work_rx_c.try_recv() {
                        Ok(t) => Some((t.clone(), TaskAttemptGuard::from_existing(t))),
                        Err(_) => {
                            if hedge && reader_done_c.load(Ordering::Acquire) {
                                let mut inf = inflight_c.lock().unwrap();
                                let candidate_id = inf
                                    .iter()
                                    .filter(|(_, e)| !e.hedged)
                                    .min_by_key(|(_, e)| e.dispatched_at)
                                    .map(|(&id, _)| id);
                                if let Some(cid) = candidate_id {
                                    if let Some(entry) = inf.get_mut(&cid) {
                                        entry.hedged = true;
                                        was_hedged = true;
                                        let g = TaskAttemptGuard::spawn_extra(&entry.task);
                                        Some((entry.task.clone(), g))
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        }
                    };

                    let (task, attempt) = match task_opt {
                        Some(pair) => pair,
                        None => match work_rx_c.recv_timeout(Duration::from_millis(5)) {
                            Ok(t) => (t.clone(), TaskAttemptGuard::from_existing(t)),
                            Err(RecvTimeoutError::Timeout) => continue,
                            Err(RecvTimeoutError::Disconnected) => {
                                if job_done_c.load(Ordering::Relaxed) {
                                    break;
                                }
                                thread::sleep(Duration::from_millis(3));
                                continue;
                            }
                        },
                    };

                    let cid = task.chunk_id;
                    // Hold queued retries eligible until any active local attempt produces a result or releases the slab.
                    let _active_local = loop {
                        if job_done_c.load(Ordering::Acquire)
                            || completed_c.lock().unwrap().contains(&cid)
                            || produced_c.lock().unwrap().contains(&cid)
                        {
                            break None;
                        }
                        let mut g = local_active_c.set.lock().unwrap();
                        if !g.contains(&cid) {
                            g.insert(cid);
                            break Some(LocalActiveChunkGuard {
                                inner: local_active_c.clone(),
                                chunk_id: cid,
                            });
                        }
                        if was_hedged {
                            break None;
                        }
                        let (ng, _) = local_active_c
                            .cv
                            .wait_timeout(g, Duration::from_millis(10))
                            .unwrap();
                        drop(ng);
                    };
                    let Some(_active_local) = _active_local else {
                        continue;
                    };

                    // Reserve BOTH separate output memory AND codec workspace for speculative hedged attempts
                    // before allocating or running the overlapping decoder/encoder.
                    let hedge_out_guard = if was_hedged {
                        let need_out = if is_decompress {
                            task.orig_len
                        } else {
                            codec_compress_output_bound(task.codec, task.orig_len)
                        };
                        let need_work = if is_decompress {
                            codec_decode_working_mem(task.codec, &task.input)
                        } else {
                            codec_encode_working_mem(task.codec, task.level, task.orig_len)
                        };
                        let need_total = need_out.saturating_add(need_work).max(1);
                        match mem_budget_c.try_acquire(need_total) {
                            Some(g) => Some(g),
                            None => {
                                drop(_active_local);
                                continue;
                            }
                        }
                    } else {
                        None
                    };

                    if !was_hedged {
                        let _ = task.tx_aead_budget.lock().unwrap().take();
                    }
                    let t0 = Instant::now();
                    let out = if is_decompress {
                        decompress_block(task.codec, &task.input, task.orig_len)
                    } else {
                        compress_block(task.codec, task.level, &task.input)
                    };
                    pace_c.record(t0.elapsed().as_micros() as u64);

                    match out {
                        Ok(mut output) => {
                            let won_prod = produced_c.lock().unwrap().insert(cid);
                            drop(_active_local);
                            if !won_prod {
                                drop(output);
                                drop(hedge_out_guard);
                                continue;
                            }
                            task.ctrl.mark_remote_task_done();
                            let out_guard = if let Some(mut hg) = hedge_out_guard {
                                if output.capacity() > output.len().saturating_add(64 * 1024) {
                                    output.shrink_to_fit();
                                }
                                hg.shrink_to(output.capacity().max(1));
                                Arc::new(hg)
                            } else {
                                claim_task_output_budget(&task, &mem_budget_c, &mut output)
                            };
                            let _ = res_tx_c.send(CompletedChunk {
                                chunk_id: cid,
                                orig_offset: task.orig_offset,
                                orig_len: task.orig_len,
                                orig_xxh3: task.expected_xxh3,
                                orig_zst_xxh64: task.expected_zst_xxh64,
                                chunk_flags: task.chunk_flags,
                                slab_codec: task.codec,
                                dedup_ref_chunk_id: None,
                                output,
                                node_idx,
                                was_hedged,
                                wire_bytes: 0,
                                _output_budget: Some(out_guard),
                            });
                        }
                        Err(e) => {
                            drop(_active_local);
                            let remaining = attempt.finish_and_remaining();
                            let won_now = task.ctrl.is_chunk_won(cid);
                            if remaining == 0 && !won_now {
                                eprintln!("[local] chunk {} error: {:#}", cid, e);
                                task.ctrl.cancel();
                                break;
                            }
                        }
                    }
                }
            }));
        }
        for h in handles {
            let _ = h.join();
        }
    })
}

#[allow(clippy::too_many_arguments)]
fn handle_remote_task_failure(
    task: Arc<WorkTask>,
    attempt: TaskAttemptGuard,
    node_idx: usize,
    is_admission_err: bool,
    is_retry_busy: bool,
    err_detail: &str,
    target: &str,
    sid: usize,
    completed_rx: &Mutex<HashSet<u64>>,
    produced_rx: &Mutex<HashSet<u64>>,
    inflight_rx: &Mutex<HashMap<u64, InFlightEntry>>,
    work_tx_rx: &crossbeam_channel::Sender<Arc<WorkTask>>,
    job_done_rx: &AtomicBool,
    mem_budget_rx: &ByteBudget,
    sockets_rx: &Mutex<Vec<(u64, TcpStream)>>,
) -> bool {
    let cid = task.chunk_id;
    let already_done =
        completed_rx.lock().unwrap().contains(&cid) || produced_rx.lock().unwrap().contains(&cid);
    if already_done {
        return false;
    }
    if is_retry_busy {
        // Temporary worker memory contention: keep `node_idx` eligible and schedule a bounded
        // exponential backoff retry without blocking this RX thread.
        let busy_tries = task.busy_retries.fetch_add(1, Ordering::Relaxed) + 1;
        inflight_rx.lock().unwrap().remove(&cid);
        if busy_tries <= MAX_BUSY_RETRIES {
            let backoff_ms = (15u64 << busy_tries.saturating_sub(1).min(4)).min(250);
            *task.retry_not_before.lock().unwrap() =
                Some(Instant::now() + Duration::from_millis(backoff_ms));
            if work_tx_rx.send(task).is_ok() {
                attempt.disarm();
            }
            return false;
        }
        let remaining = attempt.finish_and_remaining();
        let won_now = completed_rx.lock().unwrap().contains(&cid)
            || produced_rx.lock().unwrap().contains(&cid);
        if remaining == 0 && !won_now {
            eprintln!(
                "[remote {}#{}] chunk {} remained contended after {} retries: {}",
                target, sid, cid, MAX_BUSY_RETRIES, err_detail
            );
            task.ctrl.record_fatal_error(err_detail.to_string());
            cancel_job(job_done_rx, mem_budget_rx, sockets_rx);
            return true;
        }
        return false;
    }
    if is_admission_err {
        let has_eligible = {
            let mut rej = task.rejected_nodes.lock().unwrap();
            rej.insert(node_idx);
            let mut last = task.last_admission_err.lock().unwrap();
            if last.is_none() {
                *last = Some(err_detail.to_string());
            }
            task.ctrl.has_eligible_node(&rej)
        };
        inflight_rx.lock().unwrap().remove(&cid);
        if has_eligible {
            eprintln!(
                "[remote {}#{}] chunk {} cannot be admitted by this worker ({}); routing to another eligible worker",
                target, sid, cid, err_detail
            );
            if work_tx_rx.send(task).is_ok() {
                attempt.disarm();
            }
            return false;
        }
        let remaining = attempt.finish_and_remaining();
        let won_now = completed_rx.lock().unwrap().contains(&cid)
            || produced_rx.lock().unwrap().contains(&cid);
        if remaining == 0 && !won_now {
            eprintln!(
                "[remote {}#{}] chunk {} rejected by all eligible workers: {}",
                target, sid, cid, err_detail
            );
            task.ctrl.record_fatal_error(err_detail.to_string());
            cancel_job(job_done_rx, mem_budget_rx, sockets_rx);
            return true;
        }
        return false;
    }
    let tries = task.retries.fetch_add(1, Ordering::Relaxed) + 1;
    if tries <= MAX_CHUNK_RETRIES {
        inflight_rx.lock().unwrap().remove(&cid);
        eprintln!(
            "[remote {}#{}] chunk {} failed (retry {}/{}): {}",
            target, sid, cid, tries, MAX_CHUNK_RETRIES, err_detail
        );
        if work_tx_rx.send(task).is_ok() {
            attempt.disarm();
        }
        return false;
    }
    inflight_rx.lock().unwrap().remove(&cid);
    let remaining = attempt.finish_and_remaining();
    let won_now =
        completed_rx.lock().unwrap().contains(&cid) || produced_rx.lock().unwrap().contains(&cid);
    if remaining == 0 && !won_now {
        eprintln!(
            "[remote {}#{}] chunk {} failed permanently after {} retries: {}",
            target, sid, cid, MAX_CHUNK_RETRIES, err_detail
        );
        task.ctrl.record_fatal_error(err_detail.to_string());
        cancel_job(job_done_rx, mem_budget_rx, sockets_rx);
        true
    } else {
        eprintln!(
            "[remote {}#{}] chunk {} remote retries exhausted ({}); {} remaining attempt(s) active",
            target, sid, cid, err_detail, remaining
        );
        false
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_remote_worker_node(
    node_idx: usize,
    spec: NodeSpec,
    eff_threads: usize,
    eff_mem_mb: u32,
    block_size: usize,
    total_chunks: u64,
    has_local: bool,
    airtime_weight: f64,
    is_decompress: bool,
    wire_codec: WireCodec,
    security: SecurityMode,
    token: String,
    work_tx: crossbeam_channel::Sender<Arc<WorkTask>>,
    work_rx: crossbeam_channel::Receiver<Arc<WorkTask>>,
    res_tx: crossbeam_channel::Sender<CompletedChunk>,
    job_done: Arc<AtomicBool>,
    mem_budget: ByteBudget,
    completed_set: Arc<Mutex<HashSet<u64>>>,
    produced_set: Arc<Mutex<HashSet<u64>>>,
    in_flight_remote: Arc<Mutex<HashMap<u64, InFlightEntry>>>,
    chunks_completed_counter: Arc<AtomicU64>,
    local_pace: Arc<LocalPace>,
    wire_saved_bytes: Arc<AtomicU64>,
    active_sockets: ActiveSockets,
    active_remote_streams: Arc<AtomicUsize>,
    job_ctrl: Arc<JobCancelCtrl>,
    frame_io_timeout: Duration,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        struct NodeExitGuard {
            ctrl: Arc<JobCancelCtrl>,
            node_idx: usize,
        }
        impl Drop for NodeExitGuard {
            fn drop(&mut self) {
                self.ctrl.mark_node_exited(self.node_idx);
            }
        }
        let remote_required_tasks = job_ctrl.remote_required_tasks.clone();
        let _node_exit_guard = NodeExitGuard {
            ctrl: job_ctrl,
            node_idx,
        };
        let num_streams = spec.streams.clamp(1, 8);
        let mem_credits = ((eff_mem_mb as usize) * 1024 * 1024) / (block_size.max(64 * 1024) * 2);
        let raw_max = ((eff_threads * 3) / 2)
            .max(eff_threads + 2)
            .min(mem_credits.max(2))
            .clamp(2, 48);
        // Airtime-Weighted Credit Ceiling (v6): scale ceiling by peer's airtime efficiency!
        let max_credits = ((raw_max as f64 * airtime_weight).round() as usize).clamp(2, raw_max);
        let init_credits = ((eff_threads / 3) as f64 * airtime_weight)
            .round()
            .clamp(2.0, 12.0) as usize;
        let credit_gate = AdaptiveCreditGate::new(init_credits.min(max_credits), 2, max_credits);

        let mut stream_handles = Vec::with_capacity(num_streams);
        let bw_per_stream = spec.bw_limit_bps.map(|b| (b / num_streams).max(65536));

        for sid in 0..num_streams {
            let target = spec.target.clone();
            let tok = token.clone();
            let work_tx_c = work_tx.clone();
            let work_rx_c = work_rx.clone();
            let res_tx_c = res_tx.clone();
            let job_done_c = job_done.clone();
            let mem_budget_c = mem_budget.clone();
            let completed_c = completed_set.clone();
            let produced_c = produced_set.clone();
            let inflight_c = in_flight_remote.clone();
            let credits_c = credit_gate.clone();
            let chunks_done_c = chunks_completed_counter.clone();
            let pace_c = local_pace.clone();
            let saved_c = wire_saved_bytes.clone();
            let sockets_c = active_sockets.clone();
            let active_remote_c = active_remote_streams.clone();
            let remote_req_c = remote_required_tasks.clone();

            stream_handles.push(thread::spawn(move || {
                let _exit_guard = RemoteStreamExitGuard {
                    active_remote_streams: active_remote_c,
                    remote_required_tasks: remote_req_c,
                    no_local_workers: !has_local,
                    job_done: job_done_c.clone(),
                    mem_budget: mem_budget_c.clone(),
                    active_sockets: sockets_c.clone(),
                };
                // Roaming-Safe reconnect loop (up to 3 transport failures on brief Wi-Fi roam/fade;
                // clean stream closes after recognized per-slab FLAG_ADMISSION_ERR rejections keep
                // the healthy worker available for other slabs without consuming transport retries!)
                let mut transport_failures: u32 = 0;
                let mut backoff_ms: u64 = 0;
                loop {
                    if job_done_c.load(Ordering::Acquire) || transport_failures >= 3 {
                        break;
                    }
                    if backoff_ms > 0 {
                        let steps = backoff_ms.div_ceil(25);
                        for _ in 0..steps {
                            if job_done_c.load(Ordering::Acquire) {
                                break;
                            }
                            thread::sleep(Duration::from_millis(25));
                        }
                        if job_done_c.load(Ordering::Acquire) {
                            break;
                        }
                    }

                    let mut stream =
                        match connect_first_timeout_until(&target, Duration::from_secs(3), Some(&job_done_c)) {
                            Ok(s) => s,
                            Err(e) => {
                                transport_failures += 1;
                                backoff_ms = 250 * u64::from(transport_failures);
                                if transport_failures >= 3 && !job_done_c.load(Ordering::Acquire) {
                                    eprintln!("[remote {}#{}] connect failed: {}", target, sid, e);
                                }
                                continue;
                            }
                        };
                    if tune_tcp_stream(&stream).is_err() {
                        transport_failures += 1;
                        backoff_ms = 250 * u64::from(transport_failures);
                        continue;
                    }
                    let _sock_reg_guard = RegisteredSocketGuard::register(&sockets_c, &stream);
                    if job_done_c.load(Ordering::Acquire) {
                        let _ = stream.shutdown(Shutdown::Both);
                        break;
                    }
                    let (cipher, _caps) = match client_handshake(
                        &mut stream,
                        &tok,
                        security,
                        sid as u16,
                        eff_threads as u16,
                        eff_mem_mb,
                    ) {
                        Ok(x) => x,
                        Err(e) => {
                            if crate::protocol::is_handshake_retryable_transport_error(&e) {
                                transport_failures += 1;
                                backoff_ms = 250 * u64::from(transport_failures);
                                eprintln!(
                                    "[remote {}#{}] handshake transport failure ({:#}); retrying within reconnect budget",
                                    target, sid, e
                                );
                                continue;
                            }
                            eprintln!("[remote {}#{}] handshake failed: {:#}", target, sid, e);
                            return; // Do not retry auth/protocol failures!
                        }
                    };

                    let _ = stream.set_read_timeout(None);
                    let _ = stream.set_write_timeout(None);

                    let rx_stream = match stream.try_clone() {
                        Ok(s) => s,
                        Err(_) => {
                            transport_failures += 1;
                            backoff_ms = 250 * u64::from(transport_failures);
                            continue;
                        }
                    };
                    let mut rx_cipher = cipher.clone();
                    let mut tx_cipher = cipher;

                    let stream_pending = Arc::new(Mutex::new(PendingStreamState {
                        closed: false,
                        entries: HashMap::new(),
                        last_activity_at: Instant::now(),
                        min_response_start_deadline: None,
                    }));
                    let stream_pending_rx = stream_pending.clone();
                    let stream_failed = Arc::new(AtomicBool::new(false));
                    let stream_failed_rx = stream_failed.clone();
                    let admission_err_seen = Arc::new(AtomicBool::new(false));
                    let admission_err_seen_rx = admission_err_seen.clone();
                    let retry_busy_seen = Arc::new(AtomicBool::new(false));
                    let retry_busy_seen_rx = retry_busy_seen.clone();
                    let clean_admission_close = Arc::new(AtomicBool::new(false));
                    let clean_admission_close_rx = clean_admission_close.clone();
                    let clean_busy_close = Arc::new(AtomicBool::new(false));
                    let clean_busy_close_rx = clean_busy_close.clone();
                    let credits_rx = credits_c.clone();
                    let res_tx_rx = res_tx_c.clone();
                    let job_done_rx = job_done_c.clone();
                    let mem_budget_rx = mem_budget_c.clone();
                    let sockets_rx = sockets_c.clone();
                    let work_tx_rx = work_tx_c.clone();
                    let completed_rx = completed_c.clone();
                    let produced_rx = produced_c.clone();
                    let inflight_rx = inflight_c.clone();
                    let saved_rx = saved_c.clone();
                    let target_rx = target.clone();

                    let rx_handle = thread::spawn(move || {
                        let mut rx_reader = BufReader::with_capacity(256 * 1024, rx_stream);
                        loop {
                            // Keep idle connections outside timeouts, wait for response start using
                            // a compute-aware budget (request TX + worker execution), and start the
                            // fixed `frame_io_timeout` deadline ONLY once the first response byte
                            // arrives so partial/slow-drip responses stay strictly bounded.
                            let mut hdr_bytes = [0u8; crate::protocol::HEADER_LEN];
                            let first_byte_res: std::io::Result<Instant> = (|| {
                                if !rx_reader.buffer().is_empty() {
                                    rx_reader.read_exact(&mut hdr_bytes[..1])?;
                                    return Ok(Instant::now() + frame_io_timeout);
                                }
                                loop {
                                    let inflight_deadline: Option<Instant> = {
                                        let mut st = stream_pending_rx.lock().unwrap();
                                        if st.closed || st.entries.is_empty() {
                                            st.min_response_start_deadline = None;
                                            None
                                        } else {
                                            let mut earliest: Option<Instant> = None;
                                            let mut max_orig: usize = 0;
                                            let mut heavy = false;
                                            for (t, _, dispatched_at, _, _) in st.entries.values() {
                                                earliest = Some(match earliest {
                                                    Some(cur) => cur.min(*dispatched_at),
                                                    None => *dispatched_at,
                                                });
                                                max_orig = max_orig.max(t.orig_len);
                                                if !is_decompress
                                                    && (matches!(
                                                        t.codec,
                                                        CodecId::Lzma2
                                                            | CodecId::Lzma2Bcj
                                                            | CodecId::Bzip3
                                                            | CodecId::Ppmd
                                                    ) || (t.codec == CodecId::Zstd && t.level >= 15))
                                                {
                                                    heavy = true;
                                                }
                                            }
                                            earliest.map(|e| {
                                                let start_budget = compute_response_start_timeout(
                                                    frame_io_timeout,
                                                    max_orig,
                                                    heavy,
                                                );
                                                let dl = compute_monotonic_response_start_deadline(
                                                    e,
                                                    st.last_activity_at,
                                                    st.min_response_start_deadline,
                                                    start_budget,
                                                );
                                                st.min_response_start_deadline = Some(dl);
                                                dl
                                            })
                                        }
                                    };
                                    let Some(response_start_deadline) = inflight_deadline else {
                                        let poll_slice = frame_io_timeout.min(Duration::from_millis(250));
                                        rx_reader.get_ref().set_read_timeout(Some(poll_slice))?;
                                        match rx_reader.read(&mut hdr_bytes[..1]) {
                                            Ok(1) => {
                                                return Ok(Instant::now() + frame_io_timeout);
                                            }
                                            Ok(0) => {
                                                return Err(std::io::Error::new(
                                                    std::io::ErrorKind::UnexpectedEof,
                                                    "peer closed connection",
                                                ));
                                            }
                                            Ok(_) => unreachable!(),
                                            Err(e)
                                                if matches!(
                                                    e.kind(),
                                                    std::io::ErrorKind::TimedOut
                                                        | std::io::ErrorKind::WouldBlock
                                                ) =>
                                            {
                                                if job_done_rx.load(Ordering::Relaxed)
                                                    || stream_pending_rx.lock().unwrap().closed
                                                {
                                                    return Err(e);
                                                }
                                                continue;
                                            }
                                            Err(e) => return Err(e),
                                        }
                                    };
                                    let rem = response_start_deadline
                                        .saturating_duration_since(Instant::now());
                                    if rem.is_zero() {
                                        return Err(std::io::Error::new(
                                            std::io::ErrorKind::TimedOut,
                                            "remote worker response start timed out",
                                        ));
                                    }
                                    let poll_slice = rem.min(Duration::from_millis(250));
                                    rx_reader.get_ref().set_read_timeout(Some(poll_slice))?;
                                    match rx_reader.read(&mut hdr_bytes[..1]) {
                                        Ok(1) => {
                                            // Initialize the fixed per-frame I/O deadline when
                                            // the first response byte arrives.
                                            return Ok(Instant::now() + frame_io_timeout);
                                        }
                                        Ok(0) => {
                                            return Err(std::io::Error::new(
                                                std::io::ErrorKind::UnexpectedEof,
                                                "peer closed connection",
                                            ));
                                        }
                                        Ok(_) => unreachable!(),
                                        Err(e)
                                            if matches!(
                                                e.kind(),
                                                std::io::ErrorKind::TimedOut
                                                    | std::io::ErrorKind::WouldBlock
                                            ) =>
                                        {
                                            if job_done_rx.load(Ordering::Relaxed)
                                                || stream_pending_rx.lock().unwrap().closed
                                            {
                                                return Err(e);
                                            }
                                            continue;
                                        }
                                        Err(e) => return Err(e),
                                    }
                                }
                            })();
                            let frame_deadline = match first_byte_res {
                                Ok(dl) => dl,
                                Err(e) => {
                                    let is_clean_eof = matches!(
                                        e.kind(),
                                        std::io::ErrorKind::UnexpectedEof
                                            | std::io::ErrorKind::ConnectionReset
                                            | std::io::ErrorKind::BrokenPipe
                                    );
                                    if is_clean_eof {
                                        if admission_err_seen_rx.load(Ordering::Acquire) {
                                            clean_admission_close_rx.store(true, Ordering::Release);
                                        } else if retry_busy_seen_rx.load(Ordering::Acquire) {
                                            clean_busy_close_rx.store(true, Ordering::Release);
                                        }
                                    }
                                    if !job_done_rx.load(Ordering::Relaxed)
                                        && !stream_pending_rx.lock().unwrap().closed
                                    {
                                        let _ = rx_reader.get_ref().shutdown(Shutdown::Both);
                                        stream_failed_rx.store(true, Ordering::Release);
                                        if !clean_admission_close_rx.load(Ordering::Acquire)
                                            && !clean_busy_close_rx.load(Ordering::Acquire)
                                        {
                                            eprintln!(
                                                "[remote {}#{}] roam/stall recovery triggered: {:#}",
                                                target_rx, sid, e
                                            );
                                        }
                                    }
                                    break;
                                }
                            };
                            let hdr = match (|| -> Result<FrameHeader> {
                                {
                                    let mut d_rx = DeadlineBufReader::new(
                                        &mut rx_reader,
                                        frame_deadline,
                                        "remote response frame read timed out",
                                    );
                                    d_rx.read_exact(&mut hdr_bytes[1..])?;
                                    d_rx.verify_not_expired()?;
                                }
                                FrameHeader::decode(&hdr_bytes)
                            })() {
                                Ok(h) => {
                                    arm_quickack(rx_reader.get_ref());
                                    h
                                }
                                Err(e) => {
                                    if !job_done_rx.load(Ordering::Relaxed)
                                        && !stream_pending_rx.lock().unwrap().closed
                                    {
                                        let _ = rx_reader.get_ref().shutdown(Shutdown::Both);
                                        stream_failed_rx.store(true, Ordering::Release);
                                        eprintln!(
                                            "[remote {}#{}] roam/stall recovery triggered: {:#}",
                                            target_rx, sid, e
                                        );
                                    }
                                    break;
                                }
                            };
                            // Validate the frame type BEFORE removing from `stream_pending_rx` so
                            // an unexpected message cannot drop the only armed attempt of a pending
                            // chunk before stream recovery releases its credits and requeues it.
                            if !matches!(hdr.msg_type, MsgType::JobResp | MsgType::Error) {
                                let _ = rx_reader.get_ref().shutdown(Shutdown::Both);
                                stream_failed_rx.store(true, Ordering::Release);
                                eprintln!(
                                    "[remote {}#{}] unexpected response msg {:?}",
                                    target_rx, sid, hdr.msg_type
                                );
                                break;
                            }
                            let mut entry = {
                                let mut st = stream_pending_rx.lock().unwrap();
                                let e = st.entries.remove(&hdr.chunk_id);
                                if e.is_some() && st.entries.is_empty() {
                                    st.min_response_start_deadline = None;
                                }
                                e
                            };
                            let payload_len = hdr.payload_len as usize;
                            let max_frame_for_hdr = match hdr.msg_type {
                                MsgType::JobResp => {
                                    let Some((ref task, _, _, _, _)) = entry else {
                                        let _ = rx_reader.get_ref().shutdown(Shutdown::Both);
                                        stream_failed_rx.store(true, Ordering::Release);
                                        eprintln!(
                                            "[remote {}#{}] unexpected JobResp for unknown chunk {}",
                                            target_rx, sid, hdr.chunk_id
                                        );
                                        break;
                                    };
                                    compute_remote_resp_frame_cap(task.codec, is_decompress, task.orig_len)
                                }
                                MsgType::Error => 64 * 1024,
                                _ => unreachable!(),
                            };
                            if payload_len > max_frame_for_hdr {
                                if let Some((task, attempt, _, _, _wire_guard)) = entry {
                                    credits_rx.release_only();
                                    let _ = handle_remote_task_failure(
                                        task,
                                        attempt,
                                        node_idx,
                                        false,
                                        false,
                                        &format!(
                                            "remote response payload {} exceeds task limit {}",
                                            payload_len, max_frame_for_hdr
                                        ),
                                        &target_rx,
                                        sid,
                                        &completed_rx,
                                        &produced_rx,
                                        &inflight_rx,
                                        &work_tx_rx,
                                        &job_done_rx,
                                        &mem_budget_rx,
                                        &sockets_rx,
                                    );
                                }
                                let _ = rx_reader.get_ref().shutdown(Shutdown::Both);
                                stream_failed_rx.store(true, Ordering::Release);
                                break;
                            }
                            let is_wire_comp = hdr.msg_type == MsgType::JobResp
                                && (hdr.flags & (FLAG_WIRE_LZ4 | FLAG_WIRE_ZSTD1)) != 0;
                            // Account receive buffer memory BEFORE allocating `frame_buf`:
                            // - Plain JobResp: reuse the task's existing `output_budget` reservation directly.
                            // - Wire-compressed JobResp: use the `wire_rx_guard` pre-reserved at dispatch so
                            //   encoded `frame_buf` and expanded output are accounted separately without waiting.
                            // - Error frame (<= 64 KiB): small bounded reservation.
                            let mut plain_out_guard: Option<BudgetGuard> = None;
                            let mut rx_guard: Option<BudgetGuard> = None;
                            if hdr.msg_type == MsgType::JobResp {
                                if is_wire_comp {
                                    let pre_wire = entry.as_mut().and_then(|e| e.4.take());
                                    let Some(mut wg) = pre_wire else {
                                        if let Some((task, attempt, _, _, _)) = entry {
                                            credits_rx.release_only();
                                            let _ = handle_remote_task_failure(
                                                task,
                                                attempt,
                                                node_idx,
                                                false,
                                                false,
                                                "unexpected wire-compressed response without dispatch reservation",
                                                &target_rx,
                                                sid,
                                                &completed_rx,
                                                &produced_rx,
                                                &inflight_rx,
                                                &work_tx_rx,
                                                &job_done_rx,
                                                &mem_budget_rx,
                                                &sockets_rx,
                                            );
                                        }
                                        let _ = rx_reader.get_ref().shutdown(Shutdown::Both);
                                        stream_failed_rx.store(true, Ordering::Release);
                                        break;
                                    };
                                    let need = payload_len.max(1);
                                    if need > wg.bytes() {
                                        wg.merge(mem_budget_rx.reserve_unblocking(need - wg.bytes()));
                                    } else {
                                        wg.shrink_to(need);
                                    }
                                    rx_guard = Some(wg);
                                } else {
                                    // Drop any unused dispatch wire-response reservation before reading plain body.
                                    if let Some(ref mut e) = entry {
                                        drop(e.4.take());
                                    }
                                    let taken_out = entry
                                        .as_ref()
                                        .and_then(|(task, _, _, _, _)| task.output_budget.lock().unwrap().take());
                                    if let Some(mut pre_out) = taken_out {
                                        let need = payload_len.max(1);
                                        if need > pre_out.bytes() {
                                            pre_out.merge(
                                                mem_budget_rx.reserve_unblocking(need - pre_out.bytes()),
                                            );
                                        }
                                        plain_out_guard = Some(pre_out);
                                    } else {
                                        rx_guard = Some(mem_budget_rx.reserve_unblocking(payload_len.max(1)));
                                    }
                                }
                            } else {
                                if let Some(ref mut e) = entry {
                                    drop(e.4.take());
                                }
                                rx_guard = Some(mem_budget_rx.reserve_unblocking(payload_len.max(1)));
                            }
                            let body_deadline = Instant::now()
                                + crate::worker::frame_io_timeout_for_len(
                                    frame_io_timeout,
                                    payload_len,
                                );
                            let mut frame_buf = Vec::new();
                            let body_read_res = {
                                let mut d_rx = DeadlineBufReader::new(
                                    &mut rx_reader,
                                    body_deadline,
                                    "remote response frame read timed out",
                                );
                                rx_cipher.read_frame_body_into(
                                    &mut d_rx,
                                    &hdr_bytes,
                                    &hdr,
                                    &mut frame_buf,
                                    max_frame_for_hdr,
                                )
                            };
                            if let Err(e) = body_read_res {
                                drop(frame_buf);
                                drop(rx_guard.take());
                                if let Some((task, attempt, _, _, _)) = entry {
                                    if let Some(pre_out) = plain_out_guard.take() {
                                        let mut slot = task.output_budget.lock().unwrap();
                                        if slot.is_none() {
                                            *slot = Some(pre_out);
                                        }
                                    }
                                    credits_rx.release_only();
                                    let _ = handle_remote_task_failure(
                                        task,
                                        attempt,
                                        node_idx,
                                        false,
                                        false,
                                        &format!("rx body err: {:#}", e),
                                        &target_rx,
                                        sid,
                                        &completed_rx,
                                        &produced_rx,
                                        &inflight_rx,
                                        &work_tx_rx,
                                        &job_done_rx,
                                        &mem_budget_rx,
                                        &sockets_rx,
                                    );
                                } else {
                                    drop(plain_out_guard.take());
                                }
                                if !job_done_rx.load(Ordering::Relaxed)
                                    && !stream_pending_rx.lock().unwrap().closed
                                {
                                    let _ = rx_reader.get_ref().shutdown(Shutdown::Both);
                                    stream_failed_rx.store(true, Ordering::Release);
                                    eprintln!(
                                        "[remote {}#{}] roam/stall recovery triggered: {:#}",
                                        target_rx, sid, e
                                    );
                                }
                                break;
                            }
                            arm_quickack(rx_reader.get_ref());
                            // Advance response-start activity ONLY after the full frame body has been
                            // read and validated for a matched pending chunk, so a slow response body
                            // transfer never consumes the next queued chunk's start budget.
                            if entry.is_some() {
                                let mut st = stream_pending_rx.lock().unwrap();
                                st.last_activity_at = Instant::now();
                            }
                            match hdr.msg_type {
                                MsgType::JobResp => {
                                    if let Some((task, attempt, sent_at, tx_wire, _)) = entry {
                                        let total_rtt_ms = sent_at.elapsed().as_secs_f64() * 1000.0;
                                        let worker_compute_ms = hdr.orig_len as f64 / 1000.0;
                                        let pure_net_ms = (total_rtt_ms - worker_compute_ms).max(1.0);
                                        credits_rx.complete_with_timing(
                                            pure_net_ms,
                                            total_rtt_ms,
                                            task.orig_len,
                                        );
                                        if produced_rx.lock().unwrap().contains(&task.chunk_id) {
                                            drop(frame_buf);
                                            drop(rx_guard.take());
                                            drop(plain_out_guard.take());
                                            let _ = task.output_budget.lock().unwrap().take();
                                            continue;
                                        }
                                        let rx_wire = frame_buf.len() as u64;
                                        let max_wire_expand = if is_decompress && task.codec == CodecId::Zstd {
                                            crate::container::MAX_ZST_SEEKABLE_DECODE_BYTES
                                        } else {
                                            crate::codec::MAX_DECODE_MEM_BYTES
                                        };
                                        let expanded_res: Result<Vec<u8>> =
                                            if (hdr.flags & FLAG_WIRE_ZSTD1) != 0 {
                                                let r = wire_expand_zstd1_bounded(&frame_buf, task.orig_len, max_wire_expand);
                                                drop(frame_buf);
                                                drop(rx_guard.take());
                                                r
                                            } else if (hdr.flags & FLAG_WIRE_LZ4) != 0 {
                                                let r = wire_expand_lz4_bounded(&frame_buf, task.orig_len, max_wire_expand);
                                                drop(frame_buf);
                                                drop(rx_guard.take());
                                                r
                                            } else {
                                                Ok(frame_buf)
                                            };
                                        let expanded_res = expanded_res.and_then(|out| {
                                            if is_decompress && out.len() != task.orig_len {
                                                bail!(
                                                    "remote decode response length mismatch for chunk {}: expected {}, got {}",
                                                    task.chunk_id,
                                                    task.orig_len,
                                                    out.len()
                                                );
                                            }
                                            if is_decompress && task.expected_xxh3 != 0 {
                                                let got_xxh3 = xxh3_64(&out);
                                                if got_xxh3 != task.expected_xxh3 {
                                                    bail!(
                                                        "remote decode checksum mismatch for chunk {}: expected {:016x}, got {:016x}",
                                                        task.chunk_id,
                                                        task.expected_xxh3,
                                                        got_xxh3
                                                    );
                                                }
                                            }
                                            if is_decompress
                                                && let Some(expected_zst) = task.expected_zst_xxh64
                                            {
                                                let got_zst = (xxhash_rust::xxh64::xxh64(&out, 0)
                                                    & 0xFFFF_FFFF) as u32;
                                                if got_zst != expected_zst {
                                                    bail!(
                                                        "remote decode Zstd seekable checksum mismatch for chunk {}: expected {:08x}, got {:08x}",
                                                        task.chunk_id,
                                                        expected_zst,
                                                        got_zst
                                                    );
                                                }
                                            }
                                            Ok(out)
                                        });

                                        match expanded_res {
                                            Ok(mut output) => {
                                                // A valid JobResp succeeded on this stream after any earlier Error frame,
                                                // so a later unrelated EOF must not be misclassified as a clean admission/busy close.
                                                admission_err_seen_rx.store(false, Ordering::Release);
                                                retry_busy_seen_rx.store(false, Ordering::Release);
                                                if output.len() as u64 > rx_wire && is_wire_comp {
                                                    saved_rx.fetch_add(
                                                        output.len() as u64 - rx_wire,
                                                        Ordering::Relaxed,
                                                    );
                                                }
                                                if !produced_rx.lock().unwrap().insert(task.chunk_id) {
                                                    drop(output);
                                                    drop(rx_guard.take());
                                                    drop(plain_out_guard.take());
                                                    let _ = task.output_budget.lock().unwrap().take();
                                                    continue;
                                                }
                                                task.ctrl.mark_remote_task_done();
                                                let out_guard = if let Some(mut pre_out) = plain_out_guard.take() {
                                                    if output.capacity() > output.len().saturating_add(64 * 1024) {
                                                        output.shrink_to_fit();
                                                    }
                                                    let needed = output.capacity().max(output.len()).max(1);
                                                    if needed <= pre_out.bytes() {
                                                        pre_out.shrink_to(needed);
                                                    } else {
                                                        pre_out.merge(
                                                            mem_budget_rx.reserve_unblocking(needed - pre_out.bytes()),
                                                        );
                                                    }
                                                    Arc::new(pre_out)
                                                } else {
                                                    claim_task_output_budget(&task, &mem_budget_rx, &mut output)
                                                };
                                                drop(rx_guard.take());
                                                let _ = res_tx_rx.send(CompletedChunk {
                                                    chunk_id: task.chunk_id,
                                                    orig_offset: task.orig_offset,
                                                    orig_len: task.orig_len,
                                                    orig_xxh3: task.expected_xxh3,
                                                    orig_zst_xxh64: task.expected_zst_xxh64,
                                                    chunk_flags: task.chunk_flags,
                                                    slab_codec: task.codec,
                                                    dedup_ref_chunk_id: None,
                                                    output,
                                                    node_idx,
                                                    was_hedged: false,
                                                    wire_bytes: tx_wire + rx_wire,
                                                    _output_budget: Some(out_guard),
                                                });
                                            }
                                            Err(e) => {
                                                let err_detail = format!("rx expand err: {:#}", e);
                                                if let Some(pre_out) = plain_out_guard.take() {
                                                    let mut slot = task.output_budget.lock().unwrap();
                                                    if slot.is_none() {
                                                        *slot = Some(pre_out);
                                                    }
                                                }
                                                // Avoid letting a worker that returned a corrupt response
                                                // immediately re-grab retries for the same chunk when another
                                                // eligible worker (e.g. local or a healthy peer) can recover it.
                                                {
                                                    let mut rej = task.rejected_nodes.lock().unwrap();
                                                    rej.insert(node_idx);
                                                    if !task.ctrl.has_eligible_node(&rej) {
                                                        rej.remove(&node_idx);
                                                    } else {
                                                        let mut last = task.last_admission_err.lock().unwrap();
                                                        if last.is_none() {
                                                            *last = Some(err_detail.clone());
                                                        }
                                                    }
                                                }
                                                if handle_remote_task_failure(
                                                    task,
                                                    attempt,
                                                    node_idx,
                                                    false,
                                                    false,
                                                    &err_detail,
                                                    &target_rx,
                                                    sid,
                                                    &completed_rx,
                                                    &produced_rx,
                                                    &inflight_rx,
                                                    &work_tx_rx,
                                                    &job_done_rx,
                                                    &mem_budget_rx,
                                                    &sockets_rx,
                                                ) {
                                                    break;
                                                }
                                            }
                                        }
                                    } else {
                                        drop(plain_out_guard.take());
                                        drop(rx_guard.take());
                                        credits_rx.release_only();
                                    }
                                }
                                MsgType::Error => {
                                    let err_msg = String::from_utf8_lossy(&frame_buf).into_owned();
                                    drop(frame_buf);
                                    drop(rx_guard.take());
                                    drop(plain_out_guard.take());
                                    let Some((task, attempt, _, _, _)) = entry else {
                                        let _ = rx_reader.get_ref().shutdown(Shutdown::Both);
                                        stream_failed_rx.store(true, Ordering::Release);
                                        eprintln!(
                                            "[remote {}#{}] unexpected Error for unknown chunk {}: {}",
                                            target_rx, sid, hdr.chunk_id, err_msg
                                        );
                                        break;
                                    };
                                    credits_rx.release_only();
                                    let is_retry_busy = (hdr.flags & FLAG_RETRY_BUSY) != 0;
                                    let is_admission_err = !is_retry_busy
                                        && ((hdr.flags & FLAG_ADMISSION_ERR) != 0
                                            || err_msg.contains("exceeds worker hard memory limit")
                                            || err_msg.contains("exceeds hard worker max_frame"));
                                    if is_admission_err {
                                        admission_err_seen_rx.store(true, Ordering::Release);
                                    } else if is_retry_busy {
                                        retry_busy_seen_rx.store(true, Ordering::Release);
                                    }
                                    if handle_remote_task_failure(
                                        task,
                                        attempt,
                                        node_idx,
                                        is_admission_err,
                                        is_retry_busy,
                                        &err_msg,
                                        &target_rx,
                                        sid,
                                        &completed_rx,
                                        &produced_rx,
                                        &inflight_rx,
                                        &work_tx_rx,
                                        &job_done_rx,
                                        &mem_budget_rx,
                                        &sockets_rx,
                                    ) {
                                        break;
                                    }
                                }
                                _ => {
                                    drop(plain_out_guard.take());
                                    drop(rx_guard.take());
                                }
                            }
                        }

                        // Close pending registration atomically before draining unfinished slabs so TX cannot insert after drain.
                        let orphans: Vec<(Arc<WorkTask>, TaskAttemptGuard)> = {
                            let mut st = stream_pending_rx.lock().unwrap();
                            st.closed = true;
                            st.entries.drain().map(|(_, (t, g, _, _, _))| (t, g)).collect()
                        };
                        let orphan_cnt = orphans.len();
                        for _ in 0..orphan_cnt {
                            credits_rx.release_only();
                        }
                        if !orphans.is_empty() {
                            for (t, g) in orphans {
                                let cid = t.chunk_id;
                                let requeued = !job_done_rx.load(Ordering::Relaxed)
                                    && !t.ctrl.is_chunk_won(cid)
                                    && work_tx_rx.send(t).is_ok();
                                if requeued {
                                    g.disarm();
                                } else {
                                    inflight_rx.lock().unwrap().remove(&cid);
                                }
                            }
                        }
                    });

                    let mut pacer = bw_per_stream.map(BandwidthPacer::new);

                    while !job_done_c.load(Ordering::Relaxed) && !stream_failed.load(Ordering::Acquire) {
                        if !credits_c.acquire(&job_done_c) {
                            break;
                        }

                        if has_local {
                            let done = chunks_done_c.load(Ordering::Relaxed);
                            let remaining = total_chunks.saturating_sub(done);
                            let tail_window = (pace_c.threads * 2).max(8) as u64;
                            if remaining > 0 && remaining <= tail_window {
                                let (rem_total_ms, rem_samples) = credits_c.ema_total_and_samples();
                                if rem_samples >= 3
                                    && let Some(local_eta_ms) = pace_c.drain_eta_ms(remaining)
                                    && local_eta_ms < rem_total_ms * 0.85
                                {
                                    credits_c.release_only();
                                    thread::sleep(Duration::from_millis(10));
                                    continue;
                                }
                            }
                        }

                        let task = match work_rx_c.recv_timeout(Duration::from_millis(15)) {
                            Ok(t) => t,
                            Err(RecvTimeoutError::Timeout) => {
                                credits_c.release_only();
                                continue;
                            }
                            Err(RecvTimeoutError::Disconnected) => {
                                credits_c.release_only();
                                break;
                            }
                        };
                        let mut attempt = Some(TaskAttemptGuard::from_existing(task.clone()));

                        if task.ctrl.is_chunk_won(task.chunk_id) {
                            credits_c.release_only();
                            continue;
                        }

                        // Honor bounded backoff scheduled after temporary worker memory contention.
                        let not_before_opt = *task.retry_not_before.lock().unwrap();
                        if let Some(not_before) = not_before_opt {
                            let now_chk = Instant::now();
                            if now_chk < not_before {
                                credits_c.release_only();
                                let wait = (not_before - now_chk).min(Duration::from_millis(25));
                                if !job_done_c.load(Ordering::Relaxed)
                                    && work_tx_c.send(task).is_ok()
                                    && let Some(a) = attempt.take()
                                {
                                    a.disarm();
                                }
                                thread::sleep(wait);
                                continue;
                            }
                            *task.retry_not_before.lock().unwrap() = None;
                        }

                        // Skip slabs already permanently rejected by this worker's admission check.
                        let (rejected_here, has_other_eligible) = {
                            let rej = task.rejected_nodes.lock().unwrap();
                            (rej.contains(&node_idx), task.ctrl.has_eligible_node(&rej))
                        };
                        if rejected_here {
                            credits_c.release_only();
                            if has_other_eligible && !job_done_c.load(Ordering::Relaxed) {
                                if work_tx_c.send(task).is_ok()
                                    && let Some(a) = attempt.take()
                                {
                                    a.disarm();
                                }
                                thread::sleep(Duration::from_millis(5));
                                continue;
                            }
                            if let Some(a) = attempt.take() {
                                let remaining = a.finish_and_remaining();
                                if remaining == 0 && !task.ctrl.is_chunk_won(task.chunk_id) {
                                    let msg = task
                                        .last_admission_err
                                        .lock()
                                        .unwrap()
                                        .clone()
                                        .unwrap_or_else(|| {
                                            format!(
                                                "chunk {} rejected by all eligible workers",
                                                task.chunk_id
                                            )
                                        });
                                    task.ctrl.record_fatal_error(msg);
                                    task.ctrl.cancel();
                                }
                            }
                            break;
                        }

                        // v6 Wi-Fi-Native Adaptive Wire Pre-Shrink (zstd L1 on Wi-Fi, LZ4 on wired GbE+)
                        let mut flags = if is_decompress {
                            let mut f = FLAG_DECOMPRESS;
                            match wire_codec {
                                WireCodec::Zstd1 => f |= FLAG_ALLOW_RESP_ZSTD1,
                                WireCodec::Lz4 => f |= FLAG_ALLOW_RESP_LZ4,
                                _ => {}
                            }
                            f
                        } else {
                            0
                        };

                        let tx_wire_bytes: usize;
                        let mut tx_payload: Option<(Vec<u8>, BudgetGuard)> = None;

                        if !is_decompress && task.input.len() >= 16384 && wire_codec != WireCodec::None {
                            let wire_tx_est = match wire_codec {
                                WireCodec::Zstd1 | WireCodec::Auto => {
                                    codec_encode_working_mem(CodecId::Zstd, 1, task.input.len())
                                        .saturating_add(task.input.len())
                                        .saturating_add(task.input.len() / 8)
                                        .saturating_add(128 * 1024)
                                }
                                WireCodec::Lz4 => (64 * 1024usize)
                                    .saturating_add(lz4_flex::block::get_maximum_output_size(task.input.len()))
                                    .saturating_add(4),
                                WireCodec::None => 0,
                            };
                            if let Some(mut tx_comp_guard) = mem_budget_c.try_acquire(wire_tx_est.max(1)) {
                                let shrunk_opt = match wire_codec {
                                    WireCodec::Zstd1 | WireCodec::Auto => {
                                        wire_shrink_zstd1(&task.input).ok().map(|v| (v, FLAG_WIRE_ZSTD1))
                                    }
                                    WireCodec::Lz4 => {
                                        Some((lz4_flex::block::compress_prepend_size(&task.input), FLAG_WIRE_LZ4))
                                    }
                                    WireCodec::None => None,
                                };
                                if let Some((shrunk, wflag)) = shrunk_opt
                                    && shrunk.len() * 100 < task.input.len() * 95
                                {
                                    saved_c.fetch_add(
                                        (task.input.len() - shrunk.len()) as u64,
                                        Ordering::Relaxed,
                                    );
                                    flags |= wflag;
                                    tx_wire_bytes = shrunk.len();
                                    let keep_bytes = shrunk.capacity().max(shrunk.len()).max(1);
                                    if keep_bytes <= tx_comp_guard.bytes() {
                                        tx_comp_guard.shrink_to(keep_bytes);
                                    } else {
                                        tx_comp_guard.merge(
                                            mem_budget_c.reserve_unblocking(keep_bytes - tx_comp_guard.bytes()),
                                        );
                                    }
                                    tx_payload = Some((shrunk, tx_comp_guard));
                                } else {
                                    drop(tx_comp_guard);
                                    tx_wire_bytes = task.input.len();
                                }
                            } else {
                                tx_wire_bytes = task.input.len();
                            }
                        } else {
                            tx_wire_bytes = task.input.len();
                        }
                        let payload_ready_in_scratch = tx_payload.is_some();

                        // Pace bandwidth BEFORE stamping `dispatched_at = Instant::now()` into
                        // `inflight_c` / `stream_pending` and without committing `sent_bytes` until
                        // dispatch registration succeeds so aborted/won tasks never charge unsent bytes.
                        if let Some(ref p) = pacer {
                            let ready = p.wait_until_ready(tx_wire_bytes, || {
                                job_done_c.load(Ordering::Relaxed)
                                    || stream_failed.load(Ordering::Acquire)
                                    || task.ctrl.is_chunk_won(task.chunk_id)
                            });
                            if !ready
                                || job_done_c.load(Ordering::Relaxed)
                                || stream_failed.load(Ordering::Acquire)
                                || task.ctrl.is_chunk_won(task.chunk_id)
                            {
                                if job_done_c.load(Ordering::Relaxed)
                                    || stream_failed.load(Ordering::Acquire)
                                {
                                    drop(tx_payload);
                                    credits_c.release_only();
                                    if !job_done_c.load(Ordering::Relaxed)
                                        && !task.ctrl.is_chunk_won(task.chunk_id)
                                        && work_tx_c.send(task).is_ok()
                                        && let Some(a) = attempt.take()
                                    {
                                        a.disarm();
                                    }
                                    break;
                                }
                                drop(tx_payload);
                                credits_c.release_only();
                                continue;
                            }
                        }

                        // Reserve extra encoded receive buffer space at dispatch when requesting a
                        // wire-compressed response so RX never blocks while holding task reservations.
                        // If budget is tight, clear the response wire-compression flags so the worker
                        // returns a plain response that reuses `task.output_budget` directly.
                        let wire_rx_guard = if (flags & (FLAG_ALLOW_RESP_LZ4 | FLAG_ALLOW_RESP_ZSTD1)) != 0 {
                            let resp_cap =
                                compute_remote_resp_frame_cap(task.codec, is_decompress, task.orig_len)
                                    .max(1);
                            match mem_budget_c.try_acquire(resp_cap) {
                                Some(wg) => Some(wg),
                                None => {
                                    flags &= !(FLAG_ALLOW_RESP_LZ4 | FLAG_ALLOW_RESP_ZSTD1);
                                    None
                                }
                            }
                        } else {
                            None
                        };

                        let now = Instant::now();
                        let mut wire_rx_guard_opt = wire_rx_guard;
                        let registered = {
                            let mut st = stream_pending.lock().unwrap();
                            if st.closed || task.ctrl.is_chunk_won(task.chunk_id) {
                                false
                            } else {
                                {
                                    let mut inf = inflight_c.lock().unwrap();
                                    inf.insert(
                                        task.chunk_id,
                                        InFlightEntry {
                                            task: task.clone(),
                                            dispatched_at: now,
                                            hedged: false,
                                        },
                                    );
                                }
                                if task.ctrl.is_chunk_won(task.chunk_id) {
                                    inflight_c.lock().unwrap().remove(&task.chunk_id);
                                    false
                                } else {
                                    st.entries.insert(
                                        task.chunk_id,
                                        (
                                            task.clone(),
                                            attempt.take().unwrap(),
                                            now,
                                            tx_wire_bytes as u64,
                                            wire_rx_guard_opt.take(),
                                        ),
                                    );
                                    true
                                }
                            }
                        };
                        drop(wire_rx_guard_opt);
                        if !registered {
                            credits_c.release_only();
                            if !job_done_c.load(Ordering::Relaxed)
                                && !task.ctrl.is_chunk_won(task.chunk_id)
                                && work_tx_c.send(task).is_ok()
                                && let Some(a) = attempt.take()
                            {
                                a.disarm();
                            }
                            if !stream_pending.lock().unwrap().closed {
                                continue;
                            }
                            break;
                        }

                        if let Some(ref mut p) = pacer {
                            p.commit(tx_wire_bytes);
                        }

                        let hdr = FrameHeader {
                            msg_type: MsgType::JobReq,
                            codec: task.codec as u8,
                            level: task.level as i8,
                            flags,
                            chunk_id: task.chunk_id,
                            orig_len: task.orig_len as u32,
                            payload_len: tx_wire_bytes as u32,
                            xxh3: if !tx_cipher.is_aead()
                                && !is_decompress
                                && !payload_ready_in_scratch
                                && tx_wire_bytes > 0
                            {
                                crate::protocol::normalize_auth_only_xxh3(task.expected_xxh3)
                            } else {
                                0
                            },
                        };

                        let tx_timeout =
                            crate::worker::frame_io_timeout_for_len(frame_io_timeout, tx_wire_bytes);
                        let write_res = {
                            let mut d_tx = DeadlineTcp::new(
                                &mut stream,
                                Instant::now() + tx_timeout,
                                "remote request frame write timed out",
                            );
                            if let Some((mut shrunk, shrunk_guard)) = tx_payload.take() {
                                let _ = task.tx_aead_budget.lock().unwrap().take();
                                let r = tx_cipher
                                    .write_frame(&mut d_tx, hdr, &mut shrunk)
                                    .and_then(|()| d_tx.verify_not_expired().map_err(anyhow::Error::from));
                                drop(shrunk);
                                drop(shrunk_guard);
                                r
                            } else {
                                let aead_tx_guard = if tx_cipher.is_aead() {
                                    let need = crate::protocol::HEADER_LEN
                                        .saturating_add(task.input.len())
                                        .saturating_add(crate::protocol::AEAD_TAG_LEN)
                                        .max(1);
                                    let g = if let Some(mut pre) = task.tx_aead_budget.lock().unwrap().take() {
                                        if need <= pre.bytes() {
                                            pre.shrink_to(need);
                                        } else {
                                            pre.merge(mem_budget_c.reserve_unblocking(need - pre.bytes()));
                                        }
                                        pre
                                    } else if let Some(g) = mem_budget_c.try_acquire(need) {
                                        g
                                    } else {
                                        mem_budget_c.reserve_unblocking(need)
                                    };
                                    Some(g)
                                } else {
                                    None
                                };
                                let r = tx_cipher
                                    .write_frame_slice(&mut d_tx, hdr, &task.input)
                                    .and_then(|()| d_tx.verify_not_expired().map_err(anyhow::Error::from));
                                drop(aead_tx_guard);
                                r
                            }
                        };
                        drop(tx_payload);

                        if let Err(e) = write_res {
                            let is_tx_close_err = e
                                .chain()
                                .any(|c| {
                                    c.downcast_ref::<std::io::Error>().is_some_and(|io_e| {
                                        matches!(
                                            io_e.kind(),
                                            std::io::ErrorKind::BrokenPipe
                                                | std::io::ErrorKind::ConnectionReset
                                                | std::io::ErrorKind::UnexpectedEof
                                        )
                                    })
                                });
                            if is_tx_close_err {
                                if admission_err_seen.load(Ordering::Acquire) {
                                    clean_admission_close.store(true, Ordering::Release);
                                } else if retry_busy_seen.load(Ordering::Acquire) {
                                    clean_busy_close.store(true, Ordering::Release);
                                }
                            }
                            let _ = stream.shutdown(Shutdown::Both);
                            if !job_done_c.load(Ordering::Relaxed) {
                                stream_failed.store(true, Ordering::Release);
                                if !clean_admission_close.load(Ordering::Acquire)
                                    && !clean_busy_close.load(Ordering::Acquire)
                                {
                                    eprintln!("[remote {}#{}] tx error (re-queueing slab): {}", target, sid, e);
                                }
                            }
                            let removed = stream_pending.lock().unwrap().entries.remove(&task.chunk_id);
                            if let Some((pend_task, g, _, _, _wire_guard)) = removed {
                                credits_c.release_only();
                                let cid = pend_task.chunk_id;
                                let requeued = !job_done_c.load(Ordering::Relaxed)
                                    && !pend_task.ctrl.is_chunk_won(cid)
                                    && work_tx_c.send(pend_task).is_ok();
                                if requeued {
                                    g.disarm();
                                } else {
                                    inflight_c.lock().unwrap().remove(&cid);
                                }
                            }
                            break;
                        }
                    }

                    while !job_done_c.load(Ordering::Relaxed)
                        && !stream_failed.load(Ordering::Acquire)
                        && {
                            let st = stream_pending.lock().unwrap();
                            !st.closed && !st.entries.is_empty()
                        }
                    {
                        thread::sleep(Duration::from_millis(5));
                    }

                    stream_pending.lock().unwrap().closed = true;
                    if !job_done_c.load(Ordering::Relaxed) && !stream_failed.load(Ordering::Acquire) {
                        let mut d_tx = DeadlineTcp::new(
                            &mut stream,
                            Instant::now() + Duration::from_secs(2),
                            "remote shutdown write timed out",
                        );
                        let _ = tx_cipher.write_frame(
                            &mut d_tx,
                            FrameHeader {
                                msg_type: MsgType::Shutdown,
                                codec: 0,
                                level: 0,
                                flags: 0,
                                chunk_id: 0,
                                orig_len: 0,
                                payload_len: 0,
                                xxh3: 0,
                            },
                            &mut [],
                        );
                    }
                    let _ = stream.shutdown(Shutdown::Both);
                    let _ = rx_handle.join();

                    if !stream_failed.load(Ordering::Acquire) || job_done_c.load(Ordering::Relaxed) {
                        break;
                    }
                    if clean_admission_close.load(Ordering::Acquire) {
                        // Healthy worker closed stream solely after a recognized per-slab admission
                        // rejection (`FLAG_ADMISSION_ERR`); reconnect without consuming transport retries.
                        backoff_ms = 10;
                    } else if clean_busy_close.load(Ordering::Acquire) {
                        // Healthy worker closed stream after a pre-read busy admission timeout
                        // (`FLAG_RETRY_BUSY`); reconnect with short contention backoff without
                        // consuming transport retries.
                        backoff_ms = 50;
                    } else {
                        transport_failures += 1;
                        backoff_ms = 250 * u64::from(transport_failures);
                    }
                }
            }));
        }

        for h in stream_handles {
            let _ = h.join();
        }
    })
}

pub fn run_net_bench(
    specs: &[NodeSpec],
    token: &str,
    security: SecurityMode,
    total_mib: usize,
) -> Result<()> {
    let io_timeout =
        Duration::from_secs(60).max(Duration::from_secs((total_mib as u64).saturating_mul(2)));
    run_net_bench_with_timeout(specs, token, security, total_mib, io_timeout)
}

pub(crate) fn run_net_bench_with_timeout(
    specs: &[NodeSpec],
    token: &str,
    security: SecurityMode,
    total_mib: usize,
    io_timeout: Duration,
) -> Result<()> {
    if total_mib == 0 {
        bail!("--mib must be at least 1");
    }
    let chunk_bytes = 1024 * 1024usize;
    let actual_total_mib = total_mib.checked_mul(2).ok_or_else(|| {
        anyhow::anyhow!(
            "--mib {} is too large to represent bidirectional benchmark size",
            total_mib
        )
    })?;
    let total_one_way_bytes = (total_mib as u64)
        .checked_mul(chunk_bytes as u64)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "--mib {} is too large to represent one-way benchmark byte count",
                total_mib
            )
        })?;
    if total_one_way_bytes.checked_mul(2).is_none() {
        bail!(
            "--mib {} is too large to represent bidirectional benchmark byte count",
            total_mib
        );
    }
    if Instant::now().checked_add(io_timeout).is_none() {
        bail!(
            "benchmark timeout ({:?}) cannot be represented as an Instant deadline for --mib {}",
            io_timeout,
            total_mib
        );
    }

    println!(
        "\n=== crushgrid Network Layer Benchmark (sec={:?}, target={} MiB one-way/node) ===",
        security, total_mib
    );

    for spec in specs {
        if spec.is_local {
            continue;
        }
        let node_streams = spec.streams.clamp(1, 8);
        let active_streams = node_streams.min(total_mib);
        let base_frames = total_mib / active_streams;
        let rem_frames = total_mib % active_streams;
        let target = spec.target.clone();
        let start = Instant::now();
        let mut handles = Vec::with_capacity(active_streams);
        for sid in 0..active_streams {
            let frames_per_stream = base_frames + usize::from(sid < rem_frames);
            let t = target.clone();
            let tok = token.to_string();
            handles.push(thread::spawn(move || -> Result<u64> {
                let mut stream = connect_first_timeout(
                    &t,
                    Duration::from_secs(5).min(io_timeout.max(Duration::from_millis(50))),
                )?;
                tune_tcp_stream(&stream)?;
                let (mut cipher, _caps) =
                    client_handshake(&mut stream, &tok, security, sid as u16, 0, 0)?;

                // Handshake clears socket timeouts; enforce an absolute exchange deadline on BOTH TX and RX
                // and shut down the stream before joining the peer side if either side fails or times out.
                let bench_deadline = Instant::now()
                    .checked_add(io_timeout)
                    .ok_or_else(|| anyhow::anyhow!("benchmark deadline overflow"))?;
                let shutdown_handle = stream.try_clone()?;
                let rx_shutdown = stream.try_clone()?;
                let rx_raw = stream.try_clone()?;
                let mut rx_stream = BufReader::with_capacity(
                    256 * 1024,
                    OwnedDeadlineTcp::new(rx_raw, bench_deadline, "benchmark timed out"),
                );
                let mut rx_cipher = cipher.clone();
                let first_err_side = Arc::new(std::sync::atomic::AtomicU8::new(0));
                let first_err_rx = Arc::clone(&first_err_side);

                let rx_h = thread::spawn(move || -> Result<u64> {
                    let rx_res: Result<u64> = (|| {
                        let mut buf = Vec::with_capacity(chunk_bytes);
                        let mut got = 0u64;
                        for expected_id in 0..frames_per_stream {
                            let hdr = rx_cipher.read_frame_into(
                                &mut rx_stream,
                                &mut buf,
                                8 * 1024 * 1024,
                            )?;
                            rx_stream.get_ref().verify_not_expired()?;
                            arm_quickack(rx_stream.get_ref().get_ref());
                            validate_probe_resp(
                                "benchmark",
                                &hdr,
                                &buf,
                                expected_id as u64,
                                chunk_bytes,
                            )?;
                            got += buf.len() as u64;
                        }
                        Ok(got)
                    })();
                    if rx_res.is_err() {
                        let _ = first_err_rx.compare_exchange(
                            0,
                            1,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        );
                        let _ = rx_shutdown.shutdown(Shutdown::Both);
                    }
                    rx_res
                });

                let mut d_tx = DeadlineTcp::new(&mut stream, bench_deadline, "benchmark timed out");
                let payload = vec![0x5Au8; chunk_bytes];
                let tx_res: Result<u64> = (|| {
                    let mut sent = 0u64;
                    for i in 0..frames_per_stream {
                        cipher.write_frame_slice(
                            &mut d_tx,
                            FrameHeader {
                                msg_type: MsgType::ProbeReq,
                                codec: 0,
                                level: 0,
                                flags: 0,
                                chunk_id: i as u64,
                                orig_len: chunk_bytes as u32,
                                payload_len: chunk_bytes as u32,
                                xxh3: 0,
                            },
                            &payload,
                        )?;
                        d_tx.verify_not_expired()?;
                        sent += chunk_bytes as u64;
                    }
                    Ok(sent)
                })();
                let sent = match tx_res {
                    Ok(s) => s,
                    Err(tx_err) => {
                        let _ = first_err_side.compare_exchange(
                            0,
                            2,
                            Ordering::AcqRel,
                            Ordering::Acquire,
                        );
                        let _ = shutdown_handle.shutdown(Shutdown::Both);
                        let rx_join = rx_h.join();
                        if first_err_side.load(Ordering::Acquire) == 1
                            && let Ok(Err(rx_err)) = rx_join
                        {
                            return Err(rx_err);
                        }
                        return Err(tx_err);
                    }
                };
                let rx_bytes = match rx_h.join() {
                    Ok(Ok(b)) => b,
                    Ok(Err(e)) => {
                        let _ = shutdown_handle.shutdown(Shutdown::Both);
                        return Err(e);
                    }
                    Err(_) => {
                        let _ = shutdown_handle.shutdown(Shutdown::Both);
                        bail!("benchmark receive thread panicked");
                    }
                };
                let _ = cipher.write_frame(
                    &mut d_tx,
                    FrameHeader {
                        msg_type: MsgType::Shutdown,
                        codec: 0,
                        level: 0,
                        flags: 0,
                        chunk_id: 0,
                        orig_len: 0,
                        payload_len: 0,
                        xxh3: 0,
                    },
                    &mut [],
                );
                Ok(sent + rx_bytes)
            }));
        }

        let mut total_bytes = 0u64;
        let mut first_err: Option<anyhow::Error> = None;
        for h in handles {
            match h.join() {
                Ok(Ok(b)) => total_bytes += b,
                Ok(Err(e)) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
                Err(_) => {
                    if first_err.is_none() {
                        first_err = Some(anyhow::anyhow!("benchmark stream thread panicked"));
                    }
                }
            }
        }
        if let Some(e) = first_err {
            return Err(e).with_context(|| format!("benchmark failed on node {}", target));
        }
        let secs = start.elapsed().as_secs_f64().max(1e-6);
        let mibs = (total_bytes as f64 / 1048576.0) / secs;
        let mbps = (total_bytes as f64 * 8.0 / 1_000_000.0) / secs;
        println!(
            "  {:<24} : {:6.2} MiB/s ({:6.1} Mbps) bidirectional [{} streams, {} MiB bidir] | {:.2} MiB in {:.3} s",
            target,
            mibs,
            mbps,
            active_streams,
            actual_total_mib,
            total_bytes as f64 / 1048576.0,
            secs
        );
    }
    println!();
    Ok(())
}

pub fn hash_file_blake3(path: &Path) -> Result<[u8; 32]> {
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 4 * 1024 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update_rayon(&buf[..n]);
    }
    Ok(*hasher.finalize().as_bytes())
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{:02x}", b);
    }
    s
}

pub fn print_job_summary(op: &str, s: &JobSummary) {
    println!(
        "\n================ crushgrid {} SUMMARY ================",
        op
    );
    println!(
        "  Wall Time   : {:.3} s | Throughput: {:.2} MiB/s (orig) | Ratio: {:.3}x ({:.2} -> {:.2} MiB)",
        s.elapsed_secs,
        s.throughput_mbps,
        s.ratio,
        s.orig_bytes as f64 / 1048576.0,
        s.comp_bytes as f64 / 1048576.0,
    );
    println!(
        "  Chunks      : {} x {:.2} MiB | Hedged: {} | Wire Saved: {:.2} MiB | Dedup: {:.2} MiB | Raw Skip: {:.2} MiB",
        s.chunks,
        s.block_size as f64 / 1048576.0,
        s.hedged_wins,
        s.wire_saved_bytes as f64 / 1048576.0,
        s.dedup_saved_bytes as f64 / 1048576.0,
        s.raw_bypass_bytes as f64 / 1048576.0
    );
    if let Some(ref h) = s.blake3_hex {
        println!("  BLAKE3      : {}", h);
    }
    println!(
        "  {:<34} {:>7} {:>8} {:>11} {:>9} {:>10}",
        "NODE", "THREADS", "CHUNKS", "ORIG MiB", "SHARE", "WIRE MiB"
    );
    println!("  {}", "-".repeat(84));
    for n in &s.node_stats {
        let share = if s.orig_bytes > 0 {
            (n.orig_bytes as f64 * 100.0) / s.orig_bytes as f64
        } else {
            0.0
        };
        println!(
            "  {:<34} {:>7} {:>8} {:>11.2} {:>8.1}% {:>10.2}",
            n.name,
            n.threads,
            n.chunks_won,
            n.orig_bytes as f64 / 1048576.0,
            share,
            n.wire_bytes as f64 / 1048576.0
        );
    }
    println!("============================================================\n");
}
