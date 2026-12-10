use crate::codec::{
    CodecId, codec_compress_output_bound, codec_decode_working_mem, codec_encode_working_mem,
    compress_block, decompress_block, wire_expand_lz4_bounded, wire_expand_lz4_upto,
    wire_expand_zstd1_bounded, wire_expand_zstd1_upto, wire_shrink_max_bytes, wire_shrink_zstd1,
};
use crate::pool::{BudgetAcquireOutcome, BudgetGuard, ByteBudget};
use crate::protocol::{
    DEFAULT_MAX_FRAME_BYTES, DeadlineBufReader, DeadlineTcp, FLAG_ADMISSION_ERR,
    FLAG_ALLOW_RESP_LZ4, FLAG_ALLOW_RESP_ZSTD1, FLAG_DECOMPRESS, FLAG_RETRY_BUSY, FLAG_WIRE_LZ4,
    FLAG_WIRE_ZSTD1, FrameHeader, MsgType, arm_quickack, server_handshake, tune_tcp_listener,
    tune_tcp_stream,
};
use crate::resource::local_worker_caps;
use anyhow::{Context, Result};
use crossbeam_channel::bounded;
use socket2::{Domain, Protocol, Socket, Type};
use std::io::BufReader;
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub(crate) const DEFAULT_WORKER_FRAME_IO_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub struct WorkerConfig {
    pub bind_addr: SocketAddr,
    pub token: String,
    pub max_threads: usize,
    pub max_mem_bytes: usize,
    pub max_frame_bytes: usize,
    pub allow_auth_only: bool,
}

#[derive(Clone)]
struct SlotSemaphore {
    inner: Arc<(Mutex<usize>, Condvar, usize)>,
}

impl SlotSemaphore {
    fn new(limit: usize) -> Self {
        Self {
            inner: Arc::new((Mutex::new(0), Condvar::new(), limit.max(1))),
        }
    }

    fn acquire(&self) -> SlotGuard {
        let (lock, cvar, limit) = &*self.inner;
        let mut active = lock.lock().unwrap();
        while *active >= *limit {
            active = cvar.wait(active).unwrap();
        }
        *active += 1;
        SlotGuard { sem: self.clone() }
    }
}

struct SlotGuard {
    sem: SlotSemaphore,
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        let (lock, cvar, _) = &*self.sem.inner;
        let mut active = lock.lock().unwrap();
        *active = active.saturating_sub(1);
        cvar.notify_one();
    }
}

pub(crate) fn check_worker_hard_mem_budget(
    budget_bytes: usize,
    hard_limit_bytes: usize,
) -> std::result::Result<(), String> {
    if budget_bytes > hard_limit_bytes {
        Err(format!(
            "job slab budget {} bytes exceeds worker hard memory limit {} bytes",
            budget_bytes, hard_limit_bytes
        ))
    } else {
        Ok(())
    }
}

pub(crate) fn compute_wire_decompress_slab_bound(
    codec: Option<CodecId>,
    orig_len: usize,
    max_stored_slab_bytes: usize,
) -> usize {
    codec
        .map(|cid| codec_compress_output_bound(cid, orig_len))
        .unwrap_or(orig_len)
        .max(orig_len)
        .min(max_stored_slab_bytes)
}

/// Phase-1 worst-case admission helper retained for unit tests comparing combined vs phased bounds.
#[cfg(test)]
pub(crate) fn compute_worker_wire_decompress_phase1_budget_bytes(
    codec: Option<CodecId>,
    payload_len: usize,
    orig_len: usize,
    max_stored_slab_bytes: usize,
) -> usize {
    let wire_expanded_in =
        compute_wire_decompress_slab_bound(codec, orig_len, max_stored_slab_bytes);
    payload_len.saturating_add(wire_expanded_in).max(4096)
}

/// Phase-1a outer wire buffer reservation (before authenticating and inspecting declared inner size).
pub(crate) fn compute_worker_wire_decompress_outer_budget_bytes(payload_len: usize) -> usize {
    payload_len.max(4096)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_worker_job_budget_bytes(
    codec: Option<CodecId>,
    is_decompress: bool,
    wire_lz4: bool,
    wire_zstd1: bool,
    allow_resp_lz4: bool,
    allow_resp_zstd1: bool,
    payload_len: usize,
    orig_len: usize,
    codec_work_mem: usize,
    max_stored_slab_bytes: usize,
) -> usize {
    let raw_input_len = if wire_lz4 || wire_zstd1 {
        orig_len
    } else {
        payload_len
    };
    let wire_expanded_in = if wire_lz4 || wire_zstd1 {
        if is_decompress {
            compute_wire_decompress_slab_bound(codec, orig_len, max_stored_slab_bytes)
        } else {
            orig_len
        }
    } else {
        0
    };
    if !is_decompress {
        let compress_out_bound = codec
            .map(|cid| codec_compress_output_bound(cid, raw_input_len))
            .unwrap_or(raw_input_len);
        payload_len
            .saturating_add(wire_expanded_in)
            .saturating_add(compress_out_bound)
            .saturating_add(codec_work_mem)
            .max(4096)
    } else {
        let resp_shrink_bound = if orig_len >= 16384 {
            wire_shrink_max_bytes(allow_resp_zstd1, allow_resp_lz4, orig_len)
        } else {
            0
        };
        payload_len
            .saturating_add(wire_expanded_in)
            .saturating_add(orig_len)
            .saturating_add(resp_shrink_bound)
            .saturating_add(codec_work_mem)
            .max(4096)
    }
}

fn send_worker_job_error(
    resp_tx: &crossbeam_channel::Sender<(FrameHeader, Vec<u8>, Option<BudgetGuard>)>,
    hdr: &FrameHeader,
    flags: u8,
    msg: String,
    out_guard: Option<BudgetGuard>,
) {
    let err_bytes = msg.into_bytes();
    let resp_hdr = FrameHeader {
        msg_type: MsgType::Error,
        codec: hdr.codec,
        level: hdr.level,
        flags,
        chunk_id: hdr.chunk_id,
        orig_len: 0,
        payload_len: err_bytes.len() as u32,
        xxh3: 0,
    };
    let _ = resp_tx.send((resp_hdr, err_bytes, out_guard));
}

#[cfg(test)]
pub(crate) fn spawn_test_worker(
    token: String,
    max_threads: usize,
    max_mem_bytes: usize,
) -> (
    SocketAddr,
    Arc<std::sync::atomic::AtomicBool>,
    thread::JoinHandle<()>,
) {
    use std::sync::atomic::{AtomicBool, Ordering};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let _ = listener.set_nonblocking(true);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = stop.clone();
    let cfg = Arc::new(WorkerConfig {
        bind_addr: addr,
        token,
        max_threads,
        max_mem_bytes,
        max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
        allow_auth_only: true,
    });
    let caps = Arc::new(local_worker_caps(Some(max_threads), Some(max_mem_bytes)));
    let hard_threads = caps.max_threads as usize;
    let hard_mem_bytes = (caps.max_mem_mb as usize) * 1024 * 1024;
    let pool = Arc::new(
        rayon::ThreadPoolBuilder::new()
            .num_threads(hard_threads)
            .build()
            .unwrap(),
    );
    let mem_budget = ByteBudget::new(hard_mem_bytes);
    let handle = thread::spawn(move || {
        while !stop_c.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, peer)) => {
                    let _ = stream.set_nonblocking(false);
                    let cfg_c = cfg.clone();
                    let caps_c = caps.clone();
                    let pool_c = pool.clone();
                    let mem_c = mem_budget.clone();
                    let peer_s = peer.to_string();
                    thread::spawn(move || {
                        let _ = handle_connection_with_io_timeout(
                            stream,
                            &peer_s,
                            &cfg_c,
                            &caps_c,
                            pool_c,
                            mem_c,
                            DEFAULT_WORKER_FRAME_IO_TIMEOUT,
                        );
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    (addr, stop, handle)
}

pub fn run_worker(cfg: WorkerConfig) -> Result<()> {
    let caps = local_worker_caps(Some(cfg.max_threads), Some(cfg.max_mem_bytes));
    let hard_threads = caps.max_threads as usize;
    let hard_mem_bytes = (caps.max_mem_mb as usize) * 1024 * 1024;

    let pool = Arc::new(
        rayon::ThreadPoolBuilder::new()
            .num_threads(hard_threads)
            .thread_name(|i| format!("sqz-wrk-{}", i))
            .build()
            .context("failed to build worker rayon thread pool")?,
    );
    let mem_budget = ByteBudget::new(hard_mem_bytes);

    let domain = match cfg.bind_addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    tune_tcp_listener(&sock)?;
    sock.bind(&cfg.bind_addr.into())
        .with_context(|| format!("failed to bind worker on {}", cfg.bind_addr))?;
    sock.listen(128)?;
    let listener: TcpListener = sock.into();

    println!(
        "[crushgrid worker] Listening on {} | host={} ({}) | CPU={} | ceiling: {}T / {} MiB | security={}",
        cfg.bind_addr,
        caps.hostname,
        caps.os_arch,
        caps.cpu_brand,
        hard_threads,
        caps.max_mem_mb,
        if cfg.allow_auth_only {
            "AEAD + auth-only allowed"
        } else {
            "AEAD required"
        }
    );

    let cfg = Arc::new(cfg);
    let caps = Arc::new(caps);

    for incoming in listener.incoming() {
        let stream = match incoming {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[worker] accept error: {}", e);
                continue;
            }
        };
        let peer = stream
            .peer_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| "unknown".to_string());
        let cfg_c = cfg.clone();
        let caps_c = caps.clone();
        let pool_c = pool.clone();
        let mem_c = mem_budget.clone();

        thread::spawn(move || {
            if let Err(e) = handle_connection_with_io_timeout(
                stream,
                &peer,
                &cfg_c,
                &caps_c,
                pool_c,
                mem_c,
                DEFAULT_WORKER_FRAME_IO_TIMEOUT,
            ) {
                eprintln!("[worker] peer {} ended: {:#}", peer, e);
            }
        });
    }

    Ok(())
}

#[cfg(test)]
type ProbeTimingHook = Box<dyn FnMut(&'static str)>;

#[cfg(test)]
std::thread_local! {
    static TEST_ON_JOB_BODY_READ_START: std::cell::RefCell<Option<std::sync::mpsc::Sender<usize>>> =
        const { std::cell::RefCell::new(None) };
    static TEST_ON_RX_EOF_BREAK: std::cell::RefCell<Option<std::sync::mpsc::Sender<std::io::ErrorKind>>> =
        const { std::cell::RefCell::new(None) };
    static TEST_SERVER_EVENT_LOG: std::cell::RefCell<Option<Arc<Mutex<Vec<&'static str>>>>> =
        const { std::cell::RefCell::new(None) };
    static TEST_PROBE_TIMING_HOOK: std::cell::RefCell<Option<ProbeTimingHook>> =
        std::cell::RefCell::new(None);
}

#[cfg(test)]
pub(crate) fn set_test_job_body_read_hook(tx: Option<std::sync::mpsc::Sender<usize>>) {
    TEST_ON_JOB_BODY_READ_START.with(|cell| {
        *cell.borrow_mut() = tx;
    });
}

#[cfg(test)]
pub(crate) fn set_test_rx_eof_break_hook(tx: Option<std::sync::mpsc::Sender<std::io::ErrorKind>>) {
    TEST_ON_RX_EOF_BREAK.with(|cell| {
        *cell.borrow_mut() = tx;
    });
}

#[cfg(test)]
pub(crate) fn set_test_server_event_log(log: Option<Arc<Mutex<Vec<&'static str>>>>) {
    TEST_SERVER_EVENT_LOG.with(|cell| {
        *cell.borrow_mut() = log;
    });
}

#[cfg(test)]
pub(crate) fn set_test_probe_timing_hook(hook: Option<ProbeTimingHook>) {
    TEST_PROBE_TIMING_HOOK.with(|cell| {
        *cell.borrow_mut() = hook;
    });
}

/// Minimum sustained frame transfer rate (1 MiB/s) used to scale per-frame read/write
/// deadlines with payload size so large frames (up to 136 MiB seekable `.zst` slabs) can
/// complete on slower Wi-Fi/WAN links while slow-drip peers still time out.
pub(crate) const WORKER_FRAME_IO_MIN_THROUGHPUT_BPS: u64 = 1024 * 1024;

pub(crate) fn frame_io_timeout_for_len(base: Duration, len: usize) -> Duration {
    let extra_ms = (len as u64)
        .saturating_mul(1000)
        .div_ceil(WORKER_FRAME_IO_MIN_THROUGHPUT_BPS);
    base.saturating_add(Duration::from_millis(extra_ms))
}

/// Non-destructively checks whether the peer has closed or reset the TCP stream (without modifying
/// socket blocking mode or consuming buffered bytes).
fn is_peer_disconnected(stream: &TcpStream) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let mut byte = 0u8;
        loop {
            let n = unsafe {
                libc::recv(
                    stream.as_raw_fd(),
                    (&mut byte as *mut u8).cast::<libc::c_void>(),
                    1,
                    libc::MSG_PEEK | libc::MSG_DONTWAIT,
                )
            };
            if n == 0 {
                return true;
            }
            if n > 0 {
                return false;
            }
            let err = std::io::Error::last_os_error();
            match err.kind() {
                std::io::ErrorKind::Interrupted => continue,
                std::io::ErrorKind::WouldBlock => return false,
                _ => return true,
            }
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        #[repr(C)]
        struct WsaPollFd {
            fd: usize,
            events: i16,
            revents: i16,
        }
        #[link(name = "ws2_32")]
        unsafe extern "system" {
            fn WSAPoll(fdarray: *mut WsaPollFd, nfds: u32, timeout: i32) -> i32;
            fn recv(s: usize, buf: *mut i8, len: i32, flags: i32) -> i32;
        }
        const POLLRDNORM: i16 = 0x0100;
        const POLLERR: i16 = 0x0001;
        const POLLHUP: i16 = 0x0002;
        const POLLNVAL: i16 = 0x0004;
        const MSG_PEEK: i32 = 0x0002;
        let sock = stream.as_raw_socket() as usize;
        let mut pfd = WsaPollFd {
            fd: sock,
            events: POLLRDNORM,
            revents: 0,
        };
        let ready = unsafe { WSAPoll(&mut pfd, 1, 0) };
        if ready <= 0 {
            return false;
        }
        if (pfd.revents & (POLLERR | POLLNVAL)) != 0 {
            return true;
        }
        if (pfd.revents & POLLRDNORM) != 0 {
            let mut byte = 0i8;
            let n = unsafe { recv(sock, &mut byte, 1, MSG_PEEK) };
            return n <= 0;
        }
        if (pfd.revents & POLLHUP) != 0 {
            return true;
        }
        false
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = stream;
        false
    }
}

pub(crate) fn handle_connection_with_io_timeout(
    mut stream: TcpStream,
    peer: &str,
    cfg: &WorkerConfig,
    caps: &crate::protocol::WorkerCaps,
    pool: Arc<rayon::ThreadPool>,
    mem_budget: ByteBudget,
    frame_io_timeout: Duration,
) -> Result<()> {
    tune_tcp_stream(&stream)?;
    let (cipher, req_threads, _req_mem_mb, stream_id) =
        server_handshake(&mut stream, &cfg.token, cfg.allow_auth_only, caps)?;

    let eff_slots = if req_threads == 0 {
        caps.max_threads as usize
    } else {
        (req_threads as usize).clamp(1, caps.max_threads as usize)
    };
    let slot_sem = SlotSemaphore::new(eff_slots);

    let mut tx_stream = stream.try_clone()?;
    let is_auth_only = !cipher.is_aead();
    let mut tx_cipher = cipher.clone();
    let mut rx_cipher = cipher;

    let (resp_tx, resp_rx) =
        bounded::<(FrameHeader, Vec<u8>, Option<BudgetGuard>)>(eff_slots * 2 + 8);
    let tx_closed = Arc::new(AtomicBool::new(false));
    let tx_closed_c = tx_closed.clone();
    #[cfg(test)]
    let test_event_log = TEST_SERVER_EVENT_LOG.with(|cell| cell.borrow().clone());
    #[cfg(test)]
    let test_event_log_tx = test_event_log.clone();

    let tx_handle = thread::spawn(move || -> Result<()> {
        for (hdr, mut payload, _out_guard) in resp_rx.iter() {
            let tx_timeout = frame_io_timeout_for_len(frame_io_timeout, payload.len());
            let mut d_tx = DeadlineTcp::new(
                &mut tx_stream,
                Instant::now() + tx_timeout,
                "worker response write timed out",
            );
            if let Err(e) = tx_cipher
                .write_frame(&mut d_tx, hdr, &mut payload)
                .and_then(|()| d_tx.verify_not_expired().map_err(anyhow::Error::from))
            {
                #[cfg(test)]
                if let Some(ref log) = test_event_log_tx {
                    log.lock().unwrap().push("tx_timeout");
                }
                tx_closed_c.store(true, Ordering::Release);
                let _ = tx_stream.shutdown(Shutdown::Both);
                drop(payload);
                drop(_out_guard);
                while resp_rx.try_recv().is_ok() {}
                return Err(e);
            }
            drop(payload);
            drop(_out_guard);
        }
        tx_closed_c.store(true, Ordering::Release);
        Ok(())
    });

    // Align worker wire/orig caps with `slab_size_caps` so every seekable `.zst` frame (<= 128 MiB decoded / 136 MiB stored)
    // admitted by the reader can be accepted by a worker (subject to hard `--max-mem` admission), while non-zstd-decompress jobs
    // remain capped at `max(cfg.max_frame_bytes, DEFAULT_MAX_FRAME_BYTES)` / `MAX_STORED_SLAB_BYTES`.
    let max_wire_frame = cfg
        .max_frame_bytes
        .max(crate::container::MAX_ZST_SEEKABLE_STORED_BYTES);
    let mut rx_reader = BufReader::with_capacity(256 * 1024, stream);
    let mut rx_buf = Vec::new();
    let mut rx_aborted = false;
    let mut drain_after_tx = false;
    let mut rx_err: Option<anyhow::Error> = None;

    loop {
        let (hdr_bytes, hdr) = match rx_cipher.read_frame_header_idle_then_deadline(
            &mut rx_reader,
            frame_io_timeout,
            "worker frame header read timed out",
        ) {
            Ok(h) => {
                arm_quickack(rx_reader.get_ref());
                h
            }
            Err(e) => {
                if tx_closed.load(Ordering::Acquire) {
                    break;
                }
                if let Some(io_err) = e.downcast_ref::<std::io::Error>()
                    && (io_err.kind() == std::io::ErrorKind::UnexpectedEof
                        || io_err.kind() == std::io::ErrorKind::ConnectionReset)
                {
                    #[cfg(test)]
                    if let Some(ref log) = test_event_log {
                        log.lock().unwrap().push("rx_eof");
                    }
                    #[cfg(test)]
                    TEST_ON_RX_EOF_BREAK.with(|cell| {
                        if let Some(ref tx) = *cell.borrow() {
                            let _ = tx.send(io_err.kind());
                        }
                    });
                    break;
                }
                eprintln!("[worker] stream {} ({}) rx error: {:#}", stream_id, peer, e);
                rx_aborted = true;
                rx_err = Some(e);
                break;
            }
        };

        match hdr.msg_type {
            MsgType::Shutdown => {
                if hdr.payload_len != 0 {
                    let e = anyhow::anyhow!(
                        "invalid non-empty Shutdown frame (payload_len={}) from {}",
                        hdr.payload_len,
                        peer
                    );
                    eprintln!("[worker] stream {} ({}) rx error: {:#}", stream_id, peer, e);
                    rx_aborted = true;
                    rx_err = Some(e);
                    break;
                }
                let mut d_rx = DeadlineBufReader::new(
                    &mut rx_reader,
                    crate::protocol::io_now() + frame_io_timeout,
                    "worker shutdown frame read timed out",
                );
                if let Err(e) =
                    rx_cipher.read_frame_body_into(&mut d_rx, &hdr_bytes, &hdr, &mut rx_buf, 0)
                {
                    eprintln!(
                        "[worker] stream {} ({}) shutdown rx error: {:#}",
                        stream_id, peer, e
                    );
                    rx_aborted = true;
                    rx_err = Some(e);
                    break;
                }
                break;
            }
            MsgType::ProbeReq => {
                let admit_deadline = crate::protocol::io_now() + frame_io_timeout;
                let probe_cap = (8 * 1024 * 1024usize).min(mem_budget.max_bytes().max(64 * 1024));
                let payload_len = hdr.payload_len as usize;
                if payload_len > probe_cap {
                    send_worker_job_error(
                        &resp_tx,
                        &hdr,
                        FLAG_ADMISSION_ERR,
                        format!("probe payload {} exceeds cap {}", payload_len, probe_cap),
                        None,
                    );
                    drain_after_tx = true;
                    break;
                }
                let rx_guard =
                    match mem_budget.acquire_until(payload_len.max(1), admit_deadline, || {
                        tx_closed.load(Ordering::Acquire)
                            || (rx_reader.buffer().len() < payload_len
                                && is_peer_disconnected(rx_reader.get_ref()))
                    }) {
                        BudgetAcquireOutcome::Acquired(g) => Some(g),
                        BudgetAcquireOutcome::Cancelled | BudgetAcquireOutcome::Aborted => break,
                        BudgetAcquireOutcome::TimedOut => {
                            let e: anyhow::Error = std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "worker probe memory admission timed out",
                            )
                            .into();
                            eprintln!(
                                "[worker] stream {} ({}) probe rx error: {:#}",
                                stream_id, peer, e
                            );
                            rx_aborted = true;
                            rx_err = Some(e);
                            break;
                        }
                    };
                #[cfg(test)]
                TEST_PROBE_TIMING_HOOK.with(|cell| {
                    if let Some(ref mut hook) = *cell.borrow_mut() {
                        hook("after_admit_before_body_deadline");
                    }
                });
                let body_deadline = crate::protocol::io_now()
                    + frame_io_timeout_for_len(frame_io_timeout, payload_len);
                #[cfg(test)]
                TEST_PROBE_TIMING_HOOK.with(|cell| {
                    if let Some(ref mut hook) = *cell.borrow_mut() {
                        hook("after_body_deadline_before_read");
                    }
                });
                let read_res = {
                    let mut d_rx = DeadlineBufReader::new(
                        &mut rx_reader,
                        body_deadline,
                        "worker probe body read timed out",
                    );
                    rx_cipher.read_frame_body_into(
                        &mut d_rx,
                        &hdr_bytes,
                        &hdr,
                        &mut rx_buf,
                        probe_cap,
                    )
                };
                if let Err(e) = read_res {
                    drop(std::mem::take(&mut rx_buf));
                    drop(rx_guard);
                    if tx_closed.load(Ordering::Acquire) {
                        break;
                    }
                    eprintln!(
                        "[worker] stream {} ({}) probe rx error: {:#}",
                        stream_id, peer, e
                    );
                    rx_aborted = true;
                    rx_err = Some(e);
                    break;
                }
                arm_quickack(rx_reader.get_ref());
                let echo = std::mem::take(&mut rx_buf);
                let resp_hdr = FrameHeader {
                    msg_type: MsgType::ProbeResp,
                    codec: 0,
                    level: 0,
                    flags: 0,
                    chunk_id: hdr.chunk_id,
                    orig_len: echo.len() as u32,
                    payload_len: echo.len() as u32,
                    xxh3: 0,
                };
                if resp_tx.send((resp_hdr, echo, rx_guard)).is_err() {
                    rx_aborted = true;
                    break;
                }
            }
            MsgType::JobReq => {
                let admit_deadline = Instant::now() + frame_io_timeout;
                let payload_len = hdr.payload_len as usize;
                let orig_len = hdr.orig_len as usize;
                let is_decompress = (hdr.flags & FLAG_DECOMPRESS) != 0;
                let parsed_codec = CodecId::from_u8(hdr.codec).ok();
                let is_zstd_decomp = is_decompress && parsed_codec == Some(CodecId::Zstd);
                let max_orig_for_job = if is_zstd_decomp {
                    cfg.max_frame_bytes
                        .max(crate::container::MAX_ZST_SEEKABLE_DECODE_BYTES)
                } else {
                    cfg.max_frame_bytes.max(DEFAULT_MAX_FRAME_BYTES)
                };
                let max_payload_for_job = if is_zstd_decomp {
                    max_wire_frame
                } else {
                    cfg.max_frame_bytes
                        .max(crate::container::MAX_STORED_SLAB_BYTES)
                };
                // Enforce hard frame caps and header-computable job memory budget BEFORE resizing `rx_buf`!
                if orig_len > max_orig_for_job || payload_len > max_payload_for_job {
                    send_worker_job_error(
                        &resp_tx,
                        &hdr,
                        FLAG_ADMISSION_ERR,
                        format!(
                            "job orig_len {} / payload {} exceeds hard worker max_frame ({}/{})",
                            orig_len, payload_len, max_orig_for_job, max_payload_for_job
                        ),
                        None,
                    );
                    drain_after_tx = true;
                    break;
                }
                let wire_lz4 = (hdr.flags & FLAG_WIRE_LZ4) != 0;
                let wire_zstd1 = (hdr.flags & FLAG_WIRE_ZSTD1) != 0;
                let raw_input_len = if wire_lz4 || wire_zstd1 {
                    orig_len
                } else {
                    payload_len
                };
                let mut allow_resp_lz4 = (hdr.flags & FLAG_ALLOW_RESP_LZ4) != 0;
                let mut allow_resp_zstd1 = (hdr.flags & FLAG_ALLOW_RESP_ZSTD1) != 0;
                // For decompress jobs (whether raw or wire-wrapped), codec working memory for
                // variable-block codecs (Bzip3, PPMd) depends on the inner slab header and is
                // derived from the actual inner slab bytes before decode admission below.
                let pre_codec_work_mem = parsed_codec
                    .map(|cid| {
                        if !is_decompress {
                            codec_encode_working_mem(cid, hdr.level as i32, raw_input_len)
                        } else if matches!(cid, CodecId::Lzma2 | CodecId::Lzma2Bcj) {
                            crate::codec::XZ_DECODE_MEM_BYTES
                        } else {
                            0
                        }
                    })
                    .unwrap_or(0);
                let is_wire_decomp = is_decompress && (wire_lz4 || wire_zstd1);
                let mut pre_budget_bytes = if is_wire_decomp {
                    // For wire-wrapped decompression, reserve ONLY the outer wire payload first,
                    // authenticate the frame, inspect the declared inner slab size from the verified
                    // wrapper header, and reserve the exact inner slab delta before expanding (so
                    // `compress_bound(orig_len)` never over-rejects valid jobs up front).
                    // Still reject immediately if `orig_len` or `payload_len` alone exceeds `--max-mem`.
                    if let Err(err_msg) = check_worker_hard_mem_budget(
                        payload_len.max(orig_len).max(4096),
                        mem_budget.max_bytes(),
                    ) {
                        send_worker_job_error(&resp_tx, &hdr, FLAG_ADMISSION_ERR, err_msg, None);
                        drain_after_tx = true;
                        break;
                    }
                    compute_worker_wire_decompress_outer_budget_bytes(payload_len)
                } else {
                    compute_worker_job_budget_bytes(
                        parsed_codec,
                        is_decompress,
                        wire_lz4,
                        wire_zstd1,
                        allow_resp_lz4,
                        allow_resp_zstd1,
                        payload_len,
                        orig_len,
                        pre_codec_work_mem,
                        max_payload_for_job,
                    )
                };
                let plain_pre_budget_bytes =
                    if !is_wire_decomp && is_decompress && (allow_resp_lz4 || allow_resp_zstd1) {
                        compute_worker_job_budget_bytes(
                            parsed_codec,
                            is_decompress,
                            wire_lz4,
                            wire_zstd1,
                            false,
                            false,
                            payload_len,
                            orig_len,
                            pre_codec_work_mem,
                            max_payload_for_job,
                        )
                    } else {
                        pre_budget_bytes
                    };
                if (allow_resp_lz4 || allow_resp_zstd1)
                    && pre_budget_bytes > mem_budget.max_bytes()
                    && plain_pre_budget_bytes <= mem_budget.max_bytes()
                {
                    allow_resp_lz4 = false;
                    allow_resp_zstd1 = false;
                    pre_budget_bytes = plain_pre_budget_bytes;
                }
                if let Err(err_msg) =
                    check_worker_hard_mem_budget(pre_budget_bytes, mem_budget.max_bytes())
                {
                    send_worker_job_error(&resp_tx, &hdr, FLAG_ADMISSION_ERR, err_msg, None);
                    drain_after_tx = true;
                    break;
                }
                // If optional response-shrink headroom exceeds current free reservation while the
                // plain decompression budget fits, drop optional response-shrink so the job proceeds
                // immediately with an uncompressed response instead of blocking or failing.
                let fast_guard = if !is_wire_decomp
                    && is_decompress
                    && (allow_resp_lz4 || allow_resp_zstd1)
                    && pre_budget_bytes > plain_pre_budget_bytes
                {
                    if let Some(g) =
                        mem_budget.try_acquire(pre_budget_bytes.max(payload_len).max(1))
                    {
                        Some(g)
                    } else {
                        allow_resp_lz4 = false;
                        allow_resp_zstd1 = false;
                        pre_budget_bytes = plain_pre_budget_bytes;
                        mem_budget.try_acquire(pre_budget_bytes.max(payload_len).max(1))
                    }
                } else {
                    None
                };
                // Reserve the header-computable job budget BEFORE reading payload bytes so connections
                // never deadlock upgrading reservations while holding input memory, and disconnect or
                // frame deadline aborts waiting without cancelling the worker-wide budget.
                let mut mem_guard = if let Some(g) = fast_guard {
                    Some(g)
                } else {
                    match mem_budget.acquire_until(
                        pre_budget_bytes.max(payload_len).max(1),
                        admit_deadline,
                        || {
                            tx_closed.load(Ordering::Acquire)
                                || (rx_reader.buffer().len() < payload_len
                                    && is_peer_disconnected(rx_reader.get_ref()))
                        },
                    ) {
                        BudgetAcquireOutcome::Acquired(g) => Some(g),
                        BudgetAcquireOutcome::Cancelled | BudgetAcquireOutcome::Aborted => break,
                        BudgetAcquireOutcome::TimedOut => {
                            send_worker_job_error(
                                &resp_tx,
                                &hdr,
                                FLAG_RETRY_BUSY,
                                "worker job memory admission timed out; retry later".to_string(),
                                None,
                            );
                            drain_after_tx = true;
                            break;
                        }
                    }
                };
                #[cfg(test)]
                TEST_ON_JOB_BODY_READ_START.with(|cell| {
                    if let Some(ref tx) = *cell.borrow() {
                        let _ = tx.send(mem_budget.used_bytes());
                    }
                });
                let body_deadline = crate::protocol::io_now()
                    + frame_io_timeout_for_len(frame_io_timeout, payload_len);
                let read_res = {
                    let mut d_rx = DeadlineBufReader::new(
                        &mut rx_reader,
                        body_deadline,
                        "worker job body read timed out",
                    );
                    rx_cipher.read_frame_body_into(
                        &mut d_rx,
                        &hdr_bytes,
                        &hdr,
                        &mut rx_buf,
                        max_payload_for_job,
                    )
                };
                if let Err(e) = read_res {
                    drop(std::mem::take(&mut rx_buf));
                    drop(mem_guard);
                    if tx_closed.load(Ordering::Acquire) {
                        break;
                    }
                    if let Some(io_err) = e.downcast_ref::<std::io::Error>()
                        && (io_err.kind() == std::io::ErrorKind::UnexpectedEof
                            || io_err.kind() == std::io::ErrorKind::ConnectionReset)
                    {
                        break;
                    }
                    eprintln!("[worker] stream {} ({}) rx error: {:#}", stream_id, peer, e);
                    rx_aborted = true;
                    rx_err = Some(e);
                    break;
                }
                arm_quickack(rx_reader.get_ref());
                let payload = std::mem::take(&mut rx_buf);
                // For wire-wrapped decompress jobs, inspect the authenticated wrapper's declared
                // inner slab size and reserve the exact additional inner buffer before bounded
                // expansion so `codec_decode_working_mem` sizes Bzip3/PPMd from the actual inner
                // slab header without over-rejecting via `compress_bound(orig_len)` up front.
                let (job_payload, job_wire_zstd1, job_wire_lz4) = if is_decompress
                    && (wire_zstd1 || wire_lz4)
                {
                    let declared_res: std::result::Result<usize, String> = if wire_zstd1 {
                        match zstd_safe::get_frame_content_size(&payload) {
                            Ok(Some(n)) => usize::try_from(n).map_err(|_| {
                                format!("wire zstd1 content size {} overflows usize", n)
                            }),
                            Ok(None) => Err("wire zstd1 frame missing content size".to_string()),
                            Err(_) => Err("wire zstd1 invalid frame header".to_string()),
                        }
                    } else if payload.len() >= 4 {
                        Ok(
                            u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]])
                                as usize,
                        )
                    } else {
                        Err("lz4 wire payload shorter than 4-byte size prefix".to_string())
                    };
                    let declared = match declared_res {
                        Ok(d) => d,
                        Err(msg) => {
                            drop(payload);
                            drop(mem_guard);
                            send_worker_job_error(&resp_tx, &hdr, 0, msg, None);
                            continue;
                        }
                    };
                    if declared > max_payload_for_job {
                        drop(payload);
                        drop(mem_guard);
                        send_worker_job_error(
                            &resp_tx,
                            &hdr,
                            FLAG_ADMISSION_ERR,
                            format!(
                                "wire-wrapped stored slab {} bytes exceeds worker max_frame {}",
                                declared, max_payload_for_job
                            ),
                            None,
                        );
                        continue;
                    }
                    let needed_phase1 = payload.len().saturating_add(declared).max(4096);
                    if let Err(err_msg) =
                        check_worker_hard_mem_budget(needed_phase1, mem_budget.max_bytes())
                    {
                        drop(payload);
                        drop(mem_guard);
                        send_worker_job_error(&resp_tx, &hdr, FLAG_ADMISSION_ERR, err_msg, None);
                        continue;
                    }
                    let held = mem_guard.as_ref().map(|g| g.bytes()).unwrap_or(0);
                    if needed_phase1 > held {
                        let extra = needed_phase1 - held;
                        match mem_budget.try_acquire(extra) {
                            Some(extra_g) => {
                                if let Some(ref mut g) = mem_guard {
                                    g.merge(extra_g);
                                } else {
                                    mem_guard = Some(extra_g);
                                }
                            }
                            None => {
                                drop(payload);
                                drop(mem_guard);
                                send_worker_job_error(
                                        &resp_tx,
                                        &hdr,
                                        FLAG_RETRY_BUSY,
                                        "worker wire expansion memory budget transiently busy; retry later".to_string(),
                                        None,
                                    );
                                continue;
                            }
                        }
                    }
                    let expanded_res = if wire_zstd1 {
                        wire_expand_zstd1_upto(&payload, declared)
                    } else {
                        wire_expand_lz4_upto(&payload, declared)
                    };
                    drop(payload);
                    match expanded_res {
                        Ok(inner) => (inner, false, false),
                        Err(e) => {
                            drop(mem_guard);
                            send_worker_job_error(&resp_tx, &hdr, 0, format!("{}", e), None);
                            continue;
                        }
                    }
                } else {
                    (payload, wire_zstd1, wire_lz4)
                };
                let codec_work_mem = parsed_codec
                    .map(|cid| {
                        if !is_decompress {
                            pre_codec_work_mem
                        } else {
                            codec_decode_working_mem(cid, &job_payload)
                        }
                    })
                    .unwrap_or(0);
                let mut budget_bytes = compute_worker_job_budget_bytes(
                    parsed_codec,
                    is_decompress,
                    job_wire_lz4,
                    job_wire_zstd1,
                    allow_resp_lz4,
                    allow_resp_zstd1,
                    job_payload.len(),
                    orig_len,
                    codec_work_mem,
                    max_payload_for_job,
                );
                let plain_budget_bytes = if is_decompress && (allow_resp_lz4 || allow_resp_zstd1) {
                    compute_worker_job_budget_bytes(
                        parsed_codec,
                        is_decompress,
                        job_wire_lz4,
                        job_wire_zstd1,
                        false,
                        false,
                        job_payload.len(),
                        orig_len,
                        codec_work_mem,
                        max_payload_for_job,
                    )
                } else {
                    budget_bytes
                };
                if (allow_resp_lz4 || allow_resp_zstd1)
                    && budget_bytes > mem_budget.max_bytes()
                    && plain_budget_bytes <= mem_budget.max_bytes()
                {
                    allow_resp_lz4 = false;
                    allow_resp_zstd1 = false;
                    budget_bytes = plain_budget_bytes;
                }
                if let Err(err_msg) =
                    check_worker_hard_mem_budget(budget_bytes, mem_budget.max_bytes())
                {
                    drop(job_payload);
                    drop(mem_guard);
                    send_worker_job_error(&resp_tx, &hdr, FLAG_ADMISSION_ERR, err_msg, None);
                    continue;
                }
                if let Some(ref mut g) = mem_guard {
                    let held = g.bytes();
                    if budget_bytes > held {
                        // Never block while holding an existing reservation (prevents multi-connection deadlock):
                        // use non-blocking `try_acquire`; if optional response-shrink pushed `budget_bytes` past
                        // currently free memory while `plain_budget_bytes` fits, drop optional response-shrink
                        // instead of rejecting or retrying.
                        match mem_budget.try_acquire(budget_bytes - held) {
                            Some(extra) => g.merge(extra),
                            None => {
                                let mut fallback_ok = false;
                                if is_decompress
                                    && (allow_resp_lz4 || allow_resp_zstd1)
                                    && plain_budget_bytes < budget_bytes
                                {
                                    allow_resp_lz4 = false;
                                    allow_resp_zstd1 = false;
                                    budget_bytes = plain_budget_bytes;
                                    if budget_bytes <= held {
                                        g.shrink_to(budget_bytes.max(1));
                                        fallback_ok = true;
                                    } else if let Some(extra_plain) =
                                        mem_budget.try_acquire(budget_bytes - held)
                                    {
                                        g.merge(extra_plain);
                                        fallback_ok = true;
                                    }
                                }
                                if !fallback_ok {
                                    drop(job_payload);
                                    drop(mem_guard);
                                    send_worker_job_error(
                                        &resp_tx,
                                        &hdr,
                                        FLAG_RETRY_BUSY,
                                        format!(
                                            "worker memory budget temporarily contended for {} bytes",
                                            budget_bytes
                                        ),
                                        None,
                                    );
                                    continue;
                                }
                            }
                        }
                    } else if budget_bytes < held {
                        g.shrink_to(budget_bytes.max(1));
                    }
                }
                let slot_guard = slot_sem.acquire();
                let resp_tx_c = resp_tx.clone();

                pool.spawn(move || {
                    let mut mem_guard = mem_guard;
                    let _slot_guard = slot_guard;

                    let raw_input_res: Result<Vec<u8>> = if job_wire_zstd1 {
                        let expanded =
                            wire_expand_zstd1_bounded(&job_payload, orig_len, max_orig_for_job);
                        drop(job_payload);
                        expanded
                    } else if job_wire_lz4 {
                        let expanded =
                            wire_expand_lz4_bounded(&job_payload, orig_len, max_orig_for_job);
                        drop(job_payload);
                        expanded
                    } else {
                        Ok(job_payload)
                    };

                    let compute_t0 = Instant::now();
                    let res = raw_input_res.and_then(|input_data| {
                        CodecId::from_u8(hdr.codec).and_then(|codec| {
                            if is_decompress {
                                decompress_block(codec, &input_data, hdr.orig_len as usize)
                            } else {
                                compress_block(codec, hdr.level as i32, &input_data)
                            }
                        })
                    });
                    let compute_us = compute_t0.elapsed().as_micros().min(u32::MAX as u128) as u32;

                    match res {
                        Ok(mut out) => {
                            let mut resp_flags = if is_decompress { FLAG_DECOMPRESS } else { 0 };
                            if is_decompress && out.len() >= 16384 {
                                if allow_resp_zstd1 {
                                    if let Ok(shrunk) = wire_shrink_zstd1(&out)
                                        && shrunk.len() * 100 < out.len() * 94
                                    {
                                        out = shrunk;
                                        resp_flags |= FLAG_WIRE_ZSTD1;
                                    }
                                } else if allow_resp_lz4 {
                                    let shrunk = lz4_flex::block::compress_prepend_size(&out);
                                    if shrunk.len() * 100 < out.len() * 94 {
                                        out = shrunk;
                                        resp_flags |= FLAG_WIRE_LZ4;
                                    }
                                }
                            }
                            let resp_xxh3 = if is_auth_only {
                                crate::protocol::compute_auth_only_xxh3(&out)
                            } else {
                                0
                            };
                            let resp_hdr = FrameHeader {
                                msg_type: MsgType::JobResp,
                                codec: hdr.codec,
                                level: hdr.level,
                                flags: resp_flags,
                                chunk_id: hdr.chunk_id,
                                orig_len: compute_us,
                                payload_len: out.len() as u32,
                                xxh3: resp_xxh3,
                            };
                            // Compact oversized compress_bound slack and keep actual retained capacity reserved
                            // until the transmit thread finishes sending or drops `out`.
                            if out.capacity() > out.len().saturating_add(64 * 1024) {
                                out.shrink_to_fit();
                            }
                            if let Some(ref mut g) = mem_guard {
                                g.shrink_to(out.capacity().max(1));
                            }
                            let _ = resp_tx_c.send((resp_hdr, out, mem_guard));
                        }
                        Err(e) => {
                            let err_bytes = format!("{}", e).into_bytes();
                            let err_xxh3 = if is_auth_only {
                                crate::protocol::compute_auth_only_xxh3(&err_bytes)
                            } else {
                                0
                            };
                            let resp_hdr = FrameHeader {
                                msg_type: MsgType::Error,
                                codec: hdr.codec,
                                level: hdr.level,
                                flags: 0,
                                chunk_id: hdr.chunk_id,
                                orig_len: 0,
                                payload_len: err_bytes.len() as u32,
                                xxh3: err_xxh3,
                            };
                            if let Some(ref mut g) = mem_guard {
                                g.shrink_to(err_bytes.len().max(1));
                            }
                            let _ = resp_tx_c.send((resp_hdr, err_bytes, mem_guard));
                        }
                    }
                });
            }
            other => {
                eprintln!("[worker] unexpected msg {:?} from {}", other, peer);
                rx_aborted = true;
                rx_err = Some(anyhow::anyhow!(
                    "unexpected message {:?} from {}",
                    other,
                    peer
                ));
                break;
            }
        }
    }

    drop(std::mem::take(&mut rx_buf));
    if rx_aborted {
        let _ = rx_reader.get_ref().shutdown(Shutdown::Both);
    }
    drop(resp_tx);
    let tx_res = match tx_handle.join() {
        Ok(res) => res,
        Err(_) => Err(anyhow::anyhow!("worker tx thread panicked")),
    };
    if drain_after_tx && !rx_aborted {
        // Half-close write side after flushing FLAG_ADMISSION_ERR and drain inbound bytes
        // until peer closes (bounded by timeout) so kernel TCP RST does not discard the error frame.
        let _ = rx_reader.get_ref().shutdown(Shutdown::Write);
        let drain_deadline =
            crate::protocol::io_now() + frame_io_timeout.min(Duration::from_secs(5));
        let mut d_rx = DeadlineBufReader::new(
            &mut rx_reader,
            drain_deadline,
            "worker admission-rejection drain timed out",
        );
        let mut sink = [0u8; 8192];
        loop {
            match std::io::Read::read(&mut d_rx, &mut sink) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    }
    if let Some(e) = rx_err {
        return Err(e);
    }
    tx_res
}
