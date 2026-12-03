use crate::protocol::{SecurityMode, WireCodec, WorkerCaps};
use anyhow::{Context, Result, bail};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use sysinfo::{CpuRefreshKind, MemoryRefreshKind, RefreshKind, System};

fn parse_abs_env_path(val: &str) -> Option<PathBuf> {
    if val.is_empty() {
        return None;
    }
    let p = PathBuf::from(val);
    if p.is_absolute() { Some(p) } else { None }
}

fn abs_env_dir(var: &str) -> Option<PathBuf> {
    let val = std::env::var(var).ok()?;
    parse_abs_env_path(&val)
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn discover_cluster_config_candidates(
    appdata: Option<&str>,
    xdg: Option<&str>,
    home: Option<&str>,
    include_etc: bool,
) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    #[cfg(windows)]
    {
        let _ = (xdg, home, include_etc);
        if let Some(app) = appdata.and_then(parse_abs_env_path) {
            candidates.push(app.join("crushgrid").join("cluster.conf"));
        }
    }
    #[cfg(not(windows))]
    {
        let _ = appdata;
        if let Some(xdg_dir) = xdg.and_then(parse_abs_env_path) {
            candidates.push(xdg_dir.join("crushgrid").join("cluster.conf"));
        }
        if let Some(home_dir) = home.and_then(parse_abs_env_path) {
            candidates.push(
                home_dir
                    .join(".config")
                    .join("crushgrid")
                    .join("cluster.conf"),
            );
        }
        if include_etc {
            candidates.push(PathBuf::from("/etc/crushgrid/cluster.conf"));
        }
        if let Some(home_dir) = home.and_then(parse_abs_env_path) {
            candidates.push(
                home_dir
                    .join(".config")
                    .join("squiz-archive")
                    .join("cluster.conf"),
            );
        }
    }
    candidates
}

/// Automatically locate a saved user/system `cluster.conf` if the user did not pass `--cluster`, `--node`, or `--local`.
/// Deliberately skips CWD `./cluster.conf` and ignores relative env paths (per XDG spec / CWE-426).
/// Search order:
/// 1. `$XDG_CONFIG_HOME/crushgrid/cluster.conf` (Unix)
/// 2. `~/.config/crushgrid/cluster.conf` (Unix) / `%APPDATA%\crushgrid\cluster.conf` (Windows)
/// 3. `/etc/crushgrid/cluster.conf` (Unix)
/// 4. `~/.config/squiz-archive/cluster.conf` (Unix legacy fallback)
pub fn discover_default_cluster_config() -> Option<PathBuf> {
    let appdata = std::env::var("APPDATA").ok();
    let xdg = std::env::var("XDG_CONFIG_HOME").ok();
    let home = std::env::var("HOME").ok();
    discover_cluster_config_candidates(appdata.as_deref(), xdg.as_deref(), home.as_deref(), true)
        .into_iter()
        .find(|p| p.is_file())
}

pub fn default_user_config_path() -> PathBuf {
    #[cfg(windows)]
    if let Some(appdata) = abs_env_dir("APPDATA") {
        return appdata.join("crushgrid").join("cluster.conf");
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = abs_env_dir("XDG_CONFIG_HOME") {
            return xdg.join("crushgrid").join("cluster.conf");
        }
        if let Some(home) = abs_env_dir("HOME") {
            return home.join(".config").join("crushgrid").join("cluster.conf");
        }
    }
    PathBuf::from("cluster.conf")
}

/// Shared automatic coordinator RAM ceiling in MiB: 1/3 of available RAM, clamped cleanly to [256 MiB, 4096 MiB]
/// and bounded so converting to bytes never overflows `usize` on 32-bit targets.
pub(crate) fn auto_mem_limit_mb_for(avail_mem_mb: u32) -> usize {
    let max_mb = (usize::MAX / (1024 * 1024)).min(4096);
    let min_mb = 256usize.min(max_mb);
    ((avail_mem_mb / 3) as usize).clamp(min_mb, max_mb)
}

/// Device-aware default RAM ceiling: 1/3 of available RAM, clamped cleanly to [256 MiB, 4 GiB].
pub fn auto_mem_limit_bytes() -> usize {
    let info = probe_local_system();
    auto_mem_limit_mb_for(info.avail_mem_mb) * 1024 * 1024
}

#[cfg(all(not(windows), not(unix)))]
struct RemoveOnAbort(Option<PathBuf>);
#[cfg(all(not(windows), not(unix)))]
impl Drop for RemoveOnAbort {
    fn drop(&mut self) {
        if let Some(ref p) = self.0 {
            let _ = fs::remove_file(p);
        }
    }
}

pub(crate) fn format_shell_path(path: &Path, powershell: bool) -> String {
    if powershell {
        let s = path.to_string_lossy();
        return crate::nl::format_powershell_arg(s.as_ref());
    }
    if let Some(s) = path.to_str() {
        return crate::nl::format_resolved_command(&[s.to_string()]);
    }
    #[cfg(unix)]
    {
        use std::fmt::Write as _;
        use std::os::unix::ffi::OsStrExt;
        let mut out = String::from("$'");
        for &b in path.as_os_str().as_bytes() {
            match b {
                b'\\' => out.push_str("\\\\"),
                b'\'' => out.push_str("\\'"),
                0x20..=0x7E => out.push(b as char),
                _ => {
                    let _ = write!(&mut out, "\\x{:02x}", b);
                }
            }
        }
        out.push('\'');
        out
    }
    #[cfg(not(unix))]
    {
        let s = path.to_string_lossy();
        crate::nl::format_resolved_command(&[s.into_owned()])
    }
}

#[cfg(any(windows, test))]
pub(crate) fn parse_whoami_user_sid(csv_line: &str) -> Result<String> {
    let trimmed = csv_line.trim();
    let (_, raw_sid) = trimmed
        .rsplit_once(',')
        .context("unexpected `whoami /user /fo csv /nh` output")?;
    let sid = raw_sid.trim().trim_matches('"').trim();
    if !sid.starts_with("S-1-")
        || sid.len() > 128
        || !sid
            .chars()
            .all(|c| c.is_ascii_digit() || c == 'S' || c == '-')
    {
        bail!("invalid Windows user SID '{}'", sid);
    }
    Ok(sid.to_string())
}

#[cfg(windows)]
fn windows_system_binary(exe_name: &str) -> Result<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    }
    let mut buf = [0u16; 32768];
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    if len == 0 || (len as usize) >= buf.len() {
        bail!("failed resolving Windows system directory for {}", exe_name);
    }
    let sys_dir = PathBuf::from(std::ffi::OsString::from_wide(&buf[..len as usize]));
    Ok(sys_dir.join(exe_name))
}

#[cfg(windows)]
pub(crate) fn current_windows_user_sid() -> Result<String> {
    let whoami = windows_system_binary("whoami.exe")?;
    let out = std::process::Command::new(&whoami)
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .context("failed querying current Windows user SID via `whoami`")?;
    if !out.status.success() {
        bail!("`whoami /user` exited with status {}", out.status);
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text
        .lines()
        .find(|l| !l.trim().is_empty())
        .context("empty output from `whoami /user`")?;
    parse_whoami_user_sid(line)
}

#[cfg(windows)]
pub(crate) fn restrict_windows_private_dir(dir: &Path) -> Result<()> {
    let sid = current_windows_user_sid()
        .context("cannot guarantee restrictive ACL on Windows without user SID")?;
    let icacls = windows_system_binary("icacls.exe")?;
    let user_grant = format!("*{}:(OI)(CI)F", sid);
    let acl_dir = std::process::Command::new(&icacls)
        .arg(dir)
        .args([
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
            &user_grant,
        ])
        .output()
        .context("failed running `icacls` to secure private directory")?;
    if !acl_dir.status.success() {
        bail!(
            "refusing to use directory {} because `icacls` could not restrict its ACL: {}",
            dir.display(),
            String::from_utf8_lossy(&acl_dir.stderr).trim()
        );
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn win_handle_identity(file: &fs::File) -> io::Result<(u32, u32, u32, u32)> {
    crate::archiver::win_handle_identity(file)
}

#[cfg(windows)]
pub(crate) fn win_final_path_by_handle(file: &fs::File) -> Result<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::AsRawHandle;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetFinalPathNameByHandleW(
            handle: *mut std::ffi::c_void,
            lpsz_file_path: *mut u16,
            cch_file_path: u32,
            dw_flags: u32,
        ) -> u32;
    }
    const FILE_NAME_NORMALIZED: u32 = 0x0;
    let mut buf = vec![0u16; 1024];
    loop {
        let len = unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                FILE_NAME_NORMALIZED,
            )
        };
        if len == 0 {
            return Err(io::Error::last_os_error())
                .context("GetFinalPathNameByHandleW failed while verifying staged path");
        }
        let len_usize = len as usize;
        if len_usize < buf.len() {
            return Ok(PathBuf::from(std::ffi::OsString::from_wide(
                &buf[..len_usize],
            )));
        }
        if len_usize > 65536 {
            bail!("staged Windows path exceeds safe length limit");
        }
        buf.resize(len_usize + 1, 0);
    }
}

#[cfg(windows)]
pub(crate) fn win_extended_path(path: &Path) -> io::Result<PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    let abs = std::path::absolute(path)?;
    let wide: Vec<u16> = abs.as_os_str().encode_wide().collect();
    // Already extended-length (`\\?\`) or device (`\\.\`) prefixed
    if wide.len() >= 4
        && wide[0] == b'\\' as u16
        && wide[1] == b'\\' as u16
        && (wide[2] == b'?' as u16 || wide[2] == b'.' as u16)
        && wide[3] == b'\\' as u16
    {
        return Ok(abs);
    }
    // UNC path (`\\server\share\...`) -> `\\?\UNC\server\share\...`
    if wide.len() >= 2 && wide[0] == b'\\' as u16 && wide[1] == b'\\' as u16 {
        let mut out: Vec<u16> = r"\\?\UNC\".encode_utf16().collect();
        out.extend_from_slice(&wide[2..]);
        return Ok(PathBuf::from(OsString::from_wide(&out)));
    }
    let mut out: Vec<u16> = r"\\?\".encode_utf16().collect();
    out.extend_from_slice(&wide);
    Ok(PathBuf::from(OsString::from_wide(&out)))
}

#[cfg(windows)]
fn open_win_dir_verify_share_delete(path: &Path) -> io::Result<fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const FILE_SHARE_DELETE: u32 = 0x0000_0004;
    let ext = win_extended_path(path)?;
    // Compatible with the caller's live DELETE-access pinned handle (which itself omits FILE_SHARE_DELETE
    // so external principals still cannot obtain DELETE/rename access while the scratch directory is pinned).
    fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&ext)
}

#[cfg(windows)]
pub(crate) fn open_win_dir_pinned(path: &Path) -> io::Result<fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    let ext = win_extended_path(path)?;
    // Omit FILE_SHARE_DELETE so no other principal can delete or rename the staging directory while pinned.
    fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&ext)
}

/// Pin a Windows output parent directory when the caller ALREADY holds an exclusive
/// `DELETE`-access handle omitting `FILE_SHARE_DELETE` (such as `BenchScratchCleanup`
/// from `create_pinned_bench_scratch_dir`).
///
/// Effect on scratch-directory protection:
/// - Including `FILE_SHARE_DELETE` on this secondary read-only handle avoids
///   `ERROR_SHARING_VIOLATION` against the live `BenchScratchCleanup` handle (which
///   requests `DELETE` access while omitting `FILE_SHARE_DELETE`).
/// - External principals STILL cannot delete or rename the scratch directory while
///   `BenchScratchCleanup` is alive, because `BenchScratchCleanup`'s handle itself
///   omits `FILE_SHARE_DELETE` and the scratch directory has a protected owner-only DACL.
/// - Callers MUST immediately verify the opened handle identity matches the expected
///   pinned scratch directory ID before staging or publishing any files.
#[cfg(windows)]
pub(crate) fn open_win_dir_pinned_share_delete(path: &Path) -> io::Result<fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const FILE_SHARE_DELETE: u32 = 0x0000_0004;
    let ext = win_extended_path(path)?;
    fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&ext)
}

#[cfg(windows)]
fn move_file_no_replace_win(src: &Path, dst: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn MoveFileExW(existing: *const u16, new: *const u16, flags: u32) -> i32;
    }
    let ext_src = win_extended_path(src)?;
    let ext_dst = win_extended_path(dst)?;
    let mut src_w: Vec<u16> = ext_src.as_os_str().encode_wide().collect();
    src_w.push(0);
    let mut dst_w: Vec<u16> = ext_dst.as_os_str().encode_wide().collect();
    dst_w.push(0);
    // dwFlags = 0: fails atomically if dst already exists
    let ok = unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), 0) };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(windows)]
struct WinLocalMemGuard(*mut std::ffi::c_void);
#[cfg(windows)]
impl Drop for WinLocalMemGuard {
    fn drop(&mut self) {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn LocalFree(hmem: *mut std::ffi::c_void) -> *mut std::ffi::c_void;
        }
        if !self.0.is_null() {
            unsafe {
                let _ = LocalFree(self.0);
            }
        }
    }
}

#[cfg(windows)]
#[repr(C)]
struct WinSecurityAttributes {
    n_length: u32,
    lp_security_descriptor: *mut std::ffi::c_void,
    b_inherit_handle: i32,
}

#[cfg(windows)]
fn sddl_to_security_descriptor(sddl: &str) -> Result<WinLocalMemGuard> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_sd: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut std::ffi::c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
    }
    const SDDL_REVISION_1: u32 = 1;
    let mut sddl_w: Vec<u16> = std::ffi::OsStr::new(sddl).encode_wide().collect();
    sddl_w.push(0);
    let mut sd: *mut std::ffi::c_void = std::ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err(io::Error::last_os_error())
            .context("ConvertStringSecurityDescriptorToSecurityDescriptorW failed");
    }
    Ok(WinLocalMemGuard(sd))
}

#[cfg(windows)]
pub(crate) fn create_win_private_dir(path: &Path, user_sid: &str) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateDirectoryW(
            lp_path_name: *const u16,
            lp_security_attributes: *const WinSecurityAttributes,
        ) -> i32;
    }
    let sddl = format!(
        "O:{}D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{})",
        user_sid, user_sid
    );
    let sd_guard = sddl_to_security_descriptor(&sddl).map_err(io::Error::other)?;
    let sa = WinSecurityAttributes {
        n_length: std::mem::size_of::<WinSecurityAttributes>() as u32,
        lp_security_descriptor: sd_guard.0,
        b_inherit_handle: 0,
    };
    let ext_path = win_extended_path(path)?;
    let mut path_w: Vec<u16> = ext_path.as_os_str().encode_wide().collect();
    path_w.push(0);
    let ok = unsafe { CreateDirectoryW(path_w.as_ptr(), &sa) };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(windows)]
fn create_win_private_new_file(path: &Path, user_sid: &str) -> io::Result<fs::File> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *const WinSecurityAttributes,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: *mut std::ffi::c_void,
        ) -> *mut std::ffi::c_void;
    }
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const READ_CONTROL: u32 = 0x0002_0000;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const CREATE_NEW: u32 = 1;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const INVALID_HANDLE_VALUE: *mut std::ffi::c_void = -1isize as *mut std::ffi::c_void;

    let sddl = format!(
        "O:{}D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{})",
        user_sid, user_sid
    );
    let sd_guard = sddl_to_security_descriptor(&sddl).map_err(io::Error::other)?;
    let sa = WinSecurityAttributes {
        n_length: std::mem::size_of::<WinSecurityAttributes>() as u32,
        lp_security_descriptor: sd_guard.0,
        b_inherit_handle: 0,
    };
    let ext_path = win_extended_path(path)?;
    let mut path_w: Vec<u16> = ext_path.as_os_str().encode_wide().collect();
    path_w.push(0);
    // Omit FILE_SHARE_DELETE so no other principal can delete or rename the file while pinned.
    let handle = unsafe {
        CreateFileW(
            path_w.as_ptr(),
            GENERIC_WRITE | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &sa,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { fs::File::from_raw_handle(handle) })
    }
}

#[cfg(windows)]
pub(crate) fn verify_win_handle_private_dacl(
    file: &fs::File,
    user_sid: &str,
    label: &str,
) -> Result<()> {
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::AsRawHandle;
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
    #[repr(C)]
    struct AccessAllowedAce {
        header: AceHeader,
        mask: u32,
        sid_start: u32,
    }
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn GetSecurityInfo(
            handle: *mut std::ffi::c_void,
            object_type: u32,
            security_info: u32,
            ppsid_owner: *mut *mut std::ffi::c_void,
            ppsid_group: *mut *mut std::ffi::c_void,
            pp_dacl: *mut *mut std::ffi::c_void,
            pp_sacl: *mut *mut std::ffi::c_void,
            pp_sd: *mut *mut std::ffi::c_void,
        ) -> u32;
        fn GetSecurityDescriptorControl(
            sd: *const std::ffi::c_void,
            p_control: *mut u16,
            lpdw_revision: *mut u32,
        ) -> i32;
        fn GetAclInformation(
            p_acl: *mut std::ffi::c_void,
            p_acl_information: *mut std::ffi::c_void,
            n_acl_information_length: u32,
            dw_acl_information_class: u32,
        ) -> i32;
        fn GetAce(
            p_acl: *mut std::ffi::c_void,
            dw_ace_index: u32,
            p_ace: *mut *mut std::ffi::c_void,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut std::ffi::c_void, string_sid: *mut *mut u16) -> i32;
    }
    const SE_FILE_OBJECT: u32 = 1;
    const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const SE_DACL_PRESENT: u16 = 0x0004;
    const SE_DACL_PROTECTED: u16 = 0x1000;
    const ACL_SIZE_INFORMATION_CLASS: u32 = 2;
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;

    let sid_ptr_to_string = |sid_ptr: *mut std::ffi::c_void, what: &str| -> Result<String> {
        let mut sid_w_ptr: *mut u16 = std::ptr::null_mut();
        if unsafe { ConvertSidToStringSidW(sid_ptr, &mut sid_w_ptr) } == 0 || sid_w_ptr.is_null() {
            return Err(io::Error::last_os_error()).with_context(|| {
                format!("ConvertSidToStringSidW failed for {} on {}", what, label)
            });
        }
        let _sid_guard = WinLocalMemGuard(sid_w_ptr as *mut std::ffi::c_void);
        let mut len = 0usize;
        while unsafe { *sid_w_ptr.add(len) } != 0 {
            len += 1;
            if len > 256 {
                bail!(
                    "invalid SID string length while verifying {} on {}",
                    what,
                    label
                );
            }
        }
        let slice = unsafe { std::slice::from_raw_parts(sid_w_ptr, len) };
        Ok(std::ffi::OsString::from_wide(slice)
            .to_string_lossy()
            .into_owned())
    };

    let mut owner_sid_ptr: *mut std::ffi::c_void = std::ptr::null_mut();
    let mut dacl: *mut std::ffi::c_void = std::ptr::null_mut();
    let mut sd: *mut std::ffi::c_void = std::ptr::null_mut();
    let status = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner_sid_ptr,
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if status != 0 || sd.is_null() {
        bail!(
            "GetSecurityInfo failed verifying owner/DACL on {} (win32 error {})",
            label,
            status
        );
    }
    let _sd_guard = WinLocalMemGuard(sd);
    if owner_sid_ptr.is_null() {
        bail!(
            "refusing to use {}: missing owner SID on pinned handle",
            label
        );
    }
    let owner_sid = sid_ptr_to_string(owner_sid_ptr, "owner")?;
    if !owner_sid.eq_ignore_ascii_case(user_sid) {
        bail!(
            "refusing to use {}: pinned handle owner SID '{}' does not match current user '{}'",
            label,
            owner_sid,
            user_sid
        );
    }

    let mut control: u16 = 0;
    let mut revision: u32 = 0;
    if unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut revision) } == 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("GetSecurityDescriptorControl failed on {}", label));
    }
    if (control & SE_DACL_PRESENT) == 0 || (control & SE_DACL_PROTECTED) == 0 || dacl.is_null() {
        bail!(
            "refusing to use {}: lacks a protected explicit DACL (control=0x{:04x})",
            label,
            control
        );
    }

    let mut size_info = AclSizeInformation {
        ace_count: 0,
        acl_bytes_in_use: 0,
        acl_bytes_free: 0,
    };
    if unsafe {
        GetAclInformation(
            dacl,
            &mut size_info as *mut AclSizeInformation as *mut std::ffi::c_void,
            std::mem::size_of::<AclSizeInformation>() as u32,
            ACL_SIZE_INFORMATION_CLASS,
        )
    } == 0
    {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("GetAclInformation failed on {}", label));
    }
    if size_info.ace_count == 0 {
        bail!("refusing to use {}: has an empty DACL", label);
    }

    let mut saw_user_ace = false;
    for idx in 0..size_info.ace_count {
        let mut ace_ptr: *mut std::ffi::c_void = std::ptr::null_mut();
        if unsafe { GetAce(dacl, idx, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("GetAce({}) failed on {}", idx, label));
        }
        let hdr = unsafe { &*(ace_ptr as *const AceHeader) };
        if hdr.ace_type != ACCESS_ALLOWED_ACE_TYPE {
            bail!(
                "refusing to use {}: has unexpected ACE type {}",
                label,
                hdr.ace_type
            );
        }
        let sid_ptr = unsafe {
            let ace = ace_ptr as *mut AccessAllowedAce;
            std::ptr::addr_of_mut!((*ace).sid_start) as *mut std::ffi::c_void
        };
        let ace_sid = sid_ptr_to_string(sid_ptr, "DACL ACE")?;
        if ace_sid.eq_ignore_ascii_case(user_sid) {
            saw_user_ace = true;
        } else if !ace_sid.eq_ignore_ascii_case("S-1-5-18")
            && !ace_sid.eq_ignore_ascii_case("S-1-5-32-544")
        {
            bail!(
                "refusing to use {}: DACL admits unexpected principal '{}'",
                label,
                ace_sid
            );
        }
    }
    if !saw_user_ace {
        bail!(
            "refusing to use {}: DACL does not grant current user '{}'",
            label,
            user_sid
        );
    }
    Ok(())
}

pub(crate) fn write_private_file_atomic(
    out_path: &Path,
    contents: &[u8],
    force: bool,
) -> Result<()> {
    use rand::RngCore;

    let ends_with_dir_sep = {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let raw = out_path.as_os_str().as_bytes();
            raw == b"."
                || raw == b".."
                || raw.ends_with(b"/")
                || raw.ends_with(b"/.")
                || raw.ends_with(b"/..")
        }
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            let wide: Vec<u16> = out_path.as_os_str().encode_wide().collect();
            let is_sep = |u: u16| u == b'/' as u16 || u == b'\\' as u16;
            let dot = b'.' as u16;
            wide == [dot]
                || wide == [dot, dot]
                || wide.last().copied().is_some_and(is_sep)
                || (wide.len() >= 2 && is_sep(wide[wide.len() - 2]) && wide[wide.len() - 1] == dot)
                || (wide.len() >= 3
                    && is_sep(wide[wide.len() - 3])
                    && wide[wide.len() - 2] == dot
                    && wide[wide.len() - 1] == dot)
        }
    };
    if ends_with_dir_sep {
        bail!(
            "config output path '{}' ends with a directory separator or dot component; specify a file path instead",
            out_path.display()
        );
    }

    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        #[cfg(windows)]
        {
            let ext_parent_dir = win_extended_path(parent)?;
            fs::create_dir_all(&ext_parent_dir)?;
        }
        #[cfg(not(windows))]
        fs::create_dir_all(parent)?;
    }

    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let random_hex = || -> String {
        let mut rnd = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut rnd);
        let mut suffix = String::with_capacity(16);
        for b in rnd {
            use std::fmt::Write as _;
            let _ = write!(&mut suffix, "{:02x}", b);
        }
        suffix
    };

    #[cfg(windows)]
    {
        let ext_out_path = win_extended_path(out_path).with_context(|| {
            format!(
                "failed resolving extended config path {}",
                out_path.display()
            )
        })?;
        let ext_parent = win_extended_path(parent).with_context(|| {
            format!("failed resolving extended parent path {}", parent.display())
        })?;
        if !force && ext_out_path.exists() {
            bail!(
                "config already exists at {} (pass --force to overwrite)",
                out_path.display()
            );
        }
        struct RemoveDirOnDrop(Option<PathBuf>);
        impl Drop for RemoveDirOnDrop {
            fn drop(&mut self) {
                if let Some(ref d) = self.0 {
                    let _ = fs::remove_dir_all(d);
                }
            }
        }
        let sid = current_windows_user_sid()
            .context("cannot guarantee restrictive ACL on Windows without user SID")?;
        let mut stage_dir_opt: Option<PathBuf> = None;
        for _ in 0..8 {
            let cand = ext_parent.join(format!(
                ".cluster.conf.stage.{}.{}",
                std::process::id(),
                random_hex()
            ));
            match create_win_private_dir(&cand, &sid) {
                Ok(()) => {
                    stage_dir_opt = Some(cand);
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!("failed creating private staging dir {}", cand.display())
                    });
                }
            }
        }
        let stage_dir = stage_dir_opt.context("failed allocating unique staging config dir")?;
        let mut _dir_guard = RemoveDirOnDrop(None);

        // Pin the staging directory handle WITHOUT FILE_SHARE_DELETE so it cannot be deleted/swapped,
        // confirm it is a real non-reparse directory, and verify directly on the pinned handle that its
        // owner SID matches the current user and its protected DACL admits ONLY SYSTEM, Administrators,
        // and the current user SID BEFORE arming cleanup or writing secret bytes.
        // Declared AFTER `_dir_guard` so the handle always closes before `_dir_guard` removes `stage_dir`.
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        let stage_dir_handle = open_win_dir_pinned(&stage_dir)
            .with_context(|| format!("failed pinning staging dir {}", stage_dir.display()))?;
        let (stage_attrs, _stage_vol, _stage_hi, _stage_lo) =
            win_handle_identity(&stage_dir_handle).with_context(|| {
                format!(
                    "failed querying identity of staging dir {}",
                    stage_dir.display()
                )
            })?;
        if (stage_attrs & FILE_ATTRIBUTE_DIRECTORY) == 0
            || (stage_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        {
            bail!(
                "refusing to use staging dir {}: unexpected file attributes (not a real directory)",
                stage_dir.display()
            );
        }
        verify_win_handle_private_dacl(&stage_dir_handle, &sid, "staging directory")?;
        let verified_stage_dir = win_final_path_by_handle(&stage_dir_handle)?;
        _dir_guard.0 = Some(verified_stage_dir.clone());

        // Create `cluster.conf` directly with a protected private DACL admitting ONLY the 3 named SIDs
        // (and without FILE_SHARE_DELETE), then verify handle attributes, parent identity, and DACL
        // BEFORE writing any secret token bytes.
        let tmp_path = verified_stage_dir.join("cluster.conf");
        let mut file = create_win_private_new_file(&tmp_path, &sid).with_context(|| {
            format!(
                "failed creating private staged config {}",
                tmp_path.display()
            )
        })?;
        let (file_attrs, _file_vol, _file_hi, _file_lo) = win_handle_identity(&file)?;
        if (file_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            bail!(
                "refusing to write secret config to reparse point {}",
                tmp_path.display()
            );
        }
        let file_final_path = win_final_path_by_handle(&file)?;
        if file_final_path.parent() != Some(verified_stage_dir.as_path()) {
            bail!(
                "refusing to write secret config: created file parent does not match restricted staging directory"
            );
        }
        verify_win_handle_private_dacl(&file, &sid, "staged cluster config")?;

        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);

        // Publish from the pinned, ACL-verified staging directory while `stage_dir_handle` remains held.
        if force {
            fs::rename(&file_final_path, &ext_out_path)
                .with_context(|| format!("failed replacing {}", out_path.display()))?;
        } else {
            move_file_no_replace_win(&file_final_path, &ext_out_path)
                .with_context(|| format!("failed creating {}", out_path.display()))?;
        }
        drop(stage_dir_handle);
        Ok(())
    }

    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::{AsRawFd, FromRawFd};

        let out_name = out_path
            .file_name()
            .context("config output path has no file name")?;
        let c_out_name = std::ffi::CString::new(out_name.as_bytes())
            .context("config output file name contains NUL byte")?;
        let c_parent = std::ffi::CString::new(parent.as_os_str().as_bytes())
            .context("config parent directory contains NUL byte")?;
        let pfd = unsafe {
            libc::open(
                c_parent.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if pfd < 0 {
            return Err(io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed opening config parent directory {}",
                    parent.display()
                )
            });
        }
        let parent_dir = unsafe { fs::File::from_raw_fd(pfd) };
        crate::archiver::unix_verify_dir_controlled_by_caller(
            parent_dir.as_raw_fd(),
            &out_path.display().to_string(),
        )?;

        struct UnlinkAtOnAbort<'a> {
            parent_dir: &'a fs::File,
            name: Option<std::ffi::CString>,
        }
        impl Drop for UnlinkAtOnAbort<'_> {
            fn drop(&mut self) {
                if let Some(ref c_name) = self.name {
                    let _ =
                        unsafe { libc::unlinkat(self.parent_dir.as_raw_fd(), c_name.as_ptr(), 0) };
                }
            }
        }

        // Perform staging (`openat`), publication (`renameat`/`linkat`), and cleanup (`unlinkat`)
        // exclusively through the verified directory descriptor `parent_dir` so ancestor renames
        // cannot redirect publication after verification.
        let mut stage_opt: Option<(std::ffi::CString, fs::File)> = None;
        for _ in 0..8 {
            let tmp_name = format!(".cluster.conf.tmp.{}.{}", std::process::id(), random_hex());
            let c_tmp_name = std::ffi::CString::new(tmp_name.as_bytes())
                .context("staged config name contains NUL byte")?;
            let fd = unsafe {
                libc::openat(
                    parent_dir.as_raw_fd(),
                    c_tmp_name.as_ptr(),
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    0o600 as libc::c_uint,
                )
            };
            if fd >= 0 {
                stage_opt = Some((c_tmp_name, unsafe { fs::File::from_raw_fd(fd) }));
                break;
            }
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::AlreadyExists {
                continue;
            }
            return Err(e)
                .with_context(|| format!("failed staging {} in {}", tmp_name, parent.display()));
        }
        let (c_tmp_name, mut file) =
            stage_opt.context("failed allocating unique staging config path")?;
        let mut guard = UnlinkAtOnAbort {
            parent_dir: &parent_dir,
            name: Some(c_tmp_name.clone()),
        };
        if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } != 0 {
            return Err(io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed setting 0600 permissions on staged config in {}",
                    parent.display()
                )
            });
        }
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(file.as_raw_fd(), &mut st) } != 0 {
            return Err(io::Error::last_os_error()).with_context(|| {
                format!(
                    "failed verifying 0600 permissions on staged config in {}",
                    parent.display()
                )
            });
        }
        if (u32::from(st.st_mode as u16) & 0o7777) != 0o600 {
            bail!(
                "refusing to write secret config with unexpected mode {:o}",
                u32::from(st.st_mode as u16) & 0o7777
            );
        }
        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);
        if force {
            if unsafe {
                libc::renameat(
                    parent_dir.as_raw_fd(),
                    c_tmp_name.as_ptr(),
                    parent_dir.as_raw_fd(),
                    c_out_name.as_ptr(),
                )
            } != 0
            {
                return Err(io::Error::last_os_error())
                    .with_context(|| format!("failed replacing {}", out_path.display()));
            }
            guard.name = None;
        } else {
            if unsafe {
                libc::linkat(
                    parent_dir.as_raw_fd(),
                    c_tmp_name.as_ptr(),
                    parent_dir.as_raw_fd(),
                    c_out_name.as_ptr(),
                    0,
                )
            } != 0
            {
                return Err(io::Error::last_os_error())
                    .with_context(|| format!("failed creating {}", out_path.display()));
            }
            // Keep UnlinkAtOnAbort active so the staging name is unlinked through `parent_dir` while `out_name` stays intact.
        }
        Ok(())
    }

    #[cfg(all(not(windows), not(unix)))]
    {
        let mut stage_opt: Option<(PathBuf, fs::File)> = None;
        for _ in 0..8 {
            let cand = parent.join(format!(
                ".cluster.conf.tmp.{}.{}",
                std::process::id(),
                random_hex()
            ));
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&cand)
            {
                Ok(f) => {
                    stage_opt = Some((cand, f));
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(e).with_context(|| format!("failed staging {}", cand.display()));
                }
            }
        }
        let (tmp_path, mut file) =
            stage_opt.context("failed allocating unique staging config path")?;
        let mut guard = RemoveOnAbort(Some(tmp_path.clone()));
        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);
        if force {
            fs::rename(&tmp_path, out_path)
                .with_context(|| format!("failed replacing {}", out_path.display()))?;
            guard.0 = None;
        } else {
            fs::hard_link(&tmp_path, out_path)
                .with_context(|| format!("failed creating {}", out_path.display()))?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum RemoteBindFamily {
    Ipv4,
    Ipv6,
    Hostname,
}

pub(crate) fn classify_remote_bind_host(host_part: &str) -> RemoteBindFamily {
    if host_part.starts_with('[') && host_part.ends_with(']') {
        return RemoteBindFamily::Ipv6;
    }
    if host_part.parse::<std::net::Ipv4Addr>().is_ok() {
        return RemoteBindFamily::Ipv4;
    }
    if host_part.parse::<std::net::Ipv6Addr>().is_ok() {
        return RemoteBindFamily::Ipv6;
    }
    RemoteBindFamily::Hostname
}

pub(crate) fn read_bounded_peer_line<R: io::BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<String> {
    use std::io::{BufRead as _, Read as _};
    let mut raw = Vec::new();
    reader
        .take((max_bytes + 1) as u64)
        .read_until(b'\n', &mut raw)
        .context("failed reading remote peer list from stdin")?;
    let exceeds =
        raw.len() > max_bytes && !(raw.len() == max_bytes + 1 && raw.last() == Some(&b'\n'));
    if exceeds {
        bail!(
            "remote peer list input exceeds maximum allowed size ({} bytes); reduce remote peer list",
            max_bytes
        );
    }
    String::from_utf8(raw).context("remote peer list input is not valid UTF-8")
}

/// Interactive or non-interactive cluster setup wizard (`crushgrid init`).
/// Creates the config file atomically with `0600` permissions on Unix and refuses to overwrite without `--force`.
pub fn run_init_wizard(
    output: Option<&Path>,
    remote_nodes: Option<&[String]>,
    security: &str,
    force: bool,
) -> Result<()> {
    use rand::RngCore;
    let sec_mode = SecurityMode::from_str(security)?;
    let info = probe_local_system();
    let out_path = output
        .map(|p| p.to_path_buf())
        .unwrap_or_else(default_user_config_path);

    let existed_before = out_path.exists();
    if existed_before && !force {
        bail!(
            "config already exists at {} (pass --force to overwrite)",
            out_path.display()
        );
    }

    let mut key_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key_bytes);
    let mut token = String::with_capacity(64);
    for b in key_bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut token, "{:02x}", b);
    }

    let peers: Vec<String> = match remote_nodes {
        Some(list) => list.to_vec(),
        None => {
            println!("crushgrid cluster setup wizard");
            println!(
                "Local host detected: {} ({}) | {} threads | {} MiB available RAM\n",
                info.hostname, info.os_arch, info.total_threads, info.avail_mem_mb
            );
            print!(
                "Enter remote worker addresses (comma-separated, e.g. 192.168.1.40:7878,100.64.0.10:7878) or Enter for local-only: "
            );
            io::stdout().flush()?;
            let line = read_bounded_peer_line(&mut io::stdin().lock(), MAX_CLUSTER_CONFIG_BYTES)?;
            line.trim()
                .split(',')
                .map(|p| p.trim())
                .filter(|p| !p.is_empty())
                .map(|p| p.to_string())
                .collect()
        }
    };

    let mem_mb = auto_mem_limit_mb_for(info.avail_mem_mb);
    let mem_str = format!("{}M", mem_mb);
    let mut conf = String::new();
    conf.push_str("# Generated by `crushgrid init`\n");
    conf.push_str("# crushgrid-config-format: 2\n");
    conf.push_str(&format!("token = {}\n", token));
    conf.push_str(&format!("security = {}\n", security));
    conf.push_str("wire_codec = auto\n");
    conf.push_str(&format!("mem_limit = {}\n", mem_str));
    conf.push_str("streams = 2\n\n");
    conf.push_str(&format!("node = local:threads=auto,mem={}\n", mem_str));
    let mut remote_binds: Vec<(RemoteBindFamily, String)> = Vec::new();
    let mut seen_remote_binds: std::collections::HashSet<(RemoteBindFamily, String)> =
        std::collections::HashSet::new();
    for p in &peers {
        // Validate spec and serialize canonical single-line form from `parsed` (prevents multi-line injections in `p`).
        let mut parsed = NodeSpec::parse(p)?;
        if parsed.is_local {
            bail!(
                "remote peer list cannot contain '{}' (the local coordinator is configured automatically)",
                p
            );
        }
        if matches!(parsed.threads, ThreadAlloc::Auto) {
            parsed.threads = ThreadAlloc::Max;
        }
        if let Some((host_part, port_part)) = parsed.target.rsplit_once(':') {
            let entry = (classify_remote_bind_host(host_part), port_part.to_string());
            if seen_remote_binds.insert(entry.clone()) {
                remote_binds.push(entry);
            }
        }
        let encoded_node = format_config_value(&parsed.to_config_line());
        let line_len = "node = ".len() + encoded_node.len() + 1;
        if conf.len().saturating_add(line_len) > MAX_CLUSTER_CONFIG_BYTES {
            bail!(
                "generated cluster config exceeds maximum allowed size ({} bytes); reduce remote peer list",
                MAX_CLUSTER_CONFIG_BYTES
            );
        }
        conf.push_str(&format!("node = {}\n", encoded_node));
    }

    if conf.len() > MAX_CLUSTER_CONFIG_BYTES {
        bail!(
            "generated cluster config exceeds maximum allowed size ({} bytes)",
            MAX_CLUSTER_CONFIG_BYTES
        );
    }

    write_private_file_atomic(&out_path, conf.as_bytes(), force)?;

    let auto_discovered_this = output.is_none()
        && discover_default_cluster_config().as_deref() == Some(out_path.as_path());
    let has_env_token =
        std::env::var_os("CRUSHGRID_TOKEN").is_some_and(|v| !v.to_string_lossy().trim().is_empty());
    print!(
        "{}",
        format_init_guidance(
            &out_path,
            &remote_binds,
            sec_mode,
            auto_discovered_this,
            has_env_token,
            cfg!(windows),
            force,
        )
    );
    Ok(())
}

pub(crate) fn format_init_guidance(
    out_path: &Path,
    remote_binds: &[(RemoteBindFamily, String)],
    sec_mode: SecurityMode,
    auto_discovered_this: bool,
    has_env_token: bool,
    is_windows: bool,
    overwrote_existing: bool,
) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "\nWrote cluster config to: {}", out_path.display());
    let _ = writeln!(out, "Token generated via OS CSPRNG (256-bit).");
    if !remote_binds.is_empty() {
        if overwrote_existing {
            let _ = writeln!(
                out,
                "\nNote: --force wrote a new token. Stop any already-running `crushgrid worker` processes on remote hosts and restart them after installing the new token so they can authenticate with this coordinator."
            );
        }
        let mut deduped_binds: Vec<&(RemoteBindFamily, String)> =
            Vec::with_capacity(remote_binds.len());
        let mut seen_binds: std::collections::HashSet<&(RemoteBindFamily, String)> =
            std::collections::HashSet::with_capacity(remote_binds.len());
        for entry in remote_binds {
            if seen_binds.insert(entry) {
                deduped_binds.push(entry);
            }
        }
        let _ = writeln!(
            out,
            "\nCopy `token = ...` from {} securely to each remote worker host and run:",
            out_path.display()
        );
        if is_windows {
            let _ = writeln!(
                out,
                "  $cred = Read-Host -AsSecureString \"CRUSHGRID_TOKEN\""
            );
            let _ = writeln!(
                out,
                "  $env:CRUSHGRID_TOKEN = [System.Net.NetworkCredential]::new(\"\", $cred).Password"
            );
        } else {
            let _ = writeln!(out, "  # Run both commands below in the same Bash session:");
            let _ = writeln!(
                out,
                "  printf 'CRUSHGRID_TOKEN: ' && IFS= read -rs CRUSHGRID_TOKEN && printf '\\n' && export CRUSHGRID_TOKEN"
            );
        }
        let mut saw_hostname = false;
        if sec_mode == SecurityMode::AuthOnly {
            for (family, port) in &deduped_binds {
                let vpn_bind = match family {
                    RemoteBindFamily::Ipv4 => format!("<YOUR_VPN_IP>:{}", port),
                    RemoteBindFamily::Ipv6 => format!("[<YOUR_VPN_IPV6>]:{}", port),
                    RemoteBindFamily::Hostname => {
                        saw_hostname = true;
                        format!("<YOUR_VPN_ADDR>:{}", port)
                    }
                };
                let _ = writeln!(
                    out,
                    "  crushgrid worker --bind {} --max-mem 8G --allow-auth-only",
                    vpn_bind
                );
            }
            if saw_hostname {
                let _ = writeln!(
                    out,
                    "  (For DNS-named workers, bind to the worker's IPv4 or bracketed IPv6 VPN address in the address family the coordinator uses.)"
                );
            }
            let _ = writeln!(
                out,
                "  (Note: --allow-auth-only disables wire payload encryption; bind strictly to your WireGuard/Tailscale VPN interface address, never a wildcard.)"
            );
        } else {
            for (family, port) in &deduped_binds {
                let bind_arg = match family {
                    RemoteBindFamily::Ipv4 => {
                        let raw = format!("0.0.0.0:{}", port);
                        format_shell_path(Path::new(&raw), is_windows)
                    }
                    RemoteBindFamily::Ipv6 => {
                        let raw = format!("[::]:{}", port);
                        format_shell_path(Path::new(&raw), is_windows)
                    }
                    RemoteBindFamily::Hostname => {
                        saw_hostname = true;
                        format!("<BIND_ADDR>:{}", port)
                    }
                };
                let _ = writeln!(out, "  crushgrid worker --bind {} --max-mem 8G", bind_arg);
            }
            if saw_hostname {
                let _ = writeln!(
                    out,
                    "  (For DNS-named workers, replace <BIND_ADDR> with an address in the address family the coordinator uses — e.g. 0.0.0.0 for IPv4 or [::] for IPv6.)"
                );
            }
        }
    }
    if !auto_discovered_this {
        let mut cluster_arg = std::ffi::OsString::from("--cluster=");
        cluster_arg.push(out_path.as_os_str());
        let quoted_cluster_arg = format_shell_path(Path::new(&cluster_arg), is_windows);
        let _ = writeln!(
            out,
            "\nVerify anytime with:\n  crushgrid probe {}",
            quoted_cluster_arg
        );
        let _ = writeln!(
            out,
            "  (Note: `crushgrid doctor` only checks auto-discovered default config paths.)"
        );
    } else {
        let _ = writeln!(
            out,
            "\nVerify anytime with:\n  crushgrid probe\n  crushgrid doctor"
        );
    }
    if has_env_token {
        let clear_cmd = if is_windows {
            "Remove-Item Env:CRUSHGRID_TOKEN"
        } else {
            "unset CRUSHGRID_TOKEN"
        };
        let _ = writeln!(
            out,
            "  Warning: CRUSHGRID_TOKEN is currently set in this coordinator environment and overrides the generated file token (even with --cluster); clear (`{}`) or update it before running the check.",
            clear_cmd
        );
    } else {
        let _ = writeln!(
            out,
            "  (Note: an exported CRUSHGRID_TOKEN in your coordinator environment overrides the generated file token even with --cluster; clear or update it before running the check.)"
        );
    }
    out
}

/// Local hardware, config, and OS network stack diagnostics (`crushgrid doctor`).
pub fn run_doctor() -> Result<()> {
    let info = probe_local_system();
    let auto_mem_mb = auto_mem_limit_bytes() / (1024 * 1024);

    println!("\n=== crushgrid System & Network Doctor ===");
    println!("  Host / OS       : {} ({})", info.hostname, info.os_arch);
    println!(
        "  CPU             : {} ({} threads)",
        info.cpu_brand, info.total_threads
    );
    println!(
        "  Memory          : {} MiB avail / {} MiB total (auto mem-limit: {} MiB)",
        info.avail_mem_mb, info.total_mem_mb, auto_mem_mb
    );

    match discover_default_cluster_config() {
        Some(p) => {
            let status = match load_cluster_file(&p).and_then(|c| {
                validate_cluster_config(&c)?;
                Ok(c)
            }) {
                Ok(c) => format!("valid, {} node(s)", c.nodes.len()),
                Err(e) => format!("INVALID: {}", e),
            };
            println!("  Cluster Config  : {} ({})", p.display(), status);
            #[cfg(unix)]
            if let Ok(meta) = fs::metadata(&p) {
                use std::os::unix::fs::PermissionsExt;
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    println!(
                        "  Security Warn   : {} has mode {:04o}; run `chmod 600 {}`",
                        p.display(),
                        mode,
                        format_shell_path(&p, false)
                    );
                }
            }
        }
        None => println!("  Cluster Config  : none found (run `crushgrid init` to create one)"),
    }

    #[cfg(target_os = "linux")]
    {
        let cc = fs::read_to_string("/proc/sys/net/ipv4/tcp_congestion_control")
            .unwrap_or_else(|_| "unknown".into());
        let rmem = fs::read_to_string("/proc/sys/net/core/rmem_max").unwrap_or_else(|_| "0".into());
        let mtu_probe =
            fs::read_to_string("/proc/sys/net/ipv4/tcp_mtu_probing").unwrap_or_else(|_| "0".into());
        let cc_trim = cc.trim();
        let rmem_val: u64 = rmem.trim().parse().unwrap_or(0);
        let rmem_str = if rmem_val >= 1024 * 1024 {
            format!("{:.1} MiB", rmem_val as f64 / 1048576.0)
        } else {
            format!("{} KiB", rmem_val / 1024)
        };
        println!(
            "  Linux TCP Stack : congestion={} | rmem_max={} | mtu_probing={}",
            cc_trim,
            rmem_str,
            mtu_probe.trim()
        );
        if cc_trim != "bbr" || rmem_val < 8 * 1024 * 1024 {
            println!(
                "  Recommendation  : Run `sudo ./scripts/tune-linux.sh --persist` to enable TCP BBR and 16 MiB autotuning."
            );
        } else {
            println!("  Network Tuning  : OK (BBR + high-BDP buffers active)");
        }
    }

    #[cfg(windows)]
    {
        println!(
            "  Network Tuning  : Run `powershell -ExecutionPolicy Bypass -File .\\scripts\\tune-windows.ps1 -Status` to inspect Windows TCP."
        );
    }

    println!(
        "  Codecs Built-in : zstd (LDM), bzip3 (BWT+CM), ppmd (PPMd7), lzma2, lzma2-bcj (x86), lz4"
    );
    println!(
        "  Security        : Mutual BLAKE3 PSK auth + AES-256-GCM (header AAD, post-auth encrypted caps)"
    );
    println!("=============================================\n");
    Ok(())
}

#[derive(Debug, Default, Clone)]
pub struct ClusterFileConfig {
    pub token: Option<String>,
    pub security: Option<String>,
    pub wire_codec: Option<String>,
    pub mem_limit: Option<String>,
    pub streams: Option<usize>,
    pub nodes: Vec<String>,
}

/// Encode a cluster config value in double quotes, escaping `\` and `"` so values containing
/// `#`, quotes, backslashes, or whitespace round-trip cleanly through `load_cluster_file`.
pub(crate) fn format_config_value(val: &str) -> String {
    let mut out = String::with_capacity(val.len() + 2);
    out.push('"');
    for ch in val.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

/// Strip inline `#` comments outside of single or double quotes.
/// When `escaped_double_quotes` is true (format v2), `\"` and `\\` inside double quotes are treated as escapes;
/// legacy configs without `# crushgrid-config-format: 2` preserve pre-change literal backslash handling.
fn strip_unquoted_comment(line: &str, escaped_double_quotes: bool) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double && escaped_double_quotes => escaped = true,
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return &line[..idx],
            _ => {}
        }
    }
    line
}

/// Decode an optionally single- or double-quoted config value.
/// In format v2 (`escaped_double_quotes == true`), unescapes `\\` and `\"` inside double quotes.
/// In legacy configs (`escaped_double_quotes == false`), preserves literal backslashes inside quotes
/// so pre-existing `cluster.conf` credentials retain their exact effective bytes.
fn parse_config_value(val: &str, escaped_double_quotes: bool) -> Result<String> {
    if !escaped_double_quotes {
        // Legacy unversioned loader applied `trim_matches('"').trim_matches('\'')` to all values
        // (including unmatched opening/trailing quotes and embedded interior quotes), preserving
        // backwards compatibility with pre-existing `cluster.conf` tokens unless format v2 is declared.
        return Ok(val.trim_matches('"').trim_matches('\'').to_string());
    }
    if let Some(rest) = val.strip_prefix('"') {
        let mut out = String::with_capacity(rest.len());
        let mut chars = rest.chars();
        let mut closed = false;
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => bail!("unterminated double-quoted value"),
                }
            } else if ch == '"' {
                closed = true;
                break;
            } else {
                out.push(ch);
            }
        }
        if !closed {
            bail!("unterminated double-quoted value");
        }
        if !chars.as_str().trim().is_empty() {
            bail!("unexpected trailing characters after closing quote");
        }
        Ok(out)
    } else if let Some(rest) = val.strip_prefix('\'') {
        let Some((inner, trailing)) = rest.split_once('\'') else {
            bail!("unterminated single-quoted value");
        };
        if !trailing.trim().is_empty() {
            bail!("unexpected trailing characters after closing quote");
        }
        Ok(inner.to_string())
    } else {
        Ok(val.to_string())
    }
}

pub const MAX_CLUSTER_CONFIG_BYTES: usize = 1024 * 1024;

/// Resolve effective cluster token cleanly, ignoring empty/whitespace-only primary values while keeping significant spaces in nonblank tokens.
pub fn resolve_effective_token(primary: Option<&str>, fallback: Option<&str>) -> String {
    primary
        .filter(|t| !t.trim().is_empty())
        .or_else(|| fallback.filter(|t| !t.trim().is_empty()))
        .unwrap_or_default()
        .to_string()
}

/// Reject empty, short (<8 non-whitespace chars), or shipped sample/placeholder tokens before binding a worker socket or opening remote connections.
pub fn validate_token_security(token: &str) -> Result<()> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        bail!("cluster token cannot be empty or whitespace-only");
    }
    let sig_chars = trimmed.chars().filter(|c| !c.is_whitespace()).count();
    if sig_chars < 8 {
        bail!(
            "cluster token too short ({} chars): must be at least 8 non-whitespace characters to match `crushgrid worker`",
            sig_chars
        );
    }
    let low = token.trim().to_ascii_lowercase();
    if low == "replace_with_your_64_char_hex_token"
        || low.starts_with("replace_with_")
        || low == "<64-hex-char-token>"
        || low == "changeme"
        || low == "your_token_here"
        || (!low.is_empty() && low.chars().all(|c| c == low.chars().next().unwrap()))
    {
        bail!(
            "refusing sample/placeholder cluster token: generate a strong random secret with `crushgrid init`"
        );
    }
    Ok(())
}

/// Validate semantic values in a loaded `ClusterFileConfig` (used by `doctor` and config checks).
pub fn validate_cluster_config_with_env(
    cfg: &ClusterFileConfig,
    env_token: Option<&str>,
) -> Result<()> {
    if let Some(ref s) = cfg.security {
        let _ = SecurityMode::from_str(s)?;
    }
    if let Some(ref w) = cfg.wire_codec {
        let _ = WireCodec::from_str(w)?;
    }
    if let Some(ref m) = cfg.mem_limit {
        let _ = parse_size(m)?;
    }
    let mut has_remote = false;
    let mut local_count = 0usize;
    for node in &cfg.nodes {
        let parsed = NodeSpec::parse(node)?;
        if parsed.is_local {
            local_count += 1;
        } else {
            has_remote = true;
        }
    }
    if local_count > 1 {
        bail!("duplicate 'local' node entries in cluster config; specify at most one local node");
    }
    let eff_token = resolve_effective_token(env_token, cfg.token.as_deref());
    if has_remote {
        if eff_token.is_empty() {
            bail!(
                "missing required `token` for remote node(s) (add `token = ...` to cluster.conf or set CRUSHGRID_TOKEN)"
            );
        }
        validate_token_security(&eff_token)?;
    }
    Ok(())
}

pub fn validate_cluster_config(cfg: &ClusterFileConfig) -> Result<()> {
    let env_token = std::env::var("CRUSHGRID_TOKEN").ok();
    validate_cluster_config_with_env(cfg, env_token.as_deref())
}

/// Load an N-node cluster config file (`cluster.conf`) supporting arbitrary numbers of LAN/Tailscale/Cloud workers.
pub fn load_cluster_file(path: &Path) -> Result<ClusterFileConfig> {
    use std::io::Read as _;

    let mut open_opts = fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(libc::O_NONBLOCK);
    }
    let file = open_opts
        .open(path)
        .with_context(|| format!("failed opening cluster config {}", path.display()))?;
    let meta = file.metadata().with_context(|| {
        format!(
            "failed reading metadata for cluster config {}",
            path.display()
        )
    })?;
    if !meta.is_file() {
        bail!("cluster config '{}' must be a regular file", path.display());
    }
    let mut raw = Vec::new();
    file.take((MAX_CLUSTER_CONFIG_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .with_context(|| format!("failed reading cluster config {}", path.display()))?;
    if raw.len() > MAX_CLUSTER_CONFIG_BYTES {
        bail!(
            "cluster config '{}' exceeds maximum allowed size ({} bytes)",
            path.display(),
            MAX_CLUSTER_CONFIG_BYTES
        );
    }
    let text = String::from_utf8(raw)
        .with_context(|| format!("cluster config '{}' is not valid UTF-8", path.display()))?;
    let escaped_double_quotes = text.lines().any(|l| {
        l.trim()
            .eq_ignore_ascii_case("# crushgrid-config-format: 2")
    });
    let mut cfg = ClusterFileConfig::default();
    for (lineno, raw_line) in text.lines().enumerate() {
        let line = strip_unquoted_comment(raw_line, escaped_double_quotes).trim();
        if line.is_empty() {
            continue;
        }
        let (k, v) = line.split_once('=').with_context(|| {
            format!(
                "invalid syntax in {} line {}: expected key = value",
                path.display(),
                lineno + 1
            )
        })?;
        let key = k.trim().to_ascii_lowercase();
        let val = parse_config_value(v.trim(), escaped_double_quotes)
            .with_context(|| format!("invalid syntax in {} line {}", path.display(), lineno + 1))?;
        match key.as_str() {
            "token" => cfg.token = Some(val),
            "security" => cfg.security = Some(val),
            "wire_codec" | "wire-codec" => cfg.wire_codec = Some(val),
            "mem_limit" | "mem-limit" => cfg.mem_limit = Some(val),
            "streams" => {
                let s: usize = val
                    .parse()
                    .with_context(|| format!("invalid streams on line {}", lineno + 1))?;
                cfg.streams = Some(s.clamp(1, 8));
            }
            "node" => cfg.nodes.push(val),
            other => bail!(
                "unknown key '{}' in {} line {}",
                other,
                path.display(),
                lineno + 1
            ),
        }
    }
    Ok(cfg)
}

#[derive(Debug, Clone)]
pub struct LocalSysInfo {
    pub hostname: String,
    pub os_arch: String,
    pub cpu_brand: String,
    pub total_threads: usize,
    pub total_mem_mb: u32,
    pub avail_mem_mb: u32,
}

pub fn probe_local_system() -> LocalSysInfo {
    let mut sys = System::new_with_specifics(
        RefreshKind::nothing()
            .with_cpu(CpuRefreshKind::everything())
            .with_memory(MemoryRefreshKind::everything()),
    );
    sys.refresh_memory();
    let total_threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or_else(|_| sys.cpus().len().max(1));
    let cpu_brand = sys
        .cpus()
        .first()
        .map(|c| c.brand().trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Unknown CPU".to_string());
    let hostname = System::host_name().unwrap_or_else(|| "local".to_string());
    let os_arch = format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH);
    let total_mem_mb = (sys.total_memory() / (1024 * 1024)).min(u32::MAX as u64) as u32;
    let avail_mem_mb = (sys.available_memory() / (1024 * 1024)).clamp(256, u32::MAX as u64) as u32;

    LocalSysInfo {
        hostname,
        os_arch,
        cpu_brand,
        total_threads,
        total_mem_mb,
        avail_mem_mb,
    }
}

pub fn local_worker_caps(max_threads: Option<usize>, max_mem_bytes: Option<usize>) -> WorkerCaps {
    let info = probe_local_system();
    let eff_threads = max_threads
        .map(|t| t.clamp(1, info.total_threads))
        .unwrap_or(info.total_threads);
    let default_mem_mb = (info.avail_mem_mb / 2).clamp(256, 8192);
    let eff_mem_mb = max_mem_bytes
        .map(|b| {
            ((b / (1024 * 1024)).min(u32::MAX as usize) as u32)
                .clamp(64, info.total_mem_mb.max(256))
        })
        .unwrap_or(default_mem_mb);

    WorkerCaps {
        hostname: info.hostname,
        os_arch: info.os_arch,
        cpu_brand: info.cpu_brand,
        total_threads: info.total_threads as u16,
        max_threads: eff_threads as u16,
        avail_mem_mb: info.avail_mem_mb,
        max_mem_mb: eff_mem_mb,
    }
}

/// Parse human byte sizes like "512M", "4G", "64K", "100MB", "1048576".
pub fn parse_size(s: &str) -> Result<usize> {
    let s = s.trim();
    if s.is_empty() {
        bail!("empty size string");
    }
    let upper = s.to_ascii_uppercase();
    let (num_str, mult_u128): (&str, u128) = if let Some(n) = upper
        .strip_suffix("GIB")
        .or_else(|| upper.strip_suffix("GB"))
        .or_else(|| upper.strip_suffix('G'))
    {
        (n, 1024 * 1024 * 1024)
    } else if let Some(n) = upper
        .strip_suffix("MIB")
        .or_else(|| upper.strip_suffix("MB"))
        .or_else(|| upper.strip_suffix('M'))
    {
        (n, 1024 * 1024)
    } else if let Some(n) = upper
        .strip_suffix("KIB")
        .or_else(|| upper.strip_suffix("KB"))
        .or_else(|| upper.strip_suffix('K'))
    {
        (n, 1024)
    } else if let Some(n) = upper.strip_suffix('B') {
        (n, 1)
    } else {
        (upper.as_str(), 1)
    };
    let trimmed_num = num_str.trim();
    if !trimmed_num.is_empty() && trimmed_num.bytes().all(|b| b.is_ascii_digit()) {
        let val: u128 = trimmed_num
            .parse()
            .with_context(|| format!("invalid size '{}'", s))?;
        if val == 0 {
            bail!("size must be positive: '{}'", s);
        }
        let scaled = val
            .checked_mul(mult_u128)
            .with_context(|| format!("size '{}' exceeds addressable byte range", s))?;
        return usize::try_from(scaled)
            .with_context(|| format!("size '{}' exceeds addressable byte range", s));
    }
    let val: f64 = trimmed_num
        .parse()
        .with_context(|| format!("invalid size '{}'", s))?;
    if val <= 0.0 || !val.is_finite() {
        bail!("size must be positive: '{}'", s);
    }
    let scaled = val * (mult_u128 as f64);
    let upper_excl = (usize::MAX as u128).saturating_add(1) as f64;
    if !scaled.is_finite() || scaled < 1.0 || scaled >= upper_excl {
        bail!("size '{}' out of valid byte range (>= 1 byte)", s);
    }
    let out = scaled as usize;
    if out == 0 {
        bail!("size '{}' rounds down to zero bytes", s);
    }
    Ok(out)
}

/// Resolve `"host:port"` targets to socket addresses, resolving named IPv6 zones (e.g. `[fe80::1%eth0]:7878`)
/// to OS interface scope IDs while preserving numeric scope IDs and standard host/IP resolution.
pub fn resolve_target_addrs(target: &str) -> Result<Vec<std::net::SocketAddr>> {
    use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6, ToSocketAddrs};
    if let Some(after_open) = target.strip_prefix('[')
        && let Some((addr_part, rest)) = after_open.split_once(']')
        && let Some((ip_str, zone)) = addr_part.split_once('%')
        && let Some(port_str) = rest.strip_prefix(':')
    {
        let ip: Ipv6Addr = ip_str
            .parse()
            .with_context(|| format!("invalid IPv6 address '{}'", ip_str))?;
        let port: u16 = port_str
            .parse()
            .with_context(|| format!("invalid port '{}' in '{}'", port_str, target))?;
        let scope_id = if let Ok(n) = zone.parse::<u32>() {
            n
        } else {
            resolve_ipv6_zone_scope_id(zone)?
        };
        return Ok(vec![SocketAddr::V6(SocketAddrV6::new(
            ip, port, 0, scope_id,
        ))]);
    }
    let addrs: Vec<SocketAddr> = target
        .to_socket_addrs()
        .with_context(|| format!("resolve {}", target))?
        .collect();
    if addrs.is_empty() {
        bail!("no address for {}", target);
    }
    Ok(addrs)
}

fn resolve_ipv6_zone_scope_id(zone: &str) -> Result<u32> {
    let c_zone = std::ffi::CString::new(zone)
        .with_context(|| format!("invalid IPv6 zone identifier '{}'", zone))?;
    #[cfg(unix)]
    let idx = unsafe { libc::if_nametoindex(c_zone.as_ptr()) };
    #[cfg(windows)]
    let idx = {
        #[link(name = "iphlpapi")]
        unsafe extern "system" {
            fn if_nametoindex(InterfaceName: *const std::ffi::c_char) -> u32;
        }
        unsafe { if_nametoindex(c_zone.as_ptr()) }
    };
    if idx == 0 {
        bail!("unknown network interface '{}' for IPv6 scope ID", zone);
    }
    Ok(idx)
}

#[derive(Debug, Clone)]
pub enum ThreadAlloc {
    Auto,
    Max,
    Exact(usize),
    Percent(u8),
}

impl ThreadAlloc {
    pub fn parse(s: &str) -> Result<Self> {
        let s = s.trim().to_ascii_lowercase();
        if s == "auto" {
            Ok(Self::Auto)
        } else if s == "max" || s == "all" {
            Ok(Self::Max)
        } else if let Some(pct) = s.strip_suffix('%') {
            let p: u8 = pct
                .parse()
                .with_context(|| format!("invalid thread percentage '{}'", s))?;
            if p == 0 || p > 100 {
                bail!("thread percentage must be 1..=100");
            }
            Ok(Self::Percent(p))
        } else {
            let n: usize = s
                .parse()
                .with_context(|| format!("invalid thread count '{}'", s))?;
            if n == 0 {
                bail!("thread count must be >= 1");
            }
            Ok(Self::Exact(n))
        }
    }

    pub fn resolve(&self, max_avail: usize) -> usize {
        let max_avail = max_avail.max(1);
        match *self {
            Self::Auto => max_avail,
            Self::Max => max_avail,
            Self::Exact(n) => n.clamp(1, max_avail),
            Self::Percent(p) => ((max_avail * p as usize) / 100).max(1),
        }
    }
}

#[derive(Debug, Clone)]
pub struct NodeSpec {
    /// "local" or "host:port"
    pub target: String,
    pub is_local: bool,
    pub threads: ThreadAlloc,
    pub mem_bytes: Option<usize>,
    /// Optional TX bandwidth cap in bytes/sec (e.g., bw=80M -> 80 MiB/s)
    pub bw_limit_bps: Option<usize>,
    /// Number of parallel full-duplex TCP streams for remote workers
    pub streams: usize,
    /// True if `streams=` / `s=` was explicitly set in the node spec
    pub streams_explicit: bool,
    pub enabled: bool,
}

impl NodeSpec {
    pub fn local_default() -> Self {
        Self {
            target: "local".to_string(),
            is_local: true,
            threads: ThreadAlloc::Auto,
            mem_bytes: None,
            bw_limit_bps: None,
            streams: 1,
            streams_explicit: false,
            enabled: true,
        }
    }

    /// Parse specs like:
    /// - "local"
    /// - "local:threads=10,mem=3G"
    /// - "192.168.100.40:7878"
    /// - "192.168.100.40:7878:threads=28,mem=6G,bw=100M,streams=4"
    pub fn parse(spec: &str) -> Result<Self> {
        let spec = spec.trim();
        if spec.is_empty() {
            bail!("empty node spec");
        }
        if spec.contains('\n') || spec.contains('\r') {
            bail!("node spec cannot contain line breaks");
        }

        let (target, opts_str) = if spec == "local" {
            ("local".to_string(), "")
        } else if let Some(o) = spec.strip_prefix("local:") {
            ("local".to_string(), o)
        } else if let Some(after_open) = spec.strip_prefix('[') {
            // Bracketed IPv6 literal: `[::1]`, `[::1]:7878`, `[::1]:threads=8`, `[::1]:7878:threads=8`, `[fe80::1%eth0]:7878`
            let (addr, rest) = after_open
                .split_once(']')
                .with_context(|| format!("unclosed IPv6 bracket in node spec '{}'", spec))?;
            if addr.is_empty() || addr.chars().any(|c| c.is_whitespace()) {
                bail!(
                    "invalid IPv6 address inside brackets in node spec '{}'",
                    spec
                );
            }
            let (ip_str, zone_opt) = addr
                .split_once('%')
                .map(|(ip, z)| (ip, Some(z)))
                .unwrap_or((addr, None));
            if let Some(zone) = zone_opt
                && (zone.is_empty() || zone.contains('[') || zone.contains(']'))
            {
                bail!("invalid IPv6 zone identifier in node spec '{}'", spec);
            }
            ip_str.parse::<std::net::Ipv6Addr>().with_context(|| {
                format!("invalid IPv6 literal '[{}]' in node spec '{}'", addr, spec)
            })?;
            let host = format!("[{}]", addr);
            if rest.is_empty() {
                (format!("{}:7878", host), "")
            } else if let Some(tail) = rest.strip_prefix(':') {
                if let Some((a, b)) = tail.split_once(':') {
                    (format!("{}:{}", host, a), b)
                } else if tail.contains('=') {
                    (format!("{}:7878", host), tail)
                } else {
                    (format!("{}:{}", host, tail), "")
                }
            } else {
                bail!("invalid node spec '{}' after ']'", spec);
            }
        } else {
            // host:port or host:port:k=v,k=v
            let parts: Vec<&str> = spec.splitn(3, ':').collect();
            match parts.len() {
                1 => (format!("{}:7878", parts[0]), ""),
                2 => {
                    // Could be host:port OR host:threads=8
                    if parts[1].contains('=') {
                        (format!("{}:7878", parts[0]), parts[1])
                    } else {
                        (format!("{}:{}", parts[0], parts[1]), "")
                    }
                }
                3 => (format!("{}:{}", parts[0], parts[1]), parts[2]),
                _ => unreachable!(),
            }
        };

        let is_local = target == "local";
        let target = if !is_local {
            let (host_part, port_part) = target
                .rsplit_once(':')
                .with_context(|| format!("missing port in remote node spec '{}'", spec))?;
            if host_part.trim().is_empty() {
                bail!("empty host in node spec '{}'", spec);
            }
            let port: u16 = port_part.parse().with_context(|| {
                format!(
                    "invalid port '{}' in node spec '{}' (expected 1..=65535)",
                    port_part, spec
                )
            })?;
            if port == 0 {
                bail!(
                    "invalid port 0 in node spec '{}' (expected 1..=65535)",
                    spec
                );
            }
            format!("{}:{}", host_part, port)
        } else {
            target
        };
        let mut node = Self {
            target,
            is_local,
            threads: ThreadAlloc::Auto,
            mem_bytes: None,
            bw_limit_bps: None,
            streams: if is_local { 1 } else { 2 },
            streams_explicit: false,
            enabled: true,
        };

        if !opts_str.is_empty() {
            for kv in opts_str.split(',') {
                let kv = kv.trim();
                if kv.is_empty() {
                    continue;
                }
                let (k, v) = kv
                    .split_once('=')
                    .with_context(|| format!("expected key=value in node option '{}'", kv))?;
                match k.trim().to_ascii_lowercase().as_str() {
                    "threads" | "t" | "cpu" => node.threads = ThreadAlloc::parse(v)?,
                    "mem" | "ram" | "memory" => node.mem_bytes = Some(parse_size(v)?),
                    "bw" | "bandwidth" => node.bw_limit_bps = Some(parse_size(v)?),
                    "streams" | "s" => {
                        let s: usize = v.parse().context("invalid streams value")?;
                        node.streams = s.clamp(1, 8);
                        node.streams_explicit = true;
                    }
                    other => bail!("unknown node option '{}' in '{}'", other, spec),
                }
            }
        }
        Ok(node)
    }

    pub fn to_config_line(&self) -> String {
        let mut opts = Vec::new();
        let threads_str = match self.threads {
            ThreadAlloc::Auto => "auto".to_string(),
            ThreadAlloc::Max => "max".to_string(),
            ThreadAlloc::Exact(n) => n.to_string(),
            ThreadAlloc::Percent(p) => format!("{}%", p),
        };
        opts.push(format!("threads={}", threads_str));
        if let Some(m) = self.mem_bytes {
            opts.push(format!("mem={}", m));
        }
        if let Some(b) = self.bw_limit_bps {
            opts.push(format!("bw={}", b));
        }
        if self.streams_explicit {
            opts.push(format!("streams={}", self.streams));
        }
        format!("{}:{}", self.target, opts.join(","))
    }
}

#[derive(Debug, Clone)]
pub struct ProbedNode {
    pub spec: NodeSpec,
    pub caps: WorkerCaps,
    pub rtt_ms: f64,
    pub probe_bw_mbps: f64,
    pub reachable: bool,
    pub error: Option<String>,
}

/// Interactive CLI resource picker: shows live probed cluster table and lets user choose
/// which devices to enable plus exact threads/RAM/bandwidth caps for each.
pub fn interactive_pick(probed: &mut [ProbedNode]) -> Result<()> {
    println!("\n=== crushgrid Interactive Device & Resource Picker ===");
    println!(
        "{:<3} {:<22} {:<14} {:<28} {:<10} {:<10} {:<10}",
        "#", "NODE", "OS/ARCH", "CPU", "THREADS", "AVAIL RAM", "LINK"
    );
    println!("{}", "-".repeat(102));
    for (idx, p) in probed.iter().enumerate() {
        let link = if p.spec.is_local {
            "LOCAL".to_string()
        } else if p.reachable {
            format!("{:.1}ms/{:.0}MB/s", p.rtt_ms, p.probe_bw_mbps)
        } else {
            "OFFLINE".to_string()
        };
        let cpu_short: String = p.caps.cpu_brand.chars().take(27).collect();
        println!(
            "{:<3} {:<22} {:<14} {:<28} {:<10} {:<10} {:<10}",
            idx + 1,
            p.spec.target,
            p.caps.os_arch,
            cpu_short,
            format!("{}/{}", p.caps.max_threads, p.caps.total_threads),
            format!("{} MiB", p.caps.avail_mem_mb),
            link
        );
    }
    println!();

    let stdin = io::stdin();
    for (idx, p) in probed.iter_mut().enumerate() {
        if !p.reachable {
            p.spec.enabled = false;
            println!(
                "[{}] {} is offline ({}), skipping.",
                idx + 1,
                p.spec.target,
                p.error.as_deref().unwrap_or("unreachable")
            );
            continue;
        }
        print!(
            "[{}] Use {}? [Y/n] (max {}T, {} MiB): ",
            idx + 1,
            p.spec.target,
            p.caps.max_threads,
            p.caps.max_mem_mb
        );
        io::stdout().flush()?;
        let mut line = String::new();
        stdin.read_line(&mut line)?;
        let ans = line.trim().to_ascii_lowercase();
        if ans == "n" || ans == "no" {
            p.spec.enabled = false;
            continue;
        }
        p.spec.enabled = true;

        print!(
            "    Threads for {} (1..={}, or %, Enter for {}): ",
            p.spec.target,
            p.caps.max_threads,
            p.spec.threads.resolve(p.caps.max_threads as usize)
        );
        io::stdout().flush()?;
        line.clear();
        stdin.read_line(&mut line)?;
        if !line.trim().is_empty() {
            p.spec.threads = ThreadAlloc::parse(line.trim())?;
        }

        print!(
            "    RAM limit for {} (e.g. 2G, 512M, Enter for {} MiB): ",
            p.spec.target, p.caps.max_mem_mb
        );
        io::stdout().flush()?;
        line.clear();
        stdin.read_line(&mut line)?;
        if !line.trim().is_empty() {
            p.spec.mem_bytes = Some(parse_size(line.trim())?);
        }

        if !p.spec.is_local {
            print!(
                "    Bandwidth cap for {} (e.g. 80M, Enter for unlimited): ",
                p.spec.target
            );
            io::stdout().flush()?;
            line.clear();
            stdin.read_line(&mut line)?;
            if !line.trim().is_empty() {
                p.spec.bw_limit_bps = Some(parse_size(line.trim())?);
            }
        }
    }

    if !probed.iter().any(|p| p.spec.enabled && p.reachable) {
        bail!("no devices selected");
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) type PinnedDirId = (u64, u64);
#[cfg(windows)]
pub(crate) type PinnedDirId = (u32, u32, u32);
#[cfg(not(any(unix, windows)))]
pub(crate) type PinnedDirId = ();

/// Handle-bound benchmark scratch directory cleanup guard that never performs path-based
/// recursive deletion (closing CWE-367 entry-replacement races in shared workdirs).
pub(crate) struct BenchScratchCleanup {
    #[cfg(unix)]
    parent_dir: fs::File,
    #[cfg(unix)]
    scratch_dir: fs::File,
    #[cfg(unix)]
    entry_name: std::ffi::CString,
    #[cfg(unix)]
    scratch_id: (u64, u64),
    #[cfg(windows)]
    dir_handle: Option<fs::File>,
    #[cfg(windows)]
    verified_dir: PathBuf,
    #[cfg(windows)]
    scratch_id: (u32, u32, u32),
    #[cfg(not(any(unix, windows)))]
    dir: PathBuf,
}

impl BenchScratchCleanup {
    pub(crate) fn pinned_dir_id(&self) -> PinnedDirId {
        #[cfg(any(unix, windows))]
        {
            self.scratch_id
        }
        #[cfg(not(any(unix, windows)))]
        {
            ()
        }
    }

    pub(crate) fn verify_dir_path_matches(&self, path: &Path) -> Result<()> {
        #[cfg(unix)]
        {
            use std::ffi::CString;
            use std::os::unix::ffi::OsStrExt;
            use std::os::unix::io::{AsRawFd, FromRawFd};
            let c_path = CString::new(path.as_os_str().as_bytes())
                .context("benchmark scratch directory path contains NUL byte")?;
            let fd = unsafe {
                libc::open(
                    c_path.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    0,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error()).with_context(|| {
                    format!(
                        "security: benchmark scratch directory {} is no longer accessible",
                        path.display()
                    )
                });
            }
            let f = unsafe { fs::File::from_raw_fd(fd) };
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(f.as_raw_fd(), &mut st) } != 0 {
                return Err(io::Error::last_os_error()).with_context(|| {
                    format!(
                        "failed inspecting benchmark scratch directory {}",
                        path.display()
                    )
                });
            }
            let cur_id = (st.st_dev as u64, st.st_ino as u64);
            if cur_id != self.scratch_id {
                bail!(
                    "security: benchmark scratch directory {} changed identity (expected {:?}, found {:?})",
                    path.display(),
                    self.scratch_id,
                    cur_id
                );
            }
            Ok(())
        }
        #[cfg(windows)]
        {
            const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
            let h = open_win_dir_verify_share_delete(path).with_context(|| {
                format!(
                    "security: benchmark scratch directory {} is no longer accessible",
                    path.display()
                )
            })?;
            let (attrs, v, hi, lo) = win_handle_identity(&h).with_context(|| {
                format!(
                    "failed inspecting benchmark scratch directory {}",
                    path.display()
                )
            })?;
            if (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0
                || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                || (v, hi, lo) != self.scratch_id
            {
                bail!(
                    "security: benchmark scratch directory {} changed identity (expected {:?}, found {:?})",
                    path.display(),
                    self.scratch_id,
                    (v, hi, lo)
                );
            }
            Ok(())
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = path;
            Ok(())
        }
    }
}

#[cfg(unix)]
fn unix_dir_prevents_entry_replacement(dir_fd: libc::c_int, label: &str) -> Result<()> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(dir_fd, &mut st) } != 0 {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("failed inspecting benchmark workdir '{}'", label));
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        bail!("benchmark workdir '{}' is not a directory", label);
    }
    let euid = unsafe { libc::geteuid() };
    // Sticky directories owned by root or caller (such as /tmp) prevent other local users
    // from renaming or replacing directory entries owned by the caller.
    if (st.st_mode & libc::S_ISVTX) != 0 && (st.st_uid == 0 || st.st_uid == euid) {
        return Ok(());
    }
    crate::archiver::unix_verify_dir_controlled_by_caller(dir_fd, label).with_context(|| {
        format!(
            "benchmark workdir '{}' must be private to caller or a sticky directory to prevent scratch replacement",
            label
        )
    })
}

#[cfg(unix)]
fn unix_empty_pinned_dir(dir_fd: libc::c_int, depth: usize) {
    use std::ffi::{CStr, CString};
    use std::os::unix::io::{AsRawFd, FromRawFd};

    if depth > 16 {
        return;
    }
    let dup_fd = unsafe { libc::fcntl(dir_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return;
    }
    let d = unsafe { libc::fdopendir(dup_fd) };
    if d.is_null() {
        unsafe {
            libc::close(dup_fd);
        }
        return;
    }
    let mut names: Vec<CString> = Vec::new();
    loop {
        let ent = unsafe { libc::readdir(d) };
        if ent.is_null() {
            break;
        }
        let cname = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
        let bytes = cname.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        if let Ok(owned) = CString::new(bytes) {
            names.push(owned);
        }
    }
    unsafe {
        libc::closedir(d);
    }
    for c_ent in names {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatat(dir_fd, c_ent.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0
        {
            continue;
        }
        if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
            let sub_fd = unsafe {
                libc::openat(
                    dir_fd,
                    c_ent.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    0,
                )
            };
            if sub_fd >= 0 {
                let sub = unsafe { fs::File::from_raw_fd(sub_fd) };
                unix_empty_pinned_dir(sub.as_raw_fd(), depth + 1);
                drop(sub);
            }
            unsafe {
                let _ = libc::unlinkat(dir_fd, c_ent.as_ptr(), libc::AT_REMOVEDIR);
            }
        } else {
            unsafe {
                let _ = libc::unlinkat(dir_fd, c_ent.as_ptr(), 0);
            }
        }
    }
}

#[cfg(windows)]
pub(crate) fn win_set_delete_disposition(handle: &fs::File) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    const FILE_DISPOSITION_INFO: i32 = 4;
    #[repr(C)]
    struct FileDispositionInfo {
        delete_file: u8,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetFileInformationByHandle(
            hfile: *mut std::ffi::c_void,
            file_information_class: i32,
            lp_file_information: *const std::ffi::c_void,
            dw_buffer_size: u32,
        ) -> i32;
    }
    let info = FileDispositionInfo { delete_file: 1 };
    let ok = unsafe {
        SetFileInformationByHandle(
            handle.as_raw_handle().cast(),
            FILE_DISPOSITION_INFO,
            (&info as *const FileDispositionInfo).cast(),
            std::mem::size_of::<FileDispositionInfo>() as u32,
        )
    };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(windows)]
pub(crate) fn open_win_dir_pinned_for_delete(path: &Path) -> io::Result<fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_LIST_DIRECTORY: u32 = 0x0000_0001;
    const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
    const DELETE: u32 = 0x0001_0000;
    const READ_CONTROL: u32 = 0x0002_0000;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    let ext = win_extended_path(path)?;
    // Omit FILE_SHARE_DELETE so no other principal can rename or replace the scratch directory while pinned,
    // and request READ_CONTROL so owner/DACL verification can query GetSecurityInfo directly on the handle.
    fs::OpenOptions::new()
        .access_mode(
            FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | READ_CONTROL | DELETE | SYNCHRONIZE,
        )
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&ext)
}

#[cfg(windows)]
fn win_empty_pinned_dir(dir_path: &Path, depth: usize) {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    if depth > 16 {
        return;
    }
    let Ok(rd) = fs::read_dir(dir_path) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        let is_reparse = (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        if meta.is_dir() && !is_reparse {
            if let Ok(sub_h) = open_win_dir_pinned_for_delete(&p) {
                if let Ok(sub_verified) = win_final_path_by_handle(&sub_h) {
                    win_empty_pinned_dir(&sub_verified, depth + 1);
                }
                let _ = win_set_delete_disposition(&sub_h);
                drop(sub_h);
            }
        } else if meta.is_dir() {
            let _ = fs::remove_dir(&p);
        } else {
            let _ = fs::remove_file(&p);
        }
    }
}

impl Drop for BenchScratchCleanup {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            unix_empty_pinned_dir(self.scratch_dir.as_raw_fd(), 0);
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe {
                libc::fstatat(
                    self.parent_dir.as_raw_fd(),
                    self.entry_name.as_ptr(),
                    &mut st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } == 0
                && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
                && (st.st_dev as u64, st.st_ino as u64) == self.scratch_id
            {
                unsafe {
                    let _ = libc::unlinkat(
                        self.parent_dir.as_raw_fd(),
                        self.entry_name.as_ptr(),
                        libc::AT_REMOVEDIR,
                    );
                }
            }
        }
        #[cfg(windows)]
        {
            if let Some(h) = self.dir_handle.take() {
                win_empty_pinned_dir(&self.verified_dir, 0);
                let _ = win_set_delete_disposition(&h);
                drop(h);
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

pub(crate) fn create_pinned_bench_scratch_dir(
    dir: &Path,
    input: &Path,
) -> Result<(PathBuf, BenchScratchCleanup)> {
    let input_canon = fs::canonicalize(input).ok();
    let same_as_input = |cand: &Path| -> bool {
        if cand == input {
            return true;
        }
        if let (Some(ic), Ok(cc)) = (input_canon.as_ref(), fs::canonicalize(cand)) {
            return ic == &cc;
        }
        false
    };
    let pid = std::process::id();

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::{AsRawFd, FromRawFd};

        let c_parent = CString::new(dir.as_os_str().as_bytes())
            .with_context(|| format!("benchmark workdir '{}' contains NUL byte", dir.display()))?;
        let pfd = unsafe {
            libc::open(
                c_parent.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                0,
            )
        };
        if pfd < 0 {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("failed opening benchmark workdir {}", dir.display()));
        }
        let parent_dir = unsafe { fs::File::from_raw_fd(pfd) };
        let parent_label = dir.display().to_string();
        unix_dir_prevents_entry_replacement(parent_dir.as_raw_fd(), &parent_label)?;

        for idx in 0u32..10_000 {
            let suffix = if idx == 0 {
                String::new()
            } else {
                format!("_{}", idx)
            };
            let name = format!(".crushgrid_bench_{}{}", pid, suffix);
            let cand = dir.join(&name);
            if same_as_input(&cand) {
                continue;
            }
            let c_name = CString::new(name.as_str()).context("invalid scratch directory name")?;
            if unsafe { libc::mkdirat(parent_dir.as_raw_fd(), c_name.as_ptr(), 0o700) } != 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EEXIST) {
                    continue;
                }
                return Err(err).with_context(|| {
                    format!(
                        "failed creating exclusive benchmark scratch directory in {}",
                        dir.display()
                    )
                });
            }
            struct PreOpenScratchDirGuard<'a> {
                parent_fd: libc::c_int,
                entry_name: &'a CString,
                armed: bool,
            }
            impl Drop for PreOpenScratchDirGuard<'_> {
                fn drop(&mut self) {
                    if self.armed {
                        unsafe {
                            libc::unlinkat(
                                self.parent_fd,
                                self.entry_name.as_ptr(),
                                libc::AT_REMOVEDIR,
                            );
                        }
                    }
                }
            }
            let mut pre_open_guard = PreOpenScratchDirGuard {
                parent_fd: parent_dir.as_raw_fd(),
                entry_name: &c_name,
                armed: true,
            };
            let sfd = unsafe {
                libc::openat(
                    parent_dir.as_raw_fd(),
                    c_name.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    0,
                )
            };
            if sfd < 0 {
                let err = io::Error::last_os_error();
                return Err(err).with_context(|| {
                    format!(
                        "failed pinning benchmark scratch directory {}",
                        cand.display()
                    )
                });
            }
            let scratch_dir = unsafe { fs::File::from_raw_fd(sfd) };
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(scratch_dir.as_raw_fd(), &mut st) } != 0 {
                return Err(io::Error::last_os_error()).with_context(|| {
                    format!(
                        "fstat failed on benchmark scratch directory {}",
                        cand.display()
                    )
                });
            }
            let euid = unsafe { libc::geteuid() };
            if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR || st.st_uid != euid {
                bail!(
                    "security: benchmark scratch directory {} is not a caller-owned directory",
                    cand.display()
                );
            }
            let scratch_id = (st.st_dev as u64, st.st_ino as u64);
            pre_open_guard.armed = false;
            drop(pre_open_guard);
            let cleanup = BenchScratchCleanup {
                parent_dir,
                scratch_dir,
                entry_name: c_name,
                scratch_id,
            };
            if (st.st_mode & 0o777) != 0o700 {
                if unsafe { libc::fchmod(cleanup.scratch_dir.as_raw_fd(), 0o700) } != 0 {
                    return Err(io::Error::last_os_error()).with_context(|| {
                        format!(
                            "failed enforcing 0700 mode on benchmark scratch directory {}",
                            cand.display()
                        )
                    });
                }
                let mut chk: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstat(cleanup.scratch_dir.as_raw_fd(), &mut chk) } != 0
                    || (chk.st_mode & 0o777) != 0o700
                {
                    bail!(
                        "failed verifying 0700 mode on benchmark scratch directory {}",
                        cand.display()
                    );
                }
            }
            return Ok((cand, cleanup));
        }
        bail!(
            "failed acquiring unique benchmark scratch directory in {}",
            dir.display()
        );
    }

    #[cfg(windows)]
    {
        const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        let user_sid = current_windows_user_sid()
            .context("failed resolving current Windows user SID for benchmark scratch directory")?;
        for idx in 0u32..10_000 {
            let suffix = if idx == 0 {
                String::new()
            } else {
                format!("_{}", idx)
            };
            let cand = dir.join(format!(".crushgrid_bench_{}{}", pid, suffix));
            if same_as_input(&cand) {
                continue;
            }
            // Create the scratch directory with a protected, owner-only DACL at creation time
            // (preventing inherited access before any handle can be opened), then retain
            // `restrict_windows_private_dir` below as a secondary check.
            match create_win_private_dir(&cand, &user_sid) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!(
                            "failed creating exclusive benchmark scratch directory in {}",
                            dir.display()
                        )
                    });
                }
            }
            let dir_handle = open_win_dir_pinned_for_delete(&cand).with_context(|| {
                format!(
                    "failed pinning Windows benchmark scratch directory {}",
                    cand.display()
                )
            })?;
            let (d_attrs, d_vol, d_hi, d_lo) = win_handle_identity(&dir_handle)
                .context("failed querying Windows benchmark scratch directory identity")?;
            if (d_attrs & FILE_ATTRIBUTE_DIRECTORY) == 0
                || (d_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            {
                drop(dir_handle);
                bail!(
                    "security: benchmark scratch directory {} is not a real directory",
                    cand.display()
                );
            }
            let cand_label = format!("benchmark scratch directory {}", cand.display());
            if let Err(e) = verify_win_handle_private_dacl(&dir_handle, &user_sid, &cand_label) {
                drop(dir_handle);
                return Err(e);
            }
            let verified_dir = win_final_path_by_handle(&dir_handle)?;
            let cleanup = BenchScratchCleanup {
                dir_handle: Some(dir_handle),
                verified_dir: verified_dir.clone(),
                scratch_id: (d_vol, d_hi, d_lo),
            };
            restrict_windows_private_dir(&verified_dir).with_context(|| {
                format!(
                    "failed restricting Windows ACL on benchmark scratch directory {}",
                    verified_dir.display()
                )
            })?;
            let chk_ok = open_win_dir_verify_share_delete(&verified_dir)
                .and_then(|h| win_handle_identity(&h))
                .map(|(a, v, hi, lo)| {
                    (a & FILE_ATTRIBUTE_REPARSE_POINT) == 0 && (v, hi, lo) == (d_vol, d_hi, d_lo)
                })
                .unwrap_or(false);
            if !chk_ok {
                bail!("Windows benchmark scratch directory identity changed while restricting ACL");
            }
            if let Some(ref pinned_h) = cleanup.dir_handle {
                verify_win_handle_private_dacl(pinned_h, &user_sid, &cand_label)?;
            }
            return Ok((verified_dir, cleanup));
        }
        bail!(
            "failed acquiring unique benchmark scratch directory in {}",
            dir.display()
        );
    }

    #[cfg(not(any(unix, windows)))]
    {
        for idx in 0u32..10_000 {
            let suffix = if idx == 0 {
                String::new()
            } else {
                format!("_{}", idx)
            };
            let cand = dir.join(format!(".crushgrid_bench_{}{}", pid, suffix));
            if same_as_input(&cand) {
                continue;
            }
            match fs::create_dir(&cand) {
                Ok(()) => return Ok((cand.clone(), BenchScratchCleanup { dir: cand })),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!(
                            "failed creating exclusive benchmark scratch directory in {}",
                            dir.display()
                        )
                    });
                }
            }
        }
        bail!(
            "failed acquiring unique benchmark scratch directory in {}",
            dir.display()
        );
    }
}
