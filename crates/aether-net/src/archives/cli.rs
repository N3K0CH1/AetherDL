// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

use super::*;

// ── External CLI Fallbacks (7z, unrar -ol-, bsdtar/tar, unzip) ─────────────────────────────

pub(super) const CLI_STDERR_CAP_BYTES: usize = 64 * 1024;
pub(super) const CLI_LISTING_CAP_BYTES: usize = 16 * 1024 * 1024;

pub(super) fn find_7z_bin() -> Option<PathBuf> {
    find_binary("7z")
        .or_else(|| find_binary("7zz"))
        .or_else(|| find_binary("7za"))
}

pub(super) fn find_unrar_bin() -> Option<PathBuf> {
    // Disallow `unrar-free`: it lacks reliable `-ol-` symlink skipping and RAR5 support.
    find_binary("unrar")
}

pub(super) fn find_bsdtar_bin() -> Option<PathBuf> {
    find_binary("bsdtar").or_else(|| {
        if cfg!(windows) {
            find_binary("tar")
        } else {
            None
        }
    })
}

/// Normalize an archive path passed to external CLI tools so leading `-` (flags) or `@`
/// (`7z`/`unrar` listfiles) can never be misinterpreted as CLI syntax.
pub(super) fn safe_cli_archive_path(src: &Path) -> Result<String, ArchiveError> {
    let raw = src.to_string_lossy().into_owned();
    if raw.is_empty() || raw.contains('\0') {
        return Err(ArchiveError::UnsafePath("Invalid archive path".into()));
    }
    if src.is_absolute() || raw.starts_with("./") || raw.starts_with(".\\") {
        Ok(raw)
    } else if cfg!(windows) {
        Ok(format!(".\\{raw}"))
    } else {
        Ok(format!("./{raw}"))
    }
}

pub(super) fn drain_pipe_bounded<R: Read + Send + 'static>(
    mut pipe: R,
    max_bytes: usize,
) -> std::sync::mpsc::Receiver<(Vec<u8>, bool)> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let mut truncated = false;
        let mut buf = [0u8; 4096];
        loop {
            match pipe.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if out.len() < max_bytes {
                        let take = n.min(max_bytes - out.len());
                        out.extend_from_slice(&buf[..take]);
                        if take < n {
                            truncated = true;
                        }
                    } else {
                        truncated = true;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        let _ = tx.send((out, truncated));
    });
    rx
}

pub(super) fn recv_drain_bounded(
    rx: Option<std::sync::mpsc::Receiver<(Vec<u8>, bool)>>,
    guard: &mut ChildProcessTreeGuard,
) -> (Vec<u8>, bool) {
    let Some(rx) = rx else {
        return (Vec::new(), false);
    };
    match rx.recv_timeout(Duration::from_secs(2)) {
        Ok(res) => res,
        Err(_) => {
            // A leaked grandchild kept the pipe FD open past child exit — terminate its tree!
            guard.terminate();
            rx.recv_timeout(Duration::from_millis(500))
                .unwrap_or_default()
        }
    }
}

pub(super) fn run_cli_with_pipes(
    program: &Path,
    args: &[String],
    capture_stdout: bool,
    timeout: Duration,
    redact_password: &str,
    cancel: &Option<CancelToken>,
) -> Result<(String, bool), ArchiveError> {
    check_cancelled(cancel)?;
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(if capture_stdout {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stderr(Stdio::piped());
    configure_background_command(&mut cmd);

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Pin CLI error diagnostics & bsdtar listing timestamps to POSIX C locale while
        // preserving UTF-8 LC_CTYPE for non-ASCII archive member filenames.
        if let Some(lc_all) = std::env::var_os("LC_ALL")
            && std::env::var_os("LC_CTYPE").is_none()
        {
            cmd.env("LC_CTYPE", lc_all);
        }
        cmd.env_remove("LC_ALL")
            .env("LC_MESSAGES", "C")
            .env("LC_TIME", "C")
            .env("LANGUAGE", "C");
        cmd.process_group(0);
    }

    let mut child = spawn_command_retry_busy(&mut cmd)
        .map_err(|e| ArchiveError::Failed(format!("Failed to spawn {}: {e}", program.display())))?;
    let mut proc_guard = ChildProcessTreeGuard::attach(child.id());

    // Drain stdout & stderr concurrently on bounded threads so verbose tools NEVER deadlock on pipe buffers!
    let stdout_handle = if capture_stdout {
        child
            .stdout
            .take()
            .map(|so| drain_pipe_bounded(so, CLI_LISTING_CAP_BYTES))
    } else {
        None
    };
    let stderr_handle = child
        .stderr
        .take()
        .map(|se| drain_pipe_bounded(se, CLI_STDERR_CAP_BYTES));

    let deadline = Instant::now() + timeout;
    let extra_secrets: Vec<String> = if redact_password.is_empty() {
        Vec::new()
    } else {
        vec![redact_password.to_string()]
    };
    let scrub_error = |raw: &str| -> String {
        let mut s = redact_proxy_secrets(raw, &extra_secrets);
        if redact_password.len() >= 3 && redact_password != redact_password.trim() {
            s = s.replace(redact_password, "***");
        }
        s
    };

    loop {
        if cancel
            .as_ref()
            .map(|c| c.load(Ordering::Relaxed))
            .unwrap_or(false)
        {
            proc_guard.terminate();
            let _ = child.wait();
            return Err(ArchiveError::Cancelled);
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                let (so_bytes, so_trunc) = recv_drain_bounded(stdout_handle, &mut proc_guard);
                let (se_bytes, _) = recv_drain_bounded(stderr_handle, &mut proc_guard);
                proc_guard.disarm();
                let stdout_s = String::from_utf8_lossy(&so_bytes).into_owned();
                let stderr_s = String::from_utf8_lossy(&se_bytes).into_owned();

                if status.success() {
                    return Ok((stdout_s, so_trunc));
                }
                let combined_low = format!("{stderr_s}\n{stdout_s}").to_ascii_lowercase();
                if combined_low.contains("no space left") || combined_low.contains("disk full") {
                    return Err(ArchiveError::InsufficientDiskSpace(
                        "Disk became full while extracting archive".into(),
                    ));
                }
                if is_password_error_text(&combined_low) {
                    let msg = if !stderr_s.trim().is_empty() {
                        stderr_s.trim()
                    } else {
                        stdout_s.trim()
                    };
                    let safe_msg = scrub_error(msg);
                    return Err(ArchiveError::WrongPassword(
                        safe_msg.chars().take(300).collect(),
                    ));
                }
                let raw_err = if !stderr_s.trim().is_empty() {
                    stderr_s.trim()
                } else {
                    stdout_s.trim()
                };
                let safe_err = scrub_error(raw_err);
                let snippet: String = safe_err.chars().take(350).collect();
                let tool = program.file_name().unwrap_or_default().to_string_lossy();
                return Err(ArchiveError::Failed(format!(
                    "{tool} failed (exit {:?}): {snippet}",
                    status.code()
                )));
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    proc_guard.terminate();
                    let _ = child.wait();
                    return Err(ArchiveError::Failed(format!(
                        "Extractor timed out after {} seconds",
                        timeout.as_secs()
                    )));
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => {
                proc_guard.terminate();
                let _ = child.wait();
                return Err(ArchiveError::Failed(format!("Wait failed: {e}")));
            }
        }
    }
}

pub(super) fn run_extractor_cli(
    program: &Path,
    args: &[String],
    redact_password: &str,
    cancel: &Option<CancelToken>,
) -> Result<(), ArchiveError> {
    let _ = run_cli_with_pipes(
        program,
        args,
        false,
        Duration::from_secs(1800),
        redact_password,
        cancel,
    )?;
    Ok(())
}

pub(super) fn run_listing_cli(
    program: &Path,
    args: &[String],
    redact_password: &str,
    cancel: &Option<CancelToken>,
) -> Result<String, ArchiveError> {
    let (stdout, truncated) = run_cli_with_pipes(
        program,
        args,
        true,
        Duration::from_secs(120),
        redact_password,
        cancel,
    )?;
    if truncated {
        return Err(ArchiveError::UnsafePath(
            "Archive listing exceeded maximum inspectable size; refusing unvalidated extraction"
                .into(),
        ));
    }
    Ok(stdout)
}

pub(super) fn is_password_error_text(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    if low.contains("unsupported") || low.contains("unknown method") {
        return false;
    }
    const MARKERS: &[&str] = &[
        "wrong password",
        "incorrect password",
        "bad password",
        "invalid password",
        "password required",
        "enter password",
        "missing password",
        "password is incorrect",
        "passphrase required",
        "incorrect passphrase",
        "wrong passphrase",
        "cannot open encrypted",
        "can not open encrypted",
        "data error in encrypted file",
        "checksum error in the encrypted file",
        "crc failed in encrypted file",
    ];
    MARKERS.iter().any(|m| low.contains(m))
}

pub(super) fn is_strict_posix_mode_chars(bytes: &[u8]) -> bool {
    bytes.len() == 9
        && bytes
            .iter()
            .all(|b| matches!(b, b'r' | b'w' | b'x' | b'-' | b's' | b'S' | b't' | b'T'))
}

pub(super) fn strip_posix_acl_suffix(tok: &str) -> &str {
    if tok.len() == 11 && matches!(tok.as_bytes()[10], b'+' | b'@' | b'.') {
        &tok[..10]
    } else {
        tok
    }
}

pub(super) fn is_strict_posix_mode(tok: &str) -> bool {
    let b = strip_posix_acl_suffix(tok).as_bytes();
    b.len() == 10
        && matches!(
            b[0],
            b'-' | b'd' | b'l' | b'b' | b'c' | b'p' | b's' | b'h' | b'?'
        )
        && is_strict_posix_mode_chars(&b[1..10])
}

pub(super) fn is_unsafe_posix_mode(tok: &str) -> bool {
    let b = strip_posix_acl_suffix(tok).as_bytes();
    b.len() == 10
        && matches!(b[0], b'l' | b'b' | b'c' | b'p' | b's' | b'h' | b'?')
        && is_strict_posix_mode_chars(&b[1..10])
}

pub(super) fn is_strict_win32_flags(tok: &str) -> bool {
    !tok.is_empty()
        && tok.bytes().all(|b| {
            matches!(
                b,
                b'D' | b'R'
                    | b'S'
                    | b'H'
                    | b'A'
                    | b'L'
                    | b'N'
                    | b'C'
                    | b'I'
                    | b'E'
                    | b'O'
                    | b'T'
                    | b'X'
                    | b'.'
            )
        })
}

pub(super) fn is_zipinfo_dos_mode(tok: &str) -> bool {
    let b = tok.as_bytes();
    b.len() == 7
        && matches!(b[0], b'-' | b'd' | b'l' | b'b' | b'c' | b'p' | b'?')
        && matches!(b[1], b'r' | b'-')
        && matches!(b[2], b'w' | b'-')
        && matches!(b[3], b'x' | b'-')
        && matches!(b[4], b'a' | b'-')
        && matches!(b[5], b'h' | b'-')
        && matches!(b[6], b's' | b'-')
}

pub(super) fn is_zipinfo_version_token(tok: &str) -> bool {
    let Some((maj, min)) = tok.split_once('.') else {
        return false;
    };
    !maj.is_empty()
        && !min.is_empty()
        && maj.bytes().all(|b| b.is_ascii_digit())
        && min.bytes().all(|b| b.is_ascii_digit())
}

pub(super) fn is_known_7z_slt_key(key: &str) -> bool {
    matches!(
        key,
        "Path"
            | "Folder"
            | "Size"
            | "Packed Size"
            | "Modified"
            | "Created"
            | "Accessed"
            | "Metadata Changed"
            | "Attributes"
            | "Encrypted"
            | "Comment"
            | "Short Comment"
            | "Commented"
            | "Method"
            | "Block"
            | "CRC"
            | "Checksum"
            | "SHA-1"
            | "SHA-256"
            | "Host OS"
            | "File System"
            | "Characteristics"
            | "Symbolic Link"
            | "Hard Link"
            | "Link"
            | "Copy Link"
            | "Device Major"
            | "Device Minor"
            | "Dev Major"
            | "Dev Minor"
            | "Offset"
            | "Position"
            | "Volume Index"
            | "Volume"
            | "Physical Size"
            | "Headers Size"
            | "Solid"
            | "Blocks"
            | "Multivolume"
            | "Volumes"
            | "Mode"
            | "User"
            | "Group"
            | "User ID"
            | "Group ID"
            | "NT Security"
            | "Time Type"
            | "Read-only"
            | "Split Before"
            | "Split After"
            | "Anti"
            | "Tail Size"
            | "Embedded Stub Size"
            | "Alternate Stream"
            | "Alternate Streams"
            | "Alternate Streams Size"
            | "Dictionary Size"
            | "Path Prefix"
            | "Creator Application"
            | "Error"
            | "Warning"
            | "Error Type"
            | "Deleted"
            | "Tree"
            | "Total Size"
            | "Free Space"
            | "Label"
            | "Local Name"
            | "Unpack Size"
            | "Stream ID"
            | "Out Name"
            | "ArcFileName"
            | "IsHash"
            | "Virtual Address"
            | "ID"
            | "Name"
            | "Type"
            | "Version"
            | "Code Page"
            | "Errors"
            | "Warnings"
            | "Virtual Size"
            | "SubType"
            | "Provider"
            | "Cluster Size"
            | "Sector Size"
            | "CPU"
            | "64-bit"
            | "Flags"
            | "Big-endian"
            | "Short Name"
            | "Links"
            | "iNode"
            | "Num Blocks"
            | "Streams"
            | "Total Physical Size"
    )
}

pub(super) fn is_known_unrar_vt_key(key_low: &str) -> bool {
    matches!(
        key_low,
        "name"
            | "type"
            | "target"
            | "size"
            | "packed size"
            | "ratio"
            | "mtime"
            | "ctime"
            | "atime"
            | "attributes"
            | "crc32"
            | "crc32 mac"
            | "pack-crc32"
            | "blake2"
            | "blake2sp"
            | "blake2 mac"
            | "pack-blake2"
            | "host os"
            | "original os"
            | "compression"
            | "flags"
            | "service"
            | "version"
            | "file version"
            | "encrypted"
            | "unix owner"
            | "acl"
            | "hard link"
            | "symbolic link"
            | "ntfs stream"
            | "redirection"
            | "hash"
            | "sha256"
            | "volume"
    )
}

pub(super) fn has_path_traversal_dotdot(val: &str) -> bool {
    let v = val.trim();
    v.split(['/', '\\']).any(|seg| {
        let t = seg.trim();
        t == ".."
            || t.split_whitespace().any(|w| w == "..")
            || t.rsplit_once(':')
                .is_some_and(|(_, after)| after.trim() == "..")
    })
}

pub(super) fn is_valid_archive_timestamp(val: &str, allow_empty: bool) -> bool {
    let v = val.trim();
    if v.is_empty() {
        return allow_empty;
    }
    if v == "????-??-?? ??:??" || v == "????-??-?? ??:??:??" {
        return true;
    }
    if v.contains("..") || v.contains('/') || v.contains('\\') {
        return false;
    }
    v.as_bytes().first().is_some_and(|b| b.is_ascii_digit())
        && v.bytes().all(|b| {
            b.is_ascii_digit() || matches!(b, b'-' | b':' | b'.' | b',' | b' ' | b'T' | b'Z' | b'+')
        })
}

pub(super) fn is_valid_7z_size_token(val: &str) -> bool {
    let v = val.trim();
    if v.is_empty() {
        return true;
    }
    let bytes = v.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() && bytes[idx].is_ascii_digit() {
        idx += 1;
    }
    if idx == 0 {
        return false;
    }
    while idx < bytes.len() && bytes[idx] == b' ' {
        idx += 1;
    }
    let unit = &bytes[idx..];
    unit.len() <= 4 && unit.iter().all(|b| b.is_ascii_alphabetic())
}

pub(super) fn is_valid_7z_hex_or_addr(val: &str) -> bool {
    let v = val.trim();
    if v.is_empty() {
        return true;
    }
    let hex = v
        .strip_prefix("0x")
        .or_else(|| v.strip_prefix("0X"))
        .unwrap_or(v);
    !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(super) fn validate_unrar_header_line(
    trimmed: &str,
    allow_banner: bool,
) -> Result<bool, ArchiveError> {
    if allow_banner && trimmed.starts_with("UNRAR ") {
        if trimmed.bytes().any(|b| b < 0x20 && b != b'\t')
            || has_path_traversal_dotdot(trimmed)
            || trimmed.contains('\\')
        {
            return Err(ArchiveError::UnsafePath(format!(
                "Malformed RAR banner line rejected: {trimmed}"
            )));
        }
        return Ok(true);
    }
    if let Some(rest) = trimmed.strip_prefix("Archive:") {
        if rest.bytes().any(|b| b < 0x20 && b != b'\t') || has_path_traversal_dotdot(rest) {
            return Err(ArchiveError::UnsafePath(format!(
                "Suspicious RAR Archive header rejected: {trimmed}"
            )));
        }
        return Ok(true);
    }
    if let Some(rest) = trimmed.strip_prefix("Original name:") {
        if rest.bytes().any(|b| b < 0x20 && b != b'\t') || has_path_traversal_dotdot(rest) {
            return Err(ArchiveError::UnsafePath(format!(
                "Suspicious RAR Original name header rejected: {trimmed}"
            )));
        }
        return Ok(true);
    }
    if let Some(rest) = trimmed.strip_prefix("Original time:") {
        if !is_valid_archive_timestamp(rest, false) {
            return Err(ArchiveError::UnsafePath(format!(
                "Malformed RAR Original time header rejected: {trimmed}"
            )));
        }
        return Ok(true);
    }
    if trimmed.starts_with("Details:") {
        let valid = trimmed.starts_with("Details: RAR ")
            && !trimmed.bytes().any(|b| b < 0x20 && b != b'\t')
            && !trimmed.contains("..")
            && !trimmed.contains('/')
            && !trimmed.contains('\\');
        if !valid {
            return Err(ArchiveError::UnsafePath(format!(
                "Malformed RAR Details header rejected: {trimmed}"
            )));
        }
        return Ok(true);
    }
    if let Some(rest) = trimmed.strip_prefix("Volume ") {
        if rest.bytes().any(|b| b < 0x20 && b != b'\t')
            || rest.contains("..")
            || rest.contains('/')
            || rest.contains('\\')
        {
            return Err(ArchiveError::UnsafePath(format!(
                "Malformed RAR Volume header rejected: {trimmed}"
            )));
        }
        return Ok(true);
    }
    if trimmed.starts_with("----") {
        if !trimmed.bytes().all(|b| b == b'-') {
            return Err(ArchiveError::UnsafePath(format!(
                "Malformed RAR separator line rejected: {trimmed}"
            )));
        }
        return Ok(true);
    }
    Ok(false)
}

pub(super) fn is_valid_unrar_attributes_syntax(attrs: &str) -> bool {
    let trimmed = attrs.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed == "?" {
        return true;
    }
    trimmed.split_whitespace().all(|tok| {
        if let Some((win_prefix, posix_suffix)) = tok.split_once('_') {
            (win_prefix.is_empty() || is_strict_win32_flags(win_prefix))
                && is_strict_posix_mode(posix_suffix)
        } else {
            is_strict_posix_mode(tok)
                || is_strict_win32_flags(tok)
                || (tok.len() <= 16 && tok.bytes().all(|b| b.is_ascii_hexdigit()))
        }
    })
}

/// Detect symlink, reparse point, or special device node in `7z`/`unrar` attribute strings.
/// Handles combined Win32+POSIX tokens (`A_lrwxrwxrwx`, `_lrwxrwxrwx`, `A_crw-rw----+`, etc.),
/// standalone 10-char (or 11-char ACL/xattr-suffixed) POSIX modes (`[lbcpsh?][rwx\-sStT]{9}[+@.]?`),
/// and strict Win32 flag tokens (`[DRSHALNCIEOTX.]+` containing `'L'`), never false-matching prose
/// words like `License`/`Linux`/`AetherDL`.
pub(super) fn is_unsafe_archive_attrs(attrs: &str) -> bool {
    let trimmed = attrs.trim();
    if trimmed.is_empty() {
        return false;
    }
    for tok in trimmed.split_whitespace() {
        if let Some((win_prefix, posix_suffix)) = tok.split_once('_') {
            if !win_prefix.is_empty()
                && is_strict_win32_flags(win_prefix)
                && win_prefix.contains('L')
            {
                return true;
            }
            if is_unsafe_posix_mode(posix_suffix) {
                return true;
            }
            continue;
        }
        if is_unsafe_posix_mode(tok) {
            return true;
        }
        if is_strict_win32_flags(tok) && tok.contains('L') {
            return true;
        }
    }
    false
}

pub(super) fn is_7z_dir_attrs(raw: &str) -> bool {
    for tok in raw.split_whitespace() {
        if let Some((win_prefix, posix_suffix)) = tok.split_once('_') {
            if !win_prefix.is_empty()
                && is_strict_win32_flags(win_prefix)
                && win_prefix.contains('D')
            {
                return true;
            }
            if is_strict_posix_mode(posix_suffix) && posix_suffix.starts_with('d') {
                return true;
            }
            continue;
        }
        if is_strict_posix_mode(tok) && tok.starts_with('d') {
            return true;
        }
        if is_strict_win32_flags(tok) && tok.contains('D') {
            return true;
        }
    }
    false
}

pub(super) fn validate_7z_slt_listing(
    stdout: &str,
    dest_dir: &Path,
    budget: ArchiveBudget,
) -> Result<u64, ArchiveError> {
    let mut in_entries = false;
    let mut archive_type: Option<String> = None;
    let mut cur_path: Option<String> = None;
    let mut cur_is_dir = false;
    let mut seen_keys: HashSet<&str> = HashSet::new();
    let mut entry_count: usize = 0;
    let mut total_size: u64 = 0;
    let mut cur_size: Option<u64> = None;
    let mut cur_unpack_size: Option<u64> = None;

    let flush_entry_size = |total: &mut u64,
                            sz: &mut Option<u64>,
                            usz: &mut Option<u64>,
                            is_dir: &mut bool,
                            path: &Option<String>|
     -> Result<(), ArchiveError> {
        let dir = std::mem::take(is_dir);
        let parsed_sz = sz.take();
        let parsed_usz = usz.take();
        if !dir && parsed_sz.is_none() && parsed_usz.is_none() {
            return Err(ArchiveError::Failed(format!(
                "7z listing missing uncompressed size for non-directory entry: {}",
                path.as_deref().unwrap_or("<unknown>")
            )));
        }
        let entry_sz = parsed_sz.unwrap_or(0).max(parsed_usz.unwrap_or(0));
        *total = total.saturating_add(entry_sz);
        if budget.exceeds_limit(*total, None) {
            return Err(ArchiveError::ArchiveBomb(format!(
                "7z listing exceeded safe expansion limit ({} cumulative bytes declared from {}-byte root archive, max {MAX_ARCHIVE_EXPANSION_RATIO}x)",
                budget.prior_extracted_bytes.saturating_add(*total),
                budget.root_archive_disk_size
            )));
        }
        Ok(())
    };

    for raw_line in stdout.lines() {
        let line = raw_line.trim_end_matches('\r');
        if !in_entries {
            if line.starts_with("----------") {
                in_entries = true;
            } else if let Some(rest) = line.strip_prefix("Type = ") {
                archive_type = Some(rest.trim().to_ascii_lowercase());
            }
            continue;
        }
        if line.is_empty() {
            if cur_path.is_some() {
                flush_entry_size(
                    &mut total_size,
                    &mut cur_size,
                    &mut cur_unpack_size,
                    &mut cur_is_dir,
                    &cur_path,
                )?;
            }
            cur_path = None;
            cur_is_dir = false;
            seen_keys.clear();
            continue;
        }
        let Some((key, val)) = line.split_once(" = ") else {
            return Err(ArchiveError::UnsafePath(format!(
                "Malformed 7z listing line rejected (possible embedded newline): {line}"
            )));
        };
        if key != key.trim() || !is_known_7z_slt_key(key) {
            return Err(ArchiveError::UnsafePath(format!(
                "Unknown 7z listing metadata key rejected (possible embedded newline): {key}"
            )));
        }
        if cur_path.is_none() && key != "Path" {
            let is_single_stream = matches!(
                archive_type.as_deref(),
                Some("xz" | "bzip2" | "gzip" | "zstd")
            );
            if is_single_stream && entry_count == 0 {
                cur_path = Some("<stream>".to_string());
                cur_is_dir = false;
                entry_count = 1;
            } else {
                return Err(ArchiveError::UnsafePath(format!(
                    "7z entry block must begin with Path, got: {key}"
                )));
            }
        }
        if !seen_keys.insert(key) {
            return Err(ArchiveError::UnsafePath(format!(
                "Duplicate 7z listing key '{key}' in entry (possible embedded newline): {}",
                cur_path.as_deref().unwrap_or(val.trim())
            )));
        }
        if val.bytes().any(|b| b < 0x20 && b != b'\t') {
            return Err(ArchiveError::UnsafePath(format!(
                "Control character rejected in 7z listing field '{key}'"
            )));
        }
        if key != "Path" {
            if has_path_traversal_dotdot(val) || val.contains('\\') {
                return Err(ArchiveError::UnsafePath(format!(
                    "Suspicious path/traversal content rejected in 7z field '{key}': {val}"
                )));
            }
            let slash_allowed = matches!(
                key,
                "Comment"
                    | "Short Comment"
                    | "Host OS"
                    | "File System"
                    | "Creator Application"
                    | "Method"
            );
            if !slash_allowed && val.contains('/') {
                return Err(ArchiveError::UnsafePath(format!(
                    "Unexpected path separator rejected in 7z field '{key}': {val}"
                )));
            }
        }
        match key {
            "Path" => {
                if val.is_empty() {
                    return Err(ArchiveError::UnsafePath(
                        "Empty 7z entry path rejected".into(),
                    ));
                }
                entry_count = entry_count.saturating_add(1);
                if entry_count > MAX_ARCHIVE_ENTRIES {
                    return Err(ArchiveError::ArchiveBomb(format!(
                        "7z listing exceeds maximum entry limit ({MAX_ARCHIVE_ENTRIES})"
                    )));
                }
                // Preserve exact leading/trailing spaces in `Path = ...` value.
                let _ = validate_cli_archive_member_path(val, dest_dir)?;
                cur_path = Some(val.to_string());
                cur_is_dir = val.ends_with('/') || val.ends_with('\\');
            }
            "Symbolic Link" | "Hard Link" | "Link" | "Copy Link" | "Device Major"
            | "Device Minor" | "Dev Major" | "Dev Minor" => {
                if !val.trim().is_empty() || val.chars().any(|c| c.is_control()) {
                    return Err(ArchiveError::UnsafePath(format!(
                        "Archive link/device entry rejected ({key}): {}",
                        cur_path.as_deref().unwrap_or(val.trim())
                    )));
                }
            }
            "Alternate Stream" => {
                let v = val.trim();
                if !v.is_empty() && v != "-" {
                    return Err(ArchiveError::UnsafePath(format!(
                        "Archive alternate data stream rejected: {}",
                        cur_path.as_deref().unwrap_or(v)
                    )));
                }
            }
            "Attributes" | "Mode" => {
                if is_unsafe_archive_attrs(val) || val.contains('/') || val.contains('\\') {
                    return Err(ArchiveError::UnsafePath(format!(
                        "Archive symlink/reparse or malformed attributes rejected: {}",
                        cur_path.as_deref().unwrap_or(val.trim())
                    )));
                }
                if is_7z_dir_attrs(val) {
                    cur_is_dir = true;
                }
            }
            "Folder" | "Encrypted" | "Solid" | "Multivolume" | "Anti" | "Split Before"
            | "Split After" | "64-bit" | "Big-endian" | "Commented" | "Read-only" | "Deleted"
            | "IsHash" | "Tree" => {
                let v = val.trim();
                if !v.is_empty() && v != "+" && v != "-" {
                    return Err(ArchiveError::UnsafePath(format!(
                        "Malformed 7z boolean field '{key}' rejected (possible embedded newline): {val}"
                    )));
                }
                if key == "Folder" && v == "+" {
                    cur_is_dir = true;
                }
            }
            "Modified" | "Created" | "Accessed" | "Metadata Changed" => {
                if !is_valid_archive_timestamp(val, true) {
                    return Err(ArchiveError::UnsafePath(format!(
                        "Malformed 7z timestamp field '{key}' rejected (possible embedded newline): {val}"
                    )));
                }
            }
            "Size" | "Unpack Size" => {
                let v = val.trim();
                if !v.is_empty() {
                    if !v.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(ArchiveError::UnsafePath(format!(
                            "Malformed 7z numeric field '{key}' rejected (possible embedded newline): {val}"
                        )));
                    }
                    let parsed = v.parse::<u64>().unwrap_or(u64::MAX);
                    if key == "Size" {
                        cur_size = Some(parsed);
                    } else {
                        cur_unpack_size = Some(parsed);
                    }
                    let projected = total_size
                        .saturating_add(cur_size.unwrap_or(0).max(cur_unpack_size.unwrap_or(0)));
                    if budget.exceeds_limit(projected, None) {
                        return Err(ArchiveError::ArchiveBomb(format!(
                            "7z listing exceeded safe expansion limit ({} cumulative bytes declared from {}-byte root archive, max {MAX_ARCHIVE_EXPANSION_RATIO}x)",
                            budget.prior_extracted_bytes.saturating_add(projected),
                            budget.root_archive_disk_size
                        )));
                    }
                }
            }
            "Packed Size"
            | "Offset"
            | "Volume Index"
            | "Physical Size"
            | "Headers Size"
            | "Block"
            | "Blocks"
            | "Volumes"
            | "Links"
            | "iNode"
            | "Num Blocks"
            | "Streams"
            | "Total Physical Size"
            | "Tail Size"
            | "Embedded Stub Size"
            | "Virtual Size"
            | "Cluster Size"
            | "Sector Size"
            | "User ID"
            | "Group ID"
            | "Position"
            | "Alternate Streams"
            | "Alternate Streams Size"
            | "Stream ID"
            | "Total Size"
            | "Free Space" => {
                let v = val.trim();
                if !v.is_empty() && !v.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(ArchiveError::UnsafePath(format!(
                        "Malformed 7z numeric field '{key}' rejected (possible embedded newline): {val}"
                    )));
                }
            }
            "Dictionary Size" => {
                if !is_valid_7z_size_token(val) {
                    return Err(ArchiveError::UnsafePath(format!(
                        "Malformed 7z Dictionary Size field rejected (possible embedded newline): {val}"
                    )));
                }
            }
            "CRC" | "SHA-1" | "SHA-256" | "Checksum" => {
                let v = val.trim();
                if !v.is_empty() && !v.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(ArchiveError::UnsafePath(format!(
                        "Malformed 7z checksum field '{key}' rejected (possible embedded newline): {val}"
                    )));
                }
            }
            "Virtual Address" if !is_valid_7z_hex_or_addr(val) => {
                return Err(ArchiveError::UnsafePath(format!(
                    "Malformed 7z Virtual Address field rejected (possible embedded newline): {val}"
                )));
            }
            _ => {}
        }
    }
    if cur_path.is_some() {
        flush_entry_size(
            &mut total_size,
            &mut cur_size,
            &mut cur_unpack_size,
            &mut cur_is_dir,
            &cur_path,
        )?;
    }
    if !in_entries {
        return Err(ArchiveError::UnsafePath(
            "7z listing missing '----------' entry separator (fail-closed)".into(),
        ));
    }
    ensure_disk_space(dest_dir, total_size, None).map_err(ArchiveError::InsufficientDiskSpace)?;
    Ok(total_size)
}

/// Validate `unrar vt` output; returns `Ok(Some(total_size))` if technical `Name:` entries were
/// parsed and passed path/symlink/entry-count/bomb/disk-space checks, or `Ok(None)` if no
/// technical `Name:` entries were found.
pub(super) fn validate_unrar_vt_listing(
    stdout: &str,
    dest_dir: &Path,
    budget: ArchiveBudget,
) -> Result<Option<u64>, ArchiveError> {
    let mut saw_named = false;
    let mut cur_name: Option<String> = None;
    let mut cur_is_file = false;
    let mut expect_type_next = false;
    let mut seen_fields: HashSet<String> = HashSet::new();
    let mut seen_split_names: HashSet<String> = HashSet::new();
    let mut entry_count: usize = 0;
    let mut total_size: u64 = 0;
    let mut cur_size: Option<u64> = None;
    let mut cur_is_split_continuation = false;
    let mut missing_size_err: Option<String> = None;

    let flush_unrar_entry = |total: &mut u64,
                             sz: &mut Option<u64>,
                             is_cont: &mut bool,
                             is_file: &mut bool,
                             name: &Option<String>,
                             missing_err: &mut Option<String>|
     -> Result<(), ArchiveError> {
        let entry_sz_opt = sz.take();
        let cont = std::mem::take(is_cont);
        let file_entry = std::mem::take(is_file);
        if !cont {
            let entry_sz = match entry_sz_opt {
                Some(v) => v,
                None if file_entry => {
                    if missing_err.is_none() {
                        *missing_err = Some(format!(
                            "RAR file entry has unknown or missing uncompressed Size (cannot enforce bomb/disk-space limits): {}",
                            name.as_deref().unwrap_or("")
                        ));
                    }
                    0
                }
                None => 0,
            };
            *total = total.saturating_add(entry_sz);
            if budget.exceeds_limit(*total, None) {
                return Err(ArchiveError::ArchiveBomb(format!(
                    "RAR listing exceeded safe expansion limit ({} cumulative bytes declared from {}-byte root archive, max {MAX_ARCHIVE_EXPANSION_RATIO}x)",
                    budget.prior_extracted_bytes.saturating_add(*total),
                    budget.root_archive_disk_size
                )));
            }
        }
        Ok(())
    };

    for raw_line in stdout.lines() {
        let line_no_cr = raw_line.trim_end_matches('\r');
        if line_no_cr.is_empty() {
            if cur_name.is_some() && expect_type_next {
                return Err(ArchiveError::UnsafePath(format!(
                    "Unexpected blank continuation after RAR Name entry: {}",
                    cur_name.as_deref().unwrap_or("")
                )));
            }
            if cur_name.is_some() {
                flush_unrar_entry(
                    &mut total_size,
                    &mut cur_size,
                    &mut cur_is_split_continuation,
                    &mut cur_is_file,
                    &cur_name,
                    &mut missing_size_err,
                )?;
            }
            cur_name = None;
            cur_is_file = false;
            expect_type_next = false;
            seen_fields.clear();
            continue;
        }
        let trimmed = line_no_cr.trim_start();
        if cur_name.is_none() {
            if let Some(rest) = trimmed.strip_prefix("Name:") {
                let name = rest.strip_prefix(' ').unwrap_or(rest);
                if name.is_empty() {
                    return Err(ArchiveError::UnsafePath(
                        "Empty RAR entry name rejected".into(),
                    ));
                }
                entry_count = entry_count.saturating_add(1);
                if entry_count > MAX_ARCHIVE_ENTRIES {
                    return Err(ArchiveError::ArchiveBomb(format!(
                        "RAR listing exceeds maximum entry limit ({MAX_ARCHIVE_ENTRIES})"
                    )));
                }
                let _ = validate_cli_archive_member_path(name, dest_dir)?;
                cur_name = Some(name.to_string());
                cur_is_file = false;
                saw_named = true;
                expect_type_next = true;
                cur_size = None;
                cur_is_split_continuation = false;
                seen_fields.clear();
                seen_fields.insert("name".to_string());
            } else if saw_named {
                // Between technical entries, allow ONLY blank lines (above) or validated multi-volume header lines.
                if validate_unrar_header_line(trimmed, false)? {
                    continue;
                }
                return Err(ArchiveError::UnsafePath(format!(
                    "Unexpected line between RAR entries (possible embedded newline): {line_no_cr}"
                )));
            } else {
                // Validate known unrar banner/header lines before entries so prose/paths never false-trigger
                // while rejecting traversal payloads injected into header lines.
                if validate_unrar_header_line(trimmed, true)? {
                    continue;
                }
                // Older tabular unrar output check: inspect tabular entry lines (strict POSIX mode or
                // Win32 attrs followed by numeric size column), rejecting symlinks/reparse points.
                let mut toks = trimmed.split_whitespace();
                let Some(first_tok) = toks.next() else {
                    continue;
                };
                let second_is_size = toks
                    .next()
                    .is_some_and(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()));
                let is_tabular_entry = is_strict_posix_mode(first_tok)
                    || (first_tok.contains('_') && second_is_size)
                    || (is_strict_win32_flags(first_tok) && second_is_size);
                if is_tabular_entry
                    && (is_unsafe_archive_attrs(first_tok) || trimmed.contains(" -> "))
                {
                    return Err(ArchiveError::UnsafePath(format!(
                        "RAR symlink entry rejected: {trimmed}"
                    )));
                }
            }
            continue;
        }

        // Inside an active `Name:` entry block: strictly parse `Key: Value`, require `Type:` first,
        // reject duplicate keys, and validate numeric/syntax constraints.
        let Some((raw_key, raw_val)) = trimmed.split_once(':') else {
            return Err(ArchiveError::UnsafePath(format!(
                "Unexpected continuation line in RAR listing (possible embedded newline): {line_no_cr}"
            )));
        };
        if !raw_val.is_empty() && !raw_val.starts_with(' ') {
            return Err(ArchiveError::UnsafePath(format!(
                "Unexpected continuation line in RAR listing (possible embedded newline): {line_no_cr}"
            )));
        }
        let key_low = raw_key.trim().to_ascii_lowercase();
        if !is_known_unrar_vt_key(&key_low) {
            return Err(ArchiveError::UnsafePath(format!(
                "Unknown RAR listing field rejected (possible embedded newline): {line_no_cr}"
            )));
        }
        if expect_type_next {
            if key_low != "type" {
                return Err(ArchiveError::UnsafePath(format!(
                    "Expected RAR Type: immediately after Name:, got: {line_no_cr}"
                )));
            }
            expect_type_next = false;
        }
        if !seen_fields.insert(key_low.clone()) {
            return Err(ArchiveError::UnsafePath(format!(
                "Duplicate RAR listing field '{key_low}' in entry (possible embedded newline): {}",
                cur_name.as_deref().unwrap_or("")
            )));
        }
        if raw_val.bytes().any(|b| b < 0x20 && b != b'\t') {
            return Err(ArchiveError::UnsafePath(format!(
                "Control character rejected in RAR listing field '{key_low}'"
            )));
        }

        match key_low.as_str() {
            "type" => {
                let ty = raw_val.trim().to_ascii_lowercase();
                if ty == "file" {
                    cur_is_file = true;
                } else if ty == "directory" {
                    cur_is_file = false;
                } else {
                    return Err(ArchiveError::UnsafePath(format!(
                        "RAR non-regular entry ({ty}) rejected: {}",
                        cur_name.as_deref().unwrap_or(ty.as_str())
                    )));
                }
            }
            "target" | "hard link" | "symbolic link" | "redirection" | "ntfs stream" => {
                if !raw_val.trim().is_empty() {
                    return Err(ArchiveError::UnsafePath(format!(
                        "RAR link/stream target rejected: {}",
                        cur_name.as_deref().unwrap_or(raw_val.trim())
                    )));
                }
            }
            "size" => {
                let v = raw_val.trim();
                if v != "?" {
                    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(ArchiveError::UnsafePath(format!(
                            "Malformed RAR numeric field '{key_low}' rejected: {line_no_cr}"
                        )));
                    }
                    cur_size = Some(v.parse::<u64>().unwrap_or(u64::MAX));
                }
            }
            "packed size" | "file version" => {
                let v = raw_val.trim();
                if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(ArchiveError::UnsafePath(format!(
                        "Malformed RAR numeric field '{key_low}' rejected: {line_no_cr}"
                    )));
                }
            }
            "ratio" => {
                let v = raw_val.trim();
                let valid_ratio = matches!(v, "-->" | "<--" | "<->")
                    || v.strip_suffix('%')
                        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
                if !valid_ratio {
                    return Err(ArchiveError::UnsafePath(format!(
                        "Malformed RAR Ratio field rejected: {line_no_cr}"
                    )));
                }
                if v == "-->" {
                    if let Some(ref nm) = cur_name {
                        seen_split_names.insert(nm.clone());
                    }
                } else if matches!(v, "<--" | "<->")
                    && cur_name
                        .as_deref()
                        .is_some_and(|nm| seen_split_names.contains(nm))
                {
                    cur_is_split_continuation = true;
                }
            }
            "mtime" | "ctime" | "atime" => {
                if !is_valid_archive_timestamp(raw_val, false) {
                    return Err(ArchiveError::UnsafePath(format!(
                        "Malformed RAR timestamp field '{key_low}' rejected: {line_no_cr}"
                    )));
                }
            }
            "crc32" | "crc32 mac" | "pack-crc32" | "blake2" | "blake2sp" | "blake2 mac"
            | "pack-blake2" | "hash" | "sha256" => {
                let v = raw_val.trim();
                if v.is_empty() || !v.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(ArchiveError::UnsafePath(format!(
                        "Malformed RAR checksum field '{key_low}' rejected: {line_no_cr}"
                    )));
                }
            }
            "host os" | "original os" => {
                let v = raw_val.trim();
                let slash_ok = !v.contains('/') || v.eq_ignore_ascii_case("OS/2");
                if v.is_empty() || v.contains("..") || v.contains('\\') || !slash_ok {
                    return Err(ArchiveError::UnsafePath(format!(
                        "Malformed RAR OS field '{key_low}' rejected: {line_no_cr}"
                    )));
                }
            }
            "compression" => {
                let v = raw_val.trim();
                if v.is_empty()
                    || v.contains("..")
                    || v.contains('/')
                    || v.contains('\\')
                    || !v.bytes().all(|b| (0x20..=0x7E).contains(&b))
                {
                    return Err(ArchiveError::UnsafePath(format!(
                        "Malformed RAR Compression field rejected: {line_no_cr}"
                    )));
                }
            }
            "flags" => {
                let v = raw_val.trim();
                if v.contains("..")
                    || v.contains('/')
                    || v.contains('\\')
                    || !v.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b' ' | b'-' | b'_' | b',')
                    })
                {
                    return Err(ArchiveError::UnsafePath(format!(
                        "Malformed RAR Flags field rejected: {line_no_cr}"
                    )));
                }
            }
            "unix owner" | "service" => {
                let v = raw_val.trim();
                if v.is_empty() || v.contains("..") || v.contains('/') || v.contains('\\') {
                    return Err(ArchiveError::UnsafePath(format!(
                        "Malformed RAR field '{key_low}' rejected: {line_no_cr}"
                    )));
                }
            }
            "attributes"
                if is_unsafe_archive_attrs(raw_val)
                    || !is_valid_unrar_attributes_syntax(raw_val) =>
            {
                return Err(ArchiveError::UnsafePath(format!(
                    "RAR symlink/reparse or malformed attributes rejected: {}",
                    cur_name.as_deref().unwrap_or(raw_val.trim())
                )));
            }
            "attributes" => {}
            _ => {
                let v = raw_val.trim();
                if v.contains("..") || v.contains('/') || v.contains('\\') {
                    return Err(ArchiveError::UnsafePath(format!(
                        "Malformed RAR field '{key_low}' rejected: {line_no_cr}"
                    )));
                }
            }
        }
    }
    if cur_name.is_some() {
        if expect_type_next {
            return Err(ArchiveError::UnsafePath(format!(
                "RAR entry missing required Type: field: {}",
                cur_name.as_deref().unwrap_or("")
            )));
        }
        flush_unrar_entry(
            &mut total_size,
            &mut cur_size,
            &mut cur_is_split_continuation,
            &mut cur_is_file,
            &cur_name,
            &mut missing_size_err,
        )?;
    }
    if let Some(msg) = missing_size_err {
        return Err(ArchiveError::ArchiveBomb(msg));
    }
    if !saw_named {
        return Ok(None);
    }
    ensure_disk_space(dest_dir, total_size, None).map_err(ArchiveError::InsufficientDiskSpace)?;
    Ok(Some(total_size))
}

pub(super) fn validate_unzip_zipinfo_listing(
    zipinfo_verbose: &str,
    zipinfo_names: &str,
    dest_dir: &Path,
    budget: ArchiveBudget,
) -> Result<u64, ArchiveError> {
    let mut tabular_count: usize = 0;
    let mut total_size: u64 = 0;
    for raw_line in zipinfo_verbose.lines() {
        let line = raw_line.trim_start();
        let mut toks = line.split_whitespace();
        let Some(first_tok) = toks.next() else {
            continue;
        };
        let second_tok = toks.next();
        // Inspect ONLY tabular zipinfo entry lines (ignoring Archive/summary/comment prose)
        let is_tabular_entry = is_strict_posix_mode(first_tok)
            || is_zipinfo_dos_mode(first_tok)
            || ((is_strict_win32_flags(first_tok) || first_tok.contains('_'))
                && second_tok.is_some_and(is_zipinfo_version_token));
        if !is_tabular_entry {
            continue;
        }
        tabular_count = tabular_count.saturating_add(1);
        if tabular_count > MAX_ARCHIVE_ENTRIES {
            return Err(ArchiveError::ArchiveBomb(format!(
                "ZIP listing exceeds maximum entry limit ({MAX_ARCHIVE_ENTRIES})"
            )));
        }
        let unsafe_dos_type =
            is_zipinfo_dos_mode(first_tok) && !matches!(first_tok.as_bytes()[0], b'-' | b'd');
        if unsafe_dos_type || is_unsafe_archive_attrs(first_tok) {
            return Err(ArchiveError::UnsafePath(format!(
                "ZIP symlink/special entry rejected: {line}"
            )));
        }
        // zipinfo columns: `<mode> <ver> <os> <uncompressed_size> ...`
        let _os_tok = toks.next();
        let Some(size_tok) = toks.next() else {
            return Err(ArchiveError::UnsafePath(format!(
                "Malformed zipinfo entry missing uncompressed size: {line}"
            )));
        };
        if size_tok.is_empty() || !size_tok.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ArchiveError::UnsafePath(format!(
                "Malformed zipinfo uncompressed size token '{size_tok}': {line}"
            )));
        }
        let entry_sz = size_tok.parse::<u64>().unwrap_or(u64::MAX);
        total_size = total_size.saturating_add(entry_sz);
        if budget.exceeds_limit(total_size, None) {
            return Err(ArchiveError::ArchiveBomb(format!(
                "ZIP listing exceeded safe expansion limit ({} cumulative bytes declared from {}-byte root archive, max {MAX_ARCHIVE_EXPANSION_RATIO}x)",
                budget.prior_extracted_bytes.saturating_add(total_size),
                budget.root_archive_disk_size
            )));
        }
    }
    let mut name_count: usize = 0;
    for raw_line in zipinfo_names.lines() {
        let name = raw_line.trim_end_matches('\r');
        if name.is_empty() {
            continue;
        }
        name_count = name_count.saturating_add(1);
        if name_count > MAX_ARCHIVE_ENTRIES {
            return Err(ArchiveError::ArchiveBomb(format!(
                "ZIP listing exceeds maximum entry limit ({MAX_ARCHIVE_ENTRIES})"
            )));
        }
        let _ = validate_cli_archive_member_path(name, dest_dir)?;
    }
    if name_count != tabular_count {
        return Err(ArchiveError::UnsafePath(format!(
            "Archive zipinfo listing entry-count mismatch ({tabular_count} tabular vs {name_count} names; possible embedded newline or malformed output)"
        )));
    }
    ensure_disk_space(dest_dir, total_size, None).map_err(ArchiveError::InsufficientDiskSpace)?;
    Ok(total_size)
}

pub(super) fn validate_bsdtar_listing(
    verbose_out: &str,
    names_out: &str,
    dest_dir: &Path,
    budget: ArchiveBudget,
) -> Result<u64, ArchiveError> {
    let verbose_lines: Vec<&str> = verbose_out
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.is_empty())
        .collect();
    let name_lines: Vec<&str> = names_out
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.is_empty())
        .collect();
    if verbose_lines.len() != name_lines.len() {
        return Err(ArchiveError::UnsafePath(format!(
            "Archive bsdtar listing line-count mismatch ({} verbose vs {} names; possible embedded newline)",
            verbose_lines.len(),
            name_lines.len()
        )));
    }
    if verbose_lines.len() > MAX_ARCHIVE_ENTRIES {
        return Err(ArchiveError::ArchiveBomb(format!(
            "bsdtar listing exceeds maximum entry limit ({MAX_ARCHIVE_ENTRIES})"
        )));
    }
    let mut total_size: u64 = 0;
    for (v_line, name) in verbose_lines.iter().zip(name_lines.iter()) {
        let line = v_line.trim_start();
        let Some(first_tok) = line.split_whitespace().next() else {
            return Err(ArchiveError::UnsafePath(format!(
                "Malformed bsdtar listing line rejected: {v_line}"
            )));
        };
        let mode = strip_posix_acl_suffix(first_tok);
        let allowed_mode = mode.len() == 10
            && matches!(mode.as_bytes()[0], b'-' | b'd')
            && is_strict_posix_mode_chars(&mode.as_bytes()[1..10]);
        if !allowed_mode {
            return Err(ArchiveError::UnsafePath(format!(
                "Archive non-regular or malformed bsdtar entry rejected: {line}"
            )));
        }
        let _ = validate_cli_archive_member_path(name, dest_dir)?;
        let parsed_size: Option<u64> = v_line.strip_suffix(name).and_then(|prefix| {
            let basic_ok = (prefix.ends_with(' ') || prefix.ends_with('\t'))
                && !prefix.contains(" link to ")
                && !prefix.contains(" -> ")
                && !prefix.ends_with(" link ");
            if !basic_ok {
                return None;
            }
            let ptoks: Vec<&str> = prefix.split_whitespace().collect();
            if ptoks.len() < 6 {
                return None;
            }
            let is_digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
            let nlink_ok = is_digits(ptoks[1]);
            let size_tok = ptoks[ptoks.len() - 4];
            let size_ok = is_digits(size_tok);
            let time_or_year = ptoks[ptoks.len() - 1];
            let time_ok = if let Some((hh, mm)) = time_or_year.split_once(':') {
                (1..=2).contains(&hh.len()) && mm.len() == 2 && is_digits(hh) && is_digits(mm)
            } else {
                time_or_year.len() >= 4 && is_digits(time_or_year)
            };
            if nlink_ok && size_ok && time_ok {
                Some(size_tok.parse::<u64>().unwrap_or(u64::MAX))
            } else {
                None
            }
        });
        let Some(entry_sz) = parsed_size else {
            return Err(ArchiveError::UnsafePath(format!(
                "Archive link or mismatched bsdtar entry rejected: {line}"
            )));
        };
        total_size = total_size.saturating_add(entry_sz);
        if budget.exceeds_limit(total_size, None) {
            return Err(ArchiveError::ArchiveBomb(format!(
                "bsdtar listing exceeded safe expansion limit ({} cumulative bytes declared from {}-byte root archive, max {MAX_ARCHIVE_EXPANSION_RATIO}x)",
                budget.prior_extracted_bytes.saturating_add(total_size),
                budget.root_archive_disk_size
            )));
        }
    }
    ensure_disk_space(dest_dir, total_size, None).map_err(ArchiveError::InsufficientDiskSpace)?;
    Ok(total_size)
}

pub(super) fn has_cli_archive_wildcards(path_str: &str) -> bool {
    path_str.chars().any(|c| matches!(c, '*' | '?'))
}

pub(super) fn run_7z_cli(
    bin: &Path,
    src: &Path,
    dest_dir: &Path,
    password: &str,
    cancel: &Option<CancelToken>,
    budget: ArchiveBudget,
) -> Result<(), ArchiveError> {
    let safe_src = safe_cli_archive_path(src)?;
    if has_cli_archive_wildcards(&safe_src) {
        return Err(ArchiveError::UnsafePath(format!(
            "Refusing 7z CLI extraction on wildcard archive path: {safe_src}"
        )));
    }
    // Pre-list with `7z l -slt --` BEFORE extraction to block symlinks/reparse points, zip-slip, and archive bombs!
    let list_args = vec![
        "l".to_string(),
        "-slt".to_string(),
        "-y".to_string(),
        format!("-p{password}"),
        "--".to_string(),
        safe_src.clone(),
    ];
    let listing = run_listing_cli(bin, &list_args, password, cancel)?;
    let _ = validate_7z_slt_listing(&listing, dest_dir, budget)?;

    let args = vec![
        "x".to_string(),
        "-y".to_string(),
        format!("-p{password}"),
        format!("-o{}", dest_dir.to_string_lossy()),
        "--".to_string(),
        safe_src,
    ];
    run_extractor_cli(bin, &args, password, cancel)
}

pub(super) fn run_unrar_cli(
    bin: &Path,
    src: &Path,
    dest_dir: &Path,
    password: &str,
    cancel: &Option<CancelToken>,
    budget: ArchiveBudget,
) -> Result<(), ArchiveError> {
    let bin_name = bin
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if bin_name == "unrar-free" || bin_name == "unrar-free.exe" {
        return Err(ArchiveError::ToolMissing(
            "unrar-free does not safely support symlink blocking; install official unrar or 7-Zip"
                .into(),
        ));
    }

    let safe_src = safe_cli_archive_path(src)?;
    if has_cli_archive_wildcards(&safe_src) {
        return Err(ArchiveError::UnsafePath(format!(
            "Refusing unrar CLI extraction on wildcard archive path: {safe_src}"
        )));
    }
    let pw_arg = if password.is_empty() {
        "-p-".into()
    } else {
        format!("-p{password}")
    };

    // Pre-list with `unrar vt -c- -v -@ --` BEFORE extraction to suppress untrusted comments,
    // cover all volumes in multi-volume sets, and reject symlinks/links, zip-slip, and archive bombs!
    let vt_args = vec![
        "vt".into(),
        "-c-".into(),
        "-v".into(),
        "-y".into(),
        pw_arg.clone(),
        "-@".into(),
        "--".into(),
        safe_src.clone(),
    ];
    let vt_out = run_listing_cli(bin, &vt_args, password, cancel)?;
    if validate_unrar_vt_listing(&vt_out, dest_dir, budget)?.is_none() {
        // `unrar vt` emitted no technical `Name:` entries with sizes. Check `unrar lb` ONLY to
        // distinguish an empty archive from an uninspectable non-empty archive; fail closed rather
        // than blindly extracting unbounded archives whose sizes cannot be verified!
        let lb_args = vec![
            "lb".into(),
            "-c-".into(),
            "-v".into(),
            "-y".into(),
            pw_arg.clone(),
            "-@".into(),
            "--".into(),
            safe_src.clone(),
        ];
        let lb_out = run_listing_cli(bin, &lb_args, password, cancel)?;
        let mut lb_entries: usize = 0;
        for line in lb_out.lines() {
            let member = line.trim_end_matches('\r');
            if !member.is_empty() {
                lb_entries = lb_entries.saturating_add(1);
                if lb_entries > MAX_ARCHIVE_ENTRIES {
                    return Err(ArchiveError::ArchiveBomb(format!(
                        "RAR listing exceeds maximum entry limit ({MAX_ARCHIVE_ENTRIES})"
                    )));
                }
                let _ = validate_cli_archive_member_path(member, dest_dir)?;
            }
        }
        if lb_entries == 0 {
            return Ok(());
        }
        return Err(ArchiveError::Failed(
            "unrar technical listing (vt) returned no inspectable entry sizes; refusing unbounded extraction via unrar lb"
                .into(),
        ));
    }

    let sep = std::path::MAIN_SEPARATOR;
    let mut dest_s = dest_dir.to_string_lossy().into_owned();
    if !dest_s.ends_with('/') && !dest_s.ends_with('\\') {
        dest_s.push(sep);
    }
    // `-ol-` skips symlinks, `-@` disables stdin/listfile parsing, `--` terminates option parsing.
    let args = vec![
        "x".into(),
        "-y".into(),
        "-o+".into(),
        "-ol-".into(),
        pw_arg,
        "-@".into(),
        "--".into(),
        safe_src,
        dest_s,
    ];
    run_extractor_cli(bin, &args, password, cancel)
}

pub(super) fn build_bsdtar_extract_args(
    safe_src: &str,
    dest_dir: &Path,
    password: &str,
) -> Vec<String> {
    let mut args = Vec::new();
    if !password.is_empty() {
        // Single-argument `--passphrase=<pw>` prevents leading-dash passwords from being parsed as options.
        args.push(format!("--passphrase={password}"));
    }
    args.push("-xf".into());
    args.push(safe_src.to_string());
    args.push("-C".into());
    args.push(dest_dir.to_string_lossy().into_owned());
    args
}

pub(super) fn run_bsdtar_cli(
    bin: &Path,
    src: &Path,
    dest_dir: &Path,
    password: &str,
    cancel: &Option<CancelToken>,
    budget: ArchiveBudget,
) -> Result<(), ArchiveError> {
    let safe_src = safe_cli_archive_path(src)?;

    // Pre-list with `-tvf` (symlink/hardlink/size check) and `-tf` (exact path check) BEFORE extracting!
    let mut tv_args = Vec::new();
    let mut t_args = Vec::new();
    if !password.is_empty() {
        let pp = format!("--passphrase={password}");
        tv_args.push(pp.clone());
        t_args.push(pp);
    }
    tv_args.push("-tvf".into());
    tv_args.push(safe_src.clone());
    t_args.push("-tf".into());
    t_args.push(safe_src.clone());

    let tv_out = run_listing_cli(bin, &tv_args, password, cancel)?;
    let t_out = run_listing_cli(bin, &t_args, password, cancel)?;
    let _ = validate_bsdtar_listing(&tv_out, &t_out, dest_dir, budget)?;

    let args = build_bsdtar_extract_args(&safe_src, dest_dir, password);
    run_extractor_cli(bin, &args, password, cancel)
}

pub(super) fn has_unzip_glob_wildcards(path_str: &str) -> bool {
    path_str.chars().any(|c| matches!(c, '*' | '?' | '[' | ']'))
}

pub(super) fn build_unzip_extract_args(
    safe_src: &str,
    dest_dir: &Path,
    password: &str,
) -> Vec<String> {
    // Always pass `-P <password>` (even when empty) so Info-ZIP `unzip` NEVER opens `/dev/tty` to prompt!
    vec![
        "-o".into(),
        "-P".into(),
        password.to_string(),
        safe_src.to_string(),
        "-d".into(),
        dest_dir.to_string_lossy().into_owned(),
    ]
}

pub(super) fn run_unzip_cli(
    bin: &Path,
    src: &Path,
    dest_dir: &Path,
    password: &str,
    cancel: &Option<CancelToken>,
    budget: ArchiveBudget,
) -> Result<(), ArchiveError> {
    let safe_src = safe_cli_archive_path(src)?;
    if has_unzip_glob_wildcards(&safe_src) {
        return Err(ArchiveError::Failed(
            "Archive path contains unzip glob wildcard characters (* ? [ ]); refusing unsafe unzip invocation"
                .into(),
        ));
    }

    // Pre-list with `unzip -Z` (mode/symlink/size check) and `unzip -Z -1` (exact member paths) BEFORE extracting!
    let zv_out = run_listing_cli(bin, &["-Z".into(), safe_src.clone()], password, cancel)?;
    let z1_out = run_listing_cli(
        bin,
        &["-Z".into(), "-1".into(), safe_src.clone()],
        password,
        cancel,
    )?;
    let _ = validate_unzip_zipinfo_listing(&zv_out, &z1_out, dest_dir, budget)?;

    let args = build_unzip_extract_args(&safe_src, dest_dir, password);
    run_extractor_cli(bin, &args, password, cancel)
}
