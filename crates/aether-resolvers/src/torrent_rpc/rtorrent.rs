// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Isolated Unix-socket SCGI XML-RPC manager for `rtorrent` (`libtorrent-rakshasa`)
//! with safe `OwnedFd` PTY management, `EINTR`-safe master draining, and separate
//! public / private (no-DHT/no-PEX) daemon slots.

#![cfg(unix)]

use std::collections::HashMap;
use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use aether_core::fs_io::safe_rmtree;
use aether_core::platform::find_binary;
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use parking_lot::Mutex as SyncMutex;
use regex::Regex;
use tokio::sync::Mutex as AsyncMutex;

use crate::bencode::{normalize_infohash_hex, parse_torrent_bytes, validate_magnet_uri};
use crate::torrent_native::{NativeTorrentConfig, TorrentLiveStats};

use super::{
    child_is_alive, create_private_dir_all, daemon_config_for_slot, is_rpc_not_found_error,
    make_temp_daemon_dir, prepare_rpc_magnet_url, prepare_rpc_torrent_bytes, remove_dir_async,
    safe_delete_path_within_dir, stop_child, stop_child_async, write_private_file,
};

const MAX_SCGI_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// XML-RPC parameter values for rTorrent SCGI calls.
#[derive(Debug, Clone)]
pub enum XmlRpcParam {
    Str(String),
    I64(i64),
    Base64(Vec<u8>),
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Encode an XML-RPC method call wrapped in a netstring-framed SCGI request.
pub fn encode_scgi_xmlrpc(method: &str, params: &[XmlRpcParam]) -> Vec<u8> {
    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><methodCall><methodName>{}</methodName><params>",
        xml_escape(method)
    );
    for p in params {
        xml.push_str("<param><value>");
        match p {
            XmlRpcParam::Str(s) => {
                xml.push_str("<string>");
                xml.push_str(&xml_escape(s));
                xml.push_str("</string>");
            }
            XmlRpcParam::I64(n) => {
                xml.push_str(&format!("<i8>{n}</i8>"));
            }
            XmlRpcParam::Base64(b) => {
                xml.push_str("<base64>");
                xml.push_str(&B64_STD.encode(b));
                xml.push_str("</base64>");
            }
        }
        xml.push_str("</value></param>");
    }
    xml.push_str("</params></methodCall>");

    let body = xml.into_bytes();
    let headers = format!(
        "CONTENT_LENGTH\x00{}\x00SCGI\x001\x00REQUEST_METHOD\x00POST\x00REQUEST_URI\x00/RPC2\x00",
        body.len()
    );
    let mut packet = Vec::with_capacity(headers.len() + body.len() + 16);
    packet.extend_from_slice(format!("{}:", headers.len()).as_bytes());
    packet.extend_from_slice(headers.as_bytes());
    packet.push(b',');
    packet.extend_from_slice(&body);
    packet
}

/// Extract flat text/numeric scalar values from an SCGI XML-RPC response body
/// (including self-closing `<string/>` empty string elements).
pub fn parse_scgi_xmlrpc_scalars(raw: &[u8]) -> Result<Vec<String>, String> {
    static VAL_RE: OnceLock<Regex> = OnceLock::new();
    let body = if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        &raw[pos + 4..]
    } else if let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") {
        &raw[pos + 2..]
    } else {
        raw
    };
    let xml = String::from_utf8_lossy(body);
    if xml.contains("<fault>") {
        return Err(format!("rTorrent XML-RPC fault: {}", xml.trim()));
    }
    let re = VAL_RE.get_or_init(|| {
        Regex::new(r"(?is)<(?:string|i4|i8|int)>(.*?)</(?:string|i4|i8|int)>|<string\s*/>")
            .unwrap()
    });
    Ok(re
        .captures_iter(&xml)
        .map(|c| {
            c.get(1)
                .map(|m| crate::html_unescape(m.as_str()))
                .unwrap_or_default()
        })
        .collect())
}

/// Validate and escape a filesystem path for interpolation inside a double-quoted rTorrent
/// command or `rtorrent.rc` directive.
///
/// Rejects empty paths, any control character (`\n`, `\r`, `\0`, etc.), and any path whose
/// trimmed start begins with `'$'` (rTorrent's parser unquotes `"..."` before checking byte 0
/// for `'$'` inline command execution!), and escapes `\` and `"`.
pub fn escape_rtorrent_quoted_path(path: &Path) -> Result<String, String> {
    let raw = path.to_string_lossy();
    if raw.is_empty() {
        return Err("rTorrent path must not be empty".into());
    }
    if raw.chars().any(char::is_control) {
        return Err("rTorrent path contains disallowed control characters".into());
    }
    if raw.trim_start().starts_with('$') {
        return Err(
            "rTorrent path must not start with '$' (disallowed command expansion)".into(),
        );
    }
    Ok(raw.replace('\\', "\\\\").replace('"', "\\\""))
}

fn prepare_rtorrent_save_dir(save_dir: &Path) -> Result<String, String> {
    // Validate the raw caller path first so empty, control-char, or leading-'$' inputs fail
    // closed before resolving relative paths against the current working directory.
    let _ = escape_rtorrent_quoted_path(save_dir)?;
    let abs_dir = if save_dir.is_relative() {
        std::env::current_dir()
            .map_err(|e| format!("Failed to resolve relative save_dir: {e}"))?
            .join(save_dir)
    } else {
        save_dir.to_path_buf()
    };
    escape_rtorrent_quoted_path(&abs_dir)
}

/// Generate an isolated `rtorrent.rc` configuration file.
///
/// Emits `protocol.encryption.set = require,require_RC4,allow_incoming,try_outgoing`
/// when `cfg.require_encryption == true`.
pub fn build_rtorrent_rc(
    cfg: &NativeTorrentConfig,
    sock_path: &Path,
    sess_dir: &Path,
    dl_dir: &Path,
) -> Result<String, String> {
    let escaped_sock = escape_rtorrent_quoted_path(sock_path)?;
    let escaped_sess = escape_rtorrent_quoted_path(sess_dir)?;
    let escaped_dl = escape_rtorrent_quoted_path(dl_dir)?;
    let lport = cfg.listen_port.max(1024);
    let end_port = lport.saturating_add(10);
    let peers_n = cfg.max_peers.clamp(10, 500);
    let allow_dht = cfg.enable_dht && !cfg.private_mode;
    let dht_mode = if allow_dht { "on" } else { "off" };
    let pex = if allow_dht { "yes" } else { "no" };
    let encryption_line = if cfg.require_encryption {
        "protocol.encryption.set = require,require_RC4,allow_incoming,try_outgoing\n"
    } else {
        "protocol.encryption.set = allow_incoming,try_outgoing,enable_retry\n"
    };

    Ok(format!(
        "network.scgi.open_local = \"{escaped_sock}\"\n\
         network.xmlrpc.size_limit.set = 16M\n\
         session.path.set = \"{escaped_sess}\"\n\
         directory.default.set = \"{escaped_dl}\"\n\
         network.port_range.set = {lport}-{end_port}\n\
         dht.port.set = {lport}\n\
         dht.mode.set = {dht_mode}\n\
         protocol.pex.set = {pex}\n\
         {encryption_line}\
         throttle.max_peers.normal.set = {peers_n}\n\
         throttle.global_down.max_rate.set_kb = {}\n\
         throttle.global_up.max_rate.set_kb = {}\n",
        cfg.dl_limit_kbps,
        cfg.ul_limit_kbps,
    ))
}

/// Drain a reader until EOF or non-`EINTR` error, cleanly retrying `ErrorKind::Interrupted`
/// so transient signals never close the PTY master and kill `rtorrent` with `SIGHUP`.
pub(super) fn drain_pty_reader<R: Read>(mut reader: R) {
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(_) => {}
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

pub(super) struct RtState {
    pub(super) proc: Option<Child>,
    pub(super) tmp_dir: Option<PathBuf>,
    pub(super) sock_path: PathBuf,
    pub(super) require_encryption: bool,
    pub(super) allow_dht: bool,
}

impl RtState {
    fn empty() -> Self {
        Self {
            proc: None,
            tmp_dir: None,
            sock_path: PathBuf::new(),
            require_encryption: false,
            allow_dht: false,
        }
    }

    fn reset_state_locked(&mut self) {
        self.sock_path.clear();
        self.require_encryption = false;
        self.allow_dht = false;
    }
}

/// Isolated Unix-socket SCGI XML-RPC manager for `rtorrent` (`libtorrent-rakshasa`)
/// with separate public and private (no-DHT/no-PEX) daemon slots.
pub struct RtorrentScgi {
    pub(super) state: AsyncMutex<RtState>,
    pub(super) private_state: AsyncMutex<RtState>,
    pub(super) gid_is_private: SyncMutex<HashMap<String, bool>>,
    pub(super) gid_save_dir: SyncMutex<HashMap<String, PathBuf>>,
    inflight_slots: SyncMutex<HashMap<String, (bool, usize)>>,
    pub(super) evicted_gids: SyncMutex<Vec<String>>,
}

struct RtSlotGuard<'a> {
    rpc: &'a RtorrentScgi,
    key: String,
}

impl Drop for RtSlotGuard<'_> {
    fn drop(&mut self) {
        let mut inflight = self.rpc.inflight_slots.lock();
        if let Some((_, count)) = inflight.get_mut(&self.key) {
            if *count <= 1 {
                inflight.remove(&self.key);
            } else {
                *count -= 1;
            }
        }
    }
}

impl Default for RtorrentScgi {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for RtorrentScgi {
    fn drop(&mut self) {
        for st in [self.state.get_mut(), self.private_state.get_mut()] {
            stop_child(&mut st.proc);
            st.reset_state_locked();
            if let Some(dir) = st.tmp_dir.take() {
                let _ = safe_rmtree(&dir);
            }
        }
    }
}

impl RtorrentScgi {
    pub fn new() -> Self {
        Self {
            state: AsyncMutex::new(RtState::empty()),
            private_state: AsyncMutex::new(RtState::empty()),
            gid_is_private: SyncMutex::new(HashMap::new()),
            gid_save_dir: SyncMutex::new(HashMap::new()),
            inflight_slots: SyncMutex::new(HashMap::new()),
            evicted_gids: SyncMutex::new(Vec::new()),
        }
    }

    pub(super) fn take_evicted_gids(&self) -> Vec<String> {
        std::mem::take(&mut *self.evicted_gids.lock())
    }

    fn slot_for(&self, is_private: bool) -> &AsyncMutex<RtState> {
        if is_private {
            &self.private_state
        } else {
            &self.state
        }
    }

    fn scgi_call_sync(
        sock_path: &Path,
        method: &str,
        params: &[XmlRpcParam],
    ) -> Result<Vec<String>, String> {
        let packet = encode_scgi_xmlrpc(method, params);
        let mut stream = UnixStream::connect(sock_path)
            .map_err(|e| format!("rTorrent SCGI connect failed: {e}"))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(6)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(6)));
        stream
            .write_all(&packet)
            .map_err(|e| format!("rTorrent SCGI write failed: {e}"))?;
        let mut resp = Vec::new();
        stream
            .take((MAX_SCGI_RESPONSE_BYTES + 1) as u64)
            .read_to_end(&mut resp)
            .map_err(|e| format!("rTorrent SCGI read failed: {e}"))?;
        if resp.len() > MAX_SCGI_RESPONSE_BYTES {
            return Err("rTorrent SCGI response exceeded 16 MiB limit".into());
        }
        parse_scgi_xmlrpc_scalars(&resp)
    }

    async fn scgi_call(
        sock_path: PathBuf,
        method: &'static str,
        params: Vec<XmlRpcParam>,
    ) -> Result<Vec<String>, String> {
        tokio::task::spawn_blocking(move || Self::scgi_call_sync(&sock_path, method, &params))
            .await
            .map_err(|e| format!("rTorrent SCGI worker panicked: {e}"))?
    }

    /// Allocate a POSIX PTY `(master, slave)` pair wrapped immediately in RAII `OwnedFd`s
    /// so no error path can ever leak a file descriptor.
    pub(super) fn open_pty_pair() -> Result<(OwnedFd, OwnedFd), String> {
        unsafe {
            #[cfg(target_os = "linux")]
            let raw_master = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC);
            #[cfg(not(target_os = "linux"))]
            let raw_master = {
                let fd = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
                if fd >= 0 {
                    let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                }
                fd
            };
            if raw_master < 0 {
                return Err("posix_openpt failed".into());
            }
            let master = OwnedFd::from_raw_fd(raw_master);

            if libc::grantpt(master.as_raw_fd()) != 0 || libc::unlockpt(master.as_raw_fd()) != 0 {
                return Err("grantpt/unlockpt failed".into());
            }

            #[cfg(target_os = "linux")]
            let raw_slave = {
                let mut buf = [0 as libc::c_char; 128];
                let rc = libc::ptsname_r(master.as_raw_fd(), buf.as_mut_ptr(), buf.len());
                if rc != 0 {
                    return Err("ptsname_r failed".into());
                }
                buf[buf.len() - 1] = 0;
                let slave_name = std::ffi::CStr::from_ptr(buf.as_ptr());
                libc::open(
                    slave_name.as_ptr(),
                    libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
                )
            };
            #[cfg(all(unix, not(target_os = "linux")))]
            let raw_slave = {
                static PTSNAME_LOCK: SyncMutex<()> = SyncMutex::new(());
                let slave_name = {
                    let _guard = PTSNAME_LOCK.lock();
                    let name_ptr = libc::ptsname(master.as_raw_fd());
                    if name_ptr.is_null() {
                        return Err("ptsname failed".into());
                    }
                    std::ffi::CString::from(std::ffi::CStr::from_ptr(name_ptr))
                };
                libc::open(
                    slave_name.as_ptr(),
                    libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
                )
            };
            if raw_slave < 0 {
                return Err("open PTY slave failed".into());
            }
            let slave = OwnedFd::from_raw_fd(raw_slave);
            Ok((master, slave))
        }
    }

    pub(super) async fn upgrade_encryption_locked(st: &mut RtState) -> Result<(), String> {
        let sock = st.sock_path.clone();
        Self::scgi_call(
            sock,
            "protocol.encryption.set",
            vec![
                XmlRpcParam::Str(String::new()),
                XmlRpcParam::Str("require".into()),
                XmlRpcParam::Str("require_RC4".into()),
                XmlRpcParam::Str("allow_incoming".into()),
                XmlRpcParam::Str("try_outgoing".into()),
            ],
        )
        .await
        .map_err(|e| format!("Failed to enforce rTorrent peer encryption live: {e}"))?;
        st.require_encryption = true;
        Ok(())
    }

    /// Propagate `enable_dht` live to the running public rTorrent daemon (if any).
    pub async fn sync_dht(&self, enable_dht: bool) -> Result<(), String> {
        let mut st = self.state.lock().await;
        let running = child_is_alive(&mut st.proc) || {
            #[cfg(test)]
            {
                st.proc.is_none() && !st.sock_path.as_os_str().is_empty()
            }
            #[cfg(not(test))]
            {
                false
            }
        };
        if running && st.allow_dht != enable_dht {
            Self::sync_dht_locked(&mut st, enable_dht).await?;
        }
        Ok(())
    }

    pub async fn ensure_running(&self, cfg: &NativeTorrentConfig) -> Result<(), String> {
        self.ensure_running_for(cfg, cfg.private_mode).await
    }

    async fn sync_dht_locked(st: &mut RtState, want_dht: bool) -> Result<(), String> {
        let sock = st.sock_path.clone();
        let dht_mode = if want_dht { "on" } else { "off" }.to_string();
        let pex_flag = if want_dht { 1i64 } else { 0i64 };
        let res1 = Self::scgi_call(
            sock.clone(),
            "dht.mode.set",
            vec![XmlRpcParam::Str(String::new()), XmlRpcParam::Str(dht_mode)],
        )
        .await;
        let res2 = Self::scgi_call(
            sock,
            "protocol.pex.set",
            vec![XmlRpcParam::Str(String::new()), XmlRpcParam::I64(pex_flag)],
        )
        .await;
        match (res1, res2) {
            (Ok(_), Ok(_)) => {
                st.allow_dht = want_dht;
                Ok(())
            }
            (r1, r2) => {
                if st.allow_dht && !want_dht {
                    let detail = r1.err().or_else(|| r2.err()).unwrap_or_default();
                    Err(format!("Failed to disable rTorrent DHT/PEX live: {detail}"))
                } else {
                    Ok(())
                }
            }
        }
    }

    pub(super) async fn ensure_running_for(
        &self,
        cfg: &NativeTorrentConfig,
        is_private: bool,
    ) -> Result<(), String> {
        let effective_private = is_private || cfg.private_mode;
        let eff_cfg = daemon_config_for_slot(cfg, effective_private, 11);
        let want_dht = eff_cfg.enable_dht && !effective_private;
        let mut st = self.slot_for(effective_private).lock().await;
        if child_is_alive(&mut st.proc) {
            if eff_cfg.require_encryption && !st.require_encryption {
                Self::upgrade_encryption_locked(&mut st).await?;
            }
            if !effective_private && st.allow_dht != want_dht {
                Self::sync_dht_locked(&mut st, want_dht).await?;
            }
            return Ok(());
        }
        #[cfg(test)]
        if st.proc.is_none() && !st.sock_path.as_os_str().is_empty() && st.sock_path.exists() {
            if eff_cfg.require_encryption && !st.require_encryption {
                Self::upgrade_encryption_locked(&mut st).await?;
            }
            if !effective_private && st.allow_dht != want_dht {
                Self::sync_dht_locked(&mut st, want_dht).await?;
            }
            return Ok(());
        }
        stop_child_async(&mut st.proc).await;
        st.reset_state_locked();
        let dead_gids: Vec<String> = {
            let mut priv_map = self.gid_is_private.lock();
            let dead: Vec<String> = priv_map
                .iter()
                .filter(|&(_, &v)| v == effective_private)
                .map(|(k, _)| k.clone())
                .collect();
            priv_map.retain(|_, &mut v| v != effective_private);
            dead
        };
        if !dead_gids.is_empty() {
            let mut save_map = self.gid_save_dir.lock();
            for g in &dead_gids {
                save_map.remove(g);
            }
            self.evicted_gids
                .lock()
                .extend(dead_gids.iter().map(|g| g.to_ascii_lowercase()));
        }
        if let Some(old_dir) = st.tmp_dir.take() {
            remove_dir_async(old_dir).await;
        }
        let rt_bin = find_binary("rtorrent")
            .ok_or_else(|| "rtorrent (libtorrent-rakshasa) is not installed.".to_string())?;
        let prefix = if effective_private {
            "aether-rt-priv-"
        } else {
            "aether-rt-"
        };

        let eff_require_encryption = eff_cfg.require_encryption;
        // Offload all blocking FS setup, PTY allocation, and child process spawn from Tokio workers.
        let (child, master_fd, tmp_dir, sock_path) =
            tokio::task::spawn_blocking(move || -> Result<(Child, OwnedFd, PathBuf, PathBuf), String> {
                let tmp_dir = make_temp_daemon_dir(prefix)?;
                let sess_dir = tmp_dir.join("session");
                let dl_dir = tmp_dir.join("dl");
                let sock_path = tmp_dir.join("rpc.sock");
                let rc_path = tmp_dir.join("rtorrent.rc");

                let setup_res = (|| -> Result<(Child, OwnedFd), String> {
                    create_private_dir_all(&sess_dir)?;
                    create_private_dir_all(&dl_dir)?;

                    let rc_text = build_rtorrent_rc(&eff_cfg, &sock_path, &sess_dir, &dl_dir)?;
                    let escaped_rc = escape_rtorrent_quoted_path(&rc_path)?;
                    write_private_file(&rc_path, rc_text.as_bytes())?;

                    let (master_fd, slave_fd) = Self::open_pty_pair()?;
                    let dup_in = slave_fd
                        .try_clone()
                        .map_err(|e| format!("Failed cloning PTY slave fd for stdin: {e}"))?;
                    let dup_out = slave_fd
                        .try_clone()
                        .map_err(|e| format!("Failed cloning PTY slave fd for stdout: {e}"))?;

                    use std::os::unix::process::CommandExt;
                    let mut cmd = Command::new(&rt_bin);
                    cmd.args(["-n", "-D", "-o", &format!("import=\"{escaped_rc}\"")])
                        .stdin(Stdio::from(dup_in))
                        .stdout(Stdio::from(dup_out))
                        .stderr(Stdio::from(slave_fd))
                        .process_group(0);
                    let child = cmd
                        .spawn()
                        .map_err(|e| format!("Failed to spawn rtorrent: {e}"))?;
                    Ok((child, master_fd))
                })();

                match setup_res {
                    Ok((child, master_fd)) => Ok((child, master_fd, tmp_dir, sock_path)),
                    Err(e) => {
                        let _ = safe_rmtree(&tmp_dir);
                        Err(e)
                    }
                }
            })
            .await
            .map_err(|e| format!("rTorrent setup worker panicked: {e}"))??;

        // Drain PTY master output in a dedicated thread using safe `File::read` (retrying EINTR)
        // so rTorrent's ncurses output never stalls and transient signals never cause SIGHUP.
        let master_file = File::from(master_fd);
        let _ = std::thread::Builder::new()
            .name("aether-rt-pty".into())
            .spawn(move || drain_pty_reader(master_file));

        st.proc = Some(child);
        st.tmp_dir = Some(tmp_dir);
        st.sock_path = sock_path.clone();
        st.require_encryption = eff_require_encryption;
        st.allow_dht = want_dht;

        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline {
            if !child_is_alive(&mut st.proc) {
                stop_child_async(&mut st.proc).await;
                st.reset_state_locked();
                if let Some(dir) = st.tmp_dir.take() {
                    remove_dir_async(dir).await;
                }
                return Err("rtorrent exited unexpectedly".into());
            }
            if sock_path.exists()
                && Self::scgi_call(sock_path.clone(), "system.client_version", Vec::new())
                    .await
                    .is_ok()
            {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        stop_child_async(&mut st.proc).await;
        st.reset_state_locked();
        if let Some(dir) = st.tmp_dir.take() {
            remove_dir_async(dir).await;
        }
        Err("Timed out waiting for rTorrent SCGI socket".into())
    }

    fn reserve_slot(&self, hash_key: &str, is_priv: bool) -> Result<RtSlotGuard<'_>, String> {
        let mut inflight = self.inflight_slots.lock();
        if let Some(&(prev, _)) = inflight.get(hash_key)
            && prev != is_priv
        {
            return Err(format!(
                "Torrent {hash_key} is already being added to rTorrent under a different privacy mode; remove the existing download first."
            ));
        }
        if let Some(&prev) = self.gid_is_private.lock().get(hash_key)
            && prev != is_priv
        {
            return Err(format!(
                "Torrent {hash_key} is already active in rTorrent under a different privacy mode; remove the existing download first."
            ));
        }
        inflight
            .entry(hash_key.to_string())
            .and_modify(|(_, count)| *count += 1)
            .or_insert((is_priv, 1));
        Ok(RtSlotGuard {
            rpc: self,
            key: hash_key.to_string(),
        })
    }

    pub async fn add_torrent_bytes(
        &self,
        raw: &[u8],
        save_dir: &Path,
        cfg: &NativeTorrentConfig,
    ) -> Result<String, String> {
        let meta = parse_torrent_bytes(raw).map_err(|e| e.to_string())?;
        let ih = meta.info_hash.to_ascii_uppercase();
        if ih.len() != 40 {
            return Err("rTorrent does not support pure BitTorrent v2 torrents".into());
        }
        let escaped_dir = prepare_rtorrent_save_dir(save_dir)?;
        let (payload, is_priv) = prepare_rpc_torrent_bytes(raw, cfg);
        let _slot_guard = self.reserve_slot(&ih, is_priv)?;
        self.ensure_running_for(cfg, is_priv).await?;
        let _ = std::fs::create_dir_all(save_dir);
        let dir_cmd = format!("d.directory.set=\"{escaped_dir}\"");
        let sock = self.slot_for(is_priv).lock().await.sock_path.clone();
        Self::scgi_call(
            sock.clone(),
            "load.raw_start",
            vec![
                XmlRpcParam::Str(String::new()),
                XmlRpcParam::Base64(payload),
                XmlRpcParam::Str(dir_cmd),
            ],
        )
        .await?;
        let _ = Self::scgi_call(sock, "d.start", vec![XmlRpcParam::Str(ih.clone())]).await;
        let canonical_dir = std::fs::canonicalize(save_dir).unwrap_or_else(|_| save_dir.to_path_buf());
        self.gid_is_private.lock().insert(ih.clone(), is_priv);
        self.gid_save_dir
            .lock()
            .insert(ih.clone(), canonical_dir);
        Ok(ih)
    }

    pub async fn add_magnet(
        &self,
        magnet_url: &str,
        save_dir: &Path,
        cfg: &NativeTorrentConfig,
    ) -> Result<String, String> {
        let meta = validate_magnet_uri(magnet_url).map_err(|e| e.to_string())?;
        let clean_url = magnet_url.trim_matches(' ');
        let ih = normalize_infohash_hex(&meta.info_hash)
            .ok_or("Magnet URI missing valid infohash")?;
        if ih.len() != 40 {
            return Err("rTorrent does not support pure BitTorrent v2 magnets".into());
        }
        let escaped_dir = prepare_rtorrent_save_dir(save_dir)?;
        let (target_url, is_priv) = prepare_rpc_magnet_url(clean_url, cfg);
        let _slot_guard = self.reserve_slot(&ih, is_priv)?;
        self.ensure_running_for(cfg, is_priv).await?;
        let _ = std::fs::create_dir_all(save_dir);
        let dir_cmd = format!("d.directory.set=\"{escaped_dir}\"");
        let sock = self.slot_for(is_priv).lock().await.sock_path.clone();
        Self::scgi_call(
            sock.clone(),
            "load.start",
            vec![
                XmlRpcParam::Str(String::new()),
                XmlRpcParam::Str(target_url),
                XmlRpcParam::Str(dir_cmd),
            ],
        )
        .await?;
        let _ = Self::scgi_call(sock, "d.start", vec![XmlRpcParam::Str(ih.clone())]).await;
        let canonical_dir = std::fs::canonicalize(save_dir).unwrap_or_else(|_| save_dir.to_path_buf());
        self.gid_is_private.lock().insert(ih.clone(), is_priv);
        self.gid_save_dir
            .lock()
            .insert(ih.clone(), canonical_dir);
        Ok(ih)
    }

    pub async fn poll_stats(&self, gid: &str) -> Result<TorrentLiveStats, String> {
        let h = gid.trim().to_ascii_uppercase();
        let is_priv = self.gid_is_private.lock().get(&h).copied().unwrap_or(false);
        let sock = self.slot_for(is_priv).lock().await.sock_path.clone();
        let vals = Self::scgi_call(
            sock,
            "d.multicall2",
            vec![
                XmlRpcParam::Str(String::new()),
                XmlRpcParam::Str("main".into()),
                XmlRpcParam::Str("d.hash=".into()),
                XmlRpcParam::Str("d.name=".into()),
                XmlRpcParam::Str("d.size_bytes=".into()),
                XmlRpcParam::Str("d.completed_bytes=".into()),
                XmlRpcParam::Str("d.up.total=".into()),
                XmlRpcParam::Str("d.down.rate=".into()),
                XmlRpcParam::Str("d.up.rate=".into()),
                XmlRpcParam::Str("d.peers_connected=".into()),
                XmlRpcParam::Str("d.peers_complete=".into()),
                XmlRpcParam::Str("d.state=".into()),
                XmlRpcParam::Str("d.complete=".into()),
            ],
        )
        .await?;
        for row in vals.chunks(11) {
            if row.len() == 11 && row[0].eq_ignore_ascii_case(&h) {
                let total = row[2].parse::<u64>().unwrap_or(0);
                let done = row[3].parse::<u64>().unwrap_or(0);
                let state_n = row[9].parse::<i64>().unwrap_or(0);
                let complete_n = row[10].parse::<i64>().unwrap_or(0);
                let state = if state_n == 0 && complete_n == 1 {
                    "complete"
                } else if state_n == 0 {
                    "paused"
                } else if complete_n == 1 {
                    "seeding"
                } else {
                    "active"
                };
                return Ok(TorrentLiveStats {
                    gid: h,
                    name: row[1].clone(),
                    state: state.into(),
                    total_bytes: total,
                    downloaded_bytes: done,
                    uploaded_bytes: row[4].parse::<u64>().unwrap_or(0),
                    speed_bps: row[5].parse::<u64>().unwrap_or(0),
                    upload_bps: row[6].parse::<u64>().unwrap_or(0),
                    peers: row[7].parse::<u32>().unwrap_or(0),
                    seeders: row[8].parse::<u32>().unwrap_or(0),
                    is_finished: complete_n == 1,
                    error: String::new(),
                });
            }
        }
        Ok(TorrentLiveStats {
            gid: h,
            state: "removed".into(),
            ..TorrentLiveStats::default()
        })
    }

    pub async fn pause(&self, gid: &str) -> Result<(), String> {
        let h = gid.trim().to_ascii_uppercase();
        let is_priv = self.gid_is_private.lock().get(&h).copied().unwrap_or(false);
        let sock = self.slot_for(is_priv).lock().await.sock_path.clone();
        Self::scgi_call(sock, "d.stop", vec![XmlRpcParam::Str(h)]).await?;
        Ok(())
    }

    pub async fn resume(&self, gid: &str) -> Result<(), String> {
        let h = gid.trim().to_ascii_uppercase();
        let is_priv = self.gid_is_private.lock().get(&h).copied().unwrap_or(false);
        let sock = self.slot_for(is_priv).lock().await.sock_path.clone();
        Self::scgi_call(sock, "d.start", vec![XmlRpcParam::Str(h)]).await?;
        Ok(())
    }

    pub async fn remove(&self, gid: &str, delete_files: bool) -> Result<(), String> {
        let h = gid.trim().to_ascii_uppercase();
        let is_priv = self.gid_is_private.lock().get(&h).copied().unwrap_or(false);
        let sock = {
            let mut st = self.slot_for(is_priv).lock().await;
            let daemon_alive = if st.proc.is_some() {
                child_is_alive(&mut st.proc)
            } else {
                !st.sock_path.as_os_str().is_empty()
            };
            if !daemon_alive {
                stop_child_async(&mut st.proc).await;
                st.reset_state_locked();
                if let Some(dir) = st.tmp_dir.take() {
                    remove_dir_async(dir).await;
                }
                drop(st);
                let dead_gids: Vec<String> = {
                    let mut priv_map = self.gid_is_private.lock();
                    let dead: Vec<String> = priv_map
                        .iter()
                        .filter(|&(_, &v)| v == is_priv)
                        .map(|(k, _)| k.clone())
                        .collect();
                    priv_map.retain(|_, &mut v| v != is_priv);
                    priv_map.remove(&h);
                    dead
                };
                {
                    let mut save_map = self.gid_save_dir.lock();
                    save_map.remove(&h);
                    for g in &dead_gids {
                        save_map.remove(g);
                    }
                }
                let siblings: Vec<String> = dead_gids
                    .into_iter()
                    .filter(|g| g != &h)
                    .map(|g| g.to_ascii_lowercase())
                    .collect();
                if !siblings.is_empty() {
                    self.evicted_gids.lock().extend(siblings);
                }
                return Ok(());
            }
            st.sock_path.clone()
        };

        // Query `d.base_path` + `d.directory` BEFORE erasing the torrent so we can safely
        // delete verified payload data when `delete_files == true`.
        let (base_path_opt, rpc_dir_opt) = if delete_files && !sock.as_os_str().is_empty() {
            let bp = Self::scgi_call(
                sock.clone(),
                "d.base_path",
                vec![XmlRpcParam::Str(h.clone())],
            )
            .await
            .ok()
            .and_then(|v| v.into_iter().next())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
            let dd = Self::scgi_call(
                sock.clone(),
                "d.directory",
                vec![XmlRpcParam::Str(h.clone())],
            )
            .await
            .ok()
            .and_then(|v| v.into_iter().next())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
            (bp, dd)
        } else {
            (None, None)
        };

        if let Err(e) = Self::scgi_call(sock.clone(), "d.stop", vec![XmlRpcParam::Str(h.clone())]).await
            && !is_rpc_not_found_error(&e)
        {
            return Err(e);
        }
        if let Err(e) = Self::scgi_call(sock, "d.erase", vec![XmlRpcParam::Str(h.clone())]).await
            && !is_rpc_not_found_error(&e)
        {
            return Err(e);
        }

        self.gid_is_private.lock().remove(&h);
        let tracked_save_dir = self.gid_save_dir.lock().remove(&h);

        if delete_files
            && let Some(target) = base_path_opt
        {
            // Prefer the caller-supplied save_dir boundary (handles rTorrent multi-file torrents
            // where `d.directory` equals `d.base_path`); fall back to `d.directory` when unknown.
            let boundary = tracked_save_dir.or(rpc_dir_opt);
            if let Some(dir) = boundary {
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = safe_delete_path_within_dir(&target, &dir);
                })
                .await;
            }
        }
        Ok(())
    }

    async fn update_limits_slot(
        slot: &AsyncMutex<RtState>,
        dl_limit_kbps: u64,
        ul_limit_kbps: u64,
        max_peers: Option<u32>,
    ) {
        let sock = {
            let mut st = slot.lock().await;
            if !child_is_alive(&mut st.proc) {
                return;
            }
            st.sock_path.clone()
        };
        let _ = tokio::task::spawn_blocking(move || {
            let _ = Self::scgi_call_sync(
                &sock,
                "throttle.global_down.max_rate.set_kb",
                &[
                    XmlRpcParam::Str(String::new()),
                    XmlRpcParam::I64(dl_limit_kbps.min(i64::MAX as u64) as i64),
                ],
            );
            let _ = Self::scgi_call_sync(
                &sock,
                "throttle.global_up.max_rate.set_kb",
                &[
                    XmlRpcParam::Str(String::new()),
                    XmlRpcParam::I64(ul_limit_kbps.min(i64::MAX as u64) as i64),
                ],
            );
            if let Some(mp) = max_peers {
                let _ = Self::scgi_call_sync(
                    &sock,
                    "throttle.max_peers.normal.set",
                    &[
                        XmlRpcParam::Str(String::new()),
                        XmlRpcParam::I64(mp.clamp(10, 500) as i64),
                    ],
                );
            }
        })
        .await;
    }

    pub async fn update_limits(
        &self,
        dl_limit_kbps: u64,
        ul_limit_kbps: u64,
        max_peers: Option<u32>,
        _sequential: Option<bool>,
    ) {
        // Note: upstream libtorrent-rakshasa / rTorrent XML-RPC does not expose a sequential
        // piece-ordering toggle; bandwidth caps and max peer counts are updated live below.
        Self::update_limits_slot(&self.state, dl_limit_kbps, ul_limit_kbps, max_peers).await;
        Self::update_limits_slot(
            &self.private_state,
            dl_limit_kbps,
            ul_limit_kbps,
            max_peers,
        )
        .await;
    }

    async fn shutdown_slot(slot: &AsyncMutex<RtState>) {
        let mut st = slot.lock().await;
        if child_is_alive(&mut st.proc) {
            let sock = st.sock_path.clone();
            let _ = Self::scgi_call(sock, "system.shutdown", Vec::new()).await;
        }
        stop_child_async(&mut st.proc).await;
        st.reset_state_locked();
        if let Some(dir) = st.tmp_dir.take() {
            remove_dir_async(dir).await;
        }
    }

    pub async fn shutdown(&self) {
        self.gid_is_private.lock().clear();
        self.gid_save_dir.lock().clear();
        self.inflight_slots.lock().clear();
        Self::shutdown_slot(&self.state).await;
        Self::shutdown_slot(&self.private_state).await;
    }
}
