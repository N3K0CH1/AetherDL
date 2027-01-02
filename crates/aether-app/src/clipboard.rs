// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Dedicated persistent clipboard actor owning a single long-lived `arboard::Clipboard`
//! instance on a background OS thread. Serializes internal copy actions, explicit reads,
//! enable/disable transitions, and periodic 750ms LinkGrabber clipboard polling so:
//! - Linux X11 selection ownership is preserved instead of destroyed every 750ms.
//! - Internal copies (`copy_url`, `copy_path`, `copy_sha256`, etc.) update `last_seen`
//!   atomically in the same serialized loop before/with `set_text`, preventing self-triggers.
//! - When `clipboard_monitor` is disabled, the actor sleeps indefinitely on the command
//!   channel (**0 idle wakeups/sec**, **0 `AppSettings` clones**), and re-seeds the current
//!   clipboard contents immediately on `false -> true` transitions so stale links copied
//!   while paused are never grabbed.
//! - On Windows, `GetClipboardSequenceNumber()` short-circuits unchanged clipboard polls
//!   without opening the clipboard or allocating text.

use std::borrow::Cow;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio::sync::oneshot;
use tracing::{debug, warn};

/// Maximum byte size accepted when polling clipboard text in the background monitor (1 MiB).
pub const MAX_BG_CLIPBOARD_BYTES: usize = 1024 * 1024;
/// Default background clipboard polling cadence.
pub const DEFAULT_CLIPBOARD_POLL_INTERVAL: Duration = Duration::from_millis(750);

/// Pure state machine tracking last-seen clipboard text and suppressing self-copy triggers.
#[derive(Debug, Default)]
pub struct ClipboardMonitorState {
    last_seen: String,
}

fn normalize_eol(text: &str) -> Cow<'_, str> {
    if text.contains('\r') {
        Cow::Owned(text.replace("\r\n", "\n").replace('\r', "\n"))
    } else {
        Cow::Borrowed(text)
    }
}

impl ClipboardMonitorState {
    /// Seed initial clipboard text at startup (or on monitor re-enable) so pre-existing
    /// clipboard URLs are never grabbed.
    pub fn seed_initial(&mut self, text: &str) {
        if text.len() <= MAX_BG_CLIPBOARD_BYTES {
            self.last_seen = normalize_eol(text).into_owned();
        }
    }

    /// Record text written by AetherDL itself so subsequent monitor polls never self-trigger.
    /// Returns the previous `last_seen` string so callers can roll back if `set_text` fails.
    pub fn record_internal_copy(&mut self, text: &str) -> String {
        let prev = std::mem::take(&mut self.last_seen);
        self.last_seen = normalize_eol(text).into_owned();
        prev
    }

    /// Restore a previous `last_seen` snapshot (used when `set_text` fails).
    pub fn restore_last_seen(&mut self, prev: String) {
        self.last_seen = prev;
    }

    /// Clear `last_seen` when empty or non-text clipboard content (e.g. an image) is observed
    /// so re-copying the same URL afterward triggers clipboard grab naturally.
    pub fn clear_last_seen(&mut self) {
        self.last_seen.clear();
    }

    /// Observe a clipboard string read during periodic polling.
    /// Returns `true` iff the text is non-empty, within `MAX_BG_CLIPBOARD_BYTES`, and new.
    pub fn observe_poll(&mut self, text: &str) -> bool {
        if text.is_empty() {
            self.last_seen.clear();
            return false;
        }
        if text.len() > MAX_BG_CLIPBOARD_BYTES {
            return false;
        }
        let normalized = normalize_eol(text);
        if self.last_seen == normalized.as_ref() {
            return false;
        }
        self.last_seen = normalized.into_owned();
        true
    }
}

enum ClipboardCmd {
    CopyText {
        text: String,
        reply: oneshot::Sender<Result<(), String>>,
    },
    GetText {
        reply: oneshot::Sender<Result<String, String>>,
    },
    SetEnabled(bool),
    Shutdown,
}

/// Cloneable, thread-safe handle to the persistent clipboard actor thread.
#[derive(Clone)]
pub struct ClipboardHandle {
    tx: Sender<ClipboardCmd>,
    enabled: Arc<AtomicBool>,
    join_handle: Arc<Mutex<Option<JoinHandle<()>>>>,
}

impl ClipboardHandle {
    /// Write `text` to the OS clipboard via the serialized actor thread, updating `last_seen`
    /// atomically so the background monitor never self-triggers on AetherDL's own copies.
    pub async fn copy_text(&self, text: String) -> Result<(), String> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(ClipboardCmd::CopyText {
                text,
                reply: reply_tx,
            })
            .map_err(|_| "Clipboard actor is not running".to_string())?;
        reply_rx
            .await
            .map_err(|_| "Clipboard actor exited before completing copy".to_string())?
    }

    /// Read current text from the OS clipboard via the serialized actor thread.
    pub async fn get_text(&self) -> Result<String, String> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.tx
            .send(ClipboardCmd::GetText { reply: reply_tx })
            .map_err(|_| "Clipboard actor is not running".to_string())?;
        reply_rx
            .await
            .map_err(|_| "Clipboard actor exited before completing read".to_string())?
    }

    /// Enable or disable background clipboard monitoring.
    /// - When disabled, the background thread blocks indefinitely with 0 idle wakeups/sec.
    /// - When transitioning `false -> true`, the actor re-seeds the current clipboard before
    ///   resuming polling so stale URLs copied while paused are never grabbed.
    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Release);
        let _ = self.tx.send(ClipboardCmd::SetEnabled(enabled));
    }

    /// Signal the persistent clipboard actor thread to exit cleanly without blocking.
    pub fn shutdown(&self) {
        let _ = self.tx.send(ClipboardCmd::Shutdown);
    }

    /// Signal the persistent clipboard actor thread to exit and wait for it to finish.
    /// Idempotent: subsequent calls after the thread has been joined are safe no-ops.
    pub fn shutdown_and_join(&self) {
        self.shutdown();
        let handle_opt = self.join_handle.lock().take();
        if let Some(handle) = handle_opt
            && handle.thread().id() != std::thread::current().id()
            && let Err(err) = handle.join()
        {
            warn!("Persistent clipboard actor thread panicked during shutdown: {err:?}");
        }
    }
}

/// Unstarted receiver end of the clipboard actor channel; call [`ClipboardRunner::spawn`]
/// once the UI controller / callbacks are ready.
pub struct ClipboardRunner {
    rx: Receiver<ClipboardCmd>,
    enabled: Arc<AtomicBool>,
    join_handle: Arc<Mutex<Option<JoinHandle<()>>>>,
}

/// Factory creating a paired [`ClipboardHandle`] and [`ClipboardRunner`].
pub struct ClipboardActor;

impl ClipboardActor {
    pub fn channel() -> (ClipboardHandle, ClipboardRunner) {
        let (tx, rx) = mpsc::channel();
        let enabled = Arc::new(AtomicBool::new(true));
        let join_handle = Arc::new(Mutex::new(None));
        (
            ClipboardHandle {
                tx,
                enabled: Arc::clone(&enabled),
                join_handle: Arc::clone(&join_handle),
            },
            ClipboardRunner {
                rx,
                enabled,
                join_handle,
            },
        )
    }
}

/// Classified clipboard read failure so the actor loop knows whether a sequence number can
/// safely be committed (`NonText`) or must be retried (`Occupied`, `Transport`, `Unsupported`).
#[derive(Debug, Clone, PartialEq, Eq)]
enum ClipboardReadError {
    /// OS clipboard is temporarily locked by another process (e.g. Windows `OpenClipboard`).
    Occupied(String),
    /// Clipboard holds non-text content (image, files, or empty).
    NonText(String),
    /// Platform/session does not support clipboard reads (e.g. Wayland without `wlr-data-control`).
    Unsupported(String),
    /// Transient backend connection/transport failure that should trigger a single reconnect retry.
    Transport(String),
}

impl ClipboardReadError {
    fn into_message(self) -> String {
        match self {
            Self::Occupied(m) | Self::NonText(m) | Self::Unsupported(m) | Self::Transport(m) => m,
        }
    }
}

trait ClipboardBackend {
    fn get_text(&mut self) -> Result<String, ClipboardReadError>;
    fn set_text(&mut self, text: String) -> Result<(), String>;
    /// Optional OS clipboard change sequence counter (used on Windows to skip unchanged polls).
    fn sequence_number(&self) -> Option<u32> {
        None
    }
}

#[cfg(windows)]
fn windows_clipboard_sequence_number() -> u32 {
    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetClipboardSequenceNumber() -> u32;
    }
    // SAFETY: `GetClipboardSequenceNumber` takes no arguments and returns a monotonic counter.
    unsafe { GetClipboardSequenceNumber() }
}

/// Shared single-reconnect retry helper for clipboard reads: on a `Transport` error, drops the
/// cached handle, reconnects once, and retries `read_fn` immediately so `SetEnabled(true)`
/// re-seeding never silently misses a stale URL.
fn read_text_with_reconnect<C, FConnect, FRead>(
    slot: &mut Option<C>,
    mut connect: FConnect,
    mut read_fn: FRead,
) -> Result<String, ClipboardReadError>
where
    FConnect: FnMut() -> Result<C, ClipboardReadError>,
    FRead: FnMut(&mut C) -> Result<String, ClipboardReadError>,
{
    if slot.is_none() {
        *slot = Some(connect()?);
    }
    let first_err = match read_fn(slot.as_mut().expect("clipboard slot initialized")) {
        Ok(text) => return Ok(text),
        Err(err) => err,
    };
    if matches!(first_err, ClipboardReadError::Transport(_)) {
        debug!(
            "Recreating persistent clipboard backend after read transport error: {:?}",
            first_err
        );
        *slot = None;
        *slot = Some(connect()?);
        read_fn(slot.as_mut().expect("clipboard slot reinitialized"))
    } else {
        Err(first_err)
    }
}

struct ArboardBackend {
    clipboard: Option<arboard::Clipboard>,
}

impl ArboardBackend {
    fn new() -> Self {
        Self {
            clipboard: arboard::Clipboard::new().ok(),
        }
    }

    fn classify_error(err: arboard::Error) -> ClipboardReadError {
        let msg = err.to_string();
        match err {
            arboard::Error::ClipboardOccupied => ClipboardReadError::Occupied(msg),
            arboard::Error::ContentNotAvailable | arboard::Error::ConversionFailure => {
                ClipboardReadError::NonText(msg)
            }
            arboard::Error::ClipboardNotSupported => ClipboardReadError::Unsupported(msg),
            _ => ClipboardReadError::Transport(msg),
        }
    }

    fn ensure_clipboard(&mut self) -> Result<&mut arboard::Clipboard, String> {
        if self.clipboard.is_none() {
            self.clipboard = Some(arboard::Clipboard::new().map_err(|e| e.to_string())?);
        }
        self.clipboard
            .as_mut()
            .ok_or_else(|| "Clipboard unavailable".to_string())
    }

    /// Only drop and recreate `arboard::Clipboard` on connection/transport errors — NOT on normal
    /// empty/non-text states (`ContentNotAvailable`), transient locks (`ClipboardOccupied`), or
    /// unsupported Wayland sessions (`ClipboardNotSupported`) where recreating every 750ms churns.
    fn should_reset_on_error(err: &arboard::Error) -> bool {
        !matches!(
            err,
            arboard::Error::ContentNotAvailable
                | arboard::Error::ConversionFailure
                | arboard::Error::ClipboardOccupied
                | arboard::Error::ClipboardNotSupported
        )
    }
}

impl ClipboardBackend for ArboardBackend {
    fn get_text(&mut self) -> Result<String, ClipboardReadError> {
        read_text_with_reconnect(
            &mut self.clipboard,
            || arboard::Clipboard::new().map_err(Self::classify_error),
            |cb| cb.get_text().map_err(Self::classify_error),
        )
    }

    fn set_text(&mut self, text: String) -> Result<(), String> {
        let first_err = {
            let cb = self.ensure_clipboard()?;
            match cb.set_text(text.clone()) {
                Ok(()) => return Ok(()),
                Err(err) => err,
            }
        };
        if Self::should_reset_on_error(&first_err) {
            debug!("Recreating persistent arboard::Clipboard after write error: {first_err}");
            self.clipboard = None;
            let cb = self.ensure_clipboard()?;
            cb.set_text(text).map_err(|e| e.to_string())
        } else {
            Err(first_err.to_string())
        }
    }

    #[cfg(windows)]
    fn sequence_number(&self) -> Option<u32> {
        Some(windows_clipboard_sequence_number())
    }
}

impl ClipboardRunner {
    fn spawn_with_factory<B, FBackend, FShutdown, FOnText>(
        self,
        make_backend: FBackend,
        poll_interval: Duration,
        initial_enabled: bool,
        is_shutting_down: FShutdown,
        on_new_text: FOnText,
    ) where
        B: ClipboardBackend,
        FBackend: FnOnce() -> B + Send + 'static,
        FShutdown: Fn() -> bool + Send + 'static,
        FOnText: Fn(String) + Send + 'static,
    {
        let Self {
            rx,
            enabled,
            join_handle,
        } = self;
        enabled.store(initial_enabled, Ordering::Release);
        let res = std::thread::Builder::new()
            .name("aether-clipboard".into())
            .spawn(move || {
                let backend = make_backend();
                run_actor_loop(
                    rx,
                    backend,
                    poll_interval,
                    enabled,
                    is_shutting_down,
                    on_new_text,
                );
            });
        match res {
            Ok(handle) => {
                *join_handle.lock() = Some(handle);
            }
            Err(err) => {
                warn!("Failed to spawn persistent clipboard actor thread: {err}");
            }
        }
    }

    /// Spawn the persistent OS thread owning ONE `arboard::Clipboard` instance.
    /// The thread's `JoinHandle` is stored on the paired [`ClipboardHandle`] so
    /// [`ClipboardHandle::shutdown_and_join`] can wait for clean teardown.
    pub fn spawn<FShutdown, FOnText>(
        self,
        initial_enabled: bool,
        is_shutting_down: FShutdown,
        on_new_text: FOnText,
    ) where
        FShutdown: Fn() -> bool + Send + 'static,
        FOnText: Fn(String) + Send + 'static,
    {
        self.spawn_with_factory(
            ArboardBackend::new,
            DEFAULT_CLIPBOARD_POLL_INTERVAL,
            initial_enabled,
            is_shutting_down,
            on_new_text,
        );
    }
}

fn valid_seq(seq_opt: Option<u32>) -> Option<u32> {
    seq_opt.filter(|&seq| seq != 0)
}

fn run_actor_loop<B, FShutdown, FOnText>(
    rx: Receiver<ClipboardCmd>,
    mut backend: B,
    poll_interval: Duration,
    enabled_flag: Arc<AtomicBool>,
    is_shutting_down: FShutdown,
    on_new_text: FOnText,
) where
    B: ClipboardBackend,
    FShutdown: Fn() -> bool,
    FOnText: Fn(String),
{
    let mut state = ClipboardMonitorState::default();
    let mut monitor_enabled = enabled_flag.load(Ordering::Acquire);
    let mut last_seq: Option<u32> = None;

    // Seed initial clipboard text when enabled so startup never grabs stale pre-existing links.
    // Only commit `last_seq` when `seq != 0` and read returns `Ok` or `NonText`.
    if monitor_enabled {
        let seq_before = valid_seq(backend.sequence_number());
        match backend.get_text() {
            Ok(initial) => {
                state.seed_initial(&initial);
                last_seq = seq_before;
            }
            Err(ClipboardReadError::NonText(_)) => {
                last_seq = seq_before;
            }
            Err(
                ClipboardReadError::Occupied(_)
                | ClipboardReadError::Unsupported(_)
                | ClipboardReadError::Transport(_),
            ) => {}
        }
    }

    let mut next_poll = Instant::now() + poll_interval;

    loop {
        if is_shutting_down() {
            break;
        }

        // When clipboard monitoring is disabled, block indefinitely on the command channel
        // (zero idle wakeups/sec, zero polling overhead) while still serving Copy/Get/SetEnabled.
        let recv_res = if monitor_enabled {
            let wait = next_poll.saturating_duration_since(Instant::now());
            rx.recv_timeout(wait)
        } else {
            rx.recv().map_err(|_| RecvTimeoutError::Disconnected)
        };

        match recv_res {
            Ok(ClipboardCmd::CopyText { text, reply }) => {
                // Update last_seen BEFORE set_text inside the same serialized loop so no
                // poll tick can ever race and self-trigger on AetherDL's own copy.
                let prev = state.record_internal_copy(&text);
                let res = backend.set_text(text);
                if res.is_err() {
                    state.restore_last_seen(prev);
                } else {
                    last_seq = valid_seq(backend.sequence_number());
                }
                let _ = reply.send(res);
            }
            Ok(ClipboardCmd::GetText { reply }) => {
                let _ = reply.send(backend.get_text().map_err(ClipboardReadError::into_message));
            }
            Ok(ClipboardCmd::SetEnabled(next)) => {
                let was_enabled = monitor_enabled;
                monitor_enabled = next;
                if !was_enabled && monitor_enabled {
                    // Re-seed immediately before resuming polling so stale URLs copied while
                    // disabled are NEVER grabbed! Only commit `last_seq` on Ok / NonText.
                    let seq_before = valid_seq(backend.sequence_number());
                    match backend.get_text() {
                        Ok(cur) => {
                            state.seed_initial(&cur);
                            last_seq = seq_before;
                        }
                        Err(ClipboardReadError::NonText(_)) => {
                            last_seq = seq_before;
                        }
                        Err(
                            ClipboardReadError::Occupied(_)
                            | ClipboardReadError::Unsupported(_)
                            | ClipboardReadError::Transport(_),
                        ) => {
                            last_seq = None;
                        }
                    }
                    next_poll = Instant::now() + poll_interval;
                }
            }
            Ok(ClipboardCmd::Shutdown) | Err(RecvTimeoutError::Disconnected) => {
                break;
            }
            Err(RecvTimeoutError::Timeout) => {
                next_poll = Instant::now() + poll_interval;
                if is_shutting_down() || !monitor_enabled {
                    continue;
                }
                // On Windows (or backends with sequence numbers), skip reading the clipboard
                // completely when the sequence counter is non-zero and unchanged.
                let seq_opt = valid_seq(backend.sequence_number());
                if let Some(seq) = seq_opt
                    && last_seq == Some(seq)
                {
                    continue;
                }
                match backend.get_text() {
                    Ok(text) => {
                        if let Some(seq) = seq_opt {
                            last_seq = Some(seq);
                        }
                        if state.observe_poll(&text) {
                            on_new_text(text);
                        }
                    }
                    Err(ClipboardReadError::NonText(_)) => {
                        if let Some(seq) = seq_opt {
                            last_seq = Some(seq);
                        }
                        state.clear_last_seen();
                    }
                    Err(
                        ClipboardReadError::Occupied(_)
                        | ClipboardReadError::Unsupported(_)
                        | ClipboardReadError::Transport(_),
                    ) => {
                        // NEVER commit `last_seq` on Occupied / Transport / Unsupported so
                        // transient Windows clipboard locks retry on the next poll instead of
                        // permanently dropping the copied URL.
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, AtomicUsize};

    struct MockClipboard {
        contents: Arc<Mutex<String>>,
        fail_writes: Arc<AtomicBool>,
        read_count: Arc<AtomicUsize>,
        seq: Option<Arc<AtomicU32>>,
    }

    impl ClipboardBackend for MockClipboard {
        fn get_text(&mut self) -> Result<String, ClipboardReadError> {
            self.read_count.fetch_add(1, Ordering::AcqRel);
            Ok(self.contents.lock().clone())
        }

        fn set_text(&mut self, text: String) -> Result<(), String> {
            if self.fail_writes.load(Ordering::Acquire) {
                return Err("mock write error".into());
            }
            *self.contents.lock() = text;
            if let Some(ref s) = self.seq {
                s.fetch_add(1, Ordering::AcqRel);
            }
            Ok(())
        }

        fn sequence_number(&self) -> Option<u32> {
            self.seq.as_ref().map(|s| s.load(Ordering::Acquire))
        }
    }

    #[test]
    fn clipboard_state_suppresses_self_copy_and_crlf_normalization() {
        let mut st = ClipboardMonitorState::default();
        st.seed_initial("https://stale.example/preexisting.iso");
        assert!(!st.observe_poll("https://stale.example/preexisting.iso"));

        // Internal copy suppresses subsequent poll (even if OS normalizes LF -> CRLF)
        st.record_internal_copy("https://example.com/a.zip\nhttps://example.com/b.zip");
        assert!(!st.observe_poll("https://example.com/a.zip\nhttps://example.com/b.zip"));
        assert!(!st.observe_poll("https://example.com/a.zip\r\nhttps://example.com/b.zip"));

        // External clipboard change triggers once, then stays deduplicated
        assert!(st.observe_poll("https://example.com/new.iso"));
        assert!(!st.observe_poll("https://example.com/new.iso"));
    }

    #[test]
    fn clipboard_state_respects_size_cap_and_empty_text() {
        let mut st = ClipboardMonitorState::default();
        assert!(!st.observe_poll(""));

        let oversized = "a".repeat(MAX_BG_CLIPBOARD_BYTES + 1);
        assert!(!st.observe_poll(&oversized));

        let exact = "x".repeat(MAX_BG_CLIPBOARD_BYTES);
        assert!(st.observe_poll(&exact));
        assert!(!st.observe_poll(&exact));
    }

    #[test]
    fn clipboard_actor_serializes_copy_get_and_suppresses_self_trigger() {
        let shared = Arc::new(Mutex::new("https://startup.example/stale.bin".to_string()));
        let fail_writes = Arc::new(AtomicBool::new(false));
        let read_count = Arc::new(AtomicUsize::new(0));
        let captured = Arc::new(Mutex::new(Vec::<String>::new()));

        let (handle, runner) = ClipboardActor::channel();
        let backend = MockClipboard {
            contents: Arc::clone(&shared),
            fail_writes: Arc::clone(&fail_writes),
            read_count: Arc::clone(&read_count),
            seq: None,
        };
        let cap_cb = Arc::clone(&captured);
        let en = Arc::clone(&runner.enabled);
        let thread = std::thread::spawn(move || {
            run_actor_loop(
                runner.rx,
                backend,
                Duration::from_millis(20),
                en,
                || false,
                move |text| cap_cb.lock().push(text),
            );
        });

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            // Internal copy writes clipboard and must NEVER self-trigger the monitor callback
            handle
                .copy_text("https://internal.example/copied.tar.gz".into())
                .await
                .unwrap();
            assert_eq!(
                handle.get_text().await.unwrap(),
                "https://internal.example/copied.tar.gz"
            );

            // Allow several poll intervals to elapse
            tokio::time::sleep(Duration::from_millis(75)).await;
            assert!(
                captured.lock().is_empty(),
                "Internal copy must not self-trigger clipboard monitor"
            );

            // Simulate failed internal copy: last_seen should roll back cleanly
            fail_writes.store(true, Ordering::Release);
            assert!(
                handle
                    .copy_text("https://failed.example/write.zip".into())
                    .await
                    .is_err()
            );
            fail_writes.store(false, Ordering::Release);

            // Now simulate an external application updating the clipboard
            *shared.lock() = "https://external.example/fresh.iso".into();
            tokio::time::sleep(Duration::from_millis(75)).await;

            let seen = captured.lock().clone();
            assert_eq!(seen, vec!["https://external.example/fresh.iso".to_string()]);
        });

        handle.shutdown();
        thread.join().unwrap();
    }

    #[test]
    fn clipboard_actor_zero_idle_polls_when_disabled_and_reseeds_on_reenable() {
        let shared = Arc::new(Mutex::new("https://initial.example/a.bin".to_string()));
        let fail_writes = Arc::new(AtomicBool::new(false));
        let read_count = Arc::new(AtomicUsize::new(0));
        let captured = Arc::new(Mutex::new(Vec::<String>::new()));

        let (handle, runner) = ClipboardActor::channel();
        let backend = MockClipboard {
            contents: Arc::clone(&shared),
            fail_writes: Arc::clone(&fail_writes),
            read_count: Arc::clone(&read_count),
            seq: None,
        };
        let cap_cb = Arc::clone(&captured);
        runner.spawn_with_factory(
            move || backend,
            Duration::from_millis(15),
            false, // start disabled
            || false,
            move |text| cap_cb.lock().push(text),
        );

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            // While disabled, ZERO background reads should occur across several poll intervals
            tokio::time::sleep(Duration::from_millis(70)).await;
            assert_eq!(
                read_count.load(Ordering::Acquire),
                0,
                "Disabled clipboard monitor must perform 0 idle reads"
            );

            // User copies a URL while clipboard monitor is disabled
            *shared.lock() = "https://copied-while-disabled.example/stale.zip".into();
            tokio::time::sleep(Duration::from_millis(40)).await;
            assert_eq!(read_count.load(Ordering::Acquire), 0);

            // Re-enable monitor: it MUST re-seed the stale URL and NOT grab it!
            handle.set_enabled(true);
            tokio::time::sleep(Duration::from_millis(65)).await;
            assert!(
                captured.lock().is_empty(),
                "Stale URL copied while disabled must NOT be grabbed on re-enable"
            );

            // A fresh copy AFTER re-enabling MUST be grabbed
            *shared.lock() = "https://fresh-after-enable.example/new.iso".into();
            tokio::time::sleep(Duration::from_millis(65)).await;
            assert_eq!(
                captured.lock().clone(),
                vec!["https://fresh-after-enable.example/new.iso".to_string()]
            );

            // Disable again: read count stops advancing
            handle.set_enabled(false);
            tokio::time::sleep(Duration::from_millis(25)).await;
            let frozen_reads = read_count.load(Ordering::Acquire);
            tokio::time::sleep(Duration::from_millis(70)).await;
            assert_eq!(
                read_count.load(Ordering::Acquire),
                frozen_reads,
                "Read count must freeze immediately after disabling clipboard monitor"
            );
        });

        handle.shutdown_and_join();
    }

    #[test]
    fn clipboard_actor_skips_get_text_when_sequence_number_is_unchanged() {
        let shared = Arc::new(Mutex::new("https://initial.example/seq.bin".to_string()));
        let fail_writes = Arc::new(AtomicBool::new(false));
        let read_count = Arc::new(AtomicUsize::new(0));
        let seq = Arc::new(AtomicU32::new(1));
        let captured = Arc::new(Mutex::new(Vec::<String>::new()));

        let (handle, runner) = ClipboardActor::channel();
        let backend = MockClipboard {
            contents: Arc::clone(&shared),
            fail_writes,
            read_count: Arc::clone(&read_count),
            seq: Some(Arc::clone(&seq)),
        };
        let cap_cb = Arc::clone(&captured);
        runner.spawn_with_factory(
            move || backend,
            Duration::from_millis(15),
            true,
            || false,
            move |text| cap_cb.lock().push(text),
        );

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            // Only the initial seed read should happen while sequence_number stays at 1
            tokio::time::sleep(Duration::from_millis(70)).await;
            assert_eq!(read_count.load(Ordering::Acquire), 1);

            // Updating clipboard text + bumping sequence triggers exactly one read and one capture
            *shared.lock() = "https://bumped.example/next.iso".into();
            seq.fetch_add(1, Ordering::AcqRel);
            tokio::time::sleep(Duration::from_millis(55)).await;
            assert_eq!(read_count.load(Ordering::Acquire), 2);
            assert_eq!(
                captured.lock().clone(),
                vec!["https://bumped.example/next.iso".to_string()]
            );
        });

        handle.shutdown_and_join();
    }

    struct DropFlagClipboard {
        contents: String,
        exited: Arc<AtomicBool>,
    }

    impl Drop for DropFlagClipboard {
        fn drop(&mut self) {
            self.exited.store(true, Ordering::Release);
        }
    }

    impl ClipboardBackend for DropFlagClipboard {
        fn get_text(&mut self) -> Result<String, ClipboardReadError> {
            Ok(self.contents.clone())
        }

        fn set_text(&mut self, text: String) -> Result<(), String> {
            self.contents = text;
            Ok(())
        }
    }

    #[test]
    fn arboard_error_classification_and_reset_policy() {
        assert!(!ArboardBackend::should_reset_on_error(
            &arboard::Error::ContentNotAvailable
        ));
        assert!(!ArboardBackend::should_reset_on_error(
            &arboard::Error::ConversionFailure
        ));
        assert!(!ArboardBackend::should_reset_on_error(
            &arboard::Error::ClipboardOccupied
        ));
        // Wayland without wlr-data-control must NOT reset/churn clipboard every 750ms
        assert!(!ArboardBackend::should_reset_on_error(
            &arboard::Error::ClipboardNotSupported
        ));
        assert!(ArboardBackend::should_reset_on_error(
            &arboard::Error::Unknown {
                description: "connection reset".into(),
            }
        ));

        assert!(matches!(
            ArboardBackend::classify_error(arboard::Error::ClipboardOccupied),
            ClipboardReadError::Occupied(_)
        ));
        assert!(matches!(
            ArboardBackend::classify_error(arboard::Error::ContentNotAvailable),
            ClipboardReadError::NonText(_)
        ));
        assert!(matches!(
            ArboardBackend::classify_error(arboard::Error::ClipboardNotSupported),
            ClipboardReadError::Unsupported(_)
        ));
        assert!(matches!(
            ArboardBackend::classify_error(arboard::Error::Unknown {
                description: "broken pipe".into(),
            }),
            ClipboardReadError::Transport(_)
        ));
    }

    #[test]
    fn clipboard_actor_retries_occupied_without_dropping_url_and_commits_nontext() {
        struct OccupiedMock {
            contents: Arc<Mutex<String>>,
            next_err: Arc<Mutex<Option<ClipboardReadError>>>,
            seq: Arc<AtomicU32>,
            reads: Arc<AtomicUsize>,
        }

        impl ClipboardBackend for OccupiedMock {
            fn get_text(&mut self) -> Result<String, ClipboardReadError> {
                self.reads.fetch_add(1, Ordering::AcqRel);
                let next_err = self.next_err.lock().take();
                if let Some(err) = next_err {
                    return Err(err);
                }
                Ok(self.contents.lock().clone())
            }

            fn set_text(&mut self, text: String) -> Result<(), String> {
                *self.contents.lock() = text;
                self.seq.fetch_add(1, Ordering::AcqRel);
                Ok(())
            }

            fn sequence_number(&self) -> Option<u32> {
                Some(self.seq.load(Ordering::Acquire))
            }
        }

        let contents = Arc::new(Mutex::new("https://initial.example/a.bin".to_string()));
        let next_err = Arc::new(Mutex::new(None::<ClipboardReadError>));
        let seq = Arc::new(AtomicU32::new(1));
        let reads = Arc::new(AtomicUsize::new(0));
        let captured = Arc::new(Mutex::new(Vec::<String>::new()));

        let (handle, runner) = ClipboardActor::channel();
        let backend = OccupiedMock {
            contents: Arc::clone(&contents),
            next_err: Arc::clone(&next_err),
            seq: Arc::clone(&seq),
            reads: Arc::clone(&reads),
        };
        let cap_cb = Arc::clone(&captured);
        runner.spawn_with_factory(
            move || backend,
            Duration::from_millis(15),
            true,
            || false,
            move |text| cap_cb.lock().push(text),
        );

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            // Wait for initial seed read at seq == 1
            tokio::time::sleep(Duration::from_millis(30)).await;
            assert_eq!(reads.load(Ordering::Acquire), 1);

            // External app copies a URL (seq -> 2) while briefly holding clipboard lock (Occupied)
            *contents.lock() = "https://locked.example/recovered.iso".into();
            *next_err.lock() = Some(ClipboardReadError::Occupied("busy".into()));
            seq.store(2, Ordering::Release);

            // Must retry on the following poll and deliver the URL without dropping it!
            tokio::time::sleep(Duration::from_millis(80)).await;
            assert_eq!(
                captured.lock().clone(),
                vec!["https://locked.example/recovered.iso".to_string()]
            );
            assert!(
                reads.load(Ordering::Acquire) >= 3,
                "Expected failed Occupied read followed by retry read"
            );

            // NonText (e.g., user copied an image at seq == 3) commits seq == 3 and stops re-reading
            *next_err.lock() = Some(ClipboardReadError::NonText("image".into()));
            seq.store(3, Ordering::Release);
            tokio::time::sleep(Duration::from_millis(45)).await;
            let reads_after_nontext = reads.load(Ordering::Acquire);
            tokio::time::sleep(Duration::from_millis(60)).await;
            assert_eq!(
                reads.load(Ordering::Acquire),
                reads_after_nontext,
                "NonText must commit sequence number and skip redundant polls"
            );
        });

        handle.shutdown_and_join();
    }

    #[test]
    fn clipboard_actor_never_latches_zero_sequence_number() {
        let contents = Arc::new(Mutex::new("https://initial.example/zero.bin".to_string()));
        let fail_writes = Arc::new(AtomicBool::new(false));
        let read_count = Arc::new(AtomicUsize::new(0));
        let seq = Arc::new(AtomicU32::new(0));
        let captured = Arc::new(Mutex::new(Vec::<String>::new()));

        let (handle, runner) = ClipboardActor::channel();
        let backend = MockClipboard {
            contents: Arc::clone(&contents),
            fail_writes,
            read_count: Arc::clone(&read_count),
            seq: Some(Arc::clone(&seq)),
        };
        let cap_cb = Arc::clone(&captured);
        runner.spawn_with_factory(
            move || backend,
            Duration::from_millis(15),
            true,
            || false,
            move |text| cap_cb.lock().push(text),
        );

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            // Even though sequence_number() stays 0, polls must NOT short-circuit!
            tokio::time::sleep(Duration::from_millis(45)).await;
            *contents.lock() = "https://zero-seq.example/new.zip".into();
            tokio::time::sleep(Duration::from_millis(55)).await;
            assert_eq!(
                captured.lock().clone(),
                vec!["https://zero-seq.example/new.zip".to_string()]
            );
            assert!(
                read_count.load(Ordering::Acquire) >= 3,
                "seq == 0 must never latch and suppress polling"
            );
        });

        handle.shutdown_and_join();
    }

    #[test]
    fn clipboard_actor_reenable_reconnect_retries_transport_error_and_reseeds() {
        struct ReconnectMock {
            slot: Option<u32>,
            next_gen: u32,
            stale_gen: u32,
            contents: Arc<Mutex<String>>,
            reconnects: Arc<AtomicUsize>,
        }

        impl ClipboardBackend for ReconnectMock {
            fn get_text(&mut self) -> Result<String, ClipboardReadError> {
                let contents = Arc::clone(&self.contents);
                let reconnects = Arc::clone(&self.reconnects);
                let next_gen = &mut self.next_gen;
                let stale_gen = self.stale_gen;
                read_text_with_reconnect(
                    &mut self.slot,
                    || {
                        *next_gen += 1;
                        reconnects.fetch_add(1, Ordering::AcqRel);
                        Ok(*next_gen)
                    },
                    |conn_gen| {
                        if *conn_gen <= stale_gen {
                            Err(ClipboardReadError::Transport("stale display handle".into()))
                        } else {
                            Ok(contents.lock().clone())
                        }
                    },
                )
            }

            fn set_text(&mut self, text: String) -> Result<(), String> {
                *self.contents.lock() = text;
                Ok(())
            }
        }

        let contents = Arc::new(Mutex::new(
            "https://copied-while-disabled.example/stale.rar".to_string(),
        ));
        let reconnects = Arc::new(AtomicUsize::new(0));
        let captured = Arc::new(Mutex::new(Vec::<String>::new()));

        let (handle, runner) = ClipboardActor::channel();
        let backend = ReconnectMock {
            slot: Some(1), // stale connection handle!
            next_gen: 1,
            stale_gen: 1,
            contents: Arc::clone(&contents),
            reconnects: Arc::clone(&reconnects),
        };
        let cap_cb = Arc::clone(&captured);
        runner.spawn_with_factory(
            move || backend,
            Duration::from_millis(15),
            false, // start disabled
            || false,
            move |text| cap_cb.lock().push(text),
        );

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            // Re-enable monitor while connection handle is stale:
            // get_text() MUST reconnect & retry once so stale URL is seeded immediately and NOT grabbed!
            handle.set_enabled(true);
            tokio::time::sleep(Duration::from_millis(65)).await;
            assert_eq!(reconnects.load(Ordering::Acquire), 1);
            assert!(
                captured.lock().is_empty(),
                "Stale URL must be seeded after single reconnect retry on SetEnabled(true)"
            );

            // Subsequent fresh copy IS captured cleanly
            *contents.lock() = "https://fresh-after-reconnect.example/ok.iso".into();
            tokio::time::sleep(Duration::from_millis(65)).await;
            assert_eq!(
                captured.lock().clone(),
                vec!["https://fresh-after-reconnect.example/ok.iso".to_string()]
            );
        });

        handle.shutdown_and_join();
    }

    #[test]
    fn clipboard_handle_shutdown_and_join_waits_for_actor_thread_exit() {
        let exited = Arc::new(AtomicBool::new(false));
        let exited_flag = Arc::clone(&exited);
        let (handle, runner) = ClipboardActor::channel();

        runner.spawn_with_factory(
            move || DropFlagClipboard {
                contents: String::new(),
                exited: exited_flag,
            },
            Duration::from_millis(25),
            true,
            || false,
            |_| {},
        );

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            handle
                .copy_text("https://example.com/test.iso".into())
                .await
                .unwrap();
            assert_eq!(
                handle.get_text().await.unwrap(),
                "https://example.com/test.iso"
            );
        });

        assert!(!exited.load(Ordering::Acquire));
        handle.shutdown_and_join();
        assert!(
            exited.load(Ordering::Acquire),
            "shutdown_and_join must wait until the clipboard actor thread has fully exited"
        );

        // Calling shutdown_and_join again must be an idempotent no-op
        handle.shutdown_and_join();

        rt.block_on(async {
            assert!(handle.get_text().await.is_err());
        });
    }

    #[test]
    fn normalize_eol_converts_lone_cr_and_crlf_identically() {
        assert_eq!(normalize_eol("a\rb\r\nc\n"), "a\nb\nc\n");
        let mut st = ClipboardMonitorState::default();
        st.seed_initial("https://example.com/a\nhttps://example.com/b");
        assert!(
            !st.observe_poll("https://example.com/a\rhttps://example.com/b"),
            "CR-only clipboard text matching seen LF text must not re-trigger"
        );

        // Empty text or NonText (clear_last_seen) resets last_seen so re-copying the same URL triggers
        assert!(!st.observe_poll(""));
        assert!(st.observe_poll("https://example.com/a\nhttps://example.com/b"));
        st.clear_last_seen();
        assert!(st.observe_poll("https://example.com/a\nhttps://example.com/b"));
    }
}
