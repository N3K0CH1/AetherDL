// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Dedicated persistent clipboard actor owning a single long-lived `arboard::Clipboard`
//! instance on a background OS thread. Serializes internal copy actions, explicit reads,
//! and periodic 750ms LinkGrabber clipboard polling so:
//! - Linux X11 selection ownership is preserved instead of destroyed every 750ms.
//! - Internal copies (`copy_url`, `copy_path`, `copy_sha256`, etc.) update `last_seen`
//!   atomically in the same serialized loop before/with `set_text`, preventing self-triggers.

use std::borrow::Cow;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::Arc;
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
        Cow::Owned(text.replace("\r\n", "\n"))
    } else {
        Cow::Borrowed(text)
    }
}

impl ClipboardMonitorState {
    /// Seed initial clipboard text at startup so pre-existing clipboard URLs are never grabbed.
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

    /// Observe a clipboard string read during periodic polling.
    /// Returns `true` iff the text is non-empty, within `MAX_BG_CLIPBOARD_BYTES`, and new.
    pub fn observe_poll(&mut self, text: &str) -> bool {
        if text.is_empty() || text.len() > MAX_BG_CLIPBOARD_BYTES {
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
    Shutdown,
}

/// Cloneable, thread-safe handle to the persistent clipboard actor thread.
#[derive(Clone)]
pub struct ClipboardHandle {
    tx: Sender<ClipboardCmd>,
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
    join_handle: Arc<Mutex<Option<JoinHandle<()>>>>,
}

/// Factory creating a paired [`ClipboardHandle`] and [`ClipboardRunner`].
pub struct ClipboardActor;

impl ClipboardActor {
    pub fn channel() -> (ClipboardHandle, ClipboardRunner) {
        let (tx, rx) = mpsc::channel();
        let join_handle = Arc::new(Mutex::new(None));
        (
            ClipboardHandle {
                tx,
                join_handle: Arc::clone(&join_handle),
            },
            ClipboardRunner { rx, join_handle },
        )
    }
}

trait ClipboardBackend {
    fn get_text(&mut self) -> Result<String, String>;
    fn set_text(&mut self, text: String) -> Result<(), String>;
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

    fn ensure_clipboard(&mut self) -> Result<&mut arboard::Clipboard, String> {
        if self.clipboard.is_none() {
            self.clipboard = Some(arboard::Clipboard::new().map_err(|e| e.to_string())?);
        }
        self.clipboard
            .as_mut()
            .ok_or_else(|| "Clipboard unavailable".to_string())
    }

    /// Only drop and recreate `arboard::Clipboard` on connection/platform errors, NOT on normal
    /// empty/non-text states (`ContentNotAvailable`) so Linux X11 ownership stays alive.
    fn should_reset_on_error(err: &arboard::Error) -> bool {
        !matches!(
            err,
            arboard::Error::ContentNotAvailable
                | arboard::Error::ConversionFailure
                | arboard::Error::ClipboardOccupied
        )
    }
}

impl ClipboardBackend for ArboardBackend {
    fn get_text(&mut self) -> Result<String, String> {
        let cb = self.ensure_clipboard()?;
        match cb.get_text() {
            Ok(text) => Ok(text),
            Err(err) => {
                if Self::should_reset_on_error(&err) {
                    debug!("Resetting persistent arboard::Clipboard after read error: {err}");
                    self.clipboard = None;
                }
                Err(err.to_string())
            }
        }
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
}

impl ClipboardRunner {
    fn spawn_with_factory<B, FBackend, FEnabled, FShutdown, FOnText>(
        self,
        make_backend: FBackend,
        poll_interval: Duration,
        is_monitor_enabled: FEnabled,
        is_shutting_down: FShutdown,
        on_new_text: FOnText,
    ) where
        B: ClipboardBackend,
        FBackend: FnOnce() -> B + Send + 'static,
        FEnabled: Fn() -> bool + Send + 'static,
        FShutdown: Fn() -> bool + Send + 'static,
        FOnText: Fn(String) + Send + 'static,
    {
        let Self { rx, join_handle } = self;
        let res = std::thread::Builder::new()
            .name("aether-clipboard".into())
            .spawn(move || {
                let backend = make_backend();
                run_actor_loop(
                    rx,
                    backend,
                    poll_interval,
                    is_monitor_enabled,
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
    pub fn spawn<FEnabled, FShutdown, FOnText>(
        self,
        is_monitor_enabled: FEnabled,
        is_shutting_down: FShutdown,
        on_new_text: FOnText,
    ) where
        FEnabled: Fn() -> bool + Send + 'static,
        FShutdown: Fn() -> bool + Send + 'static,
        FOnText: Fn(String) + Send + 'static,
    {
        self.spawn_with_factory(
            ArboardBackend::new,
            DEFAULT_CLIPBOARD_POLL_INTERVAL,
            is_monitor_enabled,
            is_shutting_down,
            on_new_text,
        );
    }
}

fn run_actor_loop<B, FEnabled, FShutdown, FOnText>(
    rx: Receiver<ClipboardCmd>,
    mut backend: B,
    poll_interval: Duration,
    is_monitor_enabled: FEnabled,
    is_shutting_down: FShutdown,
    on_new_text: FOnText,
) where
    B: ClipboardBackend,
    FEnabled: Fn() -> bool,
    FShutdown: Fn() -> bool,
    FOnText: Fn(String),
{
    let mut state = ClipboardMonitorState::default();

    // Seed initial clipboard text so startup never grabs stale pre-existing links.
    if let Ok(initial) = backend.get_text() {
        state.seed_initial(&initial);
    }

    let mut next_poll = Instant::now() + poll_interval;

    loop {
        if is_shutting_down() {
            break;
        }

        let wait = next_poll.saturating_duration_since(Instant::now());
        match rx.recv_timeout(wait) {
            Ok(ClipboardCmd::CopyText { text, reply }) => {
                // Update last_seen BEFORE set_text inside the same serialized loop so no
                // poll tick can ever race and self-trigger on AetherDL's own copy.
                let prev = state.record_internal_copy(&text);
                let res = backend.set_text(text);
                if res.is_err() {
                    state.restore_last_seen(prev);
                }
                let _ = reply.send(res);
            }
            Ok(ClipboardCmd::GetText { reply }) => {
                let _ = reply.send(backend.get_text());
            }
            Ok(ClipboardCmd::Shutdown) | Err(RecvTimeoutError::Disconnected) => {
                break;
            }
            Err(RecvTimeoutError::Timeout) => {
                next_poll = Instant::now() + poll_interval;
                if is_shutting_down() {
                    break;
                }
                if !is_monitor_enabled() {
                    continue;
                }
                if let Ok(text) = backend.get_text()
                    && state.observe_poll(&text)
                {
                    on_new_text(text);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct MockClipboard {
        contents: Arc<Mutex<String>>,
        fail_writes: Arc<AtomicBool>,
    }

    impl ClipboardBackend for MockClipboard {
        fn get_text(&mut self) -> Result<String, String> {
            Ok(self.contents.lock().clone())
        }

        fn set_text(&mut self, text: String) -> Result<(), String> {
            if self.fail_writes.load(Ordering::Acquire) {
                return Err("mock write error".into());
            }
            *self.contents.lock() = text;
            Ok(())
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
        let captured = Arc::new(Mutex::new(Vec::<String>::new()));

        let (handle, runner) = ClipboardActor::channel();
        let backend = MockClipboard {
            contents: Arc::clone(&shared),
            fail_writes: Arc::clone(&fail_writes),
        };
        let cap_cb = Arc::clone(&captured);
        let thread = std::thread::spawn(move || {
            run_actor_loop(
                runner.rx,
                backend,
                Duration::from_millis(20),
                || true,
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
            assert!(handle
                .copy_text("https://failed.example/write.zip".into())
                .await
                .is_err());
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
        fn get_text(&mut self) -> Result<String, String> {
            Ok(self.contents.clone())
        }

        fn set_text(&mut self, text: String) -> Result<(), String> {
            self.contents = text;
            Ok(())
        }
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
            || true,
            || false,
            |_| {},
        );

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            handle.copy_text("https://example.com/test.iso".into()).await.unwrap();
            assert_eq!(handle.get_text().await.unwrap(), "https://example.com/test.iso");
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
}
