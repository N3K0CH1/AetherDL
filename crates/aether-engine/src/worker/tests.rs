use super::*;
use tempfile::tempdir;

fn torrent_test_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

/// Clean synthetic `http://tracker.example.com:6969/announce` test entries from
/// `app_data_dir()/torrents/session_private` when every persisted torrent is a synthetic
/// unit-test artifact, preventing cross-test `librqbit` fast-resume collisions.
fn purge_synthetic_test_torrent_persistence() {
    let sess_dir = aether_core::platform::app_data_dir()
        .join("torrents")
        .join("session_private");
    let json_path = sess_dir.join("session.json");
    let Ok(raw) = fs::read_to_string(&json_path) else {
        return;
    };
    let tracker_cnt = raw.matches("\"trackers\"").count();
    let synth_cnt = raw
        .matches("http://tracker.example.com:6969/announce")
        .count();
    if tracker_cnt > 0 && tracker_cnt == synth_cnt {
        let _ = aether_core::fs_io::safe_rmtree(&sess_dir);
    }
}

#[tokio::test]
async fn worker_registration_chains_prior_exits_and_invalidates_stale_worker() {
    let dir = tempdir().unwrap();
    let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();

    let reg1 = engine.register_worker_task("dl-race");
    assert!(engine.is_current_worker("dl-race", reg1.run_id));
    assert!(reg1.prior_exits.is_empty());

    // Rapid Pause -> Resume spawns worker #2 while worker #1 is still alive
    let reg2 = engine.register_worker_task("dl-race");
    assert!(
        reg1.pause_token.load(Ordering::Acquire),
        "registering worker #2 must signal pause on worker #1"
    );
    assert!(
        !engine.is_current_worker("dl-race", reg1.run_id),
        "worker #1 must observe !is_current_worker so it skips torrents.pause() and stale writes"
    );
    assert!(engine.is_current_worker("dl-race", reg2.run_id));
    assert_eq!(reg2.prior_exits.len(), 1);

    // Worker #2 waits on prior_exits until worker #1's ActiveTaskGuard drops
    let eng_w1 = Arc::clone(&engine);
    let guard1 = ActiveTaskGuard::worker(eng_w1, "dl-race".into(), reg1.run_id, reg1.exit_guard);
    let waiter = tokio::spawn(async move {
        for p in reg2.prior_exits {
            p.wait().await;
        }
        true
    });

    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        !waiter.is_finished(),
        "worker #2 must stay blocked until worker #1 exits"
    );

    // Drop worker #1 guard -> worker #2 unblocks immediately, worker #2's tokens remain intact!
    drop(guard1);
    assert!(
        tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .unwrap()
            .unwrap()
    );
    assert!(engine.is_current_worker("dl-race", reg2.run_id));
    assert!(engine.has_active_worker("dl-race"));

    // Drop worker #2 guard -> maps become clean
    let guard2 = ActiveTaskGuard::worker(
        Arc::clone(&engine),
        "dl-race".into(),
        reg2.run_id,
        reg2.exit_guard,
    );
    drop(guard2);
    assert!(!engine.has_active_worker("dl-race"));
    assert!(!engine.coord.lock().is_any_active_task_registered());

    engine.shutdown().await;
}

#[test]
fn torrent_infohash_reservation_blocks_concurrent_duplicate_and_releases_on_drop() {
    let dir = tempdir().unwrap();
    let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
    let ih = "0123456789abcdef0123456789abcdef01234567".to_string();

    let guard1 = {
        assert!(
            engine
                .coord
                .lock()
                .reserve_torrent_infohash(ih.clone(), "dl-1")
        );
        TorrentInfohashGuard {
            coord: Arc::clone(&engine.coord),
            infohash: ih.clone(),
            download_id: "dl-1".into(),
        }
    };

    // Second download with the same infohash sees conflict immediately
    {
        let coord = engine.coord.lock();
        assert_eq!(
            coord.active_torrent_infohashes.get(&ih).map(String::as_str),
            Some("dl-1")
        );
    }

    // Dropping guard1 releases the reservation atomically
    drop(guard1);
    assert!(
        !engine
            .coord
            .lock()
            .active_torrent_infohashes
            .contains_key(&ih)
    );
}

#[tokio::test]
async fn rapid_pause_resume_pause_still_pauses_active_torrent_in_backend() {
    let _torrent_lock = torrent_test_lock().lock().await;
    purge_synthetic_test_torrent_persistence();
    use aether_resolvers::bencode::{BencodeValue, bencode};
    use std::collections::BTreeMap;

    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    fs::create_dir_all(&dl_dir).unwrap();
    let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
    let settings = engine
        .update_settings(|s| {
            s.download_dir = dl_dir.to_string_lossy().into_owned();
            s.torrent_engine = "native".into();
            s.notifications = false;
            s.auto_discover_local_proxies = false;
        })
        .unwrap();

    // Build a private `.torrent` (no DHT / no external trackers) and start it in `self.torrents`
    let mut info = BTreeMap::new();
    info.insert(b"length".to_vec(), BencodeValue::Int(65536));
    info.insert(
        b"name".to_vec(),
        BencodeValue::Bytes(b"pause-race.iso".to_vec()),
    );
    info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
    info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0xCD; 80]));
    info.insert(b"private".to_vec(), BencodeValue::Int(1));
    let mut root = BTreeMap::new();
    root.insert(
        b"announce".to_vec(),
        BencodeValue::Bytes(b"http://tracker.example.com:6969/announce".to_vec()),
    );
    root.insert(b"info".to_vec(), BencodeValue::Dict(info));
    let raw_torrent = bencode(&BencodeValue::Dict(root));

    let (gid, _kind) = engine
        .torrents
        .add_torrent_bytes(&raw_torrent, &dl_dir, &settings)
        .await
        .unwrap();

    let pre_stats = engine.torrents.poll_stats(&gid).await.unwrap();
    assert_ne!(
        pre_stats.state, "paused",
        "freshly added torrent must start active/initializing before pause test"
    );

    let mut item = DownloadItem::new(
        "magnet:?xt=urn:btih:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
        "pause-race.iso".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    item.engine = "torrent".into();
    item.status = DownloadStatus::Downloading;
    item.torrent_gid = gid.clone();
    let dl_id = item.id.clone();
    engine.db.upsert_download(&item, true).unwrap();
    engine.downloads.write().insert(dl_id.clone(), item);

    // Simulate rapid Pause -> Resume -> Pause:
    // Worker #1 is superseded by Worker #2 so Worker #1 skips `torrents.pause(&gid)`.
    let reg1 = engine.register_worker_task(&dl_id);
    let guard1 = ActiveTaskGuard::worker(
        Arc::clone(&engine),
        dl_id.clone(),
        reg1.run_id,
        reg1.exit_guard,
    );

    // Worker #2 is registered behind Worker #1's exit barrier and spawned.
    let reg2 = engine.register_worker_task(&dl_id);
    assert_eq!(reg2.prior_exits.len(), 1);
    let eng_w2 = Arc::clone(&engine);
    let id_w2 = dl_id.clone();
    let w2_handle = tokio::spawn(async move {
        eng_w2.run_download_worker(id_w2, reg2).await;
    });

    // User pauses AGAIN while Worker #2 is still waiting on `prior_exits`!
    assert!(engine.pause_download(&dl_id));

    // Now Worker #1 finishes exiting (without calling `torrents.pause`), unblocking Worker #2
    // into the early `Err(NetError::Paused)` path right after `for prev in prior_exits`.
    drop(guard1);
    tokio::time::timeout(Duration::from_secs(5), w2_handle)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(
        engine.downloads.read().get(&dl_id).unwrap().status,
        DownloadStatus::Paused
    );
    let post_stats = engine.torrents.poll_stats(&gid).await.unwrap();
    assert_eq!(
        post_stats.state, "paused",
        "early NetError::Paused exit in run_download_worker MUST pause active BitTorrent GID in backend"
    );

    let _ = engine.torrents.remove(&gid, false).await;
    engine.shutdown().await;
    purge_synthetic_test_torrent_persistence();
}

#[tokio::test]
async fn pause_then_resume_to_queued_while_slots_full_is_not_reverted_by_exiting_worker() {
    let _torrent_lock = torrent_test_lock().lock().await;
    purge_synthetic_test_torrent_persistence();
    use aether_resolvers::bencode::{BencodeValue, bencode};
    use std::collections::BTreeMap;

    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    fs::create_dir_all(&dl_dir).unwrap();
    let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
    let settings = engine
        .update_settings(|s| {
            s.download_dir = dl_dir.to_string_lossy().into_owned();
            s.max_concurrent = 1;
            s.torrent_engine = "native".into();
            s.notifications = false;
            s.auto_discover_local_proxies = false;
        })
        .unwrap();

    // Fill the sole max_concurrent slot with another active download
    let mut blocker = DownloadItem::new(
        "https://example.com/blocker.bin".into(),
        "blocker.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    blocker.status = DownloadStatus::Downloading;
    let blocker_id = blocker.id.clone();
    engine.db.upsert_download(&blocker, true).unwrap();
    engine.downloads.write().insert(blocker_id.clone(), blocker);

    // Helper to build a private `.torrent` (no external trackers / no DHT)
    let make_private_torrent = |name: &str, byte: u8| {
        let mut info = BTreeMap::new();
        info.insert(b"length".to_vec(), BencodeValue::Int(65536));
        info.insert(
            b"name".to_vec(),
            BencodeValue::Bytes(name.as_bytes().to_vec()),
        );
        info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
        info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![byte; 80]));
        info.insert(b"private".to_vec(), BencodeValue::Int(1));
        let mut root = BTreeMap::new();
        root.insert(
            b"announce".to_vec(),
            BencodeValue::Bytes(b"http://tracker.example.com:6969/announce".to_vec()),
        );
        root.insert(b"info".to_vec(), BencodeValue::Dict(info));
        bencode(&BencodeValue::Dict(root))
    };

    // Case 1: Worker blocked on prior exit -> Pause -> Immediate Resume while max_concurrent=1 is full
    let raw1 = make_private_torrent("queued-race-1.iso", 0xAA);
    let (gid1, _) = engine
        .torrents
        .add_torrent_bytes(&raw1, &dl_dir, &settings)
        .await
        .unwrap();

    let mut item1 = DownloadItem::new(
        "magnet:?xt=urn:btih:1111111111111111111111111111111111111111".into(),
        "queued-race-1.iso".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    item1.engine = "torrent".into();
    item1.status = DownloadStatus::Downloading;
    item1.torrent_gid = gid1.clone();
    let dl_id1 = item1.id.clone();
    engine.db.upsert_download(&item1, true).unwrap();
    engine.downloads.write().insert(dl_id1.clone(), item1);

    let reg_hold = engine.register_worker_task(&dl_id1);
    let guard_hold = ActiveTaskGuard::worker(
        Arc::clone(&engine),
        dl_id1.clone(),
        reg_hold.run_id,
        reg_hold.exit_guard,
    );
    let reg_w = engine.register_worker_task(&dl_id1);
    let run_id_w = reg_w.run_id;
    let eng_w = Arc::clone(&engine);
    let id_w = dl_id1.clone();
    let w_handle = tokio::spawn(async move {
        eng_w.run_download_worker(id_w, reg_w).await;
    });

    // Pause -> immediately resume to Queued while max_concurrent=1 slot is occupied by `blocker`
    assert!(engine.pause_download(&dl_id1));
    assert!(engine.resume_download(&dl_id1));
    assert_eq!(
        engine.downloads.read().get(&dl_id1).unwrap().status,
        DownloadStatus::Queued
    );
    assert!(
        engine.is_current_worker(&dl_id1, run_id_w),
        "no successor worker should be spawned while max_concurrent slots are full"
    );

    // Release barrier so exiting paused worker runs `torrents.pause(&gid1)` + `mark_item_paused_if_current`
    drop(guard_hold);
    tokio::time::timeout(Duration::from_secs(5), w_handle)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(
        engine.downloads.read().get(&dl_id1).unwrap().status,
        DownloadStatus::Queued,
        "exiting paused worker MUST NOT revert newly resumed Queued item back to Paused"
    );
    let db_status = engine
        .db
        .load_downloads()
        .unwrap()
        .into_iter()
        .find(|d| d.id == dl_id1)
        .unwrap()
        .status;
    assert_eq!(db_status, DownloadStatus::Queued);
    assert_eq!(
        engine.torrents.poll_stats(&gid1).await.unwrap().state,
        "paused",
        "exiting worker must still pause backend torrent GID cleanly"
    );

    // Case 2: Direct guards on mark_item_paused_if_current, mark_item_failed_if_current, pause_item_on_quota
    let reg_q = engine.register_worker_task(&dl_id1);
    engine.mark_item_paused_if_current(&dl_id1, reg_q.run_id);
    assert_eq!(
        engine.downloads.read().get(&dl_id1).unwrap().status,
        DownloadStatus::Queued
    );
    engine.mark_item_failed_if_current(&dl_id1, reg_q.run_id, "transient error");
    assert_eq!(
        engine.downloads.read().get(&dl_id1).unwrap().status,
        DownloadStatus::Queued
    );
    engine.pause_item_on_quota(
        &dl_id1,
        reg_q.run_id,
        "example",
        unix_now_f64() + 60.0,
        "quota",
    );
    assert_eq!(
        engine.downloads.read().get(&dl_id1).unwrap().status,
        DownloadStatus::Queued
    );
    drop(ActiveTaskGuard::worker(
        Arc::clone(&engine),
        dl_id1.clone(),
        reg_q.run_id,
        reg_q.exit_guard,
    ));

    // Case 3: Active `execute_torrent_download` poll loop -> Pause -> Resume while slots full
    let raw2 = make_private_torrent("queued-race-2.iso", 0xBB);
    let (gid2, _) = engine
        .torrents
        .add_torrent_bytes(&raw2, &dl_dir, &settings)
        .await
        .unwrap();

    let mut item2 = DownloadItem::new(
        "magnet:?xt=urn:btih:2222222222222222222222222222222222222222".into(),
        "queued-race-2.iso".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    item2.engine = "torrent".into();
    item2.status = DownloadStatus::Downloading;
    item2.torrent_gid = gid2.clone();
    let dl_id2 = item2.id.clone();
    engine.db.upsert_download(&item2, true).unwrap();
    engine.downloads.write().insert(dl_id2.clone(), item2);

    let reg2 = engine.register_worker_task(&dl_id2);
    let eng2 = Arc::clone(&engine);
    let id2 = dl_id2.clone();
    let w2 = tokio::spawn(async move {
        eng2.run_download_worker(id2, reg2).await;
    });

    // Give the torrent worker loop time to enter polling, then Pause -> Resume while slot is full
    tokio::time::sleep(Duration::from_millis(35)).await;
    assert!(engine.pause_download(&dl_id2));
    assert!(engine.resume_download(&dl_id2));
    assert_eq!(
        engine.downloads.read().get(&dl_id2).unwrap().status,
        DownloadStatus::Queued
    );

    tokio::time::timeout(Duration::from_secs(5), w2)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(
        engine.downloads.read().get(&dl_id2).unwrap().status,
        DownloadStatus::Queued,
        "exiting execute_torrent_download worker must never clobber Queued back to Downloading/Paused"
    );
    assert_eq!(
        engine.torrents.poll_stats(&gid2).await.unwrap().state,
        "paused"
    );

    let _ = engine.torrents.remove(&gid1, false).await;
    let _ = engine.torrents.remove(&gid2, false).await;
    engine.shutdown().await;
    purge_synthetic_test_torrent_persistence();
}

#[tokio::test]
async fn shutdown_during_extraction_preserves_extracting_in_memory_and_sqlite() {
    use std::io::{Cursor, Write};
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    fs::create_dir_all(&dl_dir).unwrap();

    // Part A: Defensive guard in `mark_item_paused_if_current`
    let db_a = dir.path().join("guard.db");
    let eng_a = AetherEngine::open(&db_a).unwrap();
    let mut ext_item = DownloadItem::new(
        "https://example.com/archive.zip".into(),
        "archive.zip".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    ext_item.status = DownloadStatus::Extracting;
    let id_a = ext_item.id.clone();
    eng_a.db.upsert_download(&ext_item, true).unwrap();
    eng_a.downloads.write().insert(id_a.clone(), ext_item);

    let reg_a = eng_a.register_worker_task(&id_a);
    eng_a.shutting_down.store(true, Ordering::SeqCst);
    eng_a.mark_item_paused_if_current(&id_a, reg_a.run_id);

    assert_eq!(
        eng_a.downloads.read().get(&id_a).unwrap().status,
        DownloadStatus::Extracting,
        "mark_item_paused_if_current must preserve Extracting during shutdown"
    );
    let db_a_status = eng_a
        .db
        .load_downloads()
        .unwrap()
        .into_iter()
        .find(|d| d.id == id_a)
        .unwrap()
        .status;
    assert_eq!(db_a_status, DownloadStatus::Extracting);

    // When NOT shutting down, mark_item_paused_if_current still transitions normally.
    eng_a.shutting_down.store(false, Ordering::SeqCst);
    eng_a.mark_item_paused_if_current(&id_a, reg_a.run_id);
    assert_eq!(
        eng_a.downloads.read().get(&id_a).unwrap().status,
        DownloadStatus::Paused
    );
    drop(ActiveTaskGuard::worker(
        Arc::clone(&eng_a),
        id_a.clone(),
        reg_a.run_id,
        reg_a.exit_guard,
    ));
    eng_a.shutdown().await;

    // Part B: End-to-end `run_download_worker` shutdown during `maybe_extract_completed`
    let db_b = dir.path().join("extract_shutdown.db");
    let eng_b = AetherEngine::open(&db_b).unwrap();
    eng_b
        .update_settings(|s| {
            s.download_dir = dl_dir.to_string_lossy().into_owned();
            s.auto_extract = true;
            s.notifications = false;
            s.auto_discover_local_proxies = false;
        })
        .unwrap();

    // Build a compact deflated ZIP with many entries so extraction spans enough disk ops
    // for shutdown triggered on the `Extracting` event to interrupt `maybe_extract_completed`.
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        let payload = vec![0u8; 64 * 1024];
        for i in 0..400 {
            zw.start_file(format!("chunk_{i:04}.bin"), opts).unwrap();
            zw.write_all(&payload).unwrap();
        }
        zw.finish().unwrap();
    }
    let zip_b64 = base64::engine::general_purpose::STANDARD.encode(cursor.into_inner());
    let data_url = format!("data:application/zip;base64,{zip_b64}");

    let mut item_b = DownloadItem::new(
        data_url,
        "shutdown_extract_test.zip".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    item_b.engine = "data".into();
    item_b.status = DownloadStatus::Downloading;
    item_b.auto_extract = true;
    let id_b = item_b.id.clone();
    eng_b.db.upsert_download(&item_b, true).unwrap();
    eng_b.downloads.write().insert(id_b.clone(), item_b);

    let mut ev_rx = eng_b.subscribe();
    let reg_b = eng_b.register_worker_task(&id_b);
    let eng_worker = Arc::clone(&eng_b);
    let id_worker = id_b.clone();
    let worker_handle = tokio::spawn(async move {
        eng_worker.run_download_worker(id_worker, reg_b).await;
    });

    // Wait for `maybe_extract_completed` to transition the item to Extracting, then shut down
    let saw_extracting = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match ev_rx.recv().await {
                Ok(EngineEvent::DownloadsUpdated(snap)) => {
                    if snap
                        .downloads
                        .iter()
                        .any(|d| d.id == id_b && d.status == DownloadStatus::Extracting)
                    {
                        return true;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    if eng_b
                        .downloads
                        .read()
                        .get(&id_b)
                        .map(|d| d.status == DownloadStatus::Extracting)
                        .unwrap_or(false)
                    {
                        return true;
                    }
                }
                Err(_) => return false,
                _ => {}
            }
        }
    })
    .await
    .expect("timed out waiting for DownloadStatus::Extracting");
    assert!(saw_extracting);

    // Shut down engine while extraction is in progress; worker must exit without clobbering status
    eng_b.shutdown().await;
    tokio::time::timeout(Duration::from_secs(5), worker_handle)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(
        eng_b.downloads.read().get(&id_b).unwrap().status,
        DownloadStatus::Extracting,
        "shutdown during post-download extraction must preserve Extracting in memory"
    );
    let db_b_status = eng_b
        .db
        .load_downloads()
        .unwrap()
        .into_iter()
        .find(|d| d.id == id_b)
        .unwrap()
        .status;
    assert_eq!(
        db_b_status,
        DownloadStatus::Extracting,
        "shutdown during post-download extraction must preserve 'extracting' in SQLite (not 'paused')"
    );

    // Reopening the database must run startup crash-recovery and promote 'extracting' -> Completed
    drop(eng_b);
    let reopened = aether_core::database::Database::open(&db_b).unwrap();
    let recovered = reopened
        .load_downloads()
        .unwrap()
        .into_iter()
        .find(|d| d.id == id_b)
        .unwrap();
    assert_eq!(
        recovered.status,
        DownloadStatus::Completed,
        "startup crash-recovery must promote preserved 'extracting' row to Completed"
    );
}

#[tokio::test]
async fn cancelled_torrent_worker_retains_io_owner_and_removes_gid_after_cancel_all_tasks() {
    let _torrent_lock = torrent_test_lock().lock().await;
    purge_synthetic_test_torrent_persistence();
    use aether_resolvers::bencode::{BencodeValue, bencode};
    use std::collections::BTreeMap;

    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    fs::create_dir_all(&dl_dir).unwrap();
    let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
    let settings = engine
        .update_settings(|s| {
            s.download_dir = dl_dir.to_string_lossy().into_owned();
            s.torrent_engine = "native".into();
            s.notifications = false;
            s.auto_discover_local_proxies = false;
        })
        .unwrap();

    // Build a private `.torrent` (no external trackers / no DHT)
    let mut info = BTreeMap::new();
    info.insert(b"length".to_vec(), BencodeValue::Int(65536));
    info.insert(
        b"name".to_vec(),
        BencodeValue::Bytes(b"redl-leak-check.iso".to_vec()),
    );
    info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
    info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0xEF; 80]));
    info.insert(b"private".to_vec(), BencodeValue::Int(1));
    let mut root = BTreeMap::new();
    root.insert(
        b"announce".to_vec(),
        BencodeValue::Bytes(b"http://tracker.example.com:6969/announce".to_vec()),
    );
    root.insert(b"info".to_vec(), BencodeValue::Dict(info));
    let raw_torrent = bencode(&BencodeValue::Dict(root));

    let (gid, _kind) = engine
        .torrents
        .add_torrent_bytes(&raw_torrent, &dl_dir, &settings)
        .await
        .unwrap();
    assert_ne!(
        engine.torrents.poll_stats(&gid).await.unwrap().state,
        "removed"
    );

    let mut item = DownloadItem::new(
        "magnet:?xt=urn:btih:3333333333333333333333333333333333333333".into(),
        "redl-leak-check.iso".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    item.engine = "torrent".into();
    item.status = DownloadStatus::Downloading;
    // Leave `item.torrent_gid` empty in the map (simulating `redownload_item` racing with
    // an in-flight `add_torrent_bytes`/`add_magnet` before `it.torrent_gid` is persisted).
    let dl_id = item.id.clone();
    engine.db.upsert_download(&item, true).unwrap();
    engine.downloads.write().insert(dl_id.clone(), item.clone());

    // Register worker and claim I/O ownership just like `run_download_worker` does.
    let reg = engine.register_worker_task(&dl_id);
    let guard = ActiveTaskGuard::worker(
        Arc::clone(&engine),
        dl_id.clone(),
        reg.run_id,
        reg.exit_guard,
    );
    engine.claim_io_owner(&dl_id, reg.run_id);
    assert!(engine.is_current_worker(&dl_id, reg.run_id));
    assert!(engine.is_io_owner(&dl_id, reg.run_id));

    // Simulate `redownload_item` cancelling tasks: `worker_run_ids` is removed while
    // `downloads` still contains `dl_id`, yet `is_io_owner` MUST stay true until guard drop!
    let _exits = engine.cancel_all_tasks_for(&dl_id);
    assert!(reg.cancel_token.load(Ordering::Acquire));
    assert!(
        !engine.is_current_worker(&dl_id, reg.run_id),
        "cancel_all_tasks_for must remove worker_run_ids"
    );
    assert!(
        engine.downloads.read().contains_key(&dl_id),
        "redownload_item keeps the download entry in self.downloads"
    );
    assert!(
        engine.is_io_owner(&dl_id, reg.run_id),
        "cancelled active worker MUST still satisfy is_io_owner until ActiveTaskGuard drops"
    );

    // Pass the already-persisted active GID into `execute_torrent_download`: with `is_io_owner`
    // retained across `cancel_all_tasks_for`, the cancelled worker MUST pause (NOT remove with
    // `delete_files = false`) so `remove_downloads_internal` / `redownload_item` can remove the
    // GID with the authoritative `delete_file` flag after awaiting worker exit.
    item.torrent_gid = gid.clone();
    let res = engine
        .execute_torrent_download(
            &dl_id,
            reg.run_id,
            &item,
            &settings,
            &reg.pause_token,
            &reg.cancel_token,
            &reg.pause_notify,
            &reg.cancel_notify,
        )
        .await;
    assert!(matches!(res, Err(NetError::Cancelled)));
    assert_eq!(
        engine.torrents.poll_stats(&gid).await.unwrap().state,
        "paused",
        "cancelled worker with persisted torrent GID must pause so caller can remove with delete_files"
    );
    let _ = engine.torrents.remove(&gid, false).await;
    assert_eq!(
        engine.torrents.poll_stats(&gid).await.unwrap().state,
        "removed"
    );

    drop(guard);
    assert!(
        !engine.is_io_owner(&dl_id, reg.run_id),
        "ActiveTaskGuard::drop must release io_owner"
    );

    engine.shutdown().await;
    purge_synthetic_test_torrent_persistence();
}

#[tokio::test]
async fn remove_download_delete_file_true_deletes_disk_files_for_active_torrent_worker() {
    let _torrent_lock = torrent_test_lock().lock().await;
    purge_synthetic_test_torrent_persistence();
    use aether_resolvers::bencode::{BencodeValue, bencode};
    use std::collections::BTreeMap;

    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    fs::create_dir_all(&dl_dir).unwrap();
    let engine = AetherEngine::open(&dir.path().join("remove_torrent_delete.db")).unwrap();
    engine.set_runtime_handle(tokio::runtime::Handle::current());
    engine
        .update_settings(|s| {
            s.download_dir = dl_dir.to_string_lossy().into_owned();
            s.torrent_engine = "native".into();
            s.torrent_seed_ratio = 10.0;
            s.torrent_seed_time_mins = 60;
            s.notifications = false;
            s.auto_discover_local_proxies = false;
        })
        .unwrap();

    // Build a private multi-file `.torrent` whose on-disk files live at
    // `dl_dir/nested_pack/file_a.bin` & `dl_dir/nested_pack/file_b.bin` while `info.name`
    // (and thus `item.filename`) is `"MultiPackDisplayName"`. Because `dl_dir/MultiPackDisplayName`
    // does not exist, ONLY `self.torrents.remove(&gid, true)` deletes the torrent's files on disk!
    let mut f1 = BTreeMap::new();
    f1.insert(b"length".to_vec(), BencodeValue::Int(16384));
    f1.insert(
        b"path".to_vec(),
        BencodeValue::List(vec![
            BencodeValue::Bytes(b"nested_pack".to_vec()),
            BencodeValue::Bytes(b"file_a.bin".to_vec()),
        ]),
    );
    let mut f2 = BTreeMap::new();
    f2.insert(b"length".to_vec(), BencodeValue::Int(16384));
    f2.insert(
        b"path".to_vec(),
        BencodeValue::List(vec![
            BencodeValue::Bytes(b"nested_pack".to_vec()),
            BencodeValue::Bytes(b"file_b.bin".to_vec()),
        ]),
    );
    let mut info = BTreeMap::new();
    info.insert(
        b"files".to_vec(),
        BencodeValue::List(vec![BencodeValue::Dict(f1), BencodeValue::Dict(f2)]),
    );
    info.insert(
        b"name".to_vec(),
        BencodeValue::Bytes(b"MultiPackDisplayName".to_vec()),
    );
    info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
    // Exact SHA-1 hashes of 16 KiB of 0x41 and 16 KiB of 0x42 so librqbit verifies & enters Seeding!
    let piece_a = vec![0x41u8; 16384];
    let piece_b = vec![0x42u8; 16384];
    let mut pieces = Vec::with_capacity(40);
    pieces.extend_from_slice(&[
        125, 182, 123, 172, 238, 236, 179, 164, 32, 191, 55, 167, 190, 202, 74, 69, 24, 95, 143, 60,
    ]);
    pieces.extend_from_slice(&[
        121, 153, 111, 191, 89, 10, 173, 157, 167, 206, 47, 224, 72, 8, 35, 51, 25, 19, 182, 240,
    ]);
    info.insert(b"pieces".to_vec(), BencodeValue::Bytes(pieces));
    info.insert(b"private".to_vec(), BencodeValue::Int(1));
    let mut root = BTreeMap::new();
    root.insert(
        b"announce".to_vec(),
        BencodeValue::Bytes(b"http://tracker.example.com:6969/announce".to_vec()),
    );
    root.insert(b"info".to_vec(), BencodeValue::Dict(info));
    let raw_torrent = bencode(&BencodeValue::Dict(root));
    let expected_gid = parse_torrent_bytes(&raw_torrent)
        .unwrap()
        .info_hash
        .to_ascii_lowercase();

    // Pre-populate the torrent files on disk so the torrent verifies and enters active/seeding.
    let nested_dir = dl_dir.join("nested_pack");
    fs::create_dir_all(&nested_dir).unwrap();
    let file_a = nested_dir.join("file_a.bin");
    let file_b = nested_dir.join("file_b.bin");
    fs::write(&file_a, &piece_a).unwrap();
    fs::write(&file_b, &piece_b).unwrap();

    let mut item = DownloadItem::new(
        format!("magnet:?xt=urn:btih:{expected_gid}"),
        "MultiPackDisplayName".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    item.engine = "torrent".into();
    item.status = DownloadStatus::Downloading;
    item.resolved_url = format!(
        "torrent_b64:{}",
        base64::engine::general_purpose::STANDARD.encode(&raw_torrent)
    );
    let dl_id = item.id.clone();
    engine.db.upsert_download(&item, true).unwrap();
    engine.downloads.write().insert(dl_id.clone(), item);

    let reg = engine.register_worker_task(&dl_id);
    let eng_w = Arc::clone(&engine);
    let id_w = dl_id.clone();
    let worker_handle = tokio::spawn(async move {
        eng_w.run_download_worker(id_w, reg).await;
    });

    // Wait until the active worker persists `torrent_gid` and reaches Seeding.
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        let ready =
            engine.downloads.read().get(&dl_id).is_some_and(|it| {
                !it.torrent_gid.is_empty() && it.status == DownloadStatus::Seeding
            });
        if ready {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        engine.downloads.read().get(&dl_id).unwrap().torrent_gid,
        expected_gid,
        "worker must persist torrent_gid before remove_download"
    );
    assert_eq!(
        engine.downloads.read().get(&dl_id).unwrap().status,
        DownloadStatus::Seeding,
        "pre-populated multi-file torrent must be actively Seeding"
    );
    assert!(file_a.exists() && file_b.exists());

    // Remove the active/seeding torrent with `delete_file = true`.
    assert!(engine.remove_download(&dl_id, true).await);
    tokio::time::timeout(Duration::from_secs(5), worker_handle)
        .await
        .expect("worker must exit promptly after remove_download")
        .unwrap();

    assert_eq!(
        engine
            .torrents
            .poll_stats(&expected_gid)
            .await
            .unwrap()
            .state,
        "removed",
        "torrent GID must be removed from backend"
    );
    assert!(
        !file_a.exists() && !file_b.exists(),
        "remove_download(id, delete_file = true) MUST pass delete_files = true to torrent backend so on-disk files are deleted"
    );

    engine.shutdown().await;
    purge_synthetic_test_torrent_persistence();
}

#[tokio::test]
async fn superseded_torrent_worker_persists_new_gid_and_concurrent_remove_cleans_up() {
    let _torrent_lock = torrent_test_lock().lock().await;
    purge_synthetic_test_torrent_persistence();
    use aether_resolvers::bencode::{BencodeValue, bencode};
    use std::collections::BTreeMap;

    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    fs::create_dir_all(&dl_dir).unwrap();
    let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
    let settings = engine
        .update_settings(|s| {
            s.download_dir = dl_dir.to_string_lossy().into_owned();
            s.torrent_engine = "native".into();
            s.notifications = false;
            s.auto_discover_local_proxies = false;
        })
        .unwrap();

    let make_private_torrent = |name: &str, piece_byte: u8| {
        let mut info = BTreeMap::new();
        info.insert(b"length".to_vec(), BencodeValue::Int(65536));
        info.insert(
            b"name".to_vec(),
            BencodeValue::Bytes(name.as_bytes().to_vec()),
        );
        info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
        info.insert(
            b"pieces".to_vec(),
            BencodeValue::Bytes(vec![piece_byte; 80]),
        );
        info.insert(b"private".to_vec(), BencodeValue::Int(1));
        let mut root = BTreeMap::new();
        root.insert(
            b"announce".to_vec(),
            BencodeValue::Bytes(b"http://tracker.example.com:6969/announce".to_vec()),
        );
        root.insert(b"info".to_vec(), BencodeValue::Dict(info));
        let raw = bencode(&BencodeValue::Dict(root));
        let expected_gid = parse_torrent_bytes(&raw)
            .unwrap()
            .info_hash
            .to_ascii_lowercase();
        let resolved_url = format!(
            "torrent_b64:{}",
            base64::engine::general_purpose::STANDARD.encode(&raw)
        );
        (expected_gid, resolved_url)
    };

    // Case 1: Worker #1 holds `io_owner` and is superseded by Worker #2 (`worker_run_ids`
    // bumped) while `add_torrent_bytes` completes -> `it.torrent_gid` MUST still be persisted
    // so subsequent Pause/Remove pauses and removes the active torrent without leaking it.
    let (gid1, resolved1) = make_private_torrent("superseded-gid-1.iso", 0x51);
    let mut item1 = DownloadItem::new(
        format!("magnet:?xt=urn:btih:{gid1}"),
        "superseded-gid-1.iso".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    item1.engine = "torrent".into();
    item1.status = DownloadStatus::Downloading;
    item1.resolved_url = resolved1;
    let dl_id1 = item1.id.clone();
    engine.db.upsert_download(&item1, true).unwrap();
    engine
        .downloads
        .write()
        .insert(dl_id1.clone(), item1.clone());

    let reg1 = engine.register_worker_task(&dl_id1);
    let guard1 = ActiveTaskGuard::worker(
        Arc::clone(&engine),
        dl_id1.clone(),
        reg1.run_id,
        reg1.exit_guard,
    );
    engine.claim_io_owner(&dl_id1, reg1.run_id);

    // Supersede Worker #1 with Worker #2 (bumps `worker_run_ids` and sets `reg1.pause_token`,
    // while Worker #1 still holds `io_owner` behind `prior_exits`).
    let reg2 = engine.register_worker_task(&dl_id1);
    assert!(!engine.is_current_worker(&dl_id1, reg1.run_id));
    assert!(engine.is_current_worker(&dl_id1, reg2.run_id));
    assert!(engine.is_io_owner(&dl_id1, reg1.run_id));
    assert!(!reg1.cancel_token.load(Ordering::Acquire));

    let eng_w2 = Arc::clone(&engine);
    let id_w2 = dl_id1.clone();
    let w2_handle = tokio::spawn(async move {
        eng_w2.run_download_worker(id_w2, reg2).await;
    });

    // User pauses while Worker #2 is waiting on `prior_exits` and Worker #1 finishes adding.
    assert!(engine.pause_download(&dl_id1));

    let res1 = engine
        .execute_torrent_download(
            &dl_id1,
            reg1.run_id,
            &item1,
            &settings,
            &reg1.pause_token,
            &reg1.cancel_token,
            &reg1.pause_notify,
            &reg1.cancel_notify,
        )
        .await;
    assert!(matches!(res1, Err(NetError::Paused)));

    assert_eq!(
        engine.downloads.read().get(&dl_id1).unwrap().torrent_gid,
        gid1,
        "superseded worker holding io_owner MUST persist new_gid in memory"
    );
    let db_gid1 = engine
        .db
        .load_downloads()
        .unwrap()
        .into_iter()
        .find(|d| d.id == dl_id1)
        .unwrap()
        .torrent_gid;
    assert_eq!(
        db_gid1, gid1,
        "superseded worker holding io_owner MUST persist new_gid in SQLite"
    );

    // Releasing guard1 lets paused Worker #2 pause the persisted torrent GID cleanly.
    drop(guard1);
    tokio::time::timeout(Duration::from_secs(5), w2_handle)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        engine.downloads.read().get(&dl_id1).unwrap().status,
        DownloadStatus::Paused
    );
    assert_eq!(
        engine.torrents.poll_stats(&gid1).await.unwrap().state,
        "paused",
        "persisted new_gid must allow successor pause path to pause backend torrent"
    );
    assert!(engine.remove_download(&dl_id1, true).await);
    assert_eq!(
        engine.torrents.poll_stats(&gid1).await.unwrap().state,
        "removed",
        "remove_download must remove persisted torrent GID with zero orphan leak"
    );

    // Case 2: Item concurrently removed from `self.downloads` while `add_torrent_bytes`
    // completes -> must immediately remove newly created GID and return Cancelled.
    let (gid2, resolved2) = make_private_torrent("concurrent-remove-2.iso", 0x52);
    let mut item2 = DownloadItem::new(
        format!("magnet:?xt=urn:btih:{gid2}"),
        "concurrent-remove-2.iso".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    item2.engine = "torrent".into();
    item2.status = DownloadStatus::Downloading;
    item2.resolved_url = resolved2;
    let dl_id2 = item2.id.clone();
    // Intentionally omitted from `engine.downloads` to simulate concurrent removal.
    let pause2 = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let cancel2 = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let pause_n2 = Arc::new(Notify::new());
    let cancel_n2 = Arc::new(Notify::new());
    let res2 = engine
        .execute_torrent_download(
            &dl_id2, 9001, &item2, &settings, &pause2, &cancel2, &pause_n2, &cancel_n2,
        )
        .await;
    assert!(
        matches!(res2, Err(NetError::Cancelled)),
        "concurrently removed download must return Cancelled"
    );
    assert_eq!(
        engine.torrents.poll_stats(&gid2).await.unwrap().state,
        "removed",
        "newly added GID for concurrently removed item must be removed from self.torrents"
    );

    // Case 3: Cancelled worker (`cancel_token == true`, item still in `downloads` as in
    // `redownload_item`) must NOT persist `new_gid` and must remove the torrent cleanly.
    let (gid3, resolved3) = make_private_torrent("cancelled-redl-3.iso", 0x53);
    let mut item3 = DownloadItem::new(
        format!("magnet:?xt=urn:btih:{gid3}"),
        "cancelled-redl-3.iso".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    item3.engine = "torrent".into();
    item3.status = DownloadStatus::Downloading;
    item3.resolved_url = resolved3;
    let dl_id3 = item3.id.clone();
    engine.db.upsert_download(&item3, true).unwrap();
    engine
        .downloads
        .write()
        .insert(dl_id3.clone(), item3.clone());

    let reg3 = engine.register_worker_task(&dl_id3);
    let guard3 = ActiveTaskGuard::worker(
        Arc::clone(&engine),
        dl_id3.clone(),
        reg3.run_id,
        reg3.exit_guard,
    );
    engine.claim_io_owner(&dl_id3, reg3.run_id);
    let _ = engine.cancel_all_tasks_for(&dl_id3);
    assert!(reg3.cancel_token.load(Ordering::Acquire));

    let res3 = engine
        .execute_torrent_download(
            &dl_id3,
            reg3.run_id,
            &item3,
            &settings,
            &reg3.pause_token,
            &reg3.cancel_token,
            &reg3.pause_notify,
            &reg3.cancel_notify,
        )
        .await;
    assert!(matches!(res3, Err(NetError::Cancelled)));
    assert!(
        engine
            .downloads
            .read()
            .get(&dl_id3)
            .unwrap()
            .torrent_gid
            .is_empty(),
        "cancelled worker must NOT persist new_gid onto retained item"
    );
    assert_eq!(
        engine.torrents.poll_stats(&gid3).await.unwrap().state,
        "removed",
        "cancelled worker must remove newly created torrent GID from self.torrents"
    );
    drop(guard3);

    engine.shutdown().await;
    purge_synthetic_test_torrent_persistence();
}

#[tokio::test]
async fn always_proxy_blocks_bittorrent_even_with_loopback_torrent_url() {
    use aether_resolvers::bencode::{BencodeValue, bencode};
    use std::collections::BTreeMap;

    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    fs::create_dir_all(&dl_dir).unwrap();
    let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
    engine
        .update_settings(|s| {
            s.download_dir = dl_dir.to_string_lossy().into_owned();
            s.proxy_mode = "always_proxy".into();
            s.torrent_engine = "native".into();
            s.notifications = false;
            s.auto_discover_local_proxies = false;
        })
        .unwrap();

    let mut info = BTreeMap::new();
    info.insert(b"length".to_vec(), BencodeValue::Int(65536));
    info.insert(
        b"name".to_vec(),
        BencodeValue::Bytes(b"loopback-test.iso".to_vec()),
    );
    info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
    info.insert(b"pieces".to_vec(), BencodeValue::Bytes(vec![0x77; 80]));
    info.insert(b"private".to_vec(), BencodeValue::Int(1));
    let mut root = BTreeMap::new();
    root.insert(
        b"announce".to_vec(),
        BencodeValue::Bytes(b"http://tracker.example.com:6969/announce".to_vec()),
    );
    root.insert(b"info".to_vec(), BencodeValue::Dict(info));
    let raw = bencode(&BencodeValue::Dict(root));
    let expected_gid = parse_torrent_bytes(&raw)
        .unwrap()
        .info_hash
        .to_ascii_lowercase();

    let mut item = DownloadItem::new(
        "http://127.0.0.1:9117/dl/test.torrent".into(),
        "loopback-test.iso".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    item.engine = "torrent".into();
    item.status = DownloadStatus::Downloading;
    item.resolved_url = format!(
        "torrent-b64://{}",
        base64::engine::general_purpose::STANDARD.encode(&raw)
    );
    let dl_id = item.id.clone();
    engine.db.upsert_download(&item, true).unwrap();
    engine.downloads.write().insert(dl_id.clone(), item);

    let reg = engine.register_worker_task(&dl_id);
    Arc::clone(&engine)
        .run_download_worker(dl_id.clone(), reg)
        .await;

    let final_item = engine.downloads.read().get(&dl_id).unwrap().clone();
    assert_eq!(
        final_item.status,
        DownloadStatus::Failed,
        "always_proxy MUST fail closed for BitTorrent even when orig_url is loopback"
    );
    assert!(
        final_item.error.contains("Always Use Proxy Pool")
            && final_item.error.contains("BitTorrent"),
        "expected Always-Proxy BitTorrent policy error, got: {}",
        final_item.error
    );
    assert!(
        final_item.torrent_gid.is_empty(),
        "blocked BitTorrent item must never persist a torrent_gid"
    );
    assert_eq!(
        engine
            .torrents
            .poll_stats(&expected_gid)
            .await
            .unwrap()
            .state,
        "removed",
        "blocked BitTorrent item must never be launched in self.torrents"
    );

    engine.shutdown().await;
}

#[tokio::test]
async fn shutdown_after_transfer_and_post_extract_preserves_completion_extracted_dir_and_strips_headers()
 {
    use std::io::{Cursor, Write};
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    fs::create_dir_all(&dl_dir).unwrap();
    let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
    engine
        .update_settings(|s| {
            s.download_dir = dl_dir.to_string_lossy().into_owned();
            s.auto_extract = true;
            s.notifications = false;
            s.auto_discover_local_proxies = false;
        })
        .unwrap();

    let make_zip_bytes = |entry_name: &str, body: &[u8]| {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut cursor);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            zw.start_file(entry_name, opts).unwrap();
            zw.write_all(body).unwrap();
            zw.finish().unwrap();
        }
        cursor.into_inner()
    };

    let sensitive_headers = || {
        let mut h = HashMap::new();
        h.insert("Cookie".into(), "sid=top-secret".into());
        h.insert("Authorization".into(), "Bearer secret-token".into());
        h.insert("Proxy-Authorization".into(), "Basic c2VjcmV0".into());
        h.insert("Referer".into(), "https://example.com/page".into());
        h
    };

    // 1. Shutdown right after transfer completion (before extraction) on a non-archive file:
    //    MUST finalize as Completed, strip sensitive headers, zero rates, and persist to SQLite.
    let plain_path = dl_dir.join("movie.bin");
    fs::write(&plain_path, b"movie-bytes").unwrap();
    let mut plain_item = DownloadItem::new(
        "https://example.com/movie.bin".into(),
        "movie.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    plain_item.status = DownloadStatus::Downloading;
    plain_item.auto_extract = true;
    plain_item.speed_bps = 12345.0;
    plain_item.upload_bps = 678.0;
    plain_item.eta_seconds = 42;
    plain_item.sha256 = "stale-sha".into();
    plain_item.error = "transient error".into();
    plain_item.extra_headers = sensitive_headers();
    let plain_id = plain_item.id.clone();
    engine.db.upsert_download(&plain_item, true).unwrap();
    engine
        .downloads
        .write()
        .insert(plain_id.clone(), plain_item);

    let reg_plain = engine.register_worker_task(&plain_id);
    let guard_plain = ActiveTaskGuard::worker(
        Arc::clone(&engine),
        plain_id.clone(),
        reg_plain.run_id,
        reg_plain.exit_guard,
    );
    engine.shutting_down.store(true, Ordering::Release);
    reg_plain.cancel_token.store(true, Ordering::Release);
    engine.finalize_transfer_complete_on_shutdown(&plain_id, reg_plain.run_id, Some(&plain_path));

    let mem_plain = engine.downloads.read().get(&plain_id).unwrap().clone();
    assert_eq!(mem_plain.status, DownloadStatus::Completed);
    assert!(mem_plain.completed_at.is_some());
    assert_eq!(mem_plain.speed_bps, 0.0);
    assert_eq!(mem_plain.upload_bps, 0.0);
    assert_eq!(mem_plain.eta_seconds, 0);
    assert!(mem_plain.sha256.is_empty());
    assert!(mem_plain.error.is_empty());
    assert!(!mem_plain.extra_headers.contains_key("Cookie"));
    assert!(!mem_plain.extra_headers.contains_key("Authorization"));
    assert!(!mem_plain.extra_headers.contains_key("Proxy-Authorization"));
    assert_eq!(
        mem_plain.extra_headers.get("Referer").map(String::as_str),
        Some("https://example.com/page")
    );
    let db_plain = engine
        .db
        .load_downloads()
        .unwrap()
        .into_iter()
        .find(|d| d.id == plain_id)
        .unwrap();
    assert_eq!(db_plain.status, DownloadStatus::Completed);
    assert!(db_plain.completed_at.is_some());
    assert!(!db_plain.extra_headers.contains_key("Cookie"));
    drop(guard_plain);

    // 2. Shutdown right after transfer completion on an auto-extract directory containing a
    //    top-level extractable archive: MUST persist Extracting (for startup recovery) with
    //    sensitive headers stripped!
    let dir_pack = dl_dir.join("torrent_pack");
    fs::create_dir_all(&dir_pack).unwrap();
    fs::write(
        dir_pack.join("inner.zip"),
        make_zip_bytes("readme.txt", b"hello"),
    )
    .unwrap();
    let mut dir_item = DownloadItem::new(
        "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567".into(),
        "torrent_pack".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    dir_item.status = DownloadStatus::Downloading;
    dir_item.auto_extract = true;
    dir_item.extra_headers = sensitive_headers();
    let dir_id = dir_item.id.clone();
    engine.db.upsert_download(&dir_item, true).unwrap();
    engine.downloads.write().insert(dir_id.clone(), dir_item);
    let reg_dir = engine.register_worker_task(&dir_id);
    let guard_dir = ActiveTaskGuard::worker(
        Arc::clone(&engine),
        dir_id.clone(),
        reg_dir.run_id,
        reg_dir.exit_guard,
    );
    engine.finalize_transfer_complete_on_shutdown(&dir_id, reg_dir.run_id, Some(&dir_pack));
    let db_dir = engine
        .db
        .load_downloads()
        .unwrap()
        .into_iter()
        .find(|d| d.id == dir_id)
        .unwrap();
    assert_eq!(db_dir.status, DownloadStatus::Extracting);
    assert!(db_dir.completed_at.is_none());
    assert!(!db_dir.extra_headers.contains_key("Cookie"));
    drop(guard_dir);

    // 3. Shutdown (BOTH `shutting_down = true` AND `cancel_token = true`) AFTER
    //    `maybe_extract_completed` succeeded with `extracted_dir` and held `set_guard`:
    //    MUST finalize as `Completed`, preserve `extracted_dir`, release `extracting_sets`,
    //    strip sensitive headers, and persist to SQLite without emitting notifications!
    engine.shutting_down.store(false, Ordering::Release);
    let zip_path = dl_dir.join("bundle.zip");
    fs::write(&zip_path, make_zip_bytes("payload.txt", b"extracted-ok")).unwrap();
    let mut zip_item = DownloadItem::new(
        "https://example.com/bundle.zip".into(),
        "bundle.zip".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    zip_item.status = DownloadStatus::Downloading;
    zip_item.auto_extract = true;
    zip_item.extra_headers = sensitive_headers();
    let zip_id = zip_item.id.clone();
    engine.db.upsert_download(&zip_item, true).unwrap();
    engine.downloads.write().insert(zip_id.clone(), zip_item);

    let reg_zip = engine.register_worker_task(&zip_id);
    let guard_zip = ActiveTaskGuard::worker(
        Arc::clone(&engine),
        zip_id.clone(),
        reg_zip.run_id,
        reg_zip.exit_guard,
    );
    let mut extract_outcome = engine
        .maybe_extract_completed(&zip_id, reg_zip.run_id, &zip_path, &reg_zip.cancel_token)
        .await
        .expect("maybe_extract_completed must succeed");
    assert!(
        !extract_outcome.extracted_dir.is_empty(),
        "expected non-empty extracted_dir"
    );
    assert!(!extract_outcome.skipped_for_shutdown);
    assert!(
        engine.extracting_set_count() > 0,
        "set_guard should remain held until post-extract commit"
    );

    // Re-inject a sensitive header to prove `finalize_post_extract_step` strips headers too.
    engine
        .downloads
        .write()
        .get_mut(&zip_id)
        .unwrap()
        .extra_headers
        .insert("Cookie".into(), "late=secret".into());

    // Simulate `AetherEngine::shutdown()` setting BOTH `shutting_down` and `cancel_token`.
    engine.shutting_down.store(true, Ordering::Release);
    reg_zip.cancel_token.store(true, Ordering::Release);

    let expected_ext_dir = extract_outcome.extracted_dir.clone();
    let decision = engine.finalize_post_extract_step(
        &zip_id,
        reg_zip.run_id,
        &reg_zip.cancel_token,
        &mut extract_outcome,
    );
    assert!(matches!(decision, PostExtractDecision::DoneSilent));
    assert_eq!(
        engine.extracting_set_count(),
        0,
        "shutdown post-extract commit must release extracting_sets"
    );

    let mem_zip = engine.downloads.read().get(&zip_id).unwrap().clone();
    assert_eq!(mem_zip.status, DownloadStatus::Completed);
    assert!(mem_zip.completed_at.is_some());
    assert_eq!(mem_zip.extracted_dir, expected_ext_dir);
    assert!(!mem_zip.extra_headers.contains_key("Cookie"));
    assert!(!mem_zip.extra_headers.contains_key("Authorization"));

    let db_zip = engine
        .db
        .load_downloads()
        .unwrap()
        .into_iter()
        .find(|d| d.id == zip_id)
        .unwrap();
    assert_eq!(db_zip.status, DownloadStatus::Completed);
    assert!(db_zip.completed_at.is_some());
    assert_eq!(db_zip.extracted_dir, expected_ext_dir);
    assert!(!db_zip.extra_headers.contains_key("Cookie"));
    drop(guard_zip);

    // 4. `maybe_extract_completed` called after `shutting_down = true` on an `auto_extract`
    //    archive sets `skipped_for_shutdown = true`, so `finalize_post_extract_step` persists
    //    `DownloadStatus::Extracting` for startup crash-recovery!
    let skipped_zip = dl_dir.join("skipped_on_sd.zip");
    fs::write(&skipped_zip, make_zip_bytes("a.txt", b"123")).unwrap();
    let mut sd_item = DownloadItem::new(
        "https://example.com/skipped_on_sd.zip".into(),
        "skipped_on_sd.zip".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    sd_item.status = DownloadStatus::Downloading;
    sd_item.auto_extract = true;
    sd_item.extra_headers = sensitive_headers();
    let sd_id = sd_item.id.clone();
    engine.db.upsert_download(&sd_item, true).unwrap();
    engine.downloads.write().insert(sd_id.clone(), sd_item);
    let reg_sd = engine.register_worker_task(&sd_id);
    let guard_sd = ActiveTaskGuard::worker(
        Arc::clone(&engine),
        sd_id.clone(),
        reg_sd.run_id,
        reg_sd.exit_guard,
    );
    reg_sd.cancel_token.store(true, Ordering::Release);
    let mut sd_outcome = engine
        .maybe_extract_completed(&sd_id, reg_sd.run_id, &skipped_zip, &reg_sd.cancel_token)
        .await
        .expect("maybe_extract_completed returns Ok with skipped_for_shutdown=true");
    assert!(sd_outcome.skipped_for_shutdown);
    let sd_dec = engine.finalize_post_extract_step(
        &sd_id,
        reg_sd.run_id,
        &reg_sd.cancel_token,
        &mut sd_outcome,
    );
    assert!(matches!(sd_dec, PostExtractDecision::DoneSilent));
    let db_sd = engine
        .db
        .load_downloads()
        .unwrap()
        .into_iter()
        .find(|d| d.id == sd_id)
        .unwrap();
    assert_eq!(db_sd.status, DownloadStatus::Extracting);
    assert!(db_sd.completed_at.is_none());
    assert!(!db_sd.extra_headers.contains_key("Cookie"));
    drop(guard_sd);

    // 5. Non-shutdown cancel (`shutting_down = false`, `cancel_token = true`) still returns
    //    `PostExtractDecision::Cancelled` cleanly.
    engine.shutting_down.store(false, Ordering::Release);
    let cancel_tok = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let mut empty_out = ExtractOutcome::empty(Arc::clone(&engine.coord));
    assert!(matches!(
        engine.finalize_post_extract_step(&zip_id, 1, &cancel_tok, &mut empty_out),
        PostExtractDecision::Cancelled
    ));

    engine.shutdown().await;
}

#[tokio::test]
async fn run_download_worker_pauses_instead_of_discarding_cancelled_during_graceful_shutdown() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    fs::create_dir_all(&dl_dir).unwrap();

    // Case A: In-flight HTTP worker interrupted by graceful `shutdown()` (which sets BOTH
    // `shutting_down = true` and `cancel_token = true`, causing `download_http` to return
    // `Err(NetError::Cancelled)`). `run_download_worker` MUST route it to the `Paused` arm
    // and persist `DownloadStatus::Paused` in memory & SQLite (never leaving `Downloading`).
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (sent_tx, sent_rx) = tokio::sync::oneshot::channel::<()>();
    let (close_tx, close_rx) = tokio::sync::oneshot::channel::<()>();

    let server = tokio::spawn(async move {
        let Ok((mut sock, _)) = listener.accept().await else {
            return;
        };
        let mut req_buf = [0u8; 2048];
        let _ = sock.read(&mut req_buf).await;
        let total = 20 * 1024 * 1024usize;
        let hdr = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {total}\r\nAccept-Ranges: bytes\r\nContent-Type: application/octet-stream\r\n\r\n"
        );
        let _ = sock.write_all(hdr.as_bytes()).await;
        let _ = sock.write_all(&vec![0x5Au8; 16 * 1024]).await;
        let _ = sock.flush().await;
        let _ = sent_tx.send(());
        let _ = close_rx.await;
    });

    let eng_a = AetherEngine::open(&dir.path().join("http_sd.db")).unwrap();
    eng_a
        .update_settings(|s| {
            s.download_dir = dl_dir.to_string_lossy().into_owned();
            s.chunks_per_download = 1;
            s.notifications = false;
            s.auto_discover_local_proxies = false;
        })
        .unwrap();

    let mut http_item = DownloadItem::new(
        format!("http://127.0.0.1:{port}/stream.bin"),
        "stream.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    http_item.engine = "http".into();
    http_item.status = DownloadStatus::Downloading;
    let http_id = http_item.id.clone();
    eng_a.db.upsert_download(&http_item, true).unwrap();
    eng_a.downloads.write().insert(http_id.clone(), http_item);

    let reg_a = eng_a.register_worker_task(&http_id);
    let eng_a_w = Arc::clone(&eng_a);
    let http_id_w = http_id.clone();
    let worker_a = tokio::spawn(async move {
        eng_a_w.run_download_worker(http_id_w, reg_a).await;
    });

    tokio::time::timeout(Duration::from_secs(5), sent_rx)
        .await
        .expect("timed out waiting for HTTP worker to connect")
        .unwrap();

    // Trigger graceful shutdown while HTTP stream is actively downloading.
    eng_a.shutdown().await;
    let _ = close_tx.send(());
    tokio::time::timeout(Duration::from_secs(5), worker_a)
        .await
        .expect("worker_a should exit promptly on shutdown")
        .unwrap();
    let _ = server.await;

    assert_eq!(
        eng_a.downloads.read().get(&http_id).unwrap().status,
        DownloadStatus::Paused,
        "graceful shutdown must transition in-flight worker to Paused, not leave Downloading"
    );
    let db_http = eng_a
        .db
        .load_downloads()
        .unwrap()
        .into_iter()
        .find(|d| d.id == http_id)
        .unwrap();
    assert_eq!(
        db_http.status,
        DownloadStatus::Paused,
        "SQLite must persist Paused status on graceful shutdown"
    );

    // Case B: Pre-loop `run_download_worker` with BOTH `shutting_down = true` AND
    // `cancel_token = true` while worker still owns `worker_run_ids` -> MUST map to Paused.
    let eng_b = AetherEngine::open(&dir.path().join("preloop_sd.db")).unwrap();
    let mut pre_item = DownloadItem::new(
        "https://example.com/preloop.bin".into(),
        "preloop.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    pre_item.status = DownloadStatus::Downloading;
    let pre_id = pre_item.id.clone();
    eng_b.db.upsert_download(&pre_item, true).unwrap();
    eng_b.downloads.write().insert(pre_id.clone(), pre_item);
    let reg_b = eng_b.register_worker_task(&pre_id);
    eng_b.shutting_down.store(true, Ordering::Release);
    reg_b.cancel_token.store(true, Ordering::Release);
    Arc::clone(&eng_b)
        .run_download_worker(pre_id.clone(), reg_b)
        .await;
    assert_eq!(
        eng_b.downloads.read().get(&pre_id).unwrap().status,
        DownloadStatus::Paused
    );
    let db_pre = eng_b
        .db
        .load_downloads()
        .unwrap()
        .into_iter()
        .find(|d| d.id == pre_id)
        .unwrap();
    assert_eq!(db_pre.status, DownloadStatus::Paused);

    // Case C: Explicit non-shutdown cancellation (`shutting_down = false`, `cancel_all_tasks_for`)
    // MUST NOT overwrite status with `Paused` (e.g. `redownload_item` leaves it `Queued`).
    eng_b.shutting_down.store(false, Ordering::Release);
    let mut cancel_item = DownloadItem::new(
        "https://example.com/cancelled.bin".into(),
        "cancelled.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    cancel_item.status = DownloadStatus::Queued;
    let cancel_id = cancel_item.id.clone();
    eng_b.db.upsert_download(&cancel_item, true).unwrap();
    eng_b
        .downloads
        .write()
        .insert(cancel_id.clone(), cancel_item);
    let reg_c = eng_b.register_worker_task(&cancel_id);
    let _ = eng_b.cancel_all_tasks_for(&cancel_id);
    Arc::clone(&eng_b)
        .run_download_worker(cancel_id.clone(), reg_c)
        .await;
    assert_eq!(
        eng_b.downloads.read().get(&cancel_id).unwrap().status,
        DownloadStatus::Queued
    );
    eng_b.shutdown().await;
}

#[tokio::test]
async fn torrent_shutdown_preserves_gid_and_pauses_never_removes() {
    let _torrent_lock = torrent_test_lock().lock().await;
    purge_synthetic_test_torrent_persistence();
    use aether_resolvers::bencode::{BencodeValue, bencode};
    use std::collections::BTreeMap;

    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    fs::create_dir_all(&dl_dir).unwrap();
    let engine = AetherEngine::open(&dir.path().join("torrent_sd.db")).unwrap();
    let settings = engine
        .update_settings(|s| {
            s.download_dir = dl_dir.to_string_lossy().into_owned();
            s.torrent_engine = "native".into();
            s.notifications = false;
            s.auto_discover_local_proxies = false;
        })
        .unwrap();

    let make_private_torrent = |name: &str, piece_byte: u8| {
        let mut info = BTreeMap::new();
        info.insert(b"length".to_vec(), BencodeValue::Int(65536));
        info.insert(
            b"name".to_vec(),
            BencodeValue::Bytes(name.as_bytes().to_vec()),
        );
        info.insert(b"piece length".to_vec(), BencodeValue::Int(16384));
        info.insert(
            b"pieces".to_vec(),
            BencodeValue::Bytes(vec![piece_byte; 80]),
        );
        info.insert(b"private".to_vec(), BencodeValue::Int(1));
        let mut root = BTreeMap::new();
        root.insert(
            b"announce".to_vec(),
            BencodeValue::Bytes(b"http://tracker.example.com:6969/announce".to_vec()),
        );
        root.insert(b"info".to_vec(), BencodeValue::Dict(info));
        let raw = bencode(&BencodeValue::Dict(root));
        let expected_gid = parse_torrent_bytes(&raw)
            .unwrap()
            .info_hash
            .to_ascii_lowercase();
        let resolved_url = format!(
            "torrent_b64:{}",
            base64::engine::general_purpose::STANDARD.encode(&raw)
        );
        (raw, expected_gid, resolved_url)
    };

    // Case A: Graceful `shutdown()` arrives while `add_torrent_bytes` is in flight
    // (`shutting_down = true` AND `cancel_token = true`). `execute_torrent_download` MUST:
    // 1) persist `it.torrent_gid = expected_gid` in memory & SQLite,
    // 2) pause the torrent in `self.torrents` (NEVER remove it),
    // 3) return `Err(NetError::Paused)`.
    let (_raw1, gid1, resolved1) = make_private_torrent("sd-persist-gid.iso", 0x61);
    let mut item1 = DownloadItem::new(
        format!("magnet:?xt=urn:btih:{gid1}"),
        "sd-persist-gid.iso".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    item1.engine = "torrent".into();
    item1.status = DownloadStatus::Downloading;
    item1.resolved_url = resolved1;
    let dl_id1 = item1.id.clone();
    engine.db.upsert_download(&item1, true).unwrap();
    engine
        .downloads
        .write()
        .insert(dl_id1.clone(), item1.clone());

    let reg1 = engine.register_worker_task(&dl_id1);
    let guard1 = ActiveTaskGuard::worker(
        Arc::clone(&engine),
        dl_id1.clone(),
        reg1.run_id,
        reg1.exit_guard,
    );
    engine.claim_io_owner(&dl_id1, reg1.run_id);

    engine.shutting_down.store(true, Ordering::Release);
    reg1.cancel_token.store(true, Ordering::Release);

    let res1 = engine
        .execute_torrent_download(
            &dl_id1,
            reg1.run_id,
            &item1,
            &settings,
            &reg1.pause_token,
            &reg1.cancel_token,
            &reg1.pause_notify,
            &reg1.cancel_notify,
        )
        .await;
    assert!(
        matches!(res1, Err(NetError::Paused)),
        "graceful shutdown in execute_torrent_download must return Paused, not Cancelled"
    );
    assert_eq!(
        engine.downloads.read().get(&dl_id1).unwrap().torrent_gid,
        gid1,
        "torrent_gid must be persisted in memory even when shutdown fires during add_torrent"
    );
    let db_gid1 = engine
        .db
        .load_downloads()
        .unwrap()
        .into_iter()
        .find(|d| d.id == dl_id1)
        .unwrap()
        .torrent_gid;
    assert_eq!(
        db_gid1, gid1,
        "torrent_gid must be persisted in SQLite even when shutdown fires during add_torrent"
    );
    assert_eq!(
        engine.torrents.poll_stats(&gid1).await.unwrap().state,
        "paused",
        "graceful shutdown must PAUSE the torrent, NEVER remove it"
    );
    drop(guard1);

    // Case B: `run_download_worker` on an active torrent when `shutting_down = true` AND
    // `cancel_token = true` pauses the torrent and marks item `Paused` in memory & SQLite.
    let (raw2, gid2, _resolved2) = make_private_torrent("sd-worker-pause.iso", 0x62);
    let (added_gid2, _) = engine
        .torrents
        .add_torrent_bytes(&raw2, &dl_dir, &settings)
        .await
        .unwrap();
    assert_eq!(added_gid2, gid2);
    let mut item2 = DownloadItem::new(
        format!("magnet:?xt=urn:btih:{gid2}"),
        "sd-worker-pause.iso".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    item2.engine = "torrent".into();
    item2.status = DownloadStatus::Downloading;
    item2.torrent_gid = gid2.clone();
    let dl_id2 = item2.id.clone();
    engine.db.upsert_download(&item2, true).unwrap();
    engine.downloads.write().insert(dl_id2.clone(), item2);

    let reg2 = engine.register_worker_task(&dl_id2);
    reg2.cancel_token.store(true, Ordering::Release);
    Arc::clone(&engine)
        .run_download_worker(dl_id2.clone(), reg2)
        .await;

    assert_eq!(
        engine.torrents.poll_stats(&gid2).await.unwrap().state,
        "paused",
        "run_download_worker must pause existing torrent GID on graceful shutdown, never remove it"
    );
    assert_eq!(
        engine.downloads.read().get(&dl_id2).unwrap().status,
        DownloadStatus::Paused
    );
    let db_item2 = engine
        .db
        .load_downloads()
        .unwrap()
        .into_iter()
        .find(|d| d.id == dl_id2)
        .unwrap();
    assert_eq!(db_item2.status, DownloadStatus::Paused);
    assert_eq!(db_item2.torrent_gid, gid2);

    let _ = engine.torrents.remove(&gid1, false).await;
    let _ = engine.torrents.remove(&gid2, false).await;
    engine.shutting_down.store(false, Ordering::Release);
    engine.shutdown().await;
    purge_synthetic_test_torrent_persistence();
}

#[tokio::test]
async fn worker_error_and_proxy_transport_preserve_paused_never_quarantine_or_emit_on_shutdown() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    fs::create_dir_all(&dl_dir).unwrap();

    // 1. Direct guard checks on `mark_item_failed_if_current`, `mark_item_paused_if_current`,
    //    and `pause_item_on_quota`:
    //    - `mark_item_failed_if_current` must NOT clobber `Paused` items.
    //    - During `shutting_down`, `mark_item_failed_if_current` persists `Paused` (never
    //      `Failed`), skips `Extracting`, and suppresses `DownloadsUpdated`.
    //    - During `shutting_down`, `mark_item_paused_if_current` and `pause_item_on_quota`
    //      also suppress `DownloadsUpdated`.
    let eng = AetherEngine::open(&dir.path().join("guards.db")).unwrap();
    eng.update_settings(|s| {
        s.download_dir = dl_dir.to_string_lossy().into_owned();
        s.notifications = false;
        s.auto_discover_local_proxies = false;
    })
    .unwrap();
    let mut ev_rx = eng.subscribe();

    let mut paused_item = DownloadItem::new(
        "https://example.com/paused.bin".into(),
        "paused.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    paused_item.status = DownloadStatus::Paused;
    paused_item.error = "keep paused note".into();
    let paused_id = paused_item.id.clone();
    eng.db.upsert_download(&paused_item, true).unwrap();
    eng.downloads.write().insert(paused_id.clone(), paused_item);
    let reg_p = eng.register_worker_task(&paused_id);
    while ev_rx.try_recv().is_ok() {}

    eng.mark_item_failed_if_current(&paused_id, reg_p.run_id, "late transport error");
    {
        let map = eng.downloads.read();
        let it = map.get(&paused_id).unwrap();
        assert_eq!(it.status, DownloadStatus::Paused);
        assert_eq!(it.error, "keep paused note");
    }
    assert!(
        ev_rx.try_recv().is_err(),
        "skipping Paused in mark_item_failed_if_current must not emit DownloadsUpdated"
    );
    drop(ActiveTaskGuard::worker(
        Arc::clone(&eng),
        paused_id.clone(),
        reg_p.run_id,
        reg_p.exit_guard,
    ));

    // Shutdown behavior on Downloading & Extracting items:
    eng.shutting_down.store(true, Ordering::Release);

    let mut sd_fail_item = DownloadItem::new(
        "https://example.com/sd_fail.bin".into(),
        "sd_fail.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    sd_fail_item.status = DownloadStatus::Downloading;
    sd_fail_item.speed_bps = 50_000.0;
    sd_fail_item.upload_bps = 12_000.0;
    sd_fail_item.eta_seconds = 42;
    let sd_fail_id = sd_fail_item.id.clone();
    eng.db.upsert_download(&sd_fail_item, true).unwrap();
    eng.downloads
        .write()
        .insert(sd_fail_id.clone(), sd_fail_item);
    let reg_sf = eng.register_worker_task(&sd_fail_id);
    while ev_rx.try_recv().is_ok() {}

    eng.mark_item_failed_if_current(&sd_fail_id, reg_sf.run_id, "connection reset");
    {
        let map = eng.downloads.read();
        let it = map.get(&sd_fail_id).unwrap();
        assert_eq!(it.status, DownloadStatus::Paused);
        assert_eq!(it.speed_bps, 0.0);
        assert_eq!(it.upload_bps, 0.0);
        assert_eq!(it.eta_seconds, 0);
        assert!(it.error.is_empty());
    }
    let db_sf = eng
        .db
        .load_downloads()
        .unwrap()
        .into_iter()
        .find(|d| d.id == sd_fail_id)
        .unwrap();
    assert_eq!(db_sf.status, DownloadStatus::Paused);
    assert!(db_sf.error.is_empty());
    assert!(
        ev_rx.try_recv().is_err(),
        "mark_item_failed_if_current must suppress DownloadsUpdated during shutdown"
    );
    drop(ActiveTaskGuard::worker(
        Arc::clone(&eng),
        sd_fail_id.clone(),
        reg_sf.run_id,
        reg_sf.exit_guard,
    ));

    let mut sd_ext_item = DownloadItem::new(
        "https://example.com/sd_ext.zip".into(),
        "sd_ext.zip".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    sd_ext_item.status = DownloadStatus::Extracting;
    let sd_ext_id = sd_ext_item.id.clone();
    eng.db.upsert_download(&sd_ext_item, true).unwrap();
    eng.downloads.write().insert(sd_ext_id.clone(), sd_ext_item);
    let reg_se = eng.register_worker_task(&sd_ext_id);
    eng.mark_item_failed_if_current(&sd_ext_id, reg_se.run_id, "shutdown interrupted");
    assert_eq!(
        eng.downloads.read().get(&sd_ext_id).unwrap().status,
        DownloadStatus::Extracting
    );
    assert!(ev_rx.try_recv().is_err());
    drop(ActiveTaskGuard::worker(
        Arc::clone(&eng),
        sd_ext_id.clone(),
        reg_se.run_id,
        reg_se.exit_guard,
    ));

    // `mark_item_paused_if_current` and `pause_item_on_quota` suppress emits on shutdown:
    for (idx, use_quota) in [false, true].into_iter().enumerate() {
        let mut it = DownloadItem::new(
            format!("https://example.com/sd_pause_{idx}.bin"),
            format!("sd_pause_{idx}.bin"),
            dl_dir.to_string_lossy().into_owned(),
        );
        it.status = DownloadStatus::Downloading;
        let did = it.id.clone();
        eng.db.upsert_download(&it, true).unwrap();
        eng.downloads.write().insert(did.clone(), it);
        let reg_x = eng.register_worker_task(&did);
        while ev_rx.try_recv().is_ok() {}
        if use_quota {
            eng.pause_item_on_quota(
                &did,
                reg_x.run_id,
                "example",
                unix_now_f64() + 60.0,
                "quota",
            );
        } else {
            eng.mark_item_paused_if_current(&did, reg_x.run_id);
        }
        assert_eq!(
            eng.downloads.read().get(&did).unwrap().status,
            DownloadStatus::Paused
        );
        assert!(
            ev_rx.try_recv().is_err(),
            "pause helper (use_quota={use_quota}) must suppress DownloadsUpdated during shutdown"
        );
        drop(ActiveTaskGuard::worker(
            Arc::clone(&eng),
            did,
            reg_x.run_id,
            reg_x.exit_guard,
        ));
    }

    eng.shutting_down.store(false, Ordering::Release);
    eng.shutdown().await;

    // 2. `run_download_worker` receiving a non-cancel HTTP error (`404 Not Found`) AFTER
    //    `pause_token` or `shutting_down` is set MUST normalize to `Paused` and NEVER clobber
    //    status to `Failed` or pollute `error`.
    for (idx, trigger_shutdown) in [false, true].into_iter().enumerate() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (conn_tx, conn_rx) = tokio::sync::oneshot::channel::<()>();
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            let _ = conn_tx.send(());
            let _ = reply_rx.await;
            let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.flush().await;
        });

        let eng_http = AetherEngine::open(&dir.path().join(format!("http_err_{idx}.db"))).unwrap();
        eng_http
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.chunks_per_download = 1;
                s.notifications = false;
                s.auto_discover_local_proxies = false;
            })
            .unwrap();
        let mut rx_http = eng_http.subscribe();

        let mut item = DownloadItem::new(
            format!("http://127.0.0.1:{port}/err_{idx}.bin"),
            format!("err_{idx}.bin"),
            dl_dir.to_string_lossy().into_owned(),
        );
        item.engine = "http".into();
        item.status = DownloadStatus::Downloading;
        let did = item.id.clone();
        eng_http.db.upsert_download(&item, true).unwrap();
        eng_http.downloads.write().insert(did.clone(), item);

        let reg = eng_http.register_worker_task(&did);
        let eng_w = Arc::clone(&eng_http);
        let did_w = did.clone();
        let worker = tokio::spawn(async move {
            eng_w.run_download_worker(did_w, reg).await;
        });

        tokio::time::timeout(Duration::from_secs(5), conn_rx)
            .await
            .expect("worker should connect to mock HTTP server")
            .unwrap();

        if trigger_shutdown {
            while rx_http.try_recv().is_ok() {}
            eng_http.shutting_down.store(true, Ordering::Release);
        } else {
            assert!(eng_http.pause_download(&did));
        }
        let _ = reply_tx.send(());

        tokio::time::timeout(Duration::from_secs(5), worker)
            .await
            .expect("worker should exit promptly")
            .unwrap();
        let _ = server.await;

        {
            let map = eng_http.downloads.read();
            let it = map.get(&did).unwrap();
            assert_eq!(
                it.status,
                DownloadStatus::Paused,
                "worker error after pause/shutdown (shutdown={trigger_shutdown}) must preserve Paused"
            );
            assert!(
                it.error.is_empty(),
                "worker error after pause/shutdown must not pollute error: {:?}",
                it.error
            );
        }
        let db_row = eng_http
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == did)
            .unwrap();
        assert_eq!(db_row.status, DownloadStatus::Paused);
        assert!(db_row.error.is_empty());
        if trigger_shutdown {
            assert!(
                rx_http.try_recv().is_err(),
                "shutdown worker error must suppress DownloadsUpdated"
            );
        }

        eng_http.shutting_down.store(false, Ordering::Release);
        eng_http.shutdown().await;
    }

    // 3. `run_download_worker` receiving `NetError::ProxyTransport` (proxied HTTP 407) after
    //    `pause_token` OR `shutting_down` is set MUST preserve `Paused`, NEVER mark or
    //    quarantine the proxy, and NEVER emit `ProxiesUpdated` (or `DownloadsUpdated` on shutdown).
    for (idx, trigger_shutdown) in [false, true].into_iter().enumerate() {
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        let (conn_tx, conn_rx) = tokio::sync::oneshot::channel::<()>();
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel::<()>();
        let proxy_server = tokio::spawn(async move {
            let Ok((mut sock, _)) = proxy_listener.accept().await else {
                return;
            };
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            let _ = conn_tx.send(());
            let _ = reply_rx.await;
            let resp = "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.flush().await;
        });

        let eng_px = AetherEngine::open(&dir.path().join(format!("proxy_err_{idx}.db"))).unwrap();
        eng_px
            .update_settings(|s| {
                s.download_dir = dl_dir.to_string_lossy().into_owned();
                s.proxy_mode = "always_proxy".into();
                s.chunks_per_download = 1;
                s.notifications = false;
                s.auto_discover_local_proxies = false;
            })
            .unwrap();
        let added = eng_px
            .proxies
            .add_proxies_from_text(&format!("http://127.0.0.1:{proxy_port}"))
            .unwrap();
        assert_eq!(added.len(), 1);
        let mut rx_px = eng_px.subscribe();

        let mut item = DownloadItem::new(
            format!("http://example.invalid/proxy_payload_{idx}.bin"),
            format!("proxy_payload_{idx}.bin"),
            dl_dir.to_string_lossy().into_owned(),
        );
        item.engine = "http".into();
        item.status = DownloadStatus::Downloading;
        let did = item.id.clone();
        eng_px.db.upsert_download(&item, true).unwrap();
        eng_px.downloads.write().insert(did.clone(), item);

        let reg = eng_px.register_worker_task(&did);
        let eng_w = Arc::clone(&eng_px);
        let did_w = did.clone();
        let worker = tokio::spawn(async move {
            eng_w.run_download_worker(did_w, reg).await;
        });

        tokio::time::timeout(Duration::from_secs(5), conn_rx)
            .await
            .expect("worker should connect to mock HTTP proxy")
            .unwrap();

        if trigger_shutdown {
            while rx_px.try_recv().is_ok() {}
            eng_px.shutting_down.store(true, Ordering::Release);
        } else {
            assert!(eng_px.pause_download(&did));
            while rx_px.try_recv().is_ok() {}
        }
        let _ = reply_tx.send(());

        tokio::time::timeout(Duration::from_secs(5), worker)
            .await
            .expect("proxied worker should exit promptly")
            .unwrap();
        let _ = proxy_server.await;

        // Download must remain Paused (never Failed) in memory and SQLite
        {
            let map = eng_px.downloads.read();
            let it = map.get(&did).unwrap();
            assert_eq!(
                it.status,
                DownloadStatus::Paused,
                "ProxyTransport during pause/shutdown (shutdown={trigger_shutdown}) must preserve Paused"
            );
            assert!(it.error.is_empty());
        }
        let db_row = eng_px
            .db
            .load_downloads()
            .unwrap()
            .into_iter()
            .find(|d| d.id == did)
            .unwrap();
        assert_eq!(db_row.status, DownloadStatus::Paused);
        assert!(db_row.error.is_empty());

        // Proxy must NEVER be marked failed or quarantined!
        let ui_proxies = eng_px.proxies.get_ui_list();
        assert_eq!(ui_proxies.len(), 1);
        assert!(
            !ui_proxies[0].quarantined,
            "proxy must not be quarantined on stop/shutdown"
        );
        assert!(
            ui_proxies[0].last_error.is_empty(),
            "proxy must not record failure error on stop/shutdown: {:?}",
            ui_proxies[0].last_error
        );
        assert!(ui_proxies[0].healthy);

        while let Ok(ev) = rx_px.try_recv() {
            assert!(
                !matches!(ev, EngineEvent::ProxiesUpdated { .. }),
                "ProxyTransport on stop/shutdown must not emit ProxiesUpdated"
            );
            if trigger_shutdown {
                assert!(
                    !matches!(ev, EngineEvent::DownloadsUpdated(_)),
                    "ProxyTransport on shutdown must not emit DownloadsUpdated"
                );
            }
        }

        eng_px.shutting_down.store(false, Ordering::Release);
        eng_px.shutdown().await;
    }
}

#[tokio::test]
async fn trigger_worker_reconnect_honors_pause_token_and_skips_quota_pause_on_stop() {
    use aether_core::models::ChunkState;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    fs::create_dir_all(&dl_dir).unwrap();

    // 1. `pause_token` already set at entry -> `trigger_worker_reconnect` returns `false`
    //    immediately without executing the reconnect command, mutating item, or emitting toasts.
    let eng = AetherEngine::open(&dir.path().join("reconn_immediate.db")).unwrap();
    let marker1 = dir.path().join("reconnect_ran_1.txt");
    let cmd1 = format!("echo ran > \"{}\"", marker1.display());
    eng.update_settings(|s| {
        s.download_dir = dl_dir.to_string_lossy().into_owned();
        s.reconnect_enabled = true;
        s.reconnect_wait_for_active = false;
        s.reconnect_command = cmd1.clone();
        s.notifications = false;
        s.auto_discover_local_proxies = false;
    })
    .unwrap();
    let settings1 = eng.settings.read().clone();
    let mut ev_rx = eng.subscribe();

    let mut item1 = DownloadItem::new(
        "https://rapidgator.net/file/reconn_imm.bin".into(),
        "reconn_imm.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    item1.engine = "http".into();
    item1.status = DownloadStatus::Downloading;
    item1.resolved_url = "https://cdn.rapidgator.net/direct/reconn_imm.bin".into();
    item1.downloaded_bytes = 1234;
    item1.chunks = vec![ChunkState {
        id: 0,
        start: 0,
        end: 4095,
        current: 1234,
    }];
    let did1 = item1.id.clone();
    eng.db.upsert_download(&item1, true).unwrap();
    eng.downloads.write().insert(did1.clone(), item1);

    let reg1 = eng.register_worker_task(&did1);
    let guard1 =
        ActiveTaskGuard::worker(Arc::clone(&eng), did1.clone(), reg1.run_id, reg1.exit_guard);
    reg1.pause_token.store(true, Ordering::Release);
    while ev_rx.try_recv().is_ok() {}

    let mut tried1: HashSet<String> = ["direct".to_string()].into_iter().collect();
    let started1 = Instant::now();
    let ok1 = eng
        .trigger_worker_reconnect(
            &did1,
            reg1.run_id,
            &settings1,
            "rapidgator",
            "https://rapidgator.net/file/reconn_imm.bin",
            false,
            false,
            &mut tried1,
            &reg1.pause_token,
            &reg1.cancel_token,
            &reg1.pause_notify,
            &reg1.cancel_notify,
        )
        .await;
    assert!(
        !ok1,
        "trigger_worker_reconnect must return false when pause_token is set"
    );
    assert!(
        started1.elapsed() < Duration::from_secs(1),
        "pre-paused trigger_worker_reconnect must return immediately"
    );
    assert!(
        !marker1.exists(),
        "reconnect command must never execute when pause_token is set"
    );
    assert!(
        tried1.contains("direct"),
        "tried_routes must remain untouched when paused"
    );
    {
        let map = eng.downloads.read();
        let it = map.get(&did1).unwrap();
        assert_eq!(
            it.resolved_url,
            "https://cdn.rapidgator.net/direct/reconn_imm.bin"
        );
        assert_eq!(it.downloaded_bytes, 1234);
        assert_eq!(it.chunks.len(), 1);
    }
    while let Ok(ev) = ev_rx.try_recv() {
        assert!(
            !matches!(ev, EngineEvent::Toast { .. }),
            "pre-paused trigger_worker_reconnect must not emit a toast: {ev:?}"
        );
    }
    drop(guard1);

    // 2. `pause_token` fired while `trigger_worker_reconnect` is waiting inside `try_reconnect`
    //    (blocked on `reconnect_wait_for_active` with an active sibling) aborts promptly!
    let marker2 = dir.path().join("reconnect_ran_2.txt");
    let cmd2 = format!("echo ran > \"{}\"", marker2.display());
    eng.update_settings(|s| {
        s.reconnect_enabled = true;
        s.reconnect_wait_for_active = true;
        s.reconnect_command = cmd2.clone();
    })
    .unwrap();
    let settings2 = eng.settings.read().clone();

    let mut blocker = DownloadItem::new(
        "https://example.com/active_sibling.bin".into(),
        "active_sibling.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    blocker.engine = "http".into();
    blocker.status = DownloadStatus::Downloading;
    blocker.supports_range = false;
    let blocker_id = blocker.id.clone();
    eng.db.upsert_download(&blocker, true).unwrap();
    eng.downloads.write().insert(blocker_id.clone(), blocker);
    let reg_blk = eng.register_worker_task(&blocker_id);
    let guard_blk = ActiveTaskGuard::worker(
        Arc::clone(&eng),
        blocker_id.clone(),
        reg_blk.run_id,
        reg_blk.exit_guard,
    );

    let mut item2 = DownloadItem::new(
        "https://rapidgator.net/file/reconn_wait.bin".into(),
        "reconn_wait.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    item2.engine = "http".into();
    item2.status = DownloadStatus::Downloading;
    item2.resolved_url = "https://cdn.rapidgator.net/direct/reconn_wait.bin".into();
    item2.downloaded_bytes = 2048;
    let did2 = item2.id.clone();
    eng.db.upsert_download(&item2, true).unwrap();
    eng.downloads.write().insert(did2.clone(), item2);
    let reg2 = eng.register_worker_task(&did2);
    let pause2 = Arc::clone(&reg2.pause_token);
    let cancel2 = Arc::clone(&reg2.cancel_token);
    let pause_n2 = Arc::clone(&reg2.pause_notify);
    let cancel_n2 = Arc::clone(&reg2.cancel_notify);
    let run2 = reg2.run_id;
    let guard2 = ActiveTaskGuard::worker(Arc::clone(&eng), did2.clone(), run2, reg2.exit_guard);
    while ev_rx.try_recv().is_ok() {}

    let eng_wait = Arc::clone(&eng);
    let did2_task = did2.clone();
    let task2 = tokio::spawn(async move {
        let mut tried: HashSet<String> = ["direct".to_string()].into_iter().collect();
        let ok = eng_wait
            .trigger_worker_reconnect(
                &did2_task,
                run2,
                &settings2,
                "rapidgator",
                "https://rapidgator.net/file/reconn_wait.bin",
                false,
                false,
                &mut tried,
                &pause2,
                &cancel2,
                &pause_n2,
                &cancel_n2,
            )
            .await;
        (ok, tried)
    });

    let wait_deadline = Instant::now() + Duration::from_secs(3);
    while !eng.reconnect.is_pending() && Instant::now() < wait_deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        eng.reconnect.is_pending(),
        "trigger_worker_reconnect must enter try_reconnect active-transfer wait"
    );

    let pause_t0 = Instant::now();
    reg2.pause_token.store(true, Ordering::Release);
    let (ok2, tried2) = tokio::time::timeout(Duration::from_secs(2), task2)
        .await
        .expect("pause_token during try_reconnect wait must abort promptly")
        .unwrap();
    assert!(!ok2, "paused trigger_worker_reconnect must return false");
    assert!(
        pause_t0.elapsed() < Duration::from_secs(2),
        "abort should complete promptly after pause_token flips"
    );
    assert!(!eng.reconnect.is_pending());
    assert!(!marker2.exists());
    assert!(tried2.contains("direct"));
    {
        let map = eng.downloads.read();
        let it = map.get(&did2).unwrap();
        assert_eq!(
            it.resolved_url,
            "https://cdn.rapidgator.net/direct/reconn_wait.bin"
        );
        assert_eq!(it.downloaded_bytes, 2048);
    }
    while let Ok(ev) = ev_rx.try_recv() {
        assert!(
            !matches!(ev, EngineEvent::Toast { .. }),
            "aborted reconnect must not emit IP Reconnected toast: {ev:?}"
        );
    }
    drop(guard2);
    drop(guard_blk);
    eng.shutdown().await;

    // 3. End-to-end `run_download_worker` (`QuotaCooldown` -> `trigger_worker_reconnect` wait):
    //    pausing via `pause_download` aborts reconnect and MUST NOT fall through to
    //    `pause_item_on_quota` (item stays `Paused` with empty `error` and `quota_reset_at == 0`).
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = proxy_listener.local_addr().unwrap().port();
    let proxy_server = tokio::spawn(async move {
        while let Ok((mut sock, _)) = proxy_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let resp = "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 180\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
            });
        }
    });

    let eng_e2e = AetherEngine::open(&dir.path().join("reconn_e2e.db")).unwrap();
    let marker3 = dir.path().join("reconnect_ran_3.txt");
    eng_e2e
        .update_settings(|s| {
            s.download_dir = dl_dir.to_string_lossy().into_owned();
            s.proxy_mode = "auto_rotate".into();
            s.reconnect_enabled = true;
            s.reconnect_wait_for_active = true;
            s.reconnect_command = format!("echo ran > \"{}\"", marker3.display());
            s.chunks_per_download = 1;
            s.notifications = false;
            s.auto_discover_local_proxies = false;
        })
        .unwrap();
    let added = eng_e2e
        .proxies
        .add_proxies_from_text(&format!("http://127.0.0.1:{proxy_port}"))
        .unwrap();
    assert_eq!(added.len(), 1);
    for direct_id in DUAL_STACK_DIRECT_IDS {
        eng_e2e
            .quotas
            .set_cooldown("example", 180.0, "direct cooled", true, direct_id);
    }

    let mut blk_e2e = DownloadItem::new(
        "https://example.com/e2e_blocker.bin".into(),
        "e2e_blocker.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    blk_e2e.engine = "http".into();
    blk_e2e.status = DownloadStatus::Downloading;
    blk_e2e.supports_range = false;
    let blk_e2e_id = blk_e2e.id.clone();
    eng_e2e.db.upsert_download(&blk_e2e, true).unwrap();
    eng_e2e
        .downloads
        .write()
        .insert(blk_e2e_id.clone(), blk_e2e);
    let reg_blk_e2e = eng_e2e.register_worker_task(&blk_e2e_id);
    let guard_blk_e2e = ActiveTaskGuard::worker(
        Arc::clone(&eng_e2e),
        blk_e2e_id.clone(),
        reg_blk_e2e.run_id,
        reg_blk_e2e.exit_guard,
    );

    let mut item_e2e = DownloadItem::new(
        "http://example.invalid/quota_pause.bin".into(),
        "quota_pause.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    item_e2e.engine = "http".into();
    item_e2e.host_key = "example".into();
    item_e2e.status = DownloadStatus::Downloading;
    let did_e2e = item_e2e.id.clone();
    eng_e2e.db.upsert_download(&item_e2e, true).unwrap();
    eng_e2e.downloads.write().insert(did_e2e.clone(), item_e2e);

    let reg_e2e = eng_e2e.register_worker_task(&did_e2e);
    let eng_w = Arc::clone(&eng_e2e);
    let did_w = did_e2e.clone();
    let worker_e2e = tokio::spawn(async move {
        eng_w.run_download_worker(did_w, reg_e2e).await;
    });

    let pending_deadline = Instant::now() + Duration::from_secs(5);
    while !eng_e2e.reconnect.is_pending() && Instant::now() < pending_deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        eng_e2e.reconnect.is_pending(),
        "worker hitting QuotaCooldown must enter trigger_worker_reconnect"
    );

    assert!(eng_e2e.pause_download(&did_e2e));
    tokio::time::timeout(Duration::from_secs(3), worker_e2e)
        .await
        .expect("worker paused during reconnect must exit promptly")
        .unwrap();
    proxy_server.abort();

    assert!(!marker3.exists());
    {
        let map = eng_e2e.downloads.read();
        let it = map.get(&did_e2e).unwrap();
        assert_eq!(it.status, DownloadStatus::Paused);
        assert_eq!(
            it.quota_reset_at, 0.0,
            "user pause during reconnect must not fall through to pause_item_on_quota"
        );
        assert!(
            it.error.is_empty(),
            "user pause during reconnect must not write quota error: {:?}",
            it.error
        );
    }
    let db_e2e = eng_e2e
        .db
        .load_downloads()
        .unwrap()
        .into_iter()
        .find(|d| d.id == did_e2e)
        .unwrap();
    assert_eq!(db_e2e.status, DownloadStatus::Paused);
    assert_eq!(db_e2e.quota_reset_at, 0.0);
    assert!(db_e2e.error.is_empty());

    drop(guard_blk_e2e);
    eng_e2e.shutdown().await;
}

#[test]
fn merge_and_format_cookie_header_reuses_capture_cookies_with_strict_rfc6265_scoping() {
    use aether_capture::cookies::StoredCookie;

    let capture_cks = vec![
        StoredCookie {
            domain: ".host.example".into(),
            include_subdomains: true,
            path: "/".into(),
            secure: true,
            http_only: true,
            expires: 0,
            name: "cf_clearance".into(),
            value: "fresh_capture_token".into(),
            same_site: None,
        },
        StoredCookie {
            domain: "dl.host.example".into(),
            include_subdomains: false,
            path: "/files".into(),
            secure: false,
            http_only: false,
            expires: 0,
            name: "dl_slot".into(),
            value: "slot_abc".into(),
            same_site: None,
        },
    ];
    let browser_cks = vec![
        StoredCookie {
            domain: ".host.example".into(),
            include_subdomains: true,
            path: "/".into(),
            secure: true,
            http_only: true,
            expires: 0,
            name: "cf_clearance".into(),
            value: "stale_browser_token".into(),
            same_site: None,
        },
        StoredCookie {
            domain: ".host.example".into(),
            include_subdomains: true,
            path: "/".into(),
            secure: false,
            http_only: false,
            expires: 0,
            name: "account_session".into(),
            value: "logged_in_user".into(),
            same_site: None,
        },
    ];

    // HTTPS matching host & path: capture `cf_clearance` takes precedence + merged with browser session
    let https_hdr = merge_and_format_cookie_header(
        capture_cks.clone(),
        browser_cks.clone(),
        "https://dl.host.example/files/pack.zip",
    )
    .expect("matching HTTPS URL must receive merged cookies");
    assert!(https_hdr.contains("cf_clearance=fresh_capture_token"));
    assert!(!https_hdr.contains("stale_browser_token"));
    assert!(https_hdr.contains("account_session=logged_in_user"));
    assert!(https_hdr.contains("dl_slot=slot_abc"));

    // Plain HTTP: `Secure` cookie (`cf_clearance`) MUST be excluded!
    let http_hdr = merge_and_format_cookie_header(
        capture_cks.clone(),
        browser_cks.clone(),
        "http://dl.host.example/files/pack.zip",
    )
    .expect("non-secure cookies still match HTTP");
    assert!(!http_hdr.contains("cf_clearance"));
    assert!(http_hdr.contains("account_session=logged_in_user"));
    assert!(http_hdr.contains("dl_slot=slot_abc"));

    // Unrelated domain: zero cookie leakage!
    let other_hdr = merge_and_format_cookie_header(
        capture_cks,
        browser_cks,
        "https://unrelated.example/files/pack.zip",
    );
    assert!(other_hdr.is_none());
}

#[tokio::test]
async fn torrent_require_encryption_fails_closed_on_native_without_retries() {
    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    fs::create_dir_all(&dl_dir).unwrap();
    let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
    engine
        .update_settings(|s| {
            s.download_dir = dl_dir.to_string_lossy().into_owned();
            s.torrent_engine = "native".into();
            s.torrent_require_encryption = true;
            s.notifications = false;
            s.auto_discover_local_proxies = false;
        })
        .unwrap();

    let mut item = DownloadItem::new(
        "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=test".into(),
        "test".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    item.engine = "torrent".into();
    item.status = DownloadStatus::Downloading;
    let dl_id = item.id.clone();
    engine.db.upsert_download(&item, true).unwrap();
    engine.downloads.write().insert(dl_id.clone(), item);

    let reg = engine.register_worker_task(&dl_id);
    let started = Instant::now();
    Arc::clone(&engine)
        .run_download_worker(dl_id.clone(), reg)
        .await;

    assert!(
        started.elapsed() < Duration::from_secs(2),
        "fail-closed torrent encryption check must fail immediately without retries"
    );
    let failed = engine.downloads.read().get(&dl_id).unwrap().clone();
    assert_eq!(failed.status, DownloadStatus::Failed);
    assert!(
        failed.error.to_ascii_lowercase().contains("encryption"),
        "expected actionable encryption error on DownloadItem, got: {}",
        failed.error
    );
    assert!(failed.torrent_gid.is_empty());

    engine.shutdown().await;
}

#[tokio::test]
async fn resolve_file_host_does_not_leak_hoster_or_secure_cookies_cross_site() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    fs::create_dir_all(&dl_dir).unwrap();
    let cookies_file = dir.path().join("cookies.txt");
    // Write Netscape cookies:
    // - `catbox_sess` (non-secure) & `catbox_sec` (Secure) for `.catbox.moe`
    // - `cdn_tok` for `thirdparty-cdn.example`
    // - `rg_sec` (Secure) & `rg_pref` (non-secure) for `.rapidgator.net`
    fs::write(
        &cookies_file,
        concat!(
            "# Netscape HTTP Cookie File\n",
            ".catbox.moe\tTRUE\t/\tFALSE\t0\tcatbox_sess\tHOSTER_SECRET_COOKIE\n",
            ".catbox.moe\tTRUE\t/\tTRUE\t0\tcatbox_sec\tHOSTER_SECURE_ONLY\n",
            "thirdparty-cdn.example\tFALSE\t/\tFALSE\t0\tcdn_tok\tCDN_SCOPED_OK\n",
            ".rapidgator.net\tTRUE\t/\tTRUE\t0\trg_sec\tRG_SECURE_SECRET\n",
            ".rapidgator.net\tTRUE\t/\tFALSE\t0\trg_pref\tRG_PLAIN_PREF\n",
        ),
    )
    .unwrap();

    let engine = AetherEngine::open(&dir.path().join("aether.db")).unwrap();
    engine
        .update_settings(|s| {
            s.download_dir = dl_dir.to_string_lossy().into_owned();
            s.cookies_browser = "file".into();
            s.cookies_file = cookies_file.to_string_lossy().into_owned();
            s.notifications = false;
            s.auto_discover_local_proxies = false;
        })
        .unwrap();
    let settings = engine.get_settings();

    // 1. Direct unit check of `attach_post_resolution_cookie`:
    //    - Same URL keeps initial cookies
    let initial_rg = engine
        .load_cookie_header_for_url("https://rapidgator.net/file/123", false, &settings)
        .await;
    assert!(
        initial_rg
            .as_deref()
            .is_some_and(|c| c.contains("RG_SECURE_SECRET") && c.contains("RG_PLAIN_PREF"))
    );
    let mut same_hdrs = HashMap::new();
    engine
        .attach_post_resolution_cookie(
            &mut same_hdrs,
            "https://rapidgator.net/file/123",
            "https://rapidgator.net/file/123",
            initial_rg.clone(),
            false,
            &settings,
        )
        .await;
    assert!(
        same_hdrs
            .get("Cookie")
            .is_some_and(|c| c.contains("RG_SECURE_SECRET"))
    );

    //    - Cross-site Debrid CDN URL MUST discard filehoster cookies (zero leak!)
    let mut debrid_hdrs = HashMap::new();
    engine
        .attach_post_resolution_cookie(
            &mut debrid_hdrs,
            "https://rapidgator.net/file/123",
            "https://dl.real-debrid.com/d/TOKEN/file.bin",
            initial_rg.clone(),
            false,
            &settings,
        )
        .await;
    assert!(
        !debrid_hdrs.contains_key("Cookie"),
        "filehoster cookies MUST NEVER leak cross-site to Debrid CDN: {debrid_hdrs:?}"
    );

    //    - Same-host HTTPS -> HTTP downgrade MUST strip `Secure` cookie!
    let mut downgrade_hdrs = HashMap::new();
    engine
        .attach_post_resolution_cookie(
            &mut downgrade_hdrs,
            "https://rapidgator.net/file/123",
            "http://rapidgator.net/dl/123",
            initial_rg,
            false,
            &settings,
        )
        .await;
    let down_ck = downgrade_hdrs.get("Cookie").cloned().unwrap_or_default();
    assert!(
        !down_ck.contains("RG_SECURE_SECRET"),
        "Secure cookie must NOT leak after HTTPS->HTTP downgrade: {down_ck}"
    );
    assert!(
        down_ck.contains("RG_PLAIN_PREF"),
        "non-Secure cookie on same host remains valid: {down_ck}"
    );

    // 2. End-to-end `execute_http_download` + `resolve_file_host()` via local HTTP proxy:
    //    `http://files.catbox.moe/abc.bin` redirects 302 -> `http://thirdparty-cdn.example/payload.bin`
    let payload = b"resolved-cross-site-payload-bytes".to_vec();
    let catbox_cookies = Arc::new(Mutex::new(Vec::<String>::new()));
    let cdn_cookies = Arc::new(Mutex::new(Vec::<String>::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = listener.local_addr().unwrap().port();
    let srv_payload = payload.clone();
    let srv_catbox = Arc::clone(&catbox_cookies);
    let srv_cdn = Arc::clone(&cdn_cookies);
    let proxy_srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let data = srv_payload.clone();
            let cb_log = Arc::clone(&srv_catbox);
            let cdn_log = Arc::clone(&srv_cdn);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let mut lines = req.lines();
                let first = lines.next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let target = parts.next().unwrap_or("/");
                let mut cookie_val = String::new();
                for line in lines {
                    if let Some((k, v)) = line.split_once(':')
                        && k.eq_ignore_ascii_case("cookie")
                    {
                        cookie_val = v.trim().to_string();
                    }
                }
                if target.contains("files.catbox.moe") {
                    cb_log.lock().push(cookie_val);
                    let resp = "HTTP/1.1 302 Found\r\nLocation: http://thirdparty-cdn.example/payload.bin\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if target.contains("thirdparty-cdn.example") {
                    cdn_log.lock().push(cookie_val);
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\nConnection: close\r\n\r\n",
                        data.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    if !method.eq_ignore_ascii_case("HEAD") {
                        let _ = sock.write_all(&data).await;
                    }
                } else {
                    let _ = sock
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                }
            });
        }
    });

    let mut item = DownloadItem::new(
        "http://files.catbox.moe/abc.bin".into(),
        "abc.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    item.status = DownloadStatus::Downloading;
    let dl_id = item.id.clone();
    engine.db.upsert_download(&item, true).unwrap();
    engine.downloads.write().insert(dl_id.clone(), item.clone());

    let mut route = RouteSpec::direct();
    route.route_id = "test_proxy".into();
    route.is_direct = false;
    route.proxy_url = Some(format!("http://127.0.0.1:{proxy_port}"));

    let reg = engine.register_worker_task(&dl_id);
    let final_path = engine
        .execute_http_hop(
            &dl_id,
            reg.run_id,
            &item,
            &settings,
            &route,
            "catbox.moe",
            false,
            false,
            &reg.pause_token,
            &reg.cancel_token,
            &reg.pause_notify,
            &reg.cancel_notify,
        )
        .await
        .expect("proxied resolved download must succeed");

    assert_eq!(fs::read(&final_path).unwrap(), payload);
    let cb_seen = catbox_cookies.lock().clone();
    let cdn_seen = cdn_cookies.lock().clone();
    assert!(
        cb_seen.iter().any(|c| c.contains("HOSTER_SECRET_COOKIE")),
        "filehoster resolver request should receive hoster cookie; saw {cb_seen:?}"
    );
    assert!(
        !cdn_seen.is_empty(),
        "resolved cross-site CDN must have been contacted"
    );
    for c in &cdn_seen {
        assert!(
            !c.contains("HOSTER_SECRET_COOKIE") && !c.contains("HOSTER_SECURE_ONLY"),
            "filehoster cookies MUST NEVER leak to resolved cross-site host: {cdn_seen:?}"
        );
    }
    assert!(
        cdn_seen.iter().any(|c| c.contains("CDN_SCOPED_OK")),
        "resolved host should receive its own RFC 6265-scoped cookies; saw {cdn_seen:?}"
    );

    proxy_srv.abort();
    engine.shutdown().await;
}

#[tokio::test]
async fn mega_quota_exceeded_cools_rotating_base_proxy_when_cannot_hop() {
    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    fs::create_dir_all(&dl_dir).unwrap();
    let engine = AetherEngine::open(&dir.path().join("h2_mega_rot.db")).unwrap();

    // Configure a single rotating proxy under `always_proxy` so direct fallback is disabled.
    let added = engine
        .add_proxies_from_text("http://user-session-{session}:pass@127.0.0.1:18080")
        .unwrap();
    assert_eq!(added.len(), 1);
    let base_pid = added[0].id.clone();

    engine
        .update_settings(|s| {
            s.download_dir = dl_dir.to_string_lossy().into_owned();
            s.proxy_mode = "always_proxy".into();
            s.quota_auto_resume = true;
            s.notifications = false;
            s.auto_discover_local_proxies = false;
        })
        .unwrap();
    let settings = engine.get_settings();

    let mut mega_item = DownloadItem::new(
        "https://mega.nz/file/AbCdEfGh#key123".into(),
        "mega_rot.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    mega_item.engine = "mega".into();
    mega_item.host_key = "mega".into();
    mega_item.status = DownloadStatus::Downloading;
    let dl_id = mega_item.id.clone();
    engine.db.upsert_download(&mega_item, true).unwrap();
    engine
        .downloads
        .write()
        .insert(dl_id.clone(), mega_item.clone());
    let reg = engine.register_worker_task(&dl_id);
    let mut guard = ActiveTaskGuard::worker(
        Arc::clone(&engine),
        dl_id.clone(),
        reg.run_id,
        reg.exit_guard,
    );

    // Simulate `route_hops` already at `MAX_ROUTE_FAILOVER_HOPS - 1` (e.g., after earlier
    // hops on other routes) so ONE rotating circuit hit makes `route_hops == MAX_ROUTE_FAILOVER_HOPS`
    // while `rot_attempts == 1 < MAX_ROTATING_PROXY_CIRCUITS`, and suppose `!can_hop` because
    // `route_hops` hits the cap or no alternate route exists:
    let circuit_route = RouteSpec {
        route_id: format!("{base_pid}#circ01"),
        label: "Rotating Proxy".into(),
        proxy_url: Some("http://user-session-circ01:pass@127.0.0.1:18080".into()),
        local_address: None,
        is_direct: false,
        password: "pass".into(),
        ..RouteSpec::direct()
    };
    let mut tried_routes = HashSet::new();
    let mut route_hops = 1usize;
    let mut rotating_earliest: RotatingEarliestMap = HashMap::new();
    let mut last_quota_state: Option<LastQuotaState> = None;

    // Exercise the `!can_hop` fallback path while `rot_attempts < MAX_ROTATING_PROXY_CIRCUITS`
    // and `route_hops <= MAX_ROUTE_FAILOVER_HOPS`!
    let reason = "MEGA bandwidth quota exceeded (resets in 600s)";
    let (mut reset_ts, resolved_base, is_rot) = engine.record_quota_cooldown_for_route(
        "mega",
        600.0,
        true,
        reason,
        &circuit_route,
        &mut tried_routes,
        &mut route_hops,
        &mut rotating_earliest,
        &mut last_quota_state,
    );
    assert!(is_rot);
    assert_eq!(resolved_base, base_pid);
    assert!(
        engine.quotas.is_route_cooling("mega", &base_pid).is_none(),
        "base_pid should not be cooled yet after a single circuit attempt while hops remain"
    );

    // Simulate `!can_hop` (e.g. proxy becomes unavailable for further hopping via host filter)
    let mut blocked_settings = settings.clone();
    blocked_settings.proxy_mode = "off".into();
    blocked_settings.dual_stack_failover = false;
    // Cool direct so `has_alternate_route` returns false, forcing the `!can_hop` fallback path
    engine
        .quotas
        .set_cooldown("mega", 600.0, reason, true, "direct");
    let can_hop = engine.finalize_quota_route_hop(
        &blocked_settings,
        "mega",
        &mega_item.url,
        &mega_item.quality_label,
        &resolved_base,
        is_rot,
        route_hops,
        &mut tried_routes,
        &rotating_earliest,
        &mut reset_ts,
        &mut last_quota_state,
    );
    assert!(!can_hop, "no alternate route should remain");
    assert!(
        engine.quotas.is_route_cooling("mega", &base_pid).is_some(),
        "H2: MegaQuotaExceeded !can_hop fallback MUST cool base_pid so scheduler cannot loop"
    );
    let lq = last_quota_state
        .as_ref()
        .expect("last_quota_state must be updated consistently");
    assert_eq!(lq.host_key, "mega");
    assert!(
        (lq.reset_ts - reset_ts).abs() < 1.0,
        "last_quota_state.reset_ts must match cooled base_pid reset_ts"
    );

    // Pause item on quota and verify `reconcile_quota_auto_resume` keeps it paused (no 500ms spin!)
    engine.pause_item_on_quota(&dl_id, reg.run_id, "mega", reset_ts, reason);
    guard.mark_finished();
    drop(guard);

    assert!(
        !engine.reconcile_quota_auto_resume(),
        "reconcile_quota_auto_resume must NOT immediately wake MEGA item when base_pid is cooled"
    );
    assert_eq!(
        engine.downloads.read().get(&dl_id).unwrap().status,
        DownloadStatus::Paused
    );

    engine.shutdown().await;
}

#[tokio::test]
async fn mark_item_failed_if_current_emits_notification_and_quota_batcher_fetch_max_avoids_double_count()
 {
    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    fs::create_dir_all(&dl_dir).unwrap();
    let engine = AetherEngine::open(&dir.path().join("m11_l8.db")).unwrap();
    engine
        .update_settings(|s| {
            s.download_dir = dl_dir.to_string_lossy().into_owned();
            s.notifications = false;
            s.auto_discover_local_proxies = false;
        })
        .unwrap();

    // 1. M11: mark_item_failed_if_current emits Notification("Download Failed", ...)
    let mut item = DownloadItem::new(
        "https://example.com/fail_me.bin".into(),
        "fail_me.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    item.status = DownloadStatus::Downloading;
    let dl_id = item.id.clone();
    engine.db.upsert_download(&item, true).unwrap();
    engine.downloads.write().insert(dl_id.clone(), item);
    let reg = engine.register_worker_task(&dl_id);
    let mut guard = ActiveTaskGuard::worker(
        Arc::clone(&engine),
        dl_id.clone(),
        reg.run_id,
        reg.exit_guard,
    );
    let mut imp_rx = engine.subscribe_imperative();

    engine.mark_item_failed_if_current(&dl_id, reg.run_id, "HTTP 500 Server Error");
    guard.mark_finished();
    drop(guard);

    let mut saw_notif = false;
    while let Ok(ev) = imp_rx.try_recv() {
        if let EngineEvent::Notification { title, body } = ev
            && title == "Download Failed"
            && body.contains("fail_me.bin")
            && body.contains("HTTP 500 Server Error")
        {
            saw_notif = true;
        }
    }
    assert!(
        saw_notif,
        "mark_item_failed_if_current must emit a Download Failed notification when not shutting down"
    );

    // 2. L8: fetch_max prevents out-of-order progress updates from double-counting bytes
    let qb = QuotaBatcher::new("mega".into(), Arc::clone(&engine.quotas));
    let prev = AtomicU64::new(0);
    for &reported in &[1000u64, 800, 1200, 1100, 1500] {
        if reported == 0 {
            prev.store(0, Ordering::Relaxed);
        } else {
            let old = prev.fetch_max(reported, Ordering::Relaxed);
            if reported > old {
                qb.record(reported - old);
            }
        }
    }
    qb.flush();
    let snap = engine.quotas.get_snapshot();
    let mega_used = snap
        .hosts
        .iter()
        .find(|h| h.host == "mega")
        .map(|h| h.used_bytes)
        .unwrap_or(0);
    assert_eq!(
        mega_used, 1500,
        "out-of-order progress callbacks must never double-count quota bytes"
    );

    engine.shutdown().await;
}

#[tokio::test]
async fn post_promotion_non_cancelled_supersession_completes_cleanly_and_successor_exits_noop() {
    use std::io::{Cursor, Write as _};
    use zip::write::SimpleFileOptions;
    use zip::{AesMode, CompressionMethod, ZipWriter};

    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    fs::create_dir_all(&dl_dir).unwrap();
    let engine = AetherEngine::open(&dir.path().join("p3_e1_worker.db")).unwrap();
    engine.set_runtime_handle(tokio::runtime::Handle::current());
    engine
        .update_settings(|s| {
            s.download_dir = dl_dir.to_string_lossy().into_owned();
            s.auto_extract = false;
            s.notifications = false;
            s.auto_discover_local_proxies = false;
        })
        .unwrap();

    let sensitive_headers = || {
        let mut h = HashMap::new();
        h.insert("Cookie".into(), "session=top-secret".into());
        h.insert("Authorization".into(), "Bearer secret-jwt".into());
        h.insert("Referer".into(), "https://example.com/files".into());
        h
    };

    // 1. Standard worker promoted `.aetherpart -> final_path`, then Pause -> Resume bumped
    //    `worker_run_ids` to `R2` and spawned `R2` waiting on `R1`'s exit barrier while
    //    `R1.cancel_token` stayed false. `R1` MUST commit `Completed` cleanly and `R2` MUST
    //    exit as a no-op without failing or overwriting `final_path`!
    let payload = b"promoted-regular-download-payload";
    let final_bin = dl_dir.join("promoted.bin");
    fs::write(&final_bin, payload).unwrap();

    let mut item = DownloadItem::new(
        "http://127.0.0.1:1/unreachable-if-r2-runs.bin".into(),
        "promoted.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    item.status = DownloadStatus::Downloading;
    item.total_bytes = payload.len() as u64;
    item.downloaded_bytes = payload.len() as u64;
    item.extra_headers = sensitive_headers();
    let dl_id = item.id.clone();
    engine.db.upsert_download(&item, true).unwrap();
    engine.downloads.write().insert(dl_id.clone(), item);

    let reg1 = engine.register_worker_task(&dl_id);
    engine.claim_io_owner(&dl_id, reg1.run_id);
    let mut guard1 = ActiveTaskGuard::worker(
        Arc::clone(&engine),
        dl_id.clone(),
        reg1.run_id,
        reg1.exit_guard,
    );

    // Concurrent Pause -> Force Start bumps `worker_run_ids` to `R2` and spawns `R2` behind `R1`.
    assert!(engine.pause_download(&dl_id));
    assert!(engine.force_start_download(&dl_id));
    assert!(!engine.is_current_worker(&dl_id, reg1.run_id));
    assert!(!reg1.cancel_token.load(Ordering::Acquire));

    let action = engine.commit_promoted_download_transition(
        &dl_id,
        reg1.run_id,
        &reg1.cancel_token,
        &reg1.cancel_notify,
        Some(&final_bin),
    );
    assert_eq!(
        action,
        PostTransferAction::AlreadyCompleted {
            probe_encryption: false
        }
    );

    guard1.mark_finished();
    drop(guard1);

    // Wait for successor `R2` to unblock and exit cleanly as a no-op.
    let deadline = Instant::now() + Duration::from_secs(3);
    while engine.coord.lock().is_any_active_task_registered() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        !engine.coord.lock().is_any_active_task_registered(),
        "successor worker R2 must exit cleanly as a no-op"
    );
    assert!(!engine.has_active_worker(&dl_id));
    assert_eq!(fs::read(&final_bin).unwrap(), payload);

    let mem_bin = engine.downloads.read().get(&dl_id).unwrap().clone();
    assert_eq!(mem_bin.status, DownloadStatus::Completed);
    assert!(mem_bin.completed_at.is_some());
    assert!(mem_bin.error.is_empty());
    assert!(!mem_bin.extra_headers.contains_key("Cookie"));
    assert!(!mem_bin.extra_headers.contains_key("Authorization"));
    assert_eq!(
        mem_bin.extra_headers.get("Referer").map(String::as_str),
        Some("https://example.com/files")
    );
    let db_bin = engine
        .db
        .load_downloads()
        .unwrap()
        .into_iter()
        .find(|d| d.id == dl_id)
        .unwrap();
    assert_eq!(db_bin.status, DownloadStatus::Completed);
    assert!(db_bin.completed_at.is_some());

    // 2. Auto-extract ZIP: Pause -> Resume supersedes `worker_run_ids` after promotion; `R1`
    //    transitions atomically to `Extracting`, reclaims `worker_run_ids`, and any successor
    //    hitting the `Extracting` early-exit guard MUST NOT clear `R1`'s `worker_run_ids`!
    engine
        .update_settings(|s| {
            s.auto_extract = true;
        })
        .unwrap();
    let mut zip_cur = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut zip_cur);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        zw.start_file("worker_extracted.txt", opts).unwrap();
        zw.write_all(b"worker-post-promotion-extract-ok").unwrap();
        zw.finish().unwrap();
    }
    let zip_bytes = zip_cur.into_inner();
    let final_zip = dl_dir.join("promoted_pack.zip");
    fs::write(&final_zip, &zip_bytes).unwrap();

    let mut zitem = DownloadItem::new(
        "http://127.0.0.1:1/unreachable-zip.zip".into(),
        "promoted_pack.zip".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    zitem.status = DownloadStatus::Downloading;
    zitem.auto_extract = true;
    zitem.total_bytes = zip_bytes.len() as u64;
    zitem.downloaded_bytes = zip_bytes.len() as u64;
    zitem.extra_headers = sensitive_headers();
    let zip_id = zitem.id.clone();
    engine.db.upsert_download(&zitem, true).unwrap();
    engine.downloads.write().insert(zip_id.clone(), zitem);

    let zreg1 = engine.register_worker_task(&zip_id);
    engine.claim_io_owner(&zip_id, zreg1.run_id);
    let mut zguard1 = ActiveTaskGuard::worker(
        Arc::clone(&engine),
        zip_id.clone(),
        zreg1.run_id,
        zreg1.exit_guard,
    );

    assert!(engine.pause_download(&zip_id));
    assert!(engine.force_start_download(&zip_id));
    assert!(!engine.is_current_worker(&zip_id, zreg1.run_id));

    let zaction = engine.commit_promoted_download_transition(
        &zip_id,
        zreg1.run_id,
        &zreg1.cancel_token,
        &zreg1.cancel_notify,
        Some(&final_zip),
    );
    assert_eq!(zaction, PostTransferAction::ProceedExtract);
    assert_eq!(
        engine.downloads.read().get(&zip_id).unwrap().status,
        DownloadStatus::Extracting
    );
    assert!(
        engine.is_current_worker(&zip_id, zreg1.run_id),
        "R1 must reclaim worker_run_ids for post-promotion extraction"
    );

    // Verify an independent late worker entering `run_download_worker_inner` while `R1` owns
    // `Extracting` exits cleanly as a no-op and preserves `R1` in `worker_run_ids`!
    let stray_pause = Arc::new(AtomicBool::new(false));
    let stray_cancel = Arc::new(AtomicBool::new(false));
    let stray_pnotify = Arc::new(Notify::new());
    let stray_cnotify = Arc::new(Notify::new());
    let stray_res = engine
        .run_download_worker_inner(
            &zip_id,
            zreg1.run_id + 999,
            &stray_pause,
            &stray_cancel,
            &stray_pnotify,
            &stray_cnotify,
        )
        .await;
    assert!(stray_res.is_ok());
    assert!(
        engine.is_current_worker(&zip_id, zreg1.run_id),
        "stray successor hitting Extracting guard must not clear R1's worker_run_ids"
    );

    let mut extract_outcome = engine
        .maybe_extract_completed(&zip_id, zreg1.run_id, &final_zip, &zreg1.cancel_token)
        .await
        .expect("R1 extraction must succeed");
    let dec = engine.finalize_post_extract_step(
        &zip_id,
        zreg1.run_id,
        &zreg1.cancel_token,
        &mut extract_outcome,
    );
    assert!(matches!(dec, PostExtractDecision::Completed(_)));

    zguard1.mark_finished();
    drop(zguard1);

    let deadline2 = Instant::now() + Duration::from_secs(3);
    while engine.coord.lock().is_any_active_task_registered() && Instant::now() < deadline2 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(!engine.coord.lock().is_any_active_task_registered());
    assert!(!engine.has_active_worker(&zip_id));

    let mem_zip = engine.downloads.read().get(&zip_id).unwrap().clone();
    assert_eq!(mem_zip.status, DownloadStatus::Completed);
    assert!(mem_zip.completed_at.is_some());
    assert!(mem_zip.error.is_empty());
    assert!(!mem_zip.extracted_dir.is_empty());
    assert_eq!(
        fs::read(Path::new(&mem_zip.extracted_dir).join("worker_extracted.txt")).unwrap(),
        b"worker-post-promotion-extract-ok"
    );

    // 3. Non-auto-extract encrypted ZIP: commits `Completed` atomically and read-only
    //    `probe_completed_archive_encryption` updates `password_protected` without touching status.
    engine
        .update_settings(|s| {
            s.auto_extract = false;
        })
        .unwrap();
    let mut enc_cur = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut enc_cur);
        let opts = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Stored)
            .with_aes_encryption(AesMode::Aes256, "hunter2");
        zw.start_file("pw.txt", opts).unwrap();
        zw.write_all(b"classified").unwrap();
        zw.finish().unwrap();
    }
    let enc_bytes = enc_cur.into_inner();
    let final_enc = dl_dir.join("worker_locked.zip");
    fs::write(&final_enc, &enc_bytes).unwrap();

    let mut eitem = DownloadItem::new(
        "http://127.0.0.1:1/worker_locked.zip".into(),
        "worker_locked.zip".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    eitem.status = DownloadStatus::Downloading;
    eitem.auto_extract = false;
    eitem.total_bytes = enc_bytes.len() as u64;
    eitem.downloaded_bytes = enc_bytes.len() as u64;
    let enc_id = eitem.id.clone();
    engine.db.upsert_download(&eitem, true).unwrap();
    engine.downloads.write().insert(enc_id.clone(), eitem);

    let ereg = engine.register_worker_task(&enc_id);
    let mut eguard = ActiveTaskGuard::worker(
        Arc::clone(&engine),
        enc_id.clone(),
        ereg.run_id,
        ereg.exit_guard,
    );
    let mut imp_rx = engine.subscribe_imperative();

    let eaction = engine.commit_promoted_download_transition(
        &enc_id,
        ereg.run_id,
        &ereg.cancel_token,
        &ereg.cancel_notify,
        Some(&final_enc),
    );
    assert_eq!(
        eaction,
        PostTransferAction::AlreadyCompleted {
            probe_encryption: true
        }
    );
    assert!(!engine.pause_download(&enc_id));
    assert!(!engine.force_start_download(&enc_id));
    engine
        .probe_completed_archive_encryption(&enc_id, &final_enc, &ereg.cancel_token)
        .await;
    eguard.mark_finished();
    drop(eguard);

    let mem_enc = engine.downloads.read().get(&enc_id).unwrap().clone();
    assert_eq!(mem_enc.status, DownloadStatus::Completed);
    assert!(mem_enc.password_protected);
    let mut saw_pw = false;
    while let Ok(ev) = imp_rx.try_recv() {
        if let EngineEvent::ArchivePasswordDetected {
            download_id,
            is_completed,
            ..
        } = ev
            && download_id == enc_id
            && is_completed
        {
            saw_pw = true;
        }
    }
    assert!(saw_pw);

    // 4. Concurrent removal before `commit_promoted_download_transition`: returns DoneSilent
    //    and never resurrects the deleted item.
    let mut ditem = DownloadItem::new(
        "http://127.0.0.1:1/deleted.bin".into(),
        "deleted.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    ditem.status = DownloadStatus::Downloading;
    let del_id = ditem.id.clone();
    engine.db.upsert_download(&ditem, true).unwrap();
    engine.downloads.write().insert(del_id.clone(), ditem);
    let dreg = engine.register_worker_task(&del_id);
    let mut dguard = ActiveTaskGuard::worker(
        Arc::clone(&engine),
        del_id.clone(),
        dreg.run_id,
        dreg.exit_guard,
    );
    engine.downloads.write().remove(&del_id);
    assert_eq!(
        engine.commit_promoted_download_transition(
            &del_id,
            dreg.run_id,
            &dreg.cancel_token,
            &dreg.cancel_notify,
            None,
        ),
        PostTransferAction::DoneSilent
    );
    assert!(!engine.downloads.read().contains_key(&del_id));
    dguard.mark_finished();
    drop(dguard);

    engine.shutdown().await;
}

#[tokio::test]
async fn active_task_guard_abnormal_drop_handles_seeding_and_never_clobbers_newer_worker_or_shutdown()
 {
    let dir = tempdir().unwrap();
    let dl_dir = dir.path().join("downloads");
    fs::create_dir_all(&dl_dir).unwrap();
    let engine = AetherEngine::open(&dir.path().join("guard_drop.db")).unwrap();

    // 1. Abnormal exit while Seeding marks Failed and zeroes both speed_bps and upload_bps
    let mut seed_item = DownloadItem::new(
        "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567".into(),
        "seed.iso".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    seed_item.status = DownloadStatus::Seeding;
    seed_item.speed_bps = 1234.0;
    seed_item.upload_bps = 5678.0;
    let seed_id = seed_item.id.clone();
    engine.db.upsert_download(&seed_item, true).unwrap();
    engine.downloads.write().insert(seed_id.clone(), seed_item);
    let reg1 = engine.register_worker_task(&seed_id);
    {
        let _guard = ActiveTaskGuard::worker(
            Arc::clone(&engine),
            seed_id.clone(),
            reg1.run_id,
            reg1.exit_guard,
        );
        // Drop without calling mark_finished() -> simulates panic/abort
    }
    {
        let it = engine.downloads.read().get(&seed_id).unwrap().clone();
        assert_eq!(it.status, DownloadStatus::Failed);
        assert_eq!(it.speed_bps, 0.0);
        assert_eq!(it.upload_bps, 0.0);
    }

    // 2. Stale worker abnormal drop MUST NOT clobber a newer worker's Downloading state or preintercept_tx
    let mut item2 = DownloadItem::new(
        "https://example.com/race.bin".into(),
        "race.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    item2.status = DownloadStatus::Downloading;
    let id2 = item2.id.clone();
    engine.db.upsert_download(&item2, true).unwrap();
    engine.downloads.write().insert(id2.clone(), item2);
    let old_reg = engine.register_worker_task(&id2);
    let old_guard = ActiveTaskGuard::worker(
        Arc::clone(&engine),
        id2.clone(),
        old_reg.run_id,
        old_reg.exit_guard,
    );
    let new_reg = engine.register_worker_task(&id2);
    let mut new_guard = ActiveTaskGuard::worker(
        Arc::clone(&engine),
        id2.clone(),
        new_reg.run_id,
        new_reg.exit_guard,
    );
    let (tx, mut rx) = tokio::sync::oneshot::channel();
    engine.preintercept_txs.lock().insert(id2.clone(), tx);
    // Drop the STALE worker abnormally
    drop(old_guard);
    assert_eq!(
        engine.downloads.read().get(&id2).unwrap().status,
        DownloadStatus::Downloading,
        "stale worker abnormal drop must not clobber newer worker"
    );
    assert!(
        rx.try_recv().is_err(),
        "stale worker abnormal drop must not reject newer worker's preintercept_tx"
    );
    let _ = engine.preintercept_txs.lock().remove(&id2);
    new_guard.mark_finished();
    drop(new_guard);

    // 3. Abnormal drop during graceful shutdown MUST NOT mark item Failed
    let mut item3 = DownloadItem::new(
        "https://example.com/sd.bin".into(),
        "sd.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    item3.status = DownloadStatus::Downloading;
    let id3 = item3.id.clone();
    engine.db.upsert_download(&item3, true).unwrap();
    engine.downloads.write().insert(id3.clone(), item3);
    let sd_reg = engine.register_worker_task(&id3);
    let sd_guard = ActiveTaskGuard::worker(
        Arc::clone(&engine),
        id3.clone(),
        sd_reg.run_id,
        sd_reg.exit_guard,
    );
    engine.shutting_down.store(true, Ordering::Release);
    drop(sd_guard);
    assert_eq!(
        engine.downloads.read().get(&id3).unwrap().status,
        DownloadStatus::Downloading,
        "abnormal drop during shutdown must not overwrite item as Failed"
    );
    engine.shutting_down.store(false, Ordering::Release);
    engine.shutdown().await;
}

#[tokio::test]
async fn captured_http_509_quota_pause_delivers_preintercept_verdict_after_teardown() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 509 Bandwidth Limit Exceeded\r\nRetry-After: 60\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("aether.db");
    let dl_dir = dir.path().join("dl");
    fs::create_dir_all(&dl_dir).unwrap();
    let engine = AetherEngine::open(&db_path).unwrap();
    engine
        .update_settings(|s| {
            s.download_dir = dl_dir.to_string_lossy().into_owned();
            s.proxy_mode = "off".into();
        })
        .unwrap();

    let url = format!("http://127.0.0.1:{port}/limited.bin");
    let mut item = DownloadItem::new(
        url.clone(),
        "limited.bin".into(),
        dl_dir.to_string_lossy().into_owned(),
    );
    item.resolved_url = url;
    item.quality_label = "Captured".into();
    item.status = DownloadStatus::Downloading;
    let dl_id = item.id.clone();
    engine.db.upsert_download(&item, true).unwrap();
    engine.downloads.write().insert(dl_id.clone(), item);

    let (tx, rx) = tokio::sync::oneshot::channel();
    engine.preintercept_txs.lock().insert(dl_id.clone(), tx);

    let reg = engine.register_worker_task(&dl_id);
    let eng_run = Arc::clone(&engine);
    let dl_id_run = dl_id.clone();
    let worker_handle = tokio::spawn(async move {
        eng_run.run_download_worker(dl_id_run, reg).await;
    });

    // Worker hits HTTP 509 -> pause_item_on_quota() -> returns Ok(()) -> MUST still deliver
    // Rejected / SlotContention on `rx` promptly instead of hanging until Chromium timeout!
    let verdict = tokio::time::timeout(Duration::from_secs(5), rx)
        .await
        .expect("pre-intercept oneshot must resolve promptly on HTTP 509 quota pause")
        .expect("pre-intercept sender must send a verdict rather than dropping");
    assert!(
        matches!(
            verdict,
            aether_capture::PreInterceptVerdict::Rejected { .. }
                | aether_capture::PreInterceptVerdict::SlotContention { .. }
        ),
        "expected Rejected or SlotContention verdict on HTTP 509 quota pause, got {verdict:?}"
    );
    worker_handle.await.unwrap();
    assert!(
        !engine.preintercept_txs.lock().contains_key(&dl_id),
        "preintercept_txs entry must be drained on Ok(()) quota exit"
    );
    assert_eq!(
        engine.downloads.read().get(&dl_id).unwrap().status,
        DownloadStatus::Paused
    );
    engine.shutdown().await;
}
