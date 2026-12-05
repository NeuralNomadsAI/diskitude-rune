//! Real-time filesystem watcher that keeps [`LiveTree`] synchronized with on-disk changes.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, RwLock, mpsc};
use std::time::{Duration, Instant};

use notify::{Event, EventKind, RecursiveMode, Watcher};

use crate::tree::{Kind, LiveTree};

/// Active background filesystem watcher bound to one scanned root.
pub struct LiveWatch {
    stop: Arc<AtomicBool>,
    pub events: Arc<AtomicU64>,
    _watcher: Option<notify::RecommendedWatcher>,
}

impl LiveWatch {
    /// Starts watching `root` recursively and applying incremental updates to `tree`.
    /// Calls `wake()` whenever the tree changes so the UI repaints immediately.
    pub fn start(
        root: PathBuf,
        tree: Arc<RwLock<LiveTree>>,
        wake: Arc<dyn Fn() + Send + Sync>,
    ) -> Option<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let events = Arc::new(AtomicU64::new(0));
        let (tx, rx) = mpsc::channel::<notify::Result<Event>>();

        let mut watcher = notify::recommended_watcher(move |res| {
            let _ = tx.send(res);
        })
        .ok()?;

        if watcher.watch(&root, RecursiveMode::Recursive).is_err() {
            return None;
        }

        let stop_bg = Arc::clone(&stop);
        let events_bg = Arc::clone(&events);
        std::thread::Builder::new()
            .name("fs-watch".into())
            .spawn(move || {
                watch_loop(&root, &tree, &stop_bg, &events_bg, &rx, &wake);
            })
            .ok()?;

        Some(Self { stop, events, _watcher: Some(watcher) })
    }

    pub fn event_count(&self) -> u64 {
        self.events.load(Relaxed)
    }
}

impl Drop for LiveWatch {
    fn drop(&mut self) {
        self.stop.store(true, Relaxed);
    }
}

fn watch_loop(
    root: &Path,
    tree: &Arc<RwLock<LiveTree>>,
    stop: &AtomicBool,
    events: &AtomicU64,
    rx: &mpsc::Receiver<notify::Result<Event>>,
    wake: &Arc<dyn Fn() + Send + Sync>,
) {
    let mut dirty_paths: HashSet<PathBuf> = HashSet::new();
    let mut last_flush = Instant::now();

    loop {
        if stop.load(Relaxed) {
            return;
        }

        let timeout = if dirty_paths.is_empty() {
            Duration::from_millis(250)
        } else {
            Duration::from_millis(60)
        };

        match rx.recv_timeout(timeout) {
            Ok(Ok(ev)) => {
                if !matches!(
                    ev.kind,
                    EventKind::Create(_) | EventKind::Modify(_) | EventKind::Remove(_) | EventKind::Any
                ) {
                    continue;
                }
                for p in ev.paths {
                    dirty_paths.insert(p);
                }
                // Drain any immediately queued events before waiting.
                while let Ok(Ok(more)) = rx.try_recv() {
                    if matches!(
                        more.kind,
                        EventKind::Create(_)
                            | EventKind::Modify(_)
                            | EventKind::Remove(_)
                            | EventKind::Any
                    ) {
                        for p in more.paths {
                            dirty_paths.insert(p);
                        }
                    }
                    if dirty_paths.len() >= 2048 {
                        break;
                    }
                }
            }
            Ok(Err(_)) => continue,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
        }

        if dirty_paths.is_empty() || last_flush.elapsed() < Duration::from_millis(80) {
            continue;
        }

        let batch: Vec<PathBuf> = dirty_paths.drain().collect();
        let mut changed = 0u64;

        // Stat every changed path outside the tree lock.
        let updates: Vec<(PathBuf, Option<(Kind, u64)>)> = batch
            .into_iter()
            .filter_map(|abs| {
                let rel = strip_root(root, &abs)?;
                if rel.as_os_str().is_empty() {
                    return None;
                }
                let stat = match fs::symlink_metadata(&abs) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            Some((Kind::File, disk_size(&meta)))
                        } else if meta.is_dir() {
                            Some((Kind::Dir, disk_size(&meta)))
                        } else {
                            Some((Kind::File, disk_size(&meta)))
                        }
                    }
                    Err(_) => None,
                };
                Some((rel, stat))
            })
            .collect();

        if !updates.is_empty()
            && let Ok(mut guard) = tree.write()
        {
            for (rel, stat) in updates {
                match stat {
                    Some((kind, size)) => {
                        if guard.upsert_path(&rel, kind, size) {
                            changed += 1;
                        }
                    }
                    None => {
                        if guard.remove_path(&rel) {
                            changed += 1;
                        }
                    }
                }
            }
        }

        if changed > 0 {
            events.fetch_add(changed, Relaxed);
            wake();
        }
        last_flush = Instant::now();
    }
}

fn strip_root(root: &Path, abs: &Path) -> Option<PathBuf> {
    if let Ok(rel) = abs.strip_prefix(root) {
        return Some(rel.to_path_buf());
    }
    #[cfg(windows)]
    {
        let r = root.to_string_lossy().to_lowercase();
        let a = abs.to_string_lossy().to_lowercase();
        let r = r.trim_end_matches('\\');
        if let Some(rest) = a.strip_prefix(r) {
            let rest = rest.trim_start_matches('\\');
            let skip = abs.to_string_lossy().chars().count() - rest.chars().count();
            let orig: String = abs.to_string_lossy().chars().skip(skip).collect();
            return Some(PathBuf::from(orig));
        }
    }
    None
}

#[cfg(unix)]
fn disk_size(meta: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.blocks() * 512
}

#[cfg(not(unix))]
fn disk_size(meta: &fs::Metadata) -> u64 {
    meta.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_watch_updates_tree_on_create_modify_and_delete() {
        let root = std::env::temp_dir().join(format!("diskitude-rune-watch-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let tree = Arc::new(RwLock::new(LiveTree::new(root.clone())));
        let woken = Arc::new(AtomicU64::new(0));
        let woken_bg = Arc::clone(&woken);
        let watch = LiveWatch::start(
            root.clone(),
            Arc::clone(&tree),
            Arc::new(move || {
                woken_bg.fetch_add(1, Relaxed);
            }),
        )
        .expect("watcher should start");

        // Give OS watcher a moment to arm, then create a file.
        std::thread::sleep(Duration::from_millis(80));
        let file = root.join("live.bin");
        fs::write(&file, vec![42u8; 16 * 1024]).unwrap();

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if tree.read().unwrap().node(LiveTree::ROOT).size >= 16 * 1024 {
                break;
            }
            std::thread::sleep(Duration::from_millis(30));
        }
        assert!(
            tree.read().unwrap().node(LiveTree::ROOT).size >= 16 * 1024,
            "tree should reflect newly created file in real time"
        );
        assert!(woken.load(Relaxed) > 0);
        assert!(watch.event_count() > 0);

        // Delete the file and verify the tree shrinks back to 0.
        fs::remove_file(&file).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if tree.read().unwrap().node(LiveTree::ROOT).size == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(30));
        }
        assert_eq!(tree.read().unwrap().node(LiveTree::ROOT).size, 0);

        drop(watch);
        let _ = fs::remove_dir_all(&root);
    }
}
