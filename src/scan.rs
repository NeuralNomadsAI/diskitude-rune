//! Background scan controller: direct NTFS `$MFT` when scanning a local NTFS volume with
//! Administrator rights on Windows, with automatic fallback to the cross-platform parallel
//! scanner (`FindFirstFileExW` on ReFS/FAT32/exFAT/network/non-admin Windows, `read_dir` +
//! `st_blocks` on macOS/Linux). Both paths stream live updates into [`LiveTree`].

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use crate::mft::{self, MftError};
use crate::platform;
use crate::tree::LiveTree;
use crate::walk;

/// Live counters shared between the active scanner and the UI.
#[derive(Default)]
pub struct Progress {
    pub files: AtomicU64,
    pub dirs: AtomicU64,
    pub bytes: AtomicU64,
    /// `0` = indeterminate / starting; `1..=1000` = completion in permille.
    pub percent_permille: AtomicU32,
    pub current: Mutex<PathBuf>,
    cancel: AtomicBool,
    last_wake_ms: AtomicU64,
}

impl Progress {
    pub fn cancelled(&self) -> bool {
        self.cancel.load(Relaxed)
    }

    pub fn maybe_wake(&self, started: Instant, wake: &(dyn Fn() + Send + Sync)) {
        let now_ms = started.elapsed().as_millis() as u64;
        let prev = self.last_wake_ms.load(Relaxed);
        if now_ms.saturating_sub(prev) >= 35
            && self
                .last_wake_ms
                .compare_exchange(prev, now_ms, Relaxed, Relaxed)
                .is_ok()
        {
            wake();
        }
    }
}

#[derive(Debug)]
pub struct ScanFinished {
    pub method: String,
    pub elapsed: Duration,
    pub error: Option<String>,
    pub needs_admin: bool,
    pub cancelled: bool,
}

/// An active background scan writing progressive updates and the final tree into `tree`.
pub struct Scan {
    pub root: PathBuf,
    pub tree: Arc<RwLock<LiveTree>>,
    pub progress: Arc<Progress>,
    done: Arc<Mutex<Option<ScanFinished>>>,
}

impl Scan {
    /// Starts scanning `root` on a background thread, picking `$MFT` automatically on
    /// elevated Windows NTFS volumes and the parallel walker everywhere else.
    pub fn start(root: PathBuf, wake: Arc<dyn Fn() + Send + Sync>) -> Self {
        let tree = Arc::new(RwLock::new(LiveTree::new(root.clone())));
        let progress = Arc::new(Progress::default());
        let done = Arc::new(Mutex::new(None));
        let started = Instant::now();

        let root_bg = root.clone();
        let tree_bg = Arc::clone(&tree);
        let progress_bg = Arc::clone(&progress);
        let done_bg = Arc::clone(&done);
        let wake_bg = Arc::clone(&wake);

        std::thread::Builder::new()
            .name("diskitude-scanner".into())
            .spawn(move || {
                let outcome = run_scan(&root_bg, &tree_bg, &progress_bg, started, &*wake_bg);
                if let Ok(mut slot) = done_bg.lock() {
                    *slot = Some(outcome);
                }
                wake_bg();
            })
            .expect("failed to spawn diskitude-scanner thread");

        Self { root, tree, progress, done }
    }

    pub fn cancel(&self) {
        self.progress.cancel.store(true, Relaxed);
    }

    pub fn take_finished(&self) -> Option<ScanFinished> {
        self.done.lock().ok()?.take()
    }
}

fn run_scan(
    root: &Path,
    tree: &Arc<RwLock<LiveTree>>,
    progress: &Progress,
    started: Instant,
    wake: &(dyn Fn() + Send + Sync),
) -> ScanFinished {
    let fs_name = platform::filesystem_name(root);
    let mut needs_admin = false;

    // Fast path: direct NTFS `$MFT` read on local Windows NTFS volumes.
    #[cfg(windows)]
    if fs_name.as_deref().is_some_and(|fs| fs.eq_ignore_ascii_case("NTFS")) {
        match mft::scan_mft(root, tree, progress, started, wake) {
            Ok(()) => {
                return ScanFinished {
                    method: "NTFS MFT".to_owned(),
                    elapsed: started.elapsed(),
                    error: None,
                    needs_admin: false,
                    cancelled: false,
                };
            }
            Err(MftError::Cancelled) => {
                return ScanFinished {
                    method: "NTFS MFT".to_owned(),
                    elapsed: started.elapsed(),
                    error: None,
                    needs_admin: false,
                    cancelled: true,
                };
            }
            Err(MftError::AccessDenied) => {
                needs_admin = true;
                reset_before_fallback(root, tree, progress);
            }
            Err(MftError::Unsupported | MftError::Failed) => {
                reset_before_fallback(root, tree, progress);
            }
        }
    }

    // Universal path: parallel filesystem walk (ReFS, FAT32, exFAT, network, non-admin Windows,
    // macOS, Linux).
    let method = format!("{} walk", fs_name.as_deref().unwrap_or("Native"));
    match walk::scan_parallel(root, tree, progress, started, wake) {
        Ok(()) => ScanFinished {
            method,
            elapsed: started.elapsed(),
            error: None,
            needs_admin,
            cancelled: progress.cancelled(),
        },
        Err(err) => ScanFinished {
            method,
            elapsed: started.elapsed(),
            error: Some(err),
            needs_admin,
            cancelled: false,
        },
    }
}

#[cfg(windows)]
fn reset_before_fallback(root: &Path, tree: &Arc<RwLock<LiveTree>>, progress: &Progress) {
    progress.files.store(0, Relaxed);
    progress.dirs.store(0, Relaxed);
    progress.bytes.store(0, Relaxed);
    progress.percent_permille.store(0, Relaxed);
    if let Ok(mut cur) = progress.current.lock() {
        cur.clear();
    }
    if let Ok(mut guard) = tree.write() {
        guard.replace_from(LiveTree::new(root.to_path_buf()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_falls_back_to_parallel_walk_on_temp_folder() {
        let root = std::env::temp_dir().join(format!("diskitude-rune-scan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("sub/data.bin"), vec![1u8; 2048]).unwrap();

        let scan = Scan::start(root.clone(), Arc::new(|| {}));
        let deadline = Instant::now() + Duration::from_secs(10);
        let finished = loop {
            if let Some(done) = scan.take_finished() {
                break done;
            }
            assert!(Instant::now() < deadline, "scan timed out");
            std::thread::sleep(Duration::from_millis(10));
        };

        assert!(finished.error.is_none(), "unexpected error: {:?}", finished.error);
        assert!(!finished.cancelled);
        assert!(!finished.method.is_empty());
        let tree = scan.tree.read().unwrap();
        assert_eq!(tree.node(LiveTree::ROOT).files, 1);
        assert!(tree.node(LiveTree::ROOT).size >= 2048);

        let _ = std::fs::remove_dir_all(&root);
    }
}
