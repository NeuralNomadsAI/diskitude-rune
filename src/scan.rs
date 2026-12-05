//! Background NTFS `$MFT` scan controller streaming live previews into [`LiveTree`].

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use crate::mft::{self, MftError};
use crate::tree::LiveTree;

/// Live counters shared between the MFT scanner and the UI.
#[derive(Default)]
pub struct Progress {
    pub files: AtomicU64,
    pub dirs: AtomicU64,
    pub bytes: AtomicU64,
    /// `0` = starting; `1..=1000` = completion in permille.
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
    pub elapsed: Duration,
    pub error: Option<String>,
    pub needs_admin: bool,
    pub cancelled: bool,
}

/// An active background MFT scan writing progressive previews and the final tree into `tree`.
pub struct Scan {
    pub root: PathBuf,
    pub tree: Arc<RwLock<LiveTree>>,
    pub progress: Arc<Progress>,
    done: Arc<Mutex<Option<ScanFinished>>>,
}

impl Scan {
    /// Starts scanning `root` via direct NTFS `$MFT` read on a background thread.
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
            .name("mft-scanner".into())
            .spawn(move || {
                let outcome = run_mft_scan(&root_bg, &tree_bg, &progress_bg, started, &*wake_bg);
                if let Ok(mut slot) = done_bg.lock() {
                    *slot = Some(outcome);
                }
                wake_bg();
            })
            .expect("failed to spawn mft-scanner thread");

        Self { root, tree, progress, done }
    }

    pub fn cancel(&self) {
        self.progress.cancel.store(true, Relaxed);
    }

    pub fn take_finished(&self) -> Option<ScanFinished> {
        self.done.lock().ok()?.take()
    }
}

fn run_mft_scan(
    root: &Path,
    tree: &Arc<RwLock<LiveTree>>,
    progress: &Progress,
    started: Instant,
    wake: &(dyn Fn() + Send + Sync),
) -> ScanFinished {
    match mft::scan_mft(root, tree, progress, started, wake) {
        Ok(()) => ScanFinished {
            elapsed: started.elapsed(),
            error: None,
            needs_admin: false,
            cancelled: false,
        },
        Err(MftError::Cancelled) => ScanFinished {
            elapsed: started.elapsed(),
            error: None,
            needs_admin: false,
            cancelled: true,
        },
        Err(MftError::AccessDenied) => ScanFinished {
            elapsed: started.elapsed(),
            error: Some(format!(
                "Administrator rights required to read NTFS $MFT on {}",
                root.display()
            )),
            needs_admin: true,
            cancelled: false,
        },
        Err(MftError::Unsupported) => ScanFinished {
            elapsed: started.elapsed(),
            error: Some(format!("{} is not on a local NTFS volume", root.display())),
            needs_admin: false,
            cancelled: false,
        },
        Err(MftError::Failed) => ScanFinished {
            elapsed: started.elapsed(),
            error: Some(format!("Could not read NTFS $MFT for {}", root.display())),
            needs_admin: false,
            cancelled: false,
        },
    }
}
