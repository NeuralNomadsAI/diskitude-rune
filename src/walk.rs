//! Multi-threaded progressive filesystem scanner used on ReFS, FAT32, exFAT, network shares,
//! non-elevated Windows volumes, macOS, and Linux.
//!
//! Uses `FindFirstFileExW` with `FindExInfoBasic` + `FIND_FIRST_EX_LARGE_FETCH` on Windows
//! and `read_dir` + allocated block sizes (`st_blocks`) with hardlink deduplication on Unix.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::Instant;

use crate::platform;
use crate::scan::Progress;
use crate::tree::{LiveTree, NodeId};

#[cfg(unix)]
use std::collections::HashSet;

struct WorkQueue {
    pending: VecDeque<(NodeId, PathBuf)>,
    active: usize,
}

#[cfg(unix)]
struct UnixCtx {
    root_dev: u64,
    #[cfg(target_os = "macos")]
    data_dev: Option<u64>,
    seen_inodes: Mutex<HashSet<(u64, u64)>>,
}

/// Scans `root` concurrently and streams each visited directory into `tree` so the UI
/// draws the sunburst progressively in real time.
pub fn scan_parallel(
    root: &Path,
    tree: &Arc<RwLock<LiveTree>>,
    progress: &Progress,
    started: Instant,
    wake: &(dyn Fn() + Send + Sync),
) -> Result<(), String> {
    // Verify `root` is readable before spawning workers so invalid paths surface a clear error.
    let meta = std::fs::metadata(root)
        .map_err(|e| format!("Cannot read {}: {e}", root.display()))?;
    if !meta.is_dir() {
        return Err(format!("{} is not a directory", root.display()));
    }

    #[cfg(unix)]
    let unix_ctx = {
        use std::os::unix::fs::MetadataExt;
        let root_dev = meta.dev();
        #[cfg(target_os = "macos")]
        let data_dev = (root == Path::new("/"))
            .then(|| std::fs::symlink_metadata("/System/Volumes/Data").ok().map(|m| m.dev()))
            .flatten();
        UnixCtx {
            root_dev,
            #[cfg(target_os = "macos")]
            data_dev,
            seen_inodes: Mutex::new(HashSet::new()),
        }
    };

    // Estimate denominator only when scanning a full volume root so sub-folder scans use the
    // indeterminate spinner rather than showing a misleading fraction of the whole disk.
    let volume_used = platform::is_volume_root(root)
        .then(|| platform::disk_space(root))
        .flatten()
        .map(|(free, total)| total.saturating_sub(free))
        .filter(|&used| used > 0);

    let queue = Mutex::new(WorkQueue {
        pending: VecDeque::from([(LiveTree::ROOT, root.to_path_buf())]),
        active: 0,
    });
    let cv = Condvar::new();
    let workers = std::thread::available_parallelism()
        .map(|n| n.get().clamp(4, 16))
        .unwrap_or(8);

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    let item = {
                        let mut q = queue.lock().unwrap();
                        loop {
                            if progress.cancelled() {
                                q.pending.clear();
                                cv.notify_all();
                                return;
                            }
                            if let Some(next) = q.pending.pop_front() {
                                q.active += 1;
                                break next;
                            }
                            if q.active == 0 {
                                cv.notify_all();
                                return;
                            }
                            q = cv.wait(q).unwrap();
                        }
                    };

                    let (parent_id, dir_path) = item;
                    let entries = {
                        #[cfg(windows)]
                        {
                            read_dir_win32(&dir_path)
                        }
                        #[cfg(unix)]
                        {
                            read_dir_unix(&dir_path, &unix_ctx)
                        }
                    };

                    let mut batch_files = 0u64;
                    let mut batch_bytes = 0u64;
                    for &(_, size, is_dir) in &entries {
                        if !is_dir {
                            batch_files += 1;
                            batch_bytes = batch_bytes.saturating_add(size);
                        }
                    }

                    let subdirs = if !entries.is_empty() && !progress.cancelled() {
                        if let Ok(mut guard) = tree.write() {
                            guard.add_dir_batch(parent_id, entries)
                        } else {
                            Vec::new()
                        }
                    } else {
                        Vec::new()
                    };

                    progress.dirs.fetch_add(1, Relaxed);
                    if batch_files > 0 {
                        progress.files.fetch_add(batch_files, Relaxed);
                    }
                    let total_bytes = if batch_bytes > 0 {
                        progress.bytes.fetch_add(batch_bytes, Relaxed) + batch_bytes
                    } else {
                        progress.bytes.load(Relaxed)
                    };
                    if let Some(used) = volume_used {
                        let permille = ((total_bytes.saturating_mul(1000)) / used).clamp(1, 990) as u32;
                        progress.percent_permille.store(permille, Relaxed);
                    }
                    if let Ok(mut cur) = progress.current.try_lock() {
                        *cur = dir_path.clone();
                    }
                    progress.maybe_wake(started, wake);

                    {
                        let mut q = queue.lock().unwrap();
                        q.active -= 1;
                        if !progress.cancelled() {
                            for (child_id, name) in subdirs {
                                q.pending.push_back((child_id, dir_path.join(name)));
                            }
                        }
                        if !q.pending.is_empty() || q.active == 0 {
                            cv.notify_all();
                        }
                    }
                }
            });
        }
    });

    if !progress.cancelled() {
        progress.percent_permille.store(1000, Relaxed);
    }
    Ok(())
}

/// Fast Win32 directory enumeration using `FindFirstFileExW` with `FindExInfoBasic` and
/// `FIND_FIRST_EX_LARGE_FETCH`. Works uniformly on ReFS, FAT32, exFAT, NTFS, and SMB shares.
#[cfg(windows)]
fn read_dir_win32(dir: &Path) -> Vec<(OsString, u64, bool)> {
    use std::os::windows::ffi::OsStringExt;
    use std::ptr;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FIND_FIRST_EX_LARGE_FETCH,
        FindClose, FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW, FindNextFileW,
        WIN32_FIND_DATAW,
    };

    let pattern = make_win32_search_pattern(dir);
    let mut data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
    // SAFETY: `pattern` is NUL-terminated UTF-16; `data` is a valid out-parameter.
    let handle = unsafe {
        FindFirstFileExW(
            pattern.as_ptr(),
            FindExInfoBasic,
            (&mut data as *mut WIN32_FIND_DATAW).cast(),
            FindExSearchNameMatch,
            ptr::null(),
            FIND_FIRST_EX_LARGE_FETCH,
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Vec::new();
    }

    let mut out = Vec::new();
    loop {
        let len = data
            .cFileName
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(data.cFileName.len());
        let name_slice = &data.cFileName[..len];
        let is_dot = name_slice == [b'.' as u16] || name_slice == [b'.' as u16, b'.' as u16];
        let attrs = data.dwFileAttributes;
        // Skip `.`, `..`, and reparse points (symlinks, junctions, cloud mount points).
        if !is_dot && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0 {
            let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
            let size = if is_dir {
                0
            } else {
                (u64::from(data.nFileSizeHigh) << 32) | u64::from(data.nFileSizeLow)
            };
            out.push((OsString::from_wide(name_slice), size, is_dir));
        }

        // SAFETY: `handle` is a valid find handle and `data` is writable.
        if unsafe { FindNextFileW(handle, &mut data) } == 0 {
            break;
        }
    }

    // SAFETY: `handle` was returned by `FindFirstFileExW` and is closed once here.
    unsafe { FindClose(handle) };
    out
}

/// Builds a NUL-terminated UTF-16 `<dir>\*` search pattern, applying the `\\?\` extended-length
/// prefix when paths grow long so deep trees never hit Windows `MAX_PATH`.
#[cfg(windows)]
fn make_win32_search_pattern(dir: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    let raw: Vec<u16> = dir.as_os_str().encode_wide().collect();
    let has_extended = raw.starts_with(&[b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16]);
    let is_unc = !has_extended && raw.starts_with(&[b'\\' as u16, b'\\' as u16]);
    let mut wide = Vec::with_capacity(raw.len() + 10);

    if !has_extended && raw.len() >= 230 {
        if is_unc {
            for ch in r"\\?\UNC\".encode_utf16() {
                wide.push(ch);
            }
            wide.extend_from_slice(&raw[2..]);
        } else {
            for ch in r"\\?\".encode_utf16() {
                wide.push(ch);
            }
            wide.extend_from_slice(&raw);
        }
    } else {
        wide.extend_from_slice(&raw);
    }

    if !matches!(wide.last().copied(), Some(c) if c == b'\\' as u16 || c == b'/' as u16) {
        wide.push(b'\\' as u16);
    }
    wide.push(b'*' as u16);
    wide.push(0);
    wide
}

#[cfg(unix)]
fn read_dir_unix(dir: &Path, ctx: &UnixCtx) -> Vec<(OsString, u64, bool)> {
    use std::os::unix::fs::MetadataExt;
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in rd.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let dev = meta.dev();
        let on_root_fs = dev == ctx.root_dev || {
            #[cfg(target_os = "macos")]
            {
                ctx.data_dev == Some(dev)
            }
            #[cfg(not(target_os = "macos"))]
            {
                false
            }
        };
        if !on_root_fs {
            continue;
        }

        if ft.is_dir() {
            out.push((entry.file_name(), 0, true));
        } else if ft.is_file() {
            let mut size = meta.blocks().saturating_mul(512);
            if size == 0 {
                size = meta.len();
            }
            if meta.nlink() > 1
                && let Ok(mut seen) = ctx.seen_inodes.lock()
                && !seen.insert((dev, meta.ino()))
            {
                size = 0;
            }
            out.push((entry.file_name(), size, false));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parallel_walk_scans_nested_directory_tree() {
        let root = std::env::temp_dir().join(format!("diskitude-rune-walk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("alpha/sub")).unwrap();
        std::fs::create_dir_all(root.join("beta")).unwrap();
        std::fs::write(root.join("alpha/sub/big.bin"), vec![0u8; 4096]).unwrap();
        std::fs::write(root.join("beta/small.txt"), b"hello world").unwrap();

        let tree = Arc::new(RwLock::new(LiveTree::new(root.clone())));
        let progress = Progress::default();
        scan_parallel(&root, &tree, &progress, Instant::now(), &|| {}).expect("walk");

        let guard = tree.read().unwrap();
        assert_eq!(guard.node(LiveTree::ROOT).files, 2);
        assert!(guard.node(LiveTree::ROOT).size >= 4096 + 11);
        assert_eq!(progress.files.load(Relaxed), 2);
        assert_eq!(progress.percent_permille.load(Relaxed), 1000);

        let _ = std::fs::remove_dir_all(&root);
    }
}
