//! OS integration: file manager, default application, quick locations.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(target_os = "macos")]
pub const FILE_MANAGER: &str = "Finder";
#[cfg(windows)]
pub const FILE_MANAGER: &str = "Explorer";
#[cfg(not(any(target_os = "macos", windows)))]
pub const FILE_MANAGER: &str = "File Manager";

/// Shows `path` selected in the system file manager.
pub fn reveal(path: &Path) {
    #[cfg(target_os = "macos")]
    spawn(Command::new("open").arg("-R").arg(path));

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        spawn(Command::new("explorer").raw_arg(format!("/select,\"{}\"", path.display())));
    }

    #[cfg(not(any(target_os = "macos", windows)))]
    {
        // Ask the file manager over D-Bus to select the item, fall back to opening the folder.
        let path = path.to_path_buf();
        std::thread::spawn(move || {
            let uri = file_uri(&path);
            let selected = Command::new("dbus-send")
                .args([
                    "--session",
                    "--print-reply",
                    "--dest=org.freedesktop.FileManager1",
                    "--type=method_call",
                    "/org/freedesktop/FileManager1",
                    "org.freedesktop.FileManager1.ShowItems",
                ])
                .arg(format!("array:string:{uri}"))
                .arg("string:")
                .output()
                .is_ok_and(|out| out.status.success());
            if !selected {
                let dir = if path.is_dir() { path.as_path() } else { path.parent().unwrap_or(&path) };
                let _ = Command::new("xdg-open").arg(dir).status();
            }
        });
    }
}

/// Opens `path` (or a URL) with its default application.
pub fn open(path: impl AsRef<OsStr>) {
    let path = path.as_ref();
    #[cfg(target_os = "macos")]
    spawn(Command::new("open").arg(path));

    #[cfg(windows)]
    spawn(Command::new("explorer").arg(path));

    #[cfg(not(any(target_os = "macos", windows)))]
    spawn(Command::new("xdg-open").arg(path));
}

/// Moves `path` to the system trash / recycle bin.
pub fn move_to_trash(path: &Path) -> Result<(), trash::Error> {
    #[cfg(target_os = "macos")]
    let ctx = {
        // Asking Finder (the default) needs an Automation permission prompt; the file
        // manager API doesn't.
        use trash::macos::{DeleteMethod, TrashContextExtMacos};
        let mut ctx = trash::TrashContext::default();
        ctx.set_delete_method(DeleteMethod::NsFileManager);
        ctx
    };
    #[cfg(not(target_os = "macos"))]
    let ctx = trash::TrashContext::default();
    ctx.delete(path)
}

fn spawn(cmd: &mut Command) {
    // Reap the child in the background so it doesn't linger as a zombie.
    if let Ok(mut child) = cmd.spawn() {
        std::thread::spawn(move || child.wait());
    }
}

#[cfg(not(any(target_os = "macos", windows)))]
fn file_uri(path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    let mut uri = String::from("file://");
    for &b in path.as_os_str().as_bytes() {
        if b.is_ascii_alphanumeric() || b"/-_.~".contains(&b) {
            uri.push(b as char);
        } else {
            uri.push_str(&format!("%{b:02X}"));
        }
    }
    uri
}

pub fn home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    let home = std::env::var_os("USERPROFILE");
    #[cfg(not(windows))]
    let home = std::env::var_os("HOME");
    home.filter(|h| !h.is_empty()).map(PathBuf::from)
}

/// Top-level locations worth offering on the start screen.
pub fn volumes() -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
        const DRIVE_UNKNOWN: u32 = 0;
        const DRIVE_NO_ROOT_DIR: u32 = 1;

        // Ask for the drive letters instead of probing each path: touching a disconnected
        // network drive or an empty card reader can block for seconds.
        // SAFETY: plain Win32 calls; the path passed is NUL-terminated.
        let mask = unsafe { GetLogicalDrives() };
        (0..26u8)
            .filter(|i| mask & (1 << i) != 0)
            .map(|i| PathBuf::from(format!("{}:\\", (b'A' + i) as char)))
            .filter(|p| {
                let wide: Vec<u16> = p.as_os_str().encode_wide().chain(Some(0)).collect();
                let kind = unsafe { GetDriveTypeW(wide.as_ptr()) };
                kind != DRIVE_UNKNOWN && kind != DRIVE_NO_ROOT_DIR
            })
            .collect()
    }
    #[cfg(not(windows))]
    {
        fn subdirs(dir: &Path) -> impl Iterator<Item = PathBuf> {
            std::fs::read_dir(dir)
                .into_iter()
                .flatten()
                .flatten()
                // Skip symlinks such as /Volumes/Macintosh HD -> /.
                .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
                .map(|e| e.path())
        }

        let mut out = vec![PathBuf::from("/")];
        #[cfg(target_os = "macos")]
        out.extend(subdirs(Path::new("/Volumes")));
        #[cfg(not(target_os = "macos"))]
        {
            // Removable drives are mounted at /media/$USER/<disk> or /run/media/$USER/<disk>.
            let user = std::env::var_os("USER").unwrap_or_default();
            for base in ["/media", "/run/media", "/mnt"] {
                for dir in subdirs(Path::new(base)) {
                    if dir.file_name() == Some(user.as_os_str()) {
                        out.extend(subdirs(&dir));
                    } else {
                        out.push(dir);
                    }
                }
            }
        }
        out
    }
}

/// Free and total bytes of the volume holding `path`.
#[cfg(unix)]
#[allow(clippy::useless_conversion)] // statvfs field types differ between platforms
pub fn disk_space(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: `path` is a valid C string and `stat` a properly sized out-parameter.
    let stat = unsafe {
        let mut stat: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(path.as_ptr(), &mut stat) != 0 {
            return None;
        }
        stat
    };
    let block = u64::from(stat.f_frsize);
    Some((u64::from(stat.f_bavail) * block, u64::from(stat.f_blocks) * block))
}

/// Free and total bytes of the volume holding `path`.
#[cfg(windows)]
pub fn disk_space(path: &Path) -> Option<(u64, u64)> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let (mut free, mut total) = (0u64, 0u64);
    // SAFETY: `wide` is NUL-terminated; the out-pointers are valid for the call.
    let ok = unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut free, &mut total, std::ptr::null_mut()) };
    (ok != 0).then_some((free, total))
}

/// Returns the filesystem type name for the volume holding `path` (e.g. `"NTFS"`, `"ReFS"`,
/// `"FAT32"`, `"exFAT"` on Windows), or `None` when unavailable.
pub fn filesystem_name(path: &Path) -> Option<String> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use std::ptr;
        use windows_sys::Win32::Storage::FileSystem::{GetVolumeInformationW, GetVolumePathNameW};

        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut vol_root = vec![0u16; 512];
        // SAFETY: Valid NUL-terminated input and writable UTF-16 output buffer.
        let ok = unsafe { GetVolumePathNameW(wide.as_ptr(), vol_root.as_mut_ptr(), vol_root.len() as u32) };
        if ok == 0 {
            return None;
        }
        let mut fs_buf = [0u16; 64];
        // SAFETY: `vol_root` is NUL-terminated; optional outputs are null.
        let ok = unsafe {
            GetVolumeInformationW(
                vol_root.as_ptr(),
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                fs_buf.as_mut_ptr(),
                fs_buf.len() as u32,
            )
        };
        if ok == 0 {
            return None;
        }
        let len = fs_buf.iter().position(|&c| c == 0).unwrap_or(fs_buf.len());
        let name = String::from_utf16_lossy(&fs_buf[..len]);
        (!name.is_empty()).then_some(name)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        None
    }
}

/// True when `path` is the root of a drive or mounted volume (so total used bytes on the volume
/// are a meaningful progress denominator during a parallel walk).
pub fn is_volume_root(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::path::Component;
        let mut comps = path.components();
        matches!(
            (comps.next(), comps.next(), comps.next()),
            (Some(Component::Prefix(_)), Some(Component::RootDir), None)
        )
    }
    #[cfg(not(windows))]
    {
        if path == Path::new("/") {
            return true;
        }
        use std::os::unix::fs::MetadataExt;
        let (Ok(cur), Some(parent)) = (std::fs::symlink_metadata(path), path.parent()) else {
            return false;
        };
        std::fs::symlink_metadata(parent).is_ok_and(|p| p.dev() != cur.dev())
    }
}

/// True when the current process runs with Administrator privileges (needed on Windows
/// for direct raw NTFS `$MFT` reads).
pub fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        use std::ptr;
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::Security::{
            GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        let mut token: HANDLE = ptr::null_mut();
        // SAFETY: Standard Win32 process token query.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len = 0u32;
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenElevation,
                (&mut elevation as *mut TOKEN_ELEVATION) as *mut _,
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            )
        };
        unsafe { CloseHandle(token) };
        ok != 0 && elevation.TokenIsElevated != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Quotes a single Windows command-line argument following Win32 `CommandLineToArgvW` rules
/// so trailing backslashes (such as `D:\`) never escape the closing quote.
#[cfg(any(windows, test))]
fn quote_win32_arg(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 4);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in raw.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..backslashes * 2 + 1 {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..backslashes * 2 {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Relaunches the current executable (elevated via UAC `runas` when `as_admin`), optionally
/// passing `path` so the new instance opens straight onto the same folder.
pub fn relaunch(path: Option<&Path>, as_admin: bool) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use std::ptr;
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let Ok(exe) = std::env::current_exe() else {
            return false;
        };
        let verb: Vec<u16> = if as_admin { "runas\0" } else { "open\0" }.encode_utf16().collect();
        let file: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
        let params: Option<Vec<u16>> = path.map(|p| {
            let arg = quote_win32_arg(&p.to_string_lossy());
            arg.encode_utf16().chain(Some(0)).collect()
        });
        let params_ptr = params.as_ref().map_or(ptr::null(), |v| v.as_ptr());
        // SAFETY: Valid NUL-terminated UTF-16 strings for ShellExecuteW.
        let res = unsafe {
            ShellExecuteW(
                ptr::null_mut(),
                verb.as_ptr(),
                file.as_ptr(),
                params_ptr,
                ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        (res as isize) > 32
    }
    #[cfg(not(windows))]
    {
        let _ = (path, as_admin);
        false
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn disk_space_of_temp_dir() {
        let (free, total) = super::disk_space(&std::env::temp_dir()).expect("disk space");
        assert!(total > 0);
        assert!(free <= total);
    }

    #[test]
    fn quotes_win32_drive_roots_without_escaping_closing_quote() {
        assert_eq!(super::quote_win32_arg(r"D:\"), r#""D:\\""#);
        assert_eq!(super::quote_win32_arg(r"C:\Program Files\"), r#""C:\Program Files\\""#);
        assert_eq!(super::quote_win32_arg(r"D:\CodeNomad"), r#""D:\CodeNomad""#);
    }
}
