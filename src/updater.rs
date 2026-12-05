//! Self-update from the latest GitHub release: check in the background, download the new
//! `diskitude-rune.exe` next to the running one, swap the files and relaunch.
//!
//! Windows lets a running executable be renamed, so the swap is: current → `.old.exe`,
//! downloaded `.new.exe` → current name. The leftover `.old.exe` is deleted on next start.
//! HTTP goes through the system `curl` (shipped with Windows 10+, macOS and Linux) to avoid
//! linking a TLS stack into the binary.

use std::path::{Path, PathBuf};
use std::process::Command;

const LATEST_URL: &str = "https://api.github.com/repos/NeuralNomadsAI/diskitude-rune/releases/latest";
/// Only Windows ships a prebuilt binary for now.
const ASSET: &str = "diskitude-rune.exe";

#[derive(Clone, Debug, PartialEq)]
pub struct Update {
    pub version: String,
    pub url: String,
    pub size: u64,
}

/// Returns the newer release, if any. `None` on any network or parse problem: a failed
/// check must never bother the user.
pub fn check() -> Option<Update> {
    if !cfg!(windows) {
        return None;
    }
    let out = curl()
        .args(["-fsSL", "--max-time", "15", "-H", "Accept: application/vnd.github+json"])
        .arg(LATEST_URL)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_latest(&out.stdout, env!("CARGO_PKG_VERSION"))
}

fn parse_latest(json: &[u8], current: &str) -> Option<Update> {
    let v: serde_json::Value = serde_json::from_slice(json).ok()?;
    let tag = v["tag_name"].as_str()?;
    let version = tag.trim_start_matches('v').to_owned();
    if !is_newer(&version, current) {
        return None;
    }
    let asset = v["assets"].as_array()?.iter().find(|a| a["name"].as_str() == Some(ASSET))?;
    Some(Update {
        version,
        url: asset["browser_download_url"].as_str()?.to_owned(),
        size: asset["size"].as_u64()?,
    })
}

fn is_newer(candidate: &str, current: &str) -> bool {
    let parse = |s: &str| s.split('.').map(|p| p.parse::<u64>().unwrap_or(0)).collect::<Vec<_>>();
    parse(candidate) > parse(current)
}

/// Downloads `update` and swaps it in place of the running executable, reporting the
/// downloaded percentage to `progress`.
pub fn install(update: &Update, progress: impl Fn(u8)) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    replace_exe(&exe, &update.url, update.size, progress)
}

fn replace_exe(exe: &Path, url: &str, size: u64, progress: impl Fn(u8)) -> Result<(), String> {
    let new = exe.with_extension("new.exe");
    let old = old_path(exe);
    let _ = std::fs::remove_file(&new);

    let mut child = curl()
        .args(["-fsSL", "--max-time", "600", "-o"])
        .arg(&new)
        .arg(url)
        .spawn()
        .map_err(|e| format!("Cannot run curl: {e}"))?;
    // curl writes the file as it arrives: its length is the progress.
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            break status;
        }
        let done = std::fs::metadata(&new).map_or(0, |m| m.len());
        progress((done.saturating_mul(100) / size.max(1)).min(100) as u8);
        std::thread::sleep(std::time::Duration::from_millis(150));
    };
    if !status.success() {
        let _ = std::fs::remove_file(&new);
        return Err("Download failed".to_owned());
    }
    // Refuse a truncated or non-executable download before touching the running binary.
    let bytes = std::fs::read(&new).map_err(|e| e.to_string())?;
    if bytes.len() as u64 != size || !bytes.starts_with(b"MZ") {
        let _ = std::fs::remove_file(&new);
        return Err("Downloaded file is incomplete".to_owned());
    }

    let _ = std::fs::remove_file(&old);
    std::fs::rename(exe, &old).map_err(|e| format!("Cannot move the current version: {e}"))?;
    if let Err(e) = std::fs::rename(&new, exe) {
        let _ = std::fs::rename(&old, exe);
        return Err(format!("Cannot install the new version: {e}"));
    }
    Ok(())
}

fn old_path(exe: &Path) -> PathBuf {
    exe.with_extension("old.exe")
}

/// Deletes the previous version left behind by the last update.
pub fn cleanup() {
    if let Ok(exe) = std::env::current_exe() {
        let _ = std::fs::remove_file(old_path(&exe));
    }
}

fn curl() -> Command {
    let mut cmd = Command::new("curl");
    cmd.args(["-A", concat!("diskitude-rune/", env!("CARGO_PKG_VERSION"))]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_versions_numerically() {
        assert!(is_newer("0.2.0", "0.1.0"));
        assert!(is_newer("0.10.0", "0.9.3"));
        assert!(!is_newer("0.1.0", "0.1.0"));
        assert!(!is_newer("0.0.9", "0.1.0"));
    }

    #[test]
    fn picks_the_exe_asset_of_a_newer_release() {
        let json = br#"{"tag_name":"v0.3.0","assets":[
            {"name":"SHA256SUMS.txt","browser_download_url":"https://x/s","size":10},
            {"name":"diskitude-rune.exe","browser_download_url":"https://x/e","size":42}]}"#;
        let update = parse_latest(json, "0.2.0").unwrap();
        assert_eq!(update, Update { version: "0.3.0".into(), url: "https://x/e".into(), size: 42 });
        assert!(parse_latest(json, "0.3.0").is_none());
    }

    #[test]
    fn swaps_the_executable_and_keeps_the_old_one_aside() {
        let dir = std::env::temp_dir().join(format!("diskitude-rune-upd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("app.exe");
        let src = dir.join("release.bin");
        std::fs::write(&exe, b"MZold").unwrap();
        std::fs::write(&src, b"MZnew-version").unwrap();
        let url = format!("file:///{}", src.display().to_string().replace('\\', "/"));

        assert!(replace_exe(&exe, &url, 3, |_| {}).is_err(), "size mismatch must be refused");
        assert_eq!(std::fs::read(&exe).unwrap(), b"MZold");

        replace_exe(&exe, &url, 13, |_| {}).unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), b"MZnew-version");
        assert_eq!(std::fs::read(old_path(&exe)).unwrap(), b"MZold");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
