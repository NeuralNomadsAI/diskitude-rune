# diskitude-rune

Fast cross-platform sunburst disk usage visualizer built in Rust with [Rune](https://github.com/anomalyco/rune), inspired by Evan Wallace's original [Diskitude](https://madebyevan.com/diskitude/).

## Features

- **Direct Windows NTFS `$MFT` scanning** with progressive live sunburst rendering
- **Automatic cross-platform parallel scanner** (`FindFirstFileExW` with `FIND_FIRST_EX_LARGE_FETCH` on Windows ReFS, FAT32, exFAT, network shares, and non-elevated drives; `read_dir` + allocated block sizes with hardlink deduplication on macOS and Linux)
- **Real-time filesystem watching** (`ReadDirectoryChangesW` / `FSEvents` / `inotify`) updating sizes automatically
- Smooth zoom transitions, keyboard/pointer navigation, and context menu actions (open, reveal, copy path, move to trash)
- Windows release builds ask administrators for elevation so NTFS drives use `$MFT` immediately; standard users start without a prompt and get the parallel scanner

## Build & Run

Requires Rust `1.99.1` (pinned in `rust-toolchain.toml`).

```powershell
cargo build --release
.\target\release\diskitude-rune.exe
```

## License

MIT

<img width="1082" height="792" alt="image" src="https://github.com/user-attachments/assets/ee770d3a-61eb-4b0d-9066-1e437110252a" />
