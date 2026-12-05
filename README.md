# diskitude-rune

Fast NTFS `$MFT` sunburst disk usage visualizer built in Rust with [Rune](https://github.com/anomalyco/rune), inspired by Evan Wallace's original 10 KB [Diskitude](https://madebyevan.com/diskitude/).

## Features

- Direct Windows NTFS `$MFT` scanning with progressive live sunburst rendering
- Real-time filesystem watching (`ReadDirectoryChangesW`) updating sizes automatically
- Smooth zoom transitions, keyboard/pointer navigation, and context menu actions (open, reveal, copy path, move to trash)
- Automatic UAC elevation manifest in release builds for direct `$MFT` access

## Build & Run

Requires Rust `1.99.1` (pinned in `rust-toolchain.toml`).

```powershell
cargo build --release
.\target\release\diskitude-rune.exe C:\
```

## License

MIT
