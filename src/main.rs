#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod app;
mod colors;
mod format;
mod mft;
mod platform;
mod scan;
mod sunburst;
mod tree;
mod updater;
mod walk;
mod watch;

use std::path::PathBuf;

use rune::AppSpec;

pub const TITLE: &str = "diskitude-rune 0.2";

fn initial_cli_path() -> Option<PathBuf> {
    rune::extra_args()
        .iter()
        .find(|arg| !arg.is_empty() && !arg.starts_with('-'))
        .map(PathBuf::from)
}

fn main() {
    let spec = AppSpec {
        min_size: Some((640.0, 480.0)),
        setup: Some(app::AppState::setup),
        poll: Some(app::AppState::poll),
        on_key: Some(app::AppState::on_key),
        scenes: &[
            ("demo", app::AppState::load_demo_scene),
            ("dense", app::AppState::load_dense_scene),
        ],
        ..AppSpec::new(
            TITLE,
            (1080.0, 760.0),
            || app::AppState::new(initial_cli_path()),
            app::view,
        )
    };
    rune::run(spec);
}
