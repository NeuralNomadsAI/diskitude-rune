//! Diskitude-style Rune UI: dark rainbow sunburst, progressive live drawing,
//! direct NTFS `$MFT` acceleration with cross-platform parallel fallback, and live updates.

use std::path::PathBuf;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use rune::file_dialog::FileDialogOptions;
use rune::tok::TextStyle;
use rune::{
    Cursor, Cx, El, Key, KeyEvent, PointerButton, PointerPress, Tx, Waker, canvas, col, el, row,
    text,
};

use crate::colors;
use crate::format;
use crate::platform;
use crate::scan::Scan;
use crate::sunburst::{self, Geometry, Hit, Item, Layout, ScanIndicator, Transition};
use crate::tree::{LiveTree, NodeId};
use crate::updater;
use crate::watch::LiveWatch;

const FONT_TITLE: TextStyle = TextStyle::new(22.0, 600.0);
const FONT_CENTER_SIZE: TextStyle = TextStyle::new(20.0, 600.0);
const FONT_CENTER_NAME: TextStyle = TextStyle::new(13.0, 500.0);
const FONT_CENTER_SUB: TextStyle = TextStyle::new(11.5, 400.0);
const FONT_UI: TextStyle = TextStyle::new(12.5, 500.0);
const FONT_UI_REG: TextStyle = TextStyle::new(12.5, 400.0);
const FONT_SMALL: TextStyle = TextStyle::new(11.5, 400.0);
const FONT_MONO: TextStyle = TextStyle::new(11.5, 400.0).mono();

struct ContextMenu {
    node: NodeId,
    pos: PointerPress,
}

#[derive(Clone)]
struct QuickLocation {
    path: PathBuf,
    label: String,
    disk: Option<(u64, u64)>,
}

enum UpdateState {
    None,
    Available(updater::Update),
    /// Downloaded percentage.
    Installing(u8),
    Installed,
    Failed(String),
}

pub struct AppState {
    initial_path: Option<PathBuf>,
    waker: Option<Waker>,
    quick: Vec<QuickLocation>,
    elevated: bool,
    update: Arc<Mutex<UpdateState>>,
    update_tag: u8,

    /// Live tree currently displayed (populated progressively during scan, then live-watched).
    tree: Option<Arc<RwLock<LiveTree>>>,
    tree_version: u64,
    scan: Option<Scan>,
    watch: Option<LiveWatch>,

    /// Method and duration of the latest completed scan (e.g. `"NTFS MFT"`, `"ReFS"`, `"Native"`).
    last_scan: Option<(String, Duration)>,
    disk: Option<(u64, u64)>,
    error: Option<String>,
    needs_admin: bool,

    /// Currently zoomed folder in `tree`.
    view: NodeId,
    layout: Option<Layout>,
    transition: Option<Transition>,
    clock: f64,

    /// Measured canvas size `(width, height)` in layout points.
    canvas_size: [f32; 2],
    hovered: Option<Hit>,
    menu: Option<ContextMenu>,
}

impl AppState {
    pub fn new(initial_path: Option<PathBuf>) -> Self {
        let mut quick = Vec::new();
        if let Some(home) = platform::home_dir() {
            let label = home
                .file_name()
                .map(|n| format!("Home ({})", n.to_string_lossy()))
                .unwrap_or_else(|| "Home".to_owned());
            let disk = platform::disk_space(&home);
            quick.push(QuickLocation { path: home, label, disk });
        }
        for vol in platform::volumes() {
            let base = vol.to_string_lossy().into_owned();
            let label = match platform::filesystem_name(&vol) {
                Some(fs) => format!("{base} ({fs})"),
                None => base,
            };
            let disk = platform::disk_space(&vol);
            quick.push(QuickLocation { path: vol, label, disk });
        }

        Self {
            initial_path,
            waker: None,
            quick,
            elevated: platform::is_elevated(),
            update: Arc::new(Mutex::new(UpdateState::None)),
            update_tag: 0,
            tree: None,
            tree_version: 0,
            scan: None,
            watch: None,
            last_scan: None,
            disk: None,
            error: None,
            needs_admin: false,
            view: LiveTree::ROOT,
            layout: None,
            transition: None,
            clock: 0.0,
            canvas_size: [1080.0, 688.0],
            hovered: None,
            menu: None,
        }
    }

    pub fn setup(&mut self, waker: Waker) {
        self.waker = Some(waker.clone());
        updater::cleanup();
        let slot = Arc::clone(&self.update);
        std::thread::spawn(move || {
            if let Some(update) = updater::check()
                && let Ok(mut s) = slot.lock()
            {
                *s = UpdateState::Available(update);
                waker();
            }
        });
        if let Some(path) = self.initial_path.take() {
            self.start_scan(path);
        }
    }

    fn start_update(&mut self) {
        let Ok(mut state) = self.update.lock() else { return };
        let UpdateState::Available(update) = std::mem::replace(&mut *state, UpdateState::Installing(0))
        else {
            return;
        };
        drop(state);
        let slot = Arc::clone(&self.update);
        let waker = self.waker.clone();
        std::thread::spawn(move || {
            let report = |percent| {
                if let Ok(mut s) = slot.lock() {
                    *s = UpdateState::Installing(percent);
                }
                if let Some(w) = &waker {
                    w();
                }
            };
            let result = match updater::install(&update, report) {
                Ok(()) => UpdateState::Installed,
                Err(e) => UpdateState::Failed(format!("Update to {} failed: {e}", update.version)),
            };
            if let Ok(mut s) = slot.lock() {
                *s = result;
            }
            if let Some(w) = waker {
                w();
            }
        });
    }

    fn current_root(&self) -> Option<PathBuf> {
        self.tree.as_ref().and_then(|t| t.read().ok()).map(|t| t.root_path().to_path_buf())
    }

    /// Demo scene for headless `--snap` and automated UI tests.
    pub fn load_demo_scene(&mut self) {
        let mut tree = LiveTree::new(PathBuf::from("D:\\Projects"));
        tree.populate_flat([
            (PathBuf::from("CodeNomad/target/release/codenomad.exe"), 420_000_000, false),
            (PathBuf::from("CodeNomad/target/debug/deps.rlib"), 680_000_000, false),
            (PathBuf::from("CodeNomad/packages/ui/node_modules/bundle.js"), 310_000_000, false),
            (PathBuf::from("CodeNomad/packages/server/dist.js"), 145_000_000, false),
            (PathBuf::from("CodeNomad/src/main.rs"), 18_000_000, false),
            (PathBuf::from("Media/4k-capture.mp4"), 1_250_000_000, false),
            (PathBuf::from("Media/renders/scene01.exr"), 490_000_000, false),
            (PathBuf::from("Media/renders/scene02.exr"), 360_000_000, false),
            (PathBuf::from("Media/audio/mix.wav"), 120_000_000, false),
            (PathBuf::from("Models/llama-q4.gguf"), 920_000_000, false),
            (PathBuf::from("Models/whisper-large.bin"), 410_000_000, false),
            (PathBuf::from("Backups/archive-2026.tar.zst"), 540_000_000, false),
            (PathBuf::from("Backups/notes.md"), 2_400_000, false),
            (PathBuf::from("Tools/clangd.exe"), 95_000_000, false),
            (PathBuf::from("Tools/ffmpeg.exe"), 88_000_000, false),
            (PathBuf::from("README.md"), 450_000, false),
        ]);
        self.tree_version = tree.version();
        let layout = Layout::compute(&tree, LiveTree::ROOT);
        self.tree = Some(Arc::new(RwLock::new(tree)));
        self.layout = Some(layout);
        self.view = LiveTree::ROOT;
        self.last_scan = Some(("NTFS MFT".to_owned(), Duration::from_millis(24)));
        self.disk = Some((215_000_000_000, 1_000_000_000_000));
    }

    /// Dense multi-ring scene with hundreds of narrow slices to stress-test sunburst rendering.
    pub fn load_dense_scene(&mut self) {
        let mut tree = LiveTree::new(PathBuf::from("D:\\"));
        let mut items: Vec<(PathBuf, u64, bool)> = Vec::new();
        // Big folders + many deep thin subfolders/files (like a real 7M-file drive).
        items.push((PathBuf::from("Repos/CodeNomad/target/debug/deps/big.rlib"), 95_000_000_000, false));
        items.push((PathBuf::from("Repos/CodeNomad/packages/ui/dist/app.js"), 45_000_000_000, false));
        for i in 0..40u64 {
            items.push((
                PathBuf::from(format!("Repos/CodeNomad/worktrees/wt-{i:02}/src/a/b/c/mod.rs")),
                1_200_000_000 + (i % 7) * 300_000_000,
                false,
            ));
        }
        for i in 0..80u64 {
            items.push((
                PathBuf::from(format!("Cache/npm/pkg-{i:03}/lib/dist/index.js")),
                400_000_000 + (i % 11) * 150_000_000,
                false,
            ));
        }
        for i in 0..120u64 {
            items.push((
                PathBuf::from(format!("Media/clip-{i:03}.mp4")),
                250_000_000 + (i % 9) * 80_000_000,
                false,
            ));
        }
        tree.populate_flat(items);
        self.tree_version = tree.version();
        let layout = Layout::compute(&tree, LiveTree::ROOT);
        self.tree = Some(Arc::new(RwLock::new(tree)));
        self.layout = Some(layout);
        self.view = LiveTree::ROOT;
        self.last_scan = Some(("NTFS MFT".to_owned(), Duration::from_millis(1840)));
        self.disk = Some((215_000_000_000, 1_000_000_000_000));
    }

    pub fn start_scan(&mut self, path: PathBuf) {
        if let Some(prev) = self.scan.take() {
            prev.cancel();
        }
        self.watch = None;
        self.menu = None;
        self.hovered = None;
        self.error = None;
        self.needs_admin = false;
        self.transition = None;
        self.view = LiveTree::ROOT;

        let path = std::path::absolute(&path).unwrap_or(path);
        self.disk = platform::disk_space(&path);

        let wake: Arc<dyn Fn() + Send + Sync> = self
            .waker
            .clone()
            .unwrap_or_else(|| Arc::new(|| {}));
        let scan = Scan::start(path, wake);
        self.tree = Some(Arc::clone(&scan.tree));
        self.tree_version = 0;
        self.layout = None;
        self.rebuild_layout(true);
        self.scan = Some(scan);
    }

    fn cancel_scan(&mut self) {
        if let Some(scan) = self.scan.take() {
            scan.cancel();
        }
    }

    fn open_folder_dialog(&mut self, tx: &mut Tx) {
        let mut opts = FileDialogOptions::new();
        opts.title = "Choose a folder to scan".to_owned();
        if let Some(ref tree) = self.tree
            && let Ok(guard) = tree.read()
        {
            opts.directory = Some(guard.root_path().to_path_buf());
        }
        tx.open_folder::<Self>(opts, |s, res, tx| {
            if let Ok(Some(path)) = res {
                tx.set_title(format!("{} — {}", crate::TITLE, path.display()));
                s.start_scan(path);
            }
        });
    }

    fn zoom_to(&mut self, target: NodeId, now: f64) {
        let Some(ref tree_lock) = self.tree else { return };
        let Ok(tree) = tree_lock.read() else { return };
        if !tree.is_valid(target) || !tree.node(target).is_dir() || target == self.view {
            return;
        }
        let zoom_in = tree.is_within(target, self.view);
        if let Some(old_layout) = self.layout.take() {
            self.transition = Some(Transition::start(old_layout, now, zoom_in));
        }
        self.view = target;
        self.hovered = None;
        self.menu = None;
        self.layout = Some(Layout::compute(&tree, self.view));
    }

    fn go_up(&mut self, now: f64) {
        let parent = self
            .tree
            .as_ref()
            .and_then(|t| t.read().ok())
            .and_then(|t| t.parent(self.view));
        if let Some(p) = parent {
            self.zoom_to(p, now);
        }
    }

    fn trash_node(&mut self, id: NodeId) {
        let path = {
            let Some(ref tree_lock) = self.tree else { return };
            let Ok(tree) = tree_lock.read() else { return };
            if !tree.is_valid(id) || id == LiveTree::ROOT {
                return;
            }
            tree.path(id)
        };
        match platform::move_to_trash(&path) {
            Ok(()) => {
                if let Some(ref tree_lock) = self.tree
                    && let Ok(mut tree) = tree_lock.write()
                {
                    tree.remove(id);
                    if !tree.is_valid(self.view) {
                        self.view = LiveTree::ROOT;
                    }
                }
                self.rebuild_layout(true);
                self.hovered = None;
            }
            Err(e) => {
                self.error = Some(format!("Could not move to Trash: {e}"));
            }
        }
    }

    fn rebuild_layout(&mut self, force: bool) -> bool {
        let Some(ref tree_lock) = self.tree else {
            return false;
        };
        let Ok(tree) = tree_lock.read() else {
            return false;
        };
        let ver = tree.version();
        if !force && ver == self.tree_version && self.layout.is_some() {
            return false;
        }
        if !tree.is_valid(self.view) {
            self.view = LiveTree::ROOT;
        }
        self.tree_version = ver;
        self.layout = Some(Layout::compute(&tree, self.view));
        true
    }

    fn geometry(&self) -> Geometry {
        let rings = self.layout.as_ref().map_or(0, |l| l.rings.len());
        Geometry::new(self.canvas_size[0], self.canvas_size[1], rings)
    }

    pub fn poll(&mut self, t: f64, tx: &mut Tx) -> bool {
        self.clock = t;
        let mut changed = false;

        // 0. Self-update: relaunch once installed, surface failures, redraw on new state.
        let update_tag = match self.update.lock().as_deref() {
            Ok(UpdateState::Installed) => {
                if platform::relaunch(self.current_root().as_deref(), false) {
                    std::process::exit(0);
                }
                4
            }
            Ok(UpdateState::Failed(msg)) => {
                self.error = Some(msg.clone());
                3
            }
            Ok(UpdateState::Installing(p)) => 10 + p,
            Ok(UpdateState::Available(_)) => 1,
            _ => 0,
        };
        if update_tag != self.update_tag {
            self.update_tag = update_tag;
            changed = true;
        }

        // 1. Check if active scan finished.
        let finished = self.scan.as_ref().and_then(Scan::take_finished);
        if let Some(done) = finished {
            let root = self.scan.as_ref().map(|s| s.root.clone());
            self.scan = None;
            changed = true;
            if let Some(err) = done.error {
                self.error = Some(err);
                self.needs_admin = done.needs_admin;
            } else if !done.cancelled {
                self.last_scan = Some((done.method, done.elapsed));
                self.needs_admin = done.needs_admin;
                if let Some(root) = root {
                    tx.set_title(format!("{} — {}", crate::TITLE, root.display()));
                    self.disk = platform::disk_space(&root);
                    if let (Some(tree), Some(waker)) = (self.tree.clone(), self.waker.clone()) {
                        self.watch = LiveWatch::start(root, tree, waker);
                    }
                }
            }
            self.rebuild_layout(true);
        } else if self.scan.is_some() {
            // While scanning progressively, update layout from LiveTree and animate the center spinner.
            self.rebuild_layout(false);
            changed = true;
            tx.wake_at(t + 1.0 / 30.0);
        } else if self.rebuild_layout(false) {
            // Real-time filesystem watch updated LiveTree!
            changed = true;
        }

        // 2. Tick zoom transition animation at 60 FPS until done.
        if let Some(ref tr) = self.transition {
            if tr.progress(t).is_some() {
                tx.wake_at(t + 1.0 / 60.0);
                changed = true;
            } else {
                self.transition = None;
                changed = true;
            }
        }

        changed
    }

    pub fn on_key(&mut self, ev: &KeyEvent, tx: &mut Tx) -> bool {
        match &ev.key {
            Key::Escape => {
                if self.menu.is_some() {
                    self.menu = None;
                    return true;
                }
                if self.scan.is_some() {
                    self.cancel_scan();
                    return true;
                }
                false
            }
            Key::Backspace => {
                self.go_up(tx.clock());
                true
            }
            Key::Left if ev.mods.alt => {
                self.go_up(tx.clock());
                true
            }
            Key::Function(5) | Key::Command('r') => {
                self.rescan();
                true
            }
            Key::Command('o') => {
                self.open_folder_dialog(tx);
                true
            }
            _ => false,
        }
    }

    fn rescan(&mut self) {
        let root = self
            .tree
            .as_ref()
            .and_then(|t| t.read().ok())
            .map(|t| t.root_path().to_path_buf());
        if let Some(root) = root {
            self.start_scan(root);
        }
    }
}

pub fn view(s: &AppState, _cx: &mut Cx<AppState>) -> El {
    let mut root = col()
        .key("root")
        .w_full()
        .h_full()
        .fill(colors::bg())
        .on_drop_files(|s: &mut AppState, paths, tx| {
            if let Some(first) = paths.first() {
                tx.set_title(format!("{} — {}", crate::TITLE, first.display()));
                s.start_scan(first.clone());
            }
        })
        .on_button(|s: &mut AppState, btn, tx| match btn {
            PointerButton::Back => {
                s.go_up(tx.clock());
                true
            }
            _ => false,
        });

    if s.tree.is_none() {
        root = root.child(start_screen(s));
    } else {
        root = root
            .child(top_bar(s))
            .child(el().w_full().h(1.0).fill(colors::border()))
            .child(chart_stage(s))
            .child(el().w_full().h(1.0).fill(colors::border()))
            .child(status_bar(s));
    }

    if let Some(ref menu) = s.menu {
        root = root.child(context_menu_view(s, menu));
    }

    root
}

fn top_bar(s: &AppState) -> El {
    let mut left = row().items_center().gap(6.0).grow(1.0).shrink();

    // Open folder button.
    left = left.child(toolbar_btn("btn-open", "Open…", |s, tx| {
        s.open_folder_dialog(tx);
    }));

    // Home / drives switcher button.
    left = left.child(toolbar_btn("btn-drives", "Drives", |s, _| {
        s.cancel_scan();
        s.watch = None;
        s.tree = None;
        s.layout = None;
        s.hovered = None;
        s.menu = None;
    }));

    // Breadcrumbs.
    if let Some(ref tree_lock) = s.tree
        && let Ok(tree) = tree_lock.read()
    {
        let chain = tree.ancestry(s.view);
        let mut crumbs = row().items_center().gap(2.0).pl(6.0).shrink();
        for (idx, &id) in chain.iter().enumerate() {
            if idx > 0 {
                crumbs = crumbs.child(
                    text("›")
                        .font(FONT_UI_REG)
                        .color(colors::text_weak())
                        .px(2.0),
                );
            }
            let is_last = idx + 1 == chain.len();
            let label = if idx == 0 {
                tree.display_name(id).into_owned()
            } else {
                tree.short_name(id).into_owned()
            };
            let crumb = el()
                .key(format!("crumb-{id}"))
                .h(26.0)
                .px(6.0)
                .center()
                .radius(5.0)
                .hover(colors::panel_hover())
                .cursor(if is_last { Cursor::Default } else { Cursor::Pointer })
                .on_press_tx(move |s: &mut AppState, tx| {
                    s.zoom_to(id, tx.clock());
                })
                .child(
                    text(sunburst::ellipsize(&label, 34))
                        .font(if is_last { FONT_UI } else { FONT_UI_REG })
                        .color(if is_last { colors::text() } else { colors::text_weak() })
                        .single_line(),
                );
            crumbs = crumbs.child(crumb);
        }
        left = left.child(crumbs);
    }

    // Right side: MFT / live badge + refresh/stop (and Admin relaunch only if unelevated dev run).
    let mut right = row().items_center().gap(6.0);

    if let Some(btn) = update_button(s) {
        right = right.child(btn);
    }

    #[cfg(windows)]
    if !s.elevated && s.needs_admin {
        right = right.child(toolbar_btn("btn-mft-admin", "Relaunch as Admin", |s, _| {
            if platform::relaunch(s.current_root().as_deref(), true) {
                std::process::exit(0);
            }
        }));
    }

    if let Some(ref scan) = s.scan {
        let files = scan.progress.files.load(Relaxed);
        let bytes = scan.progress.bytes.load(Relaxed);
        right = right
            .child(
                row()
                    .h(24.0)
                    .px(8.0)
                    .items_center()
                    .gap(6.0)
                    .radius(12.0)
                    .fill(colors::panel())
                    .border(1.0, colors::border())
                    .child(el().size(7.0, 7.0).radius(3.5).fill(colors::accent()))
                    .child(
                        text(format!("{} · {} files", format::bytes(bytes), format::count(files)))
                            .font(FONT_SMALL)
                            .color(colors::text())
                            .single_line(),
                    ),
            )
            .child(toolbar_btn("btn-cancel", "Stop", |s, _| s.cancel_scan()));
    } else {
        if let Some((ref method, elapsed)) = s.last_scan {
            let ms = elapsed.as_millis();
            let dur = if ms < 1000 {
                format!("{ms} ms")
            } else {
                format!("{:.1} s", elapsed.as_secs_f64())
            };
            let live_active = s.watch.is_some();
            let badge_label = if live_active {
                format!("{method} · {dur} · Live")
            } else {
                format!("{method} · {dur}")
            };
            right = right.child(
                row()
                    .h(24.0)
                    .px(8.0)
                    .items_center()
                    .gap(6.0)
                    .radius(12.0)
                    .fill(colors::panel())
                    .border(1.0, colors::border())
                    .child(el().size(7.0, 7.0).radius(3.5).fill(if live_active {
                        colors::live()
                    } else {
                        colors::text_weak()
                    }))
                    .child(
                        text(badge_label)
                            .font(FONT_SMALL)
                            .color(colors::text_weak())
                            .single_line(),
                    ),
            );
        }
        right = right.child(toolbar_btn("btn-refresh", "Refresh", |s, _| {
            s.rescan();
        }));
    }

    row()
        .key("topbar")
        .w_full()
        .h(42.0)
        .px(12.0)
        .items_center()
        .justify_between()
        .gap(8.0)
        .fill(colors::panel())
        .child(left)
        .child(right)
}

/// "Update to x.y.z" while a newer release is available, "Updating…" while it installs.
fn update_button(s: &AppState) -> Option<El> {
    match &*s.update.lock().ok()? {
        UpdateState::Available(u) => Some(toolbar_btn(
            "btn-update",
            format!("Update to {}", u.version),
            |s, _| s.start_update(),
        )),
        UpdateState::Installing(p) => Some(
            text(format!("Downloading {p}%")).font(FONT_SMALL).color(colors::text_weak()).single_line(),
        ),
        UpdateState::Installed => {
            Some(text("Restarting…").font(FONT_SMALL).color(colors::text_weak()).single_line())
        }
        _ => None,
    }
}

fn toolbar_btn(
    key: &'static str,
    label: impl Into<String>,
    on_click: impl Fn(&mut AppState, &mut Tx) + 'static,
) -> El {
    let label: String = label.into();
    el().key(key)
        .role("button")
        .label(label.clone())
        .h(28.0)
        .px(10.0)
        .center()
        .radius(6.0)
        .fill(colors::bg())
        .border(1.0, colors::border())
        .hover(colors::panel_hover())
        .cursor(Cursor::Pointer)
        .on_press_tx(on_click)
        .child(text(label).font(FONT_UI).color(colors::text()).single_line())
}

fn start_screen(s: &AppState) -> El {
    let mut cards = col().w(440.0).gap(8.0);
    for (idx, loc) in s.quick.iter().enumerate() {
        let path = loc.path.clone();
        let mut info = row().w_full().items_center().justify_between().gap(8.0).child(
            text(loc.label.clone())
                .font(FONT_UI)
                .color(colors::text())
                .single_line(),
        );
        let mut used_frac = None;
        if let Some((free, total)) = loc.disk {
            let used = total.saturating_sub(free);
            if total > 0 {
                used_frac = Some((used as f32 / total as f32).clamp(0.0, 1.0));
            }
            info = info.child(
                text(format!("{} free of {}", format::bytes(free), format::bytes(total)))
                    .font(FONT_SMALL)
                    .color(colors::text_weak())
                    .single_line(),
            );
        }

        let mut card = col()
            .key(format!("quick-{idx}"))
            .role("button")
            .label(loc.label.clone())
            .w_full()
            .px(14.0)
            .py(10.0)
            .gap(6.0)
            .radius(8.0)
            .fill(colors::panel())
            .border(1.0, colors::border())
            .hover(colors::panel_hover())
            .cursor(Cursor::Pointer)
            .on_press_tx(move |s: &mut AppState, tx| {
                tx.set_title(format!("{} — {}", crate::TITLE, path.display()));
                s.start_scan(path.clone());
            })
            .child(info);

        if let Some(frac) = used_frac {
            let bar_w = 412.0 * frac;
            let bar_color = if frac > 0.88 { colors::warning() } else { colors::accent() };
            card = card.child(
                el().w_full()
                    .h(4.0)
                    .radius(2.0)
                    .fill(colors::bg())
                    .child(el().w(bar_w).h(4.0).radius(2.0).fill(bar_color)),
            );
        }
        cards = cards.child(card);
    }

    let open_btn = el()
        .key("start-open")
        .role("button")
        .label("Open folder")
        .h(36.0)
        .px(18.0)
        .center()
        .radius(8.0)
        .fill(colors::accent())
        .cursor(Cursor::Pointer)
        .on_press_tx(|s: &mut AppState, tx| s.open_folder_dialog(tx))
        .child(
            text("Open folder…")
                .font(FONT_UI)
                .color(colors::rgb(0x10, 0x13, 0x1c))
                .single_line(),
        );

    let mut actions = row().items_center().gap(10.0).child(open_btn);

    #[cfg(windows)]
    if !s.elevated {
        let admin_btn = el()
            .key("start-mft-admin")
            .role("button")
            .label("Relaunch as Administrator")
            .h(36.0)
            .px(14.0)
            .center()
            .radius(8.0)
            .fill(colors::panel())
            .border(1.0, colors::border())
            .hover(colors::panel_hover())
            .cursor(Cursor::Pointer)
            .on_press(|_: &mut AppState| {
                if platform::relaunch(None, true) {
                    std::process::exit(0);
                }
            })
            .child(
                text("Relaunch as Admin")
                    .font(FONT_UI)
                    .color(colors::text())
                    .single_line(),
            );
        actions = actions.child(admin_btn);
    }

    if let Some(btn) = update_button(s) {
        actions = actions.child(btn);
    }

    let mut content = col()
        .items_center()
        .gap(16.0)
        .child(text(crate::TITLE).font(FONT_TITLE).color(colors::text()))
        .child(
            text("Drop a folder here or pick a location to visualize space in real time")
                .font(FONT_UI_REG)
                .color(colors::text_weak()),
        )
        .child(cards)
        .child(actions);

    if let Some(ref err) = s.error {
        content = content.child(text(err.clone()).font(FONT_SMALL).color(colors::danger()));
    }

    col().key("start-screen").w_full().grow(1.0).center().child(content)
}

fn chart_stage(s: &AppState) -> El {
    let geo = s.geometry();
    let can_go_up = s.view != LiveTree::ROOT;
    let scanning = s.scan.as_ref().map(|scan| {
        let pm = scan.progress.percent_permille.load(Relaxed);
        if pm > 0 {
            ScanIndicator::Progress(pm as f32 / 1000.0)
        } else {
            ScanIndicator::Spin((s.clock as f32) * 3.2)
        }
    });

    let tr = s
        .transition
        .as_ref()
        .and_then(|tr| tr.progress(s.clock).map(|p| (tr, p)));

    let shape = if let Some(ref layout) = s.layout {
        sunburst::build_shape(&geo, layout, tr, s.hovered, can_go_up, scanning)
    } else {
        rune::Shape::new()
    };

    let chart_cursor = match s.hovered {
        Some(Hit::Center) if can_go_up => Cursor::Pointer,
        Some(Hit::Sector(Item::Node(id))) => {
            let is_dir = s
                .tree
                .as_ref()
                .and_then(|t| t.read().ok())
                .is_some_and(|t| t.is_valid(id) && t.node(id).is_dir());
            if is_dir { Cursor::Pointer } else { Cursor::Default }
        }
        _ => Cursor::Default,
    };

    let chart = canvas(shape)
        .key("sunburst-canvas")
        .w_full()
        .h_full()
        .cursor(chart_cursor)
        .on_layout(|s: &mut AppState, rect| {
            if rect[2] > 1.0 && rect[3] > 1.0 {
                s.canvas_size = [rect[2], rect[3]];
            }
        })
        .on_pointer_move_local(|s: &mut AppState, p, _| {
            if p.w > 1.0 && p.h > 1.0 {
                s.canvas_size = [p.w, p.h];
            }
            let geo = s.geometry();
            s.hovered = s.layout.as_ref().and_then(|l| sunburst::hit_test(&geo, l, p.x, p.y));
        })
        .on_hover_change(|s: &mut AppState, over, _| {
            if !over {
                s.hovered = None;
            }
        })
        .on_press_tx(|s: &mut AppState, tx| {
            s.menu = None;
            let Some(p) = tx.press_point() else { return };
            let geo = s.geometry();
            let hit = s.layout.as_ref().and_then(|l| sunburst::hit_test(&geo, l, p.x, p.y));
            match hit {
                Some(Hit::Center) => s.go_up(tx.clock()),
                Some(Hit::Sector(Item::Node(id))) => {
                    let is_dir = s
                        .tree
                        .as_ref()
                        .and_then(|t| t.read().ok())
                        .is_some_and(|t| t.is_valid(id) && t.node(id).is_dir());
                    if is_dir {
                        s.zoom_to(id, tx.clock());
                    }
                }
                _ => {}
            }
        })
        .on_secondary_press_local(|s: &mut AppState, p, _| {
            let geo = s.geometry();
            let hit = s.layout.as_ref().and_then(|l| sunburst::hit_test(&geo, l, p.x, p.y));
            match hit {
                Some(Hit::Sector(Item::Node(id))) => {
                    s.menu = Some(ContextMenu { node: id, pos: p.window() });
                }
                Some(Hit::Center) => {
                    s.menu = Some(ContextMenu { node: s.view, pos: p.window() });
                }
                _ => {
                    s.menu = None;
                }
            }
        });

    // Center readout overlay (centered inside the hole, clickable to go up).
    let (center_title, center_size, center_sub) = center_readout(s);
    let hole_d = (geo.hole_radius() * 1.76).max(96.0);
    let center_overlay = col()
        .key("center-readout")
        .size(hole_d, hole_d * 0.72)
        .center()
        .gap(2.0)
        .selection_enabled(false)
        .cursor(if can_go_up { Cursor::Pointer } else { Cursor::Default })
        .on_hover_change(|s: &mut AppState, over, _| {
            if over {
                s.hovered = Some(Hit::Center);
            } else if s.hovered == Some(Hit::Center) {
                s.hovered = None;
            }
        })
        .on_press_tx(|s: &mut AppState, tx| {
            s.menu = None;
            s.go_up(tx.clock());
        })
        .on_secondary_press(|s: &mut AppState, pos, _| {
            s.menu = Some(ContextMenu { node: s.view, pos });
        })
        .absolute(geo.cx - hole_d * 0.5, geo.cy - hole_d * 0.36)
        .child(
            text(center_size)
                .font(FONT_CENTER_SIZE)
                .color(colors::text())
                .selection_enabled(false)
                .single_line(),
        )
        .child(
            text(sunburst::ellipsize(&center_title, 22))
                .font(FONT_CENTER_NAME)
                .color(colors::text_weak())
                .selection_enabled(false)
                .single_line(),
        )
        .child(
            text(center_sub)
                .font(FONT_CENTER_SUB)
                .color(colors::text_weak())
                .selection_enabled(false)
                .single_line(),
        );

    // Subtle rainbow legend tucked into the bottom-right corner.
    let legend = col()
        .key("legend")
        .gap(4.0)
        .px(10.0)
        .py(8.0)
        .radius(6.0)
        .fill(colors::panel().alpha(0.85))
        .border(1.0, colors::border())
        .pin(None, Some(14.0), Some(14.0), None)
        .child(canvas(sunburst::legend_bar(124.0, 6.0)).size(124.0, 6.0).radius(3.0))
        .child(
            row()
                .w(124.0)
                .justify_between()
                .child(text("≥30%").font(FONT_SMALL).color(colors::text_weak()))
                .child(text("≤0.1%").font(FONT_SMALL).color(colors::text_weak())),
        );

    let mut stage = el()
        .key("chart-stage")
        .w_full()
        .grow(1.0)
        .child(chart)
        .child(center_overlay)
        .child(legend);

    if let Some(ref err) = s.error {
        stage = stage.child(
            row()
                .px(12.0)
                .py(6.0)
                .radius(6.0)
                .fill(colors::panel())
                .border(1.0, colors::danger())
                .pin(Some(12.0), Some(14.0), None, None)
                .child(text(err.clone()).font(FONT_SMALL).color(colors::danger())),
        );
    }

    stage
}

fn center_readout(s: &AppState) -> (String, String, String) {
    let Some(ref tree_lock) = s.tree else {
        return (String::new(), String::new(), String::new());
    };
    let Ok(tree) = tree_lock.read() else {
        return (String::new(), String::new(), String::new());
    };
    if !tree.is_valid(s.view) {
        return (String::new(), String::new(), String::new());
    }

    match s.hovered {
        Some(Hit::Sector(Item::Node(id))) if tree.is_valid(id) => {
            let node = tree.node(id);
            let parent_size = tree.parent(id).map_or(node.size, |p| tree.node(p).size);
            let share = format::percent(node.size, parent_size);
            let sub = if node.is_dir() {
                format!("{share} · {} files", format::count(node.files.into()))
            } else {
                format!("{share} of parent")
            };
            (tree.short_name(id).into_owned(), format::bytes(node.size), sub)
        }
        Some(Hit::Sector(Item::Small { parent, count, size })) => {
            let parent_size = if tree.is_valid(parent) { tree.node(parent).size } else { size };
            (
                format!("{} smaller items", format::count(count.into())),
                format::bytes(size),
                format::percent(size, parent_size),
            )
        }
        _ => {
            let root = tree.node(s.view);
            let (shown_bytes, sub) = if let Some(ref scan) = s.scan {
                let live_bytes = root.size.max(scan.progress.bytes.load(Relaxed));
                let pm = scan.progress.percent_permille.load(Relaxed);
                let label = if pm > 0 {
                    format!("Scanning… {}%", (pm / 10).min(100))
                } else {
                    "Scanning…".to_owned()
                };
                (live_bytes, label)
            } else if s.view != LiveTree::ROOT {
                (root.size, "Click center to go up".to_owned())
            } else {
                (root.size, format!("{} files", format::count(root.files.into())))
            };
            (tree.short_name(s.view).into_owned(), format::bytes(shown_bytes), sub)
        }
    }
}

fn status_bar(s: &AppState) -> El {
    let left_text = if let Some(ref scan) = s.scan {
        let cur = scan
            .progress
            .current
            .lock()
            .ok()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let pm = scan.progress.percent_permille.load(Relaxed);
        if cur.is_empty() {
            format!("Scanning {}…", scan.root.display())
        } else if cur.starts_with("Reading ") || cur.starts_with("Building ") {
            if pm > 0 && pm < 1000 {
                format!("{cur} ({}%)", pm / 10)
            } else {
                cur
            }
        } else {
            format!("Scanning {cur}")
        }
    } else if let Some(ref tree_lock) = s.tree {
        if let Ok(tree) = tree_lock.read() {
            match s.hovered {
                Some(Hit::Sector(Item::Node(id))) if tree.is_valid(id) => {
                    tree.path(id).display().to_string()
                }
                Some(Hit::Sector(Item::Small { parent, count, .. })) if tree.is_valid(parent) => {
                    format!(
                        "{} smaller items in {}",
                        format::count(count.into()),
                        tree.path(parent).display()
                    )
                }
                _ => tree.path(s.view).display().to_string(),
            }
        } else {
            String::new()
        }
    } else {
        String::new()
    };

    let right_text = if let Some((free, total)) = s.disk {
        let live_events = s.watch.as_ref().map_or(0, LiveWatch::event_count);
        if live_events > 0 {
            format!(
                "{} live updates · {} free / {}",
                format::count(live_events),
                format::bytes(free),
                format::bytes(total)
            )
        } else {
            format!("{} free / {}", format::bytes(free), format::bytes(total))
        }
    } else {
        String::new()
    };

    row()
        .key("statusbar")
        .w_full()
        .h(28.0)
        .px(12.0)
        .items_center()
        .justify_between()
        .gap(12.0)
        .fill(colors::panel())
        .child(
            text(left_text)
                .font(FONT_MONO)
                .color(colors::text_weak())
                .truncate_middle()
                .grow(1.0)
                .shrink(),
        )
        .child(
            text(right_text)
                .font(FONT_SMALL)
                .color(colors::text_weak())
                .single_line(),
        )
}

fn menu_item(
    key: &'static str,
    label: String,
    danger: bool,
    f: impl Fn(&mut AppState, &mut Tx) + 'static,
) -> El {
    el().key(key)
        .role("menuitem")
        .w_full()
        .h(28.0)
        .px(10.0)
        .items_center()
        .radius(5.0)
        .hover(colors::panel_hover())
        .cursor(Cursor::Pointer)
        .on_press_tx(move |s: &mut AppState, tx| {
            f(s, tx);
            s.menu = None;
        })
        .child(
            text(label)
                .font(FONT_UI_REG)
                .color(if danger { colors::danger() } else { colors::text() })
                .single_line(),
        )
}

fn context_menu_view(s: &AppState, menu: &ContextMenu) -> El {
    let Some(ref tree_lock) = s.tree else {
        return el();
    };
    let Ok(tree) = tree_lock.read() else {
        return el();
    };
    if !tree.is_valid(menu.node) {
        return el();
    }

    let id = menu.node;
    let node = tree.node(id);
    let is_dir = node.is_dir();
    let title = sunburst::ellipsize(&tree.short_name(id), 28);
    let size_label = format::bytes(node.size);
    let full_path = tree.path(id);
    let can_trash = id != LiveTree::ROOT;

    let menu_x = menu.pos.x.min((s.canvas_size[0] - 228.0).max(8.0)).max(8.0);
    let menu_y = menu.pos.y.min((s.canvas_size[1] - 160.0).max(48.0)).max(48.0);

    let mut box_col = col()
        .key("context-menu")
        .w(220.0)
        .padding(6.0)
        .gap(2.0)
        .radius(8.0)
        .fill(colors::panel())
        .border(1.0, colors::border())
        .absolute(menu_x, menu_y)
        .modal(true, |s: &mut AppState| s.menu = None)
        .child(
            row()
                .w_full()
                .px(8.0)
                .py(4.0)
                .justify_between()
                .gap(8.0)
                .child(text(title).font(FONT_UI).color(colors::text()).single_line())
                .child(text(size_label).font(FONT_SMALL).color(colors::text_weak()).single_line()),
        )
        .child(el().w_full().h(1.0).fill(colors::border()).my(2.0));

    if is_dir && id != s.view {
        box_col = box_col.child(menu_item("menu-zoom", "Zoom in".into(), false, move |s, tx| {
            s.zoom_to(id, tx.clock());
        }));
    }

    let p_reveal = full_path.clone();
    box_col = box_col.child(menu_item(
        "menu-reveal",
        format!("Show in {}", platform::FILE_MANAGER),
        false,
        move |_, tx| {
            if tx.reveal_path(&p_reveal).is_err() {
                platform::reveal(&p_reveal);
            }
        },
    ));

    let p_open = full_path.clone();
    box_col = box_col.child(menu_item("menu-open", "Open".into(), false, move |_, tx| {
        if tx.open_path(&p_open).is_err() {
            platform::open(&p_open);
        }
    }));

    let p_copy = full_path.display().to_string();
    box_col = box_col.child(menu_item("menu-copy", "Copy path".into(), false, move |_, tx| {
        tx.copy(p_copy.clone());
    }));

    if can_trash {
        box_col = box_col
            .child(el().w_full().h(1.0).fill(colors::border()).my(2.0))
            .child(menu_item("menu-trash", "Move to Trash".into(), true, move |s, _| {
                s.trash_node(id);
            }));
    }

    box_col
}

#[cfg(test)]
mod tests {
    use super::*;
    use rune::{Env, Runtime};

    #[test]
    fn demo_scene_renders_and_zooms_on_click() {
        let mut state = AppState::new(None);
        state.load_demo_scene();
        let mut rt = Runtime::new(state, view, (1080.0, 760.0), Env { system_dark: true, scale: 1.0 });
        rt.frame(0.0);

        // Hover and click the biggest sector (just right of 12 o'clock on ring 0: "Media").
        let geo = rt.state.geometry();
        let (r0, r1) = geo.radii(0.0);
        let p = geo.point((r0 + r1) * 0.5, 0.15);
        // Canvas starts at y = 42.0 (below top bar).
        let (wx, wy) = (p[0], 42.0 + p[1]);
        rt.pointer_move(wx, wy);
        rt.frame(0.016);
        assert!(matches!(rt.state.hovered, Some(Hit::Sector(_))));

        rt.pointer_down(wx, wy);
        rt.pointer_up(wx, wy);
        rt.frame(0.032);
        assert_ne!(rt.state.view, LiveTree::ROOT, "clicking a folder sector should zoom in");

        // Clicking center zooms back out to root.
        let (cx, cy) = (geo.cx, 42.0 + geo.cy);
        rt.pointer_down(cx, cy);
        rt.pointer_up(cx, cy);
        rt.frame(0.048);
        assert_eq!(rt.state.view, LiveTree::ROOT, "clicking center should return to parent");
    }
}
