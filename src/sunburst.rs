//! Sunburst chart: layout of [`LiveTree`] into rings of sectors, direct triangle-mesh
//! Rune [`Shape`] generation (zero concave earcut spikes), smooth zoom transitions,
//! and polar hit-testing.
//!
//! Angles are in radians, `0` at 12 o'clock, growing clockwise.

use std::collections::HashMap;
use std::f32::consts::TAU;

use rune::{Color, LineCap, Path, Shape};

use crate::colors;
use crate::tree::{LiveTree, NodeId};

/// Rings shown at most around the center.
pub const MAX_RINGS: usize = 8;
/// Sectors narrower than this are merged into one "smaller objects" sector.
const MIN_ANGLE: f64 = 0.004;
/// Size of the center hole relative to the chart radius.
pub const HOLE: f32 = 0.22;
/// Each ring is this much thinner than the previous one.
const RING_DECAY: f32 = 0.90;
/// Arc tessellation step (~1.5 degrees).
const ARC_STEP: f32 = 1.5 * TAU / 360.0;
/// Zoom transition duration in seconds.
const ZOOM_DURATION: f64 = 0.24;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Item {
    Node(NodeId),
    /// Several items of `parent` that are too small to draw on their own.
    Small {
        parent: NodeId,
        count: u32,
        size: u64,
    },
}

#[derive(Clone, Copy, Debug)]
pub struct Sector {
    pub item: Item,
    pub a0: f32,
    pub a1: f32,
    pub color: Color,
}

#[derive(Clone)]
pub struct Layout {
    /// Size of the root: sector colors encode each item's share of it.
    pub total: u64,
    /// Sectors per ring, ordered by angle.
    pub rings: Vec<Vec<Sector>>,
    index: HashMap<NodeId, (usize, usize)>,
}

impl Layout {
    pub fn compute(tree: &LiveTree, root: NodeId) -> Self {
        let total = if tree.is_valid(root) { tree.node(root).size } else { 0 };
        let mut layout = Self { total, rings: Vec::new(), index: HashMap::new() };
        if total > 0 {
            layout.place(tree, root, 0, 0.0, TAU as f64);
        }
        layout
    }

    fn place(&mut self, tree: &LiveTree, node: NodeId, ring: usize, a0: f64, a1: f64) {
        let total = tree.node(node).size;
        if ring >= MAX_RINGS || total == 0 {
            return;
        }
        let scale = (a1 - a0) / total as f64;
        let mut a = a0;
        let (mut small_count, mut small_size) = (0u32, 0u64);

        for child in tree.sorted_children(node) {
            let n = tree.node(child);
            let da = n.size as f64 * scale;
            if da < MIN_ANGLE {
                if n.size > 0 {
                    small_count += 1;
                    small_size = small_size.saturating_add(n.size);
                }
                continue;
            }
            self.push(ring, Item::Node(child), a, a + da, n.size, n.is_dir());
            if n.is_dir() {
                self.place(tree, child, ring + 1, a, a + da);
            }
            a += da;
        }

        if small_count > 0 && a1 - a > 1e-4 {
            let da = small_size as f64 * scale;
            let item = Item::Small { parent: node, count: small_count, size: small_size };
            let end = (a + da.max(MIN_ANGLE / 2.0)).min(a1);
            if end - a > 1e-4 {
                self.push(ring, item, a, end, small_size, false);
            }
        }
    }

    fn push(&mut self, ring: usize, item: Item, a0: f64, a1: f64, size: u64, is_dir: bool) {
        if self.rings.len() <= ring {
            self.rings.resize_with(ring + 1, Vec::new);
        }
        let (a0, a1) = (a0 as f32, a1 as f32);
        let color = match item {
            Item::Node(_) => {
                colors::sector(size as f32 / self.total.max(1) as f32, ring as f32, is_dir)
            }
            Item::Small { .. } => colors::small(),
        };
        if let Item::Node(n) = item {
            self.index.insert(n, (ring, self.rings[ring].len()));
        }
        self.rings[ring].push(Sector { item, a0, a1, color });
    }

    pub fn locate_node(&self, node: NodeId) -> Option<(usize, &Sector)> {
        self.index.get(&node).map(|&(r, i)| (r, &self.rings[r][i]))
    }

    pub fn find(&self, ring: usize, angle: f32) -> Option<&Sector> {
        let sectors = self.rings.get(ring)?;
        let i = sectors.partition_point(|s| s.a1 <= angle);
        sectors.get(i).filter(|s| angle >= s.a0 && angle <= s.a1)
    }
}

/// Smooth zoom animation between two layouts.
pub struct Transition {
    from: Layout,
    started: f64,
    zoom_in: bool,
}

impl Transition {
    pub fn start(from: Layout, now: f64, zoom_in: bool) -> Self {
        Self { from, started: now, zoom_in }
    }

    /// Progress in `0..=1`, or `None` once finished.
    pub fn progress(&self, now: f64) -> Option<f32> {
        let raw = ((now - self.started) / ZOOM_DURATION) as f32;
        if raw >= 1.0 {
            None
        } else {
            let t = raw.clamp(0.0, 1.0);
            Some(1.0 - (1.0 - t).powi(3))
        }
    }
}

/// Chart geometry within a canvas box `(width, height)`.
#[derive(Clone, Copy, Debug)]
pub struct Geometry {
    pub width: f32,
    pub height: f32,
    pub cx: f32,
    pub cy: f32,
    pub radius: f32,
    ring_count: usize,
    edges: [f32; MAX_RINGS + 1],
}

impl Geometry {
    pub fn new(width: f32, height: f32, ring_count: usize) -> Self {
        let cx = width * 0.5;
        let cy = height * 0.5;
        let radius = (width.min(height) * 0.5 - 16.0).max(40.0);
        let visible = ring_count.clamp(4, MAX_RINGS);

        let mut weights = [0.0f32; MAX_RINGS];
        let mut sum = 0.0f32;
        for (i, w) in weights.iter_mut().take(visible).enumerate() {
            let v = RING_DECAY.powi(i as i32);
            *w = v;
            sum += v;
        }
        let span = 1.0 - HOLE;
        let mut edges = [1.0f32; MAX_RINGS + 1];
        edges[0] = HOLE;
        let mut acc = HOLE;
        for i in 0..visible {
            acc += span * (weights[i] / sum);
            edges[i + 1] = acc;
        }

        Self { width, height, cx, cy, radius, ring_count: visible, edges }
    }

    pub fn hole_radius(&self) -> f32 {
        self.radius * HOLE
    }

    /// Inner and outer radii in canvas points for a (possibly fractional) ring index.
    pub fn radii(&self, ring: f32) -> (f32, f32) {
        let edge = |r: f32| {
            let r = r.clamp(0.0, self.ring_count as f32);
            let i = (r.floor() as usize).min(self.ring_count.saturating_sub(1));
            let frac = r - i as f32;
            let a = self.edges[i];
            let b = self.edges[i + 1];
            (a + (b - a) * frac) * self.radius
        };
        (edge(ring), edge(ring + 1.0))
    }

    pub fn point(&self, r: f32, angle: f32) -> [f32; 2] {
        let (sin, cos) = angle.sin_cos();
        [self.cx + r * sin, self.cy - r * cos]
    }

    /// Polar hit test: returns `Some(None)` in center hole, `Some(Some((ring, angle)))` on a ring,
    /// or `None` outside the chart.
    pub fn locate(&self, x: f32, y: f32) -> Option<Option<(usize, f32)>> {
        let dx = x - self.cx;
        let dy = y - self.cy;
        let dist = (dx * dx + dy * dy).sqrt();
        if dist > self.radius {
            return None;
        }
        if dist <= self.hole_radius() {
            return Some(None);
        }
        let norm = dist / self.radius;
        let ring =
            (0..self.ring_count).find(|&i| norm >= self.edges[i] && norm <= self.edges[i + 1])?;
        let angle = dx.atan2(-dy).rem_euclid(TAU);
        Some(Some((ring, angle)))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hit {
    Center,
    Sector(Item),
}

pub fn hit_test(geo: &Geometry, layout: &Layout, x: f32, y: f32) -> Option<Hit> {
    match geo.locate(x, y)? {
        None => Some(Hit::Center),
        Some((ring, angle)) => layout.find(ring, angle).map(|s| Hit::Sector(s.item)),
    }
}

#[derive(Clone, Copy, Debug)]
pub enum ScanIndicator {
    /// Indeterminate spinning arc (parallel directory walk).
    Spin(f32),
    /// Known completion fraction in `0.0..=1.0` (direct NTFS `$MFT` read).
    Progress(f32),
}

/// Builds the full vector [`Shape`] for the sunburst chart at the current frame.
///
/// Every annular sector is emitted directly as strictly convex quads into a single
/// [`Shape::triangles`] mesh — eliminating earcut foldovers and miter spikes on razor-thin
/// slices even when visualizing drives with millions of files.
pub fn build_shape(
    geo: &Geometry,
    layout: &Layout,
    transition: Option<(&Transition, f32)>,
    hovered: Option<Hit>,
    can_go_up: bool,
    scanning: Option<ScanIndicator>,
) -> Shape {
    let mut shape = Shape::new().view_box(geo.width.max(1.0), geo.height.max(1.0));
    let bg = colors::bg();

    if layout.rings.is_empty() {
        let outer = circle_path(geo.cx, geo.cy, geo.radius * 0.85, 72);
        shape = shape.stroke_path(&outer, 1.5, LineCap::Butt, colors::border());
    }

    let mut tri_pts: Vec<[f32; 2]> = Vec::new();
    let mut tri_cols: Vec<Color> = Vec::new();
    let mut thin_slivers: Vec<([f32; 2], [f32; 2], f32, Color)> = Vec::new();
    let mut dividers: Vec<([f32; 2], [f32; 2])> = Vec::new();
    let mut hovered_wedge: Option<(f32, f32, f32, f32)> = None;

    if let Some((tr, t)) = transition {
        let ring_shift = if tr.zoom_in { 1.0 - t } else { -(1.0 - t) };
        for (ring_idx, sectors) in layout.rings.iter().enumerate() {
            for sector in sectors {
                let (r_interp, a0, a1, color) = match sector.item {
                    Item::Node(id) => {
                        if let Some((old_ring, old)) = tr.from.locate_node(id) {
                            let r = old_ring as f32 + (ring_idx as f32 - old_ring as f32) * t;
                            let a0 = old.a0 + (sector.a0 - old.a0) * t;
                            let a1 = old.a1 + (sector.a1 - old.a1) * t;
                            let c = colors::lerp_srgb(old.color, sector.color, t);
                            (r, a0, a1, c)
                        } else {
                            (
                                ring_idx as f32 + ring_shift,
                                sector.a0,
                                sector.a1,
                                sector.color.alpha(t),
                            )
                        }
                    }
                    Item::Small { .. } => (
                        ring_idx as f32 + ring_shift,
                        sector.a0,
                        sector.a1,
                        sector.color.alpha(t),
                    ),
                };
                if r_interp < -0.5 || r_interp >= MAX_RINGS as f32 || a1 - a0 < 1e-4 {
                    continue;
                }
                let (r0, r1) = geo.radii(r_interp.max(0.0));
                if r1 - r0 < 1.5 {
                    continue;
                }
                let ir0 = r0 + 0.45;
                let ir1 = r1 - 0.45;
                let sweep = a1 - a0;
                if sweep * ir0 < 2.0 {
                    let mid = (a0 + a1) * 0.5;
                    let w = (sweep * (ir0 + ir1) * 0.5).clamp(0.75, 2.0);
                    thin_slivers.push((geo.point(ir0, mid), geo.point(ir1, mid), w, color));
                } else {
                    push_wedge_tris(geo, ir0, ir1, a0, a1, color, &mut tri_pts, &mut tri_cols);
                    if sweep * r0 >= 3.0 {
                        dividers.push((geo.point(r0, a0), geo.point(r1, a0)));
                    }
                }
            }
        }
    } else {
        let hovered_item = match hovered {
            Some(Hit::Sector(it)) => Some(it),
            _ => None,
        };

        for (ring_idx, sectors) in layout.rings.iter().enumerate() {
            let (r0, r1) = geo.radii(ring_idx as f32);
            if r1 - r0 < 1.5 {
                continue;
            }
            // Leave a clean 0.5pt radial gap between adjacent rings directly in geometry.
            let ir0 = r0 + 0.5;
            let ir1 = r1 - 0.5;

            for sector in sectors {
                let sweep = sector.a1 - sector.a0;
                if sweep <= 1e-4 {
                    continue;
                }
                let is_hov = hovered_item == Some(sector.item);
                let fill = if is_hov { colors::hovered(sector.color) } else { sector.color };

                // Narrow slivers (< 2 pt wide at inner radius) are rendered as analytical
                // radial line segments (`KIND_SEGMENT`) rather than degenerate high-aspect
                // triangles, preventing f32 half-plane sign-flip artifacts in the triangle shader.
                if sweep * ir0 < 2.0 {
                    let mid = (sector.a0 + sector.a1) * 0.5;
                    let w = (sweep * (ir0 + ir1) * 0.5).clamp(0.75, 2.0);
                    thin_slivers.push((geo.point(ir0, mid), geo.point(ir1, mid), w, fill));
                } else {
                    push_wedge_tris(geo, ir0, ir1, sector.a0, sector.a1, fill, &mut tri_pts, &mut tri_cols);
                    if sweep * r0 >= 3.0 {
                        dividers.push((geo.point(r0, sector.a0), geo.point(r1, sector.a0)));
                        dividers.push((geo.point(r0, sector.a1), geo.point(r1, sector.a1)));
                    }
                }
                if is_hov {
                    hovered_wedge = Some((ir0, ir1, sector.a0, sector.a1));
                }
            }
        }
    }

    if !tri_pts.is_empty() {
        shape = shape.triangles(tri_pts, tri_cols);
    }

    // Razor-thin slivers drawn as exact analytical segments (zero triangle degeneracy).
    for (p0, p1, w, color) in thin_slivers {
        shape = shape.line(p0, p1, w, LineCap::Butt, color);
    }

    // Straight radial divider lines (individual 2-point segments: zero miter joins ever!).
    for (p0, p1) in dividers {
        shape = shape.line(p0, p1, 0.9, LineCap::Butt, bg);
    }

    // Hovered sector highlight: 4 separate open strokes (2 arcs + 2 radials, zero miter spikes).
    if let Some((r0, r1, a0, a1)) = hovered_wedge {
        let hi = Color::WHITE.alpha(0.9);
        let outer_arc = arc_path(geo, r1, a0, a1);
        let inner_arc = arc_path(geo, r0, a0, a1);
        shape = shape
            .stroke_path(&outer_arc, 1.6, LineCap::Round, hi)
            .stroke_path(&inner_arc, 1.6, LineCap::Round, hi)
            .line(geo.point(r0, a0), geo.point(r1, a0), 1.6, LineCap::Round, hi)
            .line(geo.point(r0, a1), geo.point(r1, a1), 1.6, LineCap::Round, hi);
    }

    // Center circle button (click to go up).
    let hole_r = (geo.hole_radius() - 2.0).max(16.0);
    let center_fill = if hovered == Some(Hit::Center) && can_go_up {
        colors::panel_hover()
    } else {
        colors::panel()
    };
    let mut disk_pts = Vec::with_capacity(64 * 3);
    let mut disk_cols = Vec::with_capacity(64);
    push_disk_tris(geo.cx, geo.cy, hole_r, 64, center_fill, &mut disk_pts, &mut disk_cols);
    let center_rim = circle_path(geo.cx, geo.cy, hole_r, 64);
    shape = shape
        .triangles(disk_pts, disk_cols)
        .stroke_path(&center_rim, 1.25, LineCap::Butt, colors::border());

    // Live scanning progress or spinner arc on the rim of the center circle.
    if let Some(ind) = scanning {
        let (a0, a1) = match ind {
            ScanIndicator::Spin(phase) => {
                let start = phase.rem_euclid(TAU);
                (start, start + TAU * 0.28)
            }
            ScanIndicator::Progress(frac) => {
                let sweep = (frac.clamp(0.02, 1.0)) * TAU;
                (0.0, sweep)
            }
        };
        let arc = arc_path(geo, hole_r + 1.0, a0, a1);
        shape = shape.stroke_path(&arc, 2.5, LineCap::Round, colors::accent());
    }

    shape
}

/// Small rainbow gradient bar for the corner legend (`≥30%` .. `≤0.1%`).
pub fn legend_bar(width: f32, height: f32) -> Shape {
    const STOPS: usize = 24;
    let mut shape = Shape::new().view_box(width, height);
    let step = width / STOPS as f32;
    for i in 0..STOPS {
        let t = (i as f32 + 0.5) / STOPS as f32;
        let share = colors::SHARE_RED * (colors::SHARE_VIOLET / colors::SHARE_RED).powf(t);
        let color = colors::sector(share, 0.0, true);
        let x0 = i as f32 * step;
        shape = shape.rect([x0, 0.0, step + 0.5, height], color);
    }
    shape
}

/// Appends strictly convex quad-strip triangles for an annular sector `[r0..r1] x [a0..a1]`.
#[allow(clippy::too_many_arguments)]
fn push_wedge_tris(
    geo: &Geometry,
    r0: f32,
    r1: f32,
    a0: f32,
    a1: f32,
    color: Color,
    pts: &mut Vec<[f32; 2]>,
    cols: &mut Vec<Color>,
) {
    let sweep = (a1 - a0).clamp(0.0, TAU);
    if sweep <= 1e-6 || r1 <= r0 {
        return;
    }
    let max_steps = ((sweep * r0) / 2.0).floor().max(1.0) as usize;
    let steps = ((sweep / ARC_STEP).ceil() as usize).clamp(1, max_steps.min(240));
    pts.reserve(steps * 6);
    cols.reserve(steps * 2);

    let mut prev_in = geo.point(r0, a0);
    let mut prev_out = geo.point(r1, a0);
    for i in 1..=steps {
        let a = a0 + sweep * (i as f32 / steps as f32);
        let cur_in = geo.point(r0, a);
        let cur_out = geo.point(r1, a);

        // Two non-overlapping triangles covering the convex trapezoid (prev_in, prev_out, cur_out, cur_in).
        pts.push(prev_in);
        pts.push(prev_out);
        pts.push(cur_out);
        cols.push(color);

        pts.push(prev_in);
        pts.push(cur_out);
        pts.push(cur_in);
        cols.push(color);

        prev_in = cur_in;
        prev_out = cur_out;
    }
}

fn push_disk_tris(
    cx: f32,
    cy: f32,
    r: f32,
    steps: usize,
    color: Color,
    pts: &mut Vec<[f32; 2]>,
    cols: &mut Vec<Color>,
) {
    let center = [cx, cy];
    let mut prev = [cx + r, cy];
    for i in 1..=steps {
        let a = TAU * (i as f32 / steps as f32);
        let cur = [cx + r * a.cos(), cy + r * a.sin()];
        pts.push(center);
        pts.push(prev);
        pts.push(cur);
        cols.push(color);
        prev = cur;
    }
}

fn circle_path(cx: f32, cy: f32, r: f32, steps: usize) -> Path {
    let mut path = Path::new();
    for i in 0..steps {
        let a = TAU * (i as f32 / steps as f32);
        let p = [cx + r * a.cos(), cy + r * a.sin()];
        if i == 0 {
            path = path.move_to(p);
        } else {
            path = path.line_to(p);
        }
    }
    path.close()
}

fn arc_path(geo: &Geometry, r: f32, a0: f32, a1: f32) -> Path {
    let sweep = (a1 - a0).clamp(0.0, TAU);
    let steps = ((sweep / ARC_STEP).ceil() as usize).clamp(2, 180);
    let mut path = Path::new();
    for i in 0..=steps {
        let a = a0 + sweep * (i as f32 / steps as f32);
        let p = geo.point(r, a);
        if i == 0 {
            path = path.move_to(p);
        } else {
            path = path.line_to(p);
        }
    }
    path
}

/// Shortens `text` to at most `max` characters, keeping both ends.
pub fn ellipsize(text: &str, max: usize) -> String {
    let count = text.chars().count();
    if count <= max {
        return text.to_owned();
    }
    let head = (max.saturating_sub(1)) / 2;
    let tail = max.saturating_sub(1 + head);
    let start: String = text.chars().take(head).collect();
    let end: String = text.chars().skip(count - tail).collect();
    format!("{start}…{end}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tree::tests::sample;

    #[test]
    fn layout_covers_circle_and_hit_tests() {
        let t = sample();
        let l = Layout::compute(&t, LiveTree::ROOT);
        assert_eq!(l.rings.len(), 2);
        assert_eq!(l.rings[0].len(), 3);
        assert_eq!(l.rings[1].len(), 2);

        let geo = Geometry::new(400.0, 400.0, l.rings.len());
        assert_eq!(hit_test(&geo, &l, geo.cx, geo.cy), Some(Hit::Center));

        let (r0, r1) = geo.radii(0.0);
        let p = geo.point((r0 + r1) * 0.5, 0.05);
        let big = t.sorted_children(LiveTree::ROOT)[0];
        assert_eq!(hit_test(&geo, &l, p[0], p[1]), Some(Hit::Sector(Item::Node(big))));
        assert!(hit_test(&geo, &l, 0.0, 0.0).is_none());
    }

    #[test]
    fn thin_sectors_stay_strictly_within_ring_bounds() {
        let geo = Geometry::new(800.0, 800.0, 8);
        let (r0, r1) = geo.radii(6.0);
        let mut pts = Vec::new();
        let mut cols = Vec::new();
        // Stress-test razor-thin 0.004 rad slice (the exact case that spiked with earcut/miter).
        push_wedge_tris(&geo, r0, r1, 0.3, 0.304, colors::small(), &mut pts, &mut cols);
        assert_eq!(pts.len(), 6);
        for [x, y] in pts {
            let d = ((x - geo.cx).powi(2) + (y - geo.cy).powi(2)).sqrt();
            assert!(d >= r0 - 0.01 && d <= r1 + 0.01, "vertex escaped ring: {d} not in [{r0}, {r1}]");
        }
    }
}
