//! Live mutable arena tree supporting progressive scanning, bulk MFT ingestion,
//! and incremental real-time filesystem watch updates.

use std::borrow::Cow;
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};

pub type NodeId = u32;
pub const NO_NODE: NodeId = u32::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
}

#[derive(Debug)]
pub struct Node {
    pub name: Box<OsStr>,
    /// Own size on disk (file size, or directory entry's own metadata size).
    pub own_size: u64,
    /// Aggregated bytes on disk, including all active descendants.
    pub size: u64,
    /// Number of active files in this subtree (1 for a file).
    pub files: u32,
    pub parent: NodeId,
    pub children: Vec<NodeId>,
    pub kind: Kind,
    pub removed: bool,
}

impl Node {
    pub fn is_dir(&self) -> bool {
        self.kind == Kind::Dir
    }

    pub fn name_lossy(&self) -> Cow<'_, str> {
        self.name.to_string_lossy()
    }
}

#[derive(Debug)]
pub struct LiveTree {
    root_path: PathBuf,
    nodes: Vec<Node>,
    /// Monotonic counter incremented on every structural or size mutation.
    version: u64,
}

impl LiveTree {
    pub const ROOT: NodeId = 0;

    pub fn new(root_path: PathBuf) -> Self {
        let name: Box<OsStr> = root_path.as_os_str().into();
        let root = Node {
            name,
            own_size: 0,
            size: 0,
            files: 0,
            parent: NO_NODE,
            children: Vec::new(),
            kind: Kind::Dir,
            removed: false,
        };
        Self { root_path, nodes: vec![root], version: 1 }
    }

    pub fn root_path(&self) -> &Path {
        &self.root_path
    }

    pub fn version(&self) -> u64 {
        self.version
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn node(&self, id: NodeId) -> &Node {
        &self.nodes[id as usize]
    }

    pub fn parent(&self, id: NodeId) -> Option<NodeId> {
        let p = self.nodes.get(id as usize)?.parent;
        (p != NO_NODE).then_some(p)
    }

    pub fn is_valid(&self, id: NodeId) -> bool {
        self.nodes.get(id as usize).is_some_and(|n| !n.removed)
    }

    /// Active children sorted largest-first (ties broken by name).
    pub fn sorted_children(&self, id: NodeId) -> Vec<NodeId> {
        let Some(node) = self.nodes.get(id as usize) else {
            return Vec::new();
        };
        let mut ids: Vec<NodeId> = node
            .children
            .iter()
            .copied()
            .filter(|&c| !self.nodes[c as usize].removed)
            .collect();
        ids.sort_unstable_by(|&a, &b| {
            let (na, nb) = (&self.nodes[a as usize], &self.nodes[b as usize]);
            nb.size.cmp(&na.size).then_with(|| na.name.cmp(&nb.name))
        });
        ids
    }

    /// Bulk-populates the tree from flat `(relative_path, size, is_dir)` records (demo scenes & tests).
    /// Much faster than incremental upserts because ancestors are aggregated in a single bottom-up pass.
    pub fn populate_flat(&mut self, items: impl IntoIterator<Item = (PathBuf, u64, bool)>) {
        // Map (parent_id, lowercase_or_exact_name) -> child NodeId for O(1) path stitching.
        let mut dir_index: HashMap<(NodeId, OsString), NodeId> = HashMap::new();

        for (rel, size, is_dir) in items {
            let mut components = rel.components().filter_map(|c| match c {
                Component::Normal(s) => Some(s),
                _ => None,
            });
            let Some(first) = components.next() else {
                continue;
            };
            let mut parts: Vec<&OsStr> = vec![first];
            parts.extend(components);
            let last_idx = parts.len() - 1;

            let mut cur = Self::ROOT;
            for (i, part) in parts.iter().enumerate() {
                let is_leaf = i == last_idx;
                let key_name = lookup_key(part);
                if let Some(&existing) = dir_index.get(&(cur, key_name.clone())) {
                    if is_leaf {
                        let node = &mut self.nodes[existing as usize];
                        if is_dir {
                            node.kind = Kind::Dir;
                        } else {
                            node.own_size = size;
                            node.size = size;
                            node.files = 1;
                        }
                    }
                    cur = existing;
                } else {
                    let kind = if is_leaf && !is_dir { Kind::File } else { Kind::Dir };
                    let own_size = if is_leaf && !is_dir { size } else { 0 };
                    let files = u32::from(kind == Kind::File);
                    let id = self.nodes.len() as NodeId;
                    self.nodes.push(Node {
                        name: (*part).into(),
                        own_size,
                        size: own_size,
                        files,
                        parent: cur,
                        children: Vec::new(),
                        kind,
                        removed: false,
                    });
                    self.nodes[cur as usize].children.push(id);
                    if kind == Kind::Dir || !is_leaf {
                        dir_index.insert((cur, key_name), id);
                    }
                    cur = id;
                }
            }
        }

        self.recompute_totals();
        self.version += 1;
    }

    /// Reserves capacity for `count` children on `parent` during bulk tree construction.
    pub fn reserve_children(&mut self, parent: NodeId, count: usize) {
        self.nodes.reserve(count);
        self.nodes[parent as usize].children.reserve(count);
    }

    /// Appends one child directly under `parent` without updating ancestor totals yet;
    /// caller MUST invoke [`Self::finish_bulk`] after inserting all nodes.
    pub fn push_raw_child(
        &mut self,
        parent: NodeId,
        name: Box<OsStr>,
        kind: Kind,
        own_size: u64,
    ) -> NodeId {
        let id = self.nodes.len() as NodeId;
        let files = u32::from(kind == Kind::File);
        self.nodes.push(Node {
            name,
            own_size,
            size: own_size,
            files,
            parent,
            children: Vec::new(),
            kind,
            removed: false,
        });
        self.nodes[parent as usize].children.push(id);
        id
    }

    /// Sets `own_size` directly during bulk preview construction (before [`Self::finish_bulk`]).
    pub fn set_own_size(&mut self, id: NodeId, own_size: u64) {
        if let Some(n) = self.nodes.get_mut(id as usize) {
            n.own_size = own_size;
        }
    }

    /// Replaces this tree with `other` while advancing `version` monotonically so UI layout
    /// caches always notice the update (used for progressive MFT previews and final swap).
    pub fn replace_from(&mut self, mut other: LiveTree) {
        other.version = self.version.saturating_add(1);
        *self = other;
    }

    /// Aggregates sizes/files across the whole tree and bumps version after bulk insertion.
    pub fn finish_bulk(&mut self) {
        self.recompute_totals();
        self.version += 1;
    }

    /// Inserts a scanned directory's entries under `parent`, propagates their aggregate
    /// byte/file totals once up to `ROOT`, bumps `version`, and returns `(child_id, name)`
    /// for each newly added subdirectory to continue traversal.
    pub fn add_dir_batch(
        &mut self,
        parent: NodeId,
        entries: Vec<(OsString, u64, bool)>,
    ) -> Vec<(NodeId, OsString)> {
        if entries.is_empty() || !self.is_valid(parent) {
            return Vec::new();
        }
        self.nodes.reserve(entries.len());
        self.nodes[parent as usize].children.reserve(entries.len());

        let mut subdirs = Vec::new();
        let mut batch_bytes = 0u64;
        let mut batch_files = 0u32;

        for (name, size, is_dir) in entries {
            let kind = if is_dir { Kind::Dir } else { Kind::File };
            let own_size = if is_dir { 0 } else { size };
            let files = u32::from(!is_dir);
            let id = self.nodes.len() as NodeId;
            if is_dir {
                subdirs.push((id, name.clone()));
            } else {
                batch_bytes = batch_bytes.saturating_add(size);
                batch_files = batch_files.saturating_add(1);
            }
            self.nodes.push(Node {
                name: name.into_boxed_os_str(),
                own_size,
                size: own_size,
                files,
                parent,
                children: Vec::new(),
                kind,
                removed: false,
            });
            self.nodes[parent as usize].children.push(id);
        }

        if batch_bytes > 0 || batch_files > 0 {
            self.add_ancestors(parent, batch_bytes as i128, i64::from(batch_files));
        }
        self.version += 1;
        subdirs
    }

    /// Recomputes `size` and `files` bottom-up from leaves across the entire tree.
    pub fn recompute_totals(&mut self) {
        // First reset every dir to its own_size and 0 files.
        for node in &mut self.nodes {
            if node.removed {
                continue;
            }
            if node.is_dir() {
                node.size = node.own_size;
                node.files = 0;
            } else {
                node.size = node.own_size;
                node.files = 1;
            }
        }
        // Children always have higher indices than their parent when built top-down,
        // so walking in reverse aggregates every subtree in one linear pass!
        for id in (1..self.nodes.len()).rev() {
            let (removed, parent, size, files) = {
                let n = &self.nodes[id];
                (n.removed, n.parent, n.size, n.files)
            };
            if !removed && parent != NO_NODE {
                let p = &mut self.nodes[parent as usize];
                p.size = p.size.saturating_add(size);
                p.files = p.files.saturating_add(files);
            }
        }
    }

    /// Creates or updates a single node at `rel_path` (used by the real-time filesystem watcher).
    /// Returns `true` if anything actually changed.
    pub fn upsert_path(&mut self, rel_path: &Path, kind: Kind, own_size: u64) -> bool {
        let parts: Vec<&OsStr> = rel_path
            .components()
            .filter_map(|c| match c {
                Component::Normal(s) => Some(s),
                _ => None,
            })
            .collect();
        if parts.is_empty() {
            return false;
        }

        let mut cur = Self::ROOT;
        let last_idx = parts.len() - 1;

        for (i, &part) in parts.iter().enumerate() {
            let is_leaf = i == last_idx;
            if let Some(existing) = self.find_child(cur, part) {
                if is_leaf {
                    let node = &mut self.nodes[existing as usize];
                    let was_removed = node.removed;
                    let old_own = if was_removed { 0 } else { node.own_size };
                    let old_files = if was_removed || node.is_dir() { 0 } else { 1 };
                    let new_files = u32::from(kind == Kind::File);

                    if !was_removed && node.kind == kind && old_own == own_size {
                        return false;
                    }

                    node.removed = false;
                    node.kind = kind;
                    node.own_size = own_size;
                    let byte_delta = own_size as i128 - old_own as i128;
                    let file_delta = i64::from(new_files) - i64::from(old_files);
                    self.add_ancestors(existing, byte_delta, file_delta);
                    self.version += 1;
                    return true;
                }
                cur = existing;
            } else {
                let node_kind = if is_leaf { kind } else { Kind::Dir };
                let node_own = if is_leaf { own_size } else { 0 };
                let node_files = u32::from(node_kind == Kind::File);
                let id = self.nodes.len() as NodeId;
                self.nodes.push(Node {
                    name: part.into(),
                    own_size: node_own,
                    size: node_own,
                    files: node_files,
                    parent: cur,
                    children: Vec::new(),
                    kind: node_kind,
                    removed: false,
                });
                self.nodes[cur as usize].children.push(id);
                if node_own > 0 || node_files > 0 {
                    self.add_ancestors(cur, node_own as i128, i64::from(node_files));
                }
                cur = id;
                if is_leaf {
                    self.version += 1;
                    return true;
                }
            }
        }
        false
    }

    /// Removes the node at `rel_path` (used by the real-time watcher). Returns `true` if found.
    pub fn remove_path(&mut self, rel_path: &Path) -> bool {
        let Some(id) = self.find_by_rel_path(rel_path) else {
            return false;
        };
        if id == Self::ROOT {
            return false;
        }
        self.remove(id);
        true
    }

    /// Marks `id` as removed and subtracts its subtree size/files from all ancestors.
    pub fn remove(&mut self, id: NodeId) {
        if id == Self::ROOT || !self.is_valid(id) {
            return;
        }
        let (size, files, parent) = {
            let n = &mut self.nodes[id as usize];
            n.removed = true;
            (n.size, n.files, n.parent)
        };
        if parent != NO_NODE {
            self.add_ancestors(parent, -(size as i128), -(i64::from(files)));
        }
        self.version += 1;
    }

    /// Replaces the subtree under `rel_path` with a freshly scanned node list (e.g. after a
    /// watched directory rename or bulk creation).
    pub fn find_by_rel_path(&self, rel_path: &Path) -> Option<NodeId> {
        let mut cur = Self::ROOT;
        for c in rel_path.components() {
            if let Component::Normal(part) = c {
                cur = self.find_child(cur, part)?;
            }
        }
        Some(cur)
    }

    fn find_child(&self, parent: NodeId, name: &OsStr) -> Option<NodeId> {
        let key = lookup_key(name);
        self.nodes[parent as usize]
            .children
            .iter()
            .copied()
            .find(|&c| !self.nodes[c as usize].removed && lookup_key(&self.nodes[c as usize].name) == key)
    }

    fn add_ancestors(&mut self, start: NodeId, byte_delta: i128, file_delta: i64) {
        let mut cur = start;
        while cur != NO_NODE {
            let n = &mut self.nodes[cur as usize];
            if byte_delta >= 0 {
                n.size = n.size.saturating_add(byte_delta as u64);
            } else {
                n.size = n.size.saturating_sub((-byte_delta) as u64);
            }
            if file_delta >= 0 {
                n.files = n.files.saturating_add(file_delta as u32);
            } else {
                n.files = n.files.saturating_sub((-file_delta) as u32);
            }
            cur = n.parent;
        }
    }

    /// Full path from root to `id`.
    pub fn path(&self, id: NodeId) -> PathBuf {
        let mut chain = Vec::new();
        let mut cur = id;
        while cur != Self::ROOT && cur != NO_NODE {
            chain.push(cur);
            cur = self.nodes[cur as usize].parent;
        }
        let mut path = self.root_path.clone();
        for &n in chain.iter().rev() {
            path.push(&*self.nodes[n as usize].name);
        }
        path
    }

    /// Nodes from `ROOT` down to `id`, inclusive.
    pub fn ancestry(&self, id: NodeId) -> Vec<NodeId> {
        let mut chain = Vec::new();
        let mut cur = id;
        while cur != NO_NODE {
            chain.push(cur);
            cur = self.nodes[cur as usize].parent;
        }
        chain.reverse();
        chain
    }

    /// True when `id` is `ancestor` or a descendant of it.
    pub fn is_within(&self, id: NodeId, ancestor: NodeId) -> bool {
        let mut cur = id;
        while cur != NO_NODE {
            if cur == ancestor {
                return true;
            }
            cur = self.nodes[cur as usize].parent;
        }
        false
    }

    /// Name for display; the root shows its full path.
    pub fn display_name(&self, id: NodeId) -> Cow<'_, str> {
        if id == Self::ROOT {
            self.root_path.to_string_lossy()
        } else {
            self.node(id).name_lossy()
        }
    }

    /// Name without the path: the root is shown by its last component (`C:\` stays `C:\`).
    pub fn short_name(&self, id: NodeId) -> Cow<'_, str> {
        match (id, self.root_path.file_name()) {
            (Self::ROOT, Some(name)) => name.to_string_lossy(),
            _ => self.display_name(id),
        }
    }
}

#[cfg(windows)]
fn lookup_key(name: &OsStr) -> OsString {
    OsString::from(name.to_string_lossy().to_lowercase())
}

#[cfg(not(windows))]
fn lookup_key(name: &OsStr) -> OsString {
    name.to_os_string()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn sample() -> LiveTree {
        let mut t = LiveTree::new(PathBuf::from("/data"));
        t.populate_flat([
            (PathBuf::from("small.txt"), 10, false),
            (PathBuf::from("photos/a.jpg"), 300, false),
            (PathBuf::from("photos/b.jpg"), 200, false),
            (PathBuf::from("empty"), 0, true),
            (PathBuf::from("big.iso"), 1000, false),
        ]);
        t
    }

    #[test]
    fn populate_aggregates_and_sorts() {
        let t = sample();
        assert_eq!(t.len(), 7);
        assert_eq!(t.node(LiveTree::ROOT).size, 1510);
        assert_eq!(t.node(LiveTree::ROOT).files, 4);
        let top: Vec<_> = t
            .sorted_children(LiveTree::ROOT)
            .into_iter()
            .map(|c| t.node(c).name_lossy().into_owned())
            .collect();
        assert_eq!(top, ["big.iso", "photos", "small.txt", "empty"]);
    }

    #[test]
    fn bulk_insert_and_live_upsert_remove() {
        let mut t = LiveTree::new(PathBuf::from("/work"));
        t.push_raw_child(LiveTree::ROOT, OsStr::new("a.bin").into(), Kind::File, 400);
        let sub_id = t.push_raw_child(LiveTree::ROOT, OsStr::new("sub").into(), Kind::Dir, 0);
        t.push_raw_child(sub_id, OsStr::new("x.dat").into(), Kind::File, 600);
        t.finish_bulk();
        assert_eq!(t.node(LiveTree::ROOT).size, 1000);
        assert_eq!(t.node(LiveTree::ROOT).files, 2);

        // Live resize of x.dat: 600 -> 900.
        assert!(t.upsert_path(Path::new("sub/x.dat"), Kind::File, 900));
        assert_eq!(t.node(LiveTree::ROOT).size, 1300);
        assert_eq!(t.node(sub_id).size, 900);

        // Live add of a new file in a new nested folder.
        assert!(t.upsert_path(Path::new("sub/deep/new.txt"), Kind::File, 200));
        assert_eq!(t.node(LiveTree::ROOT).size, 1500);
        assert_eq!(t.node(LiveTree::ROOT).files, 3);

        // Live delete.
        assert!(t.remove_path(Path::new("sub/x.dat")));
        assert_eq!(t.node(LiveTree::ROOT).size, 600);
        assert_eq!(t.node(LiveTree::ROOT).files, 2);
    }
}
