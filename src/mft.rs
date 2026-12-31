//! Direct NTFS Master File Table (`$MFT`) scanner for Windows (WizTree-grade speed).
//!
//! Reads `$MFT` extents in order, several multi-megabyte chunks at a time, directly from `\\.\X:`,
//! parsing file names, parent references, and exact `$DATA` sizes without per-file OS
//! syscalls. Requires Administrator privileges; returns [`MftError::AccessDenied`] when
//! unprivileged so the caller can fall back and offer optional UAC elevation.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MftError {
    /// Volume is not a local NTFS drive or path is unsupported.
    Unsupported,
    /// Opening the raw volume requires Administrator privileges.
    AccessDenied,
    /// Scan was cancelled by the user.
    Cancelled,
    /// I/O or format error; caller should fall back to standard scanning.
    Failed,
}

/// Core NTFS MFT binary structures and pure-Rust parsers (compiled on all targets so unit
/// tests verify record fixups, data runs, namespaces, extension records, and sub-root filtering).
mod parser {
    use std::ffi::OsStr;
    use std::path::{Component, Path};

    use crate::tree::{Kind, LiveTree, NodeId};

    pub const MFT_ROOT_RECORD: usize = 5;
    pub const FLAG_VALID: u8 = 0x01;
    pub const FLAG_DIR: u8 = 0x02;
    pub const FLAG_WIN32_NAME: u8 = 0x04;
    pub const NO_PARENT: u32 = u32::MAX;

    const ATTR_ATTRIBUTE_LIST: u32 = 0x20;
    const ATTR_FILE_NAME: u32 = 0x30;
    pub const ATTR_DATA: u32 = 0x80;
    pub const ATTR_BITMAP: u32 = 0xB0;
    const ATTR_END: u32 = 0xFFFF_FFFF;

    /// Flat, cache-friendly MFT record table indexed directly by MFT record number.
    pub struct MftTable {
        pub parent: Vec<u32>,
        pub size: Vec<u64>,
        pub flags: Vec<u8>,
        pub name_off: Vec<u32>,
        pub name_len: Vec<u16>,
        pub name_buf: Vec<u8>,
    }

    impl MftTable {
        pub fn with_capacity(records: usize) -> Self {
            Self {
                parent: vec![NO_PARENT; records],
                size: vec![0; records],
                flags: vec![0; records],
                name_off: vec![0; records],
                name_len: vec![0; records],
                name_buf: Vec::with_capacity(records.saturating_mul(20).min(256 * 1024 * 1024)),
            }
        }

        pub fn ensure_len(&mut self, idx: usize) {
            if idx >= self.parent.len() {
                let new_len = (idx + 1).next_power_of_two().min(idx + 65_536);
                self.parent.resize(new_len, NO_PARENT);
                self.size.resize(new_len, 0);
                self.flags.resize(new_len, 0);
                self.name_off.resize(new_len, 0);
                self.name_len.resize(new_len, 0);
            }
        }

        pub fn name_of(&self, idx: usize) -> &str {
            let off = self.name_off[idx] as usize;
            let len = self.name_len[idx] as usize;
            if off + len <= self.name_buf.len() {
                std::str::from_utf8(&self.name_buf[off..off + len]).unwrap_or("")
            } else {
                ""
            }
        }

        fn set_name_utf16_le(&mut self, idx: usize, raw_utf16: &[u8], is_win32: bool) {
            let start = self.name_buf.len();
            if start > u32::MAX as usize {
                return;
            }
            // Fast path: 99% of NTFS file names are pure ASCII; decode directly with zero heap allocs.
            let pairs = raw_utf16.as_chunks::<2>().0;
            let mut ascii = true;
            for &[lo, hi] in pairs {
                if hi != 0 || lo >= 0x80 {
                    ascii = false;
                    break;
                }
            }
            if ascii {
                self.name_buf.reserve(pairs.len());
                for &[lo, _] in pairs {
                    self.name_buf.push(lo);
                }
            } else {
                let iter = pairs.iter().map(|&[lo, hi]| u16::from_le_bytes([lo, hi]));
                let mut utf8 = [0u8; 4];
                for res in char::decode_utf16(iter) {
                    let ch = res.unwrap_or(char::REPLACEMENT_CHARACTER);
                    self.name_buf.extend_from_slice(ch.encode_utf8(&mut utf8).as_bytes());
                }
            }
            let len = (self.name_buf.len() - start).min(u16::MAX as usize);
            self.name_buf.truncate(start + len);
            self.name_off[idx] = start as u32;
            self.name_len[idx] = len as u16;
            if is_win32 {
                self.flags[idx] |= FLAG_WIN32_NAME;
            }
        }

        /// Parses one raw MFT record buffer in place (applying USA fixup) and updates this table.
        /// Returns `(is_file, is_dir, bytes_added)` for live progress counters.
        pub fn parse_record(&mut self, rec_idx: usize, buf: &mut [u8]) -> (u64, u64, u64) {
            if buf.len() < 48 || &buf[0..4] != b"FILE" {
                return (0, 0, 0);
            }
            if !apply_fixup(buf) {
                return (0, 0, 0);
            }

            let rec_flags = u16::from_le_bytes([buf[0x16], buf[0x17]]);
            if (rec_flags & 0x0001) == 0 {
                return (0, 0, 0); // unused / deleted
            }
            let is_dir = (rec_flags & 0x0002) != 0;
            let first_attr = u16::from_le_bytes([buf[0x14], buf[0x15]]) as usize;
            let base_ref = read_u64(buf, 0x20) & 0x0000_FFFF_FFFF_FFFF;
            let target = if base_ref == 0 { rec_idx } else { base_ref as usize };

            self.ensure_len(target);
            if base_ref == 0 {
                self.flags[target] |= FLAG_VALID;
                if is_dir {
                    self.flags[target] |= FLAG_DIR;
                }
            }

            let mut off = first_attr;
            let mut added_bytes = 0u64;

            while off + 8 <= buf.len() {
                let attr_type = read_u32(buf, off);
                if attr_type == ATTR_END {
                    break;
                }
                let attr_len = read_u32(buf, off + 4) as usize;
                if attr_len < 16 || off + attr_len > buf.len() {
                    break;
                }
                let non_resident = buf[off + 8];
                let name_len = buf[off + 9];

                match attr_type {
                    ATTR_FILE_NAME if non_resident == 0 && off + 24 <= buf.len() => {
                        let content_off =
                            off + u16::from_le_bytes([buf[off + 20], buf[off + 21]]) as usize;
                        let content_len = read_u32(buf, off + 16) as usize;
                        if content_off + 0x42 <= off + attr_len
                            && content_off + content_len <= off + attr_len
                        {
                            let parent_rec =
                                (read_u64(buf, content_off) & 0x0000_FFFF_FFFF_FFFF) as u32;
                            let fn_chars = buf[content_off + 0x40] as usize;
                            let namespace = buf[content_off + 0x41];
                            let is_dos_only = namespace == 2;
                            let name_start = content_off + 0x42;
                            let name_end = name_start + fn_chars * 2;
                            if name_end <= off + attr_len {
                                let has_win32 = (self.flags[target] & FLAG_WIN32_NAME) != 0;
                                let has_any = self.name_len[target] != 0;
                                // Prefer Win32/Win32+DOS/POSIX over DOS 8.3; never overwrite
                                // an already-recorded Win32 name (keeps hardlinks counted once).
                                if !has_any || (!has_win32 && !is_dos_only) {
                                    self.parent[target] = parent_rec;
                                    self.set_name_utf16_le(
                                        target,
                                        &buf[name_start..name_end],
                                        !is_dos_only,
                                    );
                                }
                            }
                        }
                    }
                    ATTR_DATA if name_len == 0 && (self.flags[target] & FLAG_DIR) == 0 => {
                        if non_resident == 0 {
                            if off + 20 <= buf.len() {
                                let sz = u32::from_le_bytes([
                                    buf[off + 16],
                                    buf[off + 17],
                                    buf[off + 18],
                                    buf[off + 19],
                                ]) as u64;
                                if sz > self.size[target] {
                                    added_bytes = sz - self.size[target];
                                    self.size[target] = sz;
                                }
                            }
                        } else if off + 56 <= buf.len() {
                            let start_vcn = read_u64(buf, off + 16);
                            if start_vcn == 0 {
                                let attr_flags =
                                    u16::from_le_bytes([buf[off + 12], buf[off + 13]]);
                                let real_size = read_u64(buf, off + 48);
                                let sz = if (attr_flags & 0x8001) != 0 && off + 72 <= off + attr_len
                                {
                                    let compressed = read_u64(buf, off + 64);
                                    compressed.min(real_size)
                                } else {
                                    real_size
                                };
                                if sz > self.size[target] {
                                    added_bytes = sz - self.size[target];
                                    self.size[target] = sz;
                                }
                            }
                        }
                    }
                    _ => {}
                }

                off += attr_len;
            }

            if base_ref == 0 {
                if is_dir {
                    (0, 1, 0)
                } else {
                    (1, 0, added_bytes)
                }
            } else {
                (0, 0, added_bytes)
            }
        }

        /// Resolves `rel_components` under the NTFS root (record 5) to its MFT record number.
        pub fn resolve_subroot(&self, rel_path: &Path) -> Option<usize> {
            let mut cur = MFT_ROOT_RECORD;
            for comp in rel_path.components() {
                let Component::Normal(part) = comp else {
                    continue;
                };
                let target_lower = part.to_string_lossy().to_lowercase();
                let mut found = None;
                for (idx, &p) in self.parent.iter().enumerate() {
                    if p as usize == cur
                        && idx != cur
                        && (self.flags[idx] & FLAG_VALID) != 0
                        && (self.flags[idx] & FLAG_DIR) != 0
                        && self.name_of(idx).to_lowercase() == target_lower
                    {
                        found = Some(idx);
                        break;
                    }
                }
                cur = found?;
            }
            Some(cur)
        }

        /// Builds a lightweight top-rings preview [`LiveTree`] from records `0..scanned_end`
        /// so the sunburst draws progressively while `$MFT` is still streaming off disk.
        ///
        /// Keeps only visible sectors (`>= total / 2500`, matching `MIN_ANGLE`), so building
        /// the preview tree takes ~10 ms even on multi-million-file volumes.
        pub fn build_preview_tree(
            &self,
            mft_root: usize,
            scanned_end: usize,
            root_path: std::path::PathBuf,
            acc_size: &mut Vec<u64>,
        ) -> Option<LiveTree> {
            let n = scanned_end.min(self.parent.len());
            if mft_root >= n || (self.flags[mft_root] & FLAG_VALID) == 0 {
                return None;
            }

            acc_size.clear();
            acc_size.resize(n, 0);

            // Pass 1: propagate scanned file sizes up to `mft_root`.
            for idx in 0..n {
                if (self.flags[idx] & FLAG_VALID) == 0
                    || (self.flags[idx] & FLAG_DIR) != 0
                    || (idx < 24 && idx != MFT_ROOT_RECORD)
                {
                    continue;
                }
                let sz = self.size[idx];
                if sz == 0 {
                    continue;
                }
                let mut cur = self.parent[idx] as usize;
                for _ in 0..48 {
                    if cur >= n || (self.flags[cur] & FLAG_VALID) == 0 {
                        break;
                    }
                    acc_size[cur] = acc_size[cur].saturating_add(sz);
                    if cur == mft_root {
                        break;
                    }
                    let next = self.parent[cur] as usize;
                    if next == cur {
                        break;
                    }
                    cur = next;
                }
            }

            let total = acc_size[mft_root];
            if total == 0 {
                return None;
            }

            // Pass 2: collect only entries big enough to be visible on the sunburst.
            let min_sz = (total / 2500).max(1);
            let mut by_parent: std::collections::HashMap<usize, Vec<usize>> =
                std::collections::HashMap::new();

            for (idx, &dir_sz) in acc_size.iter().enumerate().take(n) {
                if idx == mft_root
                    || (self.flags[idx] & FLAG_VALID) == 0
                    || (idx < 24 && idx != MFT_ROOT_RECORD)
                {
                    continue;
                }
                let is_dir = (self.flags[idx] & FLAG_DIR) != 0;
                let sz = if is_dir { dir_sz } else { self.size[idx] };
                if sz < min_sz {
                    continue;
                }
                let p = self.parent[idx] as usize;
                if p < n && p != idx && (self.flags[p] & FLAG_VALID) != 0 {
                    by_parent.entry(p).or_default().push(idx);
                }
            }

            let mut preview = LiveTree::new(root_path);
            let mut queue: Vec<(usize, NodeId, usize)> = Vec::with_capacity(2048);
            queue.push((mft_root, LiveTree::ROOT, 0));
            let mut head = 0usize;

            while head < queue.len() {
                let (mft_parent, tree_parent, depth) = queue[head];
                head += 1;
                if depth >= crate::sunburst::MAX_RINGS {
                    // Preserve exact subtree size on depth-capped directories.
                    preview.set_own_size(tree_parent, acc_size[mft_parent]);
                    continue;
                }

                let mut kept_sum = 0u64;
                if let Some(children) = by_parent.get(&mft_parent) {
                    preview.reserve_children(tree_parent, children.len());
                    for &c in children {
                        let is_dir = (self.flags[c] & FLAG_DIR) != 0;
                        let sz = if is_dir { acc_size[c] } else { self.size[c] };
                        kept_sum = kept_sum.saturating_add(sz);
                        let kind = if is_dir { Kind::Dir } else { Kind::File };
                        let name: Box<OsStr> = OsStr::new(self.name_of(c)).into();
                        let child_node =
                            preview.push_raw_child(tree_parent, name, kind, if is_dir { 0 } else { sz });
                        if is_dir {
                            queue.push((c, child_node, depth + 1));
                        }
                    }
                }
                // Keep pruned tiny items counted in parent total so sector proportions match live.
                let rem = acc_size[mft_parent].saturating_sub(kept_sum);
                if rem > 0 {
                    preview.set_own_size(tree_parent, rem);
                }
            }

            preview.finish_bulk();
            Some(preview)
        }

        /// Materializes the subtree rooted at `mft_root` directly into `tree` in a single
        /// cache-friendly BFS pass and aggregates all folder totals bottom-up.
        pub fn write_into_tree(&self, mft_root: usize, tree: &mut LiveTree) -> (u64, u64, u64) {
            let n = self.parent.len();

            // Build CSR (compressed sparse row) child lists for all valid records in O(N).
            let mut counts = vec![0u32; n];
            for idx in 0..n {
                if (self.flags[idx] & FLAG_VALID) == 0 || (idx < 24 && idx != MFT_ROOT_RECORD) {
                    continue;
                }
                let p = self.parent[idx] as usize;
                if p < n && p != idx && (self.flags[p] & FLAG_VALID) != 0 {
                    counts[p] = counts[p].saturating_add(1);
                }
            }

            let mut offsets = vec![0u32; n + 1];
            let mut total_edges = 0u32;
            for i in 0..n {
                offsets[i] = total_edges;
                total_edges = total_edges.saturating_add(counts[i]);
            }
            offsets[n] = total_edges;

            let mut children = vec![0u32; total_edges as usize];
            let mut cursor = offsets[..n].to_vec();
            for idx in 0..n {
                if (self.flags[idx] & FLAG_VALID) == 0 || (idx < 24 && idx != MFT_ROOT_RECORD) {
                    continue;
                }
                let p = self.parent[idx] as usize;
                if p < n && p != idx && (self.flags[p] & FLAG_VALID) != 0 {
                    let pos = cursor[p] as usize;
                    children[pos] = idx as u32;
                    cursor[p] += 1;
                }
            }

            // BFS from `mft_root`, pushing nodes into `tree`.
            let mut queue: Vec<(usize, NodeId)> = Vec::with_capacity(65_536);
            queue.push((mft_root, LiveTree::ROOT));
            let mut head = 0usize;
            let (mut file_count, mut dir_count) = (0u64, 0u64);

            while head < queue.len() {
                let (mft_parent, tree_parent) = queue[head];
                head += 1;

                let start = offsets[mft_parent] as usize;
                let end = offsets[mft_parent + 1] as usize;
                if start == end {
                    continue;
                }

                tree.reserve_children(tree_parent, end - start);
                for &child_mft in &children[start..end] {
                    let c = child_mft as usize;
                    let is_dir = (self.flags[c] & FLAG_DIR) != 0;
                    let kind = if is_dir { Kind::Dir } else { Kind::File };
                    let sz = if is_dir { 0 } else { self.size[c] };
                    let name: Box<OsStr> = OsStr::new(self.name_of(c)).into();
                    let child_node = tree.push_raw_child(tree_parent, name, kind, sz);
                    if is_dir {
                        dir_count += 1;
                        queue.push((c, child_node));
                    } else {
                        file_count += 1;
                    }
                }
            }

            tree.finish_bulk();
            let total_bytes = tree.node(LiveTree::ROOT).size;
            (file_count, dir_count, total_bytes)
        }
    }

    /// Restores NTFS Update Sequence Array (USA) fixups at the end of each 512-byte sector.
    pub fn apply_fixup(buf: &mut [u8]) -> bool {
        if buf.len() < 8 {
            return false;
        }
        let usa_off = u16::from_le_bytes([buf[4], buf[5]]) as usize;
        let usa_count = u16::from_le_bytes([buf[6], buf[7]]) as usize;
        if usa_count < 1 || usa_off + usa_count * 2 > buf.len() {
            return false;
        }
        let usn = [buf[usa_off], buf[usa_off + 1]];
        for i in 1..usa_count {
            let sector_end = i * 512;
            if sector_end > buf.len() {
                return false;
            }
            if buf[sector_end - 2] != usn[0] || buf[sector_end - 1] != usn[1] {
                return false;
            }
            buf[sector_end - 2] = buf[usa_off + i * 2];
            buf[sector_end - 1] = buf[usa_off + i * 2 + 1];
        }
        true
    }

    /// Extracts `(start_vcn, Vec<(lcn, clusters)>)` for every non-resident unnamed attribute of
    /// type `want` in an already-fixed-up MFT record (used for `$MFT` Record #0 and its extensions).
    pub fn extract_runs(buf: &[u8], want: u32) -> Vec<(u64, Vec<(u64, u64)>)> {
        let mut out = Vec::new();
        if buf.len() < 48 || &buf[0..4] != b"FILE" {
            return out;
        }
        let mut off = u16::from_le_bytes([buf[0x14], buf[0x15]]) as usize;
        while off + 8 <= buf.len() {
            let attr_type = read_u32(buf, off);
            if attr_type == ATTR_END {
                break;
            }
            let attr_len = read_u32(buf, off + 4) as usize;
            if attr_len < 16 || off + attr_len > buf.len() {
                break;
            }
            let non_resident = buf[off + 8];
            let name_len = buf[off + 9];
            if attr_type == want && non_resident != 0 && name_len == 0 && off + 34 <= buf.len()
            {
                let start_vcn = read_u64(buf, off + 16);
                let run_off = off + u16::from_le_bytes([buf[off + 32], buf[off + 33]]) as usize;
                if run_off < off + attr_len {
                    let runs = decode_data_runs(&buf[run_off..off + attr_len]);
                    out.push((start_vcn, runs));
                }
            }
            off += attr_len;
        }
        out
    }

    /// Where Record #0 keeps its `$ATTRIBUTE_LIST` (`0x20`), present when `$MFT` is fragmented.
    #[derive(Debug, PartialEq)]
    pub enum AttrList {
        Inline(Vec<u8>),
        /// Outgrew the record: `(lcn, clusters)` extents and the length in bytes.
        OnDisk(Vec<(u64, u64)>, usize),
    }

    pub fn extract_attr_list(buf: &[u8]) -> Option<AttrList> {
        if buf.len() < 48 || &buf[0..4] != b"FILE" {
            return None;
        }
        let mut off = u16::from_le_bytes([buf[0x14], buf[0x15]]) as usize;
        while off + 24 <= buf.len() {
            let attr_type = read_u32(buf, off);
            let attr_len = read_u32(buf, off + 4) as usize;
            if attr_type == ATTR_END || attr_len < 24 || off + attr_len > buf.len() {
                return None;
            }
            if attr_type == ATTR_ATTRIBUTE_LIST {
                let attr = &buf[off..off + attr_len];
                let u16_at = |at: usize| u16::from_le_bytes([attr[at], attr[at + 1]]) as usize;
                if attr[8] == 0 {
                    let start = u16_at(20);
                    let end = start.saturating_add(read_u32(attr, 16) as usize).min(attr_len);
                    return attr.get(start..end).map(|list| AttrList::Inline(list.to_vec()));
                }
                if attr_len < 56 {
                    return None;
                }
                let runs = decode_data_runs(attr.get(u16_at(32)..)?);
                return Some(AttrList::OnDisk(runs, read_u64(attr, 48) as usize));
            }
            off += attr_len;
        }
        None
    }

    /// Unique record numbers named by the content of an `$ATTRIBUTE_LIST`, other than Record #0.
    pub fn attr_list_records(list: &[u8]) -> Vec<u64> {
        let mut out = Vec::new();
        let mut cur = 0usize;
        while cur + 26 <= list.len() {
            let entry_len = u16::from_le_bytes([list[cur + 4], list[cur + 5]]) as usize;
            if entry_len < 26 || cur + entry_len > list.len() {
                break;
            }
            let rec_ref = read_u64(list, cur + 16) & 0x0000_FFFF_FFFF_FFFF;
            if rec_ref != 0 && !out.contains(&rec_ref) {
                out.push(rec_ref);
            }
            cur += entry_len;
        }
        out
    }

    /// One read of the table: where, how many bytes, and the number of the first record there.
    #[derive(Clone, Copy, Debug, PartialEq)]
    pub struct Piece {
        pub offset: u64,
        pub bytes: usize,
        pub first_record: usize,
    }

    /// Largest [`Piece`].
    pub const PIECE_BYTES: u64 = 2 << 20;

    /// Cuts the table into reads, leaving out stretches where `used` (one bit per record) is empty.
    /// `None` when `runs` do not cover all `total` records: a partial result would pass for a
    /// complete one.
    pub fn plan_pieces(
        runs: &[(u64, u64)],
        cluster_size: u64,
        record_size: u64,
        total: usize,
        used: &[u8],
    ) -> Option<Vec<Piece>> {
        let mut out = Vec::new();
        let mut record = 0usize;
        for &(lcn, clusters) in runs {
            let start = lcn.checked_mul(cluster_size)?;
            let len = clusters.checked_mul(cluster_size)?;
            let mut at = 0u64;
            while at < len && record < total {
                let bytes = (len - at).min(PIECE_BYTES);
                let count = (bytes / record_size) as usize;
                let map = record / 8..(record + count).div_ceil(8);
                if used.get(map).is_none_or(|bits| bits.iter().any(|&b| b != 0)) {
                    out.push(Piece { offset: start + at, bytes: bytes as usize, first_record: record });
                }
                at += bytes;
                record += count;
            }
        }
        (record >= total).then_some(out)
    }

    /// Decodes NTFS variable-length runlist bytes into `(lcn, cluster_count)` extents.
    pub fn decode_data_runs(bytes: &[u8]) -> Vec<(u64, u64)> {
        let mut runs = Vec::new();
        let mut i = 0usize;
        let mut cur_lcn: i64 = 0;

        while i < bytes.len() {
            let hdr = bytes[i];
            if hdr == 0 {
                break;
            }
            i += 1;
            let len_sz = (hdr & 0x0F) as usize;
            let off_sz = ((hdr >> 4) & 0x0F) as usize;
            if len_sz == 0 || len_sz > 8 || off_sz > 8 || i + len_sz + off_sz > bytes.len() {
                break;
            }

            let mut run_len = 0u64;
            for b in 0..len_sz {
                run_len |= (bytes[i + b] as u64) << (b * 8);
            }
            i += len_sz;

            if off_sz == 0 {
                // Sparse run; skip.
                continue;
            }
            let mut raw_off = 0i64;
            for b in 0..off_sz {
                raw_off |= (bytes[i + b] as i64) << (b * 8);
            }
            // Sign-extend from `off_sz * 8` bits.
            let shift = (8 - off_sz) * 8;
            let signed_off = (raw_off << shift) >> shift;
            i += off_sz;

            cur_lcn = cur_lcn.wrapping_add(signed_off);
            if cur_lcn >= 0 && run_len > 0 {
                runs.push((cur_lcn as u64, run_len));
            }
        }
        runs
    }

    fn read_u32(buf: &[u8], off: usize) -> u32 {
        u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
    }

    fn read_u64(buf: &[u8], off: usize) -> u64 {
        u64::from_le_bytes([
            buf[off],
            buf[off + 1],
            buf[off + 2],
            buf[off + 3],
            buf[off + 4],
            buf[off + 5],
            buf[off + 6],
            buf[off + 7],
        ])
    }
}

#[cfg(windows)]
mod imp {
    use std::alloc::{Layout, alloc_zeroed, dealloc};
    use std::path::{Path, PathBuf};
    use std::ptr;
    use std::sync::atomic::Ordering::Relaxed;
    use std::sync::{Arc, RwLock};
    use std::time::Instant;

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_IO_PENDING, GENERIC_READ, GetLastError, HANDLE,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_BEGIN, FILE_FLAG_NO_BUFFERING, FILE_FLAG_OVERLAPPED, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, GetVolumeInformationW, OPEN_EXISTING, ReadFile,
        SetFilePointerEx,
    };
    use windows_sys::Win32::System::IO::{CancelIoEx, DeviceIoControl, GetOverlappedResult, OVERLAPPED};
    use windows_sys::Win32::System::Ioctl::{
        FSCTL_GET_NTFS_FILE_RECORD, FSCTL_GET_NTFS_VOLUME_DATA,
    };
    use windows_sys::Win32::System::Threading::CreateEventW;

    use super::MftError;
    use super::parser::{
        ATTR_BITMAP, ATTR_DATA, AttrList, MftTable, PIECE_BYTES, Piece, attr_list_records,
        extract_attr_list, extract_runs, plan_pieces,
    };
    use crate::scan::Progress;
    use crate::tree::LiveTree;

    #[repr(C)]
    #[derive(Default)]
    struct NtfsVolumeData {
        volume_serial_number: i64,
        number_sectors: i64,
        total_clusters: i64,
        free_clusters: i64,
        total_reserved: i64,
        bytes_per_sector: u32,
        bytes_per_cluster: u32,
        bytes_per_file_record_segment: u32,
        clusters_per_file_record_segment: u32,
        mft_valid_data_length: i64,
        mft_start_lcn: i64,
        mft2_start_lcn: i64,
        mft_zone_start: i64,
        mft_zone_end: i64,
    }

    #[repr(C)]
    struct NtfsFileRecordInput {
        file_reference_number: i64,
    }

    struct VolumeHandle(HANDLE);
    impl Drop for VolumeHandle {
        fn drop(&mut self) {
            if self.0 != INVALID_HANDLE_VALUE && !self.0.is_null() {
                // SAFETY: Valid Win32 handle owned by VolumeHandle.
                unsafe { CloseHandle(self.0) };
            }
        }
    }

    /// Reads in flight at once: a single one leaves an SSD idle most of the time.
    const DEPTH: usize = 8;

    struct Slot {
        request: OVERLAPPED,
        buf: *mut u8,
        started: bool,
    }

    /// Reads pieces of a volume in order, several ahead of the caller, bypassing the file cache.
    struct ReadAhead {
        handle: VolumeHandle,
        /// Boxed: Windows holds pointers to the requests while they run.
        slots: Box<[Slot]>,
        pieces: Vec<Piece>,
        sent: usize,
        done: usize,
    }

    /// Unbuffered reads need sector-aligned memory; a page covers every sector size.
    const BUF_LAYOUT: Layout = match Layout::from_size_align(PIECE_BYTES as usize, 4096) {
        Ok(layout) => layout,
        Err(_) => panic!("valid layout"),
    };

    impl ReadAhead {
        fn new(dev_path: &[u16], pieces: Vec<Piece>) -> Option<Self> {
            let handle = open_volume(dev_path, FILE_FLAG_OVERLAPPED | FILE_FLAG_NO_BUFFERING).ok()?;
            let mut ahead =
                Self { handle, slots: Box::new([]), pieces, sent: 0, done: 0 };
            let mut slots = Vec::with_capacity(DEPTH);
            for _ in 0..DEPTH {
                // SAFETY: An all-zero OVERLAPPED is valid, and BUF_LAYOUT is not empty.
                let mut slot = unsafe {
                    Slot { request: std::mem::zeroed(), buf: alloc_zeroed(BUF_LAYOUT), started: false }
                };
                // SAFETY: Unnamed manual-reset event with default security.
                slot.request.hEvent = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
                slots.push(slot);
            }
            ahead.slots = slots.into_boxed_slice();
            if ahead.slots.iter().any(|s| s.buf.is_null() || s.request.hEvent.is_null()) {
                return None;
            }
            while ahead.sent < ahead.pieces.len().min(DEPTH) {
                ahead.send();
            }
            Some(ahead)
        }

        fn send(&mut self) {
            let piece = self.pieces[self.sent];
            let slot = &mut self.slots[self.sent % DEPTH];
            // SAFETY: The slot's previous request has ended. Its request and buffer live on the heap
            // until `drop`, which waits for this read.
            slot.started = unsafe {
                let event = slot.request.hEvent;
                slot.request = std::mem::zeroed();
                slot.request.hEvent = event;
                slot.request.Anonymous.Anonymous.Offset = piece.offset as u32;
                slot.request.Anonymous.Anonymous.OffsetHigh = (piece.offset >> 32) as u32;
                ReadFile(self.handle.0, slot.buf, piece.bytes as u32, ptr::null_mut(), &mut slot.request) != 0
                    || GetLastError() == ERROR_IO_PENDING
            };
            self.sent += 1;
        }

        /// Waits for a started request; the number of bytes read, or `None` on failure.
        fn wait(&mut self, index: usize) -> Option<usize> {
            let slot = &mut self.slots[index % DEPTH];
            let mut got = 0u32;
            // SAFETY: The request was started on this handle.
            let ok = slot.started
                && unsafe { GetOverlappedResult(self.handle.0, &slot.request, &mut got, 1) != 0 };
            ok.then_some(got as usize)
        }

        /// The next piece's content, or `None` at the end or on a failed read.
        fn next(&mut self) -> Option<&mut [u8]> {
            // The buffer handed out last is free again.
            if self.done > 0 && self.sent < self.pieces.len() {
                self.send();
            }
            if self.done == self.sent {
                return None;
            }
            let index = self.done;
            let got = self.wait(index);
            self.done += 1;
            if got != Some(self.pieces[index].bytes) {
                return None;
            }
            // SAFETY: The read ended and filled this many bytes; `&mut self` keeps the slot unused.
            Some(unsafe {
                std::slice::from_raw_parts_mut(self.slots[index % DEPTH].buf, self.pieces[index].bytes)
            })
        }
    }

    impl Drop for ReadAhead {
        fn drop(&mut self) {
            // The buffers belong to the disk until every request has ended.
            // SAFETY: Valid handle; null cancels all of its requests.
            unsafe { CancelIoEx(self.handle.0, ptr::null()) };
            for index in self.done..self.sent {
                self.wait(index);
            }
            for slot in &self.slots {
                // SAFETY: Allocated and created in `new`, and no longer in use.
                unsafe {
                    if !slot.buf.is_null() {
                        dealloc(slot.buf, BUF_LAYOUT);
                    }
                    if !slot.request.hEvent.is_null() {
                        CloseHandle(slot.request.hEvent);
                    }
                }
            }
        }
    }

    fn open_volume(dev_path: &[u16], flags: u32) -> Result<VolumeHandle, MftError> {
        // SAFETY: NUL-terminated UTF-16 device path.
        let handle = unsafe {
            CreateFileW(
                dev_path.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                flags,
                ptr::null_mut(),
            )
        };
        if handle != INVALID_HANDLE_VALUE {
            return Ok(VolumeHandle(handle));
        }
        // SAFETY: Reads this thread's last error.
        Err(if unsafe { GetLastError() } == ERROR_ACCESS_DENIED {
            MftError::AccessDenied
        } else {
            MftError::Failed
        })
    }

    fn extract_drive_and_rel(root: &Path) -> Option<(char, PathBuf)> {
        let mut s = root.to_string_lossy().replace('/', "\\");
        if let Some(stripped) = s.strip_prefix(r"\\?\") {
            s = stripped.to_owned();
        }
        let bytes = s.as_bytes();
        if bytes.len() < 2 || bytes[1] != b':' || !bytes[0].is_ascii_alphabetic() {
            return None;
        }
        let drive = (bytes[0] as char).to_ascii_uppercase();
        let rest = s[2..].trim_start_matches('\\');
        Some((drive, PathBuf::from(rest)))
    }

    fn is_ntfs_volume(drive: char) -> bool {
        let root_w: Vec<u16> = format!("{drive}:\\\0").encode_utf16().collect();
        let mut fs_name = [0u16; 32];
        // SAFETY: Valid NUL-terminated root path and output buffer.
        let ok = unsafe {
            GetVolumeInformationW(
                root_w.as_ptr(),
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                fs_name.as_mut_ptr(),
                fs_name.len() as u32,
            )
        };
        if ok == 0 {
            return false;
        }
        let len = fs_name.iter().position(|&c| c == 0).unwrap_or(fs_name.len());
        String::from_utf16_lossy(&fs_name[..len]).eq_ignore_ascii_case("NTFS")
    }

    fn get_file_record(handle: HANDLE, record_num: u64, record_size: usize) -> Option<Vec<u8>> {
        let input = NtfsFileRecordInput { file_reference_number: record_num as i64 };
        // Output header is 12 bytes (FileReferenceNumber: i64 + FileRecordLength: u32) + record bytes.
        let mut out = vec![0u8; 16 + record_size];
        let mut returned = 0u32;
        // SAFETY: Valid volume handle and properly sized IOCTL buffers.
        let ok = unsafe {
            DeviceIoControl(
                handle,
                FSCTL_GET_NTFS_FILE_RECORD,
                (&input as *const NtfsFileRecordInput) as *const _,
                std::mem::size_of::<NtfsFileRecordInput>() as u32,
                out.as_mut_ptr() as *mut _,
                out.len() as u32,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok == 0 || (returned as usize) < 12 {
            return None;
        }
        let rec_len = u32::from_le_bytes([out[8], out[9], out[10], out[11]]) as usize;
        if 12 + rec_len > out.len() {
            return None;
        }
        Some(out[12..12 + rec_len].to_vec())
    }

    /// Reads whole clusters from the volume.
    fn read_clusters(handle: HANDLE, runs: &[(u64, u64)], cluster_size: u64) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        for &(lcn, clusters) in runs {
            // An attribute list is at most 256 KB; anything much larger is damage.
            let len = clusters.checked_mul(cluster_size).filter(|&len| len <= 16 << 20)? as usize;
            let mut buf = vec![0u8; len];
            let mut got = 0u32;
            let offset = lcn.checked_mul(cluster_size)? as i64;
            // SAFETY: Valid volume handle and a buffer of `len` bytes.
            let ok = unsafe {
                SetFilePointerEx(handle, offset, ptr::null_mut(), FILE_BEGIN) != 0
                    && ReadFile(handle, buf.as_mut_ptr(), len as u32, &mut got, ptr::null_mut()) != 0
            };
            if !ok || got as usize != len {
                return None;
            }
            out.extend_from_slice(&buf);
        }
        Some(out)
    }

    /// Scans `root` by reading the raw NTFS `$MFT` directly and populating `tree`.
    pub fn scan_mft(
        root: &Path,
        tree: &Arc<RwLock<LiveTree>>,
        progress: &Progress,
        started: Instant,
        wake: &(dyn Fn() + Send + Sync),
    ) -> Result<(), MftError> {
        let (drive, rel_path) = extract_drive_and_rel(root).ok_or(MftError::Unsupported)?;
        if !is_ntfs_volume(drive) {
            return Err(MftError::Unsupported);
        }

        let dev_path: Vec<u16> = format!(r"\\.\{drive}:")
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let handle = open_volume(&dev_path, 0)?;

        let mut vol = NtfsVolumeData::default();
        let mut returned = 0u32;
        // SAFETY: Valid handle and NtfsVolumeData out-buffer.
        let ok = unsafe {
            DeviceIoControl(
                handle.0,
                FSCTL_GET_NTFS_VOLUME_DATA,
                ptr::null(),
                0,
                (&mut vol as *mut NtfsVolumeData) as *mut _,
                std::mem::size_of::<NtfsVolumeData>() as u32,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok == 0
            || vol.bytes_per_cluster == 0
            || vol.bytes_per_file_record_segment == 0
            || vol.mft_valid_data_length <= 0
        {
            return Err(MftError::Failed);
        }

        let cluster_size = vol.bytes_per_cluster as u64;
        let record_size = vol.bytes_per_file_record_segment as usize;
        let total_records = (vol.mft_valid_data_length as u64 / record_size as u64) as usize;
        // Clusters smaller than a record can cut one in two; no disk is formatted that way by default.
        if total_records == 0 || cluster_size < record_size as u64 {
            return Err(MftError::Failed);
        }

        // Fetch Record #0 ($MFT itself) to get the exact physical extents of $MFT on disk.
        let rec0 = get_file_record(handle.0, 0, record_size).ok_or(MftError::Failed)?;
        let attr_list = match extract_attr_list(&rec0) {
            Some(AttrList::Inline(list)) => list,
            Some(AttrList::OnDisk(runs, len)) => {
                let mut list =
                    read_clusters(handle.0, &runs, cluster_size).ok_or(MftError::Failed)?;
                list.truncate(len);
                list
            }
            None => Vec::new(),
        };
        let mut own_records = vec![rec0];
        for number in attr_list_records(&attr_list) {
            own_records.extend(get_file_record(handle.0, number, record_size));
        }
        let extents = |want: u32| -> Vec<(u64, u64)> {
            let mut runs: Vec<_> = own_records.iter().flat_map(|r| extract_runs(r, want)).collect();
            runs.sort_by_key(|(start_vcn, _)| *start_vcn);
            runs.into_iter().flat_map(|(_, runs)| runs).collect()
        };
        // Which records are in use. Without it, everything is read.
        let used = read_clusters(handle.0, &extents(ATTR_BITMAP), cluster_size).unwrap_or_default();
        let pieces =
            plan_pieces(&extents(ATTR_DATA), cluster_size, record_size as u64, total_records, &used)
                .ok_or(MftError::Failed)?;
        let mut ahead = ReadAhead::new(&dev_path, pieces.clone()).ok_or(MftError::Failed)?;

        // Allocate flat dense MFT table (zero HashMap, minimal RAM even for 7M+ files).
        let mut table = MftTable::with_capacity(total_records);

        let mut preview_acc: Vec<u64> = Vec::new();
        let mut last_preview = Instant::now();
        let mut cached_subroot: Option<usize> = if rel_path.as_os_str().is_empty() {
            Some(super::parser::MFT_ROOT_RECORD)
        } else {
            None
        };

        if let Ok(mut cur) = progress.current.lock() {
            *cur = PathBuf::from(format!("Reading NTFS $MFT on {drive}:\\…"));
        }
        wake();

        for (index, piece) in pieces.iter().enumerate() {
            if progress.cancelled() {
                return Err(MftError::Cancelled);
            }
            let buf = ahead.next().ok_or(MftError::Failed)?;
            let mut end = piece.first_record;
            let (mut chunk_files, mut chunk_dirs, mut chunk_bytes) = (0u64, 0u64, 0u64);
            for record in buf.chunks_exact_mut(record_size).take(total_records - end) {
                let (f, d, b) = table.parse_record(end, record);
                chunk_files += f;
                chunk_dirs += d;
                chunk_bytes += b;
                end += 1;
            }

            progress.files.fetch_add(chunk_files, Relaxed);
            progress.dirs.fetch_add(chunk_dirs, Relaxed);
            progress.bytes.fetch_add(chunk_bytes, Relaxed);
            let permille = ((index + 1) * 1000 / pieces.len()).clamp(1, 999) as u32;
            progress.percent_permille.store(permille, Relaxed);

            // Emit a live progressive sunburst preview every ~200 ms while reading $MFT.
            if last_preview.elapsed() >= std::time::Duration::from_millis(200) {
                if cached_subroot.is_none() {
                    cached_subroot = table.resolve_subroot(&rel_path);
                }
                if let Some(subroot) = cached_subroot
                    && let Some(preview) = table.build_preview_tree(
                        subroot,
                        end,
                        root.to_path_buf(),
                        &mut preview_acc,
                    )
                    && let Ok(mut guard) = tree.write()
                {
                    guard.replace_from(preview);
                }
                last_preview = Instant::now();
                wake();
            } else {
                progress.maybe_wake(started, wake);
            }
        }

        if progress.cancelled() {
            return Err(MftError::Cancelled);
        }

        // Resolve requested root (e.g. `D:\` -> record 5, or `D:\CodeNomad` -> matching record).
        let target_root = cached_subroot
            .or_else(|| table.resolve_subroot(&rel_path))
            .ok_or(MftError::Failed)?;

        progress.percent_permille.store(1000, Relaxed);
        if let Ok(mut cur) = progress.current.lock() {
            *cur = PathBuf::from("Building full directory tree…");
        }
        wake();

        // Build the complete tree off-lock so the UI keeps displaying the live preview smoothly.
        let mut full_tree = LiveTree::new(root.to_path_buf());
        let (files, dirs, bytes) = table.write_into_tree(target_root, &mut full_tree);
        if let Ok(mut guard) = tree.write() {
            guard.replace_from(full_tree);
        } else {
            return Err(MftError::Failed);
        }

        progress.files.store(files, Relaxed);
        progress.dirs.store(dirs, Relaxed);
        progress.bytes.store(bytes, Relaxed);

        Ok(())
    }
}

#[cfg(windows)]
pub use imp::scan_mft;

#[cfg(not(windows))]
pub fn scan_mft(
    _root: &std::path::Path,
    _tree: &std::sync::Arc<std::sync::RwLock<crate::tree::LiveTree>>,
    _progress: &crate::scan::Progress,
    _started: std::time::Instant,
    _wake: &(dyn Fn() + Send + Sync),
) -> Result<(), MftError> {
    Err(MftError::Unsupported)
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::parser::{
        AttrList, MFT_ROOT_RECORD, MftTable, Piece, apply_fixup, attr_list_records,
        decode_data_runs, extract_attr_list, plan_pieces,
    };
    use crate::tree::LiveTree;

    fn make_record(flags: u16, base_ref: u64, attrs: &[Vec<u8>]) -> Vec<u8> {
        let mut buf = vec![0u8; 1024];
        buf[0..4].copy_from_slice(b"FILE");
        // USA at offset 48, count = 3 (usn + 2 sectors for 1024-byte record).
        buf[4..6].copy_from_slice(&48u16.to_le_bytes());
        buf[6..8].copy_from_slice(&3u16.to_le_bytes());
        // First attribute at offset 56.
        buf[0x14..0x16].copy_from_slice(&56u16.to_le_bytes());
        buf[0x16..0x18].copy_from_slice(&flags.to_le_bytes());
        buf[0x20..0x28].copy_from_slice(&base_ref.to_le_bytes());

        let mut off = 56usize;
        for a in attrs {
            buf[off..off + a.len()].copy_from_slice(a);
            off += a.len();
        }
        buf[off..off + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());

        // Write valid USA fixups (usn = 0x1234, originals saved at USA[1..3]).
        let usn = 0x1234u16.to_le_bytes();
        let tail1 = [buf[510], buf[511]];
        let tail2 = [buf[1022], buf[1023]];
        buf[48..50].copy_from_slice(&usn);
        buf[50..52].copy_from_slice(&tail1);
        buf[52..54].copy_from_slice(&tail2);
        buf[510..512].copy_from_slice(&usn);
        buf[1022..1024].copy_from_slice(&usn);
        buf
    }

    fn fn_attr(parent: u64, namespace: u8, name: &str) -> Vec<u8> {
        let utf16: Vec<u16> = name.encode_utf16().collect();
        let content_len = 0x42 + utf16.len() * 2;
        let attr_len = (24 + content_len).div_ceil(8) * 8;
        let mut a = vec![0u8; attr_len];
        a[0..4].copy_from_slice(&0x30u32.to_le_bytes());
        a[4..8].copy_from_slice(&(attr_len as u32).to_le_bytes());
        a[8] = 0; // resident
        a[16..20].copy_from_slice(&(content_len as u32).to_le_bytes());
        a[20..22].copy_from_slice(&24u16.to_le_bytes());
        a[24..32].copy_from_slice(&parent.to_le_bytes());
        a[24 + 0x40] = utf16.len() as u8;
        a[24 + 0x41] = namespace;
        for (i, &u) in utf16.iter().enumerate() {
            a[24 + 0x42 + i * 2..24 + 0x44 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        a
    }

    fn nonresident_data_attr(start_vcn: u64, real_size: u64) -> Vec<u8> {
        let mut a = vec![0u8; 64];
        a[0..4].copy_from_slice(&0x80u32.to_le_bytes());
        a[4..8].copy_from_slice(&64u32.to_le_bytes());
        a[8] = 1; // non-resident
        a[16..24].copy_from_slice(&start_vcn.to_le_bytes());
        a[48..56].copy_from_slice(&real_size.to_le_bytes());
        a
    }

    fn resident_data_attr(size: u32) -> Vec<u8> {
        let mut a = vec![0u8; 32];
        a[0..4].copy_from_slice(&0x80u32.to_le_bytes());
        a[4..8].copy_from_slice(&32u32.to_le_bytes());
        a[8] = 0; // resident
        a[16..20].copy_from_slice(&size.to_le_bytes());
        a
    }

    #[test]
    fn decodes_signed_ntfs_data_runs() {
        // Run 1: len=0x10 (1 byte), off=+0x0100 (2 bytes) -> (256, 16)
        // Run 2: len=0x08 (1 byte), off=-0x10 (1 byte signed 0xF0) -> (240, 8)
        let raw = [0x21u8, 0x10, 0x00, 0x01, 0x11, 0x08, 0xF0, 0x00];
        assert_eq!(decode_data_runs(&raw), vec![(256, 16), (240, 8)]);
    }

    #[test]
    fn finds_every_mft_extension_record_wherever_the_list_is() {
        let entry = |kind: u32, record: u64| {
            let mut e = vec![0u8; 32];
            e[0..4].copy_from_slice(&kind.to_le_bytes());
            e[4..6].copy_from_slice(&32u16.to_le_bytes());
            e[16..24].copy_from_slice(&(record | (1 << 48)).to_le_bytes());
            e
        };
        let list = [entry(0x80, 0), entry(0x80, 40), entry(0xB0, 41), entry(0x80, 42), entry(0x80, 42)]
            .concat();
        assert_eq!(attr_list_records(&list), vec![40, 41, 42]);

        let mut inline = vec![0u8; 24];
        inline[0..4].copy_from_slice(&0x20u32.to_le_bytes());
        inline[4..8].copy_from_slice(&(24 + list.len() as u32).to_le_bytes());
        inline[16..20].copy_from_slice(&(list.len() as u32).to_le_bytes());
        inline[20..22].copy_from_slice(&24u16.to_le_bytes());
        inline.extend_from_slice(&list);
        assert_eq!(extract_attr_list(&make_record(1, 0, &[inline])), Some(AttrList::Inline(list)));

        // A heavily fragmented table keeps its list outside the record.
        let mut on_disk = vec![0u8; 72];
        on_disk[0..4].copy_from_slice(&0x20u32.to_le_bytes());
        on_disk[4..8].copy_from_slice(&72u32.to_le_bytes());
        on_disk[8] = 1;
        on_disk[32..34].copy_from_slice(&64u16.to_le_bytes());
        on_disk[48..56].copy_from_slice(&5000u64.to_le_bytes());
        on_disk[64..68].copy_from_slice(&[0x21, 0x02, 0x00, 0x01]);
        assert_eq!(
            extract_attr_list(&make_record(1, 0, &[on_disk])),
            Some(AttrList::OnDisk(vec![(256, 2)], 5000))
        );
        assert_eq!(extract_attr_list(&make_record(1, 0, &[])), None);
    }

    #[test]
    fn reads_the_whole_mft_except_its_unused_stretches() {
        const MB: usize = 1 << 20;
        // 5 MB of 1 KB records in two places; only the first and the last are in use.
        let runs = [(100, 768), (9000, 512)];
        let mut used = vec![0u8; 640];
        used[0] = 1;
        used[639] = 128;
        assert_eq!(
            plan_pieces(&runs, 4096, 1024, 5120, &used).unwrap(),
            [
                Piece { offset: 409_600, bytes: 2 * MB, first_record: 0 },
                Piece { offset: 9000 * 4096, bytes: 2 * MB, first_record: 3072 },
            ]
        );
        // Without the map everything is read; a table with a part missing is refused.
        assert_eq!(plan_pieces(&runs, 4096, 1024, 5120, &[]).unwrap().len(), 3);
        assert_eq!(plan_pieces(&runs, 4096, 1024, 5121, &used), None);
    }

    #[test]
    fn parses_mft_records_win32_over_dos_extensions_and_subroot() {
        let mut table = MftTable::with_capacity(64);

        // Record 5: volume root "."
        let mut rec5 = make_record(0x0003, 0, &[fn_attr(5, 3, ".")]);
        table.parse_record(MFT_ROOT_RECORD, &mut rec5);

        // Record 30: directory "Projects" under root (has DOS "PROJEC~1" + Win32 "Projects")
        let mut rec30 = make_record(
            0x0003,
            0,
            &[fn_attr(5, 2, "PROJEC~1"), fn_attr(5, 1, "Projects")],
        );
        table.parse_record(30, &mut rec30);

        // Record 31: large non-resident file "video.mp4" inside Projects, size in extension record 32!
        let mut rec31 = make_record(0x0001, 0, &[fn_attr(30, 1, "video.mp4")]);
        table.parse_record(31, &mut rec31);
        let mut rec32 = make_record(0x0001, 31, &[nonresident_data_attr(0, 500_000)]);
        table.parse_record(32, &mut rec32);

        // Record 33: small resident file "note.txt" inside Projects
        let mut rec33 = make_record(0x0001, 0, &[fn_attr(30, 3, "note.txt"), resident_data_attr(128)]);
        table.parse_record(33, &mut rec33);

        // Record 34: deleted file (must be ignored)
        let mut rec34 = make_record(0x0000, 0, &[fn_attr(30, 1, "gone.bin"), resident_data_attr(999)]);
        table.parse_record(34, &mut rec34);

        assert_eq!(table.resolve_subroot(Path::new("Projects")), Some(30));

        let mut tree = LiveTree::new(PathBuf::from("D:\\Projects"));
        let (files, dirs, bytes) = table.write_into_tree(30, &mut tree);
        assert_eq!((files, dirs, bytes), (2, 0, 500_128));
        let top = tree.sorted_children(LiveTree::ROOT);
        assert_eq!(tree.node(top[0]).name_lossy(), "video.mp4");
        assert_eq!(tree.node(top[0]).size, 500_000);
        assert_eq!(tree.node(top[1]).name_lossy(), "note.txt");
        assert_eq!(tree.node(top[1]).size, 128);
    }

    #[test]
    fn fixup_rejects_corrupt_sector_trailer() {
        let mut buf = make_record(0x0001, 0, &[]);
        buf[510] ^= 0xFF; // corrupt USN marker
        assert!(!apply_fixup(&mut buf));
    }

    #[test]
    fn progressive_mft_preview_grows_and_bumps_version() {
        let mut table = MftTable::with_capacity(64);
        let mut rec5 = make_record(0x0003, 0, &[fn_attr(5, 3, ".")]);
        table.parse_record(MFT_ROOT_RECORD, &mut rec5);
        let mut rec30 = make_record(0x0003, 0, &[fn_attr(5, 1, "Windows")]);
        table.parse_record(30, &mut rec30);
        let mut rec31 = make_record(0x0001, 0, &[fn_attr(30, 1, "sys.dll"), nonresident_data_attr(0, 1_000_000)]);
        table.parse_record(31, &mut rec31);

        let mut acc = Vec::new();
        let mut live = LiveTree::new(PathBuf::from("C:\\"));
        let p1 = table.build_preview_tree(MFT_ROOT_RECORD, 32, PathBuf::from("C:\\"), &mut acc).unwrap();
        live.replace_from(p1);
        let v1 = live.version();
        assert_eq!(live.node(LiveTree::ROOT).size, 1_000_000);

        // Second chunk arrives with a second folder "Users".
        let mut rec40 = make_record(0x0003, 0, &[fn_attr(5, 1, "Users")]);
        table.parse_record(40, &mut rec40);
        let mut rec41 = make_record(0x0001, 0, &[fn_attr(40, 1, "movie.mkv"), nonresident_data_attr(0, 3_000_000)]);
        table.parse_record(41, &mut rec41);

        let p2 = table.build_preview_tree(MFT_ROOT_RECORD, 42, PathBuf::from("C:\\"), &mut acc).unwrap();
        live.replace_from(p2);
        assert!(live.version() > v1, "version must advance so UI recomputes layout");
        assert_eq!(live.node(LiveTree::ROOT).size, 4_000_000);
        assert_eq!(live.sorted_children(LiveTree::ROOT).len(), 2);
    }
}
