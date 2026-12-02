//! Slices: the note-commitment tree cut into complete subtrees of `2^SLICE_LEVEL` leaves, so a
//! wallet can witness its notes without holding the leaves around them.
//!
//! A witness for position `p` in a tree of `S` leaves is one sibling per level. Below
//! `SLICE_LEVEL` the siblings lie inside `p`'s slice, and once that slice is complete they
//! never change: the wallet keeps those 16 ([`in_slice_path`]) and drops the slice's leaves.
//! At `SLICE_LEVEL` and above every sibling is either
//!
//! - empty (it starts at or past `S`),
//! - the subtree holding leaf `S - 1`, or the complete subtree left of it at that level: both
//!   read from the anchor's frontier (the tree state at `S`, which the wallet keeps or the node
//!   gives), or
//! - a run of complete slices: the fold of their roots, published once by the chain-files
//!   publisher (`slices-v1.json`, signed) or computed by the wallet from leaves it holds.
//!
//! [`path_from_slices`] assembles that path and checks it against the anchor's root before
//! returning it, so a wrong root anywhere yields no path, never a wrong one.

use incrementalmerkletree::{Hashable, Level, Position, frontier::NonEmptyFrontier};
use orchard::tree::{MerkleHashOrchard, MerklePath};

use crate::tree::{FrontierState, TREE_DEPTH};

/// Leaves per slice: 2^16 (~2 MiB of commitments; on mainnet one fills in about half a day).
pub const SLICE_LEVEL: u8 = 16;
pub const SLICES_MANIFEST_FILE: &str = "slices-v1.json";
pub const SLICES_MANIFEST_VERSION: u32 = 1;
pub const MAX_SLICES_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;

/// The slice holding position `p`, and where it ends.
pub fn slice_of(p: u64, slice_level: u8) -> u64 {
    p >> slice_level
}

pub fn slice_end(p: u64, slice_level: u8) -> u64 {
    (slice_of(p, slice_level) + 1) << slice_level
}

pub fn node_from_bytes(b: &[u8; 32]) -> Option<MerkleHashOrchard> {
    Option::from(MerkleHashOrchard::from_bytes(b))
}

/// The root of a complete subtree given its `2^level` leaves in order.
pub fn subtree_root(leaves: &[MerkleHashOrchard], level: u8) -> Option<MerkleHashOrchard> {
    if leaves.len() != 1usize << level {
        return None;
    }
    let mut row: Vec<MerkleHashOrchard> = leaves.to_vec();
    for l in 0..level {
        row = row.chunks_exact(2).map(|p| MerkleHashOrchard::combine(Level::from(l), &p[0], &p[1])).collect();
    }
    row.pop()
}

/// The root of `2^k` consecutive complete subtrees at `level`, given their roots.
fn fold(roots: &[MerkleHashOrchard], level: u8) -> MerkleHashOrchard {
    let mut row = roots.to_vec();
    let mut l = level;
    while row.len() > 1 {
        row = row.chunks_exact(2).map(|p| MerkleHashOrchard::combine(Level::from(l), &p[0], &p[1])).collect();
        l += 1;
    }
    row[0]
}

/// The siblings of `path` below `slice_level`: the part of a witness that is fixed once the
/// position's slice is complete. `path` must be a witness at a tree size at or past the slice end.
pub fn in_slice_path(path: &MerklePath, slice_level: u8) -> Vec<[u8; 32]> {
    path.auth_path()[..slice_level as usize].iter().map(|h| h.to_bytes()).collect()
}

fn anchor_frontier(anchor: &FrontierState) -> Option<NonEmptyFrontier<MerkleHashOrchard>> {
    let leaf = node_from_bytes(anchor.leaf.as_ref()?)?;
    let ommers = anchor.ommers.iter().map(node_from_bytes).collect::<Option<Vec<_>>>()?;
    NonEmptyFrontier::from_parts(Position::from(anchor.size.checked_sub(1)?), leaf, ommers).ok()
}

/// The root of the tree described by `anchor`.
pub fn anchor_root(anchor: &FrontierState) -> Option<MerkleHashOrchard> {
    Some(anchor_frontier(anchor)?.root(Some(Level::from(TREE_DEPTH))))
}

/// The witness for the note at `position` (commitment `leaf`) in the tree of `anchor.size`
/// leaves, from its frozen in-slice siblings, slice roots (`slice_root(k)`: root of complete
/// slice `k`, `None` when unknown) and the anchor frontier. `None` unless every sibling is known
/// AND the path roots to the anchor's root.
pub fn path_from_slices(
    position: u64,
    leaf: MerkleHashOrchard,
    in_slice: &[[u8; 32]],
    slice_level: u8,
    slice_root: &mut dyn FnMut(u64) -> Option<MerkleHashOrchard>,
    anchor: &FrontierState,
) -> Option<MerklePath> {
    let s = anchor.size;
    if in_slice.len() != slice_level as usize || slice_end(position, slice_level) > s {
        return None;
    }
    let nef = anchor_frontier(anchor)?;
    let last = s - 1;
    let mut auth: Vec<MerkleHashOrchard> = in_slice.iter().map(node_from_bytes).collect::<Option<Vec<_>>>()?;
    for l in slice_level..TREE_DEPTH {
        let sib = (position >> l) ^ 1;
        let start = sib << l;
        let node = if start >= s {
            MerkleHashOrchard::empty_root(Level::from(l))
        } else if sib == last >> l {
            // The subtree holding the anchor's last leaf: complete or not, the frontier folds it.
            nef.root(Some(Level::from(l)))
        } else if sib + 1 == last >> l && (last >> l) & 1 == 1 {
            // The frontier's ommer at this level: the complete subtree just left of it.
            let i = (last & ((1u64 << l) - 1)).count_ones() as usize;
            *nef.ommers().get(i)?
        } else {
            // A complete subtree between the note and the anchor's last leaf: its slices.
            let per = 1u64 << (l - slice_level);
            let first = sib * per;
            let mut roots = Vec::with_capacity(per as usize);
            for k in first..first + per {
                roots.push(slice_root(k)?);
            }
            fold(&roots, slice_level)
        };
        auth.push(node);
    }
    let auth: [MerkleHashOrchard; TREE_DEPTH as usize] = auth.try_into().ok()?;
    let path = MerklePath::from_parts(u32::try_from(position).ok()?, auth);
    let root = path_root(&path, leaf);
    (Some(root) == anchor_root(anchor)).then_some(path)
}

/// The root `path` gives for `leaf`.
pub fn path_root(path: &MerklePath, leaf: MerkleHashOrchard) -> MerkleHashOrchard {
    let pos = path.position() as u64;
    path.auth_path().iter().enumerate().fold(leaf, |node, (l, sib)| {
        if (pos >> l) & 1 == 0 {
            MerkleHashOrchard::combine(Level::from(l as u8), &node, sib)
        } else {
            MerkleHashOrchard::combine(Level::from(l as u8), sib, &node)
        }
    })
}

/// Check that complete-slice roots agree with a frontier: every ommer of `fs` at or above
/// `slice_level` that the roots cover must be their fold. How the publisher (and a client) ties
/// the roots to the signed segment frontiers. Returns how many ommers were checked, or the level
/// of the first that differs.
pub fn check_roots_against_frontier(roots: &[MerkleHashOrchard], slice_level: u8, fs: &FrontierState) -> Result<usize, u8> {
    let Some(nef) = anchor_frontier(fs) else { return Ok(0) };
    let last = fs.size - 1;
    let mut checked = 0;
    for l in slice_level..TREE_DEPTH {
        if (last >> l) & 1 == 0 {
            continue;
        }
        let sib = (last >> l) - 1;
        let per = 1u64 << (l - slice_level);
        let (first, end) = (sib * per, (sib + 1) * per);
        if end as usize > roots.len() {
            continue;
        }
        let i = (last & ((1u64 << l) - 1)).count_ones() as usize;
        let Some(ommer) = nef.ommers().get(i) else { return Err(l) };
        if fold(&roots[first as usize..end as usize], slice_level) != *ommer {
            return Err(l);
        }
        checked += 1;
    }
    Ok(checked)
}

/// `slices-v1.json`: the roots of every complete slice from position 0, in order, signed by the
/// chain-files publisher like the segment manifest.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct SlicesManifest {
    pub zkas_slices: u32,
    pub genesis: String,
    pub slice_level: u8,
    /// Hex roots, slice 0 first.
    pub roots: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

impl SlicesManifest {
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut m = self.clone();
        m.signature = None;
        serde_json::to_vec(&m).expect("a manifest serializes")
    }

    pub fn roots(&self) -> Option<Vec<[u8; 32]>> {
        self.roots
            .iter()
            .map(|h| {
                let v = (0..32).map(|i| u8::from_str_radix(h.get(2 * i..2 * i + 2)?, 16).ok()).collect::<Option<Vec<u8>>>()?;
                v.try_into().ok()
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use incrementalmerkletree::witness::IncrementalWitness;
    use incrementalmerkletree::frontier::CommitmentTree;

    fn leaf(i: u64) -> MerkleHashOrchard {
        let d = blake2b_simd::Params::new().hash_length(32).to_state().update(b"slice-test").update(&i.to_le_bytes()).finalize();
        let mut b = [0u8; 32];
        b.copy_from_slice(d.as_bytes());
        b[31] &= 0x3f;
        node_from_bytes(&b).expect("canonical")
    }

    fn frontier_of(leaves: &[MerkleHashOrchard]) -> FrontierState {
        let mut t = crate::tree::GlobalTree::new();
        let mut f = incrementalmerkletree::frontier::Frontier::<MerkleHashOrchard, TREE_DEPTH>::empty();
        for l in leaves {
            f.append(*l);
        }
        let _ = &mut t;
        match f.value() {
            None => FrontierState::default(),
            Some(nef) => FrontierState { size: leaves.len() as u64, leaf: Some(nef.leaf().to_bytes()), ommers: nef.ommers().iter().map(|h| h.to_bytes()).collect() },
        }
    }

    /// Every position whose slice is complete gets exactly the witness an incremental witness
    /// gives, for every anchor size, from 16 frozen siblings, slice roots and the frontier.
    #[test]
    fn a_path_from_slices_is_the_incremental_witness() {
        let level = 3u8; // 8-leaf slices: the same arithmetic as 2^16, testable in a debug build
        let n = 90u64;
        let leaves: Vec<MerkleHashOrchard> = (0..n).map(leaf).collect();
        let roots: Vec<MerkleHashOrchard> = leaves.chunks_exact(1 << level).map(|c| subtree_root(c, level).unwrap()).collect();
        for s in [8u64, 9, 16, 17, 31, 32, 33, 47, 63, 64, 65, 72, 89, 90] {
            let anchor = frontier_of(&leaves[..s as usize]);
            for p in 0..s {
                if slice_end(p, level) > s {
                    assert!(path_from_slices(p, leaves[p as usize], &vec![[0u8; 32]; level as usize], level, &mut |k| roots.get(k as usize).copied(), &anchor).is_none());
                    continue;
                }
                // The reference: an incremental witness taken at p and advanced to s.
                let mut tree = CommitmentTree::<MerkleHashOrchard, TREE_DEPTH>::empty();
                for l in &leaves[..=p as usize] {
                    tree.append(*l).unwrap();
                }
                let mut w = IncrementalWitness::from_tree(tree).unwrap();
                for l in &leaves[p as usize + 1..s as usize] {
                    w.append(*l).unwrap();
                }
                let want = w.path().unwrap();
                let want_auth: Vec<MerkleHashOrchard> = want.path_elems().to_vec();
                // Freeze the in-slice siblings from a witness at the slice's end.
                let mut tree = CommitmentTree::<MerkleHashOrchard, TREE_DEPTH>::empty();
                for l in &leaves[..=p as usize] {
                    tree.append(*l).unwrap();
                }
                let mut w2 = IncrementalWitness::from_tree(tree).unwrap();
                for l in &leaves[p as usize + 1..slice_end(p, level) as usize] {
                    w2.append(*l).unwrap();
                }
                let at_end = w2.path().unwrap();
                let frozen: Vec<[u8; 32]> = at_end.path_elems()[..level as usize].iter().map(|h| h.to_bytes()).collect();
                // Only slices before the anchor's own slice are known as roots.
                let known = (s >> level) as usize;
                let got = path_from_slices(p, leaves[p as usize], &frozen, level, &mut |k| roots[..known].get(k as usize).copied(), &anchor)
                    .unwrap_or_else(|| panic!("no path for {p} at {s}"));
                assert_eq!(got.auth_path().to_vec(), want_auth, "position {p}, anchor {s}");
                assert_eq!(Some(path_root(&got, leaves[p as usize])), anchor_root(&anchor));
            }
        }
    }

    #[test]
    fn a_wrong_root_or_sibling_yields_no_path() {
        let level = 3u8;
        let leaves: Vec<MerkleHashOrchard> = (0..70u64).map(leaf).collect();
        let mut roots: Vec<MerkleHashOrchard> = leaves.chunks_exact(8).map(|c| subtree_root(c, level).unwrap()).collect();
        let anchor = frontier_of(&leaves);
        let mut tree = CommitmentTree::<MerkleHashOrchard, TREE_DEPTH>::empty();
        for l in &leaves[..=3] {
            tree.append(*l).unwrap();
        }
        let mut w = IncrementalWitness::from_tree(tree).unwrap();
        for l in &leaves[4..8] {
            w.append(*l).unwrap();
        }
        let frozen: Vec<[u8; 32]> = w.path().unwrap().path_elems()[..3].iter().map(|h| h.to_bytes()).collect();
        assert!(path_from_slices(3, leaves[3], &frozen, level, &mut |k| roots.get(k as usize).copied(), &anchor).is_some());
        // A tampered slice root that the path needs (slice 1 is position 3's sibling at level 3).
        roots[1] = leaf(999);
        assert!(path_from_slices(3, leaves[3], &frozen, level, &mut |k| roots.get(k as usize).copied(), &anchor).is_none());
        // A missing root.
        assert!(path_from_slices(3, leaves[3], &frozen, level, &mut |_| None, &anchor).is_none());
        // A tampered frozen sibling.
        let mut bad = frozen.clone();
        bad[0] = leaf(5).to_bytes();
        let roots: Vec<MerkleHashOrchard> = leaves.chunks_exact(8).map(|c| subtree_root(c, level).unwrap()).collect();
        assert!(path_from_slices(3, leaves[3], &bad, level, &mut |k| roots.get(k as usize).copied(), &anchor).is_none());
    }

    #[test]
    fn slice_roots_are_checked_against_a_frontier() {
        let level = 3u8;
        let leaves: Vec<MerkleHashOrchard> = (0..77u64).map(leaf).collect();
        let mut roots: Vec<MerkleHashOrchard> = leaves.chunks_exact(8).map(|c| subtree_root(c, level).unwrap()).collect();
        let fs = frontier_of(&leaves);
        assert!(check_roots_against_frontier(&roots, level, &fs).unwrap() > 0);
        roots[2] = leaf(1234);
        assert!(check_roots_against_frontier(&roots, level, &fs).is_err());
    }

    #[test]
    fn a_manifest_reads_its_roots_back() {
        let m = SlicesManifest { zkas_slices: 1, genesis: "00".repeat(32), slice_level: 16, roots: vec!["ab".repeat(32)], signature: None };
        assert_eq!(m.roots(), Some(vec![[0xab; 32]]));
        let bad = SlicesManifest { roots: vec!["zz".into()], ..m };
        assert_eq!(bad.roots(), None);
    }
}
