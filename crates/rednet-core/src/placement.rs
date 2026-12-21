//! Fragment placement: which node stores which fragment of an object
//! (`docs/design.md` §5.2 and §6.4).
//!
//! Nodes are ranked per object by rendezvous hashing, so every node computes
//! the same ranking without coordination, and adding or removing a node only
//! moves the fragments that node held or should now hold. No failure domain
//! receives more fragments than the object can afford to lose.

use crate::object::Digest;

/// Identifier of a storage node (its public key).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeId([u8; 32]);

impl NodeId {
    /// Wraps a raw node identifier.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Raw identifier bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Group of nodes likely to fail together (same house, same power line).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FailureDomain(String);

impl FailureDomain {
    /// Names a failure domain.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }

    /// Name of the domain.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A node that may receive fragments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// The node.
    pub node: NodeId,
    /// Where it lives.
    pub domain: FailureDomain,
    /// Space it still has for new fragments.
    pub free_bytes: u64,
}

/// Chosen nodes for an object's fragments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placement {
    /// Node for each requested fragment, in order.
    pub nodes: Vec<NodeId>,
    /// Some failure domain had to receive more fragments than allowed,
    /// because there were not enough distinct domains.
    pub degraded: bool,
}

/// Placement request for an object.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    /// Object to place.
    pub object: Digest,
    /// Number of fragments to place.
    pub fragments: u16,
    /// Size of each fragment.
    pub fragment_len: u64,
    /// Most fragments of this object one failure domain may hold, counting
    /// those listed in `already_placed`.
    pub max_per_domain: u16,
    /// Nodes already holding fragments of this object (they receive no new
    /// fragment, but count towards their domain's share).
    pub already_placed: &'a [NodeId],
}

/// Rendezvous score of `node` for `object`: higher is preferred.
#[must_use]
pub fn score(object: Digest, node: NodeId) -> [u8; 32] {
    *blake3::Hasher::new_derive_key("rednet 2026-12 placement v1")
        .update(object.as_bytes())
        .update(node.as_bytes())
        .finalize()
        .as_bytes()
}

/// Picks distinct nodes for `request.fragments` new fragments.
///
/// # Errors
///
/// Fails when fewer eligible nodes (not already holding a fragment, enough
/// free space) exist than fragments to place.
pub fn place(request: Request<'_>, candidates: &[Candidate]) -> Result<Placement, PlacementError> {
    let mut ranked: Vec<&Candidate> = candidates
        .iter()
        .filter(|c| c.free_bytes >= request.fragment_len)
        .filter(|c| !request.already_placed.contains(&c.node))
        .collect();
    ranked.sort_by_key(|c| core::cmp::Reverse(score(request.object, c.node)));
    ranked.dedup_by_key(|c| c.node);

    let needed = usize::from(request.fragments);
    if ranked.len() < needed {
        return Err(PlacementError::NotEnoughNodes {
            needed,
            available: ranked.len(),
        });
    }

    let mut per_domain: std::collections::BTreeMap<&FailureDomain, u16> =
        std::collections::BTreeMap::new();
    for node in request.already_placed {
        if let Some(c) = candidates.iter().find(|c| c.node == *node) {
            *per_domain.entry(&c.domain).or_default() += 1;
        }
    }

    let mut chosen: Vec<&Candidate> = Vec::with_capacity(needed);
    for candidate in &ranked {
        if chosen.len() == needed {
            break;
        }
        let count = per_domain.entry(&candidate.domain).or_default();
        if *count < request.max_per_domain {
            *count += 1;
            chosen.push(candidate);
        }
    }
    let degraded = chosen.len() < needed;
    for candidate in &ranked {
        if chosen.len() == needed {
            break;
        }
        if !chosen.iter().any(|c| c.node == candidate.node) {
            chosen.push(candidate);
        }
    }
    Ok(Placement {
        nodes: chosen.into_iter().map(|c| c.node).collect(),
        degraded,
    })
}

/// How many bytes of fragments each of an object's `fragments` positions
/// can still receive across `candidates`, when objects are spread like
/// [`place`] does: distinct nodes, at most `max_per_domain` fragments of an
/// object per failure domain (ignored, as [`place`] does, when there are not
/// enough domains to respect it).
///
/// Multiply by the data fragments per object (`k`) for the useful bytes
/// the network can still store. Small nodes limit it: with as many nodes as
/// fragments, every object has a fragment on the smallest one. This is the
/// fluid limit (objects much smaller than nodes), an upper bound placement
/// reaches when it fills nodes evenly.
#[must_use]
pub fn stripe_capacity(candidates: &[Candidate], fragments: u16, max_per_domain: u16) -> u64 {
    let n = u128::from(fragments);
    if n == 0 {
        return 0;
    }
    let mut nodes: std::collections::BTreeMap<NodeId, &Candidate> =
        std::collections::BTreeMap::new();
    for c in candidates {
        nodes.entry(c.node).or_insert(c);
    }
    let mut domains: std::collections::BTreeMap<&FailureDomain, Vec<u64>> =
        std::collections::BTreeMap::new();
    for c in nodes.values() {
        domains.entry(&c.domain).or_default().push(c.free_bytes);
    }
    let per_domain = u128::from(max_per_domain.max(1));
    let spread: u128 = domains
        .values()
        .map(|d| (d.len() as u128).min(per_domain))
        .sum();
    // Not enough domains: placement only keeps fragments on distinct nodes.
    let per_domain = if spread < n { n } else { per_domain };
    // Fragment bytes the network takes if each position receives `stripe`.
    let fits = |stripe: u64| {
        let s = u128::from(stripe);
        let taken: u128 = domains
            .values()
            .map(|d| {
                let nodes: u128 = d.iter().map(|free| u128::from(*free).min(s)).sum();
                nodes.min(per_domain * s)
            })
            .sum();
        taken >= n * s
    };
    // `fits` holds from 0 up to the answer (a concave function over a line).
    let total: u128 = nodes.values().map(|c| u128::from(c.free_bytes)).sum();
    let (mut low, mut high) = (0u64, u64::try_from(total / n).unwrap_or(u64::MAX));
    while low < high {
        let mid = low + (high - low).div_ceil(2);
        if fits(mid) {
            low = mid;
        } else {
            high = mid - 1;
        }
    }
    low
}

/// Why fragments could not be placed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PlacementError {
    /// Not enough eligible nodes.
    #[error("need {needed} eligible nodes, only {available}")]
    NotEnoughNodes {
        /// Nodes required.
        needed: usize,
        /// Eligible nodes.
        available: usize,
    },
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;

    fn node(n: u8) -> NodeId {
        NodeId::from_bytes([n; 32])
    }

    fn candidates(domains: &[&str]) -> Vec<Candidate> {
        domains
            .iter()
            .zip(1u8..)
            .map(|(domain, n)| Candidate {
                node: node(n),
                domain: FailureDomain::new(*domain),
                free_bytes: 1 << 30,
            })
            .collect()
    }

    fn request(object: u8, fragments: u16, max_per_domain: u16) -> Request<'static> {
        Request {
            object: Digest::from_bytes([object; 32]),
            fragments,
            fragment_len: 1024,
            max_per_domain,
            already_placed: &[],
        }
    }

    fn sized(nodes: &[(&str, u64)]) -> Vec<Candidate> {
        nodes
            .iter()
            .zip(1u8..)
            .map(|((domain, free_bytes), n)| Candidate {
                node: node(n),
                domain: FailureDomain::new(*domain),
                free_bytes: *free_bytes,
            })
            .collect()
    }

    #[test]
    fn smallest_node_limits_copies_on_every_node() {
        // Three copies on three nodes: each object is on the 50 GB one.
        let nodes = sized(&[("maison", 100), ("bureau", 50), ("ovh", 100)]);

        assert_eq!(stripe_capacity(&nodes, 3, 2), 50);
    }

    #[test]
    fn spare_nodes_share_the_load_of_small_ones() {
        let nodes = sized(&[("a", 100), ("b", 100), ("c", 100), ("d", 100)]);
        assert_eq!(stripe_capacity(&nodes, 3, 2), 133);

        let uneven = sized(&[("a", 300), ("b", 10), ("c", 100), ("d", 100)]);
        // b is full early, then a, c and d hold one fragment each.
        assert_eq!(stripe_capacity(&uneven, 3, 2), 105);
    }

    #[test]
    fn a_domain_holds_at_most_its_share_of_each_object() {
        let nodes = sized(&[("a", 100), ("a", 100), ("b", 100), ("c", 100)]);

        assert_eq!(stripe_capacity(&nodes, 3, 1), 100);
        assert_eq!(stripe_capacity(&nodes, 3, 2), 133);
    }

    #[test]
    fn too_few_domains_only_keep_fragments_on_distinct_nodes() {
        let nodes = sized(&[("home", 100), ("home", 100), ("home", 100)]);

        assert_eq!(stripe_capacity(&nodes, 3, 2), 100);
    }

    #[test]
    fn fewer_nodes_than_fragments_store_nothing() {
        let nodes = sized(&[("a", 100), ("b", 100)]);

        assert_eq!(stripe_capacity(&nodes, 3, 2), 0);
        assert_eq!(stripe_capacity(&[], 3, 2), 0);
    }

    #[test]
    fn fragments_go_to_distinct_nodes() {
        let nodes = candidates(&["a", "b", "c", "d", "e", "f", "g", "h"]);

        let placement = place(request(1, 6, 2), &nodes).expect("place");

        let distinct: BTreeSet<_> = placement.nodes.iter().collect();
        assert_eq!(distinct.len(), 6);
        assert!(!placement.degraded);
    }

    #[test]
    fn placement_is_the_same_on_every_node() {
        let nodes = candidates(&["a", "b", "c", "d", "e", "f", "g", "h"]);
        let mut shuffled = nodes.clone();
        shuffled.reverse();

        assert_eq!(
            place(request(1, 6, 2), &nodes),
            place(request(1, 6, 2), &shuffled)
        );
    }

    #[test]
    fn no_domain_holds_more_fragments_than_the_object_can_lose() {
        // Two big houses and three single-node homes.
        let nodes = candidates(&[
            "dupont", "dupont", "dupont", "martin", "martin", "martin", "x", "y", "z",
        ]);

        for object in 0..50 {
            let placement = place(request(object, 6, 2), &nodes).expect("place");

            let mut per_domain: BTreeMap<&str, u16> = BTreeMap::new();
            for id in &placement.nodes {
                let c = nodes.iter().find(|c| c.node == *id).expect("known");
                *per_domain.entry(c.domain.as_str()).or_default() += 1;
            }
            assert!(
                per_domain.values().all(|&n| n <= 2),
                "object {object}: {per_domain:?}"
            );
            assert!(!placement.degraded);
        }
    }

    #[test]
    fn too_few_domains_still_places_but_reports_degraded() {
        let nodes = candidates(&["home", "home", "home", "home"]);

        let placement = place(request(1, 4, 1), &nodes).expect("place");

        assert_eq!(placement.nodes.len(), 4);
        assert!(placement.degraded);
    }

    #[test]
    fn nodes_without_enough_free_space_are_skipped() {
        let mut nodes = candidates(&["a", "b", "c", "d", "e"]);
        nodes[0].free_bytes = 10;

        let placement = place(request(1, 4, 1), &nodes).expect("place");

        assert!(!placement.nodes.contains(&node(1)));
    }

    #[test]
    fn not_enough_eligible_nodes_is_an_error() {
        let nodes = candidates(&["a", "b", "c"]);

        assert_eq!(
            place(request(1, 4, 1), &nodes),
            Err(PlacementError::NotEnoughNodes {
                needed: 4,
                available: 3
            })
        );
    }

    #[test]
    fn repair_avoids_current_holders_and_respects_their_domains() {
        let nodes = candidates(&["a", "a", "b", "c", "d", "e"]);
        let holders = [node(1), node(3)]; // domains a and b
        let req = Request {
            already_placed: &holders,
            ..request(9, 2, 1)
        };

        let placement = place(req, &nodes).expect("place");

        assert!(placement.nodes.iter().all(|n| !holders.contains(n)));
        // node 2 is in domain "a", which already holds one fragment.
        assert!(!placement.nodes.contains(&node(2)));
    }

    #[test]
    fn adding_a_node_moves_few_placements() {
        let before = candidates(&["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"]);
        let mut after = before.clone();
        after.push(Candidate {
            node: node(200),
            domain: FailureDomain::new("k"),
            free_bytes: 1 << 30,
        });

        let moved: usize = (0..100u8)
            .map(|object| {
                let old: BTreeSet<_> = place(request(object, 4, 4), &before)
                    .expect("place")
                    .nodes
                    .into_iter()
                    .collect();
                let new: BTreeSet<_> = place(request(object, 4, 4), &after)
                    .expect("place")
                    .nodes
                    .into_iter()
                    .collect();
                new.difference(&old).count()
            })
            .sum();

        // Expected: the new node takes ~4/11 of the objects, one slot each.
        assert!(moved < 60, "{moved} fragment slots moved for 100 objects");
    }
}
