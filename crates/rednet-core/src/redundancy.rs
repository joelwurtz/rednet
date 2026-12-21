//! Redundancy policy: how many fragments an object is split into, and how
//! many of them are needed to rebuild it (`docs/design.md` §6.2).

/// Registry-wide redundancy setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RedundancyPolicy {
    tolerated_loss_percent: u8,
    min_tolerated_losses: u16,
}

impl Default for RedundancyPolicy {
    /// Tolerate losing 30 % of the reliable nodes, and never fewer than 2.
    fn default() -> Self {
        Self {
            tolerated_loss_percent: 30,
            min_tolerated_losses: 2,
        }
    }
}

impl RedundancyPolicy {
    /// Creates a policy tolerating the loss of `tolerated_loss_percent` of the
    /// reliable nodes (rounded up), and never fewer than `min_tolerated_losses`.
    ///
    /// # Errors
    ///
    /// Fails if the percentage is 100 or more (nothing would be left to read
    /// from), or if the minimum is zero (no redundancy at all).
    pub fn new(tolerated_loss_percent: u8, min_tolerated_losses: u16) -> Result<Self, PolicyError> {
        if tolerated_loss_percent >= 100 {
            return Err(PolicyError::LossPercentTooHigh(tolerated_loss_percent));
        }
        if min_tolerated_losses == 0 {
            return Err(PolicyError::NoMinimumLosses);
        }
        Ok(Self {
            tolerated_loss_percent,
            min_tolerated_losses,
        })
    }

    /// Computes the redundancy plan for the given number of reliable nodes.
    ///
    /// With 4 reliable nodes or more, objects are erasure-coded over every
    /// node. Below that, or when erasure coding would need a single data
    /// fragment, objects are fully replicated on every node instead.
    ///
    /// # Errors
    ///
    /// Fails if there is no reliable node at all.
    pub fn plan(&self, reliable_nodes: u16) -> Result<RedundancyPlan, PlanError> {
        if reliable_nodes == 0 {
            return Err(PlanError::NoReliableNodes);
        }
        let by_percent =
            (u32::from(reliable_nodes) * u32::from(self.tolerated_loss_percent)).div_ceil(100);
        let target_losses = u16::try_from(by_percent)
            .unwrap_or(u16::MAX)
            .max(self.min_tolerated_losses);

        let scheme = match reliable_nodes.checked_sub(target_losses) {
            Some(data) if reliable_nodes >= MIN_ERASURE_CODING_NODES && data >= 2 => {
                Scheme::ErasureCoding {
                    data,
                    total: reliable_nodes,
                }
            }
            _ => Scheme::Replication {
                copies: reliable_nodes,
            },
        };
        Ok(RedundancyPlan {
            scheme,
            target_losses,
        })
    }
}

/// Below this many reliable nodes, erasure coding brings nothing over copies.
const MIN_ERASURE_CODING_NODES: u16 = 4;

/// How an object is spread over nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    /// Reed-Solomon: `total` fragments, any `data` of them rebuild the object.
    ErasureCoding {
        /// Fragments needed to rebuild the object (k).
        data: u16,
        /// Fragments produced (n), one per node.
        total: u16,
    },
    /// Full copies of the object, one per node.
    Replication {
        /// Number of copies.
        copies: u16,
    },
}

impl Scheme {
    /// Whether the parameters can describe a stored object: at least one
    /// copy, or at least one data and one recovery fragment.
    #[must_use]
    pub fn is_valid(self) -> bool {
        match self {
            Self::ErasureCoding { data, total } => data >= 1 && data < total,
            Self::Replication { copies } => copies >= 1,
        }
    }

    /// Fragments needed to rebuild the object, and fragments produced.
    fn data_and_total(self) -> (u16, u16) {
        match self {
            Self::ErasureCoding { data, total } => (data, total),
            Self::Replication { copies } => (1, copies),
        }
    }
}

/// Result of applying a [`RedundancyPolicy`] to the current set of nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RedundancyPlan {
    scheme: Scheme,
    target_losses: u16,
}

impl RedundancyPlan {
    /// The scheme to encode objects with.
    #[must_use]
    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    /// Number of nodes that can be lost simultaneously without losing data.
    #[must_use]
    pub fn tolerated_losses(&self) -> u16 {
        let (data, total) = self.scheme.data_and_total();
        total - data
    }

    /// Whether the current nodes cannot tolerate as many losses as the
    /// policy asks for. Data is still stored, but the registry should warn.
    #[must_use]
    pub fn is_degraded(&self) -> bool {
        self.tolerated_losses() < self.target_losses
    }

    /// Share of the contributed space that holds user data, rounded down.
    #[must_use]
    pub fn usable_percent(&self) -> u8 {
        let (data, total) = self.scheme.data_and_total();
        let percent = u32::from(data) * 100 / u32::from(total);
        u8::try_from(percent).unwrap_or(100)
    }

    /// Useful bytes that `raw` bytes of fragments hold: `raw × k / n`.
    ///
    /// Quotas and usage are kept in raw bytes (every fragment counts); this
    /// converts them for display.
    #[must_use]
    pub fn usable_bytes(&self, raw: u64) -> u64 {
        let (data, total) = self.scheme.data_and_total();
        let usable = u128::from(raw) * u128::from(data) / u128::from(total);
        u64::try_from(usable).unwrap_or(u64::MAX)
    }

    /// Raw bytes of fragments needed to store `usable` useful bytes:
    /// `usable × n / k`, rounded up.
    #[must_use]
    pub fn raw_bytes(&self, usable: u64) -> u64 {
        let (data, total) = self.scheme.data_and_total();
        let raw = (u128::from(usable) * u128::from(total)).div_ceil(u128::from(data));
        u64::try_from(raw).unwrap_or(u64::MAX)
    }
}

/// Invalid [`RedundancyPolicy`] settings.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    /// Tolerating the loss of every node leaves nothing to rebuild from.
    #[error("tolerated loss percentage must be below 100, got {0}")]
    LossPercentTooHigh(u8),
    /// A policy must tolerate at least one lost node.
    #[error("minimum tolerated losses must be at least 1")]
    NoMinimumLosses,
}

/// Why no redundancy plan can be computed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PlanError {
    /// There is no reliable node to store anything on.
    #[error("no reliable node available")]
    NoReliableNodes,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_with_ten_reliable_nodes_tolerates_three_losses() {
        let plan = RedundancyPolicy::default()
            .plan(10)
            .expect("10 nodes is enough");

        assert_eq!(plan.scheme(), Scheme::ErasureCoding { data: 7, total: 10 });
        assert_eq!(plan.tolerated_losses(), 3);
    }
    #[test]
    fn six_reliable_nodes_keep_two_thirds_of_the_space_usable() {
        let plan = RedundancyPolicy::default()
            .plan(6)
            .expect("6 nodes is enough");

        assert_eq!(plan.scheme(), Scheme::ErasureCoding { data: 4, total: 6 });
        assert_eq!(plan.usable_percent(), 66);
    }
    #[test]
    fn minimum_tolerated_losses_wins_over_a_low_percentage() {
        let policy = RedundancyPolicy::new(10, 2).expect("valid policy");

        let plan = policy.plan(5).expect("5 nodes is enough");

        assert_eq!(plan.scheme(), Scheme::ErasureCoding { data: 3, total: 5 });
    }

    #[test]
    fn policy_rejects_tolerating_every_node() {
        assert_eq!(
            RedundancyPolicy::new(100, 2),
            Err(PolicyError::LossPercentTooHigh(100))
        );
    }

    #[test]
    fn policy_rejects_zero_minimum_losses() {
        assert_eq!(
            RedundancyPolicy::new(30, 0),
            Err(PolicyError::NoMinimumLosses)
        );
    }
    #[test]
    fn fewer_than_four_reliable_nodes_fall_back_to_full_replication() {
        let plan = RedundancyPolicy::default()
            .plan(3)
            .expect("3 nodes is enough");

        assert_eq!(plan.scheme(), Scheme::Replication { copies: 3 });
        assert_eq!(plan.tolerated_losses(), 2);
        assert_eq!(plan.usable_percent(), 33);
        assert!(!plan.is_degraded());
    }

    #[test]
    fn raw_bytes_convert_to_usable_bytes_with_the_exact_ratio() {
        let replicated = RedundancyPolicy::default().plan(3).expect("3 nodes");
        let coded = RedundancyPolicy::default().plan(6).expect("6 nodes");

        // 250 GB given on three nodes, three copies: a third is usable.
        assert_eq!(replicated.usable_bytes(250_000_000_000), 83_333_333_333);
        assert_eq!(coded.usable_bytes(600), 400);
        assert_eq!(replicated.raw_bytes(277), 831);
        assert_eq!(coded.raw_bytes(401), 602, "rounded up");
        assert_eq!(coded.usable_bytes(u64::MAX), u64::MAX / 6 * 4 + 2);
        assert_eq!(replicated.raw_bytes(u64::MAX), u64::MAX, "saturates");
    }

    #[test]
    fn plan_is_degraded_when_nodes_cannot_meet_the_minimum_losses() {
        let plan = RedundancyPolicy::default()
            .plan(2)
            .expect("2 nodes still store data");

        assert_eq!(plan.scheme(), Scheme::Replication { copies: 2 });
        assert_eq!(plan.tolerated_losses(), 1);
        assert!(plan.is_degraded());
    }

    #[test]
    fn single_node_stores_one_copy_and_tolerates_nothing() {
        let plan = RedundancyPolicy::default()
            .plan(1)
            .expect("1 node still stores data");

        assert_eq!(plan.scheme(), Scheme::Replication { copies: 1 });
        assert_eq!(plan.tolerated_losses(), 0);
        assert!(plan.is_degraded());
    }

    #[test]
    fn high_loss_percentage_on_few_nodes_replicates_everywhere() {
        let policy = RedundancyPolicy::new(90, 2).expect("valid policy");

        let plan = policy.plan(4).expect("4 nodes is enough");

        assert_eq!(plan.scheme(), Scheme::Replication { copies: 4 });
        assert_eq!(plan.tolerated_losses(), 3);
        assert!(plan.is_degraded());
    }

    #[test]
    fn no_reliable_node_means_no_plan() {
        assert_eq!(
            RedundancyPolicy::default().plan(0),
            Err(PlanError::NoReliableNodes)
        );
    }
}
