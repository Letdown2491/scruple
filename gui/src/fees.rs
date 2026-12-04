use scruple::params::MIN_RELAY_FEE_PER_BYTE;

#[derive(Debug, Clone, Default)]
pub struct MempoolEntrySummary {
    pub txid: String,
    pub fee: u64,
    pub bytes: usize,
    pub fee_per_byte: f64,
    pub inputs: usize,
    pub outputs: usize,
}

#[derive(Debug, Clone, Default)]
pub struct MempoolSummary {
    pub count: usize,
    pub bytes: usize,
    pub txs: Vec<MempoolEntrySummary>,
}

/// Live fee-rate presets in `grains/byte` derived from the embedded node's mempool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeeRatePresets {
    pub min: u64,
    pub normal: u64,
    pub priority: u64,
    pub mempool_txs: usize,
}

impl Default for FeeRatePresets {
    fn default() -> Self {
        Self {
            min: MIN_RELAY_FEE_PER_BYTE,
            normal: (MIN_RELAY_FEE_PER_BYTE * 2).max(2),
            priority: (MIN_RELAY_FEE_PER_BYTE * 5).max(5),
            mempool_txs: 0,
        }
    }
}

impl FeeRatePresets {
    /// Compute `Min`, `Normal` (median), and `Priority` (90th percentile + 1) fee rates
    /// from the live mempool, always clamped to `>= MIN_RELAY_FEE_PER_BYTE`.
    pub fn from_mempool(summary: &MempoolSummary) -> Self {
        let min = MIN_RELAY_FEE_PER_BYTE.max(1);
        if summary.txs.is_empty() {
            return Self {
                min,
                normal: (min * 2).max(2),
                priority: (min * 5).max(5),
                mempool_txs: 0,
            };
        }
        let mut rates: Vec<f64> = summary
            .txs
            .iter()
            .map(|t| {
                if t.fee_per_byte.is_finite() && t.fee_per_byte > 0.0 {
                    t.fee_per_byte
                } else {
                    (t.fee as f64) / (t.bytes.max(1) as f64)
                }
            })
            .collect();
        rates.sort_by(|a, b| a.total_cmp(b));

        let p50 = percentile(&rates, 0.50);
        let p90 = percentile(&rates, 0.90);

        let normal = (p50.ceil() as u64).max(min);
        let priority = (p90.ceil() as u64)
            .max(normal.saturating_add(1))
            .max(min);

        Self {
            min,
            normal,
            priority,
            mempool_txs: summary.count.max(summary.txs.len()),
        }
    }
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return MIN_RELAY_FEE_PER_BYTE as f64;
    }
    let idx = ((sorted.len() - 1) as f64 * p.clamp(0.0, 1.0)).ceil() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fee_presets_empty_mempool_respect_min_relay() {
        let summary = MempoolSummary::default();
        let presets = FeeRatePresets::from_mempool(&summary);
        assert_eq!(presets.min, MIN_RELAY_FEE_PER_BYTE);
        assert!(presets.normal >= presets.min);
        assert!(presets.priority >= presets.normal);
        assert_eq!(presets.mempool_txs, 0);
    }

    #[test]
    fn fee_presets_from_congested_mempool() {
        let txs = vec![1.0, 2.0, 3.0, 5.0, 10.0, 12.0, 20.0]
            .into_iter()
            .enumerate()
            .map(|(i, rate)| MempoolEntrySummary {
                txid: format!("{i:064x}"),
                fee: (rate as u64) * 350,
                bytes: 350,
                fee_per_byte: rate,
                inputs: 1,
                outputs: 2,
            })
            .collect();
        let summary = MempoolSummary {
            count: 7,
            bytes: 7 * 350,
            txs,
        };
        let presets = FeeRatePresets::from_mempool(&summary);
        assert_eq!(presets.min, MIN_RELAY_FEE_PER_BYTE);
        assert_eq!(presets.normal, 5);
        assert_eq!(presets.priority, 20);
        assert_eq!(presets.mempool_txs, 7);
    }
}
