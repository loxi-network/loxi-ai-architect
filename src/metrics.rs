//! Authenticated historical observations supplied by the host, never a worker
//! self-certified aggregate. No measurement or ranking is performed here.
use crate::{ai::*, core::IdempotencyKey, Error, Result};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_METRIC_SAMPLES: usize = 4096;
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Completed,
    Failed,
    Cancelled,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TerminalSource {
    DataPlane,
    GridRelay,
    ArchitectTerminal,
}
/// Host must establish actual source, correlation and custody of the raw
/// sample. Declared runtime alone is NOT evidence.
#[derive(Clone, PartialEq, Eq)]
pub struct DecodeEvidence {
    pub observed_ollama: bool,
    pub output_tokens: u64,
    pub duration_ns: u64,
    pub terminal_tokens: u64,
    pub usage_tokens: u64,
    pub tool_calls: bool,
}
#[derive(Clone, PartialEq, Eq)]
pub struct ExecutionSample {
    pub key: IdempotencyKey,
    pub dimensions: ExecutionDimensions,
    pub ended_ms: u64,
    pub outcome: Outcome,
    pub terminal_source: TerminalSource,
    pub queue_ms: Option<u64>,
    pub execution_ms: Option<u64>,
    pub ttft_ms: Option<u64>,
    pub decode: Option<DecodeEvidence>,
    /// Exact observed measurements only, not MIME claims or worker labels.
    pub assets: Vec<(MetricKind, u64)>,
}

fn eligible(s: &ExecutionSample, now: u64) -> bool {
    s.key.validate().is_ok()
        && s.key.domain.0 .0 == DOMAIN
        && s.dimensions.validate().is_ok()
        && s.ended_ms >= now.saturating_sub(MAX_COHORT_WINDOW_MS)
        && s.ended_ms <= now
        && !(s.outcome == Outcome::Completed
            && s.terminal_source == TerminalSource::ArchitectTerminal)
}

// Outer None = ineligible provenance; Some(None) = valid observation
// not exactly representable. Do not silently bias an aggregate by dropping
// an eligible but unrepresentable decode observation.
fn tps(s: &ExecutionSample) -> Option<Option<u64>> {
    let d = s.decode.as_ref()?;
    if s.outcome != Outcome::Completed
        || !d.observed_ollama
        || d.tool_calls
        || d.output_tokens == 0
        || d.duration_ns == 0
        || d.output_tokens != d.terminal_tokens
        || d.output_tokens != d.usage_tokens
        || s.dimensions.runtime != LabelField::Runtime.commitment("ollama").ok()?
        || s.dimensions.output != Modality::Text
        || !matches!(
            s.dimensions.operation,
            Operation::Llm | Operation::StructuredOutput
        )
        || s.ttft_ms? > s.execution_ms?
        || u128::from(d.duration_ns) > u128::from(s.execution_ms?) * 1_000_000
    {
        return None;
    }
    let numerator = u128::from(d.output_tokens) * 1_000_000_000_000;
    let divisor = u128::from(d.duration_ns);
    if numerator % divisor != 0 {
        return Some(None);
    }
    Some(
        u64::try_from(numerator / divisor)
            .ok()
            .filter(|n| *n <= MAX_DECLARED_COUNT),
    )
}

fn exact_mean(values: &[u64]) -> Option<u64> {
    if values.is_empty() || values.iter().any(|n| *n > MAX_DECLARED_COUNT) {
        return None;
    }
    let sum: u128 = values.iter().map(|n| u128::from(*n)).sum();
    let count = values.len() as u128;
    if sum % count != 0 {
        return None;
    }
    u64::try_from(sum / count).ok()
}

/// Deduplicate by authenticated Core key. Conflicting observations for any
/// one key invalidate that key entirely (including a malformed duplicate).
/// Host must restrict samples to the authorized domain/scope before returning.
pub(crate) fn cohorts(
    samples: Vec<ExecutionSample>,
    now: u64,
) -> Result<BTreeMap<Digest, ExecutionCohort>> {
    if samples.len() > MAX_METRIC_SAMPLES {
        return Err(Error::Limit);
    }
    let mut unique = BTreeMap::new();
    let mut conflict = BTreeSet::new();
    for s in samples {
        let Ok(key) = crate::core::digest(&s.key) else {
            continue;
        };
        if !eligible(&s, now)
            || s.assets.len() > 5
            || s.assets.windows(2).any(|w| w[0].0 >= w[1].0)
            || s.assets.iter().any(|(k, _)| {
                !matches!(
                    k,
                    MetricKind::ImageCount
                        | MetricKind::VideoFrames
                        | MetricKind::VideoDurationMs
                        | MetricKind::AudioDurationMs
                        | MetricKind::RenderedFrames
                )
            })
        {
            conflict.insert(key);
            unique.remove(&key);
            continue;
        }
        if conflict.contains(&key) {
            continue;
        }
        if let Some(previous) = unique.get(&key) {
            if previous != &s {
                unique.remove(&key);
                conflict.insert(key);
            }
        } else {
            unique.insert(key, s);
        }
    }
    let mut groups: BTreeMap<Digest, Vec<ExecutionSample>> = BTreeMap::new();
    for s in unique.into_values() {
        groups.entry(digest(&s.dimensions)?).or_default().push(s);
    }
    let mut result = BTreeMap::new();
    for (key, rows) in groups {
        let n = rows.len() as u32;
        let dimensions = rows[0].dimensions.clone();
        let mut c = ExecutionCohort {
            dimensions,
            window_start_ms: now.saturating_sub(MAX_COHORT_WINDOW_MS),
            window_end_ms: now,
            first_observed_ms: rows.iter().map(|s| s.ended_ms).min().unwrap(),
            last_observed_ms: rows.iter().map(|s| s.ended_ms).max().unwrap(),
            sample_count: n,
            outcomes: CohortOutcomes {
                completed: 0,
                failed: 0,
                cancelled: 0,
            },
            terminal_sources: CohortTerminalSources {
                data_plane: 0,
                grid_relay: 0,
                architect_terminal: 0,
            },
            metrics: List(vec![]),
        };
        let mut metrics: BTreeMap<MetricKind, Vec<u64>> = BTreeMap::new();
        let mut omit_tps = false;
        for s in &rows {
            match s.terminal_source {
                TerminalSource::DataPlane => c.terminal_sources.data_plane += 1,
                TerminalSource::GridRelay => c.terminal_sources.grid_relay += 1,
                TerminalSource::ArchitectTerminal => c.terminal_sources.architect_terminal += 1,
            }
            let mut add = |kind, value: Option<u64>| {
                if let Some(v) = value.filter(|n| *n <= MAX_DECLARED_COUNT) {
                    metrics.entry(kind).or_default().push(v);
                }
            };
            add(MetricKind::QueueMs, s.queue_ms);
            match s.outcome {
                Outcome::Completed => {
                    c.outcomes.completed += 1;
                    add(MetricKind::ExecutionMs, s.execution_ms);
                    add(
                        MetricKind::TtftMs,
                        s.ttft_ms
                            .filter(|v| s.execution_ms.is_some_and(|ms| *v <= ms)),
                    );
                    match tps(s) {
                        Some(Some(value)) => add(MetricKind::TextTokensPerSecondMilli, Some(value)),
                        Some(None) => omit_tps = true,
                        None => {}
                    }
                    for (k, v) in &s.assets {
                        add(*k, Some(*v));
                    }
                }
                Outcome::Failed => c.outcomes.failed += 1,
                Outcome::Cancelled => c.outcomes.cancelled += 1,
            }
        }
        if u64::from(c.outcomes.completed) * 10_000 % u64::from(n) == 0 {
            c.metrics.0.push(MetricObservation {
                kind: MetricKind::SuccessRateBps,
                value: u64::from(c.outcomes.completed) * 10_000 / u64::from(n),
                sample_count: n,
            });
        }
        for (kind, values) in metrics {
            if omit_tps && kind == MetricKind::TextTokensPerSecondMilli {
                continue;
            }
            if let Some(value) = exact_mean(&values) {
                let m = MetricObservation {
                    kind,
                    value,
                    sample_count: values.len() as u32,
                };
                // Reuse domain contract to reject incompatible metric kinds.
                let mut probe = c.clone();
                probe.metrics = List(vec![m.clone()]);
                if probe.validate().is_ok() {
                    c.metrics.0.push(m);
                }
            }
        }
        c.metrics.0.sort_by_key(|m| m.kind);
        c.validate()?;
        result.insert(key, c);
    }
    Ok(result)
}
