use crate::{
    codec::{enumeration, record},
    digest, nonzero, ordered, Capability, Digest, Error, ExecutionDimensions, List, Modality,
    Operation, PublicProfile, RegisteredProfile, Result, MAX_DECLARED_COUNT,
};
use loxi_core::{ProfileRef, Validity};

pub const MAX_CATALOGUE_TTL_MS: u64 = 60_000;
pub const MAX_DECLARATION_TTL_MS: u64 = 300_000;
pub const MAX_COHORT_WINDOW_MS: u64 = 86_400_000;
pub const MAX_PAGE_ENTRIES: usize = 64;

record!(
/// Observation of aggregate Grid lease state, not physical capacity, a
/// reservation or runtime attestation. Unknown is counted explicitly.
/// SlotsTotal is a complete aggregate of declared slot counts (if known);
/// SlotsAvailable is a complete aggregate of Grid-observed slot state.
ProviderObservation, 9, {
    providers: u32, idle: u32, held: u32, unavailable: u32, unknown: u32,
    slots_total: Option<u32>, slots_available: Option<u32>
}, |v: &ProviderObservation| {
    if v.providers == 0
        || u64::from(v.idle) + u64::from(v.held) + u64::from(v.unavailable) + u64::from(v.unknown) != u64::from(v.providers)
        || v.slots_total.is_some_and(|n| n < v.providers)
        || v.slots_available.is_some() && v.slots_total.is_none()
        || matches!((v.slots_available, v.slots_total), (Some(a), Some(t)) if a > t)
        || v.slots_available.is_some() && v.unknown != 0
        || v.slots_available.is_some_and(|n| (v.idle == 0) != (n == 0) || n < v.idle) {
        return Err(Error::Invalid);
    }
    Ok(())
});
impl ProviderObservation {
    pub fn available_providers(&self) -> Option<u32> {
        if self.unknown == 0 {
            Some(self.idle)
        } else {
            None
        }
    }
}

// Units are fixed by kind, with no float, implicit unit or provenance claim.
enumeration!(MetricKind {
    QueueMs = 1, TtftMs = 2, ExecutionMs = 3, TextTokensPerSecondMilli = 4,
    SuccessRateBps = 5, ImageCount = 6, VideoFrames = 7,
    VideoDurationMs = 8, AudioDurationMs = 9, RenderedFrames = 10
});
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetricSource {
    ArchitectObservedNotHardwareAttested,
    WorkerReportedRuntimeDecodeCountersNotIndependentlyMetered,
    ArchitectTerminalOutcomesNotQuality,
    ArchitectObservedOutputNotContentProof,
}
impl MetricKind {
    pub fn source(self) -> MetricSource {
        match self {
            Self::QueueMs | Self::TtftMs | Self::ExecutionMs => {
                MetricSource::ArchitectObservedNotHardwareAttested
            }
            Self::TextTokensPerSecondMilli => {
                MetricSource::WorkerReportedRuntimeDecodeCountersNotIndependentlyMetered
            }
            Self::SuccessRateBps => MetricSource::ArchitectTerminalOutcomesNotQuality,
            _ => MetricSource::ArchitectObservedOutputNotContentProof,
        }
    }
    fn supports(self, dimensions: &ExecutionDimensions) -> bool {
        match self {
            Self::QueueMs | Self::ExecutionMs | Self::SuccessRateBps => true,
            Self::TtftMs => {
                dimensions.output == Modality::Text
                    && matches!(
                        dimensions.operation,
                        Operation::Llm | Operation::ToolCalling | Operation::StructuredOutput
                    )
            }
            Self::TextTokensPerSecondMilli => {
                dimensions.output == Modality::Text
                    && matches!(
                        dimensions.operation,
                        Operation::Llm | Operation::StructuredOutput
                    )
            }
            Self::ImageCount => dimensions.output == Modality::Image,
            Self::VideoFrames | Self::VideoDurationMs => dimensions.output == Modality::Video,
            Self::AudioDurationMs => dimensions.output == Modality::Audio,
            Self::RenderedFrames => dimensions.operation == Operation::Render,
        }
    }
}
record!(MetricObservation, 10, {
    kind: MetricKind, value: u64, sample_count: u32
}, |v: &MetricObservation| {
    if v.sample_count == 0 || v.value > MAX_DECLARED_COUNT
        || (v.kind == MetricKind::SuccessRateBps && v.value > 10_000) {
        return Err(Error::Invalid);
    }
    Ok(())
});

record!(CohortOutcomes, 17, { completed: u32, failed: u32, cancelled: u32 }, |_: &CohortOutcomes| Ok(()));
record!(CohortTerminalSources, 18, {
    data_plane: u32, grid_relay: u32, architect_terminal: u32
}, |_: &CohortTerminalSources| Ok(()));

record!(
/// Historical evidence for declared *execution dimensions*, not a measured
/// full profile, benchmark, performance guarantee or proof of quality.
/// Missing metrics mean unknown. No ranking or metric collection.
ExecutionCohort, 11, {
    dimensions: ExecutionDimensions,
    window_start_ms: u64, window_end_ms: u64,
    first_observed_ms: u64, last_observed_ms: u64,
    sample_count: u32, outcomes: CohortOutcomes, terminal_sources: CohortTerminalSources,
    metrics: List<MetricObservation, 10>
}, |v: &ExecutionCohort| {
    v.dimensions.validate()?;
    let duration = v.window_end_ms.checked_sub(v.window_start_ms).ok_or(Error::Invalid)?;
    if duration == 0 || duration > MAX_COHORT_WINDOW_MS
        || v.first_observed_ms < v.window_start_ms || v.first_observed_ms > v.last_observed_ms
        || v.last_observed_ms > v.window_end_ms || v.sample_count == 0
        || u64::from(v.outcomes.completed) + u64::from(v.outcomes.failed) + u64::from(v.outcomes.cancelled) != u64::from(v.sample_count)
        || u64::from(v.terminal_sources.data_plane) + u64::from(v.terminal_sources.grid_relay) + u64::from(v.terminal_sources.architect_terminal) != u64::from(v.sample_count)
        || u64::from(v.outcomes.completed) > u64::from(v.terminal_sources.data_plane) + u64::from(v.terminal_sources.grid_relay)
        || v.metrics.0.windows(2).any(|w| w[0].kind >= w[1].kind) {
        return Err(Error::Invalid);
    }
    for metric in &v.metrics.0 {
        metric.validate()?;
        let eligible_samples = match metric.kind {
            MetricKind::QueueMs | MetricKind::SuccessRateBps => v.sample_count,
            _ => v.outcomes.completed,
        };
        if !metric.kind.supports(&v.dimensions) || metric.sample_count > eligible_samples
            || metric.kind == MetricKind::SuccessRateBps &&
                (metric.sample_count != v.sample_count ||
                 metric.value * u64::from(v.sample_count) != u64::from(v.outcomes.completed) * 10_000) {
            return Err(Error::Binding);
        }
    }
    Ok(())
});

enumeration!(CohortEvidenceStatus {
    Unknown = 1, ExecutionDimensionsOnly = 2, AmbiguousCurrentProfiles = 3
});

record!(
/// Public projection without raw selectors, worker IDs, owner, topology,
/// secrets, payment data, per-worker offers or implicit recommendation.
CatalogueEntry, 12, {
    profile: PublicProfile,
    validity: Validity,
    oldest_announced_ms: u64, oldest_observed_ms: u64,
    providers: ProviderObservation,
    cohort_evidence: CohortEvidenceStatus,
    cohorts: List<ExecutionCohort, 16>
}, |v: &CatalogueEntry| {
    v.profile.validate()?;
    v.validity.validate()?;
    v.providers.validate()?;
    if v.oldest_announced_ms > v.oldest_observed_ms || v.oldest_observed_ms > v.validity.issued_ms
        || v.validity.expires_ms > v.oldest_observed_ms.checked_add(MAX_CATALOGUE_TTL_MS).ok_or(Error::Overflow)?
        || v.validity.expires_ms > v.oldest_announced_ms.checked_add(MAX_DECLARATION_TTL_MS).ok_or(Error::Overflow)?
        || (v.cohort_evidence == CohortEvidenceStatus::ExecutionDimensionsOnly) == v.cohorts.0.is_empty() {
        return Err(Error::Invalid);
    }
    let mut previous = None;
    for c in &v.cohorts.0 {
        c.validate()?;
        if c.window_start_ms < v.validity.issued_ms.saturating_sub(MAX_COHORT_WINDOW_MS)
            || c.window_end_ms > v.validity.issued_ms ||
            c.dimensions != v.profile.execution_dimensions(c.dimensions.operation, c.dimensions.output)? {
            return Err(Error::Binding);
        }
        let key = digest(&c.dimensions)?;
        if previous.is_some_and(|p| p >= key) { return Err(Error::Order); }
        previous = Some(key);
    }
    Ok(())
});
impl CatalogueEntry {
    pub fn reference(&self) -> Result<ProfileRef> {
        self.profile.validate()?;
        Ok(self.profile.reference.clone())
    }
    pub fn bind_descriptor(&self, descriptor: &RegisteredProfile) -> Result<()> {
        self.validate()?;
        self.profile.bind_descriptor(descriptor)
    }
}

record!(CatalogueCoverage, 19, {
    accepted_workers: u32, rejected_workers: u32, expired_or_unknown_workers: u32,
    active_offers: u32, grouped_offers: u32, unresolved_offers: u32
}, |v: &CatalogueCoverage| {
    if u64::from(v.grouped_offers) + u64::from(v.unresolved_offers) != u64::from(v.active_offers)
        || v.accepted_workers == 0 && v.active_offers != 0 {
        return Err(Error::Invalid);
    }
    Ok(())
});

record!(
/// Read-only page of a snapshot, sorted by Core ProfileRef identity digest,
/// not relevance, performance or price. Pagination authenticity, cursors,
/// completeness and live authorization belong to the future catalogue service.
CataloguePage, 13, {
    snapshot: Digest, validity: Validity, coverage: CatalogueCoverage, offset: u32, total_matches: u32,
    entries: List<CatalogueEntry, MAX_PAGE_ENTRIES>
}, |v: &CataloguePage| {
    v.validity.validate()?;
    v.coverage.validate()?;
    if v.entries.0.len() > MAX_PAGE_ENTRIES { return Err(Error::Limit); }
    let count = u32::try_from(v.entries.0.len()).map_err(|_| Error::Limit)?;
    let end = v.offset.checked_add(count).ok_or(Error::Overflow)?;
    if !nonzero(&v.snapshot) || v.validity.expires_ms - v.validity.issued_ms > MAX_CATALOGUE_TTL_MS ||
        end > v.total_matches || v.total_matches > v.coverage.grouped_offers || (count == 0 && (v.offset != 0 || v.total_matches != 0)) {
        return Err(Error::Invalid);
    }
    let mut previous = None;
    let mut grouped_in_page = 0u64;
    for entry in &v.entries.0 {
        entry.validate()?;
        if entry.validity.issued_ms > v.validity.issued_ms || entry.validity.expires_ms < v.validity.expires_ms
            || entry.providers.providers > v.coverage.accepted_workers {
            return Err(Error::Binding);
        }
        let key = entry.reference()?.identity;
        if previous.is_some_and(|p| p >= key) { return Err(Error::Order); }
        previous = Some(key);
        grouped_in_page = grouped_in_page.checked_add(u64::from(entry.providers.providers)).ok_or(Error::Overflow)?;
    }
    if grouped_in_page > u64::from(v.coverage.grouped_offers) { return Err(Error::Binding); }
    // At least reject ambiguity visible inside this page. A host must check
    // the entire authorized snapshot before including any cohort.
    for (i, entry) in v.entries.0.iter().enumerate() {
        for cohort in &entry.cohorts.0 {
            if v.entries.0.iter().enumerate().any(|(j, other)| i != j &&
                other.profile.execution_dimensions(cohort.dimensions.operation, cohort.dimensions.output)
                    .is_ok_and(|dims| dims == cohort.dimensions)) {
                return Err(Error::Binding);
            }
        }
    }
    Ok(())
});

record!(CountRange, 14, { min: Option<u64>, max: Option<u64> }, |v: &CountRange| {
    if (v.min.is_none() && v.max.is_none()) ||
        v.min.is_some_and(|n| n > MAX_DECLARED_COUNT) || v.max.is_some_and(|n| n > MAX_DECLARED_COUNT) ||
        matches!((v.min, v.max), (Some(a), Some(b)) if a > b) {
        return Err(Error::Invalid);
    }
    Ok(())
});
impl CountRange {
    pub fn matches(&self, actual: Option<u64>) -> bool {
        self.validate().is_ok()
            && actual
                .is_some_and(|n| self.min.is_none_or(|a| n >= a) && self.max.is_none_or(|b| n <= b))
    }
}
enumeration!(AvailabilityFilter { Available = 1, Unavailable = 2 });

record!(
/// Closed exact/AND filters; no preference ranking, pricing, unknown-value
/// wildcard, unverified full-profile metrics or effective-context filters.
ProfileFilter, 15, {
    profile: Option<ProfileRef>, selector: Option<Digest>, artifact_commitment: Option<Digest>,
    version: Option<Digest>, quantization: Option<Digest>, runtime: Option<Digest>,
    runtime_version: Option<Digest>, family: Option<Digest>, name: Option<Digest>,
    total_parameters: Option<CountRange>, active_parameters: Option<CountRange>,
    context_tokens: Option<CountRange>, providers: Option<CountRange>,
    available_providers: Option<CountRange>, slots_total: Option<CountRange>,
    slots_available: Option<CountRange>, availability: Option<AvailabilityFilter>,
    required_inputs: List<Modality, 8>, required_outputs: List<Modality, 8>,
    required_operations: List<Operation, 12>, required_capabilities: List<Capability, 3>,
    excluded_capabilities: List<Capability, 3>, required_specializations: List<Digest, 32>
}, |v: &ProfileFilter| {
    if v.profile.as_ref().is_some_and(|r| !crate::profile::valid_profile_ref(r)) ||
        [v.selector,v.artifact_commitment,v.version,v.quantization,v.runtime,v.runtime_version,v.family,v.name]
            .iter().flatten().any(|d| !nonzero(d)) ||
        v.required_specializations.0.iter().any(|d| !nonzero(d)) {
        return Err(Error::Invalid);
    }
    ordered(&v.required_inputs.0)?;
    ordered(&v.required_outputs.0)?;
    ordered(&v.required_operations.0)?;
    ordered(&v.required_capabilities.0)?;
    ordered(&v.excluded_capabilities.0)?;
    if v.required_capabilities.0.iter().any(|c| v.excluded_capabilities.0.contains(c)) ||
        [v.total_parameters.as_ref(),v.active_parameters.as_ref(),v.context_tokens.as_ref()]
            .into_iter().flatten().any(|r| r.min == Some(0) || r.max == Some(0)) {
        return Err(Error::Invalid);
    }
    ordered(&v.required_specializations.0)?;
    Ok(())
});

impl Default for ProfileFilter {
    fn default() -> Self {
        Self {
            profile: None,
            selector: None,
            artifact_commitment: None,
            version: None,
            quantization: None,
            runtime: None,
            runtime_version: None,
            family: None,
            name: None,
            total_parameters: None,
            active_parameters: None,
            context_tokens: None,
            providers: None,
            available_providers: None,
            slots_total: None,
            slots_available: None,
            availability: None,
            required_inputs: List(alloc::vec::Vec::new()),
            required_outputs: List(alloc::vec::Vec::new()),
            required_operations: List(alloc::vec::Vec::new()),
            required_capabilities: List(alloc::vec::Vec::new()),
            excluded_capabilities: List(alloc::vec::Vec::new()),
            required_specializations: List(alloc::vec::Vec::new()),
        }
    }
}
impl ProfileFilter {
    pub fn matches_at(&self, entry: &CatalogueEntry, now_ms: u64) -> Result<bool> {
        self.validate()?;
        entry.validate()?;
        // Structural freshness only; supplied now is not a trusted clock.
        entry.validity.live(now_ms, 0)?;
        let d = &entry.profile;
        let p = &entry.providers;
        let labels_match = [
            (self.selector, Some(d.selector)),
            (self.artifact_commitment, Some(d.artifact_commitment)),
            (self.version, Some(d.version)),
            (self.quantization, Some(d.quantization)),
            (self.runtime, Some(d.runtime)),
            (self.runtime_version, Some(d.runtime_version)),
            (self.family, d.family),
            (self.name, d.name),
        ]
        .into_iter()
        .all(|(query, value)| query.is_none() || query == value);
        let ranges_match = [
            (self.total_parameters.as_ref(), d.total_parameters),
            (self.active_parameters.as_ref(), d.active_parameters),
            (self.context_tokens.as_ref(), Some(d.context_tokens)),
            (self.providers.as_ref(), Some(u64::from(p.providers))),
            (
                self.available_providers.as_ref(),
                p.available_providers().map(u64::from),
            ),
            (self.slots_total.as_ref(), p.slots_total.map(u64::from)),
            (
                self.slots_available.as_ref(),
                p.slots_available.map(u64::from),
            ),
        ]
        .into_iter()
        .all(|(query, value)| query.is_none_or(|q| q.matches(value)));
        let availability_match = self.availability.is_none_or(|a| {
            p.available_providers().is_some_and(|n| match a {
                AvailabilityFilter::Available => n > 0,
                AvailabilityFilter::Unavailable => n == 0,
            })
        });
        let exact_profile_match = match &self.profile {
            Some(r) => *r == entry.reference()?,
            None => true,
        };
        Ok(labels_match
            && ranges_match
            && availability_match
            && exact_profile_match
            && self
                .required_inputs
                .0
                .iter()
                .all(|m| entry.profile.inputs().contains(m))
            && self
                .required_outputs
                .0
                .iter()
                .all(|m| entry.profile.outputs().contains(m))
            && self
                .required_operations
                .0
                .iter()
                .all(|op| entry.profile.operations().contains(op))
            && self
                .required_capabilities
                .0
                .iter()
                .all(|c| entry.profile.supports(*c))
            && self
                .excluded_capabilities
                .0
                .iter()
                .all(|c| !entry.profile.supports(*c))
            && self.required_specializations.0.iter().all(|s| {
                d.specializations
                    .as_ref()
                    .is_some_and(|xs| xs.0.contains(s))
            }))
    }
}
