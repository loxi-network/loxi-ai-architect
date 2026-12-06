use crate::{
    ai::*,
    core as c,
    metrics::{cohorts, ExecutionSample},
    sdk, Error, Result,
};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
};

pub const MAX_WORKERS: usize = 1024;
pub const MAX_DECLARATIONS: usize = 64;
pub const SNAPSHOT_TTL_MS: u64 = 30_000;
pub const MAX_SNAPSHOTS: usize = 32;
pub const MAX_OWNER_SNAPSHOTS: usize = 4;
pub const MAX_SNAPSHOT_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_CACHE_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_CURSOR_BYTES: usize = 1024;

/// Trusted authorization, not a user-provided selector list. Commitment must
/// change with any entitlement/scope revision (including worker/data visibility).
#[derive(Clone)]
pub struct CatalogueScope {
    pub commitment: Digest,
    pub profiles: Vec<c::ProfileRef>,
    pub expires_ms: u64,
}

/// Authenticated source record. Host verifies signed announcement/session,
/// live observation, inventory, exact registered worker and owner scope.
/// Fields are still validated structurally here; declarations are not measured.
#[derive(Clone, PartialEq, Eq)]
pub struct WorkerRecord {
    pub announcement: c::WorkerAnnouncement,
    pub observation: c::GridObservation,
    pub models: Vec<ModelDeclaration>,
    /// Historic single logical slot per worker, None = unknown.
    pub slots_total: Option<u32>,
}

pub struct CatalogueSource {
    pub workers: Vec<WorkerRecord>,
    /// None = unavailable evidence; not zero observations.
    pub samples: Option<Vec<ExecutionSample>>,
}

/// Exact claims to be authenticated by a real host MAC/signature. The seal
/// returned to the client MUST be opaque and reveal no owner/session data.
pub struct CursorClaims<'a> {
    pub snapshot: Digest,
    pub offset: u32,
    pub filter_digest: Digest,
    pub page_size: u16,
    pub scope: &'a CatalogueScope,
    pub identity: &'a sdk::OwnerIdentity,
    pub policy_digest: Digest,
    pub grid: c::ServiceId,
    pub expires_ms: u64,
}

pub trait CatalogueHost: sdk::DomainAuthority {
    /// Fresh scope bound to authenticated identity and registry; no implied
    /// access to all registered profiles. Host ensures non-regressive scope.
    fn scope(
        &mut self,
        credential: &Self::Credential,
        identity: &sdk::OwnerIdentity,
        registry: &sdk::DomainRegistry,
    ) -> Result<CatalogueScope>;
    /// Complete authenticated owner-scoped snapshot; errors are not empty.
    /// Bound reads before allocating; read-only, no reservation or signing task.
    fn source(
        &mut self,
        credential: &Self::Credential,
        identity: &sdk::OwnerIdentity,
        registry: &sdk::DomainRegistry,
        scope: &CatalogueScope,
    ) -> Result<CatalogueSource>;
    /// Fresh unique opaque ID, unpredictable, with no owner or worker bytes.
    fn snapshot_id(&mut self) -> Result<Digest>;
    fn seal_cursor(&mut self, claims: &CursorClaims<'_>) -> Result<Vec<u8>>;
    fn verify_cursor(&mut self, claims: &CursorClaims<'_>, seal: &[u8]) -> Result<()>;
    /// Authoritative live rate/usage guard, also covers cursor continuations.
    fn charge_search(&mut self, identity: &sdk::OwnerIdentity) -> Result<()>;
}

#[derive(Clone)]
pub struct Cursor {
    pub snapshot: Digest,
    pub offset: u32,
    pub seal: Vec<u8>,
}
pub struct SearchPage {
    pub page: CataloguePage,
    pub next: Option<Cursor>,
}
impl SearchPage {
    /// Price is unknown for EVERY offer, never interpreted as zero/free.
    pub fn price(&self) -> Option<()> {
        None
    }
}
pub(crate) struct Access {
    pub registry: sdk::DomainRegistry,
    pub identity: sdk::OwnerIdentity,
    pub scope: CatalogueScope,
    pub policy_digest: Digest,
    pub deadline: u64,
}
pub(crate) fn checked_registry<H: CatalogueHost>(
    host: &mut H,
    fence: &RefCell<ViewFence>,
) -> Result<sdk::DomainRegistry> {
    let mut fence = fence.borrow_mut();
    let registry = match host.registry() {
        Ok(r) => r,
        Err(e) => {
            fence.close();
            return Err(e);
        }
    };
    if let Err(e) = registry.validate() {
        fence.close();
        fence.blocked_until = fence.blocked_until.max(registry.now_ms);
        return Err(e);
    }
    if registry.policy.domain.0 .0 != DOMAIN {
        fence.close();
        fence.blocked_until = fence.blocked_until.max(registry.now_ms);
        return Err(Error::Unauthorized);
    }
    fence.check(&registry)?;
    Ok(registry)
}
pub(crate) fn access<H: CatalogueHost>(
    host: &mut H,
    credential: &H::Credential,
    fence: &RefCell<ViewFence>,
) -> Result<Access> {
    let registry = checked_registry(host, fence)?;
    let identity = host.authenticate(credential)?;
    identity.owner.validate()?;
    if registry.policy.domain.0 .0 != DOMAIN
        || identity.owner.authority != registry.policy.authority
        || !crate::nonzero(identity.session)
        || identity.expires_ms <= registry.now_ms
    {
        return Err(Error::Unauthorized);
    }
    let scope = host.scope(credential, &identity, &registry)?;
    if !crate::nonzero(scope.commitment)
        || scope.expires_ms <= registry.now_ms
        || scope.profiles.len() > sdk::MAX_PROFILES
        || scope
            .profiles
            .windows(2)
            .any(|w| w[0].identity >= w[1].identity)
    {
        return Err(Error::Unauthorized);
    }
    for r in &scope.profiles {
        if !registry
            .profiles
            .iter()
            .any(|p| p.reference().is_ok_and(|x| x == *r))
        {
            return Err(Error::Unauthorized);
        }
    }
    let deadline = registry
        .revocation
        .deadline(registry.confirmed_through_ms, registry.now_ms)?
        .min(identity.expires_ms)
        .min(scope.expires_ms);
    let policy_digest = c::digest(&registry.policy)?;
    Ok(Access {
        registry,
        identity,
        scope,
        policy_digest,
        deadline,
    })
}
impl Access {
    pub(crate) fn permits(&self, profile: &c::ProfileRef) -> bool {
        self.scope.profiles.contains(profile)
    }
    pub(crate) fn same_scope(&self, other: &Self) -> bool {
        self.identity.owner == other.identity.owner
            && self.identity.session == other.identity.session
            && self.scope.commitment == other.scope.commitment
            && self.scope.profiles == other.scope.profiles
            && self.registry.grid == other.registry.grid
            && self.policy_digest == other.policy_digest
    }
}

#[derive(Default)]
pub(crate) struct ViewFence {
    last: Option<(c::ServiceId, c::AuthorityId, u64, u64, u64, Digest)>,
    blocked_until: u64,
}
impl ViewFence {
    fn close(&mut self) {
        if let Some((_, _, now, watermark, _, _)) = self.last {
            self.blocked_until = self.blocked_until.max(now).max(watermark.saturating_add(1));
        }
    }
    fn check(&mut self, r: &sdk::DomainRegistry) -> Result<()> {
        let policy_digest = c::digest(&r.policy)?;
        if self
            .last
            .is_some_and(|(grid, authority, now, watermark, generation, policy)| {
                r.grid != grid
                    || r.policy.authority != authority
                    || r.now_ms < now
                    || r.confirmed_through_ms < watermark
                    || r.policy.generation < generation
                    || (r.policy.generation == generation && policy_digest != policy)
            })
            || r.confirmed_through_ms < self.blocked_until
        {
            self.close();
            self.blocked_until = self.blocked_until.max(r.now_ms);
            return Err(Error::Stale);
        }
        self.last = Some((
            r.grid,
            r.policy.authority,
            r.now_ms,
            r.confirmed_through_ms,
            r.policy.generation,
            policy_digest,
        ));
        self.blocked_until = 0;
        Ok(())
    }
}

struct Snapshot {
    owner: sdk::OwnerIdentity,
    scope: CatalogueScope,
    policy_digest: Digest,
    grid: c::ServiceId,
    filter_digest: Digest,
    size: u16,
    pages: Vec<CataloguePage>,
    bytes: usize,
    expires_ms: u64,
}
impl Snapshot {
    fn claims(&self, page: &CataloguePage, offset: u32) -> CursorClaims<'_> {
        CursorClaims {
            snapshot: page.snapshot,
            offset,
            filter_digest: self.filter_digest,
            page_size: self.size,
            scope: &self.scope,
            identity: &self.owner,
            policy_digest: self.policy_digest,
            grid: self.grid,
            expires_ms: self.expires_ms,
        }
    }
    fn permits(&self, a: &Access) -> bool {
        self.owner.owner == a.identity.owner
            && self.owner.session == a.identity.session
            && self.scope.commitment == a.scope.commitment
            && self.scope.profiles == a.scope.profiles
            && self.policy_digest == a.policy_digest
            && self.grid == a.registry.grid
            && a.registry.now_ms < self.expires_ms
            && self.expires_ms <= a.deadline
    }
}

/// Serialized local read-only search cache. No scheduling or offers reserved.
/// Never use this cache as live execution permission.
#[derive(Default)]
pub struct Catalogue {
    snapshots: BTreeMap<Digest, Snapshot>,
    fence: Rc<RefCell<ViewFence>>,
}
impl Catalogue {
    pub fn new() -> Self {
        Self::default()
    }
    pub(crate) fn with_fence(fence: Rc<RefCell<ViewFence>>) -> Self {
        Self {
            snapshots: BTreeMap::new(),
            fence,
        }
    }
    fn live<H: CatalogueHost>(
        &mut self,
        host: &mut H,
        credential: &H::Credential,
    ) -> Result<Access> {
        let a = match access(host, credential, &self.fence) {
            Ok(a) => a,
            Err(e) => {
                if self.fence.borrow().blocked_until != 0 {
                    self.snapshots.clear();
                }
                return Err(e);
            }
        };
        self.snapshots
            .retain(|_, s| s.expires_ms > a.registry.now_ms && s.policy_digest == a.policy_digest);
        Ok(a)
    }

    pub fn search<H: CatalogueHost>(
        &mut self,
        host: &mut H,
        credential: &H::Credential,
        filter: &ProfileFilter,
        page_size: u16,
    ) -> Result<SearchPage> {
        filter.validate()?;
        if page_size == 0 || page_size as usize > MAX_PAGE_ENTRIES {
            return Err(Error::Limit);
        }
        let a = self.live(host, credential)?;
        host.charge_search(&a.identity)?;
        let source = host.source(credential, &a.identity, &a.registry, &a.scope)?;
        let (mut entries, coverage) = project(source, &a)?;
        let now = a.registry.now_ms;
        let mut expiry = a.deadline.min(now.saturating_add(SNAPSHOT_TTL_MS));
        // Snapshot is complete and conservative, including unmatched rows.
        for entry in &entries {
            expiry = expiry.min(entry.validity.expires_ms);
        }
        let mut matched = Vec::new();
        for entry in entries.drain(..) {
            if filter.matches_at(&entry, now)? {
                matched.push(entry);
            }
        }
        let id = host.snapshot_id()?;
        if !crate::nonzero(id) || self.snapshots.contains_key(&id) || expiry <= now {
            return Err(Error::Unavailable);
        }
        let validity = c::Validity {
            issued_ms: now,
            expires_ms: expiry,
        };
        let total_matches = u32::try_from(matched.len()).map_err(|_| Error::Limit)?;
        let mut pages = Vec::new();
        let mut offset = 0u32;
        let mut rows = Vec::new();
        let mut bytes = 0usize;
        for entry in matched {
            rows.push(entry);
            let probe = CataloguePage {
                snapshot: id,
                validity: validity.clone(),
                coverage: coverage.clone(),
                offset,
                total_matches,
                entries: List(rows.clone()),
            };
            if rows.len() > page_size as usize || encode(&probe).is_err() {
                let last = rows.pop().ok_or(Error::Limit)?;
                if rows.is_empty() {
                    return Err(Error::Limit);
                }
                let page = CataloguePage {
                    entries: List(std::mem::take(&mut rows)),
                    ..probe
                };
                bytes = bytes
                    .checked_add(encode(&page)?.len())
                    .ok_or(Error::Limit)?;
                offset += page.entries.0.len() as u32;
                pages.push(page);
                rows.push(last);
            }
        }
        let page = CataloguePage {
            snapshot: id,
            validity,
            coverage,
            offset,
            total_matches,
            entries: List(rows),
        };
        bytes = bytes
            .checked_add(encode(&page)?.len())
            .ok_or(Error::Limit)?;
        pages.push(page);
        if bytes > MAX_SNAPSHOT_BYTES {
            return Err(Error::Limit);
        }
        let current = self.live(host, credential)?;
        if !a.same_scope(&current) || current.registry.now_ms >= expiry || expiry > current.deadline
        {
            return Err(Error::Stale);
        }
        let stored = Snapshot {
            owner: a.identity,
            scope: a.scope,
            policy_digest: a.policy_digest,
            grid: a.registry.grid,
            filter_digest: digest(filter)?,
            size: page_size,
            pages,
            bytes,
            expires_ms: expiry,
        };
        let first = stored.pages[0].clone();
        let next = Self::next_cursor(host, &stored, 0)?;
        // Revalidate after cursor signing, before any response or cache commit.
        let final_access = self.live(host, credential)?;
        if !stored.permits(&final_access) {
            return Err(Error::Stale);
        }
        if next.is_some() {
            let current_bytes: usize = self.snapshots.values().map(|s| s.bytes).sum();
            if self.snapshots.len() >= MAX_SNAPSHOTS
                || current_bytes.saturating_add(bytes) > MAX_CACHE_BYTES
                || self
                    .snapshots
                    .values()
                    .filter(|s| s.owner.owner == stored.owner.owner)
                    .count()
                    >= MAX_OWNER_SNAPSHOTS
            {
                return Err(Error::Limit);
            }
            self.snapshots.insert(id, stored);
        }
        Ok(SearchPage { page: first, next })
    }
    fn next_cursor<H: CatalogueHost>(
        host: &mut H,
        s: &Snapshot,
        index: usize,
    ) -> Result<Option<Cursor>> {
        let Some(page) = s.pages.get(index + 1) else {
            return Ok(None);
        };
        let seal = host.seal_cursor(&s.claims(page, page.offset))?;
        if seal.is_empty() || seal.len() > MAX_CURSOR_BYTES {
            return Err(Error::Invalid);
        }
        Ok(Some(Cursor {
            snapshot: page.snapshot,
            offset: page.offset,
            seal,
        }))
    }
    pub fn resume<H: CatalogueHost>(
        &mut self,
        host: &mut H,
        credential: &H::Credential,
        cursor: &Cursor,
    ) -> Result<SearchPage> {
        if cursor.offset == 0 || cursor.seal.is_empty() || cursor.seal.len() > MAX_CURSOR_BYTES {
            return Err(Error::Invalid);
        }
        let a = self.live(host, credential)?;
        host.charge_search(&a.identity)?;
        let s = self
            .snapshots
            .get(&cursor.snapshot)
            .ok_or(Error::Unavailable)?;
        if !s.permits(&a) {
            return Err(Error::Unauthorized);
        }
        let index = s
            .pages
            .iter()
            .position(|p| p.offset == cursor.offset)
            .ok_or(Error::Invalid)?;
        let page = s.pages[index].clone();
        host.verify_cursor(&s.claims(&page, cursor.offset), &cursor.seal)?;
        let next = Self::next_cursor(host, s, index)?;
        let current = self.live(host, credential)?;
        if !self
            .snapshots
            .get(&cursor.snapshot)
            .is_some_and(|s| s.permits(&current))
        {
            return Err(Error::Stale);
        }
        Ok(SearchPage { page, next })
    }
}

struct Group {
    profile: ProfileDescriptor,
    providers: ProviderObservation,
    announced: u64,
    observed: u64,
    expiry: u64,
}
fn project(
    source: CatalogueSource,
    a: &Access,
) -> Result<(Vec<CatalogueEntry>, CatalogueCoverage)> {
    if source.workers.len() > MAX_WORKERS {
        return Err(Error::Limit);
    }
    let now = a.registry.now_ms;
    let mut coverage = CatalogueCoverage {
        accepted_workers: 0,
        rejected_workers: 0,
        expired_or_unknown_workers: 0,
        active_offers: 0,
        grouped_offers: 0,
        unresolved_offers: 0,
    };
    let mut workers = BTreeMap::new();
    let mut conflicts = BTreeSet::new();
    for mut w in source.workers {
        let id = w.announcement.worker;
        if conflicts.contains(&id) {
            continue;
        }
        // Canonicalize the declaration collection only (individual contracts
        // must already be canonical). Malformed copies invalidate the worker.
        if w.models.len() > MAX_DECLARATIONS || w.models.iter().any(|m| m.validate().is_err()) {
            conflicts.insert(id);
            workers.remove(&id);
            continue;
        }
        let mut normalized = BTreeMap::new();
        for m in std::mem::take(&mut w.models) {
            let key = digest(&m)?;
            if normalized.get(&key).is_some_and(|other| other != &m) {
                return Err(Error::Correlation);
            }
            normalized.insert(key, m);
        }
        w.models = normalized.into_values().collect();
        if let Some(previous) = workers.get(&id) {
            if previous != &w {
                workers.remove(&id);
                conflicts.insert(id);
            }
        } else {
            workers.insert(id, w);
        }
    }
    coverage.rejected_workers = conflicts.len() as u32;
    let mut groups: BTreeMap<Digest, Group> = BTreeMap::new();
    for w in workers.into_values() {
        let o = &w.observation;
        if w.models.len() > MAX_DECLARATIONS
            || w.announcement.validate().is_err()
            || o.validate().is_err()
            || o.grid != a.registry.grid
            || o.worker != w.announcement.worker
            || o.epoch != w.announcement.epoch
            || o.report != w.announcement.report
            || o.announcement_digest != c::digest(&w.announcement)?
            || !crate::nonzero(o.inventory_digest)
            || w.slots_total.is_some_and(|n| n != 1)
            || w.models.iter().any(|m| m.validate().is_err())
        {
            coverage.rejected_workers += 1;
            continue;
        }
        if o.live(
            now,
            a.registry.policy.freshness.report_ttl_ms,
            a.registry.policy.freshness.heartbeat_ttl_ms,
        )
        .is_err()
        {
            coverage.expired_or_unknown_workers += 1;
            continue;
        }
        let expiry = a
            .deadline
            .min(o.authenticated_until_ms)
            .min(o.observed_ms.saturating_add(MAX_CATALOGUE_TTL_MS))
            .min(o.reported_ms.saturating_add(MAX_DECLARATION_TTL_MS))
            .min(
                o.reported_ms
                    .saturating_add(a.registry.policy.freshness.report_ttl_ms),
            )
            .min(
                o.heartbeat_ms
                    .saturating_add(a.registry.policy.freshness.heartbeat_ttl_ms),
            );
        if expiry <= now {
            coverage.expired_or_unknown_workers += 1;
            continue;
        }
        let mut declarations: BTreeMap<Digest, ModelDeclaration> = BTreeMap::new();
        let mut invalid = false;
        let mut unresolved = 0u32;
        for model in w.models {
            if let Some(selector) = model.selector {
                if let Some(previous) = declarations.get(&selector) {
                    if previous != &model {
                        invalid = true;
                        break;
                    }
                } else {
                    declarations.insert(selector, model);
                }
            } else {
                unresolved += 1;
            }
        }
        if invalid {
            coverage.rejected_workers += 1;
            continue;
        }
        let mut eligible = Vec::new();
        for model in declarations.into_values() {
            let p = ProfileDescriptor { declaration: model };
            let identity = match p.identity() {
                Ok(v) => v,
                Err(_) => {
                    unresolved += 1;
                    continue;
                }
            };
            let r = identity.reference()?;
            // Contradictory capability or profile claims cannot become offers.
            if !w.announcement.declared_profiles.0.contains(&r.identity)
                || !identity
                    .capabilities
                    .0
                    .iter()
                    .all(|cap| w.announcement.declared_capabilities.0.contains(cap))
            {
                invalid = true;
                break;
            }
            if !a.registry.profiles.contains(&identity) || !a.permits(&r) {
                // Host must not return unauthorized declarations; do not leak their coverage.
                return Err(Error::Unauthorized);
            }
            eligible.push((r.identity, p));
        }
        if invalid {
            coverage.rejected_workers += 1;
            continue;
        }
        coverage.accepted_workers += 1;
        coverage.unresolved_offers += unresolved;
        coverage.active_offers += unresolved + eligible.len() as u32;
        coverage.grouped_offers += eligible.len() as u32;
        for (key, profile) in eligible {
            let g = groups.entry(key).or_insert_with(|| Group {
                profile: profile.clone(),
                providers: ProviderObservation {
                    providers: 0,
                    idle: 0,
                    held: 0,
                    unavailable: 0,
                    unknown: 0,
                    slots_total: Some(0),
                    slots_available: Some(0),
                },
                announced: o.reported_ms,
                observed: o.observed_ms,
                expiry,
            });
            if g.profile != profile {
                return Err(Error::Correlation);
            }
            g.announced = g.announced.min(o.reported_ms);
            g.observed = g.observed.min(o.observed_ms);
            g.expiry = g.expiry.min(expiry);
            let p = &mut g.providers;
            p.providers += 1;
            match o.availability {
                c::Availability::Idle => p.idle += 1,
                c::Availability::Held => p.held += 1,
                c::Availability::Unknown => p.unknown += 1,
                _ => p.unavailable += 1,
            }
            p.slots_total = p.slots_total.zip(w.slots_total).map(|(a, b)| a + b);
            p.slots_available = if p.slots_total.is_some() && p.unknown == 0 {
                Some(p.idle)
            } else {
                None
            };
        }
    }
    if groups.len() > sdk::MAX_PROFILES {
        return Err(Error::Limit);
    }
    let evidence = match source.samples {
        Some(samples) => cohorts(samples, now)?,
        None => BTreeMap::new(),
    };
    // Complete authorized snapshot, not just the filtered page.
    let mut matches: BTreeMap<Digest, Vec<Digest>> = BTreeMap::new();
    for (id, group) in &groups {
        let public = group.profile.public_projection()?;
        for op in &public.operations.0 {
            for modality in &public.output_modalities.0 {
                if let Ok(dimensions) = public.execution_dimensions(*op, *modality) {
                    let key = digest(&dimensions)?;
                    if evidence
                        .get(&key)
                        .is_some_and(|c| c.dimensions == dimensions)
                    {
                        matches.entry(key).or_default().push(*id);
                    }
                }
            }
        }
    }
    let mut entries = Vec::new();
    for (id, group) in groups {
        let ambiguous = matches
            .values()
            .any(|ids| ids.len() > 1 && ids.contains(&id));
        let mut attached = Vec::new();
        if !ambiguous {
            for (key, ids) in &matches {
                if ids.as_slice() == [id] {
                    attached.push(evidence[key].clone());
                }
            }
        }
        // More than 16 cohorts cannot be represented: omit rather than select.
        if attached.len() > 16 {
            attached.clear();
        }
        let cohort_evidence = if ambiguous {
            CohortEvidenceStatus::AmbiguousCurrentProfiles
        } else if attached.is_empty() {
            CohortEvidenceStatus::Unknown
        } else {
            CohortEvidenceStatus::ExecutionDimensionsOnly
        };
        let entry = CatalogueEntry {
            profile: group.profile.public_projection()?,
            validity: c::Validity {
                issued_ms: now,
                expires_ms: group.expiry,
            },
            oldest_announced_ms: group.announced,
            oldest_observed_ms: group.observed,
            providers: group.providers,
            cohort_evidence,
            cohorts: List(attached),
        };
        entry.validate()?;
        entries.push(entry);
    }
    Ok((entries, coverage))
}
