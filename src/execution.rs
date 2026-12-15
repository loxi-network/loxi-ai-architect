use crate::{
    ai,
    catalogue::{access, checked_registry, Access, Catalogue, CatalogueHost, ViewFence},
    core as c, sdk, Error, Result,
};
use std::{cell::RefCell, rc::Rc};

/// Private exact domain preimages, obtained only from the authenticated
/// registry and existing durable request/prepare record.
#[derive(Clone)]
struct Binding {
    task: c::TaskRequest,
    profile: ai::RegisteredProfile,
    parameters: ai::TaskParameters,
    original_session: c::Digest,
}
impl Binding {
    fn private(&self) -> PrivateTask<'_> {
        PrivateTask {
            request: &self.task,
            profile: &self.profile,
            parameters: &self.parameters,
        }
    }
    fn from_history(history: &sdk::RequestHistory, preimages: PrivatePreimages) -> Result<Self> {
        let registered = &history
            .registration
            .as_ref()
            .ok_or(Error::Unavailable)?
            .registered;
        if registered.profile != preimages.profile.profile
            || registered.manifest != preimages.profile.manifest
            || registered.key.profile != history.task.requirement.profile
            || registered.key.operation != history.task.requirement.operation
            || history.original_session.0 == [0; 32]
        {
            return Err(Error::Correlation);
        }
        let parameters = ai::TaskParameters::decode_bound(
            &preimages.parameters,
            &history.task,
            &preimages.profile,
        )?;
        Ok(Self {
            task: history.task.clone(),
            profile: preimages.profile,
            parameters,
            original_session: history.original_session,
        })
    }
}

/// Live preparation from the one generic consumer session. No public
/// constructor or restoration of the handle; it is not a start/data permit.
pub struct PreparedTask {
    binding: Binding,
    handle: sdk::Handle,
}
impl PreparedTask {
    pub fn request_id(&self) -> c::RequestId {
        self.binding.task.key.request
    }
    pub fn profile_ref(&self) -> &c::ProfileRef {
        &self.binding.task.requirement.profile
    }
    pub fn semantic_digest(&self) -> Result<c::Digest> {
        Ok(self.binding.task.semantic_digest()?)
    }
    /// Privileged programmatic caller only; not a Principal/UI projection.
    /// Store this exact original request, not the ephemeral handle.
    pub fn original_request(&self) -> &c::TaskRequest {
        &self.binding.task
    }
    pub(crate) fn private(&self) -> PrivateTask<'_> {
        self.binding.private()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TaskEffect<'a> {
    Discover,
    Entry,
    Propose(&'a c::Offer),
    Admit(&'a c::SignedAdmission),
    Confirm,
    Dispatch,
    Status,
    Cancel,
    Result,
}
impl TaskEffect<'_> {
    fn mutates(self) -> bool {
        matches!(
            self,
            Self::Admit(_) | Self::Confirm | Self::Dispatch | Self::Cancel
        )
    }
    fn execution(self) -> bool {
        !matches!(self, Self::Status | Self::Cancel | Self::Result)
    }
}

#[derive(Clone, Copy)]
pub struct PrivateTask<'a> {
    pub request: &'a c::TaskRequest,
    pub profile: &'a ai::RegisteredProfile,
    pub parameters: &'a ai::TaskParameters,
}
pub struct PrivatePreimages {
    pub profile: ai::RegisteredProfile,
    pub parameters: Vec<u8>,
}

/// Trusted AI specialization of the existing generic consumer host.
/// ConsumerAuthority::prepare_data_once must authenticate the exact AI codec,
/// private bytes, refs and policy before materialization; remember_prepared
/// persists the original preimages in the same request record. No new ledger.
pub trait AiHost: CatalogueHost + sdk::ConsumerAuthority {
    fn descriptor(
        &mut self,
        credential: &Self::Credential,
        identity: &sdk::OwnerIdentity,
        profile: &c::ProfileRef,
    ) -> Result<ai::RegisteredProfile>;

    /// Exact private bytes from the authenticated prepare intent (Prepare)
    /// or original historical record (Result). Never reconstruct from a new
    /// catalogue. No read/execute permission from possession of history alone.
    /// Bound reads before allocation; authenticate current scope independently.
    fn private_preimages(
        &mut self,
        credential: &Self::Credential,
        history: &sdk::RequestHistory,
        purpose: sdk::ConsumerPurpose,
    ) -> Result<PrivatePreimages>;

    /// Read-only AI preflight: actual registered/verified artifact, adapter
    /// support, FreeOnly eligibility, owned refs, content, quotas and private
    /// data policy. No reservation, grant, staging or provider dispatch.
    fn preflight(
        &mut self,
        credential: &Self::Credential,
        identity: &sdk::OwnerIdentity,
        task: PrivateTask<'_>,
    ) -> Result<()>;

    /// Real serialized gate for EACH authenticated Grid call. Verify exact
    /// purpose/current authority, original request and grant, selected offer,
    /// physical eligibility and live policy at the effect boundary. Live
    /// execution gets exact private preimages; history does not require them
    /// or current profile eligibility. Status/Result require original logical
    /// session; explicit Cancel has its own fresh authority. Revalidate
    /// before/after, no retry, no reusable permit, uncertainty after possible
    /// mutation. Durable submit/cancel attempt is the generic host record.
    fn with_task_access<R>(
        &mut self,
        credential: &Self::Credential,
        identity: &sdk::OwnerIdentity,
        task: &c::TaskRequest,
        private: Option<PrivateTask<'_>>,
        grant: &c::SignedOwnerGrant,
        effect: TaskEffect<'_>,
        operation: impl FnOnce() -> Result<R>,
    ) -> Result<R>;
}

struct Active<C> {
    credential: C,
    identity: sdk::OwnerIdentity,
    purpose: sdk::ConsumerPurpose,
    scope: Option<c::Digest>,
    task: c::TaskRequest,
    binding: Option<Binding>,
    result_window: RefCell<Option<ResultWindow>>,
}

// Preserve the first authenticated Result access (including the SDK's
// publication lookup) through the domain-specific child reads and disclosure.
// Current authority binds this read; historical registration is checked
// independently against the original request, not the current catalogue.
#[derive(PartialEq, Eq)]
struct ResultScope {
    route: sdk::ConsumerRoute,
    revision: u64,
    generation: u64,
    policy: c::Digest,
    registry: c::Digest,
    consent: c::Digest,
}
struct ResultWindow {
    scope: ResultScope,
    now: u64,
    mono: u64,
    end: u64,
    mono_end: u64,
}
impl<C> Active<C> {
    fn check_result_access(
        &self,
        route: &sdk::ConsumerRoute,
        registry: &sdk::DomainRegistry,
        identity: &sdk::OwnerIdentity,
        access: &sdk::ConsumerAccess,
    ) -> Result<()> {
        if self.purpose != sdk::ConsumerPurpose::Result
            || !same_identity(&self.identity, identity)
            || identity.session.0 == [0; 32]
            || identity.owner.authority != registry.policy.authority
            || route.grid != registry.grid
            || route.authority_epoch != registry.authority_epoch
            || route.domain != registry.policy.domain
            || access.registry_digest.0 == [0; 32]
            || access.consent_digest.0 == [0; 32]
        {
            return Err(Error::Unauthorized);
        }
        let now = access.now_ms;
        let mono = access.monotonic_ms;
        if now == 0 || now < registry.now_ms {
            return Err(Error::Stale);
        }
        // Same effective bounds as SDK ClockTracker. Revocation is evaluated
        // at the access sample, not the earlier registry callback's clock.
        let end = access
            .expires_ms
            .min(identity.expires_ms)
            .min(self.identity.expires_ms)
            .min(
                registry
                    .revocation
                    .deadline(registry.confirmed_through_ms, now)?,
            )
            .min(now.checked_add(c::MAX_TTL_MS).ok_or(Error::Limit)?);
        let scope = ResultScope {
            route: route.clone(),
            revision: registry.registry_revision,
            generation: registry.policy.generation,
            policy: c::digest(&registry.policy)?,
            registry: access.registry_digest,
            consent: access.consent_digest,
        };
        let mut slot = self.result_window.borrow_mut();
        if let Some(window) = slot.as_mut() {
            if window.scope != scope {
                return Err(Error::Unauthorized);
            }
            if now < window.now || mono < window.mono {
                return Err(Error::Stale);
            }
            let end = end.min(window.end);
            let duration = end
                .checked_sub(now)
                .filter(|d| *d > 0)
                .ok_or(Error::Stale)?;
            // A shorter authority deadline tightens the original monotonic
            // anchor. A refreshed scope or a slower UTC clock cannot extend it.
            let mono_end = window
                .mono_end
                .checked_sub(window.end - end)
                .ok_or(Error::Stale)?
                .min(mono.checked_add(duration).ok_or(Error::Limit)?);
            if mono >= mono_end {
                return Err(Error::Stale);
            }
            window.now = now;
            window.mono = mono;
            window.end = end;
            window.mono_end = mono_end;
        } else {
            let duration = end
                .checked_sub(now)
                .filter(|d| *d > 0)
                .ok_or(Error::Stale)?;
            *slot = Some(ResultWindow {
                scope,
                now,
                mono,
                end,
                mono_end: mono.checked_add(duration).ok_or(Error::Limit)?,
            });
        }
        Ok(())
    }
}
type Shared<H> = Rc<RefCell<H>>;
type Calls<C> = Rc<RefCell<Option<Active<C>>>>;
type PreparedSlot = Rc<RefCell<Option<Binding>>>;
struct Clear<C>(Calls<C>);
impl<C> Drop for Clear<C> {
    fn drop(&mut self) {
        self.0.borrow_mut().take();
    }
}

fn same_identity(a: &sdk::OwnerIdentity, b: &sdk::OwnerIdentity) -> bool {
    a.owner == b.owner && a.session == b.session
}
fn check_live<H: AiHost>(
    host: &mut H,
    credential: &H::Credential,
    a: &Access,
    binding: &Binding,
) -> Result<()> {
    let task = &binding.task;
    if task.key.owner != a.identity.owner
        || binding.original_session != a.identity.session
        || !a.permits(&task.requirement.profile)
        || !a
            .registry
            .profiles
            .iter()
            .any(|p| p.profile == binding.profile.profile && p.manifest == binding.profile.manifest)
    {
        return Err(Error::Unauthorized);
    }
    a.registry.policy.permits_task(
        task,
        &binding.profile.identity()?,
        &binding.profile.manifest,
    )?;
    task.requirement.start_window.live(a.registry.now_ms, 0)?;
    binding.parameters.bind(task, &binding.profile)?;
    host.preflight(credential, &a.identity, binding.private())
}
fn check_registered(
    profile: &ai::RegisteredProfile,
    operation: &sdk::RegisteredOperation,
) -> Result<()> {
    profile.validate()?;
    if profile.profile != operation.profile
        || profile.manifest != operation.manifest
        || profile.reference()? != operation.key.profile
    {
        return Err(Error::Correlation);
    }
    Ok(())
}
fn authenticated<H: AiHost>(
    host: &mut H,
    credential: &H::Credential,
    fence: &RefCell<ViewFence>,
) -> Result<(sdk::DomainRegistry, sdk::OwnerIdentity)> {
    let registry = checked_registry(host, fence)?;
    let identity = host.authenticate(credential)?;
    identity.owner.validate()?;
    if identity.owner.authority != registry.policy.authority
        || identity.session.0 == [0; 32]
        || identity.expires_ms <= registry.now_ms
    {
        return Err(Error::Unauthorized);
    }
    Ok((registry, identity))
}

struct Authority<H: AiHost> {
    host: Shared<H>,
    active: Calls<H::Credential>,
    fence: Rc<RefCell<ViewFence>>,
    prepared: PreparedSlot,
}
impl<H: AiHost> Authority<H> {
    fn check(&self, task: &c::TaskRequest, identity: Option<&sdk::OwnerIdentity>) -> Result<()> {
        let active = self.active.borrow();
        let call = active.as_ref().ok_or(Error::Unauthorized)?;
        if call.task != *task || identity.is_some_and(|i| !same_identity(i, &call.identity)) {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
    fn revalidate(&self, task: &c::TaskRequest) -> Result<()> {
        self.check(task, None)?;
        let active = self.active.borrow();
        let call = active.as_ref().ok_or(Error::Unauthorized)?;
        let mut host = self.host.borrow_mut();
        if let Some(binding) = &call.binding {
            let a = access(&mut *host, &call.credential, &self.fence)?;
            if !same_identity(&a.identity, &call.identity) || Some(a.scope.commitment) != call.scope
            {
                return Err(Error::Unauthorized);
            }
            check_live(&mut *host, &call.credential, &a, binding)?;
        } else {
            let (_, identity) = authenticated(&mut *host, &call.credential, &self.fence)?;
            if !same_identity(&identity, &call.identity) {
                return Err(Error::Unauthorized);
            }
        }
        Ok(())
    }
}
impl<H: AiHost> sdk::DomainAuthority for Authority<H> {
    type Credential = H::Credential;
    fn registry(&mut self) -> Result<sdk::DomainRegistry> {
        checked_registry(&mut *self.host.borrow_mut(), &self.fence)
    }
    fn authenticate(&mut self, credential: &Self::Credential) -> Result<sdk::OwnerIdentity> {
        let id = self.host.borrow_mut().authenticate(credential)?;
        if self
            .active
            .borrow()
            .as_ref()
            .is_some_and(|a| !same_identity(&id, &a.identity))
        {
            return Err(Error::Unauthorized);
        }
        Ok(id)
    }
    fn issue_owner_grant(
        &mut self,
        credential: &Self::Credential,
        identity: &sdk::OwnerIdentity,
        task: &c::TaskRequest,
    ) -> Result<c::SignedOwnerGrant> {
        self.check(task, Some(identity))?;
        self.revalidate(task)?;
        self.host
            .borrow_mut()
            .issue_owner_grant(credential, identity, task)
    }
    fn admission_context(
        &mut self,
        credential: &Self::Credential,
        task: &c::TaskRequest,
        grant: &c::SignedOwnerGrant,
    ) -> Result<c::CredentialContext> {
        self.revalidate(task)?;
        self.host
            .borrow_mut()
            .admission_context(credential, task, grant)
    }
    fn sign_admission(
        &mut self,
        credential: &Self::Credential,
        task: &c::TaskRequest,
        grant: &c::SignedOwnerGrant,
        selected_offer: &c::Offer,
        exact: &c::Admission,
    ) -> Result<c::SignedAdmission> {
        self.revalidate(task)?;
        self.host
            .borrow_mut()
            .sign_admission(credential, task, grant, selected_offer, exact)
    }
}
impl<H: AiHost> sdk::ConsumerAuthority for Authority<H> {
    fn consumer_access(
        &mut self,
        credential: &Self::Credential,
        route: &sdk::ConsumerRoute,
        registry: &sdk::DomainRegistry,
        identity: &sdk::OwnerIdentity,
        purpose: sdk::ConsumerPurpose,
    ) -> Result<sdk::ConsumerAccess> {
        if self
            .active
            .borrow()
            .as_ref()
            .is_some_and(|a| a.purpose != purpose || !same_identity(&a.identity, identity))
        {
            return Err(Error::Unauthorized);
        }
        let access = self
            .host
            .borrow_mut()
            .consumer_access(credential, route, registry, identity, purpose)?;
        if let Some(call) = self.active.borrow().as_ref() {
            if purpose == sdk::ConsumerPurpose::Result {
                // Preserve ClockTracker's own fail-closed latch on regressive
                // SDK samples. It sees the raw regression and rejects it;
                // the domain window must not intercept that error first.
                let regressed = access.now_ms < registry.now_ms
                    || call
                        .result_window
                        .borrow()
                        .as_ref()
                        .is_some_and(|w| access.now_ms < w.now || access.monotonic_ms < w.mono);
                if !regressed {
                    call.check_result_access(route, registry, identity, &access)?;
                }
            }
        }
        Ok(access)
    }
    fn registered_operations(
        &mut self,
        credential: &Self::Credential,
        route: &sdk::ConsumerRoute,
        registry: &sdk::DomainRegistry,
        filter: &sdk::OperationFilter,
    ) -> Result<Vec<sdk::RegisteredOperation>> {
        let mut host = self.host.borrow_mut();
        let identity = host.authenticate(credential)?;
        let rows = host.registered_operations(credential, route, registry, filter)?;
        if rows.len() > sdk::MAX_PROFILES {
            return Err(Error::Limit);
        }
        // Reject inconsistent rows, rather than silently filter or invent a
        // registered operation from an unresolved model declaration.
        for row in &rows {
            let profile = host.descriptor(credential, &identity, &row.key.profile)?;
            check_registered(&profile, row)?;
        }
        Ok(rows)
    }
    fn prepare_data_once(
        &mut self,
        credential: &Self::Credential,
        preparation: &sdk::Preparation<'_>,
    ) -> Result<Option<c::PayloadRef>> {
        let mut host = self.host.borrow_mut();
        let profile = host.descriptor(
            credential,
            preparation.identity,
            &preparation.operation.key.profile,
        )?;
        check_registered(&profile, preparation.operation)?;
        host.prepare_data_once(credential, preparation)
    }
    fn remember_prepared(
        &mut self,
        credential: &Self::Credential,
        history: &sdk::RequestHistory,
    ) -> Result<()> {
        let mut host = self.host.borrow_mut();
        let a = access(&mut *host, credential, &self.fence)?;
        if history.route.grid != a.registry.grid
            || history.route.authority_epoch != a.registry.authority_epoch
            || history.task.key.domain != history.route.domain
            || history.registration.as_ref().is_none_or(|r| {
                r.registry_revision != a.registry.registry_revision
                    || r.policy_digest != a.policy_digest
            })
        {
            return Err(Error::Stale);
        }
        let private = host.private_preimages(credential, history, sdk::ConsumerPurpose::Prepare)?;
        let binding = Binding::from_history(history, private)?;
        check_live(&mut *host, credential, &a, &binding)?;
        let fresh = access(&mut *host, credential, &self.fence)?;
        if !a.same_scope(&fresh) {
            return Err(Error::Stale);
        }
        // Store through the original generic durable intent; the slot merely
        // transfers the checked private binding to this one synchronous call.
        if self.prepared.borrow().is_some() {
            return Err(Error::Conflict);
        }
        host.remember_prepared(credential, history)?;
        *self.prepared.borrow_mut() = Some(binding);
        Ok(())
    }
    fn request_history(
        &mut self,
        credential: &Self::Credential,
        route: &sdk::ConsumerRoute,
        task: &c::TaskRequest,
        purpose: sdk::ConsumerPurpose,
    ) -> Result<sdk::RequestHistory> {
        self.check(task, None)?;
        self.host
            .borrow_mut()
            .request_history(credential, route, task, purpose)
    }
    fn begin_submit(
        &mut self,
        credential: &Self::Credential,
        history: &sdk::RequestHistory,
        offer: &c::Offer,
    ) -> Result<()> {
        self.revalidate(&history.task)?;
        self.host
            .borrow_mut()
            .begin_submit(credential, history, offer)
    }
    fn begin_cancel(
        &mut self,
        credential: &Self::Credential,
        history: &sdk::RequestHistory,
    ) -> Result<()> {
        self.revalidate(&history.task)?;
        self.host.borrow_mut().begin_cancel(credential, history)
    }
}
impl<H: ResultHost> sdk::PublicationAuthority for Authority<H> {
    fn read_published(
        &mut self,
        credential: &Self::Credential,
        history: &sdk::RequestHistory,
        expected: &c::LeaseCorrelation,
        max_bytes: usize,
    ) -> Result<Option<sdk::PublicationReadback>> {
        self.revalidate(&history.task)?;
        self.host
            .borrow_mut()
            .read_published(credential, history, expected, max_bytes)
    }
}

struct Transport<H: AiHost, T> {
    host: Shared<H>,
    active: Calls<H::Credential>,
    inner: T,
    fence: Rc<RefCell<ViewFence>>,
}
impl<H: AiHost, T> Transport<H, T> {
    fn gate<R>(
        &mut self,
        task: &c::TaskRequest,
        grant: &c::SignedOwnerGrant,
        effect: TaskEffect<'_>,
        operation: impl FnOnce(&mut T) -> Result<R>,
    ) -> Result<R> {
        let active = self.active.borrow();
        let call = active.as_ref().ok_or(Error::Unauthorized)?;
        if call.task != *task {
            return Err(Error::Correlation);
        }
        let mut host = self.host.borrow_mut();
        let (registry, identity, private) = if effect.execution() {
            let binding = call.binding.as_ref().ok_or(Error::Unauthorized)?;
            let a = access(&mut *host, &call.credential, &self.fence)?;
            if Some(a.scope.commitment) != call.scope || !same_identity(&a.identity, &call.identity)
            {
                return Err(Error::Unauthorized);
            }
            check_live(&mut *host, &call.credential, &a, binding)?;
            (a.registry, a.identity, Some(binding.private()))
        } else {
            let (registry, identity) = authenticated(&mut *host, &call.credential, &self.fence)?;
            (registry, identity, None)
        };
        if !same_identity(&identity, &call.identity) {
            return Err(Error::Unauthorized);
        }
        grant.validate()?;
        let context = &grant.body.context;
        registry.policy.permits_credential(context)?;
        context
            .validity
            .live(registry.now_ms, registry.policy.freshness.issuance_skew_ms)?;
        if grant.body.key != task.key
            || grant.body.requirement_digest != task.semantic_digest()?
            || grant.body.session != identity.session
            || context.purpose != c::Purpose::OwnerGrant
            || context.audience != c::Audience::Grid
            || context.audience_id != registry.grid
            || context.validity.expires_ms > identity.expires_ms
        {
            return Err(Error::Correlation);
        }
        let mut invoked = false;
        let result = host.with_task_access(
            &call.credential,
            &identity,
            task,
            private,
            grant,
            effect,
            || {
                invoked = true;
                operation(&mut self.inner)
            },
        );
        if !invoked {
            return result.and(Err(if effect.mutates() {
                Error::Uncertain
            } else {
                Error::Unauthorized
            }));
        }
        if effect.mutates() {
            result.map_err(|_| Error::Uncertain)
        } else {
            result
        }
    }
}
impl<H: AiHost, T: sdk::GridTransport> sdk::GridTransport for Transport<H, T> {
    fn service(&self) -> c::ServiceId {
        self.inner.service()
    }
    fn catalogue(
        &mut self,
        task: &c::TaskRequest,
        grant: &c::SignedOwnerGrant,
    ) -> Result<Vec<c::Offer>> {
        self.gate(task, grant, TaskEffect::Discover, |t| {
            t.catalogue(task, grant)
        })
    }
    fn propose(
        &mut self,
        task: &c::TaskRequest,
        grant: &c::SignedOwnerGrant,
        context: c::CredentialContext,
        selected_offer: &c::Offer,
    ) -> Result<c::Admission> {
        self.gate(task, grant, TaskEffect::Propose(selected_offer), |t| {
            t.propose(task, grant, context, selected_offer)
        })
    }
    fn entry(
        &mut self,
        task: &c::TaskRequest,
        grant: &c::SignedOwnerGrant,
    ) -> Result<Option<c::JournalEntry>> {
        let purpose = self
            .active
            .borrow()
            .as_ref()
            .map(|a| a.purpose)
            .ok_or(Error::Unauthorized)?;
        let effect = match purpose {
            sdk::ConsumerPurpose::Submit => TaskEffect::Entry,
            _ => return Err(Error::Unauthorized),
        };
        self.gate(task, grant, effect, |t| t.entry(task, grant))
    }
    fn admit(
        &mut self,
        task: &c::TaskRequest,
        grant: &c::SignedOwnerGrant,
        admission: &c::SignedAdmission,
    ) -> Result<c::AdmissionOutcome> {
        self.gate(task, grant, TaskEffect::Admit(admission), |t| {
            t.admit(task, grant, admission)
        })
    }
    fn confirm_once(
        &mut self,
        task: &c::TaskRequest,
        grant: &c::SignedOwnerGrant,
    ) -> Result<c::ConfirmationOutcome> {
        self.gate(task, grant, TaskEffect::Confirm, |t| {
            t.confirm_once(task, grant)
        })
    }
    fn dispatch_once(&mut self, task: &c::TaskRequest, grant: &c::SignedOwnerGrant) -> Result<()> {
        self.gate(task, grant, TaskEffect::Dispatch, |t| {
            t.dispatch_once(task, grant)
        })
    }
    fn cancel(&mut self, task: &c::TaskRequest, grant: &c::SignedOwnerGrant) -> Result<()> {
        self.gate(task, grant, TaskEffect::Cancel, |t| t.cancel(task, grant))
    }
}
impl<H: AiHost, T: sdk::SettlementTransport> sdk::SettlementTransport for Transport<H, T> {
    fn read_owner(
        &mut self,
        task: &c::TaskRequest,
        grant: &c::SignedOwnerGrant,
    ) -> Result<Option<sdk::OwnerReadback>> {
        let purpose = self
            .active
            .borrow()
            .as_ref()
            .map(|a| a.purpose)
            .ok_or(Error::Unauthorized)?;
        let effect = match purpose {
            sdk::ConsumerPurpose::Status => TaskEffect::Status,
            sdk::ConsumerPurpose::Result => TaskEffect::Result,
            _ => return Err(Error::Unauthorized),
        };
        self.gate(task, grant, effect, |t| t.read_owner(task, grant))
    }
}

/// Minimal consumer projections; no private placement, proof, or grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmissionState {
    Dispatched,
    Existing,
    Conflict,
    CredentialReplay,
    Denied,
    Unknown,
}
pub struct Submission {
    pub state: SubmissionState,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettlementStatus {
    pub evidence: c::EvidenceKind,
    pub settled_ms: u64,
    /// ACK commitment only, not proof of publication or read permission.
    pub has_result_digest: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    pub state: c::TaskState,
    pub revision: u64,
    pub settlement: Option<SettlementStatus>,
}
pub struct TaskResult {
    pub status: ai::ResultStatus,
    pub outputs: Vec<ai::ResultOutput>,
}

/// Additional authorized reads of the child output refs after SDK-verified
/// publication. Host holds the real current historical read boundary through
/// the callback and final disclosure, authenticates exact original refs,
/// bounds allocation, verifies private content and enforces current scopes.
/// The report itself is exclusively the SDK's verified publication bytes.
pub trait ResultHost: AiHost + sdk::PublicationAuthority {
    fn with_result_outputs<R>(
        &mut self,
        credential: &Self::Credential,
        history: &sdk::RequestHistory,
        task: PrivateTask<'_>,
        published: &sdk::PublishedResult,
        operation: impl FnOnce(&mut dyn ResultContentGate) -> Result<R>,
    ) -> Result<R>;
}
pub trait ResultContentGate {
    fn read_verified(
        &mut self,
        index: usize,
        output: &ai::ResultOutput,
        spec: &ai::OutputSpec,
    ) -> Result<Vec<u8>>;
}

/// One generic ConsumerSession owns handles, offers, durable intent calls,
/// execution and historical readback. AI adds metadata and domain validation;
/// never a second execution path or semantic selection.
pub struct AiArchitect<H: AiHost, T: sdk::GridTransport> {
    host: Shared<H>,
    active: Calls<H::Credential>,
    sdk: sdk::ConsumerSession<Authority<H>, Transport<H, T>>,
    catalogue: Catalogue,
    fence: Rc<RefCell<ViewFence>>,
    prepared: PreparedSlot,
}
impl<H: AiHost, T: sdk::GridTransport> AiArchitect<H, T>
where
    H::Credential: Clone,
{
    pub fn new(
        mut host: H,
        transport: T,
        service: c::ServiceId,
        audience: c::ServiceId,
    ) -> Result<Self> {
        let fence = Rc::new(RefCell::new(ViewFence::default()));
        let registry = checked_registry(&mut host, &fence)?;
        if registry.grid != transport.service() {
            return Err(Error::Unauthorized);
        }
        let host = Rc::new(RefCell::new(host));
        let active = Rc::new(RefCell::new(None));
        let prepared = Rc::new(RefCell::new(None));
        let architect = sdk::Architect::new(
            Authority {
                host: host.clone(),
                active: active.clone(),
                fence: fence.clone(),
                prepared: prepared.clone(),
            },
            Transport {
                host: host.clone(),
                active: active.clone(),
                inner: transport,
                fence: fence.clone(),
            },
        )?;
        let sdk = sdk::ConsumerSession::new(architect, service, audience)?;
        Ok(Self {
            host,
            active,
            sdk,
            catalogue: Catalogue::with_fence(fence.clone()),
            fence,
            prepared,
        })
    }
    /// AI metadata only; executable operations use the generic catalogue.
    pub fn search(
        &mut self,
        credential: &H::Credential,
        filter: &ai::ProfileFilter,
        limit: u16,
    ) -> Result<crate::SearchPage> {
        self.catalogue
            .search(&mut *self.host.borrow_mut(), credential, filter, limit)
    }
    pub fn resume(
        &mut self,
        credential: &H::Credential,
        cursor: &crate::Cursor,
    ) -> Result<crate::SearchPage> {
        self.catalogue
            .resume(&mut *self.host.borrow_mut(), credential, cursor)
    }
    pub fn operations(
        &mut self,
        credential: &H::Credential,
        request: sdk::PageRequest,
    ) -> Result<sdk::OperationPage> {
        self.sdk.operations(credential, request)
    }
    pub fn discard_operations(
        &mut self,
        credential: &H::Credential,
        handles: &[sdk::Handle],
    ) -> Result<()> {
        self.sdk.discard_operations(credential, handles)
    }
    pub fn prepare(
        &mut self,
        credential: &H::Credential,
        args: sdk::PrepareArgs,
    ) -> Result<PreparedTask> {
        if self.prepared.borrow().is_some() || self.active.borrow().is_some() {
            return Err(Error::Conflict);
        }
        let view = self.sdk.prepare(credential, args);
        let binding = self.prepared.borrow_mut().take();
        let view = view?;
        let binding = binding.ok_or(Error::Uncertain)?;
        if view.task != binding.task {
            return Err(Error::Uncertain);
        }
        Ok(PreparedTask {
            binding,
            handle: view.handle,
        })
    }
    fn begin_live(
        &self,
        credential: &H::Credential,
        task: &PreparedTask,
        purpose: sdk::ConsumerPurpose,
    ) -> Result<Clear<H::Credential>> {
        let mut host = self.host.borrow_mut();
        let a = access(&mut *host, credential, &self.fence)?;
        check_live(&mut *host, credential, &a, &task.binding)?;
        if self.active.borrow().is_some() {
            return Err(Error::Conflict);
        }
        *self.active.borrow_mut() = Some(Active {
            credential: credential.clone(),
            identity: a.identity,
            purpose,
            scope: Some(a.scope.commitment),
            task: task.binding.task.clone(),
            binding: Some(task.binding.clone()),
            result_window: RefCell::new(None),
        });
        Ok(Clear(self.active.clone()))
    }
    fn begin_history(
        &self,
        credential: &H::Credential,
        task: &c::TaskRequest,
        purpose: sdk::ConsumerPurpose,
    ) -> Result<Clear<H::Credential>> {
        task.validate()?;
        let (_, identity) = authenticated(&mut *self.host.borrow_mut(), credential, &self.fence)?;
        if task.key.owner != identity.owner || task.key.domain.0 .0 != ai::DOMAIN {
            return Err(Error::Unauthorized);
        }
        if self.active.borrow().is_some() {
            return Err(Error::Conflict);
        }
        *self.active.borrow_mut() = Some(Active {
            credential: credential.clone(),
            identity,
            purpose,
            scope: None,
            task: task.clone(),
            binding: None,
            result_window: RefCell::new(None),
        });
        Ok(Clear(self.active.clone()))
    }
    pub fn offers(
        &mut self,
        credential: &H::Credential,
        task: &PreparedTask,
    ) -> Result<Vec<sdk::OfferView>> {
        let _guard = self.begin_live(credential, task, sdk::ConsumerPurpose::Offers)?;
        self.sdk.offers(credential, task.handle)
    }
    pub fn submit(
        &mut self,
        credential: &H::Credential,
        task: &PreparedTask,
        selected: sdk::Handle,
    ) -> Result<Submission> {
        let _guard = self.begin_live(credential, task, sdk::ConsumerPurpose::Submit)?;
        let state = match self.sdk.submit(credential, task.handle, selected)? {
            sdk::Submission::Dispatched(_) => SubmissionState::Dispatched,
            sdk::Submission::Existing => SubmissionState::Existing,
            sdk::Submission::Conflict => SubmissionState::Conflict,
            sdk::Submission::CredentialReplay => SubmissionState::CredentialReplay,
            sdk::Submission::Denied => SubmissionState::Denied,
            sdk::Submission::Uncertain(_) => SubmissionState::Unknown,
        };
        Ok(Submission { state })
    }
    /// Explicit fresh cancel authority, independent of the original read
    /// session. No stop proof, automatic cancel or new admission.
    pub fn cancel(&mut self, credential: &H::Credential, original: &c::TaskRequest) -> Result<()> {
        let _guard = self.begin_history(credential, original, sdk::ConsumerPurpose::Cancel)?;
        self.sdk.cancel(credential, original)
    }
}
impl<H: AiHost, T: sdk::SettlementTransport> AiArchitect<H, T>
where
    H::Credential: Clone,
{
    fn read_status(
        &mut self,
        credential: &H::Credential,
        original: &c::TaskRequest,
    ) -> Result<Option<sdk::HistoricalStatus>> {
        let _guard = self.begin_history(credential, original, sdk::ConsumerPurpose::Status)?;
        self.sdk.status(credential, original)
    }
    /// Status and settlement independently of the ephemeral preparation,
    /// submission response, current profile, or publication.
    pub fn status(
        &mut self,
        credential: &H::Credential,
        original: &c::TaskRequest,
    ) -> Result<Option<Status>> {
        Ok(self.read_status(credential, original)?.map(|s| Status {
            state: s.entry.state,
            revision: s.entry.revision,
            settlement: s.settlement.map(|e| SettlementStatus {
                evidence: e.evidence,
                settled_ms: e.settled_ms,
                has_result_digest: e.has_result_digest,
            }),
        }))
    }
}
impl<H: ResultHost, T: sdk::SettlementTransport> AiArchitect<H, T>
where
    H::Credential: Clone,
{
    pub fn result(
        &mut self,
        credential: &H::Credential,
        original: &c::TaskRequest,
    ) -> Result<Option<TaskResult>> {
        // Correlation comes from the original authenticated atomic read,
        // including after lost submission ACK. Never derive a new hold.
        let Some(status) = self.read_status(credential, original)? else {
            return Ok(None);
        };
        if !matches!(
            status.entry.state,
            c::TaskState::Completed | c::TaskState::Partial
        ) || original.requirement.result_target.is_none()
        {
            return Ok(None);
        }
        let expected = status.correlation.ok_or(Error::Uncertain)?;
        let _guard = self.begin_history(credential, original, sdk::ConsumerPurpose::Result)?;
        let read = self.sdk.result(credential, original, &expected)?;
        if let Some(e) = read.publication_error {
            return Err(e);
        }
        let Some(published) = read.publication else {
            return Ok(None);
        };
        let proof = read.settlement.ok_or(Error::Uncertain)?.proof;
        let c::ControlBody::TerminalAck(ack) = &proof.signed().message.body else {
            return Err(Error::Correlation);
        };
        let route = self.sdk.route().clone();
        let mut host = self.host.borrow_mut();
        let active = self.active.borrow();
        let call = active.as_ref().ok_or(Error::Unauthorized)?;
        let identity = self.revalidate_result_access(&mut *host, credential, &route, call)?;
        let history =
            host.request_history(credential, &route, original, sdk::ConsumerPurpose::Result)?;
        if history.route != route
            || history.task != *original
            || history.original_session != identity.session
        {
            return Err(Error::Unauthorized);
        }
        let registered = history.registration.as_ref().ok_or(Error::Unavailable)?;
        if registered.registry_revision != expected.placement.registry_rev
            || registered.registered.profile.manifest_digest != expected.placement.manifest_digest
        {
            return Err(Error::Correlation);
        }
        let private = host.private_preimages(credential, &history, sdk::ConsumerPurpose::Result)?;
        let binding = Binding::from_history(&history, private)?;
        if published.bytes.len() > ai::MAX_FRAME_BYTES {
            return Err(Error::Limit);
        }
        let report: ai::ResultReport = ai::decode(&published.bytes)?;
        report.bind_success_ack(ack, original, &binding.profile, &binding.parameters)?;
        // The history/preimage callbacks can consume or revoke the read
        // authority. Revalidate before entering the serialized child gate.
        self.revalidate_result_access(&mut *host, credential, &route, call)?;
        let mut validated = false;
        let result = host.with_result_outputs(
            credential,
            &history,
            binding.private(),
            &published,
            |gate| {
                for (i, (output, spec)) in report
                    .outputs
                    .0
                    .iter()
                    .zip(&binding.parameters.outputs.0)
                    .enumerate()
                {
                    if output.payload.bytes > sdk::MAX_BUFFERED_BYTES as u64 {
                        return Err(Error::Limit);
                    }
                    let content = gate.read_verified(i, output, spec)?;
                    output.verify_bytes(&content)?;
                }
                validated = true;
                Ok(TaskResult {
                    status: report.status,
                    outputs: report.outputs.0,
                })
            },
        );
        if !validated {
            return result.and(Err(Error::Unauthorized));
        }
        let result = result?;
        // Last callback before disclosure; use the same original window
        // as the SDK lookup and pre-child checks, never a renewed deadline.
        self.revalidate_result_access(&mut *host, credential, &route, call)?;
        Ok(Some(result))
    }

    fn revalidate_result_access(
        &self,
        host: &mut H,
        credential: &H::Credential,
        route: &sdk::ConsumerRoute,
        call: &Active<H::Credential>,
    ) -> Result<sdk::OwnerIdentity> {
        // SDK result must already have established the original window.
        // Never manufacture a fresh one after the publication lookup.
        if call.result_window.borrow().is_none() {
            return Err(Error::Unauthorized);
        }
        let (_, identity) = authenticated(host, credential, &self.fence)?;
        if !same_identity(&identity, &call.identity) {
            return Err(Error::Unauthorized);
        }
        // As in SDK ClockTracker, sample the registry again after the
        // authentication callback and validate the host's final edge sample.
        let registry = checked_registry(host, &self.fence)?;
        let access = host.consumer_access(
            credential,
            route,
            &registry,
            &identity,
            sdk::ConsumerPurpose::Result,
        )?;
        call.check_result_access(route, &registry, &identity, &access)?;
        Ok(identity)
    }
}
