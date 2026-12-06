use crate::{
    ai,
    catalogue::{access, checked_registry, Access, Catalogue, CatalogueHost, ViewFence},
    core as c, sdk, Error, Result,
};
use std::{cell::RefCell, collections::BTreeSet, rc::Rc};

const MAX_UNCERTAIN_KEYS: usize = 4096;

/// All fields chosen explicitly by Principal/consumer; never a model selector
/// or an implicit fallback. Parameters bytes must match the exact Core ref.
pub struct Choice {
    pub request: c::RequestId,
    pub requirement: c::Requirement,
    pub parameters: Vec<u8>,
}

/// Private, immutable task binding. No Debug or serialization of owner, raw
/// artifact or context. The host may retain Core request privately for recovery.
/// A restored binding is permanently historical: only owner-bound status,
/// cancel, settlement and result reads, never a fresh execution or live data.
pub struct PreparedTask {
    task: c::TaskRequest,
    profile: ai::ProfileDescriptor,
    parameters: ai::TaskParameters,
    history_only: bool,
}
impl PreparedTask {
    pub fn request_id(&self) -> c::RequestId {
        self.task.key.request
    }
    pub fn profile_ref(&self) -> &c::ProfileRef {
        &self.task.requirement.profile
    }
    pub fn semantic_digest(&self) -> Result<c::Digest> {
        Ok(self.task.semantic_digest()?)
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TaskEffect<'a> {
    Discover,
    Entry,
    Propose,
    ConsumeExisting,
    Admit(&'a c::SignedAdmission),
    Dispatch,
    Status,
    Cancel,
    Settlement,
}
impl TaskEffect<'_> {
    fn mutates(self) -> bool {
        matches!(
            self,
            Self::ConsumeExisting | Self::Admit(_) | Self::Dispatch | Self::Cancel
        )
    }
    fn execution(self) -> bool {
        !matches!(self, Self::Status | Self::Cancel | Self::Settlement)
    }
}

pub struct PrivateTask<'a> {
    pub request: &'a c::TaskRequest,
    pub profile: &'a ai::ProfileDescriptor,
    pub parameters: &'a ai::TaskParameters,
}

/// Trusted host only. No permissive default. Source/crypto/clock/consent,
/// artifact authenticity, private storage and runtime adapter capability
/// remain host responsibilities; a successful structural check is not auth.
pub trait AiHost: CatalogueHost {
    fn descriptor(
        &mut self,
        credential: &Self::Credential,
        identity: &sdk::OwnerIdentity,
        profile: &c::ProfileRef,
    ) -> Result<ai::ProfileDescriptor>;

    /// Read-only preflight: exact registered/verified artifact, actual adapter
    /// support, FreeOnly eligibility (NOT price:null), owned refs, exact bytes,
    /// token/MIME/operation constraints, resource minima, quotas and guards
    /// against protected credentials in decoded and serialized private data.
    /// No reservation, staging, grant or provider dispatch.
    fn preflight(
        &mut self,
        credential: &Self::Credential,
        identity: &sdk::OwnerIdentity,
        task: PrivateTask<'_>,
    ) -> Result<()>;

    /// Mandatory serialized live gate around EACH SDK transport call. Recheck
    /// current owner/session/consent, exact task, scopes, revocation, refs and
    /// private data policy; for admission check exact proposed physical offer,
    /// for dispatch check actual current hold/free eligibility and current
    /// adapter/data support. Bind to authenticated Grid channel and enforce
    /// time at effect boundary. History status/cancel/settlement need current
    /// owner authorization but not currently eligible profile.
    /// For a new proposal the host must resolve any prior uncertain outbound
    /// attempt for the same Core key using positive authoritative evidence;
    /// absent journal alone is not proof of no admission. Keep durable intent
    /// continuity across restart in the host, not a second task journal here.
    /// Never invoke operation if missing source; never retry. Post-effect
    /// errors must be Uncertain. The closure is not a reusable permit.
    fn with_task_access<R>(
        &mut self,
        credential: &Self::Credential,
        identity: &sdk::OwnerIdentity,
        task: PrivateTask<'_>,
        grant: &c::SignedOwnerGrant,
        effect: TaskEffect<'_>,
        operation: impl FnOnce() -> Result<R>,
    ) -> Result<R>;

    /// Recover the immutable private binding from an authenticated owner-scoped
    /// durable host store. No caller-supplied owner, profile or private bytes.
    /// Return Unsupported if no such store exists. Must not read Grid by a
    /// guessed identifier or fabricate a historical task.
    fn restore_task(
        &mut self,
        credential: &Self::Credential,
        identity: &sdk::OwnerIdentity,
        request: c::RequestId,
    ) -> Result<RestoredTask>;
}
pub struct RestoredTask {
    pub request: c::TaskRequest,
    pub profile: ai::ProfileDescriptor,
    pub parameters: Vec<u8>,
}

struct Active<C> {
    credential: C,
    identity: sdk::OwnerIdentity,
    scope: c::Digest,
    execution: bool,
    allow_new: bool,
    task: PreparedTask,
}
type Shared<H> = Rc<RefCell<H>>;
type Calls<C> = Rc<RefCell<Option<Active<C>>>>;
struct Clear<C>(Calls<C>);
impl<C> Drop for Clear<C> {
    fn drop(&mut self) {
        self.0.borrow_mut().take();
    }
}
impl<C> Active<C> {
    fn private(&self) -> PrivateTask<'_> {
        PrivateTask {
            request: &self.task.task,
            profile: &self.task.profile,
            parameters: &self.task.parameters,
        }
    }
}
impl PreparedTask {
    pub(crate) fn require_execution(&self) -> Result<()> {
        if self.history_only {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
    pub(crate) fn private(&self) -> PrivateTask<'_> {
        PrivateTask {
            request: &self.task,
            profile: &self.profile,
            parameters: &self.parameters,
        }
    }
    fn duplicate(&self) -> Self {
        Self {
            task: self.task.clone(),
            profile: self.profile.clone(),
            parameters: self.parameters.clone(),
            history_only: self.history_only,
        }
    }
}
struct Authority<H: AiHost> {
    host: Shared<H>,
    active: Calls<H::Credential>,
    fence: Rc<RefCell<ViewFence>>,
}
impl<H: AiHost> Authority<H> {
    fn check(&self, task: &c::TaskRequest, identity: Option<&sdk::OwnerIdentity>) -> Result<()> {
        let active = self.active.borrow();
        let call = active.as_ref().ok_or(Error::Unauthorized)?;
        if call.task.task != *task
            || identity.is_some_and(|i| {
                i.owner != call.identity.owner || i.session != call.identity.session
            })
        {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
    fn revalidate(&self, task: &c::TaskRequest) -> Result<()> {
        let active = self.active.borrow();
        let call = active.as_ref().ok_or(Error::Unauthorized)?;
        let mut host = self.host.borrow_mut();
        let a = access(&mut *host, &call.credential, &self.fence)?;
        if a.identity.owner != call.identity.owner || a.identity.session != call.identity.session {
            return Err(Error::Unauthorized);
        }
        if call.execution {
            if !a.permits(&task.requirement.profile)
                || a.scope.commitment != call.scope
                || !a.registry.profiles.contains(&call.task.profile.identity()?)
            {
                return Err(Error::Unauthorized);
            }
            task.requirement.window.live(a.registry.now_ms, 0)?;
            a.registry
                .policy
                .permits_task(task, &call.task.profile.identity()?)?;
            call.task.parameters.bind(task, &call.task.profile)?;
            host.preflight(&call.credential, &a.identity, call.private())?;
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
            .is_some_and(|a| id.owner != a.identity.owner || id.session != a.identity.session)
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
        self.check(task, None)?;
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
        exact: &c::Admission,
    ) -> Result<c::SignedAdmission> {
        self.check(task, None)?;
        self.revalidate(task)?;
        self.host
            .borrow_mut()
            .sign_admission(credential, task, grant, exact)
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
        if call.task.task != *task {
            return Err(Error::Correlation);
        }
        if !call.allow_new
            && matches!(
                effect,
                TaskEffect::Propose | TaskEffect::Admit(_) | TaskEffect::Dispatch
            )
        {
            return Err(Error::Uncertain);
        }
        let mut host = self.host.borrow_mut();
        let a = access(&mut *host, &call.credential, &self.fence)?;
        if a.identity.owner != call.identity.owner || a.identity.session != call.identity.session {
            return Err(Error::Unauthorized);
        }
        grant.validate()?;
        let context = &grant.body.context;
        a.registry.policy.permits_credential(context)?;
        context.validity.live(
            a.registry.now_ms,
            a.registry.policy.freshness.issuance_skew_ms,
        )?;
        if grant.body.key != task.key
            || grant.body.requirement_digest != task.semantic_digest()?
            || grant.body.session != a.identity.session
            || context.purpose != c::Purpose::OwnerGrant
            || context.audience != c::Audience::Grid
            || context.audience_id != a.registry.grid
            || context.validity.expires_ms > a.identity.expires_ms
        {
            return Err(Error::Correlation);
        }
        if effect.execution() {
            if !a.permits(&task.requirement.profile) || a.scope.commitment != call.scope {
                return Err(Error::Unauthorized);
            }
            task.requirement.window.live(a.registry.now_ms, 0)?;
            a.registry
                .policy
                .permits_task(task, &call.task.profile.identity()?)?;
            // Bind current registry and exact private descriptor, never use a
            // cached catalogue as authority.
            if !a.registry.profiles.contains(&call.task.profile.identity()?) {
                return Err(Error::Unavailable);
            }
            call.task.parameters.bind(task, &call.task.profile)?;
            host.preflight(&call.credential, &a.identity, call.private())?;
        }
        let mut invoked = false;
        let r = host.with_task_access(
            &call.credential,
            &a.identity,
            call.private(),
            grant,
            effect,
            || {
                invoked = true;
                operation(&mut self.inner)
            },
        );
        if !invoked {
            return r.and(Err(Error::Unauthorized));
        }
        if effect.mutates() {
            r.map_err(|_| Error::Uncertain)
        } else {
            r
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
    ) -> Result<c::Admission> {
        self.gate(task, grant, TaskEffect::Propose, |t| {
            t.propose(task, grant, context)
        })
    }
    fn entry(
        &mut self,
        task: &c::TaskRequest,
        grant: &c::SignedOwnerGrant,
    ) -> Result<Option<c::JournalEntry>> {
        let effect = if self.active.borrow().as_ref().is_some_and(|a| a.execution) {
            TaskEffect::Entry
        } else {
            TaskEffect::Status
        };
        self.gate(task, grant, effect, |t| t.entry(task, grant))
    }
    fn consume_existing(
        &mut self,
        task: &c::TaskRequest,
        grant: &c::SignedOwnerGrant,
    ) -> Result<c::AdmissionOutcome> {
        self.gate(task, grant, TaskEffect::ConsumeExisting, |t| {
            t.consume_existing(task, grant)
        })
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
    fn settlement(
        &mut self,
        task: &c::TaskRequest,
        grant: &c::SignedOwnerGrant,
        expected: &c::LeaseCorrelation,
    ) -> Result<Option<sdk::SettlementEvidence>> {
        self.gate(task, grant, TaskEffect::Settlement, |t| {
            t.settlement(task, grant, expected)
        })
    }
}

/// Public logical submission state, no worker or lease correlation disclosed.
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
    correlation: Option<c::LeaseCorrelation>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    pub state: c::TaskState,
    pub revision: u64,
}

/// Trusted result-read gate, not a public storage endpoint or publishing API.
/// Must authenticate owner/session and authoritative receipt, correlate exact
/// staged output refs, verify content, MIME, actual constraints, quota and
/// protected credentials, authorize each returned ref at effect boundary.
/// Receipt alone never grants access; no default implementation.
pub trait ResultHost: AiHost {
    fn with_result<R>(
        &mut self,
        credential: &Self::Credential,
        identity: &sdk::OwnerIdentity,
        task: PrivateTask<'_>,
        settlement: &sdk::SettlementView,
        operation: impl FnOnce(&[u8], &mut dyn ResultContentGate) -> Result<R>,
    ) -> Result<R>;
}
pub trait ResultContentGate {
    /// Read exact private output ref under serialized owner+receipt authority;
    /// check bounds before allocation; validate real content/MIME/constraints,
    /// quota and private data policy, never publish or mutate.
    fn read_verified(
        &mut self,
        index: usize,
        output: &ai::ResultOutput,
        spec: &ai::OutputSpec,
    ) -> Result<Vec<u8>>;
}
pub struct TaskResult {
    pub status: ai::ResultStatus,
    pub outputs: Vec<ai::ResultOutput>,
}

/// SDK owns journal, holds, dispatch and settlement; this wrapper owns AI
/// preflight and presentation. Serialized by &mut self, no hidden retries.
pub struct AiArchitect<H: AiHost, T: sdk::GridTransport> {
    host: Shared<H>,
    active: Calls<H::Credential>,
    sdk: sdk::Architect<Authority<H>, Transport<H, T>>,
    catalogue: Catalogue,
    fence: Rc<RefCell<ViewFence>>,
    uncertain: BTreeSet<c::Digest>,
}
impl<H: AiHost, T: sdk::GridTransport> AiArchitect<H, T>
where
    H::Credential: Clone,
{
    pub fn new(mut host: H, transport: T) -> Result<Self> {
        let fence = Rc::new(RefCell::new(ViewFence::default()));
        let registry = checked_registry(&mut host, &fence)?;
        if registry.grid != transport.service() {
            return Err(Error::Unauthorized);
        }
        let host = Rc::new(RefCell::new(host));
        let active = Rc::new(RefCell::new(None));
        let sdk = sdk::Architect::new(
            Authority {
                host: host.clone(),
                active: active.clone(),
                fence: fence.clone(),
            },
            Transport {
                host: host.clone(),
                active: active.clone(),
                inner: transport,
                fence: fence.clone(),
            },
        )?;
        Ok(Self {
            host,
            active,
            sdk,
            catalogue: Catalogue::with_fence(fence.clone()),
            fence,
            uncertain: BTreeSet::new(),
        })
    }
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
    fn access(&self, credential: &H::Credential) -> Result<Access> {
        access(&mut *self.host.borrow_mut(), credential, &self.fence)
    }
    fn check_private(
        &self,
        credential: &H::Credential,
        a: &Access,
        task: &PreparedTask,
    ) -> Result<()> {
        if task.task.key.owner != a.identity.owner
            || !a.permits(&task.task.requirement.profile)
            || !a.registry.profiles.contains(&task.profile.identity()?)
        {
            return Err(Error::Unauthorized);
        }
        a.registry
            .policy
            .permits_task(&task.task, &task.profile.identity()?)?;
        task.task.requirement.window.live(a.registry.now_ms, 0)?;
        task.parameters.bind(&task.task, &task.profile)?;
        self.host
            .borrow_mut()
            .preflight(credential, &a.identity, task.private())
    }
    pub fn prepare(&mut self, credential: &H::Credential, choice: Choice) -> Result<PreparedTask> {
        if choice.parameters.len() > ai::MAX_TASK_PARAMETERS_BYTES {
            return Err(Error::Limit);
        }
        let a = self.access(credential)?;
        if !a.permits(&choice.requirement.profile) {
            return Err(Error::Unauthorized);
        }
        let profile = self.host.borrow_mut().descriptor(
            credential,
            &a.identity,
            &choice.requirement.profile,
        )?;
        let task = self
            .sdk
            .prepare(credential, choice.request, choice.requirement)?;
        let parameters = ai::TaskParameters::decode_bound(&choice.parameters, &task, &profile)?;
        let prepared = PreparedTask {
            task,
            profile,
            parameters,
            history_only: false,
        };
        let current = self.access(credential)?;
        if !a.same_scope(&current) {
            return Err(Error::Stale);
        }
        self.check_private(credential, &current, &prepared)?;
        Ok(prepared)
    }
    /// Restore an immutable owner-bound historical handle only. Even when
    /// the journal is empty, this does not authorize submission/discovery.
    pub fn restore(
        &mut self,
        credential: &H::Credential,
        request: c::RequestId,
    ) -> Result<PreparedTask> {
        let a = self.access(credential)?;
        let restored = self
            .host
            .borrow_mut()
            .restore_task(credential, &a.identity, request)?;
        if restored.request.key.owner != a.identity.owner
            || restored.request.key.request != request
            || restored.request.key.domain.0 .0 != ai::DOMAIN
        {
            return Err(Error::Unauthorized);
        }
        let parameters = ai::TaskParameters::decode_bound(
            &restored.parameters,
            &restored.request,
            &restored.profile,
        )?;
        let current = self.access(credential)?;
        if !a.same_scope(&current) {
            return Err(Error::Stale);
        }
        Ok(PreparedTask {
            task: restored.request,
            profile: restored.profile,
            parameters,
            history_only: true,
        })
    }
    fn begin(
        &self,
        credential: &H::Credential,
        task: &PreparedTask,
        execution: bool,
    ) -> Result<Clear<H::Credential>> {
        // Reject historical handles before preflight, auth/signing or Grid I/O.
        // In particular, do not consume Existing or attempt a new proposal.
        if execution {
            task.require_execution()?;
        }
        let a = self.access(credential)?;
        if a.identity.owner != task.task.key.owner {
            return Err(Error::Unauthorized);
        }
        if execution {
            self.check_private(credential, &a, task)?;
        }
        if self.active.borrow().is_some() {
            return Err(Error::Conflict);
        }
        *self.active.borrow_mut() = Some(Active {
            credential: credential.clone(),
            identity: a.identity,
            scope: a.scope.commitment,
            execution,
            allow_new: !task.history_only && !self.uncertain.contains(&c::digest(&task.task.key)?),
            task: task.duplicate(),
        });
        Ok(Clear(self.active.clone()))
    }
    /// Exact read-only Grid query; no lease or capacity guarantee.
    pub fn discover_exact(
        &mut self,
        credential: &H::Credential,
        task: &PreparedTask,
    ) -> Result<bool> {
        let _guard = self.begin(credential, task, true)?;
        Ok(!self.sdk.discover(credential, &task.task)?.is_empty())
    }
    pub fn submit(
        &mut self,
        credential: &H::Credential,
        task: &PreparedTask,
    ) -> Result<Submission> {
        let _guard = self.begin(credential, task, true)?;
        let key = c::digest(&task.task.key)?;
        if self.uncertain.len() >= MAX_UNCERTAIN_KEYS && !self.uncertain.contains(&key) {
            return Err(Error::Limit);
        }
        let s = match self.sdk.submit(credential, &task.task) {
            Ok(s) => s,
            Err(Error::Uncertain) => {
                self.uncertain.insert(key);
                return Err(Error::Uncertain);
            }
            Err(e) => return Err(e),
        };
        if matches!(s, sdk::Submission::Uncertain(_)) {
            self.uncertain.insert(key);
        }
        let (state, correlation) = match s {
            sdk::Submission::Dispatched(c) => (SubmissionState::Dispatched, Some(c)),
            sdk::Submission::Existing => (SubmissionState::Existing, None),
            sdk::Submission::Conflict => (SubmissionState::Conflict, None),
            sdk::Submission::CredentialReplay => (SubmissionState::CredentialReplay, None),
            sdk::Submission::Denied => (SubmissionState::Denied, None),
            sdk::Submission::Uncertain(c) => (SubmissionState::Unknown, c),
        };
        Ok(Submission { state, correlation })
    }
    pub fn status(
        &mut self,
        credential: &H::Credential,
        task: &PreparedTask,
    ) -> Result<Option<Status>> {
        let _guard = self.begin(credential, task, false)?;
        Ok(self.sdk.status(credential, &task.task)?.map(|e| Status {
            state: e.state,
            revision: e.revision,
        }))
    }
    pub fn cancel(&mut self, credential: &H::Credential, task: &PreparedTask) -> Result<()> {
        let _guard = self.begin(credential, task, false)?;
        self.sdk.cancel(credential, &task.task)
    }
}
/// Positive settlement evidence from the authenticated SDK transport.
/// None/Unavailable/Uncertain never implies release.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettlementStatus {
    pub evidence: c::EvidenceKind,
    pub settled_ms: u64,
    pub has_result: bool,
}
impl<H: AiHost, T: sdk::SettlementTransport> AiArchitect<H, T>
where
    H::Credential: Clone,
{
    pub fn settlement_status(
        &mut self,
        credential: &H::Credential,
        task: &PreparedTask,
        submission: &Submission,
    ) -> Result<Option<SettlementStatus>> {
        let _guard = self.begin(credential, task, false)?;
        let expected = submission.correlation.as_ref().ok_or(Error::Uncertain)?;
        Ok(self
            .sdk
            .settlement(credential, &task.task, expected)?
            .map(|s| SettlementStatus {
                evidence: s.receipt.evidence,
                settled_ms: s.receipt.settled_ms,
                has_result: s.result_digest.is_some(),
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
        task: &PreparedTask,
        submission: &Submission,
    ) -> Result<Option<TaskResult>> {
        let _guard = self.begin(credential, task, false)?;
        let expected = submission.correlation.as_ref().ok_or(Error::Uncertain)?;
        let Some(settlement) = self.sdk.settlement(credential, &task.task, expected)? else {
            return Ok(None);
        };
        let Some(digest) = settlement.result_digest else {
            return Ok(None);
        };
        let state = self
            .sdk
            .status(credential, &task.task)?
            .ok_or(Error::Uncertain)?
            .state;
        let expected_status = match state {
            c::TaskState::Completed => ai::ResultStatus::Completed,
            c::TaskState::Partial => ai::ResultStatus::Partial,
            _ => return Err(Error::Correlation),
        };
        let a = self.access(credential)?;
        if a.identity.owner != task.task.key.owner
            || !self
                .active
                .borrow()
                .as_ref()
                .is_some_and(|c| c.identity.session == a.identity.session)
        {
            return Err(Error::Unauthorized);
        }
        let mut invoked = false;
        let r = self.host.borrow_mut().with_result(
            credential,
            &a.identity,
            task.private(),
            &settlement,
            |bytes, gate| {
                invoked = true;
                if bytes.len() > ai::MAX_FRAME_BYTES || ai::content_digest(bytes) != digest {
                    return Err(Error::Correlation);
                }
                let report: ai::ResultReport = ai::decode(bytes)?;
                report.bind(&task.task, &task.profile, &task.parameters)?;
                if report.status != expected_status {
                    return Err(Error::Correlation);
                }
                for (i, (output, spec)) in report
                    .outputs
                    .0
                    .iter()
                    .zip(&task.parameters.outputs.0)
                    .enumerate()
                {
                    if output.payload.bytes > sdk::MAX_BUFFERED_BYTES as u64 {
                        return Err(Error::Limit);
                    }
                    let content = gate.read_verified(i, output, spec)?;
                    output.verify_bytes(&content)?;
                }
                Ok(Some(TaskResult {
                    status: report.status,
                    outputs: report.outputs.0,
                }))
            },
        );
        if !invoked {
            return r.and(Err(Error::Unauthorized));
        }
        r
    }
}
