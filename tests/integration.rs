//! Actual approved Grid and Architect SDK in-process. Synthetic authority
//! signing, clock, catalogue source, runtime enqueue and settlement/data gates.
//! No real worker, remote transport, live inventory export or live-data API.
use ed25519_dalek::{Signature as EdSignature, Signer, SigningKey, Verifier};
use loxi_ai_architect::{ai, core::*, sdk, Error, Result, *};
use loxi_orchestrator as grid;
use sdk::DomainAuthority;
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    rc::Rc,
    sync::{
        atomic::{AtomicU8, Ordering},
        Arc,
    },
};
const NOW: u64 = 1_800_000_000_000;
const GRID: ServiceId = ServiceId([90; 16]);
const DATA: ServiceId = ServiceId([91; 16]);
const ARCH: ServiceId = ServiceId([92; 16]);
const AUD: ServiceId = ServiceId([93; 16]);
#[allow(dead_code)] // Shared leaf fixture also exposes helpers used only by leaf tests.
#[path = "../contracts/fixtures/registration.rs"]
mod registration_fixture;
mod support;
fn d(n: u8) -> Digest {
    Digest([n; 32])
}
fn name(s: &str) -> Name {
    Name::new(s).unwrap()
}
fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}
fn sign<T: Canonical>(value: &T, n: u8) -> Signature {
    Signature(List(
        key(n).sign(&encode(value).unwrap()).to_bytes().to_vec(),
    ))
}
fn window() -> Validity {
    Validity {
        issued_ms: NOW - 100,
        expires_ms: NOW + 40_000,
    }
}
fn owner(n: u8) -> Owner {
    Owner {
        authority: AuthorityId([1; 16]),
        kind: OwnerKind::Client,
        subject: OwnerId([n + 10; 16]),
    }
}
fn ctx(purpose: Purpose) -> CredentialContext {
    let data = matches!(
        purpose,
        Purpose::DataAccess | Purpose::StageWrite | Purpose::ResultPublication
    );
    CredentialContext {
        domain: name("ai"),
        issuer: AuthorityId([1; 16]),
        key: KeyId([if data { 31 } else { 21 }; 16]),
        algorithm: SignatureAlgorithm::Ed25519,
        audience: if data {
            Audience::DataPlane
        } else {
            Audience::Grid
        },
        audience_id: if data { DATA } else { GRID },
        purpose,
        policy_generation: 1,
        validity: window(),
    }
}
fn profile(n: u8) -> ai::ProfileDescriptor {
    let l = |f, s| Some(ai::LabelField::commitment(f, s).unwrap());
    ai::ProfileDescriptor {
        declaration: ai::ModelDeclaration {
            selector: l(
                ai::LabelField::Selector,
                if n == 1 {
                    "fixture:qwen"
                } else {
                    "fixture:deepseek"
                },
            ),
            artifact: Some(d(n + 40)),
            version: l(ai::LabelField::Version, "v1"),
            quantization: l(ai::LabelField::Quantization, "Q4_K_M"),
            runtime: l(ai::LabelField::Runtime, "ollama"),
            runtime_version: l(ai::LabelField::RuntimeVersion, "0.18.1"),
            context_tokens: Some(8192),
            total_parameters: Some(if n == 1 { 500_000_000 } else { 7_000_000_000 }),
            input_modalities: Some(List(vec![ai::Modality::Text])),
            output_modalities: Some(List(vec![ai::Modality::Text])),
            operations: Some(List(vec![ai::Operation::Llm])),
            ..Default::default()
        },
    }
}
fn registered(descriptor: &ai::ProfileDescriptor) -> ai::RegisteredProfile {
    registration_fixture::for_task(descriptor, &parameters("fixture")).unwrap()
}
fn identity(n: u8) -> ProfileIdentity {
    registered(&profile(n)).identity().unwrap()
}
fn ref_for(n: u8) -> ProfileRef {
    registered(&profile(n)).reference().unwrap()
}
fn bounds() -> ResourceBounds {
    ResourceBounds {
        axes: List(vec![
            AxisBounds {
                kind: ResourceKind::Cpu,
                unit: Unit::Millicores,
                min: 1000,
                max: 1000,
            },
            AxisBounds {
                kind: ResourceKind::Ram,
                unit: Unit::Bytes,
                min: 4096,
                max: 4096,
            },
        ]),
    }
}
fn execution() -> ExecutionPolicy {
    ExecutionPolicy {
        retry: RetryPolicy::Never,
        payment: PaymentPolicy::FreeOnly,
        duration: DurationTerms {
            estimate_ms: Some(300),
            max_execution_ms: Some(2000),
        },
        continuation: ContinuationMode::OriginalProcessOnly,
    }
}
fn duration_acceptance() -> DurationAcceptance {
    DurationAcceptance {
        max_execution_ms: None,
        allow_unbounded: true,
        max_estimate_ms: None,
        allow_unknown_estimate: true,
    }
}
fn policy() -> DomainPolicy {
    let mut keys = [
        Purpose::OwnerGrant,
        Purpose::Admission,
        Purpose::DataAccess,
        Purpose::StageWrite,
        Purpose::ResultPublication,
    ]
    .into_iter()
    .map(|p| {
        let c = ctx(p);
        KeyScope {
            issuer: c.issuer,
            key: c.key,
            algorithm: c.algorithm,
            audience: c.audience,
            audience_id: c.audience_id,
            purpose: p,
        }
    })
    .collect::<Vec<_>>();
    keys.sort_by_key(|k| encode(k).unwrap());
    let mut schemas = vec![
        ai::TaskParameters::schema(),
        ai::PayloadFormat::TextPlain.schema(),
        ai::ResultReport::schema(),
    ];
    schemas.sort();
    let mut profiles = vec![ref_for(1).identity, ref_for(2).identity];
    profiles.sort();
    DomainPolicy {
        domain: name("ai"),
        authority: AuthorityId([1; 16]),
        generation: 1,
        operations: List(vec![ai::Operation::Llm.qualified()]),
        profile_schemas: List(vec![ai::ProfileDescriptor::schema()]),
        profiles: List(profiles),
        capabilities: identity(1).capabilities,
        payload_schemas: List(schemas),
        keys: List(keys),
        execution: ExecutionAcceptance {
            retry: RetryPolicy::Never,
            payment: PaymentPolicy::FreeOnly,
            duration: duration_acceptance(),
            continuation: List(vec![ContinuationMode::OriginalProcessOnly]),
        },
        freshness: FreshnessPolicy {
            report_ttl_ms: 5000,
            heartbeat_ttl_ms: 1000,
            issuance_skew_ms: 0,
        },
    }
}
fn parameters(text: &str) -> ai::TaskParameters {
    ai::TaskParameters {
        objective: ai::Instruction::new(text).unwrap(),
        expected_result: None,
        parameters: ai::Parameters::Llm {
            max_output_tokens: 128,
        },
        inputs: List(vec![ai::InputSpec {
            role: ai::InputRole::Context,
            format: ai::PayloadFormat::TextPlain,
        }]),
        outputs: List(vec![ai::OutputSpec {
            kind: ai::OutputKind::Text,
            format: ai::PayloadFormat::TextPlain,
            max_bytes: 1024,
        }]),
        required_capabilities: List(vec![]),
    }
}
fn payload(id: u8, bytes: &[u8]) -> PayloadRef {
    ai::PayloadFormat::TextPlain
        .reference(d(id), ai::content_digest(bytes), bytes.len() as u64)
        .unwrap()
}
// Test input construction only: never an alternate product API or restored handle.
#[derive(Clone)]
struct Choice {
    request: RequestId,
    parameters: Vec<u8>,
    requirement: Requirement,
}
fn choice(n: u8, id: u8, objective: &str) -> Choice {
    let task = parameters(objective);
    Choice {
        request: RequestId([id; 16]),
        parameters: ai::encode(&task).unwrap(),
        requirement: Requirement {
            operation: ai::Operation::Llm.qualified(),
            profile: ref_for(n),
            required: task.required_ids().unwrap(),
            resources: bounds(),
            inputs: List(vec![payload(71, b"owned context")]),
            parameters: Some(task.reference(d(72)).unwrap()),
            result_target: Some(DataTarget {
                service: DATA,
                access: DataAccess::PublishResult,
                schema: ai::ResultReport::schema(),
                schema_digest: ai::ResultReport::definition_digest(),
                scope_descriptor: d(97),
            }),
            start_window: window(),
            policy: execution(),
        },
    }
}
#[derive(Clone)]
struct Clock(Rc<Cell<u64>>);
impl grid::Clock for Clock {
    fn now_ms(&self) -> grid::Result<u64> {
        Ok(self.0.get())
    }
    fn monotonic_ms(&self) -> grid::Result<u64> {
        Ok(self.0.get().saturating_sub(NOW))
    }
}
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/test-state");
        std::fs::create_dir_all(&root).unwrap();
        let mut r = [0; 16];
        getrandom::getrandom(&mut r).unwrap();
        let p = root.join(r.iter().map(|b| format!("{b:02x}")).collect::<String>());
        std::fs::create_dir(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> PathBuf {
        self.0.join("journal")
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn registry(fixtures: &[support::Fixture], custody: Arc<support::Custody>) -> grid::Registry {
    let mut r = grid::Registry {
        grid: GRID,
        authority_epoch: 1,
        revision: 1,
        confirmed_through_ms: NOW,
        revocation: RevocationFreshness {
            max_staleness_ms: 10_000,
        },
        policies: BTreeMap::from([(name("ai"), policy())]),
        keys: BTreeMap::from([
            (
                (AuthorityId([1; 16]), KeyId([21; 16])),
                grid::PublicKey::Ed25519(key(1).verifying_key()),
            ),
            (
                (AuthorityId([1; 16]), KeyId([31; 16])),
                grid::PublicKey::Ed25519(key(31).verifying_key()),
            ),
        ]),
        control_keys: BTreeMap::new(),
        owners: vec![],
        profiles: BTreeMap::new(),
        workers: BTreeMap::new(),
        evidence: Arc::new(support::Evidence),
        signer: Arc::new(support::SignerFixture),
        recovery_custody: custody,
    };
    let roles = [
        ControlRole::RegistrationChallenge,
        ControlRole::NodeReport,
        ControlRole::ExecutionAuthorization,
        ControlRole::GridObservation,
        ControlRole::ConfirmRequest,
        ControlRole::NodeConfirmation,
        ControlRole::StartCommand,
        ControlRole::CancelCommand,
        ControlRole::StopAck,
        ControlRole::Reconcile,
        ControlRole::NoDispatch,
        ControlRole::SettlementReceipt,
        ControlRole::RecoveryFenceRequest,
        ControlRole::ExecutionBarrier,
    ];
    for (i, f) in fixtures.iter().enumerate() {
        let n = (i + 1) as u8;
        r.owners.push(grid::OwnerSession {
            owner: owner(n),
            session: d(n + 60),
            expires_ms: NOW + 30_000,
        });
        // The distinct current session authenticates cancellation only; it
        // cannot read the original history.
        r.owners.push(grid::OwnerSession {
            owner: owner(n),
            session: d(99),
            expires_ms: NOW + 30_000,
        });
        r.profiles.insert(
            f.registered.reference().unwrap().identity,
            grid::RegisteredProfile {
                profile: f.registered.profile.clone(),
                manifest: f.registered.manifest.clone(),
            },
        );
        let mut scopes = roles
            .iter()
            .map(|role| support::scope(*role, f.inventory.host))
            .collect::<Vec<_>>();
        scopes.sort_by_key(|s| encode(s).unwrap());
        for role in roles {
            let n = support::family(role, f.inventory.host);
            r.control_keys.insert(
                (AuthorityId([n; 16]), KeyId([n; 16])),
                grid::PublicKey::Ed25519(key(n).verifying_key()),
            );
        }
        r.workers.insert(
            f.inventory.worker,
            grid::WorkerPolicy {
                provider_policy: f.provider_policy.clone(),
                inventory: f.inventory.clone(),
                node_service: ServiceId([f.inventory.host.0[0] + 20; 16]),
                domains: BTreeSet::from([name("ai")]),
                executors: vec![f.executor.clone()],
                executions: vec![grid::AuthorizedExecution {
                    authorization: support::control(
                        ControlBody::ExecutionAuthorization(f.authorization.clone()),
                        f.inventory.host,
                        NOW,
                        NOW + 5000,
                    ),
                    provision: f.provision.clone(),
                    claim: f.claim.clone(),
                }],
                scopes: List(scopes),
            },
        );
    }
    r
}
fn register(
    g: &mut grid::Grid<Clock>,
    f: &support::Fixture,
    s: &mut NodeSnapshot,
    now: u64,
) -> (grid::SessionHandle, WorkerRecord) {
    let signed_challenge = g.challenge(s.worker).unwrap();
    let ControlBody::RegistrationChallenge(c) = &signed_challenge.message.body else {
        panic!()
    };
    s.connection = c.connection;
    s.report = ReportId([s.seq as u8; 16]);
    s.started_ms = now;
    s.finished_ms = now;
    s.expires_ms = now + 5000;
    s.remaining_local_ttl_ms = 5000;
    s.charges_digest = digest(&s.charges).unwrap();
    s.remaining = remaining(&f.inventory.topology, &s.budget, &s.charges)
        .unwrap()
        .pools;
    let a = WorkerAnnouncement {
        host: s.host,
        worker: s.worker,
        grid: s.grid,
        authority_epoch: s.authority_epoch,
        epoch: s.epoch,
        report: s.report,
        connection: s.connection,
        seq: s.seq,
        inventory_digest: digest(&f.inventory).unwrap(),
        topology_digest: s.topology_digest,
        node_policy_rev: s.node_policy_rev,
        node_policy_digest: s.node_policy_digest,
        executors: List(vec![ExecutorRef {
            executor: f.executor.executor,
            descriptor_digest: digest(&f.executor).unwrap(),
        }]),
        snapshot_digest: digest(s).unwrap(),
    };
    let report = NodeReport {
        challenge_digest: digest(c).unwrap(),
        host: s.host,
        worker: s.worker,
        grid: s.grid,
        authority_epoch: s.authority_epoch,
        epoch: s.epoch,
        report: s.report,
        connection: s.connection,
        seq: s.seq,
        registry_rev: c.registry_rev,
        announcement_digest: digest(&a).unwrap(),
        snapshot_digest: digest(s).unwrap(),
        issued_ms: now,
    };
    let signed = support::control(ControlBody::NodeReport(report), s.host, now, now + 5000);
    let handle = g
        .register(&signed_challenge, &signed, a.clone(), s.clone())
        .unwrap();
    // Explicit catalogue observation fixture: Grid registration is real;
    // no live inventory export, physical capacity or scheduling claim.
    let observation = GridObservation {
        host: a.host,
        worker: a.worker,
        epoch: a.epoch,
        report: a.report,
        connection: handle.connection(),
        grid: GRID,
        authority_epoch: 1,
        seq: a.seq,
        registry_rev: 1,
        node_report_digest: digest(&signed).unwrap(),
        announcement_digest: digest(&a).unwrap(),
        inventory_digest: a.inventory_digest,
        snapshot_digest: a.snapshot_digest,
        authenticated_until_ms: now + 5000,
        revocation_until_ms: now + 5000,
        reported_ms: now,
        heartbeat_ms: now,
        observed_ms: now,
        eligibility: Eligibility::Eligible,
    };
    (
        handle,
        WorkerRecord {
            announcement: a,
            observation,
            models: vec![f.registered.descriptor.declaration.clone()],
            registered: vec![f.registered.clone()],
            slots_total: Some(1),
        },
    )
}
#[derive(Clone)]
struct Captured {
    task: TaskRequest,
    grant: SignedOwnerGrant,
    admission: SignedAdmission,
    hold: Hold,
    confirm_request: SignedControl,
    confirmation: Option<sdk::HistoricalConfirmation>,
    intent: Option<DispatchIntent>,
    start: Option<SignedControl>,
    barrier: Option<SignedControl>,
}
impl Captured {
    fn history(&self) -> sdk::RecoveryHistory {
        sdk::RecoveryHistory {
            task: self.task.clone(),
            admission: self.admission.clone(),
            hold: self.hold.clone(),
            confirm_request: self.confirm_request.clone(),
            confirmation: self.confirmation.clone(),
            intent: self.intent.clone(),
            start: self.start.clone(),
            barrier: self.barrier.clone(),
            settlement_binding: None,
        }
    }
}
#[derive(Default)]
struct Enqueue {
    calls: usize,
    last: Option<Captured>,
    fail: bool,
}
impl grid::Transport for Enqueue {
    fn enqueue(&mut self, a: grid::Assignment<'_>) -> std::result::Result<(), ()> {
        self.calls += 1;
        let last = self.last.as_mut().unwrap();
        assert_eq!(&last.hold, a.hold);
        assert_eq!(&last.confirm_request, a.confirm_request);
        assert_eq!(
            &last.confirmation.as_ref().unwrap().response,
            a.confirmation
        );
        last.intent = Some(a.intent.clone());
        last.start = Some(a.start.clone());
        if self.fail {
            Err(())
        } else {
            Ok(())
        }
    }
}
fn map(e: grid::Error) -> Error {
    match e {
        grid::Error::Unauthorized => Error::Unauthorized,
        grid::Error::Stale => Error::Stale,
        grid::Error::Conflict => Error::Conflict,
        grid::Error::Replay => Error::Replay,
        grid::Error::Limit => Error::Limit,
        grid::Error::Core(e) => Error::Core(e),
        grid::Error::Invalid => Error::Invalid,
        grid::Error::TransportUnknown
        | grid::Error::Io(_)
        | grid::Error::Poisoned
        | grid::Error::Corrupt => Error::Uncertain,
        _ => Error::Unavailable,
    }
}
// Synthetic read authority binds an exact Grid checkpoint and owner scope;
// the read itself is the real atomic Grid operation.
struct ReadGate {
    scope: grid::ReadScope,
    checkpoint: grid::ReadCheckpoint,
    now: u64,
}
impl grid::ReadAccess for ReadGate {
    fn revalidate(
        &mut self,
        scope: &grid::ReadScope,
        checkpoint: &grid::ReadCheckpoint,
    ) -> grid::Result<grid::ReadTime> {
        if scope != &self.scope || checkpoint != &self.checkpoint {
            return Err(grid::Error::Unauthorized);
        }
        Ok(grid::ReadTime {
            observed_ms: self.now,
            expires_ms: self.now + 50,
        })
    }
}
impl grid::ReadAuthority for ReadGate {
    fn with_read(
        &mut self,
        scope: &grid::ReadScope,
        op: impl FnOnce(&mut dyn grid::ReadAccess) -> grid::Result<()>,
    ) -> grid::Result<()> {
        if scope != &self.scope {
            return Err(grid::Error::Unauthorized);
        }
        op(self)
    }
}
#[derive(Clone)]
struct LocalGrid {
    grid: Rc<RefCell<grid::Grid<Clock>>>,
    enqueue: Rc<RefCell<Enqueue>>,
    lose_admit: Rc<Cell<bool>>,
    lose_before_admit: Rc<Cell<bool>>,
    wrong_offer: Rc<Cell<bool>>,
    receipt_fault: Rc<Cell<u8>>,
    custody: Arc<support::Custody>,
    nodes: Rc<RefCell<Vec<(support::Fixture, NodeSnapshot)>>>,
    path: PathBuf,
    clock: Clock,
}
impl LocalGrid {
    fn bytes(&self) -> Vec<u8> {
        std::fs::read(self.path.join("state.v1")).unwrap()
    }
    fn read_gate(&self, scope: grid::ReadScope) -> ReadGate {
        ReadGate {
            scope,
            checkpoint: grid::ReadCheckpoint {
                grid: GRID,
                registry_revision: 1,
                snapshot: ai::content_digest(&self.bytes()),
            },
            now: self.clock.0.get(),
        }
    }
    fn capture_pending(
        &self,
        t: &TaskRequest,
        grant: &SignedOwnerGrant,
        a: &SignedAdmission,
        hold: &Hold,
    ) {
        // Original signed role5 from external fixture custody, never re-created.
        let bytes = std::fs::read(self.custody.path(hold)).unwrap();
        let mut pos = 32;
        let mut frames = Vec::new();
        for _ in 0..3 {
            let size = u64::from_be_bytes(bytes[pos..pos + 8].try_into().unwrap()) as usize;
            pos += 8;
            frames.push(&bytes[pos..pos + size]);
            pos += size;
        }
        assert_eq!(frames[0], encode(a).unwrap());
        assert_eq!(frames[1], encode(hold).unwrap());
        let confirm_request = decode::<SignedControl>(frames[2]).unwrap();
        self.enqueue.borrow_mut().last = Some(Captured {
            task: t.clone(),
            grant: grant.clone(),
            admission: a.clone(),
            hold: hold.clone(),
            confirm_request,
            confirmation: None,
            intent: None,
            start: None,
            barrier: None,
        });
    }
    fn record_barrier(&self) -> SignedControl {
        let c = self.enqueue.borrow().last.clone().unwrap();
        let barrier = support::barrier_for(
            &c.task,
            c.intent.as_ref().unwrap(),
            c.start.as_ref().unwrap(),
            self.clock.0.get(),
        );
        self.grid
            .borrow_mut()
            .record_barrier(&barrier, None)
            .unwrap();
        self.enqueue.borrow_mut().last.as_mut().unwrap().barrier = Some(barrier.clone());
        barrier
    }
}
impl sdk::GridTransport for LocalGrid {
    fn service(&self) -> ServiceId {
        GRID
    }
    fn catalogue(&mut self, t: &TaskRequest, g: &SignedOwnerGrant) -> Result<Vec<Offer>> {
        let mut offers = self.grid.borrow_mut().catalogue(t, g).map_err(map)?;
        if self.wrong_offer.get() {
            if let Some(o) = offers.first_mut() {
                o.profile = ref_for(2);
            }
        }
        Ok(offers)
    }
    fn propose(
        &mut self,
        t: &TaskRequest,
        g: &SignedOwnerGrant,
        c: CredentialContext,
        selected: &Offer,
    ) -> Result<Admission> {
        self.grid
            .borrow_mut()
            .propose(t, g, c, selected)
            .map_err(map)
    }
    fn entry(&mut self, t: &TaskRequest, g: &SignedOwnerGrant) -> Result<Option<JournalEntry>> {
        self.grid.borrow_mut().entry(t, g).map_err(map)
    }
    fn admit(
        &mut self,
        t: &TaskRequest,
        g: &SignedOwnerGrant,
        a: &SignedAdmission,
    ) -> Result<AdmissionOutcome> {
        if self.lose_before_admit.get() {
            return Err(Error::Uncertain);
        }
        let r = self
            .grid
            .borrow_mut()
            .admit(t, g, a)
            .map_err(|_| Error::Uncertain)?;
        if let AdmissionOutcome::Pending(hold) = &r {
            self.capture_pending(t, g, a, hold);
        }
        if self.lose_admit.get() {
            Err(Error::Uncertain)
        } else {
            Ok(r)
        }
    }
    fn confirm_once(
        &mut self,
        t: &TaskRequest,
        g: &SignedOwnerGrant,
    ) -> Result<ConfirmationOutcome> {
        let mut confirm = support::Confirm {
            calls: 0,
            response: None,
            now: self.clock.0.get(),
            fail: false,
        };
        let r = self.grid.borrow_mut().confirm_once(t, g, &mut confirm);
        if let Some(response) = confirm.response {
            let mut enqueue = self.enqueue.borrow_mut();
            let c = enqueue.last.as_mut().unwrap();
            if r.as_ref()
                .is_ok_and(|v| *v == ConfirmationOutcome::Confirmed)
            {
                c.confirmation = Some(sdk::HistoricalConfirmation {
                    response,
                    fence: None,
                });
            }
            let mut nodes = self.nodes.borrow_mut();
            let (f, snapshot) = nodes
                .iter_mut()
                .find(|(f, _)| f.inventory.worker == c.hold.placement.worker)
                .unwrap();
            snapshot.seq += 1;
            snapshot.custody_rev += 1;
            support::add_charge(snapshot, &c.hold, ChargeState::Confirmed);
            register(&mut self.grid.borrow_mut(), f, snapshot, self.clock.0.get());
        }
        r.map_err(|_| Error::Uncertain)
    }
    fn dispatch_once(&mut self, t: &TaskRequest, g: &SignedOwnerGrant) -> Result<()> {
        self.grid
            .borrow_mut()
            .dispatch_once(t, g, &mut *self.enqueue.borrow_mut())
            .map_err(|_| Error::Uncertain)
    }
    fn cancel(&mut self, t: &TaskRequest, g: &SignedOwnerGrant) -> Result<()> {
        let command = self
            .grid
            .borrow_mut()
            .cancel(t, g)
            .map_err(|_| Error::Uncertain)?;
        assert!(matches!(
            command.message.body,
            ControlBody::CancelCommand(_)
        ));
        Ok(())
    }
}
impl sdk::SettlementTransport for LocalGrid {
    fn read_owner(
        &mut self,
        t: &TaskRequest,
        g: &SignedOwnerGrant,
    ) -> Result<Option<sdk::OwnerReadback>> {
        let mut gate = self.read_gate(grid::ReadScope::Owner {
            key: t.key.clone(),
            semantic_digest: t.semantic_digest()?,
            session: g.body.session,
        });
        let r = self
            .grid
            .borrow_mut()
            .read_owner(t, g, &mut gate)
            .map_err(map)?;
        Ok(r.map(|r| sdk::OwnerReadback {
            entry: r.entry,
            correlation: r.correlation,
            settlement: r
                .settlement
                .filter(|_| self.receipt_fault.get() != 1)
                .map(|mut s| {
                    if self.receipt_fault.get() == 2 {
                        if let ControlBody::SettlementReceipt(b) = &mut s.receipt.message.body {
                            b.correlation.fence += 1;
                        }
                    }
                    sdk::SettlementEvidence {
                        proof: s.proof,
                        receipt: s.receipt,
                    }
                }),
        }))
    }
}

// The trusted host can report a later clock sample than its earlier registry
// snapshot. Faults deliberately exercise the caller's own disclosure fence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResultAccessFault {
    BeforeExpired,
    BeforeZeroRegistry,
    PreimagesExpired,
    AfterRevocation,
    AfterIdentity,
    AfterMonotonic,
    AfterUtcBehindRegistry,
    AfterMonotonicRegression,
    AfterConsent,
    AfterRegistry,
    BeforeShortened,
}
#[derive(Default)]
struct Faults {
    result_access_fault: Cell<Option<ResultAccessFault>>,
    result_phase: Cell<u8>,
    deny_preflight: Cell<bool>,
    deny_dispatch: Cell<bool>,
    deny_admit: Cell<bool>,
    revoke_after_admit: Cell<bool>,
    revoke_scope: Cell<bool>,
    wrong_session: Cell<bool>,
    no_source: Cell<bool>,
    deny_result: Cell<bool>,
    publication_unavailable: Cell<bool>,
    scope_revision: Cell<u8>,
    grants: Cell<u32>,
    signatures: Cell<u32>,
    result_reads: Cell<u32>,
    charges: Cell<u32>,
    identity_expired: Cell<bool>,
    retired: Cell<bool>,
}
#[derive(Clone)]
struct Intent {
    operation: sdk::RegisteredOperation,
    args: sdk::PrepareArgs,
    profile: ai::RegisteredProfile,
    bytes: Vec<u8>,
}
#[derive(Default)]
struct History {
    incoming: BTreeMap<(u8, RequestId), Vec<u8>>,
    intents: BTreeMap<(u8, RequestId), Intent>,
    records: BTreeMap<(u8, RequestId), sdk::RequestHistory>,
    submitted: BTreeMap<(u8, RequestId), Offer>,
    cancelled: BTreeSet<(u8, RequestId)>,
    publication: Option<sdk::PublicationReadback>,
}
struct Host {
    descriptors: Vec<ai::ProfileDescriptor>,
    clock: Clock,
    faults: Rc<Faults>,
    records: Rc<RefCell<Vec<WorkerRecord>>>,
    samples: Rc<RefCell<Option<Vec<ExecutionSample>>>>,
    nonce: Rc<Cell<u8>>,
    snapshot: u8,
    result_output: Rc<RefCell<Vec<u8>>>,
    history: Rc<RefCell<History>>,
}
impl Host {
    fn check(&self, cred: &u8, t: &TaskRequest) -> Result<()> {
        if ![1, 2].contains(cred) || t.key.owner != owner(*cred) || t.key.domain != name("ai") {
            Err(Error::Unauthorized)
        } else {
            Ok(())
        }
    }
    fn authorized(&self, n: u8) -> Vec<ProfileRef> {
        let mut refs = if self.faults.revoke_scope.get() || self.faults.retired.get() {
            vec![]
        } else if n == 1 {
            self.descriptors
                .iter()
                .map(|p| registered(p).reference().unwrap())
                .collect()
        } else {
            vec![ref_for(2)]
        };
        refs.sort_by_key(|r| r.identity);
        refs
    }
}
impl sdk::DomainAuthority for Host {
    type Credential = u8;
    fn registry(&mut self) -> Result<sdk::DomainRegistry> {
        let mut policy = policy();
        let profiles: Vec<_> = self
            .descriptors
            .iter()
            .map(|p| {
                let r = registered(p);
                sdk::DomainProfile {
                    profile: r.identity().unwrap(),
                    manifest: r.manifest.clone(),
                }
            })
            .collect();
        policy.profiles = List(
            profiles
                .iter()
                .map(|p| p.profile.reference().unwrap().identity)
                .collect(),
        );
        policy.profiles.0.sort();
        Ok(sdk::DomainRegistry {
            grid: GRID,
            authority_epoch: 1,
            registry_revision: 1,
            policy,
            profiles: if self.faults.retired.get() {
                vec![]
            } else {
                profiles
            },
            now_ms: self.clock.0.get(),
            confirmed_through_ms: NOW,
            revocation: RevocationFreshness {
                max_staleness_ms: 10_000,
            },
        })
    }
    fn authenticate(&mut self, c: &u8) -> Result<sdk::OwnerIdentity> {
        if ![1, 2].contains(c) {
            return Err(Error::Unauthorized);
        }
        Ok(sdk::OwnerIdentity {
            owner: owner(*c),
            session: if self.faults.wrong_session.get() {
                d(99)
            } else {
                d(*c + 60)
            },
            expires_ms: if self.faults.identity_expired.get() {
                self.clock.0.get()
            } else if self.faults.result_access_fault.get()
                == Some(ResultAccessFault::AfterIdentity)
            {
                NOW + 5
            } else {
                NOW + 30_000
            },
        })
    }
    fn issue_owner_grant(
        &mut self,
        c: &u8,
        i: &sdk::OwnerIdentity,
        t: &TaskRequest,
    ) -> Result<SignedOwnerGrant> {
        self.check(c, t)?;
        if i.owner != owner(*c) {
            return Err(Error::Unauthorized);
        }
        self.nonce
            .set(self.nonce.get().checked_add(1).ok_or(Error::Limit)?);
        self.faults.grants.set(self.faults.grants.get() + 1);
        let mut context = ctx(Purpose::OwnerGrant);
        context.validity.expires_ms = (NOW + 10_000).min(i.expires_ms);
        let body = OwnerGrant {
            context,
            grant: GrantId([self.nonce.get(); 16]),
            key: t.key.clone(),
            requirement_digest: t.semantic_digest()?,
            session: i.session,
        };
        Ok(SignedOwnerGrant {
            signature: sign(&body, 1),
            body,
        })
    }
    fn admission_context(
        &mut self,
        c: &u8,
        t: &TaskRequest,
        _: &SignedOwnerGrant,
    ) -> Result<CredentialContext> {
        self.check(c, t)?;
        Ok(ctx(Purpose::Admission))
    }
    fn sign_admission(
        &mut self,
        c: &u8,
        t: &TaskRequest,
        _: &SignedOwnerGrant,
        _: &Offer,
        a: &Admission,
    ) -> Result<SignedAdmission> {
        self.check(c, t)?;
        self.faults.signatures.set(self.faults.signatures.get() + 1);
        Ok(SignedAdmission {
            signature: sign(a, 1),
            body: a.clone(),
        })
    }
}
fn cursor_bytes(c: &CursorClaims<'_>) -> Vec<u8> {
    // Test-only exact claims with real Ed25519; production host chooses
    // authenticated opaque cursor scheme and durable key custody.
    let mut b = b"loxi-test-cursor-v1".to_vec();
    b.extend(c.snapshot.0);
    b.extend(c.offset.to_be_bytes());
    b.extend(c.filter_digest.0);
    b.extend(c.page_size.to_be_bytes());
    b.extend(digest(&c.identity.owner).unwrap().0);
    b.extend(c.identity.session.0);
    b.extend(c.scope.commitment.0);
    b.extend(c.policy_digest.0);
    b.extend(c.grid.0);
    b.extend(c.authority_epoch.to_be_bytes());
    b.extend(c.registry_revision.to_be_bytes());
    b.extend(c.expires_ms.to_be_bytes());
    for p in &c.scope.profiles {
        b.extend(encode(p).unwrap());
    }
    b
}
impl CatalogueHost for Host {
    fn scope(
        &mut self,
        c: &u8,
        i: &sdk::OwnerIdentity,
        _: &sdk::DomainRegistry,
    ) -> Result<CatalogueScope> {
        if i.owner != owner(*c) {
            return Err(Error::Unauthorized);
        }
        Ok(CatalogueScope {
            commitment: d(80 + self.faults.scope_revision.get()),
            profiles: self.authorized(*c),
            expires_ms: NOW + 10_000,
        })
    }
    fn source(
        &mut self,
        c: &u8,
        _: &sdk::OwnerIdentity,
        _: &sdk::DomainRegistry,
        _: &CatalogueScope,
    ) -> Result<CatalogueSource> {
        if self.faults.no_source.get() {
            return Err(Error::Unsupported);
        }
        let refs = self.authorized(*c);
        let workers = self
            .records
            .borrow()
            .iter()
            .filter(|w| {
                w.registered
                    .iter()
                    .all(|p| refs.contains(&p.reference().unwrap()))
                    && (*c == 1 || !w.registered.is_empty())
            })
            .cloned()
            .collect();
        Ok(CatalogueSource {
            workers,
            samples: self.samples.borrow().clone(),
        })
    }
    fn snapshot_id(&mut self) -> Result<Digest> {
        self.snapshot = self.snapshot.checked_add(1).ok_or(Error::Limit)?;
        Ok(d(self.snapshot))
    }
    fn seal_cursor(&mut self, c: &CursorClaims<'_>) -> Result<Vec<u8>> {
        Ok(key(100).sign(&cursor_bytes(c)).to_bytes().to_vec())
    }
    fn verify_cursor(&mut self, c: &CursorClaims<'_>, seal: &[u8]) -> Result<()> {
        let s = EdSignature::from_slice(seal).map_err(|_| Error::Unauthorized)?;
        key(100)
            .verifying_key()
            .verify(&cursor_bytes(c), &s)
            .map_err(|_| Error::Unauthorized)
    }
    fn charge_search(&mut self, _: &sdk::OwnerIdentity) -> Result<()> {
        self.faults.charges.set(self.faults.charges.get() + 1);
        Ok(())
    }
}
impl AiHost for Host {
    fn descriptor(
        &mut self,
        c: &u8,
        _: &sdk::OwnerIdentity,
        r: &ProfileRef,
    ) -> Result<ai::RegisteredProfile> {
        if !self.authorized(*c).contains(r) {
            return Err(Error::Unauthorized);
        }
        self.descriptors
            .iter()
            .find(|p| registered(p).reference().unwrap() == *r)
            .map(registered)
            .ok_or(Error::Unavailable)
    }
    fn preflight(&mut self, c: &u8, _: &sdk::OwnerIdentity, t: PrivateTask<'_>) -> Result<()> {
        self.check(c, t.request)?;
        // Fixture checks, no claim of real tokenization/artifact verifier.
        if self.faults.deny_preflight.get()
            || !self.authorized(*c).contains(&t.request.requirement.profile)
            || t.parameters.objective.as_str().contains("fixture-secret")
            || ai::encode(t.parameters)?
                .windows(14)
                .any(|w| w == b"fixture-secret")
            || t.request.requirement.inputs.0 != [payload(71, b"owned context")]
        {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
    fn with_task_access<R>(
        &mut self,
        c: &u8,
        i: &sdk::OwnerIdentity,
        task: &TaskRequest,
        private: Option<PrivateTask<'_>>,
        grant: &SignedOwnerGrant,
        effect: TaskEffect<'_>,
        op: impl FnOnce() -> Result<R>,
    ) -> Result<R> {
        self.check(c, task)?;
        let fresh = self.authenticate(c)?;
        if fresh.session != i.session
            || fresh.expires_ms <= self.clock.0.get()
            || grant.body.session != i.session
            || matches!(effect, TaskEffect::Admit(_)) && self.faults.deny_admit.get()
            || matches!(effect, TaskEffect::Dispatch) && self.faults.deny_dispatch.get()
        {
            return Err(Error::Unauthorized);
        }
        if let Some(t) = private {
            self.preflight(c, i, t)?;
        } else if !matches!(effect, TaskEffect::Cancel) && i.session != d(*c + 60) {
            return Err(Error::Unauthorized);
        }
        let revision = self.faults.scope_revision.get();
        let result = op();
        if matches!(effect, TaskEffect::Admit(_)) && self.faults.revoke_after_admit.get() {
            self.faults.revoke_scope.set(true);
            self.faults.scope_revision.set(revision + 1);
        }
        let after = self.authenticate(c)?;
        if after.session != i.session
            || after.owner != i.owner
            || after.expires_ms <= self.clock.0.get()
            || self.faults.scope_revision.get() != revision
        {
            return Err(Error::Uncertain);
        }
        result
    }
    fn private_preimages(
        &mut self,
        c: &u8,
        history: &sdk::RequestHistory,
        purpose: sdk::ConsumerPurpose,
    ) -> Result<PrivatePreimages> {
        if purpose == sdk::ConsumerPurpose::Result {
            self.faults.result_phase.set(3);
        }
        self.check(c, &history.task)?;
        let i = self.authenticate(c)?;
        if i.session != history.original_session || i.expires_ms <= self.clock.0.get() {
            return Err(Error::Unauthorized);
        }
        let store = self.history.borrow();
        let intent = store
            .intents
            .get(&(*c, history.task.key.request))
            .ok_or(Error::Unavailable)?;
        Ok(PrivatePreimages {
            profile: intent.profile.clone(),
            parameters: intent.bytes.clone(),
        })
    }
}
fn operation(p: &ai::RegisteredProfile) -> sdk::RegisteredOperation {
    let mut definitions = [
        (
            ai::TaskParameters::schema(),
            ai::TaskParameters::definition_bytes().to_vec(),
        ),
        (
            ai::ResultReport::schema(),
            ai::ResultReport::definition_bytes().to_vec(),
        ),
        (
            ai::PayloadFormat::TextPlain.schema(),
            ai::PayloadFormat::TextPlain.definition_bytes(),
        ),
    ]
    .into_iter()
    .map(|(schema, bytes)| sdk::RegisteredDefinition {
        schema,
        digest: ai::content_digest(&bytes),
        bytes,
    })
    .collect::<Vec<_>>();
    definitions.sort_by(|a, b| a.schema.cmp(&b.schema));
    sdk::RegisteredOperation {
        key: sdk::OperationRef {
            architect: ARCH,
            operation: p.manifest.operation.clone(),
            profile: p.reference().unwrap(),
        },
        profile: p.identity().unwrap(),
        manifest: p.manifest.clone(),
        definitions,
        projection: None,
        validity: window(),
    }
}
impl sdk::ConsumerAuthority for Host {
    fn consumer_access(
        &mut self,
        c: &u8,
        route: &sdk::ConsumerRoute,
        _: &sdk::DomainRegistry,
        i: &sdk::OwnerIdentity,
        purpose: sdk::ConsumerPurpose,
    ) -> Result<sdk::ConsumerAccess> {
        let fresh = self.authenticate(c)?;
        let now = self.clock.0.get();
        if route.architect != ARCH
            || route.audience != AUD
            || route.grid != GRID
            || route.authority_epoch != 1
            || route.domain != name("ai")
            || fresh.owner != i.owner
            || fresh.session != i.session
            || i.expires_ms <= now
            || (purpose == sdk::ConsumerPurpose::Result && self.faults.deny_result.get())
        {
            return Err(Error::Unauthorized);
        }
        let mut access = sdk::ConsumerAccess {
            registry_digest: d(74),
            consent_digest: d(80 + self.faults.scope_revision.get()),
            now_ms: now,
            monotonic_ms: now - NOW,
            expires_ms: NOW + 10_000,
        };
        if purpose == sdk::ConsumerPurpose::Result {
            let phase = self.faults.result_phase.get();
            if phase == 1 {
                // First sample after publication belongs to SDK result().
                self.faults.result_phase.set(2);
            }
            if let Some(fault) = self.faults.result_access_fault.get() {
                // Let the effective registry/identity deadline be shorter
                // than the host's raw scope deadline.
                access.expires_ms = NOW + 40_000;
                match (fault, phase) {
                    (ResultAccessFault::BeforeExpired, 2)
                    | (ResultAccessFault::PreimagesExpired, 3) => {
                        access.expires_ms = now;
                    }
                    (ResultAccessFault::BeforeZeroRegistry, 2) => {
                        access.registry_digest = Digest([0; 32]);
                    }
                    (ResultAccessFault::AfterRevocation, 4) => {
                        access.now_ms = NOW + 10_000;
                    }
                    (ResultAccessFault::AfterIdentity, 4) => {
                        access.now_ms = NOW + 5;
                    }
                    (ResultAccessFault::AfterMonotonic, 0 | 1) => {
                        access.expires_ms = NOW + 5;
                    }
                    (ResultAccessFault::AfterMonotonic, 4) => {
                        // Scope now claims a longer validity but cannot
                        // re-anchor the original monotonic window.
                        access.monotonic_ms = 5;
                    }
                    (ResultAccessFault::AfterUtcBehindRegistry, 4) => {
                        access.now_ms = NOW + 1;
                    }
                    (ResultAccessFault::AfterMonotonicRegression, 4) => {
                        access.monotonic_ms = 0;
                    }
                    (ResultAccessFault::AfterConsent, 4) => {
                        access.consent_digest = d(99);
                    }
                    (ResultAccessFault::AfterRegistry, 4) => {
                        access.registry_digest = d(99);
                    }
                    (ResultAccessFault::BeforeShortened, 2) => {
                        access.expires_ms = NOW + 3;
                    }
                    (ResultAccessFault::BeforeShortened, 4) => {
                        access.now_ms = NOW + 3;
                    }
                    _ => {}
                }
            }
        }
        Ok(access)
    }
    fn registered_operations(
        &mut self,
        c: &u8,
        _: &sdk::ConsumerRoute,
        _: &sdk::DomainRegistry,
        f: &sdk::OperationFilter,
    ) -> Result<Vec<sdk::RegisteredOperation>> {
        let refs = self.authorized(*c);
        Ok(self
            .descriptors
            .iter()
            .map(registered)
            .filter(|p| refs.contains(&p.reference().unwrap()))
            .map(|p| operation(&p))
            .filter(|o| {
                f.domains.0.contains(&o.key.operation.domain)
                    && f.operation.as_ref().is_none_or(|v| v == &o.key.operation)
                    && f.profile.as_ref().is_none_or(|v| v == &o.key.profile)
                    && f.required
                        .0
                        .iter()
                        .all(|v| o.profile.capabilities.0.contains(v))
            })
            .collect())
    }
    fn prepare_data_once(
        &mut self,
        c: &u8,
        p: &sdk::Preparation<'_>,
    ) -> Result<Option<PayloadRef>> {
        let a = p.args;
        let sdk::ParameterSource::Reference(reference) = &a.parameters else {
            return Err(Error::Invalid);
        };
        let profile = self.descriptor(c, p.identity, &p.operation.key.profile)?;
        let k = (*c, a.request);
        let bytes = self
            .history
            .borrow()
            .incoming
            .get(&k)
            .cloned()
            .ok_or(Error::Unavailable)?;
        let task = TaskRequest {
            key: IdempotencyKey {
                domain: name("ai"),
                owner: owner(*c),
                request: a.request,
            },
            requirement: Requirement {
                operation: p.operation.key.operation.clone(),
                profile: p.operation.key.profile.clone(),
                required: a.required.clone(),
                resources: a.resources.clone(),
                inputs: a.inputs.clone(),
                parameters: Some(reference.clone()),
                start_window: a.start_window.clone(),
                policy: a.policy.clone(),
                result_target: a.result_target.clone(),
            },
        };
        let params = ai::TaskParameters::decode_bound(&bytes, &task, &profile)?;
        self.preflight(
            c,
            p.identity,
            PrivateTask {
                request: &task,
                profile: &profile,
                parameters: &params,
            },
        )?;
        let mut store = self.history.borrow_mut();
        if let Some(old) = store.intents.get(&k) {
            let mut args = a.clone();
            args.operation_handle = old.args.operation_handle;
            if old.args != args || old.operation != *p.operation || old.bytes != bytes {
                return Err(Error::Conflict);
            }
        } else {
            store.intents.insert(
                k,
                Intent {
                    operation: p.operation.clone(),
                    args: a.clone(),
                    profile,
                    bytes,
                },
            );
        }
        Ok(Some(reference.clone()))
    }
    fn remember_prepared(&mut self, c: &u8, h: &sdk::RequestHistory) -> Result<()> {
        self.check(c, &h.task)?;
        let mut store = self.history.borrow_mut();
        let k = (*c, h.task.key.request);
        if !store.intents.contains_key(&k) {
            return Err(Error::Unavailable);
        }
        if let Some(old) = store.records.get(&k) {
            if old != h {
                return Err(Error::Conflict);
            }
        } else {
            store.records.insert(k, h.clone());
        }
        Ok(())
    }
    fn request_history(
        &mut self,
        c: &u8,
        route: &sdk::ConsumerRoute,
        task: &TaskRequest,
        p: sdk::ConsumerPurpose,
    ) -> Result<sdk::RequestHistory> {
        self.check(c, task)?;
        let i = self.authenticate(c)?;
        let store = self.history.borrow();
        let h = store
            .records
            .get(&(*c, task.key.request))
            .ok_or(Error::Unavailable)?;
        if &h.task != task
            || &h.route != route
            || i.expires_ms <= self.clock.0.get()
            || (p != sdk::ConsumerPurpose::Cancel && i.session != h.original_session)
        {
            return Err(Error::Unauthorized);
        }
        Ok(h.clone())
    }
    fn begin_submit(&mut self, c: &u8, h: &sdk::RequestHistory, offer: &Offer) -> Result<()> {
        self.check(c, &h.task)?;
        let mut store = self.history.borrow_mut();
        let key = (*c, h.task.key.request);
        if store.records.get(&key) != Some(h) {
            return Err(Error::Unauthorized);
        }
        match store.submitted.entry(key) {
            std::collections::btree_map::Entry::Vacant(e) => {
                e.insert(offer.clone());
                Ok(())
            }
            std::collections::btree_map::Entry::Occupied(_) => Err(Error::Uncertain),
        }
    }
    fn begin_cancel(&mut self, c: &u8, h: &sdk::RequestHistory) -> Result<()> {
        self.check(c, &h.task)?;
        if !self
            .history
            .borrow_mut()
            .cancelled
            .insert((*c, h.task.key.request))
        {
            return Err(Error::Uncertain);
        }
        Ok(())
    }
}
impl sdk::PublicationAuthority for Host {
    fn read_published(
        &mut self,
        c: &u8,
        h: &sdk::RequestHistory,
        _: &LeaseCorrelation,
        max: usize,
    ) -> Result<Option<sdk::PublicationReadback>> {
        self.check(c, &h.task)?;
        if self.faults.deny_result.get() {
            return Err(Error::Unauthorized);
        }
        if self.faults.publication_unavailable.get() {
            return Ok(None);
        }
        let store = self.history.borrow();
        if let Some(p) = &store.publication {
            if p.bytes.len() > max {
                return Err(Error::Limit);
            }
            if p.commit.signature != sign(&p.commit.body, 31) {
                return Err(Error::Unauthorized);
            }
        }
        self.faults.result_phase.set(1);
        Ok(store.publication.clone())
    }
}

struct Content {
    bytes: Vec<u8>,
    faults: Rc<Faults>,
}
impl ResultContentGate for Content {
    fn read_verified(
        &mut self,
        _: usize,
        _: &ai::ResultOutput,
        _: &ai::OutputSpec,
    ) -> Result<Vec<u8>> {
        self.faults
            .result_reads
            .set(self.faults.result_reads.get() + 1);
        if self.bytes.windows(14).any(|w| w == b"fixture-secret") {
            return Err(Error::Unauthorized);
        }
        Ok(self.bytes.clone())
    }
}
impl ResultHost for Host {
    fn with_result_outputs<R>(
        &mut self,
        c: &u8,
        h: &sdk::RequestHistory,
        t: PrivateTask<'_>,
        _: &sdk::PublishedResult,
        op: impl FnOnce(&mut dyn ResultContentGate) -> Result<R>,
    ) -> Result<R> {
        self.check(c, t.request)?;
        if self.authenticate(c)?.session != h.original_session || self.faults.deny_result.get() {
            return Err(Error::Unauthorized);
        }
        let result = op(&mut Content {
            bytes: self.result_output.borrow().clone(),
            faults: self.faults.clone(),
        });
        self.faults.result_phase.set(4);
        if self.faults.result_access_fault.get() == Some(ResultAccessFault::AfterUtcBehindRegistry)
        {
            self.clock.0.set(NOW + 2);
        }
        result
    }
}
struct Harness {
    _temp: Temp,
    clock: Clock,
    local: LocalGrid,
    faults: Rc<Faults>,
    records: Rc<RefCell<Vec<WorkerRecord>>>,
    samples: Rc<RefCell<Option<Vec<ExecutionSample>>>>,
    result_output: Rc<RefCell<Vec<u8>>>,
    history: Rc<RefCell<History>>,
    nonce: Rc<Cell<u8>>,
}
fn filter(r: &Requirement) -> sdk::PageRequest {
    sdk::PageRequest::First(sdk::OperationFilter {
        domains: List(vec![name("ai")]),
        operation: Some(r.operation.clone()),
        profile: Some(r.profile.clone()),
        required: List(vec![]),
    })
}
fn args(c: Choice, handle: sdk::Handle) -> sdk::PrepareArgs {
    let r = c.requirement;
    sdk::PrepareArgs {
        request: c.request,
        operation_handle: handle,
        inputs: r.inputs,
        parameters: sdk::ParameterSource::Reference(r.parameters.unwrap()),
        required: r.required,
        resources: r.resources,
        start_window: r.start_window,
        policy: r.policy,
        result_target: r.result_target,
    }
}
impl Harness {
    fn new() -> Self {
        let temp = Temp::new();
        let clock = Clock(Rc::new(Cell::new(NOW)));
        let custody = Arc::new(support::Custody {
            dir: temp.0.join("custody"),
            mode: AtomicU8::new(0),
        });
        std::fs::create_dir(&custody.dir).unwrap();
        let fixtures = vec![support::fixture(1), support::fixture(2)];
        let mut g = grid::Grid::create(
            &temp.path(),
            registry(&fixtures, custody.clone()),
            clock.clone(),
        )
        .unwrap();
        let mut records = vec![];
        let mut nodes = vec![];
        for f in fixtures {
            let mut snapshot = f.snapshot.clone();
            let (_, record) = register(&mut g, &f, &mut snapshot, NOW);
            records.push(record);
            nodes.push((f, snapshot));
        }
        let local = LocalGrid {
            grid: Rc::new(RefCell::new(g)),
            enqueue: Rc::new(RefCell::new(Enqueue::default())),
            lose_admit: Rc::new(Cell::new(false)),
            lose_before_admit: Rc::new(Cell::new(false)),
            wrong_offer: Rc::new(Cell::new(false)),
            receipt_fault: Rc::new(Cell::new(0)),
            custody,
            nodes: Rc::new(RefCell::new(nodes)),
            path: temp.path(),
            clock: clock.clone(),
        };
        Self {
            _temp: temp,
            clock,
            local,
            faults: Rc::new(Faults::default()),
            records: Rc::new(RefCell::new(records)),
            samples: Rc::new(RefCell::new(None)),
            result_output: Rc::new(RefCell::new(vec![])),
            history: Rc::new(RefCell::new(History::default())),
            nonce: Rc::new(Cell::new(0)),
        }
    }
    fn host(&self) -> Host {
        Host {
            descriptors: vec![profile(1), profile(2)],
            clock: self.clock.clone(),
            faults: self.faults.clone(),
            records: self.records.clone(),
            samples: self.samples.clone(),
            nonce: self.nonce.clone(),
            snapshot: 0,
            result_output: self.result_output.clone(),
            history: self.history.clone(),
        }
    }
    fn architect(&self) -> AiArchitect<Host, LocalGrid> {
        AiArchitect::new(self.host(), self.local.clone(), ARCH, AUD).unwrap()
    }
    fn prepare(
        &self,
        a: &mut AiArchitect<Host, LocalGrid>,
        c: &u8,
        choice: Choice,
    ) -> Result<PreparedTask> {
        let page = a.operations(c, filter(&choice.requirement))?;
        let entry = page.entries.first().ok_or(Error::Unavailable)?;
        assert_eq!(page.entries.len(), 1);
        assert_eq!(entry.key.profile, choice.requirement.profile);
        self.history
            .borrow_mut()
            .incoming
            .insert((*c, choice.request), choice.parameters.clone());
        let result = a.prepare(c, args(choice, entry.handle));
        a.discard_operations(c, &[entry.handle])?;
        result
    }
    fn calls(&self) -> usize {
        self.local.enqueue.borrow().calls
    }
    fn captured(&self) -> Captured {
        self.local.enqueue.borrow().last.clone().unwrap()
    }
    fn bytes(&self) -> Vec<u8> {
        self.local.bytes()
    }
    fn ack(&self, c: &Captured, result: Digest, terminal: TerminalState) -> SignedControl {
        let intent = c.intent.as_ref().unwrap();
        let now = self.clock.0.get();
        let body = TerminalAck {
            correlation: LeaseCorrelation::from_hold(&c.hold).unwrap(),
            confirmation_digest: intent.confirmation_digest,
            intent_digest: digest(intent).unwrap(),
            start_evidence_digest: Some(digest(c.barrier.as_ref().unwrap()).unwrap()),
            terminal,
            evidence: EvidenceKind::OriginalProcessStopped,
            evidence_digest: d(82),
            result: Some(result),
            stopped_custody_rev: intent.confirmed_custody_rev + 2,
            stopped_ms: now,
        };
        let ack = support::control(
            ControlBody::TerminalAck(body),
            c.hold.placement.host,
            now,
            now + 500,
        );
        self.local
            .grid
            .borrow_mut()
            .settle(ReleaseProof::Ack(ack), None)
            .unwrap()
    }
}
fn selected(a: &mut AiArchitect<Host, LocalGrid>, c: &u8, t: &PreparedTask) -> Result<sdk::Handle> {
    let offers = a.offers(c, t)?;
    if offers.is_empty() {
        return Err(Error::Unavailable);
    }
    assert_eq!(offers.len(), 1);
    assert_eq!(
        offers[0].operation.profile,
        t.original_request().requirement.profile
    );
    Ok(offers[0].handle)
}
fn submit(a: &mut AiArchitect<Host, LocalGrid>, c: &u8, t: &PreparedTask) -> Result<Submission> {
    let offer = selected(a, c, t)?;
    a.submit(c, t, offer)
}

#[test]
fn catalogue_is_read_only_exact_neutral_private_scoped_and_cursor_bound() {
    let h = Harness::new();
    let mut a = h.architect();
    let before = h.bytes();
    let page = a.search(&1, &ai::ProfileFilter::default(), 1).unwrap();
    assert_eq!(page.page.total_matches, 2);
    assert!(page.price().is_none());
    assert!(h.bytes() == before, "Grid journal changed unexpectedly");
    assert_eq!(h.faults.grants.get(), 0);
    assert_eq!(h.calls(), 0);
    let raw = ai::encode(&page.page).unwrap();
    assert!(!raw.windows(32).any(|w| w == d(41).0 || w == d(42).0));
    assert!(!raw.windows(12).any(|w| w == b"fixture:qwen"));
    let cursor = page.next.unwrap();
    let second = a.resume(&1, &cursor).unwrap();
    assert!(second.next.is_none());
    assert!(
        page.page.entries.0[0].reference().unwrap().identity
            < second.page.entries.0[0].reference().unwrap().identity
    );
    assert!(a.resume(&2, &cursor).is_err());
    let mut forged = cursor.clone();
    forged.seal[0] ^= 1;
    assert!(a.resume(&1, &forged).is_err());
    let filter = ai::ProfileFilter {
        profile: Some(ref_for(2)),
        required_inputs: List(vec![ai::Modality::Text]),
        total_parameters: Some(ai::CountRange {
            min: Some(6_000_000_000),
            max: None,
        }),
        ..Default::default()
    };
    assert_eq!(a.search(&1, &filter, 64).unwrap().page.total_matches, 1);
    let mut filter = filter;
    filter.required_capabilities = List(vec![ai::Capability::Tools]);
    assert_eq!(a.search(&1, &filter, 64).unwrap().page.total_matches, 0);
    h.faults.scope_revision.set(1);
    assert!(a.resume(&1, &cursor).is_err());
    h.faults.no_source.set(true);
    assert!(matches!(
        a.search(&1, &ai::ProfileFilter::default(), 1),
        Err(Error::Unsupported)
    ));
    assert!(h.bytes() == before, "Grid journal changed unexpectedly");
}

#[test]
fn dedup_conflict_unknown_and_expired_records_are_conservative() {
    let h = Harness::new();
    let mut a = h.architect();
    let one = h.records.borrow()[0].clone();
    h.records.borrow_mut().push(one.clone());
    let page = a
        .search(&1, &ai::ProfileFilter::default(), 64)
        .unwrap()
        .page;
    assert_eq!(page.coverage.accepted_workers, 2);
    assert_eq!(page.coverage.grouped_offers, 2);
    let mut conflict = one.clone();
    conflict.slots_total = None;
    h.records.borrow_mut().push(conflict);
    let page = a
        .search(&1, &ai::ProfileFilter::default(), 64)
        .unwrap()
        .page;
    assert_eq!(page.coverage.rejected_workers, 1);
    assert_eq!(page.total_matches, 1);
    *h.records.borrow_mut() = vec![one];
    h.records.borrow_mut()[0].models[0].version = None;
    h.records.borrow_mut()[0].registered.clear();
    let page = a
        .search(&1, &ai::ProfileFilter::default(), 64)
        .unwrap()
        .page;
    assert_eq!(page.coverage.unresolved_offers, 1);
    assert_eq!(page.total_matches, 0);
    h.records.borrow_mut()[0].models[0] = profile(1).declaration;
    h.records.borrow_mut()[0].registered = vec![registered(&profile(1))];
    h.records.borrow_mut()[0].slots_total = None;
    h.records.borrow_mut()[0].observation.eligibility = Eligibility::Unknown;
    let page = a
        .search(&1, &ai::ProfileFilter::default(), 64)
        .unwrap()
        .page;
    assert_eq!(page.entries.0[0].providers.available_providers(), None);
    assert_eq!(page.entries.0[0].providers.slots_total, None);
    h.clock.0.set(NOW + 1000);
    let page = a
        .search(&1, &ai::ProfileFilter::default(), 64)
        .unwrap()
        .page;
    assert_eq!(page.coverage.expired_or_unknown_workers, 1);
    assert_eq!(page.total_matches, 0);
}

fn sample(n: u8, id: u8) -> ExecutionSample {
    ExecutionSample {
        key: IdempotencyKey {
            domain: name("ai"),
            owner: owner(1),
            request: RequestId([id; 16]),
        },
        dimensions: registered(&profile(n))
            .execution_dimensions(ai::Operation::Llm, ai::Modality::Text)
            .unwrap(),
        ended_ms: NOW - 10,
        outcome: Outcome::Completed,
        terminal_source: TerminalSource::GridRelay,
        queue_ms: Some(20),
        execution_ms: Some(100),
        ttft_ms: Some(10),
        decode: Some(DecodeEvidence {
            observed_ollama: true,
            output_tokens: 3,
            duration_ns: 100_000_000,
            terminal_tokens: 3,
            usage_tokens: 3,
            tool_calls: false,
        }),
        assets: vec![],
    }
}
#[test]
fn raw_metrics_only_completion_fresh_exact_provenance_and_dedup() {
    let h = Harness::new();
    let mut a = h.architect();
    let s = sample(1, 1);
    let mut failed = sample(1, 2);
    failed.outcome = Outcome::Failed;
    failed.terminal_source = TerminalSource::ArchitectTerminal;
    let mut old = sample(1, 3);
    old.ended_ms = NOW - ai::MAX_COHORT_WINDOW_MS - 1;
    let mut fake = sample(1, 4);
    fake.terminal_source = TerminalSource::ArchitectTerminal;
    let mut invalid = sample(1, 5);
    invalid.decode.as_mut().unwrap().usage_tokens = 4;
    let mut conflict = sample(1, 6);
    let mut conflicting = conflict.clone();
    conflicting.queue_ms = Some(99);
    conflict.decode = None;
    conflicting.decode = None;
    *h.samples.borrow_mut() = Some(vec![
        s.clone(),
        s,
        failed,
        old,
        fake,
        invalid,
        conflict,
        conflicting,
    ]);
    let page = a
        .search(&1, &ai::ProfileFilter::default(), 64)
        .unwrap()
        .page;
    let entry = page
        .entries
        .0
        .iter()
        .find(|e| e.reference().unwrap() == ref_for(1))
        .unwrap();
    let c = &entry.cohorts.0[0];
    assert_eq!(c.sample_count, 3);
    assert_eq!(c.outcomes.completed, 2);
    let tps = c
        .metrics
        .0
        .iter()
        .find(|m| m.kind == ai::MetricKind::TextTokensPerSecondMilli)
        .unwrap();
    assert_eq!((tps.value, tps.sample_count), (30_000, 1));
    assert_eq!(
        c.metrics
            .0
            .iter()
            .find(|m| m.kind == ai::MetricKind::ExecutionMs)
            .unwrap()
            .sample_count,
        2
    );
    assert_eq!(
        c.metrics
            .0
            .iter()
            .find(|m| m.kind == ai::MetricKind::QueueMs)
            .unwrap()
            .sample_count,
        3
    );
    assert!(!c
        .metrics
        .0
        .iter()
        .any(|m| m.kind == ai::MetricKind::SuccessRateBps)); // 2/3 not exact bps.
    *h.samples.borrow_mut() = None;
    let page = a
        .search(&1, &ai::ProfileFilter::default(), 64)
        .unwrap()
        .page;
    assert!(page.entries.0.iter().all(|e| e.cohorts.0.is_empty()));
}

#[test]
fn invalid_task_preflight_no_effect_and_no_profile_fallback() {
    let h = Harness::new();
    let mut a = h.architect();
    let before = h.bytes();
    let mut bad = choice(1, 1, "hello");
    bad.requirement.required.0.clear();
    assert!(h.prepare(&mut a, &1, bad).is_err());
    let mut bad = choice(1, 1, "hello");
    bad.parameters.push(0);
    assert!(h.prepare(&mut a, &1, bad).is_err());
    let mut bad = choice(1, 1, "hello");
    bad.requirement.inputs.0[0].content = d(99);
    assert!(h.prepare(&mut a, &1, bad).is_err());
    assert!(h
        .prepare(&mut a, &1, choice(1, 1, "fixture-secret"))
        .is_err());
    assert!(h.prepare(&mut a, &2, choice(1, 1, "hello")).is_err());
    let mut bad = choice(1, 1, "hello");
    bad.requirement.inputs.0.clear();
    assert!(h.prepare(&mut a, &1, bad).is_err());
    let mut bad = choice(1, 1, "hello");
    bad.requirement.inputs.0[0].schema_digest = d(99);
    assert!(h.prepare(&mut a, &1, bad).is_err());
    let mut bad = choice(1, 1, "hello");
    bad.requirement
        .result_target
        .as_mut()
        .unwrap()
        .schema_digest = d(99);
    assert!(h.prepare(&mut a, &1, bad).is_err());
    assert!(h.history.borrow().intents.is_empty());
    let task = h.prepare(&mut a, &1, choice(1, 1, "hello")).unwrap();
    assert!(submit(&mut a, &2, &task).is_err());
    h.faults.deny_preflight.set(true);
    assert!(submit(&mut a, &1, &task).is_err());
    assert_eq!(h.faults.grants.get(), 0);
    assert!(h.bytes() == before, "Grid journal changed unexpectedly");
    h.faults.deny_preflight.set(false);
    h.local.wrong_offer.set(true);
    assert!(submit(&mut a, &1, &task).is_err());
    assert_eq!(h.faults.signatures.get(), 0);
    assert_eq!(h.calls(), 0);
    assert!(h.bytes() == before, "Grid journal changed unexpectedly");
    h.local.wrong_offer.set(false);
    h.faults.deny_admit.set(true);
    assert!(submit(&mut a, &1, &task).is_err());
    // Grid propose durably allocates a unique fence/lease/invocation but
    // does not reserve capacity. Denial at the admit gate must leave no row,
    // no confirmation or enqueue, and the same profile still eligible.
    let after_proposal = h.bytes();
    assert!(after_proposal != before);
    assert!(a.status(&1, task.original_request()).unwrap().is_none());
    assert!(h.local.enqueue.borrow().last.is_none());
    h.faults.deny_admit.set(false);
    let other = h.prepare(&mut a, &1, choice(1, 2, "hello")).unwrap();
    assert!(selected(&mut a, &1, &other).is_ok());
    assert!(
        h.bytes() == after_proposal,
        "Grid journal changed after denied admission"
    );
    h.faults.revoke_scope.set(true);
    assert!(submit(&mut a, &1, &other).is_err());
    assert!(submit(&mut a, &1, &task).is_err());
    assert_eq!(h.calls(), 0);
    assert!(
        h.bytes() == after_proposal,
        "Grid journal changed after denied admission"
    );
}

#[test]
fn real_grid_dispatch_idempotence_competition_and_cancel_logical_only() {
    let h = Harness::new();
    let mut a = h.architect();
    let task = h.prepare(&mut a, &1, choice(1, 1, "hello")).unwrap();
    let other = h.prepare(&mut a, &1, choice(1, 2, "hello other")).unwrap();
    let before = h.bytes();
    assert!(selected(&mut a, &1, &task).is_ok());
    assert!(h.bytes() == before, "Grid journal changed unexpectedly");
    let s = submit(&mut a, &1, &task).unwrap();
    assert_eq!(s.state, SubmissionState::Dispatched);
    assert_eq!(h.calls(), 1);
    assert_eq!(h.captured().task.requirement.profile, ref_for(1));
    assert!(submit(&mut a, &1, &task).is_err());
    assert!(submit(&mut a, &1, &other).is_err());
    assert_eq!(h.calls(), 1);
    assert!(a.status(&2, task.original_request()).is_err());
    assert!(a.cancel(&2, task.original_request()).is_err());
    h.faults.revoke_scope.set(true);
    assert_eq!(
        a.status(&1, task.original_request())
            .unwrap()
            .unwrap()
            .state,
        TaskState::Dispatched
    );
    a.cancel(&1, task.original_request()).unwrap();
    assert_eq!(
        a.status(&1, task.original_request())
            .unwrap()
            .unwrap()
            .state,
        TaskState::CancelRequested
    );
    h.faults.revoke_scope.set(false);
    assert!(submit(&mut a, &1, &other).is_err());
    assert_eq!(h.calls(), 1);
}

#[test]
fn lost_admission_or_dispatch_and_post_hold_denial_never_retry_or_release() {
    for fault in 0..4 {
        let h = Harness::new();
        let mut a = h.architect();
        let task = h.prepare(&mut a, &1, choice(1, 1, "hello")).unwrap();
        let alternative = h.prepare(&mut a, &1, choice(1, 2, "hello other")).unwrap();
        match fault {
            0 => h.local.lose_admit.set(true),
            1 => h.local.enqueue.borrow_mut().fail = true,
            2 => h.faults.deny_dispatch.set(true),
            _ => h.faults.revoke_after_admit.set(true),
        }
        let s = submit(&mut a, &1, &task).unwrap();
        assert_eq!(s.state, SubmissionState::Unknown);
        let calls = h.calls();
        assert_eq!(calls, if fault == 1 { 1 } else { 0 });
        let state = a
            .status(&1, task.original_request())
            .unwrap()
            .unwrap()
            .state;
        assert!(matches!(
            state,
            TaskState::Pending
                | TaskState::Confirmed
                | TaskState::Unknown
                | TaskState::DispatchIntent
        ));
        h.faults.revoke_scope.set(false);
        assert!(submit(&mut a, &1, &alternative).is_err());
        assert_eq!(h.calls(), calls);
        // A previous possible mutation is never retried.
        assert!(submit(&mut a, &1, &task).is_err());
        assert_eq!(h.calls(), calls);
    }
}

fn completed_publication(
    h: &Harness,
    a: &mut AiArchitect<Host, LocalGrid>,
) -> (TaskRequest, ai::ResultReport, sdk::PublicationReadback) {
    let task = h.prepare(a, &1, choice(1, 1, "hello")).unwrap();
    assert_eq!(
        submit(a, &1, &task).unwrap().state,
        SubmissionState::Dispatched
    );
    h.local.record_barrier();
    let c = h.captured();
    let report = ai::ResultReport {
        key: c.task.key.clone(),
        request_digest: c.task.semantic_digest().unwrap(),
        profile: ref_for(1),
        operation: ai::Operation::Llm,
        status: ai::ResultStatus::Completed,
        outputs: List(vec![ai::ResultOutput {
            kind: ai::OutputKind::Text,
            payload: payload(75, b"answer"),
        }]),
        error: None,
    };
    let reference = report.reference(d(98)).unwrap();
    let original = task.original_request().clone();
    let mut context = ctx(Purpose::ResultPublication);
    context.validity = Validity {
        issued_ms: NOW,
        expires_ms: NOW + 400,
    };
    let intent = c.intent.as_ref().unwrap();
    let body = ResultCommit {
        context,
        commit: TicketId([97; 16]),
        correlation: LeaseCorrelation::from_hold(&c.hold).unwrap(),
        confirmation_digest: intent.confirmation_digest,
        intent_digest: digest(intent).unwrap(),
        start_evidence_digest: digest(c.barrier.as_ref().unwrap()).unwrap(),
        target: digest(original.requirement.result_target.as_ref().unwrap()).unwrap(),
        payload: reference.clone(),
        staged_digest: reference.content,
    };
    let commit = SignedResultCommit {
        signature: sign(&body, 31),
        body,
    };
    // Explicit fixture for authenticated storage attestation; not a real publication service.
    let durable = sdk::DurablePublication {
        evidence_digest: d(77),
        published_ms: NOW,
        replay_key: commit.body.replay_key().unwrap(),
        commit_digest: digest(&commit).unwrap(),
        target: commit.body.target,
        reference: reference.clone(),
        correlation: commit.body.correlation.clone(),
    };
    let publication = sdk::PublicationReadback {
        history: c.history(),
        owner_grant: c.grant.clone(),
        commit,
        reference,
        bytes: ai::encode(&report).unwrap(),
        durable,
    };
    *h.result_output.borrow_mut() = b"answer".to_vec();
    h.history.borrow_mut().publication = Some(publication.clone());
    h.clock.0.set(NOW + 1);
    h.ack(&c, publication.reference.content, TerminalState::Completed);
    (original, report, publication)
}

#[test]
fn real_ack_and_fixture_result_read_require_exact_digest_owner_and_content() {
    let h = Harness::new();
    let mut a = h.architect();
    let (original, report, publication) = completed_publication(&h, &mut a);
    let original = &original;
    let status = a.status(&1, original).unwrap().unwrap();
    assert_eq!(status.state, TaskState::Completed);
    let settlement = status.settlement.unwrap();
    assert!(settlement.has_result_digest);
    assert_eq!(settlement.evidence, EvidenceKind::OriginalProcessStopped);
    // Terminal ACK and settlement alone never prove publication.
    h.faults.publication_unavailable.set(true);
    assert!(a.result(&1, original).is_err());
    assert_eq!(h.faults.result_reads.get(), 0);
    h.faults.publication_unavailable.set(false);
    assert!(a.result(&2, original).is_err());
    h.faults.deny_result.set(true);
    assert!(a.result(&1, original).is_err());
    assert_eq!(h.faults.result_reads.get(), 0);
    h.faults.deny_result.set(false);
    assert_eq!(
        a.result(&1, original).unwrap().unwrap().outputs,
        report.outputs.0
    );
    // Historical original remains readable without a live PreparedTask or current profile.
    h.faults.retired.set(true);
    let mut fresh = h.architect();
    assert_eq!(
        fresh.status(&1, original).unwrap().unwrap().state,
        TaskState::Completed
    );
    assert_eq!(
        fresh.result(&1, original).unwrap().unwrap().outputs,
        report.outputs.0
    );
    h.faults.wrong_session.set(true);
    assert!(fresh.result(&1, original).is_err());
    h.faults.wrong_session.set(false);
    h.faults.identity_expired.set(true);
    assert!(fresh.result(&1, original).is_err());
    h.faults.identity_expired.set(false);
    assert_eq!(h.faults.result_reads.get(), 2);
    h.local.receipt_fault.set(1);
    assert!(fresh.result(&1, original).is_err());
    h.local.receipt_fault.set(2);
    assert!(fresh.result(&1, original).is_err());
    h.local.receipt_fault.set(0);
    let mut wrong = publication.clone();
    wrong.durable.commit_digest = d(22);
    h.history.borrow_mut().publication = Some(wrong);
    assert!(fresh.result(&1, original).is_err());
    let mut wrong = publication.clone();
    wrong.bytes[0] ^= 1;
    h.history.borrow_mut().publication = Some(wrong);
    assert!(fresh.result(&1, original).is_err());
    assert_eq!(h.faults.result_reads.get(), 2);
    let mut wrong = publication.clone();
    wrong.durable.evidence_digest = Digest([0; 32]);
    h.history.borrow_mut().publication = Some(wrong);
    assert!(fresh.result(&1, original).is_err());
    let mut wrong = publication.clone();
    wrong.commit.body.target = d(23);
    wrong.commit.signature = sign(&wrong.commit.body, 31);
    wrong.durable.commit_digest = digest(&wrong.commit).unwrap();
    wrong.durable.target = wrong.commit.body.target;
    h.history.borrow_mut().publication = Some(wrong);
    assert!(fresh.result(&1, original).is_err());
    h.history.borrow_mut().publication = Some(publication);
    let k = (1, original.key.request);
    let saved = h.history.borrow().records.get(&k).unwrap().clone();
    h.history
        .borrow_mut()
        .records
        .get_mut(&k)
        .unwrap()
        .registration = None;
    assert_eq!(
        fresh.status(&1, original).unwrap().unwrap().state,
        TaskState::Completed
    );
    assert!(fresh.result(&1, original).is_err());
    h.history.borrow_mut().records.insert(k, saved);
    *h.result_output.borrow_mut() = b"wrong!".to_vec();
    assert!(fresh.result(&1, original).is_err());
    assert_eq!(h.calls(), 1);
}

#[test]
fn overlapping_profiles_do_not_sum_slots_and_ambiguity_precedes_filtering() {
    let h = Harness::new();
    // Fixture catalogue source only: no claim that Grid exports this inventory.
    let mut both = h.records.borrow()[0].clone();
    both.models.push(profile(2).declaration);
    both.registered.push(registered(&profile(2)));
    let mut reordered = both.clone();
    reordered.models.reverse();
    *h.records.borrow_mut() = vec![both, reordered];
    let mut a = h.architect();
    let p = a
        .search(&1, &ai::ProfileFilter::default(), 64)
        .unwrap()
        .page;
    assert_eq!(p.coverage.accepted_workers, 1);
    assert_eq!(p.coverage.grouped_offers, 2); // offers, NOT physical slots
    assert!(p
        .entries
        .0
        .iter()
        .all(|e| e.providers.providers == 1 && e.providers.slots_total == Some(1)));
    let h = Harness::new();
    let mut other = profile(1);
    other.declaration.name = Some(d(102));
    let other_registered = registered(&other);
    let mut row = h.records.borrow()[1].clone();
    row.models = vec![other.declaration.clone()];
    row.registered = vec![other_registered];
    h.records.borrow_mut()[1] = row;
    *h.samples.borrow_mut() = Some(vec![sample(1, 1)]);
    let mut host = h.host();
    host.descriptors = vec![profile(1), other];
    let mut a = AiArchitect::new(host, h.local.clone(), ARCH, AUD).unwrap();
    let f = ai::ProfileFilter {
        profile: Some(ref_for(1)),
        ..Default::default()
    };
    let p = a.search(&1, &f, 1).unwrap().page;
    assert_eq!(p.total_matches, 1);
    assert_eq!(
        p.entries.0[0].cohort_evidence,
        ai::CohortEvidenceStatus::AmbiguousCurrentProfiles
    );
    assert!(p.entries.0[0].cohorts.0.is_empty());
}

#[test]
fn catalog_and_execution_share_registry_fence_and_exclusive_cursor_expiry() {
    let h = Harness::new();
    let mut a = h.architect();
    let page = a.search(&1, &ai::ProfileFilter::default(), 1).unwrap();
    let cursor = page.next.unwrap();
    h.clock.0.set(NOW + 1000);
    assert!(a.resume(&1, &cursor).is_err());
    assert!(a.search(&1, &ai::ProfileFilter::default(), 64).is_ok());
    h.clock.0.set(NOW);
    assert!(h.prepare(&mut a, &1, choice(1, 1, "hello")).is_err());
    assert!(a.search(&1, &ai::ProfileFilter::default(), 64).is_err());
    assert_eq!(h.faults.grants.get(), 0);
    assert_eq!(h.calls(), 0);
}

fn target(access: DataAccess, payload: &PayloadRef) -> DataTarget {
    DataTarget {
        service: DATA,
        access,
        schema: payload.schema.clone(),
        schema_digest: payload.schema_digest,
        scope_descriptor: d(96),
    }
}
fn ticket(c: &Captured, access: DataAccess, payload: PayloadRef) -> SignedDataTicket {
    let mut context = ctx(if access == DataAccess::Read {
        Purpose::DataAccess
    } else {
        Purpose::StageWrite
    });
    context.validity = Validity {
        issued_ms: NOW,
        expires_ms: NOW + 400,
    };
    let intent = c.intent.as_ref().unwrap();
    let body = DataTicket {
        context,
        ticket: TicketId([if access == DataAccess::Read { 75 } else { 76 }; 16]),
        correlation: LeaseCorrelation::from_hold(&c.hold).unwrap(),
        confirmation_digest: intent.confirmation_digest,
        intent_digest: digest(intent).unwrap(),
        start_evidence_digest: Some(digest(c.barrier.as_ref().unwrap()).unwrap()),
        phase: DataPhase::Active,
        max_execution_ms: intent.max_execution_ms,
        access,
        target: digest(&target(access, &payload)).unwrap(),
        limit_bytes: 4096,
        payload,
    };
    SignedDataTicket {
        signature: sign(&body, 31),
        body,
    }
}
fn data_request<'a>(c: &'a Captured, target: &'a DataTarget) -> sdk::DataRequest<'a> {
    sdk::DataRequest {
        task: &c.task,
        owner: &c.grant,
        admission: &c.admission,
        hold: &c.hold,
        confirm_request: &c.confirm_request,
        confirmation: &c.confirmation.as_ref().unwrap().response,
        intent: c.intent.as_ref().unwrap(),
        start: c.start.as_ref().unwrap(),
        barrier: c.barrier.as_ref(),
        target,
    }
}
/// Synthetic serialized gate over captured real Grid wrappers. No physical
/// Node authority or live data service is asserted by this fixture.
struct FixtureDataGate {
    original: Captured,
    allowed: Rc<Cell<bool>>,
    now: Rc<Cell<u64>>,
    allowed_output: PayloadRef,
    counts: Rc<Cell<(usize, usize)>>,
    omit_validation: Rc<Cell<bool>>,
}
impl FixtureDataGate {
    fn verify(
        &self,
        r: &sdk::DataRequest<'_>,
        t: &SignedDataTicket,
        access: DataAccess,
    ) -> Result<()> {
        let c = &self.original;
        let b = &t.body;
        if !self.allowed.get()
            || b.access != access
            || b.phase != DataPhase::Active
            || self.now.get() < b.context.validity.issued_ms
            || self.now.get() >= b.context.validity.expires_ms
            || r.task != &c.task
            || r.owner != &c.grant
            || r.admission != &c.admission
            || r.hold != &c.hold
            || r.confirm_request != &c.confirm_request
            || r.confirmation != &c.confirmation.as_ref().unwrap().response
            || r.intent != c.intent.as_ref().unwrap()
            || r.start != c.start.as_ref().unwrap()
            || r.barrier != c.barrier.as_ref()
            || t.signature != sign(b, 31)
        {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
}
impl AiDataGate for FixtureDataGate {
    fn read_checked(
        &mut self,
        _: PrivateTask<'_>,
        r: &sdk::DataRequest<'_>,
        t: &SignedDataTicket,
        max: usize,
        validate: impl FnOnce(&[u8]) -> Result<()>,
    ) -> Result<Vec<u8>> {
        self.verify(r, t, DataAccess::Read)?;
        let bytes = b"owned context";
        if bytes.len() > max {
            return Err(Error::Limit);
        }
        if self.omit_validation.get() {
            return Ok(bytes.to_vec());
        }
        validate(bytes)?;
        let (r, s) = self.counts.get();
        self.counts.set((r + 1, s));
        Ok(bytes.to_vec())
    }
    fn stage_checked(
        &mut self,
        _: PrivateTask<'_>,
        r: &sdk::DataRequest<'_>,
        t: &SignedDataTicket,
        index: usize,
        _: &[u8],
        validate: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        self.verify(r, t, DataAccess::StageWrite)?;
        if index != 0 || t.body.payload != self.allowed_output {
            return Err(Error::Unauthorized);
        }
        if self.omit_validation.get() {
            return Ok(());
        }
        validate()?;
        let (r, s) = self.counts.get();
        self.counts.set((r, s + 1));
        Ok(())
    }
}
struct FixtureContent {
    deny: Rc<Cell<bool>>,
}
impl DataContentPolicy for FixtureContent {
    fn input(&mut self, _: PrivateTask<'_>, _: &PayloadRef, _: &[u8]) -> Result<()> {
        if self.deny.get() {
            Err(Error::Unauthorized)
        } else {
            Ok(())
        }
    }
    fn output(&mut self, _: PrivateTask<'_>, _: usize, _: &PayloadRef, bytes: &[u8]) -> Result<()> {
        if self.deny.get() || bytes.windows(14).any(|w| w == b"fixture-secret") {
            Err(Error::Unauthorized)
        } else {
            Ok(())
        }
    }
}
#[test]
fn data_plane_unavailable_live_gate_and_fixture_data_checks_no_staging_bypass() {
    let h = Harness::new();
    let mut a = h.architect();
    let t = h.prepare(&mut a, &1, choice(1, 1, "hello")).unwrap();
    submit(&mut a, &1, &t).unwrap();
    h.local.record_barrier();
    let c = h.captured();
    let read = ticket(&c, DataAccess::Read, c.task.requirement.inputs.0[0].clone());
    let write = ticket(&c, DataAccess::StageWrite, payload(80, b"answer"));
    let rt = target(DataAccess::Read, &read.body.payload);
    let wt = target(DataAccess::StageWrite, &write.body.payload);
    let rr = data_request(&c, &rt);
    let wr = data_request(&c, &wt);
    let counts = Rc::new(Cell::new((0, 0)));
    let deny = Rc::new(Cell::new(false));
    let mut unavailable = AiDataPlane::new(
        DATA,
        4096,
        UnavailableAiDataGate,
        FixtureContent { deny: deny.clone() },
    )
    .unwrap();
    assert!(matches!(
        unavailable.read(&t, &rr, &read),
        Err(Error::Unsupported)
    ));
    assert!(matches!(
        unavailable.stage(&t, &wr, &write, 0, b"answer"),
        Err(Error::Unsupported)
    ));
    assert_eq!(counts.get(), (0, 0));
    let allowed = Rc::new(Cell::new(false));
    let now = Rc::new(Cell::new(NOW));
    let omit_validation = Rc::new(Cell::new(false));
    let gate = FixtureDataGate {
        original: c.clone(),
        allowed: allowed.clone(),
        now: now.clone(),
        allowed_output: write.body.payload.clone(),
        counts: counts.clone(),
        omit_validation: omit_validation.clone(),
    };
    let mut plane =
        AiDataPlane::new(DATA, 4096, gate, FixtureContent { deny: deny.clone() }).unwrap();
    assert!(plane.read(&t, &rr, &read).is_err());
    assert!(plane.stage(&t, &wr, &write, 0, b"answer").is_err());
    assert_eq!(counts.get(), (0, 0));
    allowed.set(true);
    // No restored live handle exists. A different prepared task cannot use original data.
    let foreign = h.prepare(&mut a, &1, choice(1, 2, "hello")).unwrap();
    assert!(plane.read(&foreign, &rr, &read).is_err());
    assert!(plane.stage(&foreign, &wr, &write, 0, b"answer").is_err());
    let forged = ticket(&c, DataAccess::Read, payload(99, b"owned context"));
    assert!(plane.read(&t, &rr, &forged).is_err());
    let overwrite = ticket(
        &c,
        DataAccess::StageWrite,
        c.task.requirement.inputs.0[0].clone(),
    );
    assert!(plane
        .stage(&t, &wr, &overwrite, 0, b"owned context")
        .is_err());
    let mut bad = write.clone();
    bad.signature.0 .0[0] ^= 1;
    assert!(plane.stage(&t, &wr, &bad, 0, b"answer").is_err());
    assert!(plane.stage(&t, &wr, &write, 1, b"answer").is_err());
    assert!(plane.stage(&t, &wr, &write, 0, b"wrong!").is_err());
    assert_eq!(counts.get(), (0, 0));
    deny.set(true);
    assert!(plane.stage(&t, &wr, &write, 0, b"answer").is_err());
    assert_eq!(counts.get(), (0, 0));
    deny.set(false);
    omit_validation.set(true);
    assert!(plane.read(&t, &rr, &read).is_err());
    assert!(matches!(
        plane.stage(&t, &wr, &write, 0, b"answer"),
        Err(Error::Uncertain)
    ));
    assert_eq!(counts.get(), (0, 0));
    omit_validation.set(false);
    assert_eq!(plane.read(&t, &rr, &read).unwrap(), b"owned context");
    plane.stage(&t, &wr, &write, 0, b"answer").unwrap();
    assert_eq!(counts.get(), (1, 1));
    now.set(write.body.context.validity.expires_ms);
    assert!(plane.read(&t, &rr, &read).is_err());
    assert!(plane.stage(&t, &wr, &write, 0, b"answer").is_err());
    assert_eq!(counts.get(), (1, 1));
}

#[test]
fn uncertain_missing_journal_is_not_permission_to_readmit() {
    let h = Harness::new();
    let mut a = h.architect();
    let t = h.prepare(&mut a, &1, choice(1, 1, "hello")).unwrap();
    let offer = selected(&mut a, &1, &t).unwrap();
    h.local.lose_before_admit.set(true);
    assert_eq!(
        a.submit(&1, &t, offer).unwrap().state,
        SubmissionState::Unknown
    );
    assert!(a.status(&1, t.original_request()).unwrap().is_none());
    h.local.lose_before_admit.set(false);
    let mut fresh = h.architect();
    assert!(fresh.status(&1, t.original_request()).unwrap().is_none());
    let before = h.bytes();
    assert!(fresh.submit(&1, &t, offer).is_err());
    let again = h.prepare(&mut fresh, &1, choice(1, 1, "hello")).unwrap();
    assert!(submit(&mut fresh, &1, &again).is_err());
    assert_eq!(h.calls(), 0);
    assert_eq!(h.bytes(), before);
}

#[test]
fn restored_history_without_entry_cannot_submit() {
    let h = Harness::new();
    let mut a = h.architect();
    let t = h.prepare(&mut a, &1, choice(1, 77, "hello")).unwrap();
    let original = t.original_request().clone();
    let offer = selected(&mut a, &1, &t).unwrap();
    let mut fresh = h.architect();
    assert!(fresh.status(&1, &original).unwrap().is_none());
    let before = h.bytes();
    let grants = h.faults.grants.get();
    assert!(fresh.submit(&1, &t, offer).is_err());
    assert!(fresh.offers(&1, &t).is_err());
    assert_eq!(h.faults.grants.get(), grants);
    assert_eq!(h.calls(), 0);
    assert_eq!(h.bytes(), before);
    // Explicit new preparation of the same original before any outbound attempt.
    let prepared = h.prepare(&mut fresh, &1, choice(1, 77, "hello")).unwrap();
    assert_eq!(prepared.original_request(), &original);
    assert_eq!(
        submit(&mut fresh, &1, &prepared).unwrap().state,
        SubmissionState::Dispatched
    );
    assert!(fresh.submit(&1, &t, offer).is_err());
    assert_eq!(h.calls(), 1);
}

#[test]
fn restored_history_existing_owner_expiry_and_cancel() {
    let h = Harness::new();
    let mut a = h.architect();
    let mut c = choice(1, 78, "hello");
    c.requirement.start_window.expires_ms = NOW + 500;
    let t = h.prepare(&mut a, &1, c).unwrap();
    let offer = selected(&mut a, &1, &t).unwrap();
    assert_eq!(
        a.submit(&1, &t, offer).unwrap().state,
        SubmissionState::Dispatched
    );
    let original = t.original_request();
    let mut fresh = h.architect();
    let before = h.bytes();
    assert!(fresh.submit(&1, &t, offer).is_err());
    assert!(fresh.offers(&1, &t).is_err());
    assert!(fresh.status(&2, original).is_err());
    assert!(fresh.cancel(&2, original).is_err());
    let mut altered = original.clone();
    altered.requirement.start_window.expires_ms += 1;
    assert!(fresh.status(&1, &altered).is_err());
    assert!(fresh.cancel(&1, &altered).is_err());
    h.faults.identity_expired.set(true);
    assert!(fresh.status(&1, original).is_err());
    assert!(fresh.cancel(&1, original).is_err());
    h.faults.identity_expired.set(false);
    assert_eq!(h.bytes(), before);
    assert_eq!(h.calls(), 1);
    h.clock.0.set(NOW + 500);
    assert_eq!(
        fresh.status(&1, original).unwrap().unwrap().state,
        TaskState::Dispatched
    );
    h.faults.wrong_session.set(true);
    assert!(fresh.status(&1, original).is_err());
    fresh.cancel(&1, original).unwrap(); // independent explicit control authorization
    h.faults.wrong_session.set(false);
    assert_eq!(
        fresh.status(&1, original).unwrap().unwrap().state,
        TaskState::CancelRequested
    );
    assert_eq!(h.calls(), 1);
}

#[test]
fn generic_sdk_consumes_ai_registered_operation_directly_without_coordinator() {
    let h = Harness::new();
    // Generic ConsumerSession, no AI-specific consumer facade or LLM coordinator.
    // The privileged host still owns exact domain codec and input preflight.
    let arch = sdk::Architect::new(h.host(), h.local.clone()).unwrap();
    let mut session = sdk::ConsumerSession::new(arch, ARCH, AUD).unwrap();
    let choice = choice(2, 89, "direct consumer");
    let page = session.operations(&1, filter(&choice.requirement)).unwrap();
    assert_eq!(page.entries.len(), 1);
    let row = &page.entries[0];
    assert_eq!(row.key.profile, choice.requirement.profile);
    assert_eq!(row.definitions.len(), 3);
    assert!(row
        .definitions
        .iter()
        .all(|d| ai::content_digest(&d.bytes) == d.digest));
    h.history
        .borrow_mut()
        .incoming
        .insert((1, choice.request), choice.parameters.clone());
    let prepared = session.prepare(&1, args(choice, row.handle)).unwrap();
    session.discard_operations(&1, &[row.handle]).unwrap();
    let offers = session.offers(&1, prepared.handle).unwrap();
    assert_eq!(offers.len(), 1);
    assert_eq!(offers[0].operation, row.key);
    let selected = offers[0].handle;
    assert!(matches!(
        session.submit(&1, prepared.handle, selected).unwrap(),
        sdk::Submission::Dispatched(_)
    ));
    assert_eq!(h.calls(), 1);
    assert_eq!(h.captured().task, prepared.task);
    drop(session);
    let arch = sdk::Architect::new(h.host(), h.local.clone()).unwrap();
    let mut fresh = sdk::ConsumerSession::new(arch, ARCH, AUD).unwrap();
    assert_eq!(
        fresh
            .status(&1, &prepared.task)
            .unwrap()
            .unwrap()
            .entry
            .state,
        TaskState::Dispatched
    );
    assert!(fresh.submit(&1, prepared.handle, selected).is_err());
    assert_eq!(h.calls(), 1);
}

#[test]
fn result_child_disclosure_requires_one_fresh_bounded_authority_window() {
    use ResultAccessFault::*;
    let mut failures = Vec::new();
    for (fault, expected_reads) in [
        (BeforeExpired, 0),
        (BeforeZeroRegistry, 0),
        (PreimagesExpired, 0),
        (AfterRevocation, 1),
        (AfterIdentity, 1),
        (AfterMonotonic, 1),
        (AfterUtcBehindRegistry, 1),
        (AfterMonotonicRegression, 1),
        (AfterConsent, 1),
        (AfterRegistry, 1),
        (BeforeShortened, 1),
    ] {
        let h = Harness::new();
        let mut a = h.architect();
        let (original, report, _) = completed_publication(&h, &mut a);
        h.faults.retired.set(true);
        // A fresh session can read the exact original under live authority,
        // even though the execution profile is no longer in the catalogue.
        let mut fresh = h.architect();
        assert_eq!(
            fresh.result(&1, &original).unwrap().unwrap().outputs,
            report.outputs.0
        );
        let original_status = fresh.status(&1, &original).unwrap().unwrap();
        h.clock.0.set(NOW + 1);
        h.faults.result_phase.set(0);
        h.faults.result_access_fault.set(Some(fault));
        h.faults.result_reads.set(0);
        let mut fresh = h.architect();
        let denied = fresh.result(&1, &original).is_err();
        let reads = h.faults.result_reads.get();
        if !denied || reads != expected_reads {
            failures.push((fault, denied, reads, expected_reads));
        }
        // No state mutation, new execution or invalidation of settlement.
        assert_eq!(h.calls(), 1);
        h.faults.result_access_fault.set(None);
        h.faults.result_phase.set(0);
        let status = fresh.status(&1, &original).unwrap().unwrap();
        assert_eq!(status.state, TaskState::Completed);
        assert_eq!(status.revision, original_status.revision);
        assert!(status.settlement.unwrap().has_result_digest);
    }
    assert!(
        failures.is_empty(),
        "unauthorized disclosure or child read: {failures:?}"
    );
}
