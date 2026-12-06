//! Actual approved Grid and Architect SDK in-process. Synthetic authority
//! signing, clock, catalogue source, runtime enqueue and settlement/data gates.
//! No real worker, remote transport, live inventory export or live-data API.
use ed25519_dalek::{Signature as EdSignature, Signer, SigningKey, Verifier};
use loxi_ai_architect::{ai, core::*, sdk, Error, Result, *};
use loxi_orchestrator as grid;
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    rc::Rc,
};
const NOW: u64 = 1_800_000_000_000;
const GRID: ServiceId = ServiceId([90; 16]);
const DATA: ServiceId = ServiceId([91; 16]);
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
    let data = purpose == Purpose::DataAccess;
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
fn identity(n: u8) -> ProfileIdentity {
    profile(n).identity().unwrap()
}
fn ref_for(n: u8) -> ProfileRef {
    profile(n).reference().unwrap()
}
fn amount() -> ResourceAmount {
    ResourceAmount {
        kind: ResourceKind::Cpu,
        unit: Unit::Millicores,
        amount: 1000,
    }
}
fn bounds() -> ResourceBounds {
    ResourceBounds {
        minimum: List(vec![amount()]),
    }
}
fn execution() -> ExecutionPolicy {
    ExecutionPolicy {
        retry: RetryPolicy::Never,
        payment: PaymentPolicy::FreeOnly,
        max_runtime_ms: 500,
    }
}
fn policy() -> DomainPolicy {
    let keys = [Purpose::OwnerGrant, Purpose::Admission, Purpose::DataAccess]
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
        .collect();
    let mut schemas = vec![
        ai::TaskParameters::schema(),
        ai::PayloadFormat::TextPlain.schema(),
    ];
    schemas.sort();
    DomainPolicy {
        domain: name("ai"),
        authority: AuthorityId([1; 16]),
        generation: 1,
        operations: List(vec![ai::Operation::Llm.qualified()]),
        profile_schemas: List(vec![ai::ProfileDescriptor::schema()]),
        capabilities: identity(1).capabilities,
        payload_schemas: List(schemas),
        keys: List(keys),
        execution: execution(),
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
fn choice(n: u8, id: u8, objective: &str) -> Choice {
    let task = parameters(objective);
    Choice {
        request: RequestId([id; 16]),
        parameters: ai::encode(&task).unwrap(),
        requirement: Requirement {
            operation: ai::Operation::Llm.qualified(),
            profile: ref_for(n),
            required: task.required_ids().unwrap(),
            affinities: List(vec![]),
            resources: bounds(),
            inputs: List(vec![payload(71, b"owned context")]),
            parameters: Some(task.reference(d(72)).unwrap()),
            window: window(),
            policy: execution(),
        },
    }
}
fn wid(n: u8) -> WorkerId {
    WorkerId([n + 10; 16])
}
fn worker(n: u8) -> grid::WorkerPolicy {
    let claim = ResourceClaim {
        slices: List(vec![ResourceSlice {
            host: HostId([70; 16]),
            resource: ResourceId([n + 50; 16]),
            quantity: amount(),
            atoms: List(vec![ResourceId([99; 16])]),
        }]),
    };
    grid::WorkerPolicy {
        inventory: ResourceInventory {
            issuer: AuthorityId([77; 16]),
            worker: wid(n),
            host: HostId([70; 16]),
            generation: 1,
            validity: window(),
            slices: List(claim.slices.0.clone()),
        },
        claims: vec![claim],
        domains: BTreeSet::from([name("ai")]),
        profiles: BTreeSet::from([ref_for(n).identity]),
        worker_key: key(n + 10).verifying_key(),
    }
}
fn registry() -> grid::Registry {
    let mut r = grid::Registry {
        grid: GRID,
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
        owners: vec![],
        profiles: BTreeMap::new(),
        workers: BTreeMap::new(),
        supervisors: BTreeMap::new(),
    };
    for n in [1, 2] {
        r.owners.push(grid::OwnerSession {
            owner: owner(n),
            session: d(n + 60),
            expires_ms: NOW + 30_000,
        });
        let p = identity(n);
        let reference = p.reference().unwrap();
        r.profiles.insert(
            reference.identity,
            grid::ProfileOffer {
                offer: Offer {
                    profile: reference,
                    capabilities: p.capabilities.clone(),
                    resources: bounds(),
                    validity: window(),
                    policy_generation: 1,
                },
                profile: p,
            },
        );
        r.workers.insert(wid(n), worker(n));
        r.supervisors.insert(wid(n), key(n + 40).verifying_key());
    }
    r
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
fn register(g: &mut grid::Grid<Clock>, n: u8) -> (grid::SessionHandle, WorkerRecord) {
    let w = worker(n);
    let c = g.challenge(wid(n)).unwrap();
    let a = WorkerAnnouncement {
        worker: wid(n),
        epoch: EpochId([n + 15; 16]),
        report: ReportId([n + 17; 16]),
        declared_capabilities: identity(n).capabilities,
        declared_profiles: List(w.profiles.iter().copied().collect()),
        declared_affinities: List(vec![]),
        declared_resources: w.inventory.slices.clone(),
    };
    let sig = key(n + 10)
        .sign(&grid::registration_message(&c, &a).unwrap())
        .to_bytes();
    let handle = g.register(&c, a.clone(), &sig).unwrap();
    // Explicit catalogue observation fixture: Grid registration is real,
    // but approved Grid has no authorized snapshot export. No fake live API.
    let observation = GridObservation {
        worker: a.worker,
        epoch: a.epoch,
        report: a.report,
        connection: handle.connection(),
        grid: GRID,
        announcement_digest: digest(&a).unwrap(),
        inventory_digest: digest(&w.inventory).unwrap(),
        authenticated_until_ms: NOW + 5000,
        reported_ms: NOW,
        heartbeat_ms: NOW,
        observed_ms: NOW,
        availability: Availability::Idle,
    };
    (
        handle,
        WorkerRecord {
            announcement: a,
            observation,
            models: vec![profile(n).declaration],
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
        self.last = Some(Captured {
            task: a.task.clone(),
            grant: a.grant.clone(),
            admission: a.admission.clone(),
            hold: a.hold.clone(),
        });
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
#[derive(Clone)]
struct LocalGrid {
    grid: Rc<RefCell<grid::Grid<Clock>>>,
    enqueue: Rc<RefCell<Enqueue>>,
    lose_admit: Rc<Cell<bool>>,
    lose_before_admit: Rc<Cell<bool>>,
    wrong_offer: Rc<Cell<bool>>,
    receipt_fixture: Rc<RefCell<Option<(ReleaseProof, SettlementReceipt)>>>,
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
    ) -> Result<Admission> {
        self.grid.borrow_mut().propose(t, g, c).map_err(map)
    }
    fn entry(&mut self, t: &TaskRequest, g: &SignedOwnerGrant) -> Result<Option<JournalEntry>> {
        self.grid.borrow_mut().entry(t, g).map_err(map)
    }
    fn consume_existing(
        &mut self,
        t: &TaskRequest,
        g: &SignedOwnerGrant,
    ) -> Result<AdmissionOutcome> {
        self.grid
            .borrow_mut()
            .consume_existing(t, g)
            .map_err(|_| Error::Uncertain)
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
        if self.lose_admit.get() {
            Err(Error::Uncertain)
        } else {
            Ok(r)
        }
    }
    fn dispatch_once(&mut self, t: &TaskRequest, g: &SignedOwnerGrant) -> Result<()> {
        self.grid
            .borrow_mut()
            .dispatch_once(t, g, &mut *self.enqueue.borrow_mut())
            .map_err(|_| Error::Uncertain)
    }
    fn cancel(&mut self, t: &TaskRequest, g: &SignedOwnerGrant) -> Result<()> {
        self.grid
            .borrow_mut()
            .cancel(t, g)
            .map_err(|_| Error::Uncertain)
    }
}
impl sdk::SettlementTransport for LocalGrid {
    fn settlement(
        &mut self,
        _: &TaskRequest,
        _: &SignedOwnerGrant,
        _: &LeaseCorrelation,
    ) -> Result<Option<sdk::SettlementEvidence>> {
        let f = self.receipt_fixture.borrow();
        let (proof, receipt) = f.as_ref().ok_or(Error::Unsupported)?;
        Ok(Some(sdk::SettlementEvidence {
            proof: proof.clone(),
            receipt: receipt.clone(),
        }))
    }
}

#[derive(Default)]
struct Faults {
    deny_preflight: Cell<bool>,
    deny_dispatch: Cell<bool>,
    deny_admit: Cell<bool>,
    revoke_scope: Cell<bool>,
    wrong_session: Cell<bool>,
    no_source: Cell<bool>,
    deny_result: Cell<bool>,
    scope_revision: Cell<u8>,
    grants: Cell<u32>,
    signatures: Cell<u32>,
    result_reads: Cell<u32>,
    charges: Cell<u32>,
    identity_expired: Cell<bool>,
}
struct Host {
    descriptors: Vec<ai::ProfileDescriptor>,
    clock: Clock,
    faults: Rc<Faults>,
    records: Rc<RefCell<Vec<WorkerRecord>>>,
    samples: Rc<RefCell<Option<Vec<ExecutionSample>>>>,
    nonce: u8,
    snapshot: u8,
    result_bytes: Rc<RefCell<Vec<u8>>>,
    result_output: Rc<RefCell<Vec<u8>>>,
    history: Rc<RefCell<Vec<RestoredTask>>>,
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
        let mut refs = if self.faults.revoke_scope.get() {
            vec![]
        } else if n == 1 {
            self.descriptors
                .iter()
                .map(|p| p.reference().unwrap())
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
        Ok(sdk::DomainRegistry {
            grid: GRID,
            policy: policy(),
            profiles: self
                .descriptors
                .iter()
                .map(|p| p.identity().unwrap())
                .collect(),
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
        self.nonce = self.nonce.checked_add(1).ok_or(Error::Limit)?;
        self.faults.grants.set(self.faults.grants.get() + 1);
        let mut context = ctx(Purpose::OwnerGrant);
        context.validity.expires_ms = NOW + 10_000;
        let body = OwnerGrant {
            context,
            grant: GrantId([self.nonce; 16]),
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
                w.announcement
                    .declared_profiles
                    .0
                    .iter()
                    .all(|id| refs.iter().any(|r| r.identity == *id))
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
    ) -> Result<ai::ProfileDescriptor> {
        if !self.authorized(*c).contains(r) {
            return Err(Error::Unauthorized);
        }
        self.descriptors
            .iter()
            .find(|p| p.reference().unwrap() == *r)
            .cloned()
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
        t: PrivateTask<'_>,
        _: &SignedOwnerGrant,
        effect: TaskEffect<'_>,
        op: impl FnOnce() -> Result<R>,
    ) -> Result<R> {
        self.check(c, t.request)?;
        if i.session != d(*c + 60)
            || matches!(effect, TaskEffect::Admit(_)) && self.faults.deny_admit.get()
            || matches!(effect, TaskEffect::Dispatch) && self.faults.deny_dispatch.get()
        {
            return Err(Error::Unauthorized);
        }
        if !matches!(
            effect,
            TaskEffect::Status | TaskEffect::Cancel | TaskEffect::Settlement
        ) {
            self.preflight(c, i, t)?;
        }
        op()
    }
    fn restore_task(
        &mut self,
        c: &u8,
        identity: &sdk::OwnerIdentity,
        request: RequestId,
    ) -> Result<RestoredTask> {
        if identity.owner != owner(*c) || identity.session != d(*c + 60) {
            return Err(Error::Unauthorized);
        }
        let history = self.history.borrow();
        let saved = history
            .iter()
            .find(|t| t.request.key.owner == identity.owner && t.request.key.request == request)
            .ok_or(Error::Unavailable)?;
        Ok(RestoredTask {
            request: saved.request.clone(),
            profile: saved.profile.clone(),
            parameters: saved.parameters.clone(),
        })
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
    fn with_result<R>(
        &mut self,
        c: &u8,
        i: &sdk::OwnerIdentity,
        t: PrivateTask<'_>,
        _: &sdk::SettlementView,
        op: impl FnOnce(&[u8], &mut dyn ResultContentGate) -> Result<R>,
    ) -> Result<R> {
        self.check(c, t.request)?;
        if i.session != d(*c + 60) || self.faults.deny_result.get() {
            return Err(Error::Unauthorized);
        }
        let bytes = self.result_bytes.borrow();
        let mut content = Content {
            bytes: self.result_output.borrow().clone(),
            faults: self.faults.clone(),
        };
        op(&bytes, &mut content)
    }
}
struct Harness {
    _temp: Temp,
    clock: Clock,
    local: LocalGrid,
    handles: [grid::SessionHandle; 2],
    faults: Rc<Faults>,
    records: Rc<RefCell<Vec<WorkerRecord>>>,
    samples: Rc<RefCell<Option<Vec<ExecutionSample>>>>,
    result_bytes: Rc<RefCell<Vec<u8>>>,
    result_output: Rc<RefCell<Vec<u8>>>,
    history: Rc<RefCell<Vec<RestoredTask>>>,
}
impl Harness {
    fn new() -> Self {
        let temp = Temp::new();
        let clock = Clock(Rc::new(Cell::new(NOW)));
        let mut g = grid::Grid::create(&temp.path(), registry(), clock.clone()).unwrap();
        let (h1, r1) = register(&mut g, 1);
        let (h2, r2) = register(&mut g, 2);
        Self {
            _temp: temp,
            clock,
            local: LocalGrid {
                grid: Rc::new(RefCell::new(g)),
                enqueue: Rc::new(RefCell::new(Enqueue::default())),
                lose_admit: Rc::new(Cell::new(false)),
                lose_before_admit: Rc::new(Cell::new(false)),
                wrong_offer: Rc::new(Cell::new(false)),
                receipt_fixture: Rc::new(RefCell::new(None)),
            },
            handles: [h1, h2],
            faults: Rc::new(Faults::default()),
            records: Rc::new(RefCell::new(vec![r1, r2])),
            samples: Rc::new(RefCell::new(None)),
            result_bytes: Rc::new(RefCell::new(vec![])),
            result_output: Rc::new(RefCell::new(vec![])),
            history: Rc::new(RefCell::new(vec![])),
        }
    }
    fn host(&self) -> Host {
        Host {
            descriptors: vec![profile(1), profile(2)],
            clock: self.clock.clone(),
            faults: self.faults.clone(),
            records: self.records.clone(),
            samples: self.samples.clone(),
            nonce: 0,
            snapshot: 0,
            result_bytes: self.result_bytes.clone(),
            result_output: self.result_output.clone(),
            history: self.history.clone(),
        }
    }
    fn architect(&self) -> AiArchitect<Host, LocalGrid> {
        AiArchitect::new(self.host(), self.local.clone()).unwrap()
    }
    fn calls(&self) -> usize {
        self.local.enqueue.borrow().calls
    }
    fn captured(&self) -> Captured {
        self.local.enqueue.borrow().last.clone().unwrap()
    }
    fn bytes(&self) -> Vec<u8> {
        std::fs::read(self._temp.path().join("state.v1")).unwrap()
    }
    fn ack(
        &self,
        c: &Captured,
        result: Digest,
        terminal: TerminalState,
    ) -> (TerminalAck, SettlementReceipt) {
        let n = if c.hold.worker == wid(1) { 1 } else { 2 };
        let a = TerminalAck {
            correlation: LeaseCorrelation::from_hold(&c.hold).unwrap(),
            terminal,
            evidence: EvidenceKind::OriginalProcessStopped,
            evidence_digest: d(82),
            result: Some(result),
        };
        let ws = key(n + 10)
            .sign(&grid::control_message(grid::ControlRole::WorkerAck, GRID, &a).unwrap())
            .to_bytes();
        let ss = key(n + 40)
            .sign(&grid::control_message(grid::ControlRole::SupervisorAck, GRID, &a).unwrap())
            .to_bytes();
        let receipt = self
            .local
            .grid
            .borrow_mut()
            .ack(&self.handles[(n - 1) as usize], &a, &ws, &ss)
            .unwrap();
        (a, receipt)
    }
}

#[test]
fn catalogue_is_read_only_exact_neutral_private_scoped_and_cursor_bound() {
    let h = Harness::new();
    let mut a = h.architect();
    let before = h.bytes();
    let page = a.search(&1, &ai::ProfileFilter::default(), 1).unwrap();
    assert_eq!(page.page.total_matches, 2);
    assert!(page.price().is_none());
    assert_eq!(h.bytes(), before);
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
    assert_eq!(h.bytes(), before);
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
    let page = a
        .search(&1, &ai::ProfileFilter::default(), 64)
        .unwrap()
        .page;
    assert_eq!(page.coverage.unresolved_offers, 1);
    assert_eq!(page.total_matches, 0);
    h.records.borrow_mut()[0].models[0] = profile(1).declaration;
    h.records.borrow_mut()[0].slots_total = None;
    h.records.borrow_mut()[0].observation.availability = Availability::Unknown;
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
        dimensions: profile(n)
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
    assert!(a.prepare(&1, bad).is_err());
    let mut bad = choice(1, 1, "hello");
    bad.parameters.push(0);
    assert!(a.prepare(&1, bad).is_err());
    let mut bad = choice(1, 1, "hello");
    bad.requirement.inputs.0[0].content = d(99);
    assert!(a.prepare(&1, bad).is_err());
    assert!(a.prepare(&1, choice(1, 1, "fixture-secret")).is_err());
    assert!(a.prepare(&2, choice(1, 1, "hello")).is_err());
    let task = a.prepare(&1, choice(1, 1, "hello")).unwrap();
    assert!(a.submit(&2, &task).is_err());
    h.faults.deny_preflight.set(true);
    assert!(a.submit(&1, &task).is_err());
    assert_eq!(h.faults.grants.get(), 0);
    assert_eq!(h.bytes(), before);
    h.faults.deny_preflight.set(false);
    h.local.wrong_offer.set(true);
    assert!(a.submit(&1, &task).is_err());
    assert_eq!(h.faults.signatures.get(), 0);
    assert_eq!(h.calls(), 0);
    assert_eq!(h.bytes(), before);
    h.local.wrong_offer.set(false);
    h.faults.deny_admit.set(true);
    assert!(a.submit(&1, &task).is_err());
    assert_eq!(h.bytes(), before);
    h.faults.deny_admit.set(false);
    h.faults.revoke_scope.set(true);
    assert!(a.submit(&1, &task).is_err());
    assert_eq!(h.calls(), 0);
    assert_eq!(h.bytes(), before);
}

#[test]
fn real_grid_dispatch_idempotence_competition_and_cancel_logical_only() {
    let h = Harness::new();
    let mut a = h.architect();
    let task = a.prepare(&1, choice(1, 1, "hello")).unwrap();
    let other = a.prepare(&1, choice(2, 2, "hello other")).unwrap();
    let before = h.bytes();
    assert!(a.discover_exact(&1, &task).unwrap());
    assert_eq!(h.bytes(), before);
    let s = a.submit(&1, &task).unwrap();
    assert_eq!(s.state, SubmissionState::Dispatched);
    assert_eq!(h.calls(), 1);
    assert_eq!(h.captured().task.requirement.profile, ref_for(1));
    assert_eq!(
        a.submit(&1, &task).unwrap().state,
        SubmissionState::Existing
    );
    assert!(a.submit(&1, &other).is_err());
    assert_eq!(h.calls(), 1);
    assert!(a.status(&2, &task).is_err());
    assert!(a.cancel(&2, &task).is_err());
    h.faults.revoke_scope.set(true);
    assert_eq!(
        a.status(&1, &task).unwrap().unwrap().state,
        TaskState::Dispatched
    );
    a.cancel(&1, &task).unwrap();
    assert_eq!(
        a.status(&1, &task).unwrap().unwrap().state,
        TaskState::CancelRequested
    );
    h.faults.revoke_scope.set(false);
    assert!(a.submit(&1, &other).is_err());
    assert_eq!(h.calls(), 1);
}

#[test]
fn lost_admission_or_dispatch_and_post_hold_denial_never_retry_or_release() {
    for fault in 0..3 {
        let h = Harness::new();
        let mut a = h.architect();
        let task = a.prepare(&1, choice(1, 1, "hello")).unwrap();
        let alternative = a.prepare(&1, choice(2, 2, "hello other")).unwrap();
        match fault {
            0 => h.local.lose_admit.set(true),
            1 => h.local.enqueue.borrow_mut().fail = true,
            _ => h.faults.deny_dispatch.set(true),
        }
        let s = a.submit(&1, &task).unwrap();
        assert_eq!(s.state, SubmissionState::Unknown);
        let calls = h.calls();
        assert_eq!(calls, if fault == 1 { 1 } else { 0 });
        let state = a.status(&1, &task).unwrap().unwrap().state;
        assert!(matches!(
            state,
            TaskState::Held | TaskState::Unknown | TaskState::DispatchIntent
        ));
        assert!(a.submit(&1, &alternative).is_err());
        assert_eq!(h.calls(), calls);
        // An explicit duplicate of a known existing key is SDK idempotence, not automatic retry.
        assert_eq!(
            a.submit(&1, &task).unwrap().state,
            SubmissionState::Existing
        );
        assert_eq!(h.calls(), calls);
    }
}

#[test]
fn real_ack_and_fixture_result_read_require_exact_digest_owner_and_content() {
    let h = Harness::new();
    let mut a = h.architect();
    let task = a.prepare(&1, choice(1, 1, "hello")).unwrap();
    let s = a.submit(&1, &task).unwrap();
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
    let (ack, receipt) = h.ack(&c, ai::digest(&report).unwrap(), TerminalState::Completed);
    assert_eq!(
        a.status(&1, &task).unwrap().unwrap().state,
        TaskState::Completed
    );
    assert!(matches!(a.result(&1, &task, &s), Err(Error::Unsupported)));
    assert!(matches!(
        a.settlement_status(&1, &task, &s),
        Err(Error::Unsupported)
    ));
    assert_eq!(h.faults.result_reads.get(), 0);
    *h.local.receipt_fixture.borrow_mut() = Some((ReleaseProof::Ack(ack.clone()), receipt.clone()));
    let settlement = a.settlement_status(&1, &task, &s).unwrap().unwrap();
    assert!(settlement.has_result);
    assert_eq!(settlement.evidence, EvidenceKind::OriginalProcessStopped);
    *h.result_bytes.borrow_mut() = ai::encode(&report).unwrap();
    *h.result_output.borrow_mut() = b"answer".to_vec();
    assert!(a.result(&2, &task, &s).is_err());
    h.faults.deny_result.set(true);
    assert!(a.result(&1, &task, &s).is_err());
    assert_eq!(h.faults.result_reads.get(), 0);
    h.faults.deny_result.set(false);
    let out = a.result(&1, &task, &s).unwrap().unwrap();
    assert_eq!(out.outputs, report.outputs.0);
    save_choice(&h, 1);
    let restored = a.restore(&1, RequestId([1; 16])).unwrap();
    assert_eq!(
        a.status(&1, &restored).unwrap().unwrap().state,
        TaskState::Completed
    );
    assert!(
        a.settlement_status(&1, &restored, &s)
            .unwrap()
            .unwrap()
            .has_result
    );
    let historical_out = a.result(&1, &restored, &s).unwrap().unwrap();
    assert_eq!(historical_out.outputs, report.outputs.0);
    let grants = h.faults.grants.get();
    assert!(matches!(
        a.result(&2, &restored, &s),
        Err(Error::Unauthorized)
    ));
    h.faults.identity_expired.set(true);
    assert!(a.result(&1, &restored, &s).is_err());
    h.faults.identity_expired.set(false);
    assert_eq!(h.faults.grants.get(), grants);
    assert_eq!(h.faults.result_reads.get(), 2);
    let mut wrong = receipt;
    wrong.correlation.fence += 1;
    *h.local.receipt_fixture.borrow_mut() = Some((ReleaseProof::Ack(ack), wrong));
    assert!(a.result(&1, &task, &s).is_err());
    assert!(a.result(&1, &restored, &s).is_err());
    assert_eq!(h.faults.result_reads.get(), 2);
}

#[test]
fn overlapping_profiles_do_not_sum_slots_and_ambiguity_precedes_filtering() {
    let h = Harness::new();
    // Fixture catalogue source only: no claim that Grid exports this inventory.
    let mut both = h.records.borrow()[0].clone();
    both.models.push(profile(2).declaration);
    both.announcement.declared_profiles = List(vec![ref_for(1).identity, ref_for(2).identity]);
    both.announcement.declared_profiles.0.sort();
    both.observation.announcement_digest = digest(&both.announcement).unwrap();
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
    let other_ref = other.reference().unwrap();
    let mut row = h.records.borrow()[1].clone();
    row.models = vec![other.declaration.clone()];
    row.announcement.declared_profiles = List(vec![other_ref.identity]);
    row.observation.announcement_digest = digest(&row.announcement).unwrap();
    h.records.borrow_mut()[1] = row;
    *h.samples.borrow_mut() = Some(vec![sample(1, 1)]);
    let mut host = h.host();
    host.descriptors = vec![profile(1), other];
    let mut a = AiArchitect::new(host, h.local.clone()).unwrap();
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
    assert!(a.prepare(&1, choice(1, 1, "hello")).is_err());
    assert!(a.search(&1, &ai::ProfileFilter::default(), 64).is_err());
    assert_eq!(h.faults.grants.get(), 0);
    assert_eq!(h.calls(), 0);
}

fn ticket(c: &Captured, access: DataAccess, payload: PayloadRef) -> SignedDataTicket {
    let mut context = ctx(Purpose::DataAccess);
    context.validity = Validity {
        issued_ms: NOW,
        expires_ms: c.admission.body.dispatch_deadline_ms,
    };
    let body = DataTicket {
        context,
        ticket: TicketId([if access == DataAccess::Read { 75 } else { 76 }; 16]),
        key: c.task.key.clone(),
        grant: c.grant.body.grant,
        admission_digest: digest(&c.admission.body).unwrap(),
        lease: c.hold.lease,
        worker: c.hold.worker,
        epoch: c.hold.epoch,
        report: c.hold.report,
        connection: c.hold.connection,
        profile: c.admission.body.profile.clone(),
        resources_digest: digest(&c.hold.resources).unwrap(),
        fence: c.hold.fence,
        access,
        payload,
    };
    SignedDataTicket {
        signature: sign(&body, 31),
        body,
    }
}
fn data_request<'a>(c: &'a Captured, t: &'a SignedDataTicket) -> sdk::DataRequest<'a> {
    sdk::DataRequest {
        task: &c.task,
        owner: &c.grant,
        admission: &c.admission,
        hold: &c.hold,
        ticket: t,
    }
}
/// Explicit fixture only: verifies real signatures but the hold is synthetic
/// live state captured from a real Grid dispatch. No approved live-data export.
struct FixtureDataGate {
    policy: DomainPolicy,
    hold: Hold,
    peer: LeaseCorrelation,
    allowed: Rc<Cell<bool>>,
    now: Rc<Cell<u64>>,
    allowed_output: PayloadRef,
}
impl AiDataGate for FixtureDataGate {
    fn with_access<R>(
        &mut self,
        _: PrivateTask<'_>,
        r: &sdk::DataRequest<'_>,
        _: ServiceId,
        direction: DataAccess,
        index: Option<usize>,
        op: impl FnOnce(sdk::LiveDataView<'_>) -> Result<R>,
    ) -> Result<R> {
        if !self.allowed.get()
            || direction == DataAccess::StageWrite
                && (index != Some(0) || r.ticket.body.payload != self.allowed_output)
        {
            return Err(Error::Unauthorized);
        }
        let verify = |n, bytes: Vec<u8>, sig: &Signature| {
            grid::PublicKey::Ed25519(key(n).verifying_key())
                .verify(SignatureAlgorithm::Ed25519, &bytes, &sig.0 .0)
                .map_err(map)
        };
        verify(1, encode(&r.owner.body)?, &r.owner.signature)?;
        verify(1, encode(&r.admission.body)?, &r.admission.signature)?;
        verify(31, encode(&r.ticket.body)?, &r.ticket.signature)?;
        op(sdk::LiveDataView {
            policy: &self.policy,
            hold: &self.hold,
            authenticated_peer: &self.peer,
            now_ms: self.now.get(),
            confirmed_through_ms: NOW,
            revocation: RevocationFreshness {
                max_staleness_ms: 10_000,
            },
        })
    }
}
#[derive(Clone)]
struct FixtureProvider {
    counts: Rc<Cell<(usize, usize)>>,
    bytes: Vec<u8>,
}
impl sdk::DataProvider for FixtureProvider {
    fn read(
        &mut self,
        _: &LeaseCorrelation,
        _: &PayloadRef,
        max: usize,
        _: u64,
    ) -> Result<Vec<u8>> {
        if self.bytes.len() > max {
            return Err(Error::Limit);
        }
        let (r, s) = self.counts.get();
        self.counts.set((r + 1, s));
        Ok(self.bytes.clone())
    }
    fn stage(
        &mut self,
        _: &LeaseCorrelation,
        _: TicketId,
        _: &PayloadRef,
        _: &[u8],
        _: u64,
    ) -> Result<()> {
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
    let t = a.prepare(&1, choice(1, 1, "hello")).unwrap();
    a.submit(&1, &t).unwrap();
    let c = h.captured();
    let read = ticket(&c, DataAccess::Read, c.task.requirement.inputs.0[0].clone());
    let write = ticket(&c, DataAccess::StageWrite, payload(80, b"answer"));
    let counts = Rc::new(Cell::new((0, 0)));
    let provider = FixtureProvider {
        counts: counts.clone(),
        bytes: b"owned context".to_vec(),
    };
    let deny = Rc::new(Cell::new(false));
    let mut unavailable = AiDataPlane::new(
        DATA,
        4096,
        UnavailableAiDataGate,
        provider.clone(),
        FixtureContent { deny: deny.clone() },
    )
    .unwrap();
    assert!(matches!(
        unavailable.read(&t, &data_request(&c, &read)),
        Err(Error::Unsupported)
    ));
    assert!(matches!(
        unavailable.stage(&t, &data_request(&c, &write), 0, b"answer"),
        Err(Error::Unsupported)
    ));
    assert_eq!(counts.get(), (0, 0));
    let allowed = Rc::new(Cell::new(false));
    let now = Rc::new(Cell::new(NOW));
    let gate = FixtureDataGate {
        policy: policy(),
        hold: c.hold.clone(),
        peer: LeaseCorrelation::from_hold(&c.hold).unwrap(),
        allowed: allowed.clone(),
        now: now.clone(),
        allowed_output: write.body.payload.clone(),
    };
    let mut plane = AiDataPlane::new(
        DATA,
        4096,
        gate,
        provider,
        FixtureContent { deny: deny.clone() },
    )
    .unwrap();
    assert!(plane.read(&t, &data_request(&c, &read)).is_err());
    assert!(plane
        .stage(&t, &data_request(&c, &write), 0, b"answer")
        .is_err());
    assert_eq!(counts.get(), (0, 0));
    allowed.set(true);
    save_choice(&h, 1);
    let historical = a.restore(&1, RequestId([1; 16])).unwrap();
    assert!(matches!(
        plane.read(&historical, &data_request(&c, &read)),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        plane.stage(&historical, &data_request(&c, &write), 0, b"answer"),
        Err(Error::Unauthorized)
    ));
    assert_eq!(counts.get(), (0, 0));
    let forged = ticket(&c, DataAccess::Read, payload(99, b"owned context"));
    assert!(plane.read(&t, &data_request(&c, &forged)).is_err());
    let overwrite = ticket(
        &c,
        DataAccess::StageWrite,
        c.task.requirement.inputs.0[0].clone(),
    );
    assert!(plane
        .stage(&t, &data_request(&c, &overwrite), 0, b"owned context")
        .is_err());
    let mut bad = write.clone();
    bad.signature.0 .0[0] ^= 1;
    assert!(plane
        .stage(&t, &data_request(&c, &bad), 0, b"answer")
        .is_err());
    assert!(plane
        .stage(&t, &data_request(&c, &write), 1, b"answer")
        .is_err());
    assert!(plane
        .stage(&t, &data_request(&c, &write), 0, b"wrong!")
        .is_err());
    assert_eq!(counts.get(), (0, 0));
    deny.set(true);
    assert!(plane
        .stage(&t, &data_request(&c, &write), 0, b"answer")
        .is_err());
    assert_eq!(counts.get(), (0, 0));
    deny.set(false);
    assert_eq!(
        plane.read(&t, &data_request(&c, &read)).unwrap(),
        b"owned context"
    );
    plane
        .stage(&t, &data_request(&c, &write), 0, b"answer")
        .unwrap();
    assert_eq!(counts.get(), (1, 1));
    now.set(c.admission.body.dispatch_deadline_ms);
    assert!(plane.read(&t, &data_request(&c, &read)).is_err());
    assert!(plane
        .stage(&t, &data_request(&c, &write), 0, b"answer")
        .is_err());
    assert_eq!(counts.get(), (1, 1));
}

#[test]
fn uncertain_missing_journal_is_not_permission_to_readmit() {
    let h = Harness::new();
    let mut a = h.architect();
    let t = a.prepare(&1, choice(1, 1, "hello")).unwrap();
    h.local.lose_before_admit.set(true);
    let s = a.submit(&1, &t).unwrap();
    assert_eq!(s.state, SubmissionState::Unknown);
    assert!(a.status(&1, &t).unwrap().is_none());
    h.local.lose_before_admit.set(false);
    save_choice(&h, 1);
    let restored = a.restore(&1, RequestId([1; 16])).unwrap();
    let grants = h.faults.grants.get();
    assert!(matches!(a.submit(&1, &restored), Err(Error::Unauthorized)));
    assert_eq!(h.faults.grants.get(), grants);
    let again = a.prepare(&1, choice(1, 1, "hello")).unwrap();
    let before = h.bytes();
    assert!(matches!(a.submit(&1, &again), Err(Error::Uncertain)));
    assert_eq!(h.calls(), 0);
    assert_eq!(h.bytes(), before);
}

// Synthetic historical host store; same exact choice persisted before outbound,
// independent of a Grid entry. No malicious host or unresolved prior intent.
fn save_choice(h: &Harness, id: u8) {
    let choice = choice(1, id, "hello");
    h.history.borrow_mut().push(RestoredTask {
        request: TaskRequest {
            key: IdempotencyKey {
                domain: name("ai"),
                owner: owner(1),
                request: choice.request,
            },
            requirement: choice.requirement,
        },
        profile: profile(1),
        parameters: choice.parameters,
    });
}

#[test]
fn restored_history_without_entry_cannot_submit() {
    let h = Harness::new();
    save_choice(&h, 77);
    let mut a = h.architect();
    let historical = a.restore(&1, RequestId([77; 16])).unwrap();
    assert!(a.status(&1, &historical).unwrap().is_none());
    let before = h.bytes();
    let grants = h.faults.grants.get();
    let result = a.submit(&1, &historical);
    println!(
        "history-only submit result={:?}, grants_delta={}, enqueues={}, journal_unchanged={}",
        result.as_ref().map(|s| s.state),
        h.faults.grants.get() - grants,
        h.calls(),
        h.bytes() == before
    );
    assert!(matches!(result, Err(Error::Unauthorized)));
    assert_eq!(h.faults.grants.get(), grants);
    assert_eq!(h.calls(), 0);
    assert_eq!(h.bytes(), before);
    let again = a.restore(&1, RequestId([77; 16])).unwrap();
    assert_eq!(
        again.semantic_digest().unwrap(),
        historical.semantic_digest().unwrap()
    );
    for handle in [&historical, &again] {
        assert!(matches!(a.submit(&1, handle), Err(Error::Unauthorized)));
        assert!(matches!(
            a.discover_exact(&1, handle),
            Err(Error::Unauthorized)
        ));
    }
    assert_eq!(h.faults.grants.get(), grants);
    assert_eq!(h.faults.signatures.get(), 0);
    assert_eq!(h.calls(), 0);
    assert_eq!(h.bytes(), before);
    // Explicit fresh choice is distinct from restore. No prior outbound attempt.
    let fresh = a.prepare(&1, choice(1, 77, "hello")).unwrap();
    assert_eq!(
        fresh.semantic_digest().unwrap(),
        historical.semantic_digest().unwrap()
    );
    assert_eq!(
        a.submit(&1, &fresh).unwrap().state,
        SubmissionState::Dispatched
    );
    assert_eq!(h.calls(), 1);
    assert!(matches!(
        a.submit(&1, &historical),
        Err(Error::Unauthorized)
    ));
    assert_eq!(h.calls(), 1);
}

#[test]
fn restored_history_existing_owner_expiry_and_cancel() {
    let h = Harness::new();
    let mut selected = choice(1, 78, "hello");
    // Short task window: historical operations must still work after the
    // original execution deadline while the owner and grant remain live.
    selected.requirement.window.expires_ms = NOW + 500;
    h.history.borrow_mut().push(RestoredTask {
        request: TaskRequest {
            key: IdempotencyKey {
                domain: name("ai"),
                owner: owner(1),
                request: selected.request,
            },
            requirement: selected.requirement.clone(),
        },
        profile: profile(1),
        parameters: selected.parameters.clone(),
    });
    let mut a = h.architect();
    let fresh = a.prepare(&1, selected).unwrap();
    assert_eq!(
        a.submit(&1, &fresh).unwrap().state,
        SubmissionState::Dispatched
    );
    let historical = a.restore(&1, RequestId([78; 16])).unwrap();
    assert_eq!(
        historical.semantic_digest().unwrap(),
        fresh.semantic_digest().unwrap()
    );
    let duplicate = a.restore(&1, RequestId([78; 16])).unwrap();
    let before = h.bytes();
    let grants = h.faults.grants.get();
    let signatures = h.faults.signatures.get();
    for handle in [&historical, &duplicate] {
        assert!(matches!(a.submit(&1, handle), Err(Error::Unauthorized)));
        assert!(matches!(
            a.discover_exact(&1, handle),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(a.submit(&2, handle), Err(Error::Unauthorized)));
        assert!(matches!(a.status(&2, handle), Err(Error::Unauthorized)));
        assert!(matches!(a.cancel(&2, handle), Err(Error::Unauthorized)));
    }
    assert!(a.restore(&2, RequestId([78; 16])).is_err());
    h.faults.identity_expired.set(true);
    assert!(a.restore(&1, RequestId([78; 16])).is_err());
    assert!(a.status(&1, &historical).is_err());
    assert!(a.cancel(&1, &historical).is_err());
    assert!(matches!(
        a.submit(&1, &historical),
        Err(Error::Unauthorized)
    ));
    h.faults.identity_expired.set(false);
    assert_eq!(h.faults.grants.get(), grants);
    assert_eq!(h.faults.signatures.get(), signatures);
    assert_eq!(h.calls(), 1);
    assert_eq!(h.bytes(), before);
    h.clock.0.set(NOW + 500);
    let expired_task = a.restore(&1, RequestId([78; 16])).unwrap();
    assert_eq!(
        a.status(&1, &expired_task).unwrap().unwrap().state,
        TaskState::Dispatched
    );
    let grants = h.faults.grants.get();
    assert!(matches!(
        a.submit(&1, &expired_task),
        Err(Error::Unauthorized)
    ));
    assert_eq!(h.faults.grants.get(), grants);
    assert_eq!(h.bytes(), before);
    a.cancel(&1, &expired_task).unwrap();
    assert_eq!(
        a.status(&1, &historical).unwrap().unwrap().state,
        TaskState::CancelRequested
    );
    assert_eq!(h.calls(), 1);
}
