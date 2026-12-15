//! Synthetic Grid authority and topology fixtures adapted from the approved
//! Architect SDK support (203eda4e). Real Grid validates the contract; no
//! fixture claims physical capacity, execution, custody or stop.
use super::*;
use std::io::Write;

#[derive(Clone)]
pub struct Fixture {
    pub registered: ai::RegisteredProfile,
    pub inventory: ResourceInventory,
    pub provider_policy: ProviderPolicy,
    pub snapshot: NodeSnapshot,
    pub executor: ExecutorDescriptor,
    pub provision: ProvisionPlan,
    pub authorization: ExecutionAuthorization,
    pub claim: ResourceClaim,
}
fn observed(value: u64) -> ObservationValue {
    ObservationValue {
        state: BudgetState::Known,
        reason: BudgetUnknownReason::Known,
        quantity: value,
        provenance: Some(d(60)),
    }
}
fn unknown(reason: BudgetUnknownReason) -> ObservationValue {
    ObservationValue {
        state: BudgetState::Unknown,
        reason,
        quantity: 0,
        provenance: None,
    }
}
pub fn fixture(n: u8) -> Fixture {
    let host_id = n + 5;
    let worker_id = n + 10;
    let executor = n + 26;
    let registered = registered(&profile(n));
    let profile = &registered.profile;
    let manifest = &registered.manifest;
    let operation = manifest.operation.clone();
    let host = HostId([host_id; 16]);
    let pool = PoolId([4; 16]);
    let worker = WorkerId([worker_id; 16]);
    let grid = GRID;
    let executor_id = ExecutorId([executor; 16]);
    let epoch = EpochId([9; 16]);
    let report_id = ReportId([10; 16]);
    let connection = ConnectionId([19; 16]);
    let topology = ResourceTopology {
        host,
        generation: 1,
        pools: List(vec![PoolDescriptor {
            pool,
            mode: PoolMode::Quota,
            axes: List(vec![ResourceKind::Cpu, ResourceKind::Ram]),
        }]),
        aliases: List(vec![
            AliasDescriptor {
                alias: ResourceId([5; 16]),
                logical_kind: ResourceKind::Cpu,
                pool,
                physical_kind: ResourceKind::Cpu,
            },
            AliasDescriptor {
                alias: ResourceId([6; 16]),
                logical_kind: ResourceKind::Ram,
                pool,
                physical_kind: ResourceKind::Ram,
            },
            AliasDescriptor {
                alias: ResourceId([7; 16]),
                logical_kind: ResourceKind::Cpu,
                pool,
                physical_kind: ResourceKind::Cpu,
            },
        ]),
    };
    let topology_digest = digest(&topology).unwrap();
    let budget = ResourceBudget {
        host,
        topology_digest,
        rows: List(vec![BudgetRow {
            pool,
            axes: List(vec![
                AxisBudget {
                    kind: ResourceKind::Cpu,
                    state: BudgetState::Known,
                    reason: BudgetUnknownReason::Known,
                    value: 1000,
                },
                AxisBudget {
                    kind: ResourceKind::Ram,
                    state: BudgetState::Known,
                    reason: BudgetUnknownReason::Known,
                    value: 4096,
                },
            ]),
        }]),
    };
    let claim = ResourceClaim {
        host,
        topology_digest,
        pools: List(vec![PoolCharge {
            pool,
            axes: List(vec![
                ResourceAmount {
                    kind: ResourceKind::Cpu,
                    unit: Unit::Millicores,
                    amount: 1000,
                },
                ResourceAmount {
                    kind: ResourceKind::Ram,
                    unit: Unit::Bytes,
                    amount: 4096,
                },
            ]),
        }]),
    };
    let grid_charges = ResourceLedgerView {
        host,
        topology_digest,
        charges: List(vec![]),
    };
    let evidence = List(vec![PoolEvidence {
        pool,
        axes: List(
            [(ResourceKind::Cpu, 1000), (ResourceKind::Ram, 4096)]
                .into_iter()
                .map(|(kind, value)| AxisEvidence {
                    kind,
                    physical: observed(value),
                    observed: unknown(BudgetUnknownReason::NotMeasured),
                    authorized: observed(value),
                    enforceable: observed(value),
                    safe_envelope: observed(value),
                })
                .collect(),
        ),
    }]);
    let mut snapshot = NodeSnapshot {
        host,
        worker,
        grid,
        authority_epoch: 1,
        epoch,
        report: report_id,
        connection,
        seq: 1,
        custody_rev: 1,
        topology_digest,
        node_policy_rev: 1,
        node_policy_digest: d(33),
        started_ms: NOW - 100,
        finished_ms: NOW - 100,
        expires_ms: NOW + 4900,
        remaining_local_ttl_ms: 4900,
        remaining: remaining(&topology, &budget, &grid_charges).unwrap().pools,
        budget,
        evidence,
        charges: grid_charges.clone(),
        charges_digest: digest(&grid_charges).unwrap(),
        states: List(vec![]),
    };
    let inventory = ResourceInventory {
        issuer: AuthorityId([25; 16]),
        worker,
        host,
        generation: 1,
        validity: window(),
        topology,
    };

    let profile_ref = profile.reference().unwrap();
    let permissions = manifest.permissions.clone();
    let runtime = manifest.runtime.clone();
    let provider_policy = ProviderPolicy {
        host,
        provider_authority: AuthorityId([25; 16]),
        generation: 1,
        base_policy_digest: d(33),
        rules: List(vec![ProviderRule {
            operation: operation.clone(),
            module: manifest.module.clone(),
            profile: profile_ref.clone(),
            executor: executor_id,
            bounds: profile.bounds.clone(),
            permissions: permissions.clone(),
            required_guarantees: List(vec![]),
            duration: duration_acceptance(),
            continuation: List(vec![
                ContinuationMode::OriginalProcessOnly,
                ContinuationMode::StopOnAuthorityLoss,
            ]),
        }]),
    };
    snapshot.node_policy_digest = digest(&provider_policy).unwrap();
    let executor = ExecutorDescriptor {
        host,
        executor: executor_id,
        registration_rev: 1,
        runtime,
        limits: profile.bounds.clone(),
        permissions,
        guarantees: List(
            profile
                .guarantees
                .0
                .iter()
                .map(|g| GuaranteeEvidence {
                    kind: g.kind,
                    scheme: g.scheme,
                    evidence: d(61),
                    validity: window(),
                })
                .collect(),
        ),
        source_kinds: List(vec![SourceKind::Cached, SourceKind::LocalPackage]),
        policy_digest: snapshot.node_policy_digest,
        validity: window(),
    };
    let mut provision = ProvisionPlan {
        host,
        executor: executor_id,
        descriptor_digest: digest(&executor).unwrap(),
        profile: profile_ref.clone(),
        manifest_digest: digest(manifest).unwrap(),
        items: List(vec![
            ProvisionItem {
                artifact: manifest.main.content,
                source_kind: SourceKind::LocalPackage,
                source_descriptor: d(50),
                consent: GrantId([15; 16]),
            },
            ProvisionItem {
                artifact: manifest.dependencies.0[0].artifact.content,
                source_kind: SourceKind::LocalPackage,
                source_descriptor: d(51),
                consent: GrantId([16; 16]),
            },
        ]),
        validity: window(),
    };
    provision.items.0.sort_by_key(|i| i.artifact);
    let authorization = ExecutionAuthorization {
        issuer: AuthorityId([24; 16]),
        grid,
        authority_epoch: 1,
        host,
        worker,
        executor: executor_id,
        profile: profile_ref.clone(),
        operation: operation.clone(),
        manifest_digest: digest(manifest).unwrap(),
        descriptor_digest: digest(&executor).unwrap(),
        provision_digest: digest(&provision).unwrap(),
        inventory_digest: digest(&inventory).unwrap(),
        topology_digest,
        registry_rev: 1,
        node_policy_rev: 1,
        node_policy_digest: snapshot.node_policy_digest,
        domain_policy_digest: digest(&policy()).unwrap(),
        required_axes: List(vec![
            RequiredAxis {
                kind: ResourceKind::Cpu,
                pool,
            },
            RequiredAxis {
                kind: ResourceKind::Ram,
                pool,
            },
        ]),
        bounds: profile.bounds.clone(),
        time_limit: profile
            .guarantees
            .0
            .iter()
            .find(|g| g.kind == GuaranteeKind::TimeLimit)
            .cloned(),
        validity: window(),
    };

    Fixture {
        registered,
        inventory,
        provider_policy,
        snapshot,
        executor,
        provision,
        authorization,
        claim,
    }
}
pub fn signed(message: ControlMessage, k: u8) -> SignedControl {
    let signature = Signature(List(
        key(k)
            .sign(&control_signing_bytes(&message).unwrap())
            .to_bytes()
            .to_vec(),
    ));
    SignedControl { message, signature }
}
pub fn family(role: ControlRole, host: HostId) -> u8 {
    match role {
        ControlRole::NodeReport => host.0[0] + 5,
        ControlRole::ExecutionAuthorization => 24,
        ControlRole::NodeConfirmation | ControlRole::NoDispatch | ControlRole::ExecutionBarrier => {
            25
        }
        ControlRole::StopAck | ControlRole::Reconcile => 30,
        _ => 26,
    }
}
pub fn scope(role: ControlRole, host: HostId) -> ControlScope {
    let k = family(role, host);
    let node = ServiceId([host.0[0] + 20; 16]);
    let (sender, recipient) = match role {
        ControlRole::NodeReport
        | ControlRole::NodeConfirmation
        | ControlRole::NoDispatch
        | ControlRole::ExecutionBarrier
        | ControlRole::StopAck
        | ControlRole::Reconcile => (node, GRID),
        ControlRole::ExecutionAuthorization => (ServiceId([24; 16]), GRID),
        _ => (GRID, node),
    };
    ControlScope {
        role,
        issuer: AuthorityId([k; 16]),
        key: KeyId([k; 16]),
        algorithm: SignatureAlgorithm::Ed25519,
        grid: GRID,
        authority_epoch: 1,
        host,
        sender,
        recipient,
    }
}
pub fn control(body: ControlBody, host: HostId, now: u64, end: u64) -> SignedControl {
    let role = body.role();
    let s = scope(role, host);
    let mut nonce = [0; 32];
    getrandom::getrandom(&mut nonce).unwrap();
    signed(
        ControlMessage {
            context: ControlContext {
                role,
                issuer: s.issuer,
                key: s.key,
                algorithm: s.algorithm,
                grid: s.grid,
                authority_epoch: s.authority_epoch,
                host,
                sender: s.sender,
                recipient: s.recipient,
                nonce: Digest(nonce),
                validity: Validity {
                    issued_ms: now,
                    expires_ms: end,
                },
            },
            body,
        },
        family(role, host),
    )
}
pub struct Evidence;
impl grid::RegistryEvidence for Evidence {
    fn invocation_revocation(
        &self,
        _: &grid::InvocationRecords<'_>,
        _: u64,
        _: u64,
        _: u64,
    ) -> grid::Result<grid::InvocationRevocation> {
        Ok(grid::InvocationRevocation::Clear)
    }
    fn snapshot(
        &self,
        i: &ResourceInventory,
        r: &SignedControl,
        s: &NodeSnapshot,
        _: u64,
    ) -> grid::Result<()> {
        // Synthetic trust seam: only structural binding, not real provenance.
        assert_eq!(i.host, s.host);
        assert!(matches!(&r.message.body, ControlBody::NodeReport(_)));
        Ok(())
    }
    fn execution(
        &self,
        _: &grid::RegisteredProfile,
        _: &ResourceInventory,
        _: &NodeSnapshot,
        _: &ExecutorDescriptor,
        _: &grid::AuthorizedExecution,
        _: &ProviderPolicy,
        _: &TaskRequest,
        _: u64,
    ) -> grid::Result<()> {
        Ok(())
    }
}
pub struct SignerFixture;
impl grid::GridControlSigner for SignerFixture {
    fn sign(&self, m: &ControlMessage) -> grid::Result<Signature> {
        Ok(signed(m.clone(), 26).signature)
    }
}
pub fn commitment(s: &[u8; 32]) -> Digest {
    let mut bytes = b"LOXI-GRID-RECOVERY\0\x01".to_vec();
    bytes.extend_from_slice(s);
    ai::content_digest(&bytes)
}
pub struct Custody {
    pub dir: PathBuf,
    pub mode: AtomicU8,
}
impl Custody {
    pub fn path(&self, h: &Hold) -> PathBuf {
        self.dir.join(
            h.lease
                .0
                .iter()
                .map(|x| format!("{x:02x}"))
                .collect::<String>(),
        )
    }
}
impl grid::RecoveryCustody for Custody {
    fn persist_and_verify(
        &self,
        a: &SignedAdmission,
        h: &Hold,
        r: &SignedControl,
        s: &[u8; 32],
    ) -> grid::Result<()> {
        if self.mode.load(Ordering::SeqCst) == 1 {
            return Err(grid::Error::Unauthorized);
        }
        h.bind(&a.body)?;
        let ControlBody::ConfirmRequest(req) = &r.message.body else {
            return Err(grid::Error::Invalid);
        };
        req.bind(h, &a.body)?;
        if commitment(s) != h.recovery_commitment {
            return Err(grid::Error::Unauthorized);
        }
        let mut bytes = s.to_vec();
        for frame in [encode(a)?, encode(h)?, encode(r)?] {
            bytes.extend_from_slice(&(frame.len() as u64).to_be_bytes());
            bytes.extend_from_slice(&frame);
        }
        std::fs::create_dir_all(&self.dir).map_err(|_| grid::Error::Corrupt)?;
        let path = self.path(h);
        let mut f = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)
            .map_err(|_| grid::Error::Corrupt)?;
        f.write_all(&bytes).map_err(|_| grid::Error::Corrupt)?;
        f.sync_all().map_err(|_| grid::Error::Corrupt)?;
        std::fs::File::open(&self.dir)
            .and_then(|f| f.sync_all())
            .map_err(|_| grid::Error::Corrupt)?;
        if self.mode.load(Ordering::SeqCst) == 2 {
            return Err(grid::Error::Corrupt);
        }
        if std::fs::read(&path).map_err(|_| grid::Error::Corrupt)? != bytes {
            return Err(grid::Error::Corrupt);
        }
        Ok(())
    }
}
pub struct Confirm {
    pub calls: usize,
    pub response: Option<SignedControl>,
    pub now: u64,
    pub fail: bool,
}
impl grid::ConfirmationTransport for Confirm {
    fn confirm(&mut self, a: grid::ConfirmationAssignment<'_>) -> grid::Result<SignedControl> {
        self.calls += 1;
        let ControlBody::ConfirmRequest(r) = &a.request.message.body else {
            panic!()
        };
        let c = NodeConfirmation {
            correlation: r.correlation.clone(),
            request_digest: digest(r)?,
            outcome: ConfirmationOutcomeKind::Confirmed,
            committed_ms: self.now,
            previous_custody_rev: r.expected_custody_rev,
            committed_custody_rev: r.expected_custody_rev + 1,
            recovery_fence_digest: None,
            evidence_digest: d(67),
        };
        let signed = control(
            ControlBody::NodeConfirmation(c),
            a.hold.placement.host,
            self.now,
            self.now + 500,
        );
        self.response = Some(signed.clone());
        if self.fail {
            Err(grid::Error::TransportUnknown)
        } else {
            Ok(signed)
        }
    }
}
// Synthetic signed Node evidence: explicitly delivered by tests, never
// inferred by Grid from successful transport.
pub fn barrier_for(
    task: &TaskRequest,
    i: &DispatchIntent,
    start: &SignedControl,
    at: u64,
) -> SignedControl {
    control(
        ControlBody::ExecutionBarrier(ExecutionBarrier {
            correlation: i.correlation.clone(),
            confirmation_digest: i.confirmation_digest,
            intent_digest: digest(i).unwrap(),
            start_command_digest: digest(start).unwrap(),
            execution_policy_digest: digest(&task.requirement.policy).unwrap(),
            barrier_ms: at,
            runtime_deadline_ms: execution_deadline(at, i.max_execution_ms).unwrap(),
            barrier_custody_rev: i.confirmed_custody_rev + 1,
            evidence_digest: d(83),
        }),
        i.correlation.placement.host,
        at,
        at + 500,
    )
}
pub fn add_charge(s: &mut NodeSnapshot, h: &Hold, state: ChargeState) {
    let charge = ChargeRow {
        grid: h.placement.grid,
        authority_epoch: h.placement.authority_epoch,
        lease: h.lease,
        invocation: h.invocation,
        fence: h.fence,
        claim: h.resources.clone(),
    };
    s.charges.charges.0.push(charge.clone());
    s.charges.charges.0.sort_by_key(|r| r.key());
    s.states.0.push(ChargeStatus {
        grid: charge.grid,
        authority_epoch: charge.authority_epoch,
        lease: charge.lease,
        state,
    });
    s.states.0.sort_by_key(|r| r.key());
}
