use ai::*;
use core::{
    AuthorityId, ConnectionId, EpochId, EvidenceKind, ExecutionPolicy, IdempotencyKey,
    LeaseCorrelation, LeaseId, Name, Owner, OwnerId, OwnerKind, PaymentPolicy, ReportId, RequestId,
    Requirement, RetryPolicy, ServiceId, TaskRequest, TerminalAck, TerminalState, Validity,
    WorkerId,
};
use loxi_ai_contracts as ai;
use loxi_core as core;
#[path = "../fixtures/registration.rs"]
mod registrations;
use registrations::{for_task as registered_task, llm as registered};

const NOW: u64 = 1_800_000_000_000;

fn hex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn d(n: u8) -> Digest {
    Digest([n; 32])
}
fn hd(s: &str) -> Digest {
    Digest(hex(s).try_into().unwrap())
}
fn label(field: LabelField, text: &str) -> Digest {
    field.commitment(text).unwrap()
}
fn golden(key: &str) -> Vec<u8> {
    let line = include_str!("../fixtures/v1-golden.txt")
        .lines()
        .find(|s| s.split_once(' ').is_some_and(|(k, _)| k == key))
        .unwrap();
    hex(line.split_once(' ').unwrap().1)
}
fn fixture_profile() -> ProfileDescriptor {
    let mut specs = ["code", "日本語", "🧪"]
        .map(|s| label(LabelField::Specialization, s))
        .to_vec();
    specs.sort();
    ProfileDescriptor {
        declaration: ModelDeclaration {
            selector: Some(label(LabelField::Selector, "fixture:alpha")),
            artifact: Some(d(0xaa)),
            version: Some(label(LabelField::Version, "v1")),
            quantization: Some(label(LabelField::Quantization, "Q4_K_M")),
            runtime: Some(label(LabelField::Runtime, "ollama")),
            runtime_version: Some(label(LabelField::RuntimeVersion, "0.18.1")),
            family: Some(label(LabelField::Family, "familia-ñ")),
            name: Some(label(LabelField::Name, "fixture-🧪")),
            total_parameters: Some(7_000_000_000),
            active_parameters: Some(3_000_000_000),
            context_tokens: Some(8192),
            input_modalities: Some(List(vec![Modality::Text])),
            output_modalities: Some(List(vec![Modality::Text])),
            operations: Some(List(vec![Operation::Llm, Operation::StructuredOutput])),
            specializations: Some(List(specs)),
        },
    }
}
fn multimodal_profile() -> ProfileDescriptor {
    let mut p = fixture_profile();
    let modes = vec![
        Modality::Text,
        Modality::Image,
        Modality::Video,
        Modality::Audio,
        Modality::File,
        Modality::Mesh3d,
        Modality::Vector,
        Modality::Binary,
    ];
    p.declaration.input_modalities = Some(List(modes.clone()));
    p.declaration.output_modalities = Some(List(modes));
    p.declaration.operations = Some(List(vec![
        Operation::Llm,
        Operation::ToolCalling,
        Operation::StructuredOutput,
        Operation::ImageGeneration,
        Operation::ImageEdit,
        Operation::VideoGeneration,
        Operation::VideoEdit,
        Operation::Render,
        Operation::AudioGeneration,
        Operation::AudioTranscription,
        Operation::Embeddings,
        Operation::Compute,
    ]));
    p
}
fn out(kind: OutputKind, format: PayloadFormat) -> OutputSpec {
    OutputSpec {
        kind,
        format,
        max_bytes: if kind == OutputKind::Text {
            MAX_TEXT_RESULT_BYTES
        } else {
            MAX_REF_BYTES
        },
    }
}
fn input(role: InputRole, format: PayloadFormat) -> InputSpec {
    InputSpec { role, format }
}
fn task(
    parameters: Parameters,
    inputs: Vec<InputSpec>,
    outputs: Vec<OutputSpec>,
) -> TaskParameters {
    TaskParameters {
        objective: Instruction::new("Fixture objetiva 🧪").unwrap(),
        expected_result: None,
        parameters,
        inputs: List(inputs),
        outputs: List(outputs),
        required_capabilities: List(vec![]),
    }
}
fn fixture_task() -> TaskParameters {
    let mut t = task(
        Parameters::Llm {
            max_output_tokens: 128,
        },
        vec![],
        vec![out(OutputKind::Text, PayloadFormat::TextPlain)],
    );
    t.required_capabilities = List(vec![Capability::Chat, Capability::Structured]);
    t
}
fn key() -> IdempotencyKey {
    IdempotencyKey {
        domain: Name::new("ai").unwrap(),
        owner: Owner {
            authority: AuthorityId([1; 16]),
            kind: OwnerKind::Client,
            subject: OwnerId([2; 16]),
        },
        request: RequestId([3; 16]),
    }
}
fn make_request(
    task: &TaskParameters,
    profile: &ProfileDescriptor,
    inputs: Vec<core::PayloadRef>,
) -> TaskRequest {
    TaskRequest {
        key: key(),
        requirement: Requirement {
            operation: task.parameters.operation().qualified(),
            profile: registered_task(profile, task).unwrap().reference().unwrap(),
            required: task.required_ids().unwrap(),
            resources: registered_task(profile, task).unwrap().manifest.bounds,
            inputs: List(inputs),
            parameters: Some(task.reference(d(0x44)).unwrap()),
            result_target: None,
            start_window: Validity {
                issued_ms: NOW,
                expires_ms: NOW + 10_000,
            },
            policy: ExecutionPolicy {
                retry: RetryPolicy::Never,
                payment: PaymentPolicy::FreeOnly,
                duration: core::DurationTerms {
                    estimate_ms: None,
                    max_execution_ms: Some(5000),
                },
                continuation: core::ContinuationMode::OriginalProcessOnly,
            },
        },
    }
}
fn reference(format: PayloadFormat, id: u8, content: &[u8]) -> core::PayloadRef {
    format
        .reference(d(id), content_digest(content), content.len() as u64)
        .unwrap()
}
fn result(
    request: &TaskRequest,
    task: &TaskParameters,
    status: ResultStatus,
    outputs: Vec<ResultOutput>,
    error: Option<ErrorCode>,
) -> ResultReport {
    ResultReport {
        key: request.key.clone(),
        request_digest: request.semantic_digest().unwrap(),
        profile: request.requirement.profile.clone(),
        operation: task.parameters.operation(),
        status,
        outputs: List(outputs),
        error,
    }
}
fn answer() -> ResultOutput {
    ResultOutput {
        kind: OutputKind::Text,
        payload: reference(PayloadFormat::TextPlain, 0x55, b"fixture answer"),
    }
}
fn obs() -> ProviderObservation {
    ProviderObservation {
        providers: 2,
        idle: 1,
        held: 1,
        unavailable: 0,
        unknown: 0,
        slots_total: Some(2),
        slots_available: Some(1),
    }
}
fn cohort(profile: &ProfileDescriptor) -> ExecutionCohort {
    ExecutionCohort {
        dimensions: registered(profile)
            .unwrap()
            .execution_dimensions(Operation::Llm, Modality::Text)
            .unwrap(),
        window_start_ms: NOW - 1000,
        window_end_ms: NOW,
        first_observed_ms: NOW - 900,
        last_observed_ms: NOW - 1,
        sample_count: 8,
        outcomes: CohortOutcomes {
            completed: 6,
            failed: 1,
            cancelled: 1,
        },
        terminal_sources: CohortTerminalSources {
            data_plane: 5,
            grid_relay: 2,
            architect_terminal: 1,
        },
        metrics: List(vec![
            MetricObservation {
                kind: MetricKind::QueueMs,
                value: 20,
                sample_count: 8,
            },
            MetricObservation {
                kind: MetricKind::TextTokensPerSecondMilli,
                value: 30000,
                sample_count: 5,
            },
            MetricObservation {
                kind: MetricKind::SuccessRateBps,
                value: 7500,
                sample_count: 8,
            },
        ]),
    }
}
fn entry(profile: &ProfileDescriptor) -> CatalogueEntry {
    CatalogueEntry {
        profile: registered(&profile).unwrap().public_projection().unwrap(),
        validity: Validity {
            issued_ms: NOW,
            expires_ms: NOW + 10_000,
        },
        oldest_announced_ms: NOW - 100,
        oldest_observed_ms: NOW - 50,
        providers: obs(),
        cohort_evidence: CohortEvidenceStatus::Unknown,
        cohorts: List(vec![]),
    }
}
fn roundtrip<T: Canonical + std::fmt::Debug + PartialEq>(value: &T) {
    let raw = encode(value).unwrap();
    assert_eq!(&decode::<T>(&raw).unwrap(), value);
    assert_eq!(encode(&decode::<T>(&raw).unwrap()).unwrap(), raw);
}

#[test]
fn independent_canonical_golden_and_core_mapping() {
    let p = fixture_profile();
    assert_eq!(encode(&p).unwrap(), golden("profile-frame"));
    assert_eq!(
        digest(&p).unwrap().0.to_vec(),
        golden("profile-descriptor-digest")
    );
    let identity = registered(&p).unwrap().identity().unwrap();
    assert_eq!(identity.artifact, content_digest(b"fixture module"));
    assert_eq!(identity.descriptor, digest(&p).unwrap());
    assert_eq!(
        core::encode(&identity).unwrap(),
        golden("core-profile-frame")
    );
    assert_eq!(
        registered(&p)
            .unwrap()
            .reference()
            .unwrap()
            .identity
            .0
            .to_vec(),
        golden("core-profile-reference")
    );
    assert_ne!(
        registered(&p)
            .unwrap()
            .reference()
            .unwrap()
            .identity
            .0
            .to_vec(),
        golden("legacy-profile-id")
    );
    let t = fixture_task();
    assert_eq!(encode(&t).unwrap(), golden("task-frame"));
    assert_eq!(
        t.reference(d(0x44)).unwrap().content.0.to_vec(),
        golden("task-content-digest")
    );
    let r = make_request(&t, &p, vec![]);
    assert_eq!(
        core::encode(&r.requirement).unwrap(),
        golden("core-requirement-frame")
    );
    assert_eq!(
        r.semantic_digest().unwrap().0.to_vec(),
        golden("core-semantic-digest")
    );
    assert!(t.bind(&r, &registered_task(&p, &t).unwrap()).is_ok());
    assert_eq!(
        TaskParameters::decode_bound(&encode(&t).unwrap(), &r, &registered_task(&p, &t).unwrap())
            .unwrap(),
        t
    );
    roundtrip(&p);
    roundtrip(&t);
}

#[test]
fn historical_label_and_artifact_projection_parity() {
    let p = fixture_profile();
    let public = registered(&p).unwrap().public_projection().unwrap();
    assert_eq!(
        public.selector,
        hd("415778f6051b6b21a90910f2a9c996becb18cb4f5a09633044615f54bde1c8c0")
    );
    assert_eq!(
        public.artifact_commitment,
        hd("39ffeb0fa5510bc2eb2223488db6077833a1eb0b59865ffff1670972793deb3c")
    );
    assert_eq!(
        public.version,
        hd("3182355adbf06ca67c18eb60098a051537e5cd209aa1066a95190c10e8c24987")
    );
    assert_eq!(
        public.quantization,
        hd("8077ce528d37b712f8e9f14599769ddf9bf28a4e465f5a1e0e183ce7ced7b575")
    );
    assert_eq!(
        public.runtime,
        hd("8686405b232e54fa3f65537a5b67dfec7f127fbe6db49c3b5d5480c41099ea1e")
    );
    assert_eq!(
        public.runtime_version,
        hd("7f7555b6db3a9e596986ce418704eece9924eb5c18dfe51cda0bc4601ed094e6")
    );
    assert_eq!(
        public.family,
        Some(hd(
            "8e40488c0ff36bd57b1787fa51c1184614c9f5e9f53e3f2eb9741b101546a5ed"
        ))
    );
    assert_eq!(
        public.name,
        Some(hd(
            "02f01653c3cda0e5aee2c01b4f460c1fbdd14a1fc25ffb681ddec0d4bb9ff1aa"
        ))
    );
    assert_eq!(
        public.specializations.unwrap().0,
        vec![
            hd("2fec57a1c48f5303c19aee69fa71536bee6720adb2eca5b2c465eaf90fa78ba5"),
            hd("8864bc150b3dea656381a3ccbd32d31b445f1732a84afb4fc83053de2723b37a"),
            hd("e9124cd7411b882099c62e9fcc38719579853e3c5f1428588a6522e0e19d74ba")
        ]
    );
    assert_eq!(
        artifact_commitment(d(0xaa)).unwrap().0.to_vec(),
        golden("artifact-commitment")
    );
    assert_ne!(
        artifact_commitment(d(0xaa)).unwrap(),
        registered(&p).unwrap().identity().unwrap().artifact
    );
    assert_ne!(
        label(LabelField::Selector, "ABC"),
        label(LabelField::Selector, "abc")
    );
    assert_ne!(
        label(LabelField::Name, "ñ"),
        label(LabelField::Name, "n\u{303}")
    );
    assert!(LabelField::Name.commitment("\u{feff}\u{3000}").is_err());
}

#[test]
fn exact_identity_changes_on_every_dimension_and_no_unknown_critical() {
    let original = fixture_profile();
    let identity = registered(&original).unwrap().reference().unwrap();
    let mutations: Vec<Box<dyn Fn(&mut ModelDeclaration)>> = vec![
        Box::new(|p| p.selector = Some(d(1))),
        Box::new(|p| p.artifact = Some(d(2))),
        Box::new(|p| p.version = Some(d(3))),
        Box::new(|p| p.quantization = Some(d(4))),
        Box::new(|p| p.runtime = Some(d(5))),
        Box::new(|p| p.runtime_version = Some(d(6))),
        Box::new(|p| p.family = None),
        Box::new(|p| p.name = None),
        Box::new(|p| p.total_parameters = None),
        Box::new(|p| p.active_parameters = None),
        Box::new(|p| p.context_tokens = Some(8193)),
        Box::new(|p| p.input_modalities = Some(List(vec![Modality::Text, Modality::Image]))),
        Box::new(|p| p.output_modalities = Some(List(vec![Modality::Text, Modality::Image]))),
        Box::new(|p| {
            p.operations = Some(List(vec![
                Operation::Llm,
                Operation::ToolCalling,
                Operation::StructuredOutput,
            ]))
        }),
        Box::new(|p| p.specializations = None),
    ];
    for change in mutations {
        let mut p = original.clone();
        change(&mut p.declaration);
        assert_ne!(registered(&p).unwrap().reference().unwrap(), identity);
    }
    let unknown = ModelDeclaration::default();
    assert!(unknown.validate().is_ok());
    roundtrip(&unknown);
    assert!(registered(&ProfileDescriptor {
        declaration: unknown
    })
    .is_err());
    for missing in 0..8 {
        let mut p = original.clone();
        let d = &mut p.declaration;
        match missing {
            0 => d.selector = None,
            1 => d.artifact = None,
            2 => d.version = None,
            3 => d.quantization = None,
            4 => d.runtime = None,
            5 => d.runtime_version = None,
            6 => d.context_tokens = None,
            7 => d.operations = None,
            _ => unreachable!(),
        }
        assert!(p.declaration.validate().is_ok());
        assert!(registered(&p).is_err());
    }
}

#[test]
fn declarations_validate_sets_counts_and_operation_modalities() {
    let base = fixture_profile();
    let mut p = base.clone();
    p.declaration.context_tokens = Some(0);
    assert!(p.declaration.validate().is_err());
    p = base.clone();
    p.declaration.active_parameters = Some(8_000_000_000);
    assert!(p.declaration.validate().is_err());
    p = base.clone();
    p.declaration.total_parameters = Some(MAX_DECLARED_COUNT + 1);
    assert!(p.declaration.validate().is_err());
    p = base.clone();
    p.declaration.artifact = Some(d(0));
    assert!(p.declaration.validate().is_err());
    p = base.clone();
    p.declaration.runtime = Some(label(LabelField::Runtime, "mock"));
    assert!(p.validate().is_err());
    p = base.clone();
    p.declaration.operations = Some(List(vec![Operation::StructuredOutput, Operation::Llm]));
    assert!(p.validate().is_err());
    p = base.clone();
    p.declaration.input_modalities = Some(List(vec![Modality::Text, Modality::Text]));
    assert!(p.validate().is_err());
    p = base.clone();
    p.declaration.operations = Some(List(vec![Operation::ToolCalling]));
    assert!(p.validate().is_err());
    p = base.clone();
    p.declaration.output_modalities = Some(List(vec![Modality::Image]));
    assert!(p.validate().is_err());
    p = base;
    p.declaration.operations = Some(List(vec![Operation::Llm, Operation::ImageGeneration]));
    assert!(p.validate().is_err());
    assert!(multimodal_profile().validate().is_ok());
}

#[test]
fn public_projection_is_distinct_and_private_raw_artifact_not_exposed() {
    let p = fixture_profile();
    let mut e = entry(&p);
    e.cohort_evidence = CohortEvidenceStatus::ExecutionDimensionsOnly;
    e.cohorts = List(vec![cohort(&p)]);
    assert!(e.bind_descriptor(&registered(&p).unwrap()).is_ok());
    roundtrip(&e);
    roundtrip(&e.profile);
    let raw = encode(&e).unwrap();
    assert!(!raw.windows(32).any(|w| w == d(0xaa).0));
    assert!(!raw
        .windows(b"fixture:alpha".len())
        .any(|w| w == b"fixture:alpha"));
    assert!(decode::<ProfileDescriptor>(&encode(&e.profile).unwrap()).is_err());
    let mut forged = e.profile.clone();
    forged.reference.identity = d(8);
    assert!(forged.validate().is_ok()); // Shape, not authentication.
    assert_eq!(
        forged.bind_descriptor(&registered(&p).unwrap()),
        Err(Error::Binding)
    );
    let mut forged = e.profile;
    forged.context_tokens += 1;
    assert_eq!(
        forged.bind_descriptor(&registered(&p).unwrap()),
        Err(Error::Binding)
    );
}

#[test]
fn canonical_decoder_rejects_unknown_versions_tags_lengths_and_utf8() {
    let raw = encode(&fixture_task()).unwrap();
    for end in 0..raw.len() {
        assert!(decode::<TaskParameters>(&raw[..end]).is_err());
    }
    for i in [0, 7, 8, 9, 10, 11] {
        let mut wrong = raw.clone();
        wrong[i] ^= 0x80;
        assert!(decode::<TaskParameters>(&wrong).is_err());
    }
    let mut trailing = raw.clone();
    trailing.push(0);
    assert_eq!(decode::<TaskParameters>(&trailing), Err(Error::Trailing));
    let mut length = raw.clone();
    length[12..14].copy_from_slice(&u16::MAX.to_be_bytes());
    assert!(decode::<TaskParameters>(&length).is_err());
    let mut utf8 = raw.clone();
    utf8[14] = 0xff;
    assert!(decode::<TaskParameters>(&utf8).is_err());
    let length = usize::from(u16::from_be_bytes(raw[12..14].try_into().unwrap()));
    let mut option = raw.clone();
    option[14 + length] = 2;
    assert!(decode::<TaskParameters>(&option).is_err());
    let mut op = raw.clone();
    op[15 + length] = 11;
    assert!(decode::<TaskParameters>(&op).is_err());
    op[15 + length] = 255;
    assert!(decode::<TaskParameters>(&op).is_err());
    assert_eq!(
        decode::<TaskParameters>(&vec![0; MAX_FRAME_BYTES + 1]),
        Err(Error::Limit)
    );
    assert!(decode::<ProfileDescriptor>(&raw).is_err());
    assert!(decode::<TaskParameters>(
        &core::encode(&registered(&fixture_profile()).unwrap().identity().unwrap()).unwrap()
    )
    .is_err());
}

#[test]
fn nested_core_version_and_enum_bounds_are_rejected() {
    let p = registered(&fixture_profile())
        .unwrap()
        .public_projection()
        .unwrap();
    let raw = encode(&p).unwrap();
    let core_start = raw.windows(5).position(|w| w == b"LOXI\0").unwrap();
    let mut wrong = raw.clone();
    wrong[core_start + 5] = 2;
    assert!(decode::<PublicProfile>(&wrong).is_err());
    let mut decl = encode(&fixture_profile().declaration).unwrap();
    decl[12] = 2;
    assert!(decode::<ModelDeclaration>(&decl).is_err());
    let mut spec = encode(&input(InputRole::Asset, PayloadFormat::ImagePng)).unwrap();
    spec[12] = 255;
    assert!(decode::<InputSpec>(&spec).is_err());
    spec[12] = 1;
    spec[13] = 255;
    assert!(decode::<InputSpec>(&spec).is_err());
    let mut p = multimodal_profile();
    p.declaration
        .input_modalities
        .as_mut()
        .unwrap()
        .0
        .push(Modality::Text);
    assert!(p.validate().is_err());
}

#[test]
fn instructions_are_bounded_exact_utf8_and_debug_redacted() {
    assert!(Instruction::new(&"🧪".repeat(1000)).is_ok());
    assert!(Instruction::new(&"🧪".repeat(1001)).is_err());
    assert!(Instruction::new("\u{feff}\u{3000}").is_err());
    assert!(Instruction::new("test\0text").is_err());
    assert!(Instruction::new("\u{0085}").is_ok()); // Historical ECMAScript trim.
    let mut t = fixture_task();
    t.objective = Instruction::new("private-fixture-objective").unwrap();
    t.expected_result = Some(Instruction::new("private-fixture-result").unwrap());
    assert!(!format!("{t:?}").contains("private-fixture"));
    assert_eq!(
        decode::<TaskParameters>(&encode(&t).unwrap())
            .unwrap()
            .objective
            .as_str(),
        "private-fixture-objective"
    );
}

#[test]
fn task_binding_rejects_downgrade_extra_missing_caps_and_schema() {
    let p = fixture_profile();
    let t = fixture_task();
    let r = make_request(&t, &p, vec![]);
    let mut changed = r.clone();
    changed
        .requirement
        .required
        .0
        .retain(|x| *x != Capability::Structured.qualified());
    assert!(changed.validate().is_ok());
    assert_eq!(
        t.bind(&changed, &registered_task(&p, &t).unwrap()),
        Err(Error::Binding)
    );
    changed = r.clone();
    changed
        .requirement
        .required
        .0
        .push(Capability::Tools.qualified());
    changed.requirement.required.0.sort();
    assert_eq!(
        t.bind(&changed, &registered_task(&p, &t).unwrap()),
        Err(Error::Binding)
    );
    changed = r.clone();
    changed.requirement.operation = Operation::Compute.qualified();
    assert_eq!(
        t.bind(&changed, &registered_task(&p, &t).unwrap()),
        Err(Error::Binding)
    );
    changed = r.clone();
    changed.requirement.profile.identity = d(0x12);
    assert_eq!(
        t.bind(&changed, &registered_task(&p, &t).unwrap()),
        Err(Error::Binding)
    );
    changed = r.clone();
    changed.requirement.profile.schema.version = 2;
    assert_eq!(
        t.bind(&changed, &registered_task(&p, &t).unwrap()),
        Err(Error::Binding)
    );
    changed = r.clone();
    changed
        .requirement
        .parameters
        .as_mut()
        .unwrap()
        .schema
        .version = 2;
    assert_eq!(
        t.bind(&changed, &registered_task(&p, &t).unwrap()),
        Err(Error::Binding)
    );
    changed = r.clone();
    changed.requirement.parameters = None;
    assert_eq!(
        t.bind(&changed, &registered_task(&p, &t).unwrap()),
        Err(Error::Binding)
    );
    changed = r.clone();
    changed.requirement.parameters.as_mut().unwrap().content = d(0x12);
    assert_eq!(
        TaskParameters::decode_bound(
            &encode(&t).unwrap(),
            &changed,
            &registered_task(&p, &t).unwrap()
        ),
        Err(Error::Binding)
    );
    changed = r.clone();
    changed.requirement.parameters.as_mut().unwrap().bytes += 1;
    assert_eq!(
        t.bind(&changed, &registered_task(&p, &t).unwrap()),
        Err(Error::Binding)
    );
    changed = r.clone();
    changed.requirement.policy.payment = PaymentPolicy::ExternallyAuthorized;
    assert_eq!(
        t.bind(&changed, &registered_task(&p, &t).unwrap()),
        Err(Error::Binding)
    );
    changed = r;
    changed.key.domain = Name::new("other").unwrap();
    assert!(t.bind(&changed, &registered_task(&p, &t).unwrap()).is_err());
    let mut other = p.clone();
    other.declaration.version = Some(d(0x12));
    assert!(t
        .bind(
            &make_request(&t, &p, vec![]),
            &registered_task(&other, &t).unwrap()
        )
        .is_err());
}

#[test]
fn semantic_digest_changes_with_private_objective_refs_output_and_window_but_not_key() {
    let p = fixture_profile();
    let t = fixture_task();
    let r = make_request(&t, &p, vec![]);
    let hash = r.semantic_digest().unwrap();
    let mut key_changed = r.clone();
    key_changed.key.request = RequestId([9; 16]);
    assert_eq!(hash, key_changed.semantic_digest().unwrap());
    let mut deadline = r.clone();
    deadline.requirement.start_window.expires_ms += 1;
    assert_ne!(hash, deadline.semantic_digest().unwrap());
    let mut changed = t.clone();
    changed.objective = Instruction::new("different objective").unwrap();
    let r2 = make_request(&changed, &p, vec![]);
    assert_ne!(hash, r2.semantic_digest().unwrap());
    assert!(changed
        .bind(&r, &registered_task(&p, &changed).unwrap())
        .is_err());
    changed = t.clone();
    changed.outputs.0[0].max_bytes -= 1;
    assert_ne!(
        hash,
        make_request(&changed, &p, vec![])
            .semantic_digest()
            .unwrap()
    );
    changed = t.clone();
    changed
        .inputs
        .0
        .push(input(InputRole::Context, PayloadFormat::TextPlain));
    let r3 = make_request(
        &changed,
        &p,
        vec![reference(PayloadFormat::TextPlain, 7, b"context")],
    );
    assert_ne!(hash, r3.semantic_digest().unwrap());
    let mut altered = r3.clone();
    altered.requirement.inputs.0[0].content = d(9);
    assert_ne!(
        r3.semantic_digest().unwrap(),
        altered.semantic_digest().unwrap()
    );
    assert!(changed
        .bind(&altered, &registered_task(&p, &changed).unwrap())
        .is_ok()); // New immutable requirement, bytes need verification.
}

#[test]
fn hard_compatibility_checks_all_modalities_caps_and_context() {
    let p = fixture_profile();
    let mut t = fixture_task();
    assert!(registered_task(&p, &t)
        .and_then(|reg| t.compatible(&reg))
        .is_ok());
    t.required_capabilities = List(vec![Capability::Tools]);
    assert!(registered_task(&p, &t)
        .and_then(|reg| t.compatible(&reg))
        .is_err());
    t.required_capabilities = List(vec![Capability::Structured]);
    t.inputs
        .0
        .push(input(InputRole::Asset, PayloadFormat::ImagePng));
    assert!(registered_task(&p, &t)
        .and_then(|reg| t.compatible(&reg))
        .is_err());
    assert!(registered_task(&multimodal_profile(), &t)
        .and_then(|reg| t.compatible(&reg))
        .is_ok());
    t.inputs.0.clear();
    let mut small = p.clone();
    small.declaration.context_tokens = Some(127);
    assert!(registered_task(&small, &t)
        .and_then(|reg| t.compatible(&reg))
        .is_err());
    t.required_capabilities = List(vec![Capability::Structured, Capability::Structured]);
    assert!(t.validate().is_err());
}

#[test]
fn historic_multimodal_operation_shapes_and_current_profile_bindings() {
    use InputRole::Asset;
    use OutputKind::{Artifact, Text};
    use PayloadFormat::*;
    let p = multimodal_profile();
    let tasks = vec![
        fixture_task(),
        task(
            Parameters::Llm {
                max_output_tokens: 128,
            },
            vec![input(Asset, ImagePng)],
            vec![out(Text, TextPlain)],
        ),
        task(
            Parameters::ImageGeneration {
                width: 512,
                height: 512,
                count: 2,
            },
            vec![],
            vec![out(Artifact, ImagePng), out(Artifact, ImagePng)],
        ),
        task(
            Parameters::VideoGeneration {
                width: 1280,
                height: 720,
                fps: 24,
                duration_ms: 5000,
            },
            vec![input(Asset, ImagePng)],
            vec![out(Artifact, VideoMp4)],
        ),
        task(
            Parameters::Render {
                width: 2048,
                height: 2048,
                frames: 1,
                fps: 1,
            },
            vec![input(Asset, MeshGltfBinary)],
            vec![out(Artifact, ImagePng)],
        ),
        task(
            Parameters::Render {
                width: 640,
                height: 480,
                frames: 120,
                fps: 24,
            },
            vec![input(Asset, MeshGltfBinary), input(Asset, ImagePng)],
            vec![out(Artifact, VideoMp4)],
        ),
        task(
            Parameters::AudioGeneration {
                duration_ms: 5000,
                sample_rate_hz: 44100,
                channels: 2,
            },
            vec![],
            vec![out(Artifact, AudioWav)],
        ),
        task(
            Parameters::AudioTranscription {
                max_output_tokens: 128,
            },
            vec![input(Asset, AudioWav)],
            vec![out(Text, TextPlain)],
        ),
        task(
            Parameters::Compute {
                timeout_ms: 1000,
                memory_mib: 256,
                cpu_threads: 1,
            },
            vec![input(Asset, FileJson)],
            vec![out(Artifact, FileJson)],
        ),
    ];
    for t in tasks {
        let refs = t
            .inputs
            .0
            .iter()
            .enumerate()
            .map(|(i, s)| reference(s.format, 10 + i as u8, b"fixture bytes"))
            .collect();
        let r = make_request(&t, &p, refs);
        assert!(
            t.bind(&r, &registered_task(&p, &t).unwrap()).is_ok(),
            "{:?}",
            t.parameters
        );
        roundtrip(&t);
    }
}

#[test]
fn operation_bounds_and_output_shapes_reject_invalid_or_unsupported() {
    use InputRole::{Asset, Context};
    use OutputKind::{Artifact, Text};
    use PayloadFormat::*;
    for p in [
        Parameters::Llm {
            max_output_tokens: 2049,
        },
        Parameters::AudioTranscription {
            max_output_tokens: 0,
        },
        Parameters::ImageGeneration {
            width: 63,
            height: 512,
            count: 1,
        },
        Parameters::ImageGeneration {
            width: 512,
            height: 512,
            count: 5,
        },
        Parameters::VideoGeneration {
            width: 1920,
            height: 1920,
            fps: 60,
            duration_ms: 30000,
        },
        Parameters::VideoGeneration {
            width: 1920,
            height: 1920,
            fps: 30,
            duration_ms: 10000,
        },
        Parameters::Render {
            width: 2048,
            height: 2048,
            frames: 300,
            fps: 60,
        },
        Parameters::Render {
            width: 64,
            height: 64,
            frames: 1,
            fps: 2,
        },
        Parameters::AudioGeneration {
            duration_ms: 1000,
            sample_rate_hz: 22050,
            channels: 1,
        },
        Parameters::AudioGeneration {
            duration_ms: 1000,
            sample_rate_hz: 44100,
            channels: 3,
        },
        Parameters::Compute {
            timeout_ms: 100,
            memory_mib: 8193,
            cpu_threads: 1,
        },
        Parameters::Compute {
            timeout_ms: 120001,
            memory_mib: 64,
            cpu_threads: 1,
        },
    ] {
        assert!(p.validate().is_err(), "{p:?}");
    }
    let invalid = vec![
        task(
            Parameters::Llm {
                max_output_tokens: 128,
            },
            vec![],
            vec![out(Artifact, ImagePng)],
        ),
        task(
            Parameters::Llm {
                max_output_tokens: 128,
            },
            vec![],
            vec![out(Artifact, TextPlain)],
        ),
        task(
            Parameters::Llm {
                max_output_tokens: 128,
            },
            vec![input(Asset, MeshGltfBinary)],
            vec![out(Text, TextPlain)],
        ),
        task(
            Parameters::Llm {
                max_output_tokens: 128,
            },
            vec![input(Context, ImagePng)],
            vec![out(Text, TextPlain)],
        ),
        task(
            Parameters::ImageGeneration {
                width: 512,
                height: 512,
                count: 2,
            },
            vec![],
            vec![out(Artifact, ImagePng)],
        ),
        task(
            Parameters::Render {
                width: 512,
                height: 512,
                frames: 1,
                fps: 1,
            },
            vec![],
            vec![out(Artifact, ImagePng)],
        ),
        task(
            Parameters::Render {
                width: 512,
                height: 512,
                frames: 1,
                fps: 1,
            },
            vec![input(Asset, MeshGltfBinary)],
            vec![out(Artifact, VideoMp4)],
        ),
        task(
            Parameters::Render {
                width: 512,
                height: 512,
                frames: 2,
                fps: 24,
            },
            vec![input(Asset, MeshGltfBinary), input(Asset, MeshGltfJson)],
            vec![out(Artifact, VideoMp4)],
        ),
        task(
            Parameters::AudioTranscription {
                max_output_tokens: 128,
            },
            vec![],
            vec![out(Text, TextPlain)],
        ),
        task(
            Parameters::Compute {
                timeout_ms: 1000,
                memory_mib: 256,
                cpu_threads: 1,
            },
            vec![],
            vec![out(Artifact, FileJson)],
        ),
    ];
    for t in invalid {
        assert!(t.validate().is_err(), "{:?}", t.parameters);
    }
    let mut image = task(
        Parameters::ImageGeneration {
            width: 512,
            height: 512,
            count: 1,
        },
        vec![],
        vec![out(Artifact, ImagePng)],
    );
    image.required_capabilities = List(vec![Capability::Chat]);
    assert!(image.validate().is_err());
    let mut t = fixture_task();
    t.inputs.0 = vec![input(Context, TextPlain); 9];
    assert!(t.validate().is_err());
    let mut t = fixture_task();
    t.outputs.0[0].max_bytes = MAX_TEXT_RESULT_BYTES + 1;
    assert!(t.validate().is_err());
}

#[test]
fn refs_require_known_digest_schema_bounds_and_exact_content() {
    let f = PayloadFormat::TextPlain;
    let r = reference(f, 7, b"hello");
    assert!(f.verify_bytes(&r, b"hello").is_ok());
    assert_eq!(f.verify_bytes(&r, b"world"), Err(Error::Binding));
    assert!(f.verify_bytes(&r, b"hello ").is_err());
    assert!(PayloadFormat::ImagePng.verify_bytes(&r, b"hello").is_err());
    let mut wrong_definition = r.clone();
    wrong_definition.schema_digest = d(0xfe);
    assert!(f.verify_bytes(&wrong_definition, b"hello").is_err());
    assert!(f.reference(d(0), d(2), 1).is_err());
    assert!(f.reference(d(1), d(0), 1).is_err());
    assert!(f.reference(d(1), d(2), 0).is_err());
    assert!(f.reference(d(1), d(2), MAX_REF_BYTES + 1).is_err());
    let bad = reference(f, 8, &[0xff]);
    assert!(f.verify_bytes(&bad, &[0xff]).is_err());
    let bad = reference(f, 9, b"hello\0world");
    assert!(f.verify_bytes(&bad, b"hello\0world").is_err());
    let mut wrong = r;
    wrong.schema.version = 2;
    assert!(PayloadFormat::from_schema(&wrong.schema).is_err());
    for format in PayloadFormat::ALL {
        assert_eq!(
            PayloadFormat::from_schema(&format.schema()).unwrap(),
            format
        );
        assert!(!format.media_type().is_empty());
        let definition = format.definition_bytes();
        assert!(definition.ends_with(b"\n"));
        assert!(!definition.contains(&0));
        assert!(!definition.contains(&b'\r'));
        assert_eq!(format.definition_digest(), content_digest(&definition));
    }
}

#[test]
fn registered_preimages_and_schema_definitions_are_exact() {
    let p = fixture_profile();
    let t = fixture_task();
    let registration = registered_task(&p, &t).unwrap();
    assert!(registration.validate().is_ok());
    assert_ne!(
        registration.profile.artifact,
        p.declaration.artifact.unwrap()
    );

    // Even a consistently re-hashed Core manifest must satisfy the domain
    // binding: model bytes cannot replace module bytes or the declared weights.
    let mut bad = registration.clone();
    bad.manifest.dependencies.0[0].artifact.content = d(0xfb);
    bad.profile.manifest_digest = core::digest(&bad.manifest).unwrap();
    assert_eq!(bad.validate(), Err(Error::Binding));
    let mut bad = registration.clone();
    bad.manifest.main.descriptor = d(0xfb);
    bad.profile.descriptor = bad.manifest.main.descriptor;
    bad.profile.manifest_digest = core::digest(&bad.manifest).unwrap();
    assert_eq!(bad.validate(), Err(Error::Binding));
    let mut bad = registration.clone();
    bad.manifest.operation = Operation::Compute.qualified();
    bad.profile.operation = bad.manifest.operation.clone();
    bad.profile.manifest_digest = core::digest(&bad.manifest).unwrap();
    assert_eq!(bad.validate(), Err(Error::Binding));

    let mut bad = registration.clone();
    let mut bytes = TaskParameters::definition_bytes().to_vec();
    bytes.push(b'\n');
    bad.manifest.parameters.as_mut().unwrap().definition = content_digest(&bytes);
    bad.profile.manifest_digest = core::digest(&bad.manifest).unwrap();
    assert_eq!(bad.validate(), Err(Error::Binding));
    let mut bad = registration.clone();
    bad.manifest.output.definition = d(0xfc);
    bad.profile.manifest_digest = core::digest(&bad.manifest).unwrap();
    assert_eq!(bad.validate(), Err(Error::Binding));

    let mut request = make_request(&t, &p, vec![]);
    request
        .requirement
        .parameters
        .as_mut()
        .unwrap()
        .schema_digest = d(0xfe);
    assert!(t.bind(&request, &registration).is_err());
}

#[test]
fn context_and_input_refs_are_explicit_bound_and_aggregate_limited() {
    let p = multimodal_profile();
    let mut t = fixture_task();
    t.inputs = List(vec![
        input(InputRole::Context, PayloadFormat::TextPlain),
        input(InputRole::Asset, PayloadFormat::ImagePng),
    ]);
    let refs = vec![
        reference(PayloadFormat::TextPlain, 7, b"authorized snippet"),
        reference(PayloadFormat::ImagePng, 8, b"fixture image"),
    ];
    let r = make_request(&t, &p, refs);
    assert!(t.bind(&r, &registered_task(&p, &t).unwrap()).is_ok());
    let mut wrong = r.clone();
    wrong.requirement.inputs.0.swap(0, 1);
    assert_eq!(
        t.bind(&wrong, &registered_task(&p, &t).unwrap()),
        Err(Error::Binding)
    );
    wrong = r.clone();
    wrong.requirement.inputs.0.pop();
    assert_eq!(
        t.bind(&wrong, &registered_task(&p, &t).unwrap()),
        Err(Error::Binding)
    );
    wrong = r.clone();
    wrong.requirement.inputs.0[1].id = wrong.requirement.inputs.0[0].id;
    assert!(t.bind(&wrong, &registered_task(&p, &t).unwrap()).is_err());
    wrong = r.clone();
    wrong.requirement.inputs.0[0].id = wrong.requirement.parameters.as_ref().unwrap().id;
    assert!(t.bind(&wrong, &registered_task(&p, &t).unwrap()).is_err());
    wrong = r;
    wrong.requirement.inputs.0[0].schema.version = 2;
    assert!(t.bind(&wrong, &registered_task(&p, &t).unwrap()).is_err());
    t.inputs = List(vec![input(InputRole::Context, PayloadFormat::TextPlain); 2]);
    let refs = (1..=2)
        .map(|n| {
            PayloadFormat::TextPlain
                .reference(d(n), d(0x99), MAX_CONTEXT_BYTES / 2 + 1)
                .unwrap()
        })
        .collect();
    assert_eq!(
        t.bind(
            &make_request(&t, &p, refs),
            &registered_task(&p, &t).unwrap()
        ),
        Err(Error::Limit)
    );
    t.inputs = List(vec![input(InputRole::Asset, PayloadFormat::ImagePng); 5]);
    let refs = (1..=5)
        .map(|n| {
            PayloadFormat::ImagePng
                .reference(d(n), d(0x99), MAX_REF_BYTES)
                .unwrap()
        })
        .collect();
    assert_eq!(
        t.bind(
            &make_request(&t, &p, refs),
            &registered_task(&p, &t).unwrap()
        ),
        Err(Error::Limit)
    );
    let c = task(
        Parameters::Compute {
            timeout_ms: 6000,
            memory_mib: 256,
            cpu_threads: 1,
        },
        vec![input(InputRole::Asset, PayloadFormat::FileJson)],
        vec![out(OutputKind::Artifact, PayloadFormat::FileJson)],
    );
    let r = make_request(&c, &p, vec![reference(PayloadFormat::FileJson, 9, b"{}")]);
    assert!(c.bind(&r, &registered_task(&p, &c).unwrap()).is_ok()); // Compute timeout is not Core execution cap; adapter support is independent.
}

#[test]
fn successful_and_partial_result_binding_checks_exact_outputs() {
    let p = fixture_profile();
    let t = fixture_task();
    let r = make_request(&t, &p, vec![]);
    let report = result(&r, &t, ResultStatus::Completed, vec![answer()], None);
    assert!(report
        .bind(&r, &registered_task(&p, &t).unwrap(), &t)
        .is_ok());
    assert!(report.outputs.0[0].verify_bytes(b"fixture answer").is_ok());
    assert!(report.outputs.0[0].verify_bytes(b"wrong bytes").is_err());
    assert_eq!(
        report.reference(d(0x77)).unwrap().content,
        digest(&report).unwrap()
    );
    assert!(t
        .validate_new_output_at(
            &r,
            &registered_task(&p, &t).unwrap(),
            0,
            &report.outputs.0[0].payload
        )
        .is_ok());
    assert!(t
        .validate_new_output_at(
            &r,
            &registered_task(&p, &t).unwrap(),
            1,
            &report.outputs.0[0].payload
        )
        .is_err());
    roundtrip(&report);
    roundtrip(&report.outputs.0[0]);
    let mut partial = report.clone();
    partial.status = ResultStatus::Partial;
    assert!(partial
        .bind(&r, &registered_task(&p, &t).unwrap(), &t)
        .is_ok());
    let mut wrong = report.clone();
    wrong.key.request = RequestId([8; 16]);
    assert!(wrong
        .bind(&r, &registered_task(&p, &t).unwrap(), &t)
        .is_err());
    wrong = report.clone();
    wrong.request_digest = d(8);
    assert!(wrong
        .bind(&r, &registered_task(&p, &t).unwrap(), &t)
        .is_err());
    wrong = report.clone();
    wrong.profile.identity = d(8);
    assert!(wrong
        .bind(&r, &registered_task(&p, &t).unwrap(), &t)
        .is_err());
    wrong = report.clone();
    wrong.outputs.0.clear();
    assert!(wrong
        .bind(&r, &registered_task(&p, &t).unwrap(), &t)
        .is_err());
    wrong = report.clone();
    wrong.outputs.0[0].kind = OutputKind::Artifact;
    assert!(wrong
        .bind(&r, &registered_task(&p, &t).unwrap(), &t)
        .is_err());
    wrong = report.clone();
    wrong.outputs.0[0].payload.schema = PayloadFormat::ImagePng.schema();
    assert!(wrong
        .bind(&r, &registered_task(&p, &t).unwrap(), &t)
        .is_err());
    wrong = report.clone();
    wrong.outputs.0[0].payload.id = r.requirement.parameters.as_ref().unwrap().id;
    assert!(wrong
        .bind(&r, &registered_task(&p, &t).unwrap(), &t)
        .is_err());
    let mut small = t.clone();
    small.outputs.0[0].max_bytes = 3;
    let r2 = make_request(&small, &p, vec![]);
    wrong = result(&r2, &small, ResultStatus::Completed, vec![answer()], None);
    assert!(wrong
        .bind(&r2, &registered_task(&p, &small).unwrap(), &small)
        .is_err());
    let whitespace = ResultOutput {
        kind: OutputKind::Text,
        payload: reference(PayloadFormat::TextPlain, 8, b"  "),
    };
    assert!(whitespace.verify_bytes(b"  ").is_err());
}

#[test]
fn output_reference_alias_only_exact_and_never_stage_write_existing_input() {
    use PayloadFormat::FileJson;
    let p = multimodal_profile();
    let mut t = task(
        Parameters::Compute {
            timeout_ms: 1000,
            memory_mib: 256,
            cpu_threads: 1,
        },
        vec![input(InputRole::Asset, FileJson)],
        vec![out(OutputKind::Reference, FileJson)],
    );
    let input_ref = reference(FileJson, 9, b"{}");
    let r = make_request(&t, &p, vec![input_ref.clone()]);
    let existing = ResultOutput {
        kind: OutputKind::Reference,
        payload: input_ref.clone(),
    };
    let report = result(
        &r,
        &t,
        ResultStatus::Completed,
        vec![existing.clone()],
        None,
    );
    assert!(report
        .bind(&r, &registered_task(&p, &t).unwrap(), &t)
        .is_ok());
    assert!(t
        .validate_new_output_at(&r, &registered_task(&p, &t).unwrap(), 0, &input_ref)
        .is_err());
    let mut changed = report.clone();
    changed.outputs.0[0].payload.content = d(8);
    assert!(changed
        .bind(&r, &registered_task(&p, &t).unwrap(), &t)
        .is_err());
    changed = report;
    changed.outputs.0[0].payload.bytes += 1;
    assert!(changed
        .bind(&r, &registered_task(&p, &t).unwrap(), &t)
        .is_err());
    t.outputs.0[0].kind = OutputKind::Artifact;
    let r = make_request(&t, &p, vec![input_ref]);
    let mut artifact = existing;
    artifact.kind = OutputKind::Artifact;
    assert!(
        result(&r, &t, ResultStatus::Completed, vec![artifact], None)
            .bind(&r, &registered_task(&p, &t).unwrap(), &t)
            .is_err()
    );
}

#[test]
fn output_count_kind_duplicates_and_partial_non_llm_reject() {
    let p = multimodal_profile();
    let t = task(
        Parameters::ImageGeneration {
            width: 512,
            height: 512,
            count: 2,
        },
        vec![],
        vec![
            out(OutputKind::Artifact, PayloadFormat::ImagePng),
            out(OutputKind::Artifact, PayloadFormat::ImagePng),
        ],
    );
    let r = make_request(&t, &p, vec![]);
    let o = |n| ResultOutput {
        kind: OutputKind::Artifact,
        payload: reference(PayloadFormat::ImagePng, n, b"fixture"),
    };
    assert!(
        result(&r, &t, ResultStatus::Completed, vec![o(1), o(2)], None)
            .bind(&r, &registered_task(&p, &t).unwrap(), &t)
            .is_ok()
    );
    assert!(result(&r, &t, ResultStatus::Completed, vec![o(1)], None)
        .bind(&r, &registered_task(&p, &t).unwrap(), &t)
        .is_err());
    assert!(
        result(&r, &t, ResultStatus::Completed, vec![o(1), o(1)], None)
            .bind(&r, &registered_task(&p, &t).unwrap(), &t)
            .is_err()
    );
    assert!(
        result(&r, &t, ResultStatus::Partial, vec![o(1), o(2)], None)
            .bind(&r, &registered_task(&p, &t).unwrap(), &t)
            .is_err()
    );
}

#[test]
fn sanitized_error_and_uncertainty_shapes() {
    let p = fixture_profile();
    let t = fixture_task();
    let r = make_request(&t, &p, vec![]);
    for (status, error) in [
        (ResultStatus::Failed, ErrorCode::ExecutionUnavailable),
        (ResultStatus::Failed, ErrorCode::PrincipalSecretRejected),
        (ResultStatus::Cancelled, ErrorCode::Cancelled),
        (ResultStatus::Unknown, ErrorCode::ExecutionUnknown),
        (ResultStatus::Unknown, ErrorCode::WorkerLost),
    ] {
        let rep = result(&r, &t, status, vec![], Some(error));
        assert!(rep.bind(&r, &registered_task(&p, &t).unwrap(), &t).is_ok());
        roundtrip(&rep);
        let mut invalid = rep.clone();
        invalid.outputs.0.push(answer());
        assert!(invalid.validate().is_err());
        let mut raw = encode(&rep).unwrap();
        *raw.last_mut().unwrap() = 255;
        assert!(decode::<ResultReport>(&raw).is_err());
    }
    assert!(result(&r, &t, ResultStatus::Failed, vec![], None)
        .validate()
        .is_err());
    assert!(result(
        &r,
        &t,
        ResultStatus::Unknown,
        vec![],
        Some(ErrorCode::ExecutionFailed)
    )
    .validate()
    .is_err());
    assert!(result(
        &r,
        &t,
        ResultStatus::Failed,
        vec![],
        Some(ErrorCode::WorkerLost)
    )
    .validate()
    .is_err());
    assert!(result(
        &r,
        &t,
        ResultStatus::Completed,
        vec![answer()],
        Some(ErrorCode::ExecutionFailed)
    )
    .validate()
    .is_err());
}

#[test]
fn ack_commitment_is_bound_to_exact_core_request_and_status_not_execution_proof() {
    let p = fixture_profile();
    let t = fixture_task();
    let r = make_request(&t, &p, vec![]);
    let report = result(&r, &t, ResultStatus::Completed, vec![answer()], None);
    let ack = TerminalAck {
        correlation: LeaseCorrelation {
            key: r.key.clone(),
            lease: LeaseId([4; 16]),
            semantic_digest: r.semantic_digest().unwrap(),
            grant: core::GrantId([10; 16]),
            profile: r.requirement.profile.clone(),
            invocation: core::InvocationId([11; 16]),
            hold_digest: d(0x13),
            recovery_commitment: d(0x14),
            placement: core::Placement {
                grid: ServiceId([9; 16]),
                authority_epoch: 1,
                host: core::HostId([12; 16]),
                worker: WorkerId([5; 16]),
                executor: core::ExecutorId([13; 16]),
                epoch: EpochId([6; 16]),
                report: ReportId([7; 16]),
                connection: ConnectionId([8; 16]),
                seq: 1,
                registry_rev: 1,
                inventory_digest: d(21),
                topology_digest: d(22),
                snapshot_digest: d(23),
                expected_custody_rev: 1,
                node_policy_rev: 1,
                node_policy_digest: d(24),
                announcement_digest: d(25),
                node_report_digest: d(26),
                observation_digest: d(27),
                descriptor_digest: d(28),
                manifest_digest: registered_task(&p, &t).unwrap().profile.manifest_digest,
                provision_digest: d(29),
                authorization_digest: d(30),
                grid_ledger_digest: d(31),
                claim_digest: d(0x11),
            },
            admission_digest: d(0x10),
            resources_digest: d(0x11),
            fence: 1,
        },
        confirmation_digest: d(32),
        intent_digest: d(33),
        start_evidence_digest: Some(d(34)),
        stopped_custody_rev: 2,
        stopped_ms: NOW + 1,
        terminal: TerminalState::Completed,
        evidence: EvidenceKind::OriginalProcessStopped,
        evidence_digest: d(0x12),
        result: Some(digest(&report).unwrap()),
    };
    assert!(report
        .bind_success_ack(&ack, &r, &registered_task(&p, &t).unwrap(), &t)
        .is_ok());
    let mut bad = ack.clone();
    bad.result = Some(d(1));
    assert!(report
        .bind_success_ack(&bad, &r, &registered_task(&p, &t).unwrap(), &t)
        .is_err());
    bad = ack.clone();
    bad.terminal = TerminalState::Partial;
    assert!(report
        .bind_success_ack(&bad, &r, &registered_task(&p, &t).unwrap(), &t)
        .is_err());
    bad = ack.clone();
    bad.correlation.key.request = RequestId([1; 16]);
    assert!(report
        .bind_success_ack(&bad, &r, &registered_task(&p, &t).unwrap(), &t)
        .is_err());
    let unknown = result(
        &r,
        &t,
        ResultStatus::Unknown,
        vec![],
        Some(ErrorCode::WorkerLost),
    );
    assert!(unknown
        .bind_success_ack(&ack, &r, &registered_task(&p, &t).unwrap(), &t)
        .is_err());
    let mut altered = r;
    altered.requirement.start_window.expires_ms += 1;
    assert!(report
        .bind_success_ack(&ack, &altered, &registered_task(&p, &t).unwrap(), &t)
        .is_err());
}

#[test]
fn filters_are_exact_and_and_unknown_not_zero_or_wildcard() {
    let p = fixture_profile();
    let mut e = entry(&p);
    let mut f = ProfileFilter {
        profile: Some(registered(&p).unwrap().reference().unwrap()),
        selector: p.declaration.selector,
        artifact_commitment: Some(artifact_commitment(d(0xaa)).unwrap()),
        context_tokens: Some(CountRange {
            min: Some(8192),
            max: Some(8192),
        }),
        required_inputs: List(vec![Modality::Text]),
        required_operations: List(vec![Operation::Llm, Operation::StructuredOutput]),
        required_capabilities: List(vec![Capability::Chat, Capability::Structured]),
        excluded_capabilities: List(vec![Capability::Tools]),
        availability: Some(AvailabilityFilter::Available),
        ..Default::default()
    };
    assert!(f.matches_at(&e, NOW).unwrap());
    roundtrip(&f);
    f.required_operations.0.push(Operation::ImageGeneration);
    assert!(!f.matches_at(&e, NOW).unwrap());
    f.required_operations.0.pop();
    f.profile.as_mut().unwrap().identity = d(1);
    assert!(!f.matches_at(&e, NOW).unwrap());
    f.profile = None;
    f.total_parameters = Some(CountRange {
        min: Some(8_000_000_000),
        max: None,
    });
    assert!(!f.matches_at(&e, NOW).unwrap());
    e.profile.total_parameters = None;
    f.total_parameters = Some(CountRange {
        min: Some(1),
        max: None,
    });
    assert!(!f.matches_at(&e, NOW).unwrap());
    f.total_parameters = None;
    e.providers.unknown = 1;
    e.providers.held = 0;
    e.providers.slots_available = None;
    assert!(!f.matches_at(&e, NOW).unwrap());
    f.availability = Some(AvailabilityFilter::Unavailable);
    assert!(!f.matches_at(&e, NOW).unwrap());
    f.availability = None;
    f.available_providers = Some(CountRange {
        min: Some(0),
        max: Some(0),
    });
    assert!(!f.matches_at(&e, NOW).unwrap());
    f.available_providers = None;
    assert!(f.matches_at(&e, NOW).unwrap());
    assert!(f.matches_at(&e, NOW - 1).is_err());
    assert!(f.matches_at(&e, NOW + 10_000).is_err());
    f.excluded_capabilities = List(vec![Capability::Chat]);
    assert!(f.validate().is_err());
}

#[test]
fn observation_does_not_change_identity_and_cohorts_are_not_full_profile_metrics() {
    let p = fixture_profile();
    let mut e = entry(&p);
    let identity = e.reference().unwrap();
    e.cohort_evidence = CohortEvidenceStatus::ExecutionDimensionsOnly;
    e.cohorts = List(vec![cohort(&p)]);
    assert!(e.validate().is_ok());
    let mut changed = e.clone();
    changed.providers = ProviderObservation {
        providers: 2,
        idle: 0,
        held: 2,
        unavailable: 0,
        unknown: 0,
        slots_total: Some(2),
        slots_available: Some(0),
    };
    changed.validity = Validity {
        issued_ms: NOW + 1,
        expires_ms: NOW + 9000,
    };
    changed.cohorts.0[0].metrics.0[1].value += 1000;
    assert_eq!(changed.reference().unwrap(), identity);
    assert_ne!(digest(&changed).unwrap(), digest(&e).unwrap());
    let mut other = p.clone();
    other.declaration.name = Some(d(0x12));
    assert_ne!(registered(&other).unwrap().reference().unwrap(), identity);
    assert_eq!(
        registered(&other)
            .unwrap()
            .execution_dimensions(Operation::Llm, Modality::Text)
            .unwrap(),
        e.cohorts.0[0].dimensions
    );
    assert_eq!(
        MetricKind::TextTokensPerSecondMilli.source(),
        MetricSource::WorkerReportedRuntimeDecodeCountersNotIndependentlyMetered
    );
    assert_eq!(
        MetricKind::SuccessRateBps.source(),
        MetricSource::ArchitectTerminalOutcomesNotQuality
    );
    assert!(e.bind_descriptor(&registered(&p).unwrap()).is_ok());
    roundtrip(&e.cohorts.0[0]);
    roundtrip(&e.cohorts.0[0].dimensions);
}

#[test]
fn observation_provenance_bounds_wrong_dimensions_and_unknown_slots() {
    let p = fixture_profile();
    let e = entry(&p);
    let mut bad = e.clone();
    bad.providers.unknown = 1;
    assert!(bad.validate().is_err());
    bad = e.clone();
    bad.providers.slots_available = Some(3);
    assert!(bad.validate().is_err());
    bad = e.clone();
    bad.providers.slots_total = None;
    assert!(bad.validate().is_err());
    bad = e.clone();
    bad.validity.expires_ms = NOW + MAX_CATALOGUE_TTL_MS + 1;
    assert!(bad.validate().is_err());
    let mut c = cohort(&p);
    c.metrics.0[1].sample_count = 9;
    assert!(c.validate().is_err());
    c = cohort(&p);
    c.metrics.0[2].value = 10_001;
    assert!(c.validate().is_err());
    c = cohort(&p);
    c.metrics.0.push(MetricObservation {
        kind: MetricKind::ImageCount,
        value: 1,
        sample_count: 1,
    });
    assert!(c.validate().is_err());
    c = cohort(&p);
    c.dimensions.operation = Operation::ToolCalling;
    assert!(c.validate().is_err()); // No token decode rate for tool calling.
    c = cohort(&p);
    c.window_start_ms = NOW - MAX_COHORT_WINDOW_MS - 1;
    assert!(c.validate().is_err());
    c = cohort(&p);
    c.dimensions.artifact_commitment = d(4);
    assert!(c.validate().is_ok()); // Wrong correlation is caught at projection boundary.
    bad = e.clone();
    bad.cohort_evidence = CohortEvidenceStatus::ExecutionDimensionsOnly;
    bad.cohorts = List(vec![c]);
    assert!(bad.validate().is_err());
    bad = e.clone();
    bad.cohort_evidence = CohortEvidenceStatus::ExecutionDimensionsOnly;
    bad.cohorts = List(vec![cohort(&p), cohort(&p)]);
    assert!(bad.validate().is_err());
    let mut future = cohort(&p);
    future.window_end_ms = NOW + 1;
    bad = e;
    bad.cohort_evidence = CohortEvidenceStatus::ExecutionDimensionsOnly;
    bad.cohorts = List(vec![future]);
    assert!(bad.validate().is_err());
}

#[test]
fn catalogue_page_sorted_bounded_exact_and_empty_is_distinct() {
    let p = fixture_profile();
    let mut p2 = p.clone();
    p2.declaration.version = Some(d(7));
    let mut entries = vec![entry(&p), entry(&p2)];
    entries.sort_by_key(|e| e.reference().unwrap().identity);
    let page = CataloguePage {
        snapshot: d(7),
        validity: Validity {
            issued_ms: NOW,
            expires_ms: NOW + 5000,
        },
        coverage: CatalogueCoverage {
            accepted_workers: 2,
            rejected_workers: 0,
            expired_or_unknown_workers: 0,
            active_offers: 4,
            grouped_offers: 4,
            unresolved_offers: 0,
        },
        offset: 0,
        total_matches: 2,
        entries: List(entries),
    };
    assert!(page.validate().is_ok());
    roundtrip(&page);
    let mut wrong = page.clone();
    wrong.entries.0.reverse();
    assert_eq!(wrong.validate(), Err(Error::Order));
    wrong = page.clone();
    wrong.entries.0[1] = wrong.entries.0[0].clone();
    assert_eq!(wrong.validate(), Err(Error::Order));
    wrong = page.clone();
    wrong.offset = u32::MAX;
    assert_eq!(wrong.validate(), Err(Error::Overflow));
    wrong = page.clone();
    wrong.total_matches = 1;
    assert!(wrong.validate().is_err());
    wrong = page.clone();
    wrong.entries.0[0].validity.expires_ms = NOW + 4000;
    assert!(wrong.validate().is_err());
    wrong = page.clone();
    wrong.entries.0 = vec![];
    assert!(wrong.validate().is_err());
    wrong.total_matches = 0;
    assert!(wrong.validate().is_ok());
    roundtrip(&wrong);
    let mut huge = page;
    huge.entries.0 = vec![entry(&p); MAX_PAGE_ENTRIES + 1];
    huge.total_matches = 100;
    assert!(huge.validate().is_err());
}

#[test]
fn catalogue_freshness_coverage_and_ambiguous_cohorts_are_fail_closed() {
    let p = fixture_profile();
    let mut p2 = p.clone();
    p2.declaration.name = Some(d(0x12));
    assert_ne!(
        registered(&p).unwrap().reference().unwrap(),
        registered(&p2).unwrap().reference().unwrap()
    );
    assert_eq!(
        registered(&p)
            .unwrap()
            .execution_dimensions(Operation::Llm, Modality::Text)
            .unwrap(),
        registered(&p2)
            .unwrap()
            .execution_dimensions(Operation::Llm, Modality::Text)
            .unwrap()
    );
    let mut e = entry(&p);
    e.oldest_announced_ms = NOW - MAX_DECLARATION_TTL_MS;
    assert!(e.validate().is_err());
    e = entry(&p);
    e.oldest_observed_ms = NOW + 1;
    assert!(e.validate().is_err());
    e = entry(&p);
    e.cohort_evidence = CohortEvidenceStatus::AmbiguousCurrentProfiles;
    assert!(e.validate().is_ok());
    e.cohorts = List(vec![cohort(&p)]);
    assert!(e.validate().is_err());
    e.cohort_evidence = CohortEvidenceStatus::ExecutionDimensionsOnly;
    assert!(e.validate().is_ok());
    let mut rows = vec![e, entry(&p2)];
    rows.sort_by_key(|x| x.reference().unwrap().identity);
    let mut page = CataloguePage {
        snapshot: d(7),
        validity: Validity {
            issued_ms: NOW,
            expires_ms: NOW + 5000,
        },
        coverage: CatalogueCoverage {
            accepted_workers: 2,
            rejected_workers: 1,
            expired_or_unknown_workers: 1,
            active_offers: 5,
            grouped_offers: 4,
            unresolved_offers: 1,
        },
        offset: 0,
        total_matches: 2,
        entries: List(rows),
    };
    assert_eq!(page.validate(), Err(Error::Binding));
    for row in &mut page.entries.0 {
        row.cohort_evidence = CohortEvidenceStatus::AmbiguousCurrentProfiles;
        row.cohorts.0.clear();
    }
    assert!(page.validate().is_ok());
    roundtrip(&page.coverage);
    page.coverage.active_offers -= 1;
    assert!(page.validate().is_err());
    let mut c = cohort(&p);
    c.outcomes.completed -= 1;
    assert!(c.validate().is_err());
    c = cohort(&p);
    c.terminal_sources.data_plane -= 1;
    assert!(c.validate().is_err());
    c = cohort(&p);
    c.metrics.0[2].value -= 1;
    assert!(c.validate().is_err());
}

#[test]
fn completion_metrics_require_completed_samples_and_nonarchitect_success() {
    let p = multimodal_profile();
    for (kind, op, output) in [
        (MetricKind::TtftMs, Operation::Llm, Modality::Text),
        (MetricKind::ExecutionMs, Operation::Llm, Modality::Text),
        (
            MetricKind::TextTokensPerSecondMilli,
            Operation::Llm,
            Modality::Text,
        ),
        (
            MetricKind::ImageCount,
            Operation::ImageGeneration,
            Modality::Image,
        ),
        (
            MetricKind::VideoFrames,
            Operation::VideoGeneration,
            Modality::Video,
        ),
        (
            MetricKind::VideoDurationMs,
            Operation::VideoGeneration,
            Modality::Video,
        ),
        (
            MetricKind::AudioDurationMs,
            Operation::AudioGeneration,
            Modality::Audio,
        ),
        (
            MetricKind::RenderedFrames,
            Operation::Render,
            Modality::Image,
        ),
    ] {
        let mut c = cohort(&p);
        c.dimensions = registered(&p)
            .unwrap()
            .execution_dimensions(op, output)
            .unwrap();
        c.metrics = List(vec![MetricObservation {
            kind,
            value: 1,
            sample_count: 6,
        }]);
        roundtrip(&c);
        c.metrics.0[0].sample_count = 7;
        assert_eq!(c.validate(), Err(Error::Binding));
        c.outcomes = CohortOutcomes {
            completed: 0,
            failed: 8,
            cancelled: 0,
        };
        c.metrics.0[0].sample_count = 1;
        assert_eq!(c.validate(), Err(Error::Binding));
        c.metrics = List(vec![
            MetricObservation {
                kind: MetricKind::QueueMs,
                value: 20,
                sample_count: 8,
            },
            MetricObservation {
                kind: MetricKind::SuccessRateBps,
                value: 0,
                sample_count: 8,
            },
        ]);
        c.terminal_sources = CohortTerminalSources {
            data_plane: 0,
            grid_relay: 0,
            architect_terminal: 8,
        };
        roundtrip(&c);
        c.metrics.0[1].sample_count = 7;
        assert_eq!(c.validate(), Err(Error::Binding));
    }
    let mut c = cohort(&p);
    c.terminal_sources = CohortTerminalSources {
        data_plane: 3,
        grid_relay: 3,
        architect_terminal: 2,
    };
    roundtrip(&c);
    c.terminal_sources = CohortTerminalSources {
        data_plane: 3,
        grid_relay: 2,
        architect_terminal: 3,
    };
    assert!(c.validate().is_err());
    c.terminal_sources = CohortTerminalSources {
        data_plane: u32::MAX,
        grid_relay: u32::MAX,
        architect_terminal: 0,
    };
    assert!(c.validate().is_err());
}

#[test]
fn cohort_window_is_recent_at_catalogue_issuance_inclusive_boundaries() {
    let p = fixture_profile();
    let mut e = entry(&p);
    e.cohort_evidence = CohortEvidenceStatus::ExecutionDimensionsOnly;
    let mut c = cohort(&p);
    c.window_start_ms = NOW - MAX_COHORT_WINDOW_MS;
    c.first_observed_ms = c.window_start_ms;
    roundtrip(&c);
    e.cohorts = List(vec![c.clone()]);
    roundtrip(&e);
    c.window_start_ms -= 1;
    c.first_observed_ms = c.window_start_ms;
    c.window_end_ms -= 1;
    roundtrip(&c);
    e.cohorts = List(vec![c]);
    assert_eq!(e.validate(), Err(Error::Binding));
    let mut c = cohort(&p);
    c.window_end_ms = NOW - 1;
    roundtrip(&c);
    e.cohorts = List(vec![c]);
    roundtrip(&e);
    let mut c = cohort(&p);
    let age = 30 * MAX_COHORT_WINDOW_MS;
    c.window_start_ms -= age;
    c.window_end_ms -= age;
    c.first_observed_ms -= age;
    c.last_observed_ms -= age;
    roundtrip(&c);
    e.cohorts = List(vec![c]);
    assert_eq!(e.validate(), Err(Error::Binding));
}

#[test]
fn compute_one_to_four_outputs_and_aggregate_text_limit() {
    let p = multimodal_profile();
    let input_ref = reference(PayloadFormat::FileJson, 9, b"{}");
    for count in 1..=4 {
        let sizes = (0..count)
            .map(|i| {
                MAX_TEXT_RESULT_BYTES / count as u64
                    + if i == 0 {
                        MAX_TEXT_RESULT_BYTES % count as u64
                    } else {
                        0
                    }
            })
            .collect::<Vec<_>>();
        let mut t = task(
            Parameters::Compute {
                timeout_ms: 1000,
                memory_mib: 256,
                cpu_threads: 1,
            },
            vec![input(InputRole::Asset, PayloadFormat::FileJson)],
            sizes
                .iter()
                .map(|&max_bytes| OutputSpec {
                    kind: OutputKind::Text,
                    format: PayloadFormat::TextPlain,
                    max_bytes,
                })
                .collect(),
        );
        let r = make_request(&t, &p, vec![input_ref.clone()]);
        assert!(t.bind(&r, &registered_task(&p, &t).unwrap()).is_ok());
        roundtrip(&t);
        let outputs = sizes
            .iter()
            .enumerate()
            .map(|(i, &bytes)| ResultOutput {
                kind: OutputKind::Text,
                payload: PayloadFormat::TextPlain
                    .reference(d(20 + i as u8), d(99), bytes)
                    .unwrap(),
            })
            .collect();
        let mut report = result(&r, &t, ResultStatus::Completed, outputs, None);
        assert!(report
            .bind(&r, &registered_task(&p, &t).unwrap(), &t)
            .is_ok());
        roundtrip(&report);
        t.outputs.0[0].max_bytes += 1;
        assert!(t.validate().is_err());
        report.outputs.0[0].payload.bytes += 1;
        assert!(report.validate().is_err());
    }
    let mut t = task(
        Parameters::Compute {
            timeout_ms: 1000,
            memory_mib: 256,
            cpu_threads: 1,
        },
        vec![input(InputRole::Asset, PayloadFormat::FileJson)],
        vec![
            out(OutputKind::Text, PayloadFormat::TextPlain),
            out(OutputKind::Artifact, PayloadFormat::FileJson),
        ],
    );
    let r = make_request(&t, &p, vec![input_ref]);
    assert!(t.bind(&r, &registered_task(&p, &t).unwrap()).is_ok());
    let report = result(
        &r,
        &t,
        ResultStatus::Completed,
        vec![
            ResultOutput {
                kind: OutputKind::Text,
                payload: PayloadFormat::TextPlain
                    .reference(d(20), d(21), MAX_TEXT_RESULT_BYTES)
                    .unwrap(),
            },
            ResultOutput {
                kind: OutputKind::Artifact,
                payload: PayloadFormat::FileJson
                    .reference(d(22), d(23), MAX_REF_BYTES)
                    .unwrap(),
            },
        ],
        None,
    );
    assert!(report
        .bind(&r, &registered_task(&p, &t).unwrap(), &t)
        .is_ok());
    t.outputs.0 = vec![out(OutputKind::Text, PayloadFormat::TextPlain); 2];
    assert_eq!(t.validate(), Err(Error::Limit));
    let mut oversized = report.clone();
    oversized.outputs.0[1] = ResultOutput {
        kind: OutputKind::Text,
        payload: PayloadFormat::TextPlain
            .reference(d(22), d(23), MAX_TEXT_RESULT_BYTES)
            .unwrap(),
    };
    assert_eq!(oversized.validate(), Err(Error::Limit));
    t.outputs.0.clear();
    assert!(t.validate().is_err());
    t.outputs.0 = vec![
        OutputSpec {
            kind: OutputKind::Text,
            format: PayloadFormat::TextPlain,
            max_bytes: 1
        };
        5
    ];
    assert!(t.validate().is_err()); // Count bound independently of aggregate.
    oversized.outputs.0 = (0..5)
        .map(|i| ResultOutput {
            kind: OutputKind::Text,
            payload: PayloadFormat::TextPlain
                .reference(d(20 + i), d(99), 1)
                .unwrap(),
        })
        .collect();
    assert!(oversized.validate().is_err());
}
