//! Synthetic exact registered preimages for contract tests only. These do not
//! attest hardware, runtime, model presence, permissions, or physical effects.
use loxi_ai_contracts as ai;
use loxi_core as c;

pub fn q(domain: &str, name: &str) -> c::QualifiedId {
    c::QualifiedId {
        domain: c::Name::new(domain).unwrap(),
        name: c::Name::new(name).unwrap(),
        version: 1,
    }
}
fn d(n: u8) -> c::Digest {
    c::Digest([n; 32])
}
pub fn registration(
    descriptor: &ai::ProfileDescriptor,
    operation: ai::Operation,
    formats: &[ai::PayloadFormat],
) -> ai::Result<ai::RegisteredProfile> {
    descriptor.validate()?;
    let mut inputs: Vec<_> = formats
        .iter()
        .map(|f| c::SchemaSpec {
            schema: f.schema(),
            definition: f.definition_digest(),
            max_bytes: ai::MAX_REF_BYTES,
        })
        .collect();
    inputs.sort_by_key(|s| s.schema.clone());
    inputs.dedup_by(|a, b| a.schema == b.schema);
    let bounds = c::ResourceBounds {
        axes: c::List(vec![
            c::AxisBounds {
                kind: c::ResourceKind::Cpu,
                unit: c::Unit::Millicores,
                min: 100,
                max: 2000,
            },
            c::AxisBounds {
                kind: c::ResourceKind::Ram,
                unit: c::Unit::Bytes,
                min: 1024,
                max: 1073741824,
            },
        ]),
    };
    let guarantees = c::List(
        [
            c::GuaranteeKind::CpuLimit,
            c::GuaranteeKind::MemoryLimit,
            c::GuaranteeKind::FsBoundary,
            c::GuaranteeKind::NetworkBoundary,
            c::GuaranteeKind::TimeLimit,
            c::GuaranteeKind::DescendantBoundary,
            c::GuaranteeKind::OriginalStop,
        ]
        .into_iter()
        .enumerate()
        .map(|(i, kind)| c::GuaranteeRef {
            kind,
            scheme: d(80 + i as u8),
        })
        .collect(),
    );
    let runtime = c::RuntimeSpec {
        runtime: q("runtime", "fixture"),
        binary: d(40),
        descriptor: d(41),
        platform: c::Name::new("fixture")?,
        arch: c::Name::new("fixture")?,
        abi: q("runtime", "abi"),
        format: c::Name::new("fixture")?,
    };
    let module = b"fixture module";
    let manifest = c::Manifest {
        module: q("ai", "module"),
        operation: operation.qualified(),
        schema: ai::ProfileDescriptor::schema(),
        main: c::ArtifactSpec {
            kind: c::ArtifactKind::Module,
            content: ai::content_digest(module),
            bytes: module.len() as u64,
            descriptor: ai::digest(descriptor)?,
            identity: q("ai", "module"),
            provenance: d(39),
        },
        entrypoint: c::Name::new("run")?,
        dependencies: c::List(vec![c::Dependency {
            artifact: c::ArtifactSpec {
                kind: c::ArtifactKind::Model,
                content: descriptor.declaration.artifact.ok_or(ai::Error::Binding)?,
                bytes: 10,
                descriptor: d(43),
                identity: q("ai", "weights"),
                provenance: d(44),
            },
            children: c::List(vec![]),
        }]),
        root_children: c::List(vec![0]),
        runtime: runtime.clone(),
        inputs: c::List(inputs),
        parameters: Some(c::SchemaSpec {
            schema: ai::TaskParameters::schema(),
            definition: ai::TaskParameters::definition_digest(),
            max_bytes: ai::MAX_TASK_PARAMETERS_BYTES as u64,
        }),
        output: c::SchemaSpec {
            schema: ai::ResultReport::schema(),
            definition: ai::ResultReport::definition_digest(),
            max_bytes: ai::MAX_FRAME_BYTES as u64,
        },
        bounds: bounds.clone(),
        permissions: c::List(vec![]),
        guarantees: guarantees.clone(),
        verification_method: q("ai", "verify"),
        verification_descriptor: d(45),
    };
    let profile = c::ProfileIdentity {
        schema: manifest.schema.clone(),
        artifact: manifest.main.content,
        descriptor: manifest.main.descriptor,
        capabilities: c::List(descriptor.capability_ids()?),
        operation: manifest.operation.clone(),
        manifest_digest: c::digest(&manifest)?,
        runtime,
        bounds,
        permissions: c::List(vec![]),
        guarantees,
    };
    let registered = ai::RegisteredProfile {
        descriptor: descriptor.clone(),
        profile,
        manifest,
    };
    registered.validate()?;
    Ok(registered)
}

pub fn llm(descriptor: &ai::ProfileDescriptor) -> ai::Result<ai::RegisteredProfile> {
    registration(descriptor, ai::Operation::Llm, &[])
}

pub fn for_task(
    descriptor: &ai::ProfileDescriptor,
    task: &ai::TaskParameters,
) -> ai::Result<ai::RegisteredProfile> {
    registration(
        descriptor,
        task.parameters.operation(),
        &task.inputs.0.iter().map(|i| i.format).collect::<Vec<_>>(),
    )
}
