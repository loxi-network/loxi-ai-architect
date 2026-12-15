use crate::{
    codec::{enumeration, record},
    digest, hash, id, nonzero, ordered, Digest, Error, List, Result,
};
use alloc::vec::Vec;
use loxi_core::{ArtifactKind, Manifest, ProfileIdentity, ProfileRef, QualifiedId};
use sha2::{Digest as _, Sha256};

enumeration!(Modality {
    Text = 1, Image = 2, Video = 3, Audio = 4, File = 5,
    Mesh3d = 6, Vector = 7, Binary = 8
});
impl Modality {
    pub fn name(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Image => "image",
            Self::Video => "video",
            Self::Audio => "audio",
            Self::File => "file",
            Self::Mesh3d => "mesh3d",
            Self::Vector => "vector",
            Self::Binary => "binary",
        }
    }
    pub fn input_capability(self) -> QualifiedId {
        id(match self {
            Self::Text => "in-text",
            Self::Image => "in-image",
            Self::Video => "in-video",
            Self::Audio => "in-audio",
            Self::File => "in-file",
            Self::Mesh3d => "in-mesh3d",
            Self::Vector => "in-vector",
            Self::Binary => "in-binary",
        })
    }
    pub fn output_capability(self) -> QualifiedId {
        id(match self {
            Self::Text => "out-text",
            Self::Image => "out-image",
            Self::Video => "out-video",
            Self::Audio => "out-audio",
            Self::File => "out-file",
            Self::Mesh3d => "out-mesh3d",
            Self::Vector => "out-vector",
            Self::Binary => "out-binary",
        })
    }
}

// Vocabulary includes historical declarations for operations not yet executable.
// TaskParameters has an explicit closed subset; declaring an operation does not
// implement or authorize its execution.
enumeration!(Operation {
    Llm = 1, ToolCalling = 2, StructuredOutput = 3, ImageGeneration = 4,
    ImageEdit = 5, VideoGeneration = 6, VideoEdit = 7, Render = 8,
    AudioGeneration = 9, AudioTranscription = 10, Embeddings = 11, Compute = 12
});
impl Operation {
    pub fn qualified(self) -> QualifiedId {
        id(match self {
            Self::Llm => "llm",
            Self::ToolCalling => "tool-calling",
            Self::StructuredOutput => "structured-output",
            Self::ImageGeneration => "image-generation",
            Self::ImageEdit => "image-edit",
            Self::VideoGeneration => "video-generation",
            Self::VideoEdit => "video-edit",
            Self::Render => "render",
            Self::AudioGeneration => "audio-generation",
            Self::AudioTranscription => "audio-transcription",
            Self::Embeddings => "embeddings",
            Self::Compute => "compute",
        })
    }

    pub fn capability(self) -> QualifiedId {
        id(match self {
            Self::Llm => "op-llm",
            Self::ToolCalling => "op-tool-calling",
            Self::StructuredOutput => "op-structured-output",
            Self::ImageGeneration => "op-image-generation",
            Self::ImageEdit => "op-image-edit",
            Self::VideoGeneration => "op-video-generation",
            Self::VideoEdit => "op-video-edit",
            Self::Render => "op-render",
            Self::AudioGeneration => "op-audio-generation",
            Self::AudioTranscription => "op-audio-transcription",
            Self::Embeddings => "op-embeddings",
            Self::Compute => "op-compute",
        })
    }

    pub(crate) fn allows_output(self, modality: Modality) -> bool {
        use Modality::*;
        match self {
            Self::Llm | Self::ToolCalling | Self::StructuredOutput | Self::AudioTranscription => {
                modality == Text
            }
            Self::ImageGeneration | Self::ImageEdit => modality == Image,
            Self::VideoGeneration | Self::VideoEdit => modality == Video,
            Self::Render => matches!(modality, Image | Video),
            Self::AudioGeneration => modality == Audio,
            Self::Embeddings => modality == Vector,
            Self::Compute => matches!(modality, Binary | File | Mesh3d | Vector | Text),
        }
    }

    fn declaration_compatible(
        self,
        inputs: &[Modality],
        outputs: &[Modality],
        ops: &[Operation],
    ) -> bool {
        use Modality::*;
        let has = |m| inputs.contains(&m);
        let input = match self {
            Self::Llm | Self::ImageGeneration | Self::VideoGeneration | Self::AudioGeneration => {
                has(Text)
            }
            Self::ToolCalling | Self::StructuredOutput => has(Text) && ops.contains(&Self::Llm),
            Self::ImageEdit => has(Image),
            Self::VideoEdit => has(Video),
            Self::Render => has(Mesh3d),
            Self::AudioTranscription => has(Audio),
            Self::Embeddings => has(Text) || has(Image) || has(Audio),
            Self::Compute => !inputs.is_empty(),
        };
        input && outputs.iter().any(|m| self.allows_output(*m))
    }
}

enumeration!(Capability { Chat = 1, Tools = 2, Structured = 3 });
impl Capability {
    pub fn qualified(self) -> QualifiedId {
        id(match self {
            Self::Chat => "chat",
            Self::Tools => "tools",
            Self::Structured => "structured",
        })
    }
    fn operation(self) -> Operation {
        match self {
            Self::Chat => Operation::Llm,
            Self::Tools => Operation::ToolCalling,
            Self::Structured => Operation::StructuredOutput,
        }
    }
}

/// Stable commitments for exact labels, not proof of the label or anonymity.
/// Historical label-domain hashing is retained where the mapping is exact.
/// Artifact is different: Core requires the actual artifact content digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LabelField {
    Selector,
    Version,
    Quantization,
    Runtime,
    RuntimeVersion,
    Family,
    Name,
    Specialization,
}
impl LabelField {
    pub fn commitment(self, label: &str) -> Result<Digest> {
        if label.len() > 2048 || !crate::text_valid(label, 512) {
            return Err(Error::Invalid);
        }
        let mut h = Sha256::new();
        match self {
            Self::Family => h.update(b"loxi-profile-label-v1:family\0"),
            Self::Name => h.update(b"loxi-profile-label-v1:name\0"),
            Self::Specialization => h.update(b"loxi-profile-specialization-v1\0"),
            field => {
                h.update(b"loxi-execution-dimension-v1\0");
                h.update(match field {
                    Self::Selector => "selector",
                    Self::Version => "version",
                    Self::Quantization => "quantization",
                    Self::Runtime => "runtime",
                    Self::RuntimeVersion => "runtime_version",
                    _ => unreachable!(),
                });
                h.update([0]);
            }
        }
        h.update(label.as_bytes());
        Ok(Digest(h.finalize().into()))
    }
}

pub const MAX_DECLARED_COUNT: u64 = 9_007_199_254_740_991;

record!(
/// Each present field is a declaration; absent is unknown. A worker cannot
/// self-assert verification, observation, a measured context or a result.
/// No worker/owner identity, endpoint, credentials or raw arbitrary labels.
#[derive(Default)]
ModelDeclaration, 1, {
    selector: Option<Digest>, artifact: Option<Digest>, version: Option<Digest>,
    quantization: Option<Digest>, runtime: Option<Digest>, runtime_version: Option<Digest>,
    family: Option<Digest>, name: Option<Digest>,
    total_parameters: Option<u64>, active_parameters: Option<u64>,
    context_tokens: Option<u64>,
    input_modalities: Option<List<Modality, 8>>, output_modalities: Option<List<Modality, 8>>,
    operations: Option<List<Operation, 12>>, specializations: Option<List<Digest, 32>>,
}, |v: &ModelDeclaration| {
    if [v.selector, v.artifact, v.version, v.quantization, v.runtime, v.runtime_version, v.family, v.name]
        .iter().flatten().any(|x| !nonzero(x)) ||
        [v.total_parameters, v.active_parameters, v.context_tokens].iter().flatten()
            .any(|x| !(1..=MAX_DECLARED_COUNT).contains(x)) ||
        matches!((v.active_parameters, v.total_parameters), (Some(a), Some(t)) if a > t) {
        return Err(Error::Invalid);
    }
    if let Some(x) = &v.input_modalities { ordered(&x.0)?; }
    if let Some(x) = &v.output_modalities { ordered(&x.0)?; }
    if let Some(x) = &v.operations { ordered(&x.0)?; }
    if let Some(x) = &v.specializations {
        ordered(&x.0)?;
        if x.0.iter().any(|d| !nonzero(d)) { return Err(Error::Invalid); }
    }
    Ok(())
});

fn check_exact_lists(inputs: &[Modality], outputs: &[Modality], ops: &[Operation]) -> Result<()> {
    ordered(inputs)?;
    ordered(outputs)?;
    ordered(ops)?;
    if inputs.is_empty()
        || outputs.is_empty()
        || ops.is_empty()
        || ops
            .iter()
            .any(|op| !op.declaration_compatible(inputs, outputs, ops))
    {
        return Err(Error::Invalid);
    }
    Ok(())
}

record!(
/// Exact model declaration, not an executable Core profile. Incomplete
/// declarations remain declarations, not wildcards.
/// Counts/descriptive labels may remain unknown; unknown differs from known.
ProfileDescriptor, 2, {
    declaration: ModelDeclaration
}, |v: &ProfileDescriptor| {
    let d = &v.declaration;
    if [d.selector, d.artifact, d.version, d.quantization, d.runtime, d.runtime_version]
        .iter().any(Option::is_none)
        || d.context_tokens.is_none()
        || d.runtime == Some(LabelField::Runtime.commitment("mock")?) {
        return Err(Error::Invalid);
    }
    let i = &d.input_modalities.as_ref().ok_or(Error::Invalid)?.0;
    let o = &d.output_modalities.as_ref().ok_or(Error::Invalid)?.0;
    let ops = &d.operations.as_ref().ok_or(Error::Invalid)?.0;
    check_exact_lists(i, o, ops)
});

impl ProfileDescriptor {
    pub fn schema() -> QualifiedId {
        id("model-profile")
    }

    /// The only mapping to Core's typed capability list. No free-form
    /// capability aliases, no inference from model names or runtime.
    pub fn capability_ids(&self) -> Result<Vec<QualifiedId>> {
        self.validate()?;
        let mut ids = Vec::new();
        for op in self.operations() {
            ids.push(op.capability());
        }
        for m in self.inputs() {
            ids.push(m.input_capability());
        }
        for m in self.outputs() {
            ids.push(m.output_capability());
        }
        for c in [Capability::Chat, Capability::Tools, Capability::Structured] {
            if self.supports(c) {
                ids.push(c.qualified());
            }
        }
        ids.sort();
        Ok(ids)
    }

    pub(crate) fn operations(&self) -> &[Operation] {
        self.declaration.operations.as_ref().map_or(&[], |x| &x.0)
    }
    pub(crate) fn inputs(&self) -> &[Modality] {
        self.declaration
            .input_modalities
            .as_ref()
            .map_or(&[], |x| &x.0)
    }
    pub(crate) fn outputs(&self) -> &[Modality] {
        self.declaration
            .output_modalities
            .as_ref()
            .map_or(&[], |x| &x.0)
    }
    pub(crate) fn supports(&self, c: Capability) -> bool {
        self.operations().contains(&c.operation())
    }
}

/// Private preimages supplied by the authenticated domain registry. No
/// constructor from model labels alone: Core binds an executable module and
/// its complete manifest, not the model weights. Structural validation is
/// not verification of artifact bytes, adapter support or provider authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegisteredProfile {
    pub descriptor: ProfileDescriptor,
    pub profile: ProfileIdentity,
    pub manifest: Manifest,
}
impl RegisteredProfile {
    pub fn validate(&self) -> Result<()> {
        self.descriptor.validate()?;
        self.profile.bind_manifest(&self.manifest)?;
        let d = &self.descriptor;
        let model = d.declaration.artifact.ok_or(Error::Binding)?;
        let caps = d.capability_ids()?;
        let op = d
            .operations()
            .iter()
            .find(|op| op.qualified() == self.profile.operation)
            .ok_or(Error::Binding)?;
        if self.profile.schema != ProfileDescriptor::schema()
            || self.manifest.main.descriptor != digest(d)?
            || !self.manifest.dependencies.0.iter().any(|dep| {
                dep.artifact.kind == ArtifactKind::Model && dep.artifact.content == model
            })
            || !self.profile.capabilities.0.contains(&op.capability())
            || self
                .profile
                .capabilities
                .0
                .iter()
                .any(|cap| !caps.contains(cap))
        {
            return Err(Error::Binding);
        }
        for spec in &self.manifest.inputs.0 {
            let format = crate::PayloadFormat::from_schema(&spec.schema)?;
            if spec.definition != format.definition_digest()
                || !d.inputs().contains(&format.modality())
            {
                return Err(Error::Binding);
            }
        }
        let params = self.manifest.parameters.as_ref().ok_or(Error::Binding)?;
        if params.schema != crate::TaskParameters::schema()
            || params.definition != crate::TaskParameters::definition_digest()
            || self.manifest.output.schema != crate::ResultReport::schema()
            || self.manifest.output.definition != crate::ResultReport::definition_digest()
        {
            return Err(Error::Binding);
        }
        Ok(())
    }
    pub fn identity(&self) -> Result<ProfileIdentity> {
        self.validate()?;
        Ok(self.profile.clone())
    }
    pub fn reference(&self) -> Result<ProfileRef> {
        self.validate()?;
        self.profile.reference()
    }
}

pub(crate) fn valid_profile_ref(r: &ProfileRef) -> bool {
    r.schema == ProfileDescriptor::schema() && nonzero(&r.identity)
}

// Semantic evidence scope for cohorts only; excludes descriptive labels,
// capabilities and the full profile's operation/modality lists.
record!(ExecutionDimensions, 3, {
    selector: Digest, artifact_commitment: Digest, version: Digest, quantization: Digest,
    runtime: Digest, runtime_version: Digest, total_parameters: Option<u64>,
    active_parameters: Option<u64>, context_tokens: u64,
    operation: Operation, output: Modality
}, |v: &ExecutionDimensions| {
    if [v.selector, v.artifact_commitment, v.version, v.quantization, v.runtime, v.runtime_version].iter().any(|d| !nonzero(d))
        || v.runtime == LabelField::Runtime.commitment("mock")?
        || !v.operation.allows_output(v.output)
        || !(1..=MAX_DECLARED_COUNT).contains(&v.context_tokens)
        || [v.total_parameters, v.active_parameters].iter().flatten().any(|n| !(1..=MAX_DECLARED_COUNT).contains(n))
        || matches!((v.active_parameters, v.total_parameters), (Some(a), Some(t)) if a > t) {
        return Err(Error::Invalid);
    }
    Ok(())
});

/// Public artifact commitment is the historical hash of lowercase hex,
/// domain separated from the actual raw artifact content digest.
/// It is deliberately not interchangeable with Core ProfileIdentity.artifact.
pub fn artifact_commitment(artifact: Digest) -> Result<Digest> {
    if !nonzero(&artifact) {
        return Err(Error::Invalid);
    }
    let mut hex = [0u8; 64];
    let alphabet = b"0123456789abcdef";
    for (i, byte) in artifact.0.into_iter().enumerate() {
        hex[2 * i] = alphabet[usize::from(byte >> 4)];
        hex[2 * i + 1] = alphabet[usize::from(byte & 15)];
    }
    let mut h = Sha256::new();
    h.update(b"loxi-execution-dimension-v1\0artifact\0");
    h.update(hex);
    Ok(Digest(h.finalize().into()))
}

record!(
/// Public declaration projection; reference is a Core identity commitment.
/// Only a trusted private descriptor can establish the binding to it.
/// No raw artifact digest or raw labels cross this boundary.
PublicProfile, 16, {
    reference: ProfileRef, selector: Digest, artifact_commitment: Digest,
    version: Digest, quantization: Digest, runtime: Digest, runtime_version: Digest,
    family: Option<Digest>, name: Option<Digest>,
    total_parameters: Option<u64>, active_parameters: Option<u64>, context_tokens: u64,
    input_modalities: List<Modality, 8>, output_modalities: List<Modality, 8>,
    operations: List<Operation, 12>, specializations: Option<List<Digest, 32>>
}, |v: &PublicProfile| {
    if !valid_profile_ref(&v.reference) ||
        [v.selector, v.artifact_commitment, v.version, v.quantization, v.runtime, v.runtime_version]
            .iter().any(|d| !nonzero(d)) ||
        [v.family, v.name].iter().flatten().any(|d| !nonzero(d)) ||
        v.runtime == LabelField::Runtime.commitment("mock")? ||
        !(1..=MAX_DECLARED_COUNT).contains(&v.context_tokens) ||
        [v.total_parameters, v.active_parameters].iter().flatten().any(|n| !(1..=MAX_DECLARED_COUNT).contains(n)) ||
        matches!((v.active_parameters,v.total_parameters),(Some(a),Some(t)) if a>t) {
        return Err(Error::Invalid);
    }
    if let Some(s) = &v.specializations {
        ordered(&s.0)?;
        if s.0.iter().any(|d| !nonzero(d)) { return Err(Error::Invalid); }
    }
    check_exact_lists(&v.input_modalities.0, &v.output_modalities.0, &v.operations.0)
});

impl RegisteredProfile {
    pub fn public_projection(&self) -> Result<PublicProfile> {
        let reference = self.reference()?;
        let d = &self.descriptor.declaration;
        let result = PublicProfile {
            reference,
            selector: d.selector.ok_or(Error::Invalid)?,
            artifact_commitment: artifact_commitment(d.artifact.ok_or(Error::Invalid)?)?,
            version: d.version.ok_or(Error::Invalid)?,
            quantization: d.quantization.ok_or(Error::Invalid)?,
            runtime: d.runtime.ok_or(Error::Invalid)?,
            runtime_version: d.runtime_version.ok_or(Error::Invalid)?,
            family: d.family,
            name: d.name,
            total_parameters: d.total_parameters,
            active_parameters: d.active_parameters,
            context_tokens: d.context_tokens.ok_or(Error::Invalid)?,
            input_modalities: d.input_modalities.clone().ok_or(Error::Invalid)?,
            output_modalities: d.output_modalities.clone().ok_or(Error::Invalid)?,
            operations: d.operations.clone().ok_or(Error::Invalid)?,
            specializations: d.specializations.clone(),
        };
        result.validate()?;
        Ok(result)
    }

    pub fn execution_dimensions(
        &self,
        operation: Operation,
        output: Modality,
    ) -> Result<ExecutionDimensions> {
        self.public_projection()?
            .execution_dimensions(operation, output)
    }
}

impl PublicProfile {
    /// Recompute the entire projection from independently obtained descriptor.
    pub fn bind_descriptor(&self, descriptor: &RegisteredProfile) -> Result<()> {
        self.validate()?;
        if *self != descriptor.public_projection()? {
            return Err(Error::Binding);
        }
        Ok(())
    }

    pub(crate) fn inputs(&self) -> &[Modality] {
        &self.input_modalities.0
    }
    pub(crate) fn outputs(&self) -> &[Modality] {
        &self.output_modalities.0
    }
    pub(crate) fn operations(&self) -> &[Operation] {
        &self.operations.0
    }
    pub(crate) fn supports(&self, c: Capability) -> bool {
        self.operations().contains(&c.operation())
    }

    pub fn execution_dimensions(
        &self,
        operation: Operation,
        output: Modality,
    ) -> Result<ExecutionDimensions> {
        self.validate()?;
        if !self.operations().contains(&operation)
            || !self.outputs().contains(&output)
            || !operation.allows_output(output)
        {
            return Err(Error::Binding);
        }
        let dimensions = ExecutionDimensions {
            selector: self.selector,
            artifact_commitment: self.artifact_commitment,
            version: self.version,
            quantization: self.quantization,
            runtime: self.runtime,
            runtime_version: self.runtime_version,
            total_parameters: self.total_parameters,
            active_parameters: self.active_parameters,
            context_tokens: self.context_tokens,
            operation,
            output,
        };
        dimensions.validate()?;
        Ok(dimensions)
    }
}

/// Raw artifact bytes, not the historical hash-of-hex-label.
pub fn content_digest(bytes: &[u8]) -> Digest {
    hash(bytes)
}
