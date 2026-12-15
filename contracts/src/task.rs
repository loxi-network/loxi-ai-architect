use crate::{
    codec::{enumeration, record, Field, Reader, Writer},
    content_digest, digest, encode, id, nonzero, ordered, text_valid, Capability, Digest, Error,
    List, Modality, Operation, RegisteredProfile, Result, Utf8,
};
use alloc::vec::Vec;
use loxi_core::{
    IdempotencyKey, PayloadRef, PaymentPolicy, ProfileRef, QualifiedId, TaskRequest, TerminalAck,
    TerminalState,
};

pub const MAX_REF_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_TOTAL_REF_BYTES: u64 = 1024 * 1024 * 1024;
pub const MAX_CONTEXT_BYTES: u64 = 64 * 1024;
pub const MAX_TEXT_RESULT_BYTES: u64 = 64 * 1024;
pub const MAX_TASK_PARAMETERS_BYTES: usize = 32 * 1024;

enumeration!(PayloadFormat {
    TextPlain = 1, ImagePng = 2, ImageJpeg = 3, ImageWebp = 4,
    VideoMp4 = 5, VideoWebm = 6, AudioWav = 7, AudioMpeg = 8, AudioOgg = 9,
    MeshGltfBinary = 10, MeshGltfJson = 11, FilePdf = 12, FileJson = 13,
    FileCsv = 14, VectorJson = 15, BinaryOctetStream = 16
});
impl PayloadFormat {
    pub const ALL: [Self; 16] = [
        Self::TextPlain,
        Self::ImagePng,
        Self::ImageJpeg,
        Self::ImageWebp,
        Self::VideoMp4,
        Self::VideoWebm,
        Self::AudioWav,
        Self::AudioMpeg,
        Self::AudioOgg,
        Self::MeshGltfBinary,
        Self::MeshGltfJson,
        Self::FilePdf,
        Self::FileJson,
        Self::FileCsv,
        Self::VectorJson,
        Self::BinaryOctetStream,
    ];
    pub fn modality(self) -> Modality {
        use PayloadFormat::*;
        match self {
            TextPlain => Modality::Text,
            ImagePng | ImageJpeg | ImageWebp => Modality::Image,
            VideoMp4 | VideoWebm => Modality::Video,
            AudioWav | AudioMpeg | AudioOgg => Modality::Audio,
            MeshGltfBinary | MeshGltfJson => Modality::Mesh3d,
            FilePdf | FileJson | FileCsv => Modality::File,
            VectorJson => Modality::Vector,
            BinaryOctetStream => Modality::Binary,
        }
    }
    pub fn media_type(self) -> &'static str {
        use PayloadFormat::*;
        match self {
            TextPlain => "text/plain",
            ImagePng => "image/png",
            ImageJpeg => "image/jpeg",
            ImageWebp => "image/webp",
            VideoMp4 => "video/mp4",
            VideoWebm => "video/webm",
            AudioWav => "audio/wav",
            AudioMpeg => "audio/mpeg",
            AudioOgg => "audio/ogg",
            MeshGltfBinary => "model/gltf-binary",
            MeshGltfJson => "model/gltf+json",
            FilePdf => "application/pdf",
            FileJson => "application/json",
            FileCsv => "text/csv",
            VectorJson => "application/vnd.loxi.vector+json",
            BinaryOctetStream => "application/octet-stream",
        }
    }
    pub fn schema(self) -> QualifiedId {
        use PayloadFormat::*;
        id(match self {
            TextPlain => "payload-text-plain",
            ImagePng => "payload-image-png",
            ImageJpeg => "payload-image-jpeg",
            ImageWebp => "payload-image-webp",
            VideoMp4 => "payload-video-mp4",
            VideoWebm => "payload-video-webm",
            AudioWav => "payload-audio-wav",
            AudioMpeg => "payload-audio-mpeg",
            AudioOgg => "payload-audio-ogg",
            MeshGltfBinary => "payload-mesh-gltf-binary",
            MeshGltfJson => "payload-mesh-gltf-json",
            FilePdf => "payload-file-pdf",
            FileJson => "payload-file-json",
            FileCsv => "payload-file-csv",
            VectorJson => "payload-vector-json",
            BinaryOctetStream => "payload-binary-octet-stream",
        })
    }
    pub fn from_schema(schema: &QualifiedId) -> Result<Self> {
        Self::ALL
            .into_iter()
            .find(|f| f.schema() == *schema)
            .ok_or(Error::Binding)
    }
    /// Exact registered raw-byte schema preimage. External formats require
    /// the registered domain decoder in addition to the structural checks.
    pub fn definition_bytes(self) -> Vec<u8> {
        let layout = match self {
            Self::TextPlain => "UTF-8 text, no NUL; no transcoding or normalization.",
            Self::ImagePng => "PNG datastream (ISO/IEC 15948).",
            Self::ImageJpeg => "JPEG interchange datastream (ISO/IEC 10918-1).",
            Self::ImageWebp => "WebP RIFF container with WebP image bitstream.",
            Self::VideoMp4 => "ISO base media MP4 container (ISO/IEC 14496-14).",
            Self::VideoWebm => "WebM restricted Matroska container.",
            Self::AudioWav => "RIFF WAVE container.",
            Self::AudioMpeg => "MPEG audio bitstream.",
            Self::AudioOgg => "Ogg encapsulated audio bitstream.",
            Self::MeshGltfBinary => "glTF 2.0 binary GLB container.",
            Self::MeshGltfJson => "UTF-8 glTF 2.0 JSON document.",
            Self::FilePdf => "PDF document (ISO 32000).",
            Self::FileJson => "UTF-8 JSON document (RFC 8259).",
            Self::FileCsv => "UTF-8 comma-separated records (RFC 4180).",
            Self::VectorJson => "UTF-8 JSON array of numbers.",
            Self::BinaryOctetStream => "Opaque octets.",
        };
        alloc::format!("schema ai:{}:1\ncodec raw-byte-revision-1 ({})\nlayout {}\nconstraints 1..268435456 bytes; exact SHA-256 of original bytes; registered domain validator and authorization required.\n", self.schema().name.0.0, self.media_type(), layout).into_bytes()
    }
    pub fn definition_digest(self) -> Digest {
        content_digest(&self.definition_bytes())
    }
    pub fn reference(self, opaque_id: Digest, content: Digest, bytes: u64) -> Result<PayloadRef> {
        let r = PayloadRef {
            id: opaque_id,
            content,
            schema: self.schema(),
            schema_digest: self.definition_digest(),
            bytes,
        };
        self.validate_ref(&r)?;
        Ok(r)
    }
    pub fn validate_ref(self, r: &PayloadRef) -> Result<()> {
        r.validate()?;
        if r.schema != self.schema()
            || r.schema_digest != self.definition_digest()
            || !nonzero(&r.id)
            || !nonzero(&r.content)
        {
            return Err(Error::Binding);
        }
        if !(1..=MAX_REF_BYTES).contains(&r.bytes) {
            return Err(Error::Limit);
        }
        Ok(())
    }
    /// Validates the exact bytes; MIME-specific parsing is a separate gate.
    pub fn verify_bytes(self, r: &PayloadRef, data: &[u8]) -> Result<()> {
        self.validate_ref(r)?;
        if r.bytes != data.len() as u64 || r.content != content_digest(data) {
            return Err(Error::Binding);
        }
        if self == Self::TextPlain {
            let text = core::str::from_utf8(data).map_err(|_| Error::Invalid)?;
            if text.contains('\0') {
                return Err(Error::Invalid);
            }
        }
        Ok(())
    }
}

enumeration!(InputRole { Asset = 1, Context = 2 });
record!(InputSpec, 4, { role: InputRole, format: PayloadFormat }, |v: &InputSpec| {
    if v.role == InputRole::Context && v.format != PayloadFormat::TextPlain {
        return Err(Error::Invalid);
    }
    Ok(())
});

enumeration!(OutputKind { Text = 1, Artifact = 2, Reference = 3 });
record!(OutputSpec, 5, {
    kind: OutputKind, format: PayloadFormat, max_bytes: u64
}, |v: &OutputSpec| {
    let max = if v.kind == OutputKind::Text { MAX_TEXT_RESULT_BYTES } else { MAX_REF_BYTES };
    if v.kind == OutputKind::Text && v.format != PayloadFormat::TextPlain { return Err(Error::Invalid); }
    if !(1..=max).contains(&v.max_bytes) { return Err(Error::Limit); }
    Ok(())
});

/// Closed task-operation subset. Image/video edit, embeddings, standalone
/// tool-calling and structured-output declarations have no task form in V1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Parameters {
    Llm {
        max_output_tokens: u16,
    },
    ImageGeneration {
        width: u16,
        height: u16,
        count: u8,
    },
    VideoGeneration {
        width: u16,
        height: u16,
        fps: u8,
        duration_ms: u32,
    },
    Render {
        width: u16,
        height: u16,
        frames: u16,
        fps: u8,
    },
    AudioGeneration {
        duration_ms: u32,
        sample_rate_hz: u32,
        channels: u8,
    },
    AudioTranscription {
        max_output_tokens: u16,
    },
    Compute {
        timeout_ms: u32,
        memory_mib: u16,
        cpu_threads: u8,
    },
}
impl Parameters {
    pub fn operation(self) -> Operation {
        match self {
            Self::Llm { .. } => Operation::Llm,
            Self::ImageGeneration { .. } => Operation::ImageGeneration,
            Self::VideoGeneration { .. } => Operation::VideoGeneration,
            Self::Render { .. } => Operation::Render,
            Self::AudioGeneration { .. } => Operation::AudioGeneration,
            Self::AudioTranscription { .. } => Operation::AudioTranscription,
            Self::Compute { .. } => Operation::Compute,
        }
    }
    pub fn validate(self) -> Result<()> {
        let ok = match self {
            Self::Llm { max_output_tokens } | Self::AudioTranscription { max_output_tokens } => {
                (1..=2048).contains(&max_output_tokens)
            }
            Self::ImageGeneration {
                width,
                height,
                count,
            } => {
                (64..=2048).contains(&width)
                    && (64..=2048).contains(&height)
                    && (1..=4).contains(&count)
            }
            Self::VideoGeneration {
                width,
                height,
                fps,
                duration_ms,
            } => {
                let frames = (u64::from(fps) * u64::from(duration_ms)).div_ceil(1000);
                (64..=1920).contains(&width)
                    && (64..=1920).contains(&height)
                    && (1..=60).contains(&fps)
                    && (1000..=30000).contains(&duration_ms)
                    && frames <= 900
                    && u64::from(width) * u64::from(height) * frames <= 1_000_000_000
            }
            Self::Render {
                width,
                height,
                frames,
                fps,
            } => {
                (64..=2048).contains(&width)
                    && (64..=2048).contains(&height)
                    && (1..=300).contains(&frames)
                    && (1..=60).contains(&fps)
                    && (frames > 1 || fps == 1)
                    && u64::from(width) * u64::from(height) * u64::from(frames) <= 1_000_000_000
            }
            Self::AudioGeneration {
                duration_ms,
                sample_rate_hz,
                channels,
            } => {
                (100..=120000).contains(&duration_ms)
                    && [16000, 24000, 44100, 48000].contains(&sample_rate_hz)
                    && (1..=2).contains(&channels)
            }
            Self::Compute {
                timeout_ms,
                memory_mib,
                cpu_threads,
            } => {
                (100..=120000).contains(&timeout_ms)
                    && (64..=8192).contains(&memory_mib)
                    && (1..=8).contains(&cpu_threads)
            }
        };
        if ok {
            Ok(())
        } else {
            Err(Error::Invalid)
        }
    }
    fn token_limit(self) -> Option<u16> {
        match self {
            Self::Llm { max_output_tokens } | Self::AudioTranscription { max_output_tokens } => {
                Some(max_output_tokens)
            }
            _ => None,
        }
    }
    fn prompt(self) -> bool {
        matches!(
            self,
            Self::Llm { .. }
                | Self::ImageGeneration { .. }
                | Self::VideoGeneration { .. }
                | Self::AudioGeneration { .. }
        )
    }
    fn permits_asset(self, m: Modality) -> bool {
        use Modality::*;
        match self {
            Self::Llm { .. } => matches!(m, Text | Image | Video | Audio | File),
            Self::ImageGeneration { .. } => matches!(m, Text | Image),
            Self::VideoGeneration { .. } => matches!(m, Text | Image | Video),
            Self::Render { .. } => matches!(m, Mesh3d | Image),
            Self::AudioGeneration { .. } => matches!(m, Text | Audio),
            Self::AudioTranscription { .. } => m == Audio,
            Self::Compute { .. } => true,
        }
    }
}
impl Field for Parameters {
    fn write(&self, w: &mut Writer) -> Result<()> {
        self.validate()?;
        self.operation().write(w)?;
        match *self {
            Self::Llm { max_output_tokens } | Self::AudioTranscription { max_output_tokens } => {
                max_output_tokens.write(w)
            }
            Self::ImageGeneration {
                width,
                height,
                count,
            } => {
                width.write(w)?;
                height.write(w)?;
                count.write(w)
            }
            Self::VideoGeneration {
                width,
                height,
                fps,
                duration_ms,
            } => {
                width.write(w)?;
                height.write(w)?;
                fps.write(w)?;
                duration_ms.write(w)
            }
            Self::Render {
                width,
                height,
                frames,
                fps,
            } => {
                width.write(w)?;
                height.write(w)?;
                frames.write(w)?;
                fps.write(w)
            }
            Self::AudioGeneration {
                duration_ms,
                sample_rate_hz,
                channels,
            } => {
                duration_ms.write(w)?;
                sample_rate_hz.write(w)?;
                channels.write(w)
            }
            Self::Compute {
                timeout_ms,
                memory_mib,
                cpu_threads,
            } => {
                timeout_ms.write(w)?;
                memory_mib.write(w)?;
                cpu_threads.write(w)
            }
        }
    }
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        let v = match Operation::read(r)? {
            Operation::Llm => Self::Llm {
                max_output_tokens: u16::read(r)?,
            },
            Operation::ImageGeneration => Self::ImageGeneration {
                width: u16::read(r)?,
                height: u16::read(r)?,
                count: u8::read(r)?,
            },
            Operation::VideoGeneration => Self::VideoGeneration {
                width: u16::read(r)?,
                height: u16::read(r)?,
                fps: u8::read(r)?,
                duration_ms: u32::read(r)?,
            },
            Operation::Render => Self::Render {
                width: u16::read(r)?,
                height: u16::read(r)?,
                frames: u16::read(r)?,
                fps: u8::read(r)?,
            },
            Operation::AudioGeneration => Self::AudioGeneration {
                duration_ms: u32::read(r)?,
                sample_rate_hz: u32::read(r)?,
                channels: u8::read(r)?,
            },
            Operation::AudioTranscription => Self::AudioTranscription {
                max_output_tokens: u16::read(r)?,
            },
            Operation::Compute => Self::Compute {
                timeout_ms: u32::read(r)?,
                memory_mib: u16::read(r)?,
                cpu_threads: u8::read(r)?,
            },
            _ => return Err(Error::Invalid),
        };
        v.validate()?;
        Ok(v)
    }
}

/// Bounded private instruction text; Debug deliberately omits its content.
/// Encoding still preserves exact UTF-8 and must be handled as private data.
#[derive(Clone, PartialEq, Eq)]
pub struct Instruction(Utf8<8000>);

impl Instruction {
    pub fn new(text: &str) -> Result<Self> {
        if text.len() > 8000 || !text_valid(text, 2000) {
            return Err(Error::Invalid);
        }
        Ok(Self(Utf8(text.into())))
    }
    pub fn as_str(&self) -> &str {
        &self.0 .0
    }
}

impl core::fmt::Debug for Instruction {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Instruction([private])")
    }
}

impl Field for Instruction {
    fn write(&self, w: &mut Writer) -> Result<()> {
        if !text_valid(self.as_str(), 2000) {
            return Err(Error::Invalid);
        }
        self.0.write(w)
    }
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        let text = Utf8::<8000>::read(r)?;
        if !text_valid(&text.0, 2000) {
            return Err(Error::Invalid);
        }
        Ok(Self(text))
    }
}

// Private task payload. Only explicitly selected Core input refs, aligned
// with these ordered specs, are visible to the execution adapter.
// No full conversation, implicit references, endpoint, owner or credentials.
record!(TaskParameters, 6, {
    objective: Instruction, expected_result: Option<Instruction>,
    parameters: Parameters,
    inputs: List<InputSpec, 8>, outputs: List<OutputSpec, 4>,
    required_capabilities: List<Capability, 3>
}, |v: &TaskParameters| {
    v.parameters.validate()?;
    ordered(&v.required_capabilities.0)?;
    let op = v.parameters.operation();
    if op != Operation::Llm && !v.required_capabilities.0.is_empty() { return Err(Error::Invalid); }
    for spec in &v.inputs.0 {
        spec.validate()?;
        if spec.role == InputRole::Context {
            if !v.parameters.prompt() { return Err(Error::Invalid); }
        } else if !v.parameters.permits_asset(spec.format.modality()) { return Err(Error::Invalid); }
    }
    if v.outputs.0.is_empty() { return Err(Error::Invalid); }
    let mut total = 0u64;
    let mut text_total = 0u64;
    for output in &v.outputs.0 {
        output.validate()?;
        if !op.allows_output(output.format.modality()) { return Err(Error::Invalid); }
        total = total.checked_add(output.max_bytes).ok_or(Error::Overflow)?;
        if output.kind == OutputKind::Text {
            text_total = text_total.checked_add(output.max_bytes).ok_or(Error::Overflow)?;
        }
    }
    if total > MAX_TOTAL_REF_BYTES || text_total > MAX_TEXT_RESULT_BYTES { return Err(Error::Limit); }
    let assets = || v.inputs.0.iter().filter(|s| s.role == InputRole::Asset);
    let one_text = || v.outputs.0.len() == 1 && v.outputs.0[0].kind == OutputKind::Text;
    let one = || v.outputs.0.len() == 1;
    let ok = match v.parameters {
        Parameters::Llm { .. } => one_text(),
        Parameters::ImageGeneration { count, .. } => v.outputs.0.len() == usize::from(count),
        Parameters::Render { frames, .. } => one() &&
            assets().filter(|s| s.format.modality() == Modality::Mesh3d).count() == 1 &&
            v.outputs.0[0].format.modality() == if frames == 1 { Modality::Image } else { Modality::Video },
        Parameters::AudioTranscription { .. } => one_text() && assets().count() == 1,
        Parameters::Compute { .. } => assets().count() > 0,
        _ => one(),
    };
    if ok { Ok(()) } else { Err(Error::Invalid) }
});

impl TaskParameters {
    pub fn schema() -> QualifiedId {
        id("task-parameters")
    }
    pub fn definition_bytes() -> &'static [u8] {
        include_bytes!("../schemas/task-parameters.txt")
    }
    pub fn definition_digest() -> Digest {
        content_digest(Self::definition_bytes())
    }

    pub fn reference(&self, opaque_id: Digest) -> Result<PayloadRef> {
        let data = encode(self)?;
        if data.len() > MAX_TASK_PARAMETERS_BYTES || !nonzero(&opaque_id) {
            return Err(Error::Limit);
        }
        let r = PayloadRef {
            id: opaque_id,
            content: content_digest(&data),
            schema: Self::schema(),
            schema_digest: Self::definition_digest(),
            bytes: data.len() as u64,
        };
        r.validate()?;
        Ok(r)
    }

    /// Checks the exact reference before decoding the private instruction payload.
    pub fn decode_bound(
        bytes: &[u8],
        request: &TaskRequest,
        profile: &RegisteredProfile,
    ) -> Result<Self> {
        request.validate()?;
        if bytes.len() > MAX_TASK_PARAMETERS_BYTES {
            return Err(Error::Limit);
        }
        let p = request
            .requirement
            .parameters
            .as_ref()
            .ok_or(Error::Binding)?;
        if p.schema != Self::schema()
            || p.schema_digest != Self::definition_digest()
            || p.bytes != bytes.len() as u64
            || p.content != content_digest(bytes)
        {
            return Err(Error::Binding);
        }
        let task: Self = crate::decode(bytes)?;
        task.bind(request, profile)?;
        Ok(task)
    }

    /// Capability requirements are deterministic hard AND constraints.
    /// Core owns the list, order, resources, window and execution policy.
    pub fn required_ids(&self) -> Result<List<QualifiedId, 64>> {
        self.validate()?;
        let mut ids = Vec::new();
        let op = self.parameters.operation();
        ids.push(op.capability());
        if op == Operation::Llm {
            ids.push(Capability::Chat.qualified());
        }
        if self.parameters.prompt() {
            ids.push(Modality::Text.input_capability());
        }
        for input in &self.inputs.0 {
            ids.push(input.format.modality().input_capability());
        }
        for output in &self.outputs.0 {
            ids.push(output.format.modality().output_capability());
        }
        for cap in &self.required_capabilities.0 {
            ids.push(cap.qualified());
        }
        ids.sort();
        ids.dedup();
        Ok(List(ids))
    }

    pub fn compatible(&self, profile: &RegisteredProfile) -> Result<()> {
        self.validate()?;
        let identity = profile.identity()?;
        if !self
            .required_ids()?
            .0
            .iter()
            .all(|c| identity.capabilities.0.contains(c))
            || self.parameters.token_limit().is_some_and(|n| {
                u64::from(n) > profile.descriptor.declaration.context_tokens.unwrap_or(0)
            })
        {
            return Err(Error::Binding);
        }
        Ok(())
    }

    /// Binds a task to the exact Core request, never creates an owner, grant
    /// or task ID. No compatibility result is authority or admission.
    pub fn bind(&self, request: &TaskRequest, profile: &RegisteredProfile) -> Result<()> {
        request.validate()?;
        self.compatible(profile)?;
        let req = &request.requirement;
        let params = req.parameters.as_ref().ok_or(Error::Binding)?;
        if req.profile != profile.reference()?
            || req.operation != profile.profile.operation
            || req.operation != self.parameters.operation().qualified()
            || req.required != self.required_ids()?
            || *params != self.reference(params.id)?
            || req.inputs.0.len() != self.inputs.0.len()
            || req.policy.payment != PaymentPolicy::FreeOnly
        {
            return Err(Error::Binding);
        }
        let mut total = 0u64;
        let mut context = 0u64;
        for (spec, r) in self.inputs.0.iter().zip(&req.inputs.0) {
            spec.format.validate_ref(r)?;
            if spec.role == InputRole::Context {
                context = context.checked_add(r.bytes).ok_or(Error::Overflow)?;
            }
            total = total.checked_add(r.bytes).ok_or(Error::Overflow)?;
        }
        if total > MAX_TOTAL_REF_BYTES || context > MAX_CONTEXT_BYTES {
            return Err(Error::Limit);
        }
        let m = &profile.manifest;
        if !m
            .parameters
            .as_ref()
            .ok_or(Error::Binding)?
            .permits(params)?
            || req.result_target.as_ref().is_some_and(|t| {
                t.schema != m.output.schema || t.schema_digest != m.output.definition
            })
            || m.inputs
                .0
                .iter()
                .any(|spec| !req.inputs.0.iter().any(|r| r.schema == spec.schema))
        {
            return Err(Error::Binding);
        }
        for input in &req.inputs.0 {
            let spec = m
                .inputs
                .0
                .iter()
                .find(|s| s.schema == input.schema)
                .ok_or(Error::Binding)?;
            if !spec.permits(input)? {
                return Err(Error::Binding);
            }
        }
        Ok(())
    }

    /// Structural validation only. A data gate must still authenticate the live
    /// hold/ticket, enforce aggregate quotas and validate the exact bytes.
    /// Existing input references are permitted only in a Reference result,
    /// and never authorize staging into an existing input.
    pub fn validate_new_output_at(
        &self,
        request: &TaskRequest,
        profile: &RegisteredProfile,
        index: usize,
        payload: &PayloadRef,
    ) -> Result<()> {
        self.bind(request, profile)?;
        self.validate_output_ref(request, index, payload, false)
    }

    fn validate_output_ref(
        &self,
        request: &TaskRequest,
        index: usize,
        payload: &PayloadRef,
        allow_existing_reference: bool,
    ) -> Result<()> {
        let spec = self.outputs.0.get(index).ok_or(Error::Binding)?;
        spec.format.validate_ref(payload)?;
        if payload.bytes > spec.max_bytes
            || request
                .requirement
                .parameters
                .as_ref()
                .is_some_and(|p| p.id == payload.id)
        {
            return Err(Error::Binding);
        }
        if let Some(input) = request
            .requirement
            .inputs
            .0
            .iter()
            .find(|p| p.id == payload.id)
        {
            if !allow_existing_reference || spec.kind != OutputKind::Reference || *input != *payload
            {
                return Err(Error::Binding);
            }
        }
        Ok(())
    }
}

enumeration!(ResultStatus { Completed = 1, Partial = 2, Failed = 3, Cancelled = 4, Unknown = 5 });
enumeration!(ErrorCode {
    ExecutionFailed = 1, ExecutionUnavailable = 2, Cancelled = 3, ExecutionUnknown = 4,
    ExecutionTimeout = 5, WaitTimeout = 6, WorkerLost = 7, ProfileUnavailable = 8,
    CapacityBusy = 9, OfferExpired = 10, ProfileExpired = 11, ProfileNotAuthorized = 12,
    InvalidResult = 13, DuplicateRequest = 14, ReservationLimit = 15,
    ReservationStoreUnavailable = 16, PrincipalSecretRejected = 17
});
record!(ResultOutput, 7, {
    kind: OutputKind, payload: PayloadRef
}, |v: &ResultOutput| {
    let f = PayloadFormat::from_schema(&v.payload.schema)?;
    f.validate_ref(&v.payload)?;
    if v.kind == OutputKind::Text &&
        (f != PayloadFormat::TextPlain || v.payload.bytes > MAX_TEXT_RESULT_BYTES) {
        return Err(Error::Invalid);
    }
    Ok(())
});
impl ResultOutput {
    pub fn verify_bytes(&self, data: &[u8]) -> Result<()> {
        self.validate()?;
        PayloadFormat::from_schema(&self.payload.schema)?.verify_bytes(&self.payload, data)?;
        if self.kind == OutputKind::Text
            && !text_valid(
                core::str::from_utf8(data).map_err(|_| Error::Invalid)?,
                MAX_TEXT_RESULT_BYTES as usize,
            )
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}

record!(
/// Private domain report; status is not proof of physical stop, authenticity,
/// output validity, publishing authority or a successful invocation.
ResultReport, 8, {
    key: IdempotencyKey, request_digest: Digest, profile: ProfileRef,
    operation: Operation, status: ResultStatus, outputs: List<ResultOutput, 4>,
    error: Option<ErrorCode>
}, |v: &ResultReport| {
    if v.key.domain != id("llm").domain || !nonzero(&v.request_digest) || !crate::profile::valid_profile_ref(&v.profile) {
        return Err(Error::Binding);
    }
    if !matches!(v.operation, Operation::Llm | Operation::ImageGeneration | Operation::VideoGeneration |
        Operation::Render | Operation::AudioGeneration | Operation::AudioTranscription | Operation::Compute) {
        return Err(Error::Invalid);
    }
    let success = matches!(v.status, ResultStatus::Completed | ResultStatus::Partial);
    if success {
        if v.error.is_some() || v.outputs.0.is_empty() ||
            (v.status == ResultStatus::Partial && v.operation != Operation::Llm) {
            return Err(Error::Invalid);
        }
        let mut total = 0u64;
        let mut text_total = 0u64;
        for (i, o) in v.outputs.0.iter().enumerate() {
            o.validate()?;
            if !v.operation.allows_output(PayloadFormat::from_schema(&o.payload.schema)?.modality()) ||
                v.outputs.0[..i].iter().any(|p| p.payload.id == o.payload.id) {
                return Err(Error::Binding);
            }
            total = total.checked_add(o.payload.bytes).ok_or(Error::Overflow)?;
            if o.kind == OutputKind::Text {
                text_total = text_total.checked_add(o.payload.bytes).ok_or(Error::Overflow)?;
            }
        }
        if total > MAX_TOTAL_REF_BYTES || text_total > MAX_TEXT_RESULT_BYTES { return Err(Error::Limit); }
        if matches!(v.operation, Operation::Llm | Operation::AudioTranscription)
            && (v.outputs.0.len() != 1 || v.outputs.0[0].kind != OutputKind::Text) {
            return Err(Error::Invalid);
        }
        if matches!(v.operation, Operation::VideoGeneration | Operation::Render | Operation::AudioGeneration)
            && v.outputs.0.len() != 1 { return Err(Error::Invalid); }
    } else {
        if !v.outputs.0.is_empty() { return Err(Error::Invalid); }
        let ok = match v.status {
            ResultStatus::Failed => v.error.is_some_and(|e| !matches!(e, ErrorCode::Cancelled | ErrorCode::ExecutionUnknown | ErrorCode::WorkerLost)),
            ResultStatus::Cancelled => v.error == Some(ErrorCode::Cancelled),
            ResultStatus::Unknown => matches!(v.error, Some(ErrorCode::ExecutionUnknown | ErrorCode::WorkerLost)),
            _ => false,
        };
        if !ok { return Err(Error::Invalid); }
    }
    Ok(())
});

impl ResultReport {
    pub fn schema() -> QualifiedId {
        id("task-result")
    }
    pub fn definition_bytes() -> &'static [u8] {
        include_bytes!("../schemas/task-result.txt")
    }
    pub fn definition_digest() -> Digest {
        content_digest(Self::definition_bytes())
    }

    /// Private storage reference to the complete canonical report.
    /// Its content commitment is the digest used by success ACKs.
    pub fn reference(&self, opaque_id: Digest) -> Result<PayloadRef> {
        if !nonzero(&opaque_id) {
            return Err(Error::Invalid);
        }
        let bytes = encode(self)?;
        let r = PayloadRef {
            id: opaque_id,
            content: content_digest(&bytes),
            schema: Self::schema(),
            schema_digest: Self::definition_digest(),
            bytes: bytes.len() as u64,
        };
        r.validate()?;
        Ok(r)
    }

    pub fn bind(
        &self,
        request: &TaskRequest,
        profile: &RegisteredProfile,
        task: &TaskParameters,
    ) -> Result<()> {
        self.validate()?;
        task.bind(request, profile)?;
        if self.key != request.key
            || self.request_digest != request.semantic_digest()?
            || self.profile != request.requirement.profile
            || self.operation != task.parameters.operation()
            || encode(self)?.len() as u64 > profile.manifest.output.max_bytes
        {
            return Err(Error::Binding);
        }
        if matches!(self.status, ResultStatus::Completed | ResultStatus::Partial) {
            if self.outputs.0.len() != task.outputs.0.len() {
                return Err(Error::Binding);
            }
            for (index, (o, spec)) in self.outputs.0.iter().zip(&task.outputs.0).enumerate() {
                if o.kind != spec.kind {
                    return Err(Error::Binding);
                }
                task.validate_output_ref(request, index, &o.payload, true)?;
            }
        }
        Ok(())
    }

    /// Correlates only a success/partial report to a Core ACK's opaque result
    /// commitment. The host must authenticate ACK, hold, lease and receipt,
    /// validate the referenced bytes and authorize publication separately.
    pub fn bind_success_ack(
        &self,
        ack: &TerminalAck,
        request: &TaskRequest,
        profile: &RegisteredProfile,
        task: &TaskParameters,
    ) -> Result<()> {
        self.bind(request, profile, task)?;
        ack.validate()?;
        let status = match self.status {
            ResultStatus::Completed => TerminalState::Completed,
            ResultStatus::Partial => TerminalState::Partial,
            _ => return Err(Error::Binding),
        };
        if self.key != ack.correlation.key
            || request.semantic_digest()? != ack.correlation.semantic_digest
            || request.requirement.profile != ack.correlation.profile
            || status != ack.terminal
            || ack.result != Some(digest(self)?)
        {
            return Err(Error::Binding);
        }
        Ok(())
    }
}
