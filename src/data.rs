//! Domain checks composed with the generic SDK DataPlane. There is no public
//! endpoint, ticket issuer, storage implementation or publication operation.
use crate::{ai, core as c, sdk, Error, PreparedTask, PrivateTask, Result};

/// Trusted adapter to the actual serialized data operation. No separate
/// provider or reusable permit: authorization, bounded access and domain
/// validation must occur inside the real Grid/Node/storage boundary.
/// Read must validate the exact bytes before disclosure; stage must run
/// validation before any mutation. Missing authority must fail closed.
pub trait AiDataGate {
    fn read_checked(
        &mut self,
        task: PrivateTask<'_>,
        request: &sdk::DataRequest<'_>,
        ticket: &c::SignedDataTicket,
        max_bytes: usize,
        validate: impl FnOnce(&[u8]) -> Result<()>,
    ) -> Result<Vec<u8>>;
    fn stage_checked(
        &mut self,
        task: PrivateTask<'_>,
        request: &sdk::DataRequest<'_>,
        ticket: &c::SignedDataTicket,
        index: usize,
        bytes: &[u8],
        validate: impl FnOnce() -> Result<()>,
    ) -> Result<()>;
}

/// Missing real data integration is not an authorization fixture.
pub struct UnavailableAiDataGate;
impl AiDataGate for UnavailableAiDataGate {
    fn read_checked(
        &mut self,
        _: PrivateTask<'_>,
        _: &sdk::DataRequest<'_>,
        _: &c::SignedDataTicket,
        _: usize,
        _: impl FnOnce(&[u8]) -> Result<()>,
    ) -> Result<Vec<u8>> {
        Err(Error::Unsupported)
    }
    fn stage_checked(
        &mut self,
        _: PrivateTask<'_>,
        _: &sdk::DataRequest<'_>,
        _: &c::SignedDataTicket,
        _: usize,
        _: &[u8],
        _: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        Err(Error::Unsupported)
    }
}

/// Trusted domain validation inside the gate, never a worker's claim.
/// Validate actual content/MIME, resource/token/operation constraints and
/// protected credentials across decoded and serialized forms.
pub trait DataContentPolicy {
    fn input(&mut self, task: PrivateTask<'_>, payload: &c::PayloadRef, bytes: &[u8])
        -> Result<()>;
    fn output(
        &mut self,
        task: PrivateTask<'_>,
        index: usize,
        payload: &c::PayloadRef,
        bytes: &[u8],
    ) -> Result<()>;
}

struct Gate<'a, G, V> {
    inner: &'a mut G,
    policy: &'a mut V,
    task: &'a PreparedTask,
    index: Option<usize>,
}
impl<G: AiDataGate, V: DataContentPolicy> sdk::LiveDataGate for Gate<'_, G, V> {
    fn issue(
        &mut self,
        _: &sdk::DataRequest<'_>,
        _: &c::SignedDataTicket,
    ) -> Result<c::SignedDataTicket> {
        Err(Error::Unsupported)
    }

    fn read(
        &mut self,
        request: &sdk::DataRequest<'_>,
        ticket: &c::SignedDataTicket,
        max_bytes: usize,
    ) -> Result<Vec<u8>> {
        let task = self.task;
        let policy = &mut self.policy;
        let payload = &ticket.body.payload;
        let mut validated = false;
        let result = self
            .inner
            .read_checked(task.private(), request, ticket, max_bytes, |bytes| {
                if bytes.len() > max_bytes || bytes.len() as u64 != payload.bytes {
                    return Err(Error::Limit);
                }
                if ai::content_digest(bytes) != payload.content {
                    return Err(Error::Correlation);
                }
                let private = task.private();
                if private.request.requirement.parameters.as_ref() == Some(payload) {
                    ai::TaskParameters::decode_bound(bytes, private.request, private.profile)?;
                } else {
                    if !private.request.requirement.inputs.0.contains(payload) {
                        return Err(Error::Unauthorized);
                    }
                    ai::PayloadFormat::from_schema(&payload.schema)?
                        .verify_bytes(payload, bytes)?;
                }
                policy.input(private, payload, bytes)?;
                validated = true;
                Ok(())
            });
        // A callback omitted or rejected by policy cannot disclose data.
        // SDK checks the returned bytes again against the original ticket.
        if !validated {
            return result.and(Err(Error::Unauthorized));
        }
        result
    }

    fn stage(
        &mut self,
        request: &sdk::DataRequest<'_>,
        ticket: &c::SignedDataTicket,
        bytes: &[u8],
    ) -> Result<()> {
        let task = self.task;
        let policy = &mut self.policy;
        let index = self.index.ok_or(Error::Unauthorized)?;
        let payload = &ticket.body.payload;
        let mut validated = false;
        let result =
            self.inner
                .stage_checked(task.private(), request, ticket, index, bytes, || {
                    let private = task.private();
                    private.parameters.validate_new_output_at(
                        private.request,
                        private.profile,
                        index,
                        payload,
                    )?;
                    let spec = &private.parameters.outputs.0[index];
                    ai::ResultOutput {
                        kind: spec.kind,
                        payload: payload.clone(),
                    }
                    .verify_bytes(bytes)?;
                    policy.output(private, index, payload, bytes)?;
                    validated = true;
                    Ok(())
                });
        // Missing validation on reported success or a possible post-effect
        // error is uncertainty, never proof of no effect or a retry permit.
        match result {
            Ok(()) if validated => Ok(()),
            Ok(()) => Err(Error::Uncertain),
            Err(_) if validated => Err(Error::Uncertain),
            Err(e) => Err(e),
        }
    }

    fn publish(&mut self, _: &sdk::DataRequest<'_>, _: &c::SignedResultCommit) -> Result<()> {
        // This AI-domain facade only reads/stages. Publication is the SDK's
        // separate, authorized effect, not implicit in an output stage.
        Err(Error::Unsupported)
    }
}

pub struct AiDataPlane<G, V> {
    audience: c::ServiceId,
    max_bytes: usize,
    gate: G,
    validation: V,
}
impl<G: AiDataGate, V: DataContentPolicy> AiDataPlane<G, V> {
    pub fn new(audience: c::ServiceId, max_bytes: usize, gate: G, validation: V) -> Result<Self> {
        if audience.0 == [0; 16] || max_bytes == 0 || max_bytes > sdk::MAX_BUFFERED_BYTES {
            return Err(Error::Limit);
        }
        Ok(Self {
            audience,
            max_bytes,
            gate,
            validation,
        })
    }

    fn bind(task: &PreparedTask, request: &sdk::DataRequest<'_>) -> Result<()> {
        // Only the live preparation path constructs PreparedTask. It is
        // still not a data permit; the original signed request and the
        // real live data gate authorize each effect independently.
        let private = task.private();
        if private.request != request.task {
            return Err(Error::Correlation);
        }
        private.parameters.bind(private.request, private.profile)?;
        Ok(())
    }

    pub fn read(
        &mut self,
        task: &PreparedTask,
        request: &sdk::DataRequest<'_>,
        ticket: &c::SignedDataTicket,
    ) -> Result<Vec<u8>> {
        Self::bind(task, request)?;
        let private = task.private();
        let p = &ticket.body.payload;
        if private.request.requirement.parameters.as_ref() != Some(p)
            && !private.request.requirement.inputs.0.contains(p)
        {
            return Err(Error::Unauthorized);
        }
        sdk::DataPlane::new(
            self.audience,
            self.max_bytes,
            Gate {
                inner: &mut self.gate,
                policy: &mut self.validation,
                task,
                index: None,
            },
        )?
        .read(request, ticket)
    }

    pub fn stage(
        &mut self,
        task: &PreparedTask,
        request: &sdk::DataRequest<'_>,
        ticket: &c::SignedDataTicket,
        index: usize,
        bytes: &[u8],
    ) -> Result<()> {
        Self::bind(task, request)?;
        let private = task.private();
        private.parameters.validate_new_output_at(
            private.request,
            private.profile,
            index,
            &ticket.body.payload,
        )?;
        if bytes.len() > self.max_bytes {
            return Err(Error::Limit);
        }
        sdk::DataPlane::new(
            self.audience,
            self.max_bytes,
            Gate {
                inner: &mut self.gate,
                policy: &mut self.validation,
                task,
                index: Some(index),
            },
        )?
        .stage(request, ticket, bytes)
    }
}
