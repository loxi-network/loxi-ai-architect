//! Domain checks composed with the generic SDK DataPlane. There is no public
//! endpoint, ticket issuer, storage implementation or publication operation.
use crate::{ai, core as c, sdk, Error, PreparedTask, PrivateTask, Result};

/// Host must hold the real serialized live-data authorization boundary
/// across the callback, including exact output index/descriptor, peer,
/// all signatures, current owner/session, hold/fence, quota and revocation.
/// See sdk::LiveDataGate. No authority is derived from request fields.
pub trait AiDataGate {
    fn with_access<R>(
        &mut self,
        task: PrivateTask<'_>,
        request: &sdk::DataRequest<'_>,
        audience: c::ServiceId,
        direction: c::DataAccess,
        output_index: Option<usize>,
        operation: impl FnOnce(sdk::LiveDataView<'_>) -> Result<R>,
    ) -> Result<R>;
}

/// Approved Grid has no live hold/data authorization boundary. This adapter
/// fails before any provider access; it is not an authorization fixture.
pub struct UnavailableAiDataGate;
impl AiDataGate for UnavailableAiDataGate {
    fn with_access<R>(
        &mut self,
        _: PrivateTask<'_>,
        _: &sdk::DataRequest<'_>,
        _: c::ServiceId,
        _: c::DataAccess,
        _: Option<usize>,
        _: impl FnOnce(sdk::LiveDataView<'_>) -> Result<R>,
    ) -> Result<R> {
        Err(Error::Unsupported)
    }
}

/// Trusted host validation inside the gate, never a worker's claim. Validate
/// actual MIME/content, resource/token/operation constraints and private data
/// including protected credentials across decoded and serialized forms.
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

struct Gate<'a, G> {
    inner: &'a mut G,
    task: &'a PreparedTask,
    index: Option<usize>,
}
impl<G: AiDataGate> sdk::LiveDataGate for Gate<'_, G> {
    fn with_access<R>(
        &mut self,
        request: &sdk::DataRequest<'_>,
        audience: c::ServiceId,
        direction: c::DataAccess,
        operation: impl FnOnce(sdk::LiveDataView<'_>) -> Result<R>,
    ) -> Result<R> {
        let mut invoked = false;
        let result = self.inner.with_access(
            self.task.private(),
            request,
            audience,
            direction,
            self.index,
            |view| {
                invoked = true;
                operation(view)
            },
        );
        if !invoked {
            return result.and(Err(Error::Unauthorized));
        }
        if direction == c::DataAccess::StageWrite {
            result.map_err(|_| Error::Uncertain)
        } else {
            result
        }
    }
}

struct Provider<'a, P, V> {
    inner: &'a mut P,
    policy: &'a mut V,
    task: &'a PreparedTask,
    index: Option<usize>,
}
impl<P: sdk::DataProvider, V: DataContentPolicy> sdk::DataProvider for Provider<'_, P, V> {
    fn read(
        &mut self,
        correlation: &c::LeaseCorrelation,
        payload: &c::PayloadRef,
        max_bytes: usize,
        deadline_ms: u64,
    ) -> Result<Vec<u8>> {
        let private = self.task.private();
        let bytes = self
            .inner
            .read(correlation, payload, max_bytes, deadline_ms)?;
        if bytes.len() > max_bytes {
            return Err(Error::Limit);
        }
        if private.request.requirement.parameters.as_ref() == Some(payload) {
            ai::TaskParameters::decode_bound(&bytes, private.request, private.profile)?;
        } else {
            if !private.request.requirement.inputs.0.contains(payload) {
                return Err(Error::Unauthorized);
            }
            ai::PayloadFormat::from_schema(&payload.schema)?.verify_bytes(payload, &bytes)?;
        }
        self.policy.input(private, payload, &bytes)?;
        Ok(bytes)
    }
    fn stage(
        &mut self,
        correlation: &c::LeaseCorrelation,
        ticket: c::TicketId,
        payload: &c::PayloadRef,
        bytes: &[u8],
        deadline_ms: u64,
    ) -> Result<()> {
        let index = self.index.ok_or(Error::Unauthorized)?;
        let private = self.task.private();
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
        self.policy.output(private, index, payload, bytes)?;
        self.inner
            .stage(correlation, ticket, payload, bytes, deadline_ms)
    }
}

pub struct AiDataPlane<G, P, V> {
    audience: c::ServiceId,
    max_bytes: usize,
    gate: G,
    provider: P,
    validation: V,
}
impl<G: AiDataGate, P: sdk::DataProvider, V: DataContentPolicy> AiDataPlane<G, P, V> {
    pub fn new(
        audience: c::ServiceId,
        max_bytes: usize,
        gate: G,
        provider: P,
        validation: V,
    ) -> Result<Self> {
        if audience.0 == [0; 16] || max_bytes == 0 || max_bytes > sdk::MAX_BUFFERED_BYTES {
            return Err(Error::Limit);
        }
        Ok(Self {
            audience,
            max_bytes,
            gate,
            provider,
            validation,
        })
    }
    fn bind(task: &PreparedTask, request: &sdk::DataRequest<'_>) -> Result<()> {
        // A historical handle does not authorize live reads or staging.
        task.require_execution()?;
        let private = task.private();
        if private.request != request.task {
            return Err(Error::Correlation);
        }
        private.parameters.bind(private.request, private.profile)?;
        Ok(())
    }
    pub fn read(&mut self, task: &PreparedTask, request: &sdk::DataRequest<'_>) -> Result<Vec<u8>> {
        Self::bind(task, request)?;
        let private = task.private();
        let p = &request.ticket.body.payload;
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
                task,
                index: None,
            },
            Provider {
                inner: &mut self.provider,
                policy: &mut self.validation,
                task,
                index: None,
            },
        )?
        .read(request)
    }
    pub fn stage(
        &mut self,
        task: &PreparedTask,
        request: &sdk::DataRequest<'_>,
        index: usize,
        bytes: &[u8],
    ) -> Result<()> {
        Self::bind(task, request)?;
        let private = task.private();
        private.parameters.validate_new_output_at(
            private.request,
            private.profile,
            index,
            &request.ticket.body.payload,
        )?;
        if bytes.len() > self.max_bytes {
            return Err(Error::Limit);
        }
        sdk::DataPlane::new(
            self.audience,
            self.max_bytes,
            Gate {
                inner: &mut self.gate,
                task,
                index: Some(index),
            },
            Provider {
                inner: &mut self.provider,
                policy: &mut self.validation,
                task,
                index: Some(index),
            },
        )?
        .stage(request, bytes)
    }
}
