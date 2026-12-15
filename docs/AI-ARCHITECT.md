# AI Architect — current consumption contract (LOXI-43)

The AI Architect specializes the generic Architect SDK with AI domain
validation. The standalone `loxi-ai-contracts` package in `contracts/` owns
AI descriptors, parameters, payload formats, result reports and their
canonical definitions. A consumer can use the generic SDK directly with
registered AI operations; neither a Principal nor a Coordinator is required.
The optional Principal makes semantic decisions. The Architect does not
rank, score, substitute, route semantically or retry an uncertain effect.
Grid owns logical reservations; Node owns physical custody and enforcement.

## Discovery and preparation

`search` and `resume` expose the scoped AI catalogue, with exact profile
identity, declared versus verified capabilities, availability observations
and evidence-based execution cohorts. Unknown availability and prices remain
unknown. A declaration or a metric does not reserve or guarantee resources.
Catalogue cursors bind the authenticated scope, registry revision, snapshot
and expiry. They are not execution permissions.

`operations` uses the SDK's exact domain, operation, profile and capability
filter. The registered operation binds its manifest and the complete set of
parameter, input and output definitions to their actual bytes and digests.
The caller explicitly selects an operation handle. `discard_operations`
releases unneeded handles. `prepare` accepts SDK `PrepareArgs`; the host must
verify the selected registration, current identity, consent, exact refs,
AI codec, content policy and resource terms before authorized data
materialization. Reference sources resolve exact bytes; field sources need
an authorized registered projection and domain materializer. The fixture
uses reference sources and does not implement a general materializer.

The SDK persists the original attempt through the host. `AiHost` supplies
authenticated private preimages; the Architect binds them to the original
request and its registration before returning a `PreparedTask`. The host
preflight is read-only; it checks actual eligibility and private data policy,
not a worker's assertion. Preparation does not admit or dispatch a task.

## Offer and execution

`offers` returns the matching generic `OfferView` handles for a prepared task.
`submit` requires the caller's explicit selected handle. A host must durably
record the exact selected offer before submission and prevent duplicate
attempts. A proposal can consume unique correlation identifiers without
reserving capacity. Admission, confirmation and dispatch are separate
authenticated operations against the original task, grant and offer, with
fresh policy checks inside each serialized effect boundary. Loss of an ACK
or authority after a possible mutation produces uncertainty; it is not a
permission to retry, substitute, release a hold or fabricate success.

The request retains its agreed start window, optional duration estimate and
optional execution cap, and continuation policy. The start window authorizes
the first effect; its expiry does not imply execution has ended. There is no
universal task duration or automatic cancellation on credential expiry. The
provider decides which tasks and duration terms it accepts. Node enforces
physical limits and proves cessation; Grid settles the original reservation.

## Historical control, status and result

The exact original `TaskRequest`, consumer route, logical owner session and
registration are historical bindings, stored through the existing host
record. Ephemeral handles are not restored or reconstructed from history.
`status`, `cancel` and `result` take the original request instead of a
prepared handle. Status and result require fresh authorization of the
original logical session; current profile eligibility and the old start
window are irrelevant to these historical reads. Cancel is a separate
explicit fresh authorization for the same owner and exact original request;
it may be authorized from a different current session. Cancel requests do
not prove cessation or release. A missing journal entry after an uncertain
attempt never authorizes resubmission.

Status reads atomic authenticated Grid state and can expose exact settlement
evidence independently of publication. Result retrieval requires original
correlation, terminal proof, original registration and preimages, exact
signed result commit and durable positive publication evidence, including
the commit, target, reference and content digests. An ACK alone cannot
prove publication. AI report and individual output bytes are validated
against the original parameter/output contract under a fresh result gate.
Missing authority, history, receipt or publication evidence fails closed;
no implicit read or new execution is authorized by possession of a digest.

## Data boundary

`AiDataPlane` composes the SDK's data request and ticket checks with domain
content validation. The actual serialized `AiDataGate` must enforce the
original wrappers, correlation, target, access, phase and fresh authority.
Read validates the exact bounded bytes before disclosure; stage validates
the exact output index and content before mutation. Omitted validation
cannot report success. Possible stage mutations with uncertain outcome
are not retried. Publishing results is a separate authorized SDK effect;
the AI data facade neither issues tickets nor publishes. The default
unavailable gate rejects access. No storage service is provided here.

## Verification scope

The integration harness drives the pinned real Grid through signed
registration, proposal, admission, confirmation, dispatch, cancellation,
atomic readback and settlement. Node evidence, identity, catalogue records,
private history and publication/data authorities are explicitly synthetic
fixtures, including in-memory host records shared by newly created consumer
sessions. The tests exercise contract behavior and negative gates, not
physical processes, real storage durability, network transport or production
authorization. A direct generic consumer test uses the same registered AI
operation without a Coordinator. The standalone contract leaf has its own
native and WASM/JS verification. Real integrations and independent
review/QA remain separate acceptance gates.
