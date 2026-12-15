# AI Architect V1 — LOXI-36, subfase 2

> **Evidencia histórica LOXI-36.** El contenido siguiente documenta la implementación anterior, no la API vigente del candidato LOXI-43. Sus pines, comandos, autoridad y pruebas históricas se conservan como evidencia; no ejecutar sus recetas ni activar su contrato anterior. Para el toolchain actual usar el README y `contracts/docs/AI-CONTRACTS-V1.md`. La documentación funcional y las pruebas de integración del candidato LOXI-43 deben completarse antes del gate de revisión y merge.

## Alcance y ownership

Biblioteca nativa Rust 1.88, `loxi-ai-architect` 1.0.0. Base
`3d3efa9244b45c91f22eec45214118688f38d623`; rama
`feature/LOXI-36-ai-architect-v1`. No runtime, AI Worker, Principal/provider,
UI, HTTP público, pagos, cobros, deployment o AI Coordinator semántico (LOXI-28).
La capa de dominio no elige perfil, interpreta preferencias, rankea, sustituye,
reintenta ni crea RequestId. El Principal elige perfil y tarea. Grid elige
recursos físicos para ese perfil exacto; el SDK aprobado gobierna el flujo
genérico de autorización, reserva, dispatch, idempotencia, cancel, status y
settlement. No se duplican identidad, codec, registros de lease o journal Core;
no hay dependencias inversas ni semántica AI en Core/Grid/SDK.

| Dependencia normal Git | Rev | Tree |
|---|---|---|
| loxi-ai-contracts (loxi-ai-coordinator) | acf91c612b6b4ba071bfb318111ee86d5c82497e | a65ed872f163ab9b85f9b918c6aa59c2200f3165 |
| loxi-core | 9313bd761f96da1b609326ef77dedbc1bc24bbb5 | b1aa5a834e1fd338fe98ddc09c1f5070f3785fd0 |
| loxi-architect-sdk | 4ac65d21b5f8e06bb430722b9ce479802e6c562a | ffd203833dc0d36b55def998c0579c00c0051979 |

Grid/orchestrator es **sólo dev-dependency**: rev
`8229b6ebf03c16cf772a9a118bfb1441cda19c6f`, tree
`e3d6c61fa0929efb95431af372bafddbcf7d57d8`. ed25519-dalek y getrandom
sólo tests. Lockfile con commits/versions exactos. No cambios en los repos
aprobados ni en históricos. No parser legacy, no nuevo formato wire. Los
tipos Rust de host/adapter son locales y **no** son DTO públicos deserializables.

## Fronteras de confianza (obligatorias, no defaults permisivos)

`AiArchitect<H,T>` se construye sólo en código confiable: H implementa
`sdk::DomainAuthority` + `CatalogueHost` + `AiHost`; T implementa
`sdk::GridTransport` sobre canal autenticado y fijo. Los objetos de estos
traits no se crean a partir de datos del cliente. Credential asociado opaco,
Clone sólo para el scope temporal de una invocación, sin persistirlo en cache,
tarea, resultado o logs. El scope se elimina con guard RAII. Usar instancia
serializada (`&mut self`, Rc interno; no reentrada desde host/transport).
La vista común de registro fija dominio ai, authority y Grid y detecta
regresión de clock, watermark, generación o cambio de policy a igual
generación; error/invalidez/regresión cierra hasta watermark suficiente.
SDK repite sus comprobaciones. Estos fences locales no autentican fuente,
clock, policy ni continuidad durable entre reinicios.

- `DomainAuthority`: fuente autenticada completa de policy/perfiles, clock
  no regresivo, revocación/membership vigente, auth de credencial a Owner +
  session + expiry; firma real de grant y admisión para la propuesta exacta.
  IDs únicos por issuer durable. SDK y Grid verifican binding; Grid valida
  criptografía real. El host revalida al firmar; no firmar bytes arbitrarios.
- `CatalogueHost::scope/source`: fuente autenticada **completa y owner-scoped**.
  Scope commitment debe cambiar al cambiar cualquier autorización (incluida
  visibilidad de workers y evidencia); referencias exactas allowlisted en
  registry. Verificar autenticidad de announcement/observation, sesión,
  inventario, worker/epoch/report/connection, binding de declaraciones y
  capacidad vigente antes de devolver registros. La declaración de modelo
  sigue siendo declaración, no medición o verificación de artefacto. Fuente
  no disponible/incompleta => error, no catálogo vacío. Limitar I/O, memoria y
  duración antes de cargar, y autorización del scope a todo registro/metric
  retornado; no devolver datos de otro owner ni contar ofertas ocultas.
- `snapshot_id/seal_cursor/verify_cursor`: ID opaco único e impredecible,
  MAC/firma real de los claims completos con clave de host, seal opaco sin
  bytes de owner/session. Claims incluyen snapshot, offset, filter digest,
  page size, owner/session, scope completo y compromiso, Grid, policy digest
  y expiry. No crypto implementada ni secret por defecto; firma Ed25519 sólo
  fixture. `charge_search` aplica límites de tasa/uso owner y global antes de
  leer datos o cursor. Fuente/clock/cursor no se infieren de input.
- `AiHost::descriptor/preflight`: resolver descriptor privado exacto
  registrado y autorizado, comprobar artefacto real/adapter habilitado.
  Validate actual bytes de parámetros y refs almacenados del owner, no sólo
  aceptar hash o bytes del request; límites reales de token/context,
  MIME/dimensiones/operación, recursos mínimos y cuotas, autorización
  FreeOnly del camino de ejecución independiente de precio desconocido.
  Guard de credenciales privadas y datos sensibles antes/después de
  normalización y serialización; rechazar sin reflejar contenido. Read-only,
  sin staging, emisión de grant, reserva ni dispatch. No tokenizer,
  parser MIME ni DLP general implementado en esta biblioteca.
- `with_task_access`: gate de host **serializado y vigente en el efecto**;
  auth owner/session/consent, scope y policy/clock/revocación, grant exacto,
  refs/artefacto/adapter/cuotas, privacidad. Admit: validar admisión firmada
  y elegibilidad real de la oferta física exacta (incluido FreeOnly);
  dispatch: validar hold/fence vigente y elegibilidad efectiva del mismo
  worker sin reutilizar un hold cacheado. Grid repite binding y control
  durable. El host debe mantener la frontera a través de la operación,
  nunca invocar el callback si falta una fuente. Mutación posible + error
  => Uncertain. No reintentos en transporte/gate. Una respuesta exitosa del
  host sin invocar callback se rechaza. Status/cancel/settlement requieren
  autorización histórica del owner exacto, no perfil aún disponible.
  Antes de nueva propuesta, resolver intentos outbound inciertos de esa
  clave con evidencia autoritativa positiva; ausencia de journal no es
  prueba de ausencia de efecto. El host conserva esa continuidad durable
  entre reinicios; no se agrega un journal alternativo de tasks.
- `restore_task`: host confiable conserva el TaskRequest y bytes/descriptor
  privados exactos para consulta histórica, resueltos por owner + request ID
  autenticado; se liga nuevamente con AI contracts. No nueva base de datos
  ni acceso por ID adivinado. Si falta el store, Unsupported. Restaurar no
  ejecuta nada ni crea permiso de readmisión. El PreparedTask restaurado
  conserva su origen histórico privado e inmutable en toda copia interna.
- `AiDataGate`, `DataContentPolicy`, `ResultHost` (abajo): fronteras
  efectivas independientes de auth de catálogo y ejecución.

La biblioteca aplica defensas estructurales adicionales y revalidación
antes de cada SDK call y signing. No puede convertir un host falso/permisivo
en uno confiable; los traits son fronteras privilegiadas. Los errores son
`sdk::Error` cerrados, con Core Error tipado, no textos arbitrarios. El host
no registra ni refleja credenciales, bytes de parámetros, raw artefactos,
worker/owner/session, refs privados o tickets. No dar acceso de red directo
a estos métodos. Futuro API público debe validar tamaño/encoding y cerrar
por defecto, aplicar rate/concurrency/deadlines, autenticar antes de
deserializar datos privados, no aceptar override de host/transport/gates ni
dispatch genérico. Nada en V1 acredita seguridad de un endpoint público.

## Catálogo y métricas (src/catalogue.rs, src/metrics.rs)

`search(credential, ProfileFilter, page_size)` obtiene el scope vigente,
una sola fuente autenticada, construye proyección de todos los perfiles
autorizados antes de aplicar el filtro, usa el predicado AND del crate AI y
orden determinista por Core ProfileRef.identity. `resume` sólo cursor
autenticado ligado a snapshot inmutable, owner/session/scope/policy/expiry.
No ranking, scoring, sustitución, selección automática, grant de ejecución,
proposal ni reserva. Cache no es autorización de ejecución. Se reautentica
tras fuente/firmado y al continuar; cambio de scope/perfil autorizado o
policy y expiración exclusiva invalidan. Sin cursor para la última página.
La respuesta contiene sólo CataloguePage del contrato AI y cursor opaco;
no raw selector/artifact, worker ID, owner, topology, endpoint, credencial,
medición per-worker ni private refs. `price()` siempre None; el precio
público por oferta es null (no se implementa serializer HTTP), nunca 0/free.
Ni precio ni cohortes entran en identidad.

Registros privados: dedup de worker y declaraciones canónicas; copia
contradictoria o malformada invalida todo ese worker, mismo selector con
declaraciones distintas no se agrupa. Identity proviene de
`ProfileDescriptor::identity/reference`, exige identidad crítica completa,
Core registry exacto y match de anuncio/capacidades/observación. El
compromiso público del artefacto no es su digest real ni se transforma en
descriptor privado. Descripciones incompletas se cuentan unresolved, no
wildcard/legacy selector. Datos fuera de scope completo rechazados, no
exponer cobertura de otro usuario. Report/heartbeat/announced/observed
validan binding y expiración mínima de registry, scope, session, revocation,
report/heartbeat, 60s observado y 300s anuncio. Stale se excluye; unknown
no se convierte a idle. Por perfil los slots son lógicos, 1 o unknown por
worker conforme histórico, sumas sólo cuando todos conocidos. Los perfiles
pueden compartir worker o átomos; **no sumar slots entre perfiles**, ni
deducir capacidad física de los counts. Coverage cuenta ofertas y workers,
no slots. Grid realiza elegibilidad física actual sólo en su consulta
exacta y admisión.

Límites: 1024 workers y perfiles, 64 declaraciones por worker, 4096 raw
samples, página 1..64 entries y frame AI <=64 KiB, cache 32 snapshots /
4 por owner, 8 MiB cada uno y 32 MiB de frames agregados, cursor seal 1..1024
bytes; TTL snapshot <=30 s y mínimo de todas las entradas y auth.
El frame acotado permite páginas menores que el límite solicitado;
snapshot completo o error, sin truncamiento engañoso. Una sola llamada
sin concurrencia interna; host debe acotar carga real del source y memoria
(espacio de structs adicionales al total de frames) y proteger contra
agotamiento de recursos. Cache sólo en memoria, sin persistencia/cursor
portable entre instancias.

Métricas: source raw host autenticado y autorizado con `ExecutionSample`
ligado a Core key y dimensiones de la invocación. Host comprueba correlación
histórica, fuente real y completitud, no acepta métricas auto-certificadas
por un worker. Dedup exacto de key; contradicciones/malformed para key
identificable invalidan ese sample. Ventana <=24 h anclada a emisión,
first/last de muestras reales, no refrescar timestamps antiguos. Completed
sólo data_plane/grid_relay, no architect_terminal. Queue sobre todos,
execution/TTFT/TPS/asset sólo completed; TTFT requiere duración y no
superarla, tipo compatible mediante validación AI; asset typed por
operación/modalidad. TPS de Ollama observado (no mera declaración), decode
positivo, TTFT presente, decode <= ejecución, output tokens igual a
terminal y usage, no tool calls, sólo generación textual LLM/structured.
No metering independiente. Agregados en unidades exactas AI (ms, milli
tokens/s, bps); media no representable => omitir, y una muestra TPS
elegible no representable omite toda esa tasa (no sesgar subset).
No redondeo inventado. Ausencia de evidencia/medición => unknown. Ambigüedad
de dimensiones se detecta sobre todo el snapshot antes de filtrar/paginar;
cohortes ambiguas omitidas (todas para esa entrada según AI contracts).
Exceso de 16 cohortes se omite conservadoramente sin elegir mejores.
No atribuir a perfil completo, context efectivo, rendimiento futuro,
calidad, hardware ni ejecución comprobada. No métrica como ranking,
precio o autoridad.

## Tarea elegida y estado (src/execution.rs)

`prepare(credential, Choice{request,requirement,parameters})` recibe elección
explícita exacta. Obtiene owner real del SDK y descriptor privado de host,
verifica ref/hash/bytes de parámetros con `TaskParameters::decode_bound`,
todos los hard AND, profile exacto, input specs, operation, policy y ventana,
preflight AI con host; revalida scope después de preparar. No efecto en
Grid. PreparedTask privado e inmutable; sólo request_id, profile_ref y
semantic_digest disponibles. No owner o raw refs expuestos. La instrucción
y contexto sólo van a la frontera privada; no se genera contexto adicional.
No degradación de contrato, selección legacy ni sustitución por perfil parecido.

El handle devuelto por restore sólo admite status, cancel, settlement_status
y result con autorización vigente del owner y las correlaciones existentes.
Submit y discover_exact rechazan con Unauthorized antes de preflight, grants
o I/O con Grid, incluso si existe una entrada del journal. No se consume
Existing desde restore. Read y stage de datos vivos también rechazan el
handle histórico antes del gate o provider. Sólo prepare de una elección
explícita habilita el flujo normal, sujeto al fence de incertidumbre y
continuidad durable del host. Restore no crea ni recupera una correlación
de lease por sí mismo; settlement/result siguen requiriendo la correlación
previa del SDK. El vencimiento de la ventana original no impide la consulta
histórica si el owner sigue autorizado.

`discover_exact`: query exacta por TaskRequest al SDK/Grid después de
preflight, booleano disponibilidad observada; sólo grant scoped, read-only
sin consumir nonce ni modificar journal/hold. `submit`: una invocación
explícita, mismo TaskRequest, idempotency key y requirement digest; SDK
consulta entry, exact catalogue, proposal, firma, admit, dispatch once sólo
si NEW Held correlacionado. Wrapper revalida AI antes de grants/firmado y
cada llamada al transporte mediante gate; correlaciona grant actual. No
API alternativa de dispatch, mutación de requirement ni elección semántica.
Scope/eligibilidad cambiado antes de efecto => rechazo; después de una
posible reserva/dispatch => Unknown/Uncertain, no release/cancel/retry
implícitos. `SubmissionState` público sin LeaseCorrelation (privada).
Dispatched = enqueue confirmado, no ejecución real. Existing no vuelve a
dispatch. Conflict/Replay/Denied preservados; errores tipados SDK.

Defensa adicional local: hasta 4096 digests de keys con resultado incierto
(no journal ni sustituto de idempotencia durable). Una invocación ulterior
de esa key puede observar/consumir Existing vía SDK, pero si no hay entry
no puede proponer/admit/dispatch de nuevo; la ausencia de journal no autoriza
reintentar. Límite fail-closed, sin evicción automática ni desbloqueo de
key inferido. Continuidad tras reinicio requiere host duradero y resolución
positiva, no crear nueva instancia para eludir el fence. Nuevo RequestId
sólo elección autorizada externa; no se inventa en Architect.

`status` devuelve sólo TaskState lógico y revisión del journal correlacionado;
no equivale a parada física, publicación ni calidad. `cancel` solicita
cancelación al SDK, no evidencia de stop ni libera recursos. CancelRequest,
Unknown, timeout, late result o revocación no son pruebas de settlement.
No nuevos estados paralelos. `settlement_status` sólo con
SettlementTransport real autenticado y LeaseCorrelation previamente
obtenida de SDK: valida proof/receipt por SDK, devuelve evidence/settled_ms
y presencia de digest sin exponer worker/lease/receipt. No receipt => no
confirmación; consulta unsupported por Grid aprobado. Sin correlación
conocida (por ejemplo admit perdido/reinicio) no se inventa: Uncertain.
El host de futura integración debe custodiar correlation exacta/recibos
autenticados y recuperación autorizada mediante SDK, no inferir de status.

`result` requiere además ResultHost. SDK valida settlement correlacionado;
el resultado se lee **sólo** con digest opaco autorizado por ACK
Completed/Partial y estado lógico compatible. Gate owner/receipt vigente
suministra frame report privado + ResultContentGate; comprobar digest y
tamaño, decode AI, bind exacto de key, semantic digest, perfil, operación,
status y outputs contra task. Cada output se lee/verifica privadamente
bajo gate, content digest, tamaño, UTF-8/NUL y spec, host valida MIME,
restricciones reales, cuota, privacidad y acceso efectivo al ref. Límite
buffer 16 MiB por ref. Sólo después retornar estado y refs de resultado
autorizados; no report/key/worker/owner ni ACK crudo. No publicar storage,
generar URLs/tokens, ni fabricar resultados failed/Unknown. El gate debe
proteger también el frame serializado, no sólo bytes de output. Falta
receipt, auth, bytes, fuente o binding => no output. Approved Grid no
tiene lectura autoritativa owner-scoped de settlement; fixture de test
inyecta proof/receipt capturado real de Grid::ack, explícitamente no API.

## Data plane (src/data.rs)

`AiDataPlane<G,P,V>` envuelve `sdk::DataPlane`, no lo bypass. Sólo objeto
interno de host, audiencia fija, bounded buffer 1..16 MiB. Requiere
PreparedTask exacto, DataRequest completo del SDK (task/grant/admission/
hold/ticket), gate AI y provider confiable. Read sólo parameters o input ref
exacto; valida bytes/digest/schema y decode_bound de parámetros antes de
entregar; policy privada valida bytes dentro del gate. Stage sólo índice
output autorizado y ref exacto con `validate_new_output_at`: no sobreescribir
parámetros/inputs, formato/tamaño/spec y digest exactos, policy de contenido
antes de provider.stage. SDK valida envelope, scope, dirección, live hold,
peer, ticket y expiry, binding Core y digest de bytes. Host gate debe
autenticar firmas reales y serialize con cancel/revoke/settlement,
inventario/lease/fence vigentes, owner/session y exact output descriptor,
cuotas agregadas y dedup por ticket/lease/ref; provider debe cumplir
deadline y stage privado, no publicación ni ACK. Error posible tras stage
=> Uncertain. Read/StageWrite no derivan autoridad de campos de DataRequest.
No issuer ni storage. `UnavailableAiDataGate` falla Unsupported sin llamar
provider: Grid aprobado no expone una frontera live hold/data serializable,
ni emisión de tickets. FixtureDataGate usa firmas reales sobre hold capturado
pero estado live simulado; **no** prueba autorización viva de producción.
Sin gate real no staging/read/publicación. No método publish, no permiso
cacheado. Publicación futura requiere autorización positiva con receipt y
bytes verificados, en host que serialice el efecto real.

## Inventario histórico, correspondencia y brechas

Read-only `sdk/ai/src/{architect,model-profiles,model-metadata,offer-search,
exact-profile,execution-metrics,offer-price,async-task-service,asset-store}.mjs`,
contratos AI docs/AI-CONTRACTS-V1.md, Core, SDK y Grid aprobados y APIs reales.
No copiar rutas públicas, JWT/secret fallback, async DB histórica, asset
tokens o selector legado. LOXI6–14: declaraciones/unknown, snapshot dedup
exacto y neutral, evidencia LOXI8, precio null, filtros AND y owner cursor.
Los commitments compatibles conservan lo comprobado por AI contracts;
`lp1_` no es Core ProfileRef. La metadata incompleta permanece unresolved.
No traducción automática de labels, refs o wire legacy, ni filtro de
rendimiento/effective-context (AI contracts V1 no los permite). Scope y
cursor exigen sesión y policy vigentes, más restrictivos que cache legado
por subject. Fuente completa y firma/consent host obligatorios.
LOXI15–20: la decisión/reevaluación/trace de misión y lotes de herramientas
pertenecen al Principal/Coordinator; API aquí sólo una task exacta por
llamada, no batch semántico. Preflight antes de effects, no copiar
heurísticas, no selección/ejecución implícita, no fallback/retry. IDs
históricos async/context_refs se migran sólo resolviendo owner y contenido
autorizado a Core IDs/refs y nueva autorización; no `lt1_`/JSON equivalentes.
Instrucciones adicionales que cambian requirement no mutan lease: requerir
nuevo request autorizado en capa futura. No instruct/progress API
genérica aprobada; no simular. LOXI21–24: contrato AI para modalidades,
bounds y outputs; host requiere adapter real por operación, MIME y datos
autorizados. No fixture presentada como soporte de ejecución; no `lr1_`
ref opcional/hash legacy ni URL. Sin live-data API y recibo autoritativo,
producción no puede read/stage/publish; gate fail closed.
No se repiten suites históricas completas ni se certifican proveedores,
runtime, modelos, seguridad pública ni ejecución física.

## Pruebas reproducibles

Cache local .local/cargo-home ignorado: copiar index/cache y git db existentes
de Architect/Worker SDK y sembrar únicamente commit AI exacto desde repo
local con Git CLI `GIT_ALLOW_PROTOCOL=file`, rewrite URL acotado al proceso,
source crates.io sustituida por directorio vacío durante seed. Cargo
generate-lockfile --offline después. No cambio global, descarga ni tokens.
Desde raíz con cache disponible:

```sh
export CARGO_HOME="$PWD/.local/cargo-home" CARGO_NET_OFFLINE=true
cargo fmt --check
cargo check --offline --locked
cargo test --offline --locked
```

Tests integración local Grid real pin exacto y Architect SDK real,
registro/crypto Ed25519 sintéticos, journal de Grid en directorio temporal
ignorado, enqueue simulado (no worker). Fuentes de catálogo, autoridad
AI/preflight, reloj, result gate y live-data gate son fixtures identificadas.
Grid real prueba exact discover read-only, ausencia de efectos preauth,
admit/dispatch/idempotencia, competencia por recurso común, cancel/Unknown,
admit/dispatch perdido y denegación post-hold, ACK correlacionado y receipt
real capturado. Tests catálogo: neutralidad, filtro AND, scope/cursor
falsificado/expiry, dedup contradictorio, unknown, solapamiento y ambigüedad
antes de filtro, cohortes recientes con provenance raw y no secretos/IDs.
Tests AI data: gate unavailable, firmas inválidas, alias input, refs y
tamaño/digest/índice exactos, policy denegada antes de staging, expiry,
controles positivos bajo fixture. Tests result: receipt inexistente/
incorrecto, owner/gate denegado, bind y verificación de content.
Regresión P1 restore (subfase 2 R2): store histórico owner-bound de
una elección exacta sin outbound previo ni journal entry. Antes del fix,
restored_history_without_entry_cannot_submit obtenía Dispatched, un grant,
un enqueue y journal modificado (sesión 84785, exit 101). Con la corrección:
Unauthorized, cero grants/enqueues y journal idéntico (15898, exit 0).
Cobertura adicional: entry existente, restore repetido, owner ajeno y
credencial vencida, status/cancel con ventana de tarea vencida, settlement
y result con ACK real y lectura fixture, read/stage históricos denegados,
prepare explícito legítimo y fence de incertidumbre intacto.
El store de prueba es una fixture, no una implementación durable.
No afirmación de ejecución distribuida física.

## Gates siguientes

Faltan en integración futura: implementación host segura y durable de
registro/scope/crypto/cursor/rate/actual artefactos, export de snapshot
autenticado Grid completo con scope y raw metrics ledger, catálogo
privado de adapters/eligibilidad FreeOnly; continuidad durable de
intent/privadas/correlation; live-data/hold/tickets y settlement
owner-scoped en infraestructura aprobada, custodiar receipt real y
publicación autorizada, actual media/token/quotas/guard privacidad.
Si faltan, host debe retornar Unsupported/Unavailable (no reemplazo
por fixture). AI Worker/runtime y Coordinator LOXI28 quedan fuera.
