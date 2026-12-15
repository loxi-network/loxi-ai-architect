// Independent, dependency-free fixture for selected V1 canonical encodings.
// Synthetic labels and expected legacy hashes from historical
// protocol/crates/loxi-core/fixtures/exact-profile-v1.json case fixture-base.
// This script is a test reference, not a legacy wire parser or runtime codec.
'use strict';
const assert = require('node:assert/strict');
const {createHash} = require('node:crypto');
const sha = bytes => createHash('sha256').update(bytes).digest();
const cat = (...bytes) => Buffer.concat(bytes);
const raw = text => Buffer.from(text, 'utf8');
const bytes = hex => Buffer.from(hex, 'hex');
const hex = b => b.toString('hex');
const u8 = n => Buffer.from([n]);
const u16 = n => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };
const u64 = n => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };
const text = s => cat(u16(raw(s).length), raw(s));
const opt = b => b === null ? u8(0) : cat(u8(1), b);
const list = xs => cat(u16(xs.length), ...xs);
const ai = (tag, body) => cat(raw('LOXI-AI\0\x01\x01'),u16(tag),body);
const core = (tag, body) => cat(raw('LOXI\0\x03\x01'),u16(tag),body);
const qid = (name, domain='ai') => cat(text(domain),text(name),u16(1));
const fs = require('node:fs');
const path = require('node:path');
const definition = name => sha(fs.readFileSync(path.join(__dirname,'..','schemas',name+'.txt')));
const d = n => Buffer.alloc(32,n);
const label = (domain, value, expected) => {
    const h = sha(raw(domain + '\0' + value));
    assert.equal(hex(h),expected);
    return h;
};
const legacy = (field,value,expected) =>
    label('loxi-execution-dimension-v1\0'+field,value,expected);
const selector = legacy('selector','fixture:alpha','415778f6051b6b21a90910f2a9c996becb18cb4f5a09633044615f54bde1c8c0');
const artifact = Buffer.alloc(32,0xaa);
const oldArtifact = legacy('artifact',hex(artifact),'39ffeb0fa5510bc2eb2223488db6077833a1eb0b59865ffff1670972793deb3c');
const version = legacy('version','v1','3182355adbf06ca67c18eb60098a051537e5cd209aa1066a95190c10e8c24987');
const quant = legacy('quantization','Q4_K_M','8077ce528d37b712f8e9f14599769ddf9bf28a4e465f5a1e0e183ce7ced7b575');
const runtime = legacy('runtime','ollama','8686405b232e54fa3f65537a5b67dfec7f127fbe6db49c3b5d5480c41099ea1e');
const runtimeVersion = legacy('runtime_version','0.18.1','7f7555b6db3a9e596986ce418704eece9924eb5c18dfe51cda0bc4601ed094e6');
const family = label('loxi-profile-label-v1:family','familia-ñ','8e40488c0ff36bd57b1787fa51c1184614c9f5e9f53e3f2eb9741b101546a5ed');
const name = label('loxi-profile-label-v1:name','fixture-🧪','02f01653c3cda0e5aee2c01b4f460c1fbdd14a1fc25ffb681ddec0d4bb9ff1aa');
const specializations = ['code','日本語','🧪'].map(s => sha(raw('loxi-profile-specialization-v1\0'+s))).sort(Buffer.compare);
assert.deepEqual(specializations.map(hex),[
    '2fec57a1c48f5303c19aee69fa71536bee6720adb2eca5b2c465eaf90fa78ba5',
    '8864bc150b3dea656381a3ccbd32d31b445f1732a84afb4fc83053de2723b37a',
    'e9124cd7411b882099c62e9fcc38719579853e3c5f1428588a6522e0e19d74ba'
]);
// Historical ID is independently recomputed only for this synthetic fixture.
const stable = value => Array.isArray(value) ? value.map(stable)
    : value !== null && typeof value === 'object'
        ? Object.fromEntries(Object.keys(value).sort().map(k => [k,stable(value[k])]))
        : value;
const old = {
    identity: {selector:hex(selector),artifact:hex(oldArtifact),version:hex(version),
        quantization:hex(quant),runtime:hex(runtime),runtime_version:hex(runtimeVersion),
        total_parameters:7000000000,active_parameters:3000000000,context_tokens:8192},
    family:hex(family),name:hex(name),declared_context_tokens:8192,effective_context_tokens:null,
    input_modalities:['text'],output_modalities:['text'],operations:['llm','structured_output'],
    specializations:specializations.map(hex),capabilities:{chat:true,tools:false,structured:true}
};
const oldId = sha(raw('loxi-model-profile-v1\0'+JSON.stringify(stable(old))));
assert.equal(hex(oldId),'db1fc7588035563149a2867557d8afc246978d11f48dbabd993a9fd71f94f925');

const declaration = cat(...[selector,artifact,version,quant,runtime,runtimeVersion,family,name].map(opt),
    ...[7000000000,3000000000,8192].map(n => opt(u64(n))),
    opt(list([u8(1)])),opt(list([u8(1)])),opt(list([u8(1),u8(3)])),opt(list(specializations)));
const profile = ai(2,declaration);
const profileDigest = sha(profile);
const caps = ['chat','in-text','op-llm','op-structured-output','out-text','structured'];
const moduleBytes=raw('fixture module');
const moduleDigest=sha(moduleBytes);
const schemaSpec=(name,digest,max)=>cat(qid(name),digest,u64(max));
const bounds=list([cat(u8(1),u8(1),u64(100),u64(2000)),cat(u8(2),u8(2),u64(1024),u64(1073741824))]);
const guarantees=list([1,2,3,4,5,6,7].map((kind,i)=>cat(u8(kind),d(80+i))));
const runtimeSpec=cat(qid('fixture','runtime'),d(40),d(41),text('fixture'),text('fixture'),qid('abi','runtime'),text('fixture'));
const artifactSpec=(kind,content,size,descriptor,id,provenance)=>cat(u8(kind),content,u64(size),descriptor,qid(id),provenance);
const manifest=core(54,cat(qid('module'),qid('llm'),qid('model-profile'),
    artifactSpec(1,moduleDigest,moduleBytes.length,profileDigest,'module',d(39)),text('run'),
    list([cat(artifactSpec(3,artifact,10,d(43),'weights',d(44)),list([]))]),list([u16(0)]),
    runtimeSpec,list([]),opt(schemaSpec('task-parameters',definition('task-parameters'),32768)),
    schemaSpec('task-result',definition('task-result'),65536),bounds,list([]),guarantees,qid('verify'),d(45)));
const identity = core(4,cat(qid('model-profile'),moduleDigest,profileDigest,list(caps.map(n=>qid(n))),
    qid('llm'),sha(manifest),runtimeSpec,bounds,list([]),guarantees));
const profileRef = sha(identity);
assert.notEqual(hex(profileRef),hex(oldId));

const task = ai(6,cat(text('Fixture objetiva 🧪'),opt(null),u8(1),u16(128),
    list([]),list([cat(u8(1),u8(1),u64(65536))]),list([u8(1),u8(3)])));
const taskDigest = sha(task);
const params = cat(Buffer.alloc(32,0x44),taskDigest,qid('task-parameters'),definition('task-parameters'),u64(task.length));
const required = ['chat','in-text','op-llm','out-text','structured'];
const requirement = core(16,cat(qid('llm'),qid('model-profile'),profileRef,list(required.map(n=>qid(n))),
    bounds,list([]),opt(params),opt(null),u64(1800000000000),u64(1800000010000),u8(1),u8(1),opt(null),opt(u64(5000)),u8(1)));
for(const [key, value] of Object.entries({
    'legacy-profile-id': oldId,
    'artifact-commitment':oldArtifact,
    'profile-frame':profile,
    'profile-descriptor-digest':profileDigest,
    'core-profile-frame':identity,
    'core-profile-reference':profileRef,
    'core-manifest-frame':manifest,
    'parameters-definition-digest':definition('task-parameters'),
    'result-definition-digest':definition('task-result'),
    'task-frame':task,
    'task-content-digest':taskDigest,
    'core-requirement-frame':requirement,
    'core-semantic-digest':sha(requirement),
})) console.log(key+' '+hex(value));
