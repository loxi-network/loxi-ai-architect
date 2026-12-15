// Shared native/WASM fixture. No production API or new wire format.
use loxi_ai_contracts as ai;
use loxi_core as core;

pub const POSITIVE_COUNT: usize = 13;
pub const NEGATIVE_COUNT: usize = 16;

fn golden(key: &str) -> Vec<u8> {
    let line = include_str!("v1-golden.txt")
        .lines()
        .find(|s| s.split_once(' ').is_some_and(|(k, _)| k == key))
        .expect("golden key");
    let hex = line.split_once(' ').unwrap().1;
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

pub fn positive_cases() -> [bool; POSITIVE_COUNT] {
    let profile_frame = golden("profile-frame");
    let task_frame = golden("task-frame");
    let core_profile_frame = golden("core-profile-frame");
    let requirement_frame = golden("core-requirement-frame");
    let p = ai::decode::<ai::ProfileDescriptor>(&profile_frame).unwrap();
    let t = ai::decode::<ai::TaskParameters>(&task_frame).unwrap();
    let identity = core::decode::<core::ProfileIdentity>(&core_profile_frame).unwrap();
    let manifest_frame = golden("core-manifest-frame");
    let manifest = core::decode::<core::Manifest>(&manifest_frame).unwrap();
    let registered = ai::RegisteredProfile {
        descriptor: p.clone(),
        profile: identity.clone(),
        manifest: manifest.clone(),
    };
    let requirement = core::decode::<core::Requirement>(&requirement_frame).unwrap();
    let request = core::TaskRequest {
        key: core::IdempotencyKey {
            domain: core::Name::new("ai").unwrap(),
            owner: core::Owner {
                authority: core::AuthorityId([1; 16]),
                kind: core::OwnerKind::Client,
                subject: core::OwnerId([2; 16]),
            },
            request: core::RequestId([3; 16]),
        },
        requirement: requirement.clone(),
    };
    [
        ai::encode(&p).unwrap() == profile_frame,
        ai::digest(&p).unwrap().0.as_slice() == golden("profile-descriptor-digest"),
        ai::encode(&t).unwrap() == task_frame,
        ai::digest(&t).unwrap().0.as_slice() == golden("task-content-digest"),
        core::encode(&identity).unwrap() == core_profile_frame
            && registered.identity().unwrap() == identity,
        registered.reference().unwrap().identity.0.as_slice() == golden("core-profile-reference"),
        core::encode(&requirement).unwrap() == requirement_frame,
        request.semantic_digest().unwrap().0.as_slice() == golden("core-semantic-digest"),
        ai::artifact_commitment(p.declaration.artifact.unwrap())
            .unwrap()
            .0
            .as_slice()
            == golden("artifact-commitment")
            && registered.reference().unwrap().identity.0.as_slice() != golden("legacy-profile-id"),
        ai::TaskParameters::decode_bound(&task_frame, &request, &registered).unwrap() == t,
        core::encode(&manifest).unwrap() == manifest_frame
            && identity.bind_manifest(&manifest).is_ok(),
        ai::TaskParameters::definition_digest().0.as_slice()
            == golden("parameters-definition-digest"),
        ai::ResultReport::definition_digest().0.as_slice() == golden("result-definition-digest"),
    ]
}

// Same mutation categories and assertions run on native and WASM targets,
// for both AI and Core. Each starts from its known valid golden frame.
fn negative_cases_for(
    raw: &[u8],
    version: usize,
    option: usize,
    max_bytes: usize,
    decode: impl Fn(&[u8]) -> Result<(), ai::Error>,
) -> [bool; 8] {
    assert!(decode(raw).is_ok());
    assert!(raw[option] <= 1);
    let mut header = raw.to_vec();
    header[0] ^= 0x80;
    let mut wrong_version = raw.to_vec();
    wrong_version[version] = 2;
    let mut algorithm = raw.to_vec();
    algorithm[version + 1] = 2;
    let mut tag = raw.to_vec();
    tag[version + 3] = 255;
    let mut trailing = raw.to_vec();
    trailing.push(0);
    let mut invalid_option = raw.to_vec();
    invalid_option[option] = 2;
    let mut oversized = raw.to_vec();
    oversized.resize(max_bytes + 1, 0);
    [
        decode(&header) == Err(ai::Error::Header),
        decode(&wrong_version) == Err(ai::Error::Header),
        decode(&algorithm) == Err(ai::Error::Header),
        decode(&tag) == Err(ai::Error::Type),
        decode(&trailing) == Err(ai::Error::Trailing),
        decode(&raw[..raw.len() - 1]).is_err(),
        decode(&invalid_option) == Err(ai::Error::Invalid),
        decode(&oversized) == Err(ai::Error::Limit),
    ]
}

pub fn negative_cases() -> [bool; NEGATIVE_COUNT] {
    let task = golden("task-frame");
    let req = golden("core-requirement-frame");
    // AI header+tag, then u16 length and objective; next byte is expected_result.
    let instruction_bytes = u16::from_be_bytes(task[12..14].try_into().unwrap()) as usize;
    let ai_option = 14 + instruction_bytes;
    // Core requirement's parameters Option precedes the synthetic params ID.
    let core_option = req.windows(32).position(|x| x == [0x44; 32]).unwrap() - 1;
    assert_eq!(task[ai_option], 0);
    assert_eq!(req[core_option], 1);
    let ai = negative_cases_for(&task, 8, ai_option, ai::MAX_FRAME_BYTES, |bytes| {
        ai::decode::<ai::TaskParameters>(bytes).map(|_| ())
    });
    let core = negative_cases_for(&req, 5, core_option, core::MAX_FRAME_BYTES, |bytes| {
        core::decode::<core::Requirement>(bytes).map(|_| ())
    });
    let mut result = [false; NEGATIVE_COUNT];
    result[..8].copy_from_slice(&ai);
    result[8..].copy_from_slice(&core);
    result
}
