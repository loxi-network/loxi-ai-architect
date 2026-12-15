#[path = "../fixtures/wasm-v1.rs"]
mod vectors;

#[test]
fn shared_native_positive_golden_vectors() {
    for (i, pass) in vectors::positive_cases().into_iter().enumerate() {
        assert!(pass, "positive fixture {i}");
    }
}

#[test]
fn shared_native_negative_canonical_vectors() {
    for (i, pass) in vectors::negative_cases().into_iter().enumerate() {
        assert!(pass, "negative fixture {i}");
    }
}
