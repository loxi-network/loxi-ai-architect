// Test-only exports; the library remains no_std and contains no host ABI.
#[path = "../fixtures/wasm-v1.rs"]
mod vectors;

#[no_mangle]
pub extern "C" fn positive_fixture_count() -> u32 {
    vectors::POSITIVE_COUNT as u32
}

#[no_mangle]
pub extern "C" fn positive_fixture(index: u32) -> u32 {
    vectors::positive_cases()
        .get(index as usize)
        .copied()
        .unwrap_or(false) as u32
}

#[no_mangle]
pub extern "C" fn negative_fixture_count() -> u32 {
    vectors::NEGATIVE_COUNT as u32
}

#[no_mangle]
pub extern "C" fn negative_fixture(index: u32) -> u32 {
    vectors::negative_cases()
        .get(index as usize)
        .copied()
        .unwrap_or(false) as u32
}
