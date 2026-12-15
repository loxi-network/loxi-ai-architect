#![no_std]
#![forbid(unsafe_code)]
//! AI domain descriptors only. Core owns generic task identity and authority.
extern crate alloc;

mod catalogue;
mod codec;
mod profile;
mod task;

pub use catalogue::*;
pub use codec::{decode, digest, encode, Canonical, MAX_FRAME_BYTES};
pub use loxi_core::{Digest, Error, List, Utf8};
pub use profile::*;
pub use task::*;

pub type Result<T> = core::result::Result<T, Error>;
pub const DOMAIN: &str = "ai";
pub const VERSION: u16 = 1;

fn id(name: &str) -> loxi_core::QualifiedId {
    loxi_core::QualifiedId {
        domain: loxi_core::Name::new(DOMAIN).expect("static domain"),
        name: loxi_core::Name::new(name).expect("static identifier"),
        version: VERSION,
    }
}

fn hash(bytes: &[u8]) -> Digest {
    use sha2::{Digest as _, Sha256};
    Digest(Sha256::digest(bytes).into())
}

fn ordered<T: Ord>(values: &[T]) -> Result<()> {
    if values.windows(2).any(|w| w[0] >= w[1]) {
        return Err(Error::Order);
    }
    Ok(())
}

fn nonzero(value: &Digest) -> bool {
    value.0 != [0; 32]
}

fn text_valid(text: &str, max_utf16: usize) -> bool {
    !text.contains('\0')
        && !text.trim_matches(js_space).is_empty()
        && text.encode_utf16().count() <= max_utf16
}

// Historical text contract used ECMAScript trim rather than Rust Unicode trim.
fn js_space(c: char) -> bool {
    matches!(c, '\u{0009}'..='\u{000d}' | '\u{0020}' | '\u{00a0}' | '\u{1680}' |
        '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}' | '\u{feff}')
}
