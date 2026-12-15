//! AI-only closed frames. Core records embedded as complete Core frames.
use crate::{hash, Digest, Error, List, Result, Utf8};
use alloc::{string::String, vec::Vec};

pub const MAX_FRAME_BYTES: usize = 64 * 1024;
const HEADER: &[u8] = b"LOXI-AI\0\x01\x01";

pub(crate) struct Writer(Vec<u8>);
impl Writer {
    fn put(&mut self, bytes: &[u8]) -> Result<()> {
        if self
            .0
            .len()
            .checked_add(bytes.len())
            .ok_or(Error::Overflow)?
            > MAX_FRAME_BYTES
        {
            return Err(Error::Limit);
        }
        self.0.extend_from_slice(bytes);
        Ok(())
    }
}

pub(crate) struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.0.len() {
            return Err(Error::Truncated);
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }
}

pub(crate) trait Field: Sized {
    fn write(&self, w: &mut Writer) -> Result<()>;
    fn read(r: &mut Reader<'_>) -> Result<Self>;
}

#[allow(private_bounds)]
pub trait Canonical: Field {
    const TAG: u16;
}

pub fn encode<T: Canonical>(value: &T) -> Result<Vec<u8>> {
    let mut w = Writer(Vec::new());
    w.put(HEADER)?;
    T::TAG.write(&mut w)?;
    value.write(&mut w)?;
    Ok(w.0)
}

pub fn decode<T: Canonical>(bytes: &[u8]) -> Result<T> {
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(Error::Limit);
    }
    let mut r = Reader(bytes);
    if r.take(HEADER.len())? != HEADER {
        return Err(Error::Header);
    }
    if u16::read(&mut r)? != T::TAG {
        return Err(Error::Type);
    }
    let value = T::read(&mut r)?;
    if !r.0.is_empty() {
        return Err(Error::Trailing);
    }
    Ok(value)
}

pub fn digest<T: Canonical>(value: &T) -> Result<Digest> {
    Ok(hash(&encode(value)?))
}

macro_rules! integer {
    ($($t:ty),+) => {$(
        impl Field for $t {
            fn write(&self, w: &mut Writer) -> Result<()> { w.put(&self.to_be_bytes()) }
            fn read(r: &mut Reader<'_>) -> Result<Self> {
                Ok(Self::from_be_bytes(r.take(core::mem::size_of::<Self>())?.try_into().map_err(|_| Error::Truncated)?))
            }
        }
    )+};
}
integer!(u8, u16, u32, u64);

impl Field for Digest {
    fn write(&self, w: &mut Writer) -> Result<()> {
        w.put(&self.0)
    }
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self(r.take(32)?.try_into().map_err(|_| Error::Truncated)?))
    }
}
impl<T: Field> Field for Option<T> {
    fn write(&self, w: &mut Writer) -> Result<()> {
        match self {
            None => 0u8.write(w),
            Some(v) => {
                1u8.write(w)?;
                v.write(w)
            }
        }
    }
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        match u8::read(r)? {
            0 => Ok(None),
            1 => Ok(Some(T::read(r)?)),
            _ => Err(Error::Invalid),
        }
    }
}
impl<T: Field, const N: usize> Field for List<T, N> {
    fn write(&self, w: &mut Writer) -> Result<()> {
        if self.0.len() > N {
            return Err(Error::Limit);
        }
        u16::try_from(self.0.len())
            .map_err(|_| Error::Limit)?
            .write(w)?;
        for item in &self.0 {
            item.write(w)?;
        }
        Ok(())
    }
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        let n = u16::read(r)? as usize;
        if n > N || n > r.0.len() {
            return Err(Error::Limit);
        }
        let mut items = Vec::new();
        for _ in 0..n {
            items.push(T::read(r)?);
        }
        Ok(Self(items))
    }
}
impl<const N: usize> Field for Utf8<N> {
    fn write(&self, w: &mut Writer) -> Result<()> {
        if self.0.len() > N {
            return Err(Error::Limit);
        }
        u16::try_from(self.0.len())
            .map_err(|_| Error::Limit)?
            .write(w)?;
        w.put(self.0.as_bytes())
    }
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        let n = u16::read(r)? as usize;
        if n > N {
            return Err(Error::Limit);
        }
        Ok(Self(String::from(
            core::str::from_utf8(r.take(n)?).map_err(|_| Error::Invalid)?,
        )))
    }
}

// Keep the approved Core codec and validation authoritative for generic records.
macro_rules! core_frame {
    ($($t:ty),+) => {$(
        impl Field for $t {
            fn write(&self, w: &mut Writer) -> Result<()> {
                let bytes = loxi_core::encode(self)?;
                u16::try_from(bytes.len()).map_err(|_| Error::Limit)?.write(w)?;
                w.put(&bytes)
            }
            fn read(r: &mut Reader<'_>) -> Result<Self> {
                let n = u16::read(r)? as usize;
                loxi_core::decode(r.take(n)?)
            }
        }
    )+};
}
core_frame!(
    loxi_core::ProfileRef,
    loxi_core::PayloadRef,
    loxi_core::Validity,
    loxi_core::IdempotencyKey
);

macro_rules! enumeration {
    ($name:ident { $($variant:ident = $n:literal),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
        pub enum $name { $($variant),+ }
        impl $crate::codec::Field for $name {
            fn write(&self, w: &mut $crate::codec::Writer) -> $crate::Result<()> {
                let code: u8 = match self { $(Self::$variant => $n),+ };
                code.write(w)
            }
            fn read(r: &mut $crate::codec::Reader<'_>) -> $crate::Result<Self> {
                match u8::read(r)? { $($n => Ok(Self::$variant),)+ _ => Err($crate::Error::Invalid) }
            }
        }
    };
}
macro_rules! record {
    ($(#[$attr:meta])* $name:ident, $tag:expr, {$($field:ident: $ty:ty),+ $(,)?}, $check:expr) => {
        $(#[$attr])*
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub struct $name { $(pub $field: $ty),+ }
        impl $name {
            pub fn validate(&self) -> $crate::Result<()> { $crate::encode(self).map(|_| ()) }
        }
        impl $crate::codec::Field for $name {
            fn write(&self, w: &mut $crate::codec::Writer) -> $crate::Result<()> {
                ($check)(self)?;
                $(self.$field.write(w)?;)+
                Ok(())
            }
            fn read(r: &mut $crate::codec::Reader<'_>) -> $crate::Result<Self> {
                let v = Self { $($field: <$ty>::read(r)?),+ };
                ($check)(&v)?;
                Ok(v)
            }
        }
        impl $crate::codec::Canonical for $name { const TAG: u16 = $tag; }
    };
}
pub(crate) use {enumeration, record};
