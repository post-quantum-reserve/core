//! The body encoding (brief §4): protobuf's wire format, limited to varints
//! and length-delimited fields.

use alloc::vec::Vec;

/// Why a message body from the device was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyError {
    /// The body or a value ends early.
    Truncated,
    /// A varint over 64 bits or longer than needed.
    Varint,
    /// Field number 0, or above protobuf's largest (2^29 - 1).
    FieldNumber,
    /// A wire type other than 0 and 2, or not the one this field has.
    WireType,
    /// A field that may appear once appears again.
    Repeated(u32),
    /// A field this message must have is missing.
    Missing(u32),
    /// A value outside its field's range.
    Range(u32),
}

const MAX_FIELD: u64 = (1 << 29) - 1;

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push(v as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// Writes a body. Every field is written, whatever its value. Callers write
/// fields in ascending order; the tests hold every message to its bytes.
#[derive(Default)]
pub(crate) struct Writer {
    out: Vec<u8>,
}

impl Writer {
    fn key(&mut self, field: u32, wire: u64) {
        put_varint(&mut self.out, u64::from(field) << 3 | wire);
    }

    pub fn int(mut self, field: u32, v: u64) -> Writer {
        self.key(field, 0);
        put_varint(&mut self.out, v);
        self
    }

    pub fn flag(self, field: u32, v: bool) -> Writer {
        self.int(field, u64::from(v))
    }

    pub fn bytes(mut self, field: u32, v: &[u8]) -> Writer {
        self.key(field, 2);
        put_varint(&mut self.out, v.len() as u64);
        self.out.extend_from_slice(v);
        self
    }

    pub fn path(self, field: u32, path: &[u32]) -> Writer {
        path.iter().fold(self, |w, s| w.int(field, u64::from(*s)))
    }

    pub fn done(self) -> Vec<u8> {
        self.out
    }
}

#[derive(Clone, Copy)]
enum Value<'a> {
    Int(u64),
    Bytes(&'a [u8]),
}

/// A body split into its fields. The whole body is checked here, including
/// fields the brief does not list; the getters check the ones it does.
pub(crate) struct Fields<'a>(Vec<(u32, Value<'a>)>);

fn take_varint(b: &mut &[u8]) -> Result<u64, BodyError> {
    let mut v = 0u64;
    for i in 0..10 {
        let (&c, rest) = b.split_first().ok_or(BodyError::Truncated)?;
        *b = rest;
        let bits = u64::from(c & 0x7f);
        // The tenth byte holds only bit 63.
        if i == 9 && c > 1 {
            return Err(BodyError::Varint);
        }
        v |= bits << (7 * i);
        if c < 0x80 {
            // A last byte of zero added nothing, unless it is the only byte.
            return if c == 0 && i > 0 {
                Err(BodyError::Varint)
            } else {
                Ok(v)
            };
        }
    }
    Err(BodyError::Varint)
}

impl<'a> Fields<'a> {
    pub fn parse(mut b: &'a [u8]) -> Result<Fields<'a>, BodyError> {
        let mut out = Vec::new();
        while !b.is_empty() {
            let key = take_varint(&mut b)?;
            let field = key >> 3;
            if field == 0 || field > MAX_FIELD {
                return Err(BodyError::FieldNumber);
            }
            let value = match key & 7 {
                0 => Value::Int(take_varint(&mut b)?),
                2 => {
                    let n = take_varint(&mut b)?;
                    if n > b.len() as u64 {
                        return Err(BodyError::Truncated);
                    }
                    let (v, rest) = b.split_at(n as usize);
                    b = rest;
                    Value::Bytes(v)
                }
                _ => return Err(BodyError::WireType),
            };
            out.push((field as u32, value));
        }
        Ok(Fields(out))
    }

    fn all(&self, field: u32) -> impl Iterator<Item = Value<'a>> + '_ {
        self.0.iter().filter(move |f| f.0 == field).map(|f| f.1)
    }

    fn one(&self, field: u32) -> Result<Option<Value<'a>>, BodyError> {
        let mut it = self.all(field);
        let v = it.next();
        match it.next() {
            Some(_) => Err(BodyError::Repeated(field)),
            None => Ok(v),
        }
    }

    /// An integer. Only amounts may pass 32 bits (§5), and the device sends none.
    pub fn int(&self, field: u32) -> Result<Option<u32>, BodyError> {
        self.one(field)?.map(|v| small(field, v)).transpose()
    }

    pub fn flag(&self, field: u32) -> Result<Option<bool>, BodyError> {
        match self.int(field)? {
            None => Ok(None),
            Some(0) => Ok(Some(false)),
            Some(1) => Ok(Some(true)),
            Some(_) => Err(BodyError::Range(field)),
        }
    }

    pub fn bytes(&self, field: u32) -> Result<Option<&'a [u8]>, BodyError> {
        match self.one(field)? {
            None => Ok(None),
            Some(Value::Bytes(v)) => Ok(Some(v)),
            Some(Value::Int(_)) => Err(BodyError::WireType),
        }
    }

    pub fn fixed<const N: usize>(&self, field: u32) -> Result<Option<[u8; N]>, BodyError> {
        self.bytes(field)?
            .map(|v| v.try_into().map_err(|_| BodyError::Range(field)))
            .transpose()
    }

    /// Every value of a repeated integer field.
    pub fn ints(&self, field: u32) -> Result<Vec<u32>, BodyError> {
        self.all(field).map(|v| small(field, v)).collect()
    }
}

fn small(field: u32, v: Value) -> Result<u32, BodyError> {
    match v {
        Value::Int(v) => u32::try_from(v).map_err(|_| BodyError::Range(field)),
        Value::Bytes(_) => Err(BodyError::WireType),
    }
}

/// The value of a field that must be there.
pub(crate) fn need<T>(field: u32, v: Option<T>) -> Result<T, BodyError> {
    v.ok_or(BodyError::Missing(field))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn err(b: &[u8]) -> BodyError {
        Fields::parse(b).err().expect("refused")
    }

    /// Bytes worked out by hand from the protobuf wire format.
    #[test]
    fn writes_by_hand() {
        let w = Writer::default()
            .path(1, &[0x8000_0054, 0])
            .bytes(2, b"")
            .flag(3, false)
            .int(16, 300)
            .done();
        assert_eq!(
            w,
            [
                0x08, 0xd4, 0x80, 0x80, 0x80, 0x08, // 1: 2^31 + 84
                0x08, 0x00, // 1: 0
                0x12, 0x00, // 2: empty
                0x18, 0x00, // 3: false
                0x80, 0x01, 0xac, 0x02, // 16: 300
            ]
        );
    }

    #[test]
    fn reads_values_and_skips_unlisted_fields() {
        let f = Fields::parse(&[0x08, 0x05, 0x12, 0x01, 0xff, 0x08, 0x06, 0x18, 0x01]).unwrap();
        assert_eq!(f.ints(1).unwrap(), [5, 6]);
        assert_eq!(f.int(1), Err(BodyError::Repeated(1)));
        assert_eq!(f.bytes(2), Ok(Some(&[0xff][..])));
        assert_eq!(f.fixed::<1>(2), Ok(Some([0xff])));
        assert_eq!(f.fixed::<2>(2), Err(BodyError::Range(2)));
        assert_eq!(f.flag(3), Ok(Some(true)));
        assert_eq!(f.int(4), Ok(None));
        assert_eq!(f.int(2), Err(BodyError::WireType));
        assert_eq!(f.bytes(3), Err(BodyError::WireType));
        assert_eq!(f.ints(2), Err(BodyError::WireType));
        let f = Fields::parse(&[0x08, 0x02, 0x10, 0x80, 0x80, 0x80, 0x80, 0x10]).unwrap();
        assert_eq!(f.flag(1), Err(BodyError::Range(1)));
        assert_eq!(f.int(2), Err(BodyError::Range(2))); // 2^32
        assert_eq!(f.ints(2), Err(BodyError::Range(2)));
        let f = Fields::parse(&[0x10, 0xff, 0xff, 0xff, 0xff, 0x0f]).unwrap();
        assert_eq!(f.int(2), Ok(Some(u32::MAX)));
        assert_eq!(need(9, f.int(9).unwrap()), Err(BodyError::Missing(9)));
    }

    #[test]
    fn refuses_malformed_bodies() {
        assert_eq!(err(&[0x08]), BodyError::Truncated);
        assert_eq!(err(&[0x08, 0x80]), BodyError::Truncated);
        assert_eq!(err(&[0x12, 0x02, 0x00]), BodyError::Truncated);
        assert_eq!(err(&[0x00, 0x00]), BodyError::FieldNumber);
        // The largest field number, 2^29 - 1, and one above it.
        assert!(Fields::parse(&[0xf8, 0xff, 0xff, 0xff, 0x0f, 0]).is_ok());
        assert_eq!(
            err(&[0x80, 0x80, 0x80, 0x80, 0x10, 0]),
            BodyError::FieldNumber
        );
        // A zero in two bytes, and a key in one byte more than needed.
        assert_eq!(err(&[0x08, 0x80, 0x00]), BodyError::Varint);
        assert_eq!(err(&[0x88, 0x00, 0x00]), BodyError::Varint);
        for wire in [1, 3, 4, 5, 6, 7] {
            assert_eq!(
                err(&[0x08 | wire, 0, 0, 0, 0, 0, 0, 0, 0]),
                BodyError::WireType
            );
        }
        // 2^64 - 1 is the largest value; 2^64 and an eleventh byte are refused.
        let mut max = [0xff; 11];
        max[0] = 0x08;
        max[10] = 0x01;
        let f = Fields::parse(&max).unwrap();
        assert!(matches!(f.0[..], [(1, Value::Int(u64::MAX))]));
        max[10] = 0x02;
        assert_eq!(err(&max), BodyError::Varint);
        max[10] = 0x81;
        assert_eq!(err(&max), BodyError::Varint);
        // A forged length allocates nothing.
        let forged = [
            0x12, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01,
        ];
        assert_eq!(err(&forged), BodyError::Truncated);
    }
}
