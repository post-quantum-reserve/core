//! 256-bit unsigned integers, just enough for proof-of-work targets: Bitcoin
//! Core's `arith_uint256` compact encoding, the retarget multiply and divide,
//! and block work.

use core::cmp::Ordering;

/// Little-endian 64-bit limbs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct U256(pub [u64; 4]);

impl Ord for U256 {
    fn cmp(&self, o: &Self) -> Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&o.0[i]) {
                Ordering::Equal => continue,
                x => return x,
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

impl U256 {
    pub const ZERO: U256 = U256([0; 4]);
    pub const MAX: U256 = U256([u64::MAX; 4]);

    pub fn from_u64(v: u64) -> U256 {
        U256([v, 0, 0, 0])
    }

    /// A hash read as a number, the way Bitcoin Core's `UintToArith256` reads
    /// it: the first byte is the least significant.
    pub fn from_le_bytes(b: &[u8; 32]) -> U256 {
        let mut l = [0u64; 4];
        for (i, x) in l.iter_mut().enumerate() {
            *x = u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
        }
        U256(l)
    }

    /// From big-endian hex as Bitcoin Core writes `uint256` constants.
    pub fn from_be_hex(s: &str) -> Option<U256> {
        // from_str_radix alone would take a '+' at each limb's start.
        if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let mut l = [0u64; 4];
        for (i, x) in l.iter_mut().enumerate() {
            let start = 64 - 16 * (i + 1);
            *x = u64::from_str_radix(&s[start..start + 16], 16).ok()?;
        }
        Some(U256(l))
    }

    pub fn is_zero(&self) -> bool {
        self.0 == [0; 4]
    }

    /// Number of significant bits.
    pub fn bits(&self) -> u32 {
        for i in (0..4).rev() {
            if self.0[i] != 0 {
                return 64 * i as u32 + (64 - self.0[i].leading_zeros());
            }
        }
        0
    }

    pub fn low_u64(&self) -> u64 {
        self.0[0]
    }

    pub fn shl(&self, n: u32) -> U256 {
        let mut r = [0u64; 4];
        let (w, b) = ((n / 64) as usize, n % 64);
        for i in (0..4).rev() {
            if i < w {
                continue;
            }
            let mut v = self.0[i - w] << b;
            if b > 0 && i > w {
                v |= self.0[i - w - 1] >> (64 - b);
            }
            r[i] = v;
        }
        U256(r)
    }

    pub fn shr(&self, n: u32) -> U256 {
        let mut r = [0u64; 4];
        let (w, b) = ((n / 64) as usize, n % 64);
        for (i, x) in r.iter_mut().enumerate() {
            if i + w >= 4 {
                break;
            }
            let mut v = self.0[i + w] >> b;
            if b > 0 && i + w + 1 < 4 {
                v |= self.0[i + w + 1] << (64 - b);
            }
            *x = v;
        }
        U256(r)
    }

    /// Wrapping addition, as `arith_uint256` does.
    pub fn wrapping_add(&self, o: &U256) -> U256 {
        let mut r = [0u64; 4];
        let mut carry = 0u128;
        for (i, x) in r.iter_mut().enumerate() {
            let s = self.0[i] as u128 + o.0[i] as u128 + carry;
            *x = s as u64;
            carry = s >> 64;
        }
        U256(r)
    }

    /// Checked addition, for summing chain work.
    pub fn checked_add(&self, o: &U256) -> Option<U256> {
        let r = self.wrapping_add(o);
        if r < *self {
            None
        } else {
            Some(r)
        }
    }

    fn wrapping_sub(&self, o: &U256) -> U256 {
        let mut r = [0u64; 4];
        let mut borrow = 0i128;
        for (i, x) in r.iter_mut().enumerate() {
            let mut d = self.0[i] as i128 - o.0[i] as i128 - borrow;
            if d < 0 {
                d += 1 << 64;
                borrow = 1;
            } else {
                borrow = 0;
            }
            *x = d as u64;
        }
        U256(r)
    }

    /// Wrapping multiplication by a 64-bit value, as `arith_uint256 *= uint32` does.
    pub fn wrapping_mul_u64(&self, m: u64) -> U256 {
        let mut r = [0u64; 4];
        let mut carry = 0u128;
        for (i, x) in r.iter_mut().enumerate() {
            let p = self.0[i] as u128 * m as u128 + carry;
            *x = p as u64;
            carry = p >> 64;
        }
        U256(r)
    }

    /// Quotient and remainder. Panics on division by zero.
    pub fn div_rem(&self, d: &U256) -> (U256, U256) {
        assert!(!d.is_zero(), "division by zero");
        let mut q = U256::ZERO;
        let mut r = U256::ZERO;
        for i in (0..256u32).rev() {
            r = r.shl(1);
            if (self.0[(i / 64) as usize] >> (i % 64)) & 1 == 1 {
                r.0[0] |= 1;
            }
            if r >= *d {
                r = r.wrapping_sub(d);
                q.0[(i / 64) as usize] |= 1 << (i % 64);
            }
        }
        (q, r)
    }

    fn not(&self) -> U256 {
        U256([!self.0[0], !self.0[1], !self.0[2], !self.0[3]])
    }

    /// Bitcoin Core's `SetCompact`. Returns `None` for a negative or
    /// overflowing encoding, which `DeriveTarget` rejects.
    pub fn from_compact(bits: u32) -> Option<U256> {
        let size = bits >> 24;
        let mut word = bits & 0x007f_ffff;
        if size <= 3 {
            word >>= 8 * (3 - size);
        }
        // As in Core, the sign and overflow tests read the word after the shift.
        let negative = word != 0 && (bits & 0x0080_0000) != 0;
        let overflow =
            word != 0 && (size > 34 || (word > 0xff && size > 33) || (word > 0xffff && size > 32));
        if negative || overflow {
            return None;
        }
        Some(if size <= 3 {
            U256::from_u64(word as u64)
        } else {
            U256::from_u64(word as u64).shl(8 * (size - 3))
        })
    }

    /// Bitcoin Core's `GetCompact` for a non-negative value.
    pub fn to_compact(&self) -> u32 {
        let mut size = self.bits().div_ceil(8);
        let mut compact = if size <= 3 {
            (self.low_u64() << (8 * (3 - size))) as u32
        } else {
            self.shr(8 * (size - 3)).low_u64() as u32
        };
        if compact & 0x0080_0000 != 0 {
            compact >>= 8;
            size += 1;
        }
        compact | (size << 24)
    }

    /// Expected number of hashes for a target, as Bitcoin Core's `GetBlockProof`:
    /// 2^256 / (target + 1), computed as ~target / (target + 1) + 1.
    pub fn work(target: &U256) -> U256 {
        if *target == U256::MAX {
            return U256::from_u64(1);
        }
        let (q, _) = target
            .not()
            .div_rem(&target.wrapping_add(&U256::from_u64(1)));
        q.wrapping_add(&U256::from_u64(1))
    }
}
