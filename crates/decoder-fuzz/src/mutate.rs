//! Repeatable random changes, for the tests and the comparison with the reference decoders. The
//! fuzzer has its own.

/// SplitMix64 (Steele, Lea and Flood, 2014).
#[derive(Debug, Clone)]
pub struct Random(pub u64);

impl Random {
    pub fn number(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Below `n`, which is not 0.
    pub fn below(&mut self, n: usize) -> usize {
        (self.number() % n as u64) as usize
    }
}

/// One of `inputs` with no change, or one to three. All of them should stand for the same object.
pub fn mutated(random: &mut Random, inputs: &[Vec<u8>]) -> Vec<u8> {
    let mut data = inputs[random.below(inputs.len())].clone();
    for _ in 0..random.below(4) {
        // The last bytes of a long object would else hardly ever change.
        let at = match random.below(8) {
            0 => data.len().saturating_sub(random.below(5)),
            _ => random.below(data.len() + 1),
        };
        let end = (at + 1 + random.below(40)).min(data.len());
        match random.below(8) {
            0 if at < data.len() => data[at] ^= 1 << random.below(8),
            1 if at < data.len() => data[at] = random.number() as u8,
            // A number at a limit goes just past it.
            2 | 3 => {
                let width = [1, 2, 4, 8][random.below(4)];
                if let Some(field) = data.get_mut(at..at + width) {
                    let mut wide = [0; 8];
                    wide[..width].copy_from_slice(field);
                    let step = [1, u64::MAX][random.below(2)];
                    let value = u64::from_le_bytes(wide).wrapping_add(step);
                    field.copy_from_slice(&value.to_le_bytes()[..width]);
                }
            }
            // Two elements of a list become equal.
            4 => {
                let width = [1, 2, 32][random.below(3)];
                if at + 2 * width <= data.len() {
                    data.copy_within(at..at + width, at + width);
                }
            }
            5 => {
                data.drain(at..end);
            }
            6 => {
                let part = data[at..end].to_vec();
                data.splice(at..at, part);
            }
            _ => {
                let other = &inputs[random.below(inputs.len())];
                data.truncate(at);
                data.extend_from_slice(&other[at.min(other.len())..]);
            }
        }
    }
    data
}
