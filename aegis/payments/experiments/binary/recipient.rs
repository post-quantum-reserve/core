#![no_std]

// Bounded comparison of one designated 22-byte witness script. No ownership inference.
// Contract: when lengths pass, both pointers must be readable for their stated lengths.
#[no_mangle]
pub unsafe extern "C" fn recipient(buf: *const u8, len: usize, offset: usize, expected: *const u8) -> u64 {
    if len > 4096 || offset > len || len - offset < 23 {
        return 2;
    }
    let script = buf.add(offset);
    if *script != 22 || *script.add(1) != 0 || *script.add(2) != 20 {
        return 2;
    }
    for i in 0..22 {
        if *script.add(i + 1) != *expected.add(i) {
            return 1;
        }
    }
    0
}
