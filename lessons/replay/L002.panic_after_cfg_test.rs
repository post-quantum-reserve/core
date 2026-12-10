// Historical pattern fixture: lifetimes + #[cfg(test)] decoy block followed by production panics.
pub fn read_slice<'a>(data: &'a [u8]) -> &'a [u8] {
    let _brace = '{';
    data
}

#[cfg(test)]
mod decoy {
    #[test]
    fn allowed_in_test() {
        let _ = Some(1).unwrap();
    }
}

pub fn unsafe_prod_after_decoy() -> u8 {
    None::<u8>.unwrap()
}

pub fn unsafe_expect_after_decoy() -> [u8; 2] {
    Some([1, 2]).expect("crash on peer input")
}
