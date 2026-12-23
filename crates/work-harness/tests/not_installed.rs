//! Without `count_allocations!` the allocation half would measure nothing and
//! pass, so the harness refuses to run.

#[test]
#[should_panic(expected = "add work_harness::count_allocations!(); to this test file")]
fn refuses_without_the_counting_allocator() {
    work_harness::assert_near_linear("anything", 10, |k| vec![0u8; k], |v| assert!(!v.is_empty()));
}

#[test]
#[should_panic(expected = "add work_harness::count_allocations!(); to this test file")]
fn allocations_refuses_without_the_counting_allocator() {
    let _ = work_harness::allocations(|| vec![0u8; 10]);
}

#[test]
#[should_panic(expected = "add work_harness::count_allocations!(); to this test file")]
fn peak_memory_refuses_to_run_without_the_counting_allocator() {
    let _ = work_harness::peak_memory(|| vec![0u8; 10]);
}
