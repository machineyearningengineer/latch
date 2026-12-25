//! Kani proofs of the laws `latch-kernel/tests/proptest_laws.rs` samples: five
//! of the eight whole, and parts of laws 1, 6 and 8.
//!
//! Run them with `cargo xtask kani`. Each harness is named after its law and
//! states its bounds; `spec/kani/README.md` lists them all with what each
//! proof assumes. The harnesses call only the kernel's public API, so they
//! prove the shipped code, not a copy. Two cryptographic primitives are
//! replaced by ideal models (see [`ideal`]); everything else runs unchanged.
#![cfg(kani)]
// For the stubs in `alloc`. Kani compiles on its own pinned nightly.
#![feature(allocator_api)]
// Each stub on a harness expands recursively.
#![recursion_limit = "512"]

#[allow(dead_code)]
mod alloc;
mod grant;
// Reached only through `#[kani::stub]`, as in `ideal` and `stubs`, which
// rustc does not count as a use.
#[allow(dead_code)]
mod hop;
#[allow(dead_code)]
mod ideal;
#[allow(dead_code)]
mod layer;
mod path_rule;
#[allow(dead_code)]
mod stubs;
mod sym;

mod law1_intersection;
mod law2_fail_closed;
mod law3_path;
mod law4_traversal;
mod law5_tool_wire;
mod law6_attenuation;
#[allow(dead_code)]
mod law7_frames;
mod law7_witness;
mod law8_money;
