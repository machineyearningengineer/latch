//! Allocation for the harnesses: the standard library's, less the branches
//! for an allocation that fails.
//!
//! CBMC cannot see that a fresh pointer is not null through the `Result` and
//! `Option` layers around it, so at every allocation it also explores the
//! failure, with every later step on both sides. Kani already assumes that
//! allocation succeeds (`--no-malloc-may-fail`), so these stubs assume
//! nothing new; they only say it where CBMC can use it. They keep the
//! contents, the length and `capacity >= length` of every vector. Capacities
//! can differ from the standard library's, as its documentation allows;
//! `latch-kernel` reads none. Memory is never freed, which no law observes.
//!
//! [`allocating`] applies them all to a harness.

use std::alloc::{Allocator, Layout, alloc};
use std::mem::MaybeUninit;
use std::ptr::NonNull;

/// The most values any harness puts in one vector, with room to spare.
const MOST: usize = 4096;

/// Uninitialised memory for `cap` values of `T`.
fn room<T>(cap: usize) -> *mut T {
    if cap == 0 || size_of::<T>() == 0 {
        return NonNull::dangling().as_ptr();
    }
    assert!(
        cap <= MOST,
        "stubbed allocation: larger than any harness needs"
    );
    // SAFETY: the alignment is `T`'s, and the size is neither zero nor, at
    // `MOST` values, near `isize::MAX`.
    unsafe {
        let layout = Layout::from_size_align_unchecked(cap * size_of::<T>(), align_of::<T>());
        alloc(layout).cast()
    }
}

/// `Vec::with_capacity_in`.
pub fn with_capacity_in<T, A: Allocator>(capacity: usize, allocator: A) -> Vec<T, A> {
    // SAFETY: `room` returns memory for `capacity` values.
    unsafe { Vec::from_raw_parts_in(room(capacity), 0, capacity, allocator) }
}

/// `Vec::reserve`.
pub fn reserve<T, A: Allocator>(vec: &mut Vec<T, A>, additional: usize) {
    let (len, capacity) = (vec.len(), vec.capacity());
    if capacity - len >= additional {
        return;
    }
    let grown = (capacity * 2).max(len + additional);
    // SAFETY: the new memory holds `grown >= len` values. The old vector is
    // overwritten without being dropped, so its values and its allocator
    // move to the new one and nothing is used twice.
    unsafe {
        let memory: *mut T = room(grown);
        std::ptr::copy_nonoverlapping(vec.as_ptr(), memory, len);
        let allocator = std::ptr::read(vec.allocator());
        std::ptr::write(vec, Vec::from_raw_parts_in(memory, len, grown, allocator));
    }
}

/// `Vec::push`.
pub fn push<T, A: Allocator>(vec: &mut Vec<T, A>, value: T) {
    reserve(vec, 1);
    let len = vec.len();
    // SAFETY: `reserve` made room for one more value.
    unsafe {
        vec.as_mut_ptr().add(len).write(value);
        vec.set_len(len + 1);
    }
}

/// `Box::new_uninit_in`.
pub fn new_uninit_in<T, A: Allocator>(allocator: A) -> Box<MaybeUninit<T>, A> {
    // SAFETY: `room` returns memory for one value, which may be uninitialised.
    unsafe { Box::from_raw_in(room(1), allocator) }
}

/// `Global::deallocate_impl_runtime`: frees nothing.
pub fn leak(_: NonNull<u8>, _: Layout) {}

/// A harness with every stub above, and those of [`crate::layer`].
macro_rules! allocating {
    ($(#[$meta:meta])* fn $name:ident() $body:block) => {
        #[kani::proof]
        #[kani::stub(std::vec::Vec::with_capacity_in, crate::alloc::with_capacity_in)]
        #[kani::stub(std::vec::Vec::reserve, crate::alloc::reserve)]
        #[kani::stub(std::vec::Vec::push, crate::alloc::push)]
        #[kani::stub(std::boxed::Box::new_uninit_in, crate::alloc::new_uninit_in)]
        #[kani::stub(std::alloc::Global::deallocate_impl_runtime, crate::alloc::leak)]
        #[kani::stub(<latch_kernel::PolicyLayer as std::clone::Clone>::clone, crate::layer::clone)]
        #[kani::stub(<latch_kernel::PolicyLayer as std::cmp::Ord>::cmp, crate::layer::cmp)]
        #[kani::stub(latch_kernel::PolicyLayer::eq, crate::layer::eq)]
        $(#[$meta])*
        fn $name() $body
    };
}
pub(crate) use allocating;
