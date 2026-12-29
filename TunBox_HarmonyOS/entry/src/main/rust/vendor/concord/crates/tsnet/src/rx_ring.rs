//! Exclusive consumer side of the Go-to-Rust SPSC per-packet RX ring (`go/cts.h:cts_rx_ring`).
//!
//! Go copies inbound packets in pure Go (avoiding `runtime.Pinner` and CGo `_Psyscall` stalls)
//! into 8 lazily allocated 128-packet chunks (`RX_PACKETS = 1024`), binds the active odd
//! generation before taking `writeMu`, and publishes each write via a single `tail_gen`
//! `CompareAndSwap` helper (`publishRxPackets`) so stale writers paused across `close -> open`
//! cannot publish into a replacement stack. Rare packets exceeding `RX_STRIDE` are delivered in
//! order through a per-packet C fallback buffer. Rust owns a single, `!Clone`, `!Sync` `RxRing`
//! handle whose `&mut self` methods enforce single-consumer access at compile time, project raw
//! pointers through `UnsafeCell<RawSlot>` so Go's concurrent writes to other slots never alias
//! `&RawRxRing`, and pair `SeqCst` Dekker handshakes on `rust_parked` (edge-triggered) and
//! `go_parked` so wakeups cross CGo only when the peer marked itself parked.

use std::cell::UnsafeCell;
use std::ptr::NonNull;
use std::sync::atomic::Ordering;

use crate::BATCH;

#[cfg(not(test))]
use std::sync::atomic::{AtomicU32 as CellU32, AtomicU64 as CellU64};
#[cfg(test)]
use store_buffer::{CellU32, CellU64};

/// Number of lazy 128-packet chunks in the RX ring (`CTS_RX_SLOTS`), giving
/// `8 * 128 = 1024` packet slots regardless of Go's per-call batch size (matching `txRingSlots`
/// and `Stack::OUTBOUND_QUEUE`). Must be a power of two.
pub const RX_SLOTS: usize = 8;
/// Total packet capacity of the RX ring (`CTS_RX_PACKETS = RX_SLOTS * BATCH = 1024`).
pub const RX_PACKETS: usize = RX_SLOTS * BATCH;
/// Fast-path byte stride per packet slot (`CTS_RX_STRIDE`): standard 1500 B Ethernet MTU rounded
/// up to a fixed 64-byte step (`24 * 64 = 1536` B; `cts_malloc` uses standard allocator
/// alignment). Packets exceeding this stride use a per-packet C fallback buffer rather than being
/// dropped.
pub const RX_STRIDE: usize = 1536;

pub(crate) type ReleaseRingFn = unsafe extern "C" fn(*mut RawRxRing);
pub(crate) type SpaceRingFn = unsafe extern "C" fn(i64);
pub(crate) type RxLayoutFn = unsafe extern "C" fn(*mut RawRxLayout);

#[repr(C)]
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub(crate) struct RawRxLayout {
    pub(crate) ring_size: u32,
    pub(crate) ring_align: u32,
    pub(crate) slot_size: u32,
    pub(crate) slot_align: u32,
    pub(crate) head_offset: u32,
    pub(crate) tail_gen_offset: u32,
    pub(crate) rust_parked_offset: u32,
    pub(crate) go_parked_offset: u32,
    pub(crate) refcount_offset: u32,
    pub(crate) slots_offset: u32,
    pub(crate) slot_data_offset: u32,
    pub(crate) slot_lens_offset: u32,
    pub(crate) slot_oversized_offset: u32,
    pub(crate) rx_slots: u32,
    pub(crate) rx_stride: u32,
    pub(crate) batch: u32,
}

impl RawRxLayout {
    pub(crate) const fn expected() -> Self {
        Self {
            ring_size: std::mem::size_of::<RawRxRing>() as u32,
            ring_align: std::mem::align_of::<RawRxRing>() as u32,
            slot_size: std::mem::size_of::<RawSlot>() as u32,
            slot_align: std::mem::align_of::<RawSlot>() as u32,
            head_offset: std::mem::offset_of!(RawRxRing, head) as u32,
            tail_gen_offset: std::mem::offset_of!(RawRxRing, tail_gen) as u32,
            rust_parked_offset: std::mem::offset_of!(RawRxRing, rust_parked) as u32,
            go_parked_offset: std::mem::offset_of!(RawRxRing, go_parked) as u32,
            refcount_offset: std::mem::offset_of!(RawRxRing, refcount) as u32,
            slots_offset: std::mem::offset_of!(RawRxRing, slots) as u32,
            slot_data_offset: std::mem::offset_of!(RawSlot, data) as u32,
            slot_lens_offset: std::mem::offset_of!(RawSlot, lens) as u32,
            slot_oversized_offset: std::mem::offset_of!(RawSlot, oversized) as u32,
            rx_slots: RX_SLOTS as u32,
            rx_stride: RX_STRIDE as u32,
            batch: BATCH as u32,
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone)]
struct RawSlot {
    data: *mut u8,
    lens: *mut u32,
    oversized: *mut *mut u8,
}

#[repr(C)]
pub(crate) struct RawRxRing {
    head: CellU64,
    _pad0: [u64; 7],
    tail_gen: CellU64,
    _pad1: [u64; 7],
    rust_parked: CellU32,
    go_parked: CellU32,
    refcount: CellU32,
    _reserved: u32,
    slots: [UnsafeCell<RawSlot>; RX_SLOTS],
}

const _: () = {
    assert!(RX_SLOTS.is_power_of_two());
    assert!(BATCH.is_power_of_two());
    assert!(RX_PACKETS.is_power_of_two());
    assert!(std::mem::offset_of!(RawRxRing, head) == 0);
    assert!(std::mem::offset_of!(RawRxRing, tail_gen) == 64);
    assert!(std::mem::offset_of!(RawRxRing, rust_parked) == 128);
    assert!(std::mem::offset_of!(RawRxRing, go_parked) == 132);
    assert!(std::mem::offset_of!(RawRxRing, refcount) == 136);
    assert!(std::mem::offset_of!(RawRxRing, slots) == 144);
    assert!(std::mem::offset_of!(RawSlot, data) == 0);
    assert!(std::mem::offset_of!(RawSlot, lens) == std::mem::size_of::<*mut u8>());
    assert!(std::mem::offset_of!(RawSlot, oversized) == 2 * std::mem::size_of::<*mut u8>());
    assert!(std::mem::size_of::<RawSlot>() == 3 * std::mem::size_of::<*mut u8>());
    assert!(std::mem::size_of::<RawRxRing>() == 144 + RX_SLOTS * std::mem::size_of::<RawSlot>());
    assert!(std::mem::align_of::<RawRxRing>() >= 8);
    assert!(std::mem::align_of::<RawSlot>() >= std::mem::align_of::<*mut u8>());
};

const fn pack_tail_gen(generation: u32, tail: u32) -> u64 {
    ((generation as u64) << 32) | (tail as u64)
}

const fn unpack_tail_gen(tail_gen: u64) -> (u32, u32) {
    ((tail_gen >> 32) as u32, tail_gen as u32)
}

/// Exclusive Rust consumer handle to one node's SPSC RX ring (`!Clone`, `!Sync`).
///
/// Holds one reference count on the C-allocated `cts_rx_ring` so dropping the `Node` and dropping
/// `RxRing` can happen in either order without use-after-free. Requiring `&mut self` on all
/// consumer and reset methods prevents concurrent consumers and re-entrant drains from `visit`.
pub struct RxRing {
    raw: NonNull<RawRxRing>,
    handle: i64,
    release: ReleaseRingFn,
    space: SpaceRingFn,
}

// SAFETY: `RxRing` is the sole Rust consumer handle (never `Clone`, never `Sync`) and may move
// between tasks/threads (for example across same-node stack swaps once the old driver exits).
// All cross-thread synchronization with Go uses `RawRxRing`'s atomic fields; `cts_rx_space` looks
// up `handle` under `nodesMu` and performs a non-blocking send (a no-op once stopped).
unsafe impl Send for RxRing {}

impl RxRing {
    /// # Safety
    /// `raw` must be a non-null pointer returned by the single `cts_rx_ring_acquire` call for
    /// `handle` whose refcount was incremented for this handle, and `release`/`space` must be the
    /// matching functions from the same `'static` loaded library.
    pub(crate) unsafe fn from_raw(
        raw: NonNull<RawRxRing>,
        handle: i64,
        release: ReleaseRingFn,
        space: SpaceRingFn,
    ) -> Self {
        RxRing {
            raw,
            handle,
            release,
            space,
        }
    }

    fn head_atomic(&self) -> &CellU64 {
        // SAFETY: `self` holds a live refcount on `self.raw`; projecting to the atomic `head`
        // field via raw pointer avoids creating `&RawRxRing` across `slots`.
        unsafe { &(*self.raw.as_ptr()).head }
    }

    fn tail_gen_atomic(&self) -> &CellU64 {
        // SAFETY: same as `head_atomic`.
        unsafe { &(*self.raw.as_ptr()).tail_gen }
    }

    fn rust_parked_atomic(&self) -> &CellU32 {
        // SAFETY: same as `head_atomic`.
        unsafe { &(*self.raw.as_ptr()).rust_parked }
    }

    fn go_parked_atomic(&self) -> &CellU32 {
        // SAFETY: same as `head_atomic`.
        unsafe { &(*self.raw.as_ptr()).go_parked }
    }

    fn slot_ptr(&self, idx: usize) -> *const RawSlot {
        debug_assert!(idx < RX_SLOTS);
        // SAFETY: `self` holds a live refcount on `self.raw` and `idx < RX_SLOTS`; projecting
        // through `&raw const` + `UnsafeCell::raw_get` avoids creating `&RawRxRing` across slots
        // that Go may concurrently initialize or overwrite.
        unsafe {
            let slots_base = (&raw const (*self.raw.as_ptr()).slots).cast::<UnsafeCell<RawSlot>>();
            UnsafeCell::raw_get(slots_base.add(idx)).cast_const()
        }
    }

    fn signal_space(&self) {
        // SAFETY: `self.space` is `'static` and `cts_rx_space` safely ignores stopped handles.
        unsafe { (self.space)(self.handle) };
    }

    /// Discards any stale slots queued before the stack started and enables Go writes into a fresh
    /// odd generation. Must be called only while no consumer loop is running (`&mut self`).
    pub fn open(&mut self) {
        self.open_with(Self::signal_space);
    }

    fn open_with(&mut self, on_space: impl FnMut(&Self)) {
        // Close first so an in-flight Go writer from an earlier generation fails its publish CAS
        // before `head` is reset.
        let frozen = self.freeze();
        let (closed_gen, tail) = unpack_tail_gen(frozen);
        self.head_atomic().store(u64::from(tail), Ordering::SeqCst);
        let opened = pack_tail_gen(closed_gen.wrapping_add(1), tail);
        let res = self.tail_gen_atomic().compare_exchange(
            frozen,
            opened,
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
        debug_assert!(
            res.is_ok(),
            "tail_gen changed while closed during RxRing::open"
        );
        self.wake_parked_go(on_space);
    }

    fn freeze(&self) -> u64 {
        loop {
            let cur = self.tail_gen_atomic().load(Ordering::SeqCst);
            let (epoch, tail) = unpack_tail_gen(cur);
            if epoch & 1 == 0 {
                return cur;
            }
            let closed = pack_tail_gen(epoch.wrapping_add(1), tail);
            if self
                .tail_gen_atomic()
                .compare_exchange(cur, closed, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                return closed;
            }
        }
    }

    fn wake_parked_go(&self, mut on_space: impl FnMut(&Self)) {
        if self.go_parked_atomic().load(Ordering::SeqCst) != 0 {
            on_space(self);
        }
    }

    /// Transitions to an even (closed) generation so Go drops further writes (and any paused Go
    /// writer from the old generation fails its publish CAS) and wakes a Go writer parked on a
    /// full ring.
    pub fn close(&mut self) {
        self.close_with(Self::signal_space);
    }

    fn close_with(&mut self, on_space: impl FnMut(&Self)) {
        self.freeze();
        self.wake_parked_go(on_space);
    }

    /// Drains ready batches in order, re-checking `tail_gen` after draining the current tail
    /// snapshot up to one full ring (`RX_PACKETS`) so packets published concurrently during
    /// `visit` can be coalesced before the caller runs `poll_tcp` and parks, while still bounding
    /// work per call to avoid starving outbound or timer progress. Each slice handed to `visit`
    /// points directly into the current slot's C buffer and ends before `head` advances with
    /// `SeqCst` ordering. Wakes Go via `cts_rx_space` only if Go marked itself parked on a full
    /// ring.
    pub fn drain_batches(&mut self, visit: &mut dyn FnMut(&[&[u8]])) {
        self.drain_batches_with(Self::signal_space, visit);
    }

    /// # Safety
    /// `seq` must lie within `[head, tail)` observed with `Acquire` on `tail_gen`, and the
    /// returned slice must not outlive the next `head` publication.
    unsafe fn slot_slice(&self, seq: u32) -> Option<&[u8]> {
        let pos = (seq as usize) & (RX_PACKETS - 1);
        let chunk_idx = pos / BATCH;
        let off = pos % BATCH;
        // SAFETY: `seq` is within `[head, tail)`; Go initialized `slots[chunk_idx]` before
        // publishing `tail_gen` and will not touch `pos` again until `head` advances past it.
        let chunk = unsafe { *self.slot_ptr(chunk_idx) };
        if chunk.lens.is_null() {
            return None;
        }
        // SAFETY: `chunk.lens` holds `BATCH` `u32` packet lengths published before `tail_gen`.
        let len = unsafe { *chunk.lens.add(off) } as usize;
        if len > RX_STRIDE {
            if chunk.oversized.is_null() {
                return None;
            }
            // SAFETY: `chunk.oversized` holds `BATCH` pointers; `ptr` was allocated and populated
            // with `len` bytes before `tail_gen` and stays valid until `head` advances.
            let ptr = unsafe { *chunk.oversized.add(off) };
            if ptr.is_null() {
                return None;
            }
            // SAFETY: as above.
            Some(unsafe { std::slice::from_raw_parts(ptr, len) })
        } else {
            if chunk.data.is_null() {
                return None;
            }
            // SAFETY: `chunk.data` holds `BATCH * RX_STRIDE` bytes published before `tail_gen`,
            // and `len <= RX_STRIDE` bounds slice `off`.
            Some(unsafe { std::slice::from_raw_parts(chunk.data.add(off * RX_STRIDE), len) })
        }
    }

    fn commit_head(&self, next_head: u32, on_space: impl FnMut(&Self)) {
        self.head_atomic()
            .store(u64::from(next_head), Ordering::SeqCst);
        self.wake_parked_go(on_space);
    }

    fn drain_batches_with(
        &mut self,
        mut on_space: impl FnMut(&Self),
        visit: &mut dyn FnMut(&[&[u8]]),
    ) {
        let mut head = self.head_atomic().load(Ordering::Relaxed) as u32;
        let mut drained = 0usize;
        while drained < RX_PACKETS {
            let (_, tail) = unpack_tail_gen(self.tail_gen_atomic().load(Ordering::Acquire));
            if head == tail {
                break;
            }
            while head != tail && drained < RX_PACKETS {
                let count = (tail.wrapping_sub(head) as usize)
                    .min(BATCH)
                    .min(RX_PACKETS - drained);
                // Borrow of the drained packets' C buffers ends strictly before publishing `head + count`.
                {
                    let mut refs = [&[][..]; BATCH];
                    let mut valid = 0;
                    for k in 0..count {
                        // SAFETY: `head + k` is in `[head, tail)` and borrows end before `head` advances.
                        let Some(pkt) = (unsafe { self.slot_slice(head.wrapping_add(k as u32)) })
                        else {
                            continue;
                        };
                        if let Some(dst) = refs.get_mut(valid) {
                            *dst = pkt;
                            valid += 1;
                        }
                    }
                    if valid > 0
                        && let Some(batch) = refs.get(..valid)
                    {
                        visit(batch);
                    }
                }
                head = head.wrapping_add(count as u32);
                drained += count;
                self.commit_head(head, &mut on_space);
            }
        }
    }

    /// Offers the sole queued packet (`tail - head == 1`) to `visit` with zero heap allocation;
    /// multi-packet batches or a parked producer return `false` in O(1) so bulk streams stay
    /// pipelined and inline callbacks never signal back into Go.
    pub fn try_drain_single(&mut self, visit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
        self.try_drain_single_with(Self::signal_space, visit)
    }

    fn try_drain_single_with(
        &mut self,
        on_space: impl FnMut(&Self),
        visit: &mut dyn FnMut(&[u8]) -> bool,
    ) -> bool {
        let head = self.head_atomic().load(Ordering::Relaxed) as u32;
        let (_, tail) = unpack_tail_gen(self.tail_gen_atomic().load(Ordering::Acquire));
        if tail.wrapping_sub(head) != 1 || self.go_parked_atomic().load(Ordering::Acquire) != 0 {
            return false;
        }
        let consumed = {
            // SAFETY: `head` is in `[head, tail)` and borrow ends before `head` advances.
            match unsafe { self.slot_slice(head) } {
                Some(pkt) => visit(pkt),
                None => false,
            }
        };
        if consumed {
            self.commit_head(head.wrapping_add(1), on_space);
        }
        consumed
    }

    /// Marks the consumer parked with a `SeqCst` Dekker barrier and re-checks `tail_gen`.
    /// Returns `true` if packets arrived concurrently (leaving `rust_parked == 0`) so the caller
    /// must drain again instead of sleeping.
    pub fn prepare_park(&mut self) -> bool {
        let head = self.head_atomic().load(Ordering::Relaxed) as u32;
        let (_, tail) = unpack_tail_gen(self.tail_gen_atomic().load(Ordering::Acquire));
        if head != tail {
            if self.rust_parked_atomic().load(Ordering::Relaxed) != 0 {
                self.rust_parked_atomic().store(0, Ordering::Relaxed);
            }
            return true;
        }
        self.rust_parked_atomic().store(1, Ordering::SeqCst);
        let (_, tail) = unpack_tail_gen(self.tail_gen_atomic().load(Ordering::SeqCst));
        if head != tail {
            self.rust_parked_atomic().store(0, Ordering::Relaxed);
            return true;
        }
        false
    }

    /// Clears the parked flag once the consumer wakes up.
    pub fn unpark(&mut self) {
        self.rust_parked_atomic().store(0, Ordering::Relaxed);
    }
}

impl Drop for RxRing {
    fn drop(&mut self) {
        self.close();
        // SAFETY: `self` owns one reference count on `self.raw`; `self.release` decrements it and
        // frees the ring once the Go side has also released it.
        unsafe { (self.release)(self.raw.as_ptr()) };
    }
}

#[cfg(test)]
mod store_buffer {
    use std::cell::RefCell;
    use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

    /// Test-only thread-local TSO/weak store-buffer fault injector.
    ///
    /// When enabled during Dekker negative tests, a non-`SeqCst` store is delayed in a local
    /// store buffer while a subsequent load from a different address reads the pre-store stale
    /// value (simulating architectural store->load reordering allowed by `Release`/`Acquire`).
    /// Only `Ordering::SeqCst` flushes the buffer before the load, so downgrading either half of
    /// a Dekker pair in production `RxRing` methods deterministically fails red on every CPU.
    #[derive(Default)]
    struct Injector {
        active: bool,
        buffered_store: Option<(usize, u64)>,
        stale_load: Option<(usize, u64)>,
        watch_store: Option<(usize, usize)>,
    }

    thread_local! {
        static INJECTOR: RefCell<Injector> = const { RefCell::new(Injector {
            active: false,
            buffered_store: None,
            stale_load: None,
            watch_store: None,
        }) };
    }

    pub(crate) fn with_stale_load<R>(
        watch_load_addr: usize,
        stale_val: u64,
        f: impl FnOnce() -> R,
    ) -> R {
        INJECTOR.with(|cell| {
            let mut st = cell.borrow_mut();
            st.active = true;
            st.buffered_store = None;
            st.stale_load = Some((watch_load_addr, stale_val));
        });
        struct Guard;
        impl Drop for Guard {
            fn drop(&mut self) {
                INJECTOR.with(|cell| {
                    let mut st = cell.borrow_mut();
                    st.active = false;
                    st.buffered_store = None;
                    st.stale_load = None;
                });
            }
        }
        let _guard = Guard;
        f()
    }

    pub(crate) fn count_stores<R>(watch_addr: usize, f: impl FnOnce() -> R) -> (R, usize) {
        INJECTOR.with(|cell| {
            cell.borrow_mut().watch_store = Some((watch_addr, 0));
        });
        struct Guard;
        impl Drop for Guard {
            fn drop(&mut self) {
                INJECTOR.with(|cell| {
                    cell.borrow_mut().watch_store = None;
                });
            }
        }
        let _guard = Guard;
        let out = f();
        let count = INJECTOR.with(|cell| cell.borrow().watch_store.map_or(0, |(_, n)| n));
        (out, count)
    }

    fn load_stale(addr: usize, ord: Ordering) -> Option<u64> {
        INJECTOR.with(|cell| {
            let st = cell.borrow();
            if !st.active {
                return None;
            }
            if ord == Ordering::SeqCst && st.buffered_store.is_none() {
                return None;
            }
            let cross_addr_buffered = st.buffered_store.is_some_and(|(b_addr, _)| b_addr != addr);
            if (cross_addr_buffered || ord != Ordering::SeqCst)
                && let Some((w_addr, w_val)) = st.stale_load
                && w_addr == addr
            {
                return Some(w_val);
            }
            None
        })
    }

    fn record_store(addr: usize, val: u64, ord: Ordering) {
        INJECTOR.with(|cell| {
            let mut st = cell.borrow_mut();
            if let Some((watch_addr, count)) = &mut st.watch_store
                && *watch_addr == addr
            {
                *count += 1;
            }
            if !st.active {
                return;
            }
            st.buffered_store = (ord != Ordering::SeqCst).then_some((addr, val));
        });
    }

    #[repr(transparent)]
    pub(crate) struct CellU64(AtomicU64);

    impl CellU64 {
        pub(crate) const fn new(v: u64) -> Self {
            Self(AtomicU64::new(v))
        }

        pub(crate) fn load(&self, ord: Ordering) -> u64 {
            load_stale(std::ptr::from_ref(self).addr(), ord).unwrap_or_else(|| self.0.load(ord))
        }

        pub(crate) fn store(&self, val: u64, ord: Ordering) {
            record_store(std::ptr::from_ref(self).addr(), val, ord);
            self.0.store(val, ord);
        }

        pub(crate) fn compare_exchange(
            &self,
            current: u64,
            new: u64,
            success: Ordering,
            failure: Ordering,
        ) -> Result<u64, u64> {
            let res = self.0.compare_exchange(current, new, success, failure);
            if res.is_ok() {
                record_store(std::ptr::from_ref(self).addr(), new, success);
            }
            res
        }
    }

    #[repr(transparent)]
    pub(crate) struct CellU32(AtomicU32);

    impl CellU32 {
        pub(crate) const fn new(v: u32) -> Self {
            Self(AtomicU32::new(v))
        }

        pub(crate) fn load(&self, ord: Ordering) -> u32 {
            load_stale(std::ptr::from_ref(self).addr(), ord)
                .map_or_else(|| self.0.load(ord), |stale| stale as u32)
        }

        pub(crate) fn store(&self, val: u32, ord: Ordering) {
            record_store(std::ptr::from_ref(self).addr(), u64::from(val), ord);
            self.0.store(val, ord);
        }

        pub(crate) fn fetch_sub(&self, val: u32, ord: Ordering) -> u32 {
            self.0.fetch_sub(val, ord)
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
pub mod testing {
    use std::sync::atomic::fence;

    use super::*;

    pub struct TestProducer {
        raw: *mut RawRxRing,
    }

    // SAFETY: `TestProducer` is the sole producer for its ring and takes `&mut self` for writes,
    // coordinating with the single `RxRing` consumer solely through `RawRxRing`'s SPSC atomics.
    // Intentionally `!Sync` so safe callers cannot publish concurrently from two threads.
    unsafe impl Send for TestProducer {}

    unsafe extern "C" fn test_space(_handle: i64) {}

    unsafe extern "C" fn test_release(raw: *mut RawRxRing) {
        // SAFETY: allocated by `new_pair_at` with `Box::into_raw` and exact-length slices.
        let r = unsafe { &*raw };
        if r.refcount.fetch_sub(1, Ordering::AcqRel) != 1 {
            return;
        }
        fence(Ordering::Acquire);
        // SAFETY: last owner reclaims all allocated buffers and the ring itself.
        let mut boxed = unsafe { Box::from_raw(raw) };
        for cell in &mut boxed.slots {
            let slot = cell.get_mut();
            if !slot.oversized.is_null() && !slot.lens.is_null() {
                // SAFETY: `oversized` and `lens` were allocated as `Box<[T]>` of length `BATCH`;
                // non-null oversized entries were allocated as `Box<[u8]>` of exact length `*len`.
                unsafe {
                    let ptrs =
                        Box::from_raw(std::ptr::slice_from_raw_parts_mut(slot.oversized, BATCH));
                    let lens = std::slice::from_raw_parts(slot.lens, BATCH);
                    for (&ptr, &len) in ptrs.iter().zip(lens) {
                        if !ptr.is_null() {
                            drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(
                                ptr,
                                len as usize,
                            )));
                        }
                    }
                }
                slot.oversized = std::ptr::null_mut();
            }
            if !slot.data.is_null() {
                // SAFETY: allocated by `ensure_slot` as a `Box<[u8]>` of length `BATCH * RX_STRIDE`.
                unsafe {
                    drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(
                        slot.data,
                        BATCH * RX_STRIDE,
                    )));
                }
                slot.data = std::ptr::null_mut();
            }
            if !slot.lens.is_null() {
                // SAFETY: allocated by `ensure_slot` as a `Box<[u32]>` of length `BATCH`.
                unsafe {
                    drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(
                        slot.lens, BATCH,
                    )));
                }
                slot.lens = std::ptr::null_mut();
            }
        }
    }

    pub fn new_pair_at(initial_cursor: u32) -> (RxRing, TestProducer) {
        let ptr = NonNull::from(Box::leak(Box::new(RawRxRing {
            head: CellU64::new(u64::from(initial_cursor)),
            _pad0: [0; 7],
            tail_gen: CellU64::new(pack_tail_gen(1, initial_cursor)),
            _pad1: [0; 7],
            rust_parked: CellU32::new(0),
            go_parked: CellU32::new(0),
            refcount: CellU32::new(2),
            _reserved: 0,
            slots: std::array::from_fn(|_| {
                UnsafeCell::new(RawSlot {
                    data: std::ptr::null_mut(),
                    lens: std::ptr::null_mut(),
                    oversized: std::ptr::null_mut(),
                })
            }),
        })));
        // SAFETY: `ptr` is non-null with refcount 2 (1 for `RxRing`, 1 for `TestProducer`).
        let ring = unsafe { RxRing::from_raw(ptr, 0, test_release, test_space) };
        (ring, TestProducer { raw: ptr.as_ptr() })
    }

    pub fn new_pair() -> (RxRing, TestProducer) {
        new_pair_at(0)
    }

    impl TestProducer {
        pub(super) fn raw(&self) -> &RawRxRing {
            // SAFETY: `TestProducer` holds one refcount on `self.raw` until `Drop`.
            unsafe { &*self.raw }
        }

        pub fn head(&self) -> u32 {
            self.raw().head.load(Ordering::Acquire) as u32
        }

        fn slot_mut(&mut self, idx: usize) -> *mut RawSlot {
            // SAFETY: sole `&mut self` producer owns uninitialized chunks and unused positions.
            unsafe {
                let base = (&raw const (*self.raw).slots).cast::<UnsafeCell<RawSlot>>();
                UnsafeCell::raw_get(base.add(idx))
            }
        }

        fn ensure_slot(&mut self, idx: usize) {
            // SAFETY: sole producer initialization before publishing `tail_gen`.
            let slot = unsafe { &mut *self.slot_mut(idx) };
            if slot.data.is_null() {
                slot.data = Box::into_raw(vec![0u8; BATCH * RX_STRIDE].into_boxed_slice()).cast();
                slot.lens = Box::into_raw(vec![0u32; BATCH].into_boxed_slice()).cast();
                slot.oversized =
                    Box::into_raw(vec![std::ptr::null_mut::<u8>(); BATCH].into_boxed_slice())
                        .cast();
            }
        }

        fn free_oversized_at(&mut self, chunk_idx: usize, off: usize) {
            // SAFETY: position `off` is outside `[head, tail)` so owned exclusively by producer.
            let slot = unsafe { &mut *self.slot_mut(chunk_idx) };
            if !slot.oversized.is_null() && !slot.lens.is_null() {
                // SAFETY: `oversized` and `lens` have `BATCH` entries; non-null entries are exact
                // `Box<[u8]>` slices of length `*slot.lens.add(off)`.
                unsafe {
                    let ptr_slot = slot.oversized.add(off);
                    if !(*ptr_slot).is_null() {
                        let len = *slot.lens.add(off) as usize;
                        drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(
                            *ptr_slot, len,
                        )));
                        *ptr_slot = std::ptr::null_mut();
                    }
                }
            }
        }

        #[cfg(test)]
        pub(super) fn try_push_oversized(
            &mut self,
            pkt: &[u8],
            on_readable: impl FnOnce(),
        ) -> bool {
            self.try_push(&[pkt], on_readable)
        }

        /// Simulates Go's non-blocking producer push (returns `false` when full, closed, or
        /// when any packet exceeds `u32::MAX` bytes).
        pub fn try_push(&mut self, packets: &[&[u8]], on_readable: impl FnOnce()) -> bool {
            if packets.iter().any(|pkt| u32::try_from(pkt.len()).is_err()) {
                return false;
            }
            let cur = self.raw().tail_gen.load(Ordering::Acquire);
            let (epoch, tail) = unpack_tail_gen(cur);
            if epoch & 1 == 0 {
                return false;
            }
            let head = self.raw().head.load(Ordering::Acquire) as u32;
            let used = tail.wrapping_sub(head) as usize;
            if used + packets.len() > RX_PACKETS {
                return false;
            }
            for (k, pkt) in packets.iter().enumerate() {
                let len_u32 = u32::try_from(pkt.len()).unwrap_or(0);
                let pos = (tail.wrapping_add(k as u32) as usize) & (RX_PACKETS - 1);
                let chunk_idx = pos / BATCH;
                let off = pos % BATCH;
                self.ensure_slot(chunk_idx);
                self.free_oversized_at(chunk_idx, off);
                // SAFETY: position `pos` is outside `[head, tail)` until `tail_gen` `SeqCst` CAS.
                let slot = unsafe { &mut *self.slot_mut(chunk_idx) };
                if pkt.len() > RX_STRIDE {
                    let ptr = Box::into_raw(pkt.to_vec().into_boxed_slice()).cast::<u8>();
                    // SAFETY: `oversized` and `lens` have `BATCH` entries.
                    unsafe {
                        *slot.oversized.add(off) = ptr;
                        *slot.lens.add(off) = len_u32;
                    }
                } else {
                    // SAFETY: `data` holds `BATCH * RX_STRIDE` bytes and `pkt.len() <= RX_STRIDE`.
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            pkt.as_ptr(),
                            slot.data.add(off * RX_STRIDE),
                            pkt.len(),
                        );
                        *slot.lens.add(off) = len_u32;
                    }
                }
            }
            let next = pack_tail_gen(epoch, tail.wrapping_add(packets.len() as u32));
            if self
                .raw()
                .tail_gen
                .compare_exchange(cur, next, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
            {
                return false;
            }
            if self.raw().rust_parked.load(Ordering::SeqCst) != 0 {
                on_readable();
            }
            true
        }
    }

    impl Drop for TestProducer {
        fn drop(&mut self) {
            // SAFETY: release producer's refcount.
            unsafe { test_release(self.raw) };
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    use concord_common::sync::lock;

    use super::testing::{new_pair, new_pair_at};
    use super::*;

    #[test]
    fn empty_ring_drains_nothing_and_tracks_parked_flag() {
        let (mut ring, mut prod) = new_pair();
        let mut seen = 0;
        let mut space_wakes = 0;
        ring.drain_batches_with(|_| space_wakes += 1, &mut |_| seen += 1);
        assert_eq!(seen, 0);
        assert_eq!(space_wakes, 0);

        assert!(!ring.prepare_park());
        assert_eq!(prod.raw().rust_parked.load(Ordering::Acquire), 1);

        let mut readable_wakes = 0;
        assert!(prod.try_push(&[b"hello"], || readable_wakes += 1));
        assert_eq!(readable_wakes, 1);

        assert!(ring.prepare_park());
        assert_eq!(prod.raw().rust_parked.load(Ordering::Acquire), 0);
    }

    #[test]
    fn full_ring_rejects_extra_packet_and_gates_space_wake_on_go_parked() {
        let (mut ring, mut prod) = new_pair();
        for i in 0..RX_PACKETS {
            let tag = [(i & 0xff) as u8; 16];
            assert!(prod.try_push(&[&tag], || panic!("consumer is not parked")));
        }
        assert!(!prod.try_push(&[b"overflow"], || {}));

        let mut space_wakes = 0;
        let mut count = 0;
        ring.drain_batches_with(|_| space_wakes += 1, &mut |batch| count += batch.len());
        assert_eq!(count, RX_PACKETS);
        assert_eq!(space_wakes, 0);

        assert!(prod.try_push(&[b"again"], || {}));
        prod.raw().go_parked.store(1, Ordering::Release);
        ring.drain_batches_with(|_| space_wakes += 1, &mut |_| {});
        assert_eq!(space_wakes, 1);
    }

    #[test]
    fn wraparound_preserves_order_and_payload_across_u32_max_boundary() {
        let (mut ring, mut prod) = new_pair_at(u32::MAX - 3);
        let total = RX_SLOTS * 5 + 3;
        let mut next_expected = 0u32;
        for batch_id in 0..total {
            let p0 = (batch_id as u32 * 2).to_be_bytes();
            let p1 = (batch_id as u32 * 2 + 1).to_be_bytes();
            assert!(prod.try_push(&[&p0, &p1], || {}));
            if batch_id % 3 == 2 || batch_id + 1 == total {
                ring.drain_batches_with(|_| {}, &mut |slices| {
                    for s in slices {
                        assert_eq!(s, &next_expected.to_be_bytes());
                        next_expected += 1;
                    }
                });
            }
        }
        assert_eq!(next_expected, (total * 2) as u32);
        let (epoch, _) = unpack_tail_gen(prod.raw().tail_gen.load(Ordering::Acquire));
        assert_eq!(epoch, 1, "tail u32 wraparound must not corrupt generation");
    }

    #[test]
    fn oversized_and_mixed_batches_deliver_1536_1537_and_preserve_order() {
        let (mut ring, mut prod) = new_pair();
        let p100: Vec<u8> = (0..100).map(|i| (i & 0xff) as u8).collect();
        let p1536: Vec<u8> = (0..RX_STRIDE).map(|i| ((i + 1) & 0xff) as u8).collect();
        let p1537: Vec<u8> = (0..=RX_STRIDE).map(|i| ((i + 2) & 0xff) as u8).collect();
        let p200: Vec<u8> = (0..200).map(|i| ((i + 3) & 0xff) as u8).collect();

        assert!(prod.try_push(&[&p100, &p1536], || {}));
        assert!(prod.try_push_oversized(&p1537, || {}));
        assert!(prod.try_push(&[&p200], || {}));

        let mut drained: Vec<Vec<u8>> = Vec::new();
        ring.drain_batches_with(|_| {}, &mut |slices| {
            for s in slices {
                drained.push(s.to_vec());
            }
        });
        assert_eq!(drained, vec![p100, p1536, p1537, p200]);
    }

    #[test]
    fn close_and_reopen_advance_generation_and_reject_stale_cas() {
        let (mut ring, mut prod) = new_pair();
        assert!(prod.try_push(&[b"stale"], || {}));
        let raw = prod.raw();
        let old_tg = raw.tail_gen.load(Ordering::Acquire);
        let (old_gen, old_tail) = unpack_tail_gen(old_tg);
        assert_eq!(old_gen, 1);

        raw.go_parked.store(1, Ordering::Release);
        let mut wakes = 0;
        ring.close_with(|_| wakes += 1);
        let (closed_gen, _) = unpack_tail_gen(raw.tail_gen.load(Ordering::Acquire));
        assert_eq!(closed_gen, 2);
        assert_eq!(wakes, 1);

        ring.open_with(|_| wakes += 1);
        assert_eq!(
            wakes, 2,
            "open must wake a Go writer parked on the old generation"
        );
        let (new_gen, new_tail) = unpack_tail_gen(raw.tail_gen.load(Ordering::Acquire));
        assert_eq!(new_gen, 3);
        assert_eq!(new_tail, old_tail);

        // A stale writer from generation 1 trying to publish after close->open must fail CAS.
        let stale_next = pack_tail_gen(old_gen, old_tail.wrapping_add(1));
        assert!(
            raw.tail_gen
                .compare_exchange(old_tg, stale_next, Ordering::SeqCst, Ordering::SeqCst)
                .is_err(),
            "stale generation publish CAS must fail after stack swap"
        );

        let mut seen = 0;
        ring.drain_batches_with(|_| {}, &mut |_| seen += 1);
        assert_eq!(
            seen, 0,
            "stale slots queued before reopen must be discarded"
        );

        assert!(prod.try_push(&[b"fresh"], || {}));
        let mut drained = Vec::new();
        ring.drain_batches_with(|_| {}, &mut |batch| {
            for pkt in batch {
                drained.push(pkt.to_vec());
            }
        });
        assert_eq!(drained, vec![b"fresh".to_vec()]);
    }

    #[test]
    fn dekker_store_buffer_model_catches_rust_empty_park_ordering_downgrade() {
        let (mut ring, mut prod) = new_pair();
        assert!(prod.try_push(&[b"published"], || {}));
        let tail_gen_addr = std::ptr::from_ref(ring.tail_gen_atomic()).addr();
        // Simulate a concurrent store buffer: if `prepare_park` downgrades either
        // `rust_parked.store(1)` or `tail_gen.load()` from `SeqCst`, the injector supplies the
        // stale `tail == 0` value and `prepare_park` returns `false` (lost wakeup).
        let saw_work = store_buffer::with_stale_load(tail_gen_addr, pack_tail_gen(1, 0), || {
            ring.prepare_park()
        });
        assert!(
            saw_work,
            "prepare_park must use SeqCst on both rust_parked.store and tail_gen.load to prevent lost empty-ring wakeups"
        );
    }

    #[test]
    fn dekker_store_buffer_model_catches_go_full_park_ordering_downgrade() {
        let (mut ring, mut prod) = new_pair();
        assert!(prod.try_push(&[b"slot0"], || {}));
        prod.raw().go_parked.store(1, Ordering::SeqCst);
        let go_parked_addr = std::ptr::from_ref(ring.go_parked_atomic()).addr();

        // 1. `drain_batches`: downgrading `head.store` or `go_parked.load` from `SeqCst` observes
        // stale `go_parked == 0` and misses waking the parked Go writer.
        let mut drain_wakes = 0usize;
        store_buffer::with_stale_load(go_parked_addr, 0, || {
            ring.drain_batches_with(|_| drain_wakes += 1, &mut |_| {});
        });
        assert_eq!(
            drain_wakes, 1,
            "drain_batches must use SeqCst on both head.store and go_parked.load to wake a parked Go writer"
        );

        // 2. `close`: downgrading `tail_gen.compare_exchange` or `go_parked.load` from `SeqCst`
        // observes stale `go_parked == 0` and leaves Go blocked on a full ring during shutdown/swap.
        let mut close_wakes = 0usize;
        store_buffer::with_stale_load(go_parked_addr, 0, || {
            ring.close_with(|_| close_wakes += 1);
        });
        assert_eq!(
            close_wakes, 1,
            "close must use SeqCst on both tail_gen.compare_exchange and go_parked.load to unblock a parked Go writer"
        );
    }

    #[test]
    fn parked_flag_dekker_barrier_prevents_lost_wakeups_under_stress() {
        let (mut ring, mut prod) = new_pair();
        let consumer_wake = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let producer_wake = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));

        const TOTAL: u32 = 20_000;
        let received = Arc::new(AtomicUsize::new(0));

        let prod_cw = consumer_wake.clone();
        let prod_pw = producer_wake.clone();
        let producer = std::thread::spawn(move || {
            for seq in 0..TOTAL {
                let bytes = seq.to_be_bytes();
                loop {
                    let woke_consumer = || {
                        let (m, cv) = &*prod_cw;
                        *lock(m) = true;
                        cv.notify_one();
                    };
                    if prod.try_push(&[&bytes], woke_consumer) {
                        break;
                    }
                    let raw = prod.raw();
                    raw.go_parked.store(1, Ordering::SeqCst);
                    let (_, tail) = unpack_tail_gen(raw.tail_gen.load(Ordering::Relaxed));
                    let head = raw.head.load(Ordering::SeqCst) as u32;
                    if tail.wrapping_sub(head) < RX_PACKETS as u32 {
                        raw.go_parked.store(0, Ordering::Relaxed);
                        continue;
                    }
                    if raw.rust_parked.load(Ordering::SeqCst) != 0 {
                        woke_consumer();
                    }
                    let (m, cv) = &*prod_pw;
                    let g = lock(m);
                    let (mut g, timed_out) = cv
                        .wait_timeout_while(g, Duration::from_secs(2), |flag| !*flag)
                        .unwrap();
                    assert!(
                        !timed_out.timed_out(),
                        "producer lost space wakeup at seq {seq}"
                    );
                    *g = false;
                    raw.go_parked.store(0, Ordering::Relaxed);
                }
            }
        });

        let mut next_seq = 0u32;
        while next_seq < TOTAL {
            ring.drain_batches_with(
                |_| {
                    let (m, cv) = &*producer_wake;
                    *lock(m) = true;
                    cv.notify_one();
                },
                &mut |batch| {
                    for pkt in batch {
                        assert_eq!(pkt, &next_seq.to_be_bytes());
                        next_seq += 1;
                    }
                },
            );
            received.store(next_seq as usize, Ordering::Relaxed);
            if next_seq >= TOTAL {
                break;
            }
            if ring.prepare_park() {
                continue;
            }
            let (m, cv) = &*consumer_wake;
            let g = lock(m);
            let (mut g, timed_out) = cv
                .wait_timeout_while(g, Duration::from_secs(2), |flag| !*flag)
                .unwrap();
            assert!(
                !timed_out.timed_out(),
                "consumer lost readable wakeup at seq {next_seq}/{TOTAL}"
            );
            *g = false;
            ring.unpark();
        }
        producer.join().unwrap();
        assert_eq!(received.load(Ordering::Relaxed), TOTAL as usize);
    }

    #[test]
    fn lost_wakeup_window_between_drain_and_park_is_caught_by_prepare_park() {
        let (mut ring, mut prod) = new_pair();
        let mut wakes = 0usize;
        assert!(prod.try_push(&[b"race"], || wakes += 1));
        assert_eq!(wakes, 0, "producer must not wake an unparked consumer");
        assert!(
            ring.prepare_park(),
            "prepare_park must detect batch published before rust_parked was set"
        );
        assert_eq!(prod.raw().rust_parked.load(Ordering::Acquire), 0);

        let (mut ring, mut prod) = new_pair();
        let consumer_wake = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let ack = Arc::new(AtomicUsize::new(0));
        const ROUNDS: usize = 2_000;

        let prod_cw = consumer_wake.clone();
        let prod_ack = ack.clone();
        let producer = std::thread::spawn(move || {
            for seq in 0..ROUNDS {
                let bytes = (seq as u32).to_be_bytes();
                assert!(prod.try_push(&[&bytes], || {
                    let (m, cv) = &*prod_cw;
                    *lock(m) = true;
                    cv.notify_one();
                }));
                while prod_ack.load(Ordering::Acquire) <= seq {
                    std::hint::spin_loop();
                }
            }
        });

        let mut next_seq = 0usize;
        while next_seq < ROUNDS {
            ring.drain_batches_with(|_| {}, &mut |batch| {
                for pkt in batch {
                    assert_eq!(pkt, &(next_seq as u32).to_be_bytes());
                    next_seq += 1;
                }
            });
            ack.store(next_seq, Ordering::Release);
            if next_seq >= ROUNDS {
                break;
            }
            if ring.prepare_park() {
                continue;
            }
            let (m, cv) = &*consumer_wake;
            let g = lock(m);
            let (mut g, timed_out) = cv
                .wait_timeout_while(g, Duration::from_secs(2), |flag| !*flag)
                .unwrap();
            assert!(
                !timed_out.timed_out(),
                "lost wakeup in single-packet ping-pong at seq {next_seq}/{ROUNDS}"
            );
            *g = false;
            ring.unpark();
        }
        producer.join().unwrap();
    }

    #[test]
    fn drain_batches_rechecks_tail_gen_up_to_ring_capacity_without_starving() {
        let (mut ring, mut prod) = new_pair();
        // 1. Packets published while `visit` runs are drained in the same `drain_batches` call
        //    so the stack coalesces concurrent bursts before running `poll_tcp`.
        assert!(prod.try_push(&[b"first"], || {}));
        let mut seen = Vec::new();
        let mut pushed_second = false;
        ring.drain_batches_with(|_| {}, &mut |batch| {
            for pkt in batch {
                seen.push(pkt.to_vec());
            }
            if !pushed_second {
                pushed_second = true;
                assert!(prod.try_push(&[b"second"], || {}));
            }
        });
        assert_eq!(seen, vec![b"first".to_vec(), b"second".to_vec()]);

        // 2. A continuously refilling producer cannot livelock `drain_batches`: draining stops
        //    after `RX_PACKETS` so the caller still runs `poll_tcp` and outbound draining.
        let one = [b"x".as_slice()];
        assert!(prod.try_push(&one, || {}));
        let mut count = 0usize;
        ring.drain_batches_with(|_| {}, &mut |batch| {
            count += batch.len();
            let _ = prod.try_push(&one, || {});
        });
        assert_eq!(count, RX_PACKETS);
        // The extra packet published during the final visit remains queued for the next turn.
        let mut leftover = 0usize;
        ring.drain_batches_with(|_| {}, &mut |batch| leftover += batch.len());
        assert_eq!(leftover, 1);
    }

    #[test]
    fn prepare_park_fast_path_leaves_rust_parked_clear_when_work_ready() {
        let (mut ring, mut prod) = new_pair();
        assert!(prod.try_push(&[b"ready"], || {}));
        let rust_parked_addr = std::ptr::from_ref(ring.rust_parked_atomic()).addr();
        let (saw_work, writes) =
            store_buffer::count_stores(rust_parked_addr, || ring.prepare_park());
        assert!(saw_work);
        assert_eq!(
            writes, 0,
            "prepare_park fast path must not write rust_parked when packets are already queued"
        );
        assert_eq!(prod.raw().rust_parked.load(Ordering::Acquire), 0);
    }

    #[test]
    fn try_drain_single_consumes_only_when_one_packet_queued() {
        let (mut ring, mut prod) = new_pair();

        assert!(!ring.try_drain_single_with(|_| {}, &mut |_| true));

        assert!(prod.try_push(&[b"p0", b"p1", b"p2"], || {}));
        let mut space_wakes = 0usize;
        let mut visited = 0usize;
        assert!(!ring.try_drain_single_with(|_| space_wakes += 1, &mut |_| {
            visited += 1;
            true
        }));
        assert_eq!(visited, 0);
        assert_eq!(space_wakes, 0);

        let mut drained = Vec::new();
        ring.drain_batches_with(|_| {}, &mut |batch| {
            for pkt in batch {
                drained.push(pkt.to_vec());
            }
        });
        assert_eq!(
            drained,
            vec![b"p0".to_vec(), b"p1".to_vec(), b"p2".to_vec()]
        );

        assert!(prod.try_push(&[b"rr0"], || {}));
        prod.raw().go_parked.store(1, Ordering::Release);
        assert!(!ring.try_drain_single_with(|_| space_wakes += 1, &mut |_| {
            visited += 1;
            true
        }));
        assert_eq!(visited, 0);
        assert_eq!(space_wakes, 0);

        prod.raw().go_parked.store(0, Ordering::Release);
        assert!(
            !ring.try_drain_single_with(|_| space_wakes += 1, &mut |pkt| {
                assert_eq!(pkt, b"rr0");
                false
            })
        );
        assert_eq!(space_wakes, 0);

        let mut got = Vec::new();
        assert!(
            ring.try_drain_single_with(|_| space_wakes += 1, &mut |pkt| {
                got.extend_from_slice(pkt);
                true
            })
        );
        assert_eq!(got, b"rr0");
        assert_eq!(space_wakes, 0);
        assert!(!ring.try_drain_single_with(|_| {}, &mut |_| true));
    }
}
