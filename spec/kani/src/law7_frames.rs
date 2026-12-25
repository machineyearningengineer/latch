//! Law 7, an approval is for one frame. `law7_witness` proves that a gate
//! takes only an approval that carries the frame's own digest. These proofs
//! show what a digest stands for: two frames for which
//! `RequestFrame::canonical_digest` feeds BLAKE3 the same bytes are the same
//! frame, and what it returns is the hash, whole. With BLAKE3 free of collisions, an approval of one frame therefore
//! never authorises another, such as one that differs only in its query, in a
//! forwarded header, or in the user it acts for.
//!
//! The kernel's own code writes the bytes; `Hasher::update` is replaced by one
//! that records them. In each proof, two frames may differ in everything it
//! names, at once:
//!
//! - `law7_frames_http_ends`: for `GET /` on one route, the query, payload and
//!   user, of up to 1 byte each, and the query and user absent too.
//! - `law7_frames_http_header`: for `GET /` on one route, no header or one, with
//!   a name of 1 byte and a value of up to 1, and a query and payload as above.
//! - `law7_frames_http_target`: any method, a one-letter route and one of
//!   four paths, with a query and payload of up to 1 byte, no header and no user.
//! - `law7_frames_tool`: one-letter route and tool, either hint, and a payload
//!   and user of up to 2 bytes.
//! - `law7_frames_kinds`: an HTTP frame and a tool frame never write the same
//!   bytes.
//!
//! `tests/exhaustive_frames.rs` runs the whole law with the real BLAKE3, over
//! longer lists of headers too.

use std::mem::ManuallyDrop;

use blake3::{Hash, Hasher};
use latch_kernel::{AllowedHeaders, RequestFrame, RequestTarget};

use crate::alloc::allocating;
use crate::sym;

/// More bytes than any frame here writes.
const ROOM: usize = 160;

/// The bytes one digest was fed.
struct Stream {
    bytes: [u8; ROOM],
    len: usize,
}

static mut STREAM: Stream = Stream {
    bytes: [0; ROOM],
    len: 0,
};

/// The last hash given out.
static mut HASH: [u8; 32] = [0; 32];

pub fn record<'a>(hasher: &'a mut Hasher, input: &[u8]) -> &'a mut Hasher {
    #[allow(static_mut_refs)]
    // SAFETY: Kani harnesses are single-threaded.
    let stream = unsafe { &mut STREAM };
    let mut i = 0;
    while i < input.len() {
        assert!(stream.len < ROOM, "a frame longer than any here");
        stream.bytes[stream.len] = input[i];
        stream.len += 1;
        i += 1;
    }
    hasher
}

/// Any hash.
pub fn finish(_: &Hasher) -> Hash {
    let hash: [u8; 32] = kani::any();
    // SAFETY: Kani harnesses are single-threaded.
    unsafe { HASH = hash };
    Hash::from_bytes(hash)
}

/// The bytes `frame`'s digest is of. The proof fails unless the digest is their hash, unchanged.
fn written(frame: &RequestFrame<'_>) -> Stream {
    let digest = frame.canonical_digest();
    // SAFETY: Kani harnesses are single-threaded.
    let hash = unsafe { HASH };
    assert!(digest == hash);
    // SAFETY: Kani harnesses are single-threaded.
    unsafe {
        core::ptr::replace(
            &raw mut STREAM,
            Stream {
                bytes: [0; ROOM],
                len: 0,
            },
        )
    }
}

/// Unused room is zero in both, so this compares the bytes written.
fn same_bytes(a: &Stream, b: &Stream) -> bool {
    a.len == b.len && a.bytes == b.bytes
}

/// Any string of up to `N` ASCII bytes. The bytes past its length are zero.
struct Text<const N: usize> {
    bytes: [u8; N],
    len: usize,
}

impl<const N: usize> Text<N> {
    fn any() -> Self {
        let len = kani::any();
        kani::assume(len <= N);
        let bytes: [u8; N] = sym::any_ascii();
        let mut i = 0;
        while i < N {
            kani::assume(i < len || bytes[i] == 0);
            i += 1;
        }
        Self { bytes, len }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    fn as_str(&self) -> &str {
        sym::text(self.as_bytes())
    }

    fn same(&self, other: &Self) -> bool {
        let mut same = self.len == other.len;
        let mut i = 0;
        while i < N {
            same &= self.bytes[i] == other.bytes[i];
            i += 1;
        }
        same
    }
}

/// Any optional string: whether there is one, and its text.
struct Maybe<const N: usize>(bool, Text<N>);

impl<const N: usize> Maybe<N> {
    fn any() -> Self {
        Self(kani::any(), Text::any())
    }

    fn get(&self) -> Option<&str> {
        self.0.then(|| self.1.as_str())
    }

    fn same(&self, other: &Self) -> bool {
        self.0 == other.0 && (!self.0 || self.1.same(&other.1))
    }
}

/// One header, any name of one byte and any value of up to one, or no header.
/// `from_caller` refuses or drops some of these; the digest does not know.
struct Header {
    present: bool,
    name: [u8; 1],
    value: Text<1>,
}

impl Header {
    fn any() -> Self {
        Self {
            present: kani::any(),
            name: sym::any_ascii(),
            value: Text::any(),
        }
    }

    fn list(&self) -> ManuallyDrop<AllowedHeaders> {
        let headers = if self.present {
            let mut value = Vec::with_capacity(1);
            value.push(self.value.bytes[0]);
            value.truncate(self.value.len);
            headers(vec![(sym::text(&self.name).to_owned(), value)])
        } else {
            AllowedHeaders::empty()
        };
        ManuallyDrop::new(headers)
    }

    fn same(&self, other: &Self) -> bool {
        self.present == other.present
            && (!self.present || (self.name == other.name && self.value.same(&other.value)))
    }
}

/// `AllowedHeaders` holding `list`. It has one private field, that vector, and
/// `from_caller` reads the names, which CBMC cannot follow for a symbolic one.
/// The proof fails unless the kernel reads the same list back.
fn headers(list: Vec<(String, Vec<u8>)>) -> AllowedHeaders {
    let (name, value) = (list[0].0.as_bytes()[0], list[0].1.len());
    // SAFETY: a struct with one field of this type and of the same size.
    let headers: AllowedHeaders = unsafe { core::mem::transmute(list) };
    assert!(headers.len() == 1);
    let (read, bytes) = headers.iter().next().unwrap();
    assert!(read.len() == 1 && read.as_bytes()[0] == name && bytes.len() == value);
    headers
}

macro_rules! frame_proof {
    (fn $name:ident() $body:block) => {
        allocating! {
            #[kani::unwind(9)]
            #[kani::stub(blake3::platform::Platform::detect, crate::ideal::stub_platform_detect)]
            #[kani::stub(blake3::Hasher::update, crate::law7_frames::record)]
            #[kani::stub(blake3::Hasher::finalize, crate::law7_frames::finish)]
            fn $name() $body
        }
    };
}

/// Everything but the target, of up to `Q`, `P` and `U` bytes each.
struct Ends<const Q: usize, const P: usize, const U: usize> {
    query: Maybe<Q>,
    header: Header,
    payload: Text<P>,
    user: Maybe<U>,
}

impl<const Q: usize, const P: usize, const U: usize> Ends<Q, P, U> {
    fn any() -> Self {
        Self {
            query: Maybe::any(),
            header: Header::any(),
            payload: Text::any(),
            user: Maybe::any(),
        }
    }

    fn written(&self, headers: &AllowedHeaders) -> Stream {
        let query = self.query.get();
        let frame = RequestFrame::http(fixed_target(), query, headers, self.payload.as_bytes());
        written(&ManuallyDrop::new(frame.acting_for(self.user.get())))
    }
}

/// One fixed HTTP request target.
fn fixed_target() -> RequestTarget {
    RequestTarget::Http {
        route: latch_kernel::RouteKey::parse("r").unwrap(),
        method: latch_kernel::HttpMethod::Get,
        path: latch_kernel::CanonicalPath::parse("/").unwrap(),
    }
}

frame_proof! { fn law7_frames_http_ends() {
    let (a, b) = (Ends::<1, 1, 1>::any(), Ends::<1, 1, 1>::any());
    let none = AllowedHeaders::empty();
    let same = same_bytes(&a.written(&none), &b.written(&none));
    let query = a.query.same(&b.query);
    let payload = a.payload.same(&b.payload);
    let user = a.user.same(&b.user);
    assert!(same == (query && payload && user));
    kani::cover!(same, "the same frame");
    kani::cover!(!query && payload && user, "only the query differs");
    kani::cover!(query && payload && !user, "only the user differs");
} }

frame_proof! { fn law7_frames_http_header() {
    let (a, b) = (Ends::<1, 1, 0>::any(), Ends::<1, 1, 0>::any());
    kani::assume(!a.user.0 && !b.user.0);
    let same = same_bytes(&a.written(&a.header.list()), &b.written(&b.header.list()));
    let query = a.query.same(&b.query);
    let header = a.header.same(&b.header);
    let payload = a.payload.same(&b.payload);
    assert!(same == (query && header && payload));
    kani::cover!(same, "the same frame");
    kani::cover!(query && !header && payload, "only a header differs");
    kani::cover!(!query && !header && !payload, "everything differs");
} }

frame_proof! { fn law7_frames_http_target() {
    let any = || (ManuallyDrop::new(sym::http_target()), Maybe::<1>::any(), Text::<1>::any());
    let (a, b) = (any(), any());
    let empty = AllowedHeaders::empty();
    let write = |f: &(ManuallyDrop<RequestTarget>, Maybe<1>, Text<1>)| {
        let target = RequestTarget::clone(&f.0);
        let frame = RequestFrame::http(target, f.1.get(), &empty, f.2.as_bytes());
        written(&ManuallyDrop::new(frame))
    };
    let same = same_bytes(&write(&a), &write(&b));
    assert!(same == (*a.0 == *b.0 && a.1.same(&b.1) && a.2.same(&b.2)));
    kani::cover!(same, "the same frame");
    kani::cover!(!same, "different frames");
} }

/// Any tool call's target, payload and user.
type ToolFrame = (ManuallyDrop<RequestTarget>, Text<2>, Maybe<2>);

fn any_tool_frame() -> ToolFrame {
    (
        ManuallyDrop::new(sym::tool_target()),
        Text::any(),
        Maybe::any(),
    )
}

fn write_tool(f: &ToolFrame) -> Stream {
    let target = RequestTarget::clone(&f.0);
    let frame = RequestFrame::new(target, f.1.as_bytes()).acting_for(f.2.get());
    written(&ManuallyDrop::new(frame))
}

frame_proof! { fn law7_frames_tool() {
    let (a, b) = (any_tool_frame(), any_tool_frame());
    let same = same_bytes(&write_tool(&a), &write_tool(&b));
    assert!(same == (*a.0 == *b.0 && a.1.same(&b.1) && a.2.same(&b.2)));
    kani::cover!(same, "the same frame");
    kani::cover!(!same, "different frames");
} }

frame_proof! { fn law7_frames_kinds() {
    let http = {
        let any = Ends::<1, 1, 1>::any();
        any.written(&any.header.list())
    };
    let tool = write_tool(&any_tool_frame());
    assert!(!same_bytes(&http, &tool));
    kani::cover!(true, "one of each");
} }
