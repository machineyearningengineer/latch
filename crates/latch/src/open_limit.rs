//! How many requests or event streams one lease may have open at a time.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use http::StatusCode;

type Counts = Arc<Mutex<BTreeMap<[u8; 16], usize>>>;

/// Counts what is open under each root lease, with every lease passed on from it.
pub(crate) struct OpenLimit {
    most: usize,
    what: &'static str,
    open: Counts,
}

impl OpenLimit {
    /// Proxied requests. One stays open until its answer is sent and its cost is recorded.
    pub(crate) fn requests() -> Self {
        Self::new(256, "requests")
    }

    /// Event and revocation streams, counted apart so that they never hold up a request.
    pub(crate) fn streams() -> Self {
        Self::new(32, "event streams")
    }

    fn new(most: usize, what: &'static str) -> Self {
        Self {
            most,
            what,
            open: Counts::default(),
        }
    }

    /// Counts one more under `root` until the last clone of the permit is dropped, or
    /// answers HTTP 429.
    pub(crate) fn admit(&self, root: [u8; 16]) -> Result<Arc<Permit>, (StatusCode, String)> {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        let count = open.entry(root).or_default();
        if *count >= self.most {
            let (most, what) = (self.most, self.what);
            let message = format!("this lease already has {most} {what} open, the most it may");
            return Err((StatusCode::TOO_MANY_REQUESTS, message));
        }
        *count += 1;
        let open = Arc::clone(&self.open);
        Ok(Arc::new(Permit { root, open }))
    }
}

pub(crate) struct Permit {
    root: [u8; 16],
    open: Counts,
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = open.get_mut(&self.root) {
            *count -= 1;
            if *count == 0 {
                open.remove(&self.root);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn a_permit_counts_until_its_last_clone_is_dropped() {
        let limit = OpenLimit::new(2, "requests");
        let (first, _second) = (limit.admit([1; 16]).unwrap(), limit.admit([1; 16]).unwrap());
        let held = Arc::clone(&first);
        let refused = |root| limit.admit(root).err().map(|(status, _)| status);
        assert_eq!(refused([1; 16]), Some(StatusCode::TOO_MANY_REQUESTS));
        assert_eq!(refused([2; 16]), None);
        drop(first);
        assert!(refused([1; 16]).is_some());
        drop(held);
        assert_eq!(refused([1; 16]), None);
        // The lease with nothing open takes no room.
        assert_eq!(limit.open.lock().unwrap().len(), 1);
    }
}
