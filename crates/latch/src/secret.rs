//! Zeroized secret container living strictly in the binary crate (never `latch-kernel`).

use std::fmt;

use zeroize::Zeroizing;

/// Opaque secret bytes zeroized on drop.
///
/// Intentionally omits `Display` and `Serialize`; `Debug` always prints `[REDACTED]`.
pub struct SecretBytes {
    inner: Zeroizing<Vec<u8>>,
}

impl SecretBytes {
    /// Wraps raw secret bytes so they are zeroized on drop.
    #[must_use]
    pub fn from_vec(bytes: Vec<u8>) -> Self {
        Self {
            inner: Zeroizing::new(bytes),
        }
    }

    /// Exposes the raw secret slice strictly at the injection boundary.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self.inner.as_slice()
    }

    /// Returns byte length of the secret.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` if the secret is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::SecretBytes;

    #[test]
    fn debug_never_leaks_secret_material() {
        let secret = SecretBytes::from_vec(b"sk-live-super-secret".to_vec());
        let formatted = format!("{secret:?}");
        assert_eq!(formatted, "SecretBytes([REDACTED])");
        assert!(!formatted.contains("super-secret"));
        assert_eq!(secret.len(), 20);
        assert!(!secret.is_empty());
    }
}
