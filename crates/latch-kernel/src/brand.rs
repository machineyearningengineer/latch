//! Centralized brand and runtime-surface constants.
//!
//! All binary, config-directory, manifest, socket, and environment-variable
//! names live here so a future rename is a single-point edit.

/// Canonical CLI / binary name.
pub const APP_NAME: &str = "latch";

/// Per-user state directory under `$HOME`.
pub const CONFIG_DIR: &str = ".latch";

/// Global per-user configuration file inside [`CONFIG_DIR`].
pub const CONFIG_FILE: &str = "config.toml";

/// Narrow-only repository manifest file.
pub const REPO_MANIFEST: &str = "latch.toml";

/// Team / remote Hub configuration file.
pub const HUB_MANIFEST: &str = "hub.toml";

/// Operator control-plane Unix socket (`0600`).
pub const CTL_SOCKET: &str = "ctl.sock";

/// Agent data-plane Unix socket (`0600`).
pub const DATA_SOCKET: &str = "data.sock";

/// Unix socket (`0600`) where a browser adapter the agent started asks for its lease.
pub const LEASE_SOCKET: &str = "lease.sock";

/// Unix socket (`0600`) where a paired relay host keeps its provider channel.
pub const PROVIDER_SOCKET: &str = "provider.sock";

/// Environment variable carrying an active lease token inside child processes.
/// Operator commands on [`CTL_SOCKET`] hard-refuse execution when this is set.
pub const LEASE_ENV: &str = "LATCH_LEASE";

/// Environment variable carrying the OSC 7577 resume token (stripped from children).
pub const OSC7577_TOKEN_ENV: &str = "OSC7577_TOKEN";

/// macOS Keychain service identifier for the master DB wrapping key.
pub const KEYCHAIN_SERVICE: &str = "dev.latch.master";

/// Loopback bind host for the optional authenticated HTTP data plane (M2).
pub const LOOPBACK_HOST: &str = "127.0.0.1";

/// Loopback TCP port for the optional authenticated HTTP data plane (M2).
/// Deliberately avoids 4317 (OTLP/gRPC).
pub const LOOPBACK_PORT: u16 = 4731;

/// Environment variables that must always be stripped from spawned children.
pub const SCRUBBED_ENV_KEYS: &[&str] = &[LEASE_ENV, OSC7577_TOKEN_ENV];
