//! Where latch keeps its state.

use std::ffi::OsString;
#[cfg(debug_assertions)]
use std::path::Path;
use std::path::PathBuf;

use latch_kernel::brand;

use super::ConfigError;

/// Canonical filesystem locations under `~/.latch/` (or `$LATCH_HOME` for isolated tests).
#[derive(Debug, Clone)]
pub struct StatePaths {
    pub root: PathBuf,
    pub config_file: PathBuf,
    pub db_file: PathBuf,
    pub ctl_sock: PathBuf,
    pub data_sock: PathBuf,
    pub lease_sock: PathBuf,
    pub provider_sock: PathBuf,
    pub lock_dir: PathBuf,
    pub master_key_override: Option<PathBuf>,
}

impl StatePaths {
    /// Resolves state paths from `LATCH_HOME` (if set) or `$HOME/.latch`.
    pub fn resolve() -> Result<Self, ConfigError> {
        Self::resolve_with(|key| std::env::var_os(key))
    }

    fn resolve_with(env: impl Fn(&str) -> Option<OsString>) -> Result<Self, ConfigError> {
        let env_override_key = format!("{}_HOME", brand::APP_NAME.to_ascii_uppercase());
        let root = if let Some(custom) = env(&env_override_key) {
            PathBuf::from(custom)
        } else {
            let home = env("HOME").ok_or(ConfigError::NoHomeDir)?;
            PathBuf::from(home).join(brand::CONFIG_DIR)
        };
        // Tests run debug builds. One that forgets its own home must fail, not use this one.
        #[cfg(debug_assertions)]
        if option_env!("HOME").is_some_and(|h| root == Path::new(h).join(brand::CONFIG_DIR)) {
            return Err(ConfigError::BuildersHome(env_override_key));
        }
        let key_env = format!("{}_MASTER_KEY_FILE", brand::APP_NAME.to_ascii_uppercase());
        let master_key_override = env(&key_env).map(PathBuf::from);
        Ok(Self::from_root(root, master_key_override))
    }

    /// The Hub's folder when no flag names one: `LATCH_HUB_DIR`, or `hub` in latch's own folder.
    /// Without a home it is in the current folder.
    pub(crate) fn resolve_hub_dir() -> Result<PathBuf, ConfigError> {
        Self::resolve_hub_dir_with(|key| std::env::var_os(key))
    }

    fn resolve_hub_dir_with(
        env: impl Fn(&str) -> Option<OsString>,
    ) -> Result<PathBuf, ConfigError> {
        let key = format!("{}_HUB_DIR", brand::APP_NAME.to_ascii_uppercase());
        if let Some(dir) = env(&key).and_then(|d| d.into_string().ok())
            && !dir.trim().is_empty()
        {
            return Ok(PathBuf::from(dir));
        }
        match Self::resolve_with(env) {
            Ok(paths) => Ok(paths.root.join("hub")),
            Err(ConfigError::NoHomeDir) => Ok(PathBuf::from("./latch-hub")),
            Err(e) => Err(e),
        }
    }

    /// Builds paths rooted at `root`.
    #[must_use]
    pub fn from_root(root: PathBuf, master_key_override: Option<PathBuf>) -> Self {
        Self {
            config_file: root.join(brand::CONFIG_FILE),
            db_file: root.join("state.db"),
            ctl_sock: root.join(brand::CTL_SOCKET),
            data_sock: root.join(brand::DATA_SOCKET),
            lease_sock: root.join(brand::LEASE_SOCKET),
            provider_sock: root.join(brand::PROVIDER_SOCKET),
            lock_dir: root.join("locks"),
            root,
            master_key_override,
        }
    }

    /// Cache of `on-demand` stdio tool lists (one `<route>.json` each).
    #[must_use]
    pub fn stdio_tool_cache_dir(&self) -> PathBuf {
        self.root.join("cache").join("stdio-tools")
    }

    /// Ensures the state directory exists with `0700` permissions on Unix.
    pub fn ensure_dirs(&self) -> Result<(), ConfigError> {
        std::fs::create_dir_all(&self.root)?;
        std::fs::create_dir_all(&self.lock_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.root, std::fs::Permissions::from_mode(0o700));
            let _ =
                std::fs::set_permissions(&self.lock_dir, std::fs::Permissions::from_mode(0o700));
        }
        Ok(())
    }
}

#[cfg(all(test, debug_assertions))]
mod tests {
    use super::*;

    /// Tests start debug builds. One that forgets to give latch a folder must fail before it
    /// reads or writes the real one. This only works out paths, so it can't touch that one either.
    #[test]
    fn a_debug_build_refuses_the_home_it_was_built_in() {
        let Some(home) = option_env!("HOME") else {
            return;
        };
        let real = format!("{home}/{}", brand::CONFIG_DIR);
        for (key, value) in [("HOME", home), ("LATCH_HOME", &real)] {
            let env = |k: &str| (k == key).then(|| OsString::from(value));
            let own = StatePaths::resolve_with(env).map(|p| p.root);
            assert!(matches!(own, Err(ConfigError::BuildersHome(_))), "{own:?}");
            let hub = StatePaths::resolve_hub_dir_with(env);
            assert!(matches!(hub, Err(ConfigError::BuildersHome(_))), "{hub:?}");
        }
    }

    #[test]
    fn a_folder_of_its_own_is_used() {
        let env = |k: &str| (k == "LATCH_HOME").then(|| OsString::from("/own"));
        let paths = StatePaths::resolve_with(env).unwrap();
        assert_eq!(paths.root, Path::new("/own"));
        let hub = StatePaths::resolve_hub_dir_with(env).unwrap();
        assert_eq!(hub, Path::new("/own/hub"));
        let hub = StatePaths::resolve_hub_dir_with(|_| None).unwrap();
        assert_eq!(hub, Path::new("./latch-hub"));
    }
}
