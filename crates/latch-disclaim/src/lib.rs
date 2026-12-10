//! Minimal, audited macOS TCC responsibility-disclaiming `exec` trampoline for `latch`.
//!
//! Why this exists as a separate micro-crate:
//! - Both `crates/latch-kernel` and `crates/latch` enforce `unsafe_code = "forbid"`.
//! - When `latch` runs as a macOS `LaunchAgent` and spawns user-configured `stdio` MCP servers
//!   (e.g. binaries inside `/Applications/*.app`), macOS TCC attributes the child's permissions
//!   to `latch` as the "Responsible Process" unless responsibility is explicitly disclaimed.
//! - On macOS, [`exec_disclaimed`] uses `posix_spawnp` with `POSIX_SPAWN_SETEXEC` and dynamically
//!   resolves Apple's `responsibility_spawnattrs_setdisclaim` via `dlsym(RTLD_DEFAULT, ...)`
//!   (same pattern used by Chromium, VS Code, LLDB, and Qt Creator). Dynamic lookup guarantees
//!   linking never breaks even if Apple changes or removes the private symbol in a future OS.
//! - Replacing the trampoline in-place (`POSIX_SPAWN_SETEXEC`) preserves PID, stdin/stdout/stderr
//!   pipes, working directory, scrubbed environment, and `tokio::process` `kill_on_drop` semantics.

use std::ffi::{OsStr, OsString};
use std::io;

/// Replaces the current process image with `program` + `args`, disclaiming macOS TCC
/// responsibility onto the target executable when running on macOS.
///
/// Only returns on error.
pub fn exec_disclaimed(program: &OsStr, args: &[OsString]) -> io::Error {
    #[cfg(target_os = "macos")]
    {
        macos::exec_disclaimed_macos(program, args)
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        use std::os::unix::process::CommandExt;
        std::process::Command::new(program).args(args).exec()
    }
    #[cfg(not(unix))]
    {
        match std::process::Command::new(program).args(args).status() {
            Ok(status) => std::process::exit(status.code().unwrap_or(1)),
            Err(err) => err,
        }
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use std::ffi::{CString, OsStr, OsString, c_char, c_int, c_short, c_void};
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::ptr;

    /// macOS `<spawn.h>`: replace current process image in-place (`exec` semantics).
    const POSIX_SPAWN_SETEXEC: c_short = 0x0040;
    /// macOS `<dlfcn.h>`: search default loaded libraries (`(void *)-2`).
    const RTLD_DEFAULT: *mut c_void = (-2isize) as *mut c_void;

    type PosixSpawnAttr = *mut c_void;
    type DisclaimFn = unsafe extern "C" fn(*mut PosixSpawnAttr, c_int) -> c_int;

    unsafe extern "C" {
        fn posix_spawnattr_init(attr: *mut PosixSpawnAttr) -> c_int;
        fn posix_spawnattr_destroy(attr: *mut PosixSpawnAttr) -> c_int;
        fn posix_spawnattr_setflags(attr: *mut PosixSpawnAttr, flags: c_short) -> c_int;
        fn posix_spawnp(
            pid: *mut c_int,
            file: *const c_char,
            file_actions: *const c_void,
            attrp: *const PosixSpawnAttr,
            argv: *const *mut c_char,
            envp: *const *mut c_char,
        ) -> c_int;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn _NSGetEnviron() -> *mut *mut *mut c_char;
    }

    pub(super) fn exec_disclaimed_macos(program: &OsStr, args: &[OsString]) -> io::Error {
        let Ok(c_prog) = CString::new(program.as_bytes()) else {
            return io::Error::new(
                io::ErrorKind::InvalidInput,
                "program path contains interior NUL byte",
            );
        };

        let mut c_args: Vec<CString> = Vec::with_capacity(args.len() + 1);
        c_args.push(c_prog.clone());
        for a in args {
            let Ok(c_arg) = CString::new(a.as_bytes()) else {
                return io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "argument contains interior NUL byte",
                );
            };
            c_args.push(c_arg);
        }

        let mut argv_ptrs: Vec<*mut c_char> = Vec::with_capacity(c_args.len() + 1);
        for s in &c_args {
            argv_ptrs.push(s.as_ptr().cast_mut());
        }
        argv_ptrs.push(ptr::null_mut());

        // SAFETY:
        // - `attr` is initialized by `posix_spawnattr_init` and destroyed before returning on any
        //   error path (on success `POSIX_SPAWN_SETEXEC` never returns).
        // - `responsibility_spawnattrs_setdisclaim` is resolved dynamically via `dlsym` and its C
        //   signature `int(posix_spawnattr_t *, int)` is stable on macOS 10.14+.
        // - `c_prog` and all strings in `c_args` remain alive across `posix_spawnp`.
        // - `_NSGetEnviron()` returns a valid pointer to the process `environ` array on macOS.
        unsafe {
            let mut attr: PosixSpawnAttr = ptr::null_mut();
            let rc = posix_spawnattr_init(&mut attr);
            if rc != 0 {
                return io::Error::from_raw_os_error(rc);
            }

            let rc = posix_spawnattr_setflags(&mut attr, POSIX_SPAWN_SETEXEC);
            if rc != 0 {
                let _ = posix_spawnattr_destroy(&mut attr);
                return io::Error::from_raw_os_error(rc);
            }

            let sym = dlsym(
                RTLD_DEFAULT,
                c"responsibility_spawnattrs_setdisclaim".as_ptr(),
            );
            if !sym.is_null() {
                let disclaim = std::mem::transmute::<*mut c_void, DisclaimFn>(sym);
                let _ = disclaim(&mut attr, 1);
            }

            let envp_ptr = _NSGetEnviron();
            let envp = if envp_ptr.is_null() {
                ptr::null()
            } else {
                (*envp_ptr).cast_const()
            };

            let mut pid: c_int = 0;
            let rc = posix_spawnp(
                &mut pid,
                c_prog.as_ptr(),
                ptr::null(),
                &attr,
                argv_ptrs.as_ptr(),
                envp,
            );
            let _ = posix_spawnattr_destroy(&mut attr);
            io::Error::from_raw_os_error(rc)
        }
    }
}
