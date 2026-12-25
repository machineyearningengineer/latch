//! Minimal, audited macOS TCC responsibility-disclaiming `exec` trampoline for `latch`, and what
//! it needs around an `exec` of itself ([`inherited_fd`], [`ignore_sigpipe`]) and to end by a
//! signal it handled ([`is_ignored`], [`die_of`]).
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

/// Takes a descriptor that the image this process ran before left open for it.
///
/// Errs for one that is closed, or that closes on exec: Rust opens every descriptor so, and no
/// other owner in this process can lose one here. The descriptor taken closes on exec too, so a
/// second call errs.
#[cfg(unix)]
pub fn inherited_fd(fd: i32) -> io::Result<std::os::fd::OwnedFd> {
    use std::ffi::c_int;
    use std::os::fd::{FromRawFd, OwnedFd};

    // The same on Linux and macOS.
    const F_GETFD: c_int = 1;
    const F_SETFD: c_int = 2;
    const FD_CLOEXEC: c_int = 1;
    unsafe extern "C" {
        fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    }

    let not_inherited = || io::Error::new(io::ErrorKind::InvalidInput, "not inherited");
    if fd <= 2 {
        return Err(not_inherited());
    }
    // SAFETY: `fcntl` with these commands reads and sets flags, and fails on a closed descriptor.
    // An open one without close-on-exec came through `exec`, so nothing here owns it yet.
    unsafe {
        let flags = fcntl(fd, F_GETFD);
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if flags & FD_CLOEXEC != 0 {
            return Err(not_inherited());
        }
        if fcntl(fd, F_SETFD, flags | FD_CLOEXEC) < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

/// Ignores `SIGPIPE` again, as Rust does at start. `CommandExt::exec` restores its default before
/// it runs, so a process whose `exec` failed would die at its next write to a closed pipe.
#[cfg(unix)]
pub fn ignore_sigpipe() {
    use std::ffi::c_int;

    // The same on Linux and macOS.
    const SIGPIPE: c_int = 13;
    const SIG_IGN: usize = 1;
    unsafe extern "C" {
        fn signal(signum: c_int, handler: usize) -> usize;
    }
    // SAFETY: `SIG_IGN` installs no handler.
    unsafe {
        signal(SIGPIPE, SIG_IGN);
    }
}

/// Whether this process ignores `signum`, as it does from its start under `nohup`.
#[cfg(unix)]
pub fn is_ignored(signum: i32) -> bool {
    use std::ffi::{c_int, c_void};

    // The same on Linux and macOS.
    const SIG_IGN: usize = 1;
    unsafe extern "C" {
        fn sigaction(signum: c_int, act: *const c_void, old: *mut c_void) -> c_int;
    }
    // Larger than any `struct sigaction`, which starts with the handler on both.
    let mut old = [0usize; 64];
    // SAFETY: without a new action this only writes the current one, which fits in `old`.
    let read = unsafe { sigaction(signum, std::ptr::null(), old.as_mut_ptr().cast()) };
    read == 0 && old[0] == SIG_IGN
}

/// Ends this process by `signum`, whatever handler it has, so that its parent sees that signal.
/// Returns only for a signal that ends no process.
#[cfg(unix)]
pub fn die_of(signum: i32) {
    use std::ffi::c_int;

    // The same on Linux and macOS.
    const SIG_DFL: usize = 0;
    unsafe extern "C" {
        fn signal(signum: c_int, handler: usize) -> usize;
        fn raise(signum: c_int) -> c_int;
    }
    // SAFETY: `SIG_DFL` installs no handler, and `raise` takes any number.
    unsafe {
        signal(signum, SIG_DFL);
        raise(signum);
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

#[cfg(all(test, unix))]
mod tests {
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;
    use std::process::Command;
    use std::sync::{Mutex, PoisonError};

    /// Held while a test starts a child or needs a pipe closed: a child being started has a copy
    /// of every descriptor open here, until its own `exec`.
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

    /// Without `ignore_sigpipe` the write would end this process.
    #[test]
    fn a_failed_exec_leaves_writes_to_a_closed_pipe_an_error() {
        let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = Command::new("/nonexistent/latch").exec();
        super::ignore_sigpipe();
        let (read, mut write) = std::io::pipe().unwrap_or_else(|_| unreachable!());
        drop(read);
        let broken = write.write_all(b"x").map_err(|e| e.kind());
        assert_eq!(broken, Err(std::io::ErrorKind::BrokenPipe));
    }

    /// Runs itself as the child that takes the descriptor.
    #[test]
    fn only_an_inherited_descriptor_is_taken() -> std::io::Result<()> {
        const FD: &str = "LATCH_TEST_INHERITED_FD";
        if let Ok(fd) = std::env::var(FD) {
            let fd = fd.parse().unwrap_or(-1);
            let mut text = String::new();
            let taken = super::inherited_fd(fd)?;
            assert!(super::inherited_fd(fd).is_err(), "taken twice");
            std::fs::File::from(taken).read_to_string(&mut text)?;
            assert_eq!(text, "state");
            return Ok(());
        }
        let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
        let (read, mut write) = std::io::pipe()?;
        write.write_all(b"state")?;
        drop(write);
        // Owned here, and closed on exec.
        assert!(super::inherited_fd(read.as_raw_fd()).is_err());
        assert!(super::inherited_fd(-1).is_err());
        assert!(super::inherited_fd(0).is_err());
        // The shell duplicates its stdin, so the descriptor crosses its exec of the child.
        let child = Command::new("/bin/sh")
            .args(["-c", "exec \"$0\" --exact \"$1\" 9<&0"])
            .arg(std::env::current_exe()?)
            .arg("tests::only_an_inherited_descriptor_is_taken")
            .env(FD, "9")
            .stdin(read)
            .output()?;
        assert!(child.status.success(), "{child:?}");
        assert!(String::from_utf8_lossy(&child.stdout).contains("1 passed"));
        Ok(())
    }
}
