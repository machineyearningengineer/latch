use std::ffi::OsString;
use std::io::Write as _;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut argv = std::env::args_os().skip(1);
    if argv
        .next()
        .is_some_and(|a| a == latch::process::EXEC_DISCLAIMED_ARG)
    {
        return exec_disclaimed(argv.collect());
    }
    if let Ok(exe) = std::env::current_exe() {
        latch::process::enable_exec_trampoline(exe);
    }
    run()
}

/// `latch __exec-disclaimed -- <program> [args...]`: replaces this process with `program`,
/// disclaiming macOS TCC responsibility so the child is attributed to itself, not `latch`.
fn exec_disclaimed(rest: Vec<OsString>) -> ExitCode {
    let rest = rest.strip_prefix(&[OsString::from("--")]).unwrap_or(&rest);
    let Some((program, args)) = rest.split_first() else {
        let _ = writeln!(
            std::io::stderr(),
            "usage: latch {} -- <program> [args...]",
            latch::process::EXEC_DISCLAIMED_ARG
        );
        return ExitCode::from(2);
    };
    let err = latch_disclaim::exec_disclaimed(program, args);
    let _ = writeln!(
        std::io::stderr(),
        "latch: failed to exec '{}': {err}",
        program.to_string_lossy()
    );
    ExitCode::from(127)
}

#[tokio::main]
async fn run() -> ExitCode {
    // Prevent core dumps from leaking unsealed secrets in memory (`RLIMIT_CORE = 0`).
    #[cfg(unix)]
    {
        let _ = rlimit::setrlimit(rlimit::Resource::CORE, 0, 0);
    }

    init_tracing();

    let args: Vec<String> = std::env::args().skip(1).collect();
    latch::cli::dispatch(args).await
}

/// Initializes structured `tracing` on stderr when `RUST_LOG` or `LATCH_LOG_FORMAT=json` is set.
/// Leaves default CLI invocations completely silent unless explicitly opted in.
fn init_tracing() {
    let format_json = std::env::var("LATCH_LOG_FORMAT")
        .ok()
        .is_some_and(|v| v.eq_ignore_ascii_case("json"));
    let has_filter = std::env::var_os("RUST_LOG").is_some();
    if !has_filter && !format_json {
        return;
    }
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    if format_json {
        let _ = tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .try_init();
    } else {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .try_init();
    }
}
