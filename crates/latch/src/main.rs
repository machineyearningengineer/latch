use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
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
