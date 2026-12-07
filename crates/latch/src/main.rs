use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    // Prevent core dumps from leaking unsealed secrets in memory (`RLIMIT_CORE = 0`).
    #[cfg(unix)]
    {
        let _ = rlimit::setrlimit(rlimit::Resource::CORE, 0, 0);
    }

    let args: Vec<String> = std::env::args().skip(1).collect();
    latch::cli::dispatch(args).await
}
