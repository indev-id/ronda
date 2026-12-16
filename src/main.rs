use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    ronda::cli::run().await
}
