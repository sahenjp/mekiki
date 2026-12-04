#[tokio::main]
async fn main() -> std::process::ExitCode {
    mekiki::cli::run().await
}
