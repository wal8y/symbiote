#[tokio::main]
async fn main() -> anyhow::Result<()> {
    symbioted::run_from_env().await
}
